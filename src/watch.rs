// Copyright 2026 The CVECondor Authors
// SPDX-License-Identifier: Apache-2.0

//! One watch cycle: poll feeds, match against the inventory, keep one case per
//! vulnerability or vendor incident, track what each open case waits for, and
//! hand each case worth a response to the responder (or straight to the user).
//! Critical and high are notified, the existing baseline included; lower is
//! recorded only. Nothing here runs a model except the optional classifier.

use std::collections::HashSet;
use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Instant;

use anyhow::{Result, bail};
use indexmap::{IndexMap, IndexSet};
use jiff::Timestamp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::automerge::{self, PrState, PullRequest};
use crate::config::{Config, Mode, NotifyEvent, redact};
use crate::cvelist;
use crate::feeds::{FeedState, NEWS_SOURCES, NodeIndexEntry, PollOptions, PollResult, ProseItem, SOURCES, SourceDef, poll_sources};
use crate::fixes::{Checked, FixWait, MinAge, WaitPackage, check_wait, describe_wait};
use crate::http::Fetch;
use crate::judged::Judged;
use crate::matching::{
    OsvAffected, OsvHit, OsvRecord, ProseCandidate, Severity, Target, Verdict, at_least, carried, classify, describe_secret, describe_target, judge,
    node_index_matches, osv_family, osv_fixes, osv_query, osv_record, osv_severity, place_name, prose_candidates, secrets_at_risk, target_for,
};
use crate::notify::{Notice, Notifier};
use crate::releases::{Registries, hours_text};
use crate::responder::message_of;
use crate::retry::{self, Queue};
use crate::secrets::{Exposure, SecretFinding, finding_key};
use crate::service::{ServiceState, service_states};
use crate::state::{glob_match, read_state, slug, write_file_atomic, write_state};
use crate::types::{Inventory, InventoryItem};
use crate::upstream::{FixedRelease, Reading};
use crate::util::{iso, local_date, parallel_map, parse_time};
use crate::vendors::{
    RotationMap, UserVendor, VENDOR_LABELS, detect_vendors, rotation_for, vendor_candidates, vendor_input, vendor_instructions, vendor_sources,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaseState {
    Watch,
    NotAffected,
    Unsure,
    Judging,
    Pending,
    Handled,
}

impl CaseState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Watch => "watch",
            Self::NotAffected => "not-affected",
            Self::Unsure => "unsure",
            Self::Judging => "judging",
            Self::Pending => "pending",
            Self::Handled => "handled",
        }
    }
}

/// What a case needs, for the user: work by the responder (`open`), an outside event (`waiting`), or nothing
/// (`closed`). The triage `state` stays the machinery; this is the lifecycle `status` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaseStatus {
    Open,
    Waiting,
    Closed,
}

impl CaseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Waiting => "waiting",
            Self::Closed => "closed",
        }
    }
}

/// What `waiting` waits on, or why `closed` is done. `closed_at` re-matches only ever reopen a `fixed` case:
/// `dismissed` and `not-applicable` stay closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatusReason {
    /// A fixed release or advisory change upstream (the `waitingFor` tracking, a watched advisory).
    Upstream,
    /// The user's decision: a fix PR that will not merge by itself, a proposal to approve.
    User,
    /// A fix PR the watcher merges itself once it passes and has sat its wait (`automerge.rs`).
    Merge,
    /// A stopped service to bring back.
    Service,
    /// The response applied the fix; it closes once the inventory shows the fixed version.
    Applied,
    /// Recorded below the floor, or told with no responder: watched for a worse signal or a fix.
    Watching,
    /// The inventory no longer matches the vulnerable version.
    Fixed,
    /// Triage found it does not apply here (incl. `unsure`, `already-handled`, `split`).
    NotApplicable,
    /// The user dismissed it (`cvecondor close`).
    Dismissed,
}

impl StatusReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Upstream => "upstream",
            Self::User => "user",
            Self::Merge => "merge",
            Self::Service => "service",
            Self::Applied => "applied",
            Self::Watching => "watching",
            Self::Fixed => "fixed",
            Self::NotApplicable => "not-applicable",
            Self::Dismissed => "dismissed",
        }
    }

    fn default_detail(self) -> &'static str {
        match self {
            Self::Upstream => "a fixed release upstream",
            Self::User => "your decision",
            Self::Merge => "its fix pull request to merge itself",
            Self::Service => "a stopped service to bring back",
            Self::Applied => "the inventory to show the fix",
            Self::Watching => "a worse signal or a fix",
            Self::Fixed => "the inventory no longer matches",
            Self::NotApplicable => "not applicable here",
            Self::Dismissed => "dismissed by the user",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    pub host: String,
    pub r#where: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaseKind {
    Vulnerability,
    Vendor,
}

/// Who closed a case. `agent`: the agent in charge handled it in conversation and recorded it (`record`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HandledBy {
    Responder,
    Notice,
    Agent,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Case {
    pub key: String,
    pub kind: CaseKind,
    pub title: String,
    pub state: CaseState,
    pub reason: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exploited: Option<bool>,
    pub fix_available: bool,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub sources: Vec<String>,
    /// One line per affected inventory item.
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub places: Vec<Place>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<bool>,
    /// Prose items kept for re-judging and for the responder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<ProseItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub osv_ids: Option<IndexMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_failures: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_signal: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// Keys and env vars to rotate (names, places, fingerprints; never values).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_risk: Option<Vec<String>>,
    /// What the case waits for; checked every cycle while it is handled and unfixed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_for: Option<Vec<FixWait>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_checked_at: Option<String>,
    /// The waits (as JSON) checked at least once: one already met at its first check was out when it was recorded, so nothing new shipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waits_checked: Option<Vec<String>>,
    /// The batch (cycle time) this case was told in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<String>,
    pub first_seen: String,
    pub updated_at: String,
    /// Found by the first look at a place (the install baseline), not by a new advisory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<bool>,
    /// The affected inventory items (capped), for the assessment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected: Option<Vec<Affected>>,
    /// How serious it is for this user, recomputed at dispatch; the responder confirms or revises it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assessment: Option<Assessment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handled_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handled_by: Option<HandledBy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
    /// The previous response's report, for a reopened case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_report: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reopened_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_error: Option<String>,
    /// The responder's triage: the path it followed and the fact that decided it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<Triage>,
    /// Fixed releases the responder read at the sources, per component (`upstream.rs`): each cycle, every item they
    /// reach that is not on a fixed release yet gets a case of its own place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_releases: Option<Vec<FixedRelease>>,
    /// The case whose fixed releases opened this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_from: Option<String>,
    /// Pull requests the responder opened (a `cvecondor-pr` report block) and what the watcher knows of each. While
    /// one is open the case waits on it, not on the inventory: it merges itself once it passes and has sat its wait,
    /// or waits on the user (`automerge.rs`).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "automerge::lenient")]
    pub pull_requests: Option<Vec<PullRequest>>,
    /// The lifecycle for the user: `open` (the responder still has work), `waiting` (something outside must
    /// happen, `status_reason` says what), `closed` (nothing left). Missing on state files from before case
    /// states: `Case::status` derives it and a cycle writes it back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<CaseStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<StatusReason>,
    /// Whether the service this case's repos run is deployed and running, resolved each cycle
    /// (`service.rs`): `down` and `undeployed` wait on the service, `None` is unknown — treated as running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceState>,
    /// The waiting or close reason in words; absent: the reason's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_at: Option<String>,
    /// What `waiting: service` is covering for: set on the way in, cleared when the service is back. `None`
    /// there means a state file from before this field — the old behaviour: it reopens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_prior: Option<ServicePrior>,
    /// Places this case is owed a run for: their service was down when a run was due, or when the last run was made
    /// without them, or a fix pull request there was closed because of it. When one of them runs again the case
    /// reopens, once, for all that was collected meanwhile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_out: Option<Vec<Place>>,
    /// Where this case stands as judged: set from `judging` when a response finishes it. A case that still stands
    /// as judged (`Judged::covers`) is not judged again when it returns by a route that changes nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judged: Option<Judged>,
    /// The case as the running (or last started) response saw it; it becomes `judged` when that response finishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judging: Option<Judged>,
    /// The titles of the advisories this case groups, when it groups several (one response judges them all).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisories: Option<Vec<String>>,
}

/// The lifecycle a `waiting` case was in when its service went down: `service_phase` keeps it, and when the
/// service comes back the case returns to it instead of reopening (`None`: it had none — then it reopens).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServicePrior {
    pub status: CaseStatus,
    pub reason: StatusReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Case {
    /// The lifecycle state; derived for cases written before it existed (see `migrate_case`).
    pub fn status(&self) -> CaseStatus {
        self.status.unwrap_or_else(|| self.derived().0)
    }

    /// The kind of what it waits on or why it closed; `None` while open.
    pub fn status_reason(&self) -> Option<StatusReason> {
        self.status_reason.or_else(|| match self.status() {
            CaseStatus::Open => None,
            _ => self.derived().1,
        })
    }

    pub fn status_detail(&self) -> String {
        self.status_detail.clone().or_else(|| self.status_reason().map(|r| r.default_detail().to_string())).unwrap_or_default()
    }

    /// Closed cases the watch may still reopen by itself: only `fixed` (the inventory matched it again). What the
    /// user dismissed or triage set aside stays closed.
    pub fn reopenable(&self) -> bool {
        self.status() == CaseStatus::Closed && self.status_reason() == Some(StatusReason::Fixed)
    }

    /// The places among `candidates` this case was never judged at: not in what its response judged or, with no
    /// judgement on record, not among the places it already covers.
    fn unjudged_places(&self, candidates: &[Place]) -> Vec<Place> {
        candidates
            .iter()
            .filter(|p| match &self.judged {
                Some(j) => !j.judged_place(&p.host, &p.r#where),
                None => !self.places.contains(p),
            })
            .cloned()
            .collect()
    }

    /// The derived lifecycle for a case with no recorded one: triage paths settle handled cases, the rest comes
    /// from the triage state (`migrate_case` also looks at waits).
    fn derived(&self) -> (CaseStatus, Option<StatusReason>, String) {
        if self.state == CaseState::Handled
            && let Some(triage) = &self.triage
        {
            let (status, reason, detail) = settled(triage, self.pull_requests.as_deref().unwrap_or_default());
            return (status, reason, detail);
        }
        match self.state {
            CaseState::Pending | CaseState::Judging => (CaseStatus::Open, None, String::new()),
            CaseState::Watch => (CaseStatus::Waiting, Some(StatusReason::Watching), self.reason.clone()),
            CaseState::Unsure | CaseState::NotAffected => (CaseStatus::Closed, Some(StatusReason::NotApplicable), self.reason.clone()),
            CaseState::Handled => (
                CaseStatus::Waiting,
                Some(if self.waiting_for.as_deref().is_some_and(|w| !w.is_empty()) { StatusReason::Upstream } else { StatusReason::Watching }),
                String::new(),
            ),
        }
    }
}

/// The status the responder's triage leaves a case in: the path's outcome, with its reason. Open pull
/// requests make any waiting path wait on their merge instead.
fn settled(triage: &Triage, prs: &[PullRequest]) -> (CaseStatus, Option<StatusReason>, String) {
    let (status, reason, detail) = match triage.path {
        TriagePath::Update | TriagePath::Distrust => (CaseStatus::Waiting, StatusReason::Applied, "the inventory to show the fix".to_string()),
        TriagePath::Propose => (CaseStatus::Waiting, StatusReason::User, "your decision".to_string()),
        TriagePath::NotExploitable | TriagePath::Workaround | TriagePath::Breach => {
            (CaseStatus::Waiting, StatusReason::Upstream, "a fixed release upstream".to_string())
        }
        TriagePath::Shutdown => (CaseStatus::Waiting, StatusReason::Service, "the service to come back".to_string()),
        TriagePath::NotAffected | TriagePath::AlreadyHandled | TriagePath::Split => (CaseStatus::Closed, StatusReason::NotApplicable, triage.why.clone()),
    };
    if status == CaseStatus::Waiting
        && let Some((reason, detail)) = automerge::waiting_on(prs)
    {
        return (CaseStatus::Waiting, Some(reason), detail);
    }
    (status, Some(reason), detail)
}

/// A lifecycle change: state, reason and detail, stamped. `None` on the reason keeps the case's.
pub fn settle(c: &mut Case, status: CaseStatus, reason: Option<StatusReason>, detail: impl Into<String>, at: &str) {
    c.status = Some(status);
    c.status_reason = reason;
    c.status_detail = Some(detail.into()).filter(|d| !d.is_empty());
    c.status_at = Some(at.to_string());
}

/// Back to open: the reason and detail go, the case needs the responder or the user again.
fn mark_open(c: &mut Case, at: &str) {
    c.service_prior = None; // back to work: no remembered wait survives the reset
    settle(c, CaseStatus::Open, None, String::new(), at);
}

/// Materialises the lifecycle on a case loaded from a state file written before it existed, so the next write
/// keeps it (and `status` never has to derive it twice). Cases already carrying a status are untouched.
fn migrate_case(c: &mut Case) {
    if c.status.is_some() {
        return;
    }
    let (status, reason, detail) = c.derived();
    c.status = Some(status);
    c.status_reason = reason;
    c.status_detail = if detail.is_empty() { None } else { Some(detail) };
}

/// `cases.json` with each case's lifecycle materialised.
pub fn read_cases(dir: &Path) -> IndexMap<String, Case> {
    let mut cases: IndexMap<String, Case> = read_state(dir, "cases.json").unwrap_or_default();
    for c in cases.values_mut() {
        migrate_case(c);
    }
    cases
}

/// `known.json`: what the watcher has already seen.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Known {
    /// OSV family → vuln id → modified, for every match ever seen (the baseline included).
    #[serde(default)]
    pub osv: IndexMap<String, IndexMap<String, String>>,
    #[serde(default)]
    pub osv_queried_at: IndexMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_index: Option<Vec<String>>,
    /// Secret findings already told to the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResponseState {
    Running,
    Done,
    Failed,
}

/// A finished (or running) response, written by the responder runner; merged into its case at the next cycle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResponseRecord {
    pub key: String,
    pub state: ResponseState,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waits: Option<Vec<FixWait>>,
    /// Pull requests its report opened, with the verdict it recorded for each (a `cvecondor-pr` block).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "automerge::lenient")]
    pub prs: Option<Vec<PullRequest>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<Triage>,
    /// The fixed releases its report names (a `<NAME>-fixed` block).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<Vec<FixedRelease>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// The urgent lines this case's runs sent, so a retry does not send them again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urgent: Vec<String>,
}

/// Judges one prose candidate (the classifier, or a stand-in).
pub type JudgeFn<'a> = &'a (dyn Fn(&ProseCandidate) -> anyhow::Result<Verdict> + Sync);
/// Judges a vendor incident: the label (`security-incident`, `not-security`, `unsure`).
pub type JudgeVendorFn<'a> = &'a (dyn Fn(&UserVendor, &[ProseItem]) -> anyhow::Result<String> + Sync);
/// How a response is started: in its cycle's batch (a new case) or on its own, and whether it is another run of a
/// case whose last run did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub batch: bool,
    pub retry: bool,
}

/// Starts a response for a case: the case, its case file, the mode, how.
pub type RespondFn<'a> = &'a (dyn Fn(&Case, &Path, Mode, Run) -> anyhow::Result<()> + Sync);

/// What a cycle needs from outside, so tests and replays can swap each piece.
pub struct CycleDeps<'a> {
    pub fetch: &'a dyn Fetch,
    pub now: &'a (dyn Fn() -> Timestamp + Sync),
    /// Replaces the classifier (tests, replays).
    pub judge: Option<JudgeFn<'a>>,
    pub judge_vendor: Option<JudgeVendorFn<'a>>,
    /// Starts a response; returns once it has started (not finished). Absent: cases are notified directly.
    pub respond: Option<RespondFn<'a>>,
    pub notify: Notifier,
    pub log: &'a (dyn Fn(&str) + Sync),
}

/// `last-cycle.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycleSummary {
    pub at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    pub polled: usize,
    pub fresh: usize,
    /// Sources read for the first time this cycle: their current items are history, not news.
    pub first_read: usize,
    pub osv_queried: Vec<String>,
    pub new_cases: Vec<String>,
    pub dispatched: Vec<String>,
    /// Queued cases started again this cycle.
    #[serde(default)]
    pub retried: Vec<String>,
    /// Cases whose response did not finish and entered the retry queue this cycle.
    #[serde(default)]
    pub queued: Vec<String>,
    pub reopened: Vec<String>,
    /// Cases the inventory closed this cycle (their match is gone) — `reopened` has the other direction.
    #[serde(default)]
    pub closed: Vec<String>,
    pub secrets_told: usize,
    pub vendors: usize,
    pub errors: Vec<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Rating {
    #[serde(rename = "act today")]
    ActToday,
    #[serde(rename = "act this week")]
    ActThisWeek,
    #[serde(rename = "plan it")]
    PlanIt,
    #[serde(rename = "not a real risk for you")]
    NotARealRisk,
}

impl Rating {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ActToday => "act today",
            Self::ActThisWeek => "act this week",
            Self::PlanIt => "plan it",
            Self::NotARealRisk => "not a real risk for you",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Assessment {
    pub rating: Rating,
    pub why: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Affected {
    pub host: String,
    pub r#where: String,
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev: Option<bool>,
}

/// The responder's paths (`agent/respond/<path>.md`); `not-affected` and `already-handled` end at triage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TriagePath {
    Update,
    NotExploitable,
    Workaround,
    Shutdown,
    Propose,
    Breach,
    Distrust,
    NotAffected,
    AlreadyHandled,
    /// The sources name fixed releases the case's places don't show: the report's fixed releases hand every
    /// component over to the cases the watcher opens from them, one per place.
    Split,
}

/// The responder's triage: the path it followed and the fact that decided it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Triage {
    pub path: TriagePath,
    pub why: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rating: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_released: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exploitable: Option<String>,
}

/// Urgency order: what the user must act on first leads every batch message.
const RANK: [Rating; 4] = [Rating::ActToday, Rating::ActThisWeek, Rating::PlanIt, Rating::NotARealRisk];

/// `reports/<local date>-<slug of the key>.md`.
pub fn report_path(config: &Config, key: &str, now: Timestamp) -> PathBuf {
    config.state_dir.join("reports").join(format!("{}-{}.md", crate::util::local_date(now, &config.timezone), crate::state::slug(key)))
}

fn merge_waits(a: Option<&[FixWait]>, b: &[FixWait]) -> Vec<FixWait> {
    let mut out: IndexMap<String, FixWait> = IndexMap::new();
    for w in a.unwrap_or_default().iter().chain(b) {
        out.insert(serde_json::to_string(w).unwrap_or_default(), w.clone());
    }
    out.into_values().collect()
}

/// What a case with a finished response is waiting on: the triage path's outcome (open pull requests make it wait on
/// the merge); with no triage on record, the pull requests, the tracked fixes, or just the watching.
fn outcome(c: &Case) -> (CaseStatus, StatusReason, String) {
    let prs = c.pull_requests.as_deref().unwrap_or_default();
    let (status, reason, detail) = match (&c.triage, automerge::waiting_on(prs)) {
        (Some(triage), _) => {
            let (status, reason, detail) = settled(triage, prs);
            (status, reason.unwrap_or(StatusReason::Watching), detail)
        }
        (None, Some((reason, detail))) => (CaseStatus::Waiting, reason, detail),
        (None, None) if prs.iter().any(|p| p.state == PrState::Merged) => {
            (CaseStatus::Waiting, StatusReason::Applied, "the inventory to show the fix".to_string())
        }
        (None, None) if c.waiting_for.as_deref().is_some_and(|w| !w.is_empty()) => (
            CaseStatus::Waiting,
            StatusReason::Upstream,
            format!("a fixed release upstream ({})", c.waiting_for.iter().flatten().map(describe_wait).collect::<Vec<_>>().join("; ")),
        ),
        (None, None) => (CaseStatus::Waiting, StatusReason::Watching, "its response is on record".to_string()),
    };
    (status, reason, detail)
}

/// Folds finished responses (their report and what the case now waits for) into the cases.
pub fn merge_responses(dir: &Path, cases: &mut IndexMap<String, Case>, at: &str) -> usize {
    let mut merged = 0;
    for record in read_responses(dir) {
        let Some(c) = cases.get_mut(&record.key) else { continue };
        if record.state == ResponseState::Running {
            continue;
        }
        // What the latest run says is the case's last error, also when it was already folded in: a run that finished
        // after one that failed clears the failure.
        c.dispatch_error = record.error.clone();
        if c.report == record.report && c.handled_at == record.finished_at {
            continue;
        }
        c.report = record.report.clone();
        c.handled_at = Some(record.finished_at.clone().unwrap_or_else(|| at.to_string()));
        if let Some(waits) = record.waits.as_deref().filter(|w| !w.is_empty()) {
            c.waiting_for = Some(merge_waits(c.waiting_for.as_deref(), waits));
        }
        // A later run's line for a component replaces the earlier one; the other components stay.
        if let Some(fixed) = record.fixed.as_deref().filter(|f| !f.is_empty()) {
            let known = c.fixed_releases.get_or_insert_with(Vec::new);
            for release in fixed {
                match known.iter_mut().find(|k| k.runtime == release.runtime && k.package == release.package) {
                    Some(k) => k.clone_from(release),
                    None => known.push(release.clone()),
                }
            }
        }
        if record.triage.is_some() {
            c.triage = record.triage.clone();
        }
        if let Some(prs) = record.prs.as_deref().filter(|p| !p.is_empty()) {
            let known = c.pull_requests.get_or_insert_with(Vec::new);
            for pr in prs {
                match known.iter_mut().find(|k| k.url == pr.url) {
                    // A later run's verdict replaces the earlier one.
                    Some(k) => k.verdict = pr.verdict.or(k.verdict),
                    None => known.push(pr.clone()),
                }
            }
        }
        // A finished run is what the case was judged by: the facts it saw stand until something material changes.
        // (A `split` hands the places over to the cases the watcher opens from the fixed releases: nothing was judged here.)
        if record.state == ResponseState::Done {
            let split = c.triage.as_ref().is_some_and(|t| t.path == TriagePath::Split);
            if let Some(judging) = c.judging.take().filter(|_| !split) {
                c.judged = Some(judging);
            }
        }
        // The outcome settles the case; a failed run and a case the user already closed keep theirs. A fresh
        // settle supersedes any wait a service hold remembered: a stale `service_prior` never comes back.
        if record.state == ResponseState::Done && c.status() != CaseStatus::Closed {
            c.service_prior = None;
            let (status, reason, detail) = outcome(c);
            settle(c, status, Some(reason), detail, at);
        }
        merged += 1;
    }
    merged
}

/// Every `responses/*.json` that parses.
pub fn read_responses(dir: &Path) -> Vec<ResponseRecord> {
    let Ok(entries) = std::fs::read_dir(dir.join("responses")) else { return Vec::new() };
    let mut files: Vec<String> = entries.filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|f| f.ends_with(".json")).collect();
    files.sort();
    files.iter().filter_map(|f| crate::state::read_state::<ResponseRecord>(dir, &format!("responses/{f}"))).collect()
}

/// The responder's rating when its message leads with one ("Plan it (not act this week): …"), else the watcher's.
pub fn final_rating(c: &Case, message: &str) -> Rating {
    static LEAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^[^A-Za-z0-9_]*(act today|act this week|plan it|not a real risk)").expect("valid regex"));
    let lead = LEAD.captures(message).map(|m| m[1].to_lowercase());
    lead.and_then(|lead| RANK.into_iter().find(|r| r.as_str().starts_with(&lead))).or_else(|| c.assessment.as_ref().map(|a| a.rating)).unwrap_or(Rating::PlanIt)
}

/// The cases that turned pending in one cycle: told in one message, their results reported together once all are done.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Batch {
    pub id: String,
    pub keys: Vec<String>,
    /// The batch file: every case in full.
    pub report: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub told_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_at: Option<String>,
}

/// Critical and high are told in full on top of a batch message; the other ratings are counted per place.
const HIGHLIGHT: [Rating; 2] = [Rating::ActToday, Rating::ActThisWeek];

/// Words that say a fix is out. ASCII `\b` and case folding, as in JS (`(?-u)`).
static FIX_WORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i-u)\b(fixed in|fix(es)? (is|are|was|were) (now )?(available|released)|patched in|security release[sd]? (is|are) (now )?available|upgrade to|update to|released (the )?fix|released,? with fix(es)? for)",
    )
    .expect("valid regex")
});

/// Node's blog posts the same "<date> Security Releases" title a week ahead and again on release day.
static NODE_RELEASE_DAY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i-u)(\w+ \d{1,2}, \d{4}) Security Releases").expect("valid regex"));
static CRITICAL_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i-u)\bcritical\b").expect("valid regex"));
static HIGH_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i-u)\bhigh\b").expect("valid regex"));

/// `Month D, YYYY 00:00 UTC` (what the JS `Date.parse` makes of it): the month by its first three letters. Like V8, a day
/// past the end of the month rolls over (`February 31, 2026` is 3 March).
fn parse_day_utc(day: &str) -> Option<Timestamp> {
    const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    let mut parts = day.split(' ');
    let prefix = parts.next()?.chars().take(3).collect::<String>().to_lowercase();
    let month = MONTHS.iter().position(|m| *m == prefix)? + 1;
    let d: i64 = parts.next()?.trim_end_matches(',').parse().ok()?;
    if !(1..=31).contains(&d) {
        return None;
    }
    let year: i16 = parts.next()?.parse().ok()?;
    let date = jiff::civil::Date::new(year, i8::try_from(month).ok()?, 1).ok()?.checked_add(jiff::Span::new().days(d - 1)).ok()?;
    date.at(0, 0, 0, 0).to_zoned(jiff::tz::TimeZone::UTC).ok().map(|z| z.timestamp())
}

/// On or after the date in a Node "Security Releases" title, the fixes are out.
fn node_released(i: &ProseItem) -> bool {
    if i.source != "node-security-blog" {
        return false;
    }
    let Some(day) = NODE_RELEASE_DAY.captures(&i.title).map(|m| m[1].to_string()) else { return false };
    let Some(published) = i.published.as_deref().filter(|p| !p.is_empty()).and_then(parse_time) else { return false };
    parse_day_utc(&day).is_some_and(|released| published >= released)
}

/// The item says a fix is out: in words, on a Node release day, or by being a release (Bun's own release feed).
fn fix_named(i: &ProseItem) -> bool {
    FIX_WORDS.is_match(&format!("{} {}", i.title, i.text)) || node_released(i) || i.source == "bun-releases"
}

/// `cases/<slug of the key>.json`: the case file a responder works from.
pub fn case_path(state_dir: &Path, key: &str) -> PathBuf {
    state_dir.join("cases").join(format!("{}.json", slug(key)))
}

fn place_key(p: &Place) -> String {
    format!("{} {}", p.host, p.r#where)
}

fn lossy(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// A string set in JS terms: present and not empty.
fn is_set(s: &Option<String>) -> bool {
    s.as_deref().is_some_and(|s| !s.is_empty())
}

fn unique<I: IntoIterator<Item = String>>(items: I) -> Vec<String> {
    items.into_iter().collect::<IndexSet<String>>().into_iter().collect()
}

/// Length in UTF-16 code units, what JS `.length` counts.
fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// JS `s.slice(0, n)` on whole characters: the longest prefix of at most `n` UTF-16 code units.
fn take_utf16(s: &str, n: usize) -> &str {
    let mut used = 0;
    for (i, c) in s.char_indices() {
        used += c.len_utf16();
        if used > n {
            return &s[..i];
        }
    }
    s
}

pub(crate) fn clip(s: &str, n: usize) -> String {
    if utf16_len(s) <= n { s.to_string() } else { format!("{}…", take_utf16(s, n - 1)) }
}

/// Index in `ORDER` (`critical` first).
fn severity_order(s: Severity) -> usize {
    match s {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Unknown => 4,
    }
}

fn rating_order(r: Rating) -> usize {
    RANK.iter().position(|x| *x == r).unwrap_or(RANK.len())
}

fn rating_of(c: &Case) -> Rating {
    c.assessment.as_ref().map_or(Rating::PlanIt, |a| a.rating)
}

/// Who is retried first: what is exploited, then by rating, severity and priority.
fn retry_order(a: &Case, b: &Case) -> std::cmp::Ordering {
    (b.exploited == Some(true))
        .cmp(&(a.exploited == Some(true)))
        .then(rating_order(rating_of(a)).cmp(&rating_order(rating_of(b))))
        .then(severity_order(a.severity).cmp(&severity_order(b.severity)))
        .then((b.priority == Some(true)).cmp(&(a.priority == Some(true))))
}

/// The decision the first look at a vulnerability makes: told or recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub state: CaseState,
    pub reason: String,
}

/// Critical and high are told; lower is recorded. Malicious packages and exploited vulnerabilities always are.
pub fn package_decision(severity: Severity, fix_available: bool, exploited: bool, targets: &[Target], malicious: bool) -> Decision {
    if malicious {
        return Decision { state: CaseState::Pending, reason: "malicious package".into() };
    }
    if exploited {
        return Decision { state: CaseState::Pending, reason: "exploited in the wild (CISA KEV)".into() };
    }
    if !at_least(severity, Severity::High) {
        return Decision { state: CaseState::Watch, reason: format!("{}: recorded, not notified", severity.as_str()) };
    }
    let notes: Vec<&str> = [
        if targets.iter().all(|t| t.item.running == Some(false)) { "only stopped containers carry it" } else { "" },
        if targets.iter().all(|t| t.item.dev == Some(true)) { "development dependency only" } else { "" },
        if fix_available { "" } else { "no fixed version yet: mitigate until it ships" },
    ]
    .into_iter()
    .filter(|n| !n.is_empty())
    .collect();
    let reason = if notes.is_empty() { severity.as_str().to_string() } else { format!("{} ({})", severity.as_str(), notes.join("; ")) };
    Decision { state: CaseState::Pending, reason }
}

/// `act` only when every place the case touches is opted in (`responder.actOn`); otherwise `update` when a
/// fixed release exists, `responder.updateWhenFixed` is on (the default) and no place is in `updateExcept`;
/// otherwise `propose`. What was already there at install is assessed and proposed, not acted on, unless it
/// is exploited in the wild.
pub fn case_mode(config: &Config, c: &Case, inventory: &Inventory) -> Mode {
    let responder = config.responder.as_ref();
    if c.places.is_empty() || (c.baseline == Some(true) && c.exploited != Some(true)) {
        return Mode::Propose;
    }
    let listed = |patterns: &[String], p: &Place| -> bool {
        let names = std::iter::once(place_name(&p.host, &p.r#where))
            .chain(inventory.services.iter().filter(|s| s.host == p.host && s.r#where == p.r#where).flat_map(|s| s.exposed.iter().cloned()));
        names.into_iter().any(|name| patterns.iter().any(|pattern| glob_match(pattern, &name)))
    };
    if let Some(r) = responder
        && !r.act_on.is_empty()
        && c.places.iter().all(|p| listed(&r.act_on, p))
    {
        return Mode::Act;
    }
    match responder {
        Some(r) if c.fix_available && r.update_when_fixed && !c.places.iter().any(|p| listed(&r.update_except, p)) => Mode::Update,
        _ => Mode::Propose,
    }
}

/// What `assess` reads.
#[derive(Debug, Clone)]
pub struct AssessInput<'a> {
    pub severity: Severity,
    pub exploited: bool,
    pub malicious: bool,
    pub affected: &'a [Affected],
    pub inventory: &'a Inventory,
    /// How many secrets are stored at the affected places.
    pub at_risk: usize,
}

/// How serious it is for this user, from what the watcher knows: exploited in the wild, a running service,
/// public exposure, what is at stake. Whether the vulnerable code path is reachable is the responder's
/// finding; until it reports, the rating says so.
pub fn assess(input: &AssessInput) -> Assessment {
    let affected = input.affected;
    let exposed: Vec<String> = unique(
        input.inventory.services.iter().filter(|s| affected.iter().any(|a| a.host == s.host && a.r#where == s.r#where)).flat_map(|s| s.exposed.iter().cloned()),
    );
    let running_count = affected.iter().filter(|a| !a.r#where.starts_with("repo:") && a.running != Some(false)).count();
    let stake = if input.at_risk > 0 { format!("; {} secret(s) stored there", input.at_risk) } else { String::new() };
    let unknown_path = "; whether the vulnerable code path is used is not confirmed yet";
    let reachable = exposed.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    let rated = |rating: Rating, why: String| Assessment { rating, why };
    if input.malicious {
        return rated(Rating::ActToday, format!("malicious package: assume whatever installed or ran it is compromised{stake}"));
    }
    if !affected.is_empty() && affected.iter().all(|a| a.running == Some(false)) {
        return rated(
            Rating::NotARealRisk,
            "its service is not running; nothing carries it to a live attacker, it matters again once the service is back".into(),
        );
    }
    if !affected.is_empty() && affected.iter().all(|a| a.dev == Some(true)) {
        let rating = if input.severity == Severity::Critical { Rating::PlanIt } else { Rating::NotARealRisk };
        return rated(rating, "only a development dependency: it never runs in production".into());
    }
    if input.exploited {
        return if running_count > 0 || !exposed.is_empty() {
            let reach = if exposed.is_empty() { String::new() } else { format!(", publicly reachable at {reachable}") };
            rated(Rating::ActToday, format!("exploited in the wild and running here{reach}{stake}"))
        } else {
            rated(Rating::ActThisWeek, format!("exploited in the wild; it is in your code, where it runs is not known to the watcher{stake}"))
        };
    }
    if input.severity == Severity::Critical && !exposed.is_empty() {
        return rated(Rating::ActToday, format!("critical and publicly reachable at {reachable}{stake}{unknown_path}"));
    }
    if input.severity == Severity::Critical || (input.severity == Severity::High && !exposed.is_empty()) {
        let place = if !exposed.is_empty() {
            format!(", publicly reachable at {reachable}")
        } else if running_count > 0 {
            ", in a running service".to_string()
        } else {
            ", in your code".to_string()
        };
        return rated(Rating::ActThisWeek, format!("{}{place}{stake}{unknown_path}", input.severity.as_str()));
    }
    if input.severity == Severity::High || input.severity == Severity::Unknown {
        let label = if input.severity == Severity::Unknown { "severity not rated" } else { "high" };
        return rated(Rating::PlanIt, format!("{label}, not shown as publicly reachable{stake}{unknown_path}"));
    }
    rated(Rating::NotARealRisk, format!("{}: recorded only", input.severity.as_str()))
}

fn affected_item(item: &InventoryItem) -> Affected {
    Affected {
        host: item.host.clone(),
        r#where: item.r#where.clone(),
        name: item.name.clone(),
        version: item.version.clone(),
        running: (item.running == Some(false)).then_some(false),
        dev: (item.dev == Some(true)).then_some(true),
    }
}

fn affected_of(targets: &[Target]) -> Vec<Affected> {
    targets.iter().take(80).map(|t| affected_item(&t.item)).collect()
}

/// The affected list brought to what matches the inventory now: wherever `matched` has a package in a place, its
/// installed versions replace what the list held there, so a version that came or went is what a response sees and
/// what is judged. Entries for other packages and places are kept.
fn refresh_affected(affected: Option<Vec<Affected>>, matched: &[&InventoryItem]) -> Vec<Affected> {
    let covered = |a: &Affected| matched.iter().any(|m| m.host == a.host && m.r#where == a.r#where && m.name == a.name);
    let mut out: Vec<Affected> = affected.unwrap_or_default().into_iter().filter(|a| !covered(a)).collect();
    for m in matched {
        let a = affected_item(m);
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out.truncate(80);
    out
}

fn places_of(targets: &[Target]) -> Vec<Place> {
    let mut out: IndexMap<String, Place> = IndexMap::new();
    for t in targets {
        out.insert(format!("{} {}", t.item.host, t.item.r#where), Place { host: t.item.host.clone(), r#where: t.item.r#where.clone() });
    }
    out.into_values().collect()
}

fn merge_places(a: &[Place], b: &[Place]) -> Vec<Place> {
    let mut out: IndexMap<String, Place> = IndexMap::new();
    for p in a.iter().chain(b) {
        out.insert(place_key(p), p.clone());
    }
    out.into_values().collect()
}

/// A case with its required fields; the caller sets the rest.
fn new_case(key: String, kind: CaseKind, title: String, state: CaseState, reason: String, severity: Severity, at: &str) -> Case {
    let mut c = Case {
        key,
        kind,
        title,
        state,
        reason,
        severity,
        exploited: None,
        fix_available: false,
        aliases: Vec::new(),
        urls: Vec::new(),
        sources: Vec::new(),
        targets: Vec::new(),
        places: Vec::new(),
        priority: None,
        items: None,
        terms: None,
        osv_ids: None,
        judge_failures: None,
        high_signal: None,
        vendor: None,
        at_risk: None,
        waiting_for: None,
        wait_checked_at: None,
        waits_checked: None,
        batch: None,
        first_seen: at.to_string(),
        updated_at: at.to_string(),
        baseline: None,
        affected: None,
        assessment: None,
        handled_at: None,
        handled_by: None,
        report: None,
        previous_report: None,
        reopened_at: None,
        dispatch_error: None,
        triage: None,
        fixed_releases: None,
        split_from: None,
        pull_requests: None,
        status: None,
        status_reason: None,
        service: None,
        status_detail: None,
        status_at: None,
        service_prior: None,
        left_out: None,
        judged: None,
        judging: None,
        advisories: None,
    };
    migrate_case(&mut c);
    c
}

/// The first case, in order, that has this key or one of these ids among its aliases.
fn by_alias(cases: &IndexMap<String, Case>, ids: &[String]) -> Option<String> {
    cases.values().find(|c| ids.iter().any(|id| c.key == *id || c.aliases.contains(id))).map(|c| c.key.clone())
}

/// Puts the case back in front of the user: what it was told or settled on has changed. A closed case stays so:
/// `fixed` ones re-match through `reconcile` instead, `not-applicable` and `dismissed` never do.
fn raise(c: &mut Case, summary: &mut CycleSummary, at: &str, reason: String) {
    if c.status() == CaseStatus::Closed {
        return;
    }
    c.state = CaseState::Pending;
    c.reopened_at = Some(at.to_string());
    c.reason = reason;
    c.previous_report = c.report.clone().or_else(|| c.previous_report.take());
    c.updated_at = at.to_string();
    mark_open(c, at);
    summary.reopened.push(c.key.clone());
}

/// The same, because a fix shipped or was announced.
fn reopen(c: &mut Case, summary: &mut CycleSummary, at: &str, reason: String) {
    if c.status() == CaseStatus::Closed {
        return;
    }
    c.fix_available = true;
    raise(c, summary, at, reason);
}

/// Back to what the case was waiting on, nothing for the responder: the run on record stands. A case never closes by
/// coming back (a triage that closed it is not applied twice): it watches.
fn settle_back(c: &mut Case, at: &str, why: &str) {
    let (status, reason, detail) = outcome(c);
    let (status, reason, detail) =
        if status == CaseStatus::Closed { (CaseStatus::Waiting, StatusReason::Watching, why.to_string()) } else { (status, reason, detail) };
    c.updated_at = at.to_string();
    settle(c, status, Some(reason), detail, at);
}

/// The case matched the inventory again after being closed as fixed. Judged already at the version and exposure it has
/// now, and nothing material changed (no exploitation, no fix): it is not judged again.
fn match_again(c: &mut Case, summary: &mut CycleSummary, at: &str, inventory: &Inventory) {
    if c.state != CaseState::Watch && c.judged.as_ref().is_some_and(|j| j.covers(c, inventory)) {
        settle_back(c, at, "matches the inventory again; judged already at this version and exposure");
        return;
    }
    // A watch-state case was recorded below the floor, not told: re-matching does not make it loud.
    if c.state == CaseState::Watch {
        settle(c, CaseStatus::Waiting, Some(StatusReason::Watching), c.reason.clone(), at);
    } else {
        c.state = CaseState::Pending;
        c.reason = "matches the inventory again".to_string();
        mark_open(c, at);
    }
    c.reopened_at = Some(at.to_string());
    c.previous_report = c.report.clone().or_else(|| c.previous_report.take());
    c.updated_at = at.to_string();
    summary.reopened.push(c.key.clone());
}

/// A service's state per repo (`owner/name`), as `service_states` resolves them.
pub type ServiceStates = IndexMap<String, crate::service::Resolution>;

/// What `status` shows while a case waits on a stopped service.
const SERVICE_HOLD: &str = "the service to come back";

/// Whether `p` is a repo whose service is down or not deployed. Anything unproven (no state file, a stale one, a repo
/// nothing maps) is not down: unknown is treated as running.
fn place_down(p: &Place, states: &ServiceStates) -> bool {
    p.r#where.starts_with("repo:") && states.get(&place_name(&p.host, &p.r#where)).and_then(|r| r.state).is_some_and(ServiceState::is_down)
}

/// The places of `c` whose service is down.
fn down_places(c: &Case, states: &ServiceStates) -> Vec<Place> {
    c.places.iter().filter(|p| place_down(p, states)).cloned().collect()
}

/// `down` when every place of the case is a repo whose service is down: nothing of it runs, so it gets no agent work
/// (`apply_services`). `running` when some place runs (a case with places down and up is run for the up ones), `None`
/// when nothing is proven: unknown is treated as running.
fn case_service(c: &Case, states: &ServiceStates) -> Option<ServiceState> {
    let down = c.places.iter().filter(|p| place_down(p, states)).count();
    if down > 0 && down == c.places.len() {
        return Some(ServiceState::Down);
    }
    let runs = c
        .places
        .iter()
        .any(|p| p.r#where.starts_with("repo:") && states.get(&place_name(&p.host, &p.r#where)).and_then(|r| r.state).is_some_and(|s| !s.is_down()));
    (runs || down > 0).then_some(ServiceState::Running)
}

/// A case whose service is down: no triage, no responder run, no retry, no merge and no line until it runs again.
fn held(c: &Case) -> bool {
    c.service == Some(ServiceState::Down) && c.status() != CaseStatus::Closed
}

/// Back to the responder because the service it waited on runs again: one catch-up run for what was collected while
/// it was down. A case never run is simply dispatched for the first time.
fn reopen_for_service(c: &mut Case, summary: &mut CycleSummary, at: &str, why: &str) {
    if c.state != CaseState::Pending {
        c.state = CaseState::Pending;
        c.reason = why.to_string();
        c.reopened_at = Some(at.to_string());
        c.previous_report = c.report.clone().or_else(|| c.previous_report.take());
        summary.reopened.push(c.key.clone());
    }
    c.updated_at = at.to_string();
    mark_open(c, at);
}

/// Re-reads each case's service (`service_states`) and keeps the rule that a service that is down gets no agent work
/// at all: a case whose places are all down waits on the service (`waiting: service`) and is not dispatched, retried,
/// merged or told; its matches are still recorded, by code. The wait it was in is kept in `service_prior`. When the
/// service runs again the case reopens for one catch-up run if anything was collected meanwhile (`left_out`: it never
/// ran, or a fix pull request was closed), else returns to the wait it was in. A case with some places down and some
/// up is not held: it is run for the up ones (`prepare_case`), and reopens when a left-out place runs again.
pub fn service_phase(config: &Config, inventory: &Inventory, cases: &mut IndexMap<String, Case>, summary: &mut CycleSummary, at: &str, now: Timestamp) {
    apply_services(&service_states(config, inventory, now), cases, summary, at);
}

fn apply_services(states: &ServiceStates, cases: &mut IndexMap<String, Case>, summary: &mut CycleSummary, at: &str) {
    for c in cases.values_mut() {
        let down = down_places(c, states);
        c.service = case_service(c, states);
        if c.status() == CaseStatus::Closed {
            continue;
        }
        let on_service = c.status() == CaseStatus::Waiting && c.status_reason() == Some(StatusReason::Service);
        if c.service == Some(ServiceState::Down) {
            match c.status() {
                CaseStatus::Open => {
                    // Not run yet: it is owed a run for these places. One already run, or running, owes nothing:
                    // its result lands first (`merge_responses`) and the wait it settles on is what is kept.
                    if c.state == CaseState::Pending {
                        c.left_out = Some(down);
                    }
                    c.service_prior = None;
                    settle(c, CaseStatus::Waiting, Some(StatusReason::Service), SERVICE_HOLD, at);
                }
                CaseStatus::Waiting if !on_service => {
                    // Entering (not re-stamping): keep what it waits on, so a service back returns it there.
                    c.service_prior = Some(ServicePrior {
                        status: c.status(),
                        reason: c.status_reason().unwrap_or(StatusReason::Watching),
                        detail: c.status_detail.clone().filter(|d| !d.is_empty()),
                    });
                    settle(c, CaseStatus::Waiting, Some(StatusReason::Service), SERVICE_HOLD, at);
                }
                _ => {}
            }
            continue;
        }
        let owed = c.left_out.as_deref().is_some_and(|l| !l.is_empty());
        let returned = c.left_out.iter().flatten().any(|p| c.places.contains(p) && !down.contains(p));
        // What stays owed is what is still down.
        let stay = c.left_out.as_ref().map(|l| l.iter().filter(|p| down.contains(p)).cloned().collect::<Vec<_>>()).filter(|l| !l.is_empty());
        if on_service {
            c.left_out = stay;
            if owed {
                reopen_for_service(c, summary, at, "its service is back");
            } else if let Some(prior) = c.service_prior.take() {
                // It had somewhere to wait before and collected nothing: it goes back there, nothing for the responder.
                settle(c, prior.status, Some(prior.reason), prior.detail.unwrap_or_else(|| prior.reason.default_detail().to_string()), at);
            } else if c.state == CaseState::Handled && !c.triage.as_ref().is_some_and(|t| t.path == TriagePath::Shutdown) {
                // Nothing was remembered, but the run on record says what it waited on: back to that.
                settle_back(c, at, "its service is back; nothing else changed");
            } else {
                // A service the responder stopped is back (or nothing is on record to settle by): the responder
                // picks it up again.
                reopen_for_service(c, summary, at, "its service is back");
            }
        } else if returned && c.status() == CaseStatus::Waiting {
            c.left_out = stay;
            reopen_for_service(c, summary, at, "its service is back");
        }
    }
}

/// Adds a cycle error (redacted, cut to 300 characters).
fn record_error(config: &Config, summary: &mut CycleSummary, place: &str, e: &dyn Display) {
    summary.errors.push(take_utf16(&redact(config, &format!("{place}: {e}")), 300).to_string());
}

/// Delivers a notice; an error when it reached no one and something failed.
fn send(notify: &Notifier, notice: &Notice) -> Result<()> {
    let result = notify(notice);
    if result.sent.is_empty() && !result.errors.is_empty() {
        bail!("{}", result.errors.join("; "));
    }
    Ok(())
}

/// The OSV vulnerability an OSV hit names, kept as the cache holds it: what matching reads, nothing else.
fn record_for(records: &Mutex<IndexMap<String, OsvRecord>>, id: &str, modified: &str, fetch: &dyn Fetch) -> Result<OsvRecord> {
    if let Some(cached) = records.lock().unwrap_or_else(PoisonError::into_inner).get(id).filter(|r| r.modified == modified) {
        return Ok(cached.clone());
    }
    let record = osv_record(id, fetch)?;
    let kept = OsvRecord {
        id: record.id,
        modified: record.modified,
        aliases: record.aliases,
        summary: record.summary,
        details: None,
        severity: record.severity,
        database_specific: record.database_specific,
        affected: record
            .affected
            .map(|list| list.into_iter().map(|a| OsvAffected { package: a.package, ranges: a.ranges, versions: None, ecosystem_specific: None }).collect()),
    };
    records.lock().unwrap_or_else(PoisonError::into_inner).insert(id.to_string(), kept.clone());
    Ok(kept)
}

/// One OSV hit to open or update a case for.
struct Work {
    hit: OsvHit,
    family: String,
    baseline: bool,
}

/// What one cycle reads and changes, so each phase is a method.
struct Cycle<'a, 'b> {
    config: &'a Config,
    deps: &'a CycleDeps<'b>,
    inventory: &'a Inventory,
    now: Timestamp,
    at: String,
    summary: CycleSummary,
    cases: IndexMap<String, Case>,
    known: Known,
    queue: Queue,
    /// OSV ids matching the inventory this cycle, with the items each matched, and the families asked (`reconcile` reads them).
    matched: IndexMap<String, Vec<InventoryItem>>,
    queried: IndexSet<String>,
    /// Each repo's service state, read once for the cycle.
    states: ServiceStates,
}

/// How often a fix pull request is looked at: its checks and merge state change slowly, and each look is a few GitHub calls.
const PR_CHECK_MINUTES: i64 = 10;

/// One watch cycle. `run_cycle` does not lock: callers hold `state::with_lock(dir, "cycle", …)`.
pub fn run_cycle(config: &Config, deps: &CycleDeps) -> Result<CycleSummary> {
    let started = Instant::now();
    let now = (deps.now)();
    let at = iso(now);
    let dir = config.state_dir.as_path();
    let mut summary = CycleSummary { at: at.clone(), ..CycleSummary::default() };
    let Some(inventory) = read_state::<Inventory>(dir, "inventory.json") else {
        summary.skipped = Some("no inventory yet".to_string());
        return Ok(summary);
    };
    let states = service_states(config, &inventory, now);
    let mut cy = Cycle {
        config,
        deps,
        inventory: &inventory,
        now,
        at,
        summary,
        cases: read_cases(dir),
        known: read_state(dir, "known.json").unwrap_or_default(),
        queue: retry::read(dir),
        matched: IndexMap::new(),
        queried: IndexSet::new(),
        states,
    };
    let records: Mutex<IndexMap<String, OsvRecord>> = Mutex::new(read_state(dir, "osv-records.json").unwrap_or_default());
    let mut rotation = RotationMap::new();
    if let Some(path) = &config.rotation_map {
        match std::fs::read_to_string(path).map_err(anyhow::Error::from).and_then(|text| Ok(serde_json::from_str::<RotationMap>(&text)?)) {
            Ok(map) => rotation = map,
            Err(e) => record_error(config, &mut cy.summary, "rotationMap", &e),
        }
    }

    merge_responses(dir, &mut cy.cases, &cy.at);
    let absorbed = retry::absorb(&mut cy.queue, &read_responses(dir), &cy.cases, now);
    if !absorbed.queued.is_empty() {
        if let Err(e) = send(&deps.notify, &retry::queued_notice(&cy.queue, &cy.cases, &absorbed.queued)) {
            record_error(config, &mut cy.summary, "retry notice", &e);
        }
        cy.summary.queued = absorbed.queued;
    }
    // A case whose run did not finish has work again, whatever its last merged triage said.
    for key in cy.queue.entries.keys() {
        if let Some(c) = cy.cases.get_mut(key)
            && c.status() == CaseStatus::Waiting
        {
            mark_open(c, &cy.at);
        }
    }
    // Service states are read once a cycle: a case whose service is down waits on it (nothing is dispatched, retried or
    // merged for it), and one whose service is back reopens for the responder, before dispatch so the response lands this cycle.
    apply_services(&cy.states, &mut cy.cases, &mut cy.summary, &cy.at);

    let vendors = detect_vendors(&inventory, config);
    cy.summary.vendors = vendors.len();
    let mut sources: Vec<SourceDef> = SOURCES.clone();
    if config.news {
        sources.extend(NEWS_SOURCES.iter().cloned());
    }
    sources.extend(vendor_sources(&vendors));
    let mut feeds: IndexMap<String, FeedState> = read_state(dir, "feeds.json").unwrap_or_default();
    let has_history = |feeds: &IndexMap<String, FeedState>, id: &str| feeds.get(id).is_some_and(|f| f.baselined == Some(true) || is_set(&f.cursor));
    let unread: IndexSet<String> = sources.iter().filter(|s| !has_history(&feeds, &s.id)).map(|s| s.id.clone()).collect();
    let mut options = PollOptions::new(deps.fetch, now);
    options.minutes = Some(config.poll_minutes);
    options.disabled = &config.disabled_sources;
    options.sources = Some(&sources);
    let poll = poll_sources(&mut feeds, &options);
    cy.summary.first_read = unread.iter().filter(|id| has_history(&feeds, id)).count();
    write_state(dir, "feeds.json", &feeds)?;
    cy.summary.polled = feeds.values().filter(|f| f.polled_at.as_deref() == Some(cy.at.as_str())).count();
    cy.summary.fresh = poll.items.len() + poll.cve_records.len();
    for (id, state) in &feeds {
        if let Some(error) = state.error.as_deref().filter(|e| !e.is_empty())
            && state.polled_at.as_deref() == Some(cy.at.as_str())
        {
            cy.summary.errors.push(format!("{id}: {error}"));
        }
    }
    let kev: HashSet<String> = feeds.get("cisa-kev").and_then(|f| f.seen.as_ref()).map(|seen| seen.keys().cloned().collect()).unwrap_or_default();

    cy.osv_phase(&poll, &kev, &records);
    cy.node_phase(&poll);
    let cve_candidates = cy.cvelist_phase(&poll, &kev);
    cy.prose_phase(&poll, cve_candidates);
    cy.vendor_phase(&poll, &vendors, &rotation);
    cy.fix_phase();
    cy.releases_phase();
    cy.merge_phase();
    cy.reconcile();
    cy.hold_services();
    cy.group_by_place();
    cy.dispatch()?;
    cy.secrets_phase();

    write_state(dir, "cases.json", &cy.cases)?;
    write_state(dir, "known.json", &cy.known)?;
    retry::write(dir, &cy.queue)?;
    write_state(dir, "osv-records.json", &*records.lock().unwrap_or_else(PoisonError::into_inner))?;
    cy.summary.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    write_state(dir, "last-cycle.json", &cy.summary)?;
    Ok(cy.summary)
}

/// Node's blog post and the security-wg index entries for one release are taken for the same release when the
/// case of one was first seen within this many days of the other.
const NODE_RELEASE_DAYS: i64 = 14;

/// The most advisories one response judges: a long wave on one place is split into runs of this size, so no run is
/// too long for `responder.timeoutMinutes`.
const MAX_GROUPED: usize = 20;

/// Indexes of `weights`, in order, in runs whose weights add up to at most `cap` (a single weight above it is a run of
/// its own).
fn chunks_by_weight(weights: &[usize], cap: usize) -> Vec<Vec<usize>> {
    let mut runs: Vec<Vec<usize>> = Vec::new();
    let mut total = 0;
    for (i, w) in weights.iter().enumerate() {
        match runs.last_mut() {
            Some(run) if total + w <= cap => {
                run.push(i);
                total += w;
            }
            _ => {
                runs.push(vec![i]);
                total = *w;
            }
        }
    }
    runs
}

/// What one half of a Node security release (the blog post, or the security-wg index entries) brings to the case of the other half.
struct NodeHalf {
    title: String,
    /// The prose items of the blog post, kept on the case so a feed that lists them again is recognised.
    items: Vec<ProseItem>,
    aliases: Vec<String>,
    urls: Vec<String>,
    sources: Vec<String>,
    targets: Vec<Target>,
    severity: Severity,
    fix_available: bool,
}

/// Target lines of two sources of one case, one per item: a line that names the fixed versions replaces the same
/// line without them (the index names them, the blog post does not).
fn merge_targets(a: &[String], b: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: IndexMap<String, String> = IndexMap::new();
    for line in a.iter().cloned().chain(b) {
        let item = line.rsplit_once(" fixed in ").map_or(line.as_str(), |(head, _)| head).to_string();
        if line.contains(" fixed in ") || !out.contains_key(&item) {
            out.insert(item, line);
        }
    }
    out.into_values().collect()
}

/// Prose advisories carry no score; their headline usually says it ("Critical Vulnerabilities in PHP").
fn headline_severity(items: &[ProseItem]) -> Severity {
    if items.iter().any(|i| CRITICAL_WORD.is_match(&i.title)) {
        Severity::Critical
    } else if items.iter().any(|i| HIGH_WORD.is_match(&i.title)) {
        Severity::High
    } else {
        Severity::Unknown
    }
}

impl Cycle<'_, '_> {
    fn open(&mut self, c: Case) {
        self.summary.new_cases.push(c.key.clone());
        self.cases.insert(c.key.clone(), c);
    }

    /// OSV: a changed ecosystem, or a newer inventory, re-queries what we run. The first query of a
    /// family is the baseline: what is already vulnerable today. Its critical and high are told like new ones.
    fn osv_phase(&mut self, poll: &PollResult, kev: &HashSet<String>, records: &Mutex<IndexMap<String, OsvRecord>>) {
        let inventory = self.inventory;
        let families: IndexSet<&str> = inventory.items.iter().filter_map(|i| i.ecosystem.as_deref().filter(|e| !e.is_empty()).map(osv_family)).collect();
        let due: Vec<String> = families
            .into_iter()
            .filter(|f| {
                poll.osv_changed.iter().any(|c| c == f)
                    || self.known.osv_queried_at.get(*f).is_none_or(|queried| queried.is_empty() || queried.as_str() < inventory.collected_at.as_str())
            })
            .map(str::to_string)
            .collect();
        if due.is_empty() {
            return;
        }
        let hits = match osv_query(inventory, &due, self.deps.fetch) {
            Ok(hits) => hits,
            Err(e) => {
                record_error(self.config, &mut self.summary, "osv", &e);
                return;
            }
        };
        self.summary.osv_queried = due.clone();
        for family in &due {
            self.queried.insert(family.clone());
        }
        for hit in hits.values() {
            self.matched.insert(hit.id.clone(), hit.items.clone());
        }
        let mut work: Vec<Work> = Vec::new();
        for family in &due {
            let baseline = !is_set(&self.known.osv_queried_at.get(family).cloned());
            let seen = self.known.osv.entry(family.clone()).or_default();
            for hit in hits.values() {
                if !hit.items.iter().any(|item| item.ecosystem.as_deref().is_some_and(|e| !e.is_empty() && osv_family(e) == family)) {
                    continue;
                }
                let prior = seen.insert(hit.id.clone(), hit.modified.clone());
                let existing = by_alias(&self.cases, std::slice::from_ref(&hit.id)).and_then(|k| self.cases.get(&k));
                // An advisory a handled case already covers now reaches a place it was never judged at: that place is judged.
                let reaches_new_place = existing.is_some_and(|c| {
                    c.kind == CaseKind::Vulnerability
                        && c.state == CaseState::Handled
                        && !c
                            .unjudged_places(&hit.items.iter().map(|i| Place { host: i.host.clone(), r#where: i.r#where.clone() }).collect::<Vec<_>>())
                            .is_empty()
                });
                if prior.as_deref() == Some(hit.modified.as_str()) && !reaches_new_place {
                    continue;
                }
                // A known match is re-read only when it changed and could now need action (a fix, exploitation), or reaches a new place.
                if prior.is_some()
                    && !reaches_new_place
                    && !existing.is_some_and(|c| c.state == CaseState::Watch || (c.state == CaseState::Handled && !c.fix_available))
                {
                    continue;
                }
                work.push(Work { hit: hit.clone(), family: family.clone(), baseline });
            }
            self.known.osv_queried_at.insert(family.clone(), self.at.clone());
        }
        let fetch = self.deps.fetch;
        let fetched = parallel_map(&work, 8, |w| record_for(records, &w.hit.id, &w.hit.modified, fetch));
        for (w, record) in work.iter().zip(fetched) {
            match record {
                Ok(record) => self.osv_hit(w, &record, kev),
                Err(e) => {
                    record_error(self.config, &mut self.summary, &format!("osv {}", w.hit.id), &e);
                    if let Some(seen) = self.known.osv.get_mut(&w.family) {
                        seen.shift_remove(&w.hit.id);
                    }
                }
            }
        }
    }

    /// One OSV hit: update the case that already covers it, or open one.
    fn osv_hit(&mut self, w: &Work, record: &OsvRecord, kev: &HashSet<String>) {
        let (hit, family) = (&w.hit, &w.family);
        let inventory = self.inventory;
        let at = self.at.clone();
        let aliases = unique(std::iter::once(hit.id.clone()).chain(record.aliases.iter().flatten().cloned()));
        let key = aliases.iter().find(|a| a.starts_with("CVE-")).cloned().unwrap_or_else(|| hit.id.clone());
        let fixes = osv_fixes(record, &hit.items);
        let mut targets: Vec<Target> = hit.items.iter().map(|item| target_for(item, &inventory.services, &self.config.priority)).collect();
        for t in &mut targets {
            t.fixed_in = Some(fixes.clone());
        }
        let severity = osv_severity(record);
        let exploited = aliases.iter().any(|a| kev.contains(a));
        let malicious = hit.id.starts_with("MAL-");
        let current = if self.cases.contains_key(&key) { Some(key.clone()) } else { by_alias(&self.cases, &aliases) };
        if let Some(current) = current {
            let Some(c) = self.cases.get_mut(&current) else { return };
            c.aliases = unique(c.aliases.iter().cloned().chain(aliases.iter().cloned()));
            c.osv_ids.get_or_insert_with(IndexMap::new).insert(hit.id.clone(), hit.modified.clone());
            c.targets = unique(c.targets.iter().cloned().chain(targets.iter().map(describe_target)));
            let mut affected = c.affected.take().unwrap_or_default();
            affected.extend(affected_of(&targets));
            affected.truncate(80);
            c.affected = Some(affected);
            let new_places = c.unjudged_places(&places_of(&targets));
            c.places = merge_places(&c.places, &places_of(&targets));
            c.updated_at = at.clone();
            // Another database's record of the same CVE may rate it higher (PYSEC critical, GHSA high).
            if at_least(severity, c.severity) && severity != c.severity {
                c.reason = c.reason.replacen(c.severity.as_str(), severity.as_str(), 1);
                c.severity = severity;
            }
            if c.state == CaseState::Handled && !c.fix_available && !fixes.is_empty() {
                reopen(c, &mut self.summary, &at, format!("fix released: {}; apply it and remove the temporary mitigation", fixes.join(", ")));
            } else if c.state == CaseState::Handled && !new_places.is_empty() && c.status() == CaseStatus::Waiting {
                // Judged once per place: the places judged before stand; only the new one is judged now.
                let names = new_places.iter().map(short_place).collect::<Vec<_>>().join(", ");
                raise(c, &mut self.summary, &at, format!("reaches a new place: {names}; the places judged before stand"));
            } else if c.state == CaseState::Watch && c.status() != CaseStatus::Closed {
                let decision = package_decision(severity, !fixes.is_empty(), exploited, &targets, malicious);
                if decision.state == CaseState::Pending {
                    c.state = decision.state;
                    c.reason = decision.reason;
                    c.severity = severity;
                    c.fix_available = !fixes.is_empty();
                    c.exploited = Some(exploited);
                    mark_open(c, &at);
                }
            }
            return;
        }
        let decision = package_decision(severity, !fixes.is_empty(), exploited, &targets, malicious);
        // The baseline's lower findings stay in known.json and the baseline report, not as cases.
        if w.baseline && decision.state != CaseState::Pending {
            return;
        }
        let names = unique(hit.items.iter().map(|i| i.name.clone()));
        let title = record.summary.as_deref().filter(|s| !s.is_empty()).map_or_else(|| format!("{} in {}", hit.id, names.join(", ")), str::to_string);
        let mut c = new_case(key, CaseKind::Vulnerability, title, decision.state, decision.reason, severity, &at);
        c.exploited = Some(exploited);
        c.fix_available = !fixes.is_empty();
        c.aliases = aliases;
        c.urls = vec![format!("https://osv.dev/vulnerability/{}", hit.id)];
        c.sources = vec![format!("osv:{family}")];
        c.targets = targets.iter().map(describe_target).collect();
        c.affected = Some(affected_of(&targets));
        c.places = places_of(&targets);
        c.priority = Some(targets.iter().any(|t| t.priority));
        c.terms = Some(names);
        c.osv_ids = Some(IndexMap::from([(hit.id.clone(), hit.modified.clone())]));
        if fixes.is_empty() {
            let mut packages: IndexMap<String, WaitPackage> = IndexMap::new();
            for i in &hit.items {
                let ecosystem = i.ecosystem.clone().unwrap_or_default();
                packages.insert(format!("{ecosystem}\0{}", i.name), WaitPackage { ecosystem, name: i.name.clone() });
            }
            c.waiting_for = Some(vec![FixWait::Osv { id: hit.id.clone(), packages: packages.into_values().collect() }]);
        }
        if w.baseline {
            c.baseline = Some(true);
        }
        self.open(c);
    }

    /// Advisories waiting for their first response on the same place (a new deployment, the install baseline, a wave of
    /// CVEs on one package): one case, and one response, per place. The response judges every advisory in it, so none
    /// is skipped, but the place is read once. The bound is the place: only advisories that reach exactly the same
    /// places are grouped (never chained through a shared one), so a run never covers more places than one of its
    /// advisories already does, and at most `MAX_GROUPED` advisories. Only what nobody has judged yet is grouped: a
    /// case already handled or reopened keeps its own history.
    fn group_by_place(&mut self) {
        let mut by_place: IndexMap<(bool, String), Vec<String>> = IndexMap::new();
        for c in self.cases.values() {
            let first_response = c.state == CaseState::Pending
                && c.status() != CaseStatus::Closed
                && c.kind == CaseKind::Vulnerability
                && c.sources.first().is_some_and(|s| s.starts_with("osv:"))
                && c.handled_at.is_none()
                && c.reopened_at.is_none()
                && c.triage.is_none()
                && c.judged.is_none();
            if !first_response || c.places.is_empty() {
                continue;
            }
            let mut keys: Vec<String> = c.places.iter().map(place_key).collect();
            keys.sort();
            by_place.entry((c.baseline == Some(true), keys.join(" + "))).or_default().push(c.key.clone());
        }
        let mut groups: Vec<(Vec<String>, String)> = Vec::new();
        for ((_, place), keys) in by_place {
            let weights: Vec<usize> = keys.iter().map(|k| self.cases[k.as_str()].advisories.as_ref().map_or(1, Vec::len)).collect();
            for run in chunks_by_weight(&weights, MAX_GROUPED) {
                groups.push((run.into_iter().map(|i| keys[i].clone()).collect(), place.clone()));
            }
        }
        for (mut group, place) in groups {
            if group.len() < 2 {
                continue;
            }
            // The lead names the case: an exploited advisory first (the "exploited" the group carries is its), then the most severe.
            group.sort_by(|a, b| {
                let (a, b) = (&self.cases[a.as_str()], &self.cases[b.as_str()]);
                (b.exploited == Some(true)).cmp(&(a.exploited == Some(true))).then(severity_order(a.severity).cmp(&severity_order(b.severity)))
            });
            // A member that is itself a group brings the advisories it already grouped.
            let titles: Vec<String> =
                group.iter().flat_map(|k| self.cases[k.as_str()].advisories.clone().unwrap_or_else(|| vec![self.cases[k.as_str()].title.clone()])).collect();
            let more = if titles.len() > 3 { "; …" } else { "" };
            let title = format!("{} vulnerabilities in {place}: {}{more}", titles.len(), titles.iter().take(3).cloned().collect::<Vec<_>>().join("; "));
            let lead_key = group[0].clone();
            let mut rest: Vec<Case> = Vec::new();
            for key in &group[1..] {
                if let Some(c) = self.cases.shift_remove(key) {
                    rest.push(c);
                }
            }
            let Some(lead) = self.cases.get_mut(&lead_key) else { continue };
            lead.title = title;
            lead.advisories = Some(titles);
            for c in rest {
                lead.aliases = unique(lead.aliases.iter().cloned().chain(std::iter::once(c.key.clone())).chain(c.aliases.iter().cloned()));
                lead.urls = unique(lead.urls.iter().cloned().chain(c.urls.iter().cloned()));
                lead.targets = unique(lead.targets.iter().cloned().chain(c.targets.iter().cloned()));
                lead.places = merge_places(&lead.places, &c.places);
                lead.terms = Some(unique(lead.terms.iter().flatten().cloned().chain(c.terms.iter().flatten().cloned())));
                lead.sources = unique(lead.sources.iter().cloned().chain(c.sources.iter().cloned()));
                lead.priority = match (lead.priority, c.priority) {
                    (None, None) => None,
                    (a, b) => Some(a == Some(true) || b == Some(true)),
                };
                let mut affected = lead.affected.take().unwrap_or_default();
                affected.extend(c.affected.iter().flatten().cloned());
                affected.truncate(80);
                lead.affected = Some(affected);
                let mut ids = lead.osv_ids.take().unwrap_or_default();
                ids.extend(c.osv_ids.iter().flatten().map(|(k, v)| (k.clone(), v.clone())));
                lead.osv_ids = Some(ids);
                lead.waiting_for = Some(merge_waits(lead.waiting_for.as_deref(), c.waiting_for.as_deref().unwrap_or_default()));
                if lead.exploited != Some(true) {
                    lead.exploited = c.exploited;
                }
                // A fix for any of them is something to apply now; the rest stay in waitingFor.
                lead.fix_available = lead.fix_available || c.fix_available;
                self.summary.new_cases.retain(|key| *key != c.key);
            }
        }
    }

    /// The case of the other half of a Node security release: a vulnerability case about Node.js that `source` opened,
    /// first seen within `NODE_RELEASE_DAYS` of now, not found at install and not set aside (not affected, unsure,
    /// still judging). The closest in time when there are several.
    fn node_release_case(&self, source: &str) -> Option<String> {
        let window = NODE_RELEASE_DAYS * 86_400_000;
        self.cases
            .values()
            .filter(|c| {
                c.kind == CaseKind::Vulnerability
                    && c.baseline != Some(true)
                    && matches!(c.state, CaseState::Pending | CaseState::Handled | CaseState::Watch)
                    && c.sources.iter().any(|s| s == source)
                    && c.terms.iter().flatten().any(|t| t == "node.js")
            })
            .filter_map(|c| {
                let age = (self.now.as_millisecond() - parse_time(&c.first_seen)?.as_millisecond()).abs();
                (age <= window).then(|| (age, c.key.clone()))
            })
            .min_by_key(|(age, _)| *age)
            .map(|(_, key)| key)
    }

    /// The other half of a release joins the case of the first: it gains urls, sources, aliases, targets and places (without
    /// duplicates) and keeps its key. A handled case that had no fix is reopened as a fix announced, as for a prose item.
    fn join_node_release(&mut self, key: &str, half: NodeHalf) {
        let at = self.at.clone();
        let Some(c) = self.cases.get_mut(key) else { return };
        c.aliases = unique(c.aliases.iter().cloned().chain(half.aliases));
        c.urls = unique(c.urls.iter().cloned().chain(half.urls));
        c.sources = unique(c.sources.iter().cloned().chain(half.sources));
        c.targets = merge_targets(&c.targets, half.targets.iter().map(describe_target));
        c.places = merge_places(&c.places, &places_of(&half.targets));
        let mut affected = c.affected.take().unwrap_or_default();
        for a in affected_of(&half.targets) {
            if !affected.contains(&a) {
                affected.push(a);
            }
        }
        affected.truncate(80);
        c.affected = Some(affected);
        if half.targets.iter().any(|t| t.priority) {
            c.priority = Some(true);
        }
        if severity_order(half.severity) < severity_order(c.severity) {
            c.severity = half.severity;
        }
        if !half.items.is_empty() {
            let items = c.items.get_or_insert_with(Vec::new);
            for item in half.items {
                if !items.iter().any(|i| i.source == item.source && i.id == item.id) {
                    items.push(item);
                }
            }
        }
        c.updated_at = at.clone();
        if half.fix_available {
            if c.state == CaseState::Handled && !c.fix_available {
                reopen(c, &mut self.summary, &at, format!("fix announced: {}; apply it and remove the temporary mitigation", half.title));
            } else if !c.fix_available {
                c.fix_available = true;
                c.reason = c.reason.replace("; no fixed release named yet: mitigate until it ships", "");
            }
        }
    }

    /// Node's blog post for a release the security-wg index already opened a case for joins that case instead of
    /// opening its own (the index is read first in a cycle; the other order is `node_phase`'s). The items left over.
    fn join_node_blog(&mut self, unlinked: Vec<ProseItem>) -> Vec<ProseItem> {
        let is_blog = |i: &ProseItem| i.source == "node-security-blog";
        if !unlinked.iter().any(is_blog) {
            return unlinked;
        }
        let Some(key) = self.node_release_case("node-security-index") else { return unlinked };
        let blog: Vec<ProseItem> = unlinked.iter().filter(|i| is_blog(i)).cloned().collect();
        let Some(candidate) = prose_candidates(&blog, self.inventory, &self.config.priority).into_iter().next() else { return unlinked };
        let half = NodeHalf {
            title: blog[0].title.clone(),
            aliases: unique(blog.iter().flat_map(|i| i.cves.iter().cloned())),
            urls: unique(blog.iter().map(|i| i.url.clone())),
            sources: vec!["node-security-blog".to_string()],
            severity: headline_severity(&blog),
            fix_available: blog.iter().any(fix_named),
            targets: candidate.targets,
            items: blog,
        };
        self.join_node_release(&key, half);
        unlinked.into_iter().filter(|i| !is_blog(i)).collect()
    }

    /// Node security-wg index: entries matched by semver, grouped by release post. The first read is the baseline.
    fn node_phase(&mut self, poll: &PollResult) {
        struct Group {
            entries: Vec<NodeIndexEntry>,
            targets: IndexMap<String, Target>,
            severity: Severity,
        }
        let Some(index) = &poll.node_index else { return };
        let inventory = self.inventory;
        let at = self.at.clone();
        let keys: Vec<String> = index.keys().cloned().collect();
        let baseline = self.known.node_index.is_none();
        let fresh: Vec<String> = match &self.known.node_index {
            Some(known) => keys.iter().filter(|k| !known.contains(k)).cloned().collect(),
            None => keys.clone(),
        };
        self.known.node_index = Some(keys);
        let mut by_release: IndexMap<String, Group> = IndexMap::new();
        for hit in node_index_matches(index, inventory, Some(&fresh)) {
            let reference = hit.entry.reference.clone().or_else(|| hit.entry.cve.first().cloned()).unwrap_or_else(|| hit.key.clone());
            let group = by_release.entry(reference).or_insert_with(|| Group { entries: Vec::new(), targets: IndexMap::new(), severity: Severity::Unknown });
            group.entries.push(hit.entry.clone());
            for item in &hit.items {
                let mut t = target_for(item, &inventory.services, &self.config.priority);
                t.fixed_in = Some(vec![hit.entry.patched.clone()]);
                group.targets.insert(describe_target(&t), t);
            }
            if let Some(s) = Severity::parse(&hit.entry.severity.clone().unwrap_or_default().to_lowercase())
                && at_least(s, group.severity)
            {
                group.severity = s;
            }
        }
        for (reference, group) in by_release {
            let aliases: Vec<String> = group.entries.iter().flat_map(|e| e.cve.iter().cloned()).collect();
            let existing = self.cases.values().find(|c| c.urls.contains(&reference)).map(|c| c.key.clone()).or_else(|| by_alias(&self.cases, &aliases));
            let targets: Vec<Target> = group.targets.values().cloned().collect();
            if let Some(existing) = existing {
                if let Some(c) = self.cases.get_mut(&existing) {
                    c.aliases = unique(c.aliases.iter().cloned().chain(aliases.iter().cloned()));
                    c.targets = unique(c.targets.iter().cloned().chain(group.targets.keys().cloned()));
                    c.places = merge_places(&c.places, &places_of(&targets));
                    c.updated_at = at.clone();
                }
                continue;
            }
            let described: Vec<String> = group.entries.iter().map(|e| e.description.clone().unwrap_or_else(|| e.cve.join(" "))).take(3).collect();
            // The blog post of this release came first: its case takes the index entries.
            if !baseline && let Some(blog) = self.node_release_case("node-security-blog") {
                let half = NodeHalf {
                    title: format!("Node.js security release: {}", described.join("; ")),
                    items: Vec::new(),
                    aliases,
                    urls: vec![reference],
                    sources: vec!["node-security-index".to_string()],
                    targets,
                    severity: group.severity,
                    fix_available: true,
                };
                self.join_node_release(&blog, half);
                continue;
            }
            let notify = at_least(group.severity, Severity::High) || group.severity == Severity::Unknown;
            if baseline && !notify {
                continue;
            }
            let sev = group.severity.as_str();
            let (state, reason) = if notify {
                (CaseState::Pending, format!("Node {sev} vulnerabilities in installed versions"))
            } else {
                (CaseState::Watch, format!("{sev}: recorded, not notified"))
            };
            let key = aliases.first().cloned().unwrap_or_else(|| reference.clone());
            let mut c =
                new_case(key, CaseKind::Vulnerability, format!("Node.js security release: {}", described.join("; ")), state, reason, group.severity, &at);
            c.fix_available = true;
            c.aliases = aliases;
            c.urls = vec![reference];
            c.sources = vec!["node-security-index".to_string()];
            c.targets = group.targets.keys().cloned().collect();
            c.affected = Some(affected_of(&targets));
            c.places = places_of(&targets);
            c.priority = Some(targets.iter().any(|t| t.priority));
            c.terms = Some(vec!["node.js".to_string()]);
            if baseline {
                c.baseline = Some(true);
            }
            self.open(c);
        }
    }

    /// CVE List records new or changed since the last poll. A CVE a case already covers (by id or alias: OSV, KEV,
    /// another source) joins that case. Otherwise a readable range that puts something we run in the affected versions
    /// opens a case, and a product we run that the record names without a readable range goes on to the prose path
    /// (name match, classifier) as a candidate: never straight to a case.
    fn cvelist_phase(&mut self, poll: &PollResult, kev: &HashSet<String>) -> Vec<ProseCandidate> {
        let inventory = self.inventory;
        let at = self.at.clone();
        let mut candidates: Vec<ProseCandidate> = Vec::new();
        for record in poll.cve_records.iter().filter(|r| r.published) {
            let matched = cvelist::match_record(record, inventory);
            let exploited = record.exploited || kev.contains(&record.id);
            let targets: Vec<Target> = matched
                .affected
                .iter()
                .map(|(item, fixes)| {
                    let mut t = target_for(item, &inventory.services, &self.config.priority);
                    t.fixed_in = Some(fixes.clone());
                    t
                })
                .collect();
            let fixes = unique(matched.affected.iter().flat_map(|(_, f)| f.iter().cloned()));
            // What the record names without a range that settles it, and what carries the library it names built in.
            let riders: Vec<Target> = matched
                .candidates
                .iter()
                .map(|i| {
                    let mut t = target_for(i, &inventory.services, &self.config.priority);
                    t.carries = carried(i, &matched.terms);
                    t
                })
                .collect();
            if let Some(key) = by_alias(&self.cases, std::slice::from_ref(&record.id)) {
                let Some(c) = self.cases.get_mut(&key) else { continue };
                c.urls = unique(c.urls.iter().cloned().chain(std::iter::once(cvelist::cve_org_url(&record.id))));
                c.sources = unique(c.sources.iter().cloned().chain(std::iter::once(cvelist::SOURCE.to_string())));
                c.updated_at = at.clone();
                if !targets.is_empty() {
                    c.targets = unique(c.targets.iter().cloned().chain(targets.iter().map(describe_target)));
                    let mut affected = c.affected.take().unwrap_or_default();
                    for a in affected_of(&targets) {
                        if !affected.contains(&a) {
                            affected.push(a);
                        }
                    }
                    affected.truncate(80);
                    c.affected = Some(affected);
                    c.places = merge_places(&c.places, &places_of(&targets));
                }
                if at_least(record.severity, c.severity) && record.severity != c.severity {
                    c.reason = c.reason.replacen(c.severity.as_str(), record.severity.as_str(), 1);
                    c.severity = record.severity;
                }
                if exploited && c.exploited != Some(true) {
                    c.exploited = Some(true);
                    if c.state == CaseState::Watch && c.status() != CaseStatus::Closed {
                        c.state = CaseState::Pending;
                        c.reason = "now listed as exploited in the wild (CISA)".to_string();
                        mark_open(c, &at);
                    }
                }
                if c.state == CaseState::Handled && !c.fix_available && !fixes.is_empty() {
                    reopen(c, &mut self.summary, &at, format!("fix released: {}; apply it and remove the temporary mitigation", fixes.join(", ")));
                } else {
                    c.fix_available |= !fixes.is_empty();
                    if c.state == CaseState::Watch && !targets.is_empty() && c.status() != CaseStatus::Closed {
                        let decision = package_decision(c.severity, c.fix_available, c.exploited == Some(true), &targets, false);
                        if decision.state == CaseState::Pending {
                            c.state = decision.state;
                            c.reason = decision.reason;
                            mark_open(c, &at);
                        }
                    }
                }
                continue;
            }
            if !targets.is_empty() {
                let decision = package_decision(record.severity, !fixes.is_empty(), exploited, &targets, false);
                let names = unique(targets.iter().map(|t| t.item.name.clone()));
                let title = cvelist::headline(record).map_or_else(|| format!("{} in {}", record.id, names.join(", ")), |t| format!("{}: {t}", record.id));
                let mut c = new_case(record.id.clone(), CaseKind::Vulnerability, title, decision.state, decision.reason, record.severity, &at);
                c.exploited = Some(exploited);
                c.fix_available = !fixes.is_empty();
                c.aliases = vec![record.id.clone()];
                c.urls = unique(std::iter::once(cvelist::cve_org_url(&record.id)).chain(record.references.iter().take(1).cloned()));
                c.sources = vec![cvelist::SOURCE.to_string()];
                // The rest the record reaches rides along for the responder to settle (`upstream.rs`).
                let all: Vec<Target> = targets.iter().cloned().chain(riders).collect();
                c.targets = all.iter().map(describe_target).collect();
                c.affected = Some(affected_of(&all));
                c.places = places_of(&all);
                c.priority = Some(all.iter().any(|t| t.priority));
                c.terms = Some(names);
                self.open(c);
            } else if !matched.candidates.is_empty() {
                let terms = if matched.terms.is_empty() { unique(matched.candidates.iter().map(|i| i.name.clone())) } else { matched.terms.clone() };
                candidates.push(ProseCandidate { items: vec![cvelist::prose_item(record)], terms, targets: riders });
            }
        }
        candidates
    }

    fn has_judge(&self) -> bool {
        self.deps.judge.is_some() || self.config.classifier.is_some()
    }

    /// The classifier, or the stand-in a test or replay gave.
    fn run_judge(&self, candidate: &ProseCandidate) -> Result<Verdict> {
        match (self.deps.judge, &self.config.classifier) {
            (Some(judge), _) => judge(candidate),
            (None, Some(classifier)) => judge(candidate, classifier, self.deps.fetch),
            (None, None) => bail!("no classifier configured"),
        }
    }

    /// Prose advisories: link to known cases by CVE; otherwise products we run → classifier (or name match without a key).
    fn prose_phase(&mut self, poll: &PollResult, cve_candidates: Vec<ProseCandidate>) {
        let inventory = self.inventory;
        let at = self.at.clone();
        let mut unlinked: Vec<ProseItem> = Vec::new();
        for item in poll.items.iter().filter(|i| !is_set(&i.vendor) && i.news != Some(true)) {
            let linked = if item.cves.is_empty() {
                self.cases.values().find(|c| c.items.iter().flatten().any(|i| i.source == item.source && i.id == item.id)).map(|c| c.key.clone())
            } else {
                by_alias(&self.cases, &item.cves)
            };
            let Some(linked) = linked else {
                if item.changed != Some(true) {
                    unlinked.push(item.clone());
                }
                continue;
            };
            let Some(c) = self.cases.get_mut(&linked) else { continue };
            c.urls = unique(c.urls.iter().cloned().chain(std::iter::once(item.url.clone())));
            c.sources = unique(c.sources.iter().cloned().chain(std::iter::once(item.source.clone())));
            c.updated_at = at.clone();
            if item.exploited == Some(true) && c.exploited != Some(true) {
                c.exploited = Some(true);
                if c.state == CaseState::Watch && c.status() != CaseStatus::Closed {
                    c.state = CaseState::Pending;
                    c.reason = "now listed as exploited in the wild (CISA KEV)".to_string();
                    mark_open(c, &at);
                } else if c.state == CaseState::Handled {
                    // A settled issue is raised again only for what changes what to do: exploitation in the wild is that.
                    c.items.get_or_insert_with(Vec::new).push(item.clone());
                    raise(c, &mut self.summary, &at, format!("now exploited in the wild: {}", item.title));
                }
            }
            if c.state == CaseState::Handled && !c.fix_available && FIX_WORDS.is_match(&format!("{} {}", item.title, item.text)) {
                c.items.get_or_insert_with(Vec::new).push(item.clone());
                reopen(c, &mut self.summary, &at, format!("fix announced: {}; apply it and remove the temporary mitigation", item.title));
            }
        }
        let unlinked = self.join_node_blog(unlinked);
        let judging: Vec<String> =
            self.cases.values().filter(|c| c.state == CaseState::Judging && c.kind == CaseKind::Vulnerability).map(|c| c.key.clone()).collect();
        let mut candidates: Vec<(ProseCandidate, Option<String>)> =
            prose_candidates(&unlinked, inventory, &self.config.priority).into_iter().map(|c| (c, None)).collect();
        candidates.extend(cve_candidates.into_iter().map(|c| (c, None)));
        for key in judging {
            let c = &self.cases[key.as_str()];
            let items = c.items.clone().unwrap_or_default();
            let candidate = prose_candidates(&items, inventory, &self.config.priority).into_iter().next().unwrap_or_else(|| ProseCandidate {
                items: items.clone(),
                terms: c.terms.clone().unwrap_or_default(),
                targets: Vec::new(),
            });
            candidates.push((candidate, Some(key)));
        }
        for (candidate, existing) in candidates {
            // Only a new case reads its first item: an existing `judging` case with no items is still judged (the TS does).
            let first = candidate.items.first();
            let aliases = unique(candidate.items.iter().flat_map(|i| i.cves.iter().cloned()));
            let high_signal = candidate.items.iter().any(|i| i.high_signal);
            let mut c = match &existing {
                Some(key) => self.cases[key.as_str()].clone(),
                None => {
                    let Some(first) = first else { continue };
                    // Prose advisories carry no score; their headline usually says it ("Critical Vulnerabilities in PHP").
                    let severity = headline_severity(&candidate.items);
                    let key = aliases.first().cloned().unwrap_or_else(|| take_utf16(&format!("{}:{}", first.source, first.id), 120).to_string());
                    let mut c =
                        new_case(key, CaseKind::Vulnerability, first.title.clone(), CaseState::Judging, "awaiting the classifier".to_string(), severity, &at);
                    c.exploited = Some(candidate.items.iter().any(|i| i.exploited == Some(true)));
                    c.fix_available = candidate.items.iter().any(fix_named);
                    c.aliases = aliases;
                    c.urls = unique(candidate.items.iter().map(|i| i.url.clone()));
                    c.sources = unique(candidate.items.iter().map(|i| i.source.clone()));
                    c.targets = candidate.targets.iter().map(describe_target).collect();
                    c.affected = Some(affected_of(&candidate.targets));
                    c.places = places_of(&candidate.targets);
                    c.priority = Some(candidate.targets.iter().any(|t| t.priority));
                    c.items = Some(candidate.items.clone());
                    c.terms = Some(candidate.terms.clone());
                    c.high_signal = Some(high_signal);
                    c
                }
            };
            if existing.is_some() && candidate.items.iter().any(fix_named) {
                c.fix_available = true;
            }
            if existing.is_none() && self.cases.contains_key(&c.key) {
                continue;
            }
            let fail_open = if high_signal { Verdict::Affected } else { Verdict::Unsure };
            let mut verdict: Option<Verdict> = None;
            if !self.has_judge() {
                verdict = Some(fail_open);
            } else {
                match self.run_judge(&candidate) {
                    Ok(v) => verdict = Some(v),
                    Err(e) => {
                        c.judge_failures = Some(c.judge_failures.unwrap_or(0) + 1);
                        record_error(self.config, &mut self.summary, "classifier", &e);
                        // Fail open for high-signal sources: missing a real one costs more than a responder's look.
                        if c.judge_failures.unwrap_or(0) >= 3 {
                            verdict = Some(fail_open);
                        }
                    }
                }
            }
            c.updated_at = at.clone();
            let how = if self.has_judge() { "classifier" } else { "name match (no classifier key)" };
            let terms = candidate.terms.join(", ");
            match verdict {
                Some(Verdict::Affected) => {
                    c.state = CaseState::Pending;
                    c.reason = format!("{how}: affected ({terms})");
                    mark_open(&mut c, &at);
                }
                Some(Verdict::Unsure) if high_signal => {
                    c.state = CaseState::Pending;
                    c.reason = format!("{how}: unsure; high-signal source");
                    mark_open(&mut c, &at);
                }
                Some(Verdict::Unsure) => {
                    c.state = CaseState::Unsure;
                    c.reason = format!("{how}: unsure");
                    let detail = c.reason.clone();
                    settle(&mut c, CaseStatus::Closed, Some(StatusReason::NotApplicable), detail, &at);
                }
                Some(Verdict::NotAffected) => {
                    c.state = CaseState::NotAffected;
                    c.reason = format!("{how}: not affected ({terms})");
                    let detail = c.reason.clone();
                    settle(&mut c, CaseStatus::Closed, Some(StatusReason::NotApplicable), detail, &at);
                }
                None => {}
            }
            if !c.fix_available && c.state == CaseState::Pending {
                c.reason.push_str("; no fixed release named yet: mitigate until it ships");
            }
            if existing.is_some() {
                self.cases.insert(c.key.clone(), c);
            } else {
                self.open(c);
            }
        }
    }

    /// Vendor incidents: the vendor's own feeds and the news, about vendors the user uses. Security only.
    fn vendor_phase(&mut self, poll: &PollResult, vendors: &[UserVendor], rotation: &RotationMap) {
        let inventory = self.inventory;
        let at = self.at.clone();
        let fetch = self.deps.fetch;
        let judge_vendor = |vendor: &UserVendor, items: &[ProseItem]| -> Option<Result<String>> {
            match (self.deps.judge_vendor, &self.config.classifier) {
                (Some(judge), _) => Some(judge(vendor, items)),
                (None, Some(classifier)) => {
                    let candidate = crate::vendors::VendorCandidate { vendor: vendor.clone(), items: items.to_vec() };
                    Some(classify(classifier, VENDOR_LABELS, &vendor_instructions(&vendor.name), &vendor_input(&candidate), fetch))
                }
                (None, None) => None,
            }
        };
        let has_judge = self.deps.judge_vendor.is_some() || self.config.classifier.is_some();
        let items: Vec<ProseItem> = poll.items.iter().filter(|i| is_set(&i.vendor) || i.news == Some(true)).cloned().collect();
        for candidate in vendor_candidates(&items, vendors) {
            let (vendor, items) = (&candidate.vendor, &candidate.items);
            let Some(item) = items.first() else { continue };
            let id_slug = slug(&item.id);
            let tail = if id_slug.len() > 24 { &id_slug[id_slug.len() - 24..] } else { id_slug.as_str() };
            let key = format!("vendor:{}:{}", vendor.id, if tail.is_empty() { slug(&item.title) } else { tail.to_string() });
            // An item about what a case already covers joins that case: the case it keys to, the case the item is
            // already part of, or the case that carries its link or one of its CVE ids.
            let linked = if self.cases.contains_key(&key) {
                Some(key.clone())
            } else {
                self.cases
                    .values()
                    .find(|c| {
                        c.items.iter().flatten().any(|i| i.source == item.source && i.id == item.id)
                            || (!item.url.is_empty() && c.urls.iter().any(|u| u == &item.url))
                            || item.cves.iter().any(|id| c.aliases.contains(id))
                    })
                    .map(|c| c.key.clone())
            };
            if let Some(linked) = linked {
                let Some(c) = self.cases.get_mut(&linked) else { continue };
                let new = !c.items.iter().flatten().any(|i| i.source == item.source && i.id == item.id);
                if new {
                    c.items.get_or_insert_with(Vec::new).push(item.clone());
                }
                c.urls = unique(c.urls.iter().cloned().chain(std::iter::once(item.url.clone()).filter(|u| !u.is_empty())));
                c.sources = unique(c.sources.iter().cloned().chain(std::iter::once(item.source.clone())));
                c.aliases = unique(c.aliases.iter().cloned().chain(item.cves.iter().cloned()));
                if c.vendor.as_deref() == Some(vendor.id.as_str()) {
                    c.targets = unique(c.targets.iter().cloned().chain(vendor.evidence.iter().cloned()));
                    c.places = merge_places(&c.places, &vendor.places);
                }
                c.updated_at = at.clone();
                // A handled or closed case pushes nothing for a re-report; it reopens only when the item adds
                // something that changes what to do: exploitation in the wild, or a fix it still lacks.
                if item.exploited == Some(true) && c.exploited != Some(true) {
                    c.exploited = Some(true);
                    if c.state == CaseState::Watch && c.status() != CaseStatus::Closed {
                        c.state = CaseState::Pending;
                        c.reason = "now listed as exploited in the wild (CISA KEV)".to_string();
                        mark_open(c, &at);
                    } else if c.state == CaseState::Handled {
                        raise(c, &mut self.summary, &at, format!("now exploited in the wild: {}", item.title));
                    }
                }
                if c.state == CaseState::Handled && !c.fix_available && FIX_WORDS.is_match(&format!("{} {}", item.title, item.text)) {
                    reopen(c, &mut self.summary, &at, format!("fix announced: {}; apply it and remove the temporary mitigation", item.title));
                }
                continue;
            }
            // Without a classifier key the name match plus the incident-word filter decides.
            let mut label = "security-incident".to_string();
            if let Some(result) = judge_vendor(vendor, items) {
                match result {
                    Ok(l) => label = l,
                    Err(e) => {
                        label = if is_set(&item.vendor) { "unsure" } else { "not-security" }.to_string();
                        record_error(self.config, &mut self.summary, "classifier", &e);
                    }
                }
            }
            // Only a confirmed incident opens a case. "Unsure" (or a classifier failure) is set aside, recorded but silent: a vendor's
            // own blog or security feed carries advice, programs and research next to the real incidents.
            let state = match label.as_str() {
                "security-incident" => CaseState::Pending,
                "unsure" => CaseState::Unsure,
                _ => CaseState::NotAffected,
            };
            let reason = format!("{}: {label}", if has_judge { "classifier" } else { "keyword match (no classifier key)" });
            let mut c = new_case(key, CaseKind::Vendor, format!("{}: {}", vendor.name, item.title), state, reason, Severity::Unknown, &at);
            c.vendor = Some(vendor.id.clone());
            c.aliases = item.cves.clone();
            c.urls = vec![item.url.clone()];
            c.sources = vec![item.source.clone()];
            c.targets = vendor.evidence.clone();
            c.places = vendor.places.clone();
            c.items = Some(items.clone());
            c.high_signal = Some(is_set(&item.vendor));
            c.at_risk = Some(rotation_for(vendor, inventory, rotation));
            self.open(c);
        }
    }

    /// Fix pull requests still open: each is looked at (at most every `PR_CHECK_MINUTES`) and merged, waited on or
    /// failed (`automerge::evaluate`). A failing head is told once, as an urgent line; a successful merge is not
    /// told, the case report says it.
    fn merge_phase(&mut self) {
        let config = self.config;
        let open = |c: &Case| c.status() != CaseStatus::Closed && c.pull_requests.as_deref().is_some_and(|prs| prs.iter().any(|p| p.state == PrState::Open));
        let keys: Vec<String> = self.cases.values().filter(|c| open(c)).map(|c| c.key.clone()).collect();
        // One reader for the cycle: a package several pull requests move to is asked about once.
        let registries = Registries::new(self.deps.fetch);
        let down_repos: HashSet<String> =
            self.states.iter().filter(|(_, r)| r.state.is_some_and(ServiceState::is_down)).map(|(repo, _)| repo.to_lowercase()).collect();
        for key in keys {
            let Some(c) = self.cases.get_mut(&key) else { continue };
            let report = c.report.clone();
            let Some(prs) = c.pull_requests.as_mut() else { continue };
            let mut looked = false;
            let mut stopped: Vec<String> = Vec::new();
            for pr in prs.iter_mut().filter(|p| p.state == PrState::Open) {
                let recent =
                    pr.checked_at.as_deref().and_then(parse_time).is_some_and(|t| self.now.as_millisecond() - t.as_millisecond() < PR_CHECK_MINUTES * 60_000);
                if recent {
                    continue;
                }
                looked = true;
                // A service that is down gets no merge pass: its pull request is closed, with no comment, not merged.
                if pr.repo_path().is_some_and(|repo| down_repos.contains(&repo)) {
                    match automerge::close(self.deps.fetch, &config.auto_merge, &config.collectors, pr, self.now) {
                        Ok(()) if pr.state == PrState::Closed => stopped.extend(pr.repo_path()),
                        Ok(()) => {}
                        Err(e) => record_error(config, &mut self.summary, &format!("pull request {}", pr.url), &e),
                    }
                    continue;
                }

                match automerge::evaluate(self.deps.fetch, &registries, &config.auto_merge, &config.collectors, pr, self.now, false).map(|seen| seen.alert) {
                    Ok(None) => {}
                    Ok(Some(alert)) => {
                        let notice = Notice {
                            event: NotifyEvent::Urgent,
                            title: redact(config, &format!("fix pull request {} will not merge itself: {}", pr.short(), alert.reason)),
                            text: String::new(),
                            key: Some(key.clone()),
                            severity: None,
                            urls: Some(vec![pr.url.clone()]),
                            report_path: report.clone(),
                        };
                        match send(&self.deps.notify, &notice) {
                            Ok(()) => pr.alerted_head = Some(alert.head),
                            Err(e) => record_error(config, &mut self.summary, &format!("pull request notice {}", pr.url), &e),
                        }
                    }
                    Err(e) => record_error(config, &mut self.summary, &format!("pull request {}", pr.url), &e),
                }
            }
            // What was closed is owed a fresh run when its service is back.
            for repo in stopped {
                for p in c.places.iter().filter(|p| p.r#where.starts_with("repo:") && place_name(&p.host, &p.r#where).to_lowercase() == repo) {
                    let owed = c.left_out.get_or_insert_with(Vec::new);
                    if !owed.contains(p) {
                        owed.push(p.clone());
                    }
                }
            }
            if !looked || c.status() != CaseStatus::Waiting {
                continue;
            }
            let (status, reason, detail) = outcome(c);
            if c.status_reason() == Some(StatusReason::Service) {
                // The service hold stays what the user sees; the wait it covers for follows the pull requests, so the
                // case returns to the right one when the service is back.
                if c.service_prior.is_some() {
                    c.service_prior = Some(ServicePrior { status, reason, detail: Some(detail).filter(|d| !d.is_empty()) });
                }
            } else if c.status() != status || c.status_reason() != Some(reason) || c.status_detail() != detail {
                settle(c, status, Some(reason), detail, &self.at);
            }
        }
    }

    /// Fix tracking: handled cases still waiting for a fix are checked every cycle (each wait at most every 30 min).
    fn fix_phase(&mut self) {
        let fetch = self.deps.fetch;
        let osv_fixed = |wait: &FixWait| -> Result<Vec<String>> {
            let FixWait::Osv { id, packages } = wait else { return Ok(Vec::new()) };
            let items: Vec<InventoryItem> = packages
                .iter()
                .map(|p| InventoryItem {
                    host: String::new(),
                    r#where: String::new(),
                    kind: crate::types::ItemKind::Package,
                    ecosystem: Some(p.ecosystem.clone()),
                    name: p.name.clone(),
                    version: String::new(),
                    path: None,
                    running: None,
                    dev: None,
                    collector: None,
                })
                .collect();
            Ok(osv_fixes(&osv_record(id, fetch)?, &items))
        };
        let keys: Vec<String> = self
            .cases
            .values()
            .filter(|c| c.state == CaseState::Handled && c.status() != CaseStatus::Closed && c.waiting_for.as_ref().is_some_and(|w| !w.is_empty()))
            .map(|c| c.key.clone())
            .collect();
        let json = |w: &FixWait| serde_json::to_string(w).unwrap_or_default();
        let age = MinAge { now: self.now, ms: self.config.auto_merge.min_age_ms() };
        for key in keys {
            let Some(c) = self.cases.get_mut(&key) else { continue };
            if let Some(checked_at) = c.wait_checked_at.as_deref().and_then(parse_time)
                && self.now.as_millisecond() - checked_at.as_millisecond() < 30 * 60_000
            {
                continue;
            }
            c.wait_checked_at = Some(self.at.clone());
            let mut checked: IndexSet<String> = c.waits_checked.clone().unwrap_or_default().into_iter().collect();
            let mut young: Vec<String> = Vec::new();
            for wait in c.waiting_for.clone().unwrap_or_default() {
                let id = json(&wait);
                match check_wait(&wait, fetch, Some(&osv_fixed), Some(age)) {
                    Ok(Checked::Open) => {
                        checked.insert(id);
                    }
                    Ok(Checked::Young { release, until }) => {
                        checked.insert(id);
                        young.push(format!(
                            "{release} is out but not {} old yet (not before {})",
                            hours_text(self.config.auto_merge.min_release_age_hours),
                            iso(until)
                        ));
                    }
                    Ok(Checked::Shipped(shipped)) => {
                        let first = checked.insert(id);
                        if shipped.is_empty() {
                            continue;
                        }
                        if let Some(waits) = c.waiting_for.as_mut()
                            && let Some(at) = waits.iter().position(|w| *w == wait)
                        {
                            waits.remove(at);
                        }
                        // Met at its first check: the release was already out when the wait was recorded (the response knew of it), so nothing reopens.
                        if first {
                            continue;
                        }
                        // The shipped wait is done; any others are still checked after this round's response.
                        reopen(
                            c,
                            &mut self.summary,
                            &self.at,
                            format!("fix shipped: {} ({shipped}); apply it and remove the temporary mitigation", describe_wait(&wait)),
                        );
                        break;
                    }
                    Err(e) => record_error(self.config, &mut self.summary, &format!("fix check {key}"), &e),
                }
            }
            if !young.is_empty() && c.status() == CaseStatus::Waiting && c.status_reason() == Some(StatusReason::Upstream) {
                let detail = format!("a fixed release old enough to use: {}", young.join("; "));
                if c.status_detail() != detail {
                    settle(c, CaseStatus::Waiting, Some(StatusReason::Upstream), detail, &self.at);
                }
            }
            let remaining: Vec<String> = c.waiting_for.iter().flatten().map(json).collect();
            c.waits_checked = Some(checked.into_iter().filter(|id| remaining.contains(id)).collect());
        }
    }

    /// Fixed releases named upstream (`upstream.rs`), from a case's response: every item they reach that is not on a
    /// fixed release yet gets a case of its own place, showing the release it moves to, whether or not any database
    /// has mapped the advisory for its ecosystem. An item whose line gets no fix gets a case of its own (move to a
    /// supported line); an item with no fixed release yet goes through triage like any unfixed case. Run every cycle,
    /// so what is deployed later is found too. A case already open for the place stays as it is, except one that had
    /// no fix, which a newly named fix reopens.
    fn releases_phase(&mut self) {
        let inventory = self.inventory;
        let at = self.at.clone();
        let sources: Vec<Case> =
            self.cases.values().filter(|c| c.split_from.is_none() && c.fixed_releases.as_ref().is_some_and(|f| !f.is_empty())).cloned().collect();
        for from in sources {
            let releases = from.fixed_releases.as_deref().unwrap_or_default();
            if releases.iter().any(|r| !r.fixed.is_empty())
                && let Some(c) = self.cases.get_mut(&from.key)
            {
                // Its fix is named: a database that maps it later joins it rather than reopening it.
                c.fix_available = true;
            }
            // (place, moves to another line) → its targets.
            let mut groups: IndexMap<(String, bool), Vec<Target>> = IndexMap::new();
            for item in &inventory.items {
                let Some(reading) = releases.iter().filter(|r| r.covers(item)).find_map(|r| r.read(item)) else { continue };
                let (moves, to) = match reading {
                    Reading::Fixed => continue,
                    Reading::Update(to) => (false, Some(to)),
                    Reading::MoveLine(to) => (true, Some(to)),
                    Reading::NoFix => (false, None),
                };
                let mut t = target_for(item, &inventory.services, &self.config.priority);
                t.fixed_in = to.map(|to| vec![to]);
                groups.entry((format!("{} {}", item.host, item.r#where), moves)).or_default().push(t);
            }
            for ((place, moves), targets) in &groups {
                let key = format!("{} @ {place}{}", from.key, if *moves { " (move line)" } else { "" });
                let fixes = unique(targets.iter().flat_map(|t| t.fixed_in.iter().flatten().cloned()));
                if let Some(c) = self.cases.get_mut(&key) {
                    // The place is below the fix again: only a case the inventory itself closed comes back.
                    if c.reopenable() {
                        c.targets = targets.iter().map(describe_target).collect();
                        match_again(c, &mut self.summary, &at, inventory);
                    } else if c.state == CaseState::Handled && !c.fix_available && !fixes.is_empty() {
                        c.targets = targets.iter().map(describe_target).collect();
                        reopen(c, &mut self.summary, &at, format!("fix released: {}; apply it and remove the temporary mitigation", fixes.join(", ")));
                    }
                    continue;
                }
                let name = place_name(&targets[0].item.host, &targets[0].item.r#where);
                let items = targets.iter().map(|t| format!("{} {}", t.item.name, t.item.version)).collect::<Vec<_>>().join(", ");
                let unfixed = targets.iter().any(|t| t.fixed_in.is_none());
                let (title, reason) = if *moves {
                    (
                        format!("{}: {items}: its line gets no fix, move to a supported line ({} or later) in {name}", from.key, fixes.join(" / ")),
                        "its release line gets no fix: moving to a supported line is the update".to_string(),
                    )
                } else if fixes.is_empty() {
                    (format!("{}: {items}: no fixed release yet, in {name}", from.key), "no fixed release yet: mitigate until it ships".to_string())
                } else {
                    let change = |t: &Target| match t.fixed_in.as_deref().and_then(<[String]>::first) {
                        Some(to) => format!("{} {} to {to}", t.item.name, t.item.version),
                        None => format!("{} {} (no fixed release yet)", t.item.name, t.item.version),
                    };
                    let more = if unfixed { "; some have no fixed release yet: mitigate those until it ships" } else { "" };
                    (
                        format!("{}: update {} in {name}", from.key, targets.iter().map(change).collect::<Vec<_>>().join(", ")),
                        format!("fixed release named upstream, ahead of the databases{more}"),
                    )
                };
                let mut c = new_case(key, CaseKind::Vulnerability, title, CaseState::Pending, reason, from.severity, &at);
                c.exploited = from.exploited;
                c.fix_available = !fixes.is_empty();
                c.aliases = from.aliases.clone();
                c.urls = from.urls.clone();
                c.sources = from.sources.clone();
                c.targets = targets.iter().map(describe_target).collect();
                c.affected = Some(affected_of(targets));
                c.places = places_of(targets);
                c.priority = Some(targets.iter().any(|t| t.priority));
                c.terms = Some(unique(targets.iter().map(|t| t.item.name.clone())));
                c.split_from = Some(from.key.clone());
                self.open(c);
            }

            // A child whose place is gone matched no longer: the whole group is on a fixed release.
            for key in self.cases.values().filter(|c| c.split_from.as_deref() == Some(from.key.as_str())).map(|c| c.key.clone()).collect::<Vec<_>>() {
                let child_place = key.strip_prefix(&format!("{} @ ", from.key)).unwrap_or_default();
                let present = groups.keys().any(|(place, moves)| child_place == format!("{place}{}", if *moves { " (move line)" } else { "" }).as_str());
                if !present
                    && let Some(c) = self.cases.get_mut(&key)
                    && c.status() != CaseStatus::Closed
                {
                    c.updated_at = at.clone();
                    settle(c, CaseStatus::Closed, Some(StatusReason::Fixed), "the place is on a fixed release".to_string(), &at);
                    self.summary.closed.push(key);
                }
            }
            // The case that named the fixed releases is done once nothing the releases reach is below them.
            if groups.is_empty()
                && let Some(c) = self.cases.get_mut(&from.key)
                && c.status() == CaseStatus::Waiting
            {
                c.updated_at = at.clone();
                settle(c, CaseStatus::Closed, Some(StatusReason::Fixed), "everything the fixed releases reach is on a fixed release".to_string(), &at);
                self.summary.closed.push(from.key.clone());
            }
        }
    }

    /// The inventory decides: an advisory-mapped case whose OSV families were all queried and whose ids no
    /// longer match anything it runs is closed as fixed; one the inventory closed comes back if it matches
    /// again. Cases nothing in OSV tracks (prose, Node index, vendor incidents, CVE-list ranges) keep their
    /// status: whether they still match is unknown.
    fn reconcile(&mut self) {
        let (at, inventory) = (self.at.clone(), self.inventory);
        let keys: Vec<String> = self.cases.values().filter(|c| c.osv_ids.as_ref().is_some_and(|ids| !ids.is_empty())).map(|c| c.key.clone()).collect();
        for key in keys {
            let Some(c) = self.cases.get(&key) else { continue };
            let families: Vec<&str> = c.sources.iter().filter_map(|s| s.strip_prefix("osv:")).collect();
            // A family the cycle did not ask about says nothing this round.
            if families.is_empty() || !families.iter().all(|f| self.queried.contains(*f)) {
                continue;
            }
            let ids: Vec<&String> = c.osv_ids.iter().flatten().map(|(id, _)| id).chain(c.aliases.iter()).collect();
            let matched: Vec<InventoryItem> = ids.iter().filter_map(|id| self.matched.get(*id)).flatten().cloned().collect();
            if !matched.is_empty() {
                if (c.status() != CaseStatus::Closed || c.reopenable())
                    && let Some(c) = self.cases.get_mut(&key)
                {
                    // The advisory can come back at another installed version with its `modified` unchanged, which
                    // `osv_phase` skips: what is installed and matched now is what a response sees and judges.
                    let refs: Vec<&InventoryItem> = matched.iter().collect();
                    c.affected = Some(refresh_affected(c.affected.take(), &refs));
                }
                if let Some(c) = self.cases.get_mut(&key).filter(|c| c.reopenable()) {
                    match_again(c, &mut self.summary, &at, inventory);
                }
            } else if c.status() != CaseStatus::Closed
                && let Some(c) = self.cases.get_mut(&key)
            {
                c.updated_at = at.clone();
                settle(c, CaseStatus::Closed, Some(StatusReason::Fixed), "the inventory no longer matches it".to_string(), &at);
                self.summary.closed.push(key);
            }
        }
    }

    /// Cases that came to work during the cycle (a new match, a shipped fix) on a service that is down wait on it too,
    /// before anything is dispatched.
    fn hold_services(&mut self) {
        apply_services(&self.states, &mut self.cases, &mut self.summary, &self.at);
    }

    /// Dispatch, in batches. The cases that turn pending in one cycle are told together in one message, rated, the
    /// urgent ones on top. The responder then works through them (most serious first, maxPerCycle a cycle), and the
    /// batch's results come as one report once every response in it has finished.
    fn dispatch(&mut self) -> Result<()> {
        let (config, inventory) = (self.config, self.inventory);
        let dir = config.state_dir.as_path();
        let at = self.at.clone();
        let notify = &self.deps.notify;
        let mut pending: Vec<String> =
            self.cases.values().filter(|c| c.state == CaseState::Pending && c.status() != CaseStatus::Closed && !held(c)).map(|c| c.key.clone()).collect();
        let mut prepared: IndexMap<String, Prepared> = IndexMap::new();
        for key in &pending {
            let mut c = self.cases[key.as_str()].clone();
            let p = prepare_case(config, &mut c, inventory, &self.cases, &self.states, self.now)?;
            self.cases.insert(key.clone(), c);
            prepared.insert(key.clone(), p);
        }
        pending.sort_by(|a, b| {
            let (a, b) = (&self.cases[a.as_str()], &self.cases[b.as_str()]);
            rating_order(rating_of(a))
                .cmp(&rating_order(rating_of(b)))
                .then(severity_order(a.severity).cmp(&severity_order(b.severity)))
                .then((b.exploited == Some(true)).cmp(&(a.exploited == Some(true))))
                .then((b.priority == Some(true)).cmp(&(a.priority == Some(true))))
        });
        let mut batches: Vec<Batch> = read_state(dir, "batches.json").unwrap_or_default();
        let unbatched: Vec<String> = pending
            .iter()
            .filter(|k| {
                let batch = &self.cases[k.as_str()].batch;
                !is_set(batch) || !batches.iter().any(|b| Some(&b.id) == batch.as_ref() && !is_set(&b.reported_at))
            })
            .cloned()
            .collect();
        if !unbatched.is_empty() {
            let digits: String = at.chars().filter(char::is_ascii_digit).collect();
            let stamp = digits.get(8..14).unwrap_or_default();
            let report = dir.join("reports").join(format!("{}-batch-{stamp}.md", local_date(self.now, &config.timezone)));
            let batch = Batch { id: at.clone(), keys: unbatched.clone(), report: lossy(&report), told_at: None, reported_at: None };
            for key in &unbatched {
                if let Some(c) = self.cases.get_mut(key) {
                    c.batch = Some(batch.id.clone());
                }
            }
            let body: Vec<String> = unbatched
                .iter()
                .map(|k| {
                    let c = &self.cases[k.as_str()];
                    let (shown, file) = (prepared[k.as_str()].run.as_ref().unwrap_or(c), &prepared[k.as_str()].file);
                    format!("## {}: {}\n\n{}\n", rating_of(c).as_str(), c.title, case_notice(shown, file).text)
                })
                .collect();
            batches.push(batch.clone());
            write_file_atomic(&report, &body.join("\n"))?;
            // What can't wait interrupts the user, one line each: what, where, what is being done. The rest waits for the agent in charge.
            // A reopened case was told and settled already: it never interrupts again — its response reports what changed, and only it sends a line.
            for key in unbatched.iter().filter(|k| rating_of(&self.cases[k.as_str()]) == Rating::ActToday && self.cases[k.as_str()].reopened_at.is_none()) {
                let c = &self.cases[key.as_str()];
                let p = &prepared[key.as_str()];
                let doing = if self.deps.respond.is_some() && c.kind == CaseKind::Vulnerability {
                    match p.mode {
                        Mode::Act => "working around it now".to_string(),
                        Mode::Update => "applying the fix now".to_string(),
                        Mode::Propose => "checking it now; nothing changes without you".to_string(),
                    }
                } else if let Some(at_risk) = c.at_risk.as_ref().filter(|a| !a.is_empty()) {
                    format!("rotate {} key(s) tied to it", at_risk.len())
                } else {
                    "nothing automatic: see its report".to_string()
                };
                let notice = Notice {
                    event: NotifyEvent::Urgent,
                    title: format!("Act today: {} in {}: {doing}", clip(&c.title, 120), place_list(c, 2)),
                    text: String::new(),
                    key: Some(c.key.clone()),
                    severity: Some(c.severity.as_str().to_string()),
                    urls: None,
                    report_path: Some(lossy(&p.report)),
                };
                if let Err(e) = send(notify, &notice) {
                    record_error(config, &mut self.summary, &format!("urgent notice {}", c.key), &e);
                }
            }
        }
        for b in batches.iter_mut().filter(|b| !is_set(&b.told_at)) {
            let members: Vec<&Case> = b.keys.iter().filter_map(|k| self.cases.get(k)).filter(|c| c.batch.as_deref() == Some(b.id.as_str())).collect();
            match send(notify, &batch_notice(b, &members, self.deps.respond.is_some())) {
                Ok(()) => b.told_at = Some(at.clone()),
                Err(e) => record_error(config, &mut self.summary, &format!("batch notice {}", b.id), &e),
            }
        }
        let mut responding = 0;
        let max_per_cycle = config.responder.as_ref().map_or(2.0, |r| r.max_per_cycle);
        let now = self.now;
        // The agent said it is out of quota until a time: nothing starts before it, new cases included.
        let paused = self.queue.paused(now);
        for key in &pending {
            let p = &prepared[key.as_str()];
            let outcome = (|| -> Result<()> {
                let c = &self.cases[key.as_str()];
                if let Some(respond) = self.deps.respond {
                    if responding as f64 >= max_per_cycle || paused {
                        return Ok(());
                    }
                    responding += 1;
                    // A newer event for a queued case replaces its retry rather than adding a second run.
                    self.queue.replace(key);
                    let started = respond(p.run.as_ref().unwrap_or(c), &p.file, p.mode, Run { batch: true, retry: false });
                    if let Some(c) = self.cases.get_mut(key) {
                        c.state = CaseState::Handled;
                        c.handled_by = Some(HandledBy::Responder);
                        c.handled_at = Some(at.clone());
                    }
                    if let Err(e) = started {
                        // It never started: queued like a run that did not finish, not tried again every cycle.
                        let reason = take_utf16(&redact(config, &format!("could not start the responder: {e:#}")), 300).to_string();
                        self.queue.fail(key, &reason, now, now);
                        self.summary.queued.push(key.clone());
                        if let Some(c) = self.cases.get_mut(key) {
                            c.dispatch_error = Some(reason);
                        }
                        record_error(config, &mut self.summary, &format!("dispatch {key}"), &e);
                        return Ok(());
                    }
                } else {
                    // Its batch's message told it; until that is sent, it stays pending.
                    if !batches.iter().find(|b| Some(&b.id) == c.batch.as_ref()).is_some_and(|b| is_set(&b.told_at)) {
                        bail!("its batch message was not sent yet");
                    }
                    if let Some(c) = self.cases.get_mut(key) {
                        c.state = CaseState::Handled;
                        c.handled_by = Some(HandledBy::Notice);
                        c.handled_at = Some(at.clone());
                        // Told, nothing running: it waits for the user or for the tracked fixes.
                        let (reason, detail) = if c.waiting_for.as_deref().is_some_and(|w| !w.is_empty()) {
                            (
                                StatusReason::Upstream,
                                format!("a fixed release upstream ({})", c.waiting_for.iter().flatten().map(describe_wait).collect::<Vec<_>>().join("; ")),
                            )
                        } else {
                            (StatusReason::Watching, "it was told in its batch message".to_string())
                        };
                        settle(c, CaseStatus::Waiting, Some(reason), detail, &at);
                    }
                    write_file_atomic(&p.report, &format!("{}\n", case_notice(p.run.as_ref().unwrap_or(&self.cases[key.as_str()]), &p.file).text))?;
                }
                if let Some(c) = self.cases.get_mut(key) {
                    c.dispatch_error = None;
                }
                self.summary.dispatched.push(key.clone());
                Ok(())
            })();
            if let Err(e) = outcome {
                if let Some(c) = self.cases.get_mut(key) {
                    c.dispatch_error = Some(take_utf16(&redact(config, &e.to_string()), 300).to_string());
                }
                record_error(config, &mut self.summary, &format!("dispatch {key}"), &e);
            }
        }
        self.retry_queued(&mut responding, max_per_cycle);
        // Said once per cause, even when the notice reaches no one: a retry the next cycle would repeat it to
        // whoever it did reach, and the error is in the cycle summary and `status`.
        if let Some(entry) = self.queue.stuck(now)
            && let Err(e) = send(notify, &retry::stuck_notice(&entry, self.queue.entries.len()))
        {
            record_error(config, &mut self.summary, "responder-blocked notice", &e);
        }
        let queue = &self.queue;
        let (cases, summary) = (&self.cases, &mut self.summary);
        report_batches(dir, cases, queue, &mut batches, notify, &at, &mut |place, e| record_error(config, summary, place, e));
        let month = 30 * 86_400_000;
        let kept: Vec<&Batch> = batches
            .iter()
            .filter(|b| {
                !is_set(&b.reported_at) || b.reported_at.as_deref().and_then(parse_time).is_some_and(|r| self.now.as_millisecond() - r.as_millisecond() < month)
            })
            .collect();
        write_state(dir, "batches.json", &kept)?;
        Ok(())
    }

    /// Starts the queued cases whose time has come, most urgent first, within what is left of `maxPerCycle`: a reset
    /// of the agent's limit does not fire every waiting case at once.
    fn retry_queued(&mut self, responding: &mut usize, max_per_cycle: f64) {
        let Some(respond) = self.deps.respond else { return };
        let (config, now) = (self.config, self.now);
        let running: HashSet<String> = read_responses(&config.state_dir).into_iter().filter(|r| r.state == ResponseState::Running).map(|r| r.key).collect();
        let mut due: Vec<(Case, String)> = self
            .queue
            .due(now)
            .iter()
            .filter(|e| !running.contains(&e.key))
            .filter_map(|e| {
                self.cases
                    .get(&e.key)
                    .filter(|c| c.state != CaseState::Pending && c.status() != CaseStatus::Closed && !held(c))
                    .map(|c| (c.clone(), e.failed_at.clone()))
            })
            .collect();
        due.sort_by(|(a, a_failed), (b, b_failed)| retry_order(a, b).then(a_failed.cmp(b_failed)));
        for (mut c, _) in due {
            if *responding as f64 >= max_per_cycle {
                break;
            }
            *responding += 1;
            let key = c.key.clone();
            let started = prepare_case(config, &mut c, self.inventory, &self.cases, &self.states, now)
                .and_then(|p| respond(p.run.as_ref().unwrap_or(&c), &p.file, p.mode, Run { batch: false, retry: true }));
            self.cases.insert(key.clone(), c);
            match started {
                Ok(()) => {
                    self.queue.started(&key, now);
                    self.summary.retried.push(key);
                }
                Err(e) => {
                    let reason = take_utf16(&redact(config, &format!("could not start the responder: {e:#}")), 300).to_string();
                    self.queue.fail(&key, &reason, now, now);
                    record_error(config, &mut self.summary, &format!("retry {key}"), &e);
                }
            }
        }
    }

    /// Secrets sitting where they shouldn't: told once each, never their values.
    fn secrets_phase(&mut self) {
        let mut told: IndexSet<String> = self.known.secrets.clone().unwrap_or_default().into_iter().collect();
        let fresh: Vec<SecretFinding> = self
            .inventory
            .secrets
            .iter()
            .filter(|s| s.exposure != Exposure::ContainerEnv && s.exposure != Exposure::CiSecret && !told.contains(&finding_key(s)))
            .cloned()
            .collect();
        if !fresh.is_empty() {
            match send(&self.deps.notify, &secrets_notice(&fresh)) {
                Ok(()) => {
                    told.extend(fresh.iter().map(finding_key));
                    self.summary.secrets_told = fresh.len();
                }
                Err(e) => record_error(self.config, &mut self.summary, "secrets notice", &e),
            }
        }
        self.known.secrets = Some(told.into_iter().collect());
    }
}

/// Where a prepared case's files are: its case file, the mode it will run in and where its report goes.
#[derive(Debug, Clone, PartialEq)]
pub struct Prepared {
    pub file: PathBuf,
    pub mode: Mode,
    pub report: PathBuf,
    /// The case as the run sees it, when some of its places are left out because their service is down; `None`: the
    /// case itself.
    pub run: Option<Case>,
}

/// How many related cases (the most recent) a case file carries: a long wave on one package does not fill the brief.
const RELATED_CASES: usize = 8;

/// The earlier cases that matter to this one. Handled in the last week and sharing a term or an alias: the same story
/// told again. Judged before on the same package in the same place, any time ago: a new advisory is judged, but not
/// from scratch, so its brief carries that verdict, the evidence (the report), and whether the version and exposure it
/// was judged at are the ones the place shows now.
fn related_cases(cases: &IndexMap<String, Case>, c: &Case, inventory: &Inventory, now: Timestamp) -> Vec<Value> {
    let week_ago = now.as_millisecond() - 7 * 86_400_000;
    let affected = c.affected.as_deref().unwrap_or_default();
    let same_package = |other: &Case| {
        other.triage.is_some()
            && other.handled_at.is_some()
            && other.affected.iter().flatten().any(|o| affected.iter().any(|a| a.host == o.host && a.r#where == o.r#where && a.name == o.name))
    };
    let mut related: Vec<(&Case, bool)> = cases
        .values()
        .filter(|other| other.key != c.key)
        .filter_map(|other| {
            let story = other.handled_at.as_deref().and_then(parse_time).is_some_and(|handled| handled.as_millisecond() > week_ago)
                && (other.terms.iter().flatten().any(|term| c.terms.iter().flatten().any(|t| t == term))
                    || other.aliases.iter().any(|alias| c.aliases.contains(alias)));
            let package = same_package(other);
            (story || package).then_some((other, package))
        })
        .collect();
    // The most recent first.
    related.sort_by(|(a, _), (b, _)| b.handled_at.cmp(&a.handled_at));
    related.truncate(RELATED_CASES);
    related
        .into_iter()
        .map(|(other, package)| {
            let mut o = Map::new();
            o.insert("key".into(), json!(other.key));
            o.insert("title".into(), json!(other.title));
            o.insert("state".into(), json!(other.state.as_str()));
            if let Some(report) = &other.report {
                o.insert("report".into(), json!(report));
            }
            if let Some(handled_at) = &other.handled_at {
                o.insert("handledAt".into(), json!(handled_at));
            }
            if let Some(triage) = &other.triage {
                o.insert("verdict".into(), serde_json::to_value(triage).unwrap_or(Value::Null));
            }
            if package {
                o.insert("sameInstalledPackageAndPlace".into(), json!(true));
                let judged: Vec<Value> = match &other.judged {
                    Some(j) => j
                        .overlap(c)
                        .into_iter()
                        .map(|i| {
                            let still = inventory.items.iter().any(|x| x.host == i.host && x.r#where == i.r#where && x.name == i.name && x.version == i.version)
                                && crate::judged::exposure_of(inventory, &i.host, &i.r#where) == i.exposure;
                            json!({ "host": i.host, "where": i.r#where, "package": i.name, "version": i.version, "exposure": i.exposure, "unchangedSince": still })
                        })
                        .collect(),
                    None => other
                        .affected
                        .iter()
                        .flatten()
                        .filter(|o| affected.iter().any(|a| a.host == o.host && a.r#where == o.r#where && a.name == o.name))
                        .map(|i| json!({ "host": i.host, "where": i.r#where, "package": i.name, "version": i.version }))
                        .collect(),
                };
                o.insert("judgedAt".into(), json!(judged));
            }
            Value::Object(o)
        })
        .collect()
}

/// Runbooks written at install, matched by a place's name.
fn runbooks_for(config: &Config, c: &Case) -> Vec<String> {
    let Some(dir) = config.runbooks.as_ref().filter(|d| d.exists()) else { return Vec::new() };
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut files: Vec<String> = entries.filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|f| f.ends_with(".md")).collect();
    files.sort();
    let names: Vec<String> = c.places.iter().map(|p| place_name(&p.host, &p.r#where).to_lowercase()).collect();
    files
        .into_iter()
        .filter(|f| {
            let base = f[..f.len() - 3].to_lowercase();
            names.iter().any(|n| n.contains(&base) || base.contains(n.rsplit('/').next().unwrap_or(n)))
        })
        .map(|f| lossy(&dir.join(f)))
        .collect()
}

/// A copy of `c` as a run sees it: the places whose service is down, their targets and affected items taken out, and
/// the places named in `left_out`.
fn run_view(c: &Case, down: &[Place]) -> Case {
    let is_down = |host: &str, place: &str| down.iter().any(|p| p.host == host && p.r#where == place);
    let mut run = c.clone();
    run.places.retain(|p| !down.contains(p));
    run.targets.retain(|line| {
        let mut words = line.split_whitespace();
        !matches!((words.next(), words.next()), (Some(host), Some(place)) if is_down(host, place))
    });
    if let Some(affected) = run.affected.as_mut() {
        affected.retain(|a| !is_down(&a.host, &a.r#where));
    }
    run.left_out = Some(down.to_vec());
    run
}

/// Rates a case for the user, names its report and writes the case file a responder (or the agent in charge) works
/// from. A place whose service is down is left out of all of it (`Prepared::run` is the case without it, and the case
/// remembers it in `left_out`); a case whose every place is down is never prepared: nothing runs for it.
pub fn prepare_case(
    config: &Config,
    c: &mut Case,
    inventory: &Inventory,
    cases: &IndexMap<String, Case>,
    states: &ServiceStates,
    now: Timestamp,
) -> Result<Prepared> {
    c.service = case_service(c, states);
    if c.service == Some(ServiceState::Down) {
        bail!("its service is down: nothing runs for it, so it gets no agent work until the service is back");
    }
    for line in &mut c.targets {
        // Target lines of an earlier version carried a note that the service was down.
        if let Some(plain) = line.strip_suffix(" (service down)") {
            *line = plain.to_string();
        }
    }
    let down = down_places(c, states);
    c.left_out = Some(down.clone()).filter(|d| !d.is_empty());
    if down.is_empty() {
        return prepare_run(config, c, inventory, cases, now);
    }
    let mut run = run_view(c, &down);
    let mut prepared = prepare_run(config, &mut run, inventory, cases, now)?;
    c.report.clone_from(&run.report);
    c.at_risk.clone_from(&run.at_risk);
    c.assessment.clone_from(&run.assessment);
    c.judging.clone_from(&run.judging);
    prepared.run = Some(run);
    Ok(prepared)
}

fn prepare_run(config: &Config, c: &mut Case, inventory: &Inventory, cases: &IndexMap<String, Case>, now: Timestamp) -> Result<Prepared> {
    let mode = case_mode(config, c, inventory);
    let file = case_path(&config.state_dir, &c.key);
    let report = report_path(config, &c.key, now);
    c.report = Some(lossy(&report));

    if c.kind == CaseKind::Vulnerability {
        let at_risk: Vec<SecretFinding> = secrets_at_risk(inventory, &c.places, &[]).into_iter().filter(|s| s.exposure != Exposure::CiSecret).collect();
        c.at_risk = Some(at_risk.iter().map(describe_secret).collect());
        c.assessment = Some(assess(&AssessInput {
            severity: c.severity,
            exploited: c.exploited == Some(true),
            malicious: c.aliases.iter().any(|a| a.starts_with("MAL-")),
            affected: c.affected.as_deref().unwrap_or_default(),
            inventory,
            at_risk: at_risk.len(),
        }));
    } else if config.responder.is_some() {
        // Reported, not confirmed: the classifier reads one headline, and a vendor named in it may be the attack's tool
        // rather than its subject. The responder reads the sources and checks the user's exposure; only it sends an urgent line.
        c.assessment = Some(Assessment {
            rating: Rating::ActThisWeek,
            why: "reported as a security incident at a vendor you use; the responder checks whether it touches you before anything is sent".to_string(),
        });
    } else {
        c.assessment = Some(match c.at_risk.as_ref().filter(|a| !a.is_empty()) {
            Some(at_risk) => Assessment {
                rating: Rating::ActToday,
                why: format!("a security incident at a vendor you use; {} of your keys or env vars belong to it or are stored there", at_risk.len()),
            },
            None => Assessment {
                rating: Rating::ActThisWeek,
                why: "a security incident at a vendor you use; no keys of yours were found tied to it, check your account there".to_string(),
            },
        });
    }
    // What this response is about to see: it is what the case stands judged as once the response finishes.
    c.judging = Judged::snapshot(c, inventory, &iso(now));
    let text = case_file(config, c, inventory, cases, mode, now);
    match (file.parent(), file.file_name().and_then(|n| n.to_str())) {
        (Some(parent), Some(name)) => write_state(parent, name, &text)?,
        _ => bail!("bad case file path {}", file.display()),
    }
    Ok(Prepared { file, mode, report, run: None })
}

/// The case file a responder works from: the case, its places' services, runbooks and related cases.
pub fn case_file(config: &Config, c: &Case, inventory: &Inventory, cases: &IndexMap<String, Case>, mode: Mode, now: Timestamp) -> Value {
    let places: HashSet<String> = c.places.iter().map(place_key).collect();
    let mut out = Map::new();
    out.insert("case".into(), serde_json::to_value(c).expect("a case serializes"));
    out.insert("mode".into(), json!(mode.as_str()));
    out.insert(
        "inventory".into(),
        json!({ "path": lossy(&config.state_dir.join("inventory.json")), "collectedAt": inventory.collected_at, "sources": inventory.sources }),
    );
    let services: Vec<_> = inventory.services.iter().filter(|s| places.contains(&format!("{} {}", s.host, s.r#where))).collect();
    out.insert("services".into(), serde_json::to_value(services).expect("services serialize"));
    out.insert("priority".into(), json!(config.priority));
    out.insert("actOn".into(), json!(config.responder.as_ref().map(|r| r.act_on.clone()).unwrap_or_default()));
    out.insert("runbooks".into(), json!(runbooks_for(config, c)));
    out.insert("related".into(), Value::Array(related_cases(cases, c, inventory, now)));
    if let Some(report) = &c.report {
        out.insert("report".into(), json!(report));
    }
    Value::Object(out)
}

/// The notice of one case, in full (the batch file holds one per case).
pub fn case_notice(c: &Case, file: &Path) -> Notice {
    let mut lines: Vec<String> = Vec::new();
    if c.kind == CaseKind::Vendor {
        lines.push(format!("{}. Where you use it:", c.reason));
        lines.extend(c.targets.iter().take(10).map(|t| format!("- {t}")));
        let at_risk = c.at_risk.as_deref().unwrap_or_default();
        lines.push(String::new());
        lines.push(if at_risk.is_empty() {
            "No keys of yours were found that belong to it.".to_string()
        } else {
            "Keys and env vars that belong to it or are stored there (rotate if the incident concerns credentials or customer data):".to_string()
        });
        lines.extend(at_risk.iter().take(30).map(|t| format!("- {t}")));
        lines.push(String::new());
        lines.extend(c.urls.iter().map(|u| format!("Source: {u}")));
    } else {
        let waiting = c.waiting_for.as_deref().unwrap_or_default();
        lines.push(format!(
            "{}{}{}. {}.",
            c.severity.as_str(),
            if c.exploited == Some(true) { ", exploited in the wild" } else { "" },
            if c.baseline == Some(true) { ", already present at install" } else { "" },
            c.reason
        ));
        let fix = match (c.fix_available, waiting.is_empty()) {
            (true, false) => "available for some of these; not yet for the rest",
            (true, true) => "available",
            (false, _) => "not released yet",
        };
        let waits =
            if waiting.is_empty() { String::new() } else { format!(" (waiting for {})", waiting.iter().map(describe_wait).collect::<Vec<_>>().join("; ")) };
        lines.push(format!("Fix: {fix}{waits}"));
        lines.push("Affected:".to_string());
        lines.extend(c.targets.iter().take(20).map(|t| format!("- {t}")));
        if c.targets.len() > 20 {
            lines.push(format!("- … {} more", c.targets.len() - 20));
        }
        if let Some(at_risk) = c.at_risk.as_ref().filter(|a| !a.is_empty()) {
            lines.push(String::new());
            lines.push("Secrets at these places (rotate if exploitation is suspected):".to_string());
            lines.extend(at_risk.iter().take(15).map(|t| format!("- {t}")));
        }
        lines.push(String::new());
        lines.extend(c.urls.iter().take(5).map(|u| format!("Advisory: {u}")));
        lines.push(format!("Case file: {}", file.display()));
    }
    let rated = c.assessment.as_ref().map(|a| format!("{}: {}", a.rating.as_str().to_uppercase(), a.why)).unwrap_or_default();
    let title = format!(
        "{}{}{}",
        if c.priority == Some(true) { "[priority] " } else { "" },
        c.assessment.as_ref().map(|a| format!("{}: ", a.rating.as_str())).unwrap_or_default(),
        c.title
    );
    // `[rated, ...lines].filter(Boolean)`: the blank separator lines go too.
    let text = std::iter::once(rated).chain(lines).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n");
    Notice {
        event: NotifyEvent::Case,
        title: take_utf16(&title, 200).to_string(),
        text,
        key: Some(c.key.clone()),
        severity: Some(c.severity.as_str().to_string()),
        urls: Some(c.urls.clone()),
        report_path: c.report.clone(),
    }
}

/// Secrets sitting where they shouldn't: names, places and fingerprints, never values.
pub fn secrets_notice(findings: &[SecretFinding]) -> Notice {
    let mut by_place: IndexMap<String, Vec<&SecretFinding>> = IndexMap::new();
    for f in findings {
        by_place.entry(format!("{} {}", f.host, f.r#where)).or_default().push(f);
    }
    let mut lines = vec![
        format!(
            "{} secret(s) sit where they could be read by someone who shouldn't. Values are never shown; the fingerprint (first 8 hex of the SHA-256) tells copies apart.",
            findings.len()
        ),
        String::new(),
    ];
    for (place, list) in &by_place {
        lines.push(place.clone());
        for f in list.iter().take(15) {
            let line = f.line.filter(|l| *l != 0).map(|l| format!(":{l}")).unwrap_or_default();
            let fingerprint = f.fingerprint.as_deref().filter(|p| !p.is_empty()).map(|p| format!(" (fp {p})")).unwrap_or_default();
            lines.push(format!("- {} in {}{line}{fingerprint}: {}", f.name.as_deref().unwrap_or(&f.kind), f.location, f.risk));
        }
        if list.len() > 15 {
            lines.push(format!("- … {} more", list.len() - 15));
        }
    }
    lines.push(String::new());
    lines.push("Move each to a secret store or a file only its service can read, then rotate it: once exposed, assume it was copied.".to_string());
    Notice {
        event: NotifyEvent::Secrets,
        title: format!("{} exposed secret(s) found", findings.len()),
        text: lines.join("\n"),
        key: None,
        severity: None,
        urls: None,
        report_path: None,
    }
}

fn short_place(p: &Place) -> String {
    let name = place_name(&p.host, &p.r#where);
    name.strip_prefix("github repo:").map_or_else(|| name.clone(), str::to_string)
}

fn place_list(c: &Case, max: usize) -> String {
    let names = unique(c.places.iter().map(short_place));
    let more = if names.len() > max { format!(" +{} more", names.len() - max) } else { String::new() };
    format!("{}{more}", names.iter().take(max).cloned().collect::<Vec<_>>().join(", "))
}

/// `3 act today, 1 plan it`.
fn tally(ratings: &[Rating]) -> String {
    RANK.iter()
        .map(|r| (r, ratings.iter().filter(|x| *x == r).count()))
        .filter(|(_, n)| *n > 0)
        .map(|(r, n)| format!("{n} {}", r.as_str()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// An approximation of `localeCompare` for place names: punctuation, then digits, then letters (case-insensitive),
/// lower case before upper case on a tie.
fn locale_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let key = |c: char| -> (u8, char) {
        let lower = c.to_lowercase().next().unwrap_or(c);
        if c.is_alphabetic() {
            (2, lower)
        } else if c.is_numeric() {
            (1, c)
        } else {
            (0, c)
        }
    };
    a.chars().map(key).cmp(b.chars().map(key)).then_with(|| a.chars().map(char::is_uppercase).cmp(b.chars().map(char::is_uppercase)))
}

/// Lower-rated cases, counted per place: the message stays short; the batch file has each in full.
fn counted_by_place(list: &[&Case]) -> Vec<String> {
    let mut per: IndexMap<String, usize> = IndexMap::new();
    for c in list {
        for name in unique(c.places.iter().map(short_place)) {
            *per.entry(name).or_default() += 1;
        }
    }
    let mut counted: Vec<(String, usize)> = per.into_iter().collect();
    counted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| locale_cmp(&a.0, &b.0)));
    counted.into_iter().map(|(name, n)| format!("- {name}: {n}")).collect()
}

/// One message for a batch: act today and act this week in full on top, the rest counted per place.
pub fn batch_notice(b: &Batch, members: &[&Case], responding: bool) -> Notice {
    let mut lines: Vec<String> = Vec::new();
    for rating in RANK {
        let list: Vec<&Case> = members.iter().copied().filter(|c| c.assessment.as_ref().map(|a| a.rating) == Some(rating)).collect();
        if list.is_empty() {
            continue;
        }
        if !HIGHLIGHT.contains(&rating) {
            lines.push(format!("{} ({}), by place:", rating.as_str().to_uppercase(), list.len()));
            lines.extend(counted_by_place(&list));
            lines.push(String::new());
            continue;
        }
        lines.push(format!("{} ({})", rating.as_str().to_uppercase(), list.len()));
        for c in list {
            lines.push(format!("• {}{}", if c.priority == Some(true) { "[priority] " } else { "" }, clip(&c.title, 160)));
            lines.push(format!("  where: {}", place_list(c, 3)));
            lines.push(format!("  why: {}", c.assessment.as_ref().map(|a| a.why.as_str()).unwrap_or_default()));
            if c.kind == CaseKind::Vulnerability
                && let Some(first) = c.targets.first()
            {
                let more = if c.targets.len() > 1 { format!(" (+{} more)", c.targets.len() - 1) } else { String::new() };
                lines.push(format!("  {}{more}", clip(first, 200)));
            }
            lines.extend(c.at_risk.iter().flatten().take(10).map(|k| format!("  key: {k}")));
        }
        lines.push(String::new());
    }
    lines.push(
        if responding {
            "The responder works through them, most serious first; one report follows when all are done."
        } else {
            "Each case in full is in the batch file."
        }
        .to_string(),
    );
    lines.push(format!("Batch file: {}", b.report));
    let ratings: Vec<Rating> = members.iter().map(|c| rating_of(c)).collect();
    Notice {
        event: NotifyEvent::Case,
        title: format!("{} new case(s): {}", members.len(), tally(&ratings)),
        text: lines.join("\n"),
        key: None,
        severity: None,
        urls: None,
        report_path: Some(b.report.clone()),
    }
}

/// A case a response answered: its message, or why it did not finish.
#[derive(Debug, Clone)]
pub struct Answered<'a> {
    pub c: &'a Case,
    pub message: String,
    pub failed: Option<String>,
}

/// One report for a batch whose responses have all finished: each case's rating and message, the urgent ones in full.
pub fn batch_results(b: &Batch, answered: &[Answered]) -> Notice {
    let rated: Vec<(&Answered, Rating)> = answered.iter().filter(|a| a.failed.is_none()).map(|a| (a, final_rating(a.c, &a.message))).collect();
    let failed: Vec<&Answered> = answered.iter().filter(|a| a.failed.is_some()).collect();
    let mut lines: Vec<String> = Vec::new();
    for rating in RANK {
        let list: Vec<&&Answered> = rated.iter().filter(|(_, r)| *r == rating).map(|(a, _)| a).collect();
        if list.is_empty() {
            continue;
        }
        lines.push(format!("{} ({})", rating.as_str().to_uppercase(), list.len()));
        for a in list {
            let body: Vec<&str> = a.message.split('\n').map(str::trim).filter(|l| !l.is_empty()).collect();
            if HIGHLIGHT.contains(&rating) {
                lines.push(format!("• {} ({})", clip(&a.c.title, 160), place_list(a.c, 3)));
                lines.extend(body.iter().take(6).map(|l| format!("  {}", clip(l, 400))));
            } else {
                lines.push(format!("- {} ({}): {}", clip(&a.c.title, 100), place_list(a.c, 2), clip(body.first().copied().unwrap_or_default(), 200)));
            }
        }
        lines.push(String::new());
    }
    if !failed.is_empty() {
        lines.push(format!("QUEUED TO RETRY ({}): the responder did not finish; each runs again by itself, after the time shown", failed.len()));
        lines.extend(failed.iter().map(|a| format!("- {} {}: {}", a.c.key, clip(&a.c.title, 100), a.failed.as_deref().unwrap_or_default())));
        lines.push(String::new());
    }
    let dir = Path::new(&b.report).parent().map_or_else(|| ".".to_string(), lossy);
    lines.push(format!("Each report: {dir}"));
    let ratings: Vec<Rating> = rated.iter().map(|(_, r)| *r).collect();
    let unfinished = if failed.is_empty() { String::new() } else { format!(", {} queued to retry", failed.len()) };
    Notice {
        event: NotifyEvent::Report,
        title: format!("Results for {} case(s): {}{unfinished}", answered.len(), tally(&ratings)),
        text: lines.join("\n"),
        key: None,
        severity: None,
        urls: None,
        report_path: Some(b.report.clone()),
    }
}

/// Sends the results of every told batch whose cases are all handled and whose responses have all finished.
fn report_batches(
    dir: &Path,
    cases: &IndexMap<String, Case>,
    queue: &Queue,
    batches: &mut [Batch],
    notify: &Notifier,
    at: &str,
    error: &mut dyn FnMut(&str, &dyn Display),
) -> usize {
    let responses: IndexMap<String, ResponseRecord> = read_responses(dir).into_iter().map(|r| (r.key.clone(), r)).collect();
    let mut sent = 0;
    for b in batches.iter_mut().filter(|b| is_set(&b.told_at) && !is_set(&b.reported_at)) {
        let members: Vec<&Case> = b.keys.iter().filter_map(|k| cases.get(k)).filter(|c| c.batch.as_deref() == Some(b.id.as_str())).collect();
        if members.iter().any(|c| {
            (c.state == CaseState::Pending && c.status() != CaseStatus::Closed)
                || (c.handled_by == Some(HandledBy::Responder) && responses.get(&c.key).is_some_and(|r| r.state == ResponseState::Running))
        }) {
            continue;
        }
        let answered: Vec<Answered> = members
            .iter()
            .filter(|c| c.handled_by == Some(HandledBy::Responder))
            .map(|c| {
                let record = responses.get(&c.key);
                let report = c.report.as_deref().filter(|r| Path::new(r).exists()).and_then(|r| std::fs::read_to_string(r).ok()).unwrap_or_default();
                let failed = match queue.entries.get(&c.key) {
                    Some(e) => Some(format!("{}; next try {}", e.reason, e.next_at)),
                    None => record.filter(|r| r.state == ResponseState::Failed).map(|r| r.error.clone().unwrap_or_else(|| "failed".to_string())),
                };
                Answered { c, message: message_of(&report), failed }
            })
            .collect();
        let outcome = if answered.is_empty() { Ok(false) } else { send(notify, &batch_results(b, &answered)).map(|()| true) };
        match outcome {
            Ok(did_send) => {
                sent += usize::from(did_send);
                b.reported_at = Some(at.to_string());
            }
            Err(e) => error(&format!("batch report {}", b.id), &e),
        }
    }
    sent
}

/// For a one-shot cycle that waited for its responses: their batch reports now, not at the next run.
pub fn report_finished_batches(dir: &Path, notify: &Notifier, at: &str) -> Result<usize> {
    let cases: IndexMap<String, Case> = read_cases(dir);
    let mut batches: Vec<Batch> = read_state(dir, "batches.json").unwrap_or_default();
    let sent = report_batches(dir, &cases, &retry::read(dir), &mut batches, notify, at, &mut |_, _| {});
    write_state(dir, "batches.json", &batches)?;
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node_post(title: &str, published: &str) -> ProseItem {
        serde_json::from_value(serde_json::json!({ "source": "node-security-blog", "id": "x", "title": title, "text": "", "url": "https://example.org/x", "published": published }))
            .expect("a prose item")
    }

    #[test]
    fn a_node_release_day_past_the_end_of_the_month_rolls_over_like_v8() {
        // `February 31, 2026` is 3 March: a post published on the 3rd names the release as out, one on the 2nd does not.
        assert!(node_released(&node_post("Tuesday, February 31, 2026 Security Releases", "2026-03-03T10:00:00Z")));
        assert!(!node_released(&node_post("Tuesday, February 31, 2026 Security Releases", "2026-03-02T10:00:00Z")));
        assert!(node_released(&node_post("Friday, April 31, 2026 Security Releases", "2026-05-01T00:00:00Z")));
        assert!(!node_released(&node_post("Friday, January 32, 2026 Security Releases", "2026-12-01T00:00:00Z")));
    }

    #[test]
    fn a_wave_on_one_place_is_split_into_runs_of_at_most_the_cap_in_order() {
        assert_eq!(chunks_by_weight(&[1; 5], 2), [vec![0, 1], vec![2, 3], vec![4]]);
        assert_eq!(chunks_by_weight(&[1, 3, 1, 1], 3), [vec![0], vec![1], vec![2, 3]], "a case that is already a group counts for its advisories");
        assert_eq!(chunks_by_weight(&[5], 2), [vec![0]], "one heavier than the cap runs alone");
        assert!(chunks_by_weight(&[], 2).is_empty());
    }
}
