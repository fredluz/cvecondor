// Copyright 2026 The CVECondor Authors
// SPDX-License-Identifier: Apache-2.0

//! A passing fix pull request merges itself once it has sat long enough (`autoMerge.afterHours`, 24 by default:
//! a poisoned release is usually caught and pulled within a day). The responder opens the pull request and records
//! it, with its own build and test verdict, in a `cvecondor-pr` report block; every cycle the watcher decides for
//! each recorded pull request that is still open: merge, wait, fail (the user is told, once per head) or hold
//! (never merged, nothing failed: automatic merging is off, or no verdict was recorded).
//!
//! The clock starts when the watcher first sees a head commit: a commit's own date can be old (a rebase or a
//! cherry-pick keeps it), but a head the watcher has not seen before cannot have been pushed before it saw it, so
//! the wait is never shorter than `afterHours` since that push. A new push is a new head and restarts it.

use std::sync::LazyLock;

use anyhow::{Result, bail};
use jiff::Timestamp;
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use crate::config::{CollectorConfig, GithubCollector};
use crate::http::{Fetch, Request, Response};
use crate::name::{NAME, USER_AGENT};
use crate::state::glob_match;
use crate::util::{iso, parse_time};
use crate::watch::StatusReason;

pub const DEFAULT_AFTER_HOURS: f64 = 24.0;

/// `autoMerge` in the config: on by default.
#[derive(Debug, Clone, PartialEq)]
pub struct AutoMerge {
    pub enabled: bool,
    /// How long a head commit must have sat before the pull request merges.
    pub after_hours: f64,
    /// Repos (`owner/name` globs) whose pull requests are left to the user.
    pub except: Vec<String>,
    /// A token that may merge; absent: the token of the GitHub collector that covers the repo.
    pub token: Option<String>,
}

impl Default for AutoMerge {
    fn default() -> Self {
        Self { enabled: true, after_hours: DEFAULT_AFTER_HOURS, except: Vec::new(), token: None }
    }
}

impl AutoMerge {
    pub fn wait_ms(&self) -> i64 {
        (self.after_hours * 3_600_000.0) as i64
    }

    /// Whether this repo's pull requests may merge by themselves.
    pub fn allows(&self, repo: &str) -> bool {
        self.enabled && !self.except.iter().any(|pattern| glob_match(pattern, repo))
    }
}

/// What a step of the responder's own run found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Step {
    /// Passed; for tests: no failures beyond the base branch's.
    Ok,
    /// There is nothing to run (no build step, no tests).
    None,
    /// The build failed; for tests: failures the base branch does not have.
    Failed,
}

impl Step {
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "ok" => Some(Self::Ok),
            "none" => Some(Self::None),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// The responder's own run on the pull request, recorded in its `cvecondor-pr` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub build: Step,
    pub tests: Step,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrState {
    #[default]
    Open,
    Merged,
    /// Closed without merging.
    Closed,
}

impl PrState {
    fn is_open(&self) -> bool {
        *self == Self::Open
    }
}

/// A fix pull request the responder opened, and what the watcher knows about it.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PullRequest {
    pub url: String,
    /// Absent: the responder recorded none, and the pull request is never merged by itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    #[serde(skip_serializing_if = "PrState::is_open")]
    pub state: PrState,
    /// The head commit last seen, and when it was first seen: the start of the wait.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_seen_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    /// When the wait ends, while the pull request is passing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eligible_at: Option<String>,
    /// Why it will not merge by itself, in words: waits on the user.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
    /// The head the user was last told about: a failing head is told once.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alerted_head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merged_at: Option<String>,
}

impl PullRequest {
    pub fn new(url: impl Into<String>) -> Self {
        Self { url: url.into(), ..Self::default() }
    }

    /// The pull request in `owner/name#N` form.
    pub fn short(&self) -> String {
        parse_target(&self.url).map_or_else(|| self.url.clone(), |t| format!("{}/{}#{}", t.owner, t.repo, t.number))
    }
}

/// A state file written before verdicts held bare URLs.
#[derive(Deserialize)]
#[serde(untagged)]
enum Stored {
    Url(String),
    Full(PullRequest),
}

/// For `pullRequests` and `prs` in state files, which held URLs before pull requests carried a verdict.
pub fn lenient<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<Vec<PullRequest>>, D::Error> {
    Ok(Option::<Vec<Stored>>::deserialize(d)?.map(|list| {
        list.into_iter()
            .map(|s| match s {
                Stored::Url(url) => PullRequest::new(url),
                Stored::Full(pr) => pr,
            })
            .collect()
    }))
}

/// The fenced ```` ```<NAME>-pr ```` blocks of a report.
static PR_BLOCK: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"(?s)```{}-pr\s*\n(.*?)```", regex::escape(NAME))).expect("valid regex"));

fn step_of(v: Option<&Value>) -> Option<Step> {
    Step::parse(v.and_then(Value::as_str)?)
}

/// Pull requests the responder opened, from a fenced block tagged `<NAME>-pr`: one per line, a bare `https://…`
/// URL or `{"url": "…", "build": "ok", "tests": "ok"}`. `build` and `tests` are `ok`, `none` (nothing to run) or
/// `failed` (the build failed; test failures the base branch does not have). A line without both has no verdict.
pub fn parse_prs(report: &str) -> Vec<PullRequest> {
    let mut out: Vec<PullRequest> = Vec::new();
    for block in PR_BLOCK.captures_iter(report) {
        for line in block[1].split('\n') {
            let line = line.trim();
            let found = if line.starts_with("http://") || line.starts_with("https://") {
                Some(PullRequest::new(line))
            } else if line.starts_with('{') {
                serde_json::from_str::<Value>(line).ok().and_then(|v| {
                    let url = v.get("url").and_then(Value::as_str)?;
                    let verdict = step_of(v.get("build")).zip(step_of(v.get("tests"))).map(|(build, tests)| Verdict { build, tests });
                    Some(PullRequest { verdict, ..PullRequest::new(url) })
                })
            } else {
                None
            };
            let Some(pr) = found else { continue };
            match out.iter_mut().find(|p| p.url == pr.url) {
                Some(same) => *same = pr,
                None => out.push(pr),
            }
        }
    }
    out
}

/// The URLs of those still open.
pub fn open_urls(prs: &[PullRequest]) -> Vec<&str> {
    prs.iter().filter(|p| p.state == PrState::Open).map(|p| p.url.as_str()).collect()
}

/// What a case with open pull requests waits on: the user (some will not merge by themselves, with why), or the
/// merge itself. `None`: none is open.
pub fn waiting_on(prs: &[PullRequest]) -> Option<(StatusReason, String)> {
    let open: Vec<&PullRequest> = prs.iter().filter(|p| p.state == PrState::Open).collect();
    if open.is_empty() {
        return None;
    }
    let noun = |what: &str, many: bool| if many { format!("pull requests to {what} themselves") } else { format!("pull request to {what} itself") };
    let stuck: Vec<String> = open
        .iter()
        .filter_map(|p| match (&p.blocked, &p.verdict) {
            (Some(why), _) => Some(format!("{} ({why})", p.url)),
            (None, None) => Some(format!("{} (no build and test verdict was recorded)", p.url)),
            (None, Some(_)) => None,
        })
        .collect();
    if !stuck.is_empty() {
        return Some((StatusReason::User, format!("pull request{} to merge: {}", if stuck.len() == 1 { "" } else { "s" }, stuck.join("; "))));
    }
    let list: Vec<String> = open
        .iter()
        .map(|p| match &p.eligible_at {
            Some(at) => format!("{} (not before {at})", p.url),
            None => format!("{} (not checked yet)", p.url),
        })
        .collect();
    Some((StatusReason::Merge, format!("{}: {}", noun("merge", open.len() > 1), list.join("; "))))
}

// ---------- the decision ----------

/// What GitHub says about a pull request's checks on its head.
#[derive(Debug, Clone, PartialEq)]
pub enum Checks {
    /// The repo has none.
    None,
    Passing,
    Pending,
    Failing(Vec<String>),
}

/// What the decision reads off GitHub.
#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    pub draft: bool,
    pub head: String,
    pub title: String,
    /// `None`: GitHub has not worked it out yet.
    pub mergeable: Option<bool>,
    pub mergeable_state: String,
    pub checks: Checks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// Younger than `afterHours`.
    Age,
    Checks,
    /// GitHub has not yet worked out whether it merges cleanly.
    Mergeability,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    Merge,
    Wait(Why),
    /// It will not merge by itself and the user hears of it: CI red, new failures, a conflict, a draft.
    Fail(String),
    /// It will not merge by itself; nothing failed.
    Hold(String),
}

impl Decision {
    pub fn describe(&self) -> String {
        match self {
            Self::Merge => "would merge".to_string(),
            Self::Wait(Why::Age) => "would wait: it has not sat long enough".to_string(),
            Self::Wait(Why::Checks) => "would wait: its checks are still running".to_string(),
            Self::Wait(Why::Mergeability) => "would wait: GitHub has not worked out whether it merges cleanly".to_string(),
            Self::Fail(why) => format!("would not merge, and the user would be told: {why}"),
            Self::Hold(why) => format!("would not merge, and nothing would be told: {why}"),
        }
    }
}

static ADVISORY_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(CVE-[0-9]{4}-[0-9]{4,}|GHSA(-[0-9a-z]{4}){3}|PYSEC-[0-9]{4}-[0-9]+|RUSTSEC-[0-9]{4}-[0-9]{4}|GO-[0-9]{4}-[0-9]+|OSV-[0-9]{4}-[0-9]+)\b")
        .expect("valid regex")
});

/// Merge, wait, fail or hold, at this moment, for a pull request that is open. `seen`: when this head was first seen.
pub fn decide(facts: &Facts, verdict: Option<Verdict>, seen: Timestamp, now: Timestamp, wait_ms: i64) -> Decision {
    if facts.draft {
        return Decision::Fail("it is still a draft".to_string());
    }
    if facts.mergeable == Some(false) || facts.mergeable_state == "dirty" {
        return Decision::Fail("it conflicts with the base branch".to_string());
    }
    if let Checks::Failing(names) = &facts.checks {
        return Decision::Fail(format!("CI is red: {}", names.join(", ")));
    }
    match verdict {
        Some(Verdict { build: Step::Failed, .. }) => return Decision::Fail("the responder's build failed".to_string()),
        Some(Verdict { tests: Step::Failed, .. }) => return Decision::Fail("the responder found test failures the base branch does not have".to_string()),
        Some(_) => {}
        None => return Decision::Hold("no build and test verdict was recorded".to_string()),
    }
    if ADVISORY_ID.is_match(&facts.title) {
        return Decision::Hold("its title names an advisory, and the merge commit would carry it".to_string());
    }
    if now.as_millisecond() < seen.as_millisecond().saturating_add(wait_ms) {
        return Decision::Wait(Why::Age);
    }
    if facts.checks == Checks::Pending {
        return Decision::Wait(Why::Checks);
    }
    if facts.mergeable.is_none() || facts.mergeable_state == "unknown" {
        return Decision::Wait(Why::Mergeability);
    }
    match facts.mergeable_state.as_str() {
        "blocked" => Decision::Fail("the repo's rules block the merge (a required review or check?)".to_string()),
        "behind" => Decision::Fail("the branch is behind its base and the repo's rules require it up to date".to_string()),
        "unstable" => Decision::Fail("GitHub reports a failing check".to_string()),
        _ => Decision::Merge,
    }
}

// ---------- GitHub ----------

#[derive(Debug, PartialEq)]
struct Target {
    host: String,
    owner: String,
    repo: String,
    number: u64,
}

/// `https://<host>/<owner>/<repo>/pull/<N>`, anything after the number (`/files`, a query) ignored.
fn parse_target(url: &str) -> Option<Target> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    let rest = rest.split(['?', '#']).next()?;
    let mut parts = rest.split('/');
    let host = parts.next().filter(|h| !h.is_empty())?;
    let (owner, repo, kind, number) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if kind != "pull" || owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some(Target { host: host.to_lowercase(), owner: owner.to_string(), repo: repo.to_string(), number: number.parse().ok()? })
}

/// The API address and token to use for a repo on `host`: the one `autoMerge.token` names, or the covering GitHub
/// collector's. `None`: nothing covers it.
fn access(settings: &AutoMerge, collectors: &[CollectorConfig], host: &str, repo_path: &str) -> Option<(String, String)> {
    let covers = |c: &GithubCollector| {
        let web = c.api_url.strip_prefix("https://").or_else(|| c.api_url.strip_prefix("http://")).unwrap_or(&c.api_url);
        let api_host = web.split('/').next().unwrap_or("").to_lowercase();
        let same_host = api_host == host || api_host.strip_prefix("api.") == Some(host);
        same_host && (c.repos.is_empty() || c.repos.iter().any(|p| glob_match(p, repo_path))) && !c.exclude.iter().any(|p| glob_match(p, repo_path))
    };
    let collector = collectors
        .iter()
        .filter_map(|c| match c {
            CollectorConfig::Github(g) => Some(g),
            _ => None,
        })
        .find(|g| covers(g));
    let token = settings.token.clone().or_else(|| collector.map(|c| c.token.clone()))?;
    let base = match collector {
        Some(c) => c.api_url.clone(),
        None if host == "github.com" => "https://api.github.com".to_string(),
        None => return None,
    };
    Some((base, token))
}

struct Client<'a> {
    fetch: &'a dyn Fetch,
    base: String,
    token: String,
}

impl Client<'_> {
    fn call(&self, request: Request) -> Result<Response> {
        let url = format!("{}{}", self.base, request.url);
        let request = Request { url, ..request }
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header("User-Agent", USER_AGENT);
        let method = request.method.clone();
        let path = request.url.strip_prefix(&self.base).unwrap_or(&request.url).split('?').next().unwrap_or("").to_string();
        let res = self.fetch.fetch(request)?;
        if res.status == 429 || (res.status == 403 && res.header("x-ratelimit-remaining") == Some("0")) {
            bail!("{method} {path}: GitHub API rate limit reached");
        }
        Ok(res)
    }

    fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let res = self.call(Request::get(path))?;
        if !res.ok() {
            let hint = if matches!(res.status, 403 | 404) { " (can the token read pull requests, checks and statuses here?)" } else { "" };
            bail!("GET {}: HTTP {}{hint}", path.split('?').next().unwrap_or(path), res.status);
        }
        res.json()
    }
}

#[derive(Deserialize)]
struct Head {
    sha: String,
}

#[derive(Deserialize)]
struct PullBody {
    state: String,
    #[serde(default)]
    merged: bool,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    mergeable: Option<bool>,
    #[serde(default)]
    mergeable_state: String,
    #[serde(default)]
    title: String,
    head: Head,
}

#[derive(Deserialize)]
struct CheckRun {
    name: String,
    status: String,
    #[serde(default)]
    conclusion: Option<String>,
}

#[derive(Deserialize)]
struct CheckRuns {
    #[serde(default)]
    total_count: usize,
    #[serde(default)]
    check_runs: Vec<CheckRun>,
}

#[derive(Deserialize)]
struct StatusEntry {
    context: String,
    state: String,
}

#[derive(Deserialize)]
struct CombinedStatus {
    #[serde(default)]
    state: String,
    #[serde(default)]
    total_count: usize,
    #[serde(default)]
    statuses: Vec<StatusEntry>,
}

/// Every check run and commit status on `sha`: red if any is, pending if any still runs (or could not be read in
/// full), else passing; none at all is `None`. Whatever is not seen never counts as passing.
fn checks_of(client: &Client, repo: &str, sha: &str) -> Result<Checks> {
    let (mut failing, mut pending, mut seen) = (Vec::new(), false, 0usize);
    let (mut page, mut total) = (1, 0usize);
    loop {
        let runs: CheckRuns = client.get(&format!("{repo}/commits/{sha}/check-runs?per_page=100&page={page}"))?;
        total = total.max(runs.total_count);
        let got = runs.check_runs.len();
        for run in runs.check_runs {
            seen += 1;
            if run.status != "completed" {
                pending = true;
            } else if !matches!(run.conclusion.as_deref(), Some("success" | "neutral" | "skipped")) {
                failing.push(run.name);
            }
        }
        if got == 0 || seen >= total || page >= 10 {
            break;
        }
        page += 1;
    }
    // Runs GitHub counts but this did not read (a long list, a short page): wait rather than guess.
    pending |= seen < total;
    // The commit statuses by GitHub's own aggregate, which covers every context, not only the first page.
    let status: CombinedStatus = client.get(&format!("{repo}/commits/{sha}/status?per_page=100"))?;
    if status.total_count > 0 {
        seen += status.total_count;
        match status.state.as_str() {
            "success" => {}
            "pending" => pending = true,
            _ => {
                let named: Vec<String> = status.statuses.into_iter().filter(|e| e.state != "success" && e.state != "pending").map(|e| e.context).collect();
                failing.extend(if named.is_empty() { vec!["a commit status".to_string()] } else { named });
            }
        }
    }
    Ok(if !failing.is_empty() {
        Checks::Failing(failing)
    } else if pending {
        Checks::Pending
    } else if seen == 0 {
        Checks::None
    } else {
        Checks::Passing
    })
}

/// What merging came to.
#[derive(Debug, PartialEq)]
enum Merging {
    Merged,
    /// The head moved since it was read: the next look decides again.
    Raced,
    Refused(String),
}

#[derive(Deserialize)]
struct RepoBody {
    #[serde(default)]
    allow_squash_merge: Option<bool>,
    #[serde(default)]
    allow_merge_commit: Option<bool>,
}

/// Squash where the repo allows it, else a merge commit, else a rebase. The commit carries the pull request's title
/// (a plain "Bump <package> to <version>", checked in `decide`) and nothing else.
fn merge(client: &Client, repo: &str, number: u64, facts: &Facts) -> Result<Merging> {
    let settings: RepoBody = client.get(repo)?;
    let method = if settings.allow_squash_merge != Some(false) {
        "squash"
    } else if settings.allow_merge_commit != Some(false) {
        "merge"
    } else {
        "rebase"
    };
    let mut body = json!({ "sha": facts.head, "merge_method": method });
    if method == "squash" {
        body["commit_title"] = json!(format!("{} (#{number})", facts.title.trim()));
        body["commit_message"] = json!("");
    }
    let request = Request { method: "PUT".to_string(), body: Some(serde_json::to_vec(&body)?), ..Request::get(format!("{repo}/pulls/{number}/merge")) }
        .header("Content-Type", "application/json");
    let res = client.call(request)?;
    if res.ok() {
        return Ok(Merging::Merged);
    }
    if res.status == 409 {
        return Ok(Merging::Raced);
    }
    let message = res.json::<Value>().ok().and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_string)).unwrap_or_default();
    let hint = if matches!(res.status, 403 | 404) { " (the token needs write access to Contents and Pull requests here)" } else { "" };
    Ok(Merging::Refused(format!(
        "GitHub refused the merge: HTTP {}{}{hint}",
        res.status,
        if message.is_empty() { String::new() } else { format!(", {message}") }
    )))
}

/// The one line for a pull request that fails: told once per head.
#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    pub head: String,
    pub reason: String,
}

fn blocked(pr: &mut PullRequest, why: impl Into<String>) {
    pr.blocked = Some(why.into());
    pr.eligible_at = None;
}

/// What a look at a pull request came to.
#[derive(Debug, Default)]
pub struct Seen {
    /// A failing head the user has not been told about.
    pub alert: Option<Alert>,
    /// What was decided; `None` when it was settled before deciding (merged or closed by someone, automatic merging
    /// off, no token).
    pub decision: Option<Decision>,
}

/// Looks at one pull request now and does what the decision says, recording it on the pull request: merged, closed,
/// when it becomes eligible, why it will not merge by itself. A failing head comes back as an `Alert` the caller
/// sends and then records in `alerted_head`. An error (the network, GitHub refusing a read) changes nothing.
/// `dry_run`: everything is read, nothing is merged (a `Merge` decision comes back as it is).
pub fn evaluate(fetch: &dyn Fetch, settings: &AutoMerge, collectors: &[CollectorConfig], pr: &mut PullRequest, now: Timestamp, dry_run: bool) -> Result<Seen> {
    let settled = Seen::default;
    if pr.state != PrState::Open {
        return Ok(settled());
    }
    let Some(target) = parse_target(&pr.url) else {
        blocked(pr, "not a GitHub pull request address");
        return Ok(settled());
    };
    let repo_path = format!("{}/{}", target.owner, target.repo);
    let Some((base, token)) = access(settings, collectors, &target.host, &repo_path) else {
        blocked(pr, format!("no GitHub token is set up for {repo_path}"));
        return Ok(settled());
    };
    let client = Client { fetch, base, token };
    let api = format!("/repos/{repo_path}");
    let body: PullBody = client.get(&format!("{api}/pulls/{}", target.number))?;
    pr.checked_at = Some(iso(now));
    if body.merged || body.state != "open" {
        pr.state = if body.merged { PrState::Merged } else { PrState::Closed };
        if body.merged {
            pr.merged_at.get_or_insert_with(|| iso(now));
        }
        pr.blocked = None;
        pr.eligible_at = None;
        return Ok(settled());
    }
    if pr.head.as_deref() != Some(body.head.sha.as_str()) {
        pr.head = Some(body.head.sha.clone());
        pr.head_seen_at = Some(iso(now));
        pr.eligible_at = None;
    }
    let seen = pr.head_seen_at.as_deref().and_then(parse_time).unwrap_or(now);
    if !settings.enabled {
        blocked(pr, "automatic merging is off");
        return Ok(settled());
    }
    if !settings.allows(&repo_path) {
        blocked(pr, format!("automatic merging is off for {repo_path}"));
        return Ok(settled());
    }
    let checks = if body.draft { Checks::None } else { checks_of(&client, &api, &body.head.sha)? };
    let facts =
        Facts { draft: body.draft, head: body.head.sha.clone(), title: body.title, mergeable: body.mergeable, mergeable_state: body.mergeable_state, checks };
    let eligible = iso(Timestamp::from_millisecond(seen.as_millisecond().saturating_add(settings.wait_ms()))?);
    // A dry run does not count the age: it says what else would stop the merge.
    let counted = if dry_run { Timestamp::from_millisecond(now.as_millisecond().saturating_sub(settings.wait_ms()))? } else { seen };
    let decision = match decide(&facts, pr.verdict, counted, now, settings.wait_ms()) {
        Decision::Merge if !dry_run => match merge(&client, &api, target.number, &facts)? {
            Merging::Merged => {
                pr.state = PrState::Merged;
                pr.merged_at = Some(iso(now));
                pr.blocked = None;
                pr.eligible_at = None;
                return Ok(Seen { alert: None, decision: Some(Decision::Merge) });
            }
            Merging::Raced => Decision::Wait(Why::Age),
            Merging::Refused(why) => Decision::Fail(why),
        },
        other => other,
    };
    pr.blocked = None;
    pr.eligible_at = None;
    let mut alert = None;
    match &decision {
        Decision::Wait(_) => pr.eligible_at = Some(eligible),
        Decision::Hold(why) => blocked(pr, why.as_str()),
        Decision::Fail(reason) => {
            blocked(pr, reason.as_str());
            if pr.alerted_head.as_deref() != Some(facts.head.as_str()) {
                alert = Some(Alert { head: facts.head, reason: reason.clone() });
            }
        }
        // Dry run only: carried out otherwise.
        Decision::Merge => {}
    }
    Ok(Seen { alert, decision: Some(decision) })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = 3_600_000;

    fn t(s: &str) -> Timestamp {
        parse_time(s).expect("a time")
    }

    fn facts() -> Facts {
        Facts {
            draft: false,
            head: "abc".to_string(),
            title: "Bump left-pad to 1.0.1".to_string(),
            mergeable: Some(true),
            mergeable_state: "clean".to_string(),
            checks: Checks::Passing,
        }
    }

    const OK: Option<Verdict> = Some(Verdict { build: Step::Ok, tests: Step::Ok });

    /// A head first seen at 10:00; decided at `now` with the default 24 hours.
    fn at(facts: &Facts, verdict: Option<Verdict>, now: &str) -> Decision {
        decide(facts, verdict, t("2026-12-01T10:00:00Z"), t(now), 24 * HOUR)
    }

    #[test]
    fn a_passing_pull_request_waits_out_its_age_and_then_merges() {
        assert_eq!(at(&facts(), OK, "2026-12-02T09:59:59Z"), Decision::Wait(Why::Age));
        assert_eq!(at(&facts(), OK, "2026-12-02T10:00:00Z"), Decision::Merge);
        assert_eq!(at(&facts(), OK, "2026-12-09T10:00:00Z"), Decision::Merge);
    }

    #[test]
    fn a_new_push_restarts_the_clock() {
        // The same pull request, its head replaced at 09:00 the next day: 23 hours since the new head was seen.
        let now = t("2026-12-02T10:00:00Z");
        assert_eq!(decide(&facts(), OK, t("2026-12-02T09:00:00Z"), now, 24 * HOUR), Decision::Wait(Why::Age));
        assert_eq!(decide(&facts(), OK, t("2026-12-01T10:00:00Z"), now, 24 * HOUR), Decision::Merge);
    }

    #[test]
    fn the_wait_is_configurable() {
        let now = t("2026-12-01T13:00:00Z");
        assert_eq!(decide(&facts(), OK, t("2026-12-01T10:00:00Z"), now, 2 * HOUR), Decision::Merge);
        assert_eq!(decide(&facts(), OK, t("2026-12-01T10:00:00Z"), now, 4 * HOUR), Decision::Wait(Why::Age));
        assert_eq!(decide(&facts(), OK, t("2026-12-01T13:00:00Z"), now, 0), Decision::Merge);
    }

    #[test]
    fn a_draft_fails_however_old() {
        let draft = Facts { draft: true, ..facts() };
        assert!(matches!(at(&draft, OK, "2026-12-09T10:00:00Z"), Decision::Fail(why) if why.contains("draft")));
        assert!(matches!(at(&draft, OK, "2026-12-01T10:01:00Z"), Decision::Fail(_)), "told at once, not after the wait");
    }

    #[test]
    fn a_conflict_fails() {
        for conflicted in [Facts { mergeable: Some(false), ..facts() }, Facts { mergeable_state: "dirty".to_string(), ..facts() }] {
            assert!(matches!(at(&conflicted, OK, "2026-12-09T10:00:00Z"), Decision::Fail(why) if why.contains("conflict")));
        }
    }

    #[test]
    fn red_checks_fail_green_pass_pending_wait_and_none_pass() {
        let late = "2026-12-09T10:00:00Z";
        let red = Facts { checks: Checks::Failing(vec!["build".to_string(), "lint".to_string()]), ..facts() };
        assert_eq!(at(&red, OK, late), Decision::Fail("CI is red: build, lint".to_string()));
        assert!(matches!(at(&red, OK, "2026-12-01T10:01:00Z"), Decision::Fail(_)), "red is told before the wait is over");
        assert_eq!(at(&Facts { checks: Checks::Passing, ..facts() }, OK, late), Decision::Merge);
        assert_eq!(at(&Facts { checks: Checks::None, ..facts() }, OK, late), Decision::Merge, "a repo with no checks passes");
        assert_eq!(at(&Facts { checks: Checks::Pending, ..facts() }, OK, late), Decision::Wait(Why::Checks));
    }

    #[test]
    fn the_responders_verdict_decides_too() {
        let late = "2026-12-09T10:00:00Z";
        let with = |build, tests| Some(Verdict { build, tests });
        assert_eq!(at(&facts(), None, late), Decision::Hold("no build and test verdict was recorded".to_string()), "no verdict is never merged blindly");
        assert!(matches!(at(&facts(), with(Step::Failed, Step::Ok), late), Decision::Fail(why) if why.contains("build failed")));
        assert!(matches!(at(&facts(), with(Step::Ok, Step::Failed), late), Decision::Fail(why) if why.contains("test failures")));
        assert_eq!(at(&facts(), with(Step::None, Step::None), late), Decision::Merge, "nothing to build or test is not a failure");
        assert_eq!(at(&facts(), with(Step::Ok, Step::None), late), Decision::Merge);
    }

    #[test]
    fn what_github_has_not_worked_out_yet_waits() {
        let late = "2026-12-09T10:00:00Z";
        assert_eq!(at(&Facts { mergeable: None, ..facts() }, OK, late), Decision::Wait(Why::Mergeability));
        assert_eq!(at(&Facts { mergeable: None, mergeable_state: "unknown".to_string(), ..facts() }, OK, late), Decision::Wait(Why::Mergeability));
    }

    #[test]
    fn rules_that_block_the_merge_fail() {
        let late = "2026-12-09T10:00:00Z";
        for state in ["blocked", "behind", "unstable"] {
            let blocked = Facts { mergeable_state: state.to_string(), ..facts() };
            assert!(matches!(at(&blocked, OK, late), Decision::Fail(_)), "{state}");
        }
        assert_eq!(at(&Facts { mergeable_state: "has_hooks".to_string(), ..facts() }, OK, late), Decision::Merge);
    }

    #[test]
    fn a_title_that_names_an_advisory_is_held() {
        let late = "2026-12-09T10:00:00Z";
        for title in ["Fix CVE-2026-1234 in left-pad", "Bump left-pad (GHSA-abcd-ef12-3456)", "bump x, see rustsec-2026-0001"] {
            let named = Facts { title: title.to_string(), ..facts() };
            assert!(matches!(at(&named, OK, late), Decision::Hold(_)), "{title}");
        }
    }

    #[test]
    fn per_repo_off_and_the_global_switch() {
        let on = AutoMerge::default();
        assert!(on.allows("acme/api"));
        let some = AutoMerge { except: vec!["acme/legacy*".to_string()], ..AutoMerge::default() };
        assert!(some.allows("acme/api") && !some.allows("Acme/Legacy-shop"));
        assert!(!AutoMerge { enabled: false, ..AutoMerge::default() }.allows("acme/api"));
        assert_eq!(on.wait_ms(), 24 * HOUR);
    }

    /// GitHub's answers for one commit: check-run pages (a page per entry), and the combined status.
    fn checks_from(pages: Vec<Value>, status: Value) -> Checks {
        let fetch = move |req: Request| -> Result<Response> {
            let body = if req.url.contains("/check-runs") {
                let page: usize = req.url.rsplit("page=").next().and_then(|p| p.parse().ok()).unwrap_or(1);
                pages.get(page - 1).cloned().unwrap_or_else(|| json!({ "total_count": 0, "check_runs": [] }))
            } else {
                status.clone()
            };
            Ok(Response { status: 200, headers: Vec::new(), body: body.to_string().into_bytes() })
        };
        let client = Client { fetch: &fetch, base: "https://api.example.test".to_string(), token: "t".to_string() };
        checks_of(&client, "/repos/acme/api", "abc").expect("reads")
    }

    fn runs(n: usize, total: usize) -> Value {
        json!({ "total_count": total, "check_runs": (0..n).map(|i| json!({ "name": format!("job{i}"), "status": "completed", "conclusion": "success" })).collect::<Vec<_>>() })
    }

    #[test]
    fn checks_that_were_not_all_read_are_never_taken_as_passing() {
        let none = json!({ "state": "pending", "total_count": 0, "statuses": [] });
        assert_eq!(checks_from(vec![runs(100, 100)], none.clone()), Checks::Passing);
        assert_eq!(checks_from(vec![runs(100, 250), runs(100, 250), runs(50, 250)], none.clone()), Checks::Passing, "pages are followed");
        assert_eq!(checks_from(vec![runs(100, 250)], none.clone()), Checks::Pending, "a short read waits");
        assert_eq!(checks_from(vec![json!({ "total_count": 0, "check_runs": [] })], none), Checks::None);
        // More statuses than one page shows: the aggregate decides, so an unseen red context still blocks.
        let first_page_green = |state: &str| json!({ "state": state, "total_count": 130, "statuses": [{ "context": "ci/a", "state": "success" }] });
        assert_eq!(checks_from(vec![runs(1, 1)], first_page_green("failure")), Checks::Failing(vec!["a commit status".to_string()]));
        assert_eq!(checks_from(vec![runs(1, 1)], first_page_green("pending")), Checks::Pending);
        assert_eq!(checks_from(vec![runs(1, 1)], first_page_green("success")), Checks::Passing);
        let named =
            json!({ "state": "failure", "total_count": 2, "statuses": [{ "context": "ci/a", "state": "success" }, { "context": "ci/b", "state": "error" }] });
        assert_eq!(checks_from(vec![runs(0, 0)], named), Checks::Failing(vec!["ci/b".to_string()]));
    }

    #[test]
    fn the_report_block_carries_the_verdict() {
        let report = "## Message\nx\n\n```cvecondor-pr\nhttps://github.com/acme/api/pull/42\n{\"url\": \"https://github.com/acme/web/pull/7\", \"build\": \"ok\", \"tests\": \"none\"}\n{\"url\": \"https://github.com/acme/app/pull/9\", \"build\": \"failed\", \"tests\": \"ok\"}\n{\"url\": \"https://github.com/acme/half/pull/1\", \"build\": \"ok\"}\n{\"url\": \"https://github.com/acme/odd/pull/2\", \"build\": \"fine\", \"tests\": \"ok\"}\nnot a pull request\n{\"build\": \"ok\", \"tests\": \"ok\"}\n```\n\n```json\n{\"url\": \"https://github.com/acme/other/pull/3\"}\n```\n";
        let prs = parse_prs(report);
        let seen: Vec<(&str, Option<Verdict>)> = prs.iter().map(|p| (p.url.as_str(), p.verdict)).collect();
        assert_eq!(
            seen,
            [
                ("https://github.com/acme/api/pull/42", None),
                ("https://github.com/acme/web/pull/7", Some(Verdict { build: Step::Ok, tests: Step::None })),
                ("https://github.com/acme/app/pull/9", Some(Verdict { build: Step::Failed, tests: Step::Ok })),
                ("https://github.com/acme/half/pull/1", None),
                ("https://github.com/acme/odd/pull/2", None),
            ]
        );
        assert_eq!(
            parse_prs("```cvecondor-pr\nhttps://x.test/a/b/pull/1\n{\"url\": \"https://x.test/a/b/pull/1\", \"build\": \"ok\", \"tests\": \"ok\"}\n```")[0]
                .verdict,
            OK
        );
    }

    #[test]
    fn state_files_from_before_verdicts_still_load() {
        let old: Option<Vec<PullRequest>> = lenient(&mut serde_json::Deserializer::from_str(
            r#"["https://github.com/acme/api/pull/42", {"url": "https://github.com/acme/web/pull/7", "state": "merged"}]"#,
        ))
        .expect("loads");
        let old = old.expect("a list");
        assert_eq!(old[0], PullRequest::new("https://github.com/acme/api/pull/42"));
        assert_eq!((old[1].state, old[1].url.as_str()), (PrState::Merged, "https://github.com/acme/web/pull/7"));
    }

    #[test]
    fn an_address_names_its_repo_and_number() {
        let target = parse_target("https://github.com/acme/api/pull/42/files?x=1#top").expect("parses");
        assert_eq!(target, Target { host: "github.com".into(), owner: "acme".into(), repo: "api".into(), number: 42 });
        assert!(parse_target("https://github.com/acme/api/issues/42").is_none());
        assert!(parse_target("https://github.com/acme/api/pull/x").is_none());
        assert!(parse_target("acme/api#42").is_none());
        assert_eq!(PullRequest::new("https://github.com/acme/api/pull/42").short(), "acme/api#42");
    }

    #[test]
    fn what_a_case_waits_on_follows_its_pull_requests() {
        let mut passing = PullRequest { verdict: OK, ..PullRequest::new("https://github.com/acme/api/pull/42") };
        assert!(waiting_on(&[]).is_none());
        let (reason, detail) = waiting_on(std::slice::from_ref(&passing)).expect("open");
        assert_eq!((reason, detail.as_str()), (StatusReason::Merge, "pull request to merge itself: https://github.com/acme/api/pull/42 (not checked yet)"));
        passing.eligible_at = Some("2026-12-02T10:00:00.000Z".to_string());
        assert!(waiting_on(std::slice::from_ref(&passing)).expect("open").1.ends_with("(not before 2026-12-02T10:00:00.000Z)"));
        let failing = PullRequest { blocked: Some("CI is red: build".to_string()), ..passing.clone() };
        let (reason, detail) = waiting_on(&[passing.clone(), failing]).expect("open");
        assert_eq!(reason, StatusReason::User);
        assert!(detail.contains("(CI is red: build)"), "{detail}");
        let bare = PullRequest::new("https://github.com/acme/api/pull/43");
        assert_eq!(waiting_on(&[bare]).expect("open").0, StatusReason::User, "no verdict waits on the user");
        let merged = PullRequest { state: PrState::Merged, ..passing };
        assert!(waiting_on(&[merged]).is_none(), "a merged pull request waits on nothing");
    }
}
