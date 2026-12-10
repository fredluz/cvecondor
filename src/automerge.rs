// Copyright 2026 The CVECondor Authors
// SPDX-License-Identifier: Apache-2.0

//! A passing fix pull request merges itself once every package and image version it moves to was published at least
//! `autoMerge.minReleaseAgeHours` ago (24 by default: a poisoned release is usually caught and pulled within a day).
//! The responder opens the pull request and records it, with its own build and test verdict, in a `cvecondor-pr`
//! report block; every cycle the watcher decides for each recorded pull request that is still open: merge, wait, fail
//! (the user is told, once per head) or hold (never merged, nothing failed: automatic merging is off, or no verdict
//! was recorded).
//!
//! The watcher does not trust the responder's choice of versions: it reads the versions the pull request moves to
//! from its own files and asks each one's registry when it was published (`releases.rs`). The pull request's own
//! age does not matter: a passing pull request whose releases are all old enough merges at the next look.

use std::sync::LazyLock;

use anyhow::{Result, bail};
use jiff::Timestamp;
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use crate::config::{CollectorConfig, GithubCollector};
use crate::http::{Fetch, Request, Response};
use crate::name::{NAME, USER_AGENT};
use crate::releases::{self, Age, Registries, Release, Releases, hours_text};
use crate::state::glob_match;
use crate::util::iso;
use crate::watch::StatusReason;

pub const DEFAULT_MIN_RELEASE_AGE_HOURS: f64 = 24.0;

/// `autoMerge` in the config: on by default.
#[derive(Debug, Clone, PartialEq)]
pub struct AutoMerge {
    pub enabled: bool,
    /// How old every release a pull request moves to must be before it merges. Also what the responder is told to
    /// choose, and what a fix the case waits for must be.
    pub min_release_age_hours: f64,
    /// Repos (`owner/name` globs) whose pull requests are left to the user.
    pub except: Vec<String>,
    /// A token that may merge; absent: the token of the GitHub collector that covers the repo.
    pub token: Option<String>,
}

impl Default for AutoMerge {
    fn default() -> Self {
        Self { enabled: true, min_release_age_hours: DEFAULT_MIN_RELEASE_AGE_HOURS, except: Vec::new(), token: None }
    }
}

impl AutoMerge {
    pub fn min_age_ms(&self) -> i64 {
        (self.min_release_age_hours * 3_600_000.0) as i64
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
    /// The head commit last seen: what was checked, and what a merge names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    /// The versions it moves to at that head, with their publish times (`releases.rs`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub releases: Option<Releases>,
    /// When the releases it moves to are old enough, while it is waiting on that.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eligible_at: Option<String>,
    /// What a passing pull request is waiting for, in words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiting: Option<String>,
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

    /// The repository it is in, as `owner/name` (lowercase, how GitHub compares them).
    pub fn repo_path(&self) -> Option<String> {
        parse_target(&self.url).map(|t| format!("{}/{}", t.owner, t.repo).to_lowercase())
    }
}

/// A state file written before verdicts held bare URLs.
#[derive(Deserialize)]
#[serde(untagged)]
enum Stored {
    Url(String),
    Full(Box<PullRequest>),
}

/// For `pullRequests` and `prs` in state files, which held URLs before pull requests carried a verdict.
pub fn lenient<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<Vec<PullRequest>>, D::Error> {
    Ok(Option::<Vec<Stored>>::deserialize(d)?.map(|list| {
        list.into_iter()
            .map(|s| match s {
                Stored::Url(url) => PullRequest::new(url),
                Stored::Full(pr) => *pr,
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
        .map(|p| match &p.waiting {
            Some(what) => format!("{} ({what})", p.url),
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// A release it moves to is younger than `minReleaseAgeHours`; it turns old enough at `until`.
    Release {
        until: Timestamp,
        what: String,
    },
    Checks,
    /// GitHub has not yet worked out whether it merges cleanly.
    Mergeability,
    /// The head moved while merging: the next look decides again.
    Pushed,
}

impl Why {
    /// For `status`: what the pull request is waiting for.
    fn text(&self, min_hours: f64) -> String {
        match self {
            Self::Release { until, what } => format!("{what} is under {} old; not before {}", hours_text(min_hours), iso(*until)),
            Self::Checks => "its checks are still running".to_string(),
            Self::Mergeability => "GitHub has not worked out whether it merges cleanly".to_string(),
            Self::Pushed => "it was pushed to while merging; looked at again next time".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    Merge,
    Wait(Why),
    /// It will not merge by itself and the user hears of it: CI red, new failures, a conflict, a draft, a release
    /// whose age cannot be established.
    Fail(String),
    /// It will not merge by itself; nothing failed.
    Hold(String),
}

impl Decision {
    pub fn describe(&self, min_hours: f64) -> String {
        match self {
            Self::Merge => "would merge".to_string(),
            Self::Wait(why) => format!("would wait: {}", why.text(min_hours)),
            Self::Fail(why) => format!("would not merge, and the user would be told: {why}"),
            Self::Hold(why) => format!("would not merge, and nothing would be told: {why}"),
        }
    }
}

static ADVISORY_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(CVE-[0-9]{4}-[0-9]{4,}|GHSA(-[0-9a-z]{4}){3}|PYSEC-[0-9]{4}-[0-9]+|RUSTSEC-[0-9]{4}-[0-9]{4}|GO-[0-9]{4}-[0-9]+|OSV-[0-9]{4}-[0-9]+)\b")
        .expect("valid regex")
});

/// Merge, wait, fail or hold, at this moment, for a pull request that is open. `age` says whether every release it
/// moves to is old enough; it is asked only once nothing cheaper has decided (it reads files and registries).
pub fn decide(facts: &Facts, verdict: Option<Verdict>, age: impl FnOnce() -> Result<Age>) -> Result<Decision> {
    if facts.draft {
        return Ok(Decision::Fail("it is still a draft".to_string()));
    }
    if facts.mergeable == Some(false) || facts.mergeable_state == "dirty" {
        return Ok(Decision::Fail("it conflicts with the base branch".to_string()));
    }
    if let Checks::Failing(names) = &facts.checks {
        return Ok(Decision::Fail(format!("CI is red: {}", names.join(", "))));
    }
    match verdict {
        Some(Verdict { build: Step::Failed, .. }) => return Ok(Decision::Fail("the responder's build failed".to_string())),
        Some(Verdict { tests: Step::Failed, .. }) => return Ok(Decision::Fail("the responder found test failures the base branch does not have".to_string())),
        Some(_) => {}
        None => return Ok(Decision::Hold("no build and test verdict was recorded".to_string())),
    }
    if ADVISORY_ID.is_match(&facts.title) {
        return Ok(Decision::Hold("its title names an advisory, and the merge commit would carry it".to_string()));
    }
    match age()? {
        Age::Old => {}
        Age::Younger { until, what } => return Ok(Decision::Wait(Why::Release { until, what })),
        Age::Unread(why) => return Ok(Decision::Fail(why)),
    }
    if facts.checks == Checks::Pending {
        return Ok(Decision::Wait(Why::Checks));
    }
    if facts.mergeable.is_none() || facts.mergeable_state == "unknown" {
        return Ok(Decision::Wait(Why::Mergeability));
    }
    Ok(match facts.mergeable_state.as_str() {
        "blocked" => Decision::Fail("the repo's rules block the merge (a required review or check?)".to_string()),
        "behind" => Decision::Fail("the branch is behind its base and the repo's rules require it up to date".to_string()),
        "unstable" => Decision::Fail("GitHub reports a failing check".to_string()),
        _ => Decision::Merge,
    })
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

pub struct Client<'a> {
    fetch: &'a dyn Fetch,
    base: String,
    token: String,
}

impl Client<'_> {
    fn call(&self, request: Request) -> Result<Response> {
        let url = format!("{}{}", self.base, request.url);
        let mut request = Request { url, ..request }
            .header("Authorization", format!("Bearer {}", self.token))
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header("User-Agent", USER_AGENT);
        if !request.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept")) {
            request = request.header("Accept", "application/vnd.github+json");
        }
        let method = request.method.clone();
        let path = request.url.strip_prefix(&self.base).unwrap_or(&request.url).split('?').next().unwrap_or("").to_string();
        let res = self.fetch.fetch(request)?;
        if res.status == 429 || (res.status == 403 && res.header("x-ratelimit-remaining") == Some("0")) {
            bail!("{method} {path}: GitHub API rate limit reached");
        }
        Ok(res)
    }

    pub(crate) fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let res = self.call(Request::get(path))?;
        if !res.ok() {
            let hint = if matches!(res.status, 403 | 404) { " (can the token read pull requests, checks and statuses here?)" } else { "" };
            bail!("GET {}: HTTP {}{hint}", path.split('?').next().unwrap_or(path), res.status);
        }
        res.json()
    }

    /// A file's text. `None`: there is no such file at that commit.
    pub(crate) fn raw(&self, path: &str) -> Result<Option<String>> {
        let res = self.call(Request::get(path).header("Accept", "application/vnd.github.raw+json"))?;
        if res.status == 404 {
            return Ok(None);
        }
        if !res.ok() {
            bail!("GET {}: HTTP {} (can the token read the repo's contents?)", path.split('?').next().unwrap_or(path), res.status);
        }
        Ok(Some(res.text()))
    }
}

#[derive(Deserialize, Default)]
struct Head {
    #[serde(default)]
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
    #[serde(default)]
    base: Head,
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

/// A pull request that is no longer open, as GitHub says: merged, or closed without a merge.
fn record_ended(pr: &mut PullRequest, body: &PullBody, now: Timestamp) {
    pr.state = if body.merged { PrState::Merged } else { PrState::Closed };
    if body.merged {
        pr.merged_at.get_or_insert_with(|| iso(now));
    }
    pr.blocked = None;
    pr.eligible_at = None;
    pr.waiting = None;
}

/// Closes an open pull request, with no comment (what would be said is the service's state, which a public repo would
/// read). The branch stays. A pull request someone merged or closed first is recorded as that instead. Without a
/// token that reaches the repo the pull request stays open, marked as blocked; an error from GitHub changes nothing.
pub fn close(fetch: &dyn Fetch, settings: &AutoMerge, collectors: &[CollectorConfig], pr: &mut PullRequest, now: Timestamp) -> Result<()> {
    if pr.state != PrState::Open {
        return Ok(());
    }
    let Some(target) = parse_target(&pr.url) else {
        blocked(pr, "not a GitHub pull request address");
        return Ok(());
    };
    let repo_path = format!("{}/{}", target.owner, target.repo);
    let Some((base, token)) = access(settings, collectors, &target.host, &repo_path) else {
        blocked(pr, format!("no GitHub token is set up for {repo_path}"));
        return Ok(());
    };
    let client = Client { fetch, base, token };
    let path = format!("/repos/{repo_path}/pulls/{}", target.number);
    let body: PullBody = client.get(&path)?;
    pr.checked_at = Some(iso(now));
    if body.merged || body.state != "open" {
        record_ended(pr, &body, now);
        return Ok(());
    }
    let request = Request { method: "PATCH".to_string(), body: Some(serde_json::to_vec(&json!({ "state": "closed" }))?), ..Request::get(path.clone()) }
        .header("Content-Type", "application/json");
    let res = client.call(request)?;
    if !res.ok() {
        let hint = if matches!(res.status, 403 | 404) { " (the token needs write access to Pull requests here)" } else { "" };
        bail!("PATCH {path}: HTTP {}{hint}", res.status);
    }
    pr.state = PrState::Closed;
    pr.blocked = None;
    pr.eligible_at = None;
    pr.waiting = None;
    Ok(())
}

/// What a look at a pull request came to.
#[derive(Debug, Default)]
pub struct Seen {
    /// A failing head the user has not been told about.
    pub alert: Option<Alert>,
    /// What was decided; `None` when it was settled before deciding (merged or closed by someone, automatic merging
    /// off, no token).
    pub decision: Option<Decision>,
    /// The versions it moves to, as read, when the decision got as far as reading them.
    pub releases: Vec<Release>,
}

/// Looks at one pull request now and does what the decision says, recording it on the pull request: merged, closed,
/// when its releases are old enough, why it will not merge by itself. A failing head comes back as an `Alert` the
/// caller sends and then records in `alerted_head`. An error (the network, GitHub or a registry refusing a read)
/// changes nothing. `dry_run`: everything is read, nothing is merged (a `Merge` decision comes back as it is).
pub fn evaluate(
    fetch: &dyn Fetch,
    registries: &Registries,
    settings: &AutoMerge,
    collectors: &[CollectorConfig],
    pr: &mut PullRequest,
    now: Timestamp,
    dry_run: bool,
) -> Result<Seen> {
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
        record_ended(pr, &body, now);
        return Ok(settled());
    }
    if pr.head.as_deref() != Some(body.head.sha.as_str()) {
        pr.head = Some(body.head.sha.clone());
        pr.releases = None;
        pr.eligible_at = None;
    }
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
    // What it moves to is read once per head; the publish times still unknown, and every image's (a tag can be pushed
    // again), are asked again at each look. What was read stays on the pull request even when a registry fails.
    let mut reading = pr.releases.clone().filter(|r| r.head == facts.head);
    let min_age_ms = settings.min_age_ms();
    let decided = decide(&facts, pr.verdict, || {
        if reading.is_none() {
            let items = releases::read_changes(&client, &api, target.number, &body.base.sha, &facts.head)?;
            reading = Some(Releases { head: facts.head.clone(), items });
        }
        let read = reading.as_mut().expect("read above");
        registries.resolve(&mut read.items)?;
        Ok(releases::assess(&read.items, now, min_age_ms))
    });
    pr.releases = reading;
    let seen_releases = pr.releases.as_ref().map(|r| r.items.clone()).unwrap_or_default();
    let decision = match decided? {
        Decision::Merge if !dry_run => match merge(&client, &api, target.number, &facts)? {
            Merging::Merged => {
                pr.state = PrState::Merged;
                pr.merged_at = Some(iso(now));
                pr.blocked = None;
                pr.eligible_at = None;
                pr.waiting = None;
                return Ok(Seen { alert: None, decision: Some(Decision::Merge), releases: seen_releases });
            }
            Merging::Raced => Decision::Wait(Why::Pushed),
            Merging::Refused(why) => Decision::Fail(why),
        },
        other => other,
    };
    pr.blocked = None;
    pr.eligible_at = None;
    pr.waiting = None;
    let mut alert = None;
    match &decision {
        Decision::Wait(why) => {
            if let Why::Release { until, .. } = why {
                pr.eligible_at = Some(iso(*until));
            }
            pr.waiting = Some(why.text(settings.min_release_age_hours));
        }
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
    Ok(Seen { alert, decision: Some(decision), releases: seen_releases })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::parse_time;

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

    /// Decided with every release old enough.
    fn at(facts: &Facts, verdict: Option<Verdict>) -> Decision {
        decide(facts, verdict, || Ok(Age::Old)).expect("decides")
    }

    fn aged(age: Age) -> Decision {
        decide(&facts(), OK, || Ok(age)).expect("decides")
    }

    #[test]
    fn a_passing_pull_request_whose_releases_are_old_enough_merges_at_once() {
        assert_eq!(at(&facts(), OK), Decision::Merge, "its own age never matters");
    }

    #[test]
    fn a_young_release_holds_it_until_that_release_is_old_enough() {
        let until = t("2026-12-02T10:00:01Z");
        let what = "npm left-pad 1.0.1 (published 2026-12-01T10:00:01.000Z)".to_string();
        let waiting = aged(Age::Younger { until, what: what.clone() });
        assert_eq!(waiting, Decision::Wait(Why::Release { until, what }));
        assert_eq!(
            waiting.describe(24.0),
            "would wait: npm left-pad 1.0.1 (published 2026-12-01T10:00:01.000Z) is under 24 hours old; not before 2026-12-02T10:00:01.000Z"
        );
        // Even with CI still running or GitHub still working out mergeability, the release is what it waits on.
        let pending = Facts { checks: Checks::Pending, ..facts() };
        let young = Age::Younger { until, what: "x".to_string() };
        assert!(matches!(decide(&pending, OK, || Ok(young)).expect("decides"), Decision::Wait(Why::Release { .. })));
    }

    #[test]
    fn a_release_whose_age_cannot_be_established_fails_and_is_told() {
        let unread = aged(Age::Unread("its release age cannot be established (npm left-pad 1.0.1: no publish time)".to_string()));
        assert!(matches!(&unread, Decision::Fail(why) if why.contains("cannot be established")), "{unread:?}");
    }

    #[test]
    fn releases_are_only_looked_up_for_a_pull_request_nothing_cheaper_has_decided() {
        let never = || -> Result<Age> { panic!("no lookup for a pull request that fails or is held anyway") };
        assert!(matches!(decide(&Facts { draft: true, ..facts() }, OK, never).expect("decides"), Decision::Fail(_)));
        assert!(matches!(decide(&Facts { checks: Checks::Failing(vec!["ci".to_string()]), ..facts() }, OK, never).expect("decides"), Decision::Fail(_)));
        assert!(matches!(decide(&facts(), None, never).expect("decides"), Decision::Hold(_)));
        assert!(matches!(decide(&Facts { title: "Fix CVE-2026-1234".to_string(), ..facts() }, OK, never).expect("decides"), Decision::Hold(_)));
    }

    #[test]
    fn a_failing_lookup_is_an_error_to_try_again() {
        let error = decide(&facts(), OK, || bail!("GET /pad: HTTP 503")).expect_err("not decided");
        assert!(error.to_string().contains("503"));
    }

    #[test]
    fn a_draft_fails_before_anything_else_is_read() {
        let draft = Facts { draft: true, ..facts() };
        assert!(matches!(at(&draft, OK), Decision::Fail(why) if why.contains("draft")));
    }

    #[test]
    fn a_conflict_fails() {
        for conflicted in [Facts { mergeable: Some(false), ..facts() }, Facts { mergeable_state: "dirty".to_string(), ..facts() }] {
            assert!(matches!(at(&conflicted, OK), Decision::Fail(why) if why.contains("conflict")));
        }
    }

    #[test]
    fn red_checks_fail_green_pass_pending_wait_and_none_pass() {
        let red = Facts { checks: Checks::Failing(vec!["build".to_string(), "lint".to_string()]), ..facts() };
        assert_eq!(at(&red, OK), Decision::Fail("CI is red: build, lint".to_string()));
        assert!(matches!(at(&red, OK), Decision::Fail(_)), "red is told before the wait is over");
        assert_eq!(at(&Facts { checks: Checks::Passing, ..facts() }, OK), Decision::Merge);
        assert_eq!(at(&Facts { checks: Checks::None, ..facts() }, OK), Decision::Merge, "a repo with no checks passes");
        assert_eq!(at(&Facts { checks: Checks::Pending, ..facts() }, OK), Decision::Wait(Why::Checks));
    }

    #[test]
    fn the_responders_verdict_decides_too() {
        let with = |build, tests| Some(Verdict { build, tests });
        assert_eq!(at(&facts(), None), Decision::Hold("no build and test verdict was recorded".to_string()), "no verdict is never merged blindly");
        assert!(matches!(at(&facts(), with(Step::Failed, Step::Ok)), Decision::Fail(why) if why.contains("build failed")));
        assert!(matches!(at(&facts(), with(Step::Ok, Step::Failed)), Decision::Fail(why) if why.contains("test failures")));
        assert_eq!(at(&facts(), with(Step::None, Step::None)), Decision::Merge, "nothing to build or test is not a failure");
        assert_eq!(at(&facts(), with(Step::Ok, Step::None)), Decision::Merge);
    }

    #[test]
    fn what_github_has_not_worked_out_yet_waits() {
        assert_eq!(at(&Facts { mergeable: None, ..facts() }, OK), Decision::Wait(Why::Mergeability));
        assert_eq!(at(&Facts { mergeable: None, mergeable_state: "unknown".to_string(), ..facts() }, OK), Decision::Wait(Why::Mergeability));
    }

    #[test]
    fn rules_that_block_the_merge_fail() {
        for state in ["blocked", "behind", "unstable"] {
            let blocked = Facts { mergeable_state: state.to_string(), ..facts() };
            assert!(matches!(at(&blocked, OK), Decision::Fail(_)), "{state}");
        }
        assert_eq!(at(&Facts { mergeable_state: "has_hooks".to_string(), ..facts() }, OK), Decision::Merge);
    }

    #[test]
    fn a_title_that_names_an_advisory_is_held() {
        for title in ["Fix CVE-2026-1234 in left-pad", "Bump left-pad (GHSA-abcd-ef12-3456)", "bump x, see rustsec-2026-0001"] {
            let named = Facts { title: title.to_string(), ..facts() };
            assert!(matches!(at(&named, OK), Decision::Hold(_)), "{title}");
        }
    }

    #[test]
    fn per_repo_off_and_the_global_switch() {
        let on = AutoMerge::default();
        assert!(on.allows("acme/api"));
        let some = AutoMerge { except: vec!["acme/legacy*".to_string()], ..AutoMerge::default() };
        assert!(some.allows("acme/api") && !some.allows("Acme/Legacy-shop"));
        assert!(!AutoMerge { enabled: false, ..AutoMerge::default() }.allows("acme/api"));
        assert_eq!(on.min_age_ms(), 24 * 3_600_000);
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
        passing.waiting =
            Some("npm left-pad 1.0.1 (published 2026-12-01T10:00:00.000Z) is under 24 hours old; not before 2026-12-02T10:00:00.000Z".to_string());
        assert!(waiting_on(std::slice::from_ref(&passing)).expect("open").1.ends_with("is under 24 hours old; not before 2026-12-02T10:00:00.000Z)"));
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
