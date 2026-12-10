// Copyright 2026 The CVECondor Authors
// SPDX-License-Identifier: Apache-2.0

//! How old the releases a fix pull request moves to are. A poisoned release is usually caught and pulled within a day,
//! so a fix pull request only merges itself when every package and image version it brings in was published at least
//! `autoMerge.minReleaseAgeHours` ago (24 by default).
//!
//! The versions come from the pull request itself: every changed file CVECondor reads (lockfiles, exact pins in
//! manifests, Dockerfile and compose base images, runtime version files) is read at the pull request's head and at its
//! merge base, and what the head names that the base did not is what the pull request moves to, transitive lockfile
//! changes included. The publish time of each comes from its own registry (below). A time that cannot be read is
//! never taken as old enough: the pull request is held and the user told once.
//!
//! Read: npm, PyPI, crates.io, RubyGems, Packagist and Go modules (the registries' own publish times), images on
//! Docker Hub (the tag's last push) and quay.io (the tag's start time), and Node releases by exact version (the day it
//! shipped, end of that day, so the time is never early). Everything else is unread.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;
use std::time::Duration;

use anyhow::{Result, bail};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::automerge::Client;
use crate::fixes::encode_uri_component;
use crate::http::{Fetch, Request};
use crate::manifests::{
    RepoFindingKind, git_sources, image_references, names_images, names_versions, parse_repo_file, unresolved_dependency_changes, unresolved_image_references,
};
use crate::name::USER_AGENT;
use crate::util::{iso, parse_time};

pub const HOUR_MS: i64 = 3_600_000;

/// More changed versions than this are too many to look up: the pull request is held.
const MAX_VERSIONS: usize = 200;
/// GitHub lists at most 3000 files of a pull request.
const MAX_FILES: usize = 3000;
const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Package,
    Image,
    Runtime,
    /// A changed file whose versions could not be read.
    File,
}

/// One version a pull request moves to, and when it was published.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Release {
    pub kind: Kind,
    /// The ecosystem (`npm`, `PyPI`, …), the registry host of an image, or the runtime's name.
    pub source: String,
    pub name: String,
    pub version: String,
    /// An image pinned by digest: the digest is part of what the pull request moves to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// When the registry says it was published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    /// Why there is no publish time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unread: Option<String>,
}

impl Release {
    fn bare(kind: Kind, source: &str, name: &str, version: &str) -> Self {
        Self { kind, source: source.to_string(), name: name.to_string(), version: version.to_string(), digest: None, published_at: None, unread: None }
    }

    fn unreadable(kind: Kind, name: &str, version: &str, why: impl Into<String>) -> Self {
        Self { unread: Some(why.into()), ..Self::bare(kind, "", name, version) }
    }

    /// `npm left-pad 1.0.1`, `image node:22.3.0-alpine`, `node 22.3.0`, or the file name.
    pub fn label(&self) -> String {
        match self.kind {
            Kind::Package => format!("{} {} {}", self.source, self.name, self.version),
            Kind::Image if self.version.is_empty() => format!("image {}", self.name),
            Kind::Image => {
                let registry = if self.source.is_empty() || self.source == "docker.io" { String::new() } else { format!("{}/", self.source) };
                let digest = self.digest.as_deref().map_or_else(String::new, |d| format!("@{}", d.chars().take(19).collect::<String>()));
                format!("image {registry}{}:{}{digest}", self.name, self.version)
            }
            Kind::Runtime => format!("{} {}", self.name, self.version),
            Kind::File => self.name.clone(),
        }
    }

    pub fn published(&self) -> Option<Timestamp> {
        self.published_at.as_deref().and_then(parse_time)
    }
}

/// The versions a pull request moves to at one head, as last read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Releases {
    pub head: String,
    pub items: Vec<Release>,
}

/// Whether what a pull request moves to is old enough.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Age {
    Old,
    /// The youngest release turns old enough at `until`.
    Younger {
        until: Timestamp,
        what: String,
    },
    /// A publish time is missing: nothing is assumed.
    Unread(String),
}

/// `24 hours`, `1 hour`, `1.5 hours`.
pub fn hours_text(hours: f64) -> String {
    if hours == 1.0 {
        "1 hour".to_string()
    } else if hours.fract() == 0.0 {
        format!("{hours:.0} hours")
    } else {
        format!("{hours} hours")
    }
}

/// Old enough, younger (the time the last of them turns old enough), or unread. A pull request that brings in no new
/// version (it only removes or merges entries) has nothing to age; one that changes no file CVECondor reads versions
/// from comes back from `read_changes` as an unread item, not as an empty list.
pub fn assess(items: &[Release], now: Timestamp, min_age_ms: i64) -> Age {
    let unread: Vec<String> =
        items.iter().filter(|r| r.published().is_none()).map(|r| format!("{}: {}", r.label(), r.unread.as_deref().unwrap_or("no publish time"))).collect();
    if !unread.is_empty() {
        let more = if unread.len() > 3 { format!(" and {} more", unread.len() - 3) } else { String::new() };
        return Age::Unread(format!("its release age cannot be established ({}{more})", unread.iter().take(3).cloned().collect::<Vec<_>>().join("; ")));
    }
    let youngest = items.iter().filter_map(|r| r.published().map(|at| (at, r))).max_by_key(|(at, _)| at.as_millisecond());
    match youngest {
        Some((at, release)) if now.as_millisecond() < at.as_millisecond().saturating_add(min_age_ms) => {
            match Timestamp::from_millisecond(at.as_millisecond().saturating_add(min_age_ms)) {
                Ok(until) => Age::Younger { until, what: format!("{} (published {})", release.label(), iso(at)) },
                Err(_) => Age::Unread(format!("{} has a publish time out of range", release.label())),
            }
        }
        _ => Age::Old,
    }
}

/// One line per version, for `pr-check`: when it was published and whether that is old enough.
pub fn describe(items: &[Release], now: Timestamp, min_age_ms: i64) -> Vec<String> {
    items
        .iter()
        .map(|r| match r.published() {
            Some(at) => {
                let age_ms = now.as_millisecond().saturating_sub(at.as_millisecond());
                let verdict = if age_ms >= min_age_ms { "old enough" } else { "too young" };
                format!("{}: published {} ({:.1} hours ago, {verdict})", r.label(), iso(at), age_ms as f64 / HOUR_MS as f64)
            }
            None => format!("{}: publish time not read: {}", r.label(), r.unread.as_deref().unwrap_or("unknown")),
        })
        .collect()
}

// ---------- reading what a pull request changes ----------

#[derive(serde::Deserialize)]
struct Compared {
    #[serde(default)]
    merge_base_commit: Option<CommitRef>,
}

#[derive(serde::Deserialize)]
struct CommitRef {
    sha: String,
}

#[derive(serde::Deserialize)]
struct ChangedFile {
    filename: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    previous_filename: Option<String>,
}

/// `owner/name/path` segments, each percent-encoded.
fn encode_path(path: &str) -> String {
    path.split('/').map(encode_uri_component).collect::<Vec<_>>().join("/")
}

/// The image references a Dockerfile or compose file names, the packages and runtimes any other file pins.
fn versions_in(path: &str, text: &str, siblings: &[String]) -> BTreeSet<Release> {
    let mut out = BTreeSet::new();
    if names_images(path) {
        for reference in image_references(path, text).unwrap_or_default() {
            if reference.trim() == "scratch" {
                continue;
            }
            out.insert(match parse_image(&reference) {
                Ok(image) => Release { digest: image.digest, ..Release::bare(Kind::Image, &image.registry, &image.repo, &image.tag) },
                Err(why) => Release::unreadable(Kind::Image, reference.trim(), "", why),
            });
        }
        // A reference a variable with no value leaves unknowable stands for whatever is chosen where the file is
        // used: a change to one cannot be aged.
        for reference in unresolved_image_references(path, text) {
            out.insert(Release::unreadable(Kind::Image, reference.trim(), "", "the image is named by a variable the file does not give a value"));
        }
        return out;
    }
    for finding in parse_repo_file(path, text, siblings) {
        match finding.kind {
            RepoFindingKind::Package => {
                out.insert(Release::bare(Kind::Package, finding.ecosystem.as_deref().unwrap_or(""), &finding.name, &finding.version));
            }
            RepoFindingKind::Runtime => {
                out.insert(Release::bare(Kind::Runtime, &finding.name, &finding.name, &finding.version));
            }
            RepoFindingKind::Image | RepoFindingKind::Os | RepoFindingKind::Platform => {}
        }
    }
    // A package from a git source is not the registry's package of that name and version, and a new revision keeps
    // both: it is told apart by its source, and held, since no registry dates it.
    for (name, version, source) in git_sources(path, text) {
        out.retain(|r| !(r.kind == Kind::Package && r.name == name && r.version == version));
        out.insert(Release::unreadable(Kind::Package, &name, &source, format!("{name} comes from a git source ({source}), which no registry dates")));
    }
    out
}

/// The versions the pull request brings in: what its head names in each changed file CVECondor reads that the same
/// file at the merge base did not. Several files of a repo (a lockfile per package) are each compared with
/// themselves. Not yet looked up: no publish times.
pub fn read_changes(client: &Client, repo: &str, number: u64, base: &str, head: &str) -> Result<Vec<Release>> {
    let compared: Compared = client.get(&format!("{repo}/compare/{base}...{head}?per_page=1"))?;
    let merge_base = compared.merge_base_commit.map_or_else(|| base.to_string(), |c| c.sha);
    let mut files: Vec<ChangedFile> = Vec::new();
    for page in 1..=MAX_FILES.div_ceil(100) {
        let got: Vec<ChangedFile> = client.get(&format!("{repo}/pulls/{number}/files?per_page=100&page={page}"))?;
        let full = got.len() >= 100;
        files.extend(got);
        if !full {
            break;
        }
    }
    if files.len() >= MAX_FILES {
        return Ok(vec![Release::unreadable(Kind::File, "the pull request", "", "it changes too many files to read")]);
    }
    if !files.iter().any(|f| names_versions(&f.filename)) {
        return Ok(vec![Release::unreadable(Kind::File, "the pull request", "", "it changes no file that CVECondor reads package or image versions from")]);
    }
    // A deleted file is not beside anything at the head.
    let siblings: Vec<String> = files.iter().filter(|f| f.status != "removed").map(|f| f.filename.clone()).collect();
    let mut brought: BTreeSet<Release> = BTreeSet::new();
    for file in files.iter().filter(|f| f.status != "removed" && names_versions(&f.filename)) {
        let Some(text) = client.raw(&format!("{repo}/contents/{}?ref={head}", encode_path(&file.filename)))? else {
            brought.insert(Release::unreadable(Kind::File, &file.filename, "", "the file could not be read at the pull request's head"));
            continue;
        };
        let was = file.previous_filename.as_deref().unwrap_or(&file.filename);
        let old = if file.status == "added" { None } else { client.raw(&format!("{repo}/contents/{}?ref={merge_base}", encode_path(was)))? };
        let before = old.as_deref().map_or_else(BTreeSet::new, |old| versions_in(was, old, &siblings));
        brought.extend(versions_in(&file.filename, &text, &siblings).into_iter().filter(|r| !before.contains(r)));
        // A dependency moved to a range or a tag installs a release chosen later, which no file here names.
        for name in unresolved_dependency_changes(&file.filename, old.as_deref().unwrap_or(""), &text, &siblings) {
            brought.insert(Release::unreadable(
                Kind::Package,
                &name,
                "",
                format!("{} no longer names one release for it (a range or a tag, resolved when it is installed)", file.filename),
            ));
        }
    }
    if brought.len() > MAX_VERSIONS {
        return Ok(vec![Release::unreadable(Kind::File, "the pull request", "", format!("it changes more than {MAX_VERSIONS} versions, too many to look up"))]);
    }
    Ok(brought.into_iter().collect())
}

// ---------- the registries ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    At(Timestamp),
    /// The registry answered, and has no publish time for it.
    Unknown(String),
}

enum Answer {
    Json(Value),
    No(String),
}

/// One image reference: its registry, repository there, tag, and the digest it is pinned to, if any.
#[derive(Debug, PartialEq, Eq)]
pub struct ImageRef {
    pub registry: String,
    pub repo: String,
    pub tag: String,
    pub digest: Option<String>,
}

/// `node:22-alpine`, `grafana/grafana:11`, `quay.io/org/app:1.2@sha256:…`. A tag is needed to read a time from, and a
/// digest that is given must be what the tag points at now for that time to be its own.
pub fn parse_image(reference: &str) -> std::result::Result<ImageRef, String> {
    let (name, digest) = match reference.split_once('@') {
        Some((name, digest)) => (name.trim(), Some(digest.trim().to_string()).filter(|d| !d.is_empty())),
        None => (reference.trim(), None),
    };
    let colon = name.rfind(':').filter(|c| name.rfind('/').is_none_or(|slash| *c > slash));
    let (path, tag) = match colon {
        Some(c) => (&name[..c], Some(&name[c + 1..])),
        None => (name, None),
    };
    let tag = match tag {
        Some(tag) if !tag.is_empty() => tag.to_string(),
        _ if digest.is_some() => return Err("it is pinned by digest alone, with no tag to read a publish time for".to_string()),
        _ => "latest".to_string(),
    };
    let mut parts: Vec<String> = path.to_lowercase().split('/').map(str::to_string).collect();
    let named = parts.len() > 1 && (parts[0].contains(['.', ':']) || parts[0] == "localhost");
    let mut registry = if named { parts.remove(0) } else { "docker.io".to_string() };
    if matches!(registry.as_str(), "index.docker.io" | "registry-1.docker.io") {
        registry = "docker.io".to_string();
    }
    if registry == "docker.io" && parts.len() > 1 && parts[0] == "library" {
        parts.remove(0);
    }
    if parts.iter().any(String::is_empty) {
        return Err("it is not an image reference that can be read".to_string());
    }
    Ok(ImageRef { registry, repo: parts.join("/"), tag, digest })
}

/// Go's module proxy writes each capital letter as `!` and the lower-case letter.
fn escape_module(path: &str) -> String {
    path.chars().fold(String::new(), |mut out, c| {
        if c.is_ascii_uppercase() {
            out.push('!');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
        out
    })
}

fn time_of(text: &str) -> Lookup {
    match parse_time(text) {
        Some(at) => Lookup::At(at),
        None => Lookup::Unknown(format!("the registry's publish time ({text}) could not be read")),
    }
}

/// The earliest upload time among a release's files.
fn earliest_upload(files: &Value) -> Option<String> {
    files
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f.get("upload_time_iso_8601").and_then(Value::as_str))
        .filter_map(|t| parse_time(t).map(|at| (at, t)))
        .min_by_key(|(at, _)| at.as_millisecond())
        .map(|(_, t)| t.to_string())
}

/// A registry's whole-package answer → version → publish time (as the registry writes it). Used for npm (`time`),
/// PyPI (the earliest upload of a release's files), crates.io, RubyGems and Packagist.
pub fn package_times(ecosystem: &str, name: &str, data: &Value) -> HashMap<String, String> {
    let text = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_string);
    let mut out = HashMap::new();
    match ecosystem {
        "npm" => {
            for (version, at) in data.get("time").and_then(Value::as_object).into_iter().flatten() {
                if let Some(at) = at.as_str().filter(|_| !matches!(version.as_str(), "created" | "modified")) {
                    out.insert(version.clone(), at.to_string());
                }
            }
        }
        "PyPI" => {
            for (version, files) in data.get("releases").and_then(Value::as_object).into_iter().flatten() {
                if let Some(at) = earliest_upload(files) {
                    out.insert(version.clone(), at);
                }
            }
        }
        "crates.io" => {
            for v in data.get("versions").and_then(Value::as_array).into_iter().flatten() {
                if let (Some(num), Some(at)) = (text(v.get("num")), text(v.get("created_at"))) {
                    out.insert(num, at);
                }
            }
        }
        "RubyGems" => {
            for v in data.as_array().into_iter().flatten() {
                if let (Some(num), Some(at)) = (text(v.get("number")), text(v.get("created_at"))) {
                    out.insert(num, at);
                }
            }
        }
        "Packagist" => {
            for v in data.get("packages").and_then(|p| p.get(name)).and_then(Value::as_array).into_iter().flatten() {
                if let (Some(version), Some(at)) = (text(v.get("version")), text(v.get("time"))) {
                    out.insert(version.strip_prefix('v').unwrap_or(&version).to_string(), at);
                }
            }
        }
        _ => {}
    }
    out
}

type Table = std::result::Result<Rc<HashMap<String, String>>, String>;

/// Looks publish times up in the registries, keeping what it has read for as long as it lives (a cycle), so a
/// package several pull requests move to is asked about once. Registries are asked with no credentials.
pub struct Registries<'a> {
    fetch: &'a dyn Fetch,
    tables: RefCell<HashMap<String, Table>>,
    found: RefCell<HashMap<String, Lookup>>,
}

impl<'a> Registries<'a> {
    pub fn new(fetch: &'a dyn Fetch) -> Self {
        Self { fetch, tables: RefCell::default(), found: RefCell::default() }
    }

    /// `Err`: the registry could not be reached or is failing (the look is repeated next time); `Ok(No)`: it
    /// answered that there is nothing.
    fn ask(&self, url: &str) -> Result<Answer> {
        let res = self.fetch.fetch(Request::get(url).header("Accept", "application/json").header("User-Agent", USER_AGENT).timeout(TIMEOUT))?;
        if res.status == 429 || res.status >= 500 {
            bail!("GET {}: HTTP {}", url.split('?').next().unwrap_or(url), res.status);
        }
        if !res.ok() {
            return Ok(Answer::No(format!("the registry has no such release (HTTP {})", res.status)));
        }
        Ok(match res.json::<Value>() {
            Ok(value) => Answer::Json(value),
            Err(_) => Answer::No("the registry's answer could not be read".to_string()),
        })
    }

    /// The version → time table a whole-package answer gives, read once.
    fn table(&self, url: &str, read: impl FnOnce(&Value) -> HashMap<String, String>) -> Result<Table> {
        if let Some(known) = self.tables.borrow().get(url) {
            return Ok(known.clone());
        }
        let table: Table = match self.ask(url)? {
            Answer::Json(data) => Ok(Rc::new(read(&data))),
            Answer::No(why) => Err(why),
        };
        self.tables.borrow_mut().insert(url.to_string(), table.clone());
        Ok(table)
    }

    fn time_in_table(&self, url: &str, version: &str, read: impl FnOnce(&Value) -> HashMap<String, String>) -> Result<Lookup> {
        Ok(match self.table(url, read)? {
            Ok(times) => match times.get(version) {
                Some(at) => time_of(at),
                None => Lookup::Unknown("the registry lists no publish time for this version".to_string()),
            },
            Err(why) => Lookup::Unknown(why),
        })
    }

    fn json_at(&self, url: &str, read: impl FnOnce(&Value) -> Option<String>) -> Result<Lookup> {
        Ok(match self.ask(url)? {
            Answer::Json(data) => match read(&data) {
                Some(at) => time_of(&at),
                None => Lookup::Unknown("the registry's answer has no publish time".to_string()),
            },
            Answer::No(why) => Lookup::Unknown(why),
        })
    }

    /// When `release` was published, from its registry. Asked once per version while this lives.
    pub fn lookup(&self, release: &Release) -> Result<Lookup> {
        let key = format!("{:?}\0{}\0{}\0{}\0{}", release.kind, release.source, release.name, release.version, release.digest.as_deref().unwrap_or(""));
        if let Some(known) = self.found.borrow().get(&key) {
            return Ok(known.clone());
        }
        let found = self.read(release)?;
        self.found.borrow_mut().insert(key, found.clone());
        Ok(found)
    }

    fn read(&self, release: &Release) -> Result<Lookup> {
        let (name, version) = (release.name.as_str(), release.version.as_str());
        let enc = encode_uri_component(name);
        match release.kind {
            Kind::File => Ok(Lookup::Unknown(release.unread.clone().unwrap_or_else(|| "it could not be read".to_string()))),
            Kind::Image => self.image(&ImageRef {
                registry: release.source.clone(),
                repo: release.name.clone(),
                tag: release.version.clone(),
                digest: release.digest.clone(),
            }),
            Kind::Runtime => {
                if release.source != "node" {
                    return Ok(Lookup::Unknown(format!("publish times are not read for {}", release.source)));
                }
                if version.split('.').count() != 3 {
                    return Ok(Lookup::Unknown(format!("{version} names a release line, not one release")));
                }
                let url = "https://nodejs.org/dist/index.json";
                let times = self.table(url, |data| {
                    data.as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|r| Some((r.get("version")?.as_str()?.strip_prefix('v')?.to_string(), r.get("date")?.as_str()?.to_string())))
                        .collect()
                })?;
                Ok(match times {
                    // A day's date: the end of that day, so the release is never taken as older than it is.
                    Ok(times) => match times.get(version) {
                        Some(day) => time_of(&format!("{day}T23:59:59Z")),
                        None => Lookup::Unknown("nodejs.org lists no such release".to_string()),
                    },
                    Err(why) => Lookup::Unknown(why),
                })
            }
            Kind::Package => match release.source.as_str() {
                "npm" => {
                    let url = format!("https://registry.npmjs.org/{}", enc.strip_prefix("%40").map_or_else(|| enc.clone(), |rest| format!("@{rest}")));
                    self.time_in_table(&url, version, |d| package_times("npm", name, d))
                }
                "PyPI" => self.json_at(&format!("https://pypi.org/pypi/{enc}/{}/json", encode_uri_component(version)), |d| earliest_upload(d.get("urls")?)),
                "crates.io" => self.json_at(&format!("https://crates.io/api/v1/crates/{enc}/{}", encode_uri_component(version)), |d| {
                    d.get("version")?.get("created_at")?.as_str().map(str::to_string)
                }),
                "RubyGems" => self.json_at(&format!("https://rubygems.org/api/v2/rubygems/{enc}/versions/{}.json", encode_uri_component(version)), |d| {
                    d.get("created_at")?.as_str().map(str::to_string)
                }),
                "Packagist" => self.time_in_table(&format!("https://repo.packagist.org/p2/{}.json", name.to_lowercase()), version, |d| {
                    package_times("Packagist", &name.to_lowercase(), d)
                }),
                "Go" => self.json_at(&format!("https://proxy.golang.org/{}/@v/v{}.info", escape_module(name), encode_uri_component(version)), |d| {
                    d.get("Time")?.as_str().map(str::to_string)
                }),
                other => Ok(Lookup::Unknown(format!("publish times are not read for {other} packages"))),
            },
        }
    }

    /// When an image tag was last pushed: Docker Hub and quay.io. Another registry's answer is unread. An image
    /// pinned by a digest is only read when the tag still points at that digest.
    pub fn image(&self, image: &ImageRef) -> Result<Lookup> {
        let moved = || {
            Lookup::Unknown(
                "the tag no longer points at the pinned digest (or the registry does not name it), so its publish time is not the digest's".to_string(),
            )
        };
        match image.registry.as_str() {
            "docker.io" => {
                let repo = if image.repo.contains('/') { image.repo.clone() } else { format!("library/{}", image.repo) };
                let url = format!("https://hub.docker.com/v2/repositories/{repo}/tags/{}", encode_uri_component(&image.tag));
                Ok(match self.ask(&url)? {
                    Answer::Json(d) => {
                        if image.digest.as_deref().is_some_and(|pinned| d.get("digest").and_then(Value::as_str) != Some(pinned)) {
                            return Ok(moved());
                        }
                        match d.get("tag_last_pushed").or_else(|| d.get("last_updated")).and_then(Value::as_str) {
                            Some(at) => time_of(at),
                            None => Lookup::Unknown("the registry's answer has no publish time".to_string()),
                        }
                    }
                    Answer::No(why) => Lookup::Unknown(why),
                })
            }
            "quay.io" => {
                let url = format!("https://quay.io/api/v1/repository/{}/tag/?specificTag={}&onlyActiveTags=true", image.repo, encode_uri_component(&image.tag));
                Ok(match self.ask(&url)? {
                    Answer::Json(data) => {
                        let newest = data
                            .get("tags")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter(|t| t.get("name").and_then(Value::as_str) == Some(image.tag.as_str()))
                            .filter_map(|t| Some((t.get("start_ts").and_then(Value::as_i64)?, t)))
                            .max_by_key(|(at, _)| *at);
                        match newest {
                            Some((start, tag)) => {
                                if image.digest.as_deref().is_some_and(|pinned| tag.get("manifest_digest").and_then(Value::as_str) != Some(pinned)) {
                                    return Ok(moved());
                                }
                                match Timestamp::from_second(start) {
                                    Ok(at) => Lookup::At(at),
                                    Err(_) => Lookup::Unknown("quay.io's publish time is out of range".to_string()),
                                }
                            }
                            None => Lookup::Unknown("quay.io has no such tag".to_string()),
                        }
                    }
                    Answer::No(why) => Lookup::Unknown(why),
                })
            }
            other => Ok(Lookup::Unknown(format!("publish times are not read from {other}"))),
        }
    }

    /// Fills in the publish time of every release not yet read. Images are asked every time (a tag can be pushed
    /// again), the rest once they are known: a version's publish time does not change.
    pub fn resolve(&self, items: &mut [Release]) -> Result<()> {
        for release in items.iter_mut() {
            // A file, or an image that could not even be parsed, has no registry to ask.
            if release.kind == Kind::File || release.source.is_empty() {
                continue;
            }
            if release.published_at.is_some() && release.kind != Kind::Image {
                continue;
            }
            match self.lookup(release)? {
                Lookup::At(at) => {
                    release.published_at = Some(iso(at));
                    release.unread = None;
                }
                Lookup::Unknown(why) => {
                    release.published_at = None;
                    release.unread = Some(why);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Response;
    use serde_json::json;

    fn t(s: &str) -> Timestamp {
        parse_time(s).expect("a time")
    }

    fn release(source: &str, name: &str, version: &str, at: Option<&str>) -> Release {
        Release {
            published_at: at.map(str::to_string),
            unread: at.is_none().then(|| "no publish time".to_string()),
            ..Release::bare(Kind::Package, source, name, version)
        }
    }

    #[test]
    fn a_pull_request_is_as_old_as_the_youngest_release_it_moves_to() {
        let now = t("2026-12-02T10:00:00Z");
        let old = release("npm", "left-pad", "1.0.0", Some("2026-11-01T00:00:00Z"));
        let day = release("npm", "right-pad", "2.0.0", Some("2026-12-01T10:00:00Z"));
        assert_eq!(assess(&[old.clone(), day.clone()], now, 24 * HOUR_MS), Age::Old, "exactly 24 hours is old enough");
        let almost = release("npm", "right-pad", "2.0.0", Some("2026-12-01T10:00:01Z"));
        assert_eq!(
            assess(&[old.clone(), almost], now, 24 * HOUR_MS),
            Age::Younger { until: t("2026-12-02T10:00:01Z"), what: "npm right-pad 2.0.0 (published 2026-12-01T10:00:01.000Z)".to_string() }
        );
        let younger = release("PyPI", "idna", "3.0", Some("2026-12-01T20:00:00Z"));
        let Age::Younger { until, what } = assess(&[day, younger, old], now, 24 * HOUR_MS) else { panic!("younger") };
        assert_eq!((until, what.as_str()), (t("2026-12-02T20:00:00Z"), "PyPI idna 3.0 (published 2026-12-01T20:00:00.000Z)"));
    }

    #[test]
    fn what_has_no_publish_time_is_never_old_enough() {
        let now = t("2026-12-02T10:00:00Z");
        let Age::Unread(why) = assess(&[release("npm", "a", "1", Some("2020-01-01T00:00:00Z")), release("npm", "b", "2", None)], now, 24 * HOUR_MS) else {
            panic!("unread")
        };
        assert!(why.contains("npm b 2: no publish time"), "{why}");
        assert_eq!(assess(&[], now, 24 * HOUR_MS), Age::Old, "a pull request that brings in no new version has nothing to age");
    }

    #[test]
    fn image_references_split_into_registry_repository_and_tag() {
        let image = |r: &str| parse_image(r).map(|i| (i.registry, i.repo, i.tag));
        assert_eq!(image("node:22.3.0-alpine"), Ok(("docker.io".into(), "node".into(), "22.3.0-alpine".into())));
        assert_eq!(image("docker.io/library/node"), Ok(("docker.io".into(), "node".into(), "latest".into())));
        assert_eq!(image("grafana/grafana:11.0.0@sha256:abc"), Ok(("docker.io".into(), "grafana/grafana".into(), "11.0.0".into())));
        assert_eq!(image("quay.io/Prometheus/prometheus:v2.45.0"), Ok(("quay.io".into(), "prometheus/prometheus".into(), "v2.45.0".into())));
        assert_eq!(image("localhost:5000/app:1"), Ok(("localhost:5000".into(), "app".into(), "1".into())));
        assert!(image("redis@sha256:abc").is_err(), "a digest alone has no tag");
    }

    #[test]
    fn go_modules_are_escaped_for_the_proxy() {
        assert_eq!(escape_module("github.com/BurntSushi/toml"), "github.com/!burnt!sushi/toml");
    }

    #[test]
    fn a_new_digest_on_the_same_tag_is_a_new_release_and_a_variable_with_no_value_is_one_that_cannot_be_read() {
        let before = versions_in("Dockerfile", "FROM node:22-alpine@sha256:aaaaaaaaaaaaaaaaaaaaaaaa\nFROM ${BASE}\n", &[]);
        let after = versions_in("Dockerfile", "FROM node:22-alpine@sha256:bbbbbbbbbbbbbbbbbbbbbbbb\nFROM ${BASE}\nFROM ${OTHER}\n", &[]);
        let brought: Vec<String> = after.iter().filter(|r| !before.contains(r)).map(Release::label).collect();
        assert_eq!(
            brought,
            ["image ${OTHER}", "image node:22-alpine@sha256:bbbbbbbbbbbb"],
            "the digest is part of what changed, and an unchanged variable is not news"
        );
        let compose = versions_in("docker-compose.yml", "services:\n  app:\n    image: ${APP_IMAGE}\n", &[]);
        assert!(compose.iter().all(|r| r.published_at.is_none() && r.unread.is_some()) && compose.len() == 1, "{compose:?}");
    }

    #[test]
    fn a_pinned_digest_is_only_dated_by_a_tag_that_still_points_at_it() {
        let fetch = |req: Request| -> Result<Response> {
            if req.url == "https://hub.docker.com/v2/repositories/library/node/tags/22-alpine" {
                return reply(json!({ "tag_last_pushed": "2026-12-01T04:00:00Z", "digest": "sha256:now" }));
            }
            if req.url.starts_with("https://quay.io/api/v1/repository/acme/app/tag/") {
                return reply(json!({ "tags": [{ "name": "1", "start_ts": 1_796_100_000, "manifest_digest": "sha256:now" }] }));
            }
            Ok(Response { status: 404, headers: Vec::new(), body: Vec::new() })
        };
        let regs = Registries::new(&fetch);
        let at = |registry: &str, repo: &str, tag: &str, digest: Option<&str>| {
            regs.image(&ImageRef { registry: registry.into(), repo: repo.into(), tag: tag.into(), digest: digest.map(str::to_string) }).expect("reads")
        };
        assert_eq!(at("docker.io", "node", "22-alpine", Some("sha256:now")), Lookup::At(t("2026-12-01T04:00:00Z")));
        assert!(matches!(at("docker.io", "node", "22-alpine", Some("sha256:old")), Lookup::Unknown(why) if why.contains("no longer points")));
        assert_eq!(at("docker.io", "node", "22-alpine", None), Lookup::At(t("2026-12-01T04:00:00Z")), "no digest: the tag's push");
        assert_eq!(at("quay.io", "acme/app", "1", Some("sha256:now")), Lookup::At(Timestamp::from_second(1_796_100_000).expect("a time")));
        assert!(matches!(at("quay.io", "acme/app", "1", Some("sha256:old")), Lookup::Unknown(_)));
    }

    #[test]
    fn a_git_dependency_is_held_and_a_new_revision_of_it_is_a_new_release() {
        let lock = |rev: &str| {
            format!(
                "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"fork\"\nversion = \"0.1.0\"\nsource = \"git+https://github.com/acme/fork?branch=main#{rev}\"\n"
            )
        };
        let siblings = [];
        let (old, new) = (versions_in("Cargo.lock", &lock("aaa"), &siblings), versions_in("Cargo.lock", &lock("bbb"), &siblings));
        let brought: Vec<&Release> = new.iter().filter(|r| !old.contains(r)).collect();
        assert_eq!(brought.len(), 1, "{brought:?}");
        assert!(brought[0].unread.as_deref().is_some_and(|why| why.contains("git source")), "{brought:?}");
        assert!(new.iter().any(|r| r.name == "serde" && r.published_at.is_none() && r.unread.is_none()), "registry packages are read as before");
        assert!(!new.iter().any(|r| r.name == "fork" && r.unread.is_none()), "no registry's fork 0.1.0 stands in for it");
        let uv = "[[package]]\nname = \"lib\"\nversion = \"2.0.0\"\nsource = { git = \"https://github.com/acme/lib?rev=abc#abc123\" }\n";
        assert!(versions_in("uv.lock", uv, &siblings).iter().all(|r| r.unread.is_some()));
        let poetry = "[[package]]\nname = \"lib\"\nversion = \"2.0.0\"\n\n[package.source]\ntype = \"git\"\nurl = \"https://github.com/acme/lib.git\"\nresolved_reference = \"abc123\"\n";
        assert!(versions_in("poetry.lock", poetry, &siblings).iter().all(|r| r.unread.as_deref().is_some_and(|w| w.contains("abc123"))));
        let npm = r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/dep":{"version":"1.0.0","resolved":"git+ssh://git@github.com/acme/dep.git#abc"}}}"#;
        assert!(versions_in("package-lock.json", npm, &siblings).iter().all(|r| r.unread.is_some()));
    }

    #[test]
    fn a_pinned_digest_does_not_borrow_the_answer_for_the_unpinned_tag() {
        let fetch = |_: Request| reply(json!({ "tag_last_pushed": "2026-10-01T00:00:00Z", "digest": "sha256:now" }));
        let regs = Registries::new(&fetch);
        let image = |digest: Option<&str>| Release { digest: digest.map(str::to_string), ..Release::bare(Kind::Image, "docker.io", "node", "22-alpine") };
        assert!(matches!(regs.lookup(&image(None)).expect("reads"), Lookup::At(_)));
        assert!(matches!(regs.lookup(&image(Some("sha256:other"))).expect("reads"), Lookup::Unknown(_)), "same tag, a digest the tag does not point at");
        assert!(matches!(regs.lookup(&image(Some("sha256:now"))).expect("reads"), Lookup::At(_)));
    }

    #[test]
    fn a_dependency_moved_to_a_range_is_unresolved_unless_a_lockfile_in_the_change_resolves_it() {
        let changed = |path: &str, before: &str, after: &str, siblings: &[&str]| {
            let siblings: Vec<String> = siblings.iter().map(|s| s.to_string()).collect();
            unresolved_dependency_changes(path, before, after, &siblings)
        };
        let pkg = |spec: &str| format!(r#"{{"dependencies": {{"foo": "{spec}", "bar": "^1.0.0"}}}}"#);
        assert_eq!(changed("package.json", &pkg("1.0.0"), &pkg("^2.0.0"), &["package.json"]), ["foo"]);
        assert!(changed("package.json", &pkg("1.0.0"), &pkg("2.0.0"), &["package.json"]).is_empty(), "an exact pin is read as a release");
        assert!(changed("package.json", &pkg("^1.0.0"), &pkg("^1.0.0"), &["package.json"]).is_empty(), "a range nobody touched is not news");
        assert!(
            changed("package.json", &pkg("1.0.0"), &pkg("^2.0.0"), &["package.json", "package-lock.json"]).is_empty(),
            "the lockfile names what it resolves to"
        );
        assert_eq!(changed("requirements.txt", "foo==1.0.0\nbar>=1\n", "foo>=2.0\nbar>=1\nbaz\n# c\n-r other.txt\n", &[]), ["baz", "foo"]);
        assert!(changed("requirements.txt", "foo==1.0.0\n", "foo==2.0.0 ; python_version > '3'\n", &[]).is_empty());
        let project = |spec: &str| format!("[project]\ndependencies = [\"foo{spec}\"]\n\n[tool.poetry.dependencies]\nbar = \"{spec}\"\npython = \"^3.10\"\n");
        assert_eq!(changed("pyproject.toml", &project("==1.0.0"), &project(">=2"), &[]), ["bar", "foo"]);
        assert_eq!(
            changed("pyproject.toml", &project("==1.0.0"), &project(">=2"), &["other/uv.lock"]).len(),
            2,
            "a lockfile in another directory resolves nothing here"
        );
        assert!(changed("pyproject.toml", &project("==1.0.0"), &project(">=2"), &["poetry.lock"]).is_empty());
    }

    fn reply(body: Value) -> Result<crate::http::Response> {
        Ok(Response { status: 200, headers: Vec::new(), body: body.to_string().into_bytes() })
    }

    #[test]
    fn each_registry_gives_its_own_publish_time() {
        let fetch = |req: Request| -> Result<Response> {
            let url = req.url.as_str();
            assert!(!req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")), "no credential goes to a registry: {url}");
            match url {
                "https://registry.npmjs.org/@acme%2Fpad" => {
                    reply(json!({ "time": { "created": "2020-01-01T00:00:00.000Z", "1.0.1": "2026-12-01T09:00:00.000Z" } }))
                }
                "https://pypi.org/pypi/Idna/3.0/json" => {
                    reply(json!({ "urls": [{ "upload_time_iso_8601": "2026-12-01T09:30:02.5Z" }, { "upload_time_iso_8601": "2026-12-01T09:30:00.1Z" }] }))
                }
                "https://crates.io/api/v1/crates/serde/1.0.200" => reply(json!({ "version": { "created_at": "2026-12-01T08:00:00Z" } })),
                "https://rubygems.org/api/v2/rubygems/rack/versions/3.0.0.json" => reply(json!({ "created_at": "2026-12-01T07:00:00Z" })),
                "https://repo.packagist.org/p2/acme/pad.json" => {
                    reply(json!({ "packages": { "acme/pad": [{ "version": "v1.2.3", "time": "2026-12-01T06:00:00+00:00" }] } }))
                }
                "https://proxy.golang.org/github.com/!burnt!sushi/toml/@v/v1.3.2.info" => reply(json!({ "Version": "v1.3.2", "Time": "2026-12-01T05:00:00Z" })),
                "https://hub.docker.com/v2/repositories/library/node/tags/22.3.0-alpine" => reply(json!({ "tag_last_pushed": "2026-12-01T04:00:00.5Z" })),
                "https://quay.io/api/v1/repository/acme/app/tag/?specificTag=1.2&onlyActiveTags=true" => {
                    reply(json!({ "tags": [{ "name": "1.2", "start_ts": 1_796_100_000 }, { "name": "1.2", "start_ts": 1_796_000_000 }] }))
                }
                "https://nodejs.org/dist/index.json" => reply(json!([{ "version": "v22.3.0", "date": "2026-12-01" }])),
                _ => Ok(Response { status: 404, headers: Vec::new(), body: Vec::new() }),
            }
        };
        let regs = Registries::new(&fetch);
        let at = |kind, source: &str, name: &str, version: &str| regs.lookup(&Release::bare(kind, source, name, version)).expect("reads");
        assert_eq!(at(Kind::Package, "npm", "@acme/pad", "1.0.1"), Lookup::At(t("2026-12-01T09:00:00Z")));
        assert_eq!(at(Kind::Package, "PyPI", "Idna", "3.0"), Lookup::At(t("2026-12-01T09:30:00.1Z")), "the earliest file");
        assert_eq!(at(Kind::Package, "crates.io", "serde", "1.0.200"), Lookup::At(t("2026-12-01T08:00:00Z")));
        assert_eq!(at(Kind::Package, "RubyGems", "rack", "3.0.0"), Lookup::At(t("2026-12-01T07:00:00Z")));
        assert_eq!(at(Kind::Package, "Packagist", "acme/pad", "1.2.3"), Lookup::At(t("2026-12-01T06:00:00Z")));
        assert_eq!(at(Kind::Package, "Go", "github.com/BurntSushi/toml", "1.3.2"), Lookup::At(t("2026-12-01T05:00:00Z")));
        assert_eq!(at(Kind::Image, "docker.io", "node", "22.3.0-alpine"), Lookup::At(t("2026-12-01T04:00:00.5Z")));
        assert_eq!(
            at(Kind::Image, "quay.io", "acme/app", "1.2"),
            Lookup::At(Timestamp::from_second(1_796_100_000).expect("a time")),
            "the newest push of the tag"
        );
        assert_eq!(at(Kind::Runtime, "node", "node", "22.3.0"), Lookup::At(t("2026-12-01T23:59:59Z")), "a day's date counts as the end of that day");
        assert!(matches!(at(Kind::Runtime, "node", "node", "22"), Lookup::Unknown(why) if why.contains("release line")));
        assert!(matches!(at(Kind::Runtime, "python", "python", "3.12.1"), Lookup::Unknown(_)));
        assert!(matches!(at(Kind::Image, "ghcr.io", "acme/app", "1"), Lookup::Unknown(why) if why.contains("ghcr.io")));
        assert!(matches!(at(Kind::Package, "npm", "@acme/pad", "9.9.9"), Lookup::Unknown(_)), "a registry with no time for the version");
        assert!(matches!(at(Kind::Package, "crates.io", "serde", "0.0.1"), Lookup::Unknown(why) if why.contains("404")));
    }

    #[test]
    fn a_failing_registry_is_retried_not_taken_for_unknown() {
        let down = |_: Request| -> Result<Response> { Ok(Response { status: 503, headers: Vec::new(), body: Vec::new() }) };
        let error = Registries::new(&down).lookup(&Release::bare(Kind::Package, "npm", "left-pad", "1.0.1")).expect_err("a failure");
        assert!(error.to_string().contains("HTTP 503"), "{error}");
    }

    #[test]
    fn a_registry_is_asked_once_per_package_while_it_lives() {
        let asked = std::sync::Mutex::new(Vec::<String>::new());
        let fetch = |req: Request| -> Result<Response> {
            asked.lock().expect("lock").push(req.url.clone());
            reply(json!({ "time": { "1.0.0": "2026-11-01T00:00:00Z", "1.0.1": "2026-11-02T00:00:00Z" } }))
        };
        let regs = Registries::new(&fetch);
        let mut items = vec![release("npm", "left-pad", "1.0.0", None), release("npm", "left-pad", "1.0.1", None)];
        items.iter_mut().for_each(|r| r.unread = None);
        regs.resolve(&mut items).expect("resolves");
        regs.resolve(&mut items).expect("resolves");
        assert_eq!(asked.lock().expect("lock").len(), 1, "one packument for both versions, and nothing again once they are known");
        assert_eq!(items[1].published_at.as_deref(), Some("2026-11-02T00:00:00.000Z"));
    }

    #[test]
    fn what_a_file_pins_is_read_per_ecosystem_and_images_by_reference() {
        let lock = r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/left-pad":{"version":"1.0.1"},"node_modules/@acme/pad":{"version":"2.0.0"}}}"#;
        let found: Vec<String> = versions_in("package-lock.json", lock, &[]).iter().map(Release::label).collect();
        assert_eq!(found, ["npm @acme/pad 2.0.0", "npm left-pad 1.0.1"]);
        let docker = "ARG TAG=22.3.0\nFROM node:${TAG}-alpine AS build\nFROM scratch\nFROM build\nFROM redis@sha256:abc\n";
        let found: Vec<String> = versions_in("Dockerfile", docker, &[]).iter().map(Release::label).collect();
        assert_eq!(found, ["image redis@sha256:abc", "image node:22.3.0-alpine"], "a digest with no tag is a version nothing can be read for");
        let nvmrc: Vec<String> = versions_in(".nvmrc", "v22.3.0\n", &[]).iter().map(Release::label).collect();
        assert_eq!(nvmrc, ["node 22.3.0"]);
    }
}
