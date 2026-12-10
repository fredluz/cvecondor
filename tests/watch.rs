// Copyright 2026 The CVECondor Authors
// SPDX-License-Identifier: Apache-2.0

//! The watch cycle against a fixture inventory and a network double: baseline, groups, batches,
//! fix waits, vendor incidents, ratings, secrets.

mod common;

use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::Result;
use common::{Net, OsvStub, Recorder, RssItem, SharedNet, TestConfig, inventory, network, recorder, rss, shared, test_config};
use cvecondor::config::{Mode, NotifyEvent};
use cvecondor::feeds::{FeedState, NEWS_SOURCES, ProseItem, SOURCES, SourceDef};
use cvecondor::fixes::{FixWait, WaitPackage};
use cvecondor::matching::Severity;
use cvecondor::state::{read_state, slug, write_state};
use cvecondor::types::Inventory;
use cvecondor::util::{iso, parse_time};
use cvecondor::vendors::UserVendor;
use cvecondor::watch::{
    Affected, AssessInput, Case, CaseState, CaseStatus, CycleDeps, CycleSummary, JudgeVendorFn, RespondFn, Run, StatusReason, assess, case_mode, run_cycle,
};
use indexmap::IndexMap;
use jiff::Timestamp;
use regex::Regex;
use serde_json::{Value, json};

/// OSV's `database_specific` for a HIGH advisory.
fn high() -> Value {
    json!({ "severity": "HIGH" })
}

fn stub(id: &str, modified: &str) -> OsvStub {
    OsvStub { id: id.to_string(), modified: modified.to_string() }
}

fn matches(pattern: &str, text: &str) -> bool {
    Regex::new(pattern).expect("a valid pattern").is_match(text)
}

/// A case with the required fields, as the state file holds one; `extra` replaces or adds fields.
fn case(key: &str, places: &[(&str, &str)], extra: Value) -> Case {
    let mut raw = json!({
        "key": key, "kind": "vulnerability", "title": "a case", "state": "handled", "reason": "high", "severity": "high", "fixAvailable": false,
        "aliases": [], "urls": [], "sources": [], "targets": [],
        "places": places.iter().map(|(host, place)| json!({ "host": host, "where": place })).collect::<Vec<_>>(),
        "firstSeen": "2026-10-21T07:00:00Z", "updatedAt": "2026-10-21T07:00:00Z"
    });
    if let Value::Object(extra) = extra {
        raw.as_object_mut().expect("an object").extend(extra);
    }
    serde_json::from_value(raw).expect("the case parses")
}

struct Harness {
    config: TestConfig,
    net: SharedNet,
    rec: Recorder,
    responded: Arc<Mutex<Vec<(Case, Mode)>>>,
    runs: Arc<Mutex<Vec<Run>>>,
    clock: AtomicI64,
}

impl Harness {
    fn new(net: Net, extra: Value) -> Self {
        let config = test_config(extra);
        write_state(&config.state_dir, "inventory.json", &inventory()).expect("writes the inventory");
        let clock = parse_time("2026-10-21T08:00:00Z").expect("a time").as_millisecond();
        Self { config, net: shared(net), rec: recorder(), responded: Arc::default(), runs: Arc::default(), clock: AtomicI64::new(clock) }
    }

    fn cycle(&self) -> CycleSummary {
        self.cycle_with(None)
    }

    /// A cycle whose vendor judge answers `label` to every vendor item.
    fn cycle_judging(&self, label: &'static str) -> CycleSummary {
        let judge = move |_: &UserVendor, _: &[ProseItem]| -> Result<String> { Ok(label.to_string()) };
        self.cycle_with(Some(&judge))
    }

    fn cycle_with(&self, judge_vendor: Option<JudgeVendorFn>) -> CycleSummary {
        self.clock.fetch_add(6 * 60_000, Ordering::SeqCst);
        let sources: Vec<SourceDef> = SOURCES.iter().chain(NEWS_SOURCES.iter()).cloned().collect();
        let fetch = network(&self.net, &sources);
        let now = || Timestamp::from_millisecond(self.clock.load(Ordering::SeqCst)).expect("a valid time");
        let respond = |c: &Case, _file: &Path, mode: Mode, run: Run| -> Result<()> {
            self.responded.lock().unwrap_or_else(PoisonError::into_inner).push((c.clone(), mode));
            self.runs.lock().unwrap_or_else(PoisonError::into_inner).push(run);
            Ok(())
        };
        let respond: Option<RespondFn> = if self.config.responder.is_some() { Some(&respond) } else { None };
        let deps = CycleDeps { fetch: &fetch, now: &now, judge: None, judge_vendor, respond, notify: self.rec.notifier(), log: &|_| {} };
        run_cycle(&self.config, &deps).expect("the cycle runs")
    }

    fn net(&self, edit: impl FnOnce(&mut Net)) {
        edit(&mut self.net.lock().unwrap_or_else(PoisonError::into_inner));
    }

    fn cases(&self) -> IndexMap<String, Case> {
        read_state(&self.config.state_dir, "cases.json").unwrap_or_default()
    }

    fn put_case(&self, c: Case) {
        let mut cases = self.cases();
        cases.insert(c.key.clone(), c);
        write_state(&self.config.state_dir, "cases.json", &cases).expect("writes the cases");
    }

    fn advance(&self, ms: i64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    fn responded(&self) -> Vec<(Case, Mode)> {
        self.responded.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn told(&self, event: NotifyEvent) -> Vec<cvecondor::notify::Notice> {
        self.rec.notices().into_iter().filter(|n| n.event == event).collect()
    }
}

fn claude() -> Value {
    json!({ "responder": { "agent": "claude" } })
}

#[test]
fn one_response_per_advisory_never_twice_and_again_when_the_fix_is_announced() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.feeds.insert("cert-eu".into(), rss(&[]));
    let h = Harness::new(net, claude());
    h.cycle(); // baseline: what the feed already carries is not news
    let advisory = |description: &str| rss(&[RssItem { guid: "adv-2026-018", title: "2026-018: Critical Vulnerabilities in PHP", description }]);
    h.net(|n| {
        n.feeds.insert("cert-eu".into(), advisory("Two critical PHP vulnerabilities could affect all PHP versions. A fix is scheduled."));
    });
    h.cycle();
    assert_eq!(h.responded().len(), 1);
    let (c, _) = &h.responded()[0];
    assert!(c.targets.contains(&"web1 container:blog-wordpress-1 php 8.3.28 exposed: blog.example.com".to_string()));
    assert!(c.reason.contains("mitigate until it ships"));
    h.cycle(); // unchanged feed: nothing new
    assert_eq!(h.responded().len(), 1);
    h.net(|n| {
        n.feeds.insert("cert-eu".into(), advisory("The fixes were released today in PHP 8.3.36. Patch immediately."));
    });
    h.cycle();
    assert_eq!(h.responded().len(), 2);
    assert!(h.responded()[1].0.reopened_at.is_some());
}

#[test]
fn the_baseline_is_told_critical_and_high_already_present_at_install_open_cases_lower_is_recorded_only() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.osv.insert("left-pad".into(), vec![stub("GHSA-high", "2026-01-01T00:00:00Z")]);
    net.osv.insert("right-pad".into(), vec![stub("GHSA-med", "2026-01-01T00:00:00Z")]);
    net.records.insert(
        "GHSA-high".into(),
        json!({
            "id": "GHSA-high", "modified": "2026-01-01T00:00:00Z", "aliases": ["CVE-2026-1111"], "summary": "left-pad RCE", "database_specific": high(),
            "affected": [{ "package": { "ecosystem": "npm", "name": "left-pad" }, "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "1.0.1" }] }] }]
        }),
    );
    net.records.insert(
        "GHSA-med".into(),
        json!({ "id": "GHSA-med", "modified": "2026-01-01T00:00:00Z", "summary": "right-pad ReDoS", "database_specific": { "severity": "MODERATE" }, "affected": [] }),
    );
    let h = Harness::new(net, json!({}));
    h.cycle();
    let cases = h.cases();
    assert_eq!(cases["CVE-2026-1111"].state, CaseState::Handled);
    assert_eq!(cases["CVE-2026-1111"].baseline, Some(true));
    assert_eq!(cases.len(), 1, "the moderate baseline finding is recorded in known.json, not opened");
    let told = h.told(NotifyEvent::Case);
    assert_eq!(told.len(), 1, "one message for the batch");
    assert!(matches(r"^1 new case\(s\): 1 (act this week|plan it)", &told[0].title));
    let batch_file = std::fs::read_to_string(told[0].report_path.as_ref().expect("a batch file")).expect("the batch file is written");
    assert!(batch_file.contains("already present at install"));
    assert!(batch_file.contains("left-pad 1.0.0 (package-lock.json) fixed in 1.0.1"));
}

#[test]
fn new_package_advisories_in_one_place_make_one_case_a_medium_one_is_recorded_not_notified() {
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), claude());
    h.cycle();
    h.net(|n| {
        n.osv_head = "2026-10-21T09:00:00Z".into();
        n.osv.insert("left-pad".into(), vec![stub("GHSA-aaaa", "2026-10-21T09:00:00Z")]);
        n.osv.insert("right-pad".into(), vec![stub("GHSA-bbbb", "2026-10-21T09:00:00Z")]);
        n.osv.insert("vim".into(), vec![stub("UBUNTU-CVE-2026-1", "2026-10-21T09:00:00Z")]);
        n.records.insert(
            "GHSA-aaaa".into(),
            json!({ "id": "GHSA-aaaa", "modified": "2026-10-21T09:00:00Z", "aliases": ["CVE-2026-1111"], "summary": "left-pad RCE", "database_specific": high(), "affected": [] }),
        );
        n.records.insert(
            "GHSA-bbbb".into(),
            json!({
                "id": "GHSA-bbbb", "modified": "2026-10-21T09:00:00Z", "aliases": ["CVE-2026-2222"], "summary": "right-pad prototype pollution", "database_specific": high(), "affected": []
            }),
        );
        n.records.insert(
            "UBUNTU-CVE-2026-1".into(),
            json!({ "id": "UBUNTU-CVE-2026-1", "modified": "2026-10-21T09:00:00Z", "severity": [{ "type": "Ubuntu", "score": "medium" }], "affected": [] }),
        );
    });
    h.cycle();
    assert_eq!(h.responded().len(), 1);
    assert!(matches(r"^2 vulnerabilities in github repo:acme/api", &h.responded()[0].0.title));
    assert_eq!(h.cases()["UBUNTU-CVE-2026-1"].state, CaseState::Watch);
    assert_eq!(h.told(NotifyEvent::Case).len(), 1, "one message for the batch, none per case");
}

#[test]
fn a_place_group_is_named_after_its_exploited_advisory_not_its_most_severe_one() {
    let kev = json!({
        "vulnerabilities": [{ "cveID": "CVE-2026-2222", "vendorProject": "acme", "product": "right-pad", "vulnerabilityName": "smuggling", "dateAdded": "2026-09-02", "shortDescription": "" }]
    });
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.feeds.insert("cisa-kev".into(), kev.to_string());
    let h = Harness::new(net, claude());
    h.cycle();
    h.net(|n| {
        n.osv_head = "2026-10-21T09:00:00Z".into();
        n.osv.insert("left-pad".into(), vec![stub("GHSA-aaaa", "2026-10-21T09:00:00Z")]);
        n.osv.insert("right-pad".into(), vec![stub("GHSA-bbbb", "2026-10-21T09:00:00Z")]);
        n.records.insert(
            "GHSA-aaaa".into(),
            json!({
                "id": "GHSA-aaaa", "modified": "2026-10-21T09:00:00Z", "aliases": ["CVE-2026-1111"], "summary": "left-pad TLS name spoofing",
                "database_specific": { "severity": "CRITICAL" }, "affected": []
            }),
        );
        n.records.insert(
            "GHSA-bbbb".into(),
            json!({
                "id": "GHSA-bbbb", "modified": "2026-10-21T09:00:00Z", "aliases": ["CVE-2026-2222"], "summary": "right-pad request smuggling", "database_specific": high(), "affected": []
            }),
        );
    });
    h.cycle();
    let (c, _) = &h.responded()[0];
    assert_eq!(c.key, "CVE-2026-2222");
    assert_eq!(c.exploited, Some(true));
    assert!(matches(r"^2 vulnerabilities in github repo:acme/api: right-pad request smuggling; left-pad", &c.title));
}

#[test]
fn a_batch_is_told_in_one_message_urgent_first_its_results_come_as_one_report_once_every_response_has_finished() {
    let config = test_config(json!({ "responder": { "agent": "claude", "maxPerCycle": 1 } }));
    let dir = config.state_dir.clone();
    write_state(&dir, "inventory.json", &inventory()).expect("writes the inventory");
    let net = shared(Net::new("2026-10-20T00:00:00Z"));
    let rec = recorder();
    let started: Mutex<Vec<Case>> = Mutex::new(Vec::new());
    let clock = AtomicI64::new(parse_time("2026-10-21T08:00:00Z").expect("a time").as_millisecond());
    let finish = |c: &Case, message: &str| {
        let report = c.report.as_ref().expect("a report path");
        std::fs::write(report, format!("## Message\n{message}\n")).expect("writes the report");
        write_state(
            &dir,
            &format!("responses/{}.json", slug(&c.key)),
            &json!({ "key": c.key, "state": "done", "startedAt": "2026-10-21T08:00:00Z", "finishedAt": "2026-10-21T09:00:00Z", "report": report }),
        )
        .expect("writes the response");
    };
    let cycle = || {
        clock.fetch_add(6 * 60_000, Ordering::SeqCst);
        let sources: Vec<SourceDef> = SOURCES.iter().chain(NEWS_SOURCES.iter()).cloned().collect();
        let fetch = network(&net, &sources);
        let now = || Timestamp::from_millisecond(clock.load(Ordering::SeqCst)).expect("a valid time");
        let respond = |c: &Case, _file: &Path, _mode: Mode, _run: Run| -> Result<()> {
            std::fs::create_dir_all(Path::new(c.report.as_ref().expect("a report path")).parent().expect("a parent")).expect("creates the reports dir");
            let at = iso(now());
            write_state(&dir, &format!("responses/{}.json", slug(&c.key)), &json!({ "key": c.key, "state": "running", "startedAt": at }))
                .expect("writes the response");
            started.lock().unwrap_or_else(PoisonError::into_inner).push(c.clone());
            Ok(())
        };
        let deps = CycleDeps { fetch: &fetch, now: &now, judge: None, judge_vendor: None, respond: Some(&respond), notify: rec.notifier(), log: &|_| {} };
        run_cycle(&config, &deps).expect("the cycle runs");
    };
    let started_at = |i: usize| started.lock().unwrap_or_else(PoisonError::into_inner)[i].clone();
    cycle();
    {
        let mut net = net.lock().unwrap_or_else(PoisonError::into_inner);
        net.osv_head = "2026-10-21T09:00:00Z".into();
        net.osv.insert("left-pad".into(), vec![stub("GHSA-aaaa", "2026-10-21T09:00:00Z")]);
        net.osv.insert("certifi".into(), vec![stub("GHSA-cccc", "2026-10-21T09:00:00Z")]);
        net.records.insert(
            "GHSA-aaaa".into(),
            json!({
                "id": "GHSA-aaaa", "modified": "2026-10-21T09:00:00Z", "aliases": ["CVE-2026-1111"], "summary": "left-pad RCE", "database_specific": { "severity": "CRITICAL" }, "affected": []
            }),
        );
        net.records.insert(
            "GHSA-cccc".into(),
            json!({ "id": "GHSA-cccc", "modified": "2026-10-21T09:00:00Z", "aliases": ["CVE-2026-3333"], "summary": "certifi bad root", "database_specific": high(), "affected": [] }),
        );
    }
    cycle();
    let told: Vec<_> = rec.notices().into_iter().filter(|n| n.event == NotifyEvent::Case).collect();
    assert_eq!(told.len(), 1, "both new cases in one message");
    assert!(matches(r"^2 new case\(s\): 1 act this week, 1 plan it$", &told[0].title));
    let text = &told[0].text;
    assert!(text.find("ACT THIS WEEK") < text.find("PLAN IT"), "the urgent one leads");
    assert!(text.contains("• left-pad RCE\n  where: acme/api\n"));
    assert!(text.contains("PLAN IT (1), by place:\n- acme/worker: 1"));
    assert_eq!(started.lock().unwrap_or_else(PoisonError::into_inner).len(), 1, "maxPerCycle still paces the responder");
    assert_eq!(started_at(0).title, "left-pad RCE");
    let reports = || rec.notices().into_iter().filter(|n| n.event == NotifyEvent::Report).collect::<Vec<_>>();
    finish(&started_at(0), "Plan it: the vulnerable path is never called here.\nProposed: bump left-pad to 1.0.1.");
    cycle();
    assert_eq!(reports().len(), 0, "no report while a case in the batch is still pending");
    finish(&started_at(1), "Act this week: certifi is used by the worker for every outbound call.");
    cycle();
    let reports = reports();
    assert_eq!(reports.len(), 1, "one report for the batch");
    assert!(matches(r"^Results for 2 case\(s\): 1 act this week, 1 plan it$", &reports[0].title), "the responder's ratings replace the watcher's");
    assert!(reports[0].text.contains("ACT THIS WEEK (1)\n• certifi bad root (acme/worker)\n  Act this week: certifi is used"));
    assert!(reports[0].text.contains("PLAN IT (1)\n- left-pad RCE (acme/api): Plan it: the vulnerable path is never called here."));
    cycle();
    assert_eq!(rec.notices().len(), 2, "nothing more: no per-case messages, no second report");
}

fn left_pad_wait() -> Value {
    json!([{ "kind": "package", "ecosystem": "npm", "name": "left-pad", "atLeast": "1.0.1" }])
}

fn registry(versions: &[&str]) -> (String, Value) {
    let versions: serde_json::Map<String, Value> = versions.iter().map(|v| ((*v).to_string(), json!({}))).collect();
    ("https://registry.npmjs.org/left-pad".to_string(), json!({ "versions": versions }))
}

#[test]
fn a_wait_already_met_at_its_first_check_a_release_the_response_knew_of_does_not_reopen_the_case() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.routes.push(registry(&["1.0.0", "1.0.1"]));
    let h = Harness::new(net, claude());
    h.cycle();
    h.put_case(case(
        "CVE-2026-9",
        &[("github", "repo:acme/api")],
        json!({ "title": "left-pad RCE", "fixAvailable": true, "waitingFor": left_pad_wait(), "report": "/tmp/r.md" }),
    ));
    h.cycle();
    assert_eq!(h.responded().len(), 0, "no \"fix shipped\" for a release that was already out");
    assert_eq!(h.cases()["CVE-2026-9"].state, CaseState::Handled);
    assert_eq!(h.cases()["CVE-2026-9"].waiting_for, Some(vec![]), "the met wait is dropped");
}

#[test]
fn a_handled_case_waiting_for_a_release_reopens_when_it_ships_to_apply_it_and_remove_the_workaround() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.routes.push(registry(&["1.0.0"]));
    let h = Harness::new(net, claude());
    h.cycle();
    h.put_case(case("CVE-2026-9", &[("github", "repo:acme/api")], json!({ "title": "left-pad RCE", "waitingFor": left_pad_wait(), "report": "/tmp/r.md" })));
    h.cycle();
    assert_eq!(h.responded().len(), 0, "not shipped yet");
    h.net(|n| n.routes = vec![registry(&["1.0.0", "1.0.1"])]);
    h.cycle();
    assert_eq!(h.responded().len(), 0, "checked at most every 30 minutes");
    h.advance(30 * 60_000);
    h.cycle();
    assert_eq!(h.responded().len(), 1);
    let (c, _) = &h.responded()[0];
    assert!(c.reason.contains("fix shipped: npm left-pad >= 1.0.1 (1.0.1); apply it and remove the temporary mitigation"));
    assert_eq!(c.previous_report.as_deref(), Some("/tmp/r.md"));
}

#[test]
fn a_fixed_release_that_is_out_but_young_keeps_the_case_waiting_with_the_time_it_turns_old_enough() {
    let (url, mut body) = registry(&["1.0.0", "1.0.1"]);
    body["time"] = json!({ "1.0.0": "2026-09-01T00:00:00Z", "1.0.1": "2026-10-21T07:00:00Z" });
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.routes.push((url, body));
    let h = Harness::new(net, claude());
    h.cycle();
    h.put_case(case("CVE-2026-9", &[("github", "repo:acme/api")], json!({ "title": "left-pad RCE", "waitingFor": left_pad_wait(), "report": "/tmp/r.md" })));
    h.cycle(); // 1.0.1 is out, an hour old
    assert_eq!(h.responded().len(), 0, "a fix younger than the release age is not one to apply yet");
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Upstream)), "{c:?}");
    assert_eq!(
        c.status_detail(),
        "a fixed release old enough to use: npm left-pad 1.0.1 is out but not 24 hours old yet (not before 2026-10-22T07:00:00.000Z)"
    );
    h.advance(22 * HOUR);
    h.cycle();
    assert_eq!(h.responded().len(), 0, "at 06:30 the next day it is still under 24 hours old");
    h.advance(HOUR);
    h.cycle();
    assert_eq!(h.responded().len(), 1, "a day old: the case reopens to apply it");
    assert!(h.responded()[0].0.reason.contains("fix shipped: npm left-pad >= 1.0.1 (1.0.1)"));
}

#[test]
fn a_fix_osv_names_only_for_another_distro_release_does_not_reopen_the_case() {
    let record = |fixed_for: &[&str]| -> Value {
        let affected: Vec<Value> = ["Debian:12", "Debian:14"]
            .iter()
            .map(|ecosystem| {
                let mut events = vec![json!({ "introduced": "0" })];
                if fixed_for.contains(ecosystem) {
                    events.push(json!({ "fixed": "1:9.2p1-2+deb12u9" }));
                }
                json!({ "package": { "ecosystem": ecosystem, "name": "openssh" }, "ranges": [{ "type": "ECOSYSTEM", "events": events }] })
            })
            .collect();
        json!({ "id": "DEBIAN-CVE-2026-7", "modified": "2026-10-21T00:00:00Z", "aliases": ["CVE-2026-7"], "affected": affected })
    };
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.records.insert("DEBIAN-CVE-2026-7".into(), record(&["Debian:14"]));
    let h = Harness::new(net, claude());
    h.cycle();
    let wait = FixWait::Osv { id: "DEBIAN-CVE-2026-7".into(), packages: vec![WaitPackage { ecosystem: "Debian:12".into(), name: "openssh".into() }] };
    h.put_case(case(
        "CVE-2026-7",
        &[("web1", "host")],
        json!({ "title": "openssh", "aliases": ["DEBIAN-CVE-2026-7"], "waitingFor": [serde_json::to_value(&wait).expect("a wait serializes")] }),
    ));
    h.cycle();
    assert_eq!(h.responded().len(), 0, "fixed for Debian 14 only: still waiting on Debian 12");
    h.net(|n| {
        n.records.insert("DEBIAN-CVE-2026-7".into(), record(&["Debian:12", "Debian:14"]));
    });
    h.advance(30 * 60_000);
    h.cycle();
    assert_eq!(h.responded().len(), 1, "fixed for Debian 12 now");
    assert_eq!(h.cases()["CVE-2026-7"].waiting_for, Some(vec![]), "the shipped wait is done");
}

#[test]
fn vendor_news_an_outage_stays_quiet_a_breach_names_the_keys_to_rotate_never_their_values() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.feeds.insert("news:hacker-news".into(), rss(&[]));
    let h = Harness::new(net, json!({}));
    h.cycle();
    h.net(|n| {
        n.feeds.insert(
            "news:hacker-news".into(),
            rss(&[
                RssItem { guid: "hn-1", title: "Railway is down: elevated error rates on deploys", description: "Outage" },
                RssItem {
                    guid: "hn-2",
                    title: "Railway security incident: unauthorized access to customer environment variables",
                    description: "Railway says an attacker accessed secrets; rotate your tokens.",
                },
            ]),
        );
    });
    h.advance(15 * 60_000); // news feeds are polled every 15 minutes
    h.cycle();
    let vendor: Vec<Case> = h.cases().into_values().filter(|c| c.kind == cvecondor::watch::CaseKind::Vendor).collect();
    assert_eq!(vendor.len(), 1);
    let notice = h.told(NotifyEvent::Case).remove(0);
    assert!(matches(r"^1 new case\(s\): 1 act today", &notice.title));
    assert!(notice.text.contains("RAILWAY_TOKEN"));
    assert!(notice.text.contains("STRIPE_SECRET_KEY: set for github repo:acme/api, which deploys on Railway"));
    assert!(!notice.text.contains("OPENAI_API_KEY"), "an unrelated key in another place is not listed");
    let urgent = h.told(NotifyEvent::Urgent);
    assert_eq!(urgent.len(), 1, "act today interrupts the user, once");
    assert!(matches(r"^Act today: Railway: .+ in acme/api: rotate \d+ key\(s\) tied to it$", &urgent[0].title));
    assert_eq!(urgent[0].text, "", "one line, no body");
}

#[test]
fn a_vendor_blog_post_the_classifier_cannot_call_an_incident_opens_no_case_and_pages_nobody() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.feeds.insert("news:hacker-news".into(), rss(&[]));
    let h = Harness::new(net, json!({}));
    h.cycle();
    h.net(|n| {
        n.feeds.insert(
            "news:hacker-news".into(),
            rss(&[RssItem {
                guid: "hn-3",
                title: "Railway: How bug bounty sharpens one researcher's security skills",
                description: "A researcher on the Railway security program tells how hunting each security issue taught them to rotate habits.",
            }]),
        );
    });
    h.advance(15 * 60_000);
    h.cycle_judging("unsure");
    let vendor: Vec<Case> = h.cases().into_values().filter(|c| c.kind == cvecondor::watch::CaseKind::Vendor).collect();
    assert_eq!(vendor.len(), 1, "recorded for the agent");
    assert_eq!(vendor[0].state, CaseState::Unsure, "but not a case to act on");
    assert!(h.told(NotifyEvent::Urgent).is_empty(), "no Act today page");
    assert!(h.told(NotifyEvent::Case).is_empty());
}

#[test]
fn news_of_another_projects_compromise_that_names_a_vendor_only_in_its_summary_opens_no_vendor_case() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.feeds.insert("news:hacker-news".into(), rss(&[]));
    let h = Harness::new(net, json!({}));
    h.cycle();
    h.net(|n| {
        n.feeds.insert(
            "news:hacker-news".into(),
            rss(&[RssItem {
                guid: "hn-4",
                title: "PromptRouter Compromised in Fresh Supply Chain Attack",
                description: "Hackers used compromised Railway CLI OAuth tokens to push and approve malicious packages on PyPI and Docker.",
            }]),
        );
    });
    h.advance(15 * 60_000);
    // The classifier reads "compromised Railway ... tokens" and calls it an incident: the vendor is only the attack's tool, not its subject.
    h.cycle_judging("security-incident");
    assert!(h.cases().values().all(|c| c.kind != cvecondor::watch::CaseKind::Vendor), "no Railway case for PromptRouter's compromise");
    assert!(h.told(NotifyEvent::Urgent).is_empty(), "no Act today page, no keys to rotate");
    assert!(h.told(NotifyEvent::Case).is_empty());
}

#[test]
fn with_a_responder_a_vendor_incident_goes_to_it_and_the_watcher_pages_nobody_itself() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.feeds.insert("news:hacker-news".into(), rss(&[]));
    let h = Harness::new(net, claude());
    h.cycle();
    h.net(|n| {
        n.feeds.insert(
            "news:hacker-news".into(),
            rss(&[RssItem {
                guid: "hn-5",
                title: "Railway security incident: unauthorized access to customer environment variables",
                description: "Railway says an attacker accessed secrets; rotate your tokens.",
            }]),
        );
    });
    h.advance(15 * 60_000);
    h.cycle_judging("security-incident");
    let responded = h.responded();
    assert_eq!(responded.len(), 1, "the responder reads the sources and checks the exposure");
    assert_eq!(responded[0].0.kind, cvecondor::watch::CaseKind::Vendor);
    assert!(h.told(NotifyEvent::Urgent).is_empty(), "a page about keys comes from the responder's triage, not the headline");
    let notice = h.told(NotifyEvent::Case).remove(0);
    assert!(matches(r"^1 new case\(s\): 1 act this week", &notice.title), "{}", notice.title);
}

/// A settled issue is never raised twice: a second source's copy of the same story joins the handled case and
/// pushes nothing; only an item that changes what to do (exploitation in the wild, a fix it lacks) reopens it.
#[test]
fn a_second_source_reporting_a_handled_vendor_incident_joins_the_case_and_sends_nothing() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.feeds.insert("news:hacker-news".into(), rss(&[]));
    net.feeds.insert("news:securityweek".into(), rss(&[]));
    let h = Harness::new(net, claude());
    h.cycle();
    h.net(|n| {
        n.feeds.insert(
            "news:hacker-news".into(),
            rss(&[RssItem {
                guid: "hn-railway-breach",
                title: "Railway security incident: unauthorized access to customer environment variables",
                description: "Railway says an attacker accessed secrets (CVE-2026-9876); rotate your tokens.",
            }]),
        );
    });
    h.advance(15 * 60_000);
    h.cycle_judging("security-incident");
    assert_eq!(h.responded().len(), 1);
    let key = format!("vendor:railway:{}", slug("hn-railway-breach"));
    assert_eq!(h.cases()[&key].state, CaseState::Handled);

    // Another feed tells the same story and links the same CVE: it joins the case, nothing is sent again.
    h.net(|n| {
        n.feeds.insert(
            "news:securityweek".into(),
            rss(&[RssItem {
                guid: "sw-railway-breach",
                title: "Railway breach under investigation",
                description: "The breach is now tracked as CVE-2026-9876; rotate your tokens.",
            }]),
        );
    });
    h.advance(15 * 60_000);
    h.cycle_judging("security-incident");
    assert_eq!(h.responded().len(), 1, "the joined item starts no new response");
    let c = &h.cases()[&key];
    assert_eq!(c.state, CaseState::Handled, "it joins; it does not reopen");
    assert_eq!(h.cases().values().filter(|c| c.kind == cvecondor::watch::CaseKind::Vendor).count(), 1, "no second case for the same incident");
    assert!(c.sources.contains(&"news:securityweek".to_string()), "the second source is recorded");
    assert_eq!(c.items.as_ref().map(|i| i.len()), Some(2), "both reports stay on the case");
    let urgent: Vec<_> = h.told(NotifyEvent::Urgent).into_iter().filter(|n| n.key.as_deref() == Some(key.as_str())).collect();
    assert!(urgent.is_empty(), "a settled issue is never raised twice");
}

#[test]
fn a_handled_case_reopens_only_for_what_changes_what_to_do() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.feeds.insert("cisa-kev".into(), json!({ "vulnerabilities": [] }).to_string());
    let h = Harness::new(net, claude());
    h.cycle(); // baseline
    h.put_case(case(
        "vendor:railway:hn-railway-breach",
        &[("github", "repo:acme/api")],
        json!({
            "kind": "vendor", "title": "Railway: breach reported", "state": "handled",
            "report": "/data/reports/earlier.md",
            "aliases": ["CVE-2026-9876"], "urls": ["https://example.org/hn-railway-breach"], "sources": ["news:hacker-news"],
            "items": [{ "source": "news:hacker-news", "id": "hn-railway-breach", "title": "Railway breach", "text": "", "url": "https://example.org/hn-railway-breach" }]
        }),
    ));
    // The same item again, only edited ("still under investigation"): joins the case, no new response.
    h.net(|n| {
        n.feeds.insert(
            "news:hacker-news".into(),
            rss(&[RssItem {
                guid: "hn-railway-breach",
                title: "Railway breach under investigation",
                description: "Still under investigation; rotate your tokens.",
            }]),
        );
    });
    h.advance(15 * 60_000);
    h.cycle();
    assert!(h.responded().is_empty(), "a re-report of what was handled starts nothing");
    assert_eq!(h.cases()["vendor:railway:hn-railway-breach"].state, CaseState::Handled);

    // CISA lists it as exploited: that changes what to do, so the case reopens and its reason says what is new.
    h.net(|n| {
        n.feeds.insert(
            "cisa-kev".into(),
            json!({
                "vulnerabilities": [{ "cveID": "CVE-2026-9876", "vendorProject": "Railway", "product": "Railway", "vulnerabilityName": "token leak", "dateAdded": "2026-10-21", "shortDescription": "Seen exploited.", "requiredAction": "Rotate." }]
            })
            .to_string(),
        );
    });
    h.cycle();
    let c = &h.cases()["vendor:railway:hn-railway-breach"];
    assert_eq!(c.exploited, Some(true));
    assert!(c.reopened_at.is_some());
    assert!(matches(r"^now exploited in the wild: ", &c.reason), "{}", c.reason);
    assert!(!c.fix_available, "a KEV listing announces no fix");
    assert_eq!(h.responded().len(), 1, "the responder hears about the exploitation");
    assert_eq!(h.responded()[0].0.previous_report.as_deref(), Some("/data/reports/earlier.md"));
    assert!(h.told(NotifyEvent::Urgent).is_empty(), "the reopened case's line comes from its response, not a new page");
}

#[test]
fn acting_is_a_per_place_opt_in() {
    let config = test_config(json!({ "responder": { "agent": "claude", "actOn": ["acme/api", "api.example.com"] } }));
    let inv = inventory();
    let api = ("github", "repo:acme/api");
    let blog = ("web1", "container:blog-wordpress-1");
    assert_eq!(case_mode(&config, &case("a", &[api], json!({})), &inv), Mode::Act);
    assert_eq!(case_mode(&config, &case("a", &[("web1", "container:api")], json!({})), &inv), Mode::Act, "by its public hostname");
    assert_eq!(case_mode(&config, &case("a", &[api, blog], json!({})), &inv), Mode::Propose);
    assert_eq!(case_mode(&test_config(claude()), &case("a", &[api], json!({})), &inv), Mode::Propose);
    let at_install = case("a", &[api], json!({ "baseline": true }));
    assert_eq!(case_mode(&config, &at_install, &inv), Mode::Propose, "found at install: assessed and proposed");
    assert_eq!(case_mode(&config, &Case { exploited: Some(true), ..at_install }, &inv), Mode::Act, "unless exploited in the wild");
    let fixed = case("a", &[blog], json!({ "fixAvailable": true }));
    assert_eq!(case_mode(&config, &fixed, &inv), Mode::Update, "a fixed release is applied by default, opted in or not");
    let except = test_config(json!({ "responder": { "agent": "claude", "updateExcept": ["blog.example.com"] } }));
    assert_eq!(case_mode(&except, &fixed, &inv), Mode::Propose, "unless the service is excepted");
    assert_eq!(case_mode(&config, &Case { fix_available: false, ..fixed }, &inv), Mode::Propose, "no fix: work-arounds need the per-service opt-in");
    let server_packages = case("a", &[("web1", "host")], json!({}));
    let web1 = test_config(json!({ "responder": { "agent": "claude", "actOn": ["web1"] } }));
    assert_eq!(case_mode(&web1, &server_packages, &inv), Mode::Act, "a server's own packages go by its collector name");
}

#[test]
fn the_rating_says_how_serious_it_is_for_this_user_not_the_cvss_label() {
    let inv: Inventory = inventory();
    let item = |host: &str, place: &str, name: &str, version: &str, running: Option<bool>, dev: Option<bool>| Affected {
        host: host.into(),
        r#where: place.into(),
        name: name.into(),
        version: version.into(),
        running,
        dev,
    };
    let rate = |severity: Severity, exploited: bool, affected: &[Affected]| {
        assess(&AssessInput { severity, exploited, malicious: false, affected, inventory: &inv, at_risk: 0 })
    };
    let api = [item("web1", "container:api", "node", "22.23.2", None, None)];
    assert_eq!(rate(Severity::High, true, &api).rating.as_str(), "act today");
    assert!(matches(r"publicly reachable at api\.example\.com", &rate(Severity::High, true, &api).why));
    let stopped = [item("web1", "container:old-shop", "php", "8.2.20", Some(false), None)];
    assert_eq!(rate(Severity::Critical, false, &stopped).rating.as_str(), "not a real risk for you");
    let repo = [item("github", "repo:acme/api", "left-pad", "1.0.0", None, None)];
    assert_eq!(rate(Severity::Critical, false, &repo).rating.as_str(), "act this week");
    let dev = [item("github", "repo:acme/api", "left-pad", "1.0.0", None, Some(true))];
    assert_eq!(rate(Severity::High, false, &dev).rating.as_str(), "not a real risk for you");
}

#[test]
fn secrets_found_where_they_should_not_be_are_told_once_without_values() {
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), json!({}));
    let mut inv = inventory();
    inv.secrets.push(
        serde_json::from_value(json!({
            "host": "github", "where": "repo:acme/blog", "location": ".env", "line": 3, "kind": "env-file", "name": "DB_PASSWORD", "fingerprint": "deadbeef",
            "exposure": "committed-env-file", "risk": "public repo: anyone can read it", "providers": ["database"]
        }))
        .expect("a finding"),
    );
    write_state(&h.config.state_dir, "inventory.json", &inv).expect("writes the inventory");
    h.cycle();
    h.cycle();
    let told = h.told(NotifyEvent::Secrets);
    assert_eq!(told.len(), 1);
    assert!(told[0].text.contains("DB_PASSWORD in .env:3 (fp deadbeef)"));
    assert!(
        !told[0].text.contains("OPENAI_API_KEY") && !told[0].text.contains("RAILWAY_TOKEN"),
        "container env and CI secret names are kept for breach impact, not alerted"
    );
}

/// The security-wg index as the feed serves it: two entries (two CVEs) of one release, matching the fixture's Node versions.
fn node_index() -> String {
    let entry = |cve: &str, description: &str| {
        json!({
            "cve": [cve], "vulnerable": "20.x || 22.x", "patched": "^20.19.7 || ^22.23.3", "severity": "high", "description": description,
            "ref": "https://nodejs.org/en/blog/vulnerability/october-2026-security-releases"
        })
    };
    json!({ "1001": entry("CVE-2026-21001", "a permission model bypass"), "1002": entry("CVE-2026-21002", "an HTTP parser flaw") }).to_string()
}

fn node_blog(description: &str) -> String {
    rss(&[RssItem { guid: "node-oct-2026", title: "Wednesday, October 21, 2026 Security Releases", description }])
}

fn sorted(mut list: Vec<String>) -> Vec<String> {
    list.sort();
    list
}

#[test]
fn one_node_security_release_is_one_case_when_the_blog_post_and_the_index_entries_arrive_together() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.feeds.insert("node-security-blog".into(), rss(&[]));
    net.feeds.insert("node-security-index".into(), "{}".into());
    let h = Harness::new(net, claude());
    h.cycle(); // baseline
    h.net(|n| {
        n.feeds.insert("node-security-blog".into(), node_blog("Node.js will release security updates on Wednesday."));
        n.feeds.insert("node-security-index".into(), node_index());
    });
    h.cycle();
    let cases = h.cases();
    assert_eq!(cases.len(), 1, "{:?}", cases.keys().collect::<Vec<_>>());
    let c = cases.values().next().expect("a case");
    assert_eq!(sorted(c.sources.clone()), ["node-security-blog", "node-security-index"]);
    assert_eq!(sorted(c.aliases.clone()), ["CVE-2026-21001", "CVE-2026-21002"]);
    assert_eq!(c.urls.len(), 2);
    assert!(c.fix_available, "the index says the release is out");
    assert_eq!(h.responded().len(), 1, "one response for the release");

    h.cycle(); // nothing new
    assert_eq!(h.cases().len(), 1);
    assert_eq!(h.responded().len(), 1);
}

#[test]
fn index_entries_arriving_after_the_blog_post_join_its_case_and_announce_the_fix() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.feeds.insert("node-security-blog".into(), rss(&[]));
    net.feeds.insert("node-security-index".into(), "{}".into());
    let h = Harness::new(net, claude());
    h.cycle(); // baseline
    h.net(|n| {
        n.feeds.insert("node-security-blog".into(), node_blog("Node.js will release security updates on Wednesday."));
    });
    h.cycle();
    let before = h.cases();
    assert_eq!(before.len(), 1);
    let key = before.keys().next().expect("a case").clone();
    assert!(!before[&key].fix_available, "a post ahead of the release names no fix");
    assert_eq!(h.responded().len(), 1);

    h.net(|n| {
        n.feeds.insert("node-security-index".into(), node_index());
    });
    h.cycle();
    let after = h.cases();
    assert_eq!(after.len(), 1, "{:?}", after.keys().collect::<Vec<_>>());
    let c = &after[&key];
    assert_eq!(sorted(c.sources.clone()), ["node-security-blog", "node-security-index"]);
    assert_eq!(sorted(c.aliases.clone()), ["CVE-2026-21001", "CVE-2026-21002"]);
    assert!(c.fix_available && c.reopened_at.is_some(), "handled: reopened as a fix announced");
    assert!(matches(r"^fix announced: ", &c.reason), "{}", c.reason);
    assert_eq!(h.responded().len(), 2);
}

#[test]
fn a_judging_case_whose_items_are_gone_is_still_judged_not_left_judging_forever() {
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), json!({}));
    h.cycle();
    h.put_case(case("PROSE-1", &[], json!({ "state": "judging", "reason": "awaiting the classifier" })));
    h.cycle();
    let c = &h.cases()["PROSE-1"];
    assert_eq!(c.state, CaseState::Unsure, "{}", c.reason);
}

#[test]
fn max_per_cycle_is_a_number_a_half_still_allows_one_response() {
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), json!({ "responder": { "agent": "claude", "maxPerCycle": 0.5 } }));
    h.cycle();
    h.net(|n| {
        n.osv_head = "2026-10-21T09:00:00Z".into();
        n.osv.insert("left-pad".into(), vec![stub("GHSA-aaaa", "2026-10-21T09:00:00Z")]);
        n.osv.insert("vim".into(), vec![stub("UBUNTU-CVE-2026-1", "2026-10-21T09:00:00Z")]);
        n.records.insert(
            "GHSA-aaaa".into(),
            json!({ "id": "GHSA-aaaa", "modified": "2026-10-21T09:00:00Z", "aliases": ["CVE-2026-1111"], "summary": "left-pad RCE", "database_specific": high(), "affected": [] }),
        );
        n.records.insert(
            "UBUNTU-CVE-2026-1".into(),
            json!({ "id": "UBUNTU-CVE-2026-1", "modified": "2026-10-21T09:00:00Z", "summary": "vim overflow", "severity": [{ "type": "Ubuntu", "score": "high" }], "affected": [] }),
        );
    });
    h.cycle();
    assert_eq!(h.responded().len(), 1, "{:?}", h.cases().values().map(|c| (&c.key, c.state)).collect::<Vec<_>>());
}

// ---- the retry queue: a response that did not finish is retried, never dropped ----

/// A response record a version before the queue wrote: failed with a bare exit code, the agent's words in its report.
fn failed_response(h: &Harness, key: &str, finished_at: &str, said: &str) {
    let report = h.config.dir.path().join(format!("{}.md", slug(key)));
    std::fs::write(&report, said).expect("writes the report");
    write_state(
        &h.config.state_dir,
        &format!("responses/{}.json", slug(key)),
        &json!({ "key": key, "state": "failed", "startedAt": finished_at, "finishedAt": finished_at, "report": report, "error": "exit 1" }),
    )
    .expect("writes the response");
}

fn handled(key: &str, rating: &str, extra: Value) -> Case {
    let mut c = json!({ "title": key, "assessment": { "rating": rating, "why": "test" }, "handledBy": "responder", "handledAt": "2026-10-20T17:00:00Z" });
    c.as_object_mut().expect("an object").extend(extra.as_object().expect("an object").clone());
    case(key, &[("github", "repo:acme/api")], c)
}

#[test]
fn failed_responses_from_before_the_queue_are_picked_up_and_retried_most_urgent_first_a_few_a_cycle() {
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), claude());
    h.cycle();
    let limit = "You've hit your session limit · resets 7:40pm (UTC)\n";
    for (key, rating, extra) in [
        ("CVE-PLAN", "plan it", json!({})),
        ("CVE-WEEK", "act this week", json!({})),
        ("CVE-EXPLOITED", "plan it", json!({ "exploited": true })),
        ("CVE-TODAY", "act today", json!({})),
    ] {
        h.put_case(handled(key, rating, extra));
        failed_response(&h, key, "2026-10-20T17:30:00Z", limit);
    }
    let summary = h.cycle();
    assert_eq!(summary.queued.len(), 4, "every old failed record is queued, once");
    assert_eq!(h.told(NotifyEvent::Report).len(), 1, "one inbox line for the four, not one each");
    let queue = cvecondor::retry::read(&h.config.state_dir);
    assert!(queue.entries.values().all(|e| e.limit && e.reason.contains("resets 7:40pm (UTC)")), "{queue:?}");
    let keys = |runs: Vec<(Case, Mode)>| runs.into_iter().map(|(c, _)| c.key).collect::<Vec<_>>();
    assert_eq!(keys(h.responded()), ["CVE-EXPLOITED", "CVE-TODAY"], "exploited, then act today; maxPerCycle is 2, the reset does not fire all four");
    assert!(h.runs.lock().unwrap_or_else(PoisonError::into_inner).iter().all(|r| !r.batch && r.retry), "a retry reports on its own and says it is one");

    let again = h.cycle();
    assert!(again.queued.is_empty(), "a record already counted is not queued again");
    assert_eq!(keys(h.responded())[2..], ["CVE-WEEK", "CVE-PLAN"], "the next two come next cycle; the two already started wait out their own backoff");
}

#[test]
fn nothing_starts_before_the_agents_reset_and_a_newer_event_for_a_queued_case_replaces_its_retry() {
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), claude());
    h.cycle();
    // The agent's limit resets at 19:40 UTC today; it is 08:06.
    h.put_case(handled("CVE-QUEUED", "plan it", json!({})));
    failed_response(&h, "CVE-QUEUED", "2026-10-21T08:00:00Z", "You've hit your session limit · resets 7:40pm (UTC)\n");
    // A fresh case, never run: held too, while the agent is out.
    h.put_case(case("CVE-FRESH", &[("github", "repo:acme/api")], json!({ "state": "pending", "title": "fresh" })));
    h.cycle();
    assert!(h.responded().is_empty(), "paused until the reset: neither the retry nor the new case starts");
    assert_eq!(h.cases()["CVE-FRESH"].state, CaseState::Pending, "the new case waits, it is not lost");

    // The case is reopened by a newer event while queued: one run for it, not that run and a retry.
    let mut reopened = h.cases()["CVE-QUEUED"].clone();
    reopened.state = CaseState::Pending;
    h.put_case(reopened);
    h.advance(12 * 3_600_000);
    h.cycle();
    let started: Vec<(String, bool)> = h
        .responded()
        .into_iter()
        .zip(h.runs.lock().unwrap_or_else(PoisonError::into_inner).iter().map(|r| r.retry))
        .map(|((c, _), retry)| (c.key, retry))
        .collect();
    assert_eq!(started.len(), 2, "{started:?}");
    assert!(started.iter().all(|(_, retry)| !retry), "both are new events, run as such: {started:?}");
    assert!(cvecondor::retry::read(&h.config.state_dir).entries.is_empty(), "the newer event took the queued retry's place");
    h.advance(24 * 3_600_000);
    h.cycle();
    assert_eq!(h.responded().len(), 2, "and nothing runs a second time");
}

#[test]
fn a_run_that_finished_after_a_failed_one_clears_the_cases_failure() {
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), claude());
    h.cycle();
    let report = h.config.dir.path().join("late.md");
    std::fs::write(&report, "## Message\nfine for now.\n").expect("writes the report");
    // Folded in already (same report and time), with the failure of the run before still on it.
    h.put_case(handled("CVE-LATE", "plan it", json!({ "dispatchError": "exit 1", "report": report, "handledAt": "2026-10-20T17:40:00Z" })));
    write_state(
        &h.config.state_dir,
        "responses/cve-late.json",
        &json!({ "key": "CVE-LATE", "state": "done", "startedAt": "2026-10-20T17:30:00Z", "finishedAt": "2026-10-20T17:40:00Z", "report": report }),
    )
    .expect("writes the response");
    h.cycle();
    assert_eq!(h.cases()["CVE-LATE"].dispatch_error, None);
    assert!(cvecondor::retry::read(&h.config.state_dir).entries.is_empty());
}

#[test]
fn a_failure_with_no_reset_is_retried_after_a_backoff_and_a_cause_that_never_clears_is_told_once() {
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), claude());
    h.cycle();
    h.put_case(handled("CVE-BROKEN", "act today", json!({})));
    let fail = |at: &str| {
        write_state(
            &h.config.state_dir,
            "responses/cve-broken.json",
            &json!({ "key": "CVE-BROKEN", "state": "failed", "startedAt": at, "finishedAt": at, "error": "exit 1: Invalid API key · Please run /login" }),
        )
        .expect("writes the response");
    };
    let urgent_lines = || h.told(NotifyEvent::Urgent).into_iter().filter(|n| n.title.starts_with("responder can't run")).count();
    for round in 1..=4 {
        fail(&format!("2026-10-21T08:0{round}:00Z"));
        h.advance(3 * 3_600_000);
        h.cycle();
    }
    let queue = cvecondor::retry::read(&h.config.state_dir);
    assert_eq!(queue.entries["CVE-BROKEN"].attempts, 4);
    assert_eq!(urgent_lines(), 1, "said once at the third time, not on every retry");
    assert!(h.told(NotifyEvent::Urgent).iter().any(|n| n.title.contains("Invalid API key")));
}

const CVE_LIST: &str = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/";

/// `cves/deltaLog.json`: runs newest first, each `(fetchTime, new ids, updated ids)`.
fn cve_log(runs: &[(&str, &[&str], &[&str])]) -> (String, Value) {
    let refs = |ids: &[&str]| ids.iter().map(|id| json!({ "cveId": id })).collect::<Vec<_>>();
    let log: Vec<Value> = runs.iter().map(|(time, new, updated)| json!({ "fetchTime": time, "new": refs(new), "updated": refs(updated) })).collect();
    (format!("{CVE_LIST}deltaLog.json"), Value::Array(log))
}

/// A record at its path in the repository: `cves/2026/109xxx/CVE-2026-109619.json`.
fn cve_record(id: &str, cna: Value, adp: Value) -> (String, Value) {
    let (year, number) = id.strip_prefix("CVE-").and_then(|rest| rest.split_once('-')).expect("a CVE id");
    let url = format!("{CVE_LIST}{year}/{}xxx/{id}.json", &number[..number.len() - 3]);
    (url, json!({ "cveMetadata": { "cveId": id, "state": "PUBLISHED", "dateUpdated": "2026-10-22T09:00:00.000Z" }, "containers": { "cna": cna, "adp": adp } }))
}

/// CISA's ADP container saying the CVE is exploited.
fn adp_exploited() -> Value {
    json!([{ "providerMetadata": { "shortName": "CISA-ADP" }, "metrics": [{ "other": { "type": "ssvc", "content": { "options": [{ "Exploitation": "active" }] } } }] }])
}

/// The PHP RCE of Oct 2026 as the CVE List holds it.
fn php_record() -> Value {
    json!({
        "title": "RCE via stale global state",
        "descriptions": [{ "lang": "en", "value": "PHP has various global state that temporarily points into request memory." }],
        "affected": [{
            "vendor": "PHP Group", "product": "PHP", "packageName": "php-src", "defaultStatus": "unaffected",
            "versions": [
                { "status": "affected", "version": "8.2.*", "lessThan": "8.2.35", "versionType": "semver" },
                { "status": "affected", "version": "8.3.*", "lessThan": "8.3.36", "versionType": "semver" },
                { "status": "affected", "version": "8.4.*", "lessThan": "8.4.27", "versionType": "semver" }
            ]
        }],
        "metrics": [{ "format": "CVSS", "cvssV4_0": { "version": "4.0", "baseSeverity": "CRITICAL", "baseScore": 9.2 } }]
    })
}

#[test]
fn a_cve_list_record_with_semver_ranges_opens_one_case_for_each_php_in_range_with_the_release_that_fixes_it() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.routes = vec![cve_log(&[("2026-10-22T08:00:00.000Z", &[], &["CVE-2026-109619"])]), cve_record("CVE-2026-109619", php_record(), json!([]))];
    let h = Harness::new(net, json!({}));
    h.cycle();
    assert!(h.cases().is_empty(), "the first read of the log is history: the record it lists is not news");
    let feeds: IndexMap<String, FeedState> = read_state(&h.config.state_dir, "feeds.json").unwrap_or_default();
    assert_eq!(feeds["cve-list"].cursor.as_deref(), Some("2026-10-22T08:00:00.000Z"));

    h.net(|n| {
        n.routes = vec![
            cve_log(&[("2026-10-22T09:00:00.000Z", &["CVE-2026-109619"], &[]), ("2026-10-22T08:00:00.000Z", &[], &["CVE-2026-109619"])]),
            cve_record("CVE-2026-109619", php_record(), json!([])),
        ];
    });
    let summary = h.cycle();
    assert_eq!(summary.new_cases, ["CVE-2026-109619"]);
    let c = &h.cases()["CVE-2026-109619"];
    // Told to the user: with no responder the notice is the handling.
    assert_eq!((c.state, c.severity, c.fix_available), (CaseState::Handled, Severity::Critical, true), "{}", c.reason);
    assert_eq!(c.sources, ["cve-list"]);
    assert_eq!(c.title, "CVE-2026-109619: RCE via stale global state");
    assert_eq!(
        sorted(c.targets.clone()),
        sorted(vec![
            "web1 container:blog-wordpress-1 php 8.3.28 exposed: blog.example.com fixed in 8.3.36".to_string(),
            "web1 container:old-shop php 8.2.20 (stopped) fixed in 8.2.35".to_string(),
            "github repo:acme/blog php 8.3 (docker-compose.yml) fixed in 8.3.36".to_string(),
        ])
    );
    assert!(h.cycle().new_cases.is_empty(), "the same log again opens nothing");
}

#[test]
fn a_cve_list_record_with_only_product_and_version_strings_goes_the_name_match_path_never_straight_to_a_case() {
    let strings = |text: &str| json!({ "descriptions": [{ "lang": "en", "value": "A flaw in WordPress." }], "affected": [{ "vendor": "WordPress", "product": "WordPress", "versions": [{ "status": "affected", "version": text }] }] });
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.routes = vec![cve_log(&[("2026-10-22T08:00:00.000Z", &[], &[])])];
    let h = Harness::new(net, json!({}));
    h.cycle();
    h.net(|n| {
        n.routes = vec![
            cve_log(&[("2026-10-22T09:00:00.000Z", &["CVE-2026-100002", "CVE-2026-100003"], &[]), ("2026-10-22T08:00:00.000Z", &[], &[])]),
            cve_record("CVE-2026-100002", strings("before 6.8.4"), json!([])),
            cve_record("CVE-2026-100003", strings("6.x"), adp_exploited()),
        ];
    });
    h.cycle();
    let cases = h.cases();
    // Without a classifier the name match decides, as for a prose advisory: set aside when unsure, unless the source is high-signal.
    let quiet = &cases["CVE-2026-100002"];
    assert_eq!(quiet.state, CaseState::Unsure, "{}", quiet.reason);
    assert!(quiet.reason.starts_with("name match (no classifier key)"), "{}", quiet.reason);
    assert_eq!(quiet.sources, ["cve-list"]);
    assert!(quiet.targets.iter().any(|t| t.starts_with("github repo:acme/blog wordpress 6.8.3-php8.3-apache")), "{:?}", quiet.targets);
    // CISA's ADP says it is exploited: that makes the record high-signal.
    let loud = &cases["CVE-2026-100003"];
    assert_eq!((loud.state, loud.exploited), (CaseState::Handled, Some(true)), "{}", loud.reason);
}

#[test]
fn a_cve_list_record_of_a_cve_osv_already_reported_joins_its_case_and_makes_it_urgent_when_cisa_says_exploited() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.routes = vec![cve_log(&[("2026-10-22T08:00:00.000Z", &[], &[])])];
    let h = Harness::new(net, json!({}));
    h.cycle();
    h.put_case(case(
        "CVE-2026-5000",
        &[("github", "repo:acme/api")],
        json!({ "state": "watch", "reason": "low: recorded, not notified", "severity": "low", "aliases": ["GHSA-aaaa-bbbb-cccc", "CVE-2026-5000"], "sources": ["osv:npm"], "targets": ["github repo:acme/api left-pad 1.0.0 (package-lock.json)"] }),
    ));
    let left_pad = json!({
        "title": "left-pad prototype pollution",
        "affected": [{ "vendor": "left-pad", "product": "left-pad", "packageName": "left-pad", "collectionURL": "https://www.npmjs.com", "versions": [{ "status": "affected", "version": "0", "lessThan": "1.3.1", "versionType": "semver" }] }]
    });
    h.net(|n| {
        n.routes = vec![
            cve_log(&[("2026-10-22T09:00:00.000Z", &[], &["CVE-2026-5000"]), ("2026-10-22T08:00:00.000Z", &[], &[])]),
            cve_record("CVE-2026-5000", left_pad, adp_exploited()),
        ];
    });
    let summary = h.cycle();
    assert!(summary.new_cases.is_empty(), "{:?}", summary.new_cases);
    let cases = h.cases();
    assert_eq!(cases.len(), 1);
    let c = &cases["CVE-2026-5000"];
    assert_eq!(c.sources, ["osv:npm", "cve-list"]);
    assert!(c.urls.contains(&"https://www.cve.org/CVERecord?id=CVE-2026-5000".to_string()));
    assert_eq!((c.state, c.exploited, c.fix_available), (CaseState::Handled, Some(true), true), "{}", c.reason);
    assert!(c.targets.iter().any(|t| t.ends_with("fixed in 1.3.1")), "{:?}", c.targets);
}

/// The Brotli advisory of Oct 2026 (CVE-2026-111497), with the fixed releases its public sources name (title and text made
/// up): the C library's record names the library's fixed releases; the runtimes and packages that carry the library fix it
/// at their own versions, which no database had mapped yet.
fn brotli_record() -> Value {
    json!({
        "title": "Brotli decoder overflow",
        "descriptions": [{ "lang": "en", "value": "A crafted stream overflows the Brotli decoder." }],
        "affected": [{
            "vendor": "Google", "product": "Brotli", "defaultStatus": "unaffected",
            "versions": [
                { "status": "affected", "version": "0", "lessThan": "1.0.10", "versionType": "semver" },
                { "status": "affected", "version": "1.1.0", "lessThan": "1.1.1", "versionType": "semver" },
                { "status": "affected", "version": "1.2.0", "lessThan": "1.2.1", "versionType": "semver" }
            ]
        }],
        "metrics": [{ "format": "CVSS", "cvssV3_1": { "version": "3.1", "baseSeverity": "HIGH", "baseScore": 7.5 } }]
    })
}

/// The fixture stack plus what carries the library: containers on Bun and Node (one each already on its fix), Node 20
/// (a line that gets no fix), venvs on the server, and Alpine and Debian images.
fn brotli_stack() -> Inventory {
    let mut inv = inventory();
    let extra: Vec<cvecondor::types::InventoryItem> = serde_json::from_value(json!([
        { "host": "web1", "where": "container:bun-app", "kind": "runtime", "name": "bun", "version": "1.3.5", "path": "image tag: oven/bun:1.3.5-alpine", "running": true },
        { "host": "web1", "where": "container:bun-next", "kind": "runtime", "name": "bun", "version": "1.4.4", "running": true },
        { "host": "web1", "where": "container:legacy-worker", "kind": "runtime", "name": "node", "version": "20.19.6", "running": true },
        { "host": "web1", "where": "container:api-next", "kind": "runtime", "name": "node", "version": "24.22.1", "running": true },
        { "host": "web1", "where": "host", "kind": "package", "ecosystem": "PyPI", "name": "Brotli", "version": "1.2.0", "path": "/opt/worker/.venv" },
        { "host": "web1", "where": "host", "kind": "package", "ecosystem": "PyPI", "name": "brotlicffi", "version": "1.2.1.0", "path": "/opt/reports/.venv" },
        { "host": "web1", "where": "container:edge", "kind": "os-package", "ecosystem": "Alpine:v3.22", "name": "brotli", "version": "1.2.0-r0", "path": "brotli-libs", "running": true },
        { "host": "web1", "where": "container:edge-next", "kind": "os-package", "ecosystem": "Alpine:v3.22", "name": "brotli", "version": "1.2.1-r0", "path": "brotli-libs", "running": true },
        { "host": "web1", "where": "container:docs", "kind": "os-package", "ecosystem": "Debian:12", "name": "brotli", "version": "1.0.9-2+b6", "path": "libbrotli1", "running": true }
    ]))
    .expect("the items parse");
    inv.items.extend(extra);
    inv
}

/// What a responder's run on the split path leaves: its report, with the fixed releases it read at the sources.
fn split_response(h: &Harness, key: &str, fixed: &[&str], finished_at: &str) {
    let block = fixed.join("\n");
    let report = h.config.state_dir.join(format!("{}-split-{}.md", slug(key), finished_at.replace(':', "")));
    std::fs::write(&report, format!("## Message\nPlan it: one case per place from the fixed releases.\n\n```cvecondor-fixed\n{block}\n```\n"))
        .expect("writes the report");
    let text = std::fs::read_to_string(&report).expect("reads the report");
    let record = json!({
        "key": key, "state": "done", "startedAt": "2026-10-21T08:13:00.000Z", "finishedAt": finished_at, "report": report,
        "fixed": cvecondor::upstream::parse_fixed(&text), "triage": { "path": "split", "why": "the sources name each component's fixed release" }
    });
    write_state(&h.config.state_dir, &format!("responses/{}.json", slug(key)), &record).expect("writes the response");
}

#[test]
fn fixed_releases_named_upstream_open_one_case_per_place_with_the_release_it_moves_to_before_any_database_maps_them() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.routes = vec![cve_log(&[("2026-10-22T08:00:00.000Z", &[], &[])])];
    let h = Harness::new(net, json!({ "responder": { "agent": "claude", "maxPerCycle": 20 } }));
    write_state(&h.config.state_dir, "inventory.json", &brotli_stack()).expect("writes the inventory");
    h.cycle();
    h.net(|n| {
        n.routes = vec![
            cve_log(&[("2026-10-22T09:00:00.000Z", &["CVE-2026-111497"], &[]), ("2026-10-22T08:00:00.000Z", &[], &[])]),
            cve_record("CVE-2026-111497", brotli_record(), json!([])),
        ];
    });
    h.cycle();
    // The record settles the venv's Brotli by its range; what carries the library, and the distros' own builds, ride along.
    let umbrella = &h.cases()["CVE-2026-111497"];
    for line in [
        "web1 host Brotli 1.2.0 (/opt/worker/.venv) fixed in 1.2.1",
        "web1 container:bun-app bun 1.3.5 (bundles brotli)",
        "web1 container:api node 22.23.2 (bundles brotli) exposed: api.example.com [priority]",
        "web1 container:edge brotli 1.2.0-r0",
    ] {
        assert!(umbrella.targets.iter().any(|t| t == line), "{line} missing from {:#?}", umbrella.targets);
    }
    assert_eq!(h.responded().len(), 1);

    // Its responder reads the sources and takes the split path: one line per component, as the advisory names them.
    split_response(
        &h,
        "CVE-2026-111497",
        &[
            r#"{"runtime": "node", "fixed": ["22.23.4", "24.22.1", "26.12.1"]}"#,
            r#"{"runtime": "bun", "fixed": ["1.4.4"]}"#,
            r#"{"package": "PyPI:Brotli", "fixed": ["1.2.1"]}"#,
            r#"{"package": "PyPI:brotlicffi", "fixed": ["1.2.1.0"]}"#,
            r#"{"package": "Alpine:brotli-libs", "fixed": ["1.2.1-r0"]}"#,
            r#"{"package": "Debian:brotli", "fixed": []}"#,
        ],
        "2026-10-21T08:20:00.000Z",
    );
    let summary = h.cycle();
    let cases = h.cases();
    let opened: IndexMap<&str, &Case> = summary.new_cases.iter().map(|k| (k.as_str(), &cases[k.as_str()])).collect();
    let mut keys: Vec<&str> = opened.keys().copied().collect();
    keys.sort_unstable();
    // Already on a fixed release: bun-next, api-next, edge-next and the brotlicffi venv get nothing.
    assert_eq!(
        keys,
        [
            "CVE-2026-111497 @ github repo:acme/api",
            "CVE-2026-111497 @ web1 container:api",
            "CVE-2026-111497 @ web1 container:bun-app",
            "CVE-2026-111497 @ web1 container:docs",
            "CVE-2026-111497 @ web1 container:edge",
            "CVE-2026-111497 @ web1 container:legacy-worker (move line)",
            "CVE-2026-111497 @ web1 host",
            "CVE-2026-111497 @ web1 host (move line)",
        ]
    );
    let case = |place: &str| opened[format!("CVE-2026-111497 @ {place}").as_str()];
    assert_eq!(case("web1 container:bun-app").title, "CVE-2026-111497: update bun 1.3.5 to 1.4.4 in bun-app");
    assert_eq!(case("web1 container:bun-app").targets, ["web1 container:bun-app bun 1.3.5 fixed in 1.4.4"]);
    assert_eq!(case("web1 container:api").targets, ["web1 container:api node 22.23.2 exposed: api.example.com [priority] fixed in 22.23.4"]);
    assert_eq!(case("github repo:acme/api").targets, ["github repo:acme/api node 22.21.0 (Dockerfile) fixed in 22.23.4"]);
    assert_eq!(
        case("web1 container:legacy-worker (move line)").title,
        "CVE-2026-111497: node 20.19.6: its line gets no fix, move to a supported line (22.23.4 or later) in legacy-worker"
    );
    assert_eq!(case("web1 host (move line)").targets, ["web1 host node 20.19.6 fixed in 22.23.4"]);
    assert_eq!(case("web1 host").targets, ["web1 host Brotli 1.2.0 (/opt/worker/.venv) fixed in 1.2.1"]);
    assert_eq!(case("web1 container:edge").targets, ["web1 container:edge brotli 1.2.0-r0 fixed in 1.2.1-r0"]);
    assert_eq!(case("web1 container:docs").title, "CVE-2026-111497: brotli 1.0.9-2+b6: no fixed release yet, in docs");
    for c in opened.values() {
        assert_eq!(c.split_from.as_deref(), Some("CVE-2026-111497"));
        assert_eq!(c.fix_available, c.key != "CVE-2026-111497 @ web1 container:docs", "{}", c.key);
        assert!(c.sources.iter().all(|s| !s.starts_with("osv:")), "no database mapped it: {:?}", c.sources);
    }
    // Each goes to the responder: the fixed ones to update, the one with no fix yet through triage to propose.
    let modes: IndexMap<String, Mode> = h.responded().into_iter().skip(1).map(|(c, mode)| (c.key, mode)).collect();
    assert_eq!(modes.len(), 8);
    assert_eq!(modes["CVE-2026-111497 @ web1 container:docs"], Mode::Propose);
    assert!(modes.iter().filter(|(k, _)| !k.ends_with("container:docs")).all(|(_, m)| *m == Mode::Update), "{modes:?}");

    assert!(h.cycle().new_cases.is_empty(), "the same fixed releases open nothing twice");
    assert_eq!(h.responded().len(), 9);

    // Debian's fix ships later: the case that waited reopens with it.
    split_response(&h, "CVE-2026-111497", &[r#"{"package": "Debian:brotli", "fixed": ["1.0.9-2+deb12u1"]}"#], "2026-10-23T08:00:00.000Z");
    let summary = h.cycle();
    assert_eq!(summary.reopened, ["CVE-2026-111497 @ web1 container:docs"]);
    let docs = &h.cases()["CVE-2026-111497 @ web1 container:docs"];
    assert_eq!(docs.targets, ["web1 container:docs brotli 1.0.9-2+b6 fixed in 1.0.9-2+deb12u1"]);
    assert!(docs.reason.starts_with("fix released: 1.0.9-2+deb12u1"), "{}", docs.reason);
    let known = h.cases()["CVE-2026-111497"].fixed_releases.clone().unwrap_or_default();
    assert_eq!(known.len(), 6, "a later line replaces its component's, the others stay: {known:?}");
}

/// A case written before `status` fields existed settles by what was already recorded.
#[test]
fn state_files_without_a_status_migrate_on_load() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.osv.insert("left-pad".into(), vec![stub("GHSA-aaaa", "2026-01-01T00:00:00Z")]);
    let h = Harness::new(net, claude());
    h.put_case(case("CVE-2026-1", &[("github", "repo:acme/api")], json!({ "state": "handled", "triage": { "path": "propose", "why": "a fix PR is open" } })));
    h.put_case(case("CVE-2026-2", &[("github", "repo:acme/api")], json!({ "state": "not-affected" })));
    h.put_case(case("CVE-2026-3", &[("github", "repo:acme/api")], json!({ "state": "pending", "reason": "high" })));
    h.put_case(case("CVE-2026-4", &[("github", "repo:acme/api")], json!({ "state": "watch", "reason": "low: recorded, not notified" })));
    h.cycle();
    let cases = h.cases();
    let get = |k: &str| cases[k].clone();
    assert_eq!((get("CVE-2026-1").status(), get("CVE-2026-1").status_reason()), (CaseStatus::Waiting, Some(StatusReason::User)));
    assert_eq!((get("CVE-2026-2").status(), get("CVE-2026-2").status_reason()), (CaseStatus::Closed, Some(StatusReason::NotApplicable)));
    assert_eq!((get("CVE-2026-3").status(), get("CVE-2026-3").status_reason()), (CaseStatus::Open, None));
    assert_eq!((get("CVE-2026-4").status(), get("CVE-2026-4").status_reason()), (CaseStatus::Waiting, Some(StatusReason::Watching)));
}

/// A case whose advisory no longer matches the inventory closes by itself, and reopens if it matches again.
#[test]
fn a_case_closes_fixed_when_the_inventory_stops_matching_and_reopens_if_it_matches_again() {
    let net = Net::new("2026-10-20T00:00:00Z");
    let h = Harness::new(net, claude());
    h.put_case(case(
        "CVE-2026-9000",
        &[("github", "repo:acme/api")],
        json!({
            "state": "handled", "handledBy": "responder", "triage": { "path": "propose", "why": "a fix PR is open" },
            "aliases": ["GHSA-gone"], "sources": ["osv:npm"], "osvIds": { "GHSA-gone": "2026-01-01T00:00:00Z" },
            "targets": ["github repo:acme/api left-pad 1.0.0 (package-lock.json) fixed in 1.0.1"]
        }),
    ));
    h.cycle(); // GHSA-gone is not among the hits: the match is gone.
    let c = &h.cases()["CVE-2026-9000"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Closed, Some(StatusReason::Fixed)), "{c:?}");
    assert!(h.responded().is_empty(), "nothing dispatches for a closed case");

    h.net(|n| {
        n.osv_head = "2026-10-22T00:00:00Z".into();
        n.osv.insert("left-pad".into(), vec![stub("GHSA-gone", "2026-10-22T00:00:00Z")]);
        n.records.insert(
            "GHSA-gone".into(),
            json!({ "id": "GHSA-gone", "modified": "2026-10-22T00:00:00Z", "aliases": ["CVE-2026-9000"], "summary": "left-pad RCE", "database_specific": high(), "affected": [] }),
        );
    });
    let summary = h.cycle();
    assert_eq!(summary.reopened, ["CVE-2026-9000"]);
    let c = &h.cases()["CVE-2026-9000"];
    assert_eq!((c.status(), c.state), (CaseStatus::Open, CaseState::Handled), "{c:?}");
    assert_eq!(h.responded().len(), 1, "the re-matched case is dispatched again");
}

/// A dismissed case never comes back on its own.
#[test]
fn a_dismissed_case_stays_closed_when_it_still_matches() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.osv.insert("left-pad".into(), vec![stub("GHSA-here", "2026-01-01T00:00:00Z")]);
    net.records.insert(
        "GHSA-here".into(),
        json!({ "id": "GHSA-here", "modified": "2026-01-01T00:00:00Z", "aliases": ["CVE-2026-9001"], "summary": "left-pad RCE", "database_specific": high(), "affected": [] }),
    );
    let h = Harness::new(net, claude());
    h.put_case(case(
        "CVE-2026-9001",
        &[("github", "repo:acme/api")],
        json!({
            "state": "watch", "reason": "low: recorded, not notified", "severity": "low",
            "status": "closed", "statusReason": "dismissed", "statusDetail": "dismissed by the user",
            "aliases": ["GHSA-here"], "sources": ["osv:npm"], "osvIds": { "GHSA-here": "2026-01-01T00:00:00Z" },
            "targets": ["github repo:acme/api left-pad 1.0.0 (package-lock.json)"]
        }),
    ));
    h.cycle();
    let c = &h.cases()["CVE-2026-9001"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Closed, Some(StatusReason::Dismissed)), "{c:?}");
    assert!(h.responded().is_empty());
}

/// The responder's triage settles the case: propose waits on the user, an update that opened a pull request
/// waits on its merge, an update applied everywhere waits for the inventory to show the fix.
#[test]
fn a_finished_response_settles_the_case_by_its_triage_and_pull_requests() {
    let net = Net::new("2026-10-20T00:00:00Z");
    let h = Harness::new(net, claude());
    h.net(|n| {
        n.osv_head = "2026-10-21T09:00:00Z".into();
        n.osv.insert("left-pad".into(), vec![stub("GHSA-aaaa", "2026-10-21T09:00:00Z")]);
        n.records.insert(
            "GHSA-aaaa".into(),
            json!({ "id": "GHSA-aaaa", "modified": "2026-10-21T09:00:00Z", "aliases": ["CVE-2026-1111"], "summary": "left-pad RCE", "database_specific": high(), "affected": [] }),
        );
    });
    h.put_case(case(
        "CVE-2026-7",
        &[("github", "repo:acme/api")],
        json!({ "state": "handled", "handledBy": "responder", "handledAt": "2026-10-20T10:00:00Z" }),
    ));
    h.cycle();
    let done = |h: &Harness, key: &str, report: &str, triage: Value| {
        let file = h.config.state_dir.join(format!("{key}.md"));
        std::fs::write(&file, report).expect("writes the report");
        write_state(
            &h.config.state_dir,
            &format!("responses/{}.json", slug(key)),
            &json!({ "key": key, "state": "done", "startedAt": "2026-10-21T09:00:00Z", "finishedAt": "2026-10-21T09:30:00Z",
                "report": file, "prs": cvecondor::automerge::parse_prs(report), "triage": triage }),
        )
        .expect("writes the response");
    };
    done(
        &h,
        "CVE-2026-7",
        "## Message\nUpdated, fix PR open.\n\n```cvecondor-pr\nhttps://github.com/acme/api/pull/42\n```\n",
        json!({ "path": "update", "why": "fixed release" }),
    );
    done(&h, "CVE-2026-1111", "## Message\nA proposal is ready.\n", json!({ "path": "propose", "why": "your call" }));
    h.cycle();
    let cases = h.cases();
    let pr_case = &cases["CVE-2026-7"];
    assert_eq!((pr_case.status(), pr_case.status_reason()), (CaseStatus::Waiting, Some(StatusReason::User)), "{pr_case:?}");
    assert_eq!(pr_case.status_detail(), "pull request to merge: https://github.com/acme/api/pull/42 (no build and test verdict was recorded)");
    assert_eq!(pr_case.pull_requests.as_deref(), Some(&[cvecondor::automerge::PullRequest::new("https://github.com/acme/api/pull/42")][..]));
    let proposed = &cases["CVE-2026-1111"];
    assert_eq!((proposed.status(), proposed.status_reason()), (CaseStatus::Waiting, Some(StatusReason::User)));
    assert_eq!(proposed.status_detail(), "your decision");
}

/// An update applied on the spot (no pull request) waits on the inventory to show the fix, not on the user.
#[test]
fn an_update_without_a_pull_request_waits_on_the_inventory() {
    let net = Net::new("2026-10-20T00:00:00Z");
    let h = Harness::new(net, claude());
    h.put_case(case(
        "CVE-2026-8",
        &[("github", "repo:acme/api")],
        json!({ "state": "handled", "handledBy": "responder", "handledAt": "2026-10-20T10:00:00Z" }),
    ));
    let report = h.config.state_dir.join("applied.md");
    std::fs::write(&report, "## Message\nUpdated in place.").expect("writes the report");
    write_state(
        &h.config.state_dir,
        "responses/cve-2026-8.json",
        &json!({ "key": "CVE-2026-8", "state": "done", "startedAt": "2026-10-21T09:00:00Z", "finishedAt": "2026-10-21T09:30:00Z",
            "report": report, "prs": [], "triage": { "path": "update", "why": "fixed release" } }),
    )
    .expect("writes the response");
    h.cycle();
    let c = &h.cases()["CVE-2026-8"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Applied)), "{c:?}");
    assert_eq!(c.status_detail(), "the inventory to show the fix");
}

// ---------- A service that is down ----------

/// A config whose collectors are a GitHub one plus a `service-state` file at `path` (fresh for the fixture clock).
fn state_config(path: &Path) -> Value {
    json!({ "collectors": [{ "type": "github", "token": "ghp_unused" }, { "type": "service-state", "file": path }] })
}

/// An OSV stub of a HIGH advisory on the fixture's `left-pad` (npm, in `repo:acme/api`), fixed in 1.0.1.
fn left_pad_hit(n: &mut Net) {
    n.osv_head = "2026-10-21T09:00:00Z".into();
    n.osv.insert("left-pad".into(), vec![stub("GHSA-d0wn", "2026-10-21T09:00:00Z")]);
    n.records.insert(
        "GHSA-d0wn".into(),
        json!({ "id": "GHSA-d0wn", "modified": "2026-10-21T09:00:00Z", "summary": "left-pad RCE", "database_specific": high(), "affected": [
            { "package": { "name": "left-pad", "ecosystem": "npm" }, "ranges": [ { "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "1.0.1" }] } ] }
        ] }),
    );
}

/// A case for `acme/api`, handed back already (with or without an open pull request).
fn api_case(extra: Value) -> Case {
    case("CVE-2026-9", &[("github", "repo:acme/api")], extra)
}

/// The done record a responder run writes on this case.
fn done(h: &Harness, key: &str, report: &str, triage: Value) {
    let file = h.config.state_dir.join(format!("{key}.md"));
    std::fs::write(&file, report).expect("writes the report");
    write_state(
        &h.config.state_dir,
        &format!("responses/{}.json", slug(key)),
        &json!({ "key": key, "state": "done", "startedAt": "2026-10-21T08:30:00Z", "finishedAt": "2026-10-21T08:35:00Z",
            "report": file, "prs": cvecondor::automerge::parse_prs(report), "triage": triage }),
    )
    .expect("writes the response");
}

/// Every container of the fixture's `api` project stopped, the `blog` one running.
fn api_stopped() -> Value {
    json!([
        { "name": "blog-app-1", "project": "blog", "service": "app", "image": "wordpress:latest", "state": "running" },
        { "name": "api-1", "project": "api", "service": "api", "image": "acme/api:latest", "state": "exited" },
        { "name": "api-db-1", "project": "api", "service": "db", "image": "postgres:16", "state": "created" }
    ])
}

/// Every `api` container running again.
fn api_running() -> Value {
    json!([
        { "name": "blog-app-1", "project": "blog", "service": "app", "image": "wordpress:latest", "state": "running" },
        { "name": "api-1", "project": "api", "service": "api", "image": "acme/api:latest", "state": "running" },
        { "name": "api-db-1", "project": "api", "service": "db", "image": "postgres:16", "state": "running" }
    ])
}

/// A harness whose `service-state` file (returned with its path) says the `api` project runs.
fn service_harness() -> (Harness, common::TempDir, std::path::PathBuf) {
    let dir = common::TempDir::new("cvecondor-test");
    let file = dir.path().join("service-state.json");
    let mut extra = state_config(&file);
    extra.as_object_mut().expect("an object").extend(claude().as_object().expect("an object").clone());
    let config = test_config(extra);
    write_state(&config.state_dir, "inventory.json", &inventory()).expect("writes the inventory");
    let h = Harness {
        config,
        net: shared(Net::new("2026-10-20T00:00:00Z")),
        rec: recorder(),
        responded: Arc::default(),
        runs: Arc::default(),
        clock: AtomicI64::new(parse_time("2026-10-21T08:00:00Z").expect("a time").as_millisecond()),
    };
    host_says(&h, &file, api_running());
    (h, dir, file)
}

/// A service that goes down with a fix pull request open: the watcher does not merge it (it would have, at once),
/// it closes it with no comment, and the service coming back reopens the case for one run.
#[test]
fn a_service_that_goes_down_gets_its_open_fix_pull_request_closed_not_merged_and_one_run_when_it_is_back() {
    let (h, _dir, file) = service_harness();
    h.net(|n| github(n, "aaa", green(), json!({})));
    h.put_case(api_case(json!({ "state": "handled", "handledBy": "responder", "handledAt": "2026-10-20T10:00:00Z" })));
    done(
        &h,
        "CVE-2026-9",
        &format!("## Message\nUpdated, fix PR open.\n\n```cvecondor-pr\n{BLOCK_OK}\n```\n"),
        json!({ "path": "update", "why": "fixed release" }),
    );
    host_says(&h, &file, api_stopped());
    h.cycle();
    assert_eq!(writes(&h), vec![(format!("{GH}/pulls/42"), json!({ "state": "closed" }))], "closed, never merged");
    assert!(h.net.lock().unwrap_or_else(PoisonError::into_inner).requests.iter().all(|u| !u.contains("comments")), "and with no comment");
    assert_eq!(pull_request(&h).state, cvecondor::automerge::PrState::Closed);
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Service)), "{c:?}");
    assert_eq!(c.status_detail(), "the service to come back");
    assert_eq!(c.left_out, Some(vec![api_place()]), "a fresh run is owed: {c:?}");
    assert!(h.responded().is_empty() && h.told(NotifyEvent::Urgent).is_empty());

    for _ in 0..2 {
        host_says(&h, &file, api_stopped());
        h.cycle();
    }
    assert_eq!(writes(&h).len(), 1, "nothing more is written while it is down");
    assert!(h.responded().is_empty());

    host_says(&h, &file, api_running());
    h.cycle();
    let responded = h.responded();
    assert_eq!(responded.len(), 1, "one catch-up run: {responded:?}");
    assert!(matches("service is back", &h.cases()["CVE-2026-9"].reason), "{:?}", h.cases()["CVE-2026-9"]);
    h.cycle();
    assert_eq!(h.responded().len(), 1, "and not again");
}

/// A fix pull request someone merged before the watcher got to it is recorded as merged, not closed: nothing is owed
/// for it, and the case goes back to waiting for the inventory to show the fix when the service is back.
#[test]
fn a_pull_request_merged_by_hand_while_its_service_is_down_is_recorded_as_merged_and_owes_nothing() {
    let (h, _dir, file) = service_harness();
    h.net(|n| github(n, "aaa", green(), json!({ "state": "closed", "merged": true })));
    h.put_case(api_case(json!({ "state": "handled", "handledBy": "responder", "handledAt": "2026-10-20T10:00:00Z" })));
    done(
        &h,
        "CVE-2026-9",
        &format!("## Message\nUpdated, fix PR open.\n\n```cvecondor-pr\n{BLOCK_OK}\n```\n"),
        json!({ "path": "update", "why": "fixed release" }),
    );
    host_says(&h, &file, api_stopped());
    h.cycle();
    assert!(writes(&h).is_empty(), "nothing is closed or merged by the watcher");
    assert_eq!(pull_request(&h).state, cvecondor::automerge::PrState::Merged);
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Service)), "{c:?}");
    assert!(c.left_out.is_none(), "{c:?}");

    host_says(&h, &file, api_running());
    h.cycle();
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Applied)), "{c:?}");
    assert!(h.responded().is_empty(), "nothing to run");
}

/// `cvecondor respond` goes through `prepare_case`: a case whose every place is down is refused, whoever asks.
#[test]
fn a_case_whose_every_place_is_down_is_never_prepared_for_a_run() {
    let (h, _dir, file) = service_harness();
    host_says(&h, &file, api_stopped());
    let (inventory, now) = (inventory(), parse_time("2026-10-21T08:06:00Z").expect("a time"));
    let states = cvecondor::service::service_states(&h.config, &inventory, now);
    let mut c = api_case(json!({}));
    let err = cvecondor::watch::prepare_case(&h.config, &mut c, &inventory, &IndexMap::new(), &states, now).expect_err("nothing runs for it");
    assert!(err.to_string().contains("service is down"), "{err}");
}

/// A service that stopped and started with nothing collected meanwhile puts the case back on the wait it was in:
/// nothing for the responder, nothing to say. (A flapping state file must not cost a run each time.)
#[test]
fn a_service_that_stops_and_starts_with_nothing_collected_puts_the_case_back_on_its_wait() {
    let (h, _dir, file) = service_harness();
    h.put_case(api_case(json!({
        "state": "handled", "handledBy": "responder", "handledAt": "2026-10-20T10:00:00Z",
        "triage": { "path": "not-exploitable", "why": "the vulnerable function is never called" },
        "status": "waiting", "statusReason": "upstream", "statusDetail": "a fixed release upstream",
        "targets": ["github repo:acme/api left-pad 1.0.0 (package-lock.json)"]
    })));
    host_says(&h, &file, api_stopped());
    h.cycle();
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Service)), "{c:?}");
    assert_eq!(c.service_prior.as_ref().map(|p| p.reason), Some(StatusReason::Upstream), "the wait it covers for: {c:?}");
    assert!(c.left_out.is_none(), "nothing is owed: {c:?}");

    host_says(&h, &file, api_running());
    let summary = h.cycle();
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Upstream)), "{c:?}");
    assert!(summary.reopened.is_empty() && h.responded().is_empty(), "no run for a flap: {summary:?}");
}

/// A harness whose `service-state` file says the `api` project runs (the directory holding the file goes with the second value).
fn api_service_harness() -> (Harness, common::TempDir) {
    let dir = common::TempDir::new("cvecondor-test");
    let file = dir.path().join("service-state.json");
    std::fs::write(&file, json!({ "generatedAt": "2026-10-21T08:12:00Z", "containers": api_running() }).to_string()).expect("writes the state file");
    let mut extra = state_config(&file);
    extra.as_object_mut().expect("an object").extend(claude().as_object().expect("an object").clone());
    let config = test_config(extra);
    write_state(&config.state_dir, "inventory.json", &inventory()).expect("writes the inventory");
    let h = Harness {
        config,
        net: shared(Net::new("2026-10-20T00:00:00Z")),
        rec: recorder(),
        responded: Arc::default(),
        runs: Arc::default(),
        clock: AtomicI64::new(parse_time("2026-10-21T08:12:00Z").expect("a time").as_millisecond()),
    };
    (h, dir)
}

/// A service that stopped and started with nothing else changed is not judged again: a `waiting: service` case with
/// no wait remembered under it (a state file from before `service_prior`) settles back to what its response says it
/// waits on — nothing for the responder, no line to the user.
#[test]
fn a_service_that_stopped_and_started_settles_the_case_back_when_no_wait_was_remembered() {
    let (h, _dir) = api_service_harness();
    h.put_case(api_case(json!({
        "state": "handled", "handledBy": "responder", "handledAt": "2026-10-20T10:00:00Z",
        "triage": { "path": "not-exploitable", "why": "the vulnerable function is never called" },
        "status": "waiting", "statusReason": "service", "service": "down",
        "targets": ["github repo:acme/api left-pad 1.0.0 (package-lock.json)"]
    })));
    let summary = h.cycle();
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Upstream)), "{c:?}");
    assert_eq!(c.state, CaseState::Handled, "{c:?}");
    assert!(c.reopened_at.is_none() && summary.reopened.is_empty(), "nothing reopened: {summary:?}");
    assert_eq!(h.responded().len(), 0, "a service flap spawns no run");
}

/// A service the responder itself stopped (the `shutdown` path) is the one that comes back as news: the vulnerable
/// thing runs again, so the responder picks the case up.
#[test]
fn a_service_the_responder_stopped_reopens_the_case_when_it_is_back() {
    let (h, _dir) = api_service_harness();
    h.put_case(api_case(json!({
        "state": "handled", "handledBy": "responder", "handledAt": "2026-10-20T10:00:00Z",
        "triage": { "path": "shutdown", "why": "no narrower mitigation" },
        "status": "waiting", "statusReason": "service", "service": "down",
        "targets": ["github repo:acme/api left-pad 1.0.0 (package-lock.json)"]
    })));
    h.cycle();
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!(c.status(), CaseStatus::Open, "{c:?}");
    assert_eq!(h.responded().len(), 1, "{c:?}");
    assert!(matches(r"service is back", &c.reason), "{c:?}");
}

/// Rewrites the `service-state` file as the host's job would, with `containers` as of the harness clock.
fn host_says(h: &Harness, file: &Path, containers: Value) {
    let now = Timestamp::from_millisecond(h.clock.load(Ordering::SeqCst)).expect("a valid time");
    std::fs::write(file, json!({ "generatedAt": iso(now), "containers": containers }).to_string()).expect("writes the state file");
}

fn api_place() -> cvecondor::watch::Place {
    cvecondor::watch::Place { host: "github".into(), r#where: "repo:acme/api".into() }
}

fn case_of(h: &Harness, id: &str) -> Case {
    h.cases().into_values().find(|c| c.key.contains(id)).expect("the case exists")
}

/// A new advisory on a service that is down is recorded by code alone: nothing is dispatched, nobody is told, the case
/// waits on the service. When the service runs again it is handled once, as a first response.
#[test]
fn a_new_advisory_on_a_down_service_is_recorded_and_waits_then_gets_one_run_when_it_is_back() {
    let (h, _dir, file) = service_harness();
    h.cycle(); // baseline: what the feeds already carry is not news
    host_says(&h, &file, api_stopped());
    h.net(left_pad_hit);
    h.cycle();
    let c = case_of(&h, "GHSA-d0wn");
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Service)), "{c:?}");
    assert_eq!(c.service, Some(cvecondor::service::ServiceState::Down), "{c:?}");
    assert_eq!(c.left_out, Some(vec![api_place()]), "owed a run for the place: {c:?}");
    assert!(c.targets.iter().any(|t| t.contains("repo:acme/api")), "its matches are recorded: {:?}", c.targets);
    assert!(h.responded().is_empty(), "no agent run for a service that is down");
    assert!(h.told(NotifyEvent::Case).is_empty() && h.told(NotifyEvent::Urgent).is_empty(), "and nobody is told");

    host_says(&h, &file, api_stopped());
    h.cycle();
    assert!(h.responded().is_empty(), "still down: still nothing");

    host_says(&h, &file, api_running());
    h.cycle();
    let responded = h.responded();
    assert_eq!(responded.len(), 1, "one run when it is back: {responded:?}");
    assert_eq!(responded[0].0.key, c.key);
    assert_eq!(responded[0].0.places, vec![api_place()], "for the place that is back, left out of nothing");
    assert!(responded[0].0.left_out.is_none(), "{:?}", responded[0].0);
    h.cycle();
    assert_eq!(h.responded().len(), 1, "and not again");
}

/// A repo with no known service state is run for as ever: unknown is treated as running.
#[test]
fn a_repo_with_no_known_service_state_is_dispatched_as_always() {
    let (h, _dir, file) = service_harness();
    std::fs::remove_file(&file).expect("removes the state file");
    h.cycle();
    h.net(left_pad_hit);
    h.cycle();
    let responded = h.responded();
    assert_eq!(responded.len(), 1, "{responded:?}");
    assert!(responded[0].0.key.contains("GHSA-d0wn"), "{:?}", responded[0].0.key);
    assert!(responded[0].0.left_out.is_none(), "nothing is left out of it");
}

/// A failed run waiting for its retry is not retried while the service is down; the retry goes ahead once it is back.
#[test]
fn a_retry_waits_for_a_down_service() {
    let (h, _dir, file) = service_harness();
    h.cycle();
    h.put_case(handled("CVE-QUEUED", "plan it", json!({})));
    failed_response(&h, "CVE-QUEUED", "2026-10-20T17:30:00Z", "You've hit your session limit · resets 7:40pm (UTC)\n");
    host_says(&h, &file, api_stopped());
    h.cycle();
    assert!(h.responded().is_empty(), "its time came, its service is down");
    assert_eq!(cvecondor::retry::read(&h.config.state_dir).entries.len(), 1, "it stays queued");
    let c = &h.cases()["CVE-QUEUED"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Service)), "{c:?}");

    host_says(&h, &file, api_running());
    h.cycle();
    assert_eq!(h.responded().len(), 1, "the retry runs once it is back");
    assert!(h.runs.lock().unwrap_or_else(PoisonError::into_inner)[0].retry);
}

/// A case with places down and places up is run for the up ones, and its brief says which were left out; the left-out
/// place gets its run when its service is back.
#[test]
fn a_case_with_some_places_down_is_run_for_the_up_ones_and_the_rest_when_they_are_back() {
    let (h, _dir, file) = service_harness();
    h.cycle();
    host_says(&h, &file, api_stopped());
    h.put_case(case(
        "CVE-MIX",
        &[("github", "repo:acme/api"), ("web1", "container:api")],
        json!({
            "state": "pending", "title": "mixed", "fixAvailable": true,
            "targets": ["github repo:acme/api left-pad 1.0.0 (package-lock.json)", "web1 container:api node 22.23.2"],
            "affected": [
                { "host": "github", "where": "repo:acme/api", "name": "left-pad", "version": "1.0.0" },
                { "host": "web1", "where": "container:api", "name": "node", "version": "22.23.2" }
            ]
        }),
    ));
    h.cycle();
    let responded = h.responded();
    assert_eq!(responded.len(), 1, "{responded:?}");
    let run = &responded[0].0;
    assert_eq!(run.places, vec![cvecondor::watch::Place { host: "web1".into(), r#where: "container:api".into() }], "{run:?}");
    assert_eq!(run.targets, vec!["web1 container:api node 22.23.2".to_string()], "{run:?}");
    assert_eq!(run.affected.as_ref().map(Vec::len), Some(1), "{run:?}");
    assert_eq!(run.left_out, Some(vec![api_place()]), "the brief says what was left out: {run:?}");
    let file_text = std::fs::read_to_string(cvecondor::watch::case_path(&h.config.state_dir, "CVE-MIX")).expect("the case file");
    let on_disk: Value = serde_json::from_str(&file_text).expect("json");
    assert_eq!(on_disk["case"]["places"].as_array().map(Vec::len), Some(1), "{file_text}");
    assert_eq!(on_disk["case"]["leftOut"].as_array().map(Vec::len), Some(1), "{file_text}");
    assert!(!on_disk["case"]["targets"].to_string().contains("repo:acme/api"), "{file_text}");
    let stored = &h.cases()["CVE-MIX"];
    assert_eq!(stored.places.len(), 2, "the case keeps both places: {stored:?}");
    assert_eq!(stored.left_out, Some(vec![api_place()]));

    // The run finishes: the case waits; the stopped place stays owed and nothing more starts.
    done(&h, "CVE-MIX", "## Message\nUpdated; left the stopped one out.\n", json!({ "path": "update", "why": "fixed release" }));
    host_says(&h, &file, api_stopped());
    h.cycle();
    assert_eq!(h.responded().len(), 1);
    assert_eq!(h.cases()["CVE-MIX"].status(), CaseStatus::Waiting);

    host_says(&h, &file, api_running());
    h.cycle();
    let responded = h.responded();
    assert_eq!(responded.len(), 2, "the place that was left out is run when it is back");
    assert_eq!(responded[1].0.places.len(), 2, "{:?}", responded[1].0);
    assert!(responded[1].0.left_out.is_none());
}

/// A missing or stale state file never marks a service down: the case waits on its merge like always.
#[test]
fn an_unknown_service_is_treated_as_running() {
    let dir = common::TempDir::new("cvecondor-test");
    let file = dir.path().join("service-state.json");
    let mut extra = state_config(&file);
    extra.as_object_mut().expect("an object").extend(claude().as_object().expect("an object").clone());
    let config = test_config(extra); // the file is never written
    write_state(&config.state_dir, "inventory.json", &inventory()).expect("writes the inventory");
    let h = Harness {
        config,
        net: shared(Net::new("2026-10-20T00:00:00Z")),
        rec: recorder(),
        responded: Arc::default(),
        runs: Arc::default(),
        clock: AtomicI64::new(parse_time("2026-10-21T08:00:00Z").expect("a time").as_millisecond()),
    };
    h.put_case(api_case(json!({ "state": "handled", "handledBy": "responder", "handledAt": "2026-10-20T10:00:00Z" })));
    done(
        &h,
        "CVE-2026-9",
        "## Message\nUpdated, fix PR open.\n\n```cvecondor-pr\nhttps://github.com/acme/api/pull/42\n```\n",
        json!({ "path": "update", "why": "fixed release" }),
    );
    h.cycle();
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::User)), "{c:?}");

    // The same when the file exists but is stale (old generatedAt): never counted down.
    std::fs::write(&file, json!({ "generatedAt": "2026-10-20T00:00:00Z", "containers": api_stopped() }).to_string()).expect("writes the state file");
    h.cycle();
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::User)), "{c:?}");
}

/// A repo the config marks `deployed: false` resolves undeployed; a repo the file doesn't cover but the
/// config flags `running: false` resolves down.
#[test]
fn the_services_list_marks_what_the_state_file_cannot_see() {
    let dir = common::TempDir::new("cvecondor-test");
    let file = dir.path().join("service-state.json");
    std::fs::write(&file, json!({ "generatedAt": "2026-10-21T08:00:00Z", "containers": [] }).to_string()).expect("writes the state file");
    let mut extra = state_config(&file);
    extra.as_object_mut().expect("an object").extend(
        json!({ "services": [ { "repo": "acme/blog", "deployed": false, "note": "moved off the server" }, { "repo": "acme/api", "running": false } ] })
            .as_object()
            .expect("an object")
            .clone(),
    );
    let config = test_config(extra);
    let inventory = inventory();
    let states = cvecondor::service::service_states(&config, &inventory, parse_time("2026-10-21T08:06:00Z").expect("a time"));
    assert_eq!(states["acme/blog"].state, Some(cvecondor::service::ServiceState::Undeployed), "{states:?}");
    assert_eq!(states["acme/blog"].detail, "undeployed: moved off the server");
    assert_eq!(states["acme/api"].state, Some(cvecondor::service::ServiceState::Down), "{states:?}");
    assert_eq!(states["acme/worker"].state, None, "no mapping, no containers: unknown, treated as running");
}

/// A repo bound to its compose project by `services[].project` resolves from the file's containers.
#[test]
fn a_project_mapping_reads_the_projects_containers() {
    let dir = common::TempDir::new("cvecondor-test");
    let file = dir.path().join("service-state.json");
    std::fs::write(&file, json!({ "generatedAt": "2026-10-21T08:00:00Z", "containers": api_stopped() }).to_string()).expect("writes the state file");
    let mut extra = state_config(&file);
    extra
        .as_object_mut()
        .expect("an object")
        .extend(json!({ "services": [ { "repo": "acme/api", "project": "api" } ] }).as_object().expect("an object").clone());
    let config = test_config(extra);
    let inventory = inventory();
    let states = cvecondor::service::service_states(&config, &inventory, parse_time("2026-10-21T08:06:00Z").expect("a time"));
    assert_eq!(states["acme/api"].state, Some(cvecondor::service::ServiceState::Down), "{states:?}");
    assert!(states["acme/api"].containers.iter().any(|l| l.contains("api-1")), "{:?}", states["acme/api"].containers);
    // A repo without a mapping whose project name matches anyway resolves the same.
    assert_eq!(states["acme/blog"].state, Some(cvecondor::service::ServiceState::Running), "{states:?}");
}

/// `running: true` beats the file: the service runs somewhere the file can't see, so a file that
/// shows every container of the mapped project stopped does not make it down.
#[test]
fn an_explicit_running_true_beats_the_state_file() {
    let dir = common::TempDir::new("cvecondor-test");
    let file = dir.path().join("service-state.json");
    std::fs::write(&file, json!({ "generatedAt": "2026-10-21T08:00:00Z", "containers": api_stopped() }).to_string()).expect("writes the state file");
    let mut extra = state_config(&file);
    extra.as_object_mut().expect("an object").extend(
        json!({ "services": [
            { "repo": "acme/api", "project": "api", "running": true, "note": "prod runs elsewhere; this box is a retired deploy" }
        ] })
        .as_object()
        .expect("an object")
        .clone(),
    );
    let config = test_config(extra);
    let inventory = inventory();
    let states = cvecondor::service::service_states(&config, &inventory, parse_time("2026-10-21T08:06:00Z").expect("a time"));
    assert_eq!(states["acme/api"].state, Some(cvecondor::service::ServiceState::Running), "{states:?}");
    assert_eq!(states["acme/api"].detail, "prod runs elsewhere; this box is a retired deploy");
    // Without the flag, the same file marks the same project down.
    let mut plain = state_config(&file);
    plain
        .as_object_mut()
        .expect("an object")
        .extend(json!({ "services": [ { "repo": "acme/api", "project": "api" } ] }).as_object().expect("an object").clone());
    let states = cvecondor::service::service_states(&test_config(plain), &inventory, parse_time("2026-10-21T08:06:00Z").expect("a time"));
    assert_eq!(states["acme/api"].state, Some(cvecondor::service::ServiceState::Down), "{states:?}");
}

/// A case a response judged: left-pad 1.0.0 in `acme/api`, not exploitable, as the state file holds one.
fn judged_case(extra: Value) -> Case {
    let mut raw = json!({
        "state": "handled", "handledBy": "responder", "handledAt": "2026-10-20T10:00:00Z", "report": "/data/reports/earlier.md",
        "triage": { "path": "not-exploitable", "why": "the vulnerable function is never called" },
        "aliases": ["GHSA-gone"], "sources": ["osv:npm"], "osvIds": { "GHSA-gone": "2026-01-01T00:00:00Z" },
        "targets": ["github repo:acme/api left-pad 1.0.0 (package-lock.json)"],
        "affected": [{ "host": "github", "where": "repo:acme/api", "name": "left-pad", "version": "1.0.0" }],
        "judged": { "at": "2026-10-20T10:00:00Z", "items": [{ "host": "github", "where": "repo:acme/api", "name": "left-pad", "version": "1.0.0" }] }
    });
    raw.as_object_mut().expect("an object").extend(extra.as_object().cloned().unwrap_or_default());
    case("CVE-2026-9000", &[("github", "repo:acme/api")], raw)
}

/// The advisory `judged_case` was opened for matches the fixture's left-pad again.
fn gone_advisory_returns(n: &mut Net) {
    n.osv_head = "2026-10-22T00:00:00Z".into();
    n.osv.insert("left-pad".into(), vec![stub("GHSA-gone", "2026-10-22T00:00:00Z")]);
    n.records.insert(
        "GHSA-gone".into(),
        json!({ "id": "GHSA-gone", "modified": "2026-10-22T00:00:00Z", "aliases": ["CVE-2026-9000"], "summary": "left-pad RCE", "database_specific": high(), "affected": [] }),
    );
}

/// Each vulnerability is judged once per place: the same advisory coming back at the version and exposure it was
/// judged at (the inventory stopped matching it, then matched again) spawns nothing.
#[test]
fn an_advisory_already_judged_at_this_version_and_exposure_spawns_nothing_when_it_comes_back() {
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), claude());
    h.put_case(judged_case(json!({})));
    h.cycle(); // GHSA-gone is not among the hits: closed as fixed
    let c = &h.cases()["CVE-2026-9000"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Closed, Some(StatusReason::Fixed)), "{c:?}");
    h.net(gone_advisory_returns);
    let summary = h.cycle();
    let c = &h.cases()["CVE-2026-9000"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Upstream)), "settled back on its earlier verdict: {c:?}");
    assert!(summary.reopened.is_empty() && c.reopened_at.is_none(), "{summary:?}");
    assert_eq!(h.responded().len(), 0, "an advisory judged already, at the same version and exposure, is not judged again");
    assert!(h.told(NotifyEvent::Urgent).is_empty());
}

/// What is material re-judges: the installed version it was judged at gone, exploitation in the wild, a fix.
#[test]
fn a_returning_advisory_is_judged_again_when_the_version_exploitation_or_a_fix_changed() {
    let judged_at_another_version = json!({ "judged": { "at": "2026-10-20T10:00:00Z", "items": [{ "host": "github", "where": "repo:acme/api", "name": "left-pad", "version": "0.9.0" }] } });
    for (what, extra) in [
        ("the installed version changed", judged_at_another_version),
        ("exploited in the wild", json!({ "exploited": true })),
        ("a fix shipped", json!({ "fixAvailable": true })),
    ] {
        let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), claude());
        h.put_case(judged_case(extra));
        h.cycle();
        h.net(gone_advisory_returns);
        let summary = h.cycle();
        assert_eq!(summary.reopened, ["CVE-2026-9000"], "{what}");
        assert_eq!(h.responded().len(), 1, "{what}: judged again");
    }
}

/// CISA listing a judged case as exploited changes what to do, whatever the judgement says.
#[test]
fn exploitation_in_the_wild_judges_an_already_judged_case_again() {
    let mut net = Net::new("2026-10-20T00:00:00Z");
    net.feeds.insert("cisa-kev".into(), json!({ "vulnerabilities": [] }).to_string());
    let h = Harness::new(net, claude());
    h.cycle(); // baseline
    h.put_case(judged_case(json!({ "osvIds": null })));
    h.net(|n| {
        n.feeds.insert(
            "cisa-kev".into(),
            json!({
                "vulnerabilities": [{ "cveID": "CVE-2026-9000", "vendorProject": "acme", "product": "left-pad", "vulnerabilityName": "RCE", "dateAdded": "2026-10-21", "shortDescription": "Seen exploited.", "requiredAction": "Patch." }]
            })
            .to_string(),
        );
    });
    h.cycle();
    let c = &h.cases()["CVE-2026-9000"];
    assert_eq!(c.exploited, Some(true), "{c:?}");
    assert_eq!(h.responded().len(), 1, "judged again: {c:?}");
    assert!(matches(r"^now exploited in the wild", &c.reason), "{}", c.reason);
}

/// A new advisory is always judged, also on a package an earlier one was judged on: its brief carries that verdict
/// and says whether the version and exposure it was judged at still hold.
#[test]
fn a_new_advisory_on_an_already_judged_package_is_judged_with_the_earlier_verdict_in_its_brief() {
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), claude());
    h.cycle(); // baseline
    h.put_case(judged_case(json!({ "osvIds": null })));
    h.net(|n| {
        n.osv_head = "2026-10-21T09:00:00Z".into();
        n.osv.insert("left-pad".into(), vec![stub("GHSA-new", "2026-10-21T09:00:00Z")]);
        n.records.insert(
            "GHSA-new".into(),
            json!({ "id": "GHSA-new", "modified": "2026-10-21T09:00:00Z", "aliases": ["CVE-2026-9001"], "summary": "left-pad ReDoS", "database_specific": high(), "affected": [] }),
        );
    });
    h.cycle();
    let responded = h.responded();
    assert_eq!(responded.len(), 1, "the new advisory is judged");
    assert_eq!(responded[0].0.key, "CVE-2026-9001");
    let file: Value =
        read_state(cvecondor::watch::case_path(&h.config.state_dir, "CVE-2026-9001").parent().expect("a dir"), &format!("{}.json", slug("CVE-2026-9001")))
            .expect("the case file");
    let earlier = file["related"].as_array().expect("related").iter().find(|r| r["key"] == "CVE-2026-9000").expect("the earlier case is related");
    assert_eq!(earlier["verdict"]["path"], "not-exploitable");
    assert_eq!(earlier["verdict"]["why"], "the vulnerable function is never called");
    assert_eq!(earlier["report"], "/data/reports/earlier.md", "the evidence");
    assert_eq!(
        earlier["judgedAt"],
        json!([{ "host": "github", "where": "repo:acme/api", "package": "left-pad", "version": "1.0.0", "exposure": "", "unchangedSince": true }])
    );
}

/// Advisories pending on one place at once are judged by one response, across cycles too: a backlog the responder
/// has not started on takes the next advisory in rather than growing by one run per advisory.
#[test]
fn advisories_pending_on_one_place_are_judged_in_one_run_also_when_they_arrive_in_different_cycles() {
    let mut h = Harness::new(Net::new("2026-10-20T00:00:00Z"), claude());
    h.config.config.responder.as_mut().expect("a responder").max_per_cycle = 0.0; // nothing starts yet
    h.cycle(); // baseline
    let advisory = |id: &'static str, cve: &'static str, package: &'static str, head: &'static str| {
        move |n: &mut Net| {
            n.osv_head = head.into();
            n.osv.insert(package.into(), vec![stub(id, head)]);
            n.records.insert(
                id.into(),
                json!({ "id": id, "modified": head, "aliases": [cve], "summary": format!("{package} flaw"), "database_specific": high(), "affected": [] }),
            );
        }
    };
    h.net(advisory("GHSA-aaaa", "CVE-2026-1111", "left-pad", "2026-10-21T09:00:00Z"));
    h.cycle();
    h.net(advisory("GHSA-bbbb", "CVE-2026-2222", "right-pad", "2026-10-21T10:00:00Z"));
    h.cycle();
    assert!(h.responded().is_empty());
    let pending: Vec<Case> = h.cases().into_values().filter(|c| c.state == CaseState::Pending).collect();
    assert_eq!(pending.len(), 1, "the second advisory joined the first: {pending:?}");
    assert_eq!(pending[0].advisories.as_ref().map(Vec::len), Some(2));
    assert!(matches(r"^2 vulnerabilities in github repo:acme/api: ", &pending[0].title), "{}", pending[0].title);
    assert!(pending[0].aliases.contains(&"CVE-2026-1111".to_string()) && pending[0].aliases.contains(&"CVE-2026-2222".to_string()), "{:?}", pending[0].aliases);

    h.config.config.responder.as_mut().expect("a responder").max_per_cycle = 2.0;
    h.net(advisory("GHSA-cccc", "CVE-2026-3333", "left-pad", "2026-10-21T11:00:00Z"));
    h.cycle();
    let responded = h.responded();
    assert_eq!(responded.len(), 1, "one run for every advisory pending on the place");
    assert!(matches(r"^3 vulnerabilities in github repo:acme/api", &responded[0].0.title), "{}", responded[0].0.title);
}

/// The fixture inventory with `items` added and a new collection time (a refreshed inventory).
fn inventory_with(items: Value, collected_at: &str) -> Inventory {
    let mut v = serde_json::to_value(inventory()).expect("serializes");
    v["items"].as_array_mut().expect("items").extend(items.as_array().cloned().unwrap_or_default());
    v["collectedAt"] = json!(collected_at);
    serde_json::from_value(v).expect("an inventory")
}

fn npm_item(place: &str, name: &str) -> Value {
    json!({ "host": "github", "where": place, "kind": "package", "ecosystem": "npm", "name": name, "version": "1.0.0", "path": "package-lock.json" })
}

/// An advisory a handled case covers reaches a place the case was never judged at: that place is judged, once; the
/// places judged before stand. Nothing re-runs when the place was judged.
#[test]
fn an_advisory_reaching_a_new_place_is_judged_there_once() {
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), claude());
    h.cycle(); // baseline
    h.put_case(judged_case(json!({})));
    h.net(|n| {
        gone_advisory_returns(n);
        n.osv_head = "2026-10-21T09:00:00Z".into();
    });
    h.cycle();
    assert_eq!(h.responded().len(), 0, "the advisory still reaches only the place it was judged at");
    assert_eq!(h.cases()["CVE-2026-9000"].status(), CaseStatus::Waiting);

    // The inventory is refreshed: the same package now also sits in another repo. The advisory itself is unchanged.
    write_state(&h.config.state_dir, "inventory.json", &inventory_with(json!([npm_item("repo:acme/web", "left-pad")]), "2026-10-21T09:00:00.000Z"))
        .expect("writes");
    h.cycle();
    let responded = h.responded();
    assert_eq!(responded.len(), 1, "the new place is judged");
    let c = &responded[0].0;
    assert_eq!(c.key, "CVE-2026-9000");
    assert!(matches(r"^reaches a new place: acme/web; the places judged before stand", &c.reason), "{}", c.reason);
    assert_eq!(c.previous_report.as_deref(), Some("/data/reports/earlier.md"), "the earlier report goes with it");
    assert!(c.judged.as_ref().is_some_and(|j| j.items.len() == 1), "what was judged before is in the brief: {c:?}");

    // Its response finishes; the place now counts as judged and nothing comes back for it.
    done(&h, "CVE-2026-9000", "## Message\nact this week: acme/web judged too.\n", json!({ "path": "not-exploitable", "why": "never called there either" }));
    h.cycle();
    h.cycle();
    assert_eq!(h.responded().len(), 1, "each place is judged once");
    let c = &h.cases()["CVE-2026-9000"];
    assert!(c.judged.as_ref().is_some_and(|j| j.judged_place("github", "repo:acme/web") && j.judged_place("github", "repo:acme/api")), "{c:?}");
}

/// The fixture inventory with its left-pad replaced by `versions` (one item each, in the same repo) and a new collection time.
fn inventory_left_pad_at(versions: &[&str], collected_at: &str) -> Inventory {
    let mut v = serde_json::to_value(inventory()).expect("serializes");
    let items = v["items"].as_array_mut().expect("items");
    items.retain(|i| i["name"] != "left-pad");
    for version in versions {
        items.push(json!({ "host": "github", "where": "repo:acme/api", "kind": "package", "ecosystem": "npm", "name": "left-pad", "version": version, "path": format!("{version}/package-lock.json") }));
    }
    v["collectedAt"] = json!(collected_at);
    serde_json::from_value(v).expect("an inventory")
}

/// A judged case closed as fixed (the advisory stopped matching), the advisory itself unchanged when it matches again.
fn closed_then_matching_again(versions: &[&str]) -> Harness {
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), claude());
    h.put_case(judged_case(json!({})));
    h.net(gone_advisory_returns);
    h.cycle(); // matches at 1.0.0: seen, the judgement stands
    write_state(&h.config.state_dir, "inventory.json", &inventory_left_pad_at(&[], "2026-10-22T01:00:00.000Z")).expect("writes");
    h.cycle(); // nothing matches any more: closed as fixed
    let c = &h.cases()["CVE-2026-9000"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Closed, Some(StatusReason::Fixed)), "{c:?}");
    write_state(&h.config.state_dir, "inventory.json", &inventory_left_pad_at(versions, "2026-10-22T02:00:00.000Z")).expect("writes");
    h
}

/// An advisory returning (its `modified` unchanged) at another installed version is judged at the version now installed.
#[test]
fn an_advisory_returning_at_another_version_is_judged_and_records_that_version() {
    let h = closed_then_matching_again(&["2.0.0"]);
    h.cycle();
    let responded = h.responded();
    assert_eq!(responded.len(), 1, "a version it was never judged at");
    let judging = responded[0].0.judging.as_ref().expect("what the response saw");
    let versions: Vec<&str> = judging.items.iter().map(|i| i.version.as_str()).collect();
    assert_eq!(versions, ["2.0.0"], "the judged version is the installed one");
}

/// A vulnerable version that appears beside a judged one is a new install: it is judged, not covered by the old one.
#[test]
fn a_vulnerable_version_installed_beside_a_judged_one_is_judged_when_the_advisory_returns() {
    let h = closed_then_matching_again(&["1.0.0", "2.0.0"]);
    h.cycle();
    let responded = h.responded();
    assert_eq!(responded.len(), 1, "2.0.0 was never judged");
    let judging = responded[0].0.judging.as_ref().expect("what the response saw");
    let mut versions: Vec<&str> = judging.items.iter().map(|i| i.version.as_str()).collect();
    versions.sort_unstable();
    assert_eq!(versions, ["1.0.0", "2.0.0"]);
}

/// A run is bounded by its place: advisories are grouped when they reach exactly the same places, never chained
/// through a place they share, so no run covers more than one of its advisories does.
#[test]
fn grouping_is_per_place_and_never_chains_advisories_through_a_shared_place() {
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), claude());
    // left-pad is in two repos; right-pad only in `acme/api`, which they share.
    write_state(&h.config.state_dir, "inventory.json", &inventory_with(json!([npm_item("repo:acme/web", "left-pad")]), "2026-10-21T06:00:00.000Z"))
        .expect("writes");
    h.cycle(); // baseline
    h.net(|n| {
        n.osv_head = "2026-10-21T09:00:00Z".into();
        n.osv.insert("left-pad".into(), vec![stub("GHSA-wide", "2026-10-21T09:00:00Z")]);
        n.osv.insert("right-pad".into(), vec![stub("GHSA-one", "2026-10-21T09:00:00Z"), stub("GHSA-two", "2026-10-21T09:00:00Z")]);
        for (id, cve, what) in [
            ("GHSA-wide", "CVE-2026-1001", "left-pad flaw"),
            ("GHSA-one", "CVE-2026-1002", "right-pad flaw"),
            ("GHSA-two", "CVE-2026-1003", "right-pad other flaw"),
        ] {
            n.records.insert(
                id.into(),
                json!({ "id": id, "modified": "2026-10-21T09:00:00Z", "aliases": [cve], "summary": what, "database_specific": high(), "affected": [] }),
            );
        }
    });
    h.cycle();
    let responded = h.responded();
    assert_eq!(responded.len(), 2, "one run for the two advisories on `acme/api`, one for the advisory on both repos");
    let place_names = |c: &Case| c.places.iter().map(|p| p.r#where.clone()).collect::<Vec<_>>();
    let grouped = responded.iter().map(|(c, _)| c).find(|c| c.advisories.is_some()).expect("the right-pad advisories are grouped");
    assert_eq!(grouped.advisories.as_ref().map(Vec::len), Some(2));
    assert_eq!(place_names(grouped), ["repo:acme/api"], "the run covers only the place its advisories share");
    let wide = responded.iter().map(|(c, _)| c).find(|c| c.key == "CVE-2026-1001").expect("the wider advisory runs on its own");
    assert_eq!(place_names(wide), ["repo:acme/api", "repo:acme/web"]);
}

// ---------- fix pull requests that merge themselves ----------

const GH: &str = "https://api.github.com/repos/acme/api";
const HOUR: i64 = 3_600_000;
const BLOCK_OK: &str = "{\"url\": \"https://github.com/acme/api/pull/42\", \"build\": \"ok\", \"tests\": \"ok\"}";

const NPM: &str = "https://registry.npmjs.org";

/// A package-lock v3 with these packages.
fn lock(packages: &[(&str, &str)]) -> String {
    let mut all = serde_json::Map::new();
    all.insert(String::new(), json!({ "name": "api" }));
    for (name, version) in packages {
        all.insert(format!("node_modules/{name}"), json!({ "version": version }));
    }
    json!({ "lockfileVersion": 3, "packages": all }).to_string()
}

/// What acme/api#42 changes: these `files` (as GitHub lists them) and, for each `(path, at the merge base, at the head)`,
/// the file's text. Replaces what was set before.
fn changes(n: &mut Net, head: &str, files: Value, texts: &[(&str, String, String)]) {
    n.routes.retain(|(prefix, _)| !prefix.starts_with(&format!("{GH}/pulls/42/files")) && !prefix.starts_with(&format!("{GH}/compare/")));
    n.raw.retain(|(prefix, _)| !prefix.starts_with(&format!("{GH}/contents/")));
    n.routes.insert(0, (format!("{GH}/pulls/42/files"), files));
    n.routes.insert(0, (format!("{GH}/compare/"), json!({ "merge_base_commit": { "sha": "base0" } })));
    for (path, before, after) in texts {
        n.raw.push((format!("{GH}/contents/{path}?ref=base0"), before.clone()));
        n.raw.push((format!("{GH}/contents/{path}?ref={head}"), after.clone()));
    }
}

/// When the npm registry says each version of `name` was published.
fn publish(n: &mut Net, name: &str, versions: &[(&str, &str)]) {
    let url = format!("{NPM}/{name}");
    n.routes.retain(|(prefix, _)| *prefix != url);
    let time: serde_json::Map<String, Value> = versions.iter().map(|(v, at)| (v.to_string(), json!(at))).collect();
    n.routes.insert(0, (url, json!({ "time": time })));
}

/// What GitHub answers about acme/api#42: head `head`, these check runs, and `pr` laid over the pull request's fields.
/// It bumps left-pad from 1.0.0 to 1.0.1, both published long ago unless a test says otherwise.
fn github(n: &mut Net, head: &str, runs: Value, pr: Value) {
    n.routes.retain(|(prefix, _)| !prefix.starts_with(GH));
    let mut body = json!({
        "state": "open", "merged": false, "draft": false, "mergeable": true, "mergeable_state": "clean",
        "title": "Bump left-pad to 1.0.1", "head": { "sha": head }, "base": { "sha": "base0" }
    });
    body.as_object_mut().expect("an object").extend(pr.as_object().cloned().unwrap_or_default());
    let total = runs.as_array().map_or(0, Vec::len);
    n.routes.push((format!("{GH}/pulls/42/merge"), json!({ "merged": true })));
    n.routes.push((format!("{GH}/pulls/42"), body));
    n.routes.push((format!("{GH}/commits/{head}/check-runs"), json!({ "total_count": total, "check_runs": runs })));
    n.routes.push((format!("{GH}/commits/{head}/status"), json!({ "state": "pending", "total_count": 0, "statuses": [] })));
    n.routes.push((GH.to_string(), json!({ "allow_squash_merge": true, "allow_merge_commit": true })));
    changes(
        n,
        head,
        json!([{ "filename": "package-lock.json", "status": "modified" }]),
        &[("package-lock.json", lock(&[("left-pad", "1.0.0")]), lock(&[("left-pad", "1.0.1")]))],
    );
    if !n.routes.iter().any(|(prefix, _)| *prefix == format!("{NPM}/left-pad")) {
        publish(n, "left-pad", &[("1.0.0", "2026-09-01T00:00:00Z"), ("1.0.1", "2026-10-01T00:00:00Z")]);
    }
}

fn green() -> Value {
    json!([{ "name": "build", "status": "completed", "conclusion": "success" }, { "name": "lint", "status": "completed", "conclusion": "skipped" }])
}

fn red() -> Value {
    json!([{ "name": "build", "status": "completed", "conclusion": "failure" }, { "name": "lint", "status": "completed", "conclusion": "success" }])
}

/// A harness whose one case has recorded the fix pull request `block` (a line of its `cvecondor-pr` block).
fn pr_harness(extra: Value, block: &str, head: &str, runs: Value, pr: Value) -> Harness {
    let mut config = claude();
    config.as_object_mut().expect("an object").extend(extra.as_object().cloned().unwrap_or_default());
    let h = Harness::new(Net::new("2026-10-20T00:00:00Z"), config);
    h.net(|n| github(n, head, runs, pr));
    h.put_case(api_case(json!({ "state": "handled", "handledBy": "responder", "handledAt": "2026-10-20T10:00:00Z" })));
    done(
        &h,
        "CVE-2026-9",
        &format!("## Message\nUpdated, fix PR open.\n\n```cvecondor-pr\n{block}\n```\n"),
        json!({ "path": "update", "why": "fixed release" }),
    );
    h
}

fn writes(h: &Harness) -> Vec<(String, Value)> {
    h.net.lock().unwrap_or_else(PoisonError::into_inner).writes.clone()
}

fn pull_request(h: &Harness) -> cvecondor::automerge::PullRequest {
    h.cases()["CVE-2026-9"].pull_requests.clone().expect("a pull request")[0].clone()
}

#[test]
fn a_fresh_pull_request_whose_releases_are_old_enough_merges_at_its_first_look() {
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    h.cycle(); // the pull request is minutes old, its release a month
    let sent = writes(&h);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].0, format!("{GH}/pulls/42/merge"));
    assert_eq!(
        sent[0].1,
        json!({ "sha": "aaa", "merge_method": "squash", "commit_title": "Bump left-pad to 1.0.1 (#42)", "commit_message": "" }),
        "only what the change is, for exactly the head that was checked"
    );
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Applied)), "{c:?}");
    assert_eq!(pull_request(&h).state, cvecondor::automerge::PrState::Merged);
    assert!(h.told(NotifyEvent::Urgent).is_empty(), "a merge is not told");
    h.advance(HOUR);
    h.cycle();
    assert_eq!(writes(&h).len(), 1, "merged once");
}

#[test]
fn a_release_23_hours_old_holds_the_pull_request_and_one_25_hours_old_merges_at_once() {
    // The first look is at 08:06 on the 21st: 1.0.1 came out at 09:06 the day before.
    let held = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    held.net(|n| publish(n, "left-pad", &[("1.0.0", "2026-09-01T00:00:00Z"), ("1.0.1", "2026-10-20T09:06:00Z")]));
    held.cycle();
    assert!(writes(&held).is_empty(), "23 hours is not 24");
    let c = &held.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Merge)), "{c:?}");
    assert_eq!(
        c.status_detail(),
        "pull request to merge itself: https://github.com/acme/api/pull/42 (npm left-pad 1.0.1 (published 2026-10-20T09:06:00.000Z) is under 24 hours old; not before 2026-10-21T09:06:00.000Z)"
    );
    assert!(held.told(NotifyEvent::Urgent).is_empty(), "waiting for a release is not news");
    // 54 minutes and a cycle later it is 24 hours old, to the minute: no more waiting on anything.
    held.advance(54 * 60_000);
    held.cycle();
    assert_eq!(writes(&held).len(), 1, "{:?}", pull_request(&held));
    assert_eq!(pull_request(&held).state, cvecondor::automerge::PrState::Merged);

    let old = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    old.net(|n| publish(n, "left-pad", &[("1.0.0", "2026-09-01T00:00:00Z"), ("1.0.1", "2026-10-20T07:06:00Z")]));
    old.cycle();
    assert_eq!(writes(&old).len(), 1, "25 hours is enough, at the first look");
}

#[test]
fn a_transitive_lockfile_change_to_a_young_release_holds_the_pull_request() {
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    h.net(|n| {
        // left-pad is old; it pulls in a new transitive package, released an hour ago.
        changes(
            n,
            "aaa",
            json!([{ "filename": "package-lock.json", "status": "modified" }]),
            &[(
                "package-lock.json",
                lock(&[("left-pad", "1.0.0"), ("unchanged", "3.0.0")]),
                lock(&[("left-pad", "1.0.1"), ("@acme/deep", "2.0.0"), ("unchanged", "3.0.0")]),
            )],
        );
        publish(n, "@acme%2Fdeep", &[("2.0.0", "2026-10-21T07:06:00Z")]);
    });
    h.cycle();
    assert!(writes(&h).is_empty());
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Merge)), "{c:?}");
    assert!(
        c.status_detail().contains("npm @acme/deep 2.0.0 (published 2026-10-21T07:06:00.000Z) is under 24 hours old; not before 2026-10-22T07:06:00.000Z"),
        "{}",
        c.status_detail()
    );
    let asked = h.net.lock().unwrap_or_else(PoisonError::into_inner).requests.clone();
    assert!(!asked.iter().any(|url| url.contains("unchanged")), "what the pull request leaves alone is not looked up: {asked:?}");
    // A day later it merges.
    h.advance(24 * HOUR);
    h.cycle();
    assert_eq!(writes(&h).len(), 1);
}

#[test]
fn a_release_whose_age_cannot_be_read_is_never_merged_and_told_once() {
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    // The registry answers, but has no such version.
    h.net(|n| publish(n, "left-pad", &[("1.0.0", "2026-09-01T00:00:00Z")]));
    for _ in 0..3 {
        h.cycle();
        h.advance(12 * HOUR);
    }
    assert!(writes(&h).is_empty());
    let told = h.told(NotifyEvent::Urgent);
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(
        told[0].title,
        "fix pull request acme/api#42 will not merge itself: its release age cannot be established (npm left-pad 1.0.1: the registry lists no publish time for this version)"
    );
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::User)), "{c:?}");
    // Once the registry has it, the same head merges: the user was told once and is not told again.
    h.net(|n| publish(n, "left-pad", &[("1.0.0", "2026-09-01T00:00:00Z"), ("1.0.1", "2026-10-01T00:00:00Z")]));
    h.cycle();
    assert_eq!(writes(&h).len(), 1);
    assert_eq!(h.told(NotifyEvent::Urgent).len(), 1);
}

#[test]
fn a_registry_that_is_down_is_retried_and_says_nothing() {
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    h.net(|n| n.down.push(NPM.to_string()));
    h.cycle();
    assert!(writes(&h).is_empty());
    assert!(h.told(NotifyEvent::Urgent).is_empty(), "a registry that fails is not news about the pull request");
    h.net(|n| n.down.clear());
    h.advance(5 * 60_000);
    h.cycle();
    assert_eq!(writes(&h).len(), 1, "the next look merges it");
}

#[test]
fn a_docker_base_image_tag_is_held_until_the_tag_was_pushed_a_day_ago() {
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    let hub = "https://hub.docker.com/v2/repositories/library/node/tags";
    h.net(|n| {
        changes(
            n,
            "aaa",
            json!([{ "filename": "Dockerfile", "status": "modified" }]),
            &[(
                "Dockerfile",
                "FROM node:22.3.0-alpine AS build\nFROM nginx:1.27\n".to_string(),
                "FROM node:22.4.0-alpine AS build\nFROM nginx:1.27\n".to_string(),
            )],
        );
        n.routes.insert(0, (format!("{hub}/22.4.0-alpine"), json!({ "tag_last_pushed": "2026-10-20T09:00:00.1Z" })));
    });
    h.cycle();
    assert!(writes(&h).is_empty(), "the tag was pushed 23 hours ago");
    let c = &h.cases()["CVE-2026-9"];
    assert!(c.status_detail().contains("image node:22.4.0-alpine (published 2026-10-20T09:00:00.100Z) is under 24 hours old"), "{}", c.status_detail());
    let asked = h.net.lock().unwrap_or_else(PoisonError::into_inner).requests.clone();
    assert!(
        !asked.iter().any(|url| url.starts_with("https://hub.docker.com/") && (url.contains("nginx") || url.contains("22.3.0"))),
        "an image the Dockerfile still has is not looked up: {asked:?}"
    );
    h.advance(HOUR);
    h.cycle();
    assert_eq!(writes(&h).len(), 1, "an hour later the tag is a day old");
    // A moving tag is read again at each look: old when first looked at, pushed again an hour ago at the next.
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", json!([{ "name": "build", "status": "in_progress" }]), json!({}));
    h.net(|n| {
        changes(
            n,
            "aaa",
            json!([{ "filename": "Dockerfile", "status": "modified" }]),
            &[("Dockerfile", "FROM node:22\n".to_string(), "FROM node:22-alpine\n".to_string())],
        );
        n.routes.insert(0, (format!("{hub}/22-alpine"), json!({ "tag_last_pushed": "2026-10-01T00:00:00Z" })));
    });
    h.cycle();
    assert_eq!(pull_request(&h).eligible_at, None, "old enough, only its checks are running");
    h.net(|n| n.routes.insert(0, (format!("{hub}/22-alpine"), json!({ "tag_last_pushed": "2026-10-21T07:00:00Z" }))));
    h.advance(HOUR);
    h.cycle();
    assert!(writes(&h).is_empty());
    assert_eq!(pull_request(&h).eligible_at.as_deref(), Some("2026-10-22T07:00:00.000Z"), "pushed again, whatever it was when it was first looked at");
}

#[test]
fn a_pull_request_that_only_changes_an_image_digest_is_dated_by_the_digest_not_waved_through() {
    let hub = "https://hub.docker.com/v2/repositories/library/node/tags/22-alpine";
    let dockerfile = |digest: &str| format!("FROM node:22-alpine@sha256:{digest}\n");
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    h.net(|n| {
        changes(n, "aaa", json!([{ "filename": "Dockerfile", "status": "modified" }]), &[("Dockerfile", dockerfile("old"), dockerfile("new"))]);
        // The tag has moved on again since: the new digest is not the one the registry dates.
        n.routes.insert(0, (hub.to_string(), json!({ "tag_last_pushed": "2026-10-01T00:00:00Z", "digest": "sha256:newer" })));
    });
    h.cycle();
    assert!(writes(&h).is_empty());
    let told = h.told(NotifyEvent::Urgent);
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].title.contains("image node:22-alpine@sha256:new") && told[0].title.contains("no longer points at the pinned digest"), "{}", told[0].title);
    // Once the tag points at it, it is dated by the tag's push.
    h.net(|n| n.routes.insert(0, (hub.to_string(), json!({ "tag_last_pushed": "2026-10-01T00:00:00Z", "digest": "sha256:new" }))));
    h.advance(HOUR);
    h.cycle();
    assert_eq!(writes(&h).len(), 1);
}

#[test]
fn an_image_a_variable_with_no_value_names_is_held() {
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    h.net(|n| {
        changes(
            n,
            "aaa",
            json!([{ "filename": "docker-compose.yml", "status": "modified" }]),
            &[("docker-compose.yml", "services:\n  app:\n    image: acme/app:1\n".to_string(), "services:\n  app:\n    image: ${APP_IMAGE}\n".to_string())],
        );
    });
    h.cycle();
    assert!(writes(&h).is_empty());
    assert!(h.told(NotifyEvent::Urgent)[0].title.contains("image ${APP_IMAGE}: the image is named by a variable"), "{:?}", h.told(NotifyEvent::Urgent));
}

#[test]
fn a_deleted_lockfile_does_not_hide_the_manifest_that_names_a_young_release() {
    let manifest = |version: &str| format!(r#"{{"dependencies": {{"left-pad": "{version}"}}}}"#);
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    h.net(|n| {
        changes(
            n,
            "aaa",
            json!([{ "filename": "package.json", "status": "modified" }, { "filename": "package-lock.json", "status": "removed" }]),
            &[("package.json", manifest("1.0.0"), manifest("1.0.1"))],
        );
        publish(n, "left-pad", &[("1.0.0", "2026-09-01T00:00:00.000Z"), ("1.0.1", "2026-10-21T07:00:00.000Z")]);
    });
    h.cycle();
    assert!(writes(&h).is_empty(), "the lockfile is gone, so the manifest's pin is what is installed");
    assert!(h.told(NotifyEvent::Urgent).is_empty(), "a young release only waits");
    h.advance(24 * HOUR);
    h.cycle();
    assert_eq!(writes(&h).len(), 1);
}

#[test]
fn a_dependency_moved_to_a_range_with_no_lockfile_in_the_change_is_held() {
    let manifest = |spec: &str| format!(r#"{{"dependencies": {{"left-pad": "{spec}"}}}}"#);
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    h.net(|n| changes(n, "aaa", json!([{ "filename": "package.json", "status": "modified" }]), &[("package.json", manifest("1.0.0"), manifest("^1.0.1"))]));
    h.cycle();
    assert!(writes(&h).is_empty());
    assert!(
        h.told(NotifyEvent::Urgent)[0].title.contains("npm left-pad") || h.told(NotifyEvent::Urgent)[0].title.contains("left-pad"),
        "{:?}",
        h.told(NotifyEvent::Urgent)
    );
    // The same bump as an exact pin names the release, which is old enough.
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    h.net(|n| changes(n, "aaa", json!([{ "filename": "package.json", "status": "modified" }]), &[("package.json", manifest("1.0.0"), manifest("1.0.1"))]));
    h.cycle();
    assert_eq!(writes(&h).len(), 1);
}

#[test]
fn the_age_is_read_once_per_head_and_a_push_is_read_again() {
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", json!([{ "name": "build", "status": "in_progress" }]), json!({}));
    let reads = |h: &Harness, what: &str| h.net.lock().unwrap_or_else(PoisonError::into_inner).requests.iter().filter(|u| u.contains(what)).count();
    h.cycle();
    h.advance(HOUR);
    h.cycle();
    h.advance(HOUR);
    h.cycle();
    assert_eq!(
        (reads(&h, "/compare/"), reads(&h, "/pulls/42/files"), reads(&h, "/contents/package-lock.json?ref=aaa")),
        (1, 1, 1),
        "what a head changes is read once"
    );
    assert_eq!(reads(&h, NPM), 1, "and a release already known to be old is not asked about again");
    // A push is a new head: what it moves to is read again, here a release from a minute ago.
    h.net(|n| {
        github(n, "bbb", json!([{ "name": "build", "status": "in_progress" }]), json!({}));
        changes(
            n,
            "bbb",
            json!([{ "filename": "package-lock.json", "status": "modified" }]),
            &[("package-lock.json", lock(&[("left-pad", "1.0.0")]), lock(&[("left-pad", "1.0.2")]))],
        );
        publish(n, "left-pad", &[("1.0.0", "2026-09-01T00:00:00Z"), ("1.0.1", "2026-10-01T00:00:00Z"), ("1.0.2", "2026-10-21T08:00:00Z")]);
    });
    h.advance(HOUR);
    h.cycle();
    assert_eq!(reads(&h, "/contents/package-lock.json?ref=bbb"), 1);
    let c = &h.cases()["CVE-2026-9"];
    assert!(c.status_detail().contains("npm left-pad 1.0.2 (published 2026-10-21T08:00:00.000Z) is under 24 hours old"), "{}", c.status_detail());
}

#[test]
fn the_release_age_is_the_one_the_config_names_and_afterhours_is_the_same_setting() {
    // 1.0.1 came out 25 hours before the first look.
    for key in ["minReleaseAgeHours", "afterHours"] {
        let h = pr_harness(json!({ "autoMerge": { key: 48 } }), BLOCK_OK, "aaa", green(), json!({}));
        h.net(|n| publish(n, "left-pad", &[("1.0.0", "2026-09-01T00:00:00Z"), ("1.0.1", "2026-10-20T07:06:00Z")]));
        h.cycle();
        assert!(writes(&h).is_empty(), "{key}: 25 hours is not 48");
        assert!(h.cases()["CVE-2026-9"].status_detail().contains("is under 48 hours old; not before 2026-10-22T07:06:00.000Z"), "{key}");
        h.advance(23 * HOUR);
        h.cycle();
        assert_eq!(writes(&h).len(), 1, "{key}");
    }
}

#[test]
fn a_file_cvecondor_cannot_read_is_not_a_release_it_can_age() {
    // A pull request that changes only a build file of an ecosystem it does not read has nothing to check.
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    h.net(|n| changes(n, "aaa", json!([{ "filename": "pom.xml", "status": "modified" }, { "filename": "README.md", "status": "modified" }]), &[]));
    h.cycle();
    assert!(writes(&h).is_empty());
    assert!(
        h.told(NotifyEvent::Urgent)[0].title.ends_with("(the pull request: it changes no file that CVECondor reads package or image versions from)"),
        "{:?}",
        h.told(NotifyEvent::Urgent)
    );
}

#[test]
fn a_pull_request_that_only_drops_or_merges_entries_brings_in_nothing_to_age() {
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({}));
    h.net(|n| {
        changes(
            n,
            "aaa",
            json!([{ "filename": "package-lock.json", "status": "modified" }]),
            &[("package-lock.json", lock(&[("left-pad", "1.0.0"), ("right-pad", "2.0.0")]), lock(&[("left-pad", "1.0.0")]))],
        );
        // Nothing may be asked of a registry for what was already there.
        n.down.push(NPM.to_string());
    });
    h.cycle();
    assert_eq!(writes(&h).len(), 1, "{:?}", pull_request(&h));
}

#[test]
fn a_repo_without_squash_gets_a_merge_commit_with_the_default_message() {
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", json!([]), json!({}));
    h.net(|n| n.routes.last_mut().expect("the repo").1 = json!({ "allow_squash_merge": false, "allow_merge_commit": true }));
    h.cycle();
    assert_eq!(writes(&h)[0].1, json!({ "sha": "aaa", "merge_method": "merge" }), "a repo with no checks passes");
}

#[test]
fn a_failing_pull_request_is_told_once_per_head_and_waits_on_the_user() {
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", red(), json!({}));
    h.cycle();
    let told = h.told(NotifyEvent::Urgent);
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].title, "fix pull request acme/api#42 will not merge itself: CI is red: build");
    assert_eq!(told[0].urls.as_deref(), Some(&["https://github.com/acme/api/pull/42".to_string()][..]));
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::User)), "{c:?}");
    assert_eq!(c.status_detail(), "pull request to merge: https://github.com/acme/api/pull/42 (CI is red: build)");
    // Still red at the same head, cycle after cycle, even after the wait is over: nothing more to say.
    for _ in 0..3 {
        h.advance(12 * HOUR);
        h.cycle();
    }
    assert_eq!(h.told(NotifyEvent::Urgent).len(), 1);
    assert!(writes(&h).is_empty(), "never merged while red");
    // A push that is red again is news; one that passes merges at once, its releases being old enough.
    h.net(|n| github(n, "bbb", red(), json!({})));
    h.advance(12 * HOUR);
    h.cycle();
    assert_eq!(h.told(NotifyEvent::Urgent).len(), 2);
    h.net(|n| github(n, "ccc", green(), json!({})));
    h.advance(12 * HOUR);
    h.cycle();
    assert_eq!(h.told(NotifyEvent::Urgent).len(), 2);
    assert_eq!(writes(&h).len(), 1, "passing again, it merges at once");
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Applied)), "{c:?}");
}

#[test]
fn a_draft_a_conflict_and_a_refused_merge_each_fail_and_are_told() {
    let h = pr_harness(json!({}), BLOCK_OK, "aaa", green(), json!({ "draft": true }));
    h.cycle();
    assert!(h.told(NotifyEvent::Urgent)[0].title.ends_with("it is still a draft"), "{:?}", h.told(NotifyEvent::Urgent));
    h.net(|n| github(n, "bbb", green(), json!({ "mergeable": false, "mergeable_state": "dirty" })));
    h.advance(HOUR);
    h.cycle();
    assert!(h.told(NotifyEvent::Urgent)[1].title.ends_with("it conflicts with the base branch"));
    // Clean again, but the token may not merge.
    h.net(|n| {
        github(n, "ccc", green(), json!({}));
        n.refuse_merge = Some((403, "Resource not accessible by personal access token".to_string()));
    });
    h.advance(HOUR);
    h.cycle();
    h.advance(HOUR);
    h.cycle();
    let told = h.told(NotifyEvent::Urgent);
    assert_eq!(told.len(), 3, "{told:?}");
    assert!(
        told[2].title.contains("GitHub refused the merge: HTTP 403, Resource not accessible by personal access token (the token needs write access"),
        "{}",
        told[2].title
    );
}

#[test]
fn what_the_responder_did_not_verify_is_never_merged_and_costs_no_urgent_line() {
    for block in ["https://github.com/acme/api/pull/42", "{\"url\": \"https://github.com/acme/api/pull/42\", \"build\": \"ok\"}"] {
        let h = pr_harness(json!({}), block, "aaa", green(), json!({}));
        h.cycle();
        h.advance(48 * HOUR);
        h.cycle();
        assert!(writes(&h).is_empty(), "{block}");
        assert!(h.told(NotifyEvent::Urgent).is_empty(), "{block}");
        let c = &h.cases()["CVE-2026-9"];
        assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::User)), "{c:?}");
        assert!(c.status_detail().ends_with("(no build and test verdict was recorded)"), "{}", c.status_detail());
    }
    // The responder's own run found a failure: told, not merged.
    let failed = "{\"url\": \"https://github.com/acme/api/pull/42\", \"build\": \"ok\", \"tests\": \"failed\"}";
    let h = pr_harness(json!({}), failed, "aaa", green(), json!({}));
    h.cycle();
    assert!(h.told(NotifyEvent::Urgent)[0].title.ends_with("the responder found test failures the base branch does not have"));
}

#[test]
fn automatic_merging_is_off_per_repo_and_as_a_whole() {
    for config in [json!({ "autoMerge": { "except": ["acme/*"] } }), json!({ "autoMerge": false })] {
        let h = pr_harness(config, BLOCK_OK, "aaa", green(), json!({}));
        h.cycle();
        h.advance(72 * HOUR);
        h.cycle();
        assert!(writes(&h).is_empty());
        assert!(h.told(NotifyEvent::Urgent).is_empty());
        let c = &h.cases()["CVE-2026-9"];
        assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::User)), "{c:?}");
        assert!(c.status_detail().contains("automatic merging is off"), "{}", c.status_detail());
    }
}

#[test]
fn a_pull_request_the_user_merged_by_hand_settles_the_case() {
    let h = pr_harness(json!({ "autoMerge": false }), BLOCK_OK, "aaa", green(), json!({}));
    h.cycle();
    h.net(|n| github(n, "aaa", green(), json!({ "state": "closed", "merged": true })));
    h.advance(HOUR);
    h.cycle();
    let c = &h.cases()["CVE-2026-9"];
    assert_eq!((c.status(), c.status_reason()), (CaseStatus::Waiting, Some(StatusReason::Applied)), "{c:?}");
    assert_eq!(pull_request(&h).state, cvecondor::automerge::PrState::Merged);
    assert!(writes(&h).is_empty());
}
