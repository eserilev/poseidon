//! The admin CLI. Everything that loosens policy lives here, behind a
//! person, never behind a hook.
//!
//!   poseidon rules list
//!   poseidon rules delete <id>
//!   poseidon rules replay <id>       what would past events do without it
//!   poseidon queue list
//!   poseidon queue replay <id>       what would past events do with it
//!   poseidon queue approve <id>      the only place loosening happens
//!   poseidon queue reject <id>
//!   poseidon compile <path>          write the signed effective table
//!   poseidon report [path]           write the HTML dashboard
//!   poseidon check '<command>'
//!   poseidon why                     full detail of the last ask or deny
//!   poseidon clear-taint <session>

use poseidon::judge::judge;
use poseidon::parse::parse_bash;
use poseidon::rows::{apply, effective_policy, replay, Store, StoredRow};
use poseidon::taint::TaintStore;
use poseidon::Policy;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let sub = args.get(2).map(String::as_str).unwrap_or("");
    match (cmd, sub) {
        ("rules", "list") => list(&Store::rules_default(), "active rules"),
        ("rules", "delete") => {
            let id = parse_id(args.get(3));
            match Store::rules_default().remove(id).expect("store error") {
                Some(r) => println!("deleted rule {}: {:?}", r.id, r.row),
                None => println!("no rule with id {id}"),
            }
        }
        ("rules", "replay") => {
            let id = parse_id(args.get(3));
            let rules = Store::rules_default().list();
            let Some(target) = rules.iter().find(|r| r.id == id) else {
                println!("no rule with id {id}");
                return;
            };
            let base = Policy::load(None);
            let without: Vec<StoredRow> =
                rules.iter().filter(|r| r.id != id).cloned().collect();
            let before = effective_policy(base.clone(), &without);
            let after = effective_policy(base, &rules);
            print_replay(&before, &after, &format!("rule {id} ({:?})", target.row));
        }
        ("queue", "list") => list(&Store::queue_default(), "approval queue"),
        ("queue", "replay") => {
            let id = parse_id(args.get(3));
            let Some(target) = Store::queue_default().list().into_iter().find(|r| r.id == id)
            else {
                println!("no queued row with id {id}");
                return;
            };
            let before = effective_policy(Policy::load(None), &Store::rules_default().list());
            let mut after = before.clone();
            apply(&mut after, &target.row);
            print_replay(&before, &after, &format!("queued row {id} ({:?})", target.row));
        }
        ("queue", "approve") => {
            let id = parse_id(args.get(3));
            let queue = Store::queue_default();
            let Some(row) = queue.remove(id).expect("store error") else {
                println!("no queued row with id {id}");
                return;
            };
            if let poseidon::rows::Row::ClearTaint { session } = &row.row {
                TaintStore::open_default().clear(session).expect("clear failed");
                println!("approved: taint cleared for {session}");
                return;
            }
            let stored = Store::rules_default()
                .append("human", &format!("approved queue item {id}"), row.row)
                .expect("store error");
            println!("approved as rule {}: {:?}", stored.id, stored.row);
        }
        ("queue", "reject") => {
            let id = parse_id(args.get(3));
            match Store::queue_default().remove(id).expect("store error") {
                Some(r) => println!("rejected: {:?}", r.row),
                None => println!("no queued row with id {id}"),
            }
        }
        ("compile", path) if !path.is_empty() => {
            let policy = effective_policy(Policy::load(None), &Store::rules_default().list());
            policy.compile_to(&PathBuf::from(path)).expect("write failed");
            println!("wrote signed table to {path} (+.sha256)");
        }
        ("check", command) if !command.is_empty() => {
            let policy = effective_policy(Policy::load(None), &Store::rules_default().list());
            let judgment = judge(&parse_bash(command), &policy, false);
            println!("{}", serde_json::to_string_pretty(&judgment).unwrap());
        }
        // The agent sees only a coarse reason. This is where the human
        // reads the full one.
        ("why", _) => {
            let events = std::fs::read_to_string(events_path()).unwrap_or_default();
            let last = events.lines().rev().find_map(|line| {
                let v: serde_json::Value = serde_json::from_str(line).ok()?;
                let verdict = v.pointer("/judgment/verdict")?.as_str()?;
                (verdict != "allow").then_some(v)
            });
            match last {
                Some(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap()),
                None => println!("no ask or deny in the event log"),
            }
        }
        ("clear-taint", session) if !session.is_empty() => {
            TaintStore::open_default().clear(session).expect("clear failed");
            println!("taint cleared for {session}");
        }
        ("report", _) => {
            let path = args
                .get(2)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("poseidon-report.html"));
            std::fs::write(&path, build_report()).expect("write failed");
            println!("wrote {}", path.display());
        }
        _ => {
            eprintln!("usage: poseidon <rules|queue|compile|report|check|why|clear-taint> ...");
            std::process::exit(2);
        }
    }
}

fn parse_id(arg: Option<&String>) -> u64 {
    arg.and_then(|a| a.parse().ok()).unwrap_or_else(|| {
        eprintln!("expected a numeric row id");
        std::process::exit(2);
    })
}

fn list(store: &Store, title: &str) {
    let rows = store.list();
    println!("{title}: {} rows", rows.len());
    for r in rows {
        println!("  [{}] {} · {} · {:?} · {}", r.id, r.unix_seconds, r.source, r.row, r.reason);
    }
}

fn events_path() -> PathBuf {
    std::env::var("POSEIDON_EVENT_LOG").map(Into::into).unwrap_or_else(|_| {
        dirs::cache_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("poseidon/events.jsonl")
    })
}

fn print_replay(before: &Policy, after: &Policy, label: &str) {
    let report = replay(&events_path(), before, after);
    println!("replay of {label} over {} events:", report.total);
    println!("  {} verdicts change", report.changed.len());
    for (old, new, summary) in report.changed.iter().take(10) {
        println!("  {old:?} -> {new:?}  {summary}");
    }
    if report.changed.len() > 10 {
        println!("  ... and {} more", report.changed.len() - 10);
    }
}

fn build_report() -> String {
    let rules = Store::rules_default().list();
    let queue = Store::queue_default().list();
    let events = std::fs::read_to_string(events_path()).unwrap_or_default();
    let mut allow = 0usize;
    let mut ask = 0usize;
    let mut deny = 0usize;
    let mut hosts: std::collections::HashMap<String, usize> = Default::default();
    for line in events.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        match v.pointer("/judgment/verdict").and_then(|x| x.as_str()) {
            Some("allow") => allow += 1,
            Some("ask") => ask += 1,
            Some("deny") => deny += 1,
            _ => {}
        }
        if let Some(facts) = v.get("facts").and_then(|f| f.as_array()) {
            for f in facts {
                if let Some(h) = f.pointer("/Outbound/host").and_then(|h| h.as_str()) {
                    *hosts.entry(h.to_string()).or_default() += 1;
                }
            }
        }
    }
    let mut top_hosts: Vec<_> = hosts.into_iter().collect();
    top_hosts.sort_by(|a, b| b.1.cmp(&a.1));
    top_hosts.truncate(10);

    // Native semantic elements only: main, header, section, table with
    // caption, thead, and tbody. No scripts, no framework.
    let mut html = String::new();
    html.push_str("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Poseidon report</title>\n<style>body{font-family:system-ui;max-width:52rem;margin:2rem auto;padding:0 1rem;background:#fff;color:#111}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.3rem .5rem;text-align:left;font-size:.9rem}caption{text-align:left;font-weight:600;padding:.3rem 0}section{margin-top:2rem}</style>\n</head>\n<body>\n<main>\n<header><h1>Poseidon report</h1></header>\n");
    html.push_str(&format!(
        "<p>Verdicts: {allow} allow · {ask} ask · {deny} deny</p>\n"
    ));
    html.push_str("<section>\n<table>\n<caption>Most-asked hosts</caption>\n<thead><tr><th scope=\"col\">host</th><th scope=\"col\">calls</th></tr></thead>\n<tbody>\n");
    for (host, count) in &top_hosts {
        html.push_str(&format!("<tr><td>{host}</td><td>{count}</td></tr>\n"));
    }
    html.push_str("</tbody>\n</table>\n</section>\n<section>\n<table>\n<caption>Active rules</caption>\n<thead><tr><th scope=\"col\">id</th><th scope=\"col\">source</th><th scope=\"col\">row</th><th scope=\"col\">reason</th></tr></thead>\n<tbody>\n");
    for r in &rules {
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{:?}</td><td>{}</td></tr>\n",
            r.id, r.source, r.row, r.reason
        ));
    }
    html.push_str("</tbody>\n</table>\n</section>\n<section>\n<table>\n<caption>Approval queue</caption>\n<thead><tr><th scope=\"col\">id</th><th scope=\"col\">source</th><th scope=\"col\">row</th><th scope=\"col\">teach</th></tr></thead>\n<tbody>\n");
    for r in &queue {
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{:?}</td><td>{}</td></tr>\n",
            r.id, r.source, r.row, r.reason
        ));
    }
    html.push_str("</tbody>\n</table>\n</section>\n</main>\n</body>\n</html>\n");
    html
}
