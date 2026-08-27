//! Claude Code PreToolUse hook. It reads the hook event on stdin, judges
//! Bash commands and the file tools (Read, Glob, Write, Edit), and
//! answers with a permission decision on stdout.
//!
//! The flow for one call:
//! 1. Parse the command into facts. Judge under the effective policy
//!    (base table plus active rule rows).
//! 2. On an `ask`, send the facts to the remote supervisor.
//! 3. Compile each returned row: tightening rows apply at once,
//!    loosening rows go to the approval queue, and an AllowCall row
//!    grants an allow only inside the safe envelope.
//! 4. Re-judge, resolve, emit the event, answer. The answer carries a
//!    coarse reason; full detail goes to the event log only.
//!
//! Extra commands:
//!   poseidon-hook check '<command>'          judge one command
//!   poseidon-hook clear-taint <session-id>   clear session taint

use poseidon::facts::Fact;
use poseidon::judge::{classify_all, in_envelope, judge, Class, Verdict};
use poseidon::parse::parse_bash;
use poseidon::rows::{disposition, effective_policy, teach, Disposition, Row, Store};
use poseidon::taint::TaintStore;
use poseidon::{event, remote, Policy};
use serde_json::{json, Value};
use std::io::Read;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("clear-taint") => {
            let session = args.get(2).map(String::as_str).unwrap_or("");
            if session.is_empty() {
                eprintln!("usage: poseidon-hook clear-taint <session-id>");
                std::process::exit(2);
            }
            TaintStore::open_default().clear(session).expect("clear failed");
            println!("taint cleared for {session}");
        }
        Some("check") => {
            let command = args.get(2).map(String::as_str).unwrap_or("");
            let policy = effective_policy(Policy::load(None), &Store::rules_default().list());
            let judgment = judge(&parse_bash(command), &policy, false);
            println!("{}", serde_json::to_string_pretty(&judgment).unwrap());
        }
        _ => run_hook(),
    }
}

fn run_hook() {
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() {
        return;
    }
    let Ok(event): Result<Value, _> = serde_json::from_str(&input) else {
        return;
    };
    // The file tools carry a structured path, so they need no parser.
    let tool = event.get("tool_name").and_then(Value::as_str).unwrap_or("");
    let facts = match tool {
        "Bash" => {
            let Some(command) = event
                .pointer("/tool_input/command")
                .and_then(Value::as_str)
            else {
                return;
            };
            parse_bash(command)
        }
        "Read" | "Glob" => {
            let Some(path) = event
                .pointer("/tool_input/file_path")
                .or_else(|| event.pointer("/tool_input/path"))
                .and_then(Value::as_str)
            else {
                return;
            };
            vec![Fact::ReadPath(PathBuf::from(path))]
        }
        "Write" | "Edit" => {
            let Some(path) = event
                .pointer("/tool_input/file_path")
                .and_then(Value::as_str)
            else {
                return;
            };
            vec![Fact::WritePath(PathBuf::from(path))]
        }
        _ => return,
    };
    let session = event
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or("unknown-session");

    let rules = Store::rules_default();
    let queue = Store::queue_default();
    let taint = TaintStore::open_default();
    let mut tainted = taint.is_tainted(session);
    let base = Policy::load(None);
    let policy = effective_policy(base.clone(), &rules.list());

    let mut judgment = judge(&facts, &policy, tainted);

    // The ask channel: the remote supervisor answers with rows.
    let mut allow_granted = false;
    let mut remote_verdict = None;
    if judgment.verdict == Verdict::Ask {
        if let Some(answer) = remote::ask_remote(session, tainted, &facts, &judgment) {
            remote_verdict = answer.verdict;
            let mut accepted_any = false;
            for row in answer.rows {
                match disposition(&row) {
                    Disposition::Tightens => {
                        if let Row::TaintSession { session: s, reason } = &row {
                            let _ = taint.mark(s, reason);
                            if s == session {
                                tainted = true;
                            }
                        }
                        let _ = rules.append("seawall", &judgment.reason, row);
                        accepted_any = true;
                    }
                    Disposition::Loosens => {
                        let _ = queue.append("seawall", teach(&row), row);
                    }
                    Disposition::OneShot => {
                        // Outside the envelope the grant is void and the
                        // ask stands.
                        let classes = classify_all(&facts, &policy);
                        if in_envelope(&classes, tainted) {
                            allow_granted = true;
                        }
                    }
                }
            }
            if accepted_any {
                let policy = effective_policy(base, &rules.list());
                judgment = judge(&facts, &policy, tainted);
            }
        }
    }

    let final_verdict = remote::resolve(judgment.verdict, allow_granted, remote_verdict);
    if final_verdict != judgment.verdict {
        judgment.reason = match final_verdict {
            Verdict::Allow => format!("{} [one-shot allow inside the safe envelope]", judgment.reason),
            _ => format!("{} [tightened by remote supervisor]", judgment.reason),
        };
        judgment.verdict = final_verdict;
    }

    // A secret read that survives judgment taints the session.
    if judgment.verdict != Verdict::Deny && judgment.classes.contains(&Class::SecretRead) {
        let _ = taint.mark(session, "secret path read");
    }

    event::emit(session, tainted, &facts, &judgment);

    let decision = match judgment.verdict {
        Verdict::Allow => "allow",
        Verdict::Ask => "ask",
        Verdict::Deny => "deny",
    };
    // The agent gets the coarse reason. Full detail is in the event log:
    // `poseidon why` prints it.
    let output = json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": judgment.coarse(),
        }
    });
    println!("{output}");
}
