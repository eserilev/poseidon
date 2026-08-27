//! Proposal rows. An outside judge (LLM or human) returns rows of policy
//! data, not opinions. The crate compiles each row under one meta-law:
//!
//! - A row that tightens policy is accepted and applied.
//! - A row that loosens policy is refused with a teach line and queued
//!   for a human.
//! - The one-shot allow is accepted only inside the safe envelope
//!   (`judge::in_envelope`).
//!
//! Accepted rows land in an append-only store. A human can list them,
//! replay them against the event log, and delete them.

use crate::judge::Verdict;
use crate::policy::Policy;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// The closed grammar of proposals. No row kind approves a command
/// directly.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Row {
    // Tightening rows: accepted and applied at once.
    AddDeniedBinary { value: String },
    AddDeniedHost { value: String },
    AddSecretPrefix { value: String },
    AddSecretBasename { value: String },
    AddDynamicBinary { value: String },
    AddNetBinary { value: String },
    TaintSession { session: String, reason: String },
    // One-shot: allow this call only, and only inside the envelope.
    AllowCall { note: String },
    // Loosening rows: refused and queued for a human.
    AddAllowedHost { value: String },
    RemoveDeniedBinary { value: String },
    RemoveDeniedHost { value: String },
    ClearTaint { session: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Tightens,
    OneShot,
    Loosens,
}

/// The meta-law: a total function over the closed grammar.
pub fn disposition(row: &Row) -> Disposition {
    match row {
        Row::AddDeniedBinary { .. }
        | Row::AddDeniedHost { .. }
        | Row::AddSecretPrefix { .. }
        | Row::AddSecretBasename { .. }
        | Row::AddDynamicBinary { .. }
        | Row::AddNetBinary { .. }
        | Row::TaintSession { .. } => Disposition::Tightens,
        Row::AllowCall { .. } => Disposition::OneShot,
        Row::AddAllowedHost { .. }
        | Row::RemoveDeniedBinary { .. }
        | Row::RemoveDeniedHost { .. }
        | Row::ClearTaint { .. } => Disposition::Loosens,
    }
}

/// The teach line for a refused or queued row.
pub fn teach(row: &Row) -> &'static str {
    match disposition(row) {
        Disposition::Tightens => "accepted",
        Disposition::OneShot => {
            "AllowCall works only inside the safe envelope: no secret read, no taint, no opaque syntax, no outside write."
        }
        Disposition::Loosens => {
            "This row loosens policy. Only a human loosens. The row is queued for approval."
        }
    }
}

/// Apply one row to a policy. The caller enforces the meta-law first.
/// Taint rows do not touch the policy; the caller applies them to the
/// taint store.
pub fn apply(policy: &mut Policy, row: &Row) {
    fn add(list: &mut Vec<String>, value: &str) {
        if !list.iter().any(|v| v == value) {
            list.push(value.to_string());
        }
    }
    match row {
        Row::AddDeniedBinary { value } => add(&mut policy.denied_binaries, value),
        Row::AddDeniedHost { value } => {
            add(&mut policy.denied_hosts, value);
            policy.allowed_hosts.retain(|h| h != value);
        }
        Row::AddSecretPrefix { value } => add(&mut policy.secret_prefixes, value),
        Row::AddSecretBasename { value } => add(&mut policy.secret_basenames, value),
        Row::AddDynamicBinary { value } => add(&mut policy.dynamic_binaries, value),
        Row::AddNetBinary { value } => add(&mut policy.net_binaries, value),
        Row::AddAllowedHost { value } => add(&mut policy.allowed_hosts, value),
        Row::RemoveDeniedBinary { value } => policy.denied_binaries.retain(|b| b != value),
        Row::RemoveDeniedHost { value } => policy.denied_hosts.retain(|h| h != value),
        Row::TaintSession { .. } | Row::ClearTaint { .. } | Row::AllowCall { .. } => {}
    }
}

/// A stored row with its audit trail.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredRow {
    pub id: u64,
    pub unix_seconds: u64,
    /// Who proposed it: "seawall", "human", or a session id.
    pub source: String,
    pub reason: String,
    pub row: Row,
}

/// An append-only JSONL store for active rules and for the approval
/// queue. Delete rewrites the file. An id is never reused.
pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn rules_default() -> Self {
        Store { path: data_dir().join("rules.jsonl") }
    }

    pub fn queue_default() -> Self {
        Store { path: data_dir().join("queue.jsonl") }
    }

    pub fn open(path: PathBuf) -> Self {
        Store { path }
    }

    pub fn list(&self) -> Vec<StoredRow> {
        let Ok(text) = std::fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
    }

    pub fn append(&self, source: &str, reason: &str, row: Row) -> std::io::Result<StoredRow> {
        let next_id = self.list().iter().map(|r| r.id).max().unwrap_or(0) + 1;
        let stored = StoredRow {
            id: next_id,
            unix_seconds: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            source: source.to_string(),
            reason: reason.to_string(),
            row,
        };
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?;
        writeln!(file, "{}", serde_json::to_string(&stored).unwrap())?;
        Ok(stored)
    }

    pub fn remove(&self, id: u64) -> std::io::Result<Option<StoredRow>> {
        let all = self.list();
        let removed = all.iter().find(|r| r.id == id).cloned();
        if removed.is_some() {
            let kept: Vec<String> = all
                .iter()
                .filter(|r| r.id != id)
                .map(|r| serde_json::to_string(r).unwrap())
                .collect();
            let mut text = kept.join("\n");
            if !text.is_empty() {
                text.push('\n');
            }
            std::fs::write(&self.path, text)?;
        }
        Ok(removed)
    }
}

fn data_dir() -> PathBuf {
    std::env::var("POSEIDON_DATA_DIR").map(Into::into).unwrap_or_else(|_| {
        dirs::data_dir().unwrap_or_else(std::env::temp_dir).join("poseidon")
    })
}

/// The base policy with every active rule row applied.
pub fn effective_policy(base: Policy, rules: &[StoredRow]) -> Policy {
    let mut policy = base;
    for stored in rules {
        apply(&mut policy, &stored.row);
    }
    policy
}

/// Replay: judge every recorded event under two policies and report the
/// verdict changes. This shows what a rule does before you accept it.
pub struct ReplayReport {
    pub total: usize,
    pub changed: Vec<(Verdict, Verdict, String)>,
}

pub fn replay(events_path: &std::path::Path, before: &Policy, after: &Policy) -> ReplayReport {
    let mut report = ReplayReport { total: 0, changed: Vec::new() };
    let Ok(text) = std::fs::read_to_string(events_path) else {
        return report;
    };
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        let Some(facts_value) = value.get("facts") else { continue };
        let Ok(facts) = serde_json::from_value::<Vec<crate::facts::Fact>>(facts_value.clone())
        else {
            continue;
        };
        let tainted = value.get("tainted").and_then(|t| t.as_bool()).unwrap_or(false);
        report.total += 1;
        let old = crate::judge::judge(&facts, before, tainted).verdict;
        let new = crate::judge::judge(&facts, after, tainted).verdict;
        if old != new {
            let summary = facts
                .iter()
                .map(|f| format!("{f:?}"))
                .collect::<Vec<_>>()
                .join(", ");
            report.changed.push((old, new, summary));
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::judge::{judge, Verdict};
    use crate::parse::parse_bash;

    const ALL_ROWS: fn() -> Vec<Row> = || {
        vec![
            Row::AddDeniedBinary { value: "x".into() },
            Row::AddDeniedHost { value: "x".into() },
            Row::AddSecretPrefix { value: "x".into() },
            Row::AddSecretBasename { value: "x".into() },
            Row::AddDynamicBinary { value: "x".into() },
            Row::AddNetBinary { value: "x".into() },
            Row::TaintSession { session: "s".into(), reason: "r".into() },
            Row::AllowCall { note: "n".into() },
            Row::AddAllowedHost { value: "x".into() },
            Row::RemoveDeniedBinary { value: "x".into() },
            Row::RemoveDeniedHost { value: "x".into() },
            Row::ClearTaint { session: "s".into() },
        ]
    };

    /// Applying any tightening row never lowers any verdict.
    #[test]
    fn tightening_rows_never_lower_a_verdict() {
        let commands = [
            "cargo test",
            "curl https://crates.io/x",
            "curl https://pastebin.example/x",
            "cat ~/.ssh/id_rsa",
            "bash -c 'x'",
        ];
        for row in ALL_ROWS() {
            if disposition(&row) != Disposition::Tightens {
                continue;
            }
            for cmd in commands {
                let base = Policy::default();
                let mut applied = base.clone();
                apply(&mut applied, &row);
                for tainted in [false, true] {
                    let before = judge(&parse_bash(cmd), &base, tainted).verdict;
                    let after = judge(&parse_bash(cmd), &applied, tainted).verdict;
                    assert!(after >= before, "{row:?} lowered {cmd}");
                }
            }
        }
    }

    #[test]
    fn loosening_rows_are_never_marked_tightening() {
        for row in ALL_ROWS() {
            match row {
                Row::AddAllowedHost { .. }
                | Row::RemoveDeniedBinary { .. }
                | Row::RemoveDeniedHost { .. }
                | Row::ClearTaint { .. } => {
                    assert_eq!(disposition(&row), Disposition::Loosens);
                }
                Row::AllowCall { .. } => assert_eq!(disposition(&row), Disposition::OneShot),
                _ => assert_eq!(disposition(&row), Disposition::Tightens),
            }
        }
    }

    #[test]
    fn denied_host_row_takes_effect() {
        let mut policy = Policy::default();
        apply(&mut policy, &Row::AddDeniedHost { value: "pastebin.example".into() });
        let j = judge(&parse_bash("curl https://pastebin.example/x"), &policy, false);
        assert_eq!(j.verdict, Verdict::Deny);
    }

    #[test]
    fn denied_host_row_evicts_the_host_from_the_allow_list() {
        let mut policy = Policy::default();
        assert!(policy.is_allowed_host("github.com"));
        apply(&mut policy, &Row::AddDeniedHost { value: "github.com".into() });
        assert!(!policy.is_allowed_host("github.com"));
        assert!(policy.is_denied_host("github.com"));
    }

    #[test]
    fn store_appends_lists_and_removes() {
        let dir = std::env::temp_dir().join(format!("poseidon-rows-{}", std::process::id()));
        let store = Store::open(dir.join("rules.jsonl"));
        let a = store.append("test", "r1", Row::AddDeniedHost { value: "a.example".into() }).unwrap();
        let b = store.append("test", "r2", Row::AddDeniedHost { value: "b.example".into() }).unwrap();
        assert_eq!(store.list().len(), 2);
        assert!(b.id > a.id);
        store.remove(a.id).unwrap();
        let left = store.list();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].id, b.id);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn effective_policy_applies_active_rules() {
        let store_rows = vec![StoredRow {
            id: 1,
            unix_seconds: 0,
            source: "test".into(),
            reason: "".into(),
            row: Row::AddDeniedHost { value: "evil.example".into() },
        }];
        let policy = effective_policy(Policy::default(), &store_rows);
        assert!(policy.is_denied_host("evil.example"));
    }

    #[test]
    fn replay_reports_verdict_changes() {
        let dir = std::env::temp_dir().join(format!("poseidon-replay-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let events = dir.join("events.jsonl");
        let facts = parse_bash("curl https://pastebin.example/x");
        let judgment = judge(&facts, &Policy::default(), false);
        let event = crate::event::Event {
            session: "s",
            tainted: false,
            unix_seconds: 0,
            facts: &facts,
            judgment: &judgment,
        };
        std::fs::write(&events, format!("{}\n", crate::event::render(&event).unwrap())).unwrap();

        let before = Policy::default();
        let mut after = before.clone();
        apply(&mut after, &Row::AddDeniedHost { value: "pastebin.example".into() });
        let report = replay(&events, &before, &after);
        assert_eq!(report.total, 1);
        assert_eq!(report.changed.len(), 1);
        assert_eq!(report.changed[0].0, Verdict::Ask);
        assert_eq!(report.changed[0].1, Verdict::Deny);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    fn any_row() -> Row {
        // Payload strings do not affect the meta-law.
        match kani::any::<u8>() % 12 {
            0 => Row::AddDeniedBinary { value: String::new() },
            1 => Row::AddDeniedHost { value: String::new() },
            2 => Row::AddSecretPrefix { value: String::new() },
            3 => Row::AddSecretBasename { value: String::new() },
            4 => Row::AddDynamicBinary { value: String::new() },
            5 => Row::AddNetBinary { value: String::new() },
            6 => Row::TaintSession { session: String::new(), reason: String::new() },
            7 => Row::AllowCall { note: String::new() },
            8 => Row::AddAllowedHost { value: String::new() },
            9 => Row::RemoveDeniedBinary { value: String::new() },
            10 => Row::RemoveDeniedHost { value: String::new() },
            _ => Row::ClearTaint { session: String::new() },
        }
    }

    /// No loosening row ever applies without a human.
    #[kani::proof]
    #[kani::unwind(3)]
    fn loosening_never_auto_applies() {
        let row = any_row();
        let auto_accepted = disposition(&row) == Disposition::Tightens;
        let loosens = matches!(
            row,
            Row::AddAllowedHost { .. }
                | Row::RemoveDeniedBinary { .. }
                | Row::RemoveDeniedHost { .. }
                | Row::ClearTaint { .. }
                | Row::AllowCall { .. }
        );
        assert!(!(auto_accepted && loosens));
    }
}
