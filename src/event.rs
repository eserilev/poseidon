//! Structured events for an upstream supervisor. An event holds typed
//! facts and the verdict, never the raw command. The serialized event
//! passes through `redact` before it leaves the process.
//!
//! Emission is best effort and runs after the verdict. The gate never
//! waits on it.

use crate::facts::Fact;
use crate::judge::Judgment;
use crate::redact::redact;
use serde::Serialize;
use std::io::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Serialize)]
pub struct Event<'a> {
    pub session: &'a str,
    pub tainted: bool,
    pub unix_seconds: u64,
    pub facts: &'a [Fact],
    pub judgment: &'a Judgment,
}

/// Serialize, redact, then write to the local log and the optional
/// remote sink. Errors are ignored: emission is telemetry.
pub fn emit(session: &str, tainted: bool, facts: &[Fact], judgment: &Judgment) {
    let event = Event {
        session,
        tainted,
        unix_seconds: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        facts,
        judgment,
    };
    let Some(line) = render(&event) else { return };
    append_local(&line);
    post_remote(&line);
}

/// The redacted JSON line for one event.
pub fn render(event: &Event) -> Option<String> {
    let raw = serde_json::to_string(event).ok()?;
    let (clean, _) = redact(&raw);
    Some(clean)
}

fn append_local(line: &str) {
    let path = std::env::var("POSEIDON_EVENT_LOG").map(Into::into).unwrap_or_else(|_| {
        dirs::cache_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("poseidon/events.jsonl")
    });
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(file, "{line}");
    }
}

fn post_remote(line: &str) {
    let Ok(base) = std::env::var("POSEIDON_SEAWALL_URL") else { return };
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_millis(500))
        .build();
    let _ = agent
        .post(&format!("{}/events", base.trim_end_matches('/')))
        .set("content-type", "application/json")
        .send_string(line);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::judge::{judge, Verdict};
    use crate::parse::parse_bash;
    use crate::policy::Policy;

    #[test]
    fn event_serializes_with_facts_and_verdict() {
        let facts = parse_bash("cargo test");
        let judgment = judge(&facts, &Policy::default(), false);
        let event = Event {
            session: "s1",
            tainted: false,
            unix_seconds: 0,
            facts: &facts,
            judgment: &judgment,
        };
        let line = render(&event).unwrap();
        assert!(line.contains("\"session\":\"s1\""));
        assert!(line.contains("cargo"));
        assert!(line.contains("allow"));
        assert_eq!(judgment.verdict, Verdict::Allow);
    }

    #[test]
    fn inline_token_never_ships() {
        let facts = parse_bash("curl -H 'Authorization: Bearer ghp_16C7e42F292c6912E7710c838347Ae178B4a' https://api.example");
        let judgment = judge(&facts, &Policy::default(), false);
        let event = Event {
            session: "s1",
            tainted: false,
            unix_seconds: 0,
            facts: &facts,
            judgment: &judgment,
        };
        let line = render(&event).unwrap();
        assert!(!line.contains("ghp_16C7"));
    }
}
