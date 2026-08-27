//! The ask channel to an upstream supervisor.
//!
//! A remote verdict can only tighten: `tighten` is `max` on the severity
//! order. A timeout or a bad answer leaves the local verdict as is.

use crate::event::{render, Event};
use crate::facts::Fact;
use crate::judge::{Judgment, Verdict};
use crate::rows::Row;
use std::time::Duration;

/// The remote answer: an optional verdict and any number of proposal
/// rows. The verdict goes through `tighten`; the rows go through the
/// rows meta-law.
pub struct RemoteAnswer {
    pub verdict: Option<Verdict>,
    pub rows: Vec<Row>,
}

/// Combine a local verdict with an optional remote one. The result is
/// never below the local verdict.
pub fn tighten(local: Verdict, remote: Option<Verdict>) -> Verdict {
    match remote {
        Some(r) => local.max(r),
        None => local,
    }
}

/// Ask the remote supervisor about an `ask`-level call. Returns None on
/// timeout, transport failure, or a malformed body.
pub fn ask_remote(
    session: &str,
    tainted: bool,
    facts: &[Fact],
    judgment: &Judgment,
) -> Option<RemoteAnswer> {
    let base = std::env::var("POSEIDON_SEAWALL_URL").ok()?;
    let event = Event { session, tainted, unix_seconds: 0, facts, judgment };
    let body = render(&event)?;
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_millis(1500))
        .build();
    let response = agent
        .post(&format!("{}/verdict", base.trim_end_matches('/')))
        .set("content-type", "application/json")
        .send_string(&body)
        .ok()?;
    let text = response.into_string().ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let verdict = match value.get("verdict").and_then(|v| v.as_str()) {
        Some("deny") => Some(Verdict::Deny),
        Some("ask") => Some(Verdict::Ask),
        // A bare "allow" string is not accepted. An allow arrives only
        // as an AllowCall row, and the envelope check gates it.
        _ => None,
    };
    let rows = value
        .get("rows")
        .and_then(|r| serde_json::from_value::<Vec<Row>>(r.clone()).ok())
        .unwrap_or_default();
    Some(RemoteAnswer { verdict, rows })
}

/// Combine everything into the final verdict.
/// - `after_rows`: the local verdict, re-judged after accepted rows.
/// - `allow_granted`: an AllowCall row passed the envelope check.
/// - `remote_verdict`: the remote's plain verdict, if any.
///
/// Allow comes out only through the granted one-shot, and never past a
/// Deny.
pub fn resolve(after_rows: Verdict, allow_granted: bool, remote_verdict: Option<Verdict>) -> Verdict {
    if after_rows == Verdict::Deny {
        return Verdict::Deny;
    }
    if allow_granted && after_rows == Verdict::Ask && remote_verdict != Some(Verdict::Deny) {
        return Verdict::Allow;
    }
    tighten(after_rows, remote_verdict)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tighten law, exhaustively: no remote answer lowers a verdict.
    #[test]
    fn remote_never_upgrades() {
        let all = [Verdict::Allow, Verdict::Ask, Verdict::Deny];
        for local in all {
            assert_eq!(tighten(local, None), local);
            for remote in all {
                assert!(tighten(local, Some(remote)) >= local);
            }
        }
    }

    #[test]
    fn remote_deny_tightens_an_ask() {
        assert_eq!(tighten(Verdict::Ask, Some(Verdict::Deny)), Verdict::Deny);
    }

    #[test]
    fn remote_allow_is_a_no_op() {
        assert_eq!(tighten(Verdict::Ask, Some(Verdict::Allow)), Verdict::Ask);
    }

    /// Allow comes out only through a granted one-shot on an Ask.
    /// A Deny always survives.
    #[test]
    fn resolve_allows_only_through_the_grant() {
        let verdicts = [Verdict::Allow, Verdict::Ask, Verdict::Deny];
        let remotes = [None, Some(Verdict::Allow), Some(Verdict::Ask), Some(Verdict::Deny)];
        for after_rows in verdicts {
            for granted in [false, true] {
                for remote in remotes {
                    let out = resolve(after_rows, granted, remote);
                    if out == Verdict::Allow && after_rows != Verdict::Allow {
                        assert!(granted && after_rows == Verdict::Ask);
                        assert_ne!(remote, Some(Verdict::Deny));
                    }
                    if after_rows == Verdict::Deny {
                        assert_eq!(out, Verdict::Deny);
                    }
                }
            }
        }
    }

    #[test]
    fn granted_allow_on_an_ask_allows() {
        assert_eq!(resolve(Verdict::Ask, true, None), Verdict::Allow);
    }

    #[test]
    fn grant_never_beats_a_deny() {
        assert_eq!(resolve(Verdict::Deny, true, None), Verdict::Deny);
        assert_eq!(resolve(Verdict::Ask, true, Some(Verdict::Deny)), Verdict::Deny);
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    fn any_verdict() -> Verdict {
        match kani::any::<u8>() % 3 {
            0 => Verdict::Allow,
            1 => Verdict::Ask,
            _ => Verdict::Deny,
        }
    }

    #[kani::proof]
    fn remote_never_upgrades() {
        let local = any_verdict();
        let remote = if kani::any() { Some(any_verdict()) } else { None };
        assert!(tighten(local, remote) >= local);
    }

    /// Allow escapes only through the envelope grant on an Ask, and
    /// never past a Deny.
    #[kani::proof]
    fn resolve_allow_needs_the_grant() {
        let after_rows = any_verdict();
        let granted: bool = kani::any();
        let remote = if kani::any() { Some(any_verdict()) } else { None };
        let out = resolve(after_rows, granted, remote);
        if out == Verdict::Allow && after_rows != Verdict::Allow {
            assert!(granted && after_rows == Verdict::Ask && remote != Some(Verdict::Deny));
        }
        if after_rows == Verdict::Deny || remote == Some(Verdict::Deny) {
            assert!(out == Verdict::Deny);
        }
    }
}
