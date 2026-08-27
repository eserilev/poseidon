//! Poseidon is a deterministic supervisor for coding agents.
//!
//! The pipeline:
//! 1. `parse` turns a bash command into typed facts.
//! 2. `judge` maps facts and policy to a verdict. It is a pure function.
//! 3. `redact` removes secrets before text leaves the machine.
//!
//! Three rules:
//! - Input the parser cannot type escalates. It never passes as safe.
//! - A deterministic deny is final.
//! - An outside judge tightens freely. It loosens one call only inside
//!   the safe envelope. It never loosens standing policy; a human does.

pub mod event;
pub mod facts;
pub mod judge;
pub mod remote;
pub mod parse;
pub mod policy;
pub mod redact;
pub mod rows;
pub mod taint;

pub use facts::Fact;
pub use judge::{judge, Judgment, Verdict};
pub use policy::Policy;

/// One call: parse a bash command and judge it under a policy.
pub fn supervise(command: &str, policy: &Policy, tainted: bool) -> Judgment {
    let facts = parse::parse_bash(command);
    judge::judge(&facts, policy, tainted)
}
