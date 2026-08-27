//! Typed facts about one tool call.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// One fact the parser extracted from a command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Fact {
    /// A binary runs with literal arguments.
    Exec { binary: String, args: Vec<String> },
    /// A literal path appears in read position.
    ReadPath(PathBuf),
    /// A literal path appears in write position (redirect target, tee).
    WritePath(PathBuf),
    /// A network binary points at a host. `None` when the parser found
    /// the binary but not the host.
    Outbound { binary: String, host: Option<String> },
    /// A binary that runs its input as shell (sh -c, eval). The parser
    /// cannot see through it.
    Dynamic { binary: String },
    /// Syntax the parser cannot type. The reason names the node kind.
    Untyped { reason: String },
}
