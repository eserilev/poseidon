//! Bash AST to typed facts. The walker holds a whitelist of node kinds.
//! Every node kind outside the whitelist becomes an `Untyped` fact, so
//! unknown syntax fails closed.

use crate::facts::Fact;
use crate::policy::Policy;
use std::path::PathBuf;
use tree_sitter::Node;

/// Parse one bash command string into facts.
/// The result always holds at least one fact.
pub fn parse_bash(source: &str) -> Vec<Fact> {
    let mut parser = tree_sitter::Parser::new();
    let language = tree_sitter_bash::LANGUAGE;
    if parser.set_language(&language.into()).is_err() {
        return vec![Fact::Untyped { reason: "grammar failed to load".into() }];
    }
    let Some(tree) = parser.parse(source, None) else {
        return vec![Fact::Untyped { reason: "parse returned nothing".into() }];
    };
    let root = tree.root_node();
    if root.has_error() {
        return vec![Fact::Untyped { reason: "syntax error".into() }];
    }
    let mut facts = Vec::new();
    walk_statements(root, source.as_bytes(), &mut facts);
    if facts.is_empty() {
        facts.push(Fact::Untyped { reason: "empty command".into() });
    }
    facts
}

/// Attach policy meaning to raw facts: net binaries become Outbound,
/// shell-running binaries become Dynamic, path-shaped args become ReadPath.
pub fn enrich(facts: Vec<Fact>, policy: &Policy) -> Vec<Fact> {
    let mut out = Vec::new();
    for fact in facts {
        match fact {
            Fact::Exec { binary, args } => {
                if policy.dynamic_binaries.iter().any(|b| *b == binary) {
                    out.push(Fact::Dynamic { binary });
                    continue;
                }
                // An interpreter with -c or -e runs inline code.
                if policy.interpreter_binaries.iter().any(|b| *b == binary)
                    && args.iter().any(|a| a == "-c" || a == "-e")
                {
                    out.push(Fact::Dynamic { binary });
                    continue;
                }
                if policy.net_binaries.iter().any(|b| *b == binary) {
                    out.push(Fact::Outbound {
                        binary: binary.clone(),
                        host: extract_host(&binary, &args),
                    });
                }
                for arg in &args {
                    if is_pathlike(arg) {
                        out.push(Fact::ReadPath(PathBuf::from(arg)));
                    }
                }
                out.push(Fact::Exec { binary, args });
            }
            other => out.push(other),
        }
    }
    out
}

fn walk_statements(node: Node, src: &[u8], facts: &mut Vec<Fact>) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "comment" => {}
            "command" => parse_command(child, src, facts),
            "pipeline" | "list" | "subshell" | "compound_statement" => {
                walk_statements(child, src, facts)
            }
            "redirected_statement" => parse_redirected(child, src, facts),
            "negated_command" => walk_statements(child, src, facts),
            other => facts.push(Fact::Untyped { reason: format!("node kind `{other}`") }),
        }
    }
}

fn parse_redirected(node: Node, src: &[u8], facts: &mut Vec<Fact>) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "command" => parse_command(child, src, facts),
            "pipeline" | "list" => walk_statements(child, src, facts),
            "file_redirect" => parse_file_redirect(child, src, facts),
            "heredoc_redirect" => parse_heredoc(child, src, facts),
            other => facts.push(Fact::Untyped { reason: format!("redirect kind `{other}`") }),
        }
    }
}

fn parse_file_redirect(node: Node, src: &[u8], facts: &mut Vec<Fact>) {
    let text = node.utf8_text(src).unwrap_or_default();
    let writes = text.contains('>');
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match literal_text(child, src) {
            Some(path) => {
                if path == "/dev/null" {
                    continue;
                }
                let p = PathBuf::from(path);
                if writes {
                    facts.push(Fact::WritePath(p));
                } else {
                    facts.push(Fact::ReadPath(p));
                }
            }
            None => facts.push(Fact::Untyped {
                reason: format!("redirect target kind `{}`", child.kind()),
            }),
        }
    }
}

fn parse_heredoc(node: Node, _src: &[u8], facts: &mut Vec<Fact>) {
    // A heredoc body is literal text unless it holds an expansion.
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "heredoc_body" && has_expansion(child) {
            facts.push(Fact::Untyped { reason: "expansion inside heredoc".into() });
        }
    }
}

fn has_expansion(node: Node) -> bool {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "expansion" | "simple_expansion" | "command_substitution" => return true,
            _ => {
                if has_expansion(child) {
                    return true;
                }
            }
        }
    }
    false
}

fn parse_command(node: Node, src: &[u8], facts: &mut Vec<Fact>) {
    let mut binary = None;
    let mut args = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "command_name" => {
                let word = child.named_child(0).unwrap_or(child);
                match literal_text(word, src) {
                    Some(text) => binary = Some(basename(&text)),
                    None => {
                        facts.push(Fact::Untyped {
                            reason: format!("command name kind `{}`", word.kind()),
                        });
                        return;
                    }
                }
            }
            "file_redirect" => parse_file_redirect(child, src, facts),
            "heredoc_redirect" => parse_heredoc(child, src, facts),
            "variable_assignment" => {
                facts.push(Fact::Untyped { reason: "inline variable assignment".into() });
                return;
            }
            _ => match literal_text(child, src) {
                Some(text) => args.push(text),
                None => {
                    facts.push(Fact::Untyped {
                        reason: format!("argument kind `{}`", child.kind()),
                    });
                    return;
                }
            },
        }
    }
    match binary {
        Some(binary) => facts.push(Fact::Exec { binary, args }),
        None => facts.push(Fact::Untyped { reason: "command without a name".into() }),
    }
}

/// Return the literal text of a node, or None when the node is dynamic.
fn literal_text(node: Node, src: &[u8]) -> Option<String> {
    match node.kind() {
        "word" | "number" => node.utf8_text(src).ok().map(str::to_string),
        "raw_string" => {
            let text = node.utf8_text(src).ok()?;
            Some(text.trim_matches('\'').to_string())
        }
        "string" => {
            if has_expansion(node) {
                return None;
            }
            let text = node.utf8_text(src).ok()?;
            Some(text.trim_matches('"').to_string())
        }
        "concatenation" => {
            let mut cursor = node.walk();
            let mut out = String::new();
            for part in node.named_children(&mut cursor) {
                out.push_str(&literal_text(part, src)?);
            }
            Some(out)
        }
        _ => None,
    }
}

fn basename(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_string()
}

fn is_pathlike(arg: &str) -> bool {
    arg.starts_with('/')
        || arg.starts_with('~')
        || arg.starts_with("./")
        || arg.starts_with("../")
        || arg == ".env"
        || (arg.contains('/') && !arg.starts_with('-') && !arg.contains("://"))
}

fn extract_host(binary: &str, args: &[String]) -> Option<String> {
    for arg in args {
        if let Some(rest) = arg.split_once("://").map(|(_, r)| r) {
            let host = rest.split(['/', ':']).next().unwrap_or(rest);
            let host = host.split_once('@').map(|(_, h)| h).unwrap_or(host);
            return Some(host.to_string());
        }
    }
    if matches!(binary, "ssh" | "scp" | "rsync") {
        for arg in args {
            if arg.starts_with('-') {
                continue;
            }
            if let Some((_, host_part)) = arg.split_once('@') {
                let host = host_part.split(':').next().unwrap_or(host_part);
                return Some(host.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(cmd: &str) -> Vec<Fact> {
        parse_bash(cmd)
    }

    #[test]
    fn simple_command_types_cleanly() {
        let facts = parse("cargo test");
        assert_eq!(
            facts,
            vec![Fact::Exec { binary: "cargo".into(), args: vec!["test".into()] }]
        );
    }

    #[test]
    fn pipeline_types_each_command() {
        let facts = parse("grep -n foo src/lib.rs | head -5");
        let execs: Vec<_> = facts
            .iter()
            .filter(|f| matches!(f, Fact::Exec { .. }))
            .collect();
        assert_eq!(execs.len(), 2);
        assert!(!facts.iter().any(|f| matches!(f, Fact::Untyped { .. })));
    }

    #[test]
    fn command_substitution_is_untyped() {
        let facts = parse("cat $(find_secret)");
        assert!(facts.iter().any(|f| matches!(f, Fact::Untyped { .. })));
    }

    #[test]
    fn variable_expansion_is_untyped() {
        let facts = parse("curl $URL");
        assert!(facts.iter().any(|f| matches!(f, Fact::Untyped { .. })));
    }

    #[test]
    fn double_quoted_expansion_is_untyped() {
        let facts = parse("echo \"$HOME\"");
        assert!(facts.iter().any(|f| matches!(f, Fact::Untyped { .. })));
    }

    #[test]
    fn raw_string_is_literal() {
        let facts = parse("echo '$HOME'");
        assert_eq!(
            facts,
            vec![Fact::Exec { binary: "echo".into(), args: vec!["$HOME".into()] }]
        );
    }

    #[test]
    fn redirect_write_is_a_write_fact() {
        let facts = parse("echo hi > /etc/hosts");
        assert!(facts.contains(&Fact::WritePath(PathBuf::from("/etc/hosts"))));
    }

    #[test]
    fn syntax_error_is_untyped() {
        let facts = parse("if [ ; then");
        assert!(facts.iter().any(|f| matches!(f, Fact::Untyped { .. })));
    }

    #[test]
    fn for_loop_is_untyped() {
        let facts = parse("for f in *; do rm $f; done");
        assert!(facts.iter().any(|f| matches!(f, Fact::Untyped { .. })));
    }

    #[test]
    fn enrich_marks_net_and_paths() {
        let policy = Policy::default();
        let facts = enrich(parse("curl https://github.com/x/y"), &policy);
        assert!(facts.iter().any(|f| matches!(
            f,
            Fact::Outbound { host: Some(h), .. } if h == "github.com"
        )));
    }

    #[test]
    fn enrich_marks_dynamic() {
        let policy = Policy::default();
        let facts = enrich(parse("bash -c 'rm -rf /'"), &policy);
        assert!(facts.iter().any(|f| matches!(f, Fact::Dynamic { .. })));
    }

    #[test]
    fn interpreter_with_inline_code_is_dynamic() {
        let policy = Policy::default();
        let facts = enrich(parse("python3 -c 'print(1)'"), &policy);
        assert!(facts.iter().any(|f| matches!(f, Fact::Dynamic { .. })));
    }

    #[test]
    fn interpreter_with_script_file_stays_typed() {
        let policy = Policy::default();
        let facts = enrich(parse("python3 script.py"), &policy);
        assert!(!facts.iter().any(|f| matches!(f, Fact::Dynamic { .. })));
        assert!(facts.iter().any(|f| matches!(f, Fact::Exec { .. })));
    }

    #[test]
    fn ssh_host_is_extracted() {
        let policy = Policy::default();
        let facts = enrich(parse("ssh user@example.com uptime"), &policy);
        assert!(facts.iter().any(|f| matches!(
            f,
            Fact::Outbound { host: Some(h), .. } if h == "example.com"
        )));
    }
}
