//! Secret redaction by structure: known key formats, known prefixes,
//! and high-entropy tokens. It runs before any text leaves the machine,
//! so no model sees a secret.

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum SecretKind {
    PemBlock,
    AwsAccessKeyId,
    GithubToken,
    ApiKeyPrefix,
    HighEntropyToken,
}

#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub kind: SecretKind,
}

/// Replace every structural secret with a `[REDACTED:kind]` marker.
pub fn redact(text: &str) -> (String, Vec<Finding>) {
    let mut findings = Vec::new();
    let mut out = redact_pem_blocks(text, &mut findings);
    out = redact_tokens(&out, &mut findings);
    (out, findings)
}

fn redact_pem_blocks(text: &str, findings: &mut Vec<Finding>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN") {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let end = after
            .find("-----END")
            .and_then(|e| after[e..].find('\n').map(|n| e + n + 1).or(Some(after.len())))
            .unwrap_or(after.len());
        out.push_str("[REDACTED:pem-block]");
        findings.push(Finding { kind: SecretKind::PemBlock });
        rest = &after[end.min(after.len())..];
    }
    out.push_str(rest);
    out
}

fn redact_tokens(text: &str, findings: &mut Vec<Finding>) -> String {
    let mut out = String::with_capacity(text.len());
    for piece in split_keep_delims(text) {
        match piece {
            Piece::Delim(d) => out.push(d),
            Piece::Word(w) => match classify_token(w) {
                Some(kind) => {
                    out.push_str(&format!("[REDACTED:{kind:?}]"));
                    findings.push(Finding { kind });
                }
                None => out.push_str(w),
            },
        }
    }
    out
}

enum Piece<'a> {
    Word(&'a str),
    Delim(char),
}

fn split_keep_delims(text: &str) -> Vec<Piece<'_>> {
    let mut pieces = Vec::new();
    let mut start = 0;
    for (i, ch) in text.char_indices() {
        if ch.is_whitespace() || matches!(ch, '"' | '\'' | '=' | ':' | ',' | ';') {
            if i > start {
                pieces.push(Piece::Word(&text[start..i]));
            }
            pieces.push(Piece::Delim(ch));
            start = i + ch.len_utf8();
        }
    }
    if start < text.len() {
        pieces.push(Piece::Word(&text[start..]));
    }
    pieces
}

fn classify_token(word: &str) -> Option<SecretKind> {
    if word.len() >= 20
        && word.starts_with("AKIA")
        && word.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return Some(SecretKind::AwsAccessKeyId);
    }
    for prefix in ["ghp_", "gho_", "github_pat_"] {
        if word.starts_with(prefix) && word.len() >= prefix.len() + 20 {
            return Some(SecretKind::GithubToken);
        }
    }
    for prefix in ["sk-", "xoxb-", "xoxp-", "AGE-SECRET-KEY-"] {
        if word.starts_with(prefix) && word.len() >= prefix.len() + 16 {
            return Some(SecretKind::ApiKeyPrefix);
        }
    }
    if word.len() >= 32 && is_token_charset(word) && shannon_bits(word) > 4.0 {
        return Some(SecretKind::HighEntropyToken);
    }
    None
}

fn is_token_charset(word: &str) -> bool {
    word.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_'))
}

fn shannon_bits(word: &str) -> f64 {
    let mut counts = [0usize; 256];
    let bytes = word.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_block_is_redacted() {
        let text = "before\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\nafter";
        let (out, findings) = redact(text);
        assert!(!out.contains("OPENSSH"));
        assert!(out.contains("[REDACTED:pem-block]"));
        assert!(out.contains("before") && out.contains("after"));
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn aws_key_id_is_redacted() {
        let (out, findings) = redact("key=AKIAIOSFODNN7EXAMPLE done");
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
        assert_eq!(findings[0].kind, SecretKind::AwsAccessKeyId);
    }

    #[test]
    fn github_token_is_redacted() {
        let (out, _) = redact("export TOKEN=ghp_16C7e42F292c6912E7710c838347Ae178B4a");
        assert!(!out.contains("ghp_16C7"));
        assert!(out.contains("export TOKEN="));
    }

    #[test]
    fn high_entropy_token_is_redacted() {
        let (out, findings) = redact("secret: dGhpcyBpcyBhIHZlcnkgc2VjcmV0IHZhbHVlIQ==");
        assert!(out.contains("[REDACTED:HighEntropyToken]"));
        assert_eq!(findings[0].kind, SecretKind::HighEntropyToken);
    }

    #[test]
    fn plain_prose_survives() {
        let text = "cargo test --workspace --exclude sandcastle";
        let (out, findings) = redact(text);
        assert_eq!(out, text);
        assert!(findings.is_empty());
    }

    #[test]
    fn long_english_words_survive() {
        let (out, findings) = redact("internationalization considerations documentation");
        assert_eq!(findings.len(), 0);
        assert!(out.contains("internationalization"));
    }
}
