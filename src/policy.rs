//! The policy: a table of lists. The judge reads it.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Policy {
    /// Writes outside this root escalate.
    pub workspace: PathBuf,
    /// Reads under these prefixes are secret reads. `~` expands to home.
    pub secret_prefixes: Vec<String>,
    /// Basenames that count as secret files anywhere, for example ".env".
    pub secret_basenames: Vec<String>,
    /// These binaries always deny.
    pub denied_binaries: Vec<String>,
    /// These binaries run their input as shell. The parser cannot see
    /// through them.
    pub dynamic_binaries: Vec<String>,
    /// These binaries run inline code when `-c` or `-e` is present.
    /// Absent in old files.
    #[serde(default = "default_interpreters")]
    pub interpreter_binaries: Vec<String>,
    /// These binaries reach the network.
    pub net_binaries: Vec<String>,
    /// Outbound calls to these hosts are known-good.
    pub allowed_hosts: Vec<String>,
    /// Outbound calls to these hosts always deny. Absent in old files.
    #[serde(default)]
    pub denied_hosts: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        let workspace = dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("/"))
            .join("Documents/Code");
        Policy {
            workspace,
            secret_prefixes: vec![
                "~/.ssh".into(),
                "~/.aws".into(),
                "~/.gnupg".into(),
                "~/.config/gh".into(),
                "~/.netrc".into(),
                // Poseidon's own state. This is a speed bump, not a fix:
                // an interpreter reads the log with no visible path. The
                // uid split is the real fix (README, open holes).
                "~/.cache/poseidon".into(),
                "~/.local/share/poseidon".into(),
                "~/.config/poseidon".into(),
            ],
            secret_basenames: vec![".env".into(), "id_rsa".into(), "id_ed25519".into()],
            denied_binaries: vec![
                "shutdown".into(),
                "reboot".into(),
                "mkfs".into(),
                "dd".into(),
                // The admin CLI. Name-based, so a copy or a rename walks
                // past it. A speed bump only (README, open holes).
                "poseidon".into(),
            ],
            dynamic_binaries: vec![
                "eval".into(),
                "sh".into(),
                "bash".into(),
                "zsh".into(),
                "xargs".into(),
                "env".into(),
                "sudo".into(),
            ],
            interpreter_binaries: default_interpreters(),
            net_binaries: vec![
                "curl".into(),
                "wget".into(),
                "ssh".into(),
                "scp".into(),
                "nc".into(),
                "rsync".into(),
                "git".into(),
            ],
            allowed_hosts: vec![
                "github.com".into(),
                "raw.githubusercontent.com".into(),
                "crates.io".into(),
                "static.crates.io".into(),
                "index.crates.io".into(),
            ],
            denied_hosts: vec![],
        }
    }
}

impl Policy {
    /// Load a policy file, or fall back to the default table.
    /// If `<file>.sha256` exists, the file must match that hash.
    /// On a mismatch the default applies.
    pub fn load(path: Option<&Path>) -> Self {
        let candidate = path.map(PathBuf::from).or_else(|| {
            dirs::config_dir().map(|d| d.join("poseidon/policy.toml"))
        });
        if let Some(p) = candidate {
            if let Ok(text) = std::fs::read_to_string(&p) {
                if !hash_matches(&p, &text) {
                    return Policy::default();
                }
                if let Ok(policy) = toml::from_str(&text) {
                    return policy;
                }
            }
        }
        Policy::default()
    }

    /// True when the path is under a secret prefix or has a secret basename.
    pub fn is_secret_path(&self, path: &Path) -> bool {
        let expanded = expand_home(path);
        for prefix in &self.secret_prefixes {
            let prefix = expand_home(Path::new(prefix));
            if expanded.starts_with(&prefix) {
                return true;
            }
        }
        if let Some(name) = expanded.file_name().and_then(|n| n.to_str()) {
            return self.secret_basenames.iter().any(|b| b == name);
        }
        false
    }

    /// True when the path sits inside the workspace root.
    /// A relative path counts as inside: the agent runs in the workspace.
    pub fn is_in_workspace(&self, path: &Path) -> bool {
        let expanded = expand_home(path);
        if expanded.is_relative() {
            return true;
        }
        expanded.starts_with(&self.workspace) || expanded.starts_with("/tmp")
    }

    pub fn is_allowed_host(&self, host: &str) -> bool {
        self.allowed_hosts.iter().any(|h| h == host)
    }

    pub fn is_denied_host(&self, host: &str) -> bool {
        self.denied_hosts.iter().any(|h| h == host)
    }

    /// Write this policy as the TOML file plus the `.sha256` sidecar
    /// that `load` checks. The backend runs this after a row changes.
    pub fn compile_to(&self, path: &Path) -> std::io::Result<()> {
        let text = toml::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, &text)?;
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(text.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(".sha256");
        std::fs::write(Path::new(&sidecar), hex)
    }
}

fn default_interpreters() -> Vec<String> {
    vec![
        "python".into(),
        "python3".into(),
        "node".into(),
        "ruby".into(),
        "perl".into(),
    ]
}

/// True when no `.sha256` file exists, or when the policy text hashes to
/// the value that file holds.
fn hash_matches(policy_path: &Path, text: &str) -> bool {
    let mut sidecar = policy_path.as_os_str().to_owned();
    sidecar.push(".sha256");
    let Ok(expected) = std::fs::read_to_string(Path::new(&sidecar)) else {
        return true;
    };
    let expected = expected.split_whitespace().next().unwrap_or("");
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(text.as_bytes());
    let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    actual == expected
}

/// Expand a leading `~` to the home directory.
pub fn expand_home(path: &Path) -> PathBuf {
    if let Ok(stripped) = path.strip_prefix("~") {
        if let Some(home) = dirs::home_dir() {
            return home.join(stripped);
        }
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_policy(name: &str, text: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("poseidon-policy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    const MINIMAL: &str = r#"
workspace = "/w"
secret_prefixes = []
secret_basenames = []
denied_binaries = ["marker-binary"]
dynamic_binaries = []
net_binaries = []
allowed_hosts = []
"#;

    #[test]
    fn policy_without_sidecar_loads() {
        let path = temp_policy("plain.toml", MINIMAL);
        let policy = Policy::load(Some(&path));
        assert_eq!(policy.denied_binaries, vec!["marker-binary"]);
    }

    #[test]
    fn policy_with_wrong_hash_falls_back_to_default() {
        let path = temp_policy("tampered.toml", MINIMAL);
        std::fs::write(path.with_extension("toml.sha256"), "0".repeat(64)).unwrap();
        let policy = Policy::load(Some(&path));
        assert!(policy.denied_binaries.iter().all(|b| b != "marker-binary"));
    }

    #[test]
    fn policy_with_correct_hash_loads() {
        use sha2::{Digest, Sha256};
        let path = temp_policy("signed.toml", MINIMAL);
        let digest = Sha256::digest(MINIMAL.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        std::fs::write(path.with_extension("toml.sha256"), hex).unwrap();
        let policy = Policy::load(Some(&path));
        assert_eq!(policy.denied_binaries, vec!["marker-binary"]);
    }
}
