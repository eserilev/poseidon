//! Session taint. One rule: after a secret read, the session refuses
//! network paths until a human clears it. State is one marker file per
//! session.

use std::path::PathBuf;

pub struct TaintStore {
    dir: PathBuf,
}

impl TaintStore {
    pub fn open_default() -> Self {
        let dir = dirs::cache_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("poseidon/taint");
        TaintStore { dir }
    }

    pub fn open(dir: PathBuf) -> Self {
        TaintStore { dir }
    }

    fn marker(&self, session: &str) -> PathBuf {
        let safe: String = session
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' })
            .collect();
        self.dir.join(safe)
    }

    pub fn is_tainted(&self, session: &str) -> bool {
        self.marker(session).exists()
    }

    pub fn mark(&self, session: &str, reason: &str) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        std::fs::write(self.marker(session), reason)
    }

    /// Only a human calls this, through the CLI, never through a hook.
    pub fn clear(&self, session: &str) -> std::io::Result<()> {
        let m = self.marker(session);
        if m.exists() {
            std::fs::remove_file(m)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mark_then_check_then_clear() {
        let dir = std::env::temp_dir().join(format!("poseidon-test-{}", std::process::id()));
        let store = TaintStore::open(dir.clone());
        assert!(!store.is_tainted("s1"));
        store.mark("s1", "read ~/.ssh/id_rsa").unwrap();
        assert!(store.is_tainted("s1"));
        assert!(!store.is_tainted("s2"));
        store.clear("s1").unwrap();
        assert!(!store.is_tainted("s1"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
