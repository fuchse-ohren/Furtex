//! Access deny rules (`rules/deny.toml`).

use serde::Deserialize;
use std::path::Path;

#[derive(Clone, Debug, Deserialize)]
pub struct DenyRule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub pattern: String,
    /// `url` | `host` | `path`
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct DenyFile {
    #[serde(default, rename = "rule")]
    pub rules: Vec<DenyRule>,
}

pub const DEFAULT_DENY_TOML: &str = r#"# Access deny rules. A match is answered with 403 and skipped by forced browsing.
# target: "url" | "host" | "path". The pattern is a regular expression.
#
# [[rule]]
# id = "deny-example"
# pattern = "example\\.invalid$"
# target = "host"
# description = "example host"
# enabled = false
"#;

/// Compiled deny rules.
#[derive(Clone, Default)]
pub struct DenySet {
    rules: Vec<(DenyRule, regex::Regex)>,
}

impl DenySet {
    pub fn new(file: DenyFile) -> Self {
        let mut rules = Vec::new();
        for rule in file.rules {
            if !rule.enabled || rule.pattern.is_empty() {
                continue;
            }
            match regex::Regex::new(&rule.pattern) {
                Ok(re) => rules.push((rule, re)),
                Err(e) => tracing::warn!("deny rule {} invalid regex: {e}", rule.id),
            }
        }
        DenySet { rules }
    }

    pub fn from_text(text: &str) -> Self {
        match toml::from_str::<DenyFile>(text) {
            Ok(f) => DenySet::new(f),
            Err(e) => {
                tracing::warn!("deny.toml parse failed: {e}");
                DenySet::default()
            }
        }
    }

    pub fn load(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(text) => DenySet::from_text(&text),
            Err(_) => DenySet::default(),
        }
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Returns the id of the first matching enabled rule.
    pub fn check(&self, url: &str, host: &str, path: &str) -> Option<String> {
        for (rule, re) in &self.rules {
            let subject = match rule.target.as_str() {
                "url" => url,
                "host" => host,
                "path" => path,
                _ => continue,
            };
            if re.is_match(subject) {
                return Some(rule.id.clone());
            }
        }
        None
    }
}

pub fn write_default(path: &Path) -> std::io::Result<()> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, DEFAULT_DENY_TOML)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set() -> DenySet {
        DenySet::from_text(
            r#"
[[rule]]
id = "host-block"
pattern = "blocked\\.invalid$"
target = "host"
enabled = true

[[rule]]
id = "path-block"
pattern = "^/admin"
target = "path"
enabled = true

[[rule]]
id = "disabled"
pattern = ".*"
target = "url"
enabled = false
"#,
        )
    }

    #[test]
    fn matches_enabled_targets() {
        let d = set();
        assert_eq!(d.check("https://x/y", "blocked.invalid", "/y").as_deref(), Some("host-block"));
        assert_eq!(d.check("https://x/admin", "x", "/admin").as_deref(), Some("path-block"));
        assert_eq!(d.check("https://ok/", "ok", "/"), None);
    }

    #[test]
    fn disabled_rules_never_match() {
        let d = DenySet::from_text(
            r#"
[[rule]]
id = "off"
pattern = ".*"
target = "url"
enabled = false
"#,
        );
        assert!(d.is_empty());
    }
}
