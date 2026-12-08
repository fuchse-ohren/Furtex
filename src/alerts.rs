//! User-defined regex alert rules (`rules/alerts.toml`).

use crate::types::CaptureRecord;
use serde::Deserialize;
use std::path::Path;

#[derive(Clone, Debug, Deserialize)]
pub struct CustomAlertRule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub regex: String,
    /// `header` | `body` | `url` | `status`
    #[serde(default)]
    pub target: String,
    #[serde(default = "medium")]
    pub severity: String,
    #[serde(default)]
    pub wstg_ref: String,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn medium() -> String {
    "medium".to_string()
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct AlertFile {
    #[serde(default, rename = "alert")]
    pub alerts: Vec<CustomAlertRule>,
}

pub const DEFAULT_ALERTS_TOML: &str = r#"# Custom regex alert rules. Always evaluated, regardless of status filters.
# target: "header" | "body" | "url" | "status"
# severity: "info" | "low" | "medium" | "high"
#
# [[alert]]
# id = "custom-debug"
# name = "Debug string"
# regex = "(?i)(debug|stack trace|exception)"
# target = "body"
# severity = "medium"
# wstg_ref = "WSTG-INFO-02"
# enabled = true
"#;

#[derive(Clone, Default)]
pub struct CustomAlerts {
    rules: Vec<(CustomAlertRule, regex::Regex)>,
}

/// A matched custom rule plus the text that matched.
pub struct CustomHit<'a> {
    pub rule: &'a CustomAlertRule,
    pub matched: String,
}

impl CustomAlerts {
    pub fn new(file: AlertFile) -> Self {
        let mut rules = Vec::new();
        for (i, rule) in file.alerts.into_iter().enumerate() {
            if !rule.enabled || rule.regex.is_empty() {
                continue;
            }
            let mut rule = rule;
            if rule.id.is_empty() {
                rule.id = format!("custom-{i}");
            }
            match regex::Regex::new(&rule.regex) {
                Ok(re) => rules.push((rule, re)),
                Err(e) => tracing::warn!("custom alert {} invalid regex: {e}", rule.id),
            }
        }
        CustomAlerts { rules }
    }

    pub fn from_text(text: &str) -> Self {
        match toml::from_str::<AlertFile>(text) {
            Ok(f) => CustomAlerts::new(f),
            Err(e) => {
                tracing::warn!("alerts.toml parse failed: {e}");
                CustomAlerts::default()
            }
        }
    }

    pub fn load(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(text) => CustomAlerts::from_text(&text),
            Err(_) => CustomAlerts::default(),
        }
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Evaluate all custom rules against one record.
    pub fn evaluate<'a>(&'a self, rec: &CaptureRecord) -> Vec<CustomHit<'a>> {
        let mut hits = Vec::new();
        for (rule, re) in &self.rules {
            let matched = match rule.target.as_str() {
                "header" => rec
                    .resp_headers
                    .iter()
                    .find(|(k, v)| re.is_match(&format!("{k}: {v}")))
                    .map(|(k, v)| format!("{k}: {v}")),
                "body" => rec
                    .resp_body
                    .as_deref()
                    .and_then(|b| re.find(b).map(|m| snippet_around(b, m.start()))),
                "url" => re
                    .find(&rec.url)
                    .map(|_| rec.url.clone()),
                "status" => {
                    let s = rec.status.to_string();
                    if re.is_match(&s) {
                        Some(s)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(matched) = matched {
                hits.push(CustomHit { rule, matched });
            }
        }
        hits
    }
}

fn snippet_around(s: &str, at: usize) -> String {
    let start = at.saturating_sub(60);
    let end = (at + 120).min(s.len());
    let start = crate::analysis::reflection::floor_char_boundary(s, start);
    let end = crate::analysis::reflection::floor_char_boundary(s, end);
    s[start..end].to_string()
}

pub fn write_default(path: &Path) -> std::io::Result<()> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, DEFAULT_ALERTS_TOML)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_rule_matches_body() {
        let alerts = CustomAlerts::from_text(
            r#"
[[alert]]
id = "debug"
name = "debug"
regex = "(?i)stack trace"
target = "body"
severity = "low"
"#,
        );
        let rec = CaptureRecord {
            url: "https://e/".into(),
            resp_body: Some("a Stack Trace b".into()),
            ..Default::default()
        };
        let hits = alerts.evaluate(&rec);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule.id, "debug");
        assert!(hits[0].matched.contains("Stack Trace"));
    }

    #[test]
    fn disabled_rule_ignored() {
        let alerts = CustomAlerts::from_text(
            r#"
[[alert]]
id = "off"
regex = ".*"
target = "url"
enabled = false
"#,
        );
        assert_eq!(alerts.len(), 0);
    }
}
