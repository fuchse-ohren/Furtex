//! `config.toml` model and defaults.

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    pub proxy_port: u16,
    pub ui_port: u16,
    pub open_browser: bool,
    pub llm: LlmConfig,
    pub browse: BrowseConfig,
    pub capture: CaptureConfig,
    pub analysis: AnalysisConfig,
    pub proxy: ProxyConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            proxy_port: 8080,
            ui_port: 17890,
            open_browser: true,
            llm: LlmConfig::default(),
            browse: BrowseConfig::default(),
            capture: CaptureConfig::default(),
            analysis: AnalysisConfig::default(),
            proxy: ProxyConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct LlmConfig {
    pub base_url: String,
    pub api_key: String,
    pub api_key_env: String,
    pub model: String,
}

impl Default for LlmConfig {
    fn default() -> Self {
        LlmConfig {
            base_url: String::new(),
            api_key: String::new(),
            api_key_env: "FURTEX_LLM_API_KEY".to_string(),
            model: String::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct BrowseConfig {
    pub auto_select: bool,
    pub max_concurrency: usize,
    pub requests_per_sec: u32,
    #[serde(alias = "stop_after_404_streak")]
    pub stop_after_block_streak: u32,
    pub allow_hosts: Vec<String>,
    pub inherit_auth: bool,
    pub use_llm_selection: bool,
    pub max_candidates: usize,
}

impl Default for BrowseConfig {
    fn default() -> Self {
        BrowseConfig {
            auto_select: true,
            max_concurrency: 4,
            requests_per_sec: 5,
            stop_after_block_streak: 10,
            allow_hosts: Vec::new(),
            inherit_auth: true,
            use_llm_selection: true,
            max_candidates: 2000,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct CaptureConfig {
    #[serde(alias = "max_body_bytes")]
    pub text_body_bytes: usize,
    pub hide_static: bool,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        CaptureConfig {
            text_body_bytes: 65536,
            hide_static: true,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct AnalysisConfig {
    pub reflect_llm: bool,
    pub reflect_min_len: usize,
    pub reflect_max_occurrences: usize,
    pub json_params: bool,
    pub page_llm: bool,
    pub page_llm_max: usize,
    /// Alerts kept per `rule_id`; `0` = unlimited.
    pub alerts_per_rule_max: usize,
    pub alert_status_codes: StatusFilter,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        AnalysisConfig {
            reflect_llm: true,
            reflect_min_len: 6,
            reflect_max_occurrences: 3,
            json_params: true,
            page_llm: true,
            page_llm_max: 2000,
            alerts_per_rule_max: 20,
            alert_status_codes: StatusFilter::Codes(vec![200, 301, 302, 403, 500]),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub verify_upstream_tls: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        ProxyConfig {
            verify_upstream_tls: false,
        }
    }
}

/// `"all"` or an explicit list of status codes (empty list = evaluate nothing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StatusFilter {
    All,
    Codes(Vec<u16>),
}

impl Default for StatusFilter {
    fn default() -> Self {
        StatusFilter::Codes(vec![200, 301, 302, 403, 500])
    }
}

impl StatusFilter {
    pub fn matches(&self, status: u16) -> bool {
        match self {
            StatusFilter::All => true,
            StatusFilter::Codes(codes) => codes.contains(&status),
        }
    }
}

impl<'de> Deserialize<'de> for StatusFilter {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            All(String),
            Codes(Vec<u16>),
        }
        match Raw::deserialize(d)? {
            Raw::All(s) => {
                if s.eq_ignore_ascii_case("all") {
                    Ok(StatusFilter::All)
                } else {
                    Err(serde::de::Error::custom(
                        "alert_status_codes must be \"all\" or an array of u16",
                    ))
                }
            }
            Raw::Codes(c) => Ok(StatusFilter::Codes(c)),
        }
    }
}

impl Serialize for StatusFilter {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            StatusFilter::All => s.serialize_str("all"),
            StatusFilter::Codes(c) => c.serialize(s),
        }
    }
}

pub const DEFAULT_CONFIG_TOML: &str = r#"# Furtex Inspector configuration. Hot reloaded on change.
proxy_port = 8080
ui_port = 17890
open_browser = true

[llm]
# OpenAI compatible base URL, e.g. "https://api.openai.com/v1". Empty disables the LLM.
base_url = ""
# Direct key (not recommended; prefer an environment variable or a key file).
api_key = ""
# Environment variable name, a key file path, or a path to a .env file.
api_key_env = "FURTEX_LLM_API_KEY"
model = ""

[browse]
auto_select = true
max_concurrency = 4
requests_per_sec = 5
stop_after_block_streak = 10
allow_hosts = []
inherit_auth = true
use_llm_selection = true
max_candidates = 2000

[capture]
text_body_bytes = 65536
hide_static = true

[analysis]
reflect_llm = true
reflect_min_len = 6
reflect_max_occurrences = 3
json_params = true
page_llm = true
page_llm_max = 2000
# Alerts kept per rule_id (0 = unlimited). Further pages are not recorded.
alerts_per_rule_max = 20
# "all" or a list of status codes.
alert_status_codes = [200, 301, 302, 403, 500]

[proxy]
verify_upstream_tls = false
"#;

/// Load `config.toml`, falling back to defaults on any error.
pub fn load(path: &Path) -> Config {
    match std::fs::read_to_string(path) {
        Ok(text) => match toml::from_str::<Config>(&text) {
            Ok(mut cfg) => {
                normalize(&mut cfg);
                cfg
            }
            Err(e) => {
                tracing::warn!("config.toml parse failed, using defaults: {e}");
                Config::default()
            }
        },
        Err(_) => Config::default(),
    }
}

pub fn normalize(cfg: &mut Config) {
    if cfg.browse.max_concurrency == 0 {
        cfg.browse.max_concurrency = 1;
    }
    if cfg.browse.requests_per_sec == 0 {
        cfg.browse.requests_per_sec = 1;
    }
    if cfg.capture.text_body_bytes == 0 {
        cfg.capture.text_body_bytes = 65536;
    }
}

pub fn write_default(path: &Path) -> std::io::Result<()> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, DEFAULT_CONFIG_TOML)?;
    }
    Ok(())
}

/// Whether a host (authority, optionally with port) passes `browse.allow_hosts`.
/// Empty allow list = all hosts allowed. `*.example.com` matches suffix.
pub fn host_allowed(allow: &[String], authority: &str) -> bool {
    if allow.is_empty() {
        return true;
    }
    let host = authority
        .rsplit_once(':')
        .filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit()))
        .map(|(h, _)| h)
        .unwrap_or(authority);
    allow.iter().any(|pat| {
        let pat = pat.trim();
        if let Some(suffix) = pat.strip_prefix("*.") {
            host.eq_ignore_ascii_case(suffix)
                || host
                    .to_ascii_lowercase()
                    .ends_with(&format!(".{}", suffix.to_ascii_lowercase()))
        } else {
            authority.eq_ignore_ascii_case(pat) || host.eq_ignore_ascii_case(pat)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_load() {
        let cfg: Config = toml::from_str(
            r#"
[browse]
stop_after_404_streak = 7
[capture]
max_body_bytes = 1234
[analysis]
alert_status_codes = "all"
"#,
        )
        .unwrap();
        assert_eq!(cfg.browse.stop_after_block_streak, 7);
        assert_eq!(cfg.capture.text_body_bytes, 1234);
        assert_eq!(cfg.analysis.alert_status_codes, StatusFilter::All);
    }

    #[test]
    fn alerts_per_rule_max() {
        let mut cfg: Config = toml::from_str(DEFAULT_CONFIG_TOML).unwrap();
        assert_eq!(cfg.analysis.alerts_per_rule_max, 20);
        cfg = toml::from_str("[analysis]\nalerts_per_rule_max = 0\n").unwrap();
        assert_eq!(cfg.analysis.alerts_per_rule_max, 0);
    }

    #[test]
    fn defaults_roundtrip() {
        let cfg: Config = toml::from_str(DEFAULT_CONFIG_TOML).unwrap();
        assert_eq!(cfg.proxy_port, 8080);
        assert_eq!(cfg.llm.api_key_env, "FURTEX_LLM_API_KEY");
        assert_eq!(
            cfg.analysis.alert_status_codes,
            StatusFilter::Codes(vec![200, 301, 302, 403, 500])
        );
    }

    #[test]
    fn allow_hosts() {
        let allow = vec!["*.example.com".to_string(), "10.0.0.5:8080".to_string()];
        assert!(host_allowed(&allow, "api.example.com:443"));
        assert!(host_allowed(&allow, "example.com"));
        assert!(host_allowed(&allow, "10.0.0.5:8080"));
        assert!(!host_allowed(&allow, "evil.com"));
        assert!(host_allowed(&[], "anything"));
    }
}
