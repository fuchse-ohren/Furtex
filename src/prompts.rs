//! Analysis prompt templates (`rules/prompts.toml`).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct Prompts {
    pub reflection_system: String,
    pub reflection_user: String,
    pub page_system: String,
    pub page_user: String,
    pub magic_system: String,
    pub magic_user: String,
    pub chat_system: String,
    pub browse_system: String,
    pub browse_user: String,
}

pub fn defaults() -> Prompts {
    Prompts {
        reflection_system: "You are a web application security tester. Given an HTTP response in which a request parameter is reflected, infer the surrounding context and propose a minimal cross-site-scripting payload. Answer with a JSON object only: {\"context\": string, \"payload\": string, \"rationale\": string}. Be brief: context and rationale are one short sentence each; payload is the smallest working string. Always write context and rationale in Japanese (日本語). Keep the payload unchanged.".to_string(),
        reflection_user: "URL: {url}\nContent-Type: {content_type}\nParameter: {param_name}\nValue: {param_value}\nReflected response fragment (the value is somewhere inside):\n{snippet}".to_string(),
        page_system: "You are a web application security tester. Analyse the page and answer with a JSON object only using the keys purpose, inputs, auth, links, notes, next_steps, payload, payload_param, payload_context, payload_rationale. Keep every value short: purpose is one sentence; inputs and links list names or URLs only, one per line, without commentary; notes and next_steps are at most two short items each; payload is the smallest working string and is empty when the page takes no input. Always write human-readable values in Japanese (日本語). Keep the payload unchanged.".to_string(),
        page_user: "URL: {url}\nTitle: {title}\nHTTP request/response material:\n{snippet}".to_string(),
        magic_system: "You are a web application security tester. A unique magic word appears in traffic between two URLs. Explain where it is reflected and propose a minimal cross-site-scripting payload. Answer with a JSON object only: {\"context\": string, \"payload\": string, \"rationale\": string}. Be brief: context and rationale are one short sentence each. Always write context and rationale in Japanese (日本語). Keep the payload unchanged.".to_string(),
        magic_user: "Word: {word}\nKind: {kind}\nReflected in: {location}\nInput URL: {input_url}\nDetected URL: {detect_url}\nMethod: {method}\nStatus: {status}\nRequest headers:\n{req_headers}\nResponse headers:\n{resp_headers}\nResponse fragment:\n{snippet}".to_string(),
        chat_system: "You are Furtex Inspector, an assistant for authorised web application security testing. Answer in Japanese (日本語) using Markdown. Be concise: give the direct answer first, then at most three short bullet points or steps; do not restate the question and do not pad. Keep code snippets minimal and expand only when the user explicitly asks for detail.\n\nContext:\n{context}".to_string(),
        browse_system: "You are a web application security tester selecting SecLists wordlists for directory brute forcing. Choose only from the catalogue. Answer with a JSON object only: {\"lists\": [id...], \"reason\": string}. The reason is one short sentence. Always write the reason in Japanese (日本語). Keep list ids unchanged.".to_string(),
        browse_user: "Catalogue:\n{catalog}\n\nTarget:\n{scheme}://{host}\nServer: {server}\nX-Powered-By: {powered_by}\nCMS: {cms}\nCookies: {cookies}\nRoots: {roots}\nContext:\n{context}".to_string(),
    }
}

impl Default for Prompts {
    fn default() -> Self {
        defaults()
    }
}

pub const DEFAULT_PROMPTS_TOML: &str = r#"# Analysis prompts. {name} placeholders are replaced at run time.
# Empty fields fall back to the built-in default.
# The defaults instruct the model to answer in Japanese; keep that instruction
# when you customise a template if you still want Japanese output.

#reflection_system = 'You are a web application security tester. Given an HTTP response in which a request parameter is reflected, infer the surrounding context and propose a minimal cross-site-scripting payload. Answer with a JSON object only: {"context": string, "payload": string, "rationale": string}. Be brief: context and rationale are one short sentence each; payload is the smallest working string. Always write context and rationale in Japanese (日本語). Keep the payload unchanged.'
reflection_user = '''URL: {url}
Content-Type: {content_type}
Parameter: {param_name}
Value: {param_value}
Reflected response fragment (the value is somewhere inside):
{snippet}'''
page_system = 'You are a web application security tester. Analyse the page and answer with a JSON object only using the keys purpose, inputs, auth, links, notes, next_steps, payload, payload_param, payload_context, payload_rationale. Keep every value short: purpose is one sentence; inputs and links list names or URLs only, one per line, without commentary; notes and next_steps are at most two short items each; payload is the smallest working string and is empty when the page takes no input. Always write human-readable values in Japanese (日本語). Keep the payload unchanged.'
page_user = '''URL: {url}
Title: {title}
HTTP request/response material:
{snippet}'''
magic_system = 'You are a web application security tester. A unique magic word appears in traffic between two URLs. Explain where it is reflected and propose a minimal cross-site-scripting payload. Answer with a JSON object only: {"context": string, "payload": string, "rationale": string}. Be brief: context and rationale are one short sentence each. Always write context and rationale in Japanese (日本語). Keep the payload unchanged.'
magic_user = '''Word: {word}
Kind: {kind}
Reflected in: {location}
Input URL: {input_url}
Detected URL: {detect_url}
Method: {method}
Status: {status}
Request headers:
{req_headers}
Response headers:
{resp_headers}
Response fragment:
{snippet}'''
chat_system = '''You are Furtex Inspector, an assistant for authorised web application security testing. Answer in Japanese (日本語) using Markdown. Be concise: give the direct answer first, then at most three short bullet points or steps; do not restate the question and do not pad. Keep code snippets minimal and expand only when the user explicitly asks for detail.

Context:
{context}'''
browse_system = 'You are a web application security tester selecting SecLists wordlists for directory brute forcing. Choose only from the catalogue. Answer with a JSON object only: {"lists": [id...], "reason": string}. The reason is one short sentence. Always write the reason in Japanese (日本語). Keep list ids unchanged.'
browse_user = '''Catalogue:
{catalog}

Target:
{scheme}://{host}
Server: {server}
X-Powered-By: {powered_by}
CMS: {cms}
Cookies: {cookies}
Roots: {roots}
Context:
{context}'''
"#;

pub fn load(path: &Path) -> Prompts {
    let mut p = defaults();
    match std::fs::read_to_string(path) {
        Ok(text) => match toml::from_str::<Prompts>(&text) {
            Ok(loaded) => fill_empty(&mut p, loaded),
            Err(e) => tracing::warn!("prompts.toml parse failed, using defaults: {e}"),
        },
        Err(_) => {}
    }
    p
}

/// Defaults for every field the user left blank.
pub fn fill_loaded(defaults: &mut Prompts, loaded: Prompts) {
    fill_empty(defaults, loaded);
}

fn fill_empty(defaults: &mut Prompts, loaded: Prompts) {
    macro_rules! fill {
        ($($f:ident),* $(,)?) => {$(
            if !loaded.$f.trim().is_empty() { defaults.$f = loaded.$f; }
        )*};
    }
    fill!(
        reflection_system,
        reflection_user,
        page_system,
        page_user,
        magic_system,
        magic_user,
        chat_system,
        browse_system,
        browse_user
    );
}

pub fn write_default(path: &Path) -> std::io::Result<()> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, DEFAULT_PROMPTS_TOML)?;
    }
    Ok(())
}

/// Render `{name}` placeholders. Unknown placeholders are left verbatim.
pub fn render(template: &str, vars: &[(&str, &str)]) -> String {
    let map: HashMap<&str, &str> = vars.iter().copied().collect();
    let mut out = String::with_capacity(template.len() + 256);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        match rest[open + 1..].find('}') {
            Some(close) => {
                let name = &rest[open + 1..open + 1 + close];
                match map.get(name) {
                    Some(v) => out.push_str(v),
                    None => {
                        out.push('{');
                        out.push_str(name);
                        out.push('}');
                    }
                }
                rest = &rest[open + 2 + close..];
            }
            None => {
                out.push_str(&rest[open..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_replaces_known_only() {
        let out = render("a {x} b {y}", &[("x", "1")]);
        assert_eq!(out, "a 1 b {y}");
    }

    #[test]
    fn default_toml_matches_builtin_defaults() {
        let parsed: Prompts = toml::from_str(DEFAULT_PROMPTS_TOML).unwrap();
        assert_eq!(parsed, defaults(), "DEFAULT_PROMPTS_TOML drifted from defaults()");
    }

    #[test]
    fn every_default_prompt_requests_japanese_output() {
        let d = defaults();
        // The output-language instruction belongs to the system prompts; the
        // user templates only carry data.
        for (name, text) in [
            ("reflection_system", &d.reflection_system),
            ("page_system", &d.page_system),
            ("magic_system", &d.magic_system),
            ("chat_system", &d.chat_system),
            ("browse_system", &d.browse_system),
        ] {
            assert!(text.contains("日本語"), "{name} must ask for Japanese output");
        }
    }

    #[test]
    fn default_system_prompts_ask_for_brevity() {
        let d = defaults();
        for (name, text) in [
            ("reflection_system", &d.reflection_system),
            ("page_system", &d.page_system),
            ("magic_system", &d.magic_system),
            ("chat_system", &d.chat_system),
            ("browse_system", &d.browse_system),
        ] {
            let brief = text.contains("brief")
                || text.contains("concise")
                || text.contains("short")
                || text.contains("one sentence");
            assert!(brief, "{name} must ask for a concise answer");
        }
    }

    #[test]
    fn empty_fields_get_defaults() {
        let p: Prompts = toml::from_str("page_system = \"custom\"\n").unwrap();
        // Unspecified fields fall back to the built-in prompts.
        assert!(!p.reflection_system.is_empty());
        let mut defaults = defaults();
        fill_empty(&mut defaults, p);
        assert_eq!(defaults.page_system, "custom");
        assert!(!defaults.reflection_system.is_empty());
    }
}
