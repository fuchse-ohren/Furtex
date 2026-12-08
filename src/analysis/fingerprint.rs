//! HTML fingerprinting: titles and form inputs (for notes and LLM context).

use std::sync::OnceLock;

fn title_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap())
}

fn input_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r#"(?is)<(?:input|select|textarea)[^>]*name\s*=\s*["']([^"']+)["']"#).unwrap())
}

pub fn extract_title(html: &str) -> String {
    title_re()
        .captures(html)
        .and_then(|c| c.get(1))
        .map(|m| collapse_ws(m.as_str()))
        .unwrap_or_default()
}

pub fn extract_form_inputs(html: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for cap in input_re().captures_iter(html) {
        let name = cap[1].trim().to_string();
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    }
    names.truncate(40);
    names
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_and_inputs() {
        let html = r#"<html><head><title> Login
        Page </title></head><body>
        <form><input type="text" name="user"><input name='pw' type=password>
        <textarea name="comment"></textarea></form></body></html>"#;
        assert_eq!(extract_title(html), "Login Page");
        assert_eq!(extract_form_inputs(html), vec!["user", "pw", "comment"]);
    }

    #[test]
    fn missing_title_is_empty() {
        assert_eq!(extract_title("<html></html>"), "");
    }
}
