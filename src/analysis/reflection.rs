//! Parameter extraction, reflection detection and snippet limits.

use crate::types::{CaptureRecord, ParamInfo};
use serde_json::Value;

pub const SNIPPET_CHARS: usize = 32767;
pub const SNIPPET_BYTES: usize = 65535;

/// Largest index <= `i` that sits on a UTF-8 char boundary.
pub fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Byte offset of the `n`-th char (clamped to the string length).
fn char_offset(s: &str, n: usize) -> usize {
    s.char_indices().nth(n).map(|(i, _)| i).unwrap_or(s.len())
}

/// `SNIPPET_CHARS` chars centred on the first occurrence of `needle`,
/// additionally capped to `SNIPPET_BYTES` bytes starting at the lower bound.
pub fn around_snippet(body: &str, needle: &str) -> Option<String> {
    let at = body.find(needle)?;
    let match_char = body[..at].chars().count();
    let half = SNIPPET_CHARS / 2;
    let start_char = match_char.saturating_sub(half);
    let end_char = (match_char + needle.chars().count() + half).min(body.chars().count());
    let start = char_offset(body, start_char);
    let end = char_offset(body, end_char.max(start_char));
    let start = start.min(floor_char_boundary(body, SNIPPET_BYTES));
    let end = end.min(floor_char_boundary(body, start + SNIPPET_BYTES));
    Some(body[start..end].to_string())
}

/// Interesting-parameter heuristics (§8.1).
pub fn interest_reason(name: &str, value: &str) -> Option<&'static str> {
    const DANGER: &[&str] = &[
        "id", "file", "path", "url", "redirect", "next", "debug", "admin", "q", "query", "search",
        "token", "key", "sort", "page", "dir", "cmd", "exec", "include", "template", "callback",
        "return", "dest", "target", "password", "user", "email", "name",
    ];
    let lower = name.to_ascii_lowercase();
    if DANGER.iter().any(|d| lower == *d || lower.contains(d)) {
        return Some("dangerous name");
    }
    let v = value.trim();
    if !v.is_empty() && v.len() <= 12 && v.chars().all(|c| c.is_ascii_digit()) {
        return Some("numeric id");
    }
    if is_uuid(v) {
        return Some("uuid");
    }
    if v.len() >= 16 && v.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some("token-like");
    }
    None
}

fn is_uuid(v: &str) -> bool {
    let parts: Vec<&str> = v.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Query string + form body + (optionally) one level of JSON string values.
pub fn extract_params(rec: &CaptureRecord, json_params: bool) -> Vec<ParamInfo> {
    let mut out = Vec::new();
    if let Some((_, _, _, Some(query))) = crate::util::split_url(&rec.url) {
        for (name, raw, value) in crate::util::parse_form(query) {
            out.push(param(name, raw, value, "query"));
        }
    }
    let ct = crate::util::header(&rec.req_headers, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    if let Some(body) = rec.req_body.as_deref() {
        if ct.contains("x-www-form-urlencoded") {
            for (name, raw, value) in crate::util::parse_form(body) {
                out.push(param(name, raw, value, "body"));
            }
        } else if json_params && ct.contains("json") {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(body) {
                for (name, v) in map {
                    if let Value::String(s) = v {
                        out.push(param(name, s.clone(), s, "body"));
                    }
                }
            }
        }
    }
    out
}

fn param(name: String, raw: String, value: String, location: &str) -> ParamInfo {
    let reason = interest_reason(&name, &value);
    ParamInfo {
        interesting: reason.is_some(),
        reason: reason.map(|r| r.to_string()),
        name,
        raw,
        value,
        location: location.to_string(),
    }
}

/// True when `value` is reflected an acceptable number of times in the body.
pub fn reflection_candidate(
    rec: &CaptureRecord,
    min_len: usize,
    max_occurrences: usize,
) -> Option<(ParamInfo, String)> {
    if rec.browse {
        return None;
    }
    let body = rec.resp_body.as_deref()?;
    if body.is_empty() {
        return None;
    }
    for p in &rec.params {
        for candidate in [&p.value, &p.raw] {
            if candidate.chars().count() < min_len {
                continue;
            }
            let occurrences = body.matches(candidate.as_str()).count();
            if occurrences == 0 || occurrences > max_occurrences {
                continue;
            }
            if let Some(snippet) = around_snippet(body, candidate) {
                return Some((p.clone(), snippet));
            }
        }
    }
    None
}

/// Total byte budget for the page-analysis request/response material (§8.4).
pub const PAGE_MATERIAL_BYTES: usize = 65535;
const REQ_HEADERS_CAP: usize = 8 * 1024;
const RESP_HEADERS_CAP: usize = 8 * 1024;
const REQ_BODY_CAP: usize = 16 * 1024;

fn take_bounded(s: &str, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s.to_string(), false);
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

fn take_section(s: &str, cap: usize, budget: &mut usize) -> (String, bool) {
    let allowed = cap.min(*budget);
    let (text, truncated) = take_bounded(s, allowed);
    *budget -= text.len();
    (text, truncated)
}

/// Page-analysis material: request headers, request body, response headers and
/// response body fragments whose combined size stays under `PAGE_MATERIAL_BYTES`
/// (§8.4). Headers and the request body get fixed caps and the response body
/// takes what is left, so a large page still gets the most room.
pub fn page_material(rec: &CaptureRecord) -> String {
    let req_headers = crate::util::headers_to_text(&rec.req_headers);
    let resp_headers = crate::util::headers_to_text(&rec.resp_headers);
    let req_body = rec.req_body.as_deref().unwrap_or("");
    let resp_body = rec.resp_body.as_deref().unwrap_or("");

    let mut budget = PAGE_MATERIAL_BYTES;
    let (req_h, req_h_tr) = take_section(&req_headers, REQ_HEADERS_CAP, &mut budget);
    let (resp_h, resp_h_tr) = take_section(&resp_headers, RESP_HEADERS_CAP, &mut budget);
    let (req_b, req_b_tr) = take_section(req_body, REQ_BODY_CAP, &mut budget);
    let remaining = budget;
    let (resp_b, resp_b_tr) = take_section(resp_body, remaining, &mut budget);

    let mut out = String::with_capacity(PAGE_MATERIAL_BYTES.min(resp_b.len() + 512));
    out.push_str("## Request headers\n");
    out.push_str(&req_h);
    if req_h_tr {
        out.push_str("\n…(truncated)");
    }
    out.push_str("\n\n## Request body\n");
    out.push_str(&req_b);
    if req_b_tr {
        out.push_str("\n…(truncated)");
    }
    out.push_str("\n\n## Response headers\n");
    out.push_str(&resp_h);
    if resp_h_tr {
        out.push_str("\n…(truncated)");
    }
    out.push_str("\n\n## Response body\n");
    out.push_str(&resp_b);
    if resp_b_tr {
        out.push_str("\n…(truncated)");
    }
    if out.len() > PAGE_MATERIAL_BYTES {
        let mut end = PAGE_MATERIAL_BYTES;
        while end > 0 && !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    out
}

/// Folder path used to trigger forced browsing (§8.9).
pub fn folder_for(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return "/".to_string();
    }
    if let Some(stripped) = path.strip_suffix('/') {
        return if stripped.is_empty() {
            "/".to_string()
        } else {
            format!("{stripped}/")
        };
    }
    match path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => path[..i].to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_calculation() {
        assert_eq!(folder_for("/a/b/c"), "/a/b");
        assert_eq!(folder_for("/a/b/"), "/a/b/");
        assert_eq!(folder_for("/a"), "/");
        assert_eq!(folder_for("/a/"), "/a/");
        assert_eq!(folder_for("/"), "/");
        assert_eq!(folder_for(""), "/");
    }

    #[test]
    fn reflection_around_multibyte_is_char_boundary_safe() {
        let body = format!("{}{}{}", "あ".repeat(20_000), "NEEDLE", "い".repeat(20_000));
        let snip = around_snippet(&body, "NEEDLE").unwrap();
        assert!(snip.len() <= SNIPPET_BYTES);
        assert!(snip.chars().count() <= SNIPPET_CHARS);
        assert!(snip.contains("NEEDLE"));
        // Slicing must not panic: implicitly verified by the string surviving.
    }

    #[test]
    fn reflection_requires_min_len_and_occurrence_limit() {        let mut rec = CaptureRecord {
            url: "https://e/p?q=abcdef".into(),
            params: vec![ParamInfo {
                name: "q".into(),
                value: "abcdef".into(),
                raw: "abcdef".into(),
                location: "query".into(),
                interesting: false,
                reason: None,
            }],
            resp_body: Some("x abcdef y".into()),
            ..Default::default()
        };
        assert!(reflection_candidate(&rec, 6, 3).is_some());
        // Below min length.
        rec.params[0].value = "abcde".into();
        rec.params[0].raw = "abcde".into();
        assert!(reflection_candidate(&rec, 6, 3).is_none());
        // More occurrences than allowed.
        rec.params[0].value = "abcdef".into();
        rec.params[0].raw = "abcdef".into();
        rec.resp_body = Some("abcdef abcdef abcdef abcdef".into());
        assert!(reflection_candidate(&rec, 6, 3).is_none());
        // Browse records never reflect.
        rec.resp_body = Some("abcdef".into());
        rec.browse = true;
        assert!(reflection_candidate(&rec, 6, 3).is_none());
    }

    #[test]
    fn japanese_body_reflection() {
        let mut rec = CaptureRecord {
            url: "https://e/p?q=%E3%81%82%E3%81%84".into(),
            params: vec![ParamInfo {
                name: "q".into(),
                value: "あい".into(),
                raw: "%E3%81%82%E3%81%84".into(),
                location: "query".into(),
                interesting: false,
                reason: None,
            }],
            resp_body: Some("<p>こんにちは あい さん</p>".into()),
            ..Default::default()
        };
        let (p, snippet) = reflection_candidate(&rec, 2, 3).expect("detected");
        assert_eq!(p.name, "q");
        assert!(snippet.contains("あい"));
        // The decoded value is 2 chars, the raw form is 18 chars and also appears
        // nowhere, so the decoded value is what matches.
        rec.params[0].value = "ない".into();
        assert!(reflection_candidate(&rec, 2, 3).is_none());
    }

    #[test]
    fn json_params_one_level() {
        let rec = CaptureRecord {
            url: "https://e/api".into(),
            req_headers: vec![("content-type".into(), "application/json".into())],
            req_body: Some(r#"{"a":"x","n":5,"nested":{"b":"y"}}"#.into()),
            ..Default::default()
        };
        let params = extract_params(&rec, true);
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].name, "a");
        assert_eq!(params[0].location, "body");
        assert!(extract_params(&rec, false).is_empty());
    }

    #[test]
    fn page_material_contains_all_four_parts() {
        let rec = CaptureRecord {
            url: "https://e/login".into(),
            req_headers: vec![
                ("Cookie".into(), "sid=abc".into()),
                ("Content-Type".into(), "application/x-www-form-urlencoded".into()),
            ],
            req_body: Some("user=admin&pass=secret".into()),
            resp_headers: vec![("Content-Type".into(), "text/html".into())],
            resp_body: Some("<html><body>login</body></html>".into()),
            ..Default::default()
        };
        let material = page_material(&rec);
        assert!(material.starts_with("## Request headers"));
        assert!(material.contains("Cookie: sid=abc"));
        assert!(material.contains("## Request body"));
        assert!(material.contains("user=admin&pass=secret"));
        assert!(material.contains("## Response headers"));
        assert!(material.contains("Content-Type: text/html"));
        assert!(material.contains("## Response body"));
        assert!(material.contains("<html><body>login</body></html>"));
        assert!(material.len() <= PAGE_MATERIAL_BYTES);
        assert!(!material.contains("truncated"));
    }

    #[test]
    fn page_material_is_bounded_and_keeps_the_response_body() {
        let rec = CaptureRecord {
            url: "https://e/big".into(),
            req_headers: vec![("Cookie".into(), "x".repeat(50_000))],
            req_body: Some("b".repeat(200_000)),
            resp_headers: vec![("X-Big".into(), "y".repeat(40_000))],
            resp_body: Some("あ".repeat(40_000)), // 120,000 bytes of UTF-8
            ..Default::default()
        };
        let material = page_material(&rec);
        assert!(
            material.len() <= PAGE_MATERIAL_BYTES,
            "material {} bytes exceeds the budget",
            material.len()
        );
        // All four sections survive; only their content is cut.
        for section in ["## Request headers", "## Request body", "## Response headers", "## Response body"] {
            assert!(material.contains(section), "missing {section}");
        }
        assert!(material.contains("truncated"));
        // Response body gets the remaining budget (well over the old 32,767-char cap).
        let body = material.split("## Response body\n").nth(1).unwrap_or("");
        assert!(body.len() > 16 * 1024, "response body slice is {} bytes", body.len());
        // Multi-byte text never ends on a broken char boundary.
        assert!(std::str::from_utf8(material.as_bytes()).is_ok());
    }
}
