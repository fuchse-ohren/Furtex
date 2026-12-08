//! Token observation: cookies, bearer tokens/JWTs and CSRF tokens.

use crate::types::CaptureRecord;
use std::collections::{HashMap, HashSet};

pub struct TokenNote {
    #[allow(dead_code)]
    pub dedupe_key: String,
    pub title: String,
    pub body: String,
}

fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .ok()
}

fn jwt_claims(token: &str) -> Option<serde_json::Value> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    serde_json::from_slice(&base64url_decode(payload)?).ok()
}

fn is_csrf_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("csrf") || n.contains("authenticity") || n == "_token" || n.contains("xsrf")
}

/// Observe one record against persisted dedupe keys.
pub fn observe(
    rec: &CaptureRecord,
    dedupe: &mut HashSet<String>,
    cookie_last: &mut HashMap<String, String>,
) -> Vec<TokenNote> {
    let mut out = Vec::new();

    for (name, value) in rec.resp_headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
    {
        let _ = name;
        let Some((cookie_name, rest)) = value.split_once('=') else {
            continue;
        };
        let cookie_name = cookie_name.trim();
        if cookie_name.is_empty() {
            continue;
        }
        let cookie_value = rest.split(';').next().unwrap_or("").trim();
        let attrs = rest.split(';').skip(1).map(str::trim).collect::<Vec<_>>().join("; ");
        let key = format!("cookie:{cookie_name}:{cookie_value}");
        if dedupe.contains(&key) {
            continue;
        }
        let rotation = cookie_last
            .get(cookie_name)
            .map(|old| old != cookie_value)
            .unwrap_or(false);
        cookie_last.insert(cookie_name.to_string(), cookie_value.to_string());
        dedupe.insert(key);
        let title = if rotation {
            format!("Cookie ローテーション: {cookie_name}")
        } else {
            format!("Cookie 初出: {cookie_name}")
        };
        let body = format!(
            "### Cookie {cookie_name}\n\n- URL: {}\n- 値: `{cookie_value}`\n- 属性: {attrs}\n",
            rec.url
        );
        out.push(TokenNote {
            dedupe_key: format!("cookie:{cookie_name}:{cookie_value}"),
            title,
            body,
        });
    }

    if let Some(auth) = crate::util::header(&rec.req_headers, "authorization") {
        if let Some(token) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            let token = token.trim();
            let key = format!("bearer:{token}");
            if !dedupe.contains(&key) {
                dedupe.insert(key.clone());
                let mut body = format!("### Bearer トークン\n\n- URL: {}\n- 値: `{token}`\n", rec.url);
                if let Some(claims) = jwt_claims(token) {
                    body.push_str("\n#### JWT claims\n");
                    for field in ["iss", "sub", "aud", "iat", "exp"] {
                        if let Some(v) = claims.get(field) {
                            let rendered = match v {
                                serde_json::Value::Number(n) => n.to_string(),
                                serde_json::Value::String(s) => s.clone(),
                                other => other.to_string(),
                            };
                            body.push_str(&format!("- {field}: {rendered}\n"));
                        }
                    }
                }
                out.push(TokenNote {
                    dedupe_key: format!("bearer:{token}"),
                    title: "Bearer トークン初出".to_string(),
                    body,
                });
            }
        }
    }

    if let Some(header) = crate::util::header(&rec.req_headers, "x-csrf-token") {
        let key = format!("csrf-header:{header}");
        if !dedupe.contains(&key) {
            dedupe.insert(key.clone());
            out.push(TokenNote {
                dedupe_key: key,
                title: "CSRF ヘッダ検出: X-CSRF-Token".to_string(),
                body: format!("- URL: {}\n- 値: `{header}`\n", rec.url),
            });
        }
    }

    if let Some(body) = rec.req_body.as_deref() {
        let ct = crate::util::header(&rec.req_headers, "content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        if ct.contains("x-www-form-urlencoded") || ct.contains("multipart") {
            for (field, _, value) in crate::util::parse_form(body) {
                if !is_csrf_name(&field) || value.is_empty() {
                    continue;
                }
                let key = format!("csrf-field:{field}:{value}");
                if dedupe.contains(&key) {
                    continue;
                }
                dedupe.insert(key.clone());
                out.push(TokenNote {
                    dedupe_key: key,
                    title: format!("CSRF トークン検出: {field}"),
                    body: format!("- URL: {}\n- フィールド: {field}\n- 値: `{value}`\n", rec.url),
                });
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec() -> CaptureRecord {
        CaptureRecord {
            url: "https://h/login".into(),
            req_headers: vec![
                ("Authorization".into(), "Bearer abc.def.ghi".into()),
                ("X-CSRF-Token".into(), "csrf1".into()),
            ],
            resp_headers: vec![
                ("Set-Cookie".into(), "sid=1; Path=/; HttpOnly".into()),
                ("Set-Cookie".into(), "pref=2".into()),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn dedupes_and_detects_rotation() {
        let mut dedupe = HashSet::new();
        let mut last = HashMap::new();
        let notes = observe(&rec(), &mut dedupe, &mut last);
        let titles: Vec<&str> = notes.iter().map(|n| n.title.as_str()).collect();
        assert!(titles.contains(&"Cookie 初出: sid"));
        assert!(titles.contains(&"Bearer トークン初出"));
        assert!(titles.iter().any(|t| t.contains("CSRF")));
        // Same record again: nothing new.
        let again = observe(&rec(), &mut dedupe, &mut last);
        assert!(again.is_empty());
        // New cookie value for a known name is a rotation.
        let mut rotated = rec();
        rotated.resp_headers = vec![("Set-Cookie".into(), "sid=9".into())];
        let notes = observe(&rotated, &mut dedupe, &mut last);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].title.contains("ローテーション"));
    }

    #[test]
    fn jwt_claims_parsed() {
        use base64::Engine;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"sub":"u1","iss":"https://issuer"}"#.as_bytes());
        let token = format!("h.{payload}.s");
        let rec = CaptureRecord {
            url: "https://h/".into(),
            req_headers: vec![("Authorization".into(), format!("Bearer {token}"))],
            ..Default::default()
        };
        let mut dedupe = HashSet::new();
        let mut last = HashMap::new();
        let notes = observe(&rec, &mut dedupe, &mut last);
        assert!(notes[0].body.contains("sub: u1"));
        assert!(notes[0].body.contains("iss: https://issuer"));
    }
}
