//! Small shared helpers: URLs, headers, content-type classification, time.

use crate::types::{CaptureRecord, Fingerprint};

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// `scheme://authority/path?query` split. Returns `(scheme, authority, path, query)`.
pub fn split_url(url: &str) -> Option<(&str, &str, &str, Option<&str>)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority_end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (tail, None),
    };
    let path = if path.is_empty() { "/" } else { path };
    Some((scheme, authority, path, query))
}

/// Host portion of an authority (drops `:port`, keeps IPv6 literals).
pub fn host_only(authority: &str) -> &str {
    if let Some(stripped) = authority.strip_prefix('[') {
        return stripped.split(']').next().unwrap_or(stripped);
    }
    authority
        .rsplit_once(':')
        .filter(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        .map(|(h, _)| h)
        .unwrap_or(authority)
}

pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn headers_to_text(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Does this record's response body count as text for capture/analysis?
pub fn is_text_content_type(ct: &str) -> bool {
    let ct = ct.to_ascii_lowercase();
    [
        "text/",
        "json",
        "xml",
        "javascript",
        "ecmascript",
        "x-www-form-urlencoded",
        "graphql",
        "yaml",
        "csv",
    ]
    .iter()
    .any(|needle| ct.contains(needle))
}

/// Static asset heuristic (§6.6).
pub fn is_static_resource(content_type: &str, path: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    if ["image/", "font/", "audio/", "video/"]
        .iter()
        .any(|p| ct.starts_with(p))
    {
        return true;
    }
    if ["text/css", "application/javascript", "application/x-javascript", "text/javascript"]
        .iter()
        .any(|p| ct.starts_with(p))
    {
        return true;
    }
    let path = path.to_ascii_lowercase();
    let ext = path.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    matches!(
        ext,
        "js" | "css"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "svg"
            | "webp"
            | "ico"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "eot"
            | "map"
            | "mp4"
            | "webm"
            | "mp3"
            | "wav"
            | "ogg"
    )
}

/// Extract Server / X-Powered-By / CMS / cookie names from a record.
pub fn fingerprint(rec: &CaptureRecord) -> Fingerprint {
    let mut fp = Fingerprint {
        server: header(&rec.resp_headers, "server").unwrap_or("").to_string(),
        powered_by: header(&rec.resp_headers, "x-powered-by")
            .unwrap_or("")
            .to_string(),
        ..Default::default()
    };
    for (k, v) in &rec.resp_headers {
        if k.eq_ignore_ascii_case("set-cookie") {
            if let Some(name) = v.split('=').next() {
                let name = name.trim();
                if !name.is_empty() {
                    fp.cookies.push(name.to_string());
                }
            }
        }
        if k.eq_ignore_ascii_case("x-generator") || k.eq_ignore_ascii_case("x-drupal-cache") {
            fp.cms = v.clone();
        }
    }
    let body = rec.resp_body.as_deref().unwrap_or("");
    for (needle, cms) in [
        ("/wp-content/", "wordpress"),
        ("wp-includes", "wordpress"),
        ("/sites/default/files", "drupal"),
        ("Joomla!", "joomla"),
    ] {
        if body.contains(needle) {
            fp.cms = cms.to_string();
            break;
        }
    }
    fp
}

pub fn percent_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .to_string()
}

/// Parse `a=1&b=2` into `(name, raw, decoded)` triples.
pub fn parse_form(body: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for pair in body.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let name = percent_decode(&raw_k.replace('+', " "));
        let value = percent_decode(&raw_v.replace('+', " "));
        out.push((name, raw_v.to_string(), value));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_split() {
        let (s, a, p, q) = split_url("https://Example.com/a/b?x=1").unwrap();
        assert_eq!((s, a, p, q), ("https", "Example.com", "/a/b", Some("x=1")));
        let (_, a2, p2, q2) = split_url("http://h:8080?y=2").unwrap();
        assert_eq!((a2, p2, q2), ("h:8080", "/", Some("y=2")));
        assert!(split_url("not a url").is_none());
    }

    #[test]
    fn host_extraction() {
        assert_eq!(host_only("example.com:443"), "example.com");
        assert_eq!(host_only("example.com"), "example.com");
        assert_eq!(host_only("[::1]:8080"), "::1");
        assert_eq!(host_only("[::1]"), "::1");
    }

    #[test]
    fn static_and_text() {
        assert!(is_text_content_type("application/json; charset=utf-8"));
        assert!(is_text_content_type("text/html"));
        assert!(!is_text_content_type("image/png"));
        assert!(is_static_resource("image/png", "/a"));
        assert!(is_static_resource("", "/a/app.js"));
        assert!(!is_static_resource("text/html", "/a/b"));
    }

    #[test]
    fn form_parse() {
        let p = parse_form("q=hello+world&x=%3Cb%3E&flag");
        assert_eq!(p[0].0, "q");
        assert_eq!(p[0].2, "hello world");
        assert_eq!(p[1].2, "<b>");
        assert_eq!(p[2].0, "flag");
        assert_eq!(p[2].2, "");
    }
}
