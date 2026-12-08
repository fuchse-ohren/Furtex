//! WSTG-inspired passive checks.

use crate::types::CaptureRecord;

pub struct WstgFinding {
    pub rule_id: &'static str,
    pub name: &'static str,
    pub severity: &'static str,
    pub wstg_ref: &'static str,
    pub detail: String,
}

const HTML_RULES: &[&str] = &["index of /"];

fn has_header(rec: &CaptureRecord, name: &str) -> bool {
    rec.resp_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case(name))
}

fn headers_named<'a>(rec: &'a CaptureRecord, name: &str) -> Vec<&'a str> {
    rec.resp_headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

fn is_https(rec: &CaptureRecord) -> bool {
    rec.url.starts_with("https://")
}

fn is_html(rec: &CaptureRecord) -> bool {
    rec.content_type
        .as_deref()
        .map(|c| c.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false)
}

/// Evaluate all WSTG rules for one record.
pub fn evaluate(rec: &CaptureRecord) -> Vec<WstgFinding> {
    let mut out = Vec::new();
    let csp = headers_named(rec, "content-security-policy").join(";");
    let html = is_html(rec);
    let success = (200..300).contains(&rec.status);

    if success && html && csp.is_empty() {
        out.push(finding(
            "missing-csp",
            "Content-Security-Policy 未設定",
            "medium",
            "WSTG-CONF-12",
            "HTML 応答に Content-Security-Policy がありません。".to_string(),
        ));
    }
    if is_https(rec) && !has_header(rec, "strict-transport-security") {
        out.push(finding(
            "missing-hsts",
            "HSTS 未設定",
            "low",
            "WSTG-CONF-07",
            "HTTPS 応答に Strict-Transport-Security がありません。".to_string(),
        ));
    }
    if html && !has_header(rec, "x-frame-options") && !csp.to_ascii_lowercase().contains("frame-ancestors") {
        out.push(finding(
            "missing-frame-guard",
            "クリックジャッキング対策なし",
            "low",
            "WSTG-CLNT-09",
            "X-Frame-Options も CSP frame-ancestors もありません。".to_string(),
        ));
    }
    if !has_header(rec, "x-content-type-options") {
        out.push(finding(
            "missing-nosniff",
            "X-Content-Type-Options 未設定",
            "low",
            "WSTG-CONF-07",
            "X-Content-Type-Options: nosniff がありません。".to_string(),
        ));
    }
    let cache_control = headers_named(rec, "cache-control").join(",");
    let set_cookie = !headers_named(rec, "set-cookie").is_empty();
    let sensitive = set_cookie
        || rec
            .resp_body
            .as_deref()
            .map(|b| {
                let b = b.to_ascii_lowercase();
                ["password", "token", "secret", "session"].iter().any(|k| b.contains(k))
            })
            .unwrap_or(false);
    if success && sensitive && !cache_control.to_ascii_lowercase().contains("no-store") {
        out.push(finding(
            "cache-sensitive",
            "機微情報のキャッシュ許可",
            "medium",
            "WSTG-BUSL-06",
            format!("Cache-Control: {}", if cache_control.is_empty() { "(none)" } else { &cache_control }),
        ));
    }

    for cookie in headers_named(rec, "set-cookie") {
        let lower = cookie.to_ascii_lowercase();
        let name = cookie.split('=').next().unwrap_or("").trim();
        if is_https(rec) && !lower.contains("secure") {
            out.push(finding(
                "cookie-secure",
                "Cookie に Secure がない",
                "medium",
                "WSTG-SESS-02",
                format!("Set-Cookie: {}", short(cookie)),
            ));
        }
        if !lower.contains("httponly") {
            out.push(finding(
                "cookie-httponly",
                "Cookie に HttpOnly がない",
                "medium",
                "WSTG-SESS-02",
                format!("Set-Cookie: {}", short(cookie)),
            ));
        }
        if !lower.contains("samesite") && !name.is_empty() {
            out.push(finding(
                "cookie-samesite",
                "Cookie に SameSite がない",
                "low",
                "WSTG-SESS-02",
                format!("Set-Cookie: {}", short(cookie)),
            ));
        }
    }

    if headers_named(rec, "access-control-allow-origin")
        .iter()
        .any(|v| v.trim() == "*")
    {
        out.push(finding(
            "cors-wildcard",
            "CORS ワイルドカード",
            "medium",
            "WSTG-CLNT-11",
            "Access-Control-Allow-Origin: *".to_string(),
        ));
    }

    let body = rec.resp_body.as_deref().unwrap_or("");
    let body_lower = body.to_ascii_lowercase();
    if success && HTML_RULES.iter().any(|n| body_lower.contains(n)) {
        out.push(finding(
            "dir-listing",
            "ディレクトリ一覧",
            "low",
            "WSTG-CONF-04",
            "応答に \"Index of /\" が含まれます。".to_string(),
        ));
    }
    if rec.status >= 500
        || (rec.status == 400
            && ["stack trace", "traceback", "exception", "at line"]
                .iter()
                .any(|n| body_lower.contains(n)))
    {
        out.push(finding(
            "verbose-error",
            "過剰なエラー情報",
            "medium",
            "WSTG-ERRH-01",
            format!("status {} でエラー詳細が返っています。", rec.status),
        ));
    }
    for value in headers_named(rec, "server")
        .into_iter()
        .chain(headers_named(rec, "x-powered-by"))
    {
        if value.chars().any(|c| c.is_ascii_digit()) {
            out.push(finding(
                "version-disclosure",
                "サーババージョン開示",
                "info",
                "WSTG-INFO-02",
                format!("ヘッダ値: {value}"),
            ));
            break;
        }
    }
    out
}

fn finding(
    rule_id: &'static str,
    name: &'static str,
    severity: &'static str,
    wstg_ref: &'static str,
    detail: String,
) -> WstgFinding {
    WstgFinding {
        rule_id,
        name,
        severity,
        wstg_ref,
        detail,
    }
}

fn short(s: &str) -> String {
    s.chars().take(120).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn html_rec() -> CaptureRecord {
        CaptureRecord {
            url: "https://h/p".into(),
            status: 200,
            content_type: Some("text/html".into()),
            resp_headers: vec![("Server".into(), "nginx/1.24".into())],
            resp_body: Some("<html>hello</html>".into()),
            ..Default::default()
        }
    }

    #[test]
    fn detects_missing_headers() {
        let ids: Vec<&str> = evaluate(&html_rec()).iter().map(|f| f.rule_id).collect();
        assert!(ids.contains(&"missing-csp"));
        assert!(ids.contains(&"missing-hsts"));
        assert!(ids.contains(&"missing-frame-guard"));
        assert!(ids.contains(&"missing-nosniff"));
        assert!(ids.contains(&"version-disclosure"));
    }

    #[test]
    fn respects_status_filter() {
        let mut rec = html_rec();
        rec.status = 404;
        let ids: Vec<&str> = evaluate(&rec).iter().map(|f| f.rule_id).collect();
        assert!(!ids.contains(&"missing-csp"));
        assert!(!ids.contains(&"dir-listing"));
    }

    #[test]
    fn cookie_rules() {
        let mut rec = html_rec();
        rec.status = 200;
        rec.resp_headers.push(("Set-Cookie".into(), "sid=1; HttpOnly".into()));
        let ids: Vec<&str> = evaluate(&rec).iter().map(|f| f.rule_id).collect();
        assert!(ids.contains(&"cookie-secure"));
        assert!(ids.contains(&"cookie-samesite"));
        assert!(!ids.contains(&"cookie-httponly"));
    }
}
