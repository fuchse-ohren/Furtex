//! Analysis worker: enrichment, sitemap, notes, alerts and LLM triggers.

pub mod fingerprint;
pub mod reflection;
pub mod tokens;
pub mod wstg;

use crate::state::{AppState, RING_MAX};
use crate::types::{
    AppEvent, BrowseTrigger, CaptureRecord, LlmTask, MagicHit, SitemapNode,
};
use crate::util;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

pub async fn run(state: Arc<AppState>, mut rx: tokio::sync::mpsc::Receiver<CaptureRecord>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            maybe = rx.recv() => match maybe {
                Some(rec) => process(&state, rec),
                None => break,
            },
            _ = ticker.tick() => state.flush_dirty(),
        }
    }
    state.flush_dirty();
}

/// Dedupe key for page analysis: the method plus the URL without its query.
/// A GET and a POST on the same path are different pages (e.g. form vs. submit).
pub fn page_dedupe_key(method: &str, page_key: &str) -> String {
    format!("{method}|{page_key}")
}

fn process(state: &Arc<AppState>, mut rec: CaptureRecord) {
    let cfg = state.cfg();

    rec.params = reflection::extract_params(&rec, cfg.analysis.json_params);

    // Remember the most recent credentials for forced browsing.
    if let Some(cookie) = util::header(&rec.req_headers, "cookie") {
        state.harvest.lock().unwrap().cookie = Some(cookie.to_string());
    }
    if let Some(auth) = util::header(&rec.req_headers, "authorization") {
        state.harvest.lock().unwrap().authorization = Some(auth.to_string());
    }

    // Reflection detection (§8.2).
    let page_key = rec.page_key();
    if let Some((param, snippet)) = reflection::reflection_candidate(
        &rec,
        cfg.analysis.reflect_min_len,
        cfg.analysis.reflect_max_occurrences,
    ) {
        rec.reflection = Some(crate::types::ReflectionInfo {
            param: param.name.clone(),
            snippet,
            analyzed: false,
        });
        if cfg.analysis.reflect_llm && state.llm_enabled() {
            let first_time = {
                let mut analysis = state.analysis.lock().unwrap();
                analysis.analyzed_pages.insert(page_key.clone())
            };
            if first_time {
                state.emit(AppEvent::Reflection {
                    page_key: page_key.clone(),
                    state: "queued".to_string(),
                });
                let task = LlmTask::Reflection {
                    page_key: page_key.clone(),
                    url: rec.url.clone(),
                    content_type: rec.content_type.clone().unwrap_or_default(),
                    param_name: param.name,
                    param_value: param.value,
                    snippet: rec.reflection.as_ref().map(|r| r.snippet.clone()).unwrap_or_default(),
                };
                if state.reflect_tx.try_send(task).is_err() {
                    state.count_dropped();
                    state.emit(AppEvent::Reflection {
                        page_key: page_key.clone(),
                        state: "dropped".to_string(),
                    });
                }
            }
        }
    }

    // Magic word detection (§8.3).
    detect_magic(state, &rec, &cfg);

    // Page (text/html) analysis (§8.4).
    if !rec.browse
        && rec.status == 200
        && rec
            .content_type
            .as_deref()
            .map(|c| c.to_ascii_lowercase().contains("text/html"))
            .unwrap_or(false)
        && cfg.analysis.page_llm
        && state.llm_enabled()
        && (cfg.analysis.page_llm_max == 0
            || state.analysis.lock().unwrap().page_analysis_count
                < cfg.analysis.page_llm_max as u64)
    {
        let dedupe_key = page_dedupe_key(&rec.method, &page_key);
        let first_time = {
            let mut analysis = state.analysis.lock().unwrap();
            analysis.analyzed_html_pages.insert(dedupe_key)
        };
        if first_time {
            state.analysis.lock().unwrap().page_analysis_count += 1;
            state.dirty.lock().unwrap().analysis = true;
            let body = rec.resp_body.as_deref().unwrap_or("");
            let task = LlmTask::Page {
                page_key: page_key.clone(),
                method: rec.method.clone(),
                url: rec.url.clone(),
                title: fingerprint::extract_title(body),
                snippet: reflection::page_material(&rec),
            };
            if state.reflect_tx.try_send(task).is_err() {
                state.count_dropped();
            }
        }
    }

    // Site note per host, once two observed records exist (§8.5).
    if !rec.browse {
        let generate = {
            let mut analysis = state.analysis.lock().unwrap();
            let count = analysis.site_counts.entry(rec.host.clone()).or_insert(0);
            *count += 1;
            *count >= 2 && analysis.dedupe.insert(format!("site:{}", rec.host))
        };
        if generate {
            site_note(state, &rec);
            state.dirty.lock().unwrap().analysis = true;
        }
    }

    // Token observation (§8.6).
    let token_notes = {
        let mut analysis = state.analysis.lock().unwrap();
        let mut cookie_last = state.cookie_last.lock().unwrap();
        tokens::observe(&rec, &mut analysis.dedupe, &mut cookie_last)
    };
    if !token_notes.is_empty() {
        state.dirty.lock().unwrap().analysis = true;
        for n in token_notes {
            state.add_note("token", n.title, n.body, Some(rec.url.clone()));
        }
    }

    // WSTG + custom alerts (§8.7).
    if cfg.analysis.alert_status_codes.matches(rec.status) {
        for f in wstg::evaluate(&rec) {
            state.upsert_alert(f.rule_id, f.name, f.severity, f.wstg_ref, &page_key, &rec.url, &f.detail);
        }
    }
    let custom_hits = {
        let alerts = state.custom_alerts.read().unwrap();
        alerts
            .evaluate(&rec)
            .into_iter()
            .map(|h| {
                (
                    h.rule.id.clone(),
                    h.rule.name.clone(),
                    h.rule.severity.clone(),
                    h.rule.wstg_ref.clone(),
                    h.matched,
                )
            })
            .collect::<Vec<_>>()
    };
    for (rule_id, name, severity, wstg_ref, matched) in custom_hits {
        state.upsert_alert(&rule_id, &name, &severity, &wstg_ref, &page_key, &rec.url, &matched);
    }

    // Sitemap and browse triggers (§8.8, §8.9).
    sitemap_update(state, &rec);
    if !rec.browse && rec.denied.is_none() && !rec.is_static {
        maybe_trigger_browse(state, &rec);
    }

    // Persist and publish.
    {
        let store = state.store.lock().unwrap();
        store.append_jsonl("traffic/capture.jsonl", &rec);
    }
    {
        let mut ring = state.ring.write().unwrap();
        ring.push_back(rec.clone());
        while ring.len() > RING_MAX {
            ring.pop_front();
        }
    }
    state.emit(AppEvent::Capture(crate::types::CaptureSummary::from(&rec)));
}

fn site_note(state: &Arc<AppState>, rec: &CaptureRecord) {
    let fp = util::fingerprint(rec);
    let body = rec.resp_body.as_deref().unwrap_or("");
    let title = fingerprint::extract_title(body);
    let inputs = fingerprint::extract_form_inputs(body);
    let markdown = format!(
        "### {}\n\n- Server: {}\n- X-Powered-By: {}\n- CMS: {}\n- Cookie: {}\n- title: {}\n- 入力: {}\n",
        rec.host,
        if fp.server.is_empty() { "-" } else { &fp.server },
        if fp.powered_by.is_empty() { "-" } else { &fp.powered_by },
        if fp.cms.is_empty() { "-" } else { &fp.cms },
        if fp.cookies.is_empty() {
            "-".to_string()
        } else {
            fp.cookies.join(", ")
        },
        if title.is_empty() { "-" } else { &title },
        if inputs.is_empty() {
            "-".to_string()
        } else {
            inputs.join(", ")
        }
    );
    state.add_note("site", rec.host.clone(), markdown, Some(rec.url.clone()));
}

fn detect_magic(state: &Arc<AppState>, rec: &CaptureRecord, _cfg: &crate::config::Config) {
    let words: Vec<crate::types::MagicWord> = state
        .magic
        .read()
        .unwrap()
        .iter()
        .filter(|w| magic_active(w, rec.ts))
        .cloned()
        .collect();
    if words.is_empty() {
        return;
    }
    let body = rec.resp_body.as_deref().unwrap_or("");
    let resp_headers = format!(
        "{}\n{}",
        util::headers_to_text(&rec.resp_headers),
        util::headers_to_text(&rec.resp_headers)
    );
    let req_headers = util::headers_to_text(&rec.req_headers);
    let req_body = rec.req_body.as_deref().unwrap_or("");

    for word in words {
        let mut location = None;
        if body.contains(&word.value) {
            location = Some("response_body");
        } else if resp_headers.contains(&word.value) {
            location = Some("response_header");
        } else if rec.url.contains(&word.value) {
            location = Some("url");
        } else if req_headers.contains(&word.value) {
            location = Some("request_header");
        } else if req_body.contains(&word.value) {
            location = Some("request_body");
        }
        let Some(location) = location else { continue };
        if location.starts_with("request_") || location == "url" {
            state
                .magic_inputs
                .lock()
                .unwrap()
                .entry(word.id)
                .or_insert_with(|| rec.url.clone());
        }
        let already = {
            let hits = state.magic_hits.read().unwrap();
            hits.iter().any(|h| h.word_id == word.id && h.url == rec.url)
        };
        if already {
            continue;
        }
        let hit = MagicHit {
            id: state.next_id("magic_hit"),
            ts: util::now_ms(),
            word_id: word.id,
            value: word.value.clone(),
            kind: word.kind.clone(),
            url: rec.url.clone(),
            host: rec.host.clone(),
            location: location.to_string(),
        };
        {
            let store = state.store.lock().unwrap();
            store.append_jsonl("magic_hits.jsonl", &hit);
        }
        state.magic_hits.write().unwrap().push(hit.clone());
        state.emit(AppEvent::Magic {
            word_id: word.id,
            url: rec.url.clone(),
            location: location.to_string(),
        });

        let input_url = state
            .magic_inputs
            .lock()
            .unwrap()
            .get(&word.id)
            .cloned()
            .unwrap_or_else(|| rec.url.clone());
        if state.llm_enabled() {
            let snippet = if body.is_empty() {
                String::new()
            } else {
                reflection::around_snippet(body, &word.value).unwrap_or_default()
            };
            let task = LlmTask::Magic {
                word_id: word.id,
                value: word.value.clone(),
                kind: word.kind.clone(),
                location: location.to_string(),
                input_url,
                detect_url: rec.url.clone(),
                method: rec.method.clone(),
                status: rec.status,
                req_headers: rec.req_headers.clone(),
                resp_headers: rec.resp_headers.clone(),
                snippet,
            };
            if state.reflect_tx.try_send(task).is_err() {
                state.count_dropped();
            }
        } else {
            state.add_note(
                "magic",
                rec.url.clone(),
                format!(
                    "### マジックワード検出\n\n- 値: `{}`\n- 入力 URL: {}\n- 検出 URL: {}\n- 位置: {}\n",
                    word.value, input_url, rec.url, location
                ),
                Some(rec.url.clone()),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Sitemap
// ---------------------------------------------------------------------------

/// Status-code classification for forced browsing discoveries (§9.5).
pub fn classify(rec: &CaptureRecord) -> Option<&'static str> {
    let location = util::header(&rec.resp_headers, "location").unwrap_or("");
    match rec.status {
        301 | 302 | 307 | 308 if location.ends_with('/') => Some("folder"),
        301 | 302 | 307 | 308 => Some("redirect"),
        401 | 403 => Some("forbidden"),
        200..=299 if rec
            .resp_body
            .as_deref()
            .map(|b| b.to_ascii_lowercase().contains("index of /"))
            .unwrap_or(false) =>
        {
            Some("listing")
        }
        200..=299 => Some("folder"),
        404 => None,
        _ => Some("other"),
    }
}

fn sitemap_node<'a>(
    map: &'a mut HashMap<String, SitemapNode>,
    host: &str,
) -> &'a mut SitemapNode {
    map.entry(host.to_string()).or_insert_with(|| SitemapNode {
        name: host.to_string(),
        path: "/".to_string(),
        ..Default::default()
    })
}

/// Insert `path` under `host`, creating intermediate nodes.
pub fn sitemap_apply(
    map: &mut HashMap<String, SitemapNode>,
    host: &str,
    path: &str,
    origin: &str,
    discovery: Option<&str>,
    hits: u64,
) {
    let root = sitemap_node(map, host);
    let mut node = root;
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        node.hits += hits;
        if origin == "observed" {
            node.origin = "observed".to_string();
        }
        return;
    }
    let mut current_path = String::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() {
            continue;
        }
        current_path.push('/');
        current_path.push_str(segment);
        let idx = match node.children.iter().position(|c| c.name == segment) {
            Some(i) => i,
            None => {
                node.children.push(SitemapNode {
                    name: segment.to_string(),
                    path: current_path.clone(),
                    ..Default::default()
                });
                node.children.len() - 1
            }
        };
        node = &mut node.children[idx];
    }
    node.hits += hits;
    if origin == "observed" || node.origin.is_empty() {
        node.origin = origin.to_string();
    }
    if let Some(d) = discovery {
        node.discovery = Some(d.to_string());
    }
}

fn sitemap_update(state: &Arc<AppState>, rec: &CaptureRecord) {
    let discovery = if rec.browse { classify(rec) } else { None };
    if rec.browse {
        if discovery.is_none() {
            // 404: the path does not exist, nothing to add to the sitemap.
            return;
        }
        state.browse.lock().unwrap().status.found += 1;
    }
    let origin = if rec.browse { "discovered" } else { "observed" };
    {
        let mut map = state.sitemap.write().unwrap();
        sitemap_apply(
            &mut map,
            &rec.host,
            &rec.path,
            origin,
            discovery,
            1,
        );
    }
    state.dirty.lock().unwrap().sitemap = true;
}

// ---------------------------------------------------------------------------
// Forced browse triggers
// ---------------------------------------------------------------------------

fn maybe_trigger_browse(state: &Arc<AppState>, rec: &CaptureRecord) {
    if rec.host.is_empty() {
        return;
    }
    // Forced browsing addresses the authority, so the port is preserved.
    let (scheme, authority) = util::split_url(&rec.url)
        .map(|(s, a, _, _)| (s.to_string(), a.to_string()))
        .unwrap_or_else(|| ("https".to_string(), rec.host.clone()));
    let folder = reflection::folder_for(&rec.path);
    let cfg = state.cfg();
    let mut roots: Vec<String> = Vec::new();
    let mut should_trigger = false;
    {
        let mut analysis = state.analysis.lock().unwrap();
        let folders = analysis.folders.entry(authority.clone()).or_default();
        if folders.is_empty() {
            folders.push("/".to_string());
            should_trigger = true;
        }
        if !folders.contains(&folder) {
            folders.push(folder.clone());
            should_trigger = true;
        }
        folders.sort();
        folders.dedup();
        for f in folders.iter().filter(|f| *f != "/").take(8) {
            roots.push(normalize_root(f));
        }
        roots.insert(0, "/".to_string());
    }
    if !should_trigger {
        return;
    }
    if !crate::config::host_allowed(&cfg.browse.allow_hosts, &authority) {
        return;
    }
    let trigger = BrowseTrigger {
        host: authority,
        scheme,
        roots,
        fingerprint: util::fingerprint(rec),
        force: false,
    };
    if state.browse_tx.try_send(trigger).is_err() {
        state.count_dropped();
    }
}

fn normalize_root(folder: &str) -> String {
    if folder.ends_with('/') {
        folder.to_string()
    } else {
        format!("{folder}/")
    }
}

/// Magic words only scan records captured after they were generated (§7.6).
pub fn magic_active(word: &crate::types::MagicWord, rec_ts: i64) -> bool {
    word.enabled && rec_ts >= word.apply_from
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::CaptureRecord;

    #[test]
    fn sitemap_builds_nested_tree() {
        let mut map = HashMap::new();
        sitemap_apply(&mut map, "h", "/a/b/c", "observed", None, 1);
        sitemap_apply(&mut map, "h", "/a/b/c", "observed", None, 1);
        sitemap_apply(&mut map, "h", "/a/d", "discovered", Some("folder"), 0);
        let root = &map["h"];
        assert_eq!(root.children.len(), 1);
        let a = &root.children[0];
        assert_eq!(a.name, "a");
        assert_eq!(a.children.len(), 2);
        let b = &a.children[0];
        let c = &b.children[0];
        assert_eq!(c.path, "/a/b/c");
        assert_eq!(c.hits, 2);
        let d = &a.children[1];
        assert_eq!(d.origin, "discovered");
        assert_eq!(d.discovery.as_deref(), Some("folder"));
    }

    #[test]
    fn browse_classification() {
        let base = CaptureRecord::default();
        let check = |status: u16, location: &str, body: &str| {
            let mut rec = base.clone();
            rec.status = status;
            if !location.is_empty() {
                rec.resp_headers = vec![("Location".into(), location.into())];
            }
            rec.resp_body = Some(body.to_string());
            classify(&rec)
        };
        assert_eq!(check(301, "/x/", ""), Some("folder"));
        assert_eq!(check(302, "/x", ""), Some("redirect"));
        assert_eq!(check(403, "", ""), Some("forbidden"));
        assert_eq!(check(200, "", "<title>Index of /</title>"), Some("listing"));
        assert_eq!(check(200, "", "ok"), Some("folder"));
        assert_eq!(check(404, "", ""), None);
        assert_eq!(check(418, "", ""), Some("other"));
    }

    #[test]
    fn root_normalisation() {
        assert_eq!(normalize_root("/a"), "/a/");
        assert_eq!(normalize_root("/a/"), "/a/");
    }

    #[test]
    fn magic_apply_from_boundary() {
        let mut word = crate::types::MagicWord {
            enabled: true,
            apply_from: 1000,
            ..Default::default()
        };
        assert!(!magic_active(&word, 999), "records before generation are ignored");
        assert!(magic_active(&word, 1000));
        assert!(magic_active(&word, 1001));
        word.enabled = false;
        assert!(!magic_active(&word, 5000));
    }

    #[test]
    fn page_dedupe_separates_methods() {
        let get = page_dedupe_key("GET", "https://h/login");
        let post = page_dedupe_key("POST", "https://h/login");
        assert_eq!(get, "GET|https://h/login");
        assert_ne!(get, post, "GET and POST on the same URL are different pages");
        assert_eq!(get, page_dedupe_key("GET", "https://h/login"));
    }
}
