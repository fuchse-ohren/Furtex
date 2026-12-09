//! Forced browsing worker: list selection, rate-limited probing, stop rules.

use crate::config::host_allowed;
use crate::prompts;
use crate::seclists;
use crate::state::AppState;
use crate::types::{BrowseRecent, BrowseStatus, BrowseTrigger, CaptureRecord};
use crate::util;
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub async fn run(state: Arc<AppState>, mut rx: tokio::sync::mpsc::Receiver<BrowseTrigger>) {
    while let Some(trigger) = rx.recv().await {
        run_trigger(state.clone(), trigger).await;
    }
}

/// What a probe result means for the stop rules (§9.6).
#[derive(Debug, PartialEq, Eq)]
pub enum StopAction {
    None,
    StopAll,
    StopHost,
}

pub fn stop_action(status: u16, streak: u32, threshold: u32) -> StopAction {
    match status {
        429 => StopAction::StopAll,
        403 if streak >= threshold => StopAction::StopHost,
        _ => StopAction::None,
    }
}

#[derive(Default)]
struct Selection {
    lists: Vec<String>,
    reason: String,
    source: String,
}

async fn run_trigger(state: Arc<AppState>, trigger: BrowseTrigger) {
    let cfg = state.cfg();
    if trigger.host.is_empty() {
        return;
    }
    if !host_allowed(&cfg.browse.allow_hosts, &trigger.host) {
        tracing::info!("forced browse skipped for {}: not in allow_hosts", trigger.host);
        return;
    }
    {
        let mut browse = state.browse.lock().unwrap();
        if !trigger.force && !browse.status.running {
            // Auto trigger: honour the auto_select switch.
            if !cfg.browse.auto_select && !browse.status.running {
                return;
            }
        }
        if browse.stopped && !trigger.force {
            return;
        }
        if trigger.force {
            browse.stopped = false;
            browse.stopped_hosts.clear();
            browse.block_streak.clear();
        }
        if browse.stopped_hosts.contains(&trigger.host) && !trigger.force {
            return;
        }
        browse.status = BrowseStatus {
            running: true,
            auto_select: cfg.browse.auto_select,
            probed: 0,
            found: 0,
            stopped_reason: None,
            recent: Vec::new(),
            selected_lists: Vec::new(),
            selection_reason: None,
            selection_source: None,
        };
    }
    emit_status(&state);
    state.save_browse();

    let selection = select_lists(&state, &trigger).await;
    let candidates = build_candidates(&state, &trigger, &selection.lists, &cfg);
    {
        let mut browse = state.browse.lock().unwrap();
        browse.status.selected_lists = selection.lists.clone();
        browse.status.selection_reason = Some(selection.reason.clone());
        browse.status.selection_source = Some(selection.source.clone());
    }

    let interval = Duration::from_secs_f64(1.0 / cfg.browse.requests_per_sec as f64);
    let semaphore = Arc::new(tokio::sync::Semaphore::new(
        cfg.browse.max_concurrency.max(1),
    ));
    let mut futures = FuturesUnordered::new();
    let mut scheduled = 0usize;

    'outer: for url in candidates {
        if !still_running(&state, &trigger.host) {
            break;
        }
        // Global rate limit across all hosts (one limiter per worker).
        let wait = {
            let now = Instant::now();
            let mut last = state.browse_rate.lock().unwrap();
            let next = *last + interval;
            if next > now {
                *last = next;
                next - now
            } else {
                *last = now;
                Duration::ZERO
            }
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        // Concurrency limit across all hosts.
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => break,
        };
        let state2 = state.clone();
        let url2 = url.clone();
        let cookie = if cfg.browse.inherit_auth {
            state.harvest.lock().unwrap().cookie.clone()
        } else {
            None
        };
        let authorization = if cfg.browse.inherit_auth {
            state.harvest.lock().unwrap().authorization.clone()
        } else {
            None
        };
        let cap = cfg.capture.text_body_bytes;
        scheduled += 1;
        state.browse.lock().unwrap().probed.insert(url.clone());
        futures.push(tokio::spawn(async move {
            let _permit = permit;
            probe(&state2, &url2, cookie, authorization, cap).await
        }));
        if scheduled >= cfg.browse.max_candidates {
            break 'outer;
        }
    }

    let mut since_emit = Instant::now();
    while let Some(joined) = futures.next().await {
        if let Ok(Outcome { url, status }) = joined {
            let mut browse = state.browse.lock().unwrap();
            browse.status.probed += 1;
            if browse.status.recent.len() >= 50 {
                browse.status.recent.remove(0);
            }
            let discovery = match status {
                301 | 302 | 307 | 308 => Some("redirect"),
                401 | 403 => Some("forbidden"),
                200..=299 => Some("folder"),
                _ => None,
            };
            browse.status.recent.push(BrowseRecent {
                url: url.clone(),
                status,
                discovery: discovery.map(|d| d.to_string()),
            });
            drop(browse);

            if status == 429 {
                let mut browse = state.browse.lock().unwrap();
                browse.stopped = true;
                browse.status.stopped_reason = Some("429 Too Many Requests - 停止".to_string());
            } else if status == 403 {
                let (streak, action) = {
                    let mut browse = state.browse.lock().unwrap();
                    let entry = browse.block_streak.entry(trigger.host.clone()).or_insert(0);
                    *entry += 1;
                    let streak = *entry;
                    (
                        streak,
                        stop_action(status, streak, cfg.browse.stop_after_block_streak),
                    )
                };
                if action == StopAction::StopHost {
                    let mut browse = state.browse.lock().unwrap();
                    browse.stopped_hosts.insert(trigger.host.clone());
                    browse.status.stopped_reason = Some(format!(
                        "403 が {streak} 回連続したため {} を停止",
                        trigger.host
                    ));
                }
            } else {
                state
                    .browse
                    .lock()
                    .unwrap()
                    .block_streak
                    .insert(trigger.host.clone(), 0);
            }
        }
        if since_emit.elapsed() >= Duration::from_secs(2) {
            emit_status(&state);
            since_emit = Instant::now();
        }
        if !still_running(&state, &trigger.host) {
            break;
        }
    }

    {
        let mut browse = state.browse.lock().unwrap();
        browse.status.running = false;
    }
    emit_status(&state);
    state.save_browse();
}

struct Outcome {
    url: String,
    status: u16,
}

async fn probe(
    state: &Arc<AppState>,
    url: &str,
    cookie: Option<String>,
    authorization: Option<String>,
    cap: usize,
) -> Outcome {
    let started = Instant::now();
    let mut req = state
        .browse_http
        .get(url)
        .timeout(Duration::from_secs(20));
    if let Some(cookie) = cookie.clone() {
        req = req.header("cookie", cookie);
    }
    if let Some(auth) = authorization.clone() {
        req = req.header("authorization", auth);
    }
    req = req.header("user-agent", "Furtex-Inspector/0.2");
    match req.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let headers: Vec<(String, String)> = resp
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();
            let content_type = util::header(&headers, "content-type").map(str::to_string);
            let http_version = format!("{:?}", resp.version());
            let body = resp.bytes().await.unwrap_or_default();
            let total = body.len() as u64;
            let content_encoding = util::header(&headers, "content-encoding").map(str::to_string);
            let is_text = content_type
                .as_deref()
                .map(util::is_text_content_type)
                .unwrap_or(false);
            let raw_cap = cap.saturating_mul(8).max(cap);
            let raw_capped = body.len() > raw_cap;
            let raw = &body[..body.len().min(raw_cap)];
            let (text, truncated) = if is_text && !raw.is_empty() {
                crate::proxy::process_body(raw, content_encoding.as_deref(), cap, raw_capped)
            } else {
                (None, false)
            };
            let mut req_headers: Vec<(String, String)> =
                vec![("user-agent".to_string(), "Furtex-Inspector/0.2".to_string())];
            if let Some(cookie) = &cookie {
                req_headers.push(("cookie".to_string(), cookie.clone()));
            }
            if let Some(auth) = &authorization {
                req_headers.push(("authorization".to_string(), auth.clone()));
            }
            let (scheme, authority, path, query) =
                util::split_url(url).unwrap_or(("http", "", "/", None));
            let _ = scheme;
            let is_static = util::is_static_resource(content_type.as_deref().unwrap_or(""), path);
            let record = CaptureRecord {
                id: 0,
                ts: util::now_ms(),
                method: "GET".to_string(),
                url: url.to_string(),
                // Sitemap groups by host name; the port stays in the URL.
                host: util::host_only(authority).to_string(),
                path: path.to_string(),
                query: query.map(str::to_string),
                req_headers,
                status,
                resp_headers: headers,
                resp_body: text,
                resp_body_truncated: truncated,
                latency_ms: started.elapsed().as_millis() as u64,
                content_type: content_type.clone(),
                is_static,
                browse: true,
                resp_body_kind: Some(if is_text { "text".into() } else { "binary".into() }),
                resp_body_size: total,
                resp_body_mime: content_type,
                http_version: Some(http_version),
                ..Default::default()
            };
            state.dispatch_record(record);
            Outcome {
                url: url.to_string(),
                status,
            }
        }
        Err(e) => {
            tracing::debug!("probe {url} failed: {e}");
            Outcome {
                url: url.to_string(),
                status: 0,
            }
        }
    }
}

fn still_running(state: &Arc<AppState>, host: &str) -> bool {
    let browse = state.browse.lock().unwrap();
    !browse.stopped && !browse.stopped_hosts.contains(host)
}

fn emit_status(state: &Arc<AppState>) {
    let status = state.browse.lock().unwrap().status.clone();
    state.emit(crate::types::AppEvent::Browse(status));
}

fn build_candidates(
    state: &Arc<AppState>,
    trigger: &BrowseTrigger,
    lists: &[String],
    cfg: &crate::config::Config,
) -> Vec<String> {
    let data_dir = state.data_dir.clone();
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let folders: Vec<String> = lists
        .iter()
        .flat_map(|id| seclists::load_folders(&data_dir, id))
        .collect();
    let deny = state.deny.read().unwrap();
    'outer: for root in &trigger.roots {
        let root = if root.ends_with('/') {
            root.clone()
        } else {
            format!("{root}/")
        };
        for folder in &folders {
            let path = format!("{root}{folder}");
            let url = format!("{}://{}{}", trigger.scheme, trigger.host, path);
            if !seen.insert(url.clone()) {
                continue;
            }
            if deny.check(&url, &trigger.host, &path).is_some() {
                continue;
            }
            let already = state.browse.lock().unwrap().probed.contains(&url);
            if already {
                continue;
            }
            out.push(url);
            if out.len() >= cfg.browse.max_candidates {
                break 'outer;
            }
        }
    }
    out
}

async fn select_lists(state: &Arc<AppState>, trigger: &BrowseTrigger) -> Selection {
    let cfg = state.cfg();
    let cache_key = format!(
        "{}|{}",
        trigger.host,
        trigger.fingerprint.cms.to_ascii_lowercase()
    );
    if let Some((lists, reason, source)) = state
        .browse
        .lock()
        .unwrap()
        .selection_cache
        .get(&cache_key)
        .cloned()
    {
        return Selection {
            lists,
            reason,
            source,
        };
    }
    if cfg.browse.use_llm_selection && state.llm_enabled() {
        if let Some(sel) = llm_select(state, trigger).await {
            state.browse.lock().unwrap().selection_cache.insert(
                cache_key,
                (sel.lists.clone(), sel.reason.clone(), sel.source.clone()),
            );
            return sel;
        }
        tracing::warn!(
            "LLM list selection failed; using heuristic for {}",
            trigger.host
        );
    }
    let lists = seclists::heuristic_lists(&trigger.fingerprint);
    Selection {
        lists,
        reason: "サーバ/CMS のフィンガープリントからのヒューリスティック選定".to_string(),
        source: "heuristic".to_string(),
    }
}

async fn llm_select(state: &Arc<AppState>, trigger: &BrowseTrigger) -> Option<Selection> {
    let prompts = state.prompts.read().unwrap().clone();
    let catalog = seclists::catalog(&state.data_dir);
    let roots = trigger.roots.join(", ");
    let cookies = trigger.fingerprint.cookies.join(", ");
    let user = prompts::render(
        &prompts.browse_user,
        &[
            ("catalog", &catalog),
            ("scheme", &trigger.scheme),
            ("host", &trigger.host),
            ("server", &trigger.fingerprint.server),
            ("powered_by", &trigger.fingerprint.powered_by),
            ("cms", &trigger.fingerprint.cms),
            ("cookies", &cookies),
            ("roots", &roots),
            ("context", &context_summary(state)),
        ],
    );
    let (base, key, model) = state.llm_params();
    let reply = crate::llm::oneshot(
        &state.llm_http,
        &base,
        &key,
        &model,
        &prompts.browse_system,
        &user,
    )
    .await
    .ok()?;
    let parsed = crate::llm::parse_json(&reply)?;
    let mut lists = Vec::new();
    if let Some(items) = parsed["lists"].as_array() {
        for item in items {
            if let Some(id) = item.as_str() {
                if seclists::LISTS.iter().any(|l| l.id == id) && !lists.contains(&id.to_string()) {
                    lists.push(id.to_string());
                }
            }
        }
    }
    if lists.is_empty() {
        return None;
    }
    Some(Selection {
        lists,
        reason: crate::llm::text_field(&parsed, "reason"),
        source: "llm".to_string(),
    })
}

fn context_summary(state: &Arc<AppState>) -> String {
    let notes = state.notes.read().unwrap();
    let map = state.sitemap.read().unwrap();
    let mut out = String::new();
    for (host, node) in map.iter() {
        out.push_str(&format!("- {host}: {}\n", node.children.len()));
    }
    for n in notes.iter().filter(|n| n.kind == "site").take(5) {
        out.push_str(&format!(
            "- {}{}: {}\n",
            n.title,
            crate::llm::fp_mark(n.false_positive),
            n.body
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_rules() {
        assert_eq!(stop_action(429, 0, 10), StopAction::StopAll);
        assert_eq!(stop_action(403, 9, 10), StopAction::None);
        assert_eq!(stop_action(403, 10, 10), StopAction::StopHost);
        assert_eq!(stop_action(404, 10, 10), StopAction::None);
        assert_eq!(stop_action(200, 0, 10), StopAction::None);
    }

    #[test]
    fn starter_lists_exist() {
        let dir = std::env::temp_dir().join(format!("furtex-browse-{}", crate::auth::random_id()));
        std::fs::create_dir_all(&dir).unwrap();
        seclists::ensure_lists(&dir);
        for id in ["quickhits", "common"] {
            assert!(
                !seclists::load_folders(&dir, id).is_empty(),
                "{id} list loads"
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
