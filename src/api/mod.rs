//! Admin API, WebSocket event feed, SSE chat and embedded UI.

use crate::auth::random_id;
use crate::llm::{self, LlmMessage};
use crate::state::AppState;
use crate::types::{
    AppEvent, BrowseTrigger, CaptureSummary, ChatMsg, ChatRequest, ChatSession, LlmTask, MagicWord,
};
use crate::util;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use rust_embed::RustEmbed;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

#[derive(RustEmbed)]
#[folder = "ui/"]
struct UiAssets;

#[derive(RustEmbed)]
#[folder = "assets/brand/"]
struct BrandAssets;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/assets/{*path}", get(asset))
        .route("/assets/brand/{*path}", get(brand_asset))
        .route("/api/session", post(create_session))
        .route("/api/events", get(events))
        .route("/api/state", get(state_info))
        .route("/api/projects", get(list_projects).post(create_project))
        .route("/api/projects/active", post(switch_project))
        .route("/api/traffic", get(traffic))
        .route("/api/traffic/{id}", get(traffic_detail))
        .route("/api/sitemap", get(sitemap))
        .route("/api/notes", get(list_notes).post(add_note))
        .route("/api/notes/{id}", delete(delete_note))
        .route("/api/notes/{id}/fp", post(note_fp))
        .route("/api/alerts", get(list_alerts))
        .route("/api/alerts/fp", post(alert_fp))
        .route("/api/rules/deny", get(get_deny).put(put_deny))
        .route("/api/rules/alerts", get(get_alerts).put(put_alerts))
        .route(
            "/api/rules/prompts",
            get(get_prompts).put(put_prompts),
        )
        .route("/api/rules/prompts/reset", post(reset_prompts))
        .route("/api/browse/status", get(browse_status))
        .route("/api/browse/stop", post(browse_stop))
        .route("/api/browse/run", post(browse_run))
        .route("/api/reflect/reanalyze", post(reflect_reanalyze))
        .route("/api/analysis/page", post(analyze_page))
        .route("/api/analysis/page-limit/reset", post(page_limit_reset))
        .route("/api/ca", get(ca_info))
        .route("/api/llm/test", post(llm_test))
        .route("/api/chat", post(chat).delete(clear_chat))
        .route("/api/chat/history", get(chat_history))
        .route(
            "/api/chat/sessions",
            get(chat_sessions).post(create_chat_session),
        )
        .route("/api/chat/sessions/{id}", delete(delete_chat_session))
        .route("/api/magic", get(list_magic).post(create_magic))
        .route("/api/magic/{id}", delete(delete_magic).post(toggle_magic))
        .route("/api/storage", get(storage))
        .route("/api/storage/open", post(storage_open))
        .layer(middleware::from_fn_with_state(state.clone(), require_auth))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Auth + static assets
// ---------------------------------------------------------------------------

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"ok": false, "detail": "unauthorized"})),
    )
        .into_response()
}

async fn require_auth(
    State(state): State<Arc<AppState>>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    if path == "/" || path.starts_with("/assets") || path == "/api/session" || path == "/api/events"
    {
        return next.run(req).await;
    }
    let ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|sid| state.auth.is_session(sid.trim()))
        .unwrap_or(false);
    if ok {
        next.run(req).await
    } else {
        unauthorized()
    }
}

fn mime_for(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()) {
        Some(e) if e == "html" || e == "htm" => "text/html; charset=utf-8",
        Some(e) if e == "js" => "application/javascript; charset=utf-8",
        Some(e) if e == "css" => "text/css; charset=utf-8",
        Some(e) if e == "svg" => "image/svg+xml",
        Some(e) if e == "png" => "image/png",
        Some(e) if e == "ico" => "image/x-icon",
        Some(e) if e == "json" => "application/json",
        Some(e) if e == "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

async fn index() -> Response {
    match UiAssets::get("index.html") {
        Some(f) => (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            f.data.to_vec(),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "UI not embedded").into_response(),
    }
}

async fn asset(Path(path): Path<String>) -> Response {
    match UiAssets::get(&path) {
        Some(f) => (
            [(header::CONTENT_TYPE, mime_for(&path))],
            f.data.to_vec(),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn brand_asset(Path(path): Path<String>) -> Response {
    match BrandAssets::get(&path) {
        Some(f) => (
            [(header::CONTENT_TYPE, mime_for(&path))],
            f.data.to_vec(),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct TokenBody {
    token: String,
}

async fn create_session(
    State(state): State<Arc<AppState>>,
    Json(body): Json<TokenBody>,
) -> Response {
    match state.auth.exchange(body.token.trim()) {
        Some(session) => Json(json!({ "session": session })).into_response(),
        None => (
            StatusCode::UNAUTHORIZED,
            Json(json!({"ok": false, "detail": "ワンタイムトークンが無効または期限切れです"})),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// State / projects
// ---------------------------------------------------------------------------

async fn state_info(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.cfg();
    let (projects, active) = state.projects();
    let (used, limit) = state.page_analysis_stats();
    let key = state.llm_key.read().unwrap().clone().unwrap_or_default();
    let tail = if key.len() > 4 { &key[key.len() - 4..] } else { "" };
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "proxy_port": cfg.proxy_port,
        "ui_port": cfg.ui_port,
        "project": active,
        "projects": projects,
        "llm": {
            "enabled": state.llm_enabled(),
            "base_url": cfg.llm.base_url,
            "model": cfg.llm.model,
            "key_tail": tail,
        },
        "rules": {
            "deny": state.deny.read().unwrap().len(),
            "alerts": state.custom_alerts.read().unwrap().len(),
        },
        "ca": { "path": state.ca.dir().join("ca.cert.pem").display().to_string() },
        "dropped": state.dropped.load(std::sync::atomic::Ordering::Relaxed),
        "page_analysis": { "used": used, "limit": limit },
    }))
    .into_response()
}

async fn list_projects(State(state): State<Arc<AppState>>) -> Response {
    let (projects, active) = state.projects();
    Json(json!({ "projects": projects, "active": active })).into_response()
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

async fn create_project(State(state): State<Arc<AppState>>, Json(body): Json<NameBody>) -> Response {
    match state.create_project(body.name.trim()) {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "detail": format!("{e}")})),
        )
            .into_response(),
    }
}

async fn switch_project(State(state): State<Arc<AppState>>, Json(body): Json<NameBody>) -> Response {
    match state.switch_project(body.name.trim()) {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "detail": format!("{e}")})),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Traffic / sitemap
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct TrafficQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    contains: Option<String>,
    #[serde(default)]
    hide_static: Option<bool>,
    #[serde(default)]
    browse_only: Option<bool>,
    #[serde(default)]
    exclude_browse: Option<bool>,
}

async fn traffic(State(state): State<Arc<AppState>>, Query(q): Query<TrafficQuery>) -> Response {
    let hide_static = q
        .hide_static
        .unwrap_or(state.cfg().capture.hide_static);
    let limit = q.limit.unwrap_or(200).min(2000);
    let offset = q.offset.unwrap_or(0);
    let host = q.host.unwrap_or_default().to_ascii_lowercase();
    let contains = q.contains.unwrap_or_default().to_ascii_lowercase();
    let ring = state.ring.read().unwrap();
    let mut items: Vec<CaptureSummary> = ring
        .iter()
        .rev()
        .filter(|r| {
            if hide_static && r.is_static {
                return false;
            }
            if q.browse_only.unwrap_or(false) && !r.browse {
                return false;
            }
            if q.exclude_browse.unwrap_or(false) && r.browse {
                return false;
            }
            if !host.is_empty() && !r.host.to_ascii_lowercase().contains(&host) {
                return false;
            }
            if !contains.is_empty() && !r.url.to_ascii_lowercase().contains(&contains) {
                return false;
            }
            true
        })
        .map(CaptureSummary::from)
        .collect();
    let total = items.len();
    items = items.into_iter().skip(offset).take(limit).collect();
    Json(json!({ "items": items, "total": total })).into_response()
}

async fn traffic_detail(State(state): State<Arc<AppState>>, Path(id): Path<u64>) -> Response {
    let ring = state.ring.read().unwrap();
    match ring.iter().find(|r| r.id == id) {
        Some(rec) => Json(rec.clone()).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "detail": "record not found"})),
        )
            .into_response(),
    }
}

async fn sitemap(State(state): State<Arc<AppState>>) -> Response {
    let map = state.sitemap.read().unwrap().clone();
    Json(json!({ "hosts": map })).into_response()
}

// ---------------------------------------------------------------------------
// Notes
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct NotesQuery {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    include_fp: Option<bool>,
}

async fn list_notes(State(state): State<Arc<AppState>>, Query(q): Query<NotesQuery>) -> Response {
    let include_fp = q.include_fp.unwrap_or(false);
    let notes = state.notes.read().unwrap();
    let items: Vec<_> = notes
        .iter()
        .rev()
        .filter(|n| q.kind.as_deref().map(|k| n.kind == k).unwrap_or(true))
        .filter(|n| include_fp || !n.false_positive)
        .cloned()
        .collect();
    Json(json!({ "items": items })).into_response()
}

#[derive(Deserialize)]
struct NoteBody {
    kind: String,
    title: String,
    body: String,
    #[serde(default)]
    url: Option<String>,
}

async fn add_note(State(state): State<Arc<AppState>>, Json(body): Json<NoteBody>) -> Response {
    let note = crate::types::Note {
        kind: body.kind,
        title: body.title,
        body: body.body,
        url: body.url,
        tags: Vec::new(),
        ..Default::default()
    };
    let stored = state.push_note(note);
    Json(stored).into_response()
}

async fn delete_note(State(state): State<Arc<AppState>>, Path(id): Path<u64>) -> Response {
    let removed = {
        let mut notes = state.notes.write().unwrap();
        let before = notes.len();
        notes.retain(|n| n.id != id);
        before != notes.len()
    };
    if !removed {
        return (StatusCode::NOT_FOUND, Json(json!({"ok": false, "detail": "note not found"}))).into_response();
    }
    rewrite_notes(&state);
    Json(json!({"ok": true})).into_response()
}

#[derive(Deserialize)]
struct FpBody {
    false_positive: bool,
}

async fn note_fp(
    State(state): State<Arc<AppState>>,
    Path(id): Path<u64>,
    Json(body): Json<FpBody>,
) -> Response {
    let mut notes = state.notes.write().unwrap();
    if let Some(n) = notes.iter_mut().find(|n| n.id == id) {
        n.false_positive = body.false_positive;
    } else {
        return (StatusCode::NOT_FOUND, Json(json!({"ok": false, "detail": "note not found"}))).into_response();
    }
    drop(notes);
    rewrite_notes(&state);
    Json(json!({"ok": true})).into_response()
}

fn rewrite_notes(state: &AppState) {
    let notes = state.notes.read().unwrap().clone();
    let path = state.store.lock().unwrap().file("notes.jsonl");
    if let Err(e) = crate::store::write_jsonl_atomic(&path, &notes) {
        tracing::warn!("rewriting notes failed: {e}");
    }
}

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct AlertsQuery {
    #[serde(default)]
    include_fp: Option<bool>,
}

async fn list_alerts(State(state): State<Arc<AppState>>, Query(q): Query<AlertsQuery>) -> Response {
    let include_fp = q.include_fp.unwrap_or(false);
    let alerts = state.alerts.read().unwrap();
    let mut items: Vec<_> = alerts
        .values()
        .filter(|a| include_fp || !a.false_positive)
        .cloned()
        .collect();
    items.sort_by_key(|a| std::cmp::Reverse(a.last_ts));
    Json(json!({ "items": items })).into_response()
}

#[derive(Deserialize)]
struct AlertFpBody {
    rule_id: String,
    page_key: String,
    false_positive: bool,
}

async fn alert_fp(State(state): State<Arc<AppState>>, Json(body): Json<AlertFpBody>) -> Response {
    if state.set_alert_fp(&body.rule_id, &body.page_key, body.false_positive) {
        Json(json!({"ok": true})).into_response()
    } else {
        (StatusCode::NOT_FOUND, Json(json!({"ok": false, "detail": "alert not found"}))).into_response()
    }
}

// ---------------------------------------------------------------------------
// Rules / prompts
// ---------------------------------------------------------------------------

fn rules_path(state: &AppState, name: &str) -> std::path::PathBuf {
    state.data_dir.join("rules").join(name)
}

async fn read_rule_file(state: &AppState, name: &str) -> Response {
    match std::fs::read_to_string(rules_path(state, name)) {
        Ok(text) => Json(json!({ "text": text })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "detail": format!("{e}")})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct TextBody {
    text: String,
}

fn write_rule_file(state: &AppState, name: &str, text: &str) -> std::io::Result<()> {
    let path = rules_path(state, name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(tmp, path)
}

async fn get_deny(State(state): State<Arc<AppState>>) -> Response {
    read_rule_file(&state, "deny.toml").await
}

async fn put_deny(State(state): State<Arc<AppState>>, Json(body): Json<TextBody>) -> Response {
    let parsed = toml::from_str::<crate::deny::DenyFile>(&body.text);
    match parsed {
        Ok(file) => {
            if let Err(e) = write_rule_file(&state, "deny.toml", &body.text) {
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"ok": false, "detail": format!("{e}")}))).into_response();
            }
            *state.deny.write().unwrap() = crate::deny::DenySet::new(file);
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "detail": format!("TOML parse error: {e}")})),
        )
            .into_response(),
    }
}

async fn get_alerts(State(state): State<Arc<AppState>>) -> Response {
    read_rule_file(&state, "alerts.toml").await
}

async fn put_alerts(State(state): State<Arc<AppState>>, Json(body): Json<TextBody>) -> Response {
    match toml::from_str::<crate::alerts::AlertFile>(&body.text) {
        Ok(file) => {
            if let Err(e) = write_rule_file(&state, "alerts.toml", &body.text) {
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"ok": false, "detail": format!("{e}")}))).into_response();
            }
            *state.custom_alerts.write().unwrap() = crate::alerts::CustomAlerts::new(file);
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "detail": format!("TOML parse error: {e}")})),
        )
            .into_response(),
    }
}

async fn get_prompts(State(state): State<Arc<AppState>>) -> Response {
    read_rule_file(&state, "prompts.toml").await
}

async fn put_prompts(State(state): State<Arc<AppState>>, Json(body): Json<TextBody>) -> Response {
    match toml::from_str::<crate::prompts::Prompts>(&body.text) {
        Ok(loaded) => {
            if let Err(e) = write_rule_file(&state, "prompts.toml", &body.text) {
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"ok": false, "detail": format!("{e}")}))).into_response();
            }
            let mut prompts = state.prompts.write().unwrap();
            *prompts = crate::prompts::defaults();
            crate::prompts::fill_loaded(&mut prompts, loaded);
            Json(json!({"ok": true})).into_response()        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "detail": format!("TOML parse error: {e}")})),
        )
            .into_response(),
    }
}

async fn reset_prompts(State(state): State<Arc<AppState>>) -> Response {
    let text = crate::prompts::DEFAULT_PROMPTS_TOML.to_string();
    if let Err(e) = write_rule_file(&state, "prompts.toml", &text) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"ok": false, "detail": format!("{e}")}))).into_response();
    }
    *state.prompts.write().unwrap() = crate::prompts::defaults();
    Json(json!({ "text": text })).into_response()
}

// ---------------------------------------------------------------------------
// Browse
// ---------------------------------------------------------------------------

async fn browse_status(State(state): State<Arc<AppState>>) -> Response {
    let status = state.browse.lock().unwrap().status.clone();
    Json(status).into_response()
}

async fn browse_stop(State(state): State<Arc<AppState>>) -> Response {
    {
        let mut browse = state.browse.lock().unwrap();
        browse.stopped = true;
        browse.status.running = false;
        browse.status.stopped_reason = Some("手動停止".to_string());
    }
    let status = state.browse.lock().unwrap().status.clone();
    state.emit(AppEvent::Browse(status));
    Json(json!({"ok": true})).into_response()
}

#[derive(Deserialize, Default)]
struct BrowseRunBody {
    #[serde(default)]
    host: Option<String>,
}

async fn browse_run(State(state): State<Arc<AppState>>, Json(body): Json<BrowseRunBody>) -> Response {
    let latest = {
        let ring = state.ring.read().unwrap();
        ring.iter().rev().next().cloned()
    };
    let hosts: Vec<String> = match body.host.filter(|h| !h.trim().is_empty()) {
        Some(host) => vec![host],
        None => {
            let map = state.sitemap.read().unwrap();
            let mut hosts: Vec<String> = map.keys().cloned().collect();
            hosts.sort();
            hosts.truncate(5);
            hosts
        }
    };
    if hosts.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "detail": "対象ホストがありません"})),
        )
            .into_response();
    }
    for host in hosts {
        let matching = latest.as_ref().filter(|r| r.host == host).cloned();
        // Forced browsing uses the authority (host:port) from the last record.
        let authority = matching
            .as_ref()
            .and_then(|r| util::split_url(&r.url).map(|(_, a, _, _)| a.to_string()))
            .unwrap_or_else(|| host.clone());
        let scheme = matching
            .as_ref()
            .map(|r| {
                if r.url.starts_with("https://") {
                    "https".to_string()
                } else {
                    "http".to_string()
                }
            })
            .unwrap_or_else(|| "https".to_string());
        let fingerprint = matching.as_ref().map(util::fingerprint).unwrap_or_default();
        let folders = {
            let analysis = state.analysis.lock().unwrap();
            analysis
                .folders
                .get(&authority)
                .or_else(|| analysis.folders.get(&host))
                .cloned()
                .unwrap_or_default()
        };
        let mut roots: Vec<String> = vec!["/".to_string()];
        for f in folders.iter().filter(|f| *f != "/").take(8) {
            let root = if f.ends_with('/') {
                f.clone()
            } else {
                format!("{f}/")
            };
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
        let trigger = BrowseTrigger {
            host: authority,
            scheme,
            roots,
            fingerprint,
            force: true,
        };
        if state.browse_tx.try_send(trigger).is_err() {
            state.count_dropped();
        }
    }
    Json(json!({"ok": true})).into_response()
}

// ---------------------------------------------------------------------------
// Reflection / page limits
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PageKeyBody {
    page_key: String,
}

async fn reflect_reanalyze(
    State(state): State<Arc<AppState>>,
    Json(body): Json<PageKeyBody>,
) -> Response {
    let record = {
        let ring = state.ring.read().unwrap();
        ring.iter()
            .rev()
            .find(|r| r.page_key() == body.page_key && r.reflection.is_some())
            .cloned()
    };
    let Some(rec) = record else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "detail": "対象の反射が見つかりません"})),
        )
            .into_response();
    };
    let (param_name, param_value, snippet) = {
        let refl = rec.reflection.clone().unwrap_or_default();
        let value = rec
            .params
            .iter()
            .find(|p| p.name == refl.param)
            .map(|p| p.value.clone())
            .unwrap_or_default();
        (refl.param, value, refl.snippet)
    };
    {
        let mut analysis = state.analysis.lock().unwrap();
        analysis.analyzed_pages.remove(&body.page_key);
        analysis.analyzed_pages.insert(body.page_key.clone());
        state.dirty.lock().unwrap().analysis = true;
    }
    state.emit(AppEvent::Reflection {
        page_key: body.page_key.clone(),
        state: "queued".to_string(),
    });
    let task = LlmTask::Reflection {
        page_key: body.page_key,
        url: rec.url.clone(),
        content_type: rec.content_type.clone().unwrap_or_default(),
        param_name,
        param_value,
        snippet,
    };
    if state.reflect_tx.try_send(task).is_err() {
        state.count_dropped();
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"ok": false, "detail": "LLM キューが満杯です"}))).into_response();
    }
    Json(json!({"ok": true})).into_response()
}

async fn page_limit_reset(State(state): State<Arc<AppState>>) -> Response {
    state.set_page_analysis_count(0);
    Json(json!({"ok": true})).into_response()
}

#[derive(Deserialize)]
struct PageAnalyzeBody {
    id: u64,
}

/// Queue a page analysis for one captured record (manual override of dedupe).
async fn analyze_page(
    State(state): State<Arc<AppState>>,
    Json(body): Json<PageAnalyzeBody>,
) -> Response {
    if !state.llm_enabled() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "detail": "LLM が設定されていません"})),
        )
            .into_response();
    }
    let (used, limit) = state.page_analysis_stats();
    if limit > 0 && used >= limit as u64 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "detail": "ページ分析の上限に達しています。ダッシュボードからリセットしてください。"})),
        )
            .into_response();
    }
    let record = {
        let ring = state.ring.read().unwrap();
        ring.iter().find(|r| r.id == body.id).cloned()
    };
    let Some(rec) = record else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "detail": "通信が見つかりません"})),
        )
            .into_response();
    };
    let is_html = rec
        .content_type
        .as_deref()
        .map(|c| c.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false);
    let page_body = rec.resp_body.clone().unwrap_or_default();
    if !is_html || page_body.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "detail": "text/html の本文がないため分析できません"})),
        )
            .into_response();
    }
    let page_key = rec.page_key();
    let dedupe_key = crate::analysis::page_dedupe_key(&rec.method, &page_key);
    let task = LlmTask::Page {
        page_key,
        method: rec.method.clone(),
        url: rec.url.clone(),
        title: crate::analysis::fingerprint::extract_title(&page_body),
        snippet: crate::analysis::reflection::page_material(&rec),
    };
    {
        let mut analysis = state.analysis.lock().unwrap();
        analysis.analyzed_html_pages.insert(dedupe_key.clone());
        analysis.page_analysis_count += 1;
    }
    state.dirty.lock().unwrap().analysis = true;
    if state.reflect_tx.try_send(task).is_err() {
        state.count_dropped();
        let mut analysis = state.analysis.lock().unwrap();
        analysis.analyzed_html_pages.remove(&dedupe_key);
        analysis.page_analysis_count = analysis.page_analysis_count.saturating_sub(1);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"ok": false, "detail": "LLM キューが満杯です"})),
        )
            .into_response();
    }
    Json(json!({"ok": true})).into_response()
}

// ---------------------------------------------------------------------------
// CA / LLM test
// ---------------------------------------------------------------------------

async fn ca_info(State(state): State<Arc<AppState>>) -> Response {
    let path = state.ca.dir().join("ca.cert.pem");
    Json(json!({
        "path": path.display().to_string(),
        "exists": path.exists(),
        "pem": state.ca.pem(),
        "install": "Windows: certutil -addstore -user Root <ca.cert.pem> / または証明書をダブルクリックして「信頼されたルート証明機関」にインストール。診断後は信頼ストアから削除してください。",
    }))
    .into_response()
}

async fn llm_test(State(state): State<Arc<AppState>>) -> Response {
    match llm::test_connection(&state).await {
        Ok(reply) => Json(json!({ "ok": true, "reply": reply })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "detail": format!("{e}")})),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Chat
// ---------------------------------------------------------------------------

enum ChatEvent {
    Delta(String),
    Error(String),
    Done,
}

fn chat_event(ev: ChatEvent) -> Event {
    let value = match ev {
        ChatEvent::Delta(d) => json!({ "delta": d }),
        ChatEvent::Error(e) => json!({ "error": e }),
        ChatEvent::Done => json!({ "done": true }),
    };
    Event::default().data(value.to_string())
}

async fn chat(State(state): State<Arc<AppState>>, Json(body): Json<ChatRequest>) -> Response {
    if body.message.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "detail": "メッセージが空です"})),
        )
            .into_response();
    }
    if !state.llm_enabled() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "detail": "LLM が設定されていません"})),
        )
            .into_response();
    }
    let session = body.session.clone().unwrap_or_else(|| "default".to_string());
    let sessions = llm::load_sessions(&state);
    if !sessions.iter().any(|s| s.id == session) {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "detail": "会話が見つかりません"})),
        )
            .into_response();
    }

    let history = llm::load_history(&state, &session);
    let (context, dropped) = llm::build_context(&state, &body.context);
    let mut system = crate::prompts::render(
        &state.prompts.read().unwrap().chat_system,
        &[("context", &context)],
    );
    if dropped > 0 {
        system.push_str(&format!("\n\n（コンテキストを {dropped} 件省略）"));
    }
    let mut messages = vec![LlmMessage::new("system", system)];
    for msg in history.iter().rev().take(20).rev() {
        messages.push(LlmMessage::new(&msg.role, msg.content.clone()));
    }
    messages.push(LlmMessage::new("user", body.message.clone()));

    let (base, key, model) = state.llm_params();
    let (tx, rx) = tokio::sync::mpsc::channel::<ChatEvent>(64);
    let state2 = state.clone();
    let user_message = body.message.clone();
    let session2 = session.clone();
    tokio::spawn(async move {
        let now = util::now_ms();
        llm::append_message(
            &state2,
            &session2,
            &ChatMsg {
                role: "user".to_string(),
                content: user_message.clone(),
                ts: now,
            },
        );
        let (delta_tx, mut delta_rx) = tokio::sync::mpsc::channel::<Result<String, String>>(64);
        let http = state2.llm_http.clone();
        let bridge = tokio::spawn(async move {
            llm::chat_stream(&http, &base, &key, &model, messages, delta_tx).await;
        });
        let mut answer = String::new();
        while let Some(item) = delta_rx.recv().await {
            match item {
                Ok(delta) => {
                    answer.push_str(&delta);
                    if tx.send(ChatEvent::Delta(delta)).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(ChatEvent::Error(e)).await;
                    break;
                }
            }
        }
        let _ = bridge.await;
        if !answer.is_empty() {
            llm::append_message(
                &state2,
                &session2,
                &ChatMsg {
                    role: "assistant".to_string(),
                    content: answer.clone(),
                    ts: util::now_ms(),
                },
            );
        }
        // Session bookkeeping: title from the first message, count from the file.
        let mut sessions = llm::load_sessions(&state2);
        if let Some(s) = sessions.iter_mut().find(|s| s.id == session2) {
            if s.title.is_empty() || s.title == "新しい会話" {
                s.title = user_message.chars().take(30).collect();
            }
            s.updated_ts = util::now_ms();
            s.message_count = llm::load_history(&state2, &session2).len() as u64;
        }
        llm::save_sessions(&state2, &sessions);
        let _ = tx.send(ChatEvent::Done).await;
        if dropped > 0 {
            tracing::info!("chat context omitted {dropped} blocks");
        }
    });

    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        let item = rx.recv().await?;
        Some((Ok::<_, std::convert::Infallible>(chat_event(item)), rx))
    });
    Sse::new(stream)
        .keep_alive(axum::response::sse::KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

async fn clear_chat(State(state): State<Arc<AppState>>) -> Response {
    let path = llm::chat_file(&state, "default");
    if let Err(e) = std::fs::write(&path, b"") {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"ok": false, "detail": format!("{e}")}))).into_response();
    }
    Json(json!({"ok": true})).into_response()
}

#[derive(Deserialize, Default)]
struct SessionQuery {
    #[serde(default)]
    session: Option<String>,
}

async fn chat_history(State(state): State<Arc<AppState>>, Query(q): Query<SessionQuery>) -> Response {
    let session = q.session.unwrap_or_else(|| "default".to_string());
    let messages = llm::load_history(&state, &session);
    Json(json!({ "messages": messages })).into_response()
}

async fn chat_sessions(State(state): State<Arc<AppState>>) -> Response {
    Json(json!({ "sessions": llm::load_sessions(&state) })).into_response()
}

async fn create_chat_session(State(state): State<Arc<AppState>>) -> Response {
    let mut sessions = llm::load_sessions(&state);
    let session = ChatSession {
        id: random_id().chars().take(16).collect(),
        title: "新しい会話".to_string(),
        created_ts: util::now_ms(),
        updated_ts: util::now_ms(),
        message_count: 0,
    };
    sessions.push(session.clone());
    llm::save_sessions(&state, &sessions);
    Json(session).into_response()
}

async fn delete_chat_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    if id == "default" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "detail": "既定の会話は削除できません"})),
        )
            .into_response();
    }
    let mut sessions = llm::load_sessions(&state);
    let before = sessions.len();
    sessions.retain(|s| s.id != id);
    if before == sessions.len() {
        return (StatusCode::NOT_FOUND, Json(json!({"ok": false, "detail": "session not found"}))).into_response();
    }
    llm::save_sessions(&state, &sessions);
    let path = llm::chat_file(&state, &id);
    let _ = std::fs::remove_file(path);
    Json(json!({"ok": true})).into_response()
}

// ---------------------------------------------------------------------------
// Magic words
// ---------------------------------------------------------------------------

async fn list_magic(State(state): State<Arc<AppState>>) -> Response {
    let words = state.magic.read().unwrap().clone();
    let hits = state.magic_hits.read().unwrap().clone();
    Json(json!({ "words": words, "hits": hits })).into_response()
}

#[derive(Deserialize)]
struct MagicBody {
    kind: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    custom: Option<String>,
}

fn random_alnum(len: usize) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    loop {
        let mut bytes = vec![0u8; len];
        if getrandom::fill(&mut bytes).is_err() {
            continue;
        }
        // Reject biased values, then map.
        if bytes.iter().any(|b| *b >= 248) {
            continue;
        }
        return bytes
            .iter()
            .map(|b| CHARS[(*b as usize) % CHARS.len()] as char)
            .collect();
    }
}

fn random_digits(len: usize) -> String {
    let mut out = String::with_capacity(len);
    while out.len() < len {
        let mut b = [0u8; 1];
        if getrandom::fill(&mut b).is_err() {
            continue;
        }
        if b[0] < 250 {
            out.push(char::from(b'0' + (b[0] % 10)));
        }
    }
    out
}

fn next_date(existing: &[MagicWord]) -> String {
    let mut latest = chrono::NaiveDate::from_ymd_opt(1969, 12, 31).expect("valid date");
    for word in existing.iter().filter(|w| w.kind == "date") {
        if let Ok(parsed) = chrono::NaiveDate::parse_from_str(&word.value, "%Y/%m/%d") {
            if parsed > latest {
                latest = parsed;
            }
        }
    }
    let next = latest + chrono::Duration::days(1);
    next.format("%Y/%m/%d").to_string()
}

async fn create_magic(State(state): State<Arc<AppState>>, Json(body): Json<MagicBody>) -> Response {
    let kind = body.kind.trim().to_string();
    let existing = state.magic.read().unwrap().clone();
    let value = match kind.as_str() {
        "text" => {
            let mut candidate = random_alnum(8);
            let mut tries = 0;
            while existing.iter().any(|w| w.value == candidate) && tries < 32 {
                candidate = random_alnum(8);
                tries += 1;
            }
            candidate
        }
        "number" => random_digits(10),
        "date" => next_date(&existing),
        "custom" => {
            let custom = body.custom.clone().unwrap_or_default();
            if custom.is_empty() || !custom.chars().all(|c| c.is_ascii_alphanumeric()) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"ok": false, "detail": "カスタム値は英数字のみです"})),
                )
                    .into_response();
            }
            custom
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"ok": false, "detail": "kind は text/number/date/custom"})),
            )
                .into_response()
        }
    };
    let now = util::now_ms();
    let word = MagicWord {
        id: state.next_id("magic"),
        ts: now,
        value,
        kind,
        label: body.label.unwrap_or_default(),
        enabled: true,
        apply_from: now,
    };
    {
        let store = state.store.lock().unwrap();
        store.append_jsonl("magic.jsonl", &word);
    }
    state.magic.write().unwrap().push(word.clone());
    Json(word).into_response()
}

async fn delete_magic(State(state): State<Arc<AppState>>, Path(id): Path<u64>) -> Response {
    let removed = {
        let mut magic = state.magic.write().unwrap();
        let before = magic.len();
        magic.retain(|w| w.id != id);
        before != magic.len()
    };
    if !removed {
        return (StatusCode::NOT_FOUND, Json(json!({"ok": false, "detail": "magic word not found"}))).into_response();
    }
    let words = state.magic.read().unwrap().clone();
    let path = state.store.lock().unwrap().file("magic.jsonl");
    let _ = crate::store::write_jsonl_atomic(&path, &words);
    Json(json!({"ok": true})).into_response()
}

#[derive(Deserialize)]
struct EnabledBody {
    enabled: bool,
}

async fn toggle_magic(
    State(state): State<Arc<AppState>>,
    Path(id): Path<u64>,
    Json(body): Json<EnabledBody>,
) -> Response {
    {
        let mut magic = state.magic.write().unwrap();
        match magic.iter_mut().find(|w| w.id == id) {
            Some(word) => word.enabled = body.enabled,
            None => {
                return (StatusCode::NOT_FOUND, Json(json!({"ok": false, "detail": "magic word not found"}))).into_response();
            }
        }
    }
    let words = state.magic.read().unwrap().clone();
    let path = state.store.lock().unwrap().file("magic.jsonl");
    let _ = crate::store::write_jsonl_atomic(&path, &words);
    Json(json!({"ok": true})).into_response()
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

async fn storage(State(state): State<Arc<AppState>>) -> Response {
    let (files, total) = {
        let store = state.store.lock().unwrap();
        let dir = store.dir();
        let sizes = store.sizes();
        let root = dir.display().to_string();
        let files: Vec<(String, u64)> = sizes
            .iter()
            .take(60)
            .map(|(p, s)| {
                let rel = p.display().to_string();
                let rel = rel.strip_prefix(&root).unwrap_or(&rel).trim_start_matches('\\').to_string();
                (rel, *s)
            })
            .collect();
        (files, sizes.iter().map(|(_, s)| *s).sum::<u64>())
    };
    let dir = {
        let store = state.store.lock().unwrap();
        store.dir()
    };
    let free = fs4::available_space(&dir).unwrap_or(0);
    let total_bytes = fs4::total_space(&dir).unwrap_or(0);
    Json(json!({
        "total_bytes": total,
        "files": files.into_iter().map(|(path, size)| json!({"path": path, "size": size})).collect::<Vec<_>>(),
        "counts": {
            "captures": state.ring_len(),
            "notes": state.notes.read().unwrap().len(),
            "alerts": state.alerts.read().unwrap().len(),
            "magic": state.magic.read().unwrap().len(),
            "magic_hits": state.magic_hits.read().unwrap().len(),
        },
        "volume": { "free": free, "total": total_bytes },
    }))
    .into_response()
}

async fn storage_open(State(state): State<Arc<AppState>>) -> Response {
    let dir = {
        let store = state.store.lock().unwrap();
        store.dir()
    };
    let _ = std::process::Command::new("explorer.exe").arg(&dir).spawn();
    Json(json!({"ok": true})).into_response()
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct EventsQuery {
    #[serde(default)]
    token: Option<String>,
}

async fn events(
    State(state): State<Arc<AppState>>,
    Query(q): Query<EventsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    let token = q.token.unwrap_or_default();
    if !state.auth.is_session(&token) {
        return unauthorized();
    }
    ws.on_upgrade(move |socket| events_loop(state, socket))
}

async fn events_loop(state: Arc<AppState>, mut socket: WebSocket) {
    let mut rx = state.events.subscribe();
    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
            event = rx.recv() => {
                match event {
                    Ok(AppEvent::Resync) => {
                        if send_event(&mut socket, &AppEvent::Resync).await.is_err() { break; }
                    }
                    Ok(ev) => {
                        if send_event(&mut socket, &ev).await.is_err() { break; }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if send_event(&mut socket, &AppEvent::Resync).await.is_err() { break; }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

async fn send_event(socket: &mut WebSocket, ev: &AppEvent) -> Result<(), axum::Error> {
    let text = serde_json::to_string(ev).unwrap_or_else(|_| "{}".to_string());
    socket.send(Message::Text(text.into())).await
}
