//! Serial LLM analysis worker.

use crate::llm;
use crate::prompts;
use crate::state::AppState;
use crate::types::{AppEvent, LlmTask};
use crate::util;
use std::sync::Arc;

pub async fn run(state: Arc<AppState>, mut rx: tokio::sync::mpsc::Receiver<LlmTask>) {
    while let Some(task) = rx.recv().await {
        if !state.llm_enabled() {
            continue;
        }
        let state2 = state.clone();
        match task {
            LlmTask::Reflection {
                page_key,
                url,
                content_type,
                param_name,
                param_value,
                snippet,
            } => {
                reflection(&state2, page_key, url, content_type, param_name, param_value, snippet)
                    .await;
            }
            LlmTask::Page {
                page_key,
                method,
                url,
                title,
                snippet,
            } => page(&state2, page_key, method, url, title, snippet).await,
            LlmTask::Magic {
                word_id,
                value,
                kind,
                location,
                input_url,
                detect_url,
                method,
                status,
                req_headers,
                resp_headers,
                snippet,
            } => {
                magic(
                    &state2,
                    word_id,
                    value,
                    kind,
                    location,
                    input_url,
                    detect_url,
                    method,
                    status,
                    req_headers,
                    resp_headers,
                    snippet,
                )
                .await;
            }
        }
    }
}

fn emit_reflection(state: &AppState, page_key: &str, status: &str) {
    state.emit(AppEvent::Reflection {
        page_key: page_key.to_string(),
        state: status.to_string(),
    });
}

async fn reflection(
    state: &Arc<AppState>,
    page_key: String,
    url: String,
    content_type: String,
    param_name: String,
    param_value: String,
    snippet: String,
) {
    let prompts = state.prompts.read().unwrap().clone();
    let user = prompts::render(
        &prompts.reflection_user,
        &[
            ("url", &url),
            ("content_type", &content_type),
            ("param_name", &param_name),
            ("param_value", &param_value),
            ("snippet", &snippet),
        ],
    );
    let (base, key, model) = state.llm_params();
    match llm::oneshot(&state.llm_http, &base, &key, &model, &prompts.reflection_system, &user).await {
        Ok(reply) => {
            let parsed = llm::parse_json(&reply);
            let (context, payload, rationale) = match &parsed {
                Some(v) => (
                    llm::text_field(v, "context"),
                    llm::text_field(v, "payload"),
                    llm::text_field(v, "rationale"),
                ),
                None => (String::new(), String::new(), reply.clone()),
            };
            let body = format!(
                "### 反射分析\n\n- パラメータ: `{param_name}`\n- 反射位置: {context}\n- 提案ペイロード: `{payload}`\n- 根拠: {rationale}\n",
            );
            state.add_note(
                "xss_payload_proposal",
                format!("XSS ペイロード提案: {param_name}"),
                body,
                Some(url.clone()),
            );
            mark_analyzed(state, &page_key);
            emit_reflection(state, &page_key, "done");
        }
        Err(e) => {
            tracing::warn!("reflection analysis failed: {e}");
            state.analysis.lock().unwrap().analyzed_pages.remove(&page_key);
            emit_reflection(state, &page_key, "error");
        }
    }
}

fn mark_analyzed(state: &AppState, page_key: &str) {
    let mut ring = state.ring.write().unwrap();
    for rec in ring.iter_mut() {
        if rec.page_key() == page_key {
            if let Some(r) = rec.reflection.as_mut() {
                r.analyzed = true;
            }
        }
    }
}

async fn page(
    state: &Arc<AppState>,
    page_key: String,
    method: String,
    url: String,
    title: String,
    snippet: String,
) {
    let prompts = state.prompts.read().unwrap().clone();
    let user = prompts::render(
        &prompts.page_user,
        &[("url", &url), ("title", &title), ("snippet", &snippet)],
    );
    let (base, key, model) = state.llm_params();
    match llm::oneshot(&state.llm_http, &base, &key, &model, &prompts.page_system, &user).await {
        Ok(reply) => {
            let parsed = llm::parse_json(&reply).unwrap_or_else(|| serde_json::json!({}));
            let purpose = llm::text_field(&parsed, "purpose");
            let inputs = llm::text_field(&parsed, "inputs");
            let auth = llm::text_field(&parsed, "auth");
            let links = llm::text_field(&parsed, "links");
            let notes = llm::text_field(&parsed, "notes");
            let next_steps = llm::text_field(&parsed, "next_steps");
            let body = format!(
                "### 概要\n{purpose}\n\n### 認証\n{auth}\n\n### 入力\n{inputs}\n\n### リンク\n{links}\n\n### 所見\n{notes}\n\n### 次の確認\n{next_steps}\n",
            );
            let heading = if title.is_empty() { url.clone() } else { title.clone() };
            state.add_note(
                "site_page",
                format!("ページ分析: {heading}"),
                body,
                Some(url.clone()),
            );
            let payload = llm::text_field(&parsed, "payload");
            if !payload.trim().is_empty() {
                let context = llm::text_field(&parsed, "payload_context");
                let param = llm::text_field(&parsed, "payload_param");
                let rationale = llm::text_field(&parsed, "payload_rationale");
                state.add_note(
                    "xss_payload_proposal",
                    format!("XSS ペイロード提案: {heading}"),
                    format!(
                        "### ページ分析からの提案\n\n- パラメータ: `{param}`\n- 反射位置: {context}\n- 提案ペイロード: `{payload}`\n- 根拠: {rationale}\n"
                    ),
                    Some(url.clone()),
                );
            }
            // Note: page analysis does NOT touch `analyzed_pages` (§8.4).
        }
        Err(e) => {
            tracing::warn!("page analysis failed: {e}");
            let mut analysis = state.analysis.lock().unwrap();
            analysis
                .analyzed_html_pages
                .remove(&crate::analysis::page_dedupe_key(&method, &page_key));
            analysis.page_analysis_count = analysis.page_analysis_count.saturating_sub(1);
            state.dirty.lock().unwrap().analysis = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn magic(
    state: &Arc<AppState>,
    word_id: u64,
    value: String,
    kind: String,
    location: String,
    input_url: String,
    detect_url: String,
    method: String,
    status: u16,
    req_headers: Vec<(String, String)>,
    resp_headers: Vec<(String, String)>,
    snippet: String,
) {
    let prompts = state.prompts.read().unwrap().clone();
    let req_text = util::headers_to_text(&req_headers);
    let resp_text = util::headers_to_text(&resp_headers);
    let status_text = status.to_string();
    let user = prompts::render(
        &prompts.magic_user,
        &[
            ("word", &value),
            ("kind", &kind),
            ("location", &location),
            ("input_url", &input_url),
            ("detect_url", &detect_url),
            ("method", &method),
            ("status", &status_text),
            ("req_headers", &req_text),
            ("resp_headers", &resp_text),
            ("snippet", &snippet),
        ],
    );
    let (base, key, model) = state.llm_params();
    let (context, payload, rationale) =
        match llm::oneshot(&state.llm_http, &base, &key, &model, &prompts.magic_system, &user).await {
            Ok(reply) => match llm::parse_json(&reply) {
                Some(v) => (
                    llm::text_field(&v, "context"),
                    llm::text_field(&v, "payload"),
                    llm::text_field(&v, "rationale"),
                ),
                None => (String::new(), String::new(), reply),
            },
            Err(e) => {
                tracing::warn!("magic analysis failed: {e}");
                (String::new(), String::new(), format!("分析に失敗しました: {e}"))
            }
        };
    let body = format!(
        "### マジックワード分析\n\n- 値: `{value}` (word #{word_id})\n- 入力 URL: {input_url}\n- 検出 URL: {detect_url}\n- 位置: {location}\n- 反射位置: {context}\n- 提案ペイロード: `{payload}`\n- 根拠: {rationale}\n",
    );
    state.add_note("magic", detect_url.clone(), body, Some(detect_url));
}

#[cfg(test)]
mod tests {
    use crate::llm::LlmMessage;

    #[test]
    fn message_shape() {
        let m = LlmMessage::new("system", "hi");
        assert_eq!(m.role, "system");
    }
}
