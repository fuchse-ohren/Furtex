//! OpenAI-compatible LLM client and chat context construction.

pub mod worker;

use crate::config::LlmConfig;
use crate::state::AppState;
use crate::types::{ChatContextSel, ChatMsg};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Serialize)]
pub struct LlmMessage {
    pub role: String,
    pub content: String,
}

impl LlmMessage {
    pub fn new(role: &str, content: impl Into<String>) -> Self {
        LlmMessage {
            role: role.to_string(),
            content: content.into(),
        }
    }
}

/// Resolve the API key per §5.5.
pub fn resolve_api_key(cfg: &LlmConfig, data_dir: &Path) -> Option<String> {
    if !cfg.api_key.trim().is_empty() {
        return Some(cfg.api_key.trim().to_string());
    }
    let name = cfg.api_key_env.trim();
    if !name.is_empty() {
        if let Ok(v) = std::env::var(name) {
            if !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
        let path = Path::new(name);
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            data_dir.join(path)
        };
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Some(key) = key_from_text(&text) {
                return Some(key);
            }
        }
    }
    let env_path = data_dir.join(".env");
    if let Ok(text) = std::fs::read_to_string(&env_path) {
        if let Some(key) = key_from_text(&text) {
            return Some(key);
        }
    }
    None
}

/// Prefer KEY/TOKEN/SECRET assignments, otherwise the first value.
pub fn key_from_text(text: &str) -> Option<String> {
    let mut first: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line.split_once('=') {
            Some((k, v)) => {
                let value = v.trim().trim_matches('"').trim_matches('\'').to_string();
                if value.is_empty() {
                    continue;
                }
                let k = k.trim().to_ascii_uppercase();
                if k.contains("KEY") || k.contains("TOKEN") || k.contains("SECRET") {
                    return Some(value);
                }
                if first.is_none() {
                    first = Some(value);
                }
            }
            None => {
                let value = line.trim_matches('"').trim_matches('\'').to_string();
                if first.is_none() && !value.is_empty() {
                    first = Some(value);
                }
            }
        }
    }
    first
}

fn auth_header(key: &str) -> String {
    format!("Bearer {key}")
}

/// Non-streaming completion used by the analysis worker and connection test.
pub async fn oneshot(
    http: &reqwest::Client,
    base: &str,
    key: &str,
    model: &str,
    system: &str,
    user: &str,
) -> anyhow::Result<String> {
    let body = serde_json::json!({
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user}
        ],
        "temperature": 0.1,
        "stream": false
    });
    let resp = http
        .post(format!("{base}/chat/completions"))
        .header("authorization", auth_header(key))
        .json(&body)
        .send()
        .await?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        anyhow::bail!("LLM HTTP {status}: {}", text.chars().take(500).collect::<String>());
    }
    let value: serde_json::Value = serde_json::from_str(&text)?;
    let content = value["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(content)
}

/// Stream a chat completion, forwarding `delta` chunks on `tx`.
/// Errors are reported as `Err(message)`.
pub async fn chat_stream(
    http: &reqwest::Client,
    base: &str,
    key: &str,
    model: &str,
    messages: Vec<LlmMessage>,
    tx: tokio::sync::mpsc::Sender<Result<String, String>>,
) {
    let body = serde_json::json!({
        "model": model,
        "messages": messages
            .iter()
            .map(|m| serde_json::json!({"role": m.role, "content": m.content}))
            .collect::<Vec<_>>(),
        "temperature": 0.2,
        "stream": true
    });
    let resp = match http
        .post(format!("{base}/chat/completions"))
        .header("authorization", auth_header(key))
        .json(&body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let _ = tx.send(Err(format!("LLM 接続失敗: {e}"))).await;
            return;
        }
    };
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        let _ = tx
            .send(Err(format!(
                "LLM HTTP {status}: {}",
                text.chars().take(300).collect::<String>()
            )))
            .await;
        return;
    }
    let mut stream = resp.bytes_stream();
    let mut buffer = String::new();
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => {
                let _ = tx.send(Err(format!("LLM 受信失敗: {e}"))).await;
                return;
            }
        };
        buffer.push_str(&String::from_utf8_lossy(&chunk));
        while let Some(pos) = buffer.find('\n') {
            let line: String = buffer.drain(..=pos).collect();
            let line = line.trim();
            let Some(data) = line.strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data == "[DONE]" {
                return;
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(data) {
                if let Some(delta) = v["choices"][0]["delta"]["content"].as_str() {
                    if !delta.is_empty() && tx.send(Ok(delta.to_string())).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

pub async fn test_connection(state: &AppState) -> anyhow::Result<String> {
    if !state.llm_enabled() {
        anyhow::bail!("LLM が設定されていません (base_url / model / api key)");
    }
    let (base, key, model) = state.llm_params();
    oneshot(
        &state.llm_http,
        &base,
        &key,
        &model,
        "You are a connectivity test. Reply with exactly: FURTEX OK",
        "ping",
    )
    .await
}

// ---------------------------------------------------------------------------
// Chat context
// ---------------------------------------------------------------------------

/// Marks an item the user flagged as a false positive, so the model does not
/// re-report it as a finding.
pub(crate) fn fp_mark(false_positive: bool) -> &'static str {
    if false_positive {
        " [偽陽性]"
    } else {
        ""
    }
}

/// Build the chat context block. Returns the text and how many items were
/// dropped to stay within 65,535 chars.
pub fn build_context(state: &AppState, sel: &ChatContextSel) -> (String, usize) {
    const LIMIT: usize = 65535;
    let mut blocks: Vec<String> = Vec::new();
    let mut has_fp = false;

    {
        let notes = state.notes.read().unwrap();
        let mut picked: Vec<&crate::types::Note> = notes.iter().collect();
        picked.sort_by_key(|n| std::cmp::Reverse(n.ts));
        picked.truncate(40);
        if !picked.is_empty() {
            let mut s = String::from("## ノート\n");
            for n in picked {
                has_fp |= n.false_positive;
                s.push_str(&format!("- [{}]{} {} ({}): {}\n", n.kind, fp_mark(n.false_positive), n.title, n.url.clone().unwrap_or_default(), n.body));
            }
            blocks.push(s);
        }
    }
    {
        let map = state.sitemap.read().unwrap();
        if !map.is_empty() {
            let mut s = String::from("## サイトマップ\n");
            for (host, node) in map.iter() {
                s.push_str(&format!("- {host} ({} ノード)\n", count_nodes(node)));
                for child in node.children.iter().take(30) {
                    s.push_str(&format!("  - {}\n", child.path));
                }
            }
            blocks.push(s);
        }
    }
    {
        let alerts = state.alerts.read().unwrap();
        let mut picked: Vec<&crate::types::Alert> = alerts.values().collect();
        picked.sort_by_key(|a| std::cmp::Reverse(a.last_ts));
        picked.truncate(20);
        if !picked.is_empty() {
            let mut s = String::from("## アラート\n");
            for a in picked {
                has_fp |= a.false_positive;
                s.push_str(&format!(
                    "- [{}]{} {} {} ({}件): {}\n",
                    a.severity, fp_mark(a.false_positive), a.rule_id, a.name, a.count, a.url
                ));
            }
            blocks.push(s);
        }
    }
    if !sel.notes.is_empty() || !sel.captures.is_empty() || !sel.alerts.is_empty() {
        let mut s = String::from("## 選択アイテム\n");
        {
            let notes = state.notes.read().unwrap();
            for id in &sel.notes {
                if let Some(n) = notes.iter().find(|n| n.id == *id) {
                    has_fp |= n.false_positive;
                    s.push_str(&format!(
                        "- ノート[{}]{} {}: {}\n",
                        n.id,
                        fp_mark(n.false_positive),
                        n.title,
                        n.body
                    ));
                }
            }
        }
        {
            let ring = state.ring.read().unwrap();
            for id in &sel.captures {
                if let Some(r) = ring.iter().find(|r| r.id == *id) {
                    s.push_str(&format!(
                        "- 通信[{}] {} {}\n  ヘッダ: {}\n  本文: {}\n",
                        r.id,
                        r.method,
                        r.url,
                        crate::util::headers_to_text(&r.resp_headers),
                        r.resp_body.clone().unwrap_or_default().chars().take(2000).collect::<String>()
                    ));
                }
            }
        }
        {
            let alerts = state.alerts.read().unwrap();
            for a in &sel.alerts {
                if let Some(found) = alerts.get(&format!("{}|{}", a.rule_id, a.page_key)) {
                    has_fp |= found.false_positive;
                    s.push_str(&format!(
                        "- アラート{} {} {}: {} (URL: {})\n",
                        fp_mark(found.false_positive), found.rule_id, found.name, found.detail, found.url
                    ));
                }
            }
        }
        blocks.push(s);
    }

    let mut dropped = 0usize;
    while blocks.iter().map(|b| b.len()).sum::<usize>() > LIMIT && !blocks.is_empty() {
        blocks.remove(0);
        dropped += 1;
    }
    let mut text: String = if has_fp {
        "※ [偽陽性] はユーザーが偽陽性と判定済みの項目です。所見として扱わず、再指摘しないでください。\n\n".to_string()
    } else {
        String::new()
    };
    text.push_str(&blocks.join("\n"));
    if text.len() > LIMIT {
        let mut end = LIMIT;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    (text, dropped)
}

fn count_nodes(node: &crate::types::SitemapNode) -> usize {
    1 + node.children.iter().map(count_nodes).sum::<usize>()
}

// ---------------------------------------------------------------------------
// Chat storage
// ---------------------------------------------------------------------------

pub fn sessions_path(state: &AppState) -> std::path::PathBuf {
    state.store.lock().unwrap().file("chat_sessions.json")
}

pub fn chat_file(state: &AppState, session: &str) -> std::path::PathBuf {
    let store = state.store.lock().unwrap();
    if session == "default" {
        let legacy = store.file("chat.jsonl");
        legacy
    } else {
        store.file(&format!("chat/{session}.jsonl"))
    }
}

pub fn load_sessions(state: &AppState) -> Vec<crate::types::ChatSession> {
    let path = sessions_path(state);
    let mut sessions: Vec<crate::types::ChatSession> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str::<SessionsFile>(&t).ok())
        .map(|f| f.sessions)
        .unwrap_or_default();
    if !sessions.iter().any(|s| s.id == "default") {
        sessions.insert(
            0,
            crate::types::ChatSession {
                id: "default".to_string(),
                title: "既定の会話".to_string(),
                ..Default::default()
            },
        );
    }
    sessions
}

pub fn save_sessions(state: &AppState, sessions: &[crate::types::ChatSession]) {
    let path = sessions_path(state);
    let file = SessionsFile {
        sessions: sessions.to_vec(),
    };
    if let Err(e) = crate::store::write_json_atomic(&path, &file) {
        tracing::warn!("saving chat sessions failed: {e}");
    }
}

#[derive(Serialize, Deserialize)]
pub struct SessionsFile {
    #[serde(default)]
    pub sessions: Vec<crate::types::ChatSession>,
}

pub fn load_history(state: &AppState, session: &str) -> Vec<ChatMsg> {
    let path = chat_file(state, session);
    crate::store::read_jsonl_file::<ChatMsg>(&path).0
}

pub fn append_message(state: &AppState, session: &str, msg: &ChatMsg) {
    let path = chat_file(state, session);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(line) = serde_json::to_string(msg) {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = f.write_all(format!("{line}\n").as_bytes());
        }
    }
}

/// Parse a JSON object out of an LLM reply (fences are tolerated).
pub fn parse_json(content: &str) -> Option<serde_json::Value> {
    let start = content.find('{')?;
    let end = content.rfind('}')?;
    if start >= end {
        return None;
    }
    serde_json::from_str::<serde_json::Value>(&content[start..=end]).ok()
}

pub fn text_field(v: &serde_json::Value, key: &str) -> String {
    match &v[key] {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        serde_json::Value::Array(items) => items
            .iter()
            .map(|i| match i {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n"),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fp_marker_only_for_flagged_items() {
        assert_eq!(fp_mark(true), " [偽陽性]");
        assert_eq!(fp_mark(false), "");
    }

    #[test]
    fn key_resolution_prefers_named_vars() {
        let text = "OTHER=1\nFURTEX_LLM_API_KEY=abc\nSECOND=2\n";
        assert_eq!(key_from_text(text).as_deref(), Some("abc"));
        let bare = "just-a-token\n";
        assert_eq!(key_from_text(bare).as_deref(), Some("just-a-token"));
        let plain = "FOO=bar\nBAZ=qux\n";
        assert_eq!(key_from_text(plain).as_deref(), Some("bar"));
        assert_eq!(key_from_text("# nothing\n"), None);
    }

    #[test]
    fn json_extraction() {
        assert_eq!(
            parse_json("```json\n{\"payload\":\"<x>\"}\n```")
                .unwrap()["payload"]
                .as_str()
                .unwrap(),
            "<x>"
        );
        assert!(parse_json("no json here").is_none());
    }
}
