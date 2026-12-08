//! Data models shared by proxying, analysis, storage and the API/UI.

use serde::{Deserialize, Serialize};

/// One observed request/response pair (a line in `capture.jsonl`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CaptureRecord {
    pub id: u64,
    pub ts: i64,
    pub method: String,
    pub url: String,
    pub host: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(default)]
    pub req_headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_body: Option<String>,
    #[serde(default)]
    pub req_body_truncated: bool,
    pub status: u16,
    #[serde(default)]
    pub resp_headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resp_body: Option<String>,
    #[serde(default)]
    pub resp_body_truncated: bool,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default)]
    pub is_static: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied: Option<String>,
    #[serde(default)]
    pub skipped_deny: bool,
    #[serde(default)]
    pub browse: bool,
    #[serde(default)]
    pub params: Vec<ParamInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflection: Option<ReflectionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_body_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resp_body_kind: Option<String>,
    #[serde(default)]
    pub req_body_size: u64,
    #[serde(default)]
    pub resp_body_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_body_mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resp_body_mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_version: Option<String>,
}

impl CaptureRecord {
    /// `scheme://host/path` without the query string.
    pub fn page_key(&self) -> String {
        match self.url.find("://") {
            Some(i) => {
                let rest = &self.url[i + 3..];
                let authority_end = rest.find('/').map(|p| i + 3 + p).unwrap_or(self.url.len());
                format!("{}{}", &self.url[..authority_end], self.path)
            }
            None => self.path.clone(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CaptureSummary {
    pub id: u64,
    pub ts: i64,
    pub method: String,
    pub url: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub is_static: bool,
    pub browse: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied: Option<String>,
    pub req_body_size: u64,
    pub resp_body_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_version: Option<String>,
    #[serde(default)]
    pub latency_ms: u64,
}

impl From<&CaptureRecord> for CaptureSummary {
    fn from(r: &CaptureRecord) -> Self {
        CaptureSummary {
            id: r.id,
            ts: r.ts,
            method: r.method.clone(),
            url: r.url.clone(),
            host: r.host.clone(),
            path: r.path.clone(),
            status: r.status,
            content_type: r.content_type.clone(),
            is_static: r.is_static,
            browse: r.browse,
            denied: r.denied.clone(),
            req_body_size: r.req_body_size,
            resp_body_size: r.resp_body_size,
            http_version: r.http_version.clone(),
            latency_ms: r.latency_ms,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ParamInfo {
    pub name: String,
    pub value: String,
    pub raw: String,
    /// `query` or `body`.
    pub location: String,
    pub interesting: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ReflectionInfo {
    pub param: String,
    pub snippet: String,
    pub analyzed: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Note {
    pub id: u64,
    pub ts: i64,
    pub kind: String,
    pub title: String,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub false_positive: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Alert {
    pub id: u64,
    pub ts: i64,
    pub rule_id: String,
    pub name: String,
    pub severity: String,
    #[serde(default)]
    pub wstg_ref: String,
    /// Aggregation key: `rule_id|page_key`.
    #[serde(default)]
    pub page_key: String,
    pub url: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default = "one")]
    pub count: u64,
    #[serde(default)]
    pub first_ts: i64,
    #[serde(default)]
    pub last_ts: i64,
    #[serde(default)]
    pub false_positive: bool,
}

fn one() -> u64 {
    1
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MagicWord {
    pub id: u64,
    pub ts: i64,
    pub value: String,
    /// `text` | `number` | `date` | `custom`
    pub kind: String,
    #[serde(default)]
    pub label: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Only records from this epoch-ms onward are scanned.
    #[serde(default)]
    pub apply_from: i64,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MagicHit {
    pub id: u64,
    pub ts: i64,
    pub word_id: u64,
    pub value: String,
    pub kind: String,
    pub url: String,
    pub host: String,
    pub location: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ChatSession {
    pub id: String,
    pub title: String,
    pub created_ts: i64,
    pub updated_ts: i64,
    #[serde(default)]
    pub message_count: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ChatMsg {
    pub role: String,
    pub content: String,
    pub ts: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SitemapNode {
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub children: Vec<SitemapNode>,
    #[serde(default)]
    pub hits: u64,
    /// `observed` | `discovered`
    #[serde(default = "observed")]
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery: Option<String>,
}

fn observed() -> String {
    "observed".to_string()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BrowseRecent {
    pub url: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BrowseStatus {
    pub running: bool,
    pub auto_select: bool,
    pub probed: u64,
    pub found: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_reason: Option<String>,
    #[serde(default)]
    pub recent: Vec<BrowseRecent>,
    #[serde(default)]
    pub selected_lists: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_source: Option<String>,
}

/// Site fingerprint used to pick SecLists for forced browsing.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Fingerprint {
    pub server: String,
    pub powered_by: String,
    pub cms: String,
    pub cookies: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum AppEvent {
    Capture(CaptureSummary),
    Alert(Alert),
    Note(Note),
    Browse(BrowseStatus),
    Reflection { page_key: String, state: String },
    Magic { word_id: u64, url: String, location: String },
    ConfigReloaded,
    Resync,
}

/// A queued LLM analysis job, executed serially by the LLM worker.
#[derive(Clone, Debug)]
pub enum LlmTask {
    Reflection {
        page_key: String,
        url: String,
        content_type: String,
        param_name: String,
        param_value: String,
        snippet: String,
    },
    Page {
        page_key: String,
        /// Request method: analysis dedupe is per method + URL (no query).
        method: String,
        url: String,
        title: String,
        snippet: String,
    },
    Magic {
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
    },
}

#[derive(Clone, Debug)]
pub struct BrowseTrigger {
    pub host: String,
    pub scheme: String,
    pub roots: Vec<String>,
    pub fingerprint: Fingerprint,
    pub force: bool,
}

/// Parsed chat request JSON body.
#[derive(Debug, Default, Deserialize)]
pub struct ChatRequest {
    #[serde(default)]
    pub session: Option<String>,
    pub message: String,
    #[serde(default)]
    pub context: ChatContextSel,
}

#[derive(Debug, Default, Deserialize)]
pub struct ChatContextSel {
    #[serde(default)]
    pub notes: Vec<u64>,
    #[serde(default)]
    pub captures: Vec<u64>,
    #[serde(default)]
    pub alerts: Vec<AlertRef>,
}

#[derive(Debug, Default, Deserialize)]
pub struct AlertRef {
    pub rule_id: String,
    pub page_key: String,
}
