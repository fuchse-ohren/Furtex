//! Shared application state and the cross-module helpers.

use crate::alerts::CustomAlerts;
use crate::auth::Auth;
use crate::config::Config;
use crate::deny::DenySet;
use crate::prompts::Prompts;
use crate::proxy::cert::Ca;
use crate::store::{Ids, ProjectStore, write_json_atomic, write_jsonl_atomic};
use crate::types::{
    Alert, AppEvent, BrowseStatus, CaptureRecord, MagicHit, MagicWord, Note, SitemapNode,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub const RING_MAX: usize = 10_000;

/// Persisted `analysis_state.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AnalysisState {
    /// Page keys already sent for reflection analysis.
    pub analyzed_pages: HashSet<String>,
    /// Page keys already sent for page (HTML) analysis.
    pub analyzed_html_pages: HashSet<String>,
    /// Project-cumulative page-analysis counter (limit handled by config).
    pub page_analysis_count: u64,
    /// Dedupe keys for token/site notes (persist across restarts).
    pub dedupe: HashSet<String>,
    /// Host -> number of observed records (site note at 2).
    pub site_counts: HashMap<String, u32>,
    /// Host -> known folder paths (forced-browse triggers).
    pub folders: HashMap<String, Vec<String>>,
}

#[derive(Default)]
pub struct BrowseRuntime {
    pub status: BrowseStatus,
    pub stopped: bool,
    pub stopped_hosts: HashSet<String>,
    pub block_streak: HashMap<String, u32>,
    /// URLs already submitted (`browse_state.json`).
    pub probed: HashSet<String>,
    /// `host|cms` -> selection (lists, reason, source).
    pub selection_cache: HashMap<String, (Vec<String>, String, String)>,
}

#[derive(Default, Serialize, Deserialize)]
struct BrowseFile {
    #[serde(default)]
    probed: Vec<String>,
}

/// What the last observed request offered for auth inheritance.
#[derive(Default)]
pub struct Harvest {
    pub cookie: Option<String>,
    pub authorization: Option<String>,
}

#[derive(Default)]
pub struct Dirty {
    pub sitemap: bool,
    pub alerts: bool,
    pub analysis: bool,
}

pub struct AppState {
    pub cfg: RwLock<Config>,
    pub data_dir: PathBuf,
    pub store: Mutex<ProjectStore>,
    pub ids: Ids,
    pub auth: Auth,
    pub ca: Arc<Ca>,
    pub deny: RwLock<DenySet>,
    pub custom_alerts: RwLock<CustomAlerts>,
    pub prompts: RwLock<Prompts>,
    pub llm_key: RwLock<Option<String>>,
    pub llm_http: reqwest::Client,
    pub browse_http: reqwest::Client,
    pub events: tokio::sync::broadcast::Sender<AppEvent>,
    pub capture_tx: tokio::sync::mpsc::Sender<CaptureRecord>,
    pub reflect_tx: tokio::sync::mpsc::Sender<crate::types::LlmTask>,
    pub browse_tx: tokio::sync::mpsc::Sender<crate::types::BrowseTrigger>,
    pub dropped: AtomicU64,
    pub ring: RwLock<VecDeque<CaptureRecord>>,
    pub notes: RwLock<Vec<Note>>,
    pub alerts: RwLock<HashMap<String, Alert>>,
    pub magic: RwLock<Vec<MagicWord>>,
    pub magic_hits: RwLock<Vec<MagicHit>>,
    pub sitemap: RwLock<HashMap<String, SitemapNode>>,
    pub analysis: Mutex<AnalysisState>,
    pub browse: Mutex<BrowseRuntime>,
    pub cookie_last: Mutex<HashMap<String, String>>,
    pub magic_inputs: Mutex<HashMap<u64, String>>,
    pub harvest: Mutex<Harvest>,
    pub dirty: Mutex<Dirty>,
    /// One rate limiter for the whole browse worker, across hosts (§9.4).
    pub browse_rate: Mutex<std::time::Instant>,
}

pub struct AppStateParts {
    pub cfg: Config,
    pub data_dir: PathBuf,
    pub store: ProjectStore,
    pub ca: Arc<Ca>,
    pub events: tokio::sync::broadcast::Sender<AppEvent>,
    pub capture_tx: tokio::sync::mpsc::Sender<CaptureRecord>,
    pub reflect_tx: tokio::sync::mpsc::Sender<crate::types::LlmTask>,
    pub browse_tx: tokio::sync::mpsc::Sender<crate::types::BrowseTrigger>,
}

impl AppState {
    pub fn new(parts: AppStateParts) -> Arc<AppState> {
        let ids = Ids::default();
        ids.sync(&parts.store);
        let state = AppState {
            cfg: RwLock::new(parts.cfg.clone()),
            data_dir: parts.data_dir,
            store: Mutex::new(parts.store),
            ids,
            auth: Auth::new(),
            ca: parts.ca,
            deny: RwLock::new(DenySet::default()),
            custom_alerts: RwLock::new(CustomAlerts::default()),
            prompts: RwLock::new(Prompts::default()),
            llm_key: RwLock::new(None),
            llm_http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(120))
                .build()
                .unwrap_or_default(),
            browse_http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default(),
            events: parts.events,
            capture_tx: parts.capture_tx,
            reflect_tx: parts.reflect_tx,
            browse_tx: parts.browse_tx,
            dropped: AtomicU64::new(0),
            ring: RwLock::new(VecDeque::new()),
            notes: RwLock::new(Vec::new()),
            alerts: RwLock::new(HashMap::new()),
            magic: RwLock::new(Vec::new()),
            magic_hits: RwLock::new(Vec::new()),
            sitemap: RwLock::new(HashMap::new()),
            analysis: Mutex::new(AnalysisState::default()),
            browse: Mutex::new(BrowseRuntime::default()),
            cookie_last: Mutex::new(HashMap::new()),
            magic_inputs: Mutex::new(HashMap::new()),
            harvest: Mutex::new(Harvest::default()),
            dirty: Mutex::new(Dirty::default()),
            browse_rate: Mutex::new(std::time::Instant::now()),
        };
        let state = Arc::new(state);
        state.load_project_data();
        state
    }

    pub fn cfg(&self) -> Config {
        self.cfg.read().unwrap().clone()
    }

    pub fn emit(&self, ev: AppEvent) {
        let _ = self.events.send(ev);
    }

    pub fn count_dropped(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn next_id(&self, kind: &str) -> u64 {
        self.ids.next(kind)
    }

    pub fn llm_enabled(&self) -> bool {
        let cfg = self.cfg.read().unwrap();
        !cfg.llm.base_url.trim().is_empty()
            && !cfg.llm.model.trim().is_empty()
            && self.llm_key.read().unwrap().is_some()
    }

    /// `(base_url, api_key, model)` for the current config.
    pub fn llm_params(&self) -> (String, String, String) {
        let cfg = self.cfg.read().unwrap();
        (
            cfg.llm.base_url.trim_end_matches('/').to_string(),
            self.llm_key.read().unwrap().clone().unwrap_or_default(),
            cfg.llm.model.clone(),
        )
    }

    pub fn reload_llm_key(&self) {
        let cfg = self.cfg.read().unwrap().llm.clone();
        let key = crate::llm::resolve_api_key(&cfg, &self.data_dir);
        *self.llm_key.write().unwrap() = key;
    }

    // ---- notes / alerts / magic -------------------------------------------

    pub fn push_note(&self, mut note: Note) -> Note {
        if note.id == 0 {
            note.id = self.next_id("note");
        }
        if note.ts == 0 {
            note.ts = crate::util::now_ms();
        }
        {
            let store = self.store.lock().unwrap();
            store.append_jsonl("notes.jsonl", &note);
        }
        self.notes.write().unwrap().push(note.clone());
        self.emit(AppEvent::Note(note.clone()));
        note
    }

    pub fn add_note(&self, kind: &str, title: String, body: String, url: Option<String>) {
        self.push_note(Note {
            kind: kind.to_string(),
            title,
            body,
            url,
            tags: Vec::new(),
            ..Default::default()
        });
    }

    /// Insert or update an alert aggregated by `rule_id|page_key`.
    pub fn upsert_alert(
        &self,
        rule_id: &str,
        name: &str,
        severity: &str,
        wstg_ref: &str,
        page_key: &str,
        url: &str,
        detail: &str,
    ) {
        let key = format!("{rule_id}|{page_key}");
        let now = crate::util::now_ms();
        let alert = {
            let mut alerts = self.alerts.write().unwrap();
            match alerts.get_mut(&key) {
                Some(existing) => {
                    existing.count += 1;
                    existing.last_ts = now;
                    existing.url = url.to_string();
                    existing.clone()
                }
                None => {
                    // shortcut: the cap counts page keys, hits on already
                    // recorded pages keep aggregating; count in O(n) per rule.
                    let max = self.cfg.read().unwrap().analysis.alerts_per_rule_max;
                    if max > 0 && alerts.values().filter(|a| a.rule_id == rule_id).count() >= max {
                        return;
                    }
                    let alert = Alert {
                        id: self.next_id("alert"),
                        ts: now,
                        rule_id: rule_id.to_string(),
                        name: name.to_string(),
                        severity: severity.to_string(),
                        wstg_ref: wstg_ref.to_string(),
                        page_key: page_key.to_string(),
                        url: url.to_string(),
                        detail: detail.to_string(),
                        count: 1,
                        first_ts: now,
                        last_ts: now,
                        false_positive: false,
                    };
                    alerts.insert(key, alert.clone());
                    alert
                }
            }
        };
        self.dirty.lock().unwrap().alerts = true;
        self.emit(AppEvent::Alert(alert));
    }

    pub fn set_alert_fp(&self, rule_id: &str, page_key: &str, fp: bool) -> bool {
        let key = format!("{rule_id}|{page_key}");
        let mut alerts = self.alerts.write().unwrap();
        if let Some(alert) = alerts.get_mut(&key) {
            alert.false_positive = fp;
            self.dirty.lock().unwrap().alerts = true;
            return true;
        }
        false
    }

    // ---- persistence ------------------------------------------------------

    fn project_path(&self, rel: &str) -> PathBuf {
        self.store.lock().unwrap().file(rel)
    }

    /// Reload everything for the active project and sync ID counters.
    pub fn load_project_data(&self) {
        let (ring, notes, alerts, magic, hits, sitemap, analysis, browse) = {
            let store = self.store.lock().unwrap();
            store.sync_ids(&self.ids);
            let ring = store.load_ring(RING_MAX);
            let notes = store.read_jsonl::<Note>(&store.file("notes.jsonl"));
            let mut alerts = store.read_jsonl::<Alert>(&store.file("alerts.jsonl"));
            alerts.retain(|a| !a.rule_id.is_empty());
            let magic = store.read_jsonl::<MagicWord>(&store.file("magic.jsonl"));
            let hits = store.read_jsonl::<MagicHit>(&store.file("magic_hits.jsonl"));
            let sitemap: HashMap<String, SitemapNode> = store
                .read_json::<SitemapFile>("sitemap.json")
                .map(|f| f.hosts)
                .unwrap_or_default();
            let analysis = store
                .read_json::<AnalysisState>("analysis_state.json")
                .unwrap_or_default();
            let browse = store
                .read_json::<BrowseFile>("browse_state.json")
                .unwrap_or_default();
            (ring, notes, alerts, magic, hits, sitemap, analysis, browse)
        };
        *self.ring.write().unwrap() = ring.into_iter().collect();
        *self.notes.write().unwrap() = notes;
        let mut map = HashMap::new();
        for a in alerts {
            map.insert(format!("{}|{}", a.rule_id, a.page_key), a);
        }
        *self.alerts.write().unwrap() = map;
        *self.magic.write().unwrap() = magic;
        *self.magic_hits.write().unwrap() = hits;
        *self.sitemap.write().unwrap() = sitemap;
        *self.analysis.lock().unwrap() = analysis;
        let mut runtime = self.browse.lock().unwrap();
        runtime.probed = browse.probed.into_iter().collect();
        runtime.status.running = false;
        self.cookie_last.lock().unwrap().clear();
        self.magic_inputs.lock().unwrap().clear();
    }

    pub fn save_sitemap(&self) {
        let file = SitemapFile {
            hosts: self.sitemap.read().unwrap().clone(),
        };
        if let Err(e) = write_json_atomic(&self.project_path("sitemap.json"), &file) {
            tracing::warn!("saving sitemap failed: {e}");
        }
    }

    pub fn save_alerts(&self) {
        let mut alerts: Vec<Alert> = self.alerts.read().unwrap().values().cloned().collect();
        alerts.sort_by_key(|a| (a.rule_id.clone(), a.page_key.clone()));
        if let Err(e) = write_jsonl_atomic(&self.project_path("alerts.jsonl"), &alerts) {
            tracing::warn!("saving alerts failed: {e}");
        }
    }

    pub fn save_analysis(&self) {
        let snapshot = self.analysis.lock().unwrap().clone();
        if let Err(e) = write_json_atomic(&self.project_path("analysis_state.json"), &snapshot) {
            tracing::warn!("saving analysis state failed: {e}");
        }
    }

    pub fn save_browse(&self) {
        let file = BrowseFile {
            probed: self.browse.lock().unwrap().probed.iter().cloned().collect(),
        };
        if let Err(e) = write_json_atomic(&self.project_path("browse_state.json"), &file) {
            tracing::warn!("saving browse state failed: {e}");
        }
    }

    /// Flush dirty state (called every 5s by the analysis worker).
    pub fn flush_dirty(&self) {
        let (sitemap, alerts, analysis) = {
            let mut d = self.dirty.lock().unwrap();
            let flags = (d.sitemap, d.alerts, d.analysis);
            *d = Dirty::default();
            flags
        };
        if sitemap {
            self.save_sitemap();
        }
        if alerts {
            self.save_alerts();
        }
        if analysis {
            self.save_analysis();
        }
    }

    pub fn switch_project(&self, name: &str) -> std::io::Result<()> {
        // Persist pending sitemap/alerts/analysis before changing projects.
        self.flush_dirty();
        self.save_browse();
        {
            let mut store = self.store.lock().unwrap();
            store.switch(name)?;
        }
        self.load_project_data();
        Ok(())
    }

    pub fn projects(&self) -> (Vec<String>, String) {
        let store = self.store.lock().unwrap();
        (store.list(), store.active.clone())
    }

    pub fn create_project(&self, name: &str) -> std::io::Result<()> {
        self.store.lock().unwrap().create(name)
    }

    pub fn ring_len(&self) -> usize {
        self.ring.read().unwrap().len()
    }

    pub fn page_analysis_stats(&self) -> (u64, usize) {
        let used = self.analysis.lock().unwrap().page_analysis_count;
        (used, self.cfg.read().unwrap().analysis.page_llm_max)
    }

    pub fn set_page_analysis_count(&self, value: u64) {
        self.analysis.lock().unwrap().page_analysis_count = value;
        self.dirty.lock().unwrap().analysis = true;
    }
}

#[derive(Serialize, Deserialize)]
pub struct SitemapFile {
    #[serde(default)]
    pub hosts: HashMap<String, SitemapNode>,
}
