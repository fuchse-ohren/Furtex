mod alerts;
mod analysis;
mod api;
mod auth;
mod browse;
mod config;
mod deny;
mod llm;
mod prompts;
mod proxy;
mod seclists;
mod state;
mod store;
mod types;
mod util;

use crate::proxy::cert::Ca;
use crate::state::{AppState, AppStateParts};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

#[allow(deprecated)] // ring's provider is deprecated only for lacking PQ key exchange.
fn main() {
    // Pin rustls to ring (no aws-lc-rs in the build).
    let _ = rustls::crypto::ring::default_provider().install_default();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("furtex=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Err(e) = runtime.block_on(run()) {
        tracing::error!("fatal: {e:#}");
        eprintln!("Furtex failed to start: {e:#}");
        std::process::exit(1);
    }
}

fn data_dir() -> PathBuf {
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("Furtex");
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Furtex")
}

fn config_files(data_dir: &Path) -> [(PathBuf, &'static str); 4] {
    [
        (data_dir.join("config.toml"), "config"),
        (data_dir.join("rules").join("deny.toml"), "deny"),
        (data_dir.join("rules").join("alerts.toml"), "alerts"),
        (data_dir.join("rules").join("prompts.toml"), "prompts"),
    ]
}

async fn run() -> anyhow::Result<()> {
    let data_dir = data_dir();
    std::fs::create_dir_all(&data_dir)?;

    // Default files (only when missing).
    config::write_default(&data_dir.join("config.toml"))?;
    deny::write_default(&data_dir.join("rules").join("deny.toml"))?;
    alerts::write_default(&data_dir.join("rules").join("alerts.toml"))?;
    prompts::write_default(&data_dir.join("rules").join("prompts.toml"))?;
    seclists::ensure_lists(&data_dir);

    let cfg = config::load(&data_dir.join("config.toml"));
    let deny_set = deny::DenySet::load(&data_dir.join("rules").join("deny.toml"));
    let custom_alerts = alerts::CustomAlerts::load(&data_dir.join("rules").join("alerts.toml"));
    let prompt_set = prompts::load(&data_dir.join("rules").join("prompts.toml"));
    let ca = Ca::load_or_generate(&data_dir);
    let store = store::ProjectStore::init(&data_dir)?;

    let (capture_tx, capture_rx) = tokio::sync::mpsc::channel(4096);
    let (reflect_tx, reflect_rx) = tokio::sync::mpsc::channel(4096);
    let (browse_tx, browse_rx) = tokio::sync::mpsc::channel(1024);
    let (events, _) = tokio::sync::broadcast::channel(4096);

    let state = AppState::new(AppStateParts {
        cfg: cfg.clone(),
        data_dir: data_dir.clone(),
        store,
        ca,
        events,
        capture_tx,
        reflect_tx,
        browse_tx,
    });
    *state.deny.write().unwrap() = deny_set;
    *state.custom_alerts.write().unwrap() = custom_alerts;
    *state.prompts.write().unwrap() = prompt_set;
    state.reload_llm_key();

    // Workers.
    tokio::spawn(analysis::run(state.clone(), capture_rx));
    tokio::spawn(llm::worker::run(state.clone(), reflect_rx));
    tokio::spawn(browse::run(state.clone(), browse_rx));

    // Proxy listener.
    let proxy_listener = tokio::net::TcpListener::bind(("127.0.0.1", cfg.proxy_port))
        .await
        .map_err(|e| anyhow::anyhow!("proxy port {}: {e}", cfg.proxy_port))?;
    let proxy = proxy::Proxy::new(state.clone(), cfg.proxy_port);
    tokio::spawn(proxy.run(proxy_listener));

    // UI/API listener.
    let ui_listener = tokio::net::TcpListener::bind(("127.0.0.1", cfg.ui_port))
        .await
        .map_err(|e| anyhow::anyhow!("UI port {}: {e}", cfg.ui_port))?;
    let ui_router = api::router(state.clone());
    tokio::spawn(async move {
        if let Err(e) = axum::serve(ui_listener, ui_router).await {
            tracing::error!("UI server stopped: {e}");
        }
    });

    spawn_watcher(state.clone());

    // One-time token bootstrap.
    let token = state.auth.issue_token();
    println!("\n=== Furtex Inspector ===");
    println!("プロキシ: http://127.0.0.1:{}", cfg.proxy_port);
    println!(
        "UI:      http://127.0.0.1:{}/#t={}",
        cfg.ui_port, token
    );
    println!("ワンタイムトークン (5 分有効・1 回限り): {token}");
    println!("CA 証明書: {}", state.ca.dir().join("ca.cert.pem").display());
    if state.llm_enabled() {
        println!(
            "\n[警告] LLM 連携が有効です: {} ({})",
            cfg.llm.base_url, cfg.llm.model
        );
        println!(
            "       捕捉した Cookie / Authorization を含むヘッダが外部 LLM へ送信されます。"
        );
        println!("       ローカル完結にするには config.toml の [llm] base_url を空にしてください。");
    } else {
        println!("\nLLM 連携は無効です (config.toml の [llm] を設定すると有効になります)。");
    }
    println!();

    if cfg.open_browser {
        let url = format!("http://127.0.0.1:{}/#t={}", cfg.ui_port, token);
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", &url])
            .spawn();
    }

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down");
    state.flush_dirty();
    state.save_browse();
    Ok(())
}

fn file_stamps(data_dir: &Path) -> Vec<(PathBuf, Option<std::time::SystemTime>)> {
    config_files(data_dir)
        .iter()
        .map(|(path, _)| {
            (
                path.clone(),
                std::fs::metadata(path).ok().and_then(|m| m.modified().ok()),
            )
        })
        .collect()
}

fn reload(state: &Arc<AppState>) {
    let cfg = config::load(&state.data_dir.join("config.toml"));
    *state.cfg.write().unwrap() = cfg;
    *state.deny.write().unwrap() =
        deny::DenySet::load(&state.data_dir.join("rules").join("deny.toml"));
    *state.custom_alerts.write().unwrap() =
        alerts::CustomAlerts::load(&state.data_dir.join("rules").join("alerts.toml"));
    *state.prompts.write().unwrap() =
        prompts::load(&state.data_dir.join("rules").join("prompts.toml"));
    state.reload_llm_key();
    state.emit(types::AppEvent::ConfigReloaded);
    tracing::info!("configuration reloaded");
}

/// Hot reload via notify events plus mtime polling, debounced by 200ms.
fn spawn_watcher(state: Arc<AppState>) {
    std::thread::spawn(move || {
        use notify::Watcher;
        let (tx, rx) = std::sync::mpsc::channel();
        let mut watcher = match notify::recommended_watcher(move |res| {
            let _ = tx.send(res);
        }) {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!("config watcher unavailable, using polling only: {e}");
                notify::recommended_watcher(|_| {}).ok().unwrap()
            }
        };
        let _ = watcher.watch(&state.data_dir, notify::RecursiveMode::NonRecursive);
        let rules = state.data_dir.join("rules");
        let _ = std::fs::create_dir_all(&rules);
        let _ = watcher.watch(&rules, notify::RecursiveMode::NonRecursive);

        let mut stamps = file_stamps(&state.data_dir);
        loop {
            let notified = rx.recv_timeout(Duration::from_secs(1)).is_ok();
            let now = file_stamps(&state.data_dir);
            let changed = now != stamps;
            if notified || changed {
                std::thread::sleep(Duration::from_millis(200));
                reload(&state);
                stamps = file_stamps(&state.data_dir);
                // Drain queued notifications for the same burst.
                while rx.try_recv().is_ok() {}
            }
        }
    });
}
