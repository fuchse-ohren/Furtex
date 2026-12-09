# Furtex Inspector 詳細仕様書

- 文書名: `furtex_specification.md`
- 対象: Furtex Inspector (単一 exe / Windows x64)
- バージョン: 1.0.1 (Cargo package `FURTEX`)
- 最終更新: v1.0.1 (アラート保持上限 `analysis.alerts_per_rule_max` を追加、LLM コンテキストに偽陽性の明示を追加)

---

## 0. 本書について

本書は Furtex Inspector の**実装仕様**を記述する。利用者向け手順ではなく、
設定項目・データ形式・解析ロジック・API・UI 構成・制限事項を実装に即して定義する。
「診断対象は権限のあるシステムに限る」という前提は全機能に共通する。

---

## 1. 概要

### 1.1 目的

手動で行う Web アプリケーションの脆弱性診断を補助する。ローカルプロキシとして通信を傍受・記録し、
観測結果の整理 (サイトマップ/ノート/アラート)、強制ブラウズ、LLM による分析・提案・チャットを提供する。

### 1.2 主な機能

1. アクセス禁止ルール (グローバル正規表現)
2. HTTP/HTTPS MITM プロキシ (HTTP/1.1 + HTTP/2)
3. キャプチャ (テキスト本文/バイナリのメタデータ、圧縮デコード)
4. サイトマップ (observed / discovered)
5. パラメータ抽出と注目度付与
6. 反射検出 → LLM ペイロード提案
7. マジックワード生成 → 反射検知 → LLM 分析
8. text/html ページの LLM 分析 (サイト分析 + ペイロード提案)
9. トークン観察 (Cookie/Bearer/JWT/CSRF)
10. WSTG 準拠アラート + カスタム正規表現アラート
11. 強制ブラウズ (SecLists + LLM 選定、フォルダ限定)
12. AI チャット (複数会話、選択アイテム添付)
13. ダッシュボード、ストレージ可視化、テーマ (既定ライト)

### 1.3 非目標

- 自動攻撃・エクスプロイト実行
- 認証情報の突破
- クラウド実行 (解析はすべてローカル。ただし LLM 連携を有効にすると、解析対象の一部が指定の外部エンドポイントへ送信される。§10.5)
- HTTP/3 (QUIC)

---

## 2. 用語

| 用語 | 定義 |
|---|---|
| キャプチャ / レコード | 1 リクエスト/レスポンスの観測結果 (`CaptureRecord`) |
| ノート | 解析結果や手動メモ (`Note`)。Markdown |
| アラート | WSTG/カスタムルールによる指摘 (`Alert`) |
| マジックワード | 反射検知用の生成文字列 (`MagicWord`) |
| ページキー | クエリを除いた URL (`scheme://host/path`) |
| discovered | 強制ブラウズ由来でサイトマップに追加されたノード |
| 偽陽性 | 一覧から隠すが LLM コンテキストには残し、`[偽陽性]` と明示するフラグ |
| リング | UI 用の直近レコード保持 (最大 10,000 件、メモリ) |
| ワンタイムトークン | 起動時にターミナルへ表示する 1 回限りの認証用トークン |
| セッション ID | ワンタイムトークンと引き換えたベアラトークン (localStorage に保存) |

---

## 3. アーキテクチャ

### 3.1 プロセス構成

単一プロセス。tokio マルチスレッドランタイム上で以下を並行実行する。

| コンポーネント | 役割 |
|---|---|
| main | 起動処理、ファイル生成、状態構築、シグナル待機 |
| proxy | TCP 受付、CONNECT、TLS 終端、HTTP/1.1・HTTP/2 中継、キャプチャ |
| analysis | レコードの enrichment、サイトマップ、ノート、アラート、トリガー |
| llm worker | 反射/ページ/マジック分析を直列実行 |
| browse worker | 強制ブラウズ (レート制限・並行制限・停止条件) |
| api | 管理 UI (axum) + WebSocket |
| config watcher | config/rules/prompts の変更検知と再読込 |

### 3.2 チャネル

| チャネル | 型 | 容量 | 方向 |
|---|---|---|---|
| `capture_tx` | `mpsc::Sender<CaptureRecord>` | 4096 | proxy/browse → analysis |
| `reflect_tx` | `mpsc::Sender<LlmTask>` | 4096 | analysis → llm worker |
| `browse.trigger_tx` | `mpsc::Sender<BrowseTrigger>` | 1024 | analysis/api → browse worker |
| `events` | `broadcast::Sender<AppEvent>` | 4096 | 全コンポーネント → WebSocket |

いずれも有界。溢れた場合は送信側で待たずに件数だけ数えて捨てる。
捨てた件数は `/api/state` の `dropped` と UI に表示する。
遅い WebSocket 購読者は `Lagged` で取りこぼすため、サーバは UI へ `resync` イベントを送る (§12.1)。

### 3.3 主要モジュール

```
src/
  main.rs        起動・ワーカー起動・設定監視
  config.rs      設定と既定 TOML
  state.rs       AppState (共有状態・APIキー解決)
  auth.rs        ワンタイムトークン・セッション ID
  types.rs       データモデル・イベント
  store.rs       プロジェクト永続化
  proxy/         プロキシ (mod.rs, cert.rs)
  analysis/      analysis/mod.rs, reflection.rs, tokens.rs, wstg.rs, fingerprint.rs
  browse.rs      強制ブラウズ
  seclists.rs    SecListsの読み込みと抽出
  llm/           LLM クライアント・ワーカー
  prompts.rs     ステージ別プロンプト
  alerts.rs      カスタムアラートルール
  deny.rs        禁止ルール
  api/mod.rs     管理 API + UI 配信
ui/              埋め込み SPA (index.html, app.js, style.css, vendor)
```

---

## 4. 起動・終了

### 4.1 起動シーケンス

1. tracing 初期化 (`RUST_LOG`、既定 `furtex=info`)、rustls provider を ring に固定。
2. データディレクトリ `<data_dir>` = `%LOCALAPPDATA%\Furtex` を決定し、無ければ作成する (§11.1)。
3. 既定ファイルを生成 (存在しない場合のみ):
   - `config.toml`
   - `rules/deny.toml`
   - `rules/alerts.toml`
   - `rules/prompts.toml`
4. `config.toml` を読み込み (失敗時は既定値で続行)。
5. `deny.toml` / `alerts.toml` を読み込み (失敗時は空で続行)。
6. `prompts.toml` を読み込み、空フィールドは既定で補完。
7. CA を `ca/` から読込 or 生成。
8. `ProjectStore` を初期化し、プロジェクトを決定 (既定 `default`)。
9. 既存プロジェクトのキャプチャ最大 10,000 件をリングへ復元 (capture.jsonl を末尾から逆読み。§11.2)。
10. ワーカー起動: analysis / llm / browse。
11. プロキシと UI サーバを起動。
12. 設定監視スレッドを起動。
13. ワンタイムトークンを発行し、ターミナルに表示する (5 分有効、1 回限り。§12.3)。
    LLM が有効なら「捕捉した Cookie / Authorization が外部 LLM へ送信される」旨の警告もターミナルに出す (§10.5)。
14. `open_browser = true` なら UI を `#t=<ワンタイムトークン>` 付きでブラウザで開く。

### 4.2 終了

Ctrl+C で終了。終了時に analysis worker が dirty な状態を保存する。

### 4.3 ポート

- プロキシ: `127.0.0.1:<proxy_port>` (既定 8080)
- UI/API: `127.0.0.1:<ui_port>` (既定 17890)

いずれもループバックのみにバインドする。UI/API は `/` と `/assets` 以外で Bearer 認証を必須とする (§12.3)。

---

## 5. 設定

### 5.1 `config.toml`

`#[serde(default)]` により未指定項目は既定値。旧名のエイリアスも受け付ける。

| キー | 型 | 既定 | 説明 |
|---|---|---|---|
| `proxy_port` | u16 | 8080 | プロキシ待受ポート |
| `ui_port` | u16 | 17890 | UI/API 待受ポート |
| `open_browser` | bool | true | 起動時に UI を開く |
| `[llm] base_url` | string | "" | OpenAI 互換 API のベース URL。空で LLM 無効 |
| `[llm] api_key` | string | "" | 直接指定 (非推奨) |
| `[llm] api_key_env` | string | `FURTEX_LLM_API_KEY` | 環境変数名 / ファイルパス / `.env` |
| `[llm] model` | string | "" | モデル名 |
| `[browse] auto_select` | bool | true | 新ホスト/新フォルダで自動実行 |
| `[browse] max_concurrency` | usize | 4 | 同時実行数 (最低 1) |
| `[browse] requests_per_sec` | u32 | 5 | レート制限 (最低 1) |
| `[browse] stop_after_block_streak` | u32 | 10 | ホスト別 403 連続でそのホストを停止 (旧名 `stop_after_404_streak`) |
| `[browse] allow_hosts` | [string] | [] | グローバルな許可ホスト。空=全許可。`*.example.com` の前方一致可。ポートを含む authority と比較 |
| `[browse] inherit_auth` | bool | true | 直近レコードの `Cookie` / `Authorization` をブラウズ要求へ付与 |
| `[browse] use_llm_selection` | bool | true | LLM によるリスト選定 |
| `[browse] max_candidates` | usize | 2000 | 1 回の候補上限 |
| `[capture] text_body_bytes` | usize | 65536 | テキスト保存上限 (旧名 `max_body_bytes`) |
| `[capture] hide_static` | bool | true | 静的資源を既定非表示 |
| `[analysis] reflect_llm` | bool | true | 反射分析の LLM 提案 |
| `[analysis] reflect_min_len` | usize | 6 | 反射検出の最小文字数 (パラメータ値) |
| `[analysis] reflect_max_occurrences` | usize | 3 | 本文中の最大出現回数 (超える値は反射とみなさない) |
| `[analysis] json_params` | bool | true | `application/json` 本文の文字列値を 1 階層までパラメータ化 |
| `[analysis] page_llm` | bool | true | text/html ページ分析 |
| `[analysis] page_llm_max` | usize | 2000 | ページ分析のプロジェクト累計上限 (0=無制限) |
| `[analysis] alerts_per_rule_max` | usize | 20 | `rule_id` ごとのアラート保持上限 (0=無制限)。超過分の新規ページは記録しない (§8.7) |
| `[analysis] alert_status_codes` | "all" \| [u16] | [200,301,302,403,500] | WSTG 検出対象ステータス。空配列=対象なし、`"all"`=全ステータス |
| `[proxy] verify_upstream_tls` | bool | false | 上流 TLS 検証 |

### 5.2 `rules/deny.toml`

```toml
[[rule]]
id = "deny-example"
pattern = "example\\.invalid$"   # 正規表現
target = "host"                  # "url" | "host" | "path"
description = "..."
enabled = false
```

- プロキシ経由のリクエストが一致 → `403` + `X-Furtex-Deny-Rule` ヘッダで応答。
- 強制ブラウズの候補が一致 → 送信せずスキップ (存在しないものとして扱う)。
- 変更はホットリロード。

### 5.3 `rules/alerts.toml`

```toml
[[alert]]
id = "custom-debug"
name = "デバッグ文字列の検出"
regex = "(?i)(debug|stack trace|exception)"
target = "body"        # "header" | "body" | "url" | "status"
severity = "medium"    # "info" | "low" | "medium" | "high"
wstg_ref = "WSTG-INFO-02"
enabled = true
```

カスタムルールは**ステータス制限の対象外** (常に評価)。

### 5.4 `rules/prompts.toml`

分析ステージ別プロンプト。`{name}` は実行時置換。空欄は既定プロンプト。
既定プロンプトは日本語かつ簡潔な出力を指示する。既定ファイルは既定プロンプト全文を書き出す。
ページ分析の `{snippet}` にはリクエスト/レスポンスのヘッダ・ボディ断片 (合計 65535 バイト以下) が入る (§8.4)。

| ステージ | フィールド | 変数 |
|---|---|---|
| 反射分析 | `reflection_system` / `reflection_user` | `{url}` `{content_type}` `{param_name}` `{param_value}` `{snippet}` |
| ページ分析 | `page_system` / `page_user` | `{url}` `{title}` `{snippet}` |
| マジックワード分析 | `magic_system` / `magic_user` | `{word}` `{kind}` `{location}` `{input_url}` `{detect_url}` `{method}` `{status}` `{req_headers}` `{resp_headers}` `{snippet}` |
| AI チャット | `chat_system` | `{context}` |
| 強制ブラウズ選定 | `browse_system` / `browse_user` | `{catalog}` `{scheme}` `{host}` `{server}` `{powered_by}` `{cms}` `{cookies}` `{roots}` `{context}` |

### 5.5 API キー解決順

1. `llm.api_key` が非空
2. `llm.api_key_env` を環境変数名として参照
3. `llm.api_key_env` をファイルパスとして参照 (相対はデータディレクトリ基準)
4. `<data_dir>/.env`

ファイル内容から `KEY` / `TOKEN` / `SECRET` を含む行の値を優先し、無ければ最初の値を採用。
`=` の無い行はそのままキーとして扱う。

### 5.6 ホットリロード

監視対象: `config.toml`, `rules/deny.toml`, `rules/alerts.toml`, `rules/prompts.toml`。

- notify のイベント + **mtime ポーリング (1 秒)** を併用。
- 変更検知後 200ms 待って再読込。
- 再読込後 `config_reloaded` イベントを配信。

---

## 6. プロキシ

### 6.1 接続処理

1. TCP 受け入れ (`127.0.0.1:<proxy_port>`)。
2. 外側接続は HTTP/1.1 サーバとして解釈 (アップグレード対応)。
3. `CONNECT host:port`:
   - 自身への CONNECT はループガードで拒否。
   - `HTTP/1.1 200 Connection established` を返却。
   - TLS 終端 (ホスト別証明書)。ALPN は `["h2", "http/1.1"]`。
   - 内側は h1/h2 自動判別のサーバとして処理 (scheme=https)。
4. 平文プロキシリクエスト (絶対 URI): scheme=http として処理。

### 6.2 転送

- 上流クライアント: `hyper-util legacy Client` + `hyper-rustls` (ALPN で h2/h1 自動選択)。
- リクエスト/レスポンス本文は**ストリーミング**。転送量の上限なし。
- hop-by-hop ヘッダを除去: `connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`, `upgrade`, `te`, `trailer`。
- `content-encoding` は**保持**して透過 (クライアントがデコード)。
- `content-length` はリクエスト側では**保持**する (本文を書き換えないため)。
- レスポンス側の `content-length` は hyper が再計算するため除去する。
- 本文を書き換えた場合 (圧縮の付け替え等) に限り、リクエスト側の `content-length` も除去する。
- 要求スキーム: CONNECT 内は https、平文は http。

### 6.3 自己ループガード

転送先ホストを名前解決し、得られた IP がループバック (`127.0.0.0/8`、`::1`、`::ffff:127.0.0.0/104`、その他の
IPv4 マップ形式のループバック) で、かつポートが `proxy_port` と一致する場合、`400` を返して転送しない (無限ループ防止)。

- 判定は文字列ではなく IP で行う。`localhost` や hosts の別名 (`myapp.local` → `127.0.0.1`) も拒否される。
- 名前解決に失敗した場合は転送する (上流エラーは `502` として記録)。

### 6.4 禁止ルール

- 一致時: 403 テキスト応答、`X-Furtex-Deny-Rule: <id>`。
- レコードを `status=403`, `denied=<id>` で記録 (本文なし)。

### 6.5 本文の扱い

判定:
- テキスト: `text/*`、`json`、`xml`、`javascript`、`ecmascript`、`x-www-form-urlencoded`、`graphql`、`yaml`、`csv` を含む Content-Type。
- バイナリ: 上記以外。

処理:
| 種別 | 転送 | 保存 |
|---|---|---|
| テキスト | 全量ストリーミング | 先頭 `text_body_bytes` を inline、超過は truncated |
| バイナリ | 全量ストリーミング | 本文は保存せずサイズ/MIME のみ (`resp_body_size` 等) |

- 圧縮 (gzip / x-gzip / deflate / br) は解析用にデコードする。
- 伸長器からは `text_body_bytes` バイトだけ読んで止める。展開後のサイズで打ち切るため、圧縮ボムでも確保するメモリは上限で止まる。
- 生データ (圧縮時) は最大 `text_body_bytes × 8` バイトまで保持する。
- レコードには `req_body_kind` / `resp_body_kind` = `"text"` / `"binary"` を記録。
- `http_version` は `"HTTP/1.1"` / `"HTTP/2.0"` を記録。

### 6.6 静的資源判定

Content-Type の `image/`, `font/`, `audio/`, `video/`、または
`text/css`, `application/javascript`, `application/x-javascript`, `text/javascript`、
または拡張子 `js,css,png,jpg,jpeg,gif,svg,webp,ico,woff,woff2,ttf,otf,eot,map,mp4,webm,mp3,wav,ogg`。

### 6.7 TLS / CA

- CA: `<data_dir>/ca/ca.cert.pem`, `ca.key.pem` (無ければ生成、CN=Furtex Local CA)。
- リーフ証明書: ホストごとに動的生成しキャッシュ。
- ALPN: `h2` → `http/1.1`。
- 上流検証: `verify_upstream_tls=false` の場合は検証をスキップ (診断用)。
- `ca.key.pem` の ACL 制限と、診断後の信頼ストアからの削除は運用者責任 (本ツールでは強制しない)。

### 6.8 WebSocket / Upgrade

- 外側/内側ともアップグレード対応のサーバで受ける。
- 101 応答は現状ヘッダ透過まで。上流との双方向中継は未実装 (§15)。

---

## 7. データモデル

### 7.1 CaptureRecord (JSONL 1 行)

| フィールド | 型 | 説明 |
|---|---|---|
| `id` | u64 | レコード ID (種類別にプロジェクト内で単調増加) |
| `ts` | i64 | epoch ms |
| `method` | string | HTTP メソッド |
| `url` | string | 完全 URL |
| `host` | string | ホスト |
| `path` | string | パス |
| `query` | string? | クエリ |
| `req_headers` | [[k,v]] | リクエストヘッダ |
| `req_body` | string? | テキスト本文 (上限付き) |
| `req_body_truncated` | bool | 切り捨て |
| `status` | u16 | ステータス |
| `resp_headers` | [[k,v]] | レスポンスヘッダ |
| `resp_body` | string? | テキスト本文 (上限付き) |
| `resp_body_truncated` | bool | 切り捨て |
| `latency_ms` | u64 | 所要時間 |
| `content_type` | string? | Content-Type |
| `is_static` | bool | 静的資源判定 |
| `denied` | string? | 禁止ルール id |
| `skipped_deny` | bool | 内部スキップ (現状未使用・常に false) |
| `browse` | bool | 強制ブラウズ由来 |
| `params` | [ParamInfo] | 抽出パラメータ |
| `reflection` | ReflectionInfo? | 反射情報 |
| `req_body_kind` / `resp_body_kind` | string? | `"text"` / `"binary"` |
| `req_body_size` / `resp_body_size` | u64 | 実サイズ |
| `req_body_mime` / `resp_body_mime` | string? | MIME |
| `http_version` | string? | HTTP バージョン |

### 7.2 ParamInfo

`name`, `value` (デコード), `raw` (エンコード), `location` (`query`|`body`), `interesting`, `reason?`。

### 7.3 ReflectionInfo

`param`, `snippet`, `analyzed` (LLM 分析済みか)。

### 7.4 Note

`id`, `ts`, `kind`, `title`, `body` (Markdown), `url?`, `tags[]`, `false_positive`。

kind: `token` / `site` / `site_page` / `reflection`* / `xss_payload_proposal` / `magic` / `manual`
(*`reflection` は現状生成されない。反射解析の結果は `xss_payload_proposal`。)

### 7.5 Alert

`id`, `ts`, `rule_id`, `name`, `severity`, `wstg_ref`, `page_key` (集約キー), `url` (代表例 1 件),
`detail`, `count`, `first_ts`, `last_ts`, `false_positive`。

### 7.6 MagicWord / MagicHit

MagicWord: `id`, `ts`, `value`, `kind` (`text`|`number`|`date`|`custom`), `label`, `enabled`, `apply_from`。
MagicHit: `id`, `ts`, `word_id`, `value`, `kind`, `url`, `host`, `location`。

生成規則 (`kind` 別):

| kind | 生成 |
|---|---|
| `text` | 8 文字の英数字 (`A-Za-z0-9`)。OS の CSPRNG で生成し、既存と衝突したら再生成する。 |
| `number` | 10 桁の十進数。OS の CSPRNG で生成する。 |
| `date` | `YYYY/MM/DD`。`1970/01/01` から生成順に 1 日ずつ進める (再開位置はプロジェクト内の最大値 + 1)。 |
| `custom` | 入力値 (英数字のみ許可)。 |

`apply_from` は生成時刻 (epoch ms)。これ以前の記録は検出対象外。

### 7.7 ChatSession / ChatMsg

ChatSession: `id`, `title`, `created_ts`, `updated_ts`, `message_count`。
ChatMsg: `role` (`user`|`assistant`), `content`, `ts`。

### 7.8 SitemapNode

`name`, `path`, `children[]`, `hits`, `origin` (`observed`|`discovered`), `discovery?`
(`folder`|`forbidden`|`listing`|`redirect`|`other`)。

### 7.9 BrowseStatus

`running`, `auto_select`, `probed`, `found`, `stopped_reason?`, `recent[]`,
`selected_lists[]`, `selection_reason?`, `selection_source?` (`llm`|`heuristic`)。

---

## 8. 解析パイプライン

analysis worker は 1 レコードずつ以下を順に処理する。

### 8.1 パラメータ抽出

- 対象: クエリ、`application/x-www-form-urlencoded` のリクエスト本文。
- `analysis.json_params=true` (既定) のときは `application/json` 本文の文字列値も 1 階層まで対象にする (`location="body"`)。
- 注目度:
  - 名前に `id, file, path, url, redirect, next, debug, admin, q, query, search, token, key, sort, ...` 等 → 危険名
  - 数値 (1〜12桁) → ID らしい
  - UUID
  - 16 進 16 桁以上 → トークンらしい

### 8.2 反射検出

条件:
- `browse` でない
- パラメータ値 (デコード/生) の文字数 ≥ `analysis.reflect_min_len` (既定 6)
- レスポンス本文 (テキスト) 中の出現回数が 1 回以上、`analysis.reflect_max_occurrences` (既定 3) 以下

処理:
- 前後 **32767 文字** (文字境界で切り詰める。UTF-8 で 65535 バイトを超える場合は 65535 バイトに収まるようさらに詰める) を `snippet` として切り出す。
- ページキー (`scheme://host/path`, クエリ除去) 単位で 1 回だけ LLM 分析。
- `reflect_llm=true` かつ LLM 有効なら `LlmTask::Reflection` を送信し `analyzed_pages` に記録。
- LLM 結果: JSON `{context, payload, rationale}` → ノート `xss_payload_proposal`
  (本文: 反射位置 / 提案ペイロード / 根拠)。

### 8.3 マジックワード検知

条件:
- ワードが `enabled` かつ `rec.ts >= apply_from` (生成後の通信のみ)
- 値がレスポンス本文 / レスポンスヘッダ / URL / リクエストヘッダ / リクエスト本文のいずれかに含まれる

処理:
- リクエスト側に含まれる場合は「入力 URL」として記憶 (word_id → url)。
- 検出は `(word_id, url)` 単位で 1 回 (`magic_hits.jsonl` に記録)。
- LLM 有効時: 入力/検出 URL、メソッド、ステータス、リクエスト/レスポンスヘッダ、32767 文字の
  レスポンス断片 (§8.2 と同じ文字数/バイト上限) を `LlmTask::Magic` として送信。
  - ノート: タイトル = **検出 URL**、本文に入力 URL と検出 URL の両方 + 反射位置 + 提案ペイロード。
- LLM 無効時: 簡易ノート (タイトル=検出 URL、本文に入力/検出 URL)。

### 8.4 ページ分析

条件:
- `browse` でない、`status=200`、Content-Type に `text/html` を含む
- `page_llm=true`、LLM 有効、`page_llm_max=0` または解析済みページ数 (プロジェクト累計) < 上限
- メソッド + ページキー (クエリを除く URL) 未処理 (`analyzed_html_pages`)

上限の扱い:
- 上限はプロジェクト累計。ダッシュボードに使用数/上限を表示し、リセットボタンを置く (§13.2)。
- `POST /api/analysis/page-limit/reset` でカウンタを 0 に戻す。
- `POST /api/analysis/page` (`{id}`) で 1 件を手動でキューへ追加できる。重複排除は上書きするが、上限は適用する。

処理:
- リクエストヘッダ / リクエストボディ / レスポンスヘッダ / レスポンスボディの断片を `LlmTask::Page` として送信。
  合計は 65535 バイト以下。各断片は文字境界で切り詰め、上限はリクエストヘッダ 8KB・レスポンスヘッダ 8KB・
  リクエストボディ 16KB、残りをレスポンスボディに割り当てる (超過時は truncated を明示)。
- LLM 出力: `purpose, inputs, auth, links, notes, next_steps, payload, payload_param, payload_context, payload_rationale`。
- ノート `site_page` (概要/認証/入力/リンク/所見/次の確認) を生成。
- `payload` が非空なら `xss_payload_proposal` ノートも生成 (反射を待たない)。
- **反射分析の `analyzed_pages` は更新しない** (後続の反射分析を妨げない)。

### 8.5 サイト分析ノート

- ホストごとに 2 レコード以上観測で 1 回生成。dedupe キーは `analysis_state.json` に永続化する (再起動後も重複しない)。
- 内容: ホスト、 fingerprint (Server / X-Powered-By / CMS / Cookie 名)、`<title>`、フォーム入力名。
- kind `site`。

### 8.6 トークン観察

kind `token` のノート:
- Cookie 初出 / ローテーション
- Bearer トークン初出 (JWT は claims の exp/iss/sub/aud/iat を記録)
- CSRF hidden フィールド / `X-CSRF-Token` ヘッダ
- 同一キーの重複抑止。dedupe キーは `analysis_state.json` に永続化する (再起動後も重複しない)。

### 8.7 WSTG アラート

- 対象ステータス: `analysis.alert_status_codes` が `"all"` なら全ステータス、
  配列なら含まれるステータスのみ WSTG ルールを評価 (空配列は「対象なし」)。
- カスタムルールは常に評価。
- ルール例: `missing-csp`, `missing-hsts`, `missing-frame-guard`, `missing-nosniff`,
  `cache-sensitive`, `cookie-secure`, `cookie-httponly`, `cookie-samesite`,
  `cors-wildcard`, `dir-listing`, `verbose-error`, `version-disclosure`。
- 集約キー: `rule_id|page_key` (`scheme://host/path`)。`url` は代表例 1 件のみ保持する。
  `count` を加算し `first_ts`/`last_ts` を更新。
- 上限: `analysis.alerts_per_rule_max` (既定 20、`0`=無制限) で `rule_id` ごとに保持するアラート数を制限する。
  新しいキーのとき既存件数が上限以上なら**記録しない** (挿入もイベント発行もせず破棄)。
  既存キーのヒットは上限に関係なく `count` を加算し続ける。
- 既存アラートの `false_positive` は更新時も保持。
- 保存は 5 秒間隔で dirty 時のみ (一時ファイル + rename、10 世代保持。§11.2)。

### 8.8 サイトマップ

- ホストごとにツリーを構築。パスセグメントを再帰挿入。
- `origin="observed"`。強制ブラウズの結果は `origin="discovered"` + `discovery` を付与。
- `hits` を加算。
- 保存は 5 秒間隔で dirty 時のみ (一時ファイル + rename、10 世代保持。§11.2)。

### 8.9 強制ブラウズ トリガー

- 条件: ホスト非空、`browse` でない、`denied` でない、静的資源でない。
- URL の末尾セグメントを落とした**フォルダパス**を算出 (例 `/a/b/c`→`/a/b`、末尾 `/` はそのフォルダ)。
- ホストごとにフォルダを重複排除して登録。
- 新ホストまたは新フォルダで `BrowseTrigger` を送信 (roots は `/` + 最大 8 フォルダ)。
- **browse 由来レコードは再帰トリガーしない**。

### 8.10 永続化とリング

- レコードは `traffic/capture.jsonl` へ 1 行ずつ追記。
- リングは最大 10,000 件 (超過分はメモリから落ちる。ディスクには残る)。
- 5 秒ごとに dirty な sitemap/alerts/analysis_state を保存 (一時ファイル + rename、10 世代保持。§11.2)。
- 読込時、パースできない行 (途中で切れた行など) はスキップし、件数を warn ログに出す。読込は継続する。

---

## 9. 強制ブラウズ

### 9.1 トリガー

`BrowseTrigger { host, scheme, roots, fingerprint, force }`。
ホストはポートを含む authority。

- `browse.allow_hosts` が非空のとき、一致しないホストは自動・手動とも実行しない (グローバル適用)。
- `browse.inherit_auth=true` (既定) のとき、直近レコードの `Cookie` / `Authorization` を付与する。

### 9.2 リスト選定

1. `use_llm_selection` かつ LLM 有効: サイト分析コンテキストを付けて LLM に SecLists リストを選定させる。
   - コンテキストに含むサイトノートのうち `false_positive` のものは `[偽陽性]` を付記する (§10.3)。
   - 返却 JSON: `{lists: [id...], reason}`。
   - 結果は `host|cms(カンマ結合)` 単位でキャッシュ。
   - ノートは生成しない (選定結果は状態/UI に表示)。
2. LLM 無効/失敗: ヒューリスティック選定 (CMS/サーバ等から)。

### 9.3 SecLists

取得元リポジトリ: `https://github.com/danielmiessler/SecLists/`

| id | 内容 |
|---|---|
| `Discovery/Web-Content/quickhits.txt` | 即効性の高い候補 |
| `Discovery/Web-Content/common.txt` | 一般的な管理パス/ディレクトリ 約5000リクエスト |
| `Discovery/Web-Content/raft-small-directories.txt` | 汎用ディレクトリ語彙 約20000リクエスト|
| `Discovery/Web-Content/CMS/wordpress.fuzz.txt` | Wordpress 約1600リクエスト |

- リストは設定フォルダに保存し、読み出し (MIT、`seclists/LICENSE`)。
- 同梱されるのはスターター (小規模)。上流の SecLists ファイルを同名で置くと置き換わる (件数は上流ファイルに依存)。
- 更新は手動で行う
- 候補は**フォルダのみ** (クエリ/ファイル名/拡張子付きは除外)。

### 9.4 実行

- 候補生成: `root` (末尾 `/` を含む) に folder を連結。`max_candidates` で打ち切り。
- レート制限 (`requests_per_sec`) はワーカー全体で 1 つ (ホスト横断)。並行制限は `max_concurrency`。
- `browse.allow_hosts` が非空のとき、対象外ホストの候補は生成しない。
- 禁止ルール一致候補は送信せずスキップ。
- 投入済み URL は `browse_state.json` で重複排除。

### 9.5 分類

| ステータス | discovery |
|---|---|
| 301/302/307/308 + Location 末尾 `/` | `folder` |
| 301/302/307/308 その他 | `redirect` |
| 401/403 | `forbidden` |
| 200-299 + "index of /" | `listing` |
| 200-299 その他 | `folder` |
| 404 | なし (不存在) |
| その他 | `other` |

### 9.6 停止条件

- **429**: 即時停止 (ワーカー全体)。
- **403**: ホスト別に数え、`stop_after_block_streak` 回でそのホストを停止。数え方は応答の完了順 (並列実行でも決定的)。
- 404 等では停止しない。

### 9.7 進捗

2 秒間隔で `BrowseStatus` を配信 (`browse` イベント)。
`probed` は実際に送信した数、`found` は discovery ありの数。

---

## 10. LLM 連携

### 10.1 クライアント

- OpenAI 互換 `/chat/completions`。
- タイムアウト 120 秒。
- チャットは SSE ストリーミング (`data: {...}` 行、`delta` / `done` / `error`)。
- 非ストリーミング API (`chat_oneshot`) は反射/ページ/マジック分析で使用。

### 10.2 タスク

| タスク | 入力 | 出力 | ノート |
|---|---|---|---|
| Reflection | URL, CT, param 名/値, 32767 文字 snippet | `{context,payload,rationale}` | `xss_payload_proposal` |
| Page | URL, title, リクエストヘッダ/ボディ・レスポンスヘッダ/ボディ断片 (合計 65535 バイト以下) | `{purpose,inputs,auth,links,notes,next_steps,payload,...}` | `site_page` + 場合により `xss_payload_proposal` |
| Magic | 入力/検出URL, method, status, ヘッダ, 32767 文字 snippet | `{context,payload,rationale}` | `magic` (title=検出URL) |
| Chat | 会話履歴 + コンテキスト | ストリーミング応答 | 保存 (`chat/<session>.jsonl`) |

### 10.3 チャット コンテキスト

既定で含む:
- ノート (最大 40 件、`browse` を除く、`include_kinds` で制御)
- サイトマップ要約 (ホストごとのノード数)
- アラート (最大 20 件)
- 選択アイテム (`context.notes` / `captures` / `alerts`)
- 選択アラートのキーは `rule_id|page_key`

偽陽性もコンテキストに含む (一覧表示のみ非表示)。ただし、偽陽性の項目には `[偽陽性]` を付記し、1 件でも含む場合はコンテキスト先頭に次の注記を付ける。

```
※ [偽陽性] はユーザーが偽陽性と判定済みの項目です。所見として扱わず、再指摘しないでください。
```

- マーカーはノート・アラートの一覧ブロックと選択アイテムの両方に付く。
- 強制ブラウズの選定コンテキストも同じマーカーを使う (§9.2)。

上限:
- 上記コンテキストの合計は 65535 文字を上限とし、超えたら古いものから落とす。
- 落とした場合は応答に「コンテキストを N 件省略」と注記する。エラーにはしない。

### 10.4 セッション

- `chat_sessions.json` に一覧、`chat/<id>.jsonl` にメッセージ。
- 旧 `chat.jsonl` は `default` セッションとして引き継ぐ。
- 初回メッセージから 30 文字でタイトルを設定。

### 10.5 LLM へ送信する内容と起動時の警告

LLM 有効時、以下が外部エンドポイントへ送信される。

| タスク | 送信内容 |
|---|---|
| Reflection | URL, Content-Type, パラメータ名/値, 本文断片 |
| Page | URL, title, リクエストヘッダ (Cookie 含む)・リクエストボディ・レスポンスヘッダ・レスポンスボディの断片 |
| Magic | 入力/検出 URL, メソッド, ステータス, **リクエスト/レスポンスヘッダ (Cookie / Set-Cookie / Authorization を含む)**, 本文断片 |
| Chat | 会話履歴, ノート/アラート/サイトマップ要約, 添付 |

- 起動時、LLM が有効ならターミナルに「捕捉した Cookie / Authorization が外部 LLM へ送信される」旨の警告を表示する (§4.1)。
- ローカル完結を優先する場合は `[llm] base_url` を空にして LLM を無効にする。

---

## 11. ストレージ

### 11.1 レイアウト

`<data_dir>` は `%LOCALAPPDATA%\Furtex` (起動時に無ければ作成する。§4.1)。

```
<data_dir>/
  config.toml
  rules/
    deny.toml
    alerts.toml
    prompts.toml
  ca/
    ca.cert.pem
    ca.key.pem
  projects/
    <project>/
      project.json
      traffic/capture.jsonl
      notes.jsonl
      alerts.jsonl
      magic.jsonl
      magic_hits.jsonl
      sitemap.json
      browse_state.json
      analysis_state.json
      chat.jsonl           (default セッション)
      chat_sessions.json
      chat/<session>.jsonl
```

### 11.2 形式

- `notes.jsonl` / `alerts.jsonl` / `magic.jsonl` / `magic_hits.jsonl` / `capture.jsonl`:
  1 行 1 JSON。
- 読込時、パースできない行 (途中で切れた行など) はスキップし、件数を warn ログに出す。読込は継続する。
- `sitemap.json` / `browse_state.json` / `analysis_state.json` / `chat_sessions.json`:
  整形 JSON。
- JSON ファイル (`sitemap.json` / `browse_state.json` / `analysis_state.json` / `chat_sessions.json`、`alerts.jsonl` の全体書き換え) は一時ファイル `<file>.tmp` に書いて rename で置き換える (原子的置換)。JSONL (`capture.jsonl` / `notes.jsonl` / `magic.jsonl` / `magic_hits.jsonl` / チャット) は 1 行ずつ追記する。
- 旧版は `<file>.bak.1` 〜 `<file>.bak.10` として最大 10 世代保持し、それより古い世代は削除する (原子的置換を行うファイルのみ)。
- ID は**種類別**の `next_id()` で採番する (capture / note / alert / magic / magic_hit で別カウンタ)。
  プロジェクト切替時に、各ファイルの既存最大 ID へ同期する。
- 起動時のリング復元は `capture.jsonl` を末尾から逆読みし、必要な 10,000 件だけ読む (§4.1)。

### 11.3 ストレージ情報

`GET /api/storage` は以下を返す:
- プロジェクト合計サイズ、ファイル別サイズ (上位 60)、
- レコード/ノート/アラート/マジック件数、
- ボリュームの空き/総容量 (`fs4`)。

`POST /api/storage/open` はプロジェクトフォルダをエクスプローラーで開く。

---

## 12. HTTP API

すべて `http://127.0.0.1:<ui_port>` 配下。`/` と `/assets` 以外は Bearer 認証が必要 (§12.3)。

| メソッド | パス | 説明 |
|---|---|---|
| POST | `/api/session` | ワンタイムトークン → セッション ID (§12.3) |
| GET | `/` | UI (index.html) |
| GET | `/assets/{*path}` | UI アセット |
| GET | `/assets/brand/{*path}` | ブランドアセット |
| GET | `/api/state` | バージョン、ポート、LLM 状態、プロジェクト、ルール数、CA 情報、取りこぼし件数 (`dropped`) |
| GET/POST | `/api/projects` | 一覧 / 作成 (`{name}`) |
| POST | `/api/projects/active` | 切替 (`{name}`) |
| GET | `/api/traffic` | 一覧 (`limit`,`offset`,`host`,`contains`,`hide_static`,`browse_only`,`exclude_browse`) |
| GET | `/api/traffic/{id}` | 1 件 |
| GET | `/api/sitemap` | サイトマップ |
| GET | `/api/notes` | ノート一覧 (`kind`, `include_fp`) |
| POST | `/api/notes` | 追加 (`{kind,title,body,url?}`) |
| DELETE | `/api/notes/{id}` | 削除 |
| POST | `/api/notes/{id}/fp` | 偽陽性 (`{false_positive}`) |
| GET | `/api/alerts` | アラート (`include_fp`) |
| POST | `/api/alerts/fp` | 偽陽性 (`{rule_id,page_key,false_positive}`) |
| GET/PUT | `/api/rules/deny` | 禁止ルールのテキスト |
| GET/PUT | `/api/rules/alerts` | カスタムアラートテキスト |
| GET/PUT | `/api/rules/prompts` | プロンプトテキスト |
| POST | `/api/rules/prompts/reset` | 既定に戻す |
| GET | `/api/browse/status` | 状態 |
| POST | `/api/browse/stop` | 停止 |
| POST | `/api/browse/run` | 実行 (`{host?}`) |
| POST | `/api/reflect/reanalyze` | ページキー再分析 (`{page_key}`) |
| POST | `/api/analysis/page` | 1 件を手動でページ分析キューへ (`{id}`) |
| POST | `/api/analysis/page-limit/reset` | ページ分析の累計カウンタを 0 に戻す (§8.4) |
| GET | `/api/ca` | CA PEM/インストール手順 |
| POST | `/api/llm/test` | 接続テスト |
| POST | `/api/chat` | チャット (SSE) |
| DELETE | `/api/chat` | default 会話消去 |
| GET | `/api/chat/history` | 履歴 (`session`) |
| GET/POST | `/api/chat/sessions` | 一覧 / 作成 |
| DELETE | `/api/chat/sessions/{id}` | 削除 |
| GET/POST | `/api/magic` | 一覧 / 生成 (`{kind,label?,custom?}`) |
| DELETE/POST | `/api/magic/{id}` | 削除 / 有効切替 |
| GET | `/api/storage` | 使用量 |
| POST | `/api/storage/open` | フォルダを開く |
| GET | `/api/events?token=<session_id>` | WebSocket (§12.3) |

### 12.1 WebSocket イベント

`/api/events?token=<session_id>` は `AppEvent` を JSON で配信する。`type` で判別:

| type | 付随データ |
|---|---|
| `capture` | CaptureSummary |
| `alert` | Alert |
| `note` | Note |
| `browse` | BrowseStatus |
| `reflection` | `{page_key, state}` |
| `magic` | `{word_id, url, location}` |
| `config_reloaded` | なし |
| `resync` | なし (UI は `/api/state` と一覧を取り直す) |

### 12.2 チャット SSE

```
data: {"delta": "..."}
data: {"done": true}
data: {"error": "..."}
```

### 12.3 認証

1. 起動時、OS の CSPRNG でワンタイムトークン (32 バイト、base64url) を生成し、ターミナルに表示する。有効期限は 5 分。
2. UI は URL の `#t=<token>` (または入力欄) で受け取り、`POST /api/session {token}` へ送る。
3. サーバはトークンを定数時間比較で検証し、セッション ID (32 バイト、CSPRNG) を返してトークンを**即時失効**させる。
4. UI はセッション ID を `localStorage` に保存し、以後すべての API 呼び出しに `Authorization: Bearer <session_id>` を付ける。
5. セッションはプロセス内メモリのみ (再起動で全失効)。UI はトークンを URL から消す (`history.replaceState`)。
6. `/api/events` (WebSocket) はブラウザ API がヘッダを設定できないため `?token=<session_id>` で渡す。

- Cookie を使わないため、他サイトからのフォーム送信では資格情報が自動送信されない (CSRF 対策)。
- 認証失敗 (ヘッダなし・失効) は `401`。対象は `/api/session` を除く全 `/api/*`。
- `/` と `/assets` は認証不要 (UI 本体のみで、データを含まない)。

---

## 13. UI

### 13.1 レイアウト

- 左サイドバー: ダッシュボード / 通信 / サイトマップ / アラート / ノート / マジックワード /
  強制ブラウズ。下部: AI チャット / 設定。
- 上部: ページタイトル、プロジェクト選択、新規、接続状態、テーマ切替。
- 右下: ✨ フローティングボタン (ノート追加 / マジックワード生成 / AI 相談 / 強制ブラウズ / 設定)。
- 既定テーマ: **ライト**。`?theme=light|dark`、ヘッダの切替で変更し localStorage に保存。
- 画面は `#dashboard` 等のフラグメントで直接開ける。
- セッションが無いときはワンタイムトークン入力画面を表示する (URL の `#t=` があれば自動で引き換える。§12.3)。
- コードブロック (ノート・チャット・通信詳細・CA PEM など) と Markdown 内のインラインコードはクリックでコピーする。
- ブランドロゴが読み込めない場合、またはサイドバー省略表示 (幅 960px 以下) では、アプリケーションアイコン (`assets/brand/app.ico`) を表示する。
- サイドバー下部にバージョン (`/api/state` の `version`) を表示する。

### 13.2 ダッシュボード

- KPI: アラート数、High/Medium、通信数、サイトマップ、ノート数 (偽陽性は除外)。
- ページ分析の使用数/上限とリセットボタン (§8.4)。
- 重大度の内訳バー、WSTG 別サマリ、最近のアラート、強制ブラウズ状況、ストレージ。

### 13.3 通信

- フィルタ: ホスト、URL 含む、静的資源を隠す、強制ブラウズ (含む/のみ/除外)。
- 一覧 + 詳細 (パラメータ、反射、ヘッダ、本文)。詳細から「チャットへ」「ページ分析」(手動キュー追加)。

### 13.4 サイトマップ

- 検索、強制ブラウズ除外。
- バッジ: hits、discovered、discovery 種別。

### 13.5 アラート

- 重大度 KPI、重大度チップ、検索、WSTG 絞り込み、一括展開。
- WSTG → アラート名 → 個別の 3 階層 (名前は既定で折りたたみ)。
- 行ごとに「チャットへ」「偽陽性」、FP バッジ。
- 「偽陽性を表示」チェックで FP を表示。

### 13.6 ノート

- 種別チップ (すべて/トークン/サイト分析/ページ分析/マジック/反射/ペイロード提案/手動)。
- 「偽陽性を表示」チェック、ノート追加 (EasyMDE)、削除、チャットへ、偽陽性。
- Markdown 描画 (HTML エスケープ、見出し・強調・リスト・引用・リンク・コードブロック・表に対応)。
- コードブロックとインラインコードはクリックでコピーする。

### 13.7 マジックワード

- 生成フォーム (テキスト/数値/日付/カスタム、ラベル)。
- 一覧 (コピー/有効化/削除)。
- 反射検知一覧 (時刻、値、位置、URL)。

### 13.8 強制ブラウズ

- ホスト選択、実行/停止/更新。
- 状態、投入/発見数、選定リスト、理由、進捗、停止理由。

### 13.9 設定

- 禁止ルール、カスタムアラートルール、CA、LLM 接続テスト、LLM プロンプト編集。

### 13.10 AI チャット

- 左: 会話履歴 (新規/切替/削除)。右: ヘッダ (モデル/参照データ)、添付チップ、
  メッセージ (吹き出し・アバター・Markdown・ストリーミング)、入力欄。
- Enter 送信 / Shift+Enter 改行。
- メッセージの Markdown は HTML エスケープして描画する (ノートと同じ要件。§13.6)。表とコードブロックに対応し、コードはクリックでコピーする。
- 提案チップ (空状態)。
- 添付: ノート/通信/アラートの「チャットへ」で追加。

---

## 14. エラー処理・ログ

- API は `{"ok":false,"detail":...}` またはテキストでエラーを返す。
- ステータス: 400 (入力不正/LLM 未設定/パース失敗)、401 (認証なし/セッション失効)、404 (未存在)、500 (I/O)、502 (上流エラー)、503 (LLM キュー満杯など一時的な利用不可)。
- プロキシの上流失敗: `502` テキスト + レコード `status=502`。
- ログ: tracing で標準出力 (ファイル出力なし)。レベルは `RUST_LOG` で制御。
- `/api/state` は API キーの有無と末尾 4 文字のみ返す (値全体は返さない)。
- ログに `Authorization` / `Cookie` / `api_key` の値を出さない (マスクする)。
- 起動時の読込失敗は既定値で継続 (config/deny/alerts/prompts)。

---

## 15. 制限・既知の挙動

| 項目 | 挙動 |
|---|---|
| テキスト本文 | 先頭 `text_body_bytes` のみ保存。超過は `truncated=true` |
| バイナリ本文 | 保存しない (サイズ/MIME のみ)。LLM 対象外 |
| 転送量 | 無制限 (ストリーミング) |
| ヘッダ上限 | hyper の既定値に従う (明示設定なし) |
| リング | 10,000 件。UI の検索対象はリングのみ。証拠をこのツールから検索しないのは意図的な仕様 (ディスクは外部ツールで参照)。リング外の `GET /api/traffic/{id}` は 404 |
| HTTP/2 | TLS 上で ALPN h2。平文 h2c のプロキシ直結は非対応 |
| WebSocket | サーバ側は upgrade に対応するが、上流 101 の完全中継は未実装 (現状 WS は限定的) |
| 反射検出 | レスポンス本文のみ。ヘッダ反射は対象外。値は 6 文字以上かつ本文中の出現 3 回以下 (§5.1 で変更可) |
| 反射重複排除 | ページキー単位。同一ページの 2 件目以降は LLM 送信なし |
| マジックワード | 生成後の通信のみ。ヘッダ/URL のみの検出は LLM に送られない |
| ページ分析 | メソッド + ページキー単位の重複排除。反射分析のフラグは更新しない。上限はプロジェクト累計 |
| WSTG アラート | 指定ステータスのみ。カスタムルールは常時 |
| 偽陽性 | 一覧非表示。LLM コンテキストには残し `[偽陽性]` を付記する (§10.3) |
| 強制ブラウズ | フォルダのみ。browse 由来は再帰トリガーしない。許可ホスト外は実行しない |
| 認証 | Bearer 認証。セッション ID は localStorage、Cookie は使わない (§12.3) |
| JSON 本文 | `analysis.json_params=true` (既定) で文字列値 1 階層のみパラメータ化 |
| LLM 送信 | Page / Magic 分析は Cookie / Set-Cookie / Authorization を含むヘッダを送信 (§10.5) |
| CA 鍵 | `ca.key.pem` の ACL と診断後の信頼ストア削除は運用者責任 |
| curl | 環境の curl が `--http2` 非対応の場合あり (Edge/CDP で確認) |

---

## 16. ビルド・配布

```powershell
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo build --release
# → target/release/FURTEX.exe
```

- 単一 exe (CRT 静的リンク、追加 DLL 不要)。
- アイコン/バージョン情報は `build.rs` + `res/app.rc` + `res/app.ico`。
  Windows SDK の `rc.exe` が見つかる場合のみ埋め込み、無い場合は警告して続行する。
- ブランドアセットは `assets/brand/` から埋め込み (`rust-embed`)。
- dev プロファイルは `debug = false` (MSVC D8050 回避)。

---

## 17. テスト

- `cargo test`:
  - SecLists のフォルダ抽出 (ファイル/クエリ無し)
  - 反射の文字境界 (マルチバイト、文字数基準)
  - 反射の最小長/出現回数 (既定 6 文字/3 回)
  - 日本語本文での反射検出
  - 強制ブラウズのフォルダ算出
  - 禁止ルールの一致と 403 記録
  - 自己ループガード (ループバック IP 判定)
  - プロジェクト切替時の ID 同期 (種類別カウンタ)
  - 強制ブラウズの 429 即時停止
  - 壊れた JSONL 行のスキップ (読込が継続すること)
  - マジックワードの `apply_from` 境界
  - ページ分析の素材 (リクエスト/レスポンスのヘッダ・ボディ断片、合計 65535 バイト) 打ち切り
  - ページ分析のメソッド別重複排除 (GET/POST は別ページ、同一メソッドは同一)
  - 既定プロンプトと既定 TOML の一致・日本語/簡潔出力の指示
- 手動/E2E:
  - 認証 (ワンタイムトークン → セッション ID、Bearer 必須、401)
  - ページ分析の手動キュー (API/UI)、上限・非 HTML の拒否
  - Markdown 表の描画とコードブロック/インラインコードのコピー
  - HTTP/2 (Edge + CDP の `protocol`)
  - gzip 透過 (ブラウザ fetch)
  - 圧縮ボム (伸長後サイズが上限で止まること)
  - バイナリのメタデータ保存
  - マジックワード検知 → LLM 分析
  - ページ分析の重複排除とペイロード提案
  - 偽陽性の表示制御
  - プロンプト設定の反映・ホットリロード
  - WebSocket 取りこぼし時の `resync` 受信

---

## 18. 付録: 既定ファイル

- `config.toml`: `src/config.rs` の `DEFAULT_CONFIG_TOML`
- `rules/deny.toml`: `DEFAULT_DENY_TOML`
- `rules/alerts.toml`: `DEFAULT_ALERTS_TOML`
- `rules/prompts.toml`: `src/prompts.rs` の `DEFAULT_PROMPTS_TOML` (既定プロンプト全文。日本語・簡潔出力を指示)

いずれも起動時に存在しなければ生成される。編集後は自動再読込される。
既存の `prompts.toml` は上書きされない。既定に戻す場合は `POST /api/rules/prompts/reset` (§12)。
