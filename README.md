<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-dark.svg">
    <img src="assets/brand/logo.svg" alt="FURTEX" width="420">
  </picture>
</p>

<h1 align="center">FURTEX</h1>

<p align="center">
  バックグラウンドの fuzzing と通信の傍受を、LLM で「次の一手」に変える。<br>
  手動 Web アプリケーション診断のための、ローカル観測アシスタント。
</p>

<p align="center">
  <img alt="Platform: Windows x64" src="https://img.shields.io/badge/platform-Windows%20x64-0078D4">
  <img alt="Rust 2024 edition" src="https://img.shields.io/badge/Rust-2024%20edition-000000?logo=rust">
  <img alt="LLM: OpenAI-compatible" src="https://img.shields.io/badge/LLM-OpenAI--compatible-6f42c1">
</p>

> [!IMPORTANT]
> 本ツールは、診断許可を得たシステムに対してのみ使用してください。
> 強制ブラウズやプロキシ経由の通信は、対象サービスに実際のリクエストを送信します。
> スコープ、レート制限、禁止ルールを確認してから実行してください。

---

## FURTEX とは

FURTEX は、ARTEX が示した「計画 → 実行 → 観測 → 再計画」という自律的な攻撃ループに着想を得て作られた、Windows x64 向けのローカル診断ツールです。

自律型ツールのように攻撃そのものを自動化するのではなく、ループのうち **「観測」と「材料集め」** を担当します。バックグラウンドでディレクトリを fuzzing し、プロキシで通信を傍受・記録し、LLM が反射点・ページ内容・マジックワードを解析します。診断士は、得られた材料をもとに検証の優先順位を決め、最終的な判断と報告を行います。

## スクリーンショット

|ダッシュボード|通信|
|:-:|:-:|
|![](assets/screenshots/dashboard.png)|![](assets/screenshots/connections.png)|
|サイトマップ|アラート|
| ![](assets/screenshots/sitemap.png) | ![](assets/screenshots/alert.png) |
|ノート|マジックワード|
|![](assets/screenshots/note.png)|![](assets/screenshots/magic_word.png)|
|強制ブラウズ|LLM|
|![](assets/screenshots/force_browse.png)|![](assets/screenshots/llm.png)|

## 主な機能

| 機能 | 内容 |
|---|---|
| 通信の傍受 | HTTP/1.1 / HTTP/2、HTTPS MITM、gzip / deflate / br のデコード、テキスト本文の保存、バイナリのメタデータ記録 |
| バックグラウンド fuzzing | SecLists を使ったフォルダ探索。LLM によるリスト選定、レート/並行制御、429 即時停止、403 連続停止 |
| LLM 分析 | 反射コンテキストからの XSS ペイロード案、ページ分析、マジックワード分析、文脈付き AI チャット |
| 調査の整理 | サイトマップ（observed / discovered）、ノート、WSTG/カスタムアラート、トークン観察、偽陽性フラグ |
| 人間の関与 | 手動ページ分析キュー、再分析、ノート/通信/アラートのチャット添付、プロジェクト分離 |

### バックグラウンド強制ブラウズ

新しいホストやフォルダを検知すると、SecLists の語彙から候補を生成して探索します。LLM が CMS やサーバ情報から使うリストを選び、レート制限と並行数を守って実行します。

- 429 を受けるとワーカー全体を即時停止
- 403 がホストごとに連続すると、そのホストだけ停止
- `deny` ルールに一致する候補は送信しない
- `allow_hosts` で対象ホストを限定できる

### LLM による分析

LLM 連携は任意です。OpenAI 互換の `/chat/completions` を設定すると、次の分析が有効になります。

- **反射分析**: パラメータがレスポンスに反射した箇所を切り出し、最小の XSS ペイロード案と根拠をノート化
- **ページ分析**: 目的、入力、認証、リンク、所見、次の確認候補を抽出
- **マジックワード**: 一意なマーカー（文字列・数値・日付）を生成し、後続通信での出現位置を検出して分析
- **AI チャット**: ノート、通信、アラートを添付し、サイトマップ・アラート・ノートの要約を文脈に相談

`base_url`・`model`・API キーが揃ったときだけ有効です。`base_url` を空にすると LLM 連携は無効になり、外部 LLM へのデータ送信を止められます。

### 観測結果を人間が使える形に

- サイトマップは実際に観測した `observed` と、強制ブラウズで見つけた `discovered` を区別
- WSTG を参考にしたアラートと、カスタム正規表現アラートを重大度付きで集約
- Cookie の初出・ローテーション、Bearer/JWT、CSRF トークンの初出をノート化
- 偽陽性は一覧から隠しつつ、LLM のコンテキストには残す
- 通信詳細から「チャットへ」「ページ分析」へ直接送れる

## クイックスタート

### 1. 起動する

ビルド済みの `FURTEX.exe` を実行します。ソースから作る場合は「ビルドとテスト」を参照してください。

起動すると `%LOCALAPPDATA%\Furtex` に設定・CA・SecLists の雛形・プロジェクトが生成され、次の 2 ポートがループバック限定で開きます。

- プロキシ: `127.0.0.1:8080`
- UI/API: `127.0.0.1:17890`

ブラウザが自動で開きます（`open_browser = true`）。開かない場合は、ターミナルに表示された UI の URL を開いてください。

```text
=== Furtex Inspector ===
プロキシ: http://127.0.0.1:8080
UI:      http://127.0.0.1:17890/#t=...
ワンタイムトークン (5 分有効・1 回限り): ...
```

ワンタイムトークンは **5 分有効・1 回限り** です。自動で開いた場合は URL の `#t=` から引き換えられます。手動で開いた場合は UI に貼り付けてください。引き換えたセッション ID は、そのタブ内だけで使われます。

### 2. ブラウザのプロキシを設定する

ブラウザまたは OS のプロキシ設定を `127.0.0.1:8080` にします。

Firefox など、OS のプロキシ設定を既定で使わないブラウザでは、ブラウザ側で明示的に設定してください。プロキシはループバックにのみバインドされるため、同じマシン以外からは接続できません。

### 3. HTTPS を傍受する

HTTPS の通信を解析するには、生成された CA 証明書を信頼されたルート証明機関へ追加します。

```text
%LOCALAPPDATA%\Furtex\ca\ca.cert.pem
```

UI の設定画面にも CA の導入手順が表示されます。診断が終わったら、追加した CA を信頼ストアから削除してください。`ca.key.pem` は秘密鍵なので、取り扱いに注意してください。

### 4. 対象アプリを操作する

プロキシを設定したブラウザで、対象アプリを普段どおり操作します。通信は自動で記録され、ダッシュボード、通信、サイトマップ、アラート、ノートに反映されます。

必要に応じて、強制ブラウズ画面から手動実行できます。

### 5. LLM を有効にする（任意）

`%LOCALAPPDATA%\Furtex\config.toml` の `[llm]` を設定します。

```toml
[llm]
base_url = "https://api.openai.com/v1"   # OpenAI 互換 API のベース URL
api_key_env = "FURTEX_LLM_API_KEY"       # 環境変数名、キーファイル、または .env
model = "your-model"
```

API キーは次のいずれかで渡します。

- 環境変数 `FURTEX_LLM_API_KEY`
- `api_key_env` に指定したファイル
- `%LOCALAPPDATA%\Furtex\.env`

設定画面の「接続をテスト」で疎通を確認できます。設定ファイルの多くはホットリロードされますが、ポートや上流 TLS 検証など起動時に固定される設定、および環境変数の変更は再起動が必要です。

> [!WARNING]
> LLM を有効にすると、解析対象の一部が外部エンドポイントへ送信されます。
> ページ分析・マジックワード分析では、**Cookie / Set-Cookie / Authorization を含むヘッダ** が送信されます。
> 機密性の高い対象では、ローカル LLM を使うか `base_url` を空にして LLM を無効にしてください。

## 診断の流れ

1. **スコープを限定する** — `browse.allow_hosts` に対象ホストを列挙し、意図しないホストへの探索を防ぎます。
2. **破壊的な操作を禁止する** — `rules/deny.toml` にログアウト、削除、購入などのパスを登録します。強制ブラウズは一致した候補を送信しません。
3. **手動でアプリを触る** — 認証、画面遷移、検索、フォーム送信など、診断士が実際の操作を行います。
4. **観測を確認する** — ダッシュボード、通信、サイトマップ、アラート、ノートを見て、入力点・反射・トークン・気になる挙動を拾います。
5. **強制ブラウズを実行する** — 未見のフォルダや管理画面を探索し、`discovered` としてサイトマップに追加します。
6. **LLM の分析とチャットを使う** — ページ所見、ペイロード案、次の確認候補を材料に、検証の優先順位を決めます。
7. **手動で検証する** — 候補を実際に試し、再現手順と根拠をノートに残して報告します。

## 設定とデータ

### 設定ファイル

`%LOCALAPPDATA%\Furtex` 配下に生成されます。`rules/` 配下の設定は変更後に自動で再読込されます。`config.toml` も多くの項目は再読込されますが、ポートや上流 TLS 検証など起動時に固定される項目は再起動が必要です。

| ファイル | 役割 |
|---|---|
| `config.toml` | ポート、LLM、強制ブラウズ、キャプチャ、解析の設定 |
| `rules/deny.toml` | プロキシと強制ブラウズで拒否するルール |
| `rules/alerts.toml` | カスタム正規表現アラート |
| `rules/prompts.toml` | 反射・ページ・マジックワード・チャット・ブラウズ選定のプロンプト |

### プロジェクトデータ

診断対象や案件ごとにプロジェクトを分けられます。主なファイルは次のとおりです。

```text
%LOCALAPPDATA%\Furtex\projects\<project>\
  traffic\capture.jsonl     # 通信記録
  notes.jsonl               # ノート（Markdown）
  alerts.jsonl              # WSTG / カスタムアラート
  magic.jsonl               # マジックワード
  magic_hits.jsonl          # マジックワードの検出
  sitemap.json              # サイトマップ
  browse_state.json         # 強制ブラウズの投入済み URL
  analysis_state.json       # 解析の重複排除状態
  chat_sessions.json        # AI チャットの会話一覧
  chat\<session>.jsonl      # AI チャットのメッセージ
```

通信記録は JSONL で追記され、サイトマップや解析状態などの JSON は一時ファイル + rename で置き換えられます。UI がメモリに保持する通信は直近 10,000 件です。それより古い記録もディスクには残ります。

### 設定例

対象ホストを限定する:

```toml
[browse]
allow_hosts = ["app.example.com", "*.example.com"]
```

ログアウト系を強制ブラウズから除外する:

```toml
[[rule]]
id = "deny-logout"
pattern = "(?i)^/(logout|signout)(/|$)"
target = "path"
enabled = true
description = "セッションを破棄する操作を強制ブラウズから除外"
```

## 安全に使うために

- **許可された対象だけを診断する** — 本ツールは実際にリクエストを送信します。
- **CA 秘密鍵を保護する** — `ca.key.pem` はローカル CA の秘密鍵です。共有・流出に注意してください。
- **診断後に CA を削除する** — 信頼ストアに残したままだと、同じ CA で発行された証明書が信頼されます。
- **LLM への送信内容を確認する** — Cookie / Authorization を含むヘッダが送られる場合があります。
- **`allow_hosts` と `deny` を先に設定する** — 強制ブラウズの暴走や意図しない状態変更を防ぎます。
- **上流 TLS 検証は既定で無効** — `[proxy] verify_upstream_tls = false` が既定です。必要に応じて `true` に変更し、再起動してください。
- **偽陽性を前提にする** — WSTG アラートや LLM の提案は、必ず人間が再現・確認してください。

## ビルドとテスト

### 必要環境

- Windows 10 / 11 x64
- Rust 1.85 以降（edition 2024）
- MSVC ツールチェーン
- Windows SDK の `rc.exe`（アイコン/バージョン情報の埋め込みに使用。無い場合は警告して続行）

### ビルド

```powershell
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo build --release
# → target/release/FURTEX.exe
```

単一 exe（CRT 静的リンク、追加 DLL 不要）です。アイコンとバージョン情報は `build.rs` + `res/app.rc` + `res/app.ico` で埋め込みます。

### テスト

```powershell
cargo test
```

解析、強制ブラウズ、認証、永続化などのユニットテストが実行されます。

## 既知の制限

| 項目 | 内容 |
|---|---|
| テキスト本文 | 先頭 `text_body_bytes`（既定 64 KiB）のみ保存。超過分は truncated |
| バイナリ本文 | 保存せず、サイズと MIME のみ記録 |
| UI の通信一覧 | 直近 10,000 件。ディスクには全件残る |
| WebSocket | 上流 101 の完全な双方向中継は未実装 |
| HTTP/2 | TLS 上の ALPN h2 のみ。平文 h2c のプロキシ直結は非対応 |
| HTTP/3 | 非対応 |
| 自動攻撃 | エクスプロイト実行・認証突破は行わない |
| ページ分析 | プロジェクト累計の上限（既定 2,000 件）あり。設定で変更・リセット可能 |
| 配布対象 | 公式は Windows x64。他 OS はソースからのビルドが必要（未検証） |

## ARTEX との関係

FURTEX は、ARTEX の自律的な攻撃ループから着想を得ています。ただし、ARTEX のコードを使用した派生ではなく、提携・後援関係もありません。FURTEX は ARTEX の代替ではなく、人間の診断を支援する観測ツールです。

## ドキュメント

- [詳細仕様（furtex_specification.md）](furtex_specification.md) — 設定項目、データ形式、解析ロジック、API、UI、制限事項

不具合報告や改善提案は Issue / Pull Request でお願いします。
