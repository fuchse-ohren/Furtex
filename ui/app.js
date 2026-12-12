'use strict';
/* global EasyMDE */

/*
 * Furtex Inspector — embedded SPA
 *
 * Plain ES2020, no build step, no framework. Everything is served same-origin
 * from / and /assets/... by the Rust backend.
 */
(function () {
  const SID_KEY = 'furtex.sid';
  const THEME_KEY = 'furtex.theme';

  const ROUTES = {
    dashboard: { title: 'ダッシュボード', crumb: 'dashboard', nav: 'dashboard' },
    traffic: { title: '通信', crumb: 'traffic', nav: 'traffic' },
    sitemap: { title: 'サイトマップ', crumb: 'sitemap', nav: 'sitemap' },
    alerts: { title: 'アラート', crumb: 'alerts', nav: 'alerts' },
    notes: { title: 'ノート', crumb: 'notes', nav: 'notes' },
    magic: { title: 'マジックワード', crumb: 'magic', nav: 'magic' },
    browse: { title: '強制ブラウズ', crumb: 'browse', nav: 'browse' },
    chat: { title: 'Furtex LLM', crumb: 'chat', nav: 'chat' },
    settings: { title: '設定', crumb: 'settings', nav: 'settings' }
  };

  const SEVERITIES = ['high', 'medium', 'low', 'info'];
  const SEVERITY_LABEL = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
  const NOTE_KINDS = [
    { kind: '', label: 'すべて' },
    { kind: 'site', label: 'サイト分析' },
    { kind: 'site_page', label: 'ページ分析' },
    { kind: 'token', label: '認証' },
    { kind: 'reflection', label: '反射型' },
    { kind: 'magic', label: '格納型' },
    { kind: 'xss_payload_proposal', label: 'ペイロード提案' },
    { kind: 'manual', label: '手動' }
  ];
  const NOTE_KIND_LABEL = {
    token: '認証',
    site: 'サイト分析',
    site_page: 'ページ分析',
    magic: '格納型',
    reflection: '反射型',
    xss_payload_proposal: 'ペイロード提案',
    manual: '手動'
  };
  const MAGIC_KIND_LABEL = { text: 'テキスト', number: '数値', date: '日付', custom: 'カスタム' };
  const DISCOVERY_LABEL = { folder: 'フォルダ', forbidden: '403', listing: 'リスティング', redirect: 'リダイレクト', other: 'その他' };

  const state = {
    sid: '',
    route: 'dashboard',
    renderEpoch: 0,
    appState: null,
    projects: [],
    gateVisible: false,
    socketOpen: false,
    ws: null,
    wsRetry: 0,
    wsTimer: null,
    wsHadConnection: false,
    resyncing: false,
    authFailureNoted: false,
    noteEditor: null,
    modalOnClose: null,
    dashboardTimer: null,
    filterTimers: Object.create(null),
    traffic: {
      items: [],
      total: 0,
      page: 0,
      limit: 100,
      host: '',
      contains: '',
      hideStatic: true,
      browseFilter: '',
      detail: null,
      detailTab: 'params',
      reqSeq: 0
    },
    sitemap: { raw: null, query: '', excludeBrowse: false, dropped: 0 },
    alerts: { items: [], includeFp: false, severities: new Set(), query: '', wstg: '', expandAll: false },
    notes: { items: [], includeFp: false, kind: '' },
    magic: { words: [], hits: [] },
    browse: { status: null, hosts: [], host: '', pollTimer: null, lastPollErrorAt: 0 },
    chat: {
      sessions: [],
      active: null,
      messages: [],
      attachments: { notes: new Map(), captures: new Map(), alerts: new Map() },
      streaming: false,
      streamAssistant: null,
      streamText: '',
      renderPending: false,
      loaded: false
    },
    settings: null
  };

  const caches = {
    captures: new Map(),
    notes: new Map(),
    alerts: new Map(),
    sitemap: null
  };

  const els = {
    app: document.getElementById('app'),
    appShell: document.getElementById('appShell'),
    boot: document.getElementById('bootScreen'),
    tokenGate: document.getElementById('tokenGate'),
    tokenForm: document.getElementById('tokenForm'),
    tokenInput: document.getElementById('tokenInput'),
    tokenError: document.getElementById('tokenError'),
    tokenSubmit: document.getElementById('tokenSubmit'),
    themeToggle: document.getElementById('themeToggle'),
    themeIcon: document.getElementById('themeIcon'),
    projectSelect: document.getElementById('projectSelect'),
    newProjectBtn: document.getElementById('newProjectBtn'),
    connIndicator: document.getElementById('connIndicator'),
    connText: document.getElementById('connText'),
    sideConnDot: document.getElementById('sideConnDot'),
    sideConnText: document.getElementById('sideConnText'),
    pageTitle: document.getElementById('pageTitle'),
    crumbScreen: document.getElementById('crumbScreen'),
    navAlertBadge: document.getElementById('navAlertBadge'),
    fabWrap: document.getElementById('fabWrap'),
    fabBtn: document.getElementById('fabBtn'),
    fabMenu: document.getElementById('fabMenu'),
    drawerRoot: document.getElementById('drawerRoot'),
    drawerPanel: document.getElementById('drawerPanel'),
    modalRoot: document.getElementById('modalRoot'),
    toastRoot: document.getElementById('toastRoot'),
    brandLogo: document.getElementById('brandLogo')
  };

  /* ============================== small helpers ============================== */

  function qs(sel, root) { return (root || document).querySelector(sel); }
  function qsa(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

  function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (ch) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
    });
  }

  function attr(value) { return esc(value); }

  function num(value, fallback) {
    const n = Number(value);
    return Number.isFinite(n) ? n : (fallback == null ? 0 : fallback);
  }

  function pad2(n) { return String(n).padStart(2, '0'); }

  function fmtTime(ts) {
    if (ts == null || ts === '') return '—';
    const d = new Date(Number(ts));
    if (!Number.isFinite(d.getTime())) return '—';
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function fmtDateTime(ts) {
    if (ts == null || ts === '') return '—';
    const d = new Date(Number(ts));
    if (!Number.isFinite(d.getTime())) return '—';
    try {
      return d.toLocaleString('ja-JP', {
        year: 'numeric', month: '2-digit', day: '2-digit',
        hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
      });
    } catch (e) {
      return d.toISOString();
    }
  }

  function fmtNum(n) {
    try { return Number(n || 0).toLocaleString('ja-JP'); } catch (e) { return String(n || 0); }
  }

  function fmtBytes(n) {
    const bytes = Number(n);
    if (!Number.isFinite(bytes) || bytes < 0) return '—';
    if (bytes < 1024) return bytes + ' B';
    const units = ['KB', 'MB', 'GB', 'TB'];
    let value = bytes / 1024;
    let i = 0;
    while (value >= 1024 && i < units.length - 1) { value /= 1024; i++; }
    const digits = value >= 100 ? 0 : value >= 10 ? 1 : 2;
    return value.toFixed(digits) + ' ' + units[i];
  }

  function pct(part, total) {
    if (!total) return 0;
    return Math.max(0, Math.min(100, (Number(part) / Number(total)) * 100));
  }

  function truncate(text, max) {
    const s = String(text == null ? '' : text);
    return s.length > max ? s.slice(0, max) + '…' : s;
  }

  function safeHref(raw) {
    try {
      const u = new URL(String(raw || ''), window.location.href);
      if (u.protocol === 'http:' || u.protocol === 'https:') return u.href;
    } catch (e) { /* fall through */ }
    return '#';
  }

  function externalLink(raw, label, cls) {
    const href = safeHref(raw);
    const text = label == null ? raw : label;
    if (href === '#') return '<span class="' + attr(cls || 'muted') + '">' + esc(text) + '</span>';
    return '<a class="' + attr(cls || '') + '" href="' + attr(href) + '" target="_blank" rel="noopener noreferrer">' + esc(text) + '</a>';
  }

  function pageKeyFromUrl(raw) {
    try {
      const u = new URL(String(raw || ''));
      return u.protocol + '//' + u.host + u.pathname;
    } catch (e) { return ''; }
  }

  function hostOf(raw) {
    try { return new URL(String(raw || '')).host; } catch (e) { return ''; }
  }

  function statusClass(status) {
    const s = Number(status);
    if (s >= 200 && s < 300) return 'status-2xx';
    if (s >= 300 && s < 400) return 'status-3xx';
    if (s >= 400 && s < 500) return 'status-4xx';
    if (s >= 500) return 'status-5xx';
    return '';
  }

  function severityBadge(sev) {
    const s = SEVERITIES.indexOf(sev) >= 0 ? sev : 'info';
    return '<span class="badge badge-' + s + '">' + esc(SEVERITY_LABEL[s]) + '</span>';
  }

  function noteKindBadge(kind) {
    return '<span class="badge badge-info">' + esc(NOTE_KIND_LABEL[kind] || kind || 'ノート') + '</span>';
  }

  function discoveryBadge(kind) {
    if (!kind) return '';
    return '<span class="badge">' + esc(DISCOVERY_LABEL[kind] || kind) + '</span>';
  }

  function emptyBlock(title, text, actionHtml) {
    return '<div class="empty">' +
      '<div class="empty-icon" aria-hidden="true">◇</div>' +
      '<strong>' + esc(title || 'データがありません') + '</strong>' +
      (text ? '<span>' + esc(text) + '</span>' : '') +
      (actionHtml || '') +
      '</div>';
  }

  function loadingBlock(text) {
    return '<div class="loading-block"><span class="spinner" aria-hidden="true"></span><span>' + esc(text || '読み込み中…') + '</span></div>';
  }

  function loadingCard(text) {
    return '<section class="card">' + loadingBlock(text) + '</section>';
  }

  function checked(value) { return value ? ' checked' : ''; }
  function selected(value, expected) { return String(value) === String(expected) ? ' selected' : ''; }

  function debounce(key, fn, wait) {
    if (state.filterTimers[key]) clearTimeout(state.filterTimers[key]);
    state.filterTimers[key] = setTimeout(function () {
      delete state.filterTimers[key];
      fn();
    }, wait == null ? 300 : wait);
  }

  function noteIdKey(id) { return String(id); }

  function alertKey(alert) {
    if (!alert) return '';
    return String(alert.rule_id || '') + '|' + String(alert.page_key || '');
  }

  function localStorageRemove(key) {
    try { window.localStorage.removeItem(key); } catch (e) { /* private mode */ }
  }
  function localStorageGet(key) {
    try { return window.localStorage.getItem(key) || ''; } catch (e) { return ''; }
  }
  function localStorageSet(key, value) {
    try { window.localStorage.setItem(key, value); } catch (e) { /* private mode */ }
  }

  /* ============================== toasts & clipboard ============================== */

  function showToast(message, kind, timeout) {
    if (!els.toastRoot) return;
    kind = kind || 'info';
    const el = document.createElement('div');
    el.className = 'toast ' + kind;
    const icon = document.createElement('span');
    icon.className = 'toast-icon';
    icon.textContent = kind === 'success' ? '✓' : kind === 'error' ? '!' : kind === 'warn' ? '!' : 'i';
    const body = document.createElement('span');
    body.className = 'toast-body';
    body.textContent = String(message == null ? '' : message);
    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'toast-close';
    close.setAttribute('aria-label', '通知を閉じる');
    close.textContent = '×';
    el.appendChild(icon);
    el.appendChild(body);
    el.appendChild(close);
    els.toastRoot.appendChild(el);
    const life = timeout || (kind === 'error' ? 7000 : 4800);
    const timer = setTimeout(remove, life);
    close.addEventListener('click', remove);
    function remove() {
      clearTimeout(timer);
      if (!el.isConnected) return;
      el.classList.add('leaving');
      setTimeout(function () { el.remove(); }, 190);
    }
  }

  async function copyText(text, successMessage) {
    const value = String(text == null ? '' : text);
    try {
      if (navigator.clipboard && window.isSecureContext !== false) {
        await navigator.clipboard.writeText(value);
      } else {
        const ta = document.createElement('textarea');
        ta.value = value;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        ta.remove();
        if (!ok) throw new Error('copy failed');
      }
      showToast(successMessage || 'コピーしました', 'success');
    } catch (e) {
      showToast('クリップボードへのコピーに失敗しました', 'error');
    }
  }

  /* ============================== API wrapper ============================== */

  class ApiError extends Error {
    constructor(message, status, detail) {
      super(message);
      this.name = 'ApiError';
      this.status = status;
      this.detail = detail;
    }
  }

  async function readErrorDetail(res) {
    let text = '';
    try { text = await res.text(); } catch (e) { return 'HTTP ' + res.status; }
    if (!text) return 'HTTP ' + res.status;
    try {
      const data = JSON.parse(text);
      if (data && typeof data.detail === 'string') return data.detail;
      if (data && typeof data.error === 'string') return data.error;
      if (data && typeof data.message === 'string') return data.message;
      return text.slice(0, 800);
    } catch (e) {
      return text.slice(0, 800);
    }
  }

  async function api(path, options) {
    const opts = options || {};
    const headers = Object.assign({}, opts.headers || {});
    if (state.sid && !path.startsWith('/api/session')) {
      headers.Authorization = 'Bearer ' + state.sid;
    }
    const init = { method: opts.method || 'GET', headers: headers };
    if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.body);
    }
    let res;
    try {
      res = await fetch(path, init);
    } catch (e) {
      if (!opts.silent) showToast('通信に失敗しました。接続を確認してください。', 'error');
      throw new ApiError('通信に失敗しました', 0, e && e.message);
    }
    if (res.status === 401 && !path.startsWith('/api/session')) {
      handleUnauthorized();
      throw new ApiError('セッションが失効しました', 401, '認証エラー');
    }
    if (!res.ok) {
      const detail = await readErrorDetail(res);
      if (!opts.silent) showToast(detail || ('HTTP ' + res.status), 'error');
      throw new ApiError(detail || ('HTTP ' + res.status), res.status, detail);
    }
    if (opts.raw) return res;
    if (res.status === 204) return null;
    const ct = String(res.headers.get('content-type') || '');
    if (ct.indexOf('application/json') >= 0) {
      return res.json();
    }
    const text = await res.text();
    if (!text) return null;
    try { return JSON.parse(text); } catch (e) { return text; }
  }

  async function createSession(token) {
    let res;
    try {
      res = await fetch('/api/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: token })
      });
    } catch (e) {
      throw new ApiError('サーバーに接続できません', 0, 'サーバーに接続できません。Furtex が起動しているか確認してください。');
    }
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok) {
      const detail = (data && (data.detail || data.error)) || ('HTTP ' + res.status);
      throw new ApiError(detail, res.status, detail);
    }
    if (!data || typeof data.session !== 'string' || !data.session) {
      throw new ApiError('セッション ID を取得できませんでした', res.status, 'セッション ID を取得できませんでした。');
    }
    return data.session;
  }

  function handleUnauthorized() {
    if (state.gateVisible) return;
    localStorageRemove(SID_KEY);
    state.sid = '';
    state.authFailureNoted = true;
    showTokenGate('セッションが失効しました。ターミナルに表示された新しいワンタイムトークンを入力してください。');
  }

  /* ============================== modal / confirm ============================== */

  function openModal(options) {
    const opt = options || {};
    state.modalOnClose = typeof opt.onClose === 'function' ? opt.onClose : null;
    const size = opt.size === 'sm' ? ' modal-sm' : opt.size === 'lg' ? ' modal-lg' : '';
    els.modalRoot.innerHTML =
      '<div class="modal-backdrop" data-action="close-modal"></div>' +
      '<section class="modal-card' + size + '" role="dialog" aria-modal="true" aria-labelledby="modalTitle">' +
        '<header class="modal-head">' +
          '<div><h2 id="modalTitle">' + esc(opt.title || '') + '</h2>' +
          (opt.subtitle ? '<p>' + esc(opt.subtitle) + '</p>' : '') +
          '</div>' +
          '<button type="button" class="icon-btn" data-action="close-modal" aria-label="閉じる"><svg class="icon" aria-hidden="true"><use href="#i-close"></use></svg></button>' +
        '</header>' +
        '<div class="modal-body">' + (opt.body || '') + '</div>' +
        (opt.footer ? '<footer class="modal-footer">' + opt.footer + '</footer>' : '') +
      '</section>';
    els.modalRoot.hidden = false;
    document.body.classList.add('modal-open');
    setTimeout(function () {
      const focusable = qs('input:not([type="hidden"]), textarea, select, button', els.modalRoot);
      if (focusable) { try { focusable.focus(); } catch (e) { /* ignore */ } }
    }, 30);
  }

  function closeModal() {
    const cb = state.modalOnClose;
    state.modalOnClose = null;
    if (state.noteEditor) {
      try { state.noteEditor.toTextArea(); } catch (e) { /* ignore */ }
      state.noteEditor = null;
    }
    els.modalRoot.hidden = true;
    els.modalRoot.innerHTML = '';
    document.body.classList.remove('modal-open');
    if (cb) cb(false);
  }

  function uiConfirm(message, options) {
    const opt = options || {};
    const title = opt.title || '確認';
    const confirmLabel = opt.confirmLabel || '実行';
    const danger = opt.danger !== false;
    return new Promise(function (resolve) {
      let settled = false;
      function finish(value) {
        if (settled) return;
        settled = true;
        resolve(value);
      }
      openModal({
        title: title,
        size: 'sm',
        body: '<p style="font-size:12.5px;line-height:1.7;color:var(--text-soft)">' + esc(message) + '</p>',
        footer: '<button type="button" class="btn" data-action="close-modal">キャンセル</button>' +
          '<button type="button" id="confirmYes" class="btn ' + (danger ? 'btn-danger' : 'btn-primary') + '">' + esc(confirmLabel) + '</button>',
        onClose: function () { finish(false); }
      });
      const yes = qs('#confirmYes', els.modalRoot);
      if (yes) {
        yes.addEventListener('click', function () {
          finish(true);
          state.modalOnClose = null;
          closeModal();
        });
      }
      qsa('[data-action="close-modal"]', els.modalRoot).forEach(function (btn) {
        btn.addEventListener('click', function () { finish(false); });
      });
    });
  }

  /* ============================== theme ============================== */

  function applyTheme(theme, persist) {
    const chosen = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.dataset.theme = chosen;
    document.documentElement.classList.toggle('dark', chosen === 'dark');
    if (document.body) document.body.classList.toggle('dark', chosen === 'dark');
    if (persist) localStorageSet(THEME_KEY, chosen);
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', chosen === 'dark' ? '#0f1115' : '#f6f7f9');
    if (els.themeToggle) {
      els.themeToggle.title = chosen === 'dark' ? 'ライトテーマに切り替え' : 'ダークテーマに切り替え';
      els.themeToggle.setAttribute('aria-label', els.themeToggle.title);
    }
    if (els.themeIcon) els.themeIcon.setAttribute('href', chosen === 'dark' ? '#i-sun' : '#i-moon');
  }

  function initTheme() {
    let theme = '';
    try {
      const q = new URLSearchParams(window.location.search).get('theme');
      if (q === 'light' || q === 'dark') theme = q;
    } catch (e) { /* ignore */ }
    if (!theme) theme = localStorageGet(THEME_KEY);
    if (theme !== 'dark') theme = 'light';
    applyTheme(theme, Boolean(theme));
  }

  function toggleTheme() {
    const current = document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
    applyTheme(current === 'dark' ? 'light' : 'dark', true);
  }

  /* ============================== Markdown ============================== */

  function inlineMarkdown(escaped) {
    const codes = [];
    let s = String(escaped == null ? '' : escaped);
    s = s.replace(/`([^`\n]+)`/g, function (m, code) {
      const token = '\u0001C' + codes.length + '\u0001';
      codes.push('<code>' + code + '</code>');
      return token;
    });
    s = s.replace(/\[([^\]\n]+)\]\((https?:\/\/[^\s)]+|mailto:[^\s)]+)\)/gi, function (m, label, url) {
      return '<a href="' + url + '" target="_blank" rel="noopener noreferrer">' + label + '</a>';
    });
    s = s.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/__([^_\n]+)__/g, '<strong>$1</strong>');
    s = s.replace(/~~([^~\n]+)~~/g, '<del>$1</del>');
    s = s.replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>');
    s = s.replace(/(^|[^_])_([^_\n]+)_/g, '$1<em>$2</em>');
    s = s.replace(/\u0001C(\d+)\u0001/g, function (m, i) { return codes[Number(i)] || ''; });
    return s;
  }

  /*
   * Escape first, format second. This intentionally supports a small subset:
   * headings, bold, italics, inline code, fenced code, links, lists, quotes,
   * tables, horizontal rules and paragraph line breaks. Raw HTML can never
   * survive.
   */
  const TABLE_DELIM_CELL = /^:?-{3,}:?$/;

  function splitTableRow(line) {
    const cells = [];
    let cur = '';
    for (let i = 0; i < line.length; i++) {
      const ch = line.charAt(i);
      if (ch === '\\' && line.charAt(i + 1) === '|') { cur += '|'; i++; continue; }
      if (ch === '|') { cells.push(cur); cur = ''; continue; }
      cur += ch;
    }
    cells.push(cur);
    if (cells.length && cells[0].trim() === '') cells.shift();
    if (cells.length && cells[cells.length - 1].trim() === '') cells.pop();
    return cells;
  }

  function isTableDelimiter(line) {
    if (line.indexOf('-') < 0) return false;
    const cells = splitTableRow(line);
    return cells.length > 0 && cells.every(function (c) { return TABLE_DELIM_CELL.test(c.trim()); });
  }

  function tableAlign(cell) {
    const t = cell.trim();
    const left = t.charAt(0) === ':';
    const right = t.charAt(t.length - 1) === ':';
    if (left && right) return 'center';
    if (right) return 'right';
    if (left) return 'left';
    return '';
  }

  function alignStyle(align) {
    return align ? ' style="text-align:' + align + '"' : '';
  }

  function renderTable(headerCells, alignCells, rowLines) {
    const aligns = alignCells.map(tableAlign);
    let html = '<div class="md-table"><table><thead><tr>';
    headerCells.forEach(function (cell, idx) {
      html += '<th' + alignStyle(aligns[idx]) + '>' + inlineMarkdown(cell.trim()) + '</th>';
    });
    html += '</tr></thead><tbody>';
    rowLines.forEach(function (row) {
      const cells = splitTableRow(row);
      html += '<tr>';
      for (let c = 0; c < headerCells.length; c++) {
        html += '<td' + alignStyle(aligns[c]) + '>' + inlineMarkdown(cells[c] == null ? '' : cells[c].trim()) + '</td>';
      }
      html += '</tr>';
    });
    html += '</tbody></table></div>';
    return html;
  }

  function renderMarkdown(source) {
    const raw = String(source == null ? '' : source);
    const escaped = esc(raw);
    const blocks = [];
    let text = escaped.replace(/```([\s\S]*?)```/g, function (m, code) {
      const token = '\u0000B' + blocks.length + '\u0000';
      blocks.push('<pre><code>' + code.replace(/^\n+|\n+$/g, '') + '</code></pre>');
      return token;
    });
    const lines = text.split(/\r?\n/);
    const out = [];
    let listType = '';
    let paragraph = [];

    function closeList() {
      if (listType) { out.push('</' + listType + '>'); listType = ''; }
    }
    function flushParagraph() {
      if (!paragraph.length) return;
      out.push('<p>' + paragraph.map(inlineMarkdown).join('<br>') + '</p>');
      paragraph = [];
    }
    function ensureList(type) {
      if (listType === type) return;
      closeList();
      listType = type;
      out.push('<' + type + '>');
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/^\s*$/.test(line)) {
        flushParagraph();
        closeList();
        continue;
      }
      const blockMatch = /^\u0000B(\d+)\u0000$/.exec(line.trim());
      if (blockMatch) {
        flushParagraph();
        closeList();
        out.push(blocks[Number(blockMatch[1])] || '');
        continue;
      }
      // Pipe table: header row, delimiter row, then body rows.
      if (line.indexOf('|') >= 0 && i + 1 < lines.length && isTableDelimiter(lines[i + 1])) {
        flushParagraph();
        closeList();
        const header = splitTableRow(line);
        const aligns = splitTableRow(lines[i + 1]);
        const rows = [];
        let j = i + 2;
        while (j < lines.length && lines[j].trim() !== '' && lines[j].indexOf('|') >= 0) {
          rows.push(lines[j]);
          j++;
        }
        out.push(renderTable(header, aligns, rows));
        i = j - 1;
        continue;
      }
      const heading = /^(#{1,4})\s+(.*)$/.exec(line);
      if (heading) {
        flushParagraph();
        closeList();
        const level = heading[1].length;
        out.push('<h' + level + '>' + inlineMarkdown(heading[2]) + '</h' + level + '>');
        continue;
      }
      if (/^\s*(---+|\*\*\*+)\s*$/.test(line)) {
        flushParagraph();
        closeList();
        out.push('<hr>');
        continue;
      }
      const quote = /^\s*&gt;\s?(.*)$/.exec(line);
      if (quote) {
        flushParagraph();
        closeList();
        out.push('<blockquote>' + inlineMarkdown(quote[1]) + '</blockquote>');
        continue;
      }
      const ul = /^\s*[-*+]\s+(.*)$/.exec(line);
      if (ul) {
        flushParagraph();
        ensureList('ul');
        out.push('<li>' + inlineMarkdown(ul[1]) + '</li>');
        continue;
      }
      const ol = /^\s*\d+[.)]\s+(.*)$/.exec(line);
      if (ol) {
        flushParagraph();
        ensureList('ol');
        out.push('<li>' + inlineMarkdown(ol[1]) + '</li>');
        continue;
      }
      closeList();
      paragraph.push(line);
    }
    flushParagraph();
    closeList();
    return out.join('\n');
  }

  /* ============================== boot / token / app start ============================== */

  function initBrandLogo() {
    if (!els.brandLogo) return;
    const mark = els.brandLogo.closest('.brand-mark');
    const brand = els.brandLogo.closest('.brand');
    function fallback() {
      if (mark) mark.classList.add('is-fallback');
      if (brand) brand.classList.remove('has-logo');
    }
    function loaded() {
      if (mark) mark.classList.remove('is-fallback');
      if (brand) brand.classList.add('has-logo');
    }
    els.brandLogo.addEventListener('load', loaded);
    els.brandLogo.addEventListener('error', fallback);
    if (els.brandLogo.complete) {
      if (els.brandLogo.naturalWidth > 0) loaded(); else fallback();
    }
  }

  function consumeTokenHash() {
    const hash = String(window.location.hash || '');
    if (!hash || hash.indexOf('#t=') !== 0) return '';
    let token = hash.slice(3);
    try { token = decodeURIComponent(token); } catch (e) { /* raw token */ }
    try {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    } catch (e) {
      window.location.hash = '';
    }
    return token;
  }

  function showBoot() {
    if (els.boot) els.boot.hidden = false;
    if (els.tokenGate) els.tokenGate.hidden = true;
    if (els.appShell) els.appShell.hidden = true;
    if (els.fabWrap) els.fabWrap.hidden = true;
  }

  function hideBoot() {
    if (els.boot) els.boot.hidden = true;
  }

  function setTokenError(message) {
    if (!els.tokenError) return;
    els.tokenError.textContent = message || '';
    els.tokenError.hidden = !message;
  }

  function showTokenGate(message) {
    state.gateVisible = true;
    state.sid = '';
    localStorageRemove(SID_KEY);
    state.wsHadConnection = false;
    closeWebSocket();
    stopBrowsePoll();
    closeModal();
    closeDrawer();
    closeFab();
    hideBoot();
    if (els.appShell) els.appShell.hidden = true;
    if (els.fabWrap) els.fabWrap.hidden = true;
    if (els.tokenGate) els.tokenGate.hidden = false;
    setTokenError(message || '');
    setConnection(false);
    setTimeout(function () {
      if (els.tokenInput) {
        try { els.tokenInput.focus(); } catch (e) { /* ignore */ }
      }
    }, 40);
  }

  function hideTokenGate() {
    state.gateVisible = false;
    if (els.tokenGate) els.tokenGate.hidden = true;
    setTokenError('');
  }

  async function redeemToken(token) {
    if (!token) return;
    hideBoot();
    setTokenError('');
    els.tokenSubmit.disabled = true;
    els.tokenSubmit.textContent = '接続しています…';
    try {
      const sid = await createSession(token);
      state.sid = sid;
      localStorageSet(SID_KEY, sid);
      state.authFailureNoted = false;
      hideTokenGate();
      await openApp();
    } catch (e) {
      showTokenGate(e.detail || e.message || 'トークンを受け付けられませんでした。');
    } finally {
      els.tokenSubmit.disabled = false;
      els.tokenSubmit.textContent = '接続する';
    }
  }

  async function openApp() {
    if (!state.sid) { showTokenGate(''); return; }
    hideBoot();
    hideTokenGate();
    els.appShell.hidden = false;
    els.fabWrap.hidden = false;
    initBrandLogo();
    updateThemeButton();
    setConnection(false);
    try {
      await loadAppMeta();
    } catch (e) {
      if (!state.sid) return;
    }
    if (!state.sid) return;
    try { await refreshProjects(); } catch (e) { /* state meta may carry projects */ }
    if (!state.sid) return;
    connectWebSocket();
    renderRoute(parseRoute());
  }

  async function resumeExistingSession() {
    showBoot();
    await openApp();
    if (!state.sid && !state.gateVisible) {
      showTokenGate('セッションが無効です。ワンタイムトークンを入力してください。');
    }
  }

  async function init() {
    initTheme();
    initBrandLogo();
    bindGlobalEvents();
    bindTopbarEvents();
    const token = consumeTokenHash();
    state.sid = localStorageGet(SID_KEY);
    if (token) {
      showBoot();
      await redeemToken(token);
    } else if (state.sid) {
      await resumeExistingSession();
    } else {
      showBoot();
      showTokenGate('');
    }
  }

  /* ============================== connection ============================== */

  function setConnection(online) {
    const text = online ? '接続済み' : (state.sid ? '再接続中' : '未接続');
    if (els.connIndicator) {
      els.connIndicator.classList.toggle('is-online', online);
      els.connIndicator.classList.toggle('is-offline', !online);
    }
    if (els.connText) els.connText.textContent = text;
    if (els.sideConnDot) {
      const wrap = els.sideConnDot.closest('.side-connection');
      if (wrap) {
        wrap.classList.toggle('is-online', online);
        wrap.classList.toggle('is-offline', !online);
      }
    }
    if (els.sideConnText) els.sideConnText.textContent = text;
  }

  function connectWebSocket() {
    closeWebSocket();
    if (!state.sid) return;
    let port = state.appState && state.appState.ui_port ? Number(state.appState.ui_port) : 0;
    if (!port) port = window.location.port ? Number(window.location.port) : 17890;
    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
    let ws;
    try {
      ws = new WebSocket(proto + '://127.0.0.1:' + port + '/api/events?token=' + encodeURIComponent(state.sid));
    } catch (e) {
      scheduleWsReconnect();
      return;
    }
    state.ws = ws;
    ws.onopen = function () {
      if (state.ws !== ws) return;
      state.socketOpen = true;
      state.wsRetry = 0;
      setConnection(true);
      if (state.wsHadConnection) {
        handleResync('再接続');
      }
      state.wsHadConnection = true;
    };
    ws.onmessage = function (ev) {
      if (state.ws !== ws) return;
      let payload;
      try { payload = JSON.parse(ev.data); } catch (e) { return; }
      if (!payload || typeof payload.type !== 'string') return;
      handleSocketMessage(payload.type, payload.data);
    };
    ws.onerror = function () {
      if (state.ws !== ws) return;
      setConnection(false);
    };
    ws.onclose = function () {
      if (state.ws !== ws) return;
      state.ws = null;
      state.socketOpen = false;
      setConnection(false);
      scheduleWsReconnect();
    };
  }

  function closeWebSocket() {
    if (state.wsTimer) { clearTimeout(state.wsTimer); state.wsTimer = null; }
    const ws = state.ws;
    state.ws = null;
    state.socketOpen = false;
    if (ws) {
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      try { ws.close(); } catch (e) { /* ignore */ }
    }
  }

  function scheduleWsReconnect() {
    if (!state.sid || state.gateVisible) return;
    if (state.wsTimer) clearTimeout(state.wsTimer);
    const delay = Math.min(15000, 1000 * Math.pow(2, Math.min(state.wsRetry, 4)));
    state.wsRetry += 1;
    state.wsTimer = setTimeout(function () {
      state.wsTimer = null;
      if (state.sid && !state.gateVisible && !state.ws) connectWebSocket();
    }, delay);
  }

  function clearCaches() {
    caches.captures.clear();
    caches.notes.clear();
    caches.alerts.clear();
    caches.sitemap = null;
  }

  async function handleResync(reason) {
    if (!state.sid || state.resyncing) return;
    state.resyncing = true;
    clearCaches();
    closeDrawer();
    try {
      await loadAppMeta();
      if (!state.sid) return;
      renderRoute(state.route);
      if (reason) showToast(reason + '：サーバーと再同期しました', 'info');
    } catch (e) {
      /* the API wrapper already reported the failure */
    } finally {
      state.resyncing = false;
    }
  }

  function handleSocketMessage(type, data) {
    switch (type) {
      case 'capture':
        if (data && data.id != null) {
          caches.captures.set(String(data.id), data);
          prependTrafficCapture(data);
          scheduleDashboardRefresh();
        }
        break;
      case 'alert':
        if (data) {
          caches.alerts.set(alertKey(data), data);
          upsertAlertRow(data);
          scheduleDashboardRefresh();
        }
        break;
      case 'note':
        if (data && data.id != null) {
          caches.notes.set(noteIdKey(data.id), data);
          upsertNoteCard(data);
          scheduleDashboardRefresh();
        }
        break;
      case 'browse':
        if (data) {
          state.browse.status = data;
          if (state.route === 'browse') renderBrowseStatusPanels();
          if (state.route === 'dashboard') scheduleDashboardRefresh();
        }
        break;
      case 'reflection':
        if (data && state.route === 'traffic' && state.traffic.detail) {
          if (pageKeyFromUrl(state.traffic.detail.url) === data.page_key) {
            refreshTrafficDetail(state.traffic.detail.id);
          }
        }
        break;
      case 'magic':
        if (state.route === 'magic') loadMagicScreenData(state.renderEpoch);
        break;
      case 'config_reloaded':
        loadAppMeta().catch(function () { /* reported */ });
        if (state.route === 'settings') renderRoute('settings');
        showToast('設定が再読み込みされました', 'info');
        break;
      case 'resync':
        handleResync('サーバーから再同期');
        break;
      default:
        break;
    }
  }

  /* ============================== top bar / projects ============================== */

  function updateThemeButton() {
    const theme = document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
    if (els.themeIcon) els.themeIcon.setAttribute('href', theme === 'dark' ? '#i-sun' : '#i-moon');
    if (els.themeToggle) {
      els.themeToggle.title = theme === 'dark' ? 'ライトテーマに切り替え' : 'ダークテーマに切り替え';
      els.themeToggle.setAttribute('aria-label', els.themeToggle.title);
    }
  }

  async function loadAppMeta() {
    const data = await api('/api/state');
    state.appState = data || null;
    if (data && data.version) {
      const versionEl = document.querySelector('.side-version span');
      if (versionEl) versionEl.textContent = String(data.version);
    }
    updateTopbar();
    updateNavAlertBadge();
    return data;
  }

  async function refreshProjects() {
    const data = await api('/api/projects');
    state.projects = data && Array.isArray(data.projects) ? data.projects.slice() : [];
    if (state.appState && data && data.active) {
      state.appState.project = data.active;
      if (!Array.isArray(state.appState.projects) || !state.appState.projects.length) {
        state.appState.projects = state.projects.slice();
      }
    }
    updateProjectSelect();
    return data;
  }

  function updateTopbar() {
    updateProjectSelect();
    updateNavAlertBadge();
    if (state.appState) {
      const s = state.appState;
      if (s.rules && typeof s.rules.alerts === 'number') {
        state.appState.rules.alerts = s.rules.alerts;
      }
    }
  }

  function updateNavAlertBadge() {
    if (!els.navAlertBadge) return;
    const count = state.appState && state.appState.rules ? num(state.appState.rules.alerts) : 0;
    if (count > 0) {
      els.navAlertBadge.hidden = false;
      els.navAlertBadge.textContent = count > 999 ? '999+' : String(count);
    } else {
      els.navAlertBadge.hidden = true;
      els.navAlertBadge.textContent = '0';
    }
  }

  function updateProjectSelect() {
    if (!els.projectSelect) return;
    let names = [];
    if (Array.isArray(state.projects) && state.projects.length) names = state.projects.slice();
    else if (state.appState && Array.isArray(state.appState.projects)) names = state.appState.projects.slice();
    if (!names.length) names = ['default'];
    const active = (state.appState && state.appState.project) || names[0];
    els.projectSelect.innerHTML = '';
    names.forEach(function (name) {
      const opt = document.createElement('option');
      opt.value = String(name);
      opt.textContent = String(name);
      if (String(name) === String(active)) opt.selected = true;
      els.projectSelect.appendChild(opt);
    });
    if (names.indexOf(active) < 0) {
      const opt = document.createElement('option');
      opt.value = String(active);
      opt.textContent = String(active);
      opt.selected = true;
      els.projectSelect.appendChild(opt);
    }
  }

  async function changeProject(name) {
    if (!name) return;
    const previous = state.appState && state.appState.project;
    if (name === previous) return;
    els.projectSelect.disabled = true;
    try {
      await api('/api/projects/active', { method: 'POST', body: { name: name } });
      showToast('プロジェクト「' + name + '」に切り替えました', 'success');
      clearCaches();
      await loadAppMeta();
      await refreshProjects();
      renderRoute(state.route);
    } catch (e) {
      if (previous) els.projectSelect.value = previous;
    } finally {
      els.projectSelect.disabled = false;
    }
  }

  function openNewProjectModal() {
    openModal({
      title: '新規プロジェクト',
      subtitle: '検査データをプロジェクト単位で分離します。',
      size: 'sm',
      body:
        '<form id="newProjectForm">' +
          '<div class="field">' +
            '<label class="field-label" for="newProjectName">プロジェクト名</label>' +
            '<input id="newProjectName" class="input" type="text" maxlength="64" placeholder="例: acme-staging" autocomplete="off" required>' +
            '<span class="field-hint">英数字・ハイフン・アンダースコアを推奨します。</span>' +
          '</div>' +
        '</form>',
      footer:
        '<button type="button" class="btn" data-action="close-modal">キャンセル</button>' +
        '<button type="submit" form="newProjectForm" id="createProjectBtn" class="btn btn-primary">作成する</button>'
    });
    const form = qs('#newProjectForm');
    const input = qs('#newProjectName');
    if (input) input.focus();
    if (!form) return;
    form.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const name = String(input.value || '').trim();
      if (!name) { showToast('プロジェクト名を入力してください', 'warn'); input.focus(); return; }
      const btn = qs('#createProjectBtn');
      if (btn) { btn.disabled = true; btn.textContent = '作成中…'; }
      try {
        await api('/api/projects', { method: 'POST', body: { name: name } });
        try { await api('/api/projects/active', { method: 'POST', body: { name: name } }); } catch (e) { /* creation still succeeded */ }
        closeModal();
        showToast('プロジェクト「' + name + '」を作成しました', 'success');
        clearCaches();
        await loadAppMeta();
        await refreshProjects();
        renderRoute(state.route);
      } catch (e) {
        if (btn) { btn.disabled = false; btn.textContent = '作成する'; }
      }
    });
  }

  /* ============================== routing / chrome ============================== */

  function parseRoute() {
    const raw = String(window.location.hash || '').replace(/^#\/?/, '');
    return Object.prototype.hasOwnProperty.call(ROUTES, raw) ? raw : 'dashboard';
  }

  function navigateTo(route) {
    if (!ROUTES[route]) route = 'dashboard';
    if (window.location.hash === '#' + route) {
      renderRoute(route);
    } else {
      window.location.hash = route;
    }
  }

  function updateChrome(route) {
    const meta = ROUTES[route] || ROUTES.dashboard;
    if (els.pageTitle) els.pageTitle.textContent = meta.title;
    if (els.crumbScreen) els.crumbScreen.textContent = meta.crumb;
    document.title = meta.title + ' — Furtex Inspector';
    qsa('[data-nav]').forEach(function (a) {
      a.classList.toggle('active', a.getAttribute('data-nav') === meta.nav);
    });
  }

  function renderRoute(route) {
    if (!state.sid) return;
    if (!ROUTES[route]) route = 'dashboard';
    state.route = route;
    state.renderEpoch += 1;
    closeFab();
    closeDrawer();
    stopBrowsePoll();
    updateChrome(route);
    try { window.scrollTo(0, 0); } catch (e) { /* ignore */ }
    els.app.innerHTML = loadingBlock(ROUTES[route].title + 'を読み込み中…');
    switch (route) {
      case 'dashboard': renderDashboardScreen(); break;
      case 'traffic': renderTrafficScreen(); break;
      case 'sitemap': renderSitemapScreen(); break;
      case 'alerts': renderAlertsScreen(); break;
      case 'notes': renderNotesScreen(); break;
      case 'magic': renderMagicScreen(); break;
      case 'browse': renderBrowseScreen(); break;
      case 'settings': renderSettingsScreen(); break;
      case 'chat': renderChatScreen(); break;
      default: renderDashboardScreen(); break;
    }
  }

  function scheduleDashboardRefresh() {
    if (state.route !== 'dashboard') return;
    if (state.dashboardTimer) clearTimeout(state.dashboardTimer);
    state.dashboardTimer = setTimeout(function () {
      state.dashboardTimer = null;
      if (state.route === 'dashboard' && state.sid) renderDashboardScreen({ silent: true });
    }, 1100);
  }

  /* ============================== FAB ============================== */

  function openFab() {
    if (!els.fabMenu) return;
    els.fabMenu.hidden = false;
    els.fabWrap.classList.add('open');
    els.fabBtn.setAttribute('aria-expanded', 'true');
  }

  function closeFab() {
    if (!els.fabMenu) return;
    els.fabMenu.hidden = true;
    els.fabWrap.classList.remove('open');
    els.fabBtn.setAttribute('aria-expanded', 'false');
  }

  function toggleFab() {
    if (els.fabMenu.hidden) openFab(); else closeFab();
  }

  function handleFabAction(action) {
    closeFab();
    if (action === 'note') {
      openNoteModal();
    } else if (action === 'magic') {
      navigateTo('magic');
      setTimeout(function () { const f = qs('#magicLabel'); if (f) f.focus(); }, 260);
    } else if (action === 'chat') {
      navigateTo('chat');
      setTimeout(function () { const f = qs('#chatInput'); if (f) f.focus(); }, 260);
    } else if (action === 'browse') {
      navigateTo('browse');
    } else if (action === 'settings') {
      navigateTo('settings');
    }
  }

  /* ============================== dashboard ============================== */

  function settledValue(result, fallback) {
    return result && result.status === 'fulfilled' && result.value != null ? result.value : fallback;
  }

  function countSitemapNodes(node) {
    if (!node) return 0;
    let count = 1;
    const children = Array.isArray(node.children) ? node.children : [];
    for (let i = 0; i < children.length; i++) count += countSitemapNodes(children[i]);
    return count;
  }

  function sitemapHostStats(hosts) {
    const keys = hosts && typeof hosts === 'object' ? Object.keys(hosts) : [];
    let nodes = 0;
    let discovered = 0;
    keys.forEach(function (key) {
      nodes += countSitemapNodes(hosts[key]);
      discovered += countDiscoveredNodes(hosts[key]);
    });
    return { hosts: keys.length, nodes: nodes, discovered: discovered };
  }

  function countDiscoveredNodes(node) {
    if (!node) return 0;
    let count = node.origin === 'discovered' ? 1 : 0;
    const children = Array.isArray(node.children) ? node.children : [];
    for (let i = 0; i < children.length; i++) count += countDiscoveredNodes(children[i]);
    return count;
  }

  function collectWstgCounts(alerts) {
    const map = new Map();
    alerts.forEach(function (a) {
      const ref = String(a.wstg_ref || '未分類');
      map.set(ref, (map.get(ref) || 0) + 1);
    });
    return Array.from(map.entries()).sort(function (a, b) { return b[1] - a[1]; });
  }

  function dashboardKpi(label, value, sub, cls, href, extra) {
    return '<a class="kpi-card ' + (cls || '') + '" href="' + attr(href || '#dashboard') + '">' +
      '<div class="kpi-label">' + esc(label) + '</div>' +
      '<div class="kpi-value">' + esc(value) + '</div>' +
      '<div class="kpi-sub">' + esc(sub || '') + '</div>' +
      (extra || '') +
      '</a>';
  }

  async function renderDashboardScreen(options) {
    const opt = options || {};
    const epoch = ++state.renderEpoch;
    if (!opt.silent) {
      els.app.innerHTML = loadingCard('ダッシュボードを読み込み中…');
    }

    const results = await Promise.allSettled([
      api('/api/state'),
      api('/api/alerts'),
      api('/api/notes'),
      api('/api/traffic?limit=1'),
      api('/api/sitemap'),
      api('/api/browse/status'),
      api('/api/storage'),
      api('/api/projects')
    ]);
    if (!state.sid || state.route !== 'dashboard' || epoch !== state.renderEpoch) return;

    const meta = settledValue(results[0], null);
    const alertsData = settledValue(results[1], { items: [] });
    const notesData = settledValue(results[2], { items: [] });
    const trafficData = settledValue(results[3], { total: 0, items: [] });
    const sitemapData = settledValue(results[4], { hosts: {} });
    const browseStatus = settledValue(results[5], null);
    const storage = settledValue(results[6], null);
    const projectsData = settledValue(results[7], null);

    if (meta) state.appState = meta;
    if (projectsData && Array.isArray(projectsData.projects)) {
      state.projects = projectsData.projects.slice();
      if (meta) meta.projects = projectsData.projects.slice();
    }
    if (projectsData && projectsData.active && state.appState) state.appState.project = projectsData.active;
    updateTopbar();

    const allAlerts = Array.isArray(alertsData.items) ? alertsData.items : [];
    const alerts = allAlerts.filter(function (a) { return !a.false_positive; });
    const allNotes = Array.isArray(notesData.items) ? notesData.items : [];
    const notes = allNotes.filter(function (n) { return !n.false_positive; });
    const hosts = sitemapData && sitemapData.hosts ? sitemapData.hosts : {};
    const smStats = sitemapHostStats(hosts);
    const severityCounts = { high: 0, medium: 0, low: 0, info: 0 };
    alerts.forEach(function (a) {
      const sev = SEVERITIES.indexOf(a.severity) >= 0 ? a.severity : 'info';
      severityCounts[sev] += 1;
    });
    const alertTotal = alerts.length;
    const wstg = collectWstgCounts(alerts);
    const maxWstg = wstg.length ? wstg[0][1] : 1;
    const recentAlerts = alerts.slice().sort(function (a, b) { return num(b.last_ts) - num(a.last_ts); }).slice(0, 5);
    const pageUsed = meta && meta.page_analysis ? num(meta.page_analysis.used) : 0;
    const pageLimit = meta && meta.page_analysis ? num(meta.page_analysis.limit) : 0;
    const pageRatio = pageLimit > 0 ? pct(pageUsed, pageLimit) : 0;
    const projectName = meta && meta.project ? meta.project : 'default';
    const dropped = meta ? num(meta.dropped) : 0;

    const severitySegments = SEVERITIES.map(function (sev) {
      const width = alertTotal ? (severityCounts[sev] / alertTotal) * 100 : 0;
      return '<span class="sev-seg-' + sev + '" style="width:' + width.toFixed(3) + '%" title="' + esc(SEVERITY_LABEL[sev]) + ' ' + severityCounts[sev] + '"></span>';
    }).join('');

    const wstgHtml = wstg.length
      ? wstg.slice(0, 8).map(function (entry) {
          const width = maxWstg ? (entry[1] / maxWstg) * 100 : 0;
          return '<div class="wstg-row">' +
            '<span class="wstg-ref" title="' + attr(entry[0]) + '">' + esc(entry[0]) + '</span>' +
            '<span class="progress"><span style="width:' + width.toFixed(2) + '%"></span></span>' +
            '<span class="wstg-count">' + fmtNum(entry[1]) + '</span>' +
          '</div>';
        }).join('')
      : '<div class="empty" style="min-height:90px">WSTG アラートはまだありません</div>';

    const recentHtml = recentAlerts.length
      ? '<ul class="list-clean">' + recentAlerts.map(function (a) {
          const sev = SEVERITIES.indexOf(a.severity) >= 0 ? a.severity : 'info';
          return '<li><div class="alert-mini">' +
            '<span class="sev-mark ' + sev + '"></span>' +
            '<div class="alert-mini-main">' +
              '<div class="alert-mini-title">' + esc(a.name || a.rule_id || 'アラート') + ' ' + severityBadge(sev) + '</div>' +
              '<div class="alert-mini-meta">' + esc(a.wstg_ref || '未分類') + ' · ' + esc(truncate(a.url || a.page_key || '', 110)) + '</div>' +
            '</div>' +
            '<span class="mono faint" style="font-size:9px">' + esc(fmtTime(a.last_ts)) + '</span>' +
          '</div></li>';
        }).join('') + '</ul>'
      : '<div class="empty" style="min-height:140px"><div class="empty-icon">✓</div><strong>アラートはありません</strong><span>診断ルールに一致した通信はありません。</span></div>';

    const browseRunning = browseStatus && browseStatus.running;
    const browseRecent = browseStatus && Array.isArray(browseStatus.recent) ? browseStatus.recent.slice(0, 3) : [];
    const browseHtml =
      '<div class="row-between" style="margin-bottom:10px">' +
        '<span class="status-line"><span class="dot ' + (browseRunning ? 'running' : 'stopped') + '"></span>' + (browseRunning ? '実行中' : '停止中') + '</span>' +
      '</div>' +
      '<div class="mini-status-grid">' +
        '<div class="mini-status"><div class="label">投入</div><div class="value">' + fmtNum(browseStatus ? browseStatus.probed : 0) + '</div></div>' +
        '<div class="mini-status"><div class="label">発見</div><div class="value">' + fmtNum(browseStatus ? browseStatus.found : 0) + '</div></div>' +
      '</div>' +
      (browseRecent.length ? '<div class="divider"></div><div class="mono faint" style="font-size:9px;margin-bottom:4px">最近の発見</div>' +
        browseRecent.map(function (r) {
          return '<div class="truncate" style="font-family:var(--font-mono);font-size:9.5px;color:var(--muted);padding:2px 0" title="' + attr(r.url) + '">' +
            '<span class="badge" style="margin-right:4px">' + esc(r.status) + '</span>' + esc(truncate(r.url, 72)) + '</div>';
        }).join('') : '');

    const storageVolume = storage && storage.volume ? storage.volume : {};
    const storageCounts = storage && storage.counts ? storage.counts : {};
    const storageHtml =
      '<div class="storage-stats">' +
        '<div class="storage-stat"><div class="label">合計</div><div class="value">' + esc(fmtBytes(storage ? storage.total_bytes : 0)) + '</div><div class="sub">' + fmtNum(storage && Array.isArray(storage.files) ? storage.files.length : 0) + ' ファイル</div></div>' +
        '<div class="storage-stat"><div class="label">空き容量</div><div class="value">' + esc(fmtBytes(storageVolume.free)) + '</div><div class="sub">/ ' + esc(fmtBytes(storageVolume.total)) + '</div></div>' +
        '<div class="storage-stat"><div class="label">データ</div><div class="value">' + fmtNum(storageCounts.captures) + '</div><div class="sub">通信 ' + fmtNum(storageCounts.notes) + ' ノート</div></div>' +
      '</div>' +
      '<div class="row" style="margin-top:10px"><button type="button" class="btn btn-sm" data-action="storage-open">ストレージを開く</button>' +
      '<span class="faint" style="font-size:9.5px">' + fmtNum(storageCounts.alerts) + ' アラート · ' + fmtNum(storageCounts.magic_hits) + ' ヒット</span></div>';

    const analysisHtml =
      '<div class="progress-label"><span>ページ分析の使用数</span><span class="mono">' + fmtNum(pageUsed) + (pageLimit > 0 ? ' / ' + fmtNum(pageLimit) : ' / 上限なし') + '</span></div>' +
      '<div class="progress ' + (pageLimit > 0 && pageRatio >= 90 ? 'is-danger' : pageLimit > 0 && pageRatio >= 70 ? 'is-warn' : '') + '">' +
        '<span style="width:' + (pageLimit > 0 ? pageRatio.toFixed(2) : 0) + '%"></span>' +
      '</div>' +
      '<div class="row-between" style="margin-top:12px">' +
        '<span class="faint" style="font-size:9.5px">' + (pageLimit > 0 ? (pageLimit - pageUsed) + ' ページ残り' : '制限なしで解析します') + '</span>' +
        '<button type="button" class="btn btn-xs" data-action="page-limit-reset">リセット</button>' +
      '</div>' +
      '<div class="divider"></div>' +
      '<div class="row" style="gap:14px;color:var(--faint);font-size:9.5px">' +
        '<span>deny ' + fmtNum(meta && meta.rules ? meta.rules.deny : 0) + '</span>' +
        '<span>alert rules ' + fmtNum(meta && meta.rules ? meta.rules.alerts : 0) + '</span>' +
        '<span>dropped ' + fmtNum(dropped) + '</span>' +
      '</div>';

    els.app.innerHTML =
      '<div class="screen-head">' +
        '<div class="screen-actions">' +
          '<button type="button" class="btn btn-sm" data-action="refresh-screen"><svg class="icon" aria-hidden="true"><use href="#i-refresh"></use></svg>更新</button>' +
        '</div>' +
      '</div>' +
      '<div class="kpi-grid">' +
        dashboardKpi('アラート数', fmtNum(alertTotal), '偽陽性を除く', 'is-alert', '#alerts') +
        dashboardKpi('High / Medium', severityCounts.high + ' / ' + severityCounts.medium, '重大度別', 'is-warn', '#alerts') +
        dashboardKpi('通信数', fmtNum(trafficData ? trafficData.total : 0), '記録済みリクエスト', '', '#traffic') +
        dashboardKpi('サイトマップ', fmtNum(smStats.nodes), smStats.hosts + ' ホスト', '', '#sitemap') +
        dashboardKpi('ノート数', fmtNum(notes.length), '偽陽性を除く', 'is-ok', '#notes') +
      '</div>' +
      '<div class="dashboard-grid">' +
        '<div class="stack">' +
          '<section class="card">' +
            '<div class="card-head"><div><div class="eyebrow">Severity</div><h2>重大度の内訳</h2></div><span class="badge">合計 ' + fmtNum(alertTotal) + '</span></div>' +
            '<div class="card-body">' +
              '<div class="severity-bar">' + severitySegments + '</div>' +
              '<div class="legend">' +
                SEVERITIES.map(function (sev) {
                  return '<span class="legend-item"><span class="legend-dot sev-seg-' + sev + '"></span>' + esc(SEVERITY_LABEL[sev]) + ' <b class="mono">' + fmtNum(severityCounts[sev]) + '</b></span>';
                }).join('') +
              '</div>' +
              '<div class="divider"></div>' +
              '<div class="eyebrow">WSTG サマリ</div>' +
              '<div class="wstg-list">' + wstgHtml + '</div>' +
            '</div>' +
          '</section>' +
          '<section class="card">' +
            '<div class="card-head"><div><div class="eyebrow">Recent</div><h2>最近のアラート</h2></div><a class="btn btn-xs btn-ghost" href="#alerts">すべて見る</a></div>' +
            '<div class="card-body flush">' + recentHtml + '</div>' +
          '</section>' +
        '</div>' +
        '<div class="stack">' +
          '<section class="card">' +
            '<div class="card-head"><div><div class="eyebrow">Page analysis</div><h2>ページ分析</h2></div><span class="badge">' + (meta && meta.llm && meta.llm.enabled ? 'LLM' : '停止中') + '</span></div>' +
            '<div class="card-body">' + analysisHtml + '</div>' +
          '</section>' +
          '<section class="card">' +
            '<div class="card-head"><div><div class="eyebrow">Forced browse</div><h2>強制ブラウズ状況</h2></div><a class="btn btn-xs btn-ghost" href="#browse">開く</a></div>' +
            '<div class="card-body">' + browseHtml + '</div>' +
          '</section>' +
          '<section class="card">' +
            '<div class="card-head"><div><div class="eyebrow">Storage</div><h2>ストレージ</h2></div><span class="badge">local</span></div>' +
            '<div class="card-body">' + storageHtml + '</div>' +
          '</section>' +
        '</div>' +
      '</div>';
  }

  /* ============================== traffic ============================== */

  function trafficBrowseSelect() {
    return '<select id="trafficBrowseFilter" class="select" aria-label="強制ブラウズフィルタ">' +
      '<option value=""' + selected(state.traffic.browseFilter, '') + '>含む</option>' +
      '<option value="only"' + selected(state.traffic.browseFilter, 'only') + '>のみ</option>' +
      '<option value="exclude"' + selected(state.traffic.browseFilter, 'exclude') + '>除外</option>' +
    '</select>';
  }

  function renderTrafficScreen() {
    const epoch = ++state.renderEpoch;
    els.app.innerHTML =
      '<div class="screen-head">' +
        '<div class="screen-actions"><button type="button" class="btn btn-sm" data-action="refresh-screen"><svg class="icon" aria-hidden="true"><use href="#i-refresh"></use></svg>更新</button></div>' +
      '</div>' +
      '<section class="card">' +
        '<div class="filterbar">' +
          '<div class="filter"><label class="filter-label" for="trafficHost">ホスト</label><input id="trafficHost" class="input" type="text" placeholder="example.com" value="' + attr(state.traffic.host) + '" autocomplete="off"></div>' +
          '<div class="filter grow"><label class="filter-label" for="trafficContains">URL を含む</label><input id="trafficContains" class="input" type="text" placeholder="/api/ など" value="' + attr(state.traffic.contains) + '" autocomplete="off"></div>' +
          '<div class="filter" style="min-width:130px"><label class="filter-label" for="trafficBrowseFilter">強制ブラウズ</label>' + trafficBrowseSelect() + '</div>' +
          '<label class="check"><input id="trafficHideStatic" type="checkbox"' + checked(state.traffic.hideStatic) + '>静的資源を隠す</label>' +
        '</div>' +
        '<div class="card-head" style="padding-bottom:12px">' +
          '<div><div class="eyebrow">Captures</div><h2>通信一覧 <span id="trafficTotalLabel" class="badge">0</span></h2></div>' +
          '<div class="pager" id="trafficPagerTop"></div>' +
        '</div>' +
        '<div class="table-wrap">' +
          '<table class="data-table" aria-label="通信一覧">' +
            '<thead><tr><th>時刻</th><th>メソッド</th><th>ステータス</th><th>ホスト</th><th>パス</th><th class="text-right">サイズ</th><th>バッジ</th></tr></thead>' +
            '<tbody id="trafficRows"><tr><td colspan="7">' + loadingBlock('通信を読み込み中…') + '</td></tr></tbody>' +
          '</table>' +
        '</div>' +
        '<div class="table-footer"><span id="trafficRange">—</span><div class="pager" id="trafficPagerBottom"></div></div>' +
      '</section>';
    const hostInput = qs('#trafficHost');
    const containsInput = qs('#trafficContains');
    if (hostInput) hostInput.addEventListener('input', onTrafficFilterInput);
    if (containsInput) containsInput.addEventListener('input', onTrafficFilterInput);
    loadTraffic(epoch);
  }

  function onTrafficFilterInput() {
    const host = qs('#trafficHost');
    const contains = qs('#trafficContains');
    state.traffic.host = host ? host.value : '';
    state.traffic.contains = contains ? contains.value : '';
    state.traffic.page = 0;
    debounce('traffic', function () { loadTraffic(state.renderEpoch); }, 320);
  }

  function trafficMatchesFilters(item) {
    if (state.traffic.hideStatic && item.is_static) return false;
    if (state.traffic.browseFilter === 'only' && !item.browse) return false;
    if (state.traffic.browseFilter === 'exclude' && item.browse) return false;
    const host = state.traffic.host.trim().toLowerCase();
    if (host) {
      const combinedHost = String(item.host || '') + ' ' + String(item.url || '');
      if (combinedHost.toLowerCase().indexOf(host) < 0) return false;
    }
    const contains = state.traffic.contains.trim().toLowerCase();
    if (contains) {
      const combined = String(item.url || '') + ' ' + String(item.path || '');
      if (combined.toLowerCase().indexOf(contains) < 0) return false;
    }
    return true;
  }

  async function loadTraffic(epoch) {
    const seq = ++state.traffic.reqSeq;
    const params = new URLSearchParams();
    params.set('limit', String(state.traffic.limit));
    params.set('offset', String(state.traffic.page * state.traffic.limit));
    if (state.traffic.host.trim()) params.set('host', state.traffic.host.trim());
    if (state.traffic.contains.trim()) params.set('contains', state.traffic.contains.trim());
    if (state.traffic.hideStatic) params.set('hide_static', 'true');
    if (state.traffic.browseFilter === 'only') params.set('browse_only', 'true');
    if (state.traffic.browseFilter === 'exclude') params.set('exclude_browse', 'true');

    let data;
    try {
      data = await api('/api/traffic?' + params.toString(), { silent: false });
    } catch (e) {
      if (state.route !== 'traffic' || seq !== state.traffic.reqSeq) return;
      const tbody = qs('#trafficRows');
      if (tbody) tbody.innerHTML = '<tr><td colspan="7">' + emptyBlock('通信を取得できませんでした', e.detail || e.message || '再試行してください。') + '</td></tr>';
      return;
    }
    if (state.route !== 'traffic' || seq !== state.traffic.reqSeq) return;
    state.traffic.items = Array.isArray(data.items) ? data.items : [];
    state.traffic.total = num(data.total);
    state.traffic.items.forEach(function (item) {
      if (item && item.id != null) caches.captures.set(String(item.id), item);
    });
    renderTrafficTable();
  }

  function trafficRowHtml(item) {
    const selectedRow = state.traffic.detail && String(state.traffic.detail.id) === String(item.id);
    const browse = item.browse ? '<span class="badge badge-browse">browse</span>' : '';
    const denied = item.denied ? '<span class="badge badge-high">deny</span>' : '';
    const isStatic = item.is_static ? '<span class="badge">静的</span>' : '';
    return '<tr class="is-clickable' + (selectedRow ? ' is-selected' : '') + '" tabindex="0" data-action="traffic-open" data-id="' + attr(item.id) + '">' +
      '<td class="cell-time">' + esc(fmtTime(item.ts)) + '</td>' +
      '<td><span class="method method-' + esc(String(item.method || '').toUpperCase()) + '">' + esc(item.method || '—') + '</span></td>' +
      '<td><span class="status-pill ' + statusClass(item.status) + '">' + esc(item.status == null ? '—' : item.status) + '</span></td>' +
      '<td class="cell-host" title="' + attr(item.host || '') + '">' + esc(item.host || hostOf(item.url) || '—') + '</td>' +
      '<td class="cell-path" title="' + attr(item.url || item.path || '') + '">' + esc(item.path || '/') + '</td>' +
      '<td class="cell-size" title="request ' + attr(fmtBytes(item.req_body_size)) + ' / response ' + attr(fmtBytes(item.resp_body_size)) + '">↓ ' + esc(fmtBytes(item.resp_body_size)) + '</td>' +
      '<td>' + browse + ' ' + denied + ' ' + isStatic + '</td>' +
    '</tr>';
  }

  function renderTrafficTable() {
    const tbody = qs('#trafficRows');
    if (!tbody) return;
    const totalLabel = qs('#trafficTotalLabel');
    if (totalLabel) totalLabel.textContent = fmtNum(state.traffic.total) + ' 件';
    if (!state.traffic.items.length) {
      tbody.innerHTML = '<tr><td colspan="7">' + emptyBlock('条件に一致する通信はありません', 'フィルタを変更するか、プロキシ経由で通信を発生させてください。') + '</td></tr>';
    } else {
      tbody.innerHTML = state.traffic.items.map(trafficRowHtml).join('');
    }
    renderTrafficPager();
  }

  function renderTrafficPager() {
    const total = state.traffic.total;
    const start = total ? state.traffic.page * state.traffic.limit + 1 : 0;
    const end = Math.min(total, (state.traffic.page + 1) * state.traffic.limit);
    const totalPages = Math.max(1, Math.ceil(total / state.traffic.limit));
    const range = qs('#trafficRange');
    if (range) range.textContent = total ? (fmtNum(start) + '–' + fmtNum(end) + ' / ' + fmtNum(total) + ' 件') : '0 件';
    const html = '<button type="button" class="btn btn-xs pagination-btn" data-action="traffic-page" data-page="' + (state.traffic.page - 1) + '"' + (state.traffic.page <= 0 ? ' disabled' : '') + '>前へ</button>' +
      '<span class="pager-info">' + (state.traffic.page + 1) + ' / ' + totalPages + '</span>' +
      '<button type="button" class="btn btn-xs pagination-btn" data-action="traffic-page" data-page="' + (state.traffic.page + 1) + '"' + (end >= total ? ' disabled' : '') + '>次へ</button>';
    const top = qs('#trafficPagerTop');
    const bottom = qs('#trafficPagerBottom');
    if (top) top.innerHTML = html;
    if (bottom) bottom.innerHTML = html;
  }

  function prependTrafficCapture(item) {
    if (state.route !== 'traffic' || !trafficMatchesFilters(item)) return;
    const existing = state.traffic.items.findIndex(function (row) { return String(row.id) === String(item.id); });
    if (existing >= 0) state.traffic.items.splice(existing, 1);
    if (state.traffic.page === 0) {
      state.traffic.items.unshift(item);
      if (state.traffic.items.length > state.traffic.limit) state.traffic.items.pop();
    }
    state.traffic.total += 1;
    renderTrafficTable();
  }

  async function openTraffic(id) {
    if (id == null) return;
    els.drawerRoot.hidden = false;
    els.drawerPanel.innerHTML = '<div class="drawer-head"><div><div class="eyebrow">Capture</div><div class="drawer-title">読み込み中…</div></div><button type="button" class="icon-btn" data-action="close-drawer" aria-label="閉じる"><svg class="icon" aria-hidden="true"><use href="#i-close"></use></svg></button></div><div class="drawer-body">' + loadingBlock('詳細を読み込み中…') + '</div>';
    try {
      const record = await api('/api/traffic/' + encodeURIComponent(id));
      if (!record) return;
      caches.captures.set(String(record.id), record);
      state.traffic.detail = record;
      state.traffic.detailTab = 'params';
      renderTrafficDrawer();
      renderTrafficTable();
    } catch (e) {
      els.drawerPanel.innerHTML = '<div class="drawer-head"><div><div class="eyebrow">Capture</div><div class="drawer-title">通信詳細</div></div><button type="button" class="icon-btn" data-action="close-drawer" aria-label="閉じる"><svg class="icon" aria-hidden="true"><use href="#i-close"></use></svg></button></div><div class="drawer-body">' + emptyBlock('詳細を取得できませんでした', e.detail || e.message || '') + '</div>';
    }
  }

  async function refreshTrafficDetail(id) {
    if (!state.traffic.detail || String(state.traffic.detail.id) !== String(id)) return;
    try {
      const record = await api('/api/traffic/' + encodeURIComponent(id), { silent: true });
      if (!record) return;
      state.traffic.detail = record;
      caches.captures.set(String(record.id), record);
      renderTrafficDrawer();
    } catch (e) { /* silently ignore background refresh */ }
  }

  function closeDrawer() {
    if (!els.drawerRoot || els.drawerRoot.hidden) return;
    els.drawerRoot.hidden = true;
    els.drawerPanel.innerHTML = '';
    state.traffic.detail = null;
    if (state.route === 'traffic') renderTrafficTable();
  }

  function detailParamCount(record) {
    return Array.isArray(record && record.params) ? record.params.length : 0;
  }

  function renderTrafficDrawer() {
    const record = state.traffic.detail;
    if (!record) { closeDrawer(); return; }
    const params = Array.isArray(record.params) ? record.params : [];
    const interesting = params.filter(function (p) { return p.interesting; }).length;
    const tabs = [
      { id: 'params', label: 'パラメータ', count: params.length },
      { id: 'reflection', label: '反射', count: record.reflection && record.reflection.analyzed ? 1 : 0 },
      { id: 'request', label: 'リクエスト' },
      { id: 'response', label: 'レスポンス' }
    ];
    const tabHtml = tabs.map(function (t) {
      return '<button type="button" class="tab-btn' + (state.traffic.detailTab === t.id ? ' active' : '') + '" data-action="detail-tab" data-tab="' + t.id + '">' +
        esc(t.label) + (t.count != null ? '<span class="tab-count">' + fmtNum(t.count) + '</span>' : '') + '</button>';
    }).join('');
    const llmEnabled = !!(state.appState && state.appState.llm && state.appState.llm.enabled);
    const analyzable = llmEnabled
      && record.content_type
      && String(record.content_type).toLowerCase().indexOf('text/html') >= 0
      && String(record.resp_body || '').length > 0;
    const analyzeTitle = analyzable ? '' : (llmEnabled ? 'text/html の本文がありません' : 'LLM が無効です');
    els.drawerPanel.innerHTML =
      '<div class="drawer-head">' +
        '<div style="min-width:0">' +
          '<div class="drawer-title-row"><span class="method method-' + attr(String(record.method || '').toUpperCase()) + '">' + esc(record.method || '—') + '</span>' +
          '<span class="status-pill ' + statusClass(record.status) + '">' + esc(record.status == null ? '—' : record.status) + '</span>' +
          '<span class="drawer-title">' + esc(record.path || '/') + '</span></div>' +
          '<div class="drawer-url">' + esc(record.url || '') + '</div>' +
          '<div class="drawer-sub">' +
            '<span class="mono">' + esc(fmtDateTime(record.ts)) + '</span>' +
            '<span>' + esc(record.host || hostOf(record.url)) + '</span>' +
            '<span>' + esc(record.http_version || 'HTTP') + '</span>' +
            '<span>' + esc(fmtNum(record.latency_ms)) + ' ms</span>' +
            '<span>↓ ' + esc(fmtBytes(record.resp_body_size)) + '</span>' +
            (record.browse ? '<span class="badge badge-browse">browse</span>' : '') +
            (record.denied ? '<span class="badge badge-high">denied</span>' : '') +
            (interesting ? '<span class="badge badge-medium">interesting ' + interesting + '</span>' : '') +
          '</div>' +
        '</div>' +
        '<button type="button" class="icon-btn" data-action="close-drawer" aria-label="閉じる"><svg class="icon" aria-hidden="true"><use href="#i-close"></use></svg></button>' +
      '</div>' +
      '<div class="tabbar" role="tablist">' + tabHtml + '</div>' +
      '<div class="drawer-body"><div id="detailTabBody" class="tab-content">' + trafficTabHtml(record, state.traffic.detailTab) + '</div></div>' +
      '<div class="drawer-foot">' +
        '<button type="button" class="btn btn-ghost btn-sm" data-action="copy" data-copy="' + attr(record.url || '') + '"><svg class="icon" aria-hidden="true"><use href="#i-copy"></use></svg>URL をコピー</button>' +
        '<div class="row"><button type="button" class="btn btn-sm" data-action="close-drawer">閉じる</button>' +
        '<button type="button" class="btn btn-primary btn-sm" data-action="capture-chat" data-id="' + attr(record.id) + '">チャットへ</button>' +
        '<button type="button" class="btn btn-sm" data-action="analyze-page" data-id="' + attr(record.id) + '"' +
          (analyzable ? '' : ' disabled title="' + attr(analyzeTitle) + '"') + '>ページ分析</button></div>' +
      '</div>';
  }

  function trafficTabHtml(record, tab) {
    if (tab === 'params') {
      const params = Array.isArray(record.params) ? record.params : [];
      if (!params.length) return emptyBlock('パラメータはありません', 'URL クエリ・ボディ・Cookie から抽出された入力はありません。');
      return '<div class="detail-section">' +
        '<div class="detail-section-title"><span>抽出された入力</span><span>interesting ' + params.filter(function (p) { return p.interesting; }).length + '</span></div>' +
        '<div class="table-wrap"><table class="data-table compact param-table"><thead><tr><th>名前</th><th>値</th><th>場所</th><th>判定</th></tr></thead><tbody>' +
        params.map(function (p) {
          return '<tr class="' + (p.interesting ? 'param-row interesting' : 'param-row') + '">' +
            '<td class="param-name">' + esc(p.name || '') + '</td>' +
            '<td class="param-value">' + esc(p.value == null ? '' : p.value) + '</td>' +
            '<td>' + esc(p.location || '') + '</td>' +
            '<td>' + (p.interesting ? '<span class="param-interest">interesting</span>' + (p.reason ? '<div class="param-interest">' + esc(p.reason) + '</div>' : '') : '<span class="faint">—</span>') + '</td>' +
          '</tr>';
        }).join('') + '</tbody></table></div></div>';
    }
    if (tab === 'reflection') {
      const r = record.reflection;
      if (!r) return emptyBlock('反射情報はありません', 'この通信は反射解析の対象外、または未解析です。');
      const key = pageKeyFromUrl(record.url);
      return '<div class="detail-section">' +
        '<div class="reflection-box ' + (r.analyzed ? '' : 'is-none') + '">' +
          '<div class="reflection-label">' + (r.analyzed ? '反射を検出' : '未解析 / 反射なし') + '</div>' +
          '<div class="reflection-param">' + esc(r.param || '—') + '</div>' +
          (r.param ? '<div class="reflection-snippet"><div class="reflection-label">Snippet</div><pre class="code-block">' + esc(r.snippet || '') + '</pre></div>' : '') +
        '</div>' +
        '<div class="row" style="margin-top:10px"><button type="button" class="btn btn-sm" data-action="reflect-reanalyze" data-page-key="' + attr(key) + '">再分析する</button></div>' +
      '</div>';
    }
    if (tab === 'request') {
      return '<div class="detail-section">' +
        '<div class="kv-grid">' +
          '<div class="kv"><div class="kv-label">本文サイズ</div><div class="kv-value">' + esc(fmtBytes(record.req_body_size)) + '</div></div>' +
          '<div class="kv"><div class="kv-label">MIME</div><div class="kv-value">' + esc(record.req_body_mime || record.content_type || '—') + '</div></div>' +
          '<div class="kv"><div class="kv-label">本文種別</div><div class="kv-value">' + esc(record.req_body_kind || '—') + '</div></div>' +
          '<div class="kv"><div class="kv-label">切り詰め</div><div class="kv-value">' + (record.req_body_truncated ? 'あり' : 'なし') + '</div></div>' +
        '</div>' +
        '<div class="divider"></div>' +
        '<div class="detail-section-title">リクエストヘッダ</div>' + headersHtml(record.req_headers) +
        '<div class="detail-section-title" style="margin-top:14px">リクエスト本文</div>' +
        '<pre class="code-block tall">' + esc(record.req_body || '(本文なし)') + '</pre>' +
        (record.req_body_truncated ? '<div class="truncation-note">本文はサイズ上限で切り詰められています。</div>' : '') +
      '</div>';
    }
    return '<div class="detail-section">' +
      '<div class="kv-grid">' +
        '<div class="kv"><div class="kv-label">本文サイズ</div><div class="kv-value">' + esc(fmtBytes(record.resp_body_size)) + '</div></div>' +
        '<div class="kv"><div class="kv-label">MIME</div><div class="kv-value">' + esc(record.resp_body_mime || record.content_type || '—') + '</div></div>' +
        '<div class="kv"><div class="kv-label">本文種別</div><div class="kv-value">' + esc(record.resp_body_kind || '—') + '</div></div>' +
        '<div class="kv"><div class="kv-label">ステータス</div><div class="kv-value">' + esc(record.status == null ? '—' : record.status) + ' / ' + esc(record.http_version || '') + '</div></div>' +
      '</div>' +
      '<div class="divider"></div>' +
      '<div class="detail-section-title">レスポンスヘッダ</div>' + headersHtml(record.resp_headers) +
      '<div class="detail-section-title" style="margin-top:14px">レスポンス本文</div>' +
      '<pre class="code-block tall">' + esc(record.resp_body || '(本文なし)') + '</pre>' +
      (record.resp_body_truncated ? '<div class="truncation-note">本文はサイズ上限で切り詰められています。</div>' : '') +
    '</div>';
  }

  function headersHtml(headers) {
    const list = Array.isArray(headers) ? headers : [];
    if (!list.length) return '<div class="faint" style="font-size:10.5px">ヘッダはありません</div>';
    return '<div class="headers-list">' + list.map(function (pair) {
      const k = Array.isArray(pair) ? pair[0] : '';
      const v = Array.isArray(pair) ? pair[1] : '';
      return '<div class="header-row"><span class="header-name">' + esc(k) + '</span><span class="header-value">' + esc(v) + '</span></div>';
    }).join('') + '</div>';
  }

  function selectTrafficDetailTab(tab) {
    if (!state.traffic.detail) return;
    state.traffic.detailTab = tab;
    qsa('.tab-btn').forEach(function (btn) {
      btn.classList.toggle('active', btn.getAttribute('data-tab') === tab);
    });
    const body = qs('#detailTabBody');
    if (body) {
      body.innerHTML = trafficTabHtml(state.traffic.detail, tab);
      body.scrollTop = 0;
    }
  }

  /* ============================== sitemap ============================== */

  function renderSitemapScreen() {
    const epoch = ++state.renderEpoch;
    els.app.innerHTML =
      '<div class="screen-head">' +
        '<div class="screen-actions"><button type="button" class="btn btn-sm" data-action="refresh-screen"><svg class="icon" aria-hidden="true"><use href="#i-refresh"></use></svg>更新</button></div>' +
      '</div>' +
      '<section class="card">' +
        '<div class="filterbar">' +
          '<div class="filter grow"><label class="filter-label" for="sitemapSearch">検索</label><div class="input-search"><svg class="icon" aria-hidden="true"><use href="#i-search"></use></svg><input id="sitemapSearch" class="input" type="text" placeholder="パス・ホストを検索" value="' + attr(state.sitemap.query) + '" autocomplete="off"></div></div>' +
          '<label class="check"><input id="sitemapExcludeBrowse" type="checkbox"' + checked(state.sitemap.excludeBrowse) + '>強制ブラウズを除外</label>' +
          '<div class="sitemap-stats" id="sitemapStats"></div>' +
        '</div>' +
        '<div id="sitemapTree">' + loadingBlock('サイトマップを読み込み中…') + '</div>' +
      '</section>';
    const search = qs('#sitemapSearch');
    if (search) search.addEventListener('input', function () {
      state.sitemap.query = search.value;
      renderSitemapTree();
    });
    loadSitemapScreen(epoch);
  }

  async function loadSitemapScreen(epoch) {
    let data;
    try {
      data = await api('/api/sitemap');
    } catch (e) {
      if (state.route !== 'sitemap') return;
      const tree = qs('#sitemapTree');
      if (tree) tree.innerHTML = emptyBlock('サイトマップを取得できませんでした', e.detail || e.message || '');
      return;
    }
    if (state.route !== 'sitemap' || epoch !== state.renderEpoch) return;
    state.sitemap.raw = data || { hosts: {} };
    state.sitemap.dropped = num(data && data.dropped);
    caches.sitemap = state.sitemap.raw;
    renderSitemapTree();
  }

  function filterSitemapNode(node, query, exclude, forceInclude) {
    if (!node) return null;
    if (exclude && node.origin === 'discovered') return null;
    const queryText = String(query || '').toLowerCase();
    const hay = (String(node.name || '') + ' ' + String(node.path || '')).toLowerCase();
    const selfMatch = !queryText || hay.indexOf(queryText) >= 0;
    const allChildren = Array.isArray(node.children) ? node.children.slice() : [];
    let children;
    if (selfMatch || forceInclude) {
      children = allChildren.map(function (c) { return filterSitemapNode(c, '', exclude, true); }).filter(Boolean);
    } else {
      children = allChildren.map(function (c) { return filterSitemapNode(c, queryText, exclude, false); }).filter(Boolean);
    }
    if (!selfMatch && !children.length) return null;
    return { node: node, children: children };
  }

  function countVisibleTree(nodes) {
    let count = 0;
    (nodes || []).forEach(function (entry) {
      count += 1 + countVisibleTree(entry.children);
    });
    return count;
  }

  function sitemapNodeHtml(entry, depth) {
    const node = entry.node;
    const children = entry.children || [];
    const badges = [];
    if (num(node.hits) > 0) badges.push('<span class="hits-badge">' + fmtNum(node.hits) + ' hits</span>');
    if (node.origin === 'discovered') badges.push('<span class="badge badge-discovered">discovered</span>');
    if (node.discovery) badges.push(discoveryBadge(node.discovery));
    const pathText = node.path && node.path !== node.name ? '<span class="tree-path">' + esc(node.path) + '</span>' : '';
    const label = '<span class="tree-label"><span class="tree-name">' + esc(node.name || '/') + '</span>' + pathText +
      (badges.length ? '<span class="tree-badges">' + badges.join('') + '</span>' : '') + '</span>';
    if (!children.length) {
      return '<li><div class="tree-node tree-leaf"><span class="tree-leaf-spacer"></span>' + label + '</div></li>';
    }
    return '<li><details class="tree-node"' + (depth < 1 ? ' open' : '') + '>' +
      '<summary><svg class="icon tree-chevron" aria-hidden="true"><use href="#i-chevron"></use></svg>' + label + '</summary>' +
      '<div class="tree-children"><ul>' + children.map(function (c) { return sitemapNodeHtml(c, depth + 1); }).join('') + '</ul></div>' +
    '</details></li>';
  }

  function renderSitemapTree() {
    const treeRoot = qs('#sitemapTree');
    const statsEl = qs('#sitemapStats');
    if (!treeRoot) return;
    const raw = state.sitemap.raw;
    if (!raw || !raw.hosts || typeof raw.hosts !== 'object') {
      if (statsEl) statsEl.textContent = '';
      treeRoot.innerHTML = emptyBlock('サイトマップはまだありません', 'プロキシ経由で通信を発生させると自動的に構築されます。');
      return;
    }
    const keys = Object.keys(raw.hosts).sort(function (a, b) { return a.localeCompare(b, 'ja'); });
    let visibleTotal = 0;
    const hostBlocks = [];
    keys.forEach(function (host) {
      const filtered = filterSitemapNode(raw.hosts[host], state.sitemap.query, state.sitemap.excludeBrowse, false);
      if (!filtered) return;
      const entries = [filtered.children.length ? filtered : { node: filtered.node, children: filtered.children }];
      visibleTotal += countVisibleTree(entries);
      const hostNode = raw.hosts[host];
      const hostCount = countSitemapNodes(hostNode);
      hostBlocks.push('<section class="sitemap-host card">' +
        '<div class="sitemap-host-head"><div class="sitemap-host-name"><svg class="icon" aria-hidden="true"><use href="#i-sitemap"></use></svg>' + esc(host) + '</div>' +
        '<span class="badge">' + fmtNum(hostCount) + ' ノード</span></div>' +
        '<div class="tree"><ul>' + sitemapNodeHtml(filtered, 0) + '</ul></div>' +
      '</section>');
    });
    if (statsEl) {
      statsEl.innerHTML = '<span>表示 <b>' + fmtNum(visibleTotal) + '</b></span><span>ホスト <b>' + fmtNum(keys.length) + '</b></span>' +
        (state.sitemap.dropped ? '<span>dropped <b>' + fmtNum(state.sitemap.dropped) + '</b></span>' : '');
    }
    treeRoot.innerHTML = hostBlocks.length
      ? '<div style="padding:14px 16px 18px">' + hostBlocks.join('') + '</div>'
      : '<div style="padding:0 16px 18px">' + emptyBlock('条件に一致するノードはありません', '検索条件またはフィルタを変更してください。') + '</div>';
  }

  /* ============================== alerts ============================== */

  function renderAlertsScreen() {
    const epoch = ++state.renderEpoch;
    els.app.innerHTML =
      '<div class="screen-head">' +
        '<div class="screen-actions"><button type="button" class="btn btn-sm" data-action="refresh-screen"><svg class="icon" aria-hidden="true"><use href="#i-refresh"></use></svg>更新</button></div>' +
      '</div>' +
      '<div class="alert-kpi-grid" id="alertKpis">' +
        '<div class="alert-kpi high"><span class="alert-kpi-label">High</span><span class="alert-kpi-value">—</span></div>' +
        '<div class="alert-kpi medium"><span class="alert-kpi-label">Medium</span><span class="alert-kpi-value">—</span></div>' +
        '<div class="alert-kpi low"><span class="alert-kpi-label">Low</span><span class="alert-kpi-value">—</span></div>' +
        '<div class="alert-kpi info"><span class="alert-kpi-label">Info</span><span class="alert-kpi-value">—</span></div>' +
      '</div>' +
      '<section class="card">' +
        '<div class="alert-toolbar">' +
          '<div class="chips" id="alertSeverityChips"></div>' +
          '<div class="input-search" style="flex:1 1 230px"><svg class="icon" aria-hidden="true"><use href="#i-search"></use></svg><input id="alertsSearch" class="input" type="text" placeholder="名前・URL・詳細を検索" value="' + attr(state.alerts.query) + '" autocomplete="off"></div>' +
          '<select id="alertsWstg" class="select" aria-label="WSTG フィルタ"><option value="">すべての WSTG</option></select>' +
          '<label class="check"><input id="alertsExpandAll" type="checkbox"' + checked(state.alerts.expandAll) + '>すべて展開</label>' +
          '<label class="check"><input id="alertsIncludeFp" type="checkbox"' + checked(state.alerts.includeFp) + '>偽陽性を表示</label>' +
        '</div>' +
        '<div class="row-between" style="padding:10px 15px;border-bottom:1px solid var(--line);background:var(--panel-2)">' +
          '<span class="faint" style="font-size:10px" id="alertsSummary">読み込み中…</span>' +
        '</div>' +
        '<div class="alert-groups" id="alertsList">' + loadingBlock('アラートを読み込み中…') + '</div>' +
      '</section>';
    const search = qs('#alertsSearch');
    if (search) search.addEventListener('input', function () {
      state.alerts.query = search.value;
      renderAlertsData();
    });
    loadAlertsScreen(epoch);
  }

  async function loadAlertsScreen(epoch) {
    let data;
    try {
      data = await api('/api/alerts?include_fp=true');
    } catch (e) {
      if (state.route !== 'alerts') return;
      const list = qs('#alertsList');
      if (list) list.innerHTML = emptyBlock('アラートを取得できませんでした', e.detail || e.message || '');
      return;
    }
    if (state.route !== 'alerts' || epoch !== state.renderEpoch) return;
    state.alerts.items = Array.isArray(data.items) ? data.items : [];
    state.alerts.items.forEach(function (a) {
      caches.alerts.set(alertKey(a), a);
    });
    populateWstgSelect();
    renderAlertsData();
  }

  function populateWstgSelect() {
    const select = qs('#alertsWstg');
    if (!select) return;
    const refs = Array.from(new Set(state.alerts.items.map(function (a) { return String(a.wstg_ref || '未分類'); }))).sort(function (a, b) { return a.localeCompare(b, 'ja'); });
    select.innerHTML = '<option value="">すべての WSTG</option>' + refs.map(function (ref) {
      return '<option value="' + attr(ref) + '"' + selected(state.alerts.wstg, ref) + '>' + esc(ref) + '</option>';
    }).join('');
  }

  function alertMatchesSearch(a, query) {
    if (!query) return true;
    const hay = [a.name, a.rule_id, a.url, a.page_key, a.detail, a.wstg_ref].map(function (v) { return String(v || ''); }).join(' ').toLowerCase();
    return hay.indexOf(query) >= 0;
  }

  function groupVisibleAlerts(items) {
    const wstgMap = new Map();
    items.forEach(function (a) {
      const wstg = String(a.wstg_ref || '未分類');
      if (!wstgMap.has(wstg)) wstgMap.set(wstg, new Map());
      const names = wstgMap.get(wstg);
      const name = String(a.name || a.rule_id || 'アラート');
      if (!names.has(name)) names.set(name, []);
      names.get(name).push(a);
    });
    const out = [];
    wstgMap.forEach(function (names, wstg) {
      const groups = [];
      names.forEach(function (rows, name) {
        groups.push({
          name: name,
          rows: rows.slice().sort(function (a, b) {
            return SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || num(b.last_ts) - num(a.last_ts);
          })
        });
      });
      groups.sort(function (a, b) { return a.name.localeCompare(b.name, 'ja'); });
      const count = groups.reduce(function (sum, g) { return sum + g.rows.length; }, 0);
      out.push({ wstg: wstg, groups: groups, count: count });
    });
    out.sort(function (a, b) {
      if (a.wstg === '未分類') return 1;
      if (b.wstg === '未分類') return -1;
      return a.wstg.localeCompare(b.wstg, 'ja');
    });
    return out;
  }

  function alertRowHtml(a) {
    const key = alertKey(a);
    const sev = SEVERITIES.indexOf(a.severity) >= 0 ? a.severity : 'info';
    return '<div class="alert-row' + (a.false_positive ? ' is-fp' : '') + '">' +
      '<div style="min-width:0">' +
        '<div class="alert-row-top">' + severityBadge(sev) +
          '<span class="alert-row-name">' + esc(a.name || a.rule_id || 'アラート') + '</span>' +
          (a.false_positive ? '<span class="badge badge-fp">偽陽性</span>' : '') +
          '<span class="badge">' + fmtNum(a.count) + ' 回</span>' +
        '</div>' +
        '<div class="alert-url">' + externalLink(a.url, truncate(a.url || a.page_key || '', 130), 'alert-url') + '</div>' +
        (a.detail ? '<div class="alert-detail">' + esc(a.detail) + '</div>' : '') +
        '<div class="alert-meta">' +
          '<span>WSTG ' + esc(a.wstg_ref || '—') + '</span>' +
          '<span>first ' + esc(fmtDateTime(a.first_ts)) + '</span>' +
          '<span>last ' + esc(fmtDateTime(a.last_ts)) + '</span>' +
          '<span>rule ' + esc(a.rule_id || '') + '</span>' +
        '</div>' +
        '<div class="alert-pagekey">' + esc(a.page_key || '') + '</div>' +
      '</div>' +
      '<div class="alert-actions">' +
        '<a class="btn btn-xs btn-ghost" href="' + attr(safeHref(a.url)) + '" target="_blank" rel="noopener noreferrer">URL</a>' +
        '<button type="button" class="btn btn-xs" data-action="alert-chat" data-key="' + attr(key) + '">チャットへ</button>' +
        '<button type="button" class="btn btn-xs ' + (a.false_positive ? 'btn-ghost' : 'btn-ghost') + '" data-action="alert-fp" data-key="' + attr(key) + '">' + (a.false_positive ? '偽陽性解除' : '偽陽性') + '</button>' +
      '</div>' +
    '</div>';
  }

  function renderAlertsData() {
    if (state.route !== 'alerts') return;
    const base = state.alerts.items.filter(function (a) { return state.alerts.includeFp || !a.false_positive; });
    const counts = { high: 0, medium: 0, low: 0, info: 0 };
    base.forEach(function (a) {
      const sev = SEVERITIES.indexOf(a.severity) >= 0 ? a.severity : 'info';
      counts[sev] += 1;
    });
    const kpis = qs('#alertKpis');
    if (kpis) {
      kpis.innerHTML = SEVERITIES.map(function (sev) {
        return '<div class="alert-kpi ' + sev + '"><span class="alert-kpi-label">' + esc(SEVERITY_LABEL[sev]) + '</span><span class="alert-kpi-value">' + fmtNum(counts[sev]) + '</span></div>';
      }).join('');
    }
    const chips = qs('#alertSeverityChips');
    if (chips) {
      const allActive = state.alerts.severities.size === 0;
      chips.innerHTML = '<button type="button" class="chip' + (allActive ? ' active' : '') + '" data-action="alert-severity" data-severity="" aria-pressed="' + (allActive ? 'true' : 'false') + '">すべて</button>' +
        SEVERITIES.map(function (sev) {
          const active = state.alerts.severities.has(sev);
          return '<button type="button" class="chip sv-' + sev + (active ? ' active' : '') + '" data-action="alert-severity" data-severity="' + sev + '" aria-pressed="' + (active ? 'true' : 'false') + '">' + esc(SEVERITY_LABEL[sev]) + '<span class="chip-count">' + fmtNum(counts[sev]) + '</span></button>';
        }).join('');
    }
    const query = state.alerts.query.trim().toLowerCase();
    const filtered = base.filter(function (a) {
      if (state.alerts.severities.size && !state.alerts.severities.has(a.severity)) return false;
      if (state.alerts.wstg && String(a.wstg_ref || '未分類') !== state.alerts.wstg) return false;
      if (!alertMatchesSearch(a, query)) return false;
      return true;
    });
    const groups = groupVisibleAlerts(filtered);
    const summary = qs('#alertsSummary');
    if (summary) summary.textContent = fmtNum(filtered.length) + ' 件のアラート（' + groups.length + ' WSTG グループ）' + (state.alerts.includeFp ? ' · 偽陽性を含む' : ' · 偽陽性を除外');
    const countEl = qs('#alertsVisibleCount');
    if (countEl) countEl.textContent = fmtNum(filtered.length);
    const list = qs('#alertsList');
    if (!list) return;
    if (!groups.length) {
      list.innerHTML = emptyBlock('条件に一致するアラートはありません', '重大度チップ・検索・WSTG フィルタを変更してください。');
      return;
    }
    list.innerHTML = groups.map(function (group) {
      return '<details class="wstg-group" open>' +
        '<summary><svg class="icon group-chevron" aria-hidden="true"><use href="#i-chevron"></use></svg>' +
          '<span class="wstg-ref-label">' + esc(group.wstg) + '</span>' +
          '<span class="wstg-title">' + esc(group.groups.length) + ' 種類のアラート</span>' +
          '<span class="wstg-count">' + fmtNum(group.count) + ' 件</span>' +
        '</summary>' +
        group.groups.map(function (alertGroup) {
          return '<details class="alert-group"' + (state.alerts.expandAll ? ' open' : '') + '>' +
            '<summary><svg class="icon group-chevron" aria-hidden="true"><use href="#i-chevron"></use></svg>' +
              '<span class="alert-group-name">' + esc(alertGroup.name) + '</span>' +
              severityBadge(alertGroup.rows[0] ? alertGroup.rows[0].severity : 'info') +
              '<span class="badge">' + fmtNum(alertGroup.rows.length) + ' 件</span>' +
            '</summary>' +
            '<div class="alert-rows">' + alertGroup.rows.map(alertRowHtml).join('') + '</div>' +
          '</details>';
        }).join('') +
      '</details>';
    }).join('');
  }

  function findAlertByKey(key) {
    const cached = caches.alerts.get(key);
    if (cached) return cached;
    return state.alerts.items.find(function (a) { return alertKey(a) === key; }) || null;
  }

  function upsertAlertRow(alert) {
    if (!alert) return;
    const key = alertKey(alert);
    const idx = state.alerts.items.findIndex(function (a) { return alertKey(a) === key; });
    if (idx >= 0) state.alerts.items[idx] = alert;
    else state.alerts.items.unshift(alert);
    if (state.route === 'alerts') {
      populateWstgSelect();
      renderAlertsData();
    }
    updateNavAlertBadge();
  }

  async function toggleAlertFalsePositive(key, btn) {
    const alert = findAlertByKey(key);
    if (!alert) return;
    const next = !alert.false_positive;
    if (btn) btn.disabled = true;
    try {
      await api('/api/alerts/fp', { method: 'POST', body: { rule_id: alert.rule_id, page_key: alert.page_key, false_positive: next } });
      alert.false_positive = next;
      caches.alerts.set(key, alert);
      showToast(next ? '偽陽性として除外しました' : '偽陽性を解除しました', 'success');
      renderAlertsData();
    } catch (e) {
      if (btn) btn.disabled = false;
    }
  }

  function toggleAlertSeverity(sev) {
    if (!sev) {
      state.alerts.severities.clear();
    } else if (state.alerts.severities.has(sev)) {
      state.alerts.severities.delete(sev);
    } else {
      state.alerts.severities.add(sev);
    }
    renderAlertsData();
  }

  /* ============================== notes ============================== */

  function renderNotesScreen() {
    const epoch = ++state.renderEpoch;
    els.app.innerHTML =
      '<div class="screen-head">' +
        '<div class="screen-actions">' +
          '<button type="button" class="btn btn-primary btn-sm" data-action="note-add"><svg class="icon" aria-hidden="true"><use href="#i-plus"></use></svg>ノート追加</button>' +
          '<button type="button" class="btn btn-sm" data-action="refresh-screen"><svg class="icon" aria-hidden="true"><use href="#i-refresh"></use></svg>更新</button>' +
        '</div>' +
      '</div>' +
      '<div class="notes-toolbar">' +
        '<div class="chips" id="notesKindChips"></div>' +
        '<label class="check"><input id="notesIncludeFp" type="checkbox"' + checked(state.notes.includeFp) + '>偽陽性を表示</label>' +
      '</div>' +
      '<div class="notes-grid" id="notesGrid">' + loadingBlock('ノートを読み込み中…') + '</div>';
    loadNotesScreen(epoch);
  }

  async function loadNotesScreen(epoch) {
    let data;
    try {
      data = await api('/api/notes?include_fp=true');
    } catch (e) {
      if (state.route !== 'notes') return;
      const grid = qs('#notesGrid');
      if (grid) grid.innerHTML = emptyBlock('ノートを取得できませんでした', e.detail || e.message || '');
      return;
    }
    if (state.route !== 'notes' || epoch !== state.renderEpoch) return;
    state.notes.items = Array.isArray(data.items) ? data.items : [];
    state.notes.items.forEach(function (n) { caches.notes.set(noteIdKey(n.id), n); });
    renderNotesData();
  }

  function renderNotesChips() {
    const chips = qs('#notesKindChips');
    if (!chips) return;
    const base = state.notes.items.filter(function (n) { return state.notes.includeFp || !n.false_positive; });
    chips.innerHTML = NOTE_KINDS.map(function (def) {
      const count = def.kind ? base.filter(function (n) { return n.kind === def.kind; }).length : base.length;
      const active = state.notes.kind === def.kind;
      return '<button type="button" class="chip' + (active ? ' active' : '') + '" data-action="note-kind" data-kind="' + attr(def.kind) + '" aria-pressed="' + (active ? 'true' : 'false') + '">' +
        esc(def.label) + (count ? '<span class="chip-count">' + fmtNum(count) + '</span>' : '') + '</button>';
    }).join('');
  }

  function noteCardHtml(note) {
    const body = renderMarkdown(note.body || '');
    const url = note.url ? '<div class="note-url">' + externalLink(note.url, note.url, '') + '</div>' : '';
    return '<article class="note-card card' + (note.false_positive ? ' is-fp' : '') + '" data-note-id="' + attr(note.id) + '">' +
      '<div class="note-head">' +
        '<div class="note-kicker">' + noteKindBadge(note.kind) + (note.false_positive ? '<span class="badge badge-fp">偽陽性</span>' : '') + '</div>' +
        '<span class="note-date">' + esc(fmtDateTime(note.ts)) + '</span>' +
      '</div>' +
      '<h3 class="note-title">' + esc(note.title || '無題のノート') + '</h3>' +
      url +
      '<div class="note-body md">' + body + '</div>' +
      '<div class="note-foot">' +
        '<span class="faint" style="font-size:9px">ID ' + esc(note.id) + '</span>' +
        '<div class="note-actions">' +
          '<button type="button" class="btn btn-xs btn-ghost" data-action="note-chat" data-id="' + attr(note.id) + '">チャットへ</button>' +
          '<button type="button" class="btn btn-xs btn-ghost" data-action="note-fp" data-id="' + attr(note.id) + '">' + (note.false_positive ? '偽陽性解除' : '偽陽性') + '</button>' +
          '<button type="button" class="btn btn-xs btn-ghost" data-action="note-delete" data-id="' + attr(note.id) + '" aria-label="ノートを削除"><svg class="icon" aria-hidden="true"><use href="#i-trash"></use></svg></button>' +
        '</div>' +
      '</div>' +
    '</article>';
  }

  function renderNotesData() {
    if (state.route !== 'notes') return;
    renderNotesChips();
    const grid = qs('#notesGrid');
    if (!grid) return;
    const items = state.notes.items
      .filter(function (n) { return state.notes.includeFp || !n.false_positive; })
      .filter(function (n) { return !state.notes.kind || n.kind === state.notes.kind; })
      .sort(function (a, b) { return num(b.ts) - num(a.ts); });
    if (!items.length) {
      grid.innerHTML = emptyBlock('ノートはありません', 'プロキシ経由の解析ノート、または「ノート追加」から作成できます。', '<button type="button" class="btn btn-primary btn-sm" data-action="note-add">ノート追加</button>');
      return;
    }
    grid.innerHTML = items.map(noteCardHtml).join('');
  }

  function openNoteModal() {
    openModal({
      title: 'ノート追加',
      subtitle: '調査メモを Markdown で記録します。',
      size: 'lg',
      body:
        '<form id="noteForm" class="form-grid">' +
          '<div class="field">' +
            '<label class="field-label" for="noteKind">種別</label>' +
            '<select id="noteKind" class="select">' +
              NOTE_KINDS.filter(function (k) { return k.kind; }).map(function (k) {
                return '<option value="' + attr(k.kind) + '"' + (k.kind === 'manual' ? ' selected' : '') + '>' + esc(k.label) + '</option>';
              }).join('') +
            '</select>' +
          '</div>' +
          '<div class="field">' +
            '<label class="field-label" for="noteTitle">タイトル</label>' +
            '<input id="noteTitle" class="input" type="text" maxlength="200" placeholder="例: ログイン画面の入力パラメータ" required>' +
          '</div>' +
          '<div class="field field-wide">' +
            '<label class="field-label" for="noteUrl">関連 URL（任意）</label>' +
            '<input id="noteUrl" class="input" type="url" placeholder="https://example.com/login" autocomplete="off">' +
          '</div>' +
          '<div class="field field-wide note-editor-wrap">' +
            '<label class="field-label" for="noteBody">本文（Markdown）</label>' +
            '<textarea id="noteBody" class="textarea" placeholder="観察した内容、手順、次の検証案など"></textarea>' +
            '<span class="field-hint" id="editorHint">EasyMDE が利用可能な場合はリッチな Markdown 編集になります。</span>' +
          '</div>' +
        '</form>',
      footer:
        '<button type="button" class="btn" data-action="close-modal">キャンセル</button>' +
        '<button type="button" id="noteSave" class="btn btn-primary">保存する</button>'
    });
    const textarea = qs('#noteBody');
    if (textarea && window.EasyMDE) {
      try {
        state.noteEditor = new window.EasyMDE({
          element: textarea,
          autoDownloadFontAwesome: false,
          spellChecker: false,
          status: false,
          minHeight: '230px',
          placeholder: '観察した内容、手順、次の検証案など',
          toolbar: ['bold', 'italic', 'heading', '|', 'quote', 'unordered-list', 'ordered-list', '|', 'link', 'code', '|', 'preview']
        });
      } catch (e) {
        state.noteEditor = null;
      }
    }
    const noteForm = qs('#noteForm');
    const save = qs('#noteSave');
    if (noteForm && save) {
      noteForm.addEventListener('submit', function (ev) {
        ev.preventDefault();
        save.click();
      });
    }
    if (save) {
      save.addEventListener('click', async function () {
        const kindEl = qs('#noteKind');
        const titleEl = qs('#noteTitle');
        const urlEl = qs('#noteUrl');
        const bodyEl = qs('#noteBody');
        const title = String(titleEl ? titleEl.value : '').trim();
        const body = state.noteEditor ? state.noteEditor.value() : String(bodyEl ? bodyEl.value : '');
        if (!title) {
          showToast('タイトルを入力してください', 'warn');
          if (titleEl) titleEl.focus();
          return;
        }
        if (!body.trim()) {
          showToast('本文を入力してください', 'warn');
          if (bodyEl) bodyEl.focus();
          return;
        }
        save.disabled = true;
        save.textContent = '保存中…';
        const payload = { kind: kindEl ? kindEl.value : 'manual', title: title, body: body };
        const url = String(urlEl ? urlEl.value : '').trim();
        if (url) payload.url = url;
        try {
          const note = await api('/api/notes', { method: 'POST', body: payload });
          if (note && note.id != null) {
            caches.notes.set(noteIdKey(note.id), note);
            const idx = state.notes.items.findIndex(function (n) { return String(n.id) === String(note.id); });
            if (idx >= 0) state.notes.items[idx] = note;
            else state.notes.items.unshift(note);
          }
          closeModal();
          showToast('ノートを保存しました', 'success');
          if (state.route === 'notes') renderNotesData();
          scheduleDashboardRefresh();
        } catch (e) {
          save.disabled = false;
          save.textContent = '保存する';
        }
      });
    }
    setTimeout(function () {
      const titleEl = qs('#noteTitle');
      if (titleEl) titleEl.focus();
    }, 40);
  }

  function findNoteById(id) {
    const cached = caches.notes.get(noteIdKey(id));
    if (cached) return cached;
    return state.notes.items.find(function (n) { return String(n.id) === String(id); }) || null;
  }

  function upsertNoteCard(note) {
    if (!note) return;
    const key = noteIdKey(note.id);
    const idx = state.notes.items.findIndex(function (n) { return noteIdKey(n.id) === key; });
    if (idx >= 0) state.notes.items[idx] = note;
    else state.notes.items.unshift(note);
    if (state.route === 'notes') renderNotesData();
  }

  async function deleteNote(id, btn) {
    const note = findNoteById(id);
    const ok = await uiConfirm('ノート「' + ((note && note.title) || id) + '」を削除します。元に戻せません。', {
      title: 'ノートを削除',
      confirmLabel: '削除する'
    });
    if (!ok) return;
    if (btn) btn.disabled = true;
    try {
      await api('/api/notes/' + encodeURIComponent(id), { method: 'DELETE' });
      state.notes.items = state.notes.items.filter(function (n) { return String(n.id) !== String(id); });
      caches.notes.delete(noteIdKey(id));
      showToast('ノートを削除しました', 'success');
      if (state.route === 'notes') renderNotesData();
      scheduleDashboardRefresh();
    } catch (e) {
      if (btn) btn.disabled = false;
    }
  }

  async function toggleNoteFalsePositive(id, btn) {
    const note = findNoteById(id);
    if (!note) return;
    const next = !note.false_positive;
    if (btn) btn.disabled = true;
    try {
      await api('/api/notes/' + encodeURIComponent(id) + '/fp', { method: 'POST', body: { false_positive: next } });
      note.false_positive = next;
      caches.notes.set(noteIdKey(id), note);
      showToast(next ? '偽陽性として除外しました' : '偽陽性を解除しました', 'success');
      renderNotesData();
    } catch (e) {
      if (btn) btn.disabled = false;
    }
  }

  /* ============================== magic words ============================== */

  function renderMagicScreen() {
    const epoch = ++state.renderEpoch;
    els.app.innerHTML =
      '<div class="screen-head">' +
        '<div class="screen-actions"><button type="button" class="btn btn-sm" data-action="refresh-screen"><svg class="icon" aria-hidden="true"><use href="#i-refresh"></use></svg>更新</button></div>' +
      '</div>' +
      '<div class="magic-layout">' +
        '<div class="stack">' +
          '<section class="card">' +
            '<div class="card-head"><div><div class="eyebrow">Generator</div><h2>ワード生成</h2></div></div>' +
            '<div class="card-body">' +
              '<form id="magicForm" class="magic-form">' +
                '<div class="field"><label class="field-label" for="magicKind">種別</label><select id="magicKind" class="select">' +
                  '<option value="text">テキスト</option><option value="number">数値</option><option value="date">日付</option><option value="custom">カスタム</option>' +
                '</select></div>' +
                '<div class="field"><label class="field-label" for="magicLabel">ラベル（任意）</label><input id="magicLabel" class="input" type="text" maxlength="120" placeholder="例: login-test"></div>' +
                '<div class="field field-custom" id="magicCustomWrap" hidden><label class="field-label" for="magicCustom">カスタム値</label><input id="magicCustom" class="input" type="text" placeholder="英数字のみ" autocomplete="off"></div>' +
                '<div class="field"><button type="submit" id="magicGenerate" class="btn btn-primary btn-block">生成する</button></div>' +
              '</form>' +
              '<div class="field-hint" style="margin-top:8px">生成された値は以後の通信で反射検知に使用されます。<br>マジックワードに続けて同じフォームに<span class="md"><code>&gt;&lt;\'"&amp;</code></span>などを入力しておくとLLMによる判定の精度が高まります</div>' +
            '</div>' +
          '</section>' +
          '<section class="card">' +
            '<div class="card-head"><div><div class="eyebrow">Words</div><h2>ワード一覧 <span class="badge" id="magicWordCount">0</span></h2></div></div>' +
            '<div class="card-body flush"><div class="table-wrap"><table class="data-table compact word-table"><thead><tr><th>値</th><th>種別</th><th>ラベル</th><th>状態</th><th class="text-right">操作</th></tr></thead><tbody id="magicWords"><tr><td colspan="5">' + loadingBlock('読み込み中…') + '</td></tr></tbody></table></div></div>' +
          '</section>' +
        '</div>' +
        '<section class="card">' +
          '<div class="card-head"><div><div class="eyebrow">Reflection hits</div><h2>反射検知 <span class="badge" id="magicHitCount">0</span></h2></div></div>' +
          '<div class="card-body flush"><div class="table-wrap"><table class="data-table compact"><thead><tr><th>時刻</th><th>値</th><th>位置</th><th>URL</th></tr></thead><tbody id="magicHits"><tr><td colspan="4">' + loadingBlock('読み込み中…') + '</td></tr></tbody></table></div></div>' +
        '</section>' +
      '</div>';
    const kind = qs('#magicKind');
    if (kind) kind.addEventListener('change', function () {
      const wrap = qs('#magicCustomWrap');
      if (wrap) wrap.hidden = kind.value !== 'custom';
    });
    const form = qs('#magicForm');
    if (form) form.addEventListener('submit', generateMagicWord);
    loadMagicScreenData(epoch);
  }

  async function loadMagicScreenData(epoch) {
    let data;
    try {
      data = await api('/api/magic');
    } catch (e) {
      if (state.route !== 'magic') return;
      const words = qs('#magicWords');
      if (words) words.innerHTML = '<tr><td colspan="5">' + emptyBlock('マジックワードを取得できませんでした', e.detail || e.message || '') + '</td></tr>';
      return;
    }
    if (state.route !== 'magic' || epoch !== state.renderEpoch) return;
    state.magic.words = Array.isArray(data.words) ? data.words : [];
    state.magic.hits = Array.isArray(data.hits) ? data.hits : [];
    renderMagicData();
  }

  function renderMagicData() {
    if (state.route !== 'magic') return;
    const wordCount = qs('#magicWordCount');
    if (wordCount) wordCount.textContent = fmtNum(state.magic.words.length);
    const hitCount = qs('#magicHitCount');
    if (hitCount) hitCount.textContent = fmtNum(state.magic.hits.length);
    const words = qs('#magicWords');
    if (words) {
      const sortedWords = state.magic.words.slice().sort(function (a, b) { return num(b.ts) - num(a.ts); });
      words.innerHTML = sortedWords.length ? sortedWords.map(function (w) {
        return '<tr class="' + (w.enabled ? '' : 'word-disabled') + '">' +
          '<td class="word-value">' + esc(w.value || '') + '</td>' +
          '<td><span class="badge">' + esc(MAGIC_KIND_LABEL[w.kind] || w.kind || '—') + '</span></td>' +
          '<td>' + esc(w.label || '—') + '<div class="word-applied">' + esc(w.apply_from ? 'from ' + fmtDateTime(w.apply_from) : '') + '</div></td>' +
          '<td><span class="badge ' + (w.enabled ? 'badge-success' : 'badge-fp') + '">' + (w.enabled ? '有効' : '無効') + '</span></td>' +
          '<td class="cell-actions">' +
            '<button type="button" class="btn btn-xs btn-ghost" data-action="magic-copy" data-value="' + attr(w.value || '') + '">コピー</button>' +
            '<button type="button" class="btn btn-xs btn-ghost" data-action="magic-toggle" data-id="' + attr(w.id) + '" data-enabled="' + (w.enabled ? '1' : '0') + '">' + (w.enabled ? '無効化' : '有効化') + '</button>' +
            '<button type="button" class="btn btn-xs btn-ghost" data-action="magic-delete" data-id="' + attr(w.id) + '" aria-label="削除"><svg class="icon" aria-hidden="true"><use href="#i-trash"></use></svg></button>' +
          '</td>' +
        '</tr>';
      }).join('') : '<tr><td colspan="5">' + emptyBlock('ワードはまだありません', '上のフォームから生成してください。') + '</td></tr>';
    }
    const hits = qs('#magicHits');
    if (hits) {
      const sortedHits = state.magic.hits.slice().sort(function (a, b) { return num(b.ts) - num(a.ts); });
      hits.innerHTML = sortedHits.length ? sortedHits.map(function (h) {
        return '<tr>' +
          '<td class="cell-time">' + esc(fmtDateTime(h.ts)) + '</td>' +
          '<td class="hit-value">' + esc(h.value || '') + '</td>' +
          '<td class="hit-location">' + esc(h.location || '—') + '</td>' +
          '<td><div class="hit-url" title="' + attr(h.url || '') + '">' + esc(h.url || '') + '</div>' +
            (h.url ? '<a class="btn btn-xs btn-ghost" href="' + attr(safeHref(h.url)) + '" target="_blank" rel="noopener noreferrer" style="margin-top:2px">開く</a>' : '') +
          '</td>' +
        '</tr>';
      }).join('') : '<tr><td colspan="4">' + emptyBlock('反射はまだ検出されていません', '生成したワードがレスポンスに含まれるとここに表示されます。') + '</td></tr>';
    }
  }

  async function generateMagicWord(ev) {
    ev.preventDefault();
    const kindEl = qs('#magicKind');
    const labelEl = qs('#magicLabel');
    const customEl = qs('#magicCustom');
    const btn = qs('#magicGenerate');
    const kind = kindEl ? kindEl.value : 'text';
    const payload = { kind: kind };
    const label = String(labelEl ? labelEl.value : '').trim();
    if (label) payload.label = label;
    if (kind === 'custom') {
      const custom = String(customEl ? customEl.value : '').trim();
      if (!custom) { showToast('カスタム値を入力してください', 'warn'); if (customEl) customEl.focus(); return; }
      payload.custom = custom;
    }
    if (btn) { btn.disabled = true; btn.textContent = '生成中…'; }
    try {
      await api('/api/magic', { method: 'POST', body: payload });
      showToast('マジックワードを生成しました', 'success');
      if (labelEl) labelEl.value = '';
      if (customEl) customEl.value = '';
      await loadMagicScreenData(state.renderEpoch);
    } catch (e) {
      /* reported */
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = '生成する'; }
    }
  }

  async function toggleMagicWord(id, currentEnabled, btn) {
    if (btn) btn.disabled = true;
    try {
      await api('/api/magic/' + encodeURIComponent(id), { method: 'POST', body: { enabled: !currentEnabled } });
      const word = state.magic.words.find(function (w) { return String(w.id) === String(id); });
      if (word) word.enabled = !currentEnabled;
      showToast(!currentEnabled ? 'ワードを有効化しました' : 'ワードを無効化しました', 'success');
      renderMagicData();
    } catch (e) {
      if (btn) btn.disabled = false;
    }
  }

  async function deleteMagicWord(id, btn) {
    const word = state.magic.words.find(function (w) { return String(w.id) === String(id); });
    const ok = await uiConfirm('マジックワード「' + ((word && word.value) || id) + '」を削除します。', {
      title: 'ワードを削除',
      confirmLabel: '削除する'
    });
    if (!ok) return;
    if (btn) btn.disabled = true;
    try {
      await api('/api/magic/' + encodeURIComponent(id), { method: 'DELETE' });
      state.magic.words = state.magic.words.filter(function (w) { return String(w.id) !== String(id); });
      showToast('マジックワードを削除しました', 'success');
      renderMagicData();
    } catch (e) {
      if (btn) btn.disabled = false;
    }
  }

  /* ============================== forced browse ============================== */

  function renderBrowseScreen() {
    const epoch = ++state.renderEpoch;
    stopBrowsePoll();
    els.app.innerHTML =
      '<div class="screen-head">' +
        '<div class="screen-actions"><button type="button" class="btn btn-sm" data-action="browse-reload"><svg class="icon" aria-hidden="true"><use href="#i-refresh"></use></svg>更新</button></div>' +
      '</div>' +
      '<section class="card">' +
        '<div class="browse-controls">' +
          '<div class="filter"><label class="filter-label" for="browseHost">対象ホスト</label><select id="browseHost" class="select"><option value="">すべてのホスト</option></select></div>' +
          '<div class="row">' +
            '<button type="button" id="browseRunBtn" class="btn btn-primary" data-action="browse-run"><svg class="icon" aria-hidden="true"><use href="#i-play"></use></svg>実行</button>' +
            '<button type="button" id="browseStopBtn" class="btn btn-danger" data-action="browse-stop" disabled><svg class="icon" aria-hidden="true"><use href="#i-stop"></use></svg>停止</button>' +
          '</div>' +
          '<div class="field-hint" style="margin-left:auto">実行中は 2 秒ごとに状態を更新します。</div>' +
        '</div>' +
      '</section>' +
      '<div class="browse-top" style="margin-top:16px">' +
        '<section class="card">' +
          '<div class="card-head"><div><div class="eyebrow">Status</div><h2>実行状況</h2></div></div>' +
          '<div class="card-body" id="browseStatusPanel">' + loadingBlock('状態を読み込み中…') + '</div>' +
        '</section>' +
        '<section class="card">' +
          '<div class="card-head"><div><div class="eyebrow">Recent</div><h2>最近の結果</h2></div><span class="badge" id="browseRecentCount">0</span></div>' +
          '<div class="card-body flush browse-recent" id="browseRecentPanel">' + loadingBlock('読み込み中…') + '</div>' +
        '</section>' +
      '</div>';
    const hostSelect = qs('#browseHost');
    if (hostSelect) hostSelect.addEventListener('change', function () {
      state.browse.host = hostSelect.value;
    });
    startBrowsePoll();
    loadBrowseScreenData(epoch);
  }

  function extractSitemapHosts(sitemap) {
    if (!sitemap || !sitemap.hosts || typeof sitemap.hosts !== 'object') return [];
    return Object.keys(sitemap.hosts).sort(function (a, b) { return a.localeCompare(b, 'ja'); });
  }

  function populateBrowseHosts(hosts) {
    const select = qs('#browseHost');
    if (!select) return;
    state.browse.hosts = Array.isArray(hosts) ? hosts : [];
    if (state.browse.host && state.browse.hosts.indexOf(state.browse.host) < 0) state.browse.host = '';
    select.innerHTML = '<option value="">すべてのホスト</option>' + state.browse.hosts.map(function (host) {
      return '<option value="' + attr(host) + '"' + selected(state.browse.host, host) + '>' + esc(host) + '</option>';
    }).join('');
  }

  async function loadBrowseScreenData(epoch) {
    const results = await Promise.allSettled([
      api('/api/browse/status'),
      api('/api/sitemap')
    ]);
    if (state.route !== 'browse' || epoch !== state.renderEpoch) return;
    const status = settledValue(results[0], null);
    const sitemap = settledValue(results[1], null);
    if (status) state.browse.status = status;
    if (sitemap) {
      caches.sitemap = sitemap;
      populateBrowseHosts(extractSitemapHosts(sitemap));
    } else if (!state.browse.hosts.length && caches.sitemap) {
      populateBrowseHosts(extractSitemapHosts(caches.sitemap));
    }
    renderBrowseStatusPanels();
  }

  async function loadBrowseStatus(options) {
    const opt = options || {};
    if (!state.sid || state.route !== 'browse') return;
    let status;
    try {
      status = await api('/api/browse/status', { silent: Boolean(opt.polling) });
    } catch (e) {
      if (opt.polling) {
        const now = Date.now();
        if (now - state.browse.lastPollErrorAt > 30000) {
          state.browse.lastPollErrorAt = now;
          showToast('強制ブラウズ状態の取得に失敗しました', 'error');
        }
      }
      return;
    }
    if (state.route !== 'browse') return;
    state.browse.status = status;
    renderBrowseStatusPanels();
  }

  function startBrowsePoll() {
    stopBrowsePoll();
    state.browse.pollTimer = setInterval(function () {
      if (state.route === 'browse' && state.sid) loadBrowseStatus({ polling: true });
    }, 2000);
  }

  function stopBrowsePoll() {
    if (state.browse.pollTimer) {
      clearInterval(state.browse.pollTimer);
      state.browse.pollTimer = null;
    }
  }

  function syncBrowseButtons(status) {
    const running = Boolean(status && status.running);
    const runBtn = qs('#browseRunBtn');
    const stopBtn = qs('#browseStopBtn');
    if (runBtn) runBtn.disabled = running;
    if (stopBtn) stopBtn.disabled = !running;
    const badge = qs('#browseRunningBadge');
    if (badge) {
      badge.textContent = status ? (running ? '実行中' : '停止中') : '—';
      badge.className = 'badge ' + (running ? 'badge-success' : 'badge-info');
    }
  }

  function renderBrowseStatusPanels() {
    if (state.route !== 'browse') return;
    const status = state.browse.status;
    syncBrowseButtons(status);
    const panel = qs('#browseStatusPanel');
    const recentPanel = qs('#browseRecentPanel');
    const recentCount = qs('#browseRecentCount');
    if (!panel) return;
    if (!status) {
      panel.innerHTML = emptyBlock('状態を取得できませんでした', '再読み込みしてください。');
      if (recentPanel) recentPanel.innerHTML = '';
      return;
    }
    const source = status.selection_source === 'llm' ? 'LLM' : status.selection_source === 'heuristic' ? 'ヒューリスティック' : '—';
    const lists = Array.isArray(status.selected_lists) ? status.selected_lists : [];
    const recent = Array.isArray(status.recent) ? status.recent : [];
    if (recentCount) recentCount.textContent = fmtNum(recent.length);
    panel.innerHTML =
      '<div class="row-between" style="margin-bottom:12px">' +
        '<span class="status-line"><span class="dot ' + (status.running ? 'running' : 'stopped') + '"></span>' + (status.running ? '実行中' : '停止中') + '</span>' +
        '<span class="badge ' + (status.auto_select ? 'badge-accent' : '') + '">自動選定 ' + (status.auto_select ? 'ON' : 'OFF') + '</span>' +
      '</div>' +
      (status.running ? '<div class="indeterminate" style="margin-bottom:14px"></div>' : '') +
      '<div class="browse-status-grid">' +
        '<div class="browse-stat"><div class="label">投入</div><div class="value">' + fmtNum(status.probed) + '</div></div>' +
        '<div class="browse-stat"><div class="label">発見</div><div class="value">' + fmtNum(status.found) + '</div></div>' +
        '<div class="browse-stat"><div class="label">選定ソース</div><div class="value small">' + esc(source) + '</div></div>' +
        '<div class="browse-stat"><div class="label">リスト数</div><div class="value">' + fmtNum(lists.length) + '</div></div>' +
      '</div>' +
      '<div class="divider"></div>' +
      '<div class="detail-section">' +
        '<div class="detail-section-title">選定リスト</div>' +
        (lists.length ? '<div class="selected-lists">' + lists.map(function (l) { return '<span class="list-tag">' + esc(typeof l === 'string' ? l : JSON.stringify(l)) + '</span>'; }).join('') + '</div>' : '<span class="faint" style="font-size:10.5px">未選択</span>') +
      '</div>' +
      '<div class="detail-section">' +
        '<div class="detail-section-title">選定理由</div>' +
        '<div style="font-size:11px;color:var(--text-soft);line-height:1.65">' + esc(status.selection_reason || '—') + '</div>' +
      '</div>' +
      '<div class="detail-section">' +
        '<div class="detail-section-title">停止理由</div>' +
        '<div style="font-size:11px;color:var(--muted)">' + esc(status.stopped_reason || (status.running ? '—' : '停止済み')) + '</div>' +
      '</div>';
    if (recentPanel) {
      recentPanel.innerHTML = recent.length ? '<div class="table-wrap"><table class="data-table compact"><thead><tr><th>ステータス</th><th>種別</th><th>URL</th></tr></thead><tbody>' +
        recent.map(function (r) {
          return '<tr><td><span class="status-pill ' + statusClass(r.status) + '">' + esc(r.status == null ? '—' : r.status) + '</span></td>' +
            '<td><span class="discovery-tag">' + esc(DISCOVERY_LABEL[r.discovery] || r.discovery || '—') + '</span></td>' +
            '<td><div class="truncate" style="max-width:280px;font-family:var(--font-mono);font-size:9.5px" title="' + attr(r.url) + '">' + esc(r.url || '') + '</div></td></tr>';
        }).join('') + '</tbody></table></div>' : emptyBlock('最近の結果はありません', '実行すると発見したパスがここに表示されます。');
    }
  }

  async function runBrowse() {
    if (state.browse.status && state.browse.status.running) {
      showToast('すでに実行中です', 'warn');
      return;
    }
    const runBtn = qs('#browseRunBtn');
    if (runBtn) runBtn.disabled = true;
    try {
      const payload = {};
      if (state.browse.host) payload.host = state.browse.host;
      await api('/api/browse/run', { method: 'POST', body: payload });
      showToast('強制ブラウズを開始しました', 'success');
      await loadBrowseStatus({ polling: true });
    } catch (e) {
      if (runBtn) runBtn.disabled = false;
    }
  }

  async function stopBrowse() {
    const stopBtn = qs('#browseStopBtn');
    if (stopBtn) stopBtn.disabled = true;
    try {
      await api('/api/browse/stop', { method: 'POST', body: {} });
      showToast('強制ブラウズを停止しました', 'success');
      await loadBrowseStatus({ polling: true });
    } catch (e) {
      if (stopBtn) stopBtn.disabled = false;
    }
  }

  async function reloadBrowse() {
    const statusPanel = qs('#browseStatusPanel');
    if (statusPanel) statusPanel.innerHTML = loadingBlock('状態を読み込み中…');
    const epoch = state.renderEpoch;
    await loadBrowseScreenData(epoch);
  }

  /* ============================== settings ============================== */

  function renderSettingsScreen() {
    const epoch = ++state.renderEpoch;
    els.app.innerHTML =
      '<div class="screen-head">' +
        '<div class="screen-actions"><button type="button" class="btn btn-sm" data-action="refresh-screen"><svg class="icon" aria-hidden="true"><use href="#i-refresh"></use></svg>再読み込み</button></div>' +
      '</div>' + loadingCard('設定を読み込み中…');
    loadSettingsScreen(epoch);
  }

  async function loadSettingsScreen(epoch) {
    const results = await Promise.allSettled([
      api('/api/rules/deny'),
      api('/api/rules/alerts'),
      api('/api/rules/prompts'),
      api('/api/ca'),
      api('/api/state')
    ]);
    if (!state.sid || state.route !== 'settings' || epoch !== state.renderEpoch) return;
    const deny = settledValue(results[0], { text: '' });
    const alerts = settledValue(results[1], { text: '' });
    const prompts = settledValue(results[2], { text: '' });
    const ca = settledValue(results[3], null);
    const meta = settledValue(results[4], state.appState);
    if (meta) state.appState = meta;
    updateTopbar();
    state.settings = { deny: deny, alerts: alerts, prompts: prompts, ca: ca };
    renderSettingsView();
  }

  function renderSettingsView() {
    const settings = state.settings || {};
    const ca = settings.ca || {};
    const llm = state.appState && state.appState.llm ? state.appState.llm : { enabled: false, base_url: '', model: '', key_tail: '' };
    els.app.innerHTML =
      '<div class="screen-head">' +
        '<div class="screen-actions"><button type="button" class="btn btn-sm" data-action="refresh-screen"><svg class="icon" aria-hidden="true"><use href="#i-refresh"></use></svg>再読み込み</button></div>' +
      '</div>' +
      '<div class="settings-grid">' +
        '<section class="card settings-card">' +
          '<div class="card-head"><div><div class="eyebrow">deny.toml</div><h2>禁止ルール</h2></div><span class="badge">deny</span></div>' +
          '<div class="card-body">' +
            '<textarea id="denyRulesText" class="textarea code rule-editor" spellcheck="false" aria-label="禁止ルール">' + esc((settings.deny && settings.deny.text) || '') + '</textarea>' +
            '<div class="settings-actions" style="margin-top:10px"><button type="button" class="btn btn-primary btn-sm" data-action="settings-save" data-rule="deny">保存する</button></div>' +
          '</div>' +
        '</section>' +
        '<section class="card settings-card">' +
          '<div class="card-head"><div><div class="eyebrow">alerts.toml</div><h2>カスタムアラートルール</h2></div><span class="badge">alerts</span></div>' +
          '<div class="card-body">' +
            '<textarea id="alertRulesText" class="textarea code rule-editor" spellcheck="false" aria-label="カスタムアラートルール">' + esc((settings.alerts && settings.alerts.text) || '') + '</textarea>' +
            '<div class="settings-actions" style="margin-top:10px"><button type="button" class="btn btn-primary btn-sm" data-action="settings-save" data-rule="alerts">保存する</button></div>' +
          '</div>' +
        '</section>' +
        '<section class="card settings-card settings-card-wide">' +
          '<div class="card-head"><div><div class="eyebrow">Certificate authority</div><h2>CA 証明書</h2></div><span class="badge ' + (ca.exists ? 'badge-success' : 'badge-medium') + '">' + (ca.exists ? '存在します' : '未生成') + '</span></div>' +
          '<div class="card-body">' +
            '<div class="ca-path"><code id="caPath">' + esc(ca.path || '—') + '</code><button type="button" class="btn btn-xs" data-action="copy" data-copy-target="#caPath">パスをコピー</button></div>' +
            '<div class="detail-section-title">PEM</div>' +
            '<pre class="code-block tall" id="caPem">' + esc(ca.pem || '（証明書がまだ生成されていません）') + '</pre>' +
            '<div class="row" style="margin-top:8px"><button type="button" class="btn btn-sm" data-action="copy" data-copy-target="#caPem">PEM をコピー</button></div>' +
            '<div class="divider"></div>' +
            '<div class="detail-section-title">インストール手順</div>' +
            '<pre class="code-block install-steps">' + esc(ca.install || '指示はありません。') + '</pre>' +
          '</div>' +
        '</section>' +
        '<section class="card settings-card">' +
          '<div class="card-head"><div><div class="eyebrow">LLM</div><h2>LLM 接続</h2></div><span class="badge ' + (llm.enabled ? 'badge-success' : 'badge-medium') + '">' + (llm.enabled ? '有効' : '無効') + '</span></div>' +
          '<div class="card-body">' +
            '<div class="llm-summary">' +
              '<div class="kv"><div class="kv-label">Base URL</div><div class="kv-value">' + esc(llm.base_url || '—') + '</div></div>' +
              '<div class="kv"><div class="kv-label">Model</div><div class="kv-value">' + esc(llm.model || '—') + '</div></div>' +
              '<div class="kv"><div class="kv-label">Key</div><div class="kv-value">' + esc(llm.key_tail || '—') + '</div></div>' +
            '</div>' +
            '<button type="button" class="btn btn-primary btn-sm" id="llmTestBtn" data-action="llm-test">接続をテスト</button>' +
            '<div id="llmTestResult" class="test-result" hidden></div>' +
          '</div>' +
        '</section>' +
        '<section class="card settings-card">' +
          '<div class="card-head"><div><div class="eyebrow">prompts.toml</div><h2>LLM プロンプト</h2></div><span class="badge">prompts</span></div>' +
          '<div class="card-body">' +
            '<textarea id="promptRulesText" class="textarea code rule-editor short" spellcheck="false" aria-label="LLM プロンプト">' + esc((settings.prompts && settings.prompts.text) || '') + '</textarea>' +
            '<div class="settings-actions" style="margin-top:10px">' +
              '<button type="button" class="btn btn-primary btn-sm" data-action="settings-save" data-rule="prompts">保存する</button>' +
              '<button type="button" class="btn btn-sm" data-action="prompts-reset">既定に戻す</button>' +
            '</div>' +
          '</div>' +
        '</section>' +
      '</div>';
  }

  async function saveRuleText(kind, btn) {
    const map = {
      deny: { id: 'denyRulesText', path: '/api/rules/deny', label: '禁止ルール' },
      alerts: { id: 'alertRulesText', path: '/api/rules/alerts', label: 'カスタムアラートルール' },
      prompts: { id: 'promptRulesText', path: '/api/rules/prompts', label: 'プロンプト' }
    };
    const item = map[kind];
    if (!item) return;
    const textarea = qs('#' + item.id);
    if (!textarea) return;
    if (btn) { btn.disabled = true; btn.textContent = '保存中…'; }
    try {
      await api(item.path, { method: 'PUT', body: { text: textarea.value } });
      showToast(item.label + 'を保存しました', 'success');
      await loadAppMeta();
    } catch (e) {
      /* reported */
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = '保存する'; }
    }
  }

  async function resetPromptText(btn) {
    const ok = await uiConfirm('LLM プロンプトを既定値に戻します。現在の編集内容は失われます。', {
      title: 'プロンプトをリセット',
      confirmLabel: '既定に戻す'
    });
    if (!ok) return;
    if (btn) btn.disabled = true;
    try {
      const data = await api('/api/rules/prompts/reset', { method: 'POST', body: {} });
      const textarea = qs('#promptRulesText');
      if (textarea && data && typeof data.text === 'string') textarea.value = data.text;
      showToast('プロンプトを既定値に戻しました', 'success');
    } catch (e) {
      /* reported */
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function testLlm(btn) {
    const result = qs('#llmTestResult');
    if (btn) { btn.disabled = true; btn.textContent = 'テスト中…'; }
    if (result) {
      result.hidden = false;
      result.className = 'test-result';
      result.innerHTML = '<span class="spinner" style="width:13px;height:13px;display:inline-block;vertical-align:-2px"></span> 接続を確認しています…';
    }
    try {
      const data = await api('/api/llm/test', { method: 'POST', body: {} });
      const ok = data && data.ok;
      if (result) {
        result.className = 'test-result ' + (ok ? 'ok' : 'err');
        result.textContent = ok ? ('接続に成功しました。応答: ' + String(data.reply || '')) : ('失敗: ' + String((data && (data.detail || data.error)) || '不明なエラー'));
      }
      showToast(ok ? 'LLM 接続テストに成功しました' : 'LLM 接続テストに失敗しました', ok ? 'success' : 'error');
    } catch (e) {
      if (result) {
        result.className = 'test-result err';
        result.textContent = '失敗: ' + (e.detail || e.message || '接続エラー');
      }
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = '接続をテスト'; }
    }
  }

  /* ============================== chat ============================== */

  function chatLayoutHtml() {
    return '<div class="chat-layout">' +
      '<aside class="chat-sidebar">' +
        '<div class="chat-sidebar-head"><h2>会話</h2><button type="button" class="btn btn-xs btn-primary" data-action="chat-new"><svg class="icon" aria-hidden="true"><use href="#i-plus"></use></svg>新規</button></div>' +
        '<div class="chat-sessions" id="chatSessionsList"></div>' +
        '<div class="chat-sidebar-foot">会話はローカルストレージに保存されます。</div>' +
      '</aside>' +
      '<section class="chat-main">' +
        '<header class="chat-header">' +
          '<div class="chat-header-main"><div class="chat-title" id="chatTitle">既定の会話</div>' +
            '<div class="chat-meta"><span>model <span class="chat-model" id="chatModel">未設定</span></span><span>·</span>' +
            '<span class="badge" id="chatLlmBadge">LLM</span><span>·</span><span id="chatAttachCount">参照データ 0 件</span></div></div>' +
          '<button type="button" class="btn btn-xs btn-ghost" data-action="chat-new">＋ 新しい会話</button>' +
        '</header>' +
        '<div class="attachment-bar" id="chatAttachments"></div>' +
        '<div class="chat-messages" id="chatMessages"></div>' +
        '<div class="chat-composer">' +
          '<div class="composer-box">' +
            '<textarea id="chatInput" class="composer-input" rows="1" placeholder="メッセージを入力…（Enter で送信 / Shift+Enter で改行）" aria-label="メッセージ"></textarea>' +
            '<button type="button" id="chatSendBtn" class="btn btn-primary composer-send" data-action="chat-send">送信</button>' +
          '</div>' +
          '<div class="composer-hint"><span><kbd>Enter</kbd> 送信 · <kbd>Shift</kbd>+<kbd>Enter</kbd> 改行</span><span id="chatLlmHint"></span></div>' +
        '</div>' +
      '</section>' +
    '</div>';
  }

  function renderChatScreen() {
    const epoch = ++state.renderEpoch;
    els.app.innerHTML = chatLayoutHtml();
    const input = qs('#chatInput');
    if (input) {
      input.addEventListener('input', function () {
        autoGrowChat();
        updateChatComposerState();
      });
      input.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter' && !ev.shiftKey && !ev.isComposing) {
          ev.preventDefault();
          sendChat();
        }
      });
    }
    renderChatSessions();
    renderChatAttachments();
    renderChatHeader();
    renderChatMessages();
    updateChatComposerState();
    loadChatData(epoch);
  }

  function activeChatSession() {
    if (state.chat.active == null) return null;
    return state.chat.sessions.find(function (s) { return String(s.id) === String(state.chat.active); }) || null;
  }

  function renderChatHeader() {
    const titleEl = qs('#chatTitle');
    const modelEl = qs('#chatModel');
    const badge = qs('#chatLlmBadge');
    const hint = qs('#chatLlmHint');
    if (!titleEl) return;
    const active = activeChatSession();
    titleEl.textContent = active ? (active.title || '無題の会話') : '既定の会話';
    const llm = state.appState && state.appState.llm ? state.appState.llm : {};
    if (modelEl) modelEl.textContent = llm.model || '未設定';
    if (badge) {
      badge.textContent = llm.enabled ? 'LLM 有効' : 'LLM 無効';
      badge.className = 'badge ' + (llm.enabled ? 'badge-success' : 'badge-medium');
      badge.title = llm.base_url || '';
    }
    if (hint) {
      hint.textContent = llm.enabled ? '' : 'LLM が無効です。設定を確認してください。';
      hint.className = llm.enabled ? '' : 'llm-offline-hint';
    }
    const count = state.chat.attachments.notes.size + state.chat.attachments.captures.size + state.chat.attachments.alerts.size;
    const attachCount = qs('#chatAttachCount');
    if (attachCount) attachCount.textContent = '参照データ ' + fmtNum(count) + ' 件';
  }

  function renderChatSessions() {
    const list = qs('#chatSessionsList');
    if (!list) return;
    const defaultActive = state.chat.active == null;
    const sessions = state.chat.sessions.filter(function (s) { return String(s.id) !== 'default'; })
      .sort(function (a, b) { return num(b.updated_ts) - num(a.updated_ts); });
    let html = '<div class="session-item' + (defaultActive ? ' active' : '') + '">' +
      '<button type="button" class="session-select" data-action="chat-default">' +
        '<span class="session-icon" aria-hidden="true"><svg class="icon" style="width:13px;height:13px"><use href="#i-chat"></use></svg></span>' +
        '<span class="session-main"><span class="session-title" style="display:block">既定の会話</span><span class="session-meta">default</span></span>' +
      '</button>' +
      '<button type="button" class="session-delete" data-action="chat-delete-default" title="既定の会話を消去" aria-label="既定の会話を消去"><svg class="icon" style="width:13px;height:13px"><use href="#i-trash"></use></svg></button>' +
    '</div>';
    html += '<div class="session-divider">保存済み</div>';
    if (!sessions.length) {
      html += '<div class="empty" style="min-height:80px;padding:14px 8px;font-size:10.5px">保存済みの会話はありません</div>';
    } else {
      html += sessions.map(function (s) {
        const activeItem = String(state.chat.active) === String(s.id);
        return '<div class="session-item' + (activeItem ? ' active' : '') + '">' +
          '<button type="button" class="session-select" data-action="chat-select" data-id="' + attr(s.id) + '">' +
            '<span class="session-icon" aria-hidden="true"><svg class="icon" style="width:13px;height:13px"><use href="#i-chat"></use></svg></span>' +
            '<span class="session-main"><span class="session-title" style="display:block">' + esc(s.title || '無題の会話') + '</span>' +
            '<span class="session-meta">' + fmtNum(s.message_count) + ' 件 · ' + esc(fmtDateTime(s.updated_ts)) + '</span></span>' +
          '</button>' +
          '<button type="button" class="session-delete" data-action="chat-delete" data-id="' + attr(s.id) + '" title="会話を削除" aria-label="会話を削除"><svg class="icon" style="width:13px;height:13px"><use href="#i-trash"></use></svg></button>' +
        '</div>';
      }).join('');
    }
    list.innerHTML = html;
  }

  function attachmentLabel(type, item) {
    if (!item) return '';
    if (type === 'note') return item.title || ('ノート #' + item.id);
    if (type === 'capture') return (item.method || '') + ' ' + (item.path || item.url || item.id || '');
    if (type === 'alert') return item.name || item.rule_id || item.page_key || 'アラート';
    return String(item.id || '');
  }

  function renderChatAttachments() {
    const bar = qs('#chatAttachments');
    const count = state.chat.attachments.notes.size + state.chat.attachments.captures.size + state.chat.attachments.alerts.size;
    const countEl = qs('#chatAttachCount');
    if (countEl) countEl.textContent = '参照データ ' + fmtNum(count) + ' 件';
    if (!bar) return;
    const chips = [];
    state.chat.attachments.notes.forEach(function (item, key) {
      chips.push(attachmentChipHtml('note', key, item));
    });
    state.chat.attachments.captures.forEach(function (item, key) {
      chips.push(attachmentChipHtml('capture', key, item));
    });
    state.chat.attachments.alerts.forEach(function (item, key) {
      chips.push(attachmentChipHtml('alert', key, item));
    });
    bar.innerHTML = chips.length
      ? '<span class="faint" style="font-size:9px">参照:</span>' + chips.join('')
      : '<span class="attachment-empty">「チャットへ」で参照データを追加できます。</span>';
  }

  function attachmentChipHtml(type, key, item) {
    const labels = { note: 'ノート', capture: '通信', alert: 'アラート' };
    return '<span class="attachment-chip" title="' + attr(attachmentLabel(type, item)) + '">' +
      '<span class="attachment-kind">' + esc(labels[type] || type) + '</span>' +
      '<span class="attachment-label">' + esc(truncate(attachmentLabel(type, item), 48)) + '</span>' +
      '<button type="button" class="attachment-remove" data-action="attach-remove" data-attach-type="' + attr(type) + '" data-attach-key="' + attr(key) + '" aria-label="参照を外す"><svg class="icon" aria-hidden="true"><use href="#i-close"></use></svg></button>' +
    '</span>';
  }

  function renderChatMessages() {
    const container = qs('#chatMessages');
    if (!container) return;
    const messages = state.chat.messages;
    if (!state.chat.loaded && !messages.length) {
      container.innerHTML = loadingBlock('会話履歴を読み込み中…');
      return;
    }
    if (!messages.length) {
      container.innerHTML = '<div class="chat-empty">' +
        '<div class="chat-empty-orb">✨</div>' +
        '<h3>Furtex LLM</h3>' +
        '<p>ノート・通信・アラートを参照して、調査を進めます。</p>' +
        '<div class="suggestions">' +
          '<button type="button" class="suggestion" data-action="chat-suggestion" data-text="このサイトの攻撃面を整理して">このサイトの攻撃面を整理して</button>' +
          '<button type="button" class="suggestion" data-action="chat-suggestion" data-text="次の検証手順を提案して">次の検証手順を提案して</button>' +
          '<button type="button" class="suggestion" data-action="chat-suggestion" data-text="反射が確認されたパラメータを優先して調査して">反射パラメータを優先して</button>' +
          '<button type="button" class="suggestion" data-action="chat-suggestion" data-text="収集したノートから仮説を立てて">ノートから仮説を立てて</button>' +
        '</div>' +
      '</div>';
      return;
    }
    container.innerHTML = messages.map(function (msg, index) {
      const role = msg.role === 'user' ? 'user' : 'assistant';
      const streaming = Boolean(msg.streaming);
      const empty = !String(msg.content || '').trim();
      const content = streaming && empty
        ? '<span class="typing-dots" aria-label="生成中"><span></span><span></span><span></span></span>'
        : renderMarkdown(msg.content || '');
      return '<div class="message ' + role + (streaming ? ' msg-streaming' : '') + (msg.error ? ' msg-error' : '') + '" data-msg-index="' + index + '">' +
        '<div class="msg-avatar">' + (role === 'user' ? 'You' : 'LLM') + '</div>' +
        '<div class="msg-wrap">' +
          '<div class="msg-meta"><span>' + (role === 'user' ? 'あなた' : 'Furtex LLM') + '</span>' +
            '<span>' + esc(msg.ts ? fmtTime(msg.ts) : fmtTime(Date.now())) + '</span>' +
            (streaming ? '<span class="badge badge-accent">生成中</span>' : '') +
          '</div>' +
          '<div class="msg-bubble md">' + content + '</div>' +
        '</div>' +
      '</div>';
    }).join('');
    requestAnimationFrame(function () {
      if (state.route === 'chat') container.scrollTop = container.scrollHeight;
    });
  }

  function updateChatComposerState() {
    const send = qs('#chatSendBtn');
    const input = qs('#chatInput');
    if (!send) return;
    const empty = !input || !String(input.value || '').trim();
    send.disabled = state.chat.streaming || empty;
    send.textContent = state.chat.streaming ? '生成中…' : '送信';
    if (input) input.disabled = state.chat.streaming;
  }

  function autoGrowChat() {
    const input = qs('#chatInput');
    if (!input) return;
    input.style.height = 'auto';
    input.style.height = Math.min(160, Math.max(36, input.scrollHeight)) + 'px';
  }

  async function loadChatData(epoch) {
    try {
      const sessionsData = await api('/api/chat/sessions');
      if (state.route !== 'chat' || epoch !== state.renderEpoch) return;
      state.chat.sessions = (Array.isArray(sessionsData.sessions) ? sessionsData.sessions : []).filter(function (s) { return String(s.id) !== 'default'; });
      if (state.chat.active != null && !state.chat.sessions.some(function (s) { return String(s.id) === String(state.chat.active); })) {
        state.chat.active = null;
      }
      state.chat.loaded = true;
      renderChatSessions();
      renderChatHeader();
      if (state.chat.streaming) return;
      const q = state.chat.active != null ? '?session=' + encodeURIComponent(state.chat.active) : '';
      const history = await api('/api/chat/history' + q);
      if (state.route !== 'chat' || epoch !== state.renderEpoch || state.chat.streaming) return;
      const fetched = Array.isArray(history.messages) ? history.messages : [];
      if (fetched.length || !state.chat.messages.length) state.chat.messages = fetched;
      renderChatMessages();
      renderChatHeader();
    } catch (e) {
      state.chat.loaded = true;
      if (state.route === 'chat') {
        renderChatSessions();
        renderChatMessages();
      }
    }
  }

  async function loadChatSessionsData(silent) {
    const data = await api('/api/chat/sessions', { silent: Boolean(silent) });
    state.chat.sessions = (Array.isArray(data.sessions) ? data.sessions : []).filter(function (s) { return String(s.id) !== 'default'; });
    if (state.chat.active != null && !state.chat.sessions.some(function (s) { return String(s.id) === String(state.chat.active); })) {
      state.chat.active = null;
    }
    renderChatSessions();
    renderChatHeader();
  }

  async function loadChatHistoryData(silent) {
    if (state.chat.streaming) return;
    const q = state.chat.active != null ? '?session=' + encodeURIComponent(state.chat.active) : '';
    const history = await api('/api/chat/history' + q, { silent: Boolean(silent) });
    if (state.chat.streaming) return;
    const fetched = Array.isArray(history.messages) ? history.messages : [];
    if (fetched.length || !state.chat.messages.length) state.chat.messages = fetched;
    state.chat.loaded = true;
    renderChatMessages();
    renderChatHeader();
  }

  async function refreshChatAfterStream(keepLocalError) {
    try { await loadChatSessionsData(true); } catch (e) { /* ignore */ }
    if (keepLocalError || state.chat.streaming) return;
    try {
      const q = state.chat.active != null ? '?session=' + encodeURIComponent(state.chat.active) : '';
      const history = await api('/api/chat/history' + q, { silent: true });
      const fetched = Array.isArray(history.messages) ? history.messages : [];
      if (fetched.length >= state.chat.messages.length && fetched.length) {
        state.chat.messages = fetched;
      }
      if (state.route === 'chat') {
        renderChatMessages();
        renderChatHeader();
      }
    } catch (e) { /* ignore: the local streamed answer is still useful */ }
  }

  async function createChatSession() {
    if (state.chat.streaming) { showToast('応答の生成中です。完了後にもう一度お試しください。', 'warn'); return; }
    try {
      const data = await api('/api/chat/sessions', { method: 'POST', body: {} });
      if (!data || data.id == null) throw new ApiError('会話を作成できませんでした', 0, '応答に id がありません');
      state.chat.active = data.id;
      state.chat.messages = [];
      state.chat.loaded = true;
      clearChatAttachment();
      renderChatSessions();
      renderChatHeader();
      renderChatMessages();
      updateChatComposerState();
      showToast('新しい会話を作成しました', 'success');
      await loadChatSessionsData(true);
    } catch (e) {
      /* reported */
    }
  }

  async function selectChatSession(id) {
    if (state.chat.streaming) { showToast('応答の生成中です。完了後にもう一度お試しください。', 'warn'); return; }
    state.chat.active = id;
    state.chat.messages = [];
    state.chat.loaded = true;
    renderChatSessions();
    renderChatHeader();
    renderChatMessages();
    try { await loadChatHistoryData(); } catch (e) { /* reported */ }
  }

  async function deleteChatSession(id, btn) {
    if (state.chat.streaming) { showToast('応答の生成中です。完了後にもう一度お試しください。', 'warn'); return; }
    const target = id == null ? null : state.chat.sessions.find(function (s) { return String(s.id) === String(id); });
    const title = id == null ? '既定の会話' : ((target && target.title) || 'この会話');
    const ok = await uiConfirm('「' + title + '」のメッセージ履歴を削除します。元に戻せません。', {
      title: '会話を削除',
      confirmLabel: '削除する'
    });
    if (!ok) return;
    if (btn) btn.disabled = true;
    try {
      if (id == null) {
        await api('/api/chat', { method: 'DELETE' });
      } else {
        await api('/api/chat/sessions/' + encodeURIComponent(id), { method: 'DELETE' });
      }
      if (id == null || String(state.chat.active) === String(id)) {
        state.chat.active = null;
        state.chat.messages = [];
      }
      showToast('会話を削除しました', 'success');
      await loadChatSessionsData(true);
      await loadChatHistoryData(true);
      renderChatMessages();
    } catch (e) {
      if (btn) btn.disabled = false;
    }
  }

  function clearChatAttachment() {
    state.chat.attachments = { notes: new Map(), captures: new Map(), alerts: new Map() };
    renderChatAttachments();
  }

  function addChatAttachment(type, item) {
    if (!item) return;
    if (type === 'note') {
      state.chat.attachments.notes.set(noteIdKey(item.id), item);
    } else if (type === 'capture') {
      state.chat.attachments.captures.set(String(item.id), item);
    } else if (type === 'alert') {
      state.chat.attachments.alerts.set(alertKey(item), item);
    } else {
      return;
    }
    const labels = { note: 'ノート', capture: '通信', alert: 'アラート' };
    showToast((labels[type] || 'データ') + 'を参照データに追加しました', 'success');
    if (state.route === 'chat') {
      renderChatAttachments();
      renderChatHeader();
    } else {
      closeDrawer();
      navigateTo('chat');
    }
  }

  function removeChatAttachment(type, key) {
    if (type === 'note') state.chat.attachments.notes.delete(key);
    else if (type === 'capture') state.chat.attachments.captures.delete(key);
    else if (type === 'alert') state.chat.attachments.alerts.delete(key);
    renderChatAttachments();
    renderChatHeader();
  }

  function chatContextSnapshot() {
    const notes = Array.from(state.chat.attachments.notes.values()).map(function (n) { return n.id; });
    const captures = Array.from(state.chat.attachments.captures.values()).map(function (c) { return c.id; });
    const alerts = Array.from(state.chat.attachments.alerts.values()).map(function (a) {
      return { rule_id: a.rule_id, page_key: a.page_key };
    });
    return { notes: notes, captures: captures, alerts: alerts };
  }

  function scheduleChatStreamRender() {
    if (state.chat.renderPending) return;
    state.chat.renderPending = true;
    requestAnimationFrame(function () {
      state.chat.renderPending = false;
      if (state.route === 'chat') {
        renderChatMessages();
        updateChatComposerState();
      }
    });
  }

  function finishChatStream(errorMessage, keepLocalError) {
    const assistant = state.chat.streamAssistant;
    if (!state.chat.streaming) return;
    state.chat.streaming = false;
    state.chat.streamText = '';
    state.chat.streamAssistant = null;
    if (assistant) {
      assistant.streaming = false;
      if (errorMessage) {
        assistant.error = true;
        if (!String(assistant.content || '').trim()) assistant.content = errorMessage;
        else assistant.content += '\n\n> ' + errorMessage;
        showToast(errorMessage, 'error');
      }
      if (!String(assistant.content || '').trim()) assistant.content = '（応答がありませんでした）';
    }
    if (state.route === 'chat') {
      renderChatMessages();
      updateChatComposerState();
    }
    refreshChatAfterStream(Boolean(keepLocalError || errorMessage));
  }

  async function sendChat() {
    if (state.chat.streaming || !state.sid) return;
    const input = qs('#chatInput');
    const text = String(input ? input.value : '').trim();
    if (!text) return;
    const context = chatContextSnapshot();
    const userMessage = { role: 'user', content: text, ts: Date.now() };
    const assistant = { role: 'assistant', content: '', ts: Date.now(), streaming: true };
    state.chat.messages.push(userMessage);
    state.chat.messages.push(assistant);
    state.chat.streaming = true;
    state.chat.streamAssistant = assistant;
    state.chat.streamText = '';
    state.chat.loaded = true;
    if (input) { input.value = ''; input.style.height = 'auto'; }
    renderChatMessages();
    updateChatComposerState();
    renderChatHeader();

    const payload = { message: text, context: context };
    if (state.chat.active != null) payload.session = state.chat.active;

    let res;
    try {
      res = await fetch('/api/chat', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': 'Bearer ' + state.sid
        },
        body: JSON.stringify(payload)
      });
    } catch (e) {
      finishChatStream('通信に失敗しました。接続を確認してください。', true);
      return;
    }
    if (res.status === 401) {
      handleUnauthorized();
      finishChatStream('セッションが失効しました。再接続してください。', true);
      return;
    }
    if (!res.ok) {
      const detail = await readErrorDetail(res);
      finishChatStream(detail || ('HTTP ' + res.status), true);
      return;
    }
    if (!res.body) {
      finishChatStream('ストリームを読み取れませんでした。', true);
      return;
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let streamError = '';
    let doneSeen = false;

    function processLine(line) {
      const trimmed = String(line || '').replace(/\r$/, '');
      if (!trimmed.startsWith('data:')) return;
      const raw = trimmed.slice(5).trim();
      if (!raw) return;
      let data;
      try { data = JSON.parse(raw); } catch (e) { return; }
      if (data && data.error) {
        streamError = String(data.error);
        return;
      }
      if (data && data.done) { doneSeen = true; return; }
      if (data && typeof data.delta === 'string') {
        assistant.content += data.delta;
        state.chat.streamText = assistant.content;
        scheduleChatStreamRender();
      }
    }

    try {
      while (true) {
        const chunk = await reader.read();
        if (chunk.done) break;
        buffer += decoder.decode(chunk.value, { stream: true });
        let idx;
        while ((idx = buffer.indexOf('\n')) >= 0) {
          const line = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 1);
          processLine(line);
        }
        if (doneSeen) break;
      }
      buffer += decoder.decode();
      if (buffer.trim()) processLine(buffer.trim());
      if (doneSeen) {
        try { await reader.cancel(); } catch (e) { /* ignore */ }
      }
    } catch (e) {
      finishChatStream('応答の受信中にエラーが発生しました。', true);
      return;
    }
    finishChatStream(streamError, Boolean(streamError));
  }

  /* ============================== events ============================== */

  function bindTopbarEvents() {
    if (els.themeToggle) {
      els.themeToggle.addEventListener('click', function () {
        toggleTheme();
        updateThemeButton();
      });
    }
    if (els.newProjectBtn) {
      els.newProjectBtn.addEventListener('click', openNewProjectModal);
    }
    if (els.projectSelect) {
      els.projectSelect.addEventListener('change', function () {
        changeProject(els.projectSelect.value);
      });
    }
    if (els.tokenForm) {
      els.tokenForm.addEventListener('submit', async function (ev) {
        ev.preventDefault();
        const token = String(els.tokenInput ? els.tokenInput.value : '').trim();
        if (!token) {
          setTokenError('ワンタイムトークンを入力してください。');
          if (els.tokenInput) els.tokenInput.focus();
          return;
        }
        setTokenError('');
        state.sid = '';
        await redeemToken(token);
      });
    }
    window.addEventListener('hashchange', function () {
      if (!state.sid) return;
      renderRoute(parseRoute());
    });
    window.addEventListener('beforeunload', function () {
      closeWebSocket();
    });
  }

  function bindGlobalEvents() {
    document.addEventListener('click', handleGlobalClick);
    document.addEventListener('mouseover', handleCodeHint);
    document.addEventListener('change', handleGlobalChange);
    document.addEventListener('keydown', handleGlobalKeydown);
  }

  function handleCodeHint(ev) {
    if (!ev.target || !ev.target.closest) return;
    const pre = ev.target.closest('pre');
    if (pre) {
      if (!pre.title) pre.title = 'クリックでコピー';
      return;
    }
    const code = ev.target.closest('.md code');
    if (code && !code.title) code.title = 'クリックでコピー';
  }

  // Code the user clicked on: a block (<pre>) or inline code inside Markdown
  // (notes, chat, analysis notes).
  function clickedCode(target) {
    const pre = target.closest('pre');
    if (pre) return pre;
    const code = target.closest('.md code');
    if (code) return code;
    return null;
  }

  function handleGlobalClick(ev) {
    // Clicking a code block or inline code copies it (unless text is selected).
    if (ev.target && ev.target.closest) {
      const code = clickedCode(ev.target);
      if (code && !ev.target.closest('a, button, input, textarea, select')) {
        const selection = window.getSelection ? String(window.getSelection()) : '';
        if (!selection) {
          ev.preventDefault();
          copyText(code.textContent, 'コードをコピーしました');
          return;
        }
      }
    }
    const fabActionEl = ev.target.closest ? ev.target.closest('[data-fab-action]') : null;
    if (fabActionEl) {
      ev.preventDefault();
      handleFabAction(fabActionEl.getAttribute('data-fab-action'));
      return;
    }
    if (ev.target.closest && ev.target.closest('#fabBtn')) {
      ev.preventDefault();
      toggleFab();
      return;
    }
    if (!ev.target.closest || !ev.target.closest('#fabWrap')) closeFab();

    const actionEl = ev.target.closest ? ev.target.closest('[data-action]') : null;
    if (!actionEl) return;
    const action = actionEl.getAttribute('data-action');
    if (!action) return;
    if (actionEl.tagName === 'A') ev.preventDefault();

    switch (action) {
      case 'close-modal':
        closeModal();
        break;
      case 'close-drawer':
        closeDrawer();
        break;
      case 'refresh-screen':
        if (state.sid) renderRoute(state.route);
        break;
      case 'copy': {
        const targetSel = actionEl.getAttribute('data-copy-target');
        const direct = actionEl.getAttribute('data-copy');
        let value = direct != null ? direct : '';
        if (targetSel) {
          const target = qs(targetSel);
          value = target ? target.textContent : '';
        }
        copyText(value);
        break;
      }
      case 'storage-open':
        api('/api/storage/open', { method: 'POST', body: {} }).then(function () {
          showToast('ストレージフォルダを開きました', 'success');
        }).catch(function () { /* reported */ });
        break;
      case 'page-limit-reset':
        resetPageAnalysisLimit();
        break;
      case 'traffic-open':
        openTraffic(actionEl.getAttribute('data-id'));
        break;
      case 'traffic-page': {
        const page = Number(actionEl.getAttribute('data-page'));
        const maxPage = Math.max(0, Math.ceil(state.traffic.total / state.traffic.limit) - 1);
        state.traffic.page = Math.max(0, Math.min(maxPage, Number.isFinite(page) ? page : 0));
        loadTraffic(state.renderEpoch);
        break;
      }
      case 'capture-chat': {
        const id = actionEl.getAttribute('data-id');
        const item = caches.captures.get(String(id)) || state.traffic.items.find(function (row) { return String(row.id) === String(id); });
        if (item) addChatAttachment('capture', item);
        break;
      }
      case 'analyze-page':
        queuePageAnalysis(actionEl.getAttribute('data-id'));
        break;
      case 'detail-tab':
        selectTrafficDetailTab(actionEl.getAttribute('data-tab'));
        break;
      case 'reflect-reanalyze':
        reanalyzePageKey(actionEl.getAttribute('data-page-key'));
        break;
      case 'alert-severity':
        toggleAlertSeverity(actionEl.getAttribute('data-severity') || '');
        break;
      case 'alert-fp':
        toggleAlertFalsePositive(actionEl.getAttribute('data-key'), actionEl);
        break;
      case 'alert-chat': {
        const alert = findAlertByKey(actionEl.getAttribute('data-key'));
        if (alert) addChatAttachment('alert', alert);
        break;
      }
      case 'note-add':
        openNoteModal();
        break;
      case 'note-kind':
        state.notes.kind = actionEl.getAttribute('data-kind') || '';
        renderNotesData();
        break;
      case 'note-chat': {
        const note = findNoteById(actionEl.getAttribute('data-id'));
        if (note) addChatAttachment('note', note);
        break;
      }
      case 'note-fp':
        toggleNoteFalsePositive(actionEl.getAttribute('data-id'), actionEl);
        break;
      case 'note-delete':
        deleteNote(actionEl.getAttribute('data-id'), actionEl);
        break;
      case 'magic-copy':
        copyText(actionEl.getAttribute('data-value') || '', 'マジックワードをコピーしました');
        break;
      case 'magic-toggle':
        toggleMagicWord(actionEl.getAttribute('data-id'), actionEl.getAttribute('data-enabled') === '1', actionEl);
        break;
      case 'magic-delete':
        deleteMagicWord(actionEl.getAttribute('data-id'), actionEl);
        break;
      case 'browse-run':
        runBrowse();
        break;
      case 'browse-stop':
        stopBrowse();
        break;
      case 'browse-reload':
        reloadBrowse();
        break;
      case 'settings-save':
        saveRuleText(actionEl.getAttribute('data-rule'), actionEl);
        break;
      case 'prompts-reset':
        resetPromptText(actionEl);
        break;
      case 'llm-test':
        testLlm(actionEl);
        break;
      case 'chat-new':
        createChatSession();
        break;
      case 'chat-default':
        selectChatSession(null);
        break;
      case 'chat-select':
        selectChatSession(actionEl.getAttribute('data-id'));
        break;
      case 'chat-delete':
        deleteChatSession(actionEl.getAttribute('data-id'), actionEl);
        break;
      case 'chat-delete-default':
        deleteChatSession(null, actionEl);
        break;
      case 'chat-send':
        sendChat();
        break;
      case 'attach-remove':
        removeChatAttachment(actionEl.getAttribute('data-attach-type'), actionEl.getAttribute('data-attach-key'));
        break;
      case 'chat-suggestion': {
        const input = qs('#chatInput');
        if (input) {
          input.value = actionEl.getAttribute('data-text') || '';
          input.focus();
          autoGrowChat();
          updateChatComposerState();
        }
        break;
      }
      default:
        break;
    }
  }

  function handleGlobalChange(ev) {
    const target = ev.target;
    if (!target || !target.id) return;
    switch (target.id) {
      case 'trafficHideStatic':
        state.traffic.hideStatic = Boolean(target.checked);
        state.traffic.page = 0;
        loadTraffic(state.renderEpoch);
        break;
      case 'trafficBrowseFilter':
        state.traffic.browseFilter = target.value;
        state.traffic.page = 0;
        loadTraffic(state.renderEpoch);
        break;
      case 'alertsIncludeFp':
        state.alerts.includeFp = Boolean(target.checked);
        renderAlertsData();
        break;
      case 'alertsExpandAll':
        state.alerts.expandAll = Boolean(target.checked);
        renderAlertsData();
        break;
      case 'alertsWstg':
        state.alerts.wstg = target.value;
        renderAlertsData();
        break;
      case 'notesIncludeFp':
        state.notes.includeFp = Boolean(target.checked);
        renderNotesData();
        break;
      case 'sitemapExcludeBrowse':
        state.sitemap.excludeBrowse = Boolean(target.checked);
        renderSitemapTree();
        break;
      default:
        break;
    }
  }

  function handleGlobalKeydown(ev) {
    if (ev.key === 'Escape') {
      if (!els.modalRoot.hidden) { closeModal(); return; }
      if (!els.drawerRoot.hidden) { closeDrawer(); return; }
      closeFab();
      return;
    }
    const row = ev.target && ev.target.closest ? ev.target.closest('tr[data-action="traffic-open"]') : null;
    if (row && (ev.key === 'Enter' || ev.key === ' ')) {
      ev.preventDefault();
      openTraffic(row.getAttribute('data-id'));
    }
  }

  async function resetPageAnalysisLimit() {
    try {
      await api('/api/analysis/page-limit/reset', { method: 'POST', body: {} });
      showToast('ページ分析の使用数をリセットしました', 'success');
      await loadAppMeta();
      if (state.route === 'dashboard') renderDashboardScreen({ silent: true });
    } catch (e) {
      /* reported */
    }
  }

  async function queuePageAnalysis(id) {
    if (!id) return;
    try {
      await api('/api/analysis/page', { method: 'POST', body: { id: Number(id) } });
      showToast('ページ分析をキューに追加しました', 'success');
    } catch (e) {
      /* reported by api() */
    }
  }

  async function reanalyzePageKey(pageKey) {
    if (!pageKey) { showToast('ページキーを特定できませんでした', 'warn'); return; }
    try {
      await api('/api/reflect/reanalyze', { method: 'POST', body: { page_key: pageKey } });
      showToast('再分析を開始しました', 'success');
      if (state.traffic.detail) {
        const id = state.traffic.detail.id;
        setTimeout(function () { refreshTrafficDetail(id); }, 700);
      }
    } catch (e) {
      /* reported */    }
  }

  /* ============================== start ============================== */

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
