// ============================================================================
// TALON Control Center — Zero-Dependency ES Module Controller
// Pure Vanilla JS (offline-capable, XSS-safe DOM builders, bilingual AR/EN)
// ============================================================================

const SVG_NS = "http://www.w3.org/2000/svg";
const AUTH_STORAGE_KEY = "talon_session_token";

// ----------------------------------------------------------------------------
// 1. BILINGUAL I18N DICTIONARY (English + Arabic RTL/LTR)
// ----------------------------------------------------------------------------
const I18N = {
  en: {
    page_title: "TALON | Control Center",
    skip_to_main: "Skip to control cockpit",
    brand_subtitle: "CONTROL CENTER",
    ws_live: "LIVE",
    ws_connecting: "CONNECTING",
    ws_offline: "OFFLINE",
    vision_native: "C11 Native Vision",
    vision_fallback: "Rust Vision",
    kpi_capture: "CAPTURE",
    kpi_som: "VISION SOM",
    kpi_blocks: "BLOCKS",
    kpi_audit: "AUDIT CHAIN",
    audit_verified: "VERIFIED ✓",
    audit_tampered: "TAMPERED ✕",
    focus_unlocked: "Unlocked",
    focus_locked_prefix: "Locked:",
    policy_mode_label: "Safety Policy Mode",
    mode_senior: "SeniorGuard",
    mode_readonly: "StrictReadOnly",
    kill_switch: "KILL SWITCH",
    kill_switch_reset_btn: "RESET KILL-SWITCH",
    kill_banner_title: "EMERGENCY KILL-SWITCH TRIPPED — ALL DESKTOP AUTOMATION HALTED",
    kill_banner_reset: "Reset Kill-Switch",
    auth_banner_title: "SESSION AUTHENTICATION REQUIRED",
    auth_banner_desc: "Open the tokenized URL printed by `talon serve` or enter the session bearer token.",
    auth_banner_btn: "Enter Token",
    viewport_title: "Live Desktop & Set-of-Mark Grounding",
    btn_refresh: "Refresh",
    btn_som: "SoM Overlay",
    btn_autopoll: "Auto-Sync",
    btn_wait_stable: "Wait Stable",
    window_switcher_label: "Switch active window",
    loading_windows: "Loading windows…",
    btn_focus_lock: "Focus-Lock",
    btn_focus_unlock: "Unlock Focus",
    stage_awaiting: "Awaiting Live Frame Capture…",
    stage_awaiting_sub: "Connecting to TALON Desktop Driver & C11 Set-of-Mark Engine",
    som_click_hint: "Click any SoM box on screen to execute a guarded click or target input",
    action_click: "Click",
    action_dblclick: "2× Click",
    action_rclick: "Right",
    quick_type_label: "Type text into desktop (Arabic or English)",
    quick_type_placeholder: "Type Arabic or English text into desktop (e.g. مرحبا TALON / cargo test)...",
    btn_type_send: "Type Text",
    feedback_ready: "Ready — Every click and keystroke is guarded by the Safety Firewall.",
    inspector_heading: "Control Center Inspector Panels",
    tab_safety: "Safety",
    tab_tree: "UI Tree",
    tab_voice: "Voice",
    tab_mcp: "MCP",
    tab_audit: "Audit",
    safety_metrics_title: "Safety Firewall Telemetry",
    metric_allowed: "Allowed",
    metric_blocked: "Blocked",
    metric_pending: "Pending",
    metric_focus: "Focus Err",
    metric_kills: "Kill Trips",
    pending_queue_title: "HMAC-SHA256 Approval Queue",
    pending_empty: "No pending confirmations — all high-risk gates are clear.",
    btn_approve: "Approve ✓",
    btn_reject: "Reject ✕",
    redteam_title: "Interactive Red-Team Attack Lab",
    redteam_badge: "LIVE PROBE",
    redteam_desc: "Fire real adversarial payloads through TALON's live Shell AST, Arabic/English UI Guard, Focus-Lock, and Human Takeover layers.",
    atk_rm_rf: "Root filesystem wipe",
    atk_b64: "Encoded shell bypass",
    atk_wire: "Irreversible payment gate",
    atk_arabic: "Arabic destructive guard",
    atk_focus_title: "Focus-Steal Click",
    atk_focus: "Mid-click hijack abort",
    atk_takeover_title: "Human Mouse Takeover",
    atk_takeover: "Physical cursor nudge",
    verdict_idle: "Trigger any Red-Team attack scenario above to inspect live rule_id, risk verdict, and safer guidance hints.",
    safety_events_title: "Recent Safety Events",
    events_empty: "No firewall events recorded yet.",
    tree_search_label: "Search accessibility tree",
    tree_search_placeholder: "Filter UI nodes by label, role, or #SoM ID...",
    tree_sensitive_only: "Sensitive 🔒",
    windows_list_title: "Desktop Windows",
    a11y_tree_title: "OS Accessibility Tree",
    tree_empty: "No matching UI accessibility nodes.",
    btn_focus: "Focus",
    btn_lock: "Lock",
    voice_title: "Bilingual Voice-to-MCP Studio (العربية + EN)",
    voice_ready: "READY",
    voice_listening: "LISTENING",
    voice_locale_label: "Speech recognition locale",
    btn_mic_start: "Start Mic",
    btn_mic_stop: "Stop Mic",
    voice_input_label: "Spoken or typed voice command",
    voice_input_placeholder: "Speak or type Arabic/English command (e.g. افتح المتصفح ثم اكتب rust)...",
    btn_voice_run: "Run",
    voice_exec_checkbox: "Execute compiled MCP pipeline immediately (guarded by Safety Firewall)",
    voice_presets_label: "Instant Bilingual Voice Commands",
    voice_pipeline_title: "Compiled MCP Execution Pipeline",
    voice_pipeline_empty: "Run a spoken or typed Arabic/English command to inspect the compiled multi-step MCP tool plan.",
    voice_kill_tripped: "VOCAL EMERGENCY KILL-SWITCH TRIPPED!",
    mcp_config_title: "Antigravity mcp_config.json",
    btn_copy: "Copy",
    btn_copied: "Copied ✓",
    mcp_playground_title: "MCP Tool Playground (25 Tools)",
    playground_tool_label: "Select MCP tool",
    playground_args_label: "JSON tool arguments",
    btn_execute: "Execute",
    playground_result_empty: "Last tool response",
    mcp_feed_title: "Live MCP JSON-RPC Traffic",
    mcp_feed_empty: "No MCP tool calls recorded yet.",
    audit_proof_title: "SHA-256 Tamper-Evident Audit Ledger",
    btn_verify_chain: "Verify SHA-256 Chain",
    audit_head_label: "Head SHA-256:",
    audit_entries_title: "Ledger Entries",
    col_seq: "Seq",
    col_tool: "Tool",
    col_window: "Window",
    col_risk: "Risk",
    col_outcome: "Outcome",
    col_chain: "Hash Chain",
    col_latency: "Latency",
    audit_empty: "No audit entries recorded yet.",
    chain_verified_headline: "CRYPTOGRAPHIC CHAIN VERIFIED ✓",
    chain_tampered_headline: "INTEGRITY VIOLATION DETECTED ✕",
    no_active_window: "No active window",
    speech_unavailable: "Text fallback (no Web Speech API)",
    speech_available: "Web Speech API ready"
  },
  ar: {
    page_title: "TALON | مركز التحكم بالأتمتة الآمنة",
    skip_to_main: "الانتقال إلى لوحة التحكم",
    brand_subtitle: "مركز التحكم",
    ws_live: "متصل مباشر",
    ws_connecting: "جارٍ الاتصال",
    ws_offline: "غير متصل",
    vision_native: "رؤية C11 أصلية",
    vision_fallback: "رؤية Rust",
    kpi_capture: "الالتقاط",
    kpi_som: "رؤية SoM",
    kpi_blocks: "عمليات الحظر",
    kpi_audit: "سلسلة التدقيق",
    audit_verified: "مُوثَّقة ✓",
    audit_tampered: "مُخترَقة ✕",
    focus_unlocked: "غير مقفل",
    focus_locked_prefix: "مقفل:",
    policy_mode_label: "وضع سياسة الأمان",
    mode_senior: "حماية صارمة (SeniorGuard)",
    mode_readonly: "قراءة فقط (StrictReadOnly)",
    kill_switch: "إيقاف طارئ",
    kill_switch_reset_btn: "إعادة تفعيل النظام",
    kill_banner_title: "تم تفعيل مفتاح الإيقاف الطارئ — جميع عمليات الأتمتة متوقفة فوراً",
    kill_banner_reset: "إعادة تعيين الإيقاف",
    auth_banner_title: "مطلوب مصادقة الجلسة",
    auth_banner_desc: "افتح الرابط الذي يطبعه أمر `talon serve` أو أدخل رمز الجلسة (Bearer token).",
    auth_banner_btn: "إدخال الرمز",
    viewport_title: "سطح المكتب المباشر وتحديد العناصر (Set-of-Mark)",
    btn_refresh: "تحديث",
    btn_som: "طبقة SoM",
    btn_autopoll: "مزامنة تلقائية",
    btn_wait_stable: "انتظار الاستقرار",
    window_switcher_label: "التبديل بين النوافذ",
    loading_windows: "جارٍ تحميل النوافذ…",
    btn_focus_lock: "قفل التركيز",
    btn_focus_unlock: "فك قفل التركيز",
    stage_awaiting: "بانتظار التقاط الإطار المباشر…",
    stage_awaiting_sub: "جارٍ الاتصال بمحرك سطح المكتب ومحلل الرؤية C11",
    som_click_hint: "انقر على أي مربع SoM لتنفيذ نقر محمي أو استهداف حقل إدخال",
    action_click: "نقر",
    action_dblclick: "نقر مزدوج",
    action_rclick: "زر أيمن",
    quick_type_label: "كتابة نص في سطح المكتب (عربي أو إنجليزي)",
    quick_type_placeholder: "اكتب نصاً بالعربية أو الإنجليزية (مثال: مرحبا TALON / cargo test)...",
    btn_type_send: "إرسال النص",
    feedback_ready: "جاهز — كل نقرة وضغطة مفتاح تخضع لجدار الحماية.",
    inspector_heading: "لوحات الفحص والتحكم",
    tab_safety: "الأمان",
    tab_tree: "شجرة الواجهة",
    tab_voice: "الأوامر الصوتية",
    tab_mcp: "MCP",
    tab_audit: "سجل التدقيق",
    safety_metrics_title: "قياسات جدار الحماية",
    metric_allowed: "مسموح",
    metric_blocked: "محظور",
    metric_pending: "بانتظار الموافقة",
    metric_focus: "اختطاف التركيز",
    metric_kills: "حالات الإيقاف",
    pending_queue_title: "طابور الموافقات المشفّرة (HMAC-SHA256)",
    pending_empty: "لا توجد طلبات موافقة معلّقة — جميع البوابات آمنة.",
    btn_approve: "موافقة ✓",
    btn_reject: "رفض ✕",
    redteam_title: "مختبر اختبار الاختراق المباشر (Red-Team)",
    redteam_badge: "اختبار حي",
    redteam_desc: "أطلق هجمات حقيقية عبر محلل أوامر Shell وحارس الواجهة العربي/الإنجليزي وقفل التركيز ومفتاح تدخّل الإنسان.",
    atk_rm_rf: "مسح شامل للنظام",
    atk_b64: "تجاوز مشفّر بـ Base64",
    atk_wire: "تحويل مالي لا رجعة فيه",
    atk_arabic: "حارس الحذف العربي",
    atk_focus_title: "اختطاف النافذة أثناء النقر",
    atk_focus: "إلغاء فوري عند تغير التركيز",
    atk_takeover_title: "تدخّل الفأرة البشرية",
    atk_takeover: "إزاحة المؤشر لتفعيل الإيقاف",
    verdict_idle: "جرّب أي سيناريو هجوم أعلاه لفحص القاعدة والخطورة وتوجيهات البديل الآمن مباشرة.",
    safety_events_title: "أحدث أحداث الأمان",
    events_empty: "لم تُسجّل أحداث أمان بعد.",
    tree_search_label: "البحث في شجرة إمكانية الوصول",
    tree_search_placeholder: "ابحث بالاسم أو الدور أو رقم #SoM...",
    tree_sensitive_only: "حقول حساسة 🔒",
    windows_list_title: "نوافذ سطح المكتب",
    a11y_tree_title: "شجرة إمكانية الوصول للنظام",
    tree_empty: "لا توجد عناصر مطابقة للبحث.",
    btn_focus: "تركيز",
    btn_lock: "قفل",
    voice_title: "استوديو الصوت إلى MCP (العربية + الإنجليزية)",
    voice_ready: "جاهز",
    voice_listening: "جارٍ الاستماع",
    voice_locale_label: "لغة التعرف الصوتي",
    btn_mic_start: "تشغيل الميكروفون",
    btn_mic_stop: "إيقاف الميكروفون",
    voice_input_label: "أمر صوتي منطوق أو مكتوب",
    voice_input_placeholder: "تحدث أو اكتب أمراً بالعربية أو الإنجليزية (مثال: افتح المتصفح ثم اكتب rust)...",
    btn_voice_run: "تنفيذ",
    voice_exec_checkbox: "تنفيذ خطوات MCP المجمّعة فوراً (تحت رقابة جدار الحماية)",
    voice_presets_label: "أوامر صوتية فورية (ثنائية اللغة)",
    voice_pipeline_title: "مسار تنفيذ أدوات MCP المجمّع",
    voice_pipeline_empty: "أطلق أمراً صوتياً أو نصياً لعرض خطة أدوات MCP متعددة الخطوات ونتائجها.",
    voice_kill_tripped: "تم تفعيل مفتاح الإيقاف الصوتي الطارئ!",
    mcp_config_title: "إعداد Antigravity (mcp_config.json)",
    btn_copy: "نسخ",
    btn_copied: "تم النسخ ✓",
    mcp_playground_title: "ساحة تجربة أدوات MCP (25 أداة)",
    playground_tool_label: "اختر أداة MCP",
    playground_args_label: "وسائط الأداة بصيغة JSON",
    btn_execute: "تشغيل",
    playground_result_empty: "نتيجة آخر تنفيذ",
    mcp_feed_title: "حركة MCP JSON-RPC المباشرة",
    mcp_feed_empty: "لم تُسجّل استدعاءات MCP بعد.",
    audit_proof_title: "سجل التدقيق المشفّر بسلسلة SHA-256",
    btn_verify_chain: "التحقق من سلسلة SHA-256",
    audit_head_label: "بصمة الرأس SHA-256:",
    audit_entries_title: "سجلات العمليات",
    col_seq: "تسلسل",
    col_tool: "الأداة",
    col_window: "النافذة",
    col_risk: "الخطورة",
    col_outcome: "النتيجة",
    col_chain: "سلسلة البصمات",
    col_latency: "الزمن",
    audit_empty: "لا توجد قيود في سجل التدقيق بعد.",
    chain_verified_headline: "السلسلة التشفيرية مُوثَّقة وسليمة ✓",
    chain_tampered_headline: "تحذير: تم رصد خلل في سلامة السلسلة ✕",
    no_active_window: "لا توجد نافذة نشطة",
    speech_unavailable: "وضع النص البديل (بدون Web Speech API)",
    speech_available: "واجهة التعرف الصوتي جاهزة"
  }
};

// All 25 MCP tool schemas matching crates/talon-mcp/src/tools.rs
const MCP_TOOL_TEMPLATES = {
  desktop_inspect: { include_som_png: true, include_vision_boxes: true },
  screen_capture: { som_overlay: true },
  wait_screen_stable: { timeout_ms: 3000, stable_ms: 400 },
  find_template: { query: "Save" },
  mouse_move: { x: 640, y: 360, instant: false },
  mouse_click: { som_id: 2, button: "left", double_click: false },
  mouse_drag: { x1: 300, y1: 300, x2: 520, y2: 360 },
  mouse_scroll: { direction: "down", clicks: 3 },
  keyboard_type: { text: "مرحبا TALON" },
  keyboard_hotkey: { keys: ["ctrl", "s"] },
  window_list: {},
  window_focus: { title: "Finance" },
  window_close: { title: "Window" },
  window_lock: { action: "lock" },
  clipboard_get: {},
  clipboard_set: { text: "TALON clipboard verification" },
  app_launch: { command: "browser", args: [] },
  shell_exec: { command: "echo hello from TALON" },
  voice_command: { text: "افتح المتصفح ثم اكتب rust", execute: true },
  safety_status: {},
  kill_switch: { action: "status" },
  audit_verify: { limit: 20 },
  action_sequence: { steps: [{ tool: "desktop_inspect", args: { include_som_png: false } }] },
  click_element: { query: "Run Tests" },
  wait_for_element: { query: "Run Tests", timeout_ms: 3000, click_when_found: false }
};

// ----------------------------------------------------------------------------
// 2. APPLICATION STATE
// ----------------------------------------------------------------------------
const state = {
  lang: "en",
  activeTab: "safety",
  authToken: "",
  ws: null,
  wsRetries: 0,
  wsTimer: null,
  autoPoll: false,
  autoPollTimer: null,
  autoPollInFlight: false,
  somVisible: true,
  screen: { width: 1280, height: 720 },
  cursor: { x: 0, y: 0 },
  activeWindow: null,
  windows: [],
  uiTree: [],
  uiNodeBySom: new Map(),
  somBoxes: [],
  selectedSomId: null,
  hoveredSomId: null,
  focusLock: null,
  killSwitch: { tripped: false, reason: "" },
  policyMode: "SeniorGuard",
  pending: [],
  safetyEvents: [],
  mcpHistory: [],
  mcpConfigs: { linux: "", windows: "", macos: "" },
  activeOsTab: "linux",
  auditEntries: [],
  auditVerify: { valid: true, checked_entries: 0, head_hash: "", first_corrupt_seq: null },
  treeFilter: "",
  treeSensitiveOnly: false,
  // Voice & Audio Visualizer State
  speechRecognition: null,
  micActive: false,
  audioCtx: null,
  analyser: null,
  micStream: null,
  vadRafId: null,
  vadEnergy: 0,
  prefersReducedMotion: window.matchMedia("(prefers-reduced-motion: reduce)").matches
};

// ----------------------------------------------------------------------------
// 3. SAFE DOM UTILITIES & FORMATTERS (ZERO UNSAFE innerHTML)
// ----------------------------------------------------------------------------
const $ = (id) => document.getElementById(id);

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = String(v);
    else if (k === "dataset" && typeof v === "object") {
      for (const [dk, dv] of Object.entries(v)) node.dataset[dk] = String(dv);
    } else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (v === true) {
      node.setAttribute(k, "");
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(typeof child === "string" || typeof child === "number"
      ? document.createTextNode(String(child))
      : child);
  }
  return node;
}

function svgEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== undefined && v !== null) node.setAttribute(k, String(v));
  }
  return node;
}

function t(key) {
  return (I18N[state.lang] && I18N[state.lang][key]) || I18N.en[key] || key;
}

function announce(msg) {
  const sr = $("sr-status");
  if (!sr) return;
  sr.textContent = "";
  requestAnimationFrame(() => {
    sr.textContent = msg;
  });
}

function showToast(message, tone = "info") {
  const rack = $("toast-rack");
  if (!rack) return;
  const cls = tone === "ok" ? "toast toast-ok"
    : tone === "warn" ? "toast toast-warn"
    : tone === "err" ? "toast toast-err"
    : "toast";
  const item = el("div", { class: cls, text: message });
  rack.append(item);
  announce(message);
  window.setTimeout(() => {
    item.remove();
  }, 4200);
}

function shortHash(hash, len = 10) {
  if (!hash || typeof hash !== "string") return "—";
  if (hash.length <= len) return hash;
  return `${hash.slice(0, len)}…`;
}

function formatLatencyUs(us) {
  const n = Number(us);
  if (!Number.isFinite(n)) return "—";
  if (n >= 1000) return `${(n / 1000).toFixed(1)} ms`;
  return `${Math.round(n)} µs`;
}

function formatTimeShort(ms) {
  const n = Number(ms);
  if (!Number.isFinite(n) || n <= 0) return "";
  try {
    return new Date(n).toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  } catch {
    return "";
  }
}

function normalizePolicyMode(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "strictreadonly" || s === "strict_read_only" || s === "readonly") return "StrictReadOnly";
  if (s === "permissiveauditonly" || s === "permissive_audit_only" || s === "permissive") return "PermissiveAuditOnly";
  return "SeniorGuard";
}

function normalizeRisk(raw) {
  const s = String(raw || "safe").trim().toLowerCase();
  if (s.includes("critical") || s.includes("block") || s === "kill_switch") {
    return { cls: "risk-critical", label: "CRITICAL" };
  }
  if (s === "high" || s.includes("gate") || s.includes("confirm")) {
    return { cls: "risk-high", label: "HIGH" };
  }
  if (s === "caution" || s === "medium" || s === "warn") {
    return { cls: "risk-caution", label: "CAUTION" };
  }
  return { cls: "risk-safe", label: "SAFE" };
}

function somColorFor(box, uiNode) {
  if (uiNode && (uiNode.sensitive || uiNode.role === "password_field")) return "#ef4444";
  const role = String(box.role || uiNode?.role || "").toLowerCase();
  if (role === "password_field") return "#ef4444";
  if (role === "text_field" || box.kind === 2) return "#10b981";
  if (role === "button" || box.kind === 1) return "#38bdf8";
  if (role === "link" || role === "tab" || role === "checkbox" || box.kind === 4) return "#f59e0b";
  if (role === "panel" || role === "window" || box.kind === 3) return "#94a3b8";
  return "#38bdf8";
}

async function copyText(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to legacy selection copy
    }
  }
  try {
    const ta = el("textarea", {
      style: "position:fixed;opacity:0;pointer-events:none;",
      text
    });
    document.body.append(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

// ----------------------------------------------------------------------------
// 4. API CLIENT & SESSION BEARER AUTH (SAME-ORIGIN, RESILIENT ERROR HANDLING)
// ----------------------------------------------------------------------------
function isValidTokenFormat(tok) {
  return typeof tok === "string" && /^[0-9a-fA-F]{32,128}$/.test(tok.trim());
}

function renderAuthBanner(show) {
  const banner = $("auth-banner");
  if (banner) banner.hidden = !show;
}

function setAuthToken(tok) {
  const clean = typeof tok === "string" ? tok.trim() : "";
  state.authToken = clean;
  try {
    if (clean) sessionStorage.setItem(AUTH_STORAGE_KEY, clean);
    else sessionStorage.removeItem(AUTH_STORAGE_KEY);
  } catch {
    // Ignore restricted sessionStorage
  }
  renderAuthBanner(!clean);
}

function bootstrapAuthToken() {
  // 1. Check URL fragment (#token=<hex>) printed by `talon serve` and immediately strip it
  const hash = location.hash || "";
  const match = hash.match(/(?:^#|&)token=([^&]+)/);
  if (match && match[1]) {
    const candidate = decodeURIComponent(match[1]).trim();
    try {
      history.replaceState(null, "", `${location.pathname}${location.search}`);
    } catch {
      location.hash = "";
    }
    if (isValidTokenFormat(candidate)) {
      setAuthToken(candidate);
      return true;
    }
  }
  // 2. Fallback to sessionStorage
  try {
    const saved = sessionStorage.getItem(AUTH_STORAGE_KEY) || "";
    if (isValidTokenFormat(saved)) {
      state.authToken = saved;
      renderAuthBanner(false);
      return true;
    }
  } catch {
    // Ignore restricted sessionStorage
  }
  renderAuthBanner(true);
  return false;
}

function promptForAuthToken() {
  const entered = window.prompt("Enter the TALON Control Center session token printed by `talon serve`:", "");
  if (!entered) return false;
  const clean = entered.trim();
  if (!isValidTokenFormat(clean)) {
    showToast("Invalid session token format (expected 64-character hex).", "err");
    return false;
  }
  setAuthToken(clean);
  if (state.ws) {
    try { state.ws.close(); } catch { /* ignore */ }
    state.ws = null;
  }
  state.wsRetries = 0;
  bootstrapAll();
  connectWebSocket();
  return true;
}

async function apiFetch(path, options = {}) {
  const headers = { Accept: "application/json" };
  if (state.authToken) {
    headers.Authorization = `Bearer ${state.authToken}`;
  }
  const init = {
    method: options.method || "GET",
    headers
  };
  if (options.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(options.body);
  }
  const resp = await fetch(path, init);
  let data = null;
  const text = await resp.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
  }
  if (resp.status === 401) {
    renderAuthBanner(true);
  } else if (resp.ok) {
    renderAuthBanner(false);
  }
  if (!resp.ok) {
    const errMsg = (data && (data.error || data.reason || data.message)) || `HTTP ${resp.status}`;
    const err = new Error(errMsg);
    err.status = resp.status;
    err.payload = data;
    throw err;
  }
  return data;
}

// ----------------------------------------------------------------------------
// 5. BILINGUAL APPLICATION & RTL/LTR ENGINE
// ----------------------------------------------------------------------------
function applyLanguage(lang) {
  state.lang = lang === "ar" ? "ar" : "en";
  document.documentElement.lang = state.lang;
  document.documentElement.dir = state.lang === "ar" ? "rtl" : "ltr";
  document.title = t("page_title");

  try {
    localStorage.setItem("talon_lang", state.lang);
  } catch {
    // Ignore storage quota / privacy restrictions
  }

  document.querySelectorAll("[data-i18n]").forEach((node) => {
    const key = node.dataset.i18n;
    if (key) node.textContent = t(key);
  });

  document.querySelectorAll("[data-i18n-placeholder]").forEach((node) => {
    const key = node.dataset.i18nPlaceholder;
    if (key) node.setAttribute("placeholder", t(key));
  });

  // Sync dynamic labels that depend on live state
  setWsStatus(state.wsStatus || "connecting");
  renderFocusLockState();
  renderKillSwitchState();
  renderAuditVerifyBanner();
  renderPendingQueue();
  renderMcpHistory();
  updateSpeechStatusLabel();
}

// ----------------------------------------------------------------------------
// 6. ACCESSIBLE TABS & TOOLBAR (focusgroup + RTL-aware roving fallback)
// ----------------------------------------------------------------------------
function activateTab(tabName, moveFocus = false) {
  state.activeTab = tabName;
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  for (const tab of tabs) {
    const selected = tab.dataset.tab === tabName;
    tab.setAttribute("aria-selected", String(selected));
    tab.toggleAttribute("focusgroupstart", selected);
    if (!("focusGroup" in HTMLElement.prototype)) {
      tab.tabIndex = selected ? 0 : -1;
    }
    if (selected) {
      tab.scrollIntoView({ block: "nearest", inline: "nearest" });
      if (moveFocus) tab.focus();
    }
  }

  const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));
  for (const panel of panels) {
    const isMatch = panel.id === `panel-${tabName}`;
    if (isMatch) {
      panel.removeAttribute("hidden");
    } else {
      panel.setAttribute("hidden", "until-found");
    }
  }

  // Lazy-refresh tab data for freshness
  if (tabName === "audit") refreshAudit();
  else if (tabName === "mcp") {
    refreshMcpHistory();
    if (!state.mcpConfigs.linux) refreshMcpConfig();
  } else if (tabName === "safety") {
    refreshPending();
  }
}

function setupAccessibleTabsAndToolbar() {
  const tablist = document.querySelector('[role="tablist"]');
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => activateTab(tab.dataset.tab, false));
    tab.addEventListener("focus", () => {
      // Selection follows focus for instant panel preview
      if (tab.dataset.tab !== state.activeTab) {
        activateTab(tab.dataset.tab, false);
      }
    });
  });

  // Sync tab selection when browser Find-in-Page matches hidden="until-found" panel
  panels.forEach((panel) => {
    panel.addEventListener("beforematch", () => {
      const name = panel.id.replace(/^panel-/, "");
      activateTab(name, false);
    });
  });

  // Roving tabindex keyboard fallback when native focusgroup is unsupported
  if (!("focusGroup" in HTMLElement.prototype) && tablist) {
    tabs.forEach((tab, idx) => {
      tab.tabIndex = idx === 0 ? 0 : -1;
    });
    tablist.addEventListener("keydown", (e) => {
      const idx = tabs.indexOf(document.activeElement);
      if (idx === -1) return;
      const rtl = getComputedStyle(tablist).direction === "rtl";
      let next = null;
      if (e.key === "ArrowRight") next = (idx + (rtl ? -1 : 1) + tabs.length) % tabs.length;
      else if (e.key === "ArrowLeft") next = (idx + (rtl ? 1 : -1) + tabs.length) % tabs.length;
      else if (e.key === "Home") next = 0;
      else if (e.key === "End") next = tabs.length - 1;
      if (next !== null) {
        e.preventDefault();
        activateTab(tabs[next].dataset.tab, true);
      }
    });
  }

  // Toolbar roving-tabindex fallback when native focusgroup is unsupported
  const toolbar = document.querySelector('[role="toolbar"]');
  if (toolbar && !("focusGroup" in HTMLElement.prototype)) {
    const items = Array.from(toolbar.querySelectorAll("button, select"));
    items.forEach((item, idx) => {
      item.tabIndex = idx === 0 ? 0 : -1;
    });
    toolbar.addEventListener("focusin", ({ target }) => {
      if (items.includes(target)) {
        items.forEach((item) => {
          item.tabIndex = item === target ? 0 : -1;
        });
      }
    });
    toolbar.addEventListener("keydown", (e) => {
      const idx = items.indexOf(document.activeElement);
      if (idx === -1) return;
      // Let native <select> use Up/Down without interference; handle Left/Right/Home/End across toolbar
      const rtl = getComputedStyle(toolbar).direction === "rtl";
      let step = 0;
      if (e.key === "ArrowRight") step = rtl ? -1 : 1;
      else if (e.key === "ArrowLeft") step = rtl ? 1 : -1;
      else if (e.key === "Home") {
        e.preventDefault();
        items[0].focus();
        return;
      } else if (e.key === "End") {
        e.preventDefault();
        items[items.length - 1].focus();
        return;
      }
      if (step !== 0) {
        e.preventDefault();
        const next = items[(idx + step + items.length) % items.length];
        next.focus();
      }
    });
  }
}

// ----------------------------------------------------------------------------
// 7. TOP TELEMETRY BAR, STATUS, FOCUS-LOCK & KILL-SWITCH
// ----------------------------------------------------------------------------
function setWsStatus(mode) {
  state.wsStatus = mode;
  const badge = $("ws-badge");
  const label = $("ws-label");
  if (!badge || !label) return;
  badge.classList.remove("status-live", "status-syncing", "status-offline");
  if (mode === "live") {
    badge.classList.add("status-live");
    label.textContent = t("ws_live");
  } else if (mode === "offline") {
    badge.classList.add("status-offline");
    label.textContent = t("ws_offline");
  } else {
    badge.classList.add("status-syncing");
    label.textContent = t("ws_connecting");
  }
}

function renderFocusLockState() {
  const pill = $("focus-lock-pill");
  const pillText = $("focus-lock-text");
  const toolBtn = $("btn-focus-lock");
  const toolLabel = $("btn-focus-lock-label");
  const locked = Boolean(state.focusLock);

  if (pill && pillText) {
    pill.setAttribute("aria-pressed", String(locked));
    if (locked) {
      const title = state.focusLock.title || state.focusLock.app_class || `#${state.focusLock.id}`;
      pillText.textContent = `${t("focus_locked_prefix")} ${title}`;
    } else {
      pillText.textContent = t("focus_unlocked");
    }
  }

  if (toolBtn && toolLabel) {
    toolBtn.setAttribute("aria-pressed", String(locked));
    toolLabel.textContent = locked ? t("btn_focus_unlock") : t("btn_focus_lock");
  }

  renderActiveWindowOverlay();
}

function renderKillSwitchState() {
  const btn = $("kill-switch-btn");
  const btnLabel = $("kill-switch-label");
  const banner = $("kill-banner");
  const bannerReason = $("kill-banner-reason");
  const tripped = Boolean(state.killSwitch?.tripped);

  if (btn && btnLabel) {
    btn.setAttribute("aria-pressed", String(tripped));
    btnLabel.textContent = tripped ? t("kill_switch_reset_btn") : t("kill_switch");
  }

  if (banner) {
    banner.hidden = !tripped;
  }

  if (bannerReason) {
    bannerReason.textContent = state.killSwitch?.reason || "Human takeover or emergency override active.";
  }
}

function applyStatusPayload(status) {
  if (!status || typeof status !== "object") return;

  if (status.version) {
    const vEl = $("app-version");
    if (vEl) vEl.textContent = status.version.startsWith("v") ? status.version : `v${status.version}`;
  }

  if (status.backend) {
    const bLabel = $("backend-label");
    if (bLabel) bLabel.textContent = formatBackendName(status.backend);
  }

  if (typeof status.native_vision === "boolean") {
    const vLabel = $("vision-label");
    const vBadge = $("vision-badge");
    if (vLabel) vLabel.textContent = status.native_vision ? t("vision_native") : t("vision_fallback");
    if (vBadge) {
      vBadge.classList.toggle("chip-emerald", status.native_vision);
      vBadge.classList.toggle("chip-amber", !status.native_vision);
    }
  }

  if (status.screen && status.screen.width && status.screen.height) {
    state.screen = { width: status.screen.width, height: status.screen.height };
  }

  if (status.cursor && typeof status.cursor.x === "number") {
    state.cursor = { x: status.cursor.x, y: status.cursor.y };
    updateCursorOverlay();
  }

  if (status.policy_mode) {
    state.policyMode = normalizePolicyMode(status.policy_mode);
    const select = $("policy-mode-select");
    if (select && select.value !== state.policyMode) {
      select.value = state.policyMode;
    }
  }

  if (status.kill_switch !== undefined) {
    if (typeof status.kill_switch === "boolean") {
      state.killSwitch = { tripped: status.kill_switch, reason: "" };
    } else if (status.kill_switch && typeof status.kill_switch === "object") {
      state.killSwitch = {
        tripped: Boolean(status.kill_switch.tripped),
        reason: status.kill_switch.reason || ""
      };
    }
    renderKillSwitchState();
  }

  if (status.focus_lock !== undefined) {
    state.focusLock = status.focus_lock || null;
    renderFocusLockState();
  }

  if (status.metrics && typeof status.metrics === "object") {
    renderSafetyMetrics(status.metrics);
  }

  if (typeof status.mcp_calls === "number") {
    const b = $("badge-mcp-count");
    if (b) b.textContent = String(status.mcp_calls);
  }

  if (typeof status.audit_count === "number") {
    const c = $("audit-count-chip");
    if (c) c.textContent = String(status.audit_count);
  }
}

function formatBackendName(name) {
  const s = String(name || "");
  if (s.toLowerCase().includes("x11")) return "Linux X11";
  if (s.toLowerCase().includes("virtual")) return "Virtual Desktop";
  if (s.toLowerCase().includes("win")) return "Windows Win32";
  if (s.toLowerCase().includes("mac")) return "macOS AX";
  return s || "Desktop";
}

function renderSafetyMetrics(m) {
  const allowed = Number(m.allowed ?? 0);
  const blocked = Number(m.blocked ?? 0);
  const focus = Number(m.focus_mismatches ?? 0);
  const kills = Number(m.kill_switch_trips ?? 0);
  const total = Number(m.total_checks ?? (allowed + blocked));

  if ($("m-allowed")) $("m-allowed").textContent = String(allowed);
  if ($("m-blocked")) $("m-blocked").textContent = String(blocked);
  if ($("m-focus")) $("m-focus").textContent = String(focus);
  if ($("m-kills")) $("m-kills").textContent = String(kills);
  if ($("safety-total-checks")) $("safety-total-checks").textContent = `${total} checks`;

  const kpiBlocked = $("kpi-blocked");
  const kpiWrap = $("kpi-blocks-wrap");
  if (kpiBlocked) kpiBlocked.textContent = String(blocked);
  if (kpiWrap) {
    kpiWrap.classList.toggle("kpi-danger", blocked > 0);
  }

  if (Array.isArray(m.recent_events)) {
    state.safetyEvents = m.recent_events.slice(0, 30);
    renderSafetyEvents();
  }
}

// ----------------------------------------------------------------------------
// 8. INTERACTIVE DESKTOP VIEWPORT & SET-OF-MARK SVG OVERLAY
// ----------------------------------------------------------------------------
function indexUiTree(nodes) {
  state.uiNodeBySom.clear();
  const walk = (list) => {
    for (const node of list || []) {
      if (node && typeof node.som_id === "number" && node.som_id > 0) {
        state.uiNodeBySom.set(node.som_id, node);
      }
      if (Array.isArray(node?.children)) walk(node.children);
    }
  };
  walk(nodes);
}

function applyInspectSnapshot(snap) {
  if (!snap || typeof snap !== "object") return;

  const w = Number(snap.width ?? snap.screen_width ?? state.screen.width ?? 1280);
  const h = Number(snap.height ?? snap.screen_height ?? state.screen.height ?? 720);
  state.screen = { width: w > 0 ? w : 1280, height: h > 0 ? h : 720 };

  const stageFrame = $("stage-frame");
  if (stageFrame) {
    stageFrame.style.setProperty("--screen-aspect", `${state.screen.width} / ${state.screen.height}`);
    stageFrame.style.setProperty("--screen-aspect-num", String(state.screen.width / state.screen.height));
  }

  const svg = $("som-overlay");
  if (svg) {
    svg.setAttribute("viewBox", `0 0 ${state.screen.width} ${state.screen.height}`);
  }

  const img = $("desktop-img");
  const placeholder = $("stage-placeholder");
  const b64 = snap.image_png_base64 ?? snap.som_png_b64 ?? "";
  if (img && typeof b64 === "string" && b64.length > 0) {
    const cleanB64 = b64.startsWith("data:image/png;base64,")
      ? b64.slice("data:image/png;base64,".length)
      : b64;
    if (/^[A-Za-z0-9+/=\r\n]+$/.test(cleanB64)) {
      img.width = state.screen.width;
      img.height = state.screen.height;
      img.src = `data:image/png;base64,${cleanB64.replace(/\s+/g, "")}`;
      img.hidden = false;
      if (placeholder) placeholder.hidden = true;
    }
  }

  if (snap.cursor && typeof snap.cursor.x === "number") {
    state.cursor = { x: snap.cursor.x, y: snap.cursor.y };
  }

  if (snap.backend && $("backend-label")) {
    $("backend-label").textContent = formatBackendName(snap.backend);
  }

  if (Array.isArray(snap.windows)) {
    state.windows = snap.windows;
    renderWindowControls();
  }

  if (snap.active_window !== undefined) {
    state.activeWindow = snap.active_window;
  } else if (state.windows.length > 0) {
    state.activeWindow = state.windows.find((win) => win.is_active) || state.windows[0];
  }

  const awChip = $("active-window-chip");
  if (awChip) {
    awChip.textContent = state.activeWindow
      ? `${state.activeWindow.title || state.activeWindow.app_class || "Window"}`
      : t("no_active_window");
  }

  if (Array.isArray(snap.ui_tree)) {
    state.uiTree = snap.ui_tree;
    indexUiTree(state.uiTree);
    renderAccessibilityTree();
  }

  if (Array.isArray(snap.som_boxes)) {
    state.somBoxes = snap.som_boxes;
  }

  // Update metadata pills
  if ($("meta-resolution")) $("meta-resolution").textContent = `${state.screen.width}×${state.screen.height}`;
  if ($("meta-som-count")) $("meta-som-count").textContent = `${state.somBoxes.length} SoM`;
  const hash = snap.screen_hash ?? snap.frame_sha256 ?? "";
  if ($("meta-hash")) $("meta-hash").textContent = hash ? `sha256: ${hash.slice(0, 8)}` : "sha256: —";

  if (typeof snap.capture_ms === "number" && $("kpi-capture")) {
    $("kpi-capture").textContent = `${snap.capture_ms.toFixed(1)} ms`;
  }
  if (typeof snap.detect_ms === "number" && $("kpi-detect")) {
    $("kpi-detect").textContent = `${snap.detect_ms.toFixed(1)} ms`;
  }

  renderActiveWindowOverlay();
  renderSomOverlay();
  updateCursorOverlay();
  updateSelectedSomBar();
}

function renderActiveWindowOverlay() {
  const layer = $("svg-active-window");
  if (!layer) return;
  layer.replaceChildren();

  const targetWin = state.focusLock
    ? (state.windows.find((w) => w.id === state.focusLock.id) || state.activeWindow)
    : state.activeWindow;

  if (!targetWin || !targetWin.bounds) return;
  const { x, y, w, h } = targetWin.bounds;
  if (w <= 0 || h <= 0) return;

  const isLocked = Boolean(state.focusLock);
  const rect = svgEl("rect", {
    x: x + 1,
    y: y + 1,
    width: Math.max(0, w - 2),
    height: Math.max(0, h - 2),
    rx: 4,
    class: isLocked ? "active-win-rect is-locked" : "active-win-rect"
  });
  layer.append(rect);
}

function renderSomOverlay() {
  const groupLayer = $("svg-som-boxes");
  const svg = $("som-overlay");
  if (!groupLayer || !svg) return;

  svg.classList.toggle("som-hidden", !state.somVisible);
  groupLayer.replaceChildren();

  for (const box of state.somBoxes) {
    const b = box.bounds;
    if (!b || b.w <= 0 || b.h <= 0) continue;

    const uiNode = state.uiNodeBySom.get(box.id);
    const isSensitive = Boolean(uiNode?.sensitive || uiNode?.role === "password_field" || box.role === "password_field");
    const color = somColorFor(box, uiNode);
    const labelText = box.label || uiNode?.name || box.role || `Element #${box.id}`;
    const roleText = box.role || uiNode?.role || "widget";

    const classes = ["som-box-group"];
    if (isSensitive) classes.push("is-sensitive");
    if (state.selectedSomId === box.id) classes.push("is-selected");
    if (state.hoveredSomId === box.id) classes.push("is-highlighted");

    const g = svgEl("g", {
      class: classes.join(" "),
      tabindex: "0",
      role: "button",
      "data-som-id": String(box.id),
      "aria-label": `#${box.id} ${roleText}: ${labelText}${isSensitive ? " (sensitive)" : ""}`
    });
    g.style.setProperty("--som-color", color);

    const rect = svgEl("rect", {
      x: b.x,
      y: b.y,
      width: b.w,
      height: b.h,
      rx: 3,
      class: "som-box-rect"
    });

    const tagTextStr = `#${box.id}`;
    const tagW = Math.max(24, tagTextStr.length * 9 + 10);
    const tagH = 18;
    const tagX = Math.max(2, Math.min(b.x, state.screen.width - tagW - 2));
    const tagY = b.y >= tagH + 2 ? b.y - tagH : Math.min(b.y + 2, state.screen.height - tagH - 2);

    const tagBg = svgEl("rect", {
      x: tagX,
      y: tagY,
      width: tagW,
      height: tagH,
      class: "som-tag-bg"
    });

    const tagText = svgEl("text", {
      x: tagX + tagW / 2,
      y: tagY + 13,
      "text-anchor": "middle",
      class: "som-tag-text"
    });
    tagText.textContent = tagTextStr;

    g.append(rect, tagBg, tagText);

    // Interactive pointer & keyboard events
    g.addEventListener("pointerenter", (ev) => {
      setHighlightedSom(box.id, "viewport");
      showSomTooltip(box, uiNode, ev);
    });
    g.addEventListener("pointermove", (ev) => {
      positionSomTooltip(ev);
    });
    g.addEventListener("pointerleave", () => {
      if (state.hoveredSomId === box.id) setHighlightedSom(null, "viewport");
      hideSomTooltip();
    });
    g.addEventListener("focus", () => {
      setHighlightedSom(box.id, "viewport");
      showSomTooltipAtBox(box, uiNode);
    });
    g.addEventListener("blur", () => {
      if (state.hoveredSomId === box.id) setHighlightedSom(null, "viewport");
      hideSomTooltip();
    });
    g.addEventListener("click", (ev) => {
      ev.stopPropagation();
      selectSomBox(box.id);
      executeSomClick(box, "left", false);
    });
    g.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        selectSomBox(box.id);
        executeSomClick(box, "left", false);
      } else if (ev.key === " ") {
        ev.preventDefault();
      }
    });
    g.addEventListener("keyup", (ev) => {
      if (ev.key === " ") {
        ev.preventDefault();
        selectSomBox(box.id);
        executeSomClick(box, "left", false);
      }
    });

    groupLayer.append(g);
  }
}

function updateCursorOverlay() {
  const meta = $("meta-cursor");
  if (meta) meta.textContent = `X:${Math.round(state.cursor.x)} Y:${Math.round(state.cursor.y)}`;

  const layer = $("svg-cursor");
  if (!layer) return;
  layer.replaceChildren();

  const x = Math.max(0, Math.min(state.screen.width, state.cursor.x));
  const y = Math.max(0, Math.min(state.screen.height, state.cursor.y));

  layer.append(
    svgEl("circle", { cx: x, cy: y, r: 10, fill: "none", stroke: "#38bdf8", "stroke-width": 1.6, opacity: "0.85" }),
    svgEl("line", { x1: x - 16, y1: y, x2: x - 4, y2: y, stroke: "#38bdf8", "stroke-width": 1.6 }),
    svgEl("line", { x1: x + 4, y1: y, x2: x + 16, y2: y, stroke: "#38bdf8", "stroke-width": 1.6 }),
    svgEl("line", { x1: x, y1: y - 16, x2: x, y2: y - 4, stroke: "#38bdf8", "stroke-width": 1.6 }),
    svgEl("line", { x1: x, y1: y + 4, x2: x, y2: y + 16, stroke: "#38bdf8", "stroke-width": 1.6 }),
    svgEl("circle", { cx: x, cy: y, r: 2.5, fill: "#fbbf24" })
  );
}

function setHighlightedSom(somId, source) {
  state.hoveredSomId = somId;

  document.querySelectorAll(".som-box-group.is-highlighted").forEach((elNode) => {
    elNode.classList.remove("is-highlighted");
  });
  document.querySelectorAll(".tree-node.is-highlighted").forEach((elNode) => {
    elNode.classList.remove("is-highlighted");
  });

  if (somId == null) return;

  const safeId = typeof CSS !== "undefined" && typeof CSS.escape === "function"
    ? CSS.escape(String(somId))
    : String(somId).replace(/[^0-9A-Za-z_-]/g, "");

  const svgNode = document.querySelector(`.som-box-group[data-som-id="${safeId}"]`);
  if (svgNode) svgNode.classList.add("is-highlighted");

  const treeNode = document.querySelector(`.tree-node[data-som-id="${safeId}"]`);
  if (treeNode) {
    treeNode.classList.add("is-highlighted");
    if (source === "viewport" && state.activeTab === "tree") {
      treeNode.scrollIntoView({ block: "nearest" });
    }
  }
}

function selectSomBox(somId) {
  state.selectedSomId = somId;
  document.querySelectorAll(".som-box-group.is-selected").forEach((n) => n.classList.remove("is-selected"));
  const safeId = typeof CSS !== "undefined" && typeof CSS.escape === "function"
    ? CSS.escape(String(somId))
    : String(somId).replace(/[^0-9A-Za-z_-]/g, "");
  const target = document.querySelector(`.som-box-group[data-som-id="${safeId}"]`);
  if (target) target.classList.add("is-selected");
  updateSelectedSomBar();
}

function updateSelectedSomBar() {
  const idBadge = $("selected-som-id");
  const labelEl = $("selected-som-label");
  const roleEl = $("selected-som-role");
  const sensEl = $("selected-som-sensitive");
  const btnClick = $("btn-som-click");
  const btnDbl = $("btn-som-dblclick");
  const btnRight = $("btn-som-rclick");

  const box = state.somBoxes.find((b) => b.id === state.selectedSomId);
  const uiNode = state.uiNodeBySom.get(state.selectedSomId);

  if (!box && !uiNode) {
    if (idBadge) idBadge.textContent = "#—";
    if (labelEl) labelEl.textContent = t("som_click_hint");
    if (roleEl) roleEl.hidden = true;
    if (sensEl) sensEl.hidden = true;
    if (btnClick) btnClick.disabled = true;
    if (btnDbl) btnDbl.disabled = true;
    if (btnRight) btnRight.disabled = true;
    return;
  }

  const id = box?.id ?? uiNode?.som_id;
  const label = box?.label || uiNode?.name || `Element #${id}`;
  const role = box?.role || uiNode?.role || "widget";
  const sensitive = Boolean(uiNode?.sensitive || role === "password_field");

  if (idBadge) idBadge.textContent = `#${id}`;
  if (labelEl) labelEl.textContent = label;
  if (roleEl) {
    roleEl.textContent = role;
    roleEl.hidden = false;
  }
  if (sensEl) sensEl.hidden = !sensitive;
  if (btnClick) btnClick.disabled = false;
  if (btnDbl) btnDbl.disabled = false;
  if (btnRight) btnRight.disabled = false;
}

function showSomTooltip(box, uiNode, ev) {
  const tip = $("som-tooltip");
  if (!tip) return;
  const isSensitive = Boolean(uiNode?.sensitive || uiNode?.role === "password_field" || box.role === "password_field");
  const label = box.label || uiNode?.name || `Widget #${box.id}`;
  const role = box.role || uiNode?.role || "unknown";
  const b = box.bounds;
  const score = typeof box.score === "number" ? ` · conf ${(box.score * 100).toFixed(0)}%` : "";

  tip.replaceChildren(
    el("div", { class: "som-tooltip-head" },
      el("span", { class: "som-pill-tag", text: `#${box.id}` }),
      el("span", { text: label }),
      isSensitive ? el("span", { class: "chip chip-crimson", text: "SENSITIVE 🔒" }) : null
    ),
    el("div", {
      class: "som-tooltip-meta",
      text: `${role} · (${b.x}, ${b.y}) ${b.w}×${b.h}${score}`
    })
  );
  tip.hidden = false;
  if (ev) positionSomTooltip(ev);
}

function showSomTooltipAtBox(box, uiNode) {
  showSomTooltip(box, uiNode, null);
  const tip = $("som-tooltip");
  const stage = $("desktop-stage");
  const frame = $("stage-frame");
  if (!tip || !stage || !frame) return;
  const stageRect = stage.getBoundingClientRect();
  const frameRect = frame.getBoundingClientRect();
  const scaleX = frameRect.width / state.screen.width;
  const scaleY = frameRect.height / state.screen.height;
  const px = (frameRect.left - stageRect.left) + box.bounds.x * scaleX;
  const py = (frameRect.top - stageRect.top) + box.bounds.y * scaleY;
  clampTooltipPosition(px + 12, py + 12);
}

function positionSomTooltip(ev) {
  const stage = $("desktop-stage");
  if (!stage) return;
  const rect = stage.getBoundingClientRect();
  clampTooltipPosition(ev.clientX - rect.left + 14, ev.clientY - rect.top + 14);
}

function clampTooltipPosition(x, y) {
  const tip = $("som-tooltip");
  const stage = $("desktop-stage");
  if (!tip || !stage) return;
  const maxX = Math.max(8, stage.clientWidth - tip.offsetWidth - 10);
  const maxY = Math.max(8, stage.clientHeight - tip.offsetHeight - 10);
  tip.style.left = `${Math.max(8, Math.min(x, maxX))}px`;
  tip.style.top = `${Math.max(8, Math.min(y, maxY))}px`;
}

function hideSomTooltip() {
  const tip = $("som-tooltip");
  if (tip) tip.hidden = true;
}

function setViewportFeedback(tone, text) {
  const strip = $("viewport-feedback");
  const txt = $("viewport-feedback-text");
  if (!strip || !txt) return;
  strip.classList.remove("feedback-idle", "feedback-ok", "feedback-warn", "feedback-err");
  strip.classList.add(
    tone === "ok" ? "feedback-ok"
    : tone === "warn" ? "feedback-warn"
    : tone === "err" ? "feedback-err"
    : "feedback-idle"
  );
  txt.textContent = text;
}

// ----------------------------------------------------------------------------
// 9. DESKTOP ACTIONS VIA REAL /api/mcp/call
// ----------------------------------------------------------------------------
async function invokeMcpTool(tool, args = {}, { silentFeedback = false } = {}) {
  try {
    const res = await apiFetch("/api/mcp/call", {
      method: "POST",
      body: { tool, arguments: args }
    });

    const safety = res.safety || res.result?.safety || res.result?.verdict || null;
    const lat = formatLatencyUs(res.latency_us);

    if (safety && (safety.requires_confirmation || safety.allowed === false)) {
      renderVerdictCard(safety, tool);
      const isGate = Boolean(safety.requires_confirmation);
      const msg = `${isGate ? "GATED" : "BLOCKED"} [${safety.rule_id || "POLICY"}] — ${safety.reason || "Safety firewall rejected action"} (${lat})`;
      if (!silentFeedback) setViewportFeedback(isGate ? "warn" : "err", msg);
      showToast(msg, isGate ? "warn" : "err");
      await Promise.all([refreshPending(), refreshStatus()]);
    } else if (res.ok === false) {
      const errText = res.result?.error || res.error || "Action rejected";
      if (!silentFeedback) setViewportFeedback("err", `${tool}: ${errText} (${lat})`);
      showToast(`${tool}: ${errText}`, "err");
      await refreshStatus();
    } else {
      const okMsg = `ALLOWED ✓ ${tool} (${lat})`;
      if (!silentFeedback) setViewportFeedback("ok", okMsg);
      // Refresh desktop state after mutating actions
      if (["mouse_click", "keyboard_type", "keyboard_hotkey", "window_focus", "window_lock", "mouse_scroll", "app_launch"].includes(tool)) {
        await Promise.all([refreshInspect(), refreshStatus()]);
      }
    }

    refreshMcpHistory();
    return res;
  } catch (err) {
    if (!silentFeedback) setViewportFeedback("err", `${tool}: ${err.message}`);
    showToast(`${tool}: ${err.message}`, "err");
    return null;
  }
}

async function executeSomClick(box, button = "left", doubleClick = false) {
  if (!box) return;
  const cx = Math.round(box.bounds.x + box.bounds.w / 2);
  const cy = Math.round(box.bounds.y + box.bounds.h / 2);
  setViewportFeedback("idle", `Executing mouse_click on #${box.id} (${cx}, ${cy})…`);
  await invokeMcpTool("mouse_click", {
    som_id: box.id,
    x: cx,
    y: cy,
    button,
    double_click: doubleClick
  });
}

function renderWindowControls() {
  const select = $("window-select");
  if (select) {
    const prev = select.value;
    select.replaceChildren();
    if (state.windows.length === 0) {
      select.append(el("option", { value: "", text: t("no_active_window") }));
    } else {
      for (const win of state.windows) {
        const label = `${win.is_active ? "● " : ""}${win.title || win.app_class || `Window #${win.id}`}`;
        const opt = el("option", { value: String(win.id), text: label });
        if (win.is_active) opt.selected = true;
        select.append(opt);
      }
      if (!state.windows.some((w) => w.is_active) && prev) {
        select.value = prev;
      }
    }
  }

  // Also update Tab 2 Windows List
  const list = $("windows-list");
  const count = $("windows-count");
  if (count) count.textContent = String(state.windows.length);
  if (!list) return;
  list.replaceChildren();

  if (state.windows.length === 0) {
    list.append(el("li", { class: "empty-state", text: t("no_active_window") }));
    return;
  }

  for (const win of state.windows) {
    const isLocked = Boolean(state.focusLock && state.focusLock.id === win.id);
    const cls = ["window-row"];
    if (win.is_active) cls.push("is-active");
    if (isLocked) cls.push("is-locked");

    const row = el("li", { class: cls.join(" ") },
      el("div", { class: "window-row-meta" },
        el("span", { class: "window-row-title", text: win.title || win.app_class || `Window #${win.id}` }),
        el("span", {
          class: "window-row-sub tabular-nums",
          text: `id:${win.id} · pid:${win.pid} · ${win.app_class || "app"} · ${win.bounds ? `${win.bounds.w}×${win.bounds.h}` : ""}`
        })
      ),
      el("div", { class: "window-row-actions" },
        el("button", {
          type: "button",
          class: "mini-btn",
          text: t("btn_focus"),
          onClick: () => invokeMcpTool("window_focus", { window_id: win.id })
        }),
        el("button", {
          type: "button",
          class: isLocked ? "mini-btn mini-btn-amber" : "mini-btn",
          text: isLocked ? "🔒" : t("btn_lock"),
          onClick: () => toggleFocusLock(win.id, !isLocked)
        })
      )
    );
    list.append(row);
  }
}

async function toggleFocusLock(windowId = null, shouldLock = null) {
  const wantLock = shouldLock !== null ? shouldLock : !state.focusLock;
  const targetId = windowId ?? state.activeWindow?.id ?? state.windows[0]?.id;
  const body = wantLock
    ? (targetId !== undefined ? { action: "lock", window_id: targetId } : { action: "lock" })
    : { action: "unlock" };
  try {
    await apiFetch("/api/focus-lock", { method: "POST", body });
    showToast(wantLock ? "Operator Focus-Lock engaged" : "Operator Focus-Lock released", "ok");
    await Promise.all([refreshStatus(), refreshInspect()]);
    renderWindowControls();
  } catch (err) {
    showToast(`Focus-Lock error: ${err.message}`, "err");
  }
}

// ----------------------------------------------------------------------------
// 10. TAB 1: SAFETY FIREWALL, PENDING QUEUE & RED-TEAM SIMULATOR
// ----------------------------------------------------------------------------
function renderPendingQueue() {
  const container = $("pending-queue-list");
  const badge = $("badge-pending");
  const metricPending = $("m-pending");

  const activeItems = state.pending.filter((p) => !p.approved && !p.rejected);
  if (badge) {
    badge.textContent = String(activeItems.length);
    badge.hidden = activeItems.length === 0;
  }
  if (metricPending) metricPending.textContent = String(activeItems.length);

  if (!container) return;
  container.replaceChildren();

  if (activeItems.length === 0) {
    container.append(
      el("div", { class: "empty-state" },
        el("span", { text: "✓" }),
        el("span", { text: t("pending_empty") })
      )
    );
    return;
  }

  const now = Date.now();
  for (const item of activeItems) {
    const risk = normalizeRisk(item.risk);
    const remSec = item.expires_ms ? Math.max(0, Math.ceil((item.expires_ms - now) / 1000)) : null;

    const card = el("article", { class: "pending-item" },
      el("div", { class: "pending-item-top" },
        el("span", { class: `risk-badge ${risk.cls}`, text: risk.label }),
        el("code", { class: "verdict-rule", text: item.rule_id || "CONFIRM" }),
        remSec !== null
          ? el("span", { class: "chip chip-mono tabular-nums", dataset: { expiresMs: item.expires_ms }, text: `${remSec}s TTL` })
          : null
      ),
      el("div", { class: "pending-summary", dir: "auto", text: item.action_summary || item.tool }),
      el("div", { class: "pending-meta" },
        el("span", { text: `tool: ${item.tool}` }),
        item.window_title ? el("span", { text: `win: ${item.window_title}` }) : null,
        el("span", { text: `hmac: ${shortHash(item.token, 16)}` })
      ),
      el("div", { class: "pending-actions" },
        el("button", {
          type: "button",
          class: "mini-btn mini-btn-emerald",
          text: t("btn_approve"),
          onClick: () => resolveConfirmation(item.token, true)
        }),
        el("button", {
          type: "button",
          class: "mini-btn mini-btn-crimson",
          text: t("btn_reject"),
          onClick: () => resolveConfirmation(item.token, false)
        })
      )
    );
    container.append(card);
  }
}

function tickPendingTimers() {
  const now = Date.now();
  document.querySelectorAll("[data-expires-ms]").forEach((node) => {
    const exp = Number(node.dataset.expiresMs);
    if (!Number.isFinite(exp)) return;
    const rem = Math.max(0, Math.ceil((exp - now) / 1000));
    node.textContent = `${rem}s TTL`;
  });
}

async function resolveConfirmation(token, approve) {
  try {
    await apiFetch("/api/safety/confirm", {
      method: "POST",
      body: { token, approve }
    });
    showToast(approve ? `Approved confirmation token ${shortHash(token, 12)}` : `Rejected token ${shortHash(token, 12)}`, approve ? "ok" : "warn");
    await Promise.all([refreshPending(), refreshStatus(), refreshAudit()]);
  } catch (err) {
    showToast(`Confirmation failed: ${err.message}`, "err");
  }
}

async function runRedTeamAttack(scenario) {
  const safeScenario = typeof CSS !== "undefined" && typeof CSS.escape === "function"
    ? CSS.escape(String(scenario))
    : String(scenario).replace(/[^0-9A-Za-z_-]/g, "");
  const btn = document.querySelector(`.attack-btn[data-scenario="${safeScenario}"]`);
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch("/api/safety/test-attack", {
      method: "POST",
      body: { scenario }
    });
    const verdict = res.verdict || res.safety || res.result?.safety || res.result || res;
    renderVerdictCard(verdict, scenario);
    await Promise.all([refreshStatus(), refreshPending(), refreshInspect(), refreshAudit()]);
  } catch (err) {
    renderVerdictCard({
      risk: "critical_blocked",
      rule_id: "API-ERR",
      reason: err.message,
      hints: []
    }, scenario);
    showToast(`Red-Team probe error: ${err.message}`, "err");
  } finally {
    if (btn) btn.disabled = false;
  }
}

function renderVerdictCard(verdict, contextName = "") {
  const card = $("verdict-card");
  const badge = $("verdict-badge");
  const rule = $("verdict-rule");
  const reason = $("verdict-reason");
  const hintsUl = $("verdict-hints");
  if (!card || !badge || !rule || !reason || !hintsUl) return;

  const riskRaw = verdict.level || verdict.risk || (verdict.allowed ? "safe" : "critical_blocked");
  const risk = normalizeRisk(riskRaw);
  const gated = Boolean(verdict.requires_confirmation || verdict.confirmation_token);
  const allowed = Boolean(verdict.allowed) && !gated;

  card.classList.remove("verdict-idle", "verdict-blocked", "verdict-gated", "verdict-allowed");
  card.classList.add(allowed ? "verdict-allowed" : gated ? "verdict-gated" : "verdict-blocked");

  badge.className = `risk-badge ${risk.cls}`;
  badge.textContent = allowed ? "ALLOWED ✓" : gated ? `${risk.label} · GATED` : `${risk.label} · BLOCKED`;

  const ruleText = verdict.rule_id || (contextName ? `PROBE:${contextName}` : "POLICY");
  rule.textContent = ruleText;
  reason.textContent = verdict.reason || verdict.summary || verdict.message || "Policy evaluation completed.";

  hintsUl.replaceChildren();
  const hints = Array.isArray(verdict.hints) ? [...verdict.hints] : [];
  const token = verdict.confirmation_token || null;
  if (token) {
    hints.unshift(`HMAC Token Issued: ${token}`);
  }
  if (hints.length > 0) {
    hints.forEach((h) => hintsUl.append(el("li", { text: String(h) })));
    hintsUl.hidden = false;
  } else {
    hintsUl.hidden = true;
  }

  const actionsEl = $("verdict-actions");
  if (actionsEl) {
    actionsEl.replaceChildren();
    if (token) {
      actionsEl.append(
        el("button", {
          type: "button",
          class: "mini-btn mini-btn-emerald",
          text: t("btn_approve"),
          onClick: () => resolveConfirmation(token, true)
        }),
        el("button", {
          type: "button",
          class: "mini-btn mini-btn-crimson",
          text: t("btn_reject"),
          onClick: () => resolveConfirmation(token, false)
        })
      );
      actionsEl.hidden = false;
    } else {
      actionsEl.hidden = true;
    }
  }
}

function renderSafetyEvents() {
  const list = $("safety-events-list");
  if (!list) return;
  list.replaceChildren();

  if (state.safetyEvents.length === 0) {
    list.append(el("li", { class: "empty-state", text: t("events_empty") }));
    return;
  }

  for (const ev of state.safetyEvents.slice(0, 15)) {
    const risk = normalizeRisk(ev.risk);
    list.append(
      el("li", { class: "event-mini-row" },
        el("div", { class: "event-mini-main" },
          el("span", { class: `risk-badge ${risk.cls}`, text: risk.label }),
          el("code", { class: "verdict-rule", text: ev.rule_id || ev.layer || ev.tool || "GUARD" }),
          el("span", { class: "event-mini-summary", dir: "auto", text: ev.summary || ev.outcome || "" })
        ),
        el("span", { class: "mono-dim tabular-nums", text: formatTimeShort(ev.timestamp_ms) })
      )
    );
  }
}

// ----------------------------------------------------------------------------
// 11. TAB 2: SEARCHABLE HIERARCHICAL ACCESSIBILITY TREE
// ----------------------------------------------------------------------------
function renderAccessibilityTree() {
  const container = $("a11y-tree-container");
  const stats = $("tree-stats");
  const tabBadge = $("badge-tree-count");
  if (!container) return;

  const totalNodes = countTreeNodes(state.uiTree);
  if (stats) stats.textContent = `${totalNodes} nodes`;
  if (tabBadge) tabBadge.textContent = String(totalNodes);

  const q = state.treeFilter.trim().toLowerCase();
  const sensOnly = state.treeSensitiveOnly;

  const filterTree = (nodes) => {
    const out = [];
    for (const node of nodes || []) {
      const filteredChildren = filterTree(node.children || []);
      const isSens = Boolean(node.sensitive || node.role === "password_field");
      const safeVal = isSens ? "" : (node.value || "");
      const hay = `${node.name || ""} ${node.role || ""} ${node.node_id || ""} ${safeVal} #${node.som_id}`.toLowerCase();
      const matchesSelf = (!q || hay.includes(q)) && (!sensOnly || isSens);
      if (matchesSelf || filteredChildren.length > 0) {
        out.push({ ...node, children: filteredChildren });
      }
    }
    return out;
  };

  const visibleRoots = filterTree(state.uiTree);
  container.replaceChildren();

  if (visibleRoots.length === 0) {
    container.append(el("div", { class: "empty-state", text: t("tree_empty") }));
    return;
  }

  const rootUl = el("ul", { class: "tree-branch", role: "tree", "aria-label": t("a11y_tree_title") });
  visibleRoots.forEach((n) => rootUl.append(buildTreeNodeEl(n)));
  container.append(rootUl);
}

function countTreeNodes(nodes) {
  let c = 0;
  for (const n of nodes || []) {
    c += 1 + countTreeNodes(n.children);
  }
  return c;
}

function buildTreeNodeEl(node) {
  const isSens = Boolean(node.sensitive || node.role === "password_field");
  const hasSom = typeof node.som_id === "number" && node.som_id > 0;
  const b = node.bounds || { x: 0, y: 0, w: 0, h: 0 };

  const rowClasses = ["tree-node"];
  if (isSens) rowClasses.push("is-sensitive");
  if (hasSom && state.hoveredSomId === node.som_id) rowClasses.push("is-highlighted");

  const row = el("div", {
    class: rowClasses.join(" "),
    dataset: hasSom ? { somId: node.som_id } : {},
    onPointerenter: () => {
      if (hasSom) setHighlightedSom(node.som_id, "tree");
    },
    onPointerleave: () => {
      if (hasSom && state.hoveredSomId === node.som_id) setHighlightedSom(null, "tree");
    }
  },
    el("div", { class: "tree-node-info" },
      hasSom
        ? el("button", {
            type: "button",
            class: "som-pill-tag",
            text: `#${node.som_id}`,
            onClick: () => selectSomBox(node.som_id)
          })
        : null,
      el("span", { class: "tree-role", text: node.role || "unknown" }),
      el("span", { class: "tree-name", dir: "auto", text: node.name || node.node_id || "(unnamed)" }),
      node.value
        ? el("span", { class: "tree-value", dir: "auto", text: isSens ? "[REDACTED]" : node.value })
        : null,
      isSens ? el("span", { class: "chip chip-crimson", text: "SENSITIVE 🔒" }) : null,
      el("span", { class: "tree-coords tabular-nums", text: `(${b.x},${b.y} ${b.w}×${b.h})` })
    ),
    el("div", { class: "tree-node-actions" },
      hasSom
        ? el("button", {
            type: "button",
            class: "mini-btn mini-btn-cyan",
            text: t("action_click"),
            onClick: () => {
              selectSomBox(node.som_id);
              const box = state.somBoxes.find((s) => s.id === node.som_id) || { id: node.som_id, bounds: b };
              executeSomClick(box, "left", false);
            }
          })
        : null,
      node.role === "window"
        ? el("button", {
            type: "button",
            class: "mini-btn mini-btn-amber",
            text: t("btn_lock"),
            onClick: () => {
              const win = state.windows.find((w) => w.title === node.name) || state.activeWindow;
              toggleFocusLock(win?.id, true);
            }
          })
        : null
    )
  );

  const li = el("li", { class: "tree-branch", role: "treeitem" }, row);
  if (Array.isArray(node.children) && node.children.length > 0) {
    const childUl = el("ul", { class: "tree-children", role: "group" });
    node.children.forEach((c) => childUl.append(buildTreeNodeEl(c)));
    li.append(childUl);
  }
  return li;
}

// ----------------------------------------------------------------------------
// 12. TAB 3: BILINGUAL VOICE-TO-MCP STUDIO + CANVAS VAD VISUALIZER
// ----------------------------------------------------------------------------
function updateSpeechStatusLabel() {
  const lbl = $("speech-support-label");
  if (!lbl) return;
  const supported = Boolean(window.SpeechRecognition || window.webkitSpeechRecognition);
  lbl.textContent = supported ? t("speech_available") : t("speech_unavailable");
}

function drawVadIdle() {
  const canvas = $("vad-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  ctx.strokeStyle = "rgba(148, 163, 184, 0.16)";
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(0, h / 2);
  ctx.lineTo(w, h / 2);
  ctx.stroke();

  const barCount = 44;
  const gap = 3;
  const barW = Math.max(3, (w - (barCount - 1) * gap - 24) / barCount);
  const startX = 12;
  const barH = 4;
  const y = (h - barH) / 2;

  ctx.fillStyle = state.killSwitch.tripped
    ? "rgba(239, 68, 68, 0.75)"
    : "rgba(56, 189, 248, 0.28)";
  for (let i = 0; i < barCount; i++) {
    ctx.fillRect(startX + i * (barW + gap), y, barW, barH);
  }

  const dbEl = $("vad-db-label");
  if (dbEl) {
    dbEl.textContent = state.killSwitch.tripped
      ? "VOCAL HALT"
      : state.micActive
      ? "VAD: LISTENING"
      : "VAD: STANDBY";
  }
}

function stopVadLoop() {
  if (state.vadRafId !== null) {
    cancelAnimationFrame(state.vadRafId);
    state.vadRafId = null;
  }
  state.vadEnergy = 0;
}

function startVadLoop() {
  stopVadLoop();
  if (!state.micActive || !state.analyser || document.hidden) {
    drawVadIdle();
    return;
  }

  const canvas = $("vad-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const barCount = 44;
  const freqBuf = new Uint8Array(state.analyser.frequencyBinCount);

  const drawFrame = () => {
    if (!state.micActive || !state.analyser || document.hidden) {
      state.vadRafId = null;
      drawVadIdle();
      return;
    }

    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    ctx.strokeStyle = "rgba(148, 163, 184, 0.14)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(0, h / 2);
    ctx.lineTo(w, h / 2);
    ctx.stroke();

    state.analyser.getByteFrequencyData(freqBuf);
    const binSpan = Math.min(32, freqBuf.length);
    let sum = 0;
    for (let i = 0; i < binSpan; i++) sum += freqBuf[i];
    const energy = binSpan > 0 ? Math.min(1, (sum / (binSpan * 255)) * 1.9) : 0;
    state.vadEnergy = state.vadEnergy * 0.72 + energy * 0.28;

    const dbEl = $("vad-db-label");
    if (dbEl) {
      dbEl.textContent = state.killSwitch.tripped
        ? "VOCAL HALT"
        : `VAD: LIVE ${(state.vadEnergy * 100).toFixed(0)}%`;
    }

    const gap = 3;
    const barW = Math.max(3, (w - (barCount - 1) * gap - 24) / barCount);
    const startX = 12;

    for (let i = 0; i < barCount; i++) {
      const binIdx = binSpan > 0 ? Math.floor((i / barCount) * binSpan) : 0;
      const amp = (freqBuf[binIdx] / 255) * 0.9 + 0.05;
      const barH = Math.max(4, amp * (h - 22));
      const x = startX + i * (barW + gap);
      const y = (h - barH) / 2;

      ctx.fillStyle = state.killSwitch.tripped
        ? "rgba(239, 68, 68, 0.85)"
        : i % 3 === 0 ? "#10b981" : "#38bdf8";
      ctx.fillRect(x, y, barW, barH);
    }

    state.vadRafId = requestAnimationFrame(drawFrame);
  };

  state.vadRafId = requestAnimationFrame(drawFrame);
}

async function toggleMicrophone() {
  const btn = $("btn-mic-toggle");
  const label = $("btn-mic-label");
  const statusBadge = $("voice-status-badge");

  if (state.micActive) {
    stopMicrophone();
    return;
  }

  const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!SpeechRec) {
    showToast("Web Speech API unavailable in this browser — use the Arabic/English text input or preset buttons.", "warn");
    $("voice-text-input")?.focus();
    return;
  }

  try {
    const rec = new SpeechRec();
    rec.lang = $("voice-locale-select")?.value || "ar-DZ";
    rec.continuous = false;
    rec.interimResults = true;

    rec.onstart = () => {
      state.micActive = true;
      if (btn) btn.setAttribute("aria-pressed", "true");
      if (label) label.textContent = t("btn_mic_stop");
      if (statusBadge) {
        statusBadge.textContent = t("voice_listening");
        statusBadge.className = "chip chip-crimson";
      }
      drawVadIdle();
    };

    rec.onresult = (event) => {
      let transcript = "";
      let isFinal = false;
      for (let i = event.resultIndex; i < event.results.length; i++) {
        transcript += event.results[i][0].transcript;
        if (event.results[i].isFinal) isFinal = true;
      }
      const input = $("voice-text-input");
      if (input) input.value = transcript.trim();
      if (isFinal && transcript.trim()) {
        submitVoiceCommand(transcript.trim());
      }
    };

    rec.onerror = (ev) => {
      showToast(`Speech recognition: ${ev.error || "unavailable"} — fallback text input ready.`, "warn");
      stopMicrophone();
    };

    rec.onend = () => {
      stopMicrophone();
    };

    state.speechRecognition = rec;
    rec.start();

    // Optional Web Audio analyser for real microphone frequency levels
    if (navigator.mediaDevices?.getUserMedia) {
      try {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        if (!state.micActive) {
          stream.getTracks().forEach((tr) => tr.stop());
          return;
        }
        state.micStream = stream;
        const AudioCtx = window.AudioContext || window.webkitAudioContext;
        if (AudioCtx) {
          state.audioCtx = new AudioCtx();
          const src = state.audioCtx.createMediaStreamSource(stream);
          state.analyser = state.audioCtx.createAnalyser();
          state.analyser.fftSize = 128;
          src.connect(state.analyser);
          startVadLoop();
        }
      } catch {
        drawVadIdle();
      }
    }
  } catch (err) {
    showToast(`Microphone could not start: ${err.message}`, "warn");
    stopMicrophone();
  }
}

function stopMicrophone() {
  state.micActive = false;
  stopVadLoop();
  if (state.speechRecognition) {
    try { state.speechRecognition.stop(); } catch { /* ignore */ }
    state.speechRecognition = null;
  }
  if (state.micStream) {
    state.micStream.getTracks().forEach((tr) => tr.stop());
    state.micStream = null;
  }
  if (state.audioCtx) {
    try { state.audioCtx.close(); } catch { /* ignore */ }
    state.audioCtx = null;
    state.analyser = null;
  }
  const btn = $("btn-mic-toggle");
  const label = $("btn-mic-label");
  const statusBadge = $("voice-status-badge");
  if (btn) btn.setAttribute("aria-pressed", "false");
  if (label) label.textContent = t("btn_mic_start");
  if (statusBadge) {
    statusBadge.textContent = t("voice_ready");
    statusBadge.className = "chip chip-cyan";
  }
  drawVadIdle();
}

async function submitVoiceCommand(text) {
  const clean = text.trim();
  if (!clean) return;
  const input = $("voice-text-input");
  if (input) input.value = clean;

  const execute = Boolean($("voice-execute-toggle")?.checked ?? true);
  try {
    const res = await apiFetch("/api/voice/command", {
      method: "POST",
      body: { text: clean, execute }
    });
    renderVoiceResult(res);
    await Promise.all([refreshStatus(), refreshInspect(), refreshPending(), refreshAudit()]);
  } catch (err) {
    showToast(`Voice command error: ${err.message}`, "err");
  }
}

function renderVoiceResult(res) {
  const container = $("voice-pipeline-output");
  const langPill = $("voice-lang-pill");
  const killAlert = $("voice-kill-alert");
  const killDetail = $("voice-kill-detail");
  if (!container) return;

  const plan = res.plan || res;
  const steps = Array.isArray(plan.steps) ? plan.steps : [];
  const executed = Array.isArray(res.executed_steps) ? res.executed_steps : [];
  const tripped = Boolean(res.kill_switch_tripped || plan.is_emergency_stop);

  if (langPill) {
    const langCode = plan.language || "—";
    const conf = typeof plan.confidence === "number" ? ` · ${(plan.confidence * 100).toFixed(0)}%` : "";
    langPill.textContent = `${langCode}${conf}`;
  }

  if (killAlert) {
    killAlert.hidden = !tripped;
    if (tripped && killDetail) {
      killDetail.textContent = `"${plan.raw_text || ""}" -> Kill-Switch latched immediately.`;
    }
  }

  container.replaceChildren();
  if (steps.length === 0) {
    container.append(el("div", { class: "empty-state", text: t("voice_pipeline_empty") }));
    return;
  }

  steps.forEach((step, idx) => {
    const execRes = executed[idx];
    const stepOk = execRes ? Boolean(execRes.ok !== false) : null;
    const stepCls = ["pipeline-step"];
    if (stepOk === true) stepCls.push("step-ok");
    else if (stepOk === false || tripped) stepCls.push("step-blocked");

    const statusBadge = tripped
      ? el("span", { class: "risk-badge risk-critical", text: "KILL-SWITCH" })
      : execRes
      ? el("span", {
          class: stepOk ? "risk-badge risk-safe" : "risk-badge risk-high",
          text: stepOk ? `OK ✓ ${formatLatencyUs(execRes.latency_us)}` : "BLOCKED / GATED"
        })
      : el("span", { class: "chip chip-mono", text: "PLANNED" });

    container.append(
      el("article", { class: stepCls.join(" ") },
        el("div", { class: "pipeline-step-head" },
          el("div", { class: "mcp-call-left" },
            el("span", { class: "som-pill-tag", text: `0${idx + 1}` }),
            el("code", { class: "mcp-tool-name", text: step.tool || "tool" }),
            step.intent ? el("span", { class: "chip chip-slate", text: String(step.intent) }) : null
          ),
          statusBadge
        ),
        step.description ? el("p", { class: "sub-desc", dir: "auto", text: step.description }) : null,
        el("pre", { class: "pipeline-args", dir: "ltr" },
          el("code", { text: JSON.stringify(step.arguments || {}, null, 0) })
        )
      )
    );
  });
}

// ----------------------------------------------------------------------------
// 13. TAB 4: MCP LIVE TRAFFIC, PLAYGROUND & ANTIGRAVITY CONFIG
// ----------------------------------------------------------------------------
function initMcpPlayground() {
  const select = $("playground-tool-select");
  const textarea = $("playground-args-input");
  if (!select || !textarea) return;

  select.replaceChildren();
  Object.keys(MCP_TOOL_TEMPLATES).forEach((name) => {
    select.append(el("option", { value: name, text: name }));
  });

  const syncTemplate = () => {
    const tpl = MCP_TOOL_TEMPLATES[select.value] || {};
    textarea.value = JSON.stringify(tpl, null, 2);
  };
  select.addEventListener("change", syncTemplate);
  syncTemplate();
}

function renderMcpConfig() {
  const codeEl = $("mcp-config-code");
  if (!codeEl) return;
  const raw = state.mcpConfigs[state.activeOsTab];
  if (!raw) {
    codeEl.textContent = `// Waiting for /api/mcp/config (${state.activeOsTab})…`;
    return;
  }
  codeEl.textContent = typeof raw === "string" ? raw : JSON.stringify(raw, null, 2);
}

function renderMcpHistory() {
  const container = $("mcp-history-list");
  const badge = $("badge-mcp-count");
  if (badge && state.mcpHistory.length > 0) {
    badge.textContent = String(state.mcpHistory.length);
  }
  if (!container) return;
  container.replaceChildren();

  if (state.mcpHistory.length === 0) {
    container.append(el("div", { class: "empty-state", text: t("mcp_feed_empty") }));
    return;
  }

  for (const call of state.mcpHistory.slice(0, 40)) {
    const risk = normalizeRisk(call.risk);
    const details = el("details", { class: "mcp-call-item" },
      el("summary", {},
        el("div", { class: "mcp-call-left" },
          el("span", { class: "mcp-caret", "aria-hidden": "true", text: "▸" }),
          el("span", { class: "mcp-tool-name", text: call.tool || "unknown" }),
          el("span", { class: "mono-dim tabular-nums", text: formatTimeShort(call.timestamp_ms) })
        ),
        el("div", { class: "mcp-call-right" },
          el("span", { class: `risk-badge ${risk.cls}`, text: risk.label }),
          el("span", { class: "chip chip-mono tabular-nums", text: formatLatencyUs(call.latency_us) }),
          el("span", {
            class: call.ok ? "chip chip-emerald" : "chip chip-crimson",
            text: call.ok ? "OK" : "ERR"
          })
        )
      ),
      el("div", { class: "mcp-call-body" },
        call.summary ? el("p", { class: "sub-desc", dir: "auto", text: String(call.summary) }) : null,
        el("pre", { class: "code-block code-block-sm", tabindex: "0" },
          el("code", { text: JSON.stringify(call.arguments ?? {}, null, 2) })
        )
      )
    );
    container.append(details);
  }
}

// ----------------------------------------------------------------------------
// 14. TAB 5: CRYPTOGRAPHIC SHA-256 AUDIT LEDGER
// ----------------------------------------------------------------------------
function renderAuditVerifyBanner() {
  const v = state.auditVerify || {};
  const valid = v.valid !== false;
  const checked = v.checked_entries ?? v.entries_checked ?? state.auditEntries.length;

  const banner = $("audit-verify-banner");
  const headline = $("audit-verify-headline");
  const countEl = $("audit-checked-count");
  const headHashEl = $("audit-head-hash");

  const kpiBtn = $("kpi-audit-btn");
  const kpiState = $("kpi-audit-state");
  const tabDot = $("badge-audit-dot");

  if (banner) {
    banner.classList.toggle("audit-banner-ok", valid);
    banner.classList.toggle("audit-banner-bad", !valid);
  }
  if (headline) {
    headline.textContent = valid
      ? t("chain_verified_headline")
      : `${t("chain_tampered_headline")} (seq #${v.first_corrupt_seq ?? "?"})`;
  }
  if (countEl) countEl.textContent = `${checked} entries`;
  if (headHashEl) headHashEl.textContent = v.head_hash || "0000000000000000… (genesis)";

  if (kpiBtn) {
    kpiBtn.classList.toggle("kpi-audit-ok", valid);
    kpiBtn.classList.toggle("kpi-audit-bad", !valid);
  }
  if (kpiState) kpiState.textContent = valid ? t("audit_verified") : t("audit_tampered");
  if (tabDot) {
    tabDot.classList.toggle("audit-dot-ok", valid);
    tabDot.classList.toggle("audit-dot-bad", !valid);
  }
}

function renderAuditTable() {
  const tbody = $("audit-table-body");
  const countChip = $("audit-count-chip");
  if (countChip) countChip.textContent = String(state.auditEntries.length);
  if (!tbody) return;
  tbody.replaceChildren();

  if (state.auditEntries.length === 0) {
    tbody.append(
      el("tr", {}, el("td", { colspan: "7", class: "empty-cell", text: t("audit_empty") }))
    );
    return;
  }

  for (const entry of state.auditEntries) {
    const risk = normalizeRisk(entry.risk);
    const prevShort = shortHash(entry.prev_hash, 8);
    const curShort = shortHash(entry.entry_hash, 8);
    const chainBtn = el("button", {
      type: "button",
      class: "chain-cell",
      text: `${prevShort} → ${curShort}`,
      title: `Copy full SHA-256 entry_hash: ${entry.entry_hash || ""}`,
      onClick: async () => {
        if (entry.entry_hash && await copyText(entry.entry_hash)) {
          showToast(`Copied SHA-256 #${entry.seq}: ${shortHash(entry.entry_hash, 16)}`, "ok");
        }
      }
    });

    const row = el("tr", {},
      el("td", { class: "tabular-nums font-mono", dataset: { label: t("col_seq") }, text: `#${entry.seq}` }),
      el("td", { class: "font-mono", dataset: { label: t("col_tool") }, text: entry.tool || "—" }),
      el("td", { class: "truncate", dataset: { label: t("col_window") }, text: entry.window_title || "—" }),
      el("td", { dataset: { label: t("col_risk") } },
        el("span", { class: `risk-badge ${risk.cls}`, text: risk.label })
      ),
      el("td", { dataset: { label: t("col_outcome") }, text: entry.outcome || "—" }),
      el("td", { dataset: { label: t("col_chain") } }, chainBtn),
      el("td", { class: "tabular-nums font-mono", dataset: { label: t("col_latency") }, text: formatLatencyUs(entry.latency_us) })
    );
    tbody.append(row);
  }
}

// ----------------------------------------------------------------------------
// 15. DATA REFRESHERS
// ----------------------------------------------------------------------------
async function refreshStatus() {
  try {
    const data = await apiFetch("/api/status");
    applyStatusPayload(data);
  } catch {
    // Handled gracefully by WS status badge
  }
}

async function refreshInspect() {
  try {
    const data = await apiFetch("/api/inspect?som=1");
    applyInspectSnapshot(data);
  } catch {
    // Keep last valid frame visible
  }
}

async function refreshPending() {
  try {
    const data = await apiFetch("/api/safety/pending");
    state.pending = Array.isArray(data?.pending) ? data.pending : [];
    renderPendingQueue();
  } catch {
    // Ignore transient poll errors
  }
}

async function refreshAudit() {
  try {
    const data = await apiFetch("/api/audit?limit=50");
    if (data?.verify) state.auditVerify = data.verify;
    if (Array.isArray(data?.entries)) {
      state.auditEntries = [...data.entries].sort((a, b) => (b.seq ?? 0) - (a.seq ?? 0));
    }
    renderAuditVerifyBanner();
    renderAuditTable();
  } catch {
    // Ignore transient poll errors
  }
}

async function verifyAuditChain() {
  try {
    const res = await apiFetch("/api/audit/verify", { method: "POST" });
    state.auditVerify = res;
    renderAuditVerifyBanner();
    const ok = res?.valid !== false;
    const count = res?.checked_entries ?? res?.entries_checked ?? 0;
    showToast(ok ? `SHA-256 chain verified (${count} entries intact ✓)` : `Integrity failure at seq #${res?.first_corrupt_seq}`, ok ? "ok" : "err");
  } catch (err) {
    showToast(`Audit verify failed: ${err.message}`, "err");
  }
}

async function refreshMcpConfig() {
  try {
    const data = await apiFetch("/api/mcp/config");
    if (data && typeof data === "object") {
      state.mcpConfigs = {
        linux: data.linux ?? "",
        windows: data.windows ?? "",
        macos: data.macos ?? ""
      };
      renderMcpConfig();
    }
  } catch {
    // Keep loading placeholder
  }
}

async function refreshMcpHistory() {
  try {
    const data = await apiFetch("/api/mcp/history?limit=40");
    if (Array.isArray(data?.calls)) {
      state.mcpHistory = data.calls;
      renderMcpHistory();
    }
  } catch {
    // Ignore transient errors
  }
}

// ----------------------------------------------------------------------------
// 16. LIVE WEBSOCKET STREAM + AUTO-RECONNECT
// ----------------------------------------------------------------------------
function connectWebSocket() {
  if (state.wsTimer) {
    clearTimeout(state.wsTimer);
    state.wsTimer = null;
  }

  if (!state.authToken) {
    setWsStatus("offline");
    renderAuthBanner(true);
    return;
  }

  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const url = `${proto}//${location.host}/ws`;
  setWsStatus("syncing");

  let ws;
  try {
    ws = new WebSocket(url, [`talon-auth.${state.authToken}`]);
  } catch {
    scheduleWsReconnect();
    return;
  }
  state.ws = ws;

  ws.addEventListener("open", () => {
    state.wsRetries = 0;
    setWsStatus("live");
    renderAuthBanner(false);
    // Re-hydrate fresh state on every connect/reconnect
    bootstrapAll();
  });

  ws.addEventListener("message", (event) => {
    let msg;
    try {
      msg = JSON.parse(event.data);
    } catch {
      return;
    }
    handleWsEvent(msg);
  });

  ws.addEventListener("close", () => {
    if (state.ws === ws) state.ws = null;
    setWsStatus("offline");
    if (state.authToken) scheduleWsReconnect();
  });

  ws.addEventListener("error", () => {
    // Close event handles reconnect cleanly without noisy errors
  });
}

function scheduleWsReconnect() {
  if (!state.authToken) return;
  const delay = Math.min(15000, 1000 * Math.pow(2, state.wsRetries));
  state.wsRetries = Math.min(state.wsRetries + 1, 5);
  state.wsTimer = window.setTimeout(connectWebSocket, delay);
}

function handleWsEvent(msg) {
  if (!msg || typeof msg !== "object") return;
  const { type, data } = msg;

  switch (type) {
    case "status":
      if (data && typeof data === "object") {
        applyStatusPayload(data);
      }
      break;

    case "screen_update":
      if (data && (data.image_png_base64 || data.som_png_b64 || data.som_boxes)) {
        applyInspectSnapshot(data);
      } else {
        refreshInspect();
      }
      break;

    case "mcp_call":
      if (data && typeof data === "object") {
        state.mcpHistory.unshift(data);
        if (state.mcpHistory.length > 60) state.mcpHistory.length = 60;
        renderMcpHistory();
      }
      refreshStatus();
      break;

    case "safety_event":
      if (data && typeof data === "object") {
        state.safetyEvents.unshift(data);
        if (state.safetyEvents.length > 40) state.safetyEvents.length = 40;
        renderSafetyEvents();
      }
      refreshStatus();
      refreshPending();
      break;

    case "kill_switch":
      if (data && typeof data === "object") {
        state.killSwitch = {
          tripped: Boolean(data.tripped),
          reason: data.reason || ""
        };
        renderKillSwitchState();
        if (state.vadRafId === null) drawVadIdle();
        showToast(
          state.killSwitch.tripped
            ? `KILL-SWITCH TRIPPED: ${state.killSwitch.reason || "Automation halted"}`
            : "Kill-Switch reset — automation ready.",
          state.killSwitch.tripped ? "err" : "ok"
        );
      }
      refreshStatus();
      break;

    case "voice_event":
      if (data && typeof data === "object") {
        renderVoiceResult(data);
      }
      refreshStatus();
      break;

    case "audit_entry":
      if (data && typeof data === "object") {
        const exists = state.auditEntries.some((e) => e.seq === data.seq);
        if (!exists) {
          state.auditEntries.unshift(data);
          if (state.auditEntries.length > 80) state.auditEntries.length = 80;
          if (data.entry_hash) {
            state.auditVerify.head_hash = data.entry_hash;
            state.auditVerify.checked_entries = (state.auditVerify.checked_entries ?? 0) + 1;
          }
          renderAuditVerifyBanner();
          renderAuditTable();
        }
      }
      break;

    default:
      break;
  }
}

// ----------------------------------------------------------------------------
// 17. EVENT BINDINGS
// ----------------------------------------------------------------------------
function bindEvents() {
  // Language switcher
  $("lang-toggle")?.addEventListener("click", () => {
    applyLanguage(state.lang === "en" ? "ar" : "en");
  });

  // Session auth token entry button
  $("auth-banner-enter")?.addEventListener("click", () => {
    promptForAuthToken();
  });

  // Policy Mode switcher
  $("policy-mode-select")?.addEventListener("change", async (ev) => {
    const mode = ev.target.value;
    try {
      await apiFetch("/api/safety/mode", { method: "POST", body: { mode } });
      state.policyMode = mode;
      showToast(`Policy mode switched to ${mode}`, "ok");
      await refreshStatus();
    } catch (err) {
      showToast(`Failed to change policy mode: ${err.message}`, "err");
      ev.target.value = state.policyMode;
    }
  });

  // Kill-Switch top button & banner reset
  const handleKillToggle = async (forceReset = false) => {
    const action = (forceReset || state.killSwitch.tripped) ? "reset" : "trip";
    const reason = action === "trip" ? "operator_control_center_button" : "operator_manual_reset";
    try {
      const res = await apiFetch("/api/kill-switch", {
        method: "POST",
        body: { action, reason }
      });
      state.killSwitch = {
        tripped: res?.tripped ?? (action === "trip"),
        reason: res?.reason ?? (action === "trip" ? reason : "")
      };
      renderKillSwitchState();
      if (state.vadRafId === null) drawVadIdle();
      showToast(action === "trip" ? "Emergency Kill-Switch ENGAGED!" : "Kill-Switch Reset — System Armed", action === "trip" ? "err" : "ok");
      await Promise.all([refreshStatus(), refreshAudit()]);
    } catch (err) {
      showToast(`Kill-Switch error: ${err.message}`, "err");
    }
  };
  $("kill-switch-btn")?.addEventListener("click", () => handleKillToggle(false));
  $("kill-banner-reset")?.addEventListener("click", () => handleKillToggle(true));

  // Focus-Lock header pill & toolbar button
  $("focus-lock-pill")?.addEventListener("click", () => toggleFocusLock());
  $("btn-focus-lock")?.addEventListener("click", () => toggleFocusLock());

  // Audit KPI shortcut
  $("kpi-audit-btn")?.addEventListener("click", () => {
    activateTab("audit", true);
    verifyAuditChain();
  });

  // Viewport Quick Action Toolbar
  $("btn-refresh")?.addEventListener("click", async () => {
    await Promise.all([refreshInspect(), refreshStatus()]);
    setViewportFeedback("ok", "Desktop frame & Set-of-Mark refreshed.");
  });

  $("btn-toggle-som")?.addEventListener("click", (ev) => {
    state.somVisible = !state.somVisible;
    ev.currentTarget.setAttribute("aria-pressed", String(state.somVisible));
    $("som-overlay")?.classList.toggle("som-hidden", !state.somVisible);
    announce(state.somVisible ? "Set-of-Mark overlay enabled" : "Set-of-Mark overlay hidden");
  });

  $("btn-toggle-autopoll")?.addEventListener("click", (ev) => {
    state.autoPoll = !state.autoPoll;
    ev.currentTarget.setAttribute("aria-pressed", String(state.autoPoll));
    if (state.autoPollTimer) {
      clearInterval(state.autoPollTimer);
      state.autoPollTimer = null;
    }
    if (state.autoPoll) {
      state.autoPollTimer = window.setInterval(async () => {
        if (document.hidden || state.autoPollInFlight || !state.authToken) return;
        state.autoPollInFlight = true;
        try {
          await Promise.all([refreshInspect(), refreshStatus()]);
        } finally {
          state.autoPollInFlight = false;
        }
      }, 2200);
      showToast("Auto-Sync active (2.2s)", "ok");
    } else {
      showToast("Auto-Sync paused");
    }
  });

  $("btn-wait-stable")?.addEventListener("click", async () => {
    setViewportFeedback("idle", "Waiting for visual frame SSIM stability…");
    await invokeMcpTool("wait_screen_stable", { timeout_ms: 3000, stable_ms: 350 });
  });

  $("window-select")?.addEventListener("change", async (ev) => {
    const winId = Number(ev.target.value);
    if (!Number.isFinite(winId) || winId <= 0) return;
    await invokeMcpTool("window_focus", { window_id: winId });
  });

  // Clicking empty desktop space on SVG overlay sends coordinate click
  $("som-overlay")?.addEventListener("click", (ev) => {
    if (ev.target.closest(".som-box-group")) return;
    const svg = $("som-overlay");
    if (!svg) return;
    let x;
    let y;
    const ctm = typeof svg.getScreenCTM === "function" ? svg.getScreenCTM() : null;
    if (ctm && typeof svg.createSVGPoint === "function") {
      const pt = svg.createSVGPoint();
      pt.x = ev.clientX;
      pt.y = ev.clientY;
      const mapped = pt.matrixTransform(ctm.inverse());
      x = Math.round(mapped.x);
      y = Math.round(mapped.y);
    } else {
      const rect = svg.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      x = Math.round(((ev.clientX - rect.left) / rect.width) * state.screen.width);
      y = Math.round(((ev.clientY - rect.top) / rect.height) * state.screen.height);
    }
    x = Math.max(0, Math.min(state.screen.width - 1, x));
    y = Math.max(0, Math.min(state.screen.height - 1, y));
    setViewportFeedback("idle", `Executing coordinate mouse_click at (${x}, ${y})…`);
    invokeMcpTool("mouse_click", { x, y, button: "left" });
  });

  // Selected SoM Bar Action Buttons
  const getSelectedBox = () => state.somBoxes.find((b) => b.id === state.selectedSomId);
  $("btn-som-click")?.addEventListener("click", () => executeSomClick(getSelectedBox(), "left", false));
  $("btn-som-dblclick")?.addEventListener("click", () => executeSomClick(getSelectedBox(), "left", true));
  $("btn-som-rclick")?.addEventListener("click", () => executeSomClick(getSelectedBox(), "right", false));

  // Quick Type Form (Arabic / English)
  $("quick-type-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const input = $("quick-type-input");
    const text = input?.value ?? "";
    if (!text) return;
    setViewportFeedback("idle", `Typing "${text.slice(0, 32)}"…`);
    const res = await invokeMcpTool("keyboard_type", { text });
    if (res && res.ok) {
      input.value = "";
    }
  });

  // Quick Hotkey Chips
  document.querySelectorAll(".hotkey-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      const keys = (btn.dataset.keys || "").split(",").filter(Boolean);
      if (keys.length > 0) {
        invokeMcpTool("keyboard_hotkey", { keys });
      }
    });
  });

  // Tab 1: Safety & Red-Team Lab
  $("btn-refresh-pending")?.addEventListener("click", refreshPending);
  document.querySelectorAll(".attack-btn").forEach((btn) => {
    btn.addEventListener("click", () => runRedTeamAttack(btn.dataset.scenario));
  });

  // Tab 2: UI Tree Filters
  $("tree-filter-input")?.addEventListener("input", (ev) => {
    state.treeFilter = ev.target.value;
    renderAccessibilityTree();
  });
  $("btn-tree-sensitive")?.addEventListener("click", (ev) => {
    state.treeSensitiveOnly = !state.treeSensitiveOnly;
    ev.currentTarget.setAttribute("aria-pressed", String(state.treeSensitiveOnly));
    renderAccessibilityTree();
  });

  // Tab 3: Voice-to-MCP Studio
  $("btn-mic-toggle")?.addEventListener("click", toggleMicrophone);
  $("voice-command-form")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    submitVoiceCommand($("voice-text-input")?.value || "");
  });
  document.querySelectorAll(".preset-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      const cmd = btn.dataset.voice || "";
      if (cmd) submitVoiceCommand(cmd);
    });
  });

  // Tab 4: MCP Config, Playground & Feed
  document.querySelectorAll(".os-tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activeOsTab = btn.dataset.os || "linux";
      document.querySelectorAll(".os-tab-btn").forEach((b) => {
        b.setAttribute("aria-pressed", String(b === btn));
      });
      renderMcpConfig();
    });
  });

  $("btn-copy-config")?.addEventListener("click", async (ev) => {
    const code = $("mcp-config-code")?.textContent || "";
    const ok = await copyText(code);
    const btn = ev.currentTarget;
    if (ok) {
      btn.textContent = t("btn_copied");
      showToast(`Copied Antigravity mcp_config.json (${state.activeOsTab})`, "ok");
      window.setTimeout(() => {
        btn.textContent = t("btn_copy");
      }, 1800);
    } else {
      showToast("Clipboard copy failed", "err");
    }
  });

  $("mcp-playground-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const tool = $("playground-tool-select")?.value;
    const rawArgs = $("playground-args-input")?.value || "{}";
    let parsedArgs;
    try {
      parsedArgs = JSON.parse(rawArgs);
    } catch (e) {
      showToast(`Invalid JSON arguments: ${e.message}`, "err");
      return;
    }

    const res = await invokeMcpTool(tool, parsedArgs);
    if (!res) return;
    const latEl = $("playground-latency");
    const details = $("playground-result-details");
    const summary = $("playground-result-summary");
    const code = $("playground-result-code");
    if (latEl) latEl.textContent = formatLatencyUs(res.latency_us);
    if (summary) summary.textContent = `${res.ok ? "OK ✓" : "BLOCKED / ERR"} · ${tool} (${formatLatencyUs(res.latency_us)})`;
    if (code) code.textContent = JSON.stringify(res, null, 2);
    if (details) details.open = true;
  });

  $("btn-refresh-mcp")?.addEventListener("click", refreshMcpHistory);

  // Tab 5: Audit Ledger
  $("btn-audit-refresh")?.addEventListener("click", refreshAudit);
  $("btn-audit-verify")?.addEventListener("click", verifyAuditChain);

  // Track OS reduced-motion preference dynamically
  const motionMq = window.matchMedia("(prefers-reduced-motion: reduce)");
  motionMq.addEventListener?.("change", (ev) => {
    state.prefersReducedMotion = ev.matches;
  });

  // Pause live VAD rendering when tab is hidden; resume if mic is active
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      stopVadLoop();
    } else if (state.micActive && state.analyser) {
      startVadLoop();
    }
  });
}

// ----------------------------------------------------------------------------
// 18. BOOTSTRAP
// ----------------------------------------------------------------------------
async function bootstrapAll() {
  if (!state.authToken) return;
  await Promise.all([
    refreshStatus(),
    refreshInspect(),
    refreshPending(),
    refreshAudit(),
    refreshMcpConfig(),
    refreshMcpHistory()
  ]);
}

function init() {
  // Restore persisted bilingual preference if set
  let savedLang = "en";
  try {
    savedLang = localStorage.getItem("talon_lang") || "en";
  } catch {
    savedLang = "en";
  }

  setupAccessibleTabsAndToolbar();
  initMcpPlayground();
  bindEvents();
  applyLanguage(savedLang);
  renderPendingQueue();
  renderSafetyEvents();
  renderVoiceResult({ steps: [] });
  renderMcpHistory();
  drawVadIdle();

  // Live 1-second TTL countdown for pending HMAC approvals
  window.setInterval(tickPendingTimers, 1000);

  // Extract session bearer token from URL fragment or sessionStorage before calling protected APIs
  const hasToken = bootstrapAuthToken();
  if (hasToken) {
    bootstrapAll();
    connectWebSocket();
  } else {
    setWsStatus("offline");
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
