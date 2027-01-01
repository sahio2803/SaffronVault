import { initializeApp, deleteApp } from "https://www.gstatic.com/firebasejs/11.6.1/firebase-app.js";
import {
  getAuth, signInWithEmailAndPassword, createUserWithEmailAndPassword, updatePassword, signOut
} from "https://www.gstatic.com/firebasejs/11.6.1/firebase-auth.js";
import {
  initializeFirestore, memoryLocalCache, collection, doc, setDoc, updateDoc, deleteDoc, getDoc, getDocs, onSnapshot, query, where, runTransaction
} from "https://www.gstatic.com/firebasejs/11.6.1/firebase-firestore.js";

const THIRTY_DAYS_MS = (window.TRASH_RETENTION_DAYS || 30) * 24 * 60 * 60 * 1000;
const AUTH_DOMAIN_SUFFIX = window.VAULT_AUTH_DOMAIN || "saffronvault.local";
const MAX_ATTEMPTS = window.MAX_LOGIN_ATTEMPTS || 5;
const LOCKOUT_MS = window.LOCKOUT_DURATION_MS || (15 * 60 * 1000);
const PASSWORD_HISTORY_LIMIT = window.PASSWORD_HISTORY_LIMIT || 5;
const EXPIRY_ALERT_WINDOW_DAYS = window.EXPIRY_ALERT_WINDOW_DAYS || 30;
const APP_VERSION = "v4.1.4"; // <- ONLY place to bump when releasing
window.VAULT_VERSION = APP_VERSION;

/** Returns an empty EmailJS/alert configuration object. */
function createEmptyAlertConfig() {
  return { alertEmail: "", emailjsServiceId: "", emailjsTemplateId: "", emailjsPublicKey: "" };
}
/** Maps a handle/user ID to the synthetic auth email used by Firebase Auth. */
function userIdToAuthEmail(uid) {
  const clean = String(uid || "").trim().toLowerCase();
  if (!clean) return "";
  return clean.includes("@") ? clean : `${clean}@${AUTH_DOMAIN_SUFFIX}`;
}
/** Extracts the user handle from a Firebase Auth email. */
function authEmailToUserId(email) {
  const clean = String(email || "").trim().toLowerCase();
  return clean.includes("@") ? clean.split("@")[0] : clean;
}

const memoryStorage = {};
function safeLocalGet(key, fallback) {
  try {
    const raw = window.localStorage.getItem(key);
    return raw ? JSON.parse(raw) : (key in memoryStorage ? memoryStorage[key] : fallback);
  } catch {
    return key in memoryStorage ? memoryStorage[key] : fallback;
  }
}
function safeLocalSet(key, val) {
  memoryStorage[key] = val;
  try { window.localStorage.setItem(key, JSON.stringify(val)); } catch {}
}
function safeLocalRemove(key) {
  delete memoryStorage[key];
  try { window.localStorage.removeItem(key); } catch {}
}
safeLocalRemove("sv_alert_email_cfg_v1");
safeLocalRemove("sv_items_v3");

const STORAGE_KEYS = {
  USERS: "sv_users_v3",
  ITEMS: "sv_items_v3",
  DELTAS: "sv_deltas_v3",
  CLOUD_CFG: "sv_firebase_cfg_v3",
  LOCKOUTS: "sv_login_lockouts_v1",
  ALERTS_LOG: "sv_security_alerts_v1",
  IDLE_MIN: "sv_idle_lock_min_v1",
  SHIELD: "sv_privacy_shield_v1"
};
const TRANSFER_REDEEMED_KEY = "sv_redeemed_transfers_v1";
const redeemedTransferCodes = new Set(safeLocalGet(TRANSFER_REDEEMED_KEY, []));
const issuedTransferCodes = new Map();
/** Builds a 5-minute single-use transfer envelope (`tr_*`) for a vault entry. */
function createOneTimeTransferPayload(item) {
  const codeId = `tr_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const envelope = {
    v: 1,
    ns: state.ns,
    codeId,
    itemId: item.id,
    ownerId: item.ownerId,
    exp: Date.now() + 5 * 60 * 1000,
    oneTime: true
  };
  issuedTransferCodes.set(codeId, envelope);
  return { codeId, raw: JSON.stringify(envelope) };
}
/** Records a `codeId` in local replay storage; returns false if already used. */
function markTransferRedeemed(codeId) {
  if (!codeId || redeemedTransferCodes.has(codeId)) return false;
  redeemedTransferCodes.add(codeId);
  safeLocalSet(TRANSFER_REDEEMED_KEY, Array.from(redeemedTransferCodes).slice(-300));
  return true;
}
const savedIdleMin = Number(safeLocalGet(STORAGE_KEYS.IDLE_MIN, window.DEFAULT_IDLE_LOCK_MINUTES || 5));
const MAX_DECRYPTION_CACHE = 250;
const decryptionCache = new Map();
function setDecryptionCache(key, val) {
  if (decryptionCache.size >= MAX_DECRYPTION_CACHE) {
    const oldestKey = decryptionCache.keys().next().value;
    if (oldestKey !== undefined) decryptionCache.delete(oldestKey);
  }
  decryptionCache.set(key, val);
}
const hibpResults = new Map();

const state = {
  users: {}, items: {}, rawItems: {}, deltas: [], securityAlerts: [],
  alertConfig: createEmptyAlertConfig(), clientIp: "unknown_ip",
  isLockedOut: false, isVaultLocked: false, isAuthenticating: false,
  lockoutInterval: null, idleTimerInterval: null, totpTickerInterval: null,
  lastTotpWindow: -1, lastActivityAt: Date.now(),
  idleTimeoutMin: Number.isFinite(savedIdleMin) && savedIdleMin >= 0 ? savedIdleMin : 5,
  privacyShield: Boolean(safeLocalGet(STORAGE_KEYS.SHIELD, false)),
  currentUser: null, vaultEncryptionSecret: null, sharedVaultKey: null, pending2FAUser: null, temp2FASecret: null,
  filterType: "all", healthSubFilter: "all", activeTag: "", searchQuery: "",
  arrangeMode: false, draggedCardId: null,
  adminUserFilter: "all", adminStatusFilter: "all", passMode: "default",
  cloudEnabled: false, firebaseApp: null, auth: null, db: null, unsubs: [],
  lastCloudError: "None", ns: window.VAULT_NAMESPACE || "saffron-vault-prod"
};

// --- PRIVACY SHIELD (TRAVEL MODE) ---
function syncPrivacyShieldUI() {
  const on = state.privacyShield;
  ["header-shield-btn", "dock-shield-btn"].forEach(id => {
    document.getElementById(id)?.classList.toggle("shield-active-btn", on);
  });
}

function togglePrivacyShield(forceVal = null) {
  state.privacyShield = typeof forceVal === "boolean" ? forceVal : !state.privacyShield;
  safeLocalSet(STORAGE_KEYS.SHIELD, state.privacyShield);
  syncPrivacyShieldUI();
  refreshAllViews();
  showToast(state.privacyShield ? "Privacy Shield ON — sensitive entries hidden" : "Privacy Shield OFF", "info");
}

["header-shield-btn", "dock-shield-btn"].forEach(id => {
  document.getElementById(id).addEventListener("click", () => togglePrivacyShield());
});
document.getElementById("disable-shield-banner-btn").addEventListener("click", () => togglePrivacyShield(false));

// --- IDLE AUTO-LOCK & QUICK LOCK ---
function syncIdleSettingsUI() {
  const sel = document.getElementById("idle-timeout-select");
  const badge = document.getElementById("idle-status-badge");
  if (sel) sel.value = String(state.idleTimeoutMin);
  if (badge) badge.textContent = state.idleTimeoutMin > 0 ? `${state.idleTimeoutMin} min` : "Off";
  updateIdleCountdownBadge();
}

function updateIdleCountdownBadge() {
  const el = document.getElementById("dock-idle-countdown");
  if (!el) return;
  if (!state.currentUser || state.isVaultLocked || state.idleTimeoutMin <= 0) {
    el.textContent = state.idleTimeoutMin <= 0 ? "OFF" : "LOCKED";
    return;
  }
  const remMs = Math.max(0, (state.idleTimeoutMin * 60000) - (Date.now() - state.lastActivityAt));
  const m = Math.floor(remMs / 60000);
  const s = Math.floor((remMs % 60000) / 1000);
  el.textContent = `${m}:${String(s).padStart(2, "0")}`;
}

function stopIdleWatcher() {
  if (state.idleTimerInterval) { clearInterval(state.idleTimerInterval); state.idleTimerInterval = null; }
}
function resetIdleActivity() {
  if (!state.currentUser || state.isVaultLocked) return;
  state.lastActivityAt = Date.now();
}
function startIdleWatcher() {
  stopIdleWatcher();
  state.lastActivityAt = Date.now();
  updateIdleCountdownBadge();
  state.idleTimerInterval = setInterval(() => {
    if (!state.currentUser || state.isVaultLocked) return;
    updateIdleCountdownBadge();
    if (state.idleTimeoutMin > 0 && (Date.now() - state.lastActivityAt) >= state.idleTimeoutMin * 60000) {
      lockVault("Idle Timeout");
    }
  }, 1000);
}
/** Clears in-memory secrets/cache, stops active QR camera, and shows the lock screen. */
function lockVault(reason = "Quick Lock") {
  if (!state.currentUser || state.isVaultLocked) return;
  state.isVaultLocked = true;
  state.vaultEncryptionSecret = null;
  state.sharedVaultKey = null;
  decryptionCache.clear();
  hibpResults.clear();
  closeQrTransferModal();
  state.items = {};
  safeLocalRemove(STORAGE_KEYS.ITEMS);

  ["vault-grid", "trash-grid", "admin-all-items-grid"].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.innerHTML = "";
  });
  ["entry-modal", "image-lightbox", "cloud-modal", "confirm-modal", "admin-auth-modal", "qr-transfer-modal"].forEach(id => {
    document.getElementById(id)?.classList.add("hidden");
  });

  document.getElementById("lock-screen-user").textContent = `@${state.currentUser.userId}`;
  document.getElementById("lock-screen-reason-badge").textContent = reason;
  document.getElementById("unlock-vault-pass").value = "";
  document.getElementById("unlock-vault-error").classList.add("hidden");
  document.getElementById("lock-screen-modal").classList.remove("hidden");
  updateIdleCountdownBadge();
  setTimeout(() => document.getElementById("unlock-vault-pass").focus(), 40);
  showToast(`Vault locked (${reason})`, "info");
}

let lastActivityThrottle = 0;
["pointerdown", "keydown", "scroll", "touchstart"].forEach(evt => {
  window.addEventListener(evt, () => {
    const now = Date.now();
    if (now - lastActivityThrottle > 1000) {
      lastActivityThrottle = now;
      resetIdleActivity();
    }
  }, { passive: true });
});

document.getElementById("idle-timeout-select").addEventListener("change", (e) => {
  state.idleTimeoutMin = Math.max(0, Number(e.target.value) || 0);
  safeLocalSet(STORAGE_KEYS.IDLE_MIN, state.idleTimeoutMin);
  resetIdleActivity();
  syncIdleSettingsUI();
  showToast(state.idleTimeoutMin > 0 ? `Idle auto-lock set to ${state.idleTimeoutMin} min` : "Idle auto-lock disabled", "success");
});

["header-lock-btn", "dock-lock-btn", "security-quick-lock-btn"].forEach(id => {
  document.getElementById(id).addEventListener("click", () => lockVault("Quick Lock"));
});
document.getElementById("dock-add-btn").addEventListener("click", () => { switchTab("vault"); openEntryModal(null); });
document.getElementById("dock-search-btn").addEventListener("click", () => {
  switchTab("vault");
  document.getElementById("search-input").focus();
  window.scrollTo({ top: 0, behavior: "smooth" });
});
document.getElementById("lock-screen-logout-btn").addEventListener("click", () => {
  document.getElementById("lock-screen-modal").classList.add("hidden");
  document.getElementById("logout-btn").click();
});

document.getElementById("unlock-vault-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!state.currentUser || !state.auth) return;
  const uid = state.currentUser.userId;
  const pass = document.getElementById("unlock-vault-pass").value;
  const errEl = document.getElementById("unlock-vault-error");
  const btn = document.getElementById("unlock-vault-submit-btn");
  errEl.classList.add("hidden");
  btn.disabled = true; btn.textContent = "Unlocking...";
  try {
    await signInWithEmailAndPassword(state.auth, userIdToAuthEmail(uid), pass);
    state.vaultEncryptionSecret = `${uid}:${pass}`;
    if (state.cloudEnabled && state.db) {
      try {
        const keySnap = await getDoc(doc(state.db, "saffron_vault", state.ns, "settings", "shared_vault_key"));
        if (keySnap.exists() && keySnap.data()?.key) state.sharedVaultKey = keySnap.data().key;
      } catch {}
    }
    state.isVaultLocked = false;
    decryptionCache.clear();
    if (state.cloudEnabled && state.db && (!Object.keys(state.rawItems || {}).length || !state.unsubs.length)) {
      await startFirestoreListeners();
    } else {
      state.items = await hydrateItemsMap(state.rawItems);
    }
    document.getElementById("lock-screen-modal").classList.add("hidden");
    document.getElementById("unlock-vault-pass").value = "";
    resetIdleActivity();
    refreshAllViews();
    showToast("Vault unlocked", "success");
  } catch {
    errEl.textContent = "Incorrect password. Try again.";
    errEl.classList.remove("hidden");
    document.getElementById("unlock-vault-pass").value = "";
    document.getElementById("unlock-vault-pass").focus();
  } finally {
    btn.disabled = false; btn.textContent = "Unlock Vault";
  }
});

// --- INSTANT ON-SCREEN QR TRANSFER & WI-FI CONNECT ---
const qrModal = document.getElementById("qr-transfer-modal");
let activeQrPayload = "";
let activeQrCopyValue = "";
let activeQrSensitive = false;
let activeQrRevealed = false;
let pendingQrRenderSpec = null;
function escapeWifiQrField(str = "") {
  return String(str).replace(/([\\;,:"])/g, "\\$1");
}

function buildWifiQrString(item) {
  const sec = ["WPA", "WEP", "nopass"].includes(item.wifiSecurity) ? item.wifiSecurity : "WPA";
  const ssid = escapeWifiQrField(item.wifiSsid || item.title || "");
  const pass = sec === "nopass" ? "" : escapeWifiQrField(item.wifiPassword || "");
  const hidden = item.wifiHidden ? "true" : "false";
  return `WIFI:T:${sec};S:${ssid};P:${pass};H:${hidden};;`;
}

function updateQrPreviewDisplay() {
  const previewEl = document.getElementById("qr-modal-preview");
  const toggleBtn = document.getElementById("qr-toggle-preview-btn");
  if (!previewEl || !toggleBtn) return;
  if (activeQrSensitive) {
    toggleBtn.classList.remove("hidden");
    previewEl.textContent = activeQrRevealed ? activeQrCopyValue : "••••••••••••••••";
    toggleBtn.textContent = activeQrRevealed ? "Hide" : "Show";
  } else {
    toggleBtn.classList.add("hidden");
    previewEl.textContent = activeQrCopyValue;
  }
}
/** Resets QR modal state, stops any active scanner stream, and hides the modal. */
function closeQrTransferModal() {
  activeQrPayload = "";
  activeQrCopyValue = "";
  activeQrSensitive = false;
  activeQrRevealed = false;
  pendingQrRenderSpec = null;
  document.getElementById("qr-shield-gate")?.classList.add("hidden");
  document.getElementById("qr-transfer-canvas")?.parentElement?.classList.remove("hidden");
  const canvasBox = document.getElementById("qr-transfer-canvas");
  if (canvasBox) canvasBox.innerHTML = "";
  const previewEl = document.getElementById("qr-modal-preview");
  if (previewEl) previewEl.textContent = "";
  if (typeof stopQrScanner === "function") stopQrScanner();
  qrModal?.classList.add("hidden");
}
/** Renders a QR payload or gates sensitive items behind `#qr-shield-gate` when Shield is ON. */
function openQrTransferModal({ title, subtitle, qrText, copyText = qrText, sensitive = false }) {
  const text = String(qrText || "").trim();
  if (!text) { showToast("Nothing to encode into QR.", "info"); return; }
  if (text.length > 1400) {
    showToast("Content is too long for a scannable QR code (max 1400 chars).", "error");
    return;
  }

  activeQrPayload = text;
  activeQrCopyValue = String(copyText || text);
  activeQrSensitive = Boolean(sensitive);
  activeQrRevealed = false;

  document.getElementById("qr-modal-title").textContent = title || "QR Transfer";
  document.getElementById("qr-modal-subtitle").textContent = subtitle || "Scan with phone camera";
  const canvasBox = document.getElementById("qr-transfer-canvas");
  const gateBox = document.getElementById("qr-shield-gate");
  canvasBox.innerHTML = "";
  pendingQrRenderSpec = null;

  const renderNow = () => {
    try {
      const level = text.length > 700 && window.QRCode?.CorrectLevel ? window.QRCode.CorrectLevel.L : window.QRCode?.CorrectLevel?.M;
      new QRCode(canvasBox, { text, width: 200, height: 200, correctLevel: level });
      gateBox?.classList.add("hidden");
      canvasBox.parentElement?.classList.remove("hidden");
    } catch {
      showToast("Could not render QR code for this payload.", "error");
    }
  };

  if (state.privacyShield && sensitive) {
    pendingQrRenderSpec = renderNow;
    canvasBox.parentElement?.classList.add("hidden");
    gateBox?.classList.remove("hidden");
  } else {
    renderNow();
  }

  updateQrPreviewDisplay();
  qrModal.classList.remove("hidden");
}

function openItemFieldQr(item, field, noteIdx = -1) {
  if (!item || item._lockedByOtherKey) { showToast("Unlock or decrypt entry first.", "error"); return; }
  if (field === "password" && item.password) {
    openQrTransferModal({ title: item.title, subtitle: "Password QR • Scan to transfer", qrText: item.password, copyText: item.password, sensitive: true });
  } else if (field === "website" && item.website) {
    const href = sanitizeHttpUrl(item.website);
    if (href) openQrTransferModal({ title: item.title, subtitle: "Website Link QR", qrText: href, copyText: href, sensitive: false });
  } else if (field === "wifi" && item.wifiSsid) {
    const qrStr = buildWifiQrString(item);
    openQrTransferModal({
      title: item.wifiSsid,
      subtitle: `Wi-Fi Connect QR (${item.wifiSecurity || "WPA"}) • Point phone camera to join`,
      qrText: qrStr,
      copyText: item.wifiPassword || item.wifiSsid,
      sensitive: Boolean(item.wifiPassword)
    });
  } else if (field === "wifi-pass" && item.wifiPassword) {
    openQrTransferModal({ title: `${item.wifiSsid || item.title}`, subtitle: "Wi-Fi Password QR", qrText: item.wifiPassword, copyText: item.wifiPassword, sensitive: true });
  } else if (field === "maps") {
    const mapsHref = sanitizeHttpUrl(buildGoogleMapsURL(item.address, item.coords));
    if (mapsHref) openQrTransferModal({ title: item.title, subtitle: "Google Maps Pin QR", qrText: mapsHref, copyText: mapsHref, sensitive: false });
  } else if (field === "drive" && item.imageUrl) {
    const safeDrive = sanitizeHttpUrl(item.imageUrl);
    if (safeDrive) openQrTransferModal({ title: item.title, subtitle: "Google Drive Image Link QR", qrText: safeDrive, copyText: safeDrive, sensitive: false });
  } else if (field === "note") {
    const notes = getItemNotesArray(item);
    const chosen = notes[noteIdx] || notes[0];
    if (chosen && chosen.text) {
      openQrTransferModal({ title: `${item.title} (${chosen.label})`, subtitle: "Note / Text QR Transfer", qrText: chosen.text, copyText: chosen.text, sensitive: Boolean(item.sensitive) });
    }
  }
}

document.getElementById("close-qr-modal").addEventListener("click", closeQrTransferModal);
document.getElementById("qr-modal-done-btn").addEventListener("click", closeQrTransferModal);
qrModal.addEventListener("click", (e) => { if (e.target === qrModal) closeQrTransferModal(); });

document.getElementById("qr-toggle-preview-btn").addEventListener("click", () => {
  activeQrRevealed = !activeQrRevealed;
  updateQrPreviewDisplay();
});

document.getElementById("qr-generate-gated-btn")?.addEventListener("click", () => {
  if (typeof pendingQrRenderSpec === "function") {
    pendingQrRenderSpec();
    pendingQrRenderSpec = null;
  }
});

document.getElementById("qr-modal-copy-btn").addEventListener("click", async () => {
  if (activeQrCopyValue) await copyTextToClipboard(activeQrCopyValue);
});

// --- IP & LOGIN REGULATOR ---
async function fetchIpFromEndpoint(url) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 4000);
  try {
    const res = await fetch(url, { signal: controller.signal });
    if (!res.ok) return null;
    const data = await res.json();
    return data && data.ip ? String(data.ip).trim() : null;
  } catch { return null; } finally { clearTimeout(timeoutId); }
}

async function detectClientIP() {
  const badge = document.getElementById("client-ip-badge");
  for (const endpoint of ["https://api.ipify.org?format=json", "https://api64.ipify.org?format=json"]) {
    const detected = await fetchIpFromEndpoint(endpoint);
    if (detected) { state.clientIp = detected; if (badge) badge.textContent = `IP: ${state.clientIp}`; return state.clientIp; }
  }
  state.clientIp = "unknown_ip"; if (badge) badge.textContent = "IP: local"; return state.clientIp;
}

function sanitizeKey(str) { return String(str || "unknown").toLowerCase().replace(/[^a-z0-9_-]/g, "_"); }
function getEffectiveAlertConfig() { return hasAdminPrivileges() ? (state.alertConfig || createEmptyAlertConfig()) : createEmptyAlertConfig(); }

async function fetchLimitBucket(bucketKey) {
  const localMap = safeLocalGet(STORAGE_KEYS.LOCKOUTS, {});
  let localBucket = localMap[bucketKey] || { count: 0, lockedUntil: 0, alertSentForLock: false };
  if (localBucket.lockedUntil && Date.now() >= localBucket.lockedUntil) localBucket = { count: 0, lockedUntil: 0, alertSentForLock: false };
  if (state.cloudEnabled && state.db) {
    try {
      const snap = await getDoc(doc(state.db, "saffron_vault", state.ns, "login_limits", bucketKey));
      if (snap.exists()) {
        let remote = snap.data();
        if (remote.lockedUntil && Date.now() >= remote.lockedUntil) remote = { count: 0, lockedUntil: 0, alertSentForLock: false };
        const merged = { count: Math.max(localBucket.count || 0, remote.count || 0), lockedUntil: Math.max(localBucket.lockedUntil || 0, remote.lockedUntil || 0), alertSentForLock: Boolean(localBucket.alertSentForLock || remote.alertSentForLock) };
        localMap[bucketKey] = merged; safeLocalSet(STORAGE_KEYS.LOCKOUTS, localMap); return merged;
      }
    } catch {}
  }
  return localBucket;
}

async function saveLimitBucket(bucketKey, bucketData) {
  const localMap = safeLocalGet(STORAGE_KEYS.LOCKOUTS, {}); localMap[bucketKey] = bucketData; safeLocalSet(STORAGE_KEYS.LOCKOUTS, localMap);
  if (state.cloudEnabled && state.db) {
    try { await setDoc(doc(state.db, "saffron_vault", state.ns, "login_limits", bucketKey), { count: Number(bucketData.count) || 0, lockedUntil: Number(bucketData.lockedUntil) || 0, alertSentForLock: Boolean(bucketData.alertSentForLock), updatedAt: new Date().toISOString() }); } catch {}
  }
}

async function sendSecurityAlertEmail(alertPayload) {
  const cfg = getEffectiveAlertConfig(), recipient = (cfg.alertEmail || "").trim();
  if (!recipient || !cfg.emailjsServiceId || !cfg.emailjsTemplateId || !cfg.emailjsPublicKey) return false;
  try {
    const res = await fetch("https://api.emailjs.com/api/v1.0/email/send", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ service_id: cfg.emailjsServiceId, template_id: cfg.emailjsTemplateId, user_id: cfg.emailjsPublicKey, template_params: { to_email: recipient, lock_reason: alertPayload.reason, target_user: alertPayload.userId, client_ip: alertPayload.ip, attempt_count: String(alertPayload.attempts), timestamp: alertPayload.timestamp } })
    });
    return res.ok;
  } catch { return false; }
}

async function triggerLockoutAlert(reason, uid, ip, attempts) {
  const cfg = getEffectiveAlertConfig();
  const alertDoc = { id: `alert_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`, timestamp: new Date().toISOString(), reason, userId: uid, ip, attempts: Number(attempts) || MAX_ATTEMPTS, recipientEmail: cfg.alertEmail || "Admin-only Firestore config", emailDelivered: false };
  alertDoc.emailDelivered = await sendSecurityAlertEmail(alertDoc);
  state.securityAlerts.unshift(alertDoc); if (state.securityAlerts.length > 100) state.securityAlerts.length = 100;
  safeLocalSet(STORAGE_KEYS.ALERTS_LOG, state.securityAlerts);
  if (state.cloudEnabled && state.db) { try { await setDoc(doc(state.db, "saffron_vault", state.ns, "security_alerts", alertDoc.id), alertDoc); } catch {} }
}

function syncLoginButtonState() {
  const submitBtn = document.getElementById("login-submit-btn"), totpBtn = document.getElementById("totp-submit-btn");
  if (submitBtn) { submitBtn.disabled = Boolean(state.isLockedOut || state.isAuthenticating); submitBtn.textContent = state.isAuthenticating ? "Authenticating..." : "Unlock Vault"; }
  if (totpBtn) totpBtn.disabled = Boolean(state.isLockedOut);
}

function updateLockoutUI(lockedUntil, reasonText) {
  const banner = document.getElementById("login-lockout-banner"), reasonEl = document.getElementById("login-lockout-reason"), timerPill = document.getElementById("lockout-timer-pill");
  if (state.lockoutInterval) { clearInterval(state.lockoutInterval); state.lockoutInterval = null; }
  if (!lockedUntil || Date.now() >= lockedUntil) { state.isLockedOut = false; banner.classList.add("hidden"); syncLoginButtonState(); return false; }
  state.isLockedOut = true; banner.classList.remove("hidden"); reasonEl.textContent = reasonText; syncLoginButtonState();
  const tick = () => {
    const rem = lockedUntil - Date.now();
    if (rem <= 0) { clearInterval(state.lockoutInterval); state.lockoutInterval = null; state.isLockedOut = false; banner.classList.add("hidden"); syncLoginButtonState(); return; }
    timerPill.textContent = `${String(Math.floor(rem / 60000)).padStart(2, "0")}:${String(Math.floor((rem % 60000) / 1000)).padStart(2, "0")}`;
  };
  tick(); state.lockoutInterval = setInterval(tick, 1000); return true;
}

async function checkActiveLoginLockout(uid) {
  const [userBucket, ipBucket] = await Promise.all([uid ? fetchLimitBucket(`user_${sanitizeKey(uid)}`) : Promise.resolve({ lockedUntil: 0 }), fetchLimitBucket(`ip_${sanitizeKey(state.clientIp)}`)]);
  if (ipBucket.lockedUntil && Date.now() < ipBucket.lockedUntil) { updateLockoutUI(ipBucket.lockedUntil, `5 failed attempts from IP (${state.clientIp}). Locked for 15 minutes.`); return true; }
  if (userBucket.lockedUntil && Date.now() < userBucket.lockedUntil) { updateLockoutUI(userBucket.lockedUntil, `5 failed attempts for "@${uid}". Locked for 15 minutes.`); return true; }
  updateLockoutUI(0, ""); return false;
}

async function recordFailedLoginAttempt(uid) {
  const userKey = `user_${sanitizeKey(uid)}`, ipKey = `ip_${sanitizeKey(state.clientIp)}`;
  const [userBucket, ipBucket] = await Promise.all([fetchLimitBucket(userKey), fetchLimitBucket(ipKey)]);
  userBucket.count = (userBucket.count || 0) + 1; ipBucket.count = (ipBucket.count || 0) + 1;
  let triggeredLockUntil = 0, triggeredReason = "";
  if (ipBucket.count >= MAX_ATTEMPTS) {
    ipBucket.lockedUntil = ipBucket.lockedUntil && Date.now() < ipBucket.lockedUntil ? ipBucket.lockedUntil : Date.now() + LOCKOUT_MS;
    triggeredLockUntil = ipBucket.lockedUntil; triggeredReason = `Same IP (${state.clientIp}) reached ${ipBucket.count} failed attempts`;
    if (!ipBucket.alertSentForLock) { ipBucket.alertSentForLock = true; await triggerLockoutAlert(triggeredReason, uid, state.clientIp, ipBucket.count); }
  }
  if (userBucket.count >= MAX_ATTEMPTS) {
    userBucket.lockedUntil = userBucket.lockedUntil && Date.now() < userBucket.lockedUntil ? userBucket.lockedUntil : Date.now() + LOCKOUT_MS;
    if (!triggeredLockUntil) { triggeredLockUntil = userBucket.lockedUntil; triggeredReason = `User "@${uid}" reached ${userBucket.count} failed attempts`; }
    if (!userBucket.alertSentForLock) { userBucket.alertSentForLock = true; await triggerLockoutAlert(`User "@${uid}" reached ${userBucket.count} failed attempts`, uid, state.clientIp, userBucket.count); }
  }
  await Promise.all([saveLimitBucket(userKey, userBucket), saveLimitBucket(ipKey, ipBucket)]);
  if (triggeredLockUntil) { updateLockoutUI(triggeredLockUntil, `${triggeredReason}. Login locked for 15 minutes.`); return { locked: true, remaining: 0 }; }
  return { locked: false, remaining: Math.max(0, MAX_ATTEMPTS - Math.max(userBucket.count, ipBucket.count)) };
}

async function clearLoginAttemptsForSuccess(uid) {
  const resetState = { count: 0, lockedUntil: 0, alertSentForLock: false };
  await Promise.all([saveLimitBucket(`user_${sanitizeKey(uid)}`, resetState), saveLimitBucket(`ip_${sanitizeKey(state.clientIp)}`, resetState)]);
  updateLockoutUI(0, "");
}

// --- WEB CRYPTO AES-GCM + DECRYPTION CACHE ---
const textEncoder = new TextEncoder(), textDecoder = new TextDecoder();
function bytesToBase64(bytes) { let bin = ""; for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]); return btoa(bin); }
function base64ToBytes(b64) { const bin = atob(b64), out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
/** Derives a non-extractable 256-bit AES-GCM key via PBKDF2-SHA256. */
async function deriveVaultKey(secret, saltBytes) {
  const km = await crypto.subtle.importKey("raw", textEncoder.encode(secret), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt: saltBytes, iterations: 150000, hash: "SHA-256" }, km, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function encryptPayload(plainObj, secret) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveVaultKey(secret, salt);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, textEncoder.encode(JSON.stringify(plainObj)));
  return { v: 1, salt: bytesToBase64(salt), iv: bytesToBase64(iv), ct: bytesToBase64(new Uint8Array(ct)) };
}
async function decryptPayload(encObj, secret) {
  if (!encObj || !encObj.salt || !encObj.iv || !encObj.ct) return null;
  const key = await deriveVaultKey(secret, base64ToBytes(encObj.salt));
  const buf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: base64ToBytes(encObj.iv) }, key, base64ToBytes(encObj.ct));
  return JSON.parse(textDecoder.decode(buf));
}
function getSharedVaultSecret() { return state.sharedVaultKey || `shared:${state.ns}`; }
/** Encrypts sensitive fields into `encryptedSecrets` using shared or private vault key. */
async function encodeVaultRecordForStorage(record, secretOverride = null) {
  const { _lockedByOtherKey: _omit, ...cleanRecord } = record;
  const isShared = cleanRecord.shareMode === "all" || cleanRecord.shareMode === "specific";
  const secret = secretOverride || (isShared ? getSharedVaultSecret() : state.vaultEncryptionSecret);
  if (!secret) return cleanRecord;
  const cipherBundle = await encryptPayload({
    password: cleanRecord.password || "",
    passwordHistory: Array.isArray(cleanRecord.passwordHistory) ? cleanRecord.passwordHistory.slice(0, PASSWORD_HISTORY_LIMIT) : [],
    totpSecret: cleanRecord.totpSecret || "",
    wifiPassword: cleanRecord.wifiPassword || "",
    address: cleanRecord.address || "",
    coords: cleanRecord.coords || "",
    imageUrl: cleanRecord.imageUrl || "",
    notesList: cleanRecord.notesList || [],
    notes: cleanRecord.notes || ""
  }, secret);
  return {
    ...cleanRecord,
    password: "", passwordHistory: [], totpSecret: "", wifiPassword: "", address: "", coords: "", imageUrl: "", notesList: [], notes: "",
    encryptedSecrets: cipherBundle
  };
}

async function decodeVaultRecordFromStorage(rawItem) {
  if (!rawItem || !rawItem.encryptedSecrets) return rawItem;
  const isShared = rawItem.shareMode === "all" || rawItem.shareMode === "specific";
  const legacyShared = `shared:${state.ns}`;
  const secrets = isShared
    ? [state.sharedVaultKey, legacyShared, state.vaultEncryptionSecret].filter(Boolean)
    : [state.vaultEncryptionSecret, state.sharedVaultKey, legacyShared].filter(Boolean);
  if (!secrets.length) return { ...rawItem, _lockedByOtherKey: true, notesList: [{ label: "Locked", text: "Unlock vault to decrypt." }] };

  const cacheKey = `${rawItem.id}|${rawItem.encryptedSecrets.iv}|${rawItem.encryptedSecrets.ct}|${secrets[0]}`;
  const cached = decryptionCache.get(cacheKey);
  if (cached) return { ...rawItem, ...cached };

  for (const secret of secrets) {
    try {
      const dec = await decryptPayload(rawItem.encryptedSecrets, secret);
      if (dec) {
        const payload = {
          _lockedByOtherKey: false,
          password: dec.password || "",
          passwordHistory: Array.isArray(dec.passwordHistory) ? dec.passwordHistory : [],
          totpSecret: dec.totpSecret || "",
          wifiPassword: dec.wifiPassword || "",
          address: dec.address || "",
          coords: dec.coords || "",
          imageUrl: dec.imageUrl || "",
          notesList: Array.isArray(dec.notesList) ? dec.notesList : [],
          notes: dec.notes || ""
        };
        setDecryptionCache(cacheKey, payload);
        return { ...rawItem, ...payload };
      }
    } catch {}
  }
  const lockedPayload = { _lockedByOtherKey: true, notesList: [{ label: isShared ? "Key Sync" : "E2EE", text: isShared ? "Owner needs to re-save shared entry." : "Protected by owner's private vault key." }] };
  setDecryptionCache(cacheKey, lockedPayload);
  return { ...rawItem, ...lockedPayload };
}

async function hydrateItemsMap(rawMap) {
  const entries = Object.entries(rawMap || {});
  const decoded = await Promise.all(entries.map(async ([id, item]) => [id, await decodeVaultRecordFromStorage(item)]));
  return Object.fromEntries(decoded);
}

// --- CLIPBOARD ---
async function copyTextToClipboard(text, targetEl = null) {
  if (!text) return;
  let copied = false;
  try { await navigator.clipboard.writeText(text); copied = true; } catch {
    try {
      const ta = document.createElement("textarea"); ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select(); copied = document["execCommand"]("copy"); document.body.removeChild(ta);
    } catch {}
  }
  if (copied) {
    if (targetEl) { targetEl.classList.add("copied-flash"); setTimeout(() => targetEl.classList.remove("copied-flash"), 450); }
    showToast("Copied to clipboard", "success");
  } else showToast("Unable to copy automatically.", "error");
}

// --- NOTES, TAGS, URL SANITIZER, DRIVE, MAPS, EXPIRY & SHARE HELPERS ---
function getItemNotesArray(item) {
  if (!item) return [];
  if (Array.isArray(item.notesList)) {
    return item.notesList.map((n, idx) => typeof n === "object" && n ? { label: String(n.label || `#${idx + 1}`).trim() || `#${idx + 1}`, text: String(n.text || "") } : { label: `#${idx + 1}`, text: String(n || "") }).filter(n => n.text.trim().length > 0);
  }
  return typeof item.notes === "string" && item.notes.trim().length > 0 ? [{ label: "#1", text: item.notes }] : [];
}

function parseTagsInput(raw = "") {
  const tokens = String(raw).split(/[\s,]+/).map(t => t.trim().replace(/^#+/, "").toLowerCase().replace(/[^a-z0-9_-]/g, "")).filter(Boolean);
  return Array.from(new Set(tokens)).slice(0, 10);
}

function getItemTags(item) {
  if (!item || !Array.isArray(item.tags)) return [];
  return item.tags.map(t => String(t).trim().toLowerCase()).filter(Boolean);
}

function extractGoogleDriveFileId(url = "") {
  for (const re of [/\/file\/d\/([a-zA-Z0-9_-]+)/, /[?&]id=([a-zA-Z0-9_-]+)/, /\/d\/([a-zA-Z0-9_-]+)/, /\/uc\?.*id=([a-zA-Z0-9_-]+)/]) {
    const m = url.trim().match(re); if (m && m[1]) return m[1];
  }
  return null;
}
function resolveImagePreviewURL(rawUrl = "") { const id = extractGoogleDriveFileId(rawUrl); return id ? `https://lh3.googleusercontent.com/d/${id}=w1200` : rawUrl.trim(); }

function sanitizeHttpUrl(raw = "") {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "";
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !/^https?:\/\//i.test(trimmed)) return "";
  try {
    const u = new URL(/^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`);
    return (u.protocol === "https:" || u.protocol === "http:") ? u.href : "";
  } catch {
    return "";
  }
}

function buildGoogleMapsURL(address = "", coords = "") {
  const c = coords.trim(), a = address.trim();
  if (c && /^https?:\/\//i.test(c)) return c;
  if (a && /^https?:\/\//i.test(a)) return a;
  const q = c || a;
  return q ? `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(q)}` : "";
}

function toLocalISODate(dateObj) {
  const y = dateObj.getFullYear();
  const m = String(dateObj.getMonth() + 1).padStart(2, "0");
  const d = String(dateObj.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function getDaysUntilExpiry(dateStr) {
  if (!dateStr || !/^\d{4}-\d{2}-\d{2}$/.test(String(dateStr).trim())) return null;
  const [y, m, d] = String(dateStr).trim().split("-").map(Number);
  const target = new Date(y, m - 1, d);
  if (Number.isNaN(target.getTime())) return null;
  const now = new Date();
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  return Math.round((target - today) / 86400000);
}

function getExpiryAlertInfo(item) {
  const days = getDaysUntilExpiry(item?.expiresOn);
  if (days === null) return null;
  if (days < 0) return { days, urgent: true, label: `Expired (${Math.abs(days)}d ago)`, cls: "bg-red-500/20 text-red-300 border border-red-500/40" };
  if (days === 0) return { days, urgent: true, label: "Expires Today", cls: "bg-red-500/20 text-red-300 border border-red-500/40" };
  if (days === 1) return { days, urgent: true, label: "Expires in 1d", cls: "bg-red-500/20 text-red-300 border border-red-500/40" };
  if (days <= 10) return { days, urgent: true, label: `Expires in ${days}d`, cls: "bg-orange-500/20 text-orange-300 border border-orange-500/40" };
  if (days <= EXPIRY_ALERT_WINDOW_DAYS) return { days, urgent: true, label: `Expires in ${days}d`, cls: "bg-amber-500/20 text-amber-300 border border-amber-500/35" };
  return { days, urgent: false, label: `Renews ${item.expiresOn}`, cls: "bg-zinc-800/80 text-zinc-400 border border-zinc-700/70" };
}

function getShareExpiryMs(item) {
  if (!item || !item.shareExpiresAt) return null;
  const n = typeof item.shareExpiresAt === "number" ? item.shareExpiresAt : Date.parse(item.shareExpiresAt);
  return Number.isFinite(n) ? n : null;
}
function isShareExpired(item) {
  const exp = getShareExpiryMs(item);
  return Boolean(exp && Date.now() >= exp);
}
function formatShareExpiryShort(expMs) {
  const diff = expMs - Date.now();
  if (diff <= 0) return "Expired";
  const mins = Math.ceil(diff / 60000);
  if (mins < 60) return `${mins}m`;
  const hrs = Math.ceil(diff / 3600000);
  if (hrs < 48) return `${hrs}h`;
  return `${Math.ceil(diff / 86400000)}d`;
}

function isRootAdmin(user = state.currentUser) { return Boolean(user && (user.userId === "admin" || user.role === "admin")); }
function isAssignedAdmin(user = state.currentUser) { return Boolean(user && user.role === "subadmin"); }
function hasAdminPrivileges(user = state.currentUser) { return isRootAdmin(user) || isAssignedAdmin(user); }
function isSharedWithUser(item, userId) {
  if (!item || item.ownerId === userId || item.deletedAt) return false;
  if (isShareExpired(item)) return false;
  return item.shareMode === "all" || (item.shareMode === "specific" && Array.isArray(item.sharedWith) && item.sharedWith.includes(userId));
}

// --- PASSWORD HEALTH & ZERO-KNOWLEDGE HIBP K-ANONYMITY ---
function evaluatePasswordScore(pass = "") {
  if (!pass) return 0;
  return (pass.length >= 8) + (pass.length >= 12) + (/[A-Z]/.test(pass) && /[a-z]/.test(pass)) + (/\d/.test(pass)) + (/[^A-Za-z0-9]/.test(pass));
}

function updatePasswordStrengthUI(pass = "") {
  const bar = document.getElementById("pass-strength-bar"), label = document.getElementById("pass-strength-label");
  if (!bar || !label) return;
  if (!pass) { bar.className = "h-full w-0 bg-zinc-600 transition-all duration-200"; label.textContent = "Strength"; label.className = "text-[10px] font-mono text-zinc-500"; return; }
  const score = evaluatePasswordScore(pass);
  if (score <= 2) { bar.className = "h-full w-1/3 bg-red-500 transition-all duration-200"; label.textContent = "Weak"; label.className = "text-[10px] font-mono text-red-400"; }
  else if (score <= 4) { bar.className = "h-full w-2/3 bg-amber-400 transition-all duration-200"; label.textContent = "Good"; label.className = "text-[10px] font-mono text-amber-400"; }
  else { bar.className = "h-full w-full bg-emerald-400 transition-all duration-200"; label.textContent = "Strong"; label.className = "text-[10px] font-mono text-emerald-400"; }
}

function computePasswordHealthMap(activeItems, userId) {
  const ownedCreds = activeItems.filter(i => i.ownerId === userId && i.type === "credential" && i.password && !i._lockedByOtherKey);
  const counts = new Map();
  ownedCreds.forEach(i => counts.set(i.password, (counts.get(i.password) || 0) + 1));

  const map = new Map();
  for (const item of ownedCreds) {
    const weak = evaluatePasswordScore(item.password) <= 2;
    const reused = (counts.get(item.password) || 0) > 1;
    const breachCount = hibpResults.get(item.password) || 0;
    const breached = breachCount > 0;
    if (weak || reused || breached) map.set(item.id, { weak, reused, breached, breachCount });
  }
  return map;
}

async function sha1HexUpper(str) {
  const buf = await crypto.subtle.digest("SHA-1", textEncoder.encode(str));
  return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

async function runHibpBreachScan() {
  if (!state.currentUser || state.isVaultLocked) return;
  const me = state.currentUser.userId;
  const btn = document.getElementById("run-hibp-scan-btn");
  const statusEl = document.getElementById("hibp-scan-status");
  const uniquePasswords = Array.from(new Set(
    Object.values(state.items)
      .filter(i => !i.deletedAt && i.ownerId === me && i.type === "credential" && i.password && !i._lockedByOtherKey)
      .map(i => i.password)
  ));

  if (!uniquePasswords.length) { showToast("No owned passwords to scan.", "info"); return; }

  btn.disabled = true; btn.textContent = "Scanning...";
  statusEl.textContent = `Checking ${uniquePasswords.length} password(s) via k-Anonymity...`;

  try {
    const hashPairs = await Promise.all(uniquePasswords.map(async p => {
      const h = await sha1HexUpper(p);
      return { pass: p, prefix: h.slice(0, 5), suffix: h.slice(5) };
    }));
    const prefixes = Array.from(new Set(hashPairs.map(x => x.prefix)));
    const prefixResponses = new Map();

    await Promise.all(prefixes.map(async prefix => {
      const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { "Add-Padding": "true" } });
      if (!res.ok) throw new Error(`HIBP HTTP ${res.status}`);
      prefixResponses.set(prefix, await res.text());
    }));

    let breachedFound = 0;
    for (const { pass, prefix, suffix } of hashPairs) {
      const body = prefixResponses.get(prefix) || "";
      const match = body.split(/\r?\n/).find(line => line.startsWith(`${suffix}:`));
      const count = match ? (parseInt(match.split(":")[1], 10) || 0) : 0;
      hibpResults.set(pass, count);
      if (count > 0) breachedFound++;
    }

    statusEl.textContent = breachedFound > 0
      ? `Scan done: ${breachedFound} breached password(s) found`
      : `Scan done: 0 breaches across ${uniquePasswords.length} password(s)`;
    showToast(breachedFound > 0 ? `Found ${breachedFound} breached password(s)!` : "All scanned passwords are clean!", breachedFound > 0 ? "error" : "success");
    renderVault();
  } catch {
    statusEl.textContent = "Breach scan failed (network blocked)";
    showToast("Could not reach HIBP API right now.", "error");
  } finally {
    btn.disabled = false; btn.textContent = "Scan Breaches (HIBP)";
  }
}

document.getElementById("run-hibp-scan-btn").addEventListener("click", runHibpBreachScan);

// --- MODALS & TOTP ENGINE ---
function requireAdminActionAuth(actionDescription) {
  return new Promise((resolve) => {
    if (!hasAdminPrivileges()) { showToast("Admin privileges required.", "error"); resolve(false); return; }
    if (isRootAdmin()) { resolve(true); return; }
    const modal = document.getElementById("admin-auth-modal"), label = document.getElementById("admin-auth-action-label"), input = document.getElementById("admin-auth-pass-input"), errEl = document.getElementById("admin-auth-error"), form = document.getElementById("admin-auth-form"), cancelBtn = document.getElementById("admin-auth-cancel-btn");
    label.textContent = `Action: ${actionDescription}`; input.value = ""; errEl.classList.add("hidden"); modal.classList.remove("hidden"); setTimeout(() => input.focus(), 50);
    const cleanup = (ok) => { modal.classList.add("hidden"); form.removeEventListener("submit", onSubmit); cancelBtn.removeEventListener("click", onCancel); resolve(ok); };
    const onSubmit = async (e) => { e.preventDefault(); try { await signInWithEmailAndPassword(state.auth, userIdToAuthEmail(state.currentUser.userId), input.value); cleanup(true); } catch { errEl.classList.remove("hidden"); input.value = ""; input.focus(); } };
    const onCancel = () => cleanup(false);
    form.addEventListener("submit", onSubmit); cancelBtn.addEventListener("click", onCancel);
  });
}

function askConfirmation(title, message, confirmLabel = "Delete Forever") {
  return new Promise((resolve) => {
    const modal = document.getElementById("confirm-modal");
    document.getElementById("confirm-modal-title").textContent = title; document.getElementById("confirm-modal-msg").textContent = message;
    const okBtn = document.getElementById("confirm-ok-btn"), cancelBtn = document.getElementById("confirm-cancel-btn");
    okBtn.textContent = confirmLabel; modal.classList.remove("hidden");
    const cleanup = (r) => { modal.classList.add("hidden"); okBtn.removeEventListener("click", onOk); cancelBtn.removeEventListener("click", onCancel); resolve(r); };
    const onOk = () => cleanup(true), onCancel = () => cleanup(false);
    okBtn.addEventListener("click", onOk); cancelBtn.addEventListener("click", onCancel);
  });
}

const BASE32_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function generateBase32Secret(length = 16) { const arr = new Uint8Array(length); crypto.getRandomValues(arr); return Array.from(arr, b => BASE32_CHARS[b % 32]).join(""); }
function base32ToBytes(base32) {
  const clean = String(base32 || "").toUpperCase().replace(/[^A-Z2-7]/g, ""); let bits = "";
  for (const c of clean) bits += BASE32_CHARS.indexOf(c).toString(2).padStart(5, "0");
  const bytes = []; for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return new Uint8Array(bytes);
}
async function computeTOTP(secret, windowOffset = 0) {
  const keyBytes = base32ToBytes(secret);
  if (!keyBytes.length) return "------";
  const buf = new ArrayBuffer(8); new DataView(buf).setUint32(4, Math.floor(Date.now() / 30000) + windowOffset, false);
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, buf)); const off = sig[sig.length - 1] & 0x0f;
  return ((((sig[off] & 0x7f) << 24) | ((sig[off + 1] & 0xff) << 16) | ((sig[off + 2] & 0xff) << 8) | (sig[off + 3] & 0xff)) % 1000000).toString().padStart(6, "0");
}
async function verifyTOTP(secret, token) {
  if (!/^\d{6}$/.test(token)) return false;
  for (const w of [-1, 0, 1]) if ((await computeTOTP(secret, w)) === token) return true;
  return false;
}

async function refreshVisibleTotpCards(forceRecompute = false) {
  if (!state.currentUser || state.isVaultLocked) return;
  const boxes = document.querySelectorAll("[data-totp-item-id]");
  if (!boxes.length) return;

  const nowSec = Math.floor(Date.now() / 1000);
  const currentWindow = Math.floor(nowSec / 30);
  const remaining = 30 - (nowSec % 30);
  const pct = (remaining / 30) * 100;
  const windowChanged = forceRecompute || currentWindow !== state.lastTotpWindow;
  state.lastTotpWindow = currentWindow;

  await Promise.all(Array.from(boxes).map(async (box) => {
    const item = state.items[box.dataset.totpItemId];
    if (!item || !item.totpSecret) return;
    const codeEl = box.querySelector(".totp-code-display");
    const timerEl = box.querySelector(".totp-secs-display");
    const barEl = box.querySelector(".totp-progress-bar");

    if (windowChanged || !box.dataset.copy) {
      const code = await computeTOTP(item.totpSecret);
      box.dataset.copy = code === "------" ? "" : code;
      if (codeEl) codeEl.textContent = code === "------" ? "Invalid Key" : `${code.slice(0, 3)} ${code.slice(3)}`;
    }
    if (timerEl) timerEl.textContent = `${remaining}s`;
    if (barEl) {
      barEl.style.width = `${pct}%`;
      barEl.className = `totp-progress-bar h-full rounded-full ${remaining <= 5 ? "bg-red-500" : "bg-saffron-500"}`;
    }
  }));
}

function startTotpTicker() {
  if (state.totpTickerInterval) clearInterval(state.totpTickerInterval);
  state.totpTickerInterval = setInterval(() => { refreshVisibleTotpCards(false); }, 1000);
}
function stopTotpTicker() {
  if (state.totpTickerInterval) { clearInterval(state.totpTickerInterval); state.totpTickerInterval = null; }
}

function showToast(msg, type = "info") {
  const el = document.createElement("div");
  const colors = type === "error" ? "bg-red-950/95 border-red-700 text-red-200" : type === "success" ? "bg-obsidian-900/95 border-saffron-500 text-saffron-300" : "bg-obsidian-900/95 border-zinc-700 text-zinc-200";
  el.className = `animate-toast px-4 py-2.5 rounded-xl border text-xs font-medium shadow-xl transition-all ${colors}`;
  el.textContent = msg; document.getElementById("toast-container").appendChild(el);
  setTimeout(() => el.remove(), 2600);
}

// --- USER PROFILE & LAYOUT ---
async function ensureUserProfileDoc(uid) {
  if (state.users[uid]) return state.users[uid];
  const profileRef = doc(state.db, "saffron_vault", state.ns, "users", uid);
  try { const snap = await getDoc(profileRef); if (snap.exists()) { state.users[uid] = snap.data(); safeLocalSet(STORAGE_KEYS.USERS, state.users); return state.users[uid]; } } catch {}
  const freshProfile = { userId: uid, role: uid === "admin" ? "admin" : "user", twoFactorEnabled: false, twoFactorSecret: "", cardLayout: { order: [], pinned: [] }, createdAt: new Date().toISOString() };
  state.users[uid] = freshProfile; safeLocalSet(STORAGE_KEYS.USERS, state.users);
  if (state.cloudEnabled && state.db && uid === "admin") await setDoc(profileRef, freshProfile).catch(() => {});
  return freshProfile;
}

function getUserCardLayout() {
  if (!state.currentUser) return { order: [], pinned: [] };
  const layout = (state.users[state.currentUser.userId] || state.currentUser).cardLayout || {};
  return { order: Array.isArray(layout.order) ? [...layout.order] : [], pinned: Array.isArray(layout.pinned) ? [...layout.pinned] : [] };
}

async function saveUserCardLayout(order, pinned, logDelta = false) {
  if (!state.currentUser) return;
  const uid = state.currentUser.userId, cleanLayout = { order, pinned };
  if (state.users[uid]) { state.users[uid].cardLayout = cleanLayout; state.currentUser = state.users[uid]; safeLocalSet(STORAGE_KEYS.USERS, state.users); }
  if (state.cloudEnabled && state.db) { try { await updateDoc(doc(state.db, "saffron_vault", state.ns, "users", uid), { cardLayout: cleanLayout }); } catch {} }
  if (logDelta) await recordDelta("UPDATE", "users", uid, { cardLayout: cleanLayout }, "Updated custom card arrangement");
}

function sortAccessibleItemsForUser(itemsList) {
  const { order, pinned } = getUserCardLayout(), orderIndex = new Map(order.map((id, idx) => [id, idx])), pinnedSet = new Set(pinned);
  return [...itemsList].sort((a, b) => {
    const aPin = pinnedSet.has(a.id) ? 0 : 1, bPin = pinnedSet.has(b.id) ? 0 : 1;
    if (aPin !== bPin) return aPin - bPin;
    const aHas = orderIndex.has(a.id), bHas = orderIndex.has(b.id);
    if (aHas && bHas) return orderIndex.get(a.id) - orderIndex.get(b.id);
    if (aHas) return -1; if (bHas) return 1;
    return (b.updatedAt || "").localeCompare(a.updatedAt || "");
  });
}

function getDaysRemaining(deletedAt) { return deletedAt ? Math.max(0, Math.ceil((THIRTY_DAYS_MS - (Date.now() - new Date(deletedAt).getTime())) / 86400000)) : 30; }
function isWithin30Days(item) { return Boolean(item && item.deletedAt && (Date.now() - new Date(item.deletedAt).getTime()) <= THIRTY_DAYS_MS); }

// --- DELTA LOGGING & CLOUD SYNC ---
async function recordDelta(op, collectionName, docId, payload = null, meta = "") {
  const deltaEntry = { id: `d_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`, timestamp: new Date().toISOString(), actor: state.currentUser ? state.currentUser.userId : "system", op, collection: collectionName, docId, meta, payload };
  state.deltas.unshift(deltaEntry); if (state.deltas.length > 300) state.deltas.length = 300;
  safeLocalSet(STORAGE_KEYS.DELTAS, state.deltas); renderDeltaLog();
  if (state.cloudEnabled && state.db) {
    try {
      const targetRef = doc(state.db, "saffron_vault", state.ns, collectionName, docId);
      if (op === "ADD") await setDoc(targetRef, payload);
      else if (op === "UPDATE" || op === "SOFT_DELETE" || op === "RESTORE") await updateDoc(targetRef, payload);
      else if (op === "PERMANENT_DELETE" || op === "DELETE") await deleteDoc(targetRef);
    } catch (err) {
      state.lastCloudError = err?.message || String(err);
      showToast("Saved locally; check Firestore Rules if cloud sync failed.", "error");
      return;
    }
    try { await setDoc(doc(state.db, "saffron_vault", state.ns, "deltas", deltaEntry.id), deltaEntry); } catch {}
  }
}

function getEffectiveFirebaseConfig() {
  const saved = safeLocalGet(STORAGE_KEYS.CLOUD_CFG, null);
  if (saved && saved.apiKey && saved.projectId) return saved;
  const def = window.DEFAULT_FIREBASE_CONFIG;
  return def && def.apiKey && !def.apiKey.startsWith("YOUR_") ? def : null;
}

function updateSyncIndicators(connected, label, detail = "") {
  ["login-sync-dot", "app-sync-dot"].forEach(id => { const el = document.getElementById(id); if (el) el.className = `w-2 h-2 rounded-full ${connected ? "bg-emerald-400" : "bg-amber-400"}`; });
  ["login-sync-label", "app-sync-label"].forEach(id => { const el = document.getElementById(id); if (el) el.textContent = label; });
  const diagEl = document.getElementById("cloud-diag-text");
  if (diagEl) diagEl.innerHTML = detail || `Status: ${label} | Project: safronvault`;
}

function stopFirestoreListeners() { state.unsubs.forEach(fn => { try { fn(); } catch {} }); state.unsubs = []; }

async function initCloudIfConfigured() {
  stopFirestoreListeners();
  const cfg = getEffectiveFirebaseConfig();
  if (!cfg) { updateSyncIndicators(false, "Local Mode", "Status: Local Mode (No Firebase config found)"); return; }
  try {
    if (state.firebaseApp) { try { await deleteApp(state.firebaseApp); } catch {} state.firebaseApp = null; state.auth = null; state.db = null; }
    const app = initializeApp(cfg, `saffron-main-${Date.now()}`);
    state.firebaseApp = app; state.auth = getAuth(app);
    state.db = initializeFirestore(app, { localCache: memoryLocalCache(), experimentalForceLongPolling: true });
    state.cloudEnabled = true; state.lastCloudError = "None";
    updateSyncIndicators(true, "Auth Ready", `Status: <span class="text-emerald-400">Firebase Auth Ready</span><br/>Project: ${cfg.projectId} | Namespace: ${state.ns}`);
  } catch (e) {
    state.cloudEnabled = false;
    const reason = e?.code || e?.message || "Unknown init error"; state.lastCloudError = reason;
    updateSyncIndicators(false, "Cloud Error", `Status: <span class="text-red-400">Initialization Failed</span><br/>Reason: ${escapeHTML(reason)}`);
  }
}
/** Loads scoped vault data, provisions/listens to `shared_vault_key`, and attaches snapshots. */
async function startFirestoreListeners() {
  stopFirestoreListeners();
  if (!state.cloudEnabled || !state.db || !state.auth?.currentUser) return;
  const cfg = getEffectiveFirebaseConfig();
  const myUid = state.currentUser?.userId || authEmailToUserId(state.auth.currentUser.email);
  let isAdminSession = hasAdminPrivileges(state.currentUser), partialShareDeferred = false;

  try {
    const myUserSnap = await getDoc(doc(state.db, "saffron_vault", state.ns, "users", myUid));
    if (myUserSnap.exists()) {
      state.users[myUid] = myUserSnap.data(); state.currentUser = state.users[myUid];
      isAdminSession = hasAdminPrivileges(state.currentUser); applyRoleUI();
    }
    if (isAdminSession) {
      const usersSnap = await getDocs(collection(state.db, "saffron_vault", state.ns, "users"));
      const loaded = {}; usersSnap.forEach(d => { loaded[d.id] = d.data(); }); state.users = loaded;
    }
    safeLocalSet(STORAGE_KEYS.USERS, state.users);

    // P-01: Load or provision random 256-bit shared vault key (authenticated-only)
    const sharedKeyRef = doc(state.db, "saffron_vault", state.ns, "settings", "shared_vault_key");
    try {
      const keySnap = await getDoc(sharedKeyRef);
      if (keySnap.exists() && keySnap.data()?.key) {
        state.sharedVaultKey = keySnap.data().key;
      } else if (isAdminSession) {
        const randKey = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)));
        await setDoc(sharedKeyRef, { key: randKey, createdAt: new Date().toISOString(), createdBy: myUid });
        state.sharedVaultKey = randKey;
      }
    } catch {}

    const itemsRef = collection(state.db, "saffron_vault", state.ns, "items");
    const rawItems = {};
    if (isAdminSession) {
      (await getDocs(itemsRef)).forEach(d => { rawItems[d.id] = d.data(); });
    } else {
      const [ownRes, allRes, specRes] = await Promise.allSettled([
        getDocs(query(itemsRef, where("ownerId", "==", myUid))),
        getDocs(query(itemsRef, where("deletedAt", "==", null), where("shareMode", "==", "all"))),
        getDocs(query(itemsRef, where("deletedAt", "==", null), where("shareMode", "==", "specific"), where("sharedWith", "array-contains", myUid)))
      ]);
      if (ownRes.status === "fulfilled") ownRes.value.forEach(d => { rawItems[d.id] = d.data(); });
      else throw ownRes.reason;
      for (const res of [allRes, specRes]) {
        if (res.status === "fulfilled") res.value.forEach(d => { const data = d.data(); if (!data.deletedAt) rawItems[d.id] = data; });
        else partialShareDeferred = true;
      }
    }

    state.rawItems = rawItems;
    if (!state.isVaultLocked) {
      state.items = await hydrateItemsMap(rawItems);
    }

    updateSyncIndicators(
      true,
      isAdminSession ? "Cloud Sync (Admin)" : "Cloud Sync (User)",
      isAdminSession
        ? `Status: <span class="text-emerald-400">Cloud Sync (Admin — Full Access)</span><br/>User: ${escapeHTML(state.auth.currentUser.email)}<br/>Project: ${cfg?.projectId || "safronvault"} | Namespace: ${state.ns}`
        : `Status: <span class="text-emerald-400">Cloud Sync (User — Scoped Access)</span><br/>User: ${escapeHTML(state.auth.currentUser.email)}<br/>Permissions: Read own &amp; shared data; add/edit own entries only${partialShareDeferred ? "<br/><span class='text-amber-400'>Note: Check console for Firestore composite index link.</span>" : ""}<br/>Project: ${cfg?.projectId || "safronvault"} | Namespace: ${state.ns}`
    );

    const unsubUsers = isAdminSession
      ? onSnapshot(collection(state.db, "saffron_vault", state.ns, "users"), snap => {
          const fresh = {}; snap.forEach(d => { fresh[d.id] = d.data(); });
          state.users = fresh; safeLocalSet(STORAGE_KEYS.USERS, state.users);
          if (state.currentUser) {
            if (!state.users[state.currentUser.userId]) { document.getElementById("logout-btn").click(); showToast("Your account was removed by Admin.", "error"); return; }
            state.currentUser = state.users[state.currentUser.userId]; applyRoleUI(); if (!state.isVaultLocked) { renderVault(); renderAdminPanel(); }
          }
        }, () => {})
      : onSnapshot(doc(state.db, "saffron_vault", state.ns, "users", myUid), snap => {
          if (!snap.exists()) { document.getElementById("logout-btn").click(); showToast("Your account was removed by Admin.", "error"); return; }
          state.users[myUid] = snap.data(); state.currentUser = state.users[myUid]; safeLocalSet(STORAGE_KEYS.USERS, state.users); applyRoleUI(); if (!state.isVaultLocked) renderVault();
        }, () => {});
    state.unsubs.push(unsubUsers);

    // P-09: Live shared_vault_key listener for active sessions
    state.unsubs.push(
      onSnapshot(sharedKeyRef, async snap => {
        if (!snap.exists() || !snap.data()?.key) return;
        const nextKey = snap.data().key;
        if (nextKey !== state.sharedVaultKey) {
          state.sharedVaultKey = nextKey;
          decryptionCache.clear();
          if (!state.isVaultLocked) {
            state.items = await hydrateItemsMap(state.rawItems);
            refreshAllViews();
          }
        }
      }, () => {})
    );

    if (isAdminSession) {
      state.unsubs.push(onSnapshot(itemsRef, async snap => {
        const fresh = {}; snap.forEach(d => { fresh[d.id] = d.data(); });
        state.rawItems = fresh;
        if (!state.isVaultLocked) { state.items = await hydrateItemsMap(fresh); if (state.currentUser) refreshAllViews(); }
      }, () => {}));
    } else {
      const buckets = { own: {}, all: {}, spec: {} };
      let mergeTimer = null;
      const scheduleMergedSync = () => {
        if (mergeTimer) clearTimeout(mergeTimer);
        mergeTimer = setTimeout(async () => {
          mergeTimer = null;
          const merged = { ...buckets.own, ...buckets.all, ...buckets.spec };
          state.rawItems = merged;
          if (!state.isVaultLocked) {
            state.items = await hydrateItemsMap(merged);
            if (state.currentUser) refreshAllViews();
          }
        }, 60);
      };
      state.unsubs.push(
        () => { if (mergeTimer) { clearTimeout(mergeTimer); mergeTimer = null; } },
        onSnapshot(query(itemsRef, where("ownerId", "==", myUid)), snap => { buckets.own = {}; snap.forEach(d => { buckets.own[d.id] = d.data(); }); scheduleMergedSync(); }, () => {}),
        onSnapshot(query(itemsRef, where("deletedAt", "==", null), where("shareMode", "==", "all")), snap => { buckets.all = {}; snap.forEach(d => { const data = d.data(); if (!data.deletedAt) buckets.all[d.id] = data; }); scheduleMergedSync(); }, () => {}),
        onSnapshot(query(itemsRef, where("deletedAt", "==", null), where("shareMode", "==", "specific"), where("sharedWith", "array-contains", myUid)), snap => { buckets.spec = {}; snap.forEach(d => { const data = d.data(); if (!data.deletedAt) buckets.spec[d.id] = data; }); scheduleMergedSync(); }, () => {})
      );
    }

    if (isAdminSession) {
      const alertCfgRef = doc(state.db, "saffron_vault", state.ns, "settings", "security_alert_config");
      try { const s = await getDoc(alertCfgRef); state.alertConfig = s.exists() ? { ...createEmptyAlertConfig(), ...s.data() } : createEmptyAlertConfig(); populateAlertConfigForm(); } catch {}
      state.unsubs.push(
        onSnapshot(alertCfgRef, snap => { state.alertConfig = snap.exists() ? { ...createEmptyAlertConfig(), ...snap.data() } : createEmptyAlertConfig(); populateAlertConfigForm(); }, () => {}),
        onSnapshot(collection(state.db, "saffron_vault", state.ns, "deltas"), snap => {
          const logs = []; snap.forEach(d => logs.push(d.data())); logs.sort((a, b) => (b.timestamp || "").localeCompare(a.timestamp || ""));
          if (logs.length) { state.deltas = logs.slice(0, 300); safeLocalSet(STORAGE_KEYS.DELTAS, state.deltas); renderDeltaLog(); }
        }, () => {}),
        onSnapshot(collection(state.db, "saffron_vault", state.ns, "security_alerts"), snap => {
          const alerts = []; snap.forEach(d => alerts.push(d.data())); alerts.sort((a, b) => (b.timestamp || "").localeCompare(a.timestamp || ""));
          state.securityAlerts = alerts.slice(0, 100); safeLocalSet(STORAGE_KEYS.ALERTS_LOG, state.securityAlerts); renderSecurityAlertsLog();
        }, () => {})
      );
    }
  } catch (err) {
    const reason = err?.code || err?.message || "Permission denied";
    updateSyncIndicators(false, "Rules Blocked", `Status: <span class="text-red-400">Firestore Sync Error</span><br/>Reason: ${escapeHTML(reason)}`);
    showToast(`Firestore error: ${reason}`, "error");
  }
}

function refreshAllViews() { if (state.isVaultLocked) return; renderVault(); renderTrash(); if (hasAdminPrivileges()) renderAdminPanel(); }

// --- AUTH EVENTS ---
document.getElementById("toggle-login-pass").addEventListener("click", () => {
  const inp = document.getElementById("login-password"), btn = document.getElementById("toggle-login-pass");
  inp.type = inp.type === "password" ? "text" : "password"; btn.textContent = inp.type === "password" ? "Show" : "Hide";
});

let lockoutCheckTimer = null;
document.getElementById("login-userid").addEventListener("input", (e) => {
  const uid = authEmailToUserId(e.target.value.trim());
  if (lockoutCheckTimer) clearTimeout(lockoutCheckTimer);
  lockoutCheckTimer = setTimeout(() => { checkActiveLoginLockout(uid); }, 300);
});

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (state.isLockedOut || state.isAuthenticating) return;
  const rawInput = document.getElementById("login-userid").value.trim(), pass = document.getElementById("login-password").value;
  const errEl = document.getElementById("login-error"); errEl.classList.add("hidden");
  if (!state.auth) { errEl.textContent = "Firebase Auth is not initialized."; errEl.classList.remove("hidden"); return; }
  const authEmail = userIdToAuthEmail(rawInput), uid = authEmailToUserId(authEmail);
  if (await checkActiveLoginLockout(uid)) return;
  state.isAuthenticating = true; syncLoginButtonState();
  try {
    await signInWithEmailAndPassword(state.auth, authEmail, pass);
    await clearLoginAttemptsForSuccess(uid);
    state.vaultEncryptionSecret = `${uid}:${pass}`;
    const userProfile = await ensureUserProfileDoc(uid);
    if (userProfile.twoFactorEnabled && userProfile.twoFactorSecret) {
      state.pending2FAUser = userProfile;
      document.getElementById("totp-user-display").textContent = userProfile.userId;
      document.getElementById("login-form").classList.add("hidden"); document.getElementById("totp-verify-form").classList.remove("hidden");
      document.getElementById("totp-code-input").focus(); return;
    }
    await completeLogin(userProfile);
  } catch (err) {
    state.vaultEncryptionSecret = null;
    const regStatus = await recordFailedLoginAttempt(uid), code = err?.code || "";
    errEl.textContent = regStatus.locked ? "Maximum 5 failed attempts reached. Login locked for 15 minutes."
      : (code === "auth/invalid-credential" || code === "auth/wrong-password" || code === "auth/user-not-found") ? `Invalid User ID or Password. (${regStatus.remaining} attempt(s) left)`
      : code === "auth/too-many-requests" ? "Too many failed attempts. Please wait." : `Sign-in failed: ${err?.message || code}`;
    errEl.classList.remove("hidden");
  } finally { state.isAuthenticating = false; syncLoginButtonState(); }
});

document.getElementById("totp-verify-form").addEventListener("submit", async (e) => {
  e.preventDefault(); if (state.isLockedOut || !state.pending2FAUser) return;
  const code = document.getElementById("totp-code-input").value.trim(), errEl = document.getElementById("totp-error");
  errEl.classList.add("hidden");
  if (!(await verifyTOTP(state.pending2FAUser.twoFactorSecret, code))) {
    const regStatus = await recordFailedLoginAttempt(state.pending2FAUser.userId);
    errEl.textContent = regStatus.locked ? "Maximum 5 failed attempts reached. Login locked." : `Invalid 6-digit code. (${regStatus.remaining} attempt(s) left)`;
    errEl.classList.remove("hidden"); return;
  }
  const user = state.pending2FAUser; await clearLoginAttemptsForSuccess(user.userId); state.pending2FAUser = null; document.getElementById("totp-code-input").value = "";
  await completeLogin(user);
});

document.getElementById("cancel-totp-btn").addEventListener("click", async () => {
  state.pending2FAUser = null; state.vaultEncryptionSecret = null; document.getElementById("totp-code-input").value = "";
  if (state.auth) { try { await signOut(state.auth); } catch {} }
  document.getElementById("totp-verify-form").classList.add("hidden"); document.getElementById("login-form").classList.remove("hidden"); syncLoginButtonState();
});

function applyRoleUI() {
  const user = state.currentUser; if (!user) return;
  const root = isRootAdmin(user), anyAdmin = hasAdminPrivileges(user);
  document.getElementById("current-user-pill").textContent = `@${user.userId}`;
  const badge = document.getElementById("role-badge");
  badge.textContent = anyAdmin ? "ADMIN" : "USER";
  badge.className = anyAdmin ? "px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider rounded-full bg-saffron-500/15 text-saffron-400 border border-saffron-500/30" : "px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider rounded-full bg-zinc-800 text-zinc-300 border border-zinc-700";
  document.getElementById("admin-tab-btn").classList.toggle("hidden", !anyAdmin);
  document.getElementById("admin-purge-expired-btn").classList.toggle("hidden", !anyAdmin);
  document.getElementById("admin-empty-trash-btn").classList.toggle("hidden", !anyAdmin);
  document.getElementById("new-user-role-wrapper").classList.toggle("hidden", !root);
}

function setActiveFilter(nextFilter) {
  state.filterType = nextFilter;
  document.querySelectorAll(".filter-btn").forEach(b => {
    const hasPill = b.dataset.filter === "shared" || b.dataset.filter === "expiring" || b.dataset.filter === "health";
    b.className = b.dataset.filter === state.filterType
      ? `filter-btn whitespace-nowrap px-3 py-1.5 rounded-lg text-xs font-semibold bg-saffron-500 text-black transition ${hasPill ? "flex items-center gap-1.5" : ""}`
      : `filter-btn whitespace-nowrap px-3 py-1.5 rounded-lg text-xs font-medium bg-obsidian-950 text-zinc-400 hover:text-white border border-zinc-800 transition ${hasPill ? "flex items-center gap-1.5" : ""}`;
  });
  document.getElementById("health-audit-bar").classList.toggle("hidden", state.filterType !== "health");
}

function setHealthSubFilter(sub) {
  state.healthSubFilter = sub;
  document.querySelectorAll(".health-sub-btn").forEach(b => {
    b.className = b.dataset.healthSub === sub
      ? "health-sub-btn px-2.5 py-1 rounded-lg text-[11px] font-semibold bg-red-500/20 text-red-300 border border-red-500/40 transition"
      : "health-sub-btn px-2.5 py-1 rounded-lg text-[11px] font-medium bg-obsidian-950 text-zinc-400 hover:text-white border border-zinc-800 transition";
  });
}

document.querySelectorAll(".health-sub-btn").forEach(btn => {
  btn.addEventListener("click", () => { setHealthSubFilter(btn.dataset.healthSub); renderVault(); });
});

async function completeLogin(user) {
  state.currentUser = user; state.isVaultLocked = false; state.arrangeMode = false;
  state.searchQuery = ""; state.activeTag = ""; state.healthSubFilter = "all";
  state.adminUserFilter = "all"; state.adminStatusFilter = "all";
  document.getElementById("search-input").value = ""; document.getElementById("clear-search-btn").classList.add("hidden");
  setActiveFilter("all"); setHealthSubFilter("all"); updateArrangeButtonUI(); syncPrivacyShieldUI();
  document.getElementById("auth-view").classList.add("hidden"); document.getElementById("app-view").classList.remove("hidden");
  applyRoleUI(); syncIdleSettingsUI(); startIdleWatcher(); startTotpTicker();
  await startFirestoreListeners(); switchTab("vault"); refreshAllViews(); renderSecurityTab();
  showToast(`Welcome back, ${user.userId}`, "success");
}

document.getElementById("logout-btn").addEventListener("click", async () => {
  stopIdleWatcher(); stopTotpTicker(); stopFirestoreListeners(); decryptionCache.clear(); hibpResults.clear(); closeQrTransferModal();
  if (state.auth) { try { await signOut(state.auth); } catch {} }
  state.currentUser = null; state.pending2FAUser = null; state.vaultEncryptionSecret = null; state.sharedVaultKey = null; state.isVaultLocked = false;
  state.alertConfig = createEmptyAlertConfig(); state.arrangeMode = false; state.users = {}; state.items = {}; state.rawItems = {};
  state.searchQuery = ""; state.filterType = "all"; state.activeTag = ""; state.healthSubFilter = "all";
  state.adminUserFilter = "all"; state.adminStatusFilter = "all";
  safeLocalRemove(STORAGE_KEYS.USERS); safeLocalRemove(STORAGE_KEYS.ITEMS);
  document.getElementById("lock-screen-modal").classList.add("hidden");
  ["cfg-alert-email", "cfg-emailjs-service", "cfg-emailjs-template", "cfg-emailjs-pubkey", "search-input", "login-password", "totp-code-input"].forEach(id => { const el = document.getElementById(id); if (el) el.value = ""; });
  document.getElementById("clear-search-btn").classList.add("hidden");
  document.getElementById("app-view").classList.add("hidden"); document.getElementById("auth-view").classList.remove("hidden");
  document.getElementById("totp-verify-form").classList.add("hidden"); document.getElementById("login-form").classList.remove("hidden");
  updateSyncIndicators(true, "Auth Ready"); syncLoginButtonState();
});

function switchTab(tabName) {
  if (tabName === "admin" && !hasAdminPrivileges()) tabName = "vault";
  ["vault", "trash", "security", "admin"].forEach(t => document.getElementById(`tab-${t}`).classList.toggle("hidden", t !== tabName));
  document.querySelectorAll(".nav-tab").forEach(btn => {
    const active = btn.dataset.tab === tabName;
    btn.className = active
      ? "nav-tab whitespace-nowrap px-3 py-1.5 rounded-full text-xs font-semibold bg-saffron-500 text-black transition flex items-center gap-1.5"
      : "nav-tab whitespace-nowrap px-3 py-1.5 rounded-full text-xs font-medium text-zinc-400 hover:text-white transition flex items-center gap-1.5";
  });
}
document.querySelectorAll(".nav-tab").forEach(btn => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));

// --- ARRANGE MODE ---
function updateArrangeButtonUI() {
  const btn = document.getElementById("toggle-arrange-btn"), hint = document.getElementById("vault-mode-hint");
  document.getElementById("vault-grid")?.classList.toggle("arranging", state.arrangeMode);
  if (!btn || !hint) return;
  if (state.arrangeMode) {
    btn.innerHTML = `<span>✓ Done Arranging</span>`;
    btn.className = "whitespace-nowrap px-3.5 py-2 rounded-xl bg-saffron-500 text-black text-xs font-semibold transition shadow-md shadow-saffron-500/20 flex items-center gap-1.5";
    hint.innerHTML = `<strong class="text-saffron-400">Arrange Mode Active:</strong> Drag cards to swap positions, or use <strong>★ (Pin)</strong>, <strong>&larr;</strong>, and <strong>&rarr;</strong>. Tap-to-copy is paused.`;
  } else {
    btn.innerHTML = `<span>⋮⋮ Arrange Cards</span>`;
    btn.className = "whitespace-nowrap px-3.5 py-2 rounded-xl bg-obsidian-950 hover:border-saffron-500 border border-zinc-700 text-xs font-semibold text-saffron-400 transition flex items-center gap-1.5";
    hint.innerHTML = `Tip: Tap any field to copy, or tap <strong class="text-zinc-300">QR</strong> to scan it straight to your phone.`;
  }
}

document.getElementById("toggle-arrange-btn").addEventListener("click", async () => {
  state.arrangeMode = !state.arrangeMode; updateArrangeButtonUI();
  if (!state.arrangeMode) { const { order, pinned } = getUserCardLayout(); await saveUserCardLayout(order, pinned, true); showToast("Custom card order saved!", "success"); }
  renderVault();
});

function getFilteredAccessibleVaultItems() {
  if (!state.currentUser) {
    return { visible: [], hiddenByShield: 0, healthMap: new Map(), expiringCount: 0, allTags: [], myCount: 0, sharedCount: 0, accessibleIds: new Set() };
  }
  const me = state.currentUser.userId, q = state.searchQuery.toLowerCase();
  const activeItems = Object.values(state.items).filter(item => !item.deletedAt);
  const accessible = activeItems.filter(item => item.ownerId === me || isSharedWithUser(item, me));

  let hiddenByShield = 0;
  const shieldSafe = accessible.filter(item => {
    if (state.privacyShield && item.sensitive) { hiddenByShield++; return false; }
    return true;
  });

  const healthMap = computePasswordHealthMap(shieldSafe, me);
  const myCount = shieldSafe.filter(i => i.ownerId === me).length;
  const sharedCount = shieldSafe.filter(i => isSharedWithUser(i, me)).length;
  const expiringCount = shieldSafe.filter(i => { const inf = getExpiryAlertInfo(i); return Boolean(inf && inf.urgent); }).length;
  const accessibleIds = new Set(shieldSafe.map(i => i.id));

  const tagCounts = new Map();
  shieldSafe.forEach(item => getItemTags(item).forEach(t => tagCounts.set(t, (tagCounts.get(t) || 0) + 1)));
  const allTags = Array.from(tagCounts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));

  const filtered = shieldSafe.filter(item => {
    const isMine = item.ownerId === me, isShared = isSharedWithUser(item, me);
    if (state.filterType === "mine" && !isMine) return false;
    if (state.filterType === "shared" && !isShared) return false;
    if (state.filterType === "expiring") {
      const exp = getExpiryAlertInfo(item);
      if (!exp || !exp.urgent) return false;
    } else if (state.filterType === "health") {
      const h = healthMap.get(item.id);
      if (!h) return false;
      if (state.healthSubFilter === "weak" && !h.weak) return false;
      if (state.healthSubFilter === "reused" && !h.reused) return false;
      if (state.healthSubFilter === "breached" && !h.breached) return false;
    } else if (!["all", "mine", "shared"].includes(state.filterType) && item.type !== state.filterType) {
      return false;
    }

    if (state.activeTag && !getItemTags(item).includes(state.activeTag)) return false;

    if (!q) return true;
    const notesJoined = getItemNotesArray(item).map(n => `${n.label} ${n.text}`).join(" ");
    const tagsJoined = getItemTags(item).map(t => `#${t}`).join(" ");
    return [item.title, item.website, item.username, item.wifiSsid, item.address, item.coords, item.expiresOn, notesJoined, tagsJoined, item.ownerId]
      .some(f => (f || "").toLowerCase().includes(q));
  });

  const visible = state.filterType === "expiring"
    ? [...filtered].sort((a, b) => (getDaysUntilExpiry(a.expiresOn) ?? 9999) - (getDaysUntilExpiry(b.expiresOn) ?? 9999))
    : sortAccessibleItemsForUser(filtered);

  return { visible, hiddenByShield, healthMap, expiringCount, allTags, myCount, sharedCount, accessibleIds };
}

function getCurrentlyVisibleVaultIds() {
  return getFilteredAccessibleVaultItems().visible.map(i => i.id);
}

async function applyReorderedVisibleIds(newVisibleIds, updatedPinned = null) {
  const { order, pinned } = getUserCardLayout(), hiddenIds = order.filter(id => !newVisibleIds.includes(id));
  await saveUserCardLayout([...newVisibleIds, ...hiddenIds], updatedPinned !== null ? updatedPinned : pinned, false); renderVault();
}

document.addEventListener("dragstart", (e) => { const card = e.target.closest(".vault-arrangeable-card"); if (!card || !state.arrangeMode) return; state.draggedCardId = card.dataset.cardId; card.classList.add("card-dragging"); if (e.dataTransfer) { e.dataTransfer.effectAllowed = "move"; e.dataTransfer.setData("text/plain", state.draggedCardId); } });
document.addEventListener("dragend", (e) => { const card = e.target.closest(".vault-arrangeable-card"); if (card) card.classList.remove("card-dragging"); document.querySelectorAll(".card-drop-target").forEach(el => el.classList.remove("card-drop-target")); state.draggedCardId = null; });
document.addEventListener("dragover", (e) => { if (!state.arrangeMode || !state.draggedCardId) return; const target = e.target.closest(".vault-arrangeable-card"); if (!target || target.dataset.cardId === state.draggedCardId) return; e.preventDefault(); target.classList.add("card-drop-target"); });
document.addEventListener("dragleave", (e) => { const target = e.target.closest(".vault-arrangeable-card"); if (target) target.classList.remove("card-drop-target"); });
document.addEventListener("drop", async (e) => {
  if (!state.arrangeMode || !state.draggedCardId) return;
  const target = e.target.closest(".vault-arrangeable-card"); if (!target || target.dataset.cardId === state.draggedCardId) return; e.preventDefault();
  const visibleIds = getCurrentlyVisibleVaultIds(), fromIdx = visibleIds.indexOf(state.draggedCardId), toIdx = visibleIds.indexOf(target.dataset.cardId);
  if (fromIdx > -1 && toIdx > -1) { const [moved] = visibleIds.splice(fromIdx, 1); visibleIds.splice(toIdx, 0, moved); await applyReorderedVisibleIds(visibleIds); }
});
let holdTimer = null;
function clearCardTransferOverlays() {
  document.querySelectorAll(".card-transfer-overlay").forEach(el => {
    const card = el.closest(".vault-arrangeable-card");
    if (card) Array.from(card.children).forEach(ch => ch.classList.remove("card-transfer-blur"));
    el.remove();
  });
}

document.addEventListener("pointerdown", (e) => {
  if (state.arrangeMode || state.isVaultLocked || e.target.closest(".no-copy")) return;
  const card = e.target.closest(".vault-arrangeable-card");
  if (!card || e.target.closest(".card-transfer-overlay")) {
    if (!e.target.closest(".card-transfer-overlay")) clearCardTransferOverlays();
    return;
  }
  const cardId = card.dataset.cardId;
  clearTimeout(holdTimer);
  holdTimer = setTimeout(() => {
    clearCardTransferOverlays();
    card.classList.add("relative");
    Array.from(card.children).forEach(ch => ch.classList.add("card-transfer-blur"));
    const overlay = document.createElement("div");
    overlay.className = "card-transfer-overlay";
    overlay.innerHTML = `<button type="button" data-transfer-card-id="${escapeHTML(cardId)}" class="transfer-qr-trigger px-4 py-2 rounded-xl bg-saffron-500 hover:bg-saffron-400 text-black font-bold text-xs shadow-xl transition">[Transfer]</button>`;
    card.appendChild(overlay);
  }, 3000);
});

["pointerup", "pointercancel", "pointerleave"].forEach(evt => {
  document.addEventListener(evt, () => { clearTimeout(holdTimer); }, { passive: true });
});
document.addEventListener("dragstart", () => {
  clearTimeout(holdTimer);
  clearCardTransferOverlays();
});
// --- RENDERING ---
function escapeHTML(str = "") { return String(str).replace(/[&<>"']/g, m => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m])); }

function renderVault() {
  if (!state.currentUser || state.isVaultLocked) return;
  const grid = document.getElementById("vault-grid"), empty = document.getElementById("vault-empty");
  const { visible, hiddenByShield, healthMap, expiringCount, allTags, myCount, sharedCount, accessibleIds } = getFilteredAccessibleVaultItems();
  const { pinned } = getUserCardLayout();

  const shieldBanner = document.getElementById("privacy-shield-banner");
  shieldBanner.classList.toggle("hidden", !state.privacyShield);
  document.getElementById("shield-hidden-count").textContent = hiddenByShield;

  document.getElementById("shared-count-pill").textContent = sharedCount;
  document.getElementById("expiring-count-pill").textContent = expiringCount;
  document.getElementById("health-count-pill").textContent = healthMap.size;
  document.getElementById("stat-total-accessible").textContent = myCount + sharedCount;
  document.getElementById("stat-my-entries").textContent = myCount;
  document.getElementById("stat-shared-entries").textContent = sharedCount;
  document.getElementById("stat-pinned-entries").textContent = pinned.filter(id => accessibleIds.has(id)).length;

  const tagsBar = document.getElementById("active-tags-bar");
  if (allTags.length) {
    tagsBar.classList.remove("hidden");
    tagsBar.innerHTML =
      `<span class="text-[10px] uppercase tracking-wider text-zinc-500 font-semibold shrink-0 mr-1">Tags:</span>` +
      (state.activeTag ? `<button type="button" data-tag-filter="" class="tag-filter-btn whitespace-nowrap px-2 py-0.5 rounded-full text-[11px] font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-200 transition">&times; Clear</button>` : "") +
      allTags.map(([tag, cnt]) => {
        const active = state.activeTag === tag;
        return `<button type="button" data-tag-filter="${escapeHTML(tag)}" class="tag-filter-btn whitespace-nowrap px-2.5 py-0.5 rounded-full text-[11px] font-mono transition ${active ? "bg-saffron-500 text-black font-semibold" : "bg-obsidian-950 hover:border-saffron-500/50 text-zinc-300 border border-zinc-800"}">#${escapeHTML(tag)} <span class="${active ? "text-black/70" : "text-zinc-500"}">${cnt}</span></button>`;
      }).join("");
  } else {
    tagsBar.classList.add("hidden");
    tagsBar.innerHTML = "";
  }

  if (!visible.length) {
    grid.innerHTML = "";
    const isFiltering = Boolean(state.searchQuery || state.filterType !== "all" || state.activeTag);
    document.getElementById("vault-empty-title").textContent = state.filterType === "health"
      ? "No password health issues found"
      : state.filterType === "expiring"
        ? "Nothing expiring within 30 days"
        : (isFiltering ? "No entries match your filter" : "Your vault is empty");
    document.getElementById("vault-empty-desc").textContent = state.filterType === "health"
      ? "Great job! Click 'Scan Breaches (HIBP)' to run a zero-knowledge breach check."
      : state.filterType === "expiring"
        ? "Add an Expiry / Renewal Date to IDs, policies, domains, or subscriptions to track them here."
        : (isFiltering ? "Try clearing your search, #tag, or switching back to All Accessible." : "Click below to save passwords, 2FA codes, Wi-Fi networks, locations, Drive images, notes, or text.");
    const cta = document.getElementById("empty-cta-btn");
    cta.textContent = isFiltering ? "Reset Filters" : "+ Create First Entry";
    cta.dataset.mode = isFiltering ? "reset" : "add";
    empty.classList.remove("hidden");
    return;
  }

  empty.classList.add("hidden");
  grid.innerHTML = visible.map((item, idx) => buildItemCardHTML(item, false, idx, visible.length, healthMap.get(item.id) || null)).join("");
  refreshVisibleTotpCards(true);
}

document.getElementById("empty-cta-btn").addEventListener("click", (e) => {
  if (e.currentTarget.dataset.mode === "reset") {
    searchInputEl.value = ""; state.searchQuery = ""; state.activeTag = "";
    clearSearchBtn.classList.add("hidden"); setActiveFilter("all"); setHealthSubFilter("all"); renderVault();
  } else openEntryModal(null);
});

function renderTrash() {
  if (!state.currentUser || state.isVaultLocked) return;
  const anyAdmin = hasAdminPrivileges(), grid = document.getElementById("trash-grid"), empty = document.getElementById("trash-empty");
  const trashed = Object.values(state.items)
    .filter(i => Boolean(i.deletedAt) && (anyAdmin ? true : (i.ownerId === state.currentUser.userId && isWithin30Days(i))))
    .filter(i => !(state.privacyShield && i.sensitive))
    .sort((a, b) => (b.deletedAt || "").localeCompare(a.deletedAt || ""));
  document.getElementById("trash-count-pill").textContent = trashed.length;
  if (!trashed.length) { grid.innerHTML = ""; empty.classList.remove("hidden"); return; }
  empty.classList.add("hidden");
  grid.innerHTML = trashed.map(item => buildItemCardHTML(item, anyAdmin)).join("");
  refreshVisibleTotpCards(true);
}

function buildItemCardHTML(item, isAdminInspector = false, cardIdx = -1, totalVisible = 0, healthInfo = null) {
  const me = state.currentUser ? state.currentUser.userId : "", isOwner = item.ownerId === me, anyAdmin = hasAdminPrivileges(), isTrashed = Boolean(item.deletedAt), daysLeft = getDaysRemaining(item.deletedAt), canUserRestore = isTrashed && isWithin30Days(item);
  const showArrange = !isAdminInspector && !isTrashed && state.arrangeMode;
  const { pinned } = getUserCardLayout();
  const isPinned = !isAdminInspector && !isTrashed && pinned.includes(item.id);
  const tapClass = showArrange ? "" : "tap-copy";

  const typeMap = {
    credential: `<span class="px-2 py-0.5 rounded text-[10px] font-semibold bg-saffron-500/15 text-saffron-400">ID & PASS</span>`,
    wifi: `<span class="px-2 py-0.5 rounded text-[10px] font-semibold bg-cyan-500/15 text-cyan-300">WI-FI</span>`,
    location: `<span class="px-2 py-0.5 rounded text-[10px] font-semibold bg-purple-500/15 text-purple-300">LOCATION</span>`,
    image: `<span class="px-2 py-0.5 rounded text-[10px] font-semibold bg-pink-500/15 text-pink-300">IMAGE</span>`,
    note: `<span class="px-2 py-0.5 rounded text-[10px] font-semibold bg-sky-500/15 text-sky-400">NOTE</span>`,
    text: `<span class="px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-500/15 text-emerald-400">TEXT</span>`
  };

  const expMs = getShareExpiryMs(item);
  const expText = expMs ? formatShareExpiryShort(expMs) : "";
  const expiredShare = isShareExpired(item);

  let shareBadge = "";
  if (!isOwner && !isAdminInspector) {
    shareBadge = `<span class="px-2 py-0.5 rounded text-[10px] font-semibold bg-saffron-500/20 text-saffron-300 border border-saffron-500/30">Shared by @${escapeHTML(item.ownerId)}${expText ? ` • ${expText}` : ""}</span>`;
  } else if (isOwner && (item.shareMode === "all" || (item.shareMode === "specific" && Array.isArray(item.sharedWith) && item.sharedWith.length))) {
    const baseLabel = item.shareMode === "all" ? "Shared: All" : `Shared (${item.sharedWith.length})`;
    const titleAttr = item.shareMode === "specific" ? ` title="Shared with: ${escapeHTML(item.sharedWith.join(", "))}"` : "";
    shareBadge = expiredShare
      ? `<span class="px-2 py-0.5 rounded text-[10px] font-medium bg-zinc-800 text-zinc-400 border border-zinc-700"${titleAttr}>Share Expired</span>`
      : `<span class="px-2 py-0.5 rounded text-[10px] font-medium bg-emerald-500/15 text-emerald-300"${titleAttr}>${baseLabel}${expText ? ` • ${expText}` : ""}</span>`;
  }

  const sensitiveBadge = item.sensitive ? `<span class="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-sky-500/15 text-sky-300 border border-sky-500/30" title="Sensitive — hidden when Privacy Shield is active">Shield</span>` : "";
  const ownerBadge = isAdminInspector ? `<span class="px-2 py-0.5 rounded text-[10px] font-mono bg-zinc-800 text-zinc-300">@${escapeHTML(item.ownerId)}</span>` : "";
  const trashBadge = isTrashed ? `<span class="px-2 py-0.5 rounded text-[10px] font-semibold ${daysLeft > 0 ? "bg-amber-500/20 text-amber-300" : "bg-red-500/20 text-red-300"}">${daysLeft > 0 ? `${daysLeft}d left` : "Expired"}</span>` : "";

  const expiryInfo = !isTrashed ? getExpiryAlertInfo(item) : null;
  const histCount = Array.isArray(item.passwordHistory) ? item.passwordHistory.length : 0;

  const statusChips = [];
  if (expiryInfo) statusChips.push(`<span class="px-2 py-0.5 rounded text-[10px] font-semibold ${expiryInfo.cls}" title="Expires on ${escapeHTML(item.expiresOn)}">${escapeHTML(expiryInfo.label)}</span>`);
  if (healthInfo?.breached) statusChips.push(`<span class="px-2 py-0.5 rounded text-[10px] font-semibold bg-red-500/20 text-red-300 border border-red-500/40">Breached (${healthInfo.breachCount.toLocaleString()})</span>`);
  if (healthInfo?.weak) statusChips.push(`<span class="px-2 py-0.5 rounded text-[10px] font-semibold bg-amber-500/20 text-amber-300 border border-amber-500/30">Weak Password</span>`);
  if (healthInfo?.reused) statusChips.push(`<span class="px-2 py-0.5 rounded text-[10px] font-semibold bg-orange-500/20 text-orange-300 border border-orange-500/30">Reused</span>`);
  if (item.type === "credential" && histCount > 0 && !item._lockedByOtherKey) {
    statusChips.push(`<span class="px-2 py-0.5 rounded text-[10px] font-mono bg-zinc-800/80 text-zinc-400 border border-zinc-700/70" title="Open Edit to view previous passwords">${histCount} prev pass</span>`);
  }
  const statusStrip = statusChips.length ? `<div class="flex flex-wrap items-center gap-1">${statusChips.join("")}</div>` : "";

  const arrangeBar = showArrange ? `
    <div class="flex items-center justify-between bg-obsidian-950 border border-saffron-500/35 rounded-xl px-2.5 py-1.5 text-[11px]">
      <span class="font-mono text-saffron-400 font-semibold">⋮⋮ #${cardIdx + 1}</span>
      <div class="flex items-center gap-1 shrink-0">
        <button type="button" data-arrange-act="pin" data-card-id="${escapeHTML(item.id)}" class="arrange-act-btn no-copy px-2 py-0.5 rounded-lg transition ${isPinned ? "bg-saffron-500 text-black font-bold" : "bg-zinc-800 text-zinc-300 hover:text-saffron-400"}">★</button>
        <button type="button" data-arrange-act="left" data-card-id="${escapeHTML(item.id)}" ${cardIdx <= 0 ? "disabled" : ""} class="arrange-act-btn no-copy px-2 py-0.5 rounded-lg bg-zinc-800 text-zinc-200 hover:bg-saffron-500 hover:text-black disabled:opacity-30 transition">&larr;</button>
        <button type="button" data-arrange-act="right" data-card-id="${escapeHTML(item.id)}" ${cardIdx >= totalVisible - 1 ? "disabled" : ""} class="arrange-act-btn no-copy px-2 py-0.5 rounded-lg bg-zinc-800 text-zinc-200 hover:bg-saffron-500 hover:text-black disabled:opacity-30 transition">&rarr;</button>
      </div>
    </div>` : "";

  let bodyBlock = "";
  if (item.type === "credential") {
    const siteHref = sanitizeHttpUrl(item.website);
    bodyBlock = `<div class="space-y-1.5 text-xs">
      ${item.website ? `<div data-copy="${escapeHTML(item.website)}" title="Tap to copy website" class="${tapClass} flex items-center justify-between gap-2 bg-obsidian-950 border border-zinc-800/90 rounded-xl px-2.5 py-2"><span class="text-zinc-500 shrink-0">Site:</span><div class="flex items-center gap-1.5 min-w-0"><span class="text-saffron-400 truncate">${escapeHTML(item.website)}</span>${siteHref ? `<button type="button" data-qr-item-id="${escapeHTML(item.id)}" data-qr-field="website" class="qr-open-btn no-copy shrink-0 text-[10px] px-1.5 py-0.5 rounded bg-zinc-800 hover:bg-saffron-500 hover:text-black text-saffron-400 font-mono transition" title="Show Website QR">QR</button><a href="${escapeHTML(siteHref)}" target="_blank" rel="noopener" class="no-copy shrink-0 text-[10px] px-1.5 py-0.5 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-300">Open</a>` : ""}</div></div>` : ""}
      ${item.username ? `<div data-copy="${escapeHTML(item.username)}" title="Tap to copy ID" class="${tapClass} flex items-center justify-between gap-2 bg-obsidian-950 border border-zinc-800/90 rounded-xl px-2.5 py-2"><span class="text-zinc-500 shrink-0">ID:</span><span class="font-mono text-zinc-200 truncate min-w-0">${escapeHTML(item.username)}</span></div>` : ""}      ${item.password ? `<div data-copy="${escapeHTML(item.password)}" title="Tap to copy password" class="${tapClass} flex items-center justify-between gap-2 bg-obsidian-950 border border-zinc-800/90 rounded-xl px-2.5 py-2"><span class="text-zinc-500 shrink-0">Pass:</span><div class="flex items-center gap-1.5 shrink-0"><span class="font-mono text-zinc-200 pass-mask" data-real="${escapeHTML(item.password)}">••••••••</span><button type="button" class="reveal-btn no-copy text-[10px] px-2 py-0.5 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-300">Show</button><button type="button" data-qr-item-id="${escapeHTML(item.id)}" data-qr-field="password" class="qr-open-btn no-copy text-[10px] px-1.5 py-0.5 rounded bg-zinc-800 hover:bg-saffron-500 hover:text-black text-saffron-400 font-mono transition" title="Transfer Password via QR">QR</button></div></div>` : ""}
      ${item.totpSecret ? `<div data-totp-item-id="${escapeHTML(item.id)}" data-copy="" title="Tap to copy 6-digit 2FA code" class="${tapClass} bg-obsidian-950 border border-saffron-500/30 rounded-xl px-2.5 py-2 space-y-1.5"><div class="flex items-center justify-between gap-2"><span class="text-zinc-500 shrink-0">2FA:</span><div class="flex items-center gap-2"><span class="totp-code-display font-mono font-semibold text-sm tracking-widest text-saffron-400">--- ---</span><span class="totp-secs-display font-mono text-[10px] text-zinc-400 w-6 text-right">30s</span></div></div><div class="h-1 w-full rounded-full bg-zinc-800 overflow-hidden"><div class="totp-progress-bar h-full rounded-full bg-saffron-500" style="width:100%"></div></div></div>` : ""}
    </div>`;
  } else if (item.type === "wifi") {
    const secLabel = item.wifiSecurity === "nopass" ? "Open" : (item.wifiSecurity || "WPA");
    bodyBlock = `<div class="space-y-1.5 text-xs">
      ${item.wifiSsid ? `<div data-copy="${escapeHTML(item.wifiSsid)}" title="Tap to copy SSID" class="${tapClass} flex items-center justify-between gap-2 bg-obsidian-950 border border-zinc-800/90 rounded-xl px-2.5 py-2"><span class="text-zinc-500 shrink-0">SSID:</span><div class="flex items-center gap-1.5 min-w-0"><span class="font-mono text-cyan-300 truncate">${escapeHTML(item.wifiSsid)}</span><span class="shrink-0 text-[10px] px-1.5 py-0.5 rounded bg-zinc-800 text-zinc-400 font-mono">${escapeHTML(secLabel)}</span></div></div>` : ""}
      ${item.wifiPassword ? `<div data-copy="${escapeHTML(item.wifiPassword)}" title="Tap to copy Wi-Fi password" class="${tapClass} flex items-center justify-between gap-2 bg-obsidian-950 border border-zinc-800/90 rounded-xl px-2.5 py-2"><span class="text-zinc-500 shrink-0">Pass:</span><div class="flex items-center gap-1.5 shrink-0"><span class="font-mono text-zinc-200 pass-mask" data-real="${escapeHTML(item.wifiPassword)}">••••••••</span><button type="button" class="reveal-btn no-copy text-[10px] px-2 py-0.5 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-300">Show</button><button type="button" data-qr-item-id="${escapeHTML(item.id)}" data-qr-field="wifi-pass" class="qr-open-btn no-copy text-[10px] px-1.5 py-0.5 rounded bg-zinc-800 hover:bg-saffron-500 hover:text-black text-saffron-400 font-mono transition" title="Password-only QR">QR</button></div></div>` : ""}
      ${item.wifiSsid && !item._lockedByOtherKey ? `<button type="button" data-qr-item-id="${escapeHTML(item.id)}" data-qr-field="wifi" class="qr-open-btn no-copy w-full py-2 px-3 rounded-xl bg-cyan-500/15 hover:bg-cyan-500 hover:text-black border border-cyan-500/35 text-cyan-300 font-semibold text-[11px] transition flex items-center justify-center gap-1.5"><span>Scan Wi-Fi Connect QR</span></button>` : ""}
    </div>`;
  } else if (item.type === "location") {
    const mapsHref = sanitizeHttpUrl(buildGoogleMapsURL(item.address, item.coords));
    bodyBlock = `<div class="space-y-1.5 text-xs">
      ${item.address ? `<div data-copy="${escapeHTML(item.address)}" title="Tap to copy address" class="${tapClass} flex items-start justify-between gap-2 bg-obsidian-950 border border-zinc-800/90 rounded-xl px-2.5 py-2"><span class="text-zinc-500 shrink-0">Place:</span><span class="text-zinc-200 text-right break-words min-w-0">${escapeHTML(item.address)}</span></div>` : ""}
      ${item.coords ? `<div data-copy="${escapeHTML(item.coords)}" title="Tap to copy pin" class="${tapClass} flex items-center justify-between gap-2 bg-obsidian-950 border border-zinc-800/90 rounded-xl px-2.5 py-2"><span class="text-zinc-500 shrink-0">Pin:</span><span class="font-mono text-[11px] text-zinc-300 truncate min-w-0">${escapeHTML(item.coords)}</span></div>` : ""}
      ${mapsHref ? `<div data-copy="${escapeHTML(mapsHref)}" title="Tap to copy Maps link" class="${tapClass} flex items-center justify-between gap-2 bg-obsidian-950 border border-zinc-800/90 rounded-xl px-2.5 py-2"><span class="text-zinc-500 truncate min-w-0">${escapeHTML(mapsHref)}</span><div class="flex items-center gap-1.5 shrink-0"><button type="button" data-qr-item-id="${escapeHTML(item.id)}" data-qr-field="maps" class="qr-open-btn no-copy text-[10px] px-1.5 py-0.5 rounded bg-zinc-800 hover:bg-saffron-500 hover:text-black text-saffron-400 font-mono transition" title="Show Maps QR">QR</button><a href="${escapeHTML(mapsHref)}" target="_blank" rel="noopener" class="no-copy text-[10px] px-2 py-0.5 rounded bg-saffron-500/20 hover:bg-saffron-500 hover:text-black text-saffron-400 font-medium transition">Maps &rarr;</a></div></div>` : ""}
    </div>`;
  } else if (item.type === "image") {
    const rawLink = sanitizeHttpUrl(item.imageUrl || ""), previewSrc = rawLink ? resolveImagePreviewURL(rawLink) : "";
    bodyBlock = `<div class="space-y-2 bg-obsidian-950 border border-zinc-800/90 rounded-xl p-2 text-xs">
      ${previewSrc ? `<div class="relative group overflow-hidden rounded-lg bg-black/60 flex items-center justify-center max-h-44"><img src="${escapeHTML(previewSrc)}" alt="${escapeHTML(item.title)}" decoding="async" data-lightbox-src="${escapeHTML(previewSrc)}" data-lightbox-title="${escapeHTML(item.title)}" data-lightbox-drive="${escapeHTML(rawLink)}" class="vault-thumb open-lightbox-btn max-h-44 w-full object-contain cursor-zoom-in transition group-hover:scale-[1.02]" /><div class="vault-thumb-fallback hidden py-6 px-3 text-center text-[11px] text-zinc-400">Preview unavailable (set Drive access to "Anyone with the link").</div></div>` : ""}
      ${rawLink ? `<div data-copy="${escapeHTML(rawLink)}" title="Tap to copy Drive link" class="${tapClass} flex items-center justify-between gap-2 bg-obsidian-900/90 border border-zinc-800 rounded-lg px-2.5 py-1.5"><span class="font-mono text-[11px] text-zinc-400 truncate min-w-0">${escapeHTML(rawLink)}</span><div class="flex items-center gap-1.5 shrink-0"><button type="button" data-qr-item-id="${escapeHTML(item.id)}" data-qr-field="drive" class="qr-open-btn no-copy text-[10px] px-1.5 py-0.5 rounded bg-zinc-800 hover:bg-saffron-500 hover:text-black text-saffron-400 font-mono transition" title="Show Drive Link QR">QR</button><button type="button" data-lightbox-src="${escapeHTML(previewSrc)}" data-lightbox-title="${escapeHTML(item.title)}" data-lightbox-drive="${escapeHTML(rawLink)}" class="open-lightbox-btn no-copy text-[10px] px-2 py-0.5 rounded bg-zinc-800 hover:bg-zinc-700 text-saffron-400 font-medium">Zoom</button><a href="${escapeHTML(rawLink)}" target="_blank" rel="noopener" class="no-copy text-[10px] px-2 py-0.5 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-200">Drive</a></div></div>` : ""}
    </div>`;
  }

  const notesArr = getItemNotesArray(item);
  const notesBlock = notesArr.length ? `<div class="space-y-1.5 pt-0.5">${notesArr.map((n, nIdx) => `<div class="flex items-start gap-2"><span data-copy="${escapeHTML(n.label)}" title="Tap to copy label" class="${tapClass} text-[11px] font-mono font-semibold text-saffron-400 shrink-0 max-w-[96px] truncate pt-1.5 px-1 rounded-lg">${escapeHTML(n.label)}</span><div data-copy="${escapeHTML(n.text)}" title="Tap to copy note" class="${tapClass} flex-1 min-w-0 bg-obsidian-950/90 border border-zinc-800/80 rounded-2xl px-3 py-1.5 text-[11px] text-zinc-300 leading-relaxed whitespace-pre-wrap break-words max-h-16 overflow-y-auto">${escapeHTML(n.text)}</div>${!item._lockedByOtherKey && (item.type === "note" || item.type === "text") ? `<button type="button" data-qr-item-id="${escapeHTML(item.id)}" data-qr-field="note" data-qr-note-idx="${nIdx}" class="qr-open-btn no-copy shrink-0 mt-1 text-[10px] px-1.5 py-0.5 rounded bg-zinc-800 hover:bg-saffron-500 hover:text-black text-saffron-400 font-mono transition" title="Show QR">QR</button>` : ""}</div>`).join("")}</div>` : "";

  const tags = getItemTags(item);
  const tagsBlock = tags.length ? `<div class="flex flex-wrap items-center gap-1 pt-0.5">${tags.map(t => `<button type="button" data-tag-filter="${escapeHTML(t)}" class="tag-filter-btn no-copy px-2 py-0.5 rounded-full text-[10px] font-mono bg-zinc-900 hover:bg-saffron-500/20 text-zinc-400 hover:text-saffron-300 border border-zinc-800 transition">#${escapeHTML(t)}</button>`).join("")}</div>` : "";

  const canEdit = !item._lockedByOtherKey && (isOwner || isAdminInspector);
  const actionButtons = !isOwner && !isAdminInspector ? `<span class="text-zinc-500 italic">Shared View</span>`
    : !isTrashed ? `${canEdit ? `<button type="button" data-edit-id="${escapeHTML(item.id)}" class="edit-entry-btn no-copy px-1.5 py-0.5 rounded hover:bg-zinc-800 text-zinc-300 hover:text-saffron-400 font-medium transition">Edit</button>` : `<span class="text-zinc-500 italic">Locked (E2EE)</span>`}<button type="button" data-soft-del-id="${escapeHTML(item.id)}" class="soft-del-btn no-copy px-1.5 py-0.5 rounded hover:bg-amber-950/50 text-amber-400 hover:text-amber-300 font-medium transition">Trash</button>${anyAdmin ? `<button type="button" data-perm-del-id="${escapeHTML(item.id)}" class="perm-del-btn no-copy px-1.5 py-0.5 rounded hover:bg-red-950/60 text-red-400 hover:text-red-300 font-semibold transition">Purge</button>` : ""}`
    : `${(canUserRestore || anyAdmin) ? `<button type="button" data-restore-id="${escapeHTML(item.id)}" class="restore-entry-btn no-copy px-1.5 py-0.5 rounded hover:bg-emerald-950/60 text-emerald-400 hover:text-emerald-300 font-semibold transition">Restore</button>` : ""}${anyAdmin ? `<button type="button" data-perm-del-id="${escapeHTML(item.id)}" class="perm-del-btn no-copy px-1.5 py-0.5 rounded hover:bg-red-950/60 text-red-400 hover:text-red-300 font-semibold transition">Delete Forever</button>` : `<span class="text-zinc-500 italic">30d Trash</span>`}`;

  const borderStyle = isTrashed ? "border-amber-900/50"
    : showArrange ? "border-saffron-500/45 cursor-grab select-none"
    : (expiryInfo && expiryInfo.days <= 1) ? "border-red-500/45"
    : (!isOwner && !isAdminInspector ? "border-saffron-500/25" : "border-zinc-800 hover:border-zinc-700");

  return `<div data-card-id="${escapeHTML(item.id)}" draggable="${showArrange}" class="${!isAdminInspector && !isTrashed ? "vault-arrangeable-card" : ""} card-surface border ${borderStyle} rounded-2xl p-4 flex flex-col justify-between gap-3 transition">
    <div class="space-y-2.5 min-w-0">${arrangeBar}<div class="flex items-start justify-between gap-2"><h4 data-copy="${escapeHTML(item.title)}" title="Tap to copy title" class="${tapClass} min-w-0 flex-1 rounded-lg px-1 -mx-1 font-semibold text-sm text-white leading-snug break-words flex items-center gap-1.5">${isPinned ? `<span class="text-saffron-400 text-xs shrink-0">★</span>` : ""}<span class="min-w-0 break-words">${escapeHTML(item.title)}</span></h4><div class="flex flex-wrap items-center justify-end gap-1 shrink-0">${ownerBadge}${sensitiveBadge}${shareBadge}${trashBadge}${typeMap[item.type] || typeMap.text}</div></div>${statusStrip}${bodyBlock}${notesBlock}${tagsBlock}</div>
    <div class="flex items-center justify-between gap-2 pt-2 border-t border-zinc-800/70 text-[11px] text-zinc-500"><span class="shrink-0">${isTrashed ? `Deleted ${new Date(item.deletedAt).toLocaleDateString()}` : new Date(item.updatedAt).toLocaleDateString()}</span><div class="flex items-center gap-1.5 shrink-0">${actionButtons}</div></div>
  </div>`;
}

// --- GLOBAL EVENT LISTENERS ---
document.addEventListener("error", (e) => {
  const img = e.target.closest?.(".vault-thumb");
  if (!img) return;
  img.classList.add("hidden");
  img.parentElement?.querySelector(".vault-thumb-fallback")?.classList.remove("hidden");
}, true);

const lightboxModal = document.getElementById("image-lightbox");
document.getElementById("close-lightbox-btn").addEventListener("click", () => lightboxModal.classList.add("hidden"));
lightboxModal.addEventListener("click", (e) => { if (e.target === lightboxModal) lightboxModal.classList.add("hidden"); });
["entry-modal", "cloud-modal"].forEach(id => { const el = document.getElementById(id); el.addEventListener("click", (e) => { if (e.target === el) el.classList.add("hidden"); }); });

document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "l" && state.currentUser && !state.isVaultLocked) {
    e.preventDefault(); lockVault("Quick Lock"); return;
  }
  if (state.isVaultLocked) return;
  if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) {
    if (!document.getElementById("app-view").classList.contains("hidden") && !document.getElementById("tab-vault").classList.contains("hidden")) {
      e.preventDefault(); document.getElementById("search-input").focus();
    }
  } else if (e.key === "Escape") {
    closeQrTransferModal();
    ["entry-modal", "image-lightbox", "cloud-modal"].forEach(id => document.getElementById(id)?.classList.add("hidden"));
    if (!document.getElementById("admin-auth-modal").classList.contains("hidden")) document.getElementById("admin-auth-cancel-btn")?.click();
    if (!document.getElementById("confirm-modal").classList.contains("hidden")) document.getElementById("confirm-cancel-btn")?.click();
  }
});

document.addEventListener("click", async (e) => {
  if (state.isVaultLocked) return;
  
const transferBtn = e.target.closest(".transfer-qr-trigger");
  if (transferBtn) {
    const item = state.items[transferBtn.dataset.transferCardId];
    clearCardTransferOverlays();
    if (!item) return;
    const { codeId, raw } = createOneTimeTransferPayload(item);
    openQrTransferModal({
      title: item.title,
      subtitle: `One-Time Transfer QR (${codeId}) • Expires in 5m`,
      qrText: raw,
      copyText: raw,
      sensitive: Boolean(item.sensitive || item.password || item.wifiPassword)
    });
    return;
  }
  
  const qrBtn = e.target.closest(".qr-open-btn");
  if (qrBtn) {
    const item = state.items[qrBtn.dataset.qrItemId];
    const noteIdx = qrBtn.dataset.qrNoteIdx !== undefined ? Number(qrBtn.dataset.qrNoteIdx) : -1;
    openItemFieldQr(item, qrBtn.dataset.qrField, noteIdx);
    return;
  }

  const tagBtn = e.target.closest(".tag-filter-btn");
  if (tagBtn) {
    const clicked = tagBtn.dataset.tagFilter || "";
    state.activeTag = state.activeTag === clicked ? "" : clicked;
    switchTab("vault");
    renderVault();
    return;
  }

  const arrBtn = e.target.closest(".arrange-act-btn");
  if (arrBtn && state.arrangeMode) {
    const cardId = arrBtn.dataset.cardId, act = arrBtn.dataset.arrangeAct, visibleIds = getCurrentlyVisibleVaultIds(), idx = visibleIds.indexOf(cardId);
    if (idx === -1) return;
    const { pinned } = getUserCardLayout(); let nextPinned = [...pinned];
    if (act === "left" && idx > 0) { [visibleIds[idx - 1], visibleIds[idx]] = [visibleIds[idx], visibleIds[idx - 1]]; await applyReorderedVisibleIds(visibleIds, nextPinned); }
    else if (act === "right" && idx < visibleIds.length - 1) { [visibleIds[idx + 1], visibleIds[idx]] = [visibleIds[idx], visibleIds[idx + 1]]; await applyReorderedVisibleIds(visibleIds, nextPinned); }
    else if (act === "pin") {
      const [moved] = visibleIds.splice(idx, 1);
      if (nextPinned.includes(cardId)) { nextPinned = nextPinned.filter(id => id !== cardId); visibleIds.push(moved); showToast("Unpinned card", "info"); }
      else { nextPinned.unshift(cardId); visibleIds.unshift(moved); showToast("Pinned card to top", "success"); }
      await applyReorderedVisibleIds(visibleIds, nextPinned);
    }
    return;
  }

  if (!(e.target.closest(".vault-arrangeable-card") && state.arrangeMode) && !e.target.closest(".no-copy")) {
    const tapEl = e.target.closest("[data-copy]");
    if (tapEl && tapEl.dataset.copy) { await copyTextToClipboard(tapEl.dataset.copy, tapEl); return; }
  }

  const lbBtn = e.target.closest(".open-lightbox-btn");
  if (lbBtn) {
    document.getElementById("lightbox-img").src = sanitizeHttpUrl(lbBtn.dataset.lightboxSrc || "");
    document.getElementById("lightbox-title").textContent = lbBtn.dataset.lightboxTitle || "Image Preview";
    document.getElementById("lightbox-drive-link").href = sanitizeHttpUrl(lbBtn.dataset.lightboxDrive || "") || "#";
    lightboxModal.classList.remove("hidden");
    return;
  }

  const revealBtn = e.target.closest(".reveal-btn");
  if (revealBtn) { const span = revealBtn.previousElementSibling, hidden = span.textContent === "••••••••"; span.textContent = hidden ? span.dataset.real : "••••••••"; revealBtn.textContent = hidden ? "Hide" : "Show"; return; }

  const editBtn = e.target.closest(".edit-entry-btn");
  if (editBtn) {
    const item = state.items[editBtn.dataset.editId];
    if (!item || item._lockedByOtherKey) { showToast("Cannot edit an entry encrypted with another user's key.", "error"); return; }
    if (item.ownerId !== state.currentUser.userId && isAssignedAdmin() && !(await requireAdminActionAuth(`Edit "${item.title}" (@${item.ownerId})`))) return;
    openEntryModal(item); return;
  }

  const softDelBtn = e.target.closest(".soft-del-btn");
  if (softDelBtn) {
    const id = softDelBtn.dataset.softDelId, item = state.items[id]; if (!item) return;
    if (item.ownerId !== state.currentUser.userId && isAssignedAdmin() && !(await requireAdminActionAuth(`Move "${item.title}" (@${item.ownerId}) to Trash`))) return;
    const now = new Date().toISOString(); item.deletedAt = now; item.deletedBy = state.currentUser.userId;
    if (state.rawItems[id]) { state.rawItems[id].deletedAt = now; state.rawItems[id].deletedBy = state.currentUser.userId; }
    await recordDelta("SOFT_DELETE", "items", id, { deletedAt: now, deletedBy: state.currentUser.userId }, `Recoverable 30d by @${item.ownerId}`);
    refreshAllViews(); showToast("Moved to Trash — restorable for 30 days", "info"); return;
  }

  const restoreBtn = e.target.closest(".restore-entry-btn");
  if (restoreBtn) {
    const id = restoreBtn.dataset.restoreId, item = state.items[id]; if (!item) return;
    if (!hasAdminPrivileges() && !isWithin30Days(item)) { showToast("30-day restore window expired.", "error"); return; }
    if (item.ownerId !== state.currentUser.userId && isAssignedAdmin() && !(await requireAdminActionAuth(`Restore "${item.title}" (@${item.ownerId})`))) return;
    const now = new Date().toISOString(); item.deletedAt = null; item.deletedBy = null; item.restoredAt = now; item.restoredBy = state.currentUser.userId; item.updatedAt = now;
    if (state.rawItems[id]) { state.rawItems[id].deletedAt = null; state.rawItems[id].deletedBy = null; state.rawItems[id].updatedAt = now; }
    await recordDelta("RESTORE", "items", id, { deletedAt: null, deletedBy: null, restoredAt: now, restoredBy: state.currentUser.userId, updatedAt: now }, `Restored "${item.title}"`);
    refreshAllViews(); showToast(`Restored "${item.title}"!`, "success"); return;
  }

  const permDelBtn = e.target.closest(".perm-del-btn");
  if (permDelBtn) {
    if (!hasAdminPrivileges()) { showToast("Only Admin can permanently delete records.", "error"); return; }
    const id = permDelBtn.dataset.permDelId, item = state.items[id]; if (!item) return;
    if (!(await requireAdminActionAuth(`Permanently purge "${item.title}" (@${item.ownerId})`))) return;
    if (!(await askConfirmation("Purge Record Forever?", `Permanently erase "${item.title}" (@${item.ownerId})? This cannot be undone.`, "Delete Forever"))) return;
    const titleCopy = item.title, ownerCopy = item.ownerId; delete state.items[id]; delete state.rawItems[id];
    await recordDelta("PERMANENT_DELETE", "items", id, null, `Purged "${titleCopy}" (@${ownerCopy})`); refreshAllViews(); showToast("Record permanently erased", "success");
  }
});

// --- TRASH BULK ACTIONS ---
document.getElementById("admin-empty-trash-btn").addEventListener("click", async () => {
  if (!hasAdminPrivileges()) return;
  const allTrashed = Object.values(state.items).filter(i => Boolean(i.deletedAt));
  if (!allTrashed.length) { showToast("Trash bin is already empty.", "info"); return; }
  if (!(await requireAdminActionAuth(`Empty ${allTrashed.length} trashed item(s)`))) return;
  if (!(await askConfirmation("Empty All Trash Forever?", `Permanently delete all ${allTrashed.length} trashed record(s)?`, `Purge ${allTrashed.length} Item(s)`))) return;
  for (const item of allTrashed) { delete state.items[item.id]; delete state.rawItems[item.id]; await recordDelta("PERMANENT_DELETE", "items", item.id, null, `Emptied "${item.title}" (@${item.ownerId})`); }
  refreshAllViews(); showToast(`Purged ${allTrashed.length} trashed record(s).`, "success");
});

document.getElementById("admin-purge-expired-btn").addEventListener("click", async () => {
  if (!hasAdminPrivileges()) return;
  const expired = Object.values(state.items).filter(i => i.deletedAt && !isWithin30Days(i));
  if (!expired.length) { showToast("No expired (>30d) items found.", "info"); return; }
  if (!(await requireAdminActionAuth(`Purge ${expired.length} expired item(s)`))) return;
  if (!(await askConfirmation("Purge Expired Trash?", `Permanently purge ${expired.length} expired record(s)?`, "Purge Expired"))) return;
  for (const item of expired) { delete state.items[item.id]; delete state.rawItems[item.id]; await recordDelta("PERMANENT_DELETE", "items", item.id, null, `Purged expired "${item.title}"`); }
  refreshAllViews(); showToast(`Purged ${expired.length} expired record(s).`, "success");
});

// --- FILTERS & SEARCH ---
document.querySelectorAll(".filter-btn").forEach(btn => btn.addEventListener("click", () => { setActiveFilter(btn.dataset.filter); renderVault(); }));
const searchInputEl = document.getElementById("search-input"), clearSearchBtn = document.getElementById("clear-search-btn");
searchInputEl.addEventListener("input", (e) => { state.searchQuery = e.target.value; clearSearchBtn.classList.toggle("hidden", !state.searchQuery); renderVault(); });
clearSearchBtn.addEventListener("click", () => { searchInputEl.value = ""; state.searchQuery = ""; clearSearchBtn.classList.add("hidden"); renderVault(); searchInputEl.focus(); });

// Camera Scanner + Shared Redeem Function
const qrScannerModal = document.getElementById("qr-scanner-modal");
const qrScannerVideo = document.getElementById("qr-scanner-video");
const qrScanStatus = document.getElementById("qr-scan-status");
const qrVideoWrap = document.getElementById("qr-video-wrap");
const qrManualInput = document.getElementById("qr-manual-paste-input");

let qrScanStream = null;   // Active MediaStream from rear camera
let qrScanRafId = null;    // requestAnimationFrame loop ID
let qrScanBusy = false;    // Prevents double-firing on consecutive frames

// Stops camera tracks, cancels scan loop, and hides modal
function stopQrScanner() {
  if (qrScanRafId) { cancelAnimationFrame(qrScanRafId); qrScanRafId = null; }
  if (qrScanStream) {
    qrScanStream.getTracks().forEach(t => t.stop());
    qrScanStream = null;
  }
  if (qrScannerVideo) qrScannerVideo.srcObject = null;
  qrScanBusy = false;
  qrScannerModal?.classList.add("hidden");
}

// Validates, atomically claims (local + Firestore transaction), and imports the entry
async function redeemTransferPayload(rawInput) {
  const clean = String(rawInput || "").trim();
  if (!clean || !state.currentUser || state.isVaultLocked) return;

  try {
    const env = JSON.parse(clean);
    if (!env?.codeId || !env?.itemId) {
      showToast("Invalid transfer QR.", "error");
      return;
    }
    if (env.exp && Date.now() > env.exp) {
      showToast("Transfer QR expired.", "error");
      return;
    }
    // 1. Local single-use check
    if (!markTransferRedeemed(env.codeId)) {
      showToast("Already redeemed — re-scanning is blocked.", "error");
      return;
    }
    // 2. Atomic Firestore transaction (blocks two devices racing on the same codeId)
    if (state.cloudEnabled && state.db) {
      try {
        const codeRef = doc(state.db, "saffron_vault", state.ns, "transfer_codes", env.codeId);
        const claimed = await runTransaction(state.db, async (tx) => {
          const snap = await tx.get(codeRef);
          if (snap.exists() && snap.data()?.redeemed) return false;
          tx.set(codeRef, {
            codeId: env.codeId,
            itemId: env.itemId,
            ownerId: env.ownerId || "",
            redeemed: true,
            redeemedBy: state.currentUser.userId,
            redeemedAt: new Date().toISOString()
          });
          return true;
        });
        if (!claimed) {
          showToast("Already redeemed on another device — re-scan blocked.", "error");
          return;
        }
      } catch {
        showToast("Could not verify one-time code with cloud ledger.", "error");
        return;
      }
    }
    // 3. Locate & clone source entry into the recipient's private vault
    const sourceItem = state.items[env.itemId];
    if (!sourceItem) {
      showToast(`Target entry (${env.itemId}) not accessible in this vault.`, "error");
      return;
    }
    const importedId = `item_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    const now = new Date().toISOString();
    const copyRecord = {
      ...sourceItem,
      id: importedId,
      ownerId: state.currentUser.userId,
      shareMode: "private",
      sharedWith: [],
      createdAt: now,
      updatedAt: now
    };
    const encRecord = await encodeVaultRecordForStorage(copyRecord);
    state.items[importedId] = copyRecord;
    state.rawItems[importedId] = encRecord;
    await recordDelta("ADD", "items", importedId, encRecord, `Imported via 1x QR (${env.codeId})`);
    refreshAllViews();
    showToast(`Imported "${copyRecord.title}" (one-time code consumed).`, "success");
  } catch {
    showToast("Could not parse transfer QR payload.", "error");
  }
}

// Opens rear camera if supported; gracefully falls back to paste box otherwise
async function startQrCameraScan() {
  if (!navigator.mediaDevices?.getUserMedia || !("BarcodeDetector" in window)) {
    qrVideoWrap?.classList.add("hidden");
    qrScanStatus.textContent = "Camera QR scan unavailable — paste code below.";
    return;
  }
  qrVideoWrap?.classList.remove("hidden");
  qrScanStatus.textContent = "Point camera at a transfer QR...";
  try {
    qrScanStream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: "environment" },
      audio: false
    });
    qrScannerVideo.srcObject = qrScanStream;
    await qrScannerVideo.play();
    const detector = new BarcodeDetector({ formats: ["qr_code"] });

    const scanFrame = async () => {
      if (!qrScanStream || qrScanBusy) return;
      try {
        const codes = await detector.detect(qrScannerVideo);
        if (codes.length && codes[0].rawValue) {
          qrScanBusy = true;
          const val = codes[0].rawValue;
          stopQrScanner();
          await redeemTransferPayload(val);
          return;
        }
      } catch {}
      qrScanRafId = requestAnimationFrame(scanFrame);
    };
    qrScanRafId = requestAnimationFrame(scanFrame);
  } catch {
    qrVideoWrap?.classList.add("hidden");
    qrScanStatus.textContent = "Camera blocked — paste transfer code below.";
  }
}

// Open scanner modal when tapping [QR] next to + New Entry
document.getElementById("scan-transfer-qr-btn")?.addEventListener("click", () => {
  if (!state.currentUser || state.isVaultLocked) return;
  qrManualInput.value = "";
  qrScannerModal.classList.remove("hidden");
  startQrCameraScan();
});

// Close handlers (X button and backdrop click)
document.getElementById("close-qr-scanner-modal")?.addEventListener("click", stopQrScanner);
qrScannerModal?.addEventListener("click", (e) => { if (e.target === qrScannerModal) stopQrScanner(); });

// Manual paste fallback inside the modal
document.getElementById("qr-manual-redeem-btn")?.addEventListener("click", async () => {
  const val = qrManualInput.value.trim();
  if (!val) return;
  stopQrScanner();
  await redeemTransferPayload(val);
});
// --- ENTRY MODAL (PASSWORD HISTORY, WI-FI, EXPIRY, NOTES, TAGS, 2FA, EXPIRING SHARES) ---
const notesListContainer = document.getElementById("notes-list-container");
// --- NOTES RE ARRANGER
const DEFAULT_NOTE_LABEL_RE = /^#\d+$/;
let draggedNoteRow = null;
let noteLongPressTimer = null;
let noteTouchDragActive = false;
let noteTouchStartY = 0;

function syncDefaultNoteLabels() {
  const rows = Array.from(notesListContainer.querySelectorAll(".note-row"));
  rows.forEach((row, idx) => {
    const lblInput = row.querySelector(".entry-note-label-input");
    if (!lblInput) return;
    const cur = lblInput.value.trim();
    if (!cur || DEFAULT_NOTE_LABEL_RE.test(cur)) {
      lblInput.value = `#${idx + 1}`;
      lblInput.placeholder = `#${idx + 1}`;
    }
  });
}

function clearNoteLongPress() {
  if (noteLongPressTimer) {
    clearTimeout(noteLongPressTimer);
    noteLongPressTimer = null;
  }
}

function stopNoteTouchDrag() {
  clearNoteLongPress();
  noteTouchDragActive = false;
  notesListContainer.querySelectorAll(".note-row").forEach(r => {
    r.classList.remove("opacity-80", "ring-1", "ring-saffron-500", "bg-saffron-500/5");
  });
  draggedNoteRow = null;
}

function renderNoteInputs(notesArray = [{ label: "#1", text: "" }]) {
  const list = notesArray.length ? notesArray : [{ label: "#1", text: "" }];
  notesListContainer.innerHTML = list.map((itemObj, idx) => {
    const lbl = typeof itemObj === "object" ? (itemObj.label || `#${idx + 1}`) : `#${idx + 1}`;
    const txt = typeof itemObj === "object" ? (itemObj.text || "") : String(itemObj || "");
    return `<div class="note-row flex items-center gap-2 rounded-2xl transition" draggable="true">
      <button type="button" title="Drag or hold to reorder" aria-label="Reorder note" class="note-drag-handle shrink-0 w-6 h-8 rounded-lg bg-zinc-900/90 hover:bg-zinc-800 border border-zinc-800 text-zinc-400 hover:text-saffron-400 text-xs font-mono flex items-center justify-center cursor-grab active:cursor-grabbing touch-none select-none">⋮⋮</button>
      <input type="text" value="${escapeHTML(lbl)}" placeholder="#${idx + 1}" class="entry-note-label-input w-24 shrink-0 bg-obsidian-950/80 border border-zinc-800/80 hover:border-zinc-700 focus:border-saffron-500 rounded-xl px-2 py-1.5 text-[11px] font-mono font-semibold text-saffron-400 focus:outline-none transition" />
      <textarea rows="1" placeholder="Write note..." class="entry-note-textarea flex-1 min-w-0 bg-obsidian-950 border border-zinc-800 rounded-2xl px-3 py-1.5 text-xs text-white leading-snug focus:outline-none focus:border-saffron-500 resize-y min-h-[34px]">${escapeHTML(txt)}</textarea>
      ${list.length > 1 ? `<button type="button" class="remove-note-row-btn shrink-0 w-6 h-6 rounded-full bg-zinc-900 hover:bg-red-950/60 border border-zinc-800 text-zinc-400 hover:text-red-300 text-xs flex items-center justify-center">&times;</button>` : ""}
    </div>`;
  }).join("");
}

notesListContainer.addEventListener("dragstart", (e) => {
  const row = e.target.closest(".note-row");
  if (!row) return;
  draggedNoteRow = row;
  row.classList.add("opacity-60");
  if (e.dataTransfer) {
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData("text/plain", "note-row");
  }
});

notesListContainer.addEventListener("dragover", (e) => {
  if (!draggedNoteRow) return;
  const target = e.target.closest(".note-row");
  if (!target || target === draggedNoteRow) return;
  e.preventDefault();
  const rect = target.getBoundingClientRect();
  const before = e.clientY < rect.top + rect.height / 2;
  notesListContainer.insertBefore(draggedNoteRow, before ? target : target.nextSibling);
});

notesListContainer.addEventListener("dragend", () => {
  if (draggedNoteRow) draggedNoteRow.classList.remove("opacity-60");
  draggedNoteRow = null;
  syncDefaultNoteLabels();
});

notesListContainer.addEventListener("touchstart", (e) => {
  const handle = e.target.closest(".note-drag-handle");
  const row = e.target.closest(".note-row");
  if (!handle || !row || e.touches.length !== 1) return;
  noteTouchStartY = e.touches[0].clientY;
  clearNoteLongPress();
  noteLongPressTimer = setTimeout(() => {
    draggedNoteRow = row;
    noteTouchDragActive = true;
    row.classList.add("opacity-80", "ring-1", "ring-saffron-500", "bg-saffron-500/5");
    if (navigator.vibrate) navigator.vibrate(15);
  }, 350);
}, { passive: true });

notesListContainer.addEventListener("touchmove", (e) => {
  const touch = e.touches[0];
  if (!touch) return;
  if (!noteTouchDragActive) {
    if (Math.abs(touch.clientY - noteTouchStartY) > 10) clearNoteLongPress();
    return;
  }
  e.preventDefault();
  const elAtPoint = document.elementFromPoint(touch.clientX, touch.clientY);
  const target = elAtPoint?.closest?.(".note-row");
  if (target && target !== draggedNoteRow && notesListContainer.contains(target)) {
    const rect = target.getBoundingClientRect();
    const before = touch.clientY < rect.top + rect.height / 2;
    notesListContainer.insertBefore(draggedNoteRow, before ? target : target.nextSibling);
  }
}, { passive: false });

notesListContainer.addEventListener("touchend", () => {
  if (noteTouchDragActive) syncDefaultNoteLabels();
  stopNoteTouchDrag();
});
notesListContainer.addEventListener("touchcancel", stopNoteTouchDrag);

function getCurrentModalNotes() { return Array.from(notesListContainer.querySelectorAll(".note-row")).map((row, idx) => ({ label: row.querySelector(".entry-note-label-input")?.value.trim() || `#${idx + 1}`, text: row.querySelector(".entry-note-textarea")?.value || "" })); }
document.getElementById("add-note-field-btn").addEventListener("click", () => { const cur = getCurrentModalNotes(); cur.push({ label: `#${cur.length + 1}`, text: "" }); renderNoteInputs(cur); const t = notesListContainer.querySelectorAll(".entry-note-textarea"); if (t.length) t[t.length - 1].focus(); });
notesListContainer.addEventListener("click", (e) => { const rem = e.target.closest(".remove-note-row-btn"); if (!rem) return; const idx = Array.from(notesListContainer.querySelectorAll(".note-row")).indexOf(rem.closest(".note-row")); const cur = getCurrentModalNotes(); if (idx > -1) cur.splice(idx, 1); renderNoteInputs(cur); });

document.querySelectorAll(".quick-tag-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    const inp = document.getElementById("entry-tags");
    const cur = parseTagsInput(inp.value);
    const t = btn.dataset.quickTag;
    if (t && !cur.includes(t)) cur.push(t);
    inp.value = cur.join(", ");
  });
});

document.querySelectorAll(".quick-expiry-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    const days = Number(btn.dataset.expiryDays) || 30;
    const d = new Date();
    d.setDate(d.getDate() + days);
    document.getElementById("entry-expires-on").value = toLocalISODate(d);
  });
});
document.getElementById("clear-expiry-btn").addEventListener("click", () => {
  document.getElementById("entry-expires-on").value = "";
});

function generateStrongPassword(len = 16) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*";
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  return Array.from(arr, b => chars[b % chars.length]).join("");
}

const entryModal = document.getElementById("entry-modal"), entryTypeEl = document.getElementById("entry-type"), shareModeEl = document.getElementById("entry-share-mode"), shareExpiryEl = document.getElementById("entry-share-expiry"), imageUrlInputEl = document.getElementById("entry-image-url"), entryPasswordInputEl = document.getElementById("entry-password"), toggleEntryPassBtn = document.getElementById("toggle-entry-pass-btn");
const wifiPassInputEl = document.getElementById("entry-wifi-pass"), toggleWifiPassBtn = document.getElementById("toggle-wifi-pass-btn");
let editingExistingShareExpiry = null;
let editingPasswordHistory = [];
let editingOriginalPassword = "";

function renderPasswordHistoryDrawer(historyArr = []) {
  const wrapper = document.getElementById("pass-history-wrapper");
  const listEl = document.getElementById("pass-history-list");
  const countEl = document.getElementById("pass-history-count");
  const chevEl = document.getElementById("pass-history-chevron");

  listEl.classList.add("hidden");
  chevEl.innerHTML = "&#9662;";

  if (!historyArr.length) {
    wrapper.classList.add("hidden");
    listEl.innerHTML = "";
    countEl.textContent = "0";
    return;
  }

  wrapper.classList.remove("hidden");
  countEl.textContent = String(historyArr.length);
  listEl.innerHTML = historyArr.map((entry, idx) => {
    const dt = entry.changedAt ? new Date(entry.changedAt).toLocaleDateString() : "Previous";
    return `<div class="flex items-center justify-between gap-2 bg-obsidian-900 border border-zinc-800 rounded-lg px-2.5 py-1.5 text-[11px]">
      <div class="min-w-0 flex-1">
        <span class="hist-pass-mask font-mono text-zinc-200 block truncate" data-real="${escapeHTML(entry.password)}">••••••••</span>
        <span class="text-[10px] text-zinc-500">Replaced ${escapeHTML(dt)}</span>
      </div>
      <div class="flex items-center gap-1 shrink-0">
        <button type="button" data-hist-act="reveal" data-hist-idx="${idx}" class="hist-act-btn px-1.5 py-0.5 rounded bg-zinc-800 hover:bg-zinc-700 text-[10px] text-zinc-300">Show</button>
        <button type="button" data-hist-act="copy" data-hist-idx="${idx}" class="hist-act-btn px-1.5 py-0.5 rounded bg-zinc-800 hover:bg-zinc-700 text-[10px] text-zinc-300">Copy</button>
        <button type="button" data-hist-act="use" data-hist-idx="${idx}" class="hist-act-btn px-1.5 py-0.5 rounded bg-saffron-500/20 hover:bg-saffron-500 hover:text-black text-[10px] text-saffron-400 font-semibold transition">Use</button>
      </div>
    </div>`;
  }).join("");
}

document.getElementById("toggle-pass-history-btn").addEventListener("click", () => {
  const listEl = document.getElementById("pass-history-list");
  const chevEl = document.getElementById("pass-history-chevron");
  const willShow = listEl.classList.contains("hidden");
  listEl.classList.toggle("hidden", !willShow);
  chevEl.innerHTML = willShow ? "&#9652;" : "&#9662;";
});

document.getElementById("pass-history-list").addEventListener("click", async (e) => {
  const btn = e.target.closest(".hist-act-btn");
  if (!btn) return;
  const idx = Number(btn.dataset.histIdx);
  const entry = editingPasswordHistory[idx];
  if (!entry || !entry.password) return;
  const act = btn.dataset.histAct;
  if (act === "reveal") {
    const maskEl = btn.closest(".flex").parentElement.querySelector(".hist-pass-mask");
    if (!maskEl) return;
    const hidden = maskEl.textContent === "••••••••";
    maskEl.textContent = hidden ? maskEl.dataset.real : "••••••••";
    btn.textContent = hidden ? "Hide" : "Show";
  } else if (act === "copy") {
    await copyTextToClipboard(entry.password, btn);
  } else if (act === "use") {
    entryPasswordInputEl.value = entry.password;
    entryPasswordInputEl.type = "text";
    toggleEntryPassBtn.textContent = "Hide";
    updatePasswordStrengthUI(entry.password);
    showToast("Previous password loaded into field", "info");
  }
});

entryPasswordInputEl.addEventListener("input", () => updatePasswordStrengthUI(entryPasswordInputEl.value));
toggleEntryPassBtn.addEventListener("click", () => { const h = entryPasswordInputEl.type === "password"; entryPasswordInputEl.type = h ? "text" : "password"; toggleEntryPassBtn.textContent = h ? "Hide" : "Show"; });
toggleWifiPassBtn.addEventListener("click", () => { const h = wifiPassInputEl.type === "password"; wifiPassInputEl.type = h ? "text" : "password"; toggleWifiPassBtn.textContent = h ? "Hide" : "Show"; });

document.getElementById("gen-pass-btn").addEventListener("click", () => {
  entryPasswordInputEl.value = generateStrongPassword(16);
  entryPasswordInputEl.type = "text"; toggleEntryPassBtn.textContent = "Hide"; updatePasswordStrengthUI(entryPasswordInputEl.value);
});
document.getElementById("gen-wifi-pass-btn").addEventListener("click", () => {
  wifiPassInputEl.value = generateStrongPassword(14);
  wifiPassInputEl.type = "text"; toggleWifiPassBtn.textContent = "Hide";
});

entryTypeEl.addEventListener("change", () => {
  const t = entryTypeEl.value;
  document.getElementById("credential-fields").classList.toggle("hidden", t !== "credential");
  document.getElementById("wifi-fields").classList.toggle("hidden", t !== "wifi");
  document.getElementById("location-fields").classList.toggle("hidden", t !== "location");
  document.getElementById("image-fields").classList.toggle("hidden", t !== "image");
  document.getElementById("entry-wifi-ssid").required = (t === "wifi");
  document.getElementById("entry-address").required = (t === "location");
  document.getElementById("entry-image-url").required = (t === "image");
  document.getElementById("entry-notes-label").textContent = ({
    credential: "Notes (Click #1 to label)",
    wifi: "Wi-Fi Notes (Router IP, Guest Info)",
    location: "Location Notes",
    image: "Image Notes / Captions",
    note: "Note Content(s) *",
    text: "Text Content(s) *"
  })[t] || "Notes";
});

imageUrlInputEl.addEventListener("input", () => { const res = sanitizeHttpUrl(resolveImagePreviewURL(imageUrlInputEl.value)), box = document.getElementById("image-preview-box"); if (res) { document.getElementById("entry-image-preview").src = res; box.classList.remove("hidden"); } else box.classList.add("hidden"); });
shareModeEl.addEventListener("change", () => {
  const mode = shareModeEl.value;
  document.getElementById("specific-users-picker").classList.toggle("hidden", mode !== "specific");
  document.getElementById("share-expiry-wrapper").classList.toggle("hidden", mode === "private");
});

function syncShareExpiryOptions(existingExpMs = null) {
  editingExistingShareExpiry = existingExpMs && existingExpMs > Date.now() ? existingExpMs : null;
  const keepOpt = shareExpiryEl.querySelector('option[value="keep"]');
  if (keepOpt) keepOpt.remove();
  if (editingExistingShareExpiry) {
    const opt = document.createElement("option");
    opt.value = "keep";
    opt.textContent = `Keep Current (${formatShareExpiryShort(editingExistingShareExpiry)} left)`;
    shareExpiryEl.prepend(opt);
    shareExpiryEl.value = "keep";
  } else {
    shareExpiryEl.value = "none";
  }
}

function resolveSelectedShareExpiry(mode, choice) {
  if (mode === "private" || choice === "none") return null;
  if (choice === "keep") return editingExistingShareExpiry;
  const durations = { "1h": 3600000, "24h": 86400000, "7d": 7 * 86400000 };
  return durations[choice] ? Date.now() + durations[choice] : null;
}

function updateShareSelectedCount() { const el = document.getElementById("share-selected-count"); if (el) el.textContent = `${document.querySelectorAll(".share-user-checkbox:checked").length} selected`; }
function populateShareUsersCheckboxes(ownerId, selectedUserIds = []) {
  const container = document.getElementById("specific-users-list"), ids = Array.from(new Set([...Object.values(state.users).map(u => u.userId), ...selectedUserIds].filter(uid => uid && uid !== ownerId)));
  container.innerHTML = ids.length ? ids.map(uid => `<label class="flex items-center gap-2 bg-obsidian-900 border border-zinc-800 rounded-lg px-2.5 py-1.5 text-xs text-zinc-200 cursor-pointer hover:border-saffron-500/50 min-w-0"><input type="checkbox" value="${escapeHTML(uid)}" ${selectedUserIds.includes(uid) ? "checked" : ""} class="share-user-checkbox accent-saffron-500 rounded shrink-0" /><span class="font-mono truncate">@${escapeHTML(uid)}</span></label>`).join("") : `<p class="text-[11px] text-zinc-500 col-span-full">Type a User ID above and click Add.</p>`;
  updateShareSelectedCount();
}
function addManualShareUser() {
  const input = document.getElementById("manual-share-userid-input"), typedUid = authEmailToUserId(input.value.trim().replace(/^@/, "")), ownerId = document.getElementById("entry-owner").value || state.currentUser.userId;
  if (!typedUid) return;
  if (!/^[a-z0-9._-]+$/.test(typedUid)) { showToast("Enter a valid lowercase User ID.", "error"); return; }
  if (typedUid === ownerId) { showToast("You are already the owner.", "info"); return; }
  const selected = Array.from(document.querySelectorAll(".share-user-checkbox:checked")).map(cb => cb.value);
  if (selected.includes(typedUid)) { showToast(`@${typedUid} is already selected.`, "info"); input.value = ""; return; }
  selected.push(typedUid); populateShareUsersCheckboxes(ownerId, selected); input.value = "";
}
document.getElementById("specific-users-list").addEventListener("change", updateShareSelectedCount);
document.getElementById("add-manual-share-user-btn").addEventListener("click", addManualShareUser);
document.getElementById("manual-share-userid-input").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addManualShareUser(); } });

function openEntryModal(item = null) {
  const ownerId = item ? item.ownerId : state.currentUser.userId;
  document.getElementById("entry-modal-title").textContent = item ? "Edit Vault Entry" : "New Vault Entry";
  document.getElementById("entry-id").value = item ? item.id : ""; document.getElementById("entry-owner").value = ownerId;
  entryTypeEl.value = item ? item.type : "credential"; entryTypeEl.dispatchEvent(new Event("change"));
  document.getElementById("entry-title").value = item ? item.title : "";
  document.getElementById("entry-website").value = item ? (item.website || "") : "";
  document.getElementById("entry-username").value = item ? (item.username || "") : "";
  entryPasswordInputEl.type = "password"; toggleEntryPassBtn.textContent = "Show";
  entryPasswordInputEl.value = item ? (item.password || "") : ""; updatePasswordStrengthUI(entryPasswordInputEl.value);
  editingOriginalPassword = item && item.type === "credential" ? (item.password || "") : "";
  editingPasswordHistory = item && Array.isArray(item.passwordHistory) ? [...item.passwordHistory] : [];
  renderPasswordHistoryDrawer(editingPasswordHistory);
  document.getElementById("entry-totp-secret").value = item ? (item.totpSecret || "") : "";

  document.getElementById("entry-wifi-ssid").value = item ? (item.wifiSsid || "") : "";
  document.getElementById("entry-wifi-security").value = item && item.wifiSecurity ? item.wifiSecurity : "WPA";
  wifiPassInputEl.type = "password"; toggleWifiPassBtn.textContent = "Show";
  wifiPassInputEl.value = item ? (item.wifiPassword || "") : "";
  document.getElementById("entry-wifi-hidden").checked = Boolean(item && item.wifiHidden);

  document.getElementById("entry-address").value = item ? (item.address || "") : "";
  document.getElementById("entry-coords").value = item ? (item.coords || "") : "";
  imageUrlInputEl.value = item ? (item.imageUrl || "") : ""; imageUrlInputEl.dispatchEvent(new Event("input"));

  const existingNotes = item ? getItemNotesArray(item) : [{ label: "#1", text: "" }];
  renderNoteInputs(existingNotes.length ? existingNotes : [{ label: "#1", text: "" }]);
  document.getElementById("entry-expires-on").value = item && item.expiresOn ? item.expiresOn : "";
  document.getElementById("entry-tags").value = item ? getItemTags(item).join(", ") : "";
  document.getElementById("entry-sensitive").checked = Boolean(item && item.sensitive);
  shareModeEl.value = item && item.shareMode ? item.shareMode : "private"; shareModeEl.dispatchEvent(new Event("change"));
  syncShareExpiryOptions(item ? getShareExpiryMs(item) : null);
  document.getElementById("manual-share-userid-input").value = "";
  populateShareUsersCheckboxes(ownerId, item && Array.isArray(item.sharedWith) ? item.sharedWith : []);
  entryModal.classList.remove("hidden"); setTimeout(() => document.getElementById("entry-title").focus(), 40);
}

document.getElementById("add-item-btn").addEventListener("click", () => openEntryModal(null));
document.getElementById("close-entry-modal").addEventListener("click", () => entryModal.classList.add("hidden"));
document.getElementById("cancel-entry-btn").addEventListener("click", () => entryModal.classList.add("hidden"));

document.getElementById("entry-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const existingId = document.getElementById("entry-id").value, isEdit = Boolean(existingId);
  const id = existingId || `item_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`, now = new Date().toISOString(), t = entryTypeEl.value, shareMode = shareModeEl.value;
  const sharedWith = shareMode === "specific" ? Array.from(document.querySelectorAll(".share-user-checkbox:checked")).map(cb => cb.value) : [];
  const shareExpiresAt = resolveSelectedShareExpiry(shareMode, shareExpiryEl.value);
  const cleanedNotes = getCurrentModalNotes().map((n, idx) => ({ label: (n.label || `#${idx + 1}`).trim(), text: (n.text || "").trim() })).filter(n => n.text.length > 0);
  if ((t === "note" || t === "text") && !cleanedNotes.length) { showToast("Please enter at least one note/text block.", "error"); return; }

  const nextPassword = t === "credential" ? entryPasswordInputEl.value : "";
  let nextPasswordHistory = t === "credential" ? [...editingPasswordHistory] : [];
  if (isEdit && t === "credential" && editingOriginalPassword && editingOriginalPassword !== nextPassword) {
    nextPasswordHistory = [
      { password: editingOriginalPassword, changedAt: now },
      ...nextPasswordHistory.filter(h => h.password !== editingOriginalPassword)
    ].slice(0, PASSWORD_HISTORY_LIMIT);
  }
  // P-06: Never expose personal password history on shared entries
  if (shareMode !== "private" && nextPasswordHistory.length) {
    nextPasswordHistory = [];
  }

  const rawExpiresOn = document.getElementById("entry-expires-on").value.trim();
  const expiresOn = /^\d{4}-\d{2}-\d{2}$/.test(rawExpiresOn) ? rawExpiresOn : null;
  const rawTotp = t === "credential" ? document.getElementById("entry-totp-secret").value.trim().replace(/\s+/g, "").toUpperCase() : "";

  const plainRecord = {
    id, ownerId: document.getElementById("entry-owner").value || state.currentUser.userId, type: t,
    title: document.getElementById("entry-title").value.trim(),
    website: t === "credential" ? document.getElementById("entry-website").value.trim() : "",
    username: t === "credential" ? document.getElementById("entry-username").value.trim() : "",
    password: nextPassword,
    passwordHistory: nextPasswordHistory,
    totpSecret: rawTotp,
    wifiSsid: t === "wifi" ? document.getElementById("entry-wifi-ssid").value.trim() : "",
    wifiSecurity: t === "wifi" ? document.getElementById("entry-wifi-security").value : "",
    wifiPassword: t === "wifi" ? wifiPassInputEl.value : "",
    wifiHidden: t === "wifi" ? document.getElementById("entry-wifi-hidden").checked : false,
    address: t === "location" ? document.getElementById("entry-address").value.trim() : "",
    coords: t === "location" ? document.getElementById("entry-coords").value.trim() : "",
    imageUrl: t === "image" ? imageUrlInputEl.value.trim() : "",
    notesList: cleanedNotes, notes: cleanedNotes.map(n => `${n.label}: ${n.text}`).join("\n\n"),
    expiresOn,
    tags: parseTagsInput(document.getElementById("entry-tags").value),
    sensitive: document.getElementById("entry-sensitive").checked,
    shareMode, sharedWith, shareExpiresAt,
    deletedAt: isEdit && state.items[id] ? (state.items[id].deletedAt || null) : null,
    createdAt: isEdit && state.items[id] ? state.items[id].createdAt : now, updatedAt: now
  };
  const encRecord = await encodeVaultRecordForStorage(plainRecord);
  state.items[id] = plainRecord; state.rawItems[id] = encRecord;
  if (!isEdit) { const { order, pinned } = getUserCardLayout(); if (!order.includes(id)) await saveUserCardLayout([id, ...order], pinned, false); }
  const shareLabel = shareMode === "all" ? "shared: all" : shareMode === "specific" ? `shared: ${sharedWith.length} user(s)` : "private";
  await recordDelta(isEdit ? "UPDATE" : "ADD", "items", id, encRecord, `${plainRecord.title} [${shareLabel}${shareExpiresAt ? `, exp ${formatShareExpiryShort(shareExpiresAt)}` : ""}]`);
  entryModal.classList.add("hidden"); refreshAllViews(); showToast(isEdit ? "Entry encrypted & updated" : "Entry encrypted & saved", "success");
});

// --- SECURITY TAB ---
function renderSecurityTab() {
  const u = state.currentUser; if (!u) return;
  syncIdleSettingsUI();
  const badge = document.getElementById("twofa-status-badge");
  document.getElementById("twofa-disabled-panel").classList.toggle("hidden", u.twoFactorEnabled);
  document.getElementById("twofa-enabled-panel").classList.toggle("hidden", !u.twoFactorEnabled);
  document.getElementById("twofa-setup-panel").classList.add("hidden");
  badge.textContent = u.twoFactorEnabled ? "Active" : "Disabled";
  badge.className = u.twoFactorEnabled ? "px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-400 shrink-0" : "px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-zinc-800 text-zinc-400 shrink-0";
}

document.getElementById("start-2fa-setup").addEventListener("click", () => {
  state.temp2FASecret = generateBase32Secret(16);
  const qrBox = document.getElementById("qrcode-box"); qrBox.innerHTML = "";
  new QRCode(qrBox, { text: `otpauth://totp/SaffronVault:${encodeURIComponent(state.currentUser.userId)}?secret=${state.temp2FASecret}&issuer=SaffronVault`, width: 150, height: 150 });
  const el = document.getElementById("totp-secret-text"); el.textContent = state.temp2FASecret; el.dataset.copy = state.temp2FASecret;
  document.getElementById("twofa-disabled-panel").classList.add("hidden"); document.getElementById("twofa-setup-panel").classList.remove("hidden");
});
document.getElementById("verify-activate-2fa").addEventListener("click", async () => {
  const code = document.getElementById("confirm-2fa-code").value.trim();
  if (!(await verifyTOTP(state.temp2FASecret, code))) { showToast("Code did not match.", "error"); return; }
  const u = state.users[state.currentUser.userId]; u.twoFactorEnabled = true; u.twoFactorSecret = state.temp2FASecret; state.currentUser = u; safeLocalSet(STORAGE_KEYS.USERS, state.users);
  await recordDelta("UPDATE", "users", u.userId, { twoFactorEnabled: true, twoFactorSecret: u.twoFactorSecret }, "2FA Enabled");
  document.getElementById("confirm-2fa-code").value = ""; renderSecurityTab(); if (hasAdminPrivileges()) renderAdminPanel(); showToast("Authenticator 2FA activated!", "success");
});
document.getElementById("disable-2fa-btn").addEventListener("click", async () => {
  const u = state.users[state.currentUser.userId]; u.twoFactorEnabled = false; u.twoFactorSecret = ""; state.currentUser = u; safeLocalSet(STORAGE_KEYS.USERS, state.users);
  await recordDelta("UPDATE", "users", u.userId, { twoFactorEnabled: false, twoFactorSecret: "" }, "2FA Disabled");
  renderSecurityTab(); if (hasAdminPrivileges()) renderAdminPanel(); showToast("2FA disabled", "info");
});
document.getElementById("change-pass-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const cur = document.getElementById("cur-pass-input").value, next = document.getElementById("new-pass-input").value, btn = document.getElementById("change-pass-submit-btn");
  if (!state.auth?.currentUser) { showToast("Not signed in to Firebase Auth.", "error"); return; }
  btn.disabled = true; btn.textContent = "Re-Encrypting...";
  try {
    const uid = state.currentUser.userId;
    await signInWithEmailAndPassword(state.auth, userIdToAuthEmail(uid), cur);
    const newSecret = `${uid}:${next}`;
    const ownedPrivateItems = Object.values(state.items).filter(i => i.ownerId === uid && i.shareMode === "private" && !i._lockedByOtherKey);
    await updatePassword(state.auth.currentUser, next);
    decryptionCache.clear();
    state.vaultEncryptionSecret = newSecret;
    for (const item of ownedPrivateItems) {
      const reEncrypted = await encodeVaultRecordForStorage(item, newSecret);
      state.rawItems[item.id] = reEncrypted;
      if (state.cloudEnabled && state.db) await updateDoc(doc(state.db, "saffron_vault", state.ns, "items", item.id), { encryptedSecrets: reEncrypted.encryptedSecrets, updatedAt: new Date().toISOString() });
    }
    await recordDelta("UPDATE", "users", uid, { updatedAt: new Date().toISOString() }, `Password updated & ${ownedPrivateItems.length} private entry/entries re-encrypted`);
    e.target.reset(); showToast(`Password updated & ${ownedPrivateItems.length} entry/entries re-encrypted!`, "success");
  } catch (err) {
    showToast(err?.code === "auth/wrong-password" || err?.code === "auth/invalid-credential" ? "Current password is incorrect." : `Password update failed: ${err?.message || err?.code}`, "error");
  } finally { btn.disabled = false; btn.textContent = "Update & Re-Encrypt Vault"; }
});

// --- ADMIN PANEL ---
async function provisionAuthAccount(uid, password) {
  const cfg = getEffectiveFirebaseConfig(); if (!cfg?.apiKey || !cfg?.projectId) throw new Error("Missing Firebase config");
  const secondaryApp = initializeApp(cfg, `saffron-prov-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`);
  try { const sa = getAuth(secondaryApp); await createUserWithEmailAndPassword(sa, userIdToAuthEmail(uid), password); await signOut(sa); return { linkedExisting: false }; }
  catch (err) { if (err?.code === "auth/email-already-in-use") return { linkedExisting: true }; throw err; }
  finally { try { await deleteApp(secondaryApp); } catch {} }
}

document.getElementById("pass-mode-default").addEventListener("click", () => { state.passMode = "default"; document.getElementById("custom-pass-wrapper").classList.add("hidden"); document.getElementById("pass-mode-default").className = "py-2 px-2.5 rounded-xl border border-saffron-500 bg-saffron-500/15 text-saffron-400 text-xs font-semibold transition"; document.getElementById("pass-mode-custom").className = "py-2 px-2.5 rounded-xl border border-zinc-800 bg-obsidian-950 text-zinc-400 text-xs font-medium transition"; });
document.getElementById("pass-mode-custom").addEventListener("click", () => { state.passMode = "custom"; document.getElementById("custom-pass-wrapper").classList.remove("hidden"); document.getElementById("pass-mode-custom").className = "py-2 px-2.5 rounded-xl border border-saffron-500 bg-saffron-500/15 text-saffron-400 text-xs font-semibold transition"; document.getElementById("pass-mode-default").className = "py-2 px-2.5 rounded-xl border border-zinc-800 bg-obsidian-950 text-zinc-400 text-xs font-medium transition"; });

document.getElementById("create-user-form").addEventListener("submit", async (e) => {
  e.preventDefault(); if (!hasAdminPrivileges()) { showToast("Only Admin can create users.", "error"); return; }
  const uid = document.getElementById("new-user-id").value.trim().toLowerCase(); if (!uid) return;
  if (!/^[a-z0-9._-]+$/.test(uid)) { showToast("Use lowercase letters, numbers, dots, underscores, or hyphens only.", "error"); return; }
  if (state.users[uid]) { showToast("User ID already exists", "error"); return; }
  const password = state.passMode === "default" ? "Login@123" : document.getElementById("new-user-custom-pass").value.trim();
  if (password.length < 6) { showToast("Password must be at least 6 characters.", "error"); return; }
  const selectedRole = isRootAdmin() ? document.getElementById("new-user-role").value : "user";
  if (!(await requireAdminActionAuth(`Create user account "@${uid}"`))) return;
  let linkedExisting = false;
  try { const res = await provisionAuthAccount(uid, password); linkedExisting = Boolean(res?.linkedExisting); }
  catch (err) { showToast(`Auth creation failed: ${err?.message || err?.code}`, "error"); return; }
  const newUser = { userId: uid, role: selectedRole, twoFactorEnabled: false, twoFactorSecret: "", cardLayout: { order: [], pinned: [] }, createdBy: state.currentUser.userId, createdAt: new Date().toISOString() };
  state.users[uid] = newUser; safeLocalSet(STORAGE_KEYS.USERS, state.users);
  await recordDelta("ADD", "users", uid, newUser, linkedExisting ? `Linked existing auth @${uid}` : `Created @${uid} (${selectedRole})`);
  e.target.reset(); renderAdminPanel(); showToast(linkedExisting ? `Linked existing Auth for "${uid}"` : `Created "${uid}"`, "success");
});

function populateAlertConfigForm() {
  const cfg = getEffectiveAlertConfig();
  document.getElementById("cfg-alert-email").value = cfg.alertEmail || ""; document.getElementById("cfg-emailjs-service").value = cfg.emailjsServiceId || "";
  document.getElementById("cfg-emailjs-template").value = cfg.emailjsTemplateId || ""; document.getElementById("cfg-emailjs-pubkey").value = cfg.emailjsPublicKey || "";
}

document.getElementById("alert-config-form").addEventListener("submit", async (e) => {
  e.preventDefault(); if (!hasAdminPrivileges() || !state.cloudEnabled || !state.db) { showToast("Admin login & Firestore required.", "error"); return; }
  const nextCfg = { alertEmail: document.getElementById("cfg-alert-email").value.trim(), emailjsServiceId: document.getElementById("cfg-emailjs-service").value.trim(), emailjsTemplateId: document.getElementById("cfg-emailjs-template").value.trim(), emailjsPublicKey: document.getElementById("cfg-emailjs-pubkey").value.trim(), updatedBy: state.currentUser.userId, updatedAt: new Date().toISOString() };
  try { await setDoc(doc(state.db, "saffron_vault", state.ns, "settings", "security_alert_config"), nextCfg); state.alertConfig = nextCfg; await recordDelta("UPDATE", "settings", "security_alert_config", { updatedBy: nextCfg.updatedBy, updatedAt: nextCfg.updatedAt }, `Updated EmailJS config (${nextCfg.alertEmail})`); showToast("Saved to Firestore!", "success"); }
  catch (err) { showToast(`Failed to save config: ${err?.message || err?.code}`, "error"); }
});

document.getElementById("test-alert-email-btn").addEventListener("click", async () => {
  if (!hasAdminPrivileges()) return;
  const cfg = getEffectiveAlertConfig(); if (!cfg.alertEmail) { showToast("Enter an alert recipient email first.", "error"); return; }
  const ok = await sendSecurityAlertEmail({ reason: "Test Security Alert from SaffronVault Admin", userId: state.currentUser.userId, ip: state.clientIp, attempts: 5, timestamp: new Date().toISOString() });
  showToast(ok ? `Test alert sent to ${cfg.alertEmail}!` : "Save valid EmailJS keys in Firestore first.", ok ? "success" : "error");
});

document.getElementById("clear-lockouts-btn").addEventListener("click", async () => {
  if (!hasAdminPrivileges()) return;
  safeLocalRemove(STORAGE_KEYS.LOCKOUTS);
  if (state.cloudEnabled && state.db) { try { const snap = await getDocs(collection(state.db, "saffron_vault", state.ns, "login_limits")); for (const d of snap.docs) await deleteDoc(d.ref); } catch {} }
  updateLockoutUI(0, ""); await recordDelta("DELETE", "login_limits", "all", null, "Cleared all lockouts"); showToast("All lockouts cleared!", "success");
});

function renderSecurityAlertsLog() {
  const box = document.getElementById("security-alerts-list"); if (!box) return;
  box.innerHTML = state.securityAlerts.length ? state.securityAlerts.map(a => `<div class="flex items-baseline justify-between gap-2 text-zinc-300 border-b border-zinc-900 pb-1"><span class="min-w-0 break-words"><strong class="text-red-400">LOCKOUT</strong> ${escapeHTML(a.reason)} <span class="text-zinc-500">(User: @${escapeHTML(a.userId)} | IP: ${escapeHTML(a.ip)} | Mail: ${a.emailDelivered ? `<span class="text-emerald-400">Sent</span>` : `<span class="text-amber-400">Logged</span>`})</span></span><span class="text-zinc-600 shrink-0">${new Date(a.timestamp).toLocaleString()}</span></div>`).join("") : `<p class="text-zinc-500">No 5-attempt lockout alerts recorded yet.</p>`;
}

function renderDeltaLog() {
  const box = document.getElementById("delta-log-list"); document.getElementById("delta-count-badge").textContent = `${state.deltas.length} Ops Logged`;
  if (!state.deltas.length) return;
  box.innerHTML = state.deltas.map(d => `<div class="flex items-baseline justify-between gap-2 text-zinc-400 border-b border-zinc-900 pb-1"><span class="min-w-0 break-words"><strong class="${d.op === "ADD" || d.op === "RESTORE" ? "text-emerald-400" : (d.op === "UPDATE" || d.op === "SOFT_DELETE") ? "text-saffron-400" : "text-red-400"}">${d.op}</strong> [${d.collection}/${escapeHTML(d.docId)}] by @${escapeHTML(d.actor)} ${d.meta ? `<span class="text-zinc-500">(${escapeHTML(d.meta)})</span>` : ""}</span><span class="text-zinc-600 shrink-0">${new Date(d.timestamp).toLocaleTimeString()}</span></div>`).join("");
}

function renderAdminPanel() {
  if (!hasAdminPrivileges() || state.isVaultLocked) return;
  renderDeltaLog(); populateAlertConfigForm(); renderSecurityAlertsLog();
  const root = isRootAdmin(), tbody = document.getElementById("admin-users-tbody"), filterSelect = document.getElementById("admin-user-filter"), allItems = Object.values(state.items), usersList = Object.values(state.users);
  filterSelect.innerHTML = `<option value="all">All Users (${allItems.length})</option>` + usersList.map(u => `<option value="${escapeHTML(u.userId)}" ${state.adminUserFilter === u.userId ? "selected" : ""}>@${escapeHTML(u.userId)}</option>`).join("");
  tbody.innerHTML = usersList.map(u => {
    const activeCount = allItems.filter(i => i.ownerId === u.userId && !i.deletedAt).length, trashCount = allItems.filter(i => i.ownerId === u.userId && i.deletedAt).length;
    const isTargetRoot = u.userId === "admin" || u.role === "admin", isTargetSub = u.role === "subadmin", isTargetAnyAdmin = isTargetRoot || isTargetSub;
    const roleBadge = isTargetAnyAdmin ? `<span class="px-2 py-0.5 rounded text-[10px] font-semibold bg-saffron-500/20 text-saffron-400">ADMIN</span>` : `<span class="px-2 py-0.5 rounded text-[10px] font-semibold bg-zinc-800 text-zinc-300">USER</span>`;
    const rowActions = isTargetRoot ? `<span class="text-zinc-600">System Admin</span>` : (root || !isTargetSub) ? `${root ? (isTargetSub ? `<button type="button" data-toggle-role-user="${escapeHTML(u.userId)}" class="toggle-role-btn text-zinc-300 hover:text-saffron-400 underline">Set User</button>` : `<button type="button" data-toggle-role-user="${escapeHTML(u.userId)}" class="toggle-role-btn text-saffron-400 hover:underline">Set Admin</button>`) : ""}<button type="button" data-del-user="${escapeHTML(u.userId)}" class="del-user-btn text-red-400 hover:underline">Delete User & Data</button>` : `<span class="text-zinc-500 italic">Admin</span>`;
    return `<tr><td class="py-2.5 px-3 font-mono text-white">${escapeHTML(u.userId)}</td><td class="py-2.5 px-3">${roleBadge}</td><td class="py-2.5 px-3">${u.twoFactorEnabled ? '<span class="text-emerald-400">Enabled</span>' : '<span class="text-zinc-500">Off</span>'}</td><td class="py-2.5 px-3 text-zinc-300">${activeCount} active <span class="text-amber-400/80">(${trashCount} trash)</span></td><td class="py-2.5 px-3 text-right space-x-2 whitespace-nowrap">${rowActions}</td></tr>`;
  }).join("");
  const filteredAll = allItems
    .filter(i => state.adminUserFilter === "all" || i.ownerId === state.adminUserFilter)
    .filter(i => state.adminStatusFilter === "all" || (state.adminStatusFilter === "active" ? !i.deletedAt : Boolean(i.deletedAt)))
    .filter(i => !(state.privacyShield && i.sensitive))
    .sort((a, b) => (b.updatedAt || "").localeCompare(a.updatedAt || ""));
  document.getElementById("admin-all-items-grid").innerHTML = filteredAll.length ? filteredAll.map(i => buildItemCardHTML(i, true)).join("") : `<p class="text-xs text-zinc-500 col-span-full py-6 text-center">No entries match the current filter.</p>`;
  refreshVisibleTotpCards(true);
}

document.getElementById("admin-user-filter").addEventListener("change", (e) => { state.adminUserFilter = e.target.value; renderAdminPanel(); });
document.getElementById("admin-status-filter").addEventListener("change", (e) => { state.adminStatusFilter = e.target.value; renderAdminPanel(); });

document.getElementById("admin-users-tbody").addEventListener("click", async (e) => {
  const roleBtn = e.target.closest(".toggle-role-btn");
  if (roleBtn) {
    if (!isRootAdmin()) { showToast("Only System Admin can change Admin roles.", "error"); return; }
    const uid = roleBtn.dataset.toggleRoleUser, target = state.users[uid]; if (!target || uid === "admin") return;
    target.role = target.role === "subadmin" ? "user" : "subadmin"; safeLocalSet(STORAGE_KEYS.USERS, state.users);
    await recordDelta("UPDATE", "users", uid, { role: target.role }, `Set @${uid} role to ${target.role === "subadmin" ? "ADMIN" : "USER"}`);
    renderAdminPanel(); showToast(`@${uid} set to ${target.role === "subadmin" ? "ADMIN" : "USER"}`, "success");
  }
  const delBtn = e.target.closest(".del-user-btn");
  if (delBtn) {
    const uid = delBtn.dataset.delUser;
    if (!(await requireAdminActionAuth(`Delete user "@${uid}" and their data`))) return;
    if (!(await askConfirmation(`Delete User @${uid}?`, `Remove user profile "${uid}" AND erase all their saved vault entries?`, "Delete User & Data"))) return;
    delete state.users[uid]; safeLocalSet(STORAGE_KEYS.USERS, state.users); await recordDelta("PERMANENT_DELETE", "users", uid, null, `Deleted user @${uid}`);
    for (const item of Object.values(state.items).filter(i => i.ownerId === uid)) { delete state.items[item.id]; delete state.rawItems[item.id]; await recordDelta("PERMANENT_DELETE", "items", item.id, null, `Deleted item of @${uid}`); }
    refreshAllViews(); showToast(`Deleted user "${uid}"`, "success");
  }
});

document.getElementById("delete-all-users-btn").addEventListener("click", async () => {
  if (!hasAdminPrivileges()) return;
  const targets = Object.values(state.users).filter(u => isRootAdmin() ? (u.userId !== "admin" && u.role !== "admin") : (u.role === "user"));
  if (!targets.length) { showToast("No eligible users to delete.", "info"); return; }
  if (!(await requireAdminActionAuth(`Delete ${targets.length} user(s) and their data`))) return;
  if (!(await askConfirmation("Delete All Users?", `Permanently delete ALL ${targets.length} user profile(s) AND all their data?`, "Delete All Users"))) return;
  for (const u of targets) {
    delete state.users[u.userId]; await recordDelta("PERMANENT_DELETE", "users", u.userId, null, `Bulk deleted @${u.userId}`);
    for (const item of Object.values(state.items).filter(i => i.ownerId === u.userId)) { delete state.items[item.id]; delete state.rawItems[item.id]; await recordDelta("PERMANENT_DELETE", "items", item.id, null, `Bulk deleted item of @${u.userId}`); }
  }
  safeLocalSet(STORAGE_KEYS.USERS, state.users); refreshAllViews(); showToast(`Deleted ${targets.length} user(s).`, "success");
});

document.getElementById("admin-delete-all-data-btn").addEventListener("click", async () => {
  if (!hasAdminPrivileges()) return;
  const all = Object.values(state.items); if (!all.length) { showToast("Vault is already empty.", "info"); return; }
  if (!(await requireAdminActionAuth(`Purge all ${all.length} vault entry/entries`))) return;
  if (!(await askConfirmation("Purge All Vault Data?", `Permanently delete ALL ${all.length} vault entry/entries across ALL users?`, `Purge ${all.length} Entry/Entries`))) return;
  for (const item of all) { delete state.items[item.id]; delete state.rawItems[item.id]; await recordDelta("PERMANENT_DELETE", "items", item.id, null, `Purged "${item.title}" (@${item.ownerId})`); }
  refreshAllViews(); showToast(`Purged all ${all.length} entries.`, "success");
});

// P-08: Admin Shared-Key Rotation
document.getElementById("rotate-shared-key-btn")?.addEventListener("click", async () => {
  if (!hasAdminPrivileges() || !state.cloudEnabled || !state.db) {
    showToast("Admin login & Firestore required.", "error");
    return;
  }
  const sharedItems = Object.values(state.items).filter(
    i => (i.shareMode === "all" || i.shareMode === "specific") && !i._lockedByOtherKey
  );
  if (!(await requireAdminActionAuth(`Rotate shared vault key & re-encrypt ${sharedItems.length} shared entry/entries`))) return;
  if (!(await askConfirmation("Rotate Shared Key?", `Generate a new 256-bit shared key and re-encrypt ${sharedItems.length} shared entry/entries? Recommended after removing a user.`, "Rotate Key"))) return;

  const btn = document.getElementById("rotate-shared-key-btn");
  btn.disabled = true; btn.textContent = "Rotating...";
  try {
    const newKey = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)));
    await setDoc(doc(state.db, "saffron_vault", state.ns, "settings", "shared_vault_key"), {
      key: newKey,
      rotatedAt: new Date().toISOString(),
      rotatedBy: state.currentUser.userId
    });
    decryptionCache.clear();
    state.sharedVaultKey = newKey;
    for (const item of sharedItems) {
      const enc = await encodeVaultRecordForStorage(item, newKey);
      state.rawItems[item.id] = enc;
      await updateDoc(doc(state.db, "saffron_vault", state.ns, "items", item.id), {
        encryptedSecrets: enc.encryptedSecrets,
        updatedAt: new Date().toISOString()
      });
    }
    await recordDelta("UPDATE", "settings", "shared_vault_key", { rotatedBy: state.currentUser.userId, count: sharedItems.length }, `Rotated shared key (${sharedItems.length} item(s))`);
    refreshAllViews();
    showToast(`Shared key rotated & ${sharedItems.length} entry/entries re-encrypted!`, "success");
  } catch (err) {
    showToast(`Key rotation failed: ${err?.message || err?.code}`, "error");
  } finally {
    btn.disabled = false; btn.textContent = "Rotate Shared Key";
  }
});

// --- BACKUP / RESTORE ---
function downloadJSON(filename, obj) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" }));
  const a = document.createElement("a"); a.href = url; a.download = filename; a.click(); URL.revokeObjectURL(url);
}
document.getElementById("export-delta-btn").addEventListener("click", () => downloadJSON(`saffron-audit-restore-log-${Date.now()}.json`, { exportedAt: new Date().toISOString(), auditLogs: state.deltas, securityAlerts: state.securityAlerts }));
document.getElementById("export-full-btn").addEventListener("click", () => downloadJSON(`saffron-full-backup-${Date.now()}.json`, { exportedAt: new Date().toISOString(), users: state.users, items: state.items, auditLogs: state.deltas }));

document.getElementById("import-json-input").addEventListener("change", async (e) => {
  const file = e.target.files[0]; if (!file) return;
  if (!(await requireAdminActionAuth(`Incremental merge restore from "${file.name}"`))) { e.target.value = ""; return; }
  try {
    const data = JSON.parse(await file.text());
    if (data.users) { for (const [uid, uObj] of Object.entries(data.users)) { if (uid === "admin" && !isRootAdmin()) continue; const { password: _, ...safeUserObj } = uObj; state.users[uid] = safeUserObj; await recordDelta("ADD", "users", uid, safeUserObj, `Restored user @${uid}`); } safeLocalSet(STORAGE_KEYS.USERS, state.users); }
    if (data.items) {
      for (const [iid, iObj] of Object.entries(data.items)) {
        if (iObj._lockedByOtherKey) continue;
        const enc = await encodeVaultRecordForStorage(iObj);
        state.items[iid] = iObj; state.rawItems[iid] = enc;
        await recordDelta("ADD", "items", iid, enc, `Restored "${iObj.title}"`);
      }
    }
    refreshAllViews(); showToast("Incremental merge restore completed!", "success");
  } catch { showToast("Invalid backup JSON file", "error"); }
  e.target.value = "";
});

// --- CLOUD MODAL ---
const cloudModal = document.getElementById("cloud-modal");
["open-cloud-btn-topbar", "open-cloud-btn-app"].forEach(id => document.getElementById(id).addEventListener("click", () => { const cur = getEffectiveFirebaseConfig(); if (cur) document.getElementById("cloud-config-input").value = JSON.stringify(cur, null, 2); cloudModal.classList.remove("hidden"); }));
document.getElementById("close-cloud-modal").addEventListener("click", () => cloudModal.classList.add("hidden"));
document.getElementById("retry-cloud-btn").addEventListener("click", async () => { cloudModal.classList.add("hidden"); await initCloudIfConfigured(); });
document.getElementById("save-cloud-config").addEventListener("click", async () => {
  try { const parsed = JSON.parse(document.getElementById("cloud-config-input").value); if (!parsed.apiKey || !parsed.projectId) throw new Error(); safeLocalSet(STORAGE_KEYS.CLOUD_CFG, parsed); cloudModal.classList.add("hidden"); await initCloudIfConfigured(); showToast("Cloud config saved!", "success"); }
  catch { showToast("Invalid JSON config. Include apiKey and projectId.", "error"); }
});
document.getElementById("clear-cloud-config").addEventListener("click", async () => { safeLocalRemove(STORAGE_KEYS.CLOUD_CFG); state.cloudEnabled = false; cloudModal.classList.add("hidden"); await initCloudIfConfigured(); showToast("Reset to embedded safronvault config", "info"); });

// --- MULTI-FILE LIVE VERSION CHECKER (Checks index.html, styles.css & app.js) ---
let baselineBundleHash = null;
let isCheckingUpdate = false;

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", textEncoder.encode(str));
  return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, "0")).join("");
}

function extractRemoteAppVersion(jsSource) {
  const m = jsSource.match(/const\s+APP_VERSION\s*=\s*["']([^"']+)["']/);
  return m ? m[1] : null;
}

function syncVersionBadges(versionOverride = null) {
  const ver = String(versionOverride || APP_VERSION).trim();
  window.VAULT_VERSION = ver;
  document.querySelectorAll(".version-check-btn").forEach(btn => {
    if (!btn.disabled) btn.textContent = ver;
  });
}

async function fetchLiveBundleSignature() {
  const pageUrl = window.location.href.split("#")[0].split("?")[0];
  const stamp = Date.now();
  const [htmlText, cssText, jsText] = await Promise.all([
    fetch(`${pageUrl}?sv_check=${stamp}`, { cache: "no-store" }).then(r => { if (!r.ok) throw new Error(r.status); return r.text(); }),
    fetch(`./styles.css?sv_check=${stamp}`, { cache: "no-store" }).then(r => r.ok ? r.text() : "").catch(() => ""),
    fetch(`./app.js?sv_check=${stamp}`, { cache: "no-store" }).then(r => r.ok ? r.text() : "").catch(() => "")
  ]);
  return {
    pageUrl,
    hash: await sha256Hex(`${htmlText}\n---\n${cssText}\n---\n${jsText}`),
    version: extractRemoteAppVersion(jsText)
  };
}

async function captureBuildBaseline() {
  if (window.location.protocol === "file:") return;
  try {
    const sig = await fetchLiveBundleSignature();
    baselineBundleHash = (sig.version && sig.version !== APP_VERSION) ? "__STALE__" : sig.hash;
  } catch {}
}
/** Checks live HTML/CSS/JS signatures & `APP_VERSION`; reloads only when changed. */
async function checkAndReloadIfChanged() {
  if (isCheckingUpdate) return;
  if (window.location.protocol === "file:") {
    showToast("Local file mode — refresh manually to load file edits.", "info");
    return;
  }

  isCheckingUpdate = true;
  const badges = document.querySelectorAll(".version-check-btn");
  const clickedBtn = document.activeElement?.closest?.(".version-check-btn") || null;
  badges.forEach(b => {
    b.disabled = true;
    if (!clickedBtn || b === clickedBtn) b.textContent = "Checking...";
  });

  try {
    const sig = await fetchLiveBundleSignature();
    const versionChanged = Boolean(sig.version && sig.version !== APP_VERSION);
    const contentChanged = Boolean(baselineBundleHash && sig.hash !== baselineBundleHash);

    if (versionChanged || contentChanged) {
      const label = versionChanged ? ` (${sig.version})` : "";
      if (sig.version) syncVersionBadges(sig.version);
      showToast(`Update detected${label} — reloading...`, "success");
      await Promise.allSettled([
        fetch(sig.pageUrl, { cache: "reload" }),
        fetch("./styles.css", { cache: "reload" }),
        fetch("./app.js", { cache: "reload" })
      ]);
      const nextUrl = new URL(window.location.href);
      nextUrl.searchParams.set("sv_reload", String(Date.now()));
      setTimeout(() => window.location.replace(nextUrl.toString()), 350);
      return;
    }

    if (!baselineBundleHash) baselineBundleHash = sig.hash;
    showToast(`No changes found — already on ${APP_VERSION}`, "info");
  } catch {
    showToast("Could not check for updates right now.", "error");
  } finally {
    isCheckingUpdate = false;
    syncVersionBadges(APP_VERSION);
    badges.forEach(b => { b.disabled = false; });
  }
}

// ambient pointer glow tracker
const pointerGlowEl = document.createElement("div");
pointerGlowEl.id = "pointer-glow-layer";
pointerGlowEl.className = "pointer-glow-layer";
pointerGlowEl.setAttribute("aria-hidden", "true");
document.body.prepend(pointerGlowEl);

let glowTargetX = -999;
let glowTargetY = -999;
let glowCurrentX = -999;
let glowCurrentY = -999;
let glowRafId = null;
let glowVisible = false;

function setGlowActive(active) {
  glowVisible = Boolean(active);
  pointerGlowEl.classList.toggle("is-active", glowVisible);
}

function tickPointerGlow() {
  glowRafId = null;
  if (!glowVisible || state.isVaultLocked || state.arrangeMode) {
    pointerGlowEl.classList.remove("is-active");
    return;
  }

  glowCurrentX += (glowTargetX - glowCurrentX) * 0.18;
  glowCurrentY += (glowTargetY - glowCurrentY) * 0.18;
  pointerGlowEl.style.setProperty("--glow-x", `${glowCurrentX.toFixed(1)}px`);
  pointerGlowEl.style.setProperty("--glow-y", `${glowCurrentY.toFixed(1)}px`);

  if (Math.abs(glowTargetX - glowCurrentX) > 0.5 || Math.abs(glowTargetY - glowCurrentY) > 0.5) {
    glowRafId = requestAnimationFrame(tickPointerGlow);
  }
}

window.addEventListener("pointermove", (e) => {
  if (e.pointerType !== "mouse" || state.isVaultLocked || state.arrangeMode) {
    setGlowActive(false);
    return;
  }
  glowTargetX = e.clientX;
  glowTargetY = e.clientY;
  if (glowCurrentX < -500) {
    glowCurrentX = glowTargetX;
    glowCurrentY = glowTargetY;
  }
  if (!glowVisible) setGlowActive(true);
  if (!glowRafId) glowRafId = requestAnimationFrame(tickPointerGlow);
}, { passive: true });

document.addEventListener("pointerleave", () => setGlowActive(false));
window.addEventListener("blur", () => setGlowActive(false));
document.addEventListener("dragstart", () => setGlowActive(false));

// --- BOOT ---
state.deltas = safeLocalGet(STORAGE_KEYS.DELTAS, []);
state.securityAlerts = safeLocalGet(STORAGE_KEYS.ALERTS_LOG, []);
document.querySelectorAll(".version-check-btn").forEach(btn => {
  btn.addEventListener("click", checkAndReloadIfChanged);
});
syncVersionBadges(APP_VERSION);

syncIdleSettingsUI();
syncPrivacyShieldUI();
await Promise.allSettled([
  captureBuildBaseline(),
  initCloudIfConfigured(),
  detectClientIP()
]);
await checkActiveLoginLockout("");
