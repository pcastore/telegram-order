/**
 * PCA Game Store — Standalone Telegram Approval Worker
 * ================================================
 * A self-contained Cloudflare Worker. Does not touch, call, or depend on
 * any other bot/worker in the project.
 *
 * What it does, fully server-side (admin panel does NOT need to be open):
 *
 *   1. CRON (every 1 min): scans Firestore for new "Pending" orders and
 *      walletTopups that haven't been sent to Telegram yet, and sends them
 *      with inline Confirm/Reject buttons.
 *
 *   2. WEBHOOK (/telegram-webhook): receives the button press the instant
 *      it happens and updates Firestore directly via the REST API.
 *
 *   3. CRON (same tick, after the sweep above): auto-fulfills any Pending
 *      order paid straight from the customer's wallet (paidFromWallet:
 *      true). These NEVER go to Telegram — the customer already paid, so
 *      there is nothing for a human to approve:
 *        - G2Bulk-linked package  -> place the order with G2Bulk's API
 *        - JCPlays-linked package -> place the order with JCPlays' API
 *        - neither (manual game)  -> move straight to "Processing" so it
 *          shows up in the admin panel's normal Processing queue (nothing
 *          can auto-fulfill a manual game — there's no API for it)
 *      Reads the G2Bulk/JCPlays API keys AND (for G2Bulk) the webhook
 *      URL/secret straight from the settings/g2bulk and settings/jcplays
 *      Firestore docs — the exact same docs admin.html's G2Bulk/JCPlays
 *      Settings modals already write to, so there is only ONE place to
 *      configure any of this (the admin panel), not two.
 *      If auto-fulfillment ultimately fails (5 attempts, see
 *      MAX_WALLET_FULFILL_ATTEMPTS) the customer's wallet is refunded
 *      automatically in the same write that marks the order Fail — see
 *      finalizeWalletOrderFailure(). This mirrors the refund logic in the
 *      companion g2bulk-function Worker (for a FAILED webhook callback) and
 *      in admin.html's markOrderFailedWithRefund() (for a manual "Mark
 *      Fail" or a manual "Check G2Bulk Status" that comes back FAILED).
 *
 *   4. CRON (same tick): sends a text-only Daily Order Summary to Telegram
 *      at exactly 00:00 Yangon time — counts by status, total sales, then
 *      the full itemised order list for the day that just ended. Mirrors
 *      admin.html's sendDailySummaryToTelegram() message-for-message; see
 *      checkDailySummarySchedule() below for the Yangon-time + dedupe logic
 *      (guards against a double-send via the same settings/dailySummary doc
 *      admin.html used to write to for its own, now-disabled, browser-tab
 *      version of this).
 *
 * Status mapping for receipt-paid orders confirmed via Telegram:
 *   Order   Confirm -> G2Bulk-linked game     : placed with G2Bulk's API right
 *                       away (fulfillG2BulkOrder), same as "Auto-Fulfill via
 *                       G2Bulk" in the admin panel. Lands on "Processing"
 *                       (finishes via the G2Bulk webhook/companion Worker) or
 *                       "Fail" if G2Bulk rejects it.
 *                     JCPlays-linked game     : placed with JCPlays' API right
 *                       away (fulfillJCPlaysOrder) - JCPlays confirms
 *                       synchronously, so this resolves straight to "Success"
 *                       or "Fail".
 *                     G2Bulk voucher/giftcard : purchased right away
 *                       (fulfillG2BulkVoucherOrder). Resolves instantly to
 *                       "Success" if G2Bulk had the codes ready, or
 *                       "Processing" with a saved poll_url if not - in which
 *                       case pollPendingVoucherOrders() (run every cron tick,
 *                       ~1 min) keeps checking server-side until it resolves,
 *                       since this side of the G2Bulk API has no webhook.
 *                     Manual/unlinked game    : status "Processing", same
 *                       meaning as "Start Processing" - an admin finishes it
 *                       by hand.
 *   Order   Reject  -> status "Fail"
 *   Topup   Confirm -> status "Completed"  + wallet credited (users/{uid}.walletBalance)
 *   Topup   Reject  -> status "Rejected"
 *
 * ---------------- SETUP ----------------
 * See SETUP.md alongside this file for the full step-by-step deploy guide.
 */

const FIRESTORE_SCOPE = 'https://www.googleapis.com/auth/datastore';
// JCPlays proxy URL: taken from settings/jcplays.proxyUrl (saved in the admin panel's JCPlays Settings),
// or the JCPLAYS_PROXY_URL Worker variable. No hard-coded URL.
function jcplaysProxyUrl(env, jcplays) {
  return (jcplays && jcplays.proxyUrl) || env.JCPLAYS_PROXY_URL || '';
}
// The customer-facing bot (pcagamestore_bot / @pcagamestore_bot), a separate
// Worker (gamestore-auth-worker.js) — this file only ever talks to it via
// its /notify-topup-status endpoint, to DM a customer back in *that* bot's
// chat after a human resolves their wallet top-up here. See
// notifyTopupCustomer() below.
const AUTH_WORKER_URL = 'https://pcastore.pca-game-store.workers.dev';
// Both Workers live on the same account's workers.dev subdomain, and Cloudflare
// blocks a plain fetch() from one to the other's public URL (error 1042 - it
// answers 404/HTML instead of running the target Worker). That is why the
// customer DMs never arrived even though calling the URL from outside (curl)
// worked fine. The fix is a Service Binding: Cloudflare dashboard ->
// this Worker -> Settings -> Bindings -> Add -> Service binding, variable name
// AUTH_WORKER, service = the gamestore-auth-worker Worker (pcastore).
// Falls back to a plain fetch() when the binding isn't set up yet, so nothing
// breaks before the binding exists.
function callAuthWorker(env, path, init) {
  const url = `${env.AUTH_WORKER_URL || AUTH_WORKER_URL}${path}`;
  return env.AUTH_WORKER && typeof env.AUTH_WORKER.fetch === 'function'
    ? env.AUTH_WORKER.fetch(url, init)
    : fetch(url, init);
}
const MAX_WALLET_FULFILL_ATTEMPTS = 5; // after this many failures, give up and mark the order Fail

// ===== LOCKDOWN (after the 2026-12-05 break-in) =====
// Admin = an account that THIS WORKER created (it carries a Worker-signed private ID, see below), signed in after the
// cut-off, within the last 8 hours. ADMIN_UIDS is now only a one-time "adopt my old admins" list (see adoptLegacyAdmin).
const ADMIN_MIN_AUTH_TIME = 1796449500;

// ---- Worker-issued admin IDs -------------------------------------------------------------------------------------
// Every admin is created by /admin-manage {op:'create'}. The Worker gives the account a private ID (wid) and signs it
// with ADMIN_ID_SECRET (Worker Secret, >= 24 chars, nobody else has it). The signature lives in two places:
//   * Firebase custom claims  wid + wsig        -> checked on EVERY admin request (verifyFirebaseIdToken)
//   * adminUsernames/{username}: uid+wid+wsig   -> checked at login, at the 2nd factor and at claim sync
// An admin made any other way (Firebase Console, a forged Firestore write, a stolen token) has no valid signature and is
// rejected everywhere. Without ADMIN_ID_SECRET nobody can be created or accepted (fails closed).
const ADMIN_WID_RE = /^ADM-[A-Z2-7]{20}$/;
function adminIdSecretReady(env) { return typeof env.ADMIN_ID_SECRET === 'string' && env.ADMIN_ID_SECRET.length >= 24; }
async function adminHmacHex(env, msg) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(String(env.ADMIN_ID_SECRET)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(String(msg))));
  return Array.from(sig, b => b.toString(16).padStart(2, '0')).join('');
}
function b32FromBytes(bytes) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, val = 0, out = '';
  for (const byte of bytes) {
    val = (val << 8) | byte; bits += 8;
    while (bits >= 5) { out += A[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += A[(val << (5 - bits)) & 31];
  return out;
}
function newAdminWid() { return 'ADM-' + b32FromBytes(crypto.getRandomValues(new Uint8Array(12))).slice(0, 20); }
function newTotpSecret() { return b32FromBytes(crypto.getRandomValues(new Uint8Array(20))); }   // 20 bytes -> exactly 32 chars
const adminTokenSig = (env, uid, wid) => adminHmacHex(env, `admin-token|${uid}|${wid}`);
const adminDocSig = (env, username, email, uid, wid) => adminHmacHex(env, `admin-doc|${username}|${String(email).toLowerCase()}|${uid}|${wid}`);
const adminPwFp = (env) => adminHmacHex(env, 'admin-pw|' + String(env.ADMIN_PASSWORD || ''));

// adminUsernames/{username} was written by this Worker (signature matches username + email + uid + wid)?
async function adminDocIsWorkerMade(env, username, f) {
  if (!adminIdSecretReady(env) || !f) return false;
  const wid = wStr(f.wid), sig = wStr(f.wsig), uid = wStr(f.uid), email = wStr(f.email).toLowerCase();
  if (!ADMIN_WID_RE.test(wid) || !sig || !uid || !email) return false;
  return timingSafeEqualStr(sig, await adminDocSig(env, username, email, uid, wid));
}
// The ONE admin password: Worker Secret ADMIN_PASSWORD (>= 12 chars). Every admin account's Firebase password is this value
// (the Worker sets it), and the login form is checked against it by the Worker BEFORE anything else is looked at.
async function adminPasswordOk(env, given) {
  const want = String(env.ADMIN_PASSWORD || '');
  if (want.length < 12) return false;   // not set / too short -> nobody can sign in (fails closed)
  const a = await sha256Hex('admin-login|' + String(given || ''));
  const b = await sha256Hex('admin-login|' + want);
  return timingSafeEqualStr(a, b);
}
async function adminSessionAllowed(env, p) {
  if (!p || typeof p.auth_time !== 'number' || !(p.auth_time > ADMIN_MIN_AUTH_TIME) || Date.now() / 1000 - p.auth_time >= 8 * 3600) return false;
  // 1) Worker-issued ID: the wid/wsig claim pair must verify against ADMIN_ID_SECRET.
  if (adminIdSecretReady(env) && typeof p.wid === 'string' && typeof p.wsig === 'string' && ADMIN_WID_RE.test(p.wid)) {
    return timingSafeEqualStr(p.wsig, await adminTokenSig(env, p.sub, p.wid));
  }
  return false;   // no Worker-issued ID = not an admin (old admins get one through the Telegram approval, see requestAdminAdoption)
}
// ---- One-time adoption of admins created BEFORE this lock-down ------------------------------------------------------------
// An old admin (no wid yet) signs in with the right ADMIN_PASSWORD -> the Worker sends an Approve / Reject message to the Telegram
// admin chat. Only the bot's Approve button (admok) can give that account its Worker-issued ID; nothing in the panel can.
// Once every admin has an ID the feature switches itself off for good (settings/adminAdopt.closed = true) and is refused afterwards.
async function adminAdoptClosed(env) {
  const d = await getDoc(env, 'settings/adminAdopt');
  return !!(d && d.fields && d.fields.closed === true);
}
async function requestAdminAdoption(env, username, ip) {
  if (username.length > 50 || !env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return false;
  if (await adminAdoptClosed(env)) return false;
  const reqPath = `adminAdoptReq/${username}`;
  const cur = await getDoc(env, reqPath);
  const now = Date.now();
  if (cur && cur.fields.status === 'pending' && Number(cur.fields.expiresAt) > now) return true;   // already asked, wait for the bot
  await patchDoc(env, reqPath, { status: 'pending', requestedAt: now, expiresAt: now + 10 * 60 * 1000, ip: cleanStr(ip, 60) }, ['status', 'requestedAt', 'expiresAt', 'ip']);
  await tgApi(env, 'sendMessage', {
    chat_id: env.TELEGRAM_CHAT_ID, parse_mode: 'HTML',
    text: `🪪 <b>Admin ID request</b>\nAdmin "<b>${username.replace(/[<>&]/g, '')}</b>" signed in with the right password but has no Worker-issued ID yet.\n🌐 IP: ${cleanStr(ip, 60).replace(/[<>&]/g, '')}\n\nApprove only if this is you. Valid for 10 minutes.`,
    reply_markup: { inline_keyboard: [[{ text: '✅ Approve', callback_data: `admok:${username}` }, { text: '❌ Reject', callback_data: `admno:${username}` }]] }
  });
  return true;
}
async function resolveAdminAdoption(env, ctx, username, approve, cb) {
  const reqPath = `adminAdoptReq/${username}`;
  const req = await getDoc(env, reqPath);
  if (!req || req.fields.status !== 'pending' || !(Number(req.fields.expiresAt) > Date.now())) { await answerCallback(env, cb.id, 'This request is closed or expired.', true); return; }
  if (!approve) {
    await patchDoc(env, reqPath, { status: 'rejected' }, ['status']);
    await answerCallback(env, cb.id, 'Rejected.');
    return;
  }
  if (await adminAdoptClosed(env)) { await answerCallback(env, cb.id, 'This feature is closed.', true); return; }
  const doc = await getDoc(env, `adminUsernames/${username}`);
  if (!doc || !doc.fields.email || await adminDocIsWorkerMade(env, username, doc.fields)) { await answerCallback(env, cb.id, 'Nothing to approve.', true); return; }
  const done = await adoptAdminApproved(env, username, doc.fields);
  if (!done) { await answerCallback(env, cb.id, 'Failed - check ADMIN_ID_SECRET / ADMIN_PASSWORD.', true); return; }
  await patchDoc(env, reqPath, { status: 'approved' }, ['status']);
  // Everyone has an ID now? -> close the feature for good.
  const all = await queryAllDocs(env, 'adminUsernames');
  let allMade = all.length > 0;
  for (const d of all) { if (!(await adminDocIsWorkerMade(env, d.id, d.fields))) { allMade = false; break; } }
  if (allMade) await patchDoc(env, 'settings/adminAdopt', { closed: true, closedAt: new Date().toISOString() }, ['closed', 'closedAt']);
  await adminAuditWrite(env, 'admin_adopt', 'admin', username, cb.from && (cb.from.username || cb.from.id), { closed: allMade });
  await answerCallback(env, cb.id, allMade ? 'Approved. Feature is now closed.' : 'Approved.', true);
  try { await tgApi(env, 'editMessageReplyMarkup', { chat_id: cb.message.chat.id, message_id: cb.message.message_id, reply_markup: { inline_keyboard: [[{ text: allMade ? '✅ Approved - feature closed' : '✅ Approved', callback_data: 'noop:x' }]] } }); } catch (e) { /* cosmetic */ }
}
async function adoptAdminApproved(env, username, f) {
  try {
    if (!adminIdSecretReady(env) || String(env.ADMIN_PASSWORD || '').length < 12) return null;
    const email = wStr(f && f.email).trim().toLowerCase();
    if (!email) return null;
    const lookup = await identityToolkit(env, 'accounts:lookup', { email: [email] });
    const user = (lookup.users || [])[0];
    if (!user) return null;
    const wid = newAdminWid();
    const cur = safeParseJson(user.customAttributes) || {};
    delete cur.mfaTimes;
    await identityToolkit(env, 'accounts:update', {
      localId: user.localId, emailVerified: true, password: env.ADMIN_PASSWORD,
      customAttributes: JSON.stringify({ ...cur, admin: true, adminRole: 'full', wid, wsig: await adminTokenSig(env, user.localId, wid) })
    });
    const fields = { uid: user.localId, wid, wsig: await adminDocSig(env, username, email, user.localId, wid), pwFp: await adminPwFp(env) };
    await patchDoc(env, `adminUsernames/${username}`, fields, Object.keys(fields));
    return true;
  } catch (e) { console.error('adoptAdminApproved failed', username, e && e.message); return null; }
}
// Unused providers: their saved keys are never loaded, whatever Firestore says.
const DISABLED_PROVIDER_DOCS = new Set(['settings/aluu', 'settings/bay2game']);

// Provider secrets live in Worker Secrets (Cloudflare dashboard -> Variables and Secrets), never in Firestore or the browser.
// When a secret is set it OVERRIDES the same field of the settings doc everywhere the Worker reads that doc.
const SECRET_ENV_OVERLAY = {
  'settings/g2bulk':  { apiKey: 'G2BULK_API_KEY', webhookSecret: 'G2BULK_WEBHOOK_SECRET' },
  'settings/jcplays': { mKey: 'JCPLAYS_MKEY' }
};
function overlaySecrets(env, path, fields) {
  const map = SECRET_ENV_OVERLAY[path];
  if (!map) return fields;
  const out = { ...(fields || {}) };
  for (const f in map) {
    const v = env[map[f]];
    if (typeof v === 'string' && v.trim()) out[f] = v.trim();
  }
  return out;
}

let cachedToken = null; // module-scope cache, lives for the isolate's lifetime

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runCronSweepLocked(env));
    ctx.waitUntil(runChimeAlerts(env, event && event.scheduledTime ? event.scheduledTime : Date.now()));
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const origin = request.headers.get('Origin');
    // Which website list applies to this path: customer endpoints -> the store, admin helpers -> the
    // admin panel. A browser on any other website is refused. (Server-to-server calls, e.g. the
    // customer bot's /ping, send no Origin header and are not affected.)
    const allowed = STORE_PATHS.has(url.pathname) ? storeOriginList(env)
      : ADMIN_PATHS.has(url.pathname) ? originList(env.ADMIN_ORIGINS, null)
      : null;
    if (allowed && origin && !allowed.includes(origin)) {
      return new Response('forbidden', { status: 403 });
    }
    // Edge flood guard (Cloudflare Workers Rate Limiting binding): costs NO Firestore write and runs before any
    // Firestore / token work, so a flood can neither burn Firestore quota nor money. Skipped when the binding is absent.
    if (!origin && request.method === 'POST' && FORM_ONLY_PATHS.has(url.pathname) && String(env.FORM_ONLY || '') !== '0') {
      return await banNonFormCaller(request, env, url);
    }
    const flood = await edgeFloodGuard(request, env, url);
    if (flood) return allowed ? applyOriginCors(flood, origin, allowed) : flood;
    // Bot / abuse gate (Turnstile + App Check) - runs for EVERY caller of these paths, with or
    // without an Origin header, so curl/scripts cannot skip it by omitting the header.
    const gate = await edgeGate(request, env, url);
    if (gate) return allowed ? applyOriginCors(gate, origin, allowed) : gate;
    const res = await routeRequest(request, env, ctx, url);
    ctx.waitUntil(flushTgSent(env));
    return allowed ? applyOriginCors(res, origin, allowed) : res;
  }
};

// Customer endpoints a real browser page calls (always with an Origin header). A call with NO Origin is a script/curl,
// i.e. not the store's login form: its signed-in account is banned and the admin is told. Set FORM_ONLY=0 to switch off.
const FORM_ONLY_PATHS = new Set(['/register-user', '/create-order', '/create-topup', '/update-profile', '/my-state', '/check-player', '/wallet-order-code']);
async function banNonFormCaller(request, env, url, why) {
  const deny = () => new Response(JSON.stringify({ ok: false, error: 'Your account has been restricted. Contact support.', code: 'BANNED' }), { status: 403, headers: { 'Content-Type': 'application/json' } });
  try {
    const body = await request.clone().json();
    const payload = await verifyFirebaseIdToken(env, body && body.idToken);
    const sign = customerSignInKind(payload);
    const customer = sign ? await findExistingCustomer(env, payload, sign) : null;
    await pcaBan(env, request, payload, customer, 'no-origin ' + url.pathname, (why || 'call without the store login form (no browser Origin)') + ' on ' + url.pathname);
  } catch (e) { console.warn('non-form call (no valid token):', url.pathname, e && e.message); }
  return deny();
}

// Origin lists can be changed WITHOUT editing code: set STORE_ORIGINS / ADMIN_ORIGINS in the Worker's
// variables as a comma-separated list (e.g. "https://pcagameshop.com,https://www.pcagameshop.com").
// ADMIN_ORIGINS unset = admin helpers keep answering any website (they still need a real admin token).
function originList(fromEnv, fallback) {
  const list = String(fromEnv || '').split(',').map(x => x.trim().replace(/\/$/, '')).filter(Boolean);
  return list.length ? list : fallback;
}

// Customer endpoints never answer the ADMIN panel's website: any admin URL found in the store list
// (STORE_ORIGINS variable or the list below) is removed here. Admin work goes through the admin paths only.
function storeOriginList(env) {
  const list = originList(env.STORE_ORIGINS, STORE_ORIGINS);
  const admin = originList(env.ADMIN_ORIGINS, null) || [];
  const clean = list.filter(o => !admin.includes(String(o).replace(/\/$/, '')));
  if (clean.length !== list.length) console.warn('admin URL removed from the store origin list');
  return clean.length ? clean : list;
}

// The ONLY websites allowed to call the customer endpoints from a browser.
// Add the new domain here when the store moves (www. variants are listed separately).
const STORE_ORIGINS = [
  'https://pcagamestoremm.vercel.app'
];
const STORE_PATHS = new Set(['/ping', '/register-user', '/create-order', '/create-topup', '/update-profile', '/my-state', '/create-package-link', '/payment-methods', '/check-player', '/g2bulk-category', '/reverse-geocode', '/wallet-order-code']);
const ADMIN_PATHS = new Set(['/admin-reset-mfa', '/admin-login-lookup', '/admin-sync-claims', '/admin-sync-games', '/cf-usage', '/firestore-usage', '/admin-backfill-google-email', '/admin-proxy', '/admin-wallet', '/admin-mfa', '/admin-reset-data', '/admin-time', '/admin-config', '/admin-config-save', '/admin-manage']);

// Paths where one IP hitting us a few times a minute is already suspicious (sign-up, money, ID lookups, admin helpers).
const STRICT_FLOOD_PATHS = new Set(['/register-user', '/create-order', '/create-topup', '/check-player', '/update-profile', '/create-package-link', '/admin-login-lookup', '/admin-reset-mfa', '/admin-sync-claims', '/admin-sync-games', '/admin-backfill-google-email', '/admin-wallet', '/admin-reset-data', '/wallet-order-code', '/admin-config-save', '/admin-manage']);
async function edgeFloodGuard(request, env, url) {
  const p = url.pathname;
  if (!STORE_PATHS.has(p) && !ADMIN_PATHS.has(p)) return null;
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  try {
    if (env.FLOOD_LIMIT) { const r = await env.FLOOD_LIMIT.limit({ key: ip }); if (!r.success) return tooManyEdge(); }
    if (env.STRICT_LIMIT && STRICT_FLOOD_PATHS.has(p)) { const r = await env.STRICT_LIMIT.limit({ key: ip + '|' + p }); if (!r.success) return tooManyEdge(); }
  } catch (e) { console.error('edge flood guard error (failing open)', e && e.message); }
  return null;
}
function tooManyEdge() {
  return new Response(JSON.stringify({ ok: false, error: 'Too many requests. Please slow down.' }), { status: 429, headers: { 'Content-Type': 'application/json', 'Retry-After': '30' } });
}

function applyOriginCors(res, origin, allowed) {
  const headers = new Headers(res.headers);
  if (origin && allowed.includes(origin)) headers.set('Access-Control-Allow-Origin', origin);
  else headers.delete('Access-Control-Allow-Origin');
  headers.append('Vary', 'Origin');
  return new Response(res.body, { status: res.status, headers });
}

async function routeRequest(request, env, ctx, url) {
  {
    if (request.method === 'POST' && url.pathname === '/telegram-webhook') {
      return handleTelegramWebhook(request, env, ctx);
    }

    // Instant "wake up now" ping from Store.html the moment an order / wallet
    // top-up is saved, so it reaches Telegram (or auto-fulfils) right away
    // instead of waiting for the next cron tick. See handlePing() below.
    if (url.pathname === '/ping') {
      if (request.method === 'OPTIONS') return corsPreflight();
      if (request.method === 'POST') return handlePing(request, env, ctx);
    }

    // Customer registration: the ONLY place a customer ID is ever issued. See
    // handleRegisterUser() near the bottom of this file.
    if (url.pathname === '/register-user') {
      if (request.method === 'OPTIONS') return corsPreflight();
      if (request.method === 'POST') {
        try {
          return await handleRegisterUser(request, env, ctx);
        } catch (err) {
          console.error('/register-user failed', err);
          return corsJson({ ok: false, error: 'Server error' }, 500);
        }
      }
    }

    // Customer data is written ONLY here: orders, wallet top-up requests and profile
    // edits. The browser sends its Firebase ID token; the Worker verifies it, finds the
    // customer, validates the fields and writes with the service account. See
    // "Customer writes" near the bottom of this file.
    if (url.pathname === '/create-order' || url.pathname === '/create-topup' || url.pathname === '/update-profile' || url.pathname === '/my-state' || url.pathname === '/check-player' || url.pathname === '/wallet-order-code') {
      if (request.method === 'OPTIONS') return corsPreflight();
      if (request.method === 'POST') {
        try {
          // pcaOut() adds the rotated device code (pcaKey) to the JSON reply when the guard issued one.
          if (url.pathname === '/create-order') return await pcaOut(request, handleCreateOrder(request, env, ctx));
          if (url.pathname === '/wallet-order-code') return await pcaOut(request, handleWalletOrderCode(request, env));
          if (url.pathname === '/create-topup') return await pcaOut(request, handleCreateTopup(request, env, ctx));
          if (url.pathname === '/my-state') return await pcaOut(request, handleMyState(request, env));
          if (url.pathname === '/check-player') return await pcaOut(request, handleCheckPlayer(request, env));
          return await pcaOut(request, handleUpdateProfile(request, env));
        } catch (err) {
          console.error(url.pathname + ' failed', err);
          return corsJson({ ok: false, error: 'Server error' }, 500);
        }
      }
    }

    // Customer Telegram bot -> wallet purchase (server-to-server, shared-secret). See handleBotCreateOrder().
    if (url.pathname === '/bot-create-order' && request.method === 'POST') {
      try { return await handleBotCreateOrder(request, env, ctx); }
      catch (err) { console.error('/bot-create-order failed', err); return corsJson({ ok: false, error: 'Server error' }, 500); }
    }

    if (url.pathname === '/bot-create-topup' && request.method === 'POST') {
      try { return await handleBotCreateTopup(request, env, ctx); }
      catch (err) { console.error('/bot-create-topup failed', err); return corsJson({ ok: false, error: 'Server error' }, 500); }
    }

    // Public catalogue mirror (gamesPublic) - admin panel calls this after every games edit.
    if (url.pathname === '/admin-sync-games') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      if (request.method === 'POST') {
        try { return await handleAdminSyncGames(request, env, url); }
        catch (err) { console.error('/admin-sync-games failed', err); return corsJsonAdmin({ ok: false, error: 'Server error' }, 500); }
      }
    }

    // Admin panel -> providers (G2Bulk, Telegram) through the Worker. Admin sign-in + MFA required. See handleAdminProxy().
    if (url.pathname === '/admin-proxy') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      if (request.method === 'POST') {
        try { return await handleAdminProxy(request, env, url); }
        catch (err) { console.error('/admin-proxy failed', err); return corsJsonAdmin({ ok: false, error: 'Provider unreachable' }, 502); }
      }
    }

    // Admin panel wallet changes (top-up confirm, manual credit / deduct). Admin sign-in + MFA required.
    if (url.pathname === '/admin-wallet') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      if (request.method === 'POST') {
        try { return await handleAdminWallet(request, env, ctx); }
        catch (err) { console.error('/admin-wallet failed', err); return corsJsonAdmin({ ok: false, error: 'Server error' }, 500); }
      }
    }

    // Reset of old orders / wallet history (Worker only, admin + MFA + ADMIN_RESET_OPEN switch). See handleAdminResetData().
    if (url.pathname === '/admin-reset-data') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      if (request.method === 'POST') {
        try { return await handleAdminResetData(request, env); }
        catch (err) { console.error('/admin-reset-data failed', err); return corsJsonAdmin({ ok: false, error: 'Server error: ' + cleanStr(err && err.message, 120) }, 500); }
      }
    }
    // Non-secret provider settings for the admin panel (secrets only come back as "set / not set").
    if (url.pathname === '/admin-config') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      if (request.method === 'POST' || request.method === 'GET') {
        try { return await handleAdminConfig(request, env); }
        catch (err) { console.error('/admin-config failed', err); return corsJsonAdmin({ ok: false, error: 'Server error' }, 500); }
      }
    }
    // Save the NON-secret provider settings (low-balance alert, webhook URL, enabled, JCPlays UID / e-mail / proxy URL, ...).
    // Keys and secrets stay in Worker Secrets and can never be written through here.
    if (url.pathname === '/admin-config-save') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      if (request.method === 'POST') {
        try { return await handleAdminConfigSave(request, env, ctx); }
        catch (err) { console.error('/admin-config-save failed', err); return corsJsonAdmin({ ok: false, error: 'Server error' }, 500); }
      }
    }
    // Admin accounts are created / re-paired / removed ONLY here (Worker-issued ID, one Worker password).
    if (url.pathname === '/admin-manage') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      if (request.method === 'POST') {
        try { return await handleAdminManage(request, env, ctx); }
        catch (err) { console.error('/admin-manage failed', err); return corsJsonAdmin({ ok: false, error: 'Server error' }, 500); }
      }
    }
    // Server clock for the admin panel's 7:00 / 16:00 / 22:00 chime (the phone's own clock is never trusted).
    if (url.pathname === '/admin-time') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      return corsJsonAdmin({ ok: true, now: Date.now(), offsetMin: 390 });
    }

    // City name for the "system info" popover, looked up by the Worker (the phone never calls bigdatacloud).
    if (url.pathname === '/reverse-geocode') {
      if (request.method === 'OPTIONS') return corsPreflight();
      if (request.method === 'POST') {
        try { return await handleReverseGeocode(request, env); }
        catch (err) { console.error('/reverse-geocode failed', err); return corsJson({ ok: false, error: 'Server error' }, 500); }
      }
    }

    // G2Bulk voucher/product list for one category, fetched by the Worker so the customer's phone never calls
    // api.g2bulk.com (blocked on some Myanmar networks). GET /g2bulk-category?id=<number>
    if (url.pathname === '/g2bulk-category') {
      if (request.method === 'OPTIONS') return corsPreflight();
      if (request.method === 'GET') {
        try { return await handleG2BulkCategory(request, env, url); }
        catch (err) { console.error('/g2bulk-category failed', err); return corsJson({ success: false, message: 'Server error' }, 500); }
      }
    }

    // Payment accounts (number / QR): signed-in customers only, through the Worker.
    if (url.pathname === '/payment-methods') {
      if (request.method === 'OPTIONS') return corsPreflight();
      if (request.method === 'POST') {
        try { return await handlePaymentMethods(request, env); }
        catch (err) { console.error('/payment-methods failed', err); return corsJson({ ok: false, error: 'Server error' }, 500); }
      }
    }

    // Name-check bot -> payment accounts (server-to-server, secret BOT_PAY_KEY).
    if (url.pathname === '/bot-payment-methods' && request.method === 'POST') {
      try {
        const key = env.BOT_PAY_KEY || '';
        if (!key || !timingSafeEqualStr(request.headers.get('X-Bot-Key') || '', key)) return corsJson({ ok: false, error: 'forbidden' }, 403);
        const methods = {};
        for (const d of await queryAllDocs(env, 'paymentMethods')) {
          const f = d.fields;
          methods[d.id] = { name: f.name, number: f.number, accountName: f.accountName, availabilityNote: f.availabilityNote, qrImage: f.qrImage, order: f.order };
        }
        return corsJson({ ok: true, methods });
      } catch (err) { console.error('/bot-payment-methods failed', err); return corsJson({ ok: false, error: 'Server error' }, 500); }
    }

    // Shareable package link: the 8-digit code is issued HERE, never written by the browser.
    if (url.pathname === '/create-package-link') {
      if (request.method === 'OPTIONS') return corsPreflight();
      if (request.method === 'POST') {
        try { return await handleCreatePackageLink(request, env); }
        catch (err) { console.error('/create-package-link failed', err); return corsJson({ ok: false, error: 'Server error' }, 500); }
      }
    }

    // Admin-panel auth helpers (Phase 1 Firestore-rules hardening). See the
    // "Firebase Auth: ID-token verification + admin custom claims" section at
    // the bottom of this file.
    if (url.pathname === '/admin-login-lookup' || url.pathname === '/admin-sync-claims') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      if (request.method === 'POST') {
        try {
          return url.pathname === '/admin-login-lookup'
            ? await handleAdminLoginLookup(request, env)
            : await handleAdminSyncClaims(request, env, url);
        } catch (err) {
          console.error(url.pathname + ' failed', err);
          return corsJsonAdmin({ ok: false, error: 'Server error' }, 500);
        }
      }
    }

    // Admin 2nd factor, checked HERE (no Identity Platform / Blaze needed): status / verify / enroll_confirm.
    // A correct authenticator code puts this sign-in's auth_time into the admin's `mfaTimes` custom claim.
    if (url.pathname === '/admin-mfa') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      if (request.method === 'POST') {
        try { return await handleAdminMfa(request, env); }
        catch (err) { console.error('/admin-mfa failed', err); return corsJsonAdmin({ ok: false, error: 'Server error' }, 500); }
      }
    }

    // Remove another admin's authenticator (lost phone). Needs an admin session that has passed MFA.
    if (url.pathname === '/admin-reset-mfa') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      if (request.method === 'POST') {
        try { return await handleAdminResetMfa(request, env); }
        catch (err) { console.error('/admin-reset-mfa failed', err); return corsJsonAdmin({ ok: false, error: 'Server error' }, 500); }
      }
    }

    // Public, edge-cached "is the admin online?" status for the storefront badge.
    // Replaces the storefront's live Firestore listener on settings/presence (every
    // admin heartbeat write was billed as one read per open storefront). See
    // handleAdminStatus() at the bottom of this file.
    if (url.pathname === '/admin-status') {
      if (request.method === 'OPTIONS') return adminStatusPreflight();
      if (request.method === 'GET') {
        try {
          return await handleAdminStatus(env);
        } catch (err) {
          console.error('/admin-status failed', err);
          return adminStatusJson({ ok: false, error: 'Server error' }, 500, 0);
        }
      }
    }

    // Real Cloudflare Workers usage (all Workers on the account) for the admin
    // Dashboard card. Admin-only; see handleCfUsage() at the bottom of this file.
    if (url.pathname === '/cf-usage') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      if (request.method === 'POST') {
        try {
          return await handleCfUsage(request, env);
        } catch (err) {
          console.error('/cf-usage failed', err);
          return corsJsonAdmin({ ok: false, error: 'Server error' }, 500);
        }
      }
    }

    // Real Firestore reads/writes/deletes for the whole project (storefront +
    // this Worker + admin panel) from Google Cloud Monitoring, for the admin
    // Dashboard card. Admin-only; see handleFirestoreUsage() at the bottom.
    if (url.pathname === '/firestore-usage') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      if (request.method === 'POST') {
        try {
          return await handleFirestoreUsage(request, env);
        } catch (err) {
          console.error('/firestore-usage failed', err);
          return corsJsonAdmin({ ok: false, error: 'Server error' }, 500);
        }
      }
    }

    // One-time helper: copies each linked Google account's REAL sign-in email
    // (from Firebase Auth) onto users/{guestId}.googleEmail where it is missing,
    // so wallet orders can prove who owns a wallet. See handleBackfillGoogleEmail().
    if (url.pathname === '/admin-backfill-google-email') {
      if (request.method === 'OPTIONS') return corsPreflightAdmin();
      if (request.method === 'POST') {
        try {
          return await handleBackfillGoogleEmail(request, env, url);
        } catch (err) {
          console.error('/admin-backfill-google-email failed', err);
          return corsJsonAdmin({ ok: false, error: 'Server error' }, 500);
        }
      }
    }

    // One-time: copy old imgbb pictures into D1 and rewrite the links in Firestore
    // (see handleMigrateImages() at the bottom of this file).
    if (env.ENABLE_MIGRATE === '1' && request.method === 'GET' && url.pathname === '/migrate-images') {
      return await handleMigrateImages(env, url);
    }

    // Manual trigger for testing without waiting for the cron tick.
    // Guarded by the same secret so randoms can't spam your Telegram chat.
    // ?force=backup|weekly|daily|cost runs just that one time-gated sweep
    // immediately, bypassing its day/hour + dedupe check - useful for
    // testing the weekly summary/backup without waiting for an actual
    // Sunday/Monday 00:00 Yangon. No ?force= (or an unrecognized value)
    // runs the full normal cron sweep instead.
    if (request.method === 'GET' && url.pathname === '/run-sweep') {
      // Its own secret (SWEEP_SECRET), never the Telegram webhook secret. Send it as the
      // X-Sweep-Secret header; ?secret= still works so a phone browser can trigger it.
      // If SWEEP_SECRET is not set the endpoint stays switched off.
      const given = request.headers.get('X-Sweep-Secret') || '';
      if (!env.SWEEP_SECRET || !timingSafeEqualStr(given, env.SWEEP_SECRET)) {
        return new Response('forbidden', { status: 403 });
      }
      try {
        const force = url.searchParams.get('force');
        if (force === 'backup') {
          await runFirestoreBackupSweep(env, true);
        } else if (force === 'weekly') {
          await checkWeeklySummarySchedule(env, true);
        } else if (force === 'daily') {
          await checkDailySummarySchedule(env, true);
        } else if (force === 'cost') {
          // Forget every saved supplier fingerprint so the next passes re-check (and re-apply) every catalogue;
          // call /run-sweep?force=cost again to speed it along (each call checks a few more catalogues).
          await patchDoc(env, COST_WATCH_DOC, { builtAt: 0, sources: [], retry: [] }, ['builtAt', 'sources', 'retry']);
          await runAutoCostUpdateSweep(env);
        } else {
          await runCronSweep(env);
        }
        return new Response('swept ok');
      } catch (err) {
        console.error('manual sweep failed', err);
        return new Response('sweep failed: ' + err.message, { status: 500 });
      }
    }

    return new Response('PCA Game Store Telegram Worker is running.');
  }
}

// ---------------------------------------------------------------------------
// Firebase service-account auth (RS256 JWT -> OAuth2 access token)
// ---------------------------------------------------------------------------

function base64url(input) {
  const str = typeof input === 'string' ? btoa(input) : btoa(String.fromCharCode(...new Uint8Array(input)));
  return str.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function importPrivateKey(pem) {
  const cleaned = pem.replace(/\\n/g, '\n');
  const body = cleaned
    .replace('-----BEGIN PRIVATE KEY-----', '')
    .replace('-----END PRIVATE KEY-----', '')
    .replace(/\s+/g, '');
  const der = Uint8Array.from(atob(body), c => c.charCodeAt(0));
  return crypto.subtle.importKey(
    'pkcs8', der.buffer, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']
  );
}

async function getAccessToken(env) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedToken && cachedToken.expires > now + 60) return cachedToken.token;

  const header = { alg: 'RS256', typ: 'JWT' };
  const claim = {
    iss: env.FIREBASE_CLIENT_EMAIL,
    scope: FIRESTORE_SCOPE,
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600
  };
  const signingInput = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(claim))}`;
  const key = await importPrivateKey(env.FIREBASE_PRIVATE_KEY);
  const signature = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(signingInput)
  );
  const jwt = `${signingInput}.${base64url(signature)}`;

  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${jwt}`
  });
  const data = await res.json();
  if (!data.access_token) throw new Error('Firestore auth failed: ' + JSON.stringify(data));
  cachedToken = { token: data.access_token, expires: now + (data.expires_in || 3600) };
  return cachedToken.token;
}

// ---------------------------------------------------------------------------
// Firestore REST helpers
// ---------------------------------------------------------------------------

function firestoreDocsBase(env) {
  return `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents`;
}

function docName(env, path) {
  return `projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents/${path}`;
}

function encodeValue(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === 'string') return { stringValue: v };
  if (typeof v === 'boolean') return { booleanValue: v };
  if (typeof v === 'number') return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  if (v instanceof Date) return { timestampValue: v.toISOString() };
  if (Array.isArray(v)) return { arrayValue: { values: v.map(encodeValue) } };
  if (typeof v === 'object') {
    const fields = {};
    for (const k in v) fields[k] = encodeValue(v[k]);
    return { mapValue: { fields } };
  }
  return { stringValue: String(v) };
}

function decodeValue(v) {
  if (!v) return null;
  const key = Object.keys(v)[0];
  switch (key) {
    case 'stringValue': return v.stringValue;
    case 'integerValue': return parseInt(v.integerValue, 10);
    case 'doubleValue': return v.doubleValue;
    case 'booleanValue': return v.booleanValue;
    case 'timestampValue': return v.timestampValue;
    case 'nullValue': return null;
    case 'mapValue': return decodeFields(v.mapValue.fields || {});
    case 'arrayValue': return (v.arrayValue.values || []).map(decodeValue);
    default: return null;
  }
}

function decodeFields(fields) {
  const out = {};
  for (const k in fields) out[k] = decodeValue(fields[k]);
  return out;
}

async function getDoc(env, path) {
  if (DISABLED_PROVIDER_DOCS.has(path)) return { fields: { enabled: false } };
  const token = await getAccessToken(env);
  const res = await fetch(`${firestoreDocsBase(env)}/${path}`, {
    headers: { Authorization: `Bearer ${token}` }
  });
  const onlyEnv = () => { const o = overlaySecrets(env, path, {}); return Object.keys(o).length ? { fields: o } : null; };
  if (res.status === 404) return onlyEnv();
  if (!res.ok) {
    console.error('getDoc failed', path, res.status, await res.text());
    return null;
  }
  const data = await res.json();
  if (!data.fields) return onlyEnv();
  return { name: data.name, updateTime: data.updateTime, createTime: data.createTime, fields: overlaySecrets(env, path, decodeFields(data.fields)) };
}

async function patchDoc(env, path, fields, updateMaskFields) {
  const token = await getAccessToken(env);
  const encoded = {};
  for (const k in fields) encoded[k] = encodeValue(fields[k]);
  const mask = updateMaskFields.map(f => `updateMask.fieldPaths=${encodeURIComponent(f)}`).join('&');
  const res = await fetch(`${firestoreDocsBase(env)}/${path}?${mask}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ fields: encoded })
  });
  const data = await res.json();
  if (!res.ok) console.error('patchDoc failed', path, res.status, JSON.stringify(data));
  return data;
}

async function deleteFirestoreDoc(env, path) {
  const token = await getAccessToken(env);
  const res = await fetch(`${firestoreDocsBase(env)}/${path}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${token}` }
  });
  if (!res.ok && res.status !== 404) {
    console.error('deleteFirestoreDoc failed', path, res.status, await res.text().catch(() => ''));
  }
}

// ---------------------------------------------------------------------------
// Lightweight rate limiting (Firestore-backed, fixed window) — for public
// endpoints that have no signed-in admin/customer to key off yet, so they
// can't rely on Firestore rules. No KV/D1 binding needed: reuses the same
// atomic-increment pattern as walletIncrementWrite (no read-modify-write
// race — see commit below). Fails OPEN on a Firestore/network error (never
// let a monitoring hiccup lock out real users), fails CLOSED once the real
// count is over the limit.
//
// Housekeeping: this writes one small doc per ip+bucket+window to
// rateLimits/. It's server-only traffic (service-account calls bypass
// Firestore rules, same as every other Worker write in this file), but it
// will grow forever unless you add a TTL policy: Firebase Console ->
// Firestore -> TTL -> collection group "rateLimits" -> field "expiresAt".
// WRITE-COST FIX: every rate-limit check was one Firestore WRITE (a counter doc under rateLimits/), and the store
// polls /my-state every 5-60 s per customer - thousands of writes a day just for counting. These read-only /
// high-frequency buckets are now counted in the Worker's own memory (per isolate: slightly looser, but nothing here
// moves money). Order / top-up / login buckets still use the shared Firestore counter.
const MEM_RATE_BUCKETS = new Set(['myState', 'paymentMethods', 'ping', 'checkPlayer']);
const _memRate = new Map(); // key -> { n, exp }
function memRateHit(bucket, id, limit, windowSeconds) {
  const now = Date.now();
  const key = bucket + '|' + String(id || 'unknown').slice(0, 64) + '|' + Math.floor(now / (windowSeconds * 1000));
  const e = _memRate.get(key);
  if (e) { e.n++; return e.n > limit; }
  _memRate.set(key, { n: 1, exp: now + windowSeconds * 2000 });
  if (_memRate.size > 3000) for (const [k, v] of _memRate) if (v.exp < now) _memRate.delete(k);
  return 1 > limit;
}

const EDGE_BACKED_BUCKETS = new Set(['registerUser', 'adminLoginLookup']); // already capped per IP by the edge binding
async function rateLimitHit(env, bucket, ip, limit, windowSeconds, failClosed = false) {
  if (MEM_RATE_BUCKETS.has(bucket) && !failClosed) return memRateHit(bucket, ip, limit, windowSeconds);
  if (env.STRICT_LIMIT && EDGE_BACKED_BUCKETS.has(bucket) && !failClosed) return memRateHit(bucket, ip, limit, windowSeconds);
  try {
    const windowId = Math.floor(Date.now() / (windowSeconds * 1000));
    const safeIp = String(ip || 'unknown').replace(/[^a-zA-Z0-9:.]/g, '_').slice(0, 64);
    const path = `rateLimits/${bucket}_${safeIp}_${windowId}`;
    const expiresAt = new Date(Date.now() + windowSeconds * 2 * 1000);
    const data = await commitWrites(env, [{
      update: { name: docName(env, path), fields: { at: encodeValue(new Date()), expiresAt: encodeValue(expiresAt) } },
      updateMask: { fieldPaths: ['at', 'expiresAt'] },
      updateTransforms: [{ fieldPath: 'count', increment: { integerValue: '1' } }]
    }]);
    const tr = data && data.writeResults && data.writeResults[0] && data.writeResults[0].transformResults;
    const count = (tr && tr[0] && tr[0].integerValue) ? parseInt(tr[0].integerValue, 10) : 1;
    return count > limit;
  } catch (e) {
    // Money-related buckets fail CLOSED: if the counter can't be written, refuse instead of allowing unlimited.
    console.error('rateLimitHit failed (' + (failClosed ? 'failing closed' : 'failing open') + ')', bucket, e.message);
    return failClosed;
  }
}

async function commitWrites(env, writes) {
  const token = await getAccessToken(env);
  const res = await fetch(
    `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ writes })
    }
  );
  const data = await res.json();
  if (!res.ok) console.error('commitWrites failed', res.status, JSON.stringify(data));
  return data;
}

// ---------------------------------------------------------------------------
// SECURITY LAYER  (order / top-up seals, wallet history audit, wallet lock)
// ---------------------------------------------------------------------------
// ID_PEPPER      (secret, 32+ chars) signs every order / top-up this Worker creates (field `seal`).
// SECURITY_SINCE (ISO time, e.g. 2026-12-05T00:00:00Z) turns enforcement ON for documents and accounts
//                created after that moment. Unset = seals are written but nothing is blocked.
//                Set it only AFTER both Workers are deployed.
// PCA_BAN_MODE=monitor : still blocks the bad order and alerts, but never bans.
function securitySince(env) { const t = Date.parse(String(env.SECURITY_SINCE || '')); return Number.isFinite(t) ? t : 0; }
// createTime is stamped by Firestore itself, so a forged document cannot claim to be old.
function createdAfterCutover(env, createTime) { const s = securitySince(env); return !!s && !(Date.parse(createTime || '') < s); }

const SEAL_FIELDS = {
  order: ['userId', 'price', 'quantity', 'paidFromWallet', 'walletFlow', 'game', 'serverRegion', 'itemAmount', 'playerId', 'serverId',
    'g2bulkGameCode', 'g2bulkCatalogueName', 'g2bulkVoucherProductId', 'jcplaysProductId'],
  topup: ['userId', 'amount', 'paymentMethod', 'receiptUrl']
};
async function sealOf(env, kind, id, f) {
  // Orders keep two legacy EMPTY trailing slots (formerly provider fields). Dropping them would change the
  // seal of every existing order and get honest customers flagged.
  const data = JSON.stringify([kind, String(id), ...SEAL_FIELDS[kind].map(k => String(f[k] ?? '')), ...(kind === 'order' ? ['', ''] : [])]);
  const h = await pcaHash(env, 'seal', data); // '' when ID_PEPPER is missing
  return h ? 'v1.' + h : '';
}
async function sealValid(env, kind, id, f) {
  const want = await sealOf(env, kind, id, f);
  return !!want && timingSafeEqualStr(wStr(f.seal), want);
}

// true = this Pending document may be processed. false = it was not created by this Worker (or was edited):
// it is closed without any money moving and the account is banned.
async function sealGate(env, kind, id, f, createTime) {
  if (!createdAfterCutover(env, createTime)) return true;
  if (String(env.ID_PEPPER || '').length < 24) { console.error('SECURITY_SINCE is set but ID_PEPPER is missing: seals are NOT checked'); return true; }
  if (await sealValid(env, kind, id, f)) return true;
  const coll = kind === 'order' ? 'orders' : 'walletTopups';
  const fields = { status: kind === 'order' ? 'Fail' : 'Rejected', statusNote: 'Blocked by security check', securityBlocked: true };
  const r = await patchDoc(env, `${coll}/${id}`, fields, Object.keys(fields));
  if (r && r.error) throw new Error('could not block unsealed ' + kind);
  await securityBan(env, wStr(f.userId), `${kind} ${id} was not created by the Worker (or was edited)`);
  return false;
}

async function securityBan(env, userId, reason, excess = 0, allow = false) {
  const monitor = String(env.PCA_BAN_MODE || '') === 'monitor';
  const user = CLEAN_ID.test(userId) ? await getDoc(env, `users/${userId}`) : null;
  if (user && !monitor) {
    await patchDoc(env, `users/${userId}`, { banned: true, bannedReason: 'Security: ' + reason, bannedAt: new Date() }, ['banned', 'bannedReason', 'bannedAt']);
    const uid = wStr(user.fields.authUid) || (user.fields.telegramId ? 'tg_' + user.fields.telegramId : '');
    if (uid) await patchDoc(env, `pcaBans/${encodeURIComponent(uid)}`, { uid, reason, userId, by: 'security', at: new Date() }, ['uid', 'reason', 'userId', 'by', 'at']);
  }
  const row = [];
  if (excess > 0) row.push({ text: `✅ Approve ${excess.toLocaleString()} + Unban`, callback_data: `wgok:${userId}:${excess}` });
  else if (allow && CLEAN_ID.test(userId)) row.push({ text: '✅ Allow + Unban', callback_data: `wgok:${userId}:1` });
  await tgApi(env, 'sendMessage', {
    chat_id: env.TELEGRAM_CHAT_ID, parse_mode: 'HTML',
    text: `${monitor ? '🟡 Security (monitor only)' : '🚫 Security ban'}\nID: <code>${esc(userId || '-')}</code>\nReason: ${esc(reason)}`,
    ...(row.length ? { reply_markup: { inline_keyboard: [row] } } : {})
  }).catch(e => console.error('security alert failed', e && e.message));
}

// Like queryEqualString, but a failed read THROWS: an empty answer must never look like "no history".
async function strictByUser(env, collectionId, userId) {
  const token = await getAccessToken(env);
  const res = await fetch(`${firestoreDocsBase(env)}:runQuery`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ structuredQuery: { from: [{ collectionId }], limit: 3000,
      where: { fieldFilter: { field: { fieldPath: 'userId' }, op: 'EQUAL', value: { stringValue: String(userId) } } } } })
  });
  const rows = await res.json();
  if (!res.ok || !Array.isArray(rows) || rows.some(r => r && r.error)) throw new Error('history read failed: ' + collectionId);
  const out = rows.filter(r => r && r.document).map(r => ({ id: r.document.name.split('/').pop(), createTime: r.document.createTime, fields: decodeFields(r.document.fields || {}) }));
  if (out.length >= 3000) throw new Error('history too large: ' + collectionId);
  return out;
}
async function strictGet(env, path) {
  const token = await getAccessToken(env);
  const res = await fetch(`${firestoreDocsBase(env)}/${path}`, { headers: { Authorization: `Bearer ${token}` } });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error('read failed: ' + path);
  const d = await res.json();
  return { updateTime: d.updateTime, createTime: d.createTime, fields: decodeFields(d.fields || {}) };
}

// Where did the money in this wallet come from?  Rule that every honest wallet satisfies:
//   balance <= admin-confirmed top-ups (live + archived) - completed wallet purchases + admin-approved allowance
async function walletSnapshot(env, userId) {
  for (let i = 0; i < 3; i++) {
    const before = await strictGet(env, `users/${userId}`);
    if (!before) throw new Error('wallet account not found');
    const [topups, orders] = await Promise.all([strictByUser(env, 'walletTopups', userId), strictByUser(env, 'orders', userId)]);
    // Honest wallet (the normal case): done. The allowance and the re-read matter only when money is unexplained.
    if ((await auditWallet(env, userId, { user: before, topups, orders, guard: null })).excess <= 0) return { user: before, topups, orders, guard: null };
    const guard = await strictGet(env, `walletGuard/${userId}`);
    const after = await strictGet(env, `users/${userId}`);
    if (!after || after.updateTime !== before.updateTime) continue; // money moved while reading: read again
    return { user: before, topups, orders, guard };
  }
  throw new Error('wallet is changing, try again');
}
async function auditWallet(env, userId, snap) {
  const { user, topups, orders, guard } = snap;
  let credits = Number(user.fields.archivedTopups) || 0;
  for (const t of topups) {
    const f = t.fields;
    if (f.status !== 'Completed' || !(Number(f.amount) > 0)) continue;
    const trusted = !createdAfterCutover(env, t.createTime) || f.source === 'admin' || await sealValid(env, 'topup', t.id, f);
    if (trusted) credits += Number(f.amount);
  }
  let spent = Number(user.fields.archivedWalletSpent) || 0, refundedUncharged = 0;
  for (const { fields: f } of orders) {
    if (f.status === 'Success' && f.walletDebited === true && !f.walletRefunded && f.g2bulkStatus !== 'PARTIAL' && !f.requestedQuantity && !(Number(f.quantity) > 1)) {
      spent += Number(f.walletDebitedAmount) || 0;
    }
    if (f.walletRefunded && f.walletFlow === WALLET_FLOW && f.walletDebited !== true) refundedUncharged += Number(f.price) || 0;
  }
  const balance = Number(user.fields.walletBalance) || 0;
  const allowance = Number(guard && guard.fields.allowance) || 0;
  const excess = Math.ceil(balance - (credits - spent + allowance));
  return { balance, credits, spent, allowance, excess, refundedUncharged };
}
// Money the provider already accepted but that has not been taken from the wallet yet.
function reservedAmount(orders, exceptId) {
  return orders.reduce((n, { id, fields: f }) => (id !== exceptId && f.walletChargeDue === true && f.walletDebited !== true
    && (f.status === 'Processing' || f.status === 'Success')) ? n + (Number(f.price) || 0) : n, 0);
}

// Called right before a wallet order is sent to the provider.
async function walletSecurityCheck(env, userId, orderId) {
  let snap, a;
  try { snap = await walletSnapshot(env, userId); a = await auditWallet(env, userId, snap); }
  catch (e) { return { ok: false, retry: true, reason: 'Wallet check unavailable: ' + e.message }; }
  const reserved = reservedAmount(snap.orders, orderId);
  if (a.excess <= 0) return { ok: true, reserved, balance: a.balance };
  const detail = `wallet ${a.balance.toLocaleString()} MMK, top-up history ${a.credits.toLocaleString()}, spent ${a.spent.toLocaleString()}, unexplained ${a.excess.toLocaleString()} MMK (order ${orderId})`;
  if (!securitySince(env)) { console.warn('wallet audit (not enforced)', userId, detail); return { ok: true, reserved, balance: a.balance }; }
  // New account + money with no history = ban at once.
  if (createdAfterCutover(env, snap.user.createTime) && a.excess > a.refundedUncharged) {
    await securityBan(env, userId, 'wallet money without history: ' + detail, a.excess);
    return { ok: false, reason: 'Your account has been restricted. Contact support.' };
  }
  // Older account (some old top-up records may be gone): hold the order and let the admin decide.
  const last = snap.guard && snap.guard.fields.alertedAt ? new Date(snap.guard.fields.alertedAt).getTime() : 0;
  if (Date.now() - last > 3600000) {
    await patchDoc(env, `walletGuard/${userId}`, { alertedAt: new Date() }, ['alertedAt']);
    await tgApi(env, 'sendMessage', {
      chat_id: env.TELEGRAM_CHAT_ID, parse_mode: 'HTML',
      text: `⚠️ Wallet held for review\nID: <code>${esc(userId)}</code>\n${esc(detail)}`,
      reply_markup: { inline_keyboard: [[{ text: `✅ Approve ${a.excess.toLocaleString()}`, callback_data: `wgok:${userId}:${a.excess}` }, { text: '🚫 Ban', callback_data: `wgban:${userId}` }]] }
    }).catch(e => console.error('hold alert failed', e && e.message));
  }
  return { ok: false, reason: 'Your wallet is being reviewed. Please contact support.' };
}

// Telegram buttons on the two alerts above (admins only - checked by the webhook).
async function resolveWalletGuard(env, action, data, cb) {
  const [userId, amount] = String(data).split(':');
  if (!CLEAN_ID.test(userId)) { await answerCallback(env, cb.id, 'Bad ID.'); return; }
  if (action === 'wgban') {
    await securityBan(env, userId, 'banned by admin from wallet review');
    await answerCallback(env, cb.id, '🚫 Banned');
    return;
  }
  const add = Math.round(Number(amount));
  if (!(add > 0)) { await answerCallback(env, cb.id, 'Bad amount.'); return; }
  const a = await auditWallet(env, userId, await walletSnapshot(env, userId));
  const grant = Math.max(0, Math.min(add, a.excess)); // never approve more than is unexplained right now
  const r = await patchDoc(env, `walletGuard/${userId}`, { allowance: a.allowance + grant, approvedAt: new Date(), approvedBy: String(cb.from && cb.from.id || '') }, ['allowance', 'approvedAt', 'approvedBy']);
  if (r && r.error) throw new Error('could not save the approval');
  const user = await strictGet(env, `users/${userId}`);
  if (user && user.fields.banned) {
    await patchDoc(env, `users/${userId}`, { banned: false }, ['banned']);
    const uid = wStr(user.fields.authUid) || (user.fields.telegramId ? 'tg_' + user.fields.telegramId : '');
    if (uid) await deleteFirestoreDoc(env, `pcaBans/${encodeURIComponent(uid)}`);
  }
  await answerCallback(env, cb.id, `✅ Approved ${grant.toLocaleString()} MMK`, true);
}

// One wallet order per customer at a time: without this, many orders fired together all pass the same balance check.
const WALLET_LOCK_MS = 3 * 60 * 1000;
async function acquireWalletLock(env, userId) {
  const path = `walletLocks/${userId}`;
  const fields = { until: Date.now() + WALLET_LOCK_MS };
  if (await createDocIfAbsent(env, path, fields)) return true;
  const cur = await strictGet(env, path);
  if (!cur) return createDocIfAbsent(env, path, fields);
  if (Number(cur.fields.until) > Date.now()) return false;
  const r = await commitWrites(env, [{ update: { name: docName(env, path), fields: { until: encodeValue(fields.until) } }, updateMask: { fieldPaths: ['until'] }, currentDocument: { updateTime: cur.updateTime } }]);
  return !commitFailed(r);
}
async function releaseWalletLock(env, userId) {
  try { await deleteFirestoreDoc(env, `walletLocks/${userId}`); } catch (e) { console.error('wallet unlock failed', userId, e && e.message); }
}

// The Firebase account behind the token must still exist, be enabled and not have been signed out everywhere.
async function checkSignInActive(env, payload) {
  const res = await identityToolkit(env, 'accounts:lookup', { localId: [String(payload.sub)] });
  const u = (res.users || [])[0];
  if (!u || u.disabled) return false;
  return !(Number(u.validSince) > Number(payload.auth_time || payload.iat));
}

// ---------------------------------------------------------------------------
// Status rules (single source of truth for what a Telegram button / sweep may do)
// ---------------------------------------------------------------------------
// Order:  Pending -> Processing -> Success | Fail      (Pending may also go straight to Success | Fail)
// Top up: Pending -> Processing -> Completed | Rejected (Pending may also go straight to Completed | Rejected)
// Success / Fail / Completed / Rejected are final - nothing moves out of them.
const STATUS_TRANSITIONS = {
  order: { Pending: ['Processing', 'Success', 'Fail'], Processing: ['Success', 'Fail'], Success: [], Fail: [] },
  topup: { Pending: ['Processing', 'Completed', 'Rejected'], Processing: ['Completed', 'Rejected'], Completed: [], Rejected: [] }
};
function canTransition(kind, from, to) {
  const t = STATUS_TRANSITIONS[kind] || {};
  return Array.isArray(t[from]) && t[from].includes(to);
}
// commitWrites() never throws - Firestore reports a failed precondition (the doc changed since we read it)
// in the response body. A caller that ignores it tells the admin "done" when nothing was written.
function commitFailed(result) { return !result || !!result.error; }

// ---------------------------------------------------------------------------
// Order status alerts -> inboxes only (no push notifications any more)
// ---------------------------------------------------------------------------
// Customer inbox = the customer's Telegram chat with the store bot (the store's in-app
// inbox is built from the customer's own orders). Admin inbox = the admin Telegram chat
// card + the admin panel. notifyOrderStatus() is called after every order that this Worker
// resolves to Success/Fail; notifyOrderDm() (below) de-duplicates by order status, so a
// customer never gets the same message twice.
async function notifyOrderStatus(env, orderId, status, preloadedOrderDoc = null) {
  try {
    const orderDoc = preloadedOrderDoc || await getDoc(env, `orders/${orderId}`);
    if (!orderDoc) return;
    // The admin card in Telegram still says "Processing" after the Worker resolves the order -
    // flip it to Success / Failed right now (the cron reconcile below is only the safety net).
    try { await syncTelegramCard(env, orderId, { ...orderDoc.fields, status }); } catch (e) { console.error('card sync failed', orderId, e); }
    if (!orderDoc.fields.userId) return;
    await notifyOrderDm(env, orderId, orderDoc.fields, status);
  } catch (err) {
    console.error('notifyOrderStatus error', orderId, status, err);
  }
}

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Keeps the admin's Telegram card in step with the order. telegramCardStatus = the status the card
// currently shows ('Processing' is written when an admin taps Confirm, see markCardStatus).
// ---------------------------------------------------------------------------
const CARD_FINAL_LABEL = { Success: '✅ SUCCESS', Fail: '❌ FAILED' };
async function markCardStatus(env, orderId, status) {
  try { await patchDoc(env, `orders/${orderId}`, { telegramCardStatus: status }, ['telegramCardStatus']); } catch (e) { /* non-critical */ }
}
async function syncTelegramCard(env, orderId, fields) {
  const status = fields.status;
  if (status === 'Success') await pushSaleFeed(env, orderId, fields);
  if (!CARD_FINAL_LABEL[status] || !fields.telegramMessageId || fields.telegramCardStatus === status) return;
  await editResolvedMessage(env, orderId, fields, buildOrderMessage, CARD_FINAL_LABEL[status]);
  await markCardStatus(env, orderId, status);
}
// Safety net for orders finished by something other than this Worker's own poll (G2Bulk webhook Worker,
// admin panel, ...): cards still marked 'Processing' whose order is now Success/Fail get corrected.
async function reconcileTelegramCards(env) {
  const rows = await runQueryPaginated(env, (limit) => ({
    from: [{ collectionId: 'orders' }],
    where: { compositeFilter: { op: 'AND', filters: [
      { fieldFilter: { field: { fieldPath: 'telegramCardStatus' }, op: 'EQUAL', value: { stringValue: 'Processing' } } },
      { fieldFilter: { field: { fieldPath: 'status' }, op: 'IN', value: { arrayValue: { values: [{ stringValue: 'Success' }, { stringValue: 'Fail' }] } } } }
    ] } },
    orderBy: [{ field: { fieldPath: '__name__' }, direction: 'ASCENDING' }],
    limit
  }), 'orders', 'reconcileTelegramCards', 6);
  for (const d of rows.slice(0, 6)) {
    try { await syncTelegramCard(env, d.id, d.fields); } catch (e) { console.error('card reconcile failed', d.id, e); }
  }
}

// ---------------------------------------------------------------------------
// CORS helpers for /ping — the one endpoint on this Worker meant to be
// called directly from the browser (Store.html).
// ---------------------------------------------------------------------------

function corsJson(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, X-Firebase-AppCheck'
    }
  });
}

function corsPreflight() {
  return new Response(null, {
    status: 204,
    headers: {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, X-Firebase-AppCheck'
    }
  });
}

// Shared cursor-pagination engine for every query* helper below. A single
// runQuery call is capped at whatever `limit` is passed in, so once a
// collection has more matching docs than that cap, the old per-function
// implementations would silently drop the rest (e.g. a busy day with 30
// Pending orders would only ever see the first 25 — the other 5 would never
// reach Telegram until something else nudged their `status` field).
//
// This instead pages through with a `__name__` tiebreaker cursor and keeps
// requesting the next page until Firestore returns fewer docs than a full
// page, so every matching doc is eventually collected regardless of how
// many there are — bounded only by `hardCap` as a sane ceiling so a
// pathological collection can't make a single cron tick run forever.
//
// `buildStructuredQuery(pageSize)` must return a FRESH structuredQuery object
// each call (no `startAt`, this function adds that) whose `orderBy` always
// ends with a `__name__` entry — that's what makes the cursor unambiguous
// when multiple docs share the same value on the real sort field(s).
async function runQueryPaginated(env, buildStructuredQuery, collectionId, logLabel, hardCap = 2000) {
  const token = await getAccessToken(env);
  const pageSize = 300;
  const out = [];
  let lastDoc = null; // raw {name, fields} (Firestore wire format) of the previous page's last doc
  try {
    for (;;) {
      const structuredQuery = buildStructuredQuery(pageSize);
      if (lastDoc) {
        structuredQuery.startAt = {
          before: false,
          values: structuredQuery.orderBy.map(o =>
            o.field.fieldPath === '__name__' ? { referenceValue: lastDoc.name } : lastDoc.fields[o.field.fieldPath]
          )
        };
      }
      const res = await fetch(
        `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:runQuery`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
          body: JSON.stringify({ structuredQuery })
        }
      );
      const rows = await res.json();
      if (!res.ok || !Array.isArray(rows)) {
        console.error(`${logLabel} failed`, collectionId, res.status, JSON.stringify(rows));
        break;
      }
      const docs = rows.filter(r => r.document);
      for (const r of docs) {
        out.push({ id: r.document.name.split('/').pop(), createTime: r.document.createTime, fields: decodeFields(r.document.fields || {}) });
      }
      if (docs.length < pageSize || out.length >= hardCap) break;
      lastDoc = docs[docs.length - 1].document;
    }
  } catch (err) {
    console.error(`${logLabel} threw`, collectionId, err);
  }
  return out;
}

// Queries a collection for status == "Pending", paging through every match
// (see runQueryPaginated above) so a busy sweep never leaves later Pending
// docs unseen just because there were more than one page's worth of them.
//
// Memoised per cron tick (see runCronSweep): sweepCollection('orders') and
// fulfillWalletOrders() both list Pending orders back-to-back every minute,
// and every doc returned is a billed read - so the second call reuses the
// first one's result. fulfillWalletOrders re-fetches each order fresh before
// claiming it, so a result a few seconds old is safe. Outside a cron tick
// (_pendingQueryCache === null) nothing is cached.
let _pendingQueryCache = null;
async function queryPending(env, collectionId, hardCap = 2000) {
  if (_pendingQueryCache && _pendingQueryCache.has(collectionId)) return _pendingQueryCache.get(collectionId);
  const rows = await runQueryPaginated(env, (limit) => ({
    from: [{ collectionId }],
    where: {
      fieldFilter: { field: { fieldPath: 'status' }, op: 'EQUAL', value: { stringValue: 'Pending' } }
    },
    orderBy: [{ field: { fieldPath: '__name__' }, direction: 'ASCENDING' }],
    limit
  }), collectionId, 'queryPending', hardCap);
  if (_pendingQueryCache) _pendingQueryCache.set(collectionId, rows);
  return rows;
}

// Queries a collection for docs whose `timestamp` field falls within
// [startIso, endIso). Used by the daily summary to pull "yesterday"'s
// orders — pages through every match so a big sales day can't get an
// undercounted summary just because it crossed the old single-page cap.
async function queryByTimestampRange(env, collectionId, startIso, endIso, hardCap = 5000) {
  return runQueryPaginated(env, (limit) => ({
    from: [{ collectionId }],
    where: {
      compositeFilter: {
        op: 'AND',
        filters: [
          { fieldFilter: { field: { fieldPath: 'timestamp' }, op: 'GREATER_THAN_OR_EQUAL', value: { timestampValue: startIso } } },
          { fieldFilter: { field: { fieldPath: 'timestamp' }, op: 'LESS_THAN', value: { timestampValue: endIso } } }
        ]
      }
    },
    orderBy: [
      { field: { fieldPath: 'timestamp' }, direction: 'ASCENDING' },
      { field: { fieldPath: '__name__' }, direction: 'ASCENDING' }
    ],
    limit
  }), collectionId, 'queryByTimestampRange', hardCap);
}

// Queries a collection for docs whose `fieldPath` timestamp is strictly
// after `sinceIso`, oldest-first. Used by the cron sweeps to find
// docs created since the last cron tick. Pages through every match, same
// as the other helpers here.
async function queryDocsSince(env, collectionId, fieldPath, sinceIso, hardCap = 2000) {
  return runQueryPaginated(env, (limit) => ({
    from: [{ collectionId }],
    where: {
      fieldFilter: { field: { fieldPath }, op: 'GREATER_THAN', value: { timestampValue: sinceIso } }
    },
    orderBy: [
      { field: { fieldPath }, direction: 'ASCENDING' },
      { field: { fieldPath: '__name__' }, direction: 'ASCENDING' }
    ],
    limit
  }), collectionId, 'queryDocsSince', hardCap);
}

// Queries a collection for a single field == a string value. Same
// pagination as queryPending, just not hardcoded to status=="Pending" -
// used for the admin-link lookups and the push-notification sweep
// (orders status=="Success"/"Fail").
async function queryEqualString(env, collectionId, fieldPath, value, hardCap = 2000) {
  return runQueryPaginated(env, (limit) => ({
    from: [{ collectionId }],
    where: { fieldFilter: { field: { fieldPath }, op: 'EQUAL', value: { stringValue: value } } },
    orderBy: [{ field: { fieldPath: '__name__' }, direction: 'ASCENDING' }],
    limit
  }), collectionId, 'queryEqualString', hardCap);
}

// Queries an entire collection with no filter (used where there's no
// pending/status field to narrow on, e.g. "give me every user doc so I can
// check which ones have an fcmToken"). Same fail-soft behavior as the other
// query helpers. limit defaults high since this is meant to cover the whole
// collection, not a page of it.
async function queryAllDocs(env, collectionId, limit = 1000) {
  try {
    const token = await getAccessToken(env);
    const body = { structuredQuery: { from: [{ collectionId }], limit } };
    const res = await fetch(
      `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:runQuery`,
      { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, body: JSON.stringify(body) }
    );
    const rows = await res.json();
    if (!res.ok || !Array.isArray(rows)) {
      console.error('queryAllDocs failed', collectionId, res.status, JSON.stringify(rows));
      return [];
    }
    return rows.filter(r => r.document).map(r => ({ id: r.document.name.split('/').pop(), fields: decodeFields(r.document.fields || {}) }));
  } catch (err) {
    console.error('queryAllDocs threw', collectionId, err);
    return [];
  }
}

// Creates a new doc with an auto-generated ID in the given collection path
// (e.g. "auditLog"). Unlike patchDoc, this is a POST to
// the collection itself, not a specific document.
async function createDoc(env, collectionPath, fields) {
  const token = await getAccessToken(env);
  const encoded = {};
  for (const k in fields) encoded[k] = encodeValue(fields[k]);
  const res = await fetch(`${firestoreDocsBase(env)}/${collectionPath}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ fields: encoded })
  });
  const data = await res.json();
  if (!res.ok) console.error('createDoc failed', collectionPath, res.status, JSON.stringify(data));
  return data;
}

// ---------------------------------------------------------------------------
// Per-admin Telegram linking — lets each admin connect their own Telegram
// account (adminUsernames/{username}.telegramChatId). Linking happens from admin.html (Settings >
// Admin Accounts > your own card > "Link Telegram"), which writes a
// short-lived 6-digit code onto that admin's own doc; the admin then DMs
// this bot with /link CODE (or taps a t.me/<bot>?start=link_CODE deep link,
// which Telegram delivers as "/start link_CODE") and it's redeemed below.
// The doc id in adminUsernames IS the username (admin.html writes it that
// way - doc(db,"adminUsernames",username)), so a resolved admin's `.id` is
// already the username, no separate lookup needed.
// ---------------------------------------------------------------------------

// Finds the adminUsernames/{username} doc carrying this still-valid code.
// Expiry is re-checked here (not just trusted from admin.html's countdown
// display) since this is the actual security boundary - a stale code must
// not be redeemable just because a client-side timer hasn't caught up.
async function findAdminByLinkCode(env, code) {
  const rows = await queryEqualString(env, 'adminUsernames', 'telegramLinkCode', code, 50);
  const now = Date.now();
  return rows.find(r => {
    const exp = r.fields.telegramLinkCodeExpiresAt;
    return exp && new Date(exp).getTime() > now;
  }) || null;
}

// Handles "/link 482913", the "/start link_482913" a deep-link tap sends,
// and a bare "/start"/"/help" with onboarding instructions. Returns true if
// it handled the message, false if it's unrelated.
async function handleTelegramLinkCommand(env, msg) {
  const text = (msg.text || '').trim();
  let code = null;
  const linkMatch = text.match(/^\/link(?:@\w+)?\s+(\d{4,8})$/i);
  const startMatch = text.match(/^\/start(?:@\w+)?(?:\s+link_(\d{4,8}))?$/i);
  if (linkMatch) code = linkMatch[1];
  else if (startMatch && startMatch[1]) code = startMatch[1];
  else if (startMatch || /^\/help(?:@\w+)?$/i.test(text)) {
    await tgApi(env, 'sendMessage', {
      chat_id: msg.chat.id, parse_mode: 'HTML',
      text: 'Hi! To connect your admin account: open the Admin Panel → Settings → Admin Accounts → your own card → "Link Telegram", then send me the 6-digit code shown there as:\n<code>/link 123456</code>'
    });
    return true;
  } else {
    return false; // not a /link or /start command - let the caller check if it's a reply instead
  }

  if (!code) {
    await tgApi(env, 'sendMessage', { chat_id: msg.chat.id, text: 'Send the code like this: /link 123456' });
    return true;
  }
  if (await rateLimitHit(env, 'tgLink', String(msg.from && msg.from.id || 'x'), 8, 600, true)) {
    await tgApi(env, 'sendMessage', { chat_id: msg.chat.id, text: 'Too many attempts. Please wait 10 minutes and try again.' });
    return true;
  }
  const admin = await findAdminByLinkCode(env, code);
  if (!admin) {
    await tgApi(env, 'sendMessage', { chat_id: msg.chat.id, text: '❌ That code is invalid or has expired. Generate a new one from Admin Panel → Settings → Admin Accounts.' });
    return true;
  }
  const username = admin.id;
  const displayName = [msg.from.first_name, msg.from.last_name].filter(Boolean).join(' ') || 'Telegram user';
  await patchDoc(
    env, `adminUsernames/${username}`,
    {
      telegramChatId: msg.chat.id, telegramName: displayName, telegramUsername: msg.from.username || null,
      telegramLinkedAt: new Date(), telegramLinkCode: null, telegramLinkCodeExpiresAt: null
    },
    ['telegramChatId', 'telegramName', 'telegramUsername', 'telegramLinkedAt', 'telegramLinkCode', 'telegramLinkCodeExpiresAt']
  );
  await tgApi(env, 'sendMessage', {
    chat_id: msg.chat.id, parse_mode: 'HTML',
    text: `✅ Linked as <b>${esc(username)}</b>. Your admin account is now connected to this chat.`
  });
  return true;
}

// ---------------------------------------------------------------------------
// AUTO COST UPDATE — follows the suppliers, not the clock
// ---------------------------------------------------------------------------
//  * settings/costWatch keeps one entry per supplier catalogue (G2Bulk game / JCPlays product /
//    G2Bulk voucher category): which games use it, and a FINGERPRINT of the
//    last cost list it saw. The list is rebuilt from the games collection every 3 hours.
//  * Every 1-minute cron tick looks at only a few catalogues (COST_SOURCES_PER_TICK, round-robin by the
//    clock - no cursor writes). One request per catalogue; comparing fingerprints costs no Firestore reads.
//  * Only when a catalogue's list really changed are the games that use it read and updated - so the
//    update lands within one pass (a few minutes) of the supplier changing, and a quiet supplier costs nothing.
//  * Cost ALWAYS follows the supplier. Per game (games/{id}): autoUpdate === false -> Price is left alone
//    (only Cost changes); autoPriceMarginPct -> its own price margin (else settings/pricing.resyncMarginPct, else 3%).
//    Price is never left below Cost (see applyLiveCosts).
//  * A CYCLE starts at the first supplier change: ONE "Cost Update starting" message. Changed games are collected
//    quietly until every catalogue has been looked at once and nothing is left to retry; then ONE final message
//    lists every updated game as a button (a button sends that game's table) and the cycle ends.
//  * Tiny subrequest budget per tick (COST_TICK_BUDGET) - Cloudflare Workers Free allows 50 per invocation
//    and the order/top-up sweeps run first in the same tick.
// ---------------------------------------------------------------------------

const COST_WATCH_DOC = 'settings/costWatch';
const DEFAULT_RESYNC_MARGIN_PCT = 3;   // used until the admin's margin has been saved to settings/pricing (or on the game)
const COST_SOURCES_PER_TICK = 5;       // supplier catalogues checked per cron tick (was 4)
const COST_REBUILD_MS = 3 * 60 * 60 * 1000;
let _costCfgMemo = null;               // { at, cfg } - settings docs reused for 5 minutes inside one isolate

// Same maths as admin.html's autoPriceForCost(): Cost + margin, always rounded UP (never down) to a tiered step:
// Price under 10,000 -> next multiple of 10; 10,000-49,999 -> 100; 50,000-99,999 -> 500; 100,000 and up -> 1,000.
function priceStepFor(raw) { return raw >= 100000 ? 1000 : raw >= 50000 ? 500 : raw >= 10000 ? 100 : 10; }
function autoPriceForCost(cost, marginPct) {
  if (!cost || cost <= 0) return 0;
  marginPct = Math.max(0, Number(marginPct) || 0);   // never below cost
  const raw = cost * (1 + marginPct / 100);
  const step = priceStepFor(raw);
  return Math.ceil(raw / step) * step;
}
const COST_TICK_BUDGET = 14;   // max subrequests this sweep may spend per cron tick (was 10; raise it on a paid plan)
const COST_RESERVE = 2;        // kept back for the state save + a Telegram message
const COST_BATCH_GAMES = 8;    // games read with ONE batchGet call
const COST_DETAIL_CHUNK = 40;     // games per costUpdates/{cycle}_{k} doc (keeps each doc far below 1 MB)
const COST_BUTTONS_PER_MSG = 60;  // game buttons per index message (Telegram allows 100)
const COST_MAX_ROWS = 200;        // safety cap on queued game tables (they now wait in settings/costCycle until the cycle ends; keeps that doc under 1 MB)

// ---------------------------------------------------------------------------
// Worker-side error log + health check (the /health command and the "Worker Check" / "Errors" buttons)
// ---------------------------------------------------------------------------
// Errors are collected in memory during a tick (noteWorkerError) and written ONCE to settings/workerHealth
// (flushWorkerErrors) - last 20 lines, the same message is not repeated within 10 minutes.
const HEALTH_DOC = 'settings/workerHealth';
const COST_CYCLE_MAX_MS = 20 * 60 * 1000; // a Cost Update cycle that still is not finished after this long is wrapped up anyway
let _errBuf = [];
function noteWorkerError(area, msg) {
  _errBuf.push({ at: new Date().toISOString(), area: String(area), msg: String(msg || '').replace(/\|/g, '/').slice(0, 160) });
  if (_errBuf.length > 10) _errBuf.shift();
}
async function flushWorkerErrors(env) {
  if (!_errBuf.length) return;
  const pending = _errBuf; _errBuf = [];
  try {
    const doc = await getDoc(env, HEALTH_DOC);
    const old = doc && Array.isArray(doc.fields.errors) ? doc.fields.errors.map(String) : [];
    const lines = old.slice();
    for (const e of pending) {
      const last = lines.length ? lines[lines.length - 1].split('|') : null;
      if (last && last[1] === e.area && last.slice(2).join('|') === e.msg && Date.now() - Date.parse(last[0]) < 10 * 60 * 1000) continue;
      lines.push(`${e.at}|${e.area}|${e.msg}`);
    }
    const keep = lines.slice(-20);
    if (keep.length !== old.length || keep[keep.length - 1] !== old[old.length - 1]) await patchDoc(env, HEALTH_DOC, { errors: keep }, ['errors']);
  } catch (e) { console.error('flushWorkerErrors failed', e); }
}
function yangonStamp(iso) {
  const ms = Date.parse(iso);
  if (!ms) return '-';
  return new Date(ms).toLocaleString('en-GB', { timeZone: 'Asia/Yangon', day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false });
}
const COST_KIND_LABEL = { g2bulk: 'G2Bulk', jcplays: 'JCPlays', voucher: 'G2Bulk Voucher' };
const HEALTH_KB = { inline_keyboard: [[{ text: '🔄 Re-check', style: 'primary', callback_data: 'health:run' }, { text: '⚠️ Errors', style: 'danger', callback_data: 'health:errors' }, { text: '💱 Rate', style: 'primary', callback_data: 'rate:ask' }]] };

async function buildHealthReport(env, errorsOnly) {
  let errDoc = null;
  try { errDoc = await getDoc(env, HEALTH_DOC); } catch (e) { /* shown below */ }
  const errs = errDoc && Array.isArray(errDoc.fields.errors) ? errDoc.fields.errors.map(String) : [];
  const errList = errs.slice(-8).reverse().map(l => { const q = l.split('|'); return [yangonStamp(q[0]), q[1] || '?', q.slice(2).join('|')]; });
  const errHtml = errList.length
    ? errList.map(e => `• ${e[0]} [${esc(e[1])}] ${esc(e[2])}`).join('\n')
    : '✅ No errors recorded';
  const errTable = errList.length
    ? richGrid(['Time', 'Source', 'Error'], errList)
    : richKV([['Errors', '✅ No errors recorded']]);
  if (errorsOnly) {
    return { html: `⚠️ <b>Recent Worker errors</b> (Yangon time)\n${errHtml}`,
      blocks: [{ type: 'heading', size: 2, text: '⚠️ Recent Worker errors (Yangon time)' }, errTable] };
  }

  const items = []; // [label, value]
  const required = ['TELEGRAM_BOT_TOKEN', 'TELEGRAM_CHAT_ID', 'TELEGRAM_WEBHOOK_SECRET', 'FIREBASE_PROJECT_ID', 'FIREBASE_CLIENT_EMAIL', 'FIREBASE_PRIVATE_KEY'];
  const missing = required.filter(k => !env[k]);
  items.push(['🔐 Secrets', missing.length ? `❌ Missing: ${missing.join(', ')}` : '✅ Present']);
  if (!env.SWEEP_SECRET) items.push(['🧹 SWEEP_SECRET', 'ℹ️ not set (/run-sweep is off)']);
  if (!env.ADMIN_ORIGINS) items.push(['🌐 ADMIN_ORIGINS', '⚠️ not set - admin endpoints answer ANY website (set it to your admin site URL)']);
  if (!adminIdSecretReady(env)) items.push(['🪪 ADMIN_ID_SECRET', '❌ not set (Secret, 24+ chars) - no admin can sign in or be created']);
  if (String(env.ADMIN_PASSWORD || '').length < 12) items.push(['🔐 ADMIN_PASSWORD', '❌ not set (Secret, 12+ chars) - admin login is closed']);
  if (!env.ADMIN_SYNC_SECRET) items.push(['🔑 ADMIN_SYNC_SECRET', '⚠️ not set - admin sync still shares TELEGRAM_WEBHOOK_SECRET']);
  if (!env.FLOOD_LIMIT) items.push(['🚦 FLOOD_LIMIT', 'ℹ️ rate-limit binding not found (edge flood guard is off)']);

  // Firestore: real HTTP status, so a quota / permission problem is not mistaken for "doc missing".
  let watch = {};
  try {
    const t0 = Date.now();
    const token = await getAccessToken(env);
    const r = await fetch(`${firestoreDocsBase(env)}/${COST_WATCH_DOC}`, { headers: { Authorization: `Bearer ${token}` } });
    const ms = Date.now() - t0;
    if (r.ok) { const d = await r.json(); watch = decodeFields(d.fields || {}); items.push(['🗄 Firestore', `✅ OK (${ms} ms)`]); }
    else if (r.status === 404) items.push(['🗄 Firestore', `✅ OK (${ms} ms) · cost watch not created yet`]);
    else items.push(['🗄 Firestore', `❌ HTTP ${r.status}${r.status === 429 ? ' (quota exceeded)' : ''}`]);
  } catch (e) { items.push(['🗄 Firestore', '❌ Auth: ' + String(e.message || e).slice(0, 140)]); }

  try {
    const me = await tgApi(env, 'getMe', {});
    items.push(['🤖 Telegram bot', me && me.ok ? `✅ OK (@${(me.result && me.result.username) || '?'})` : '❌ getMe failed']);
  } catch (e) { items.push(['🤖 Telegram bot', '❌ ' + String(e.message || e).slice(0, 120)]); }

  try {
    const cfg = buildCostCfg(await batchGetDocs(env, ['settings/g2bulk', 'settings/jcplays', 'settings/pricing']));
    items.push(['🔌 Suppliers', `G2Bulk ${cfg.g2bulkOff ? 'OFF' : 'on'} · JCPlays ${cfg.jcplaysOk ? 'ready' : 'not set'}`]);
  } catch (e) { items.push(['🔌 Suppliers', '❌ ' + String(e.message || e).slice(0, 100)]); }

  const nSrc = Array.isArray(watch.sources) ? watch.sources.length : 0;
  const builtMin = watch.builtAt ? Math.round((Date.now() - Number(watch.builtAt)) / 60000) : null;
  items.push(['💱 Cost watch', `${nSrc} catalogue(s)` + (builtMin !== null ? ` · list built ${builtMin} min ago` : ' · list not built yet') +
    ` · retry ${Array.isArray(watch.retry) ? watch.retry.length : 0} · waiting rows ${Array.isArray(watch.rows) ? watch.rows.length : 0}`]);

  const html = ['🩺 <b>Worker health</b>', ...items.map(([k, v]) => `${esc(k)}: ${esc(v)}`), '', '⚠️ <b>Recent errors</b>', errHtml].join('\n');
  const blocks = [
    { type: 'heading', size: 2, text: '🩺 Worker health' },
    richKV(items),
    { type: 'heading', size: 3, text: '⚠️ Recent errors' },
    errTable
  ];
  return { html, blocks };
}

// Bot API 10.3: buttons INSIDE the message bubble (InputRichBlockButtons) instead of a keyboard hanging under it.
// One "buttons" block = one row (1-8 buttons); the button fields are the same as an inline-keyboard button's.
// Falls back to a normal reply_markup keyboard wherever Telegram refuses the rich message.
// Buttons are drawn INSIDE the message bubble. Telegram sizes them by their text only, so every row is padded
// (padKeyboardEven) to one common width and all rows share the same left / right edge.
const BUTTONS_IN_BUBBLE = true;
function richWithButtons(rich, markup) {
  if (!BUTTONS_IN_BUBBLE) return rich ? { ...rich, __kb: markup } : rich; // tgApi() turns __kb into reply_markup
  const rows = markup && Array.isArray(markup.inline_keyboard) ? markup.inline_keyboard.filter(r => r && r.length) : [];
  if (!rich || !rows.length) return rich;
  const blocks = Array.isArray(rich.blocks) ? rich.blocks.slice() : [];
  const even = padKeyboardEven(rows.map(row => row.slice(0, 8).map(b => (b && typeof b.text === 'string' ? { ...b, text: stripBtnEmoji(b.text) } : b))));
  for (const row of even) blocks.push({ type: 'buttons', align: 'center', buttons: row });
  return { ...rich, blocks };
}

async function sendHealthReport(env, chatId, threadId, errorsOnly) {
  const { html, blocks } = await buildHealthReport(env, errorsOnly);
  const to = { chat_id: chatId, message_thread_id: threadId };
  let r = await tgApi(env, 'sendRichMessage', { ...to, rich_message: richWithButtons({ blocks }, HEALTH_KB) });
  if (!(r && r.ok)) r = await tgApi(env, 'sendRichMessage', { ...to, rich_message: { blocks }, reply_markup: HEALTH_KB });
  if (r && r.ok) return;
  console.error('rich health report failed, using HTML', JSON.stringify(r));
  await tgApi(env, 'sendMessage', { ...to, parse_mode: 'HTML', text: html, reply_markup: HEALTH_KB });
}

function makeSubrequestBudget(total) {
  let used = 0;
  return { spend(n = 1) { used += n; }, left() { return total - used; }, used() { return used; } };
}

// Race-safe write of games/{id}.packages. Re-reads the game (or reuses `opts.preloaded` for the
// first try), lets mutate(packages, fields) re-apply the change, and commits with the doc's
// updateTime as a precondition so a save made by the admin in between is never overwritten.
// Returns the saved changes, [] when nothing needed saving, or null when the doc is gone /
// contention never cleared. opts.budget (optional) is charged for every request made.
async function updateGamePackagesMerged(env, gameId, mutate, opts = {}) {
  const budget = opts.budget;
  for (let attempt = 0; attempt < 5; attempt++) {
    let fresh;
    if (attempt === 0 && opts.preloaded) fresh = opts.preloaded;
    else { fresh = await getDoc(env, `games/${gameId}`); if (budget) budget.spend(1); }
    if (!fresh) return null;
    const packages = (Array.isArray(fresh.fields.packages) ? fresh.fields.packages : []).map(p => ({ ...p }));
    const ups = mutate(packages, fresh.fields) || [];
    if (!ups.length) return [];
    const result = await commitWrites(env, [{
      update: { name: docName(env, `games/${gameId}`), fields: { packages: encodeValue(packages) } },
      updateMask: { fieldPaths: ['packages'] },
      currentDocument: { updateTime: fresh.updateTime }
    }, publicGameWrite(env, gameId, { ...fresh.fields, packages })]); // public mirror (no Cost) in the SAME atomic commit
    if (budget) budget.spend(1);
    if (!result.error) {
      try { await patchCatalog(env, new Map([[gameId, { ...fresh.fields, packages }]])); if (budget) budget.spend(2); } catch (e) { console.error('catalogue patch failed', e); }
      return ups;
    }
    await new Promise(r => setTimeout(r, 150 + Math.random() * 250)); // admin saved in between - re-read and re-apply
  }
  console.error('updateGamePackagesMerged: gave up after retries for game', gameId);
  return null;
}

// ONE request that reads many docs (settings docs + a batch of games).
async function batchGetDocs(env, paths) {
  const token = await getAccessToken(env);
  const res = await fetch(`${firestoreDocsBase(env)}:batchGet`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ documents: paths.map(p => docName(env, p)) })
  });
  const rows = await res.json();
  if (!res.ok || !Array.isArray(rows)) throw new Error('batchGet failed: ' + res.status);
  const out = new Map();
  for (const r of rows) {
    if (!r.found) continue;
    const path = r.found.name.split('/documents/')[1];
    if (DISABLED_PROVIDER_DOCS.has(path)) continue;
    out.set(path, { name: r.found.name, updateTime: r.found.updateTime, fields: overlaySecrets(env, path, decodeFields(r.found.fields || {})) });
  }
  for (const p of paths) {
    if (!SECRET_ENV_OVERLAY[p] || out.has(p) || DISABLED_PROVIDER_DOCS.has(p)) continue;
    const o = overlaySecrets(env, p, {});
    if (Object.keys(o).length) out.set(p, { name: docName(env, p), fields: o });
  }
  return out;
}

function buildCostCfg(docs) {
  const f = p => (docs.get(p) && docs.get(p).fields) || {};
  const g2bulk = f('settings/g2bulk'), jcplays = f('settings/jcplays');
  const pricing = f('settings/pricing');
  const mPct = Number(pricing.resyncMarginPct);
  return {
    autoPrice: pricing.autoPriceOnCost !== false,
    marginPct: Number.isFinite(mPct) && mPct >= 0 && mPct <= 100 ? mPct : DEFAULT_RESYNC_MARGIN_PCT,
    g2bulkOff: g2bulk.enabled === false, // only G2Bulk games/vouchers are skipped - other providers still update
    rate: Number(g2bulk.usdRate) || 4500,
    jcplays,
    jcplaysOk: !!(jcplays.uid && jcplays.email && jcplays.mKey)
  };
}

// Which supplier catalogues a game needs this run (same linking rules as before).
function costSourcesForGame(f, cfg) {
  const s = [];
  if (f.g2bulkCode && !cfg.g2bulkOff) s.push({ kind: 'g2bulk', key: f.g2bulkCode, keyField: 'g2bulk' });
  if (!cfg.g2bulkOff && Array.isArray(f.packages)) {   // packages imported from another server of the same game carry their own game code
    const seen = new Set([String(f.g2bulkCode || '')]);
    for (const p of f.packages) {
      const c = p && typeof p === 'object' ? String(p.g2bulkGame || '').trim() : '';
      if (c && p.g2bulk && !seen.has(c)) { seen.add(c); s.push({ kind: 'g2bulk', key: c, keyField: 'g2bulk' }); }
    }
  }
  if (f.jcplaysProduct && cfg.jcplaysOk) s.push({ kind: 'jcplays', key: f.jcplaysProduct, keyField: 'jcplays' });
  if (!cfg.g2bulkOff && f.fulfillProvider === 'g2bulk_voucher' && f.g2bulkVoucherCategory) s.push({ kind: 'voucher', key: f.g2bulkVoucherCategory, keyField: 'voucherId' });
  return s;
}

// Fetches one supplier catalogue as Map(packageKey -> live cost in MMK). Cached for the tick, so
// games sharing a catalogue cost one subrequest in total. null = could not be read this time.
async function fetchLiveCostMap(env, src, cfg, cache, budget) {
  const ck = src.kind + ':' + src.key;
  if (cache.has(ck)) return cache.get(ck);
  budget.spend(1);
  let map = null;
  let failWhy = 'no valid response';
  try {
    if (src.kind === 'g2bulk') {
      const res = await fetch(`https://api.g2bulk.com/v1/games/${encodeURIComponent(src.key)}/catalogue`);
      const data = await res.json();
      if (data.success) map = new Map((data.catalogues || []).map(c => [c.name, Math.round(c.amount * cfg.rate)]));
    } else if (src.kind === 'jcplays') {
      const proxyUrl = jcplaysProxyUrl(env, cfg.jcplays);
      if (!proxyUrl) throw new Error('JCPlays proxy URL not set');
      const res = await fetch(proxyUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          endpointPath: 'productlist',
          extraParams: { product: src.key },
          uid: cfg.jcplays.uid, email: cfg.jcplays.email, mKey: cfg.jcplays.mKey,
          baseUrl: cfg.jcplays.baseUrl || 'https://jcplays.com/smilecoin/api'
        })
      });
      const data = await res.json();
      const list = (data && data.status === 200 && data.data && data.data.product) || null;
      if (list) map = new Map(list.map(r => [String(r.id), Math.round(Number(r.price) * cfg.rate)]));
    } else if (src.kind === 'voucher') {
      const res = await fetch(`https://api.g2bulk.com/v1/category/${encodeURIComponent(src.key)}`);
      const data = await res.json();
      if (data && data.success) {
        const products = data.products || (data.category ? data.category.products : []) || [];
        map = new Map(products.map(p => [String(p.id), Math.round(p.unit_price * cfg.rate)]));
      }
    }
  } catch (err) { console.error('Cost update - supplier fetch error', ck, err); failWhy = String((err && err.message) || err); }
  if (!map) noteWorkerError('cost', `supplier ${ck} unreadable: ${failWhy}`);
  cache.set(ck, map);
  return map;
}

// Writes the live Costs onto the packages. When a Cost moves, the Price follows it to Cost + the game's
// margin (up or down). Safety: whatever the settings, a changed package is never left with Price below Cost.
// gameFields: the game doc (autoPriceMarginPct = this game's own margin %).
function gameMarginPct(gameFields, cfg) {
  const g = gameFields && gameFields.autoPriceMarginPct;
  const v = (g === '' || g === null || g === undefined) ? NaN : Number(g);
  return Number.isFinite(v) && v >= 0 && v <= 100 ? v : DEFAULT_RESYNC_MARGIN_PCT;   // a game with no margin of its own always uses 3%
}
function applyLiveCosts(packages, sources, maps, gameName, cfg, gameFields) {
  const ups = [];
  const margin = gameMarginPct(gameFields, cfg);
  const priceOn = !(gameFields && gameFields.autoUpdate === false);   // per-game switch: Cost always follows the supplier, Price only when on
  packages.forEach(p => {
    sources.forEach((s, i) => {
      const liveByKey = maps[i];
      if (!liveByKey) return;
      const key = String(p[s.keyField] || '').trim();
      if (!key || !liveByKey.has(key)) return;
      if (s.kind === 'jcplays' && p.g2bulk) return;   // G2Bulk fulfils this package, so its cost must not flip between suppliers
      if (s.kind === 'g2bulk' && String(p.g2bulkGame || (gameFields && gameFields.g2bulkCode) || '').trim() !== String(s.key)) return;   // this package belongs to another server's catalogue
      const liveCost = liveByKey.get(key);
      const savedCost = Number(p.cost) || 0;
      if (liveCost === savedCost) return;
      p.cost = liveCost;
      const oldPrice = Number(p.price) || 0;
      let newPrice = oldPrice;
      if (priceOn && liveCost > 0 && (cfg.autoPrice || oldPrice < liveCost)) {
        const target = autoPriceForCost(liveCost, margin);
        if (target > 0) { newPrice = target; p.price = target; }
      }
      ups.push({ gameName, packageLabel: p.amount || key, oldCost: savedCost, newCost: liveCost, oldPrice, newPrice });
    });
  });
  return ups;
}

// Coloured arrows (Telegram has no text colour, so the colour is the emoji):
//   Cost  up = 🔴⬆️ (margin squeezed)   down = 🟢⬇️ (cheaper for us)
//   Price up = 🟢⬆️ (customers pay more) down = 🟡⬇️
const ARROW_COST_UP = '🔴⬆️', ARROW_COST_DOWN = '🟢⬇️', ARROW_PRICE_UP = '🟢⬆️', ARROW_PRICE_DOWN = '🟡⬇️';
function pctChange(oldV, newV) {
  if (!oldV) return '';
  const p = (newV - oldV) / oldV * 100;
  return ` (${p >= 0 ? '+' : ''}${p.toFixed(1)}%)`;
}
// ONE Telegram message per game: the game name is the title, then every package of that game
// whose Cost moved. Split into several messages only if it would pass Telegram's length limit.
// Monospace table (<pre>) so the columns line up on every Telegram client:
//   Currency (package) | Old | Now | Change.  ▲ = went up, ▼ = went down.
function costTableText(rows) {
  const W = { name: 14, old: 8, now: 8 };
  const fit = (v, w) => String(v).length > w ? String(v).slice(0, w - 1) + '…' : String(v);
  const head = fit('Currency', W.name).padEnd(W.name) + ' ' + 'Old'.padStart(W.old) + ' ' + 'Now'.padStart(W.now) + '  Chg';
  const lines = rows.map(r => {
    const pct = r.oldV ? ((r.newV - r.oldV) / r.oldV * 100) : 0;
    const arrow = r.newV > r.oldV ? '▲' : r.newV < r.oldV ? '▼' : '=';
    const chg = r.oldV ? `${arrow}${pct >= 0 ? '+' : ''}${pct.toFixed(1)}%` : arrow;
    return fit(r.name, W.name).padEnd(W.name) + ' ' + fit(r.oldV.toLocaleString(), W.old).padStart(W.old) + ' ' + fit(r.newV.toLocaleString(), W.now).padStart(W.now) + '  ' + chg;
  });
  return '<pre>' + esc([head, '-'.repeat(head.length), ...lines].join('\n')) + '</pre>';
}
// Native Bot API 10.3 rich-message table (sendRichMessage, InputRichBlockTable) like a real
// spreadsheet table. Direct block text is literal (no HTML escaping needed).
function richCostTable(rows, up, down) {
  const hc = (text, align) => ({ text, is_header: true, align, valign: 'middle' });
  const c = (text, align) => ({ text: String(text), align, valign: 'middle' });
  const body = rows.map(r => {
    const pct = r.oldV ? ((r.newV - r.oldV) / r.oldV * 100) : 0;
    const arrow = r.newV > r.oldV ? up : r.newV < r.oldV ? down : '=';
    const chg = r.oldV ? `${arrow} ${pct >= 0 ? '+' : ''}${pct.toFixed(1)}%` : arrow;
    return [c(r.name, 'center'), c(r.oldV.toLocaleString(), 'center'), c(r.newV.toLocaleString(), 'center'), c(chg, 'center')];
  });
  return { type: 'table', is_bordered: true, is_striped: true,
    cells: [[hc('Currency', 'center'), hc('Old', 'center'), hc('Now', 'center'), hc('Change', 'center')], ...body] };
}
// ONE Telegram message per game: the game name is the title, then a Cost table (and a Price table
// if any selling price moved). Each row is stored as 'RICH1:' + JSON {rich, html}: sent as a native
// rich-message table, with the monospace <pre> version as fallback if Telegram rejects it.
function buildGameCostMessages(gameName, ups) {
  const title = `🎮 <b>${esc(gameName)}</b>`;
  const PER_MSG = 25;
  const out = [];
  for (let i = 0; i < ups.length; i += PER_MSG) {
    const chunk = ups.slice(i, i + PER_MSG);
    const suffix = ups.length > PER_MSG ? ` (${Math.floor(i / PER_MSG) + 1}/${Math.ceil(ups.length / PER_MSG)})` : '';
    const costRows = chunk.map(u => ({ name: u.packageLabel, oldV: u.oldCost, newV: u.newCost }));
    const priceRows = chunk.filter(u => u.newPrice !== u.oldPrice).map(u => ({ name: u.packageLabel, oldV: u.oldPrice, newV: u.newPrice }));
    const html = [`${title}${suffix}`, '💱 <b>Cost updated</b> (MMK)', costTableText(costRows)];
    const blocks = [
      { type: 'heading', size: 2, text: `🎮 ${gameName}${suffix}` },
      { type: 'paragraph', text: '💱 Cost updated (MMK)' },
      richCostTable(costRows, ARROW_COST_UP, ARROW_COST_DOWN)
    ];
    if (priceRows.length) {
      html.push('🏷 <b>Price updated</b> (MMK)', costTableText(priceRows));
      blocks.push({ type: 'paragraph', text: '🏷 Price updated (MMK)' }, richCostTable(priceRows, ARROW_PRICE_UP, ARROW_PRICE_DOWN));
    }
    // Attention list: price now below cost (selling at a loss), and packages whose Price was left alone
    // (auto price off for the game, or a margin that still covers the new Cost) so the admin knows nothing moved there.
    const lossNames = chunk.filter(u => u.newPrice > 0 && u.newPrice < u.newCost).map(u => u.packageLabel);
    const keptNames = chunk.filter(u => u.newPrice === u.oldPrice && !(u.newPrice > 0 && u.newPrice < u.newCost)).map(u => u.packageLabel);
    if (lossNames.length) {
      html.push('⚠️ <b>Price is BELOW cost</b>: ' + esc(lossNames.join(', ')));
      blocks.push({ type: 'paragraph', text: '⚠️ Price is BELOW cost: ' + lossNames.join(', ') });
    }
    if (keptNames.length) {
      html.push('🔒 Price unchanged: ' + esc(keptNames.join(', ')));
      blocks.push({ type: 'paragraph', text: '🔒 Price unchanged: ' + keptNames.join(', ') });
    }
    out.push('RICH1:' + JSON.stringify({ rich: { blocks }, html: html.join('\n'), name: gameName + suffix, n: chunk.length }));
  }
  return out;
}
// Sends one queued cost row; returns how many Telegram calls it used. Legacy plain-HTML rows
// (queued by an older deploy) still work.
async function sendCostRow(env, row, chatId = env.TELEGRAM_CHAT_ID, threadId = undefined) {
  const to = threadId ? { chat_id: chatId, message_thread_id: threadId } : { chat_id: chatId };
  if (typeof row === 'string' && row.startsWith('RICH1:')) {
    let p = null;
    try { p = JSON.parse(row.slice(6)); } catch (e) { /* fall through to plain */ }
    if (p) {
      const r = await tgApi(env, 'sendRichMessage', { ...to, rich_message: p.rich });
      if (r && r.ok) return 1;
      console.error('sendRichMessage failed, falling back to <pre> table', JSON.stringify(r));
      await tgApi(env, 'sendMessage', { ...to, parse_mode: 'HTML', text: p.html });
      return 2;
    }
  }
  await tgApi(env, 'sendMessage', { ...to, parse_mode: 'HTML', text: row });
  return 1;
}

function packCostRows(rows, limit = 3800) {
  const groups = [];
  let cur = [], len = 0;
  for (const row of rows) {
    if (cur.length && len + row.length + 2 > limit) { groups.push(cur); cur = []; len = 0; }
    cur.push(row); len += row.length + 2;
  }
  if (cur.length) groups.push(cur);
  return groups;
}

// A short, stable fingerprint of one catalogue's cost list (key -> cost). Compared with the saved one to
// learn "did the supplier change anything?" without reading a single Firestore document.
function costFingerprint(map) {
  const keys = [...map.keys()].sort();
  let h = 5381;
  for (const k of keys) {
    const str = k + ':' + map.get(k) + ';';
    for (let i = 0; i < str.length; i++) h = ((h * 33) ^ str.charCodeAt(i)) >>> 0;
  }
  return keys.length + ':' + h.toString(36);
}

// Rebuilds the catalogue list from the games collection (one query). A catalogue keeps its saved fingerprint only while the set of games using it is unchanged.
async function rebuildCostWatch(env, prevSources, cfg, budget) {
  const games = await queryAllDocs(env, 'games');
  budget.spend(1);
  const bySrc = new Map();
  for (const g of games) {
    for (const s of costSourcesForGame(g.fields, cfg)) {
      const k = s.kind + ':' + s.key;
      if (!bySrc.has(k)) bySrc.set(k, { k, kind: s.kind, key: String(s.key), g: [], fp: '' });
      bySrc.get(k).g.push(g.id);
    }
  }
  const old = new Map((prevSources || []).map(s => [s.k, s]));
  const sources = [...bySrc.values()].sort((a, b) => a.k.localeCompare(b.k));
  sources.forEach(s => {
    s.g.sort();
    const o = old.get(s.k);
    if (o && Array.isArray(o.g) && [...o.g].sort().join(',') === s.g.join(',')) s.fp = o.fp || '';
  });
  return sources;
}

// The supplier changed this catalogue: update every game that uses it. Returns 'ok', 'defer' (out of
// budget - try again next tick) or 'fail' (supplier unreadable / write contention - retried next pass).
async function applyCostChangeForSource(env, src, cfg, cache, budget, state, counters) {
  for (let i = 0; i < src.g.length; i += COST_BATCH_GAMES) {
    if (budget.left() < COST_RESERVE + 2) return 'defer';
    const chunk = src.g.slice(i, i + COST_BATCH_GAMES);
    const docs = await batchGetDocs(env, chunk.map(id => `games/${id}`));
    budget.spend(1);
    for (const id of chunk) {
      const gd = docs.get(`games/${id}`);
      if (!gd) continue;
      const sources = costSourcesForGame(gd.fields, cfg);
      const uncached = sources.filter(s => !cache.has(s.kind + ':' + s.key)).length;
      if (budget.left() - COST_RESERVE < uncached + 2) return 'defer';
      const maps = [];
      for (const s of sources) maps.push(await fetchLiveCostMap(env, s, cfg, cache, budget));
      if (sources.length && maps.every(m => m === null)) return 'fail';
      const gameName = gd.fields.name || id;
      const saved = await updateGamePackagesMerged(env, id,
        (pk, fields) => applyLiveCosts(pk, sources, maps, gameName, cfg, fields),
        { preloaded: gd, budget });
      if (saved === null) return 'fail';
      if (saved.length) {
        counters.added++;
        state.rowsGames++; state.rowsPkgs += saved.length;
        if (state.rows.length < COST_MAX_ROWS) state.rows.push(...buildGameCostMessages(gameName, saved));
      }
    }
  }
  return 'ok';
}

// ONE Telegram message (or a few if there are many games) listing every waiting game as a button;
// the tables themselves are saved to costUpdates/{flushId}_{k} and sent when a button is tapped.
async function flushCostRows(env, state, budget) {
  const items = state.rows;
  const flushId = String(Math.floor(Date.now() / 1000));
  const chunks = Math.ceil(items.length / COST_DETAIL_CHUNK);
  const parts = Math.ceil(items.length / COST_BUTTONS_PER_MSG);
  if (budget.left() < chunks + parts + 1) return false;
  for (let k = 0; k < chunks; k++) {
    await patchDoc(env, `costUpdates/${flushId}_${k}`, { items: items.slice(k * COST_DETAIL_CHUNK, (k + 1) * COST_DETAIL_CHUNK), createdAt: new Date().toISOString() }, ['items', 'createdAt']);
    budget.spend(1);
  }
  const y = yangonNow();
  const hhmm = `${String(y.getUTCHours()).padStart(2, '0')}:${String(y.getUTCMinutes()).padStart(2, '0')}`;
  for (let m = 0; m < parts; m++) {
    const page = costIndexPage(items, flushId, m, hhmm, state.rowsPkgs, state.rowsGames);
    const r = await sendRichAlert(env, { title: page.title, rows: page.rows, note: page.note, html: page.html, replyMarkup: page.markup });
    budget.spend(1);
    if (!(r && r.ok)) { console.error('Cost update index message failed', JSON.stringify(r)); return false; }
  }
  return true;
}

// One page of the Cost Update index: summary table + one button per game (even 2-column grid, every
// button the same width). Used for the first send and to restore the index when "Back" is tapped.
function costRowLabel(row, i) {
  if (typeof row === 'string' && row.startsWith('RICH1:')) {
    try { const p = JSON.parse(row.slice(6)); if (p && p.name) return `${p.name}${p.n ? ' (' + p.n + ')' : ''}`; } catch (e) { /* fall through */ }
  }
  return `Game ${i + 1}`;
}
function costIndexPage(items, flushId, m, hhmm, pkgs, games) {
  const parts = Math.ceil(items.length / COST_BUTTONS_PER_MSG);
  const from = m * COST_BUTTONS_PER_MSG;
  const slice = items.slice(from, from + COST_BUTTONS_PER_MSG).map((row, j) => ({ text: costRowLabel(row, from + j), callback_data: `cost:${flushId}:${from + j}`, style: 'primary' }));
  const kb = evenButtonGrid(slice, 'noop:x', { cols: 2 });
  const head = `✅ <b>Cost Update ပြီးပါပြီ</b> (${hhmm}) — ${pkgs} package(s) in ${games} game(s)` + (parts > 1 ? ` · ${m + 1}/${parts}` : '') + '\n👇 Tap a game to see its table';
  return {
    title: '✅ Cost Update ပြီးပါပြီ',
    rows: [['🕐 Time (Yangon)', hhmm], ['📦 Packages', String(pkgs)], ['🎮 Games', String(games)], ...(parts > 1 ? [['📄 Page', `${m + 1}/${parts}`]] : [])],
    note: '👇 Tap a game to see its table',
    html: head,
    markup: { inline_keyboard: kb },
  };
}

// The ONE closing message of a cycle: every updated game as a button (see flushCostRows). A cycle that announced
// its start but changed no package gets a short "nothing changed" line instead, so a start is never left hanging.
async function finishCostCycle(env, state, budget) {
  if (state.rows.length) return await flushCostRows(env, state, budget);
  if (!state.noticeSent) return true;   // nothing was announced and nothing changed
  const y = yangonNow();
  const hhmm = `${String(y.getUTCHours()).padStart(2, '0')}:${String(y.getUTCMinutes()).padStart(2, '0')}`;
  budget.spend(1);
  const r = await sendRichAlert(env, {
    title: '✅ Cost Update ပြီးပါပြီ',
    rows: [['🕐 Time (Yangon)', hhmm]],
    note: 'Package Cost ပြောင်းလဲမှု မရှိပါ။',
    html: `✅ <b>Cost Update ပြီးပါပြီ</b> (${hhmm})\nPackage Cost ပြောင်းလဲမှု မရှိပါ။`
  });
  return !!(r && r.ok);
}

async function runAutoCostUpdateSweep(env) {
  const budget = makeSubrequestBudget(COST_TICK_BUDGET);
  const stDoc = await getDoc(env, COST_WATCH_DOC);
  budget.spend(1);
  const prev = (stDoc && stDoc.fields) || {};
  const state = {
    sources: Array.isArray(prev.sources) ? prev.sources.map(s => ({ ...s, g: Array.isArray(s.g) ? s.g : [] })) : [],
    builtAt: Number(prev.builtAt) || 0,
    retry: Array.isArray(prev.retry) ? prev.retry.slice() : [],
    rows: Array.isArray(prev.rows) ? prev.rows.slice() : [],
    rowsPkgs: Number(prev.rowsPkgs) || 0,
    rowsGames: Number(prev.rowsGames) || 0,
    noticeAt: prev.noticeAt || '',                                    // when the current cycle began ('' = no cycle running)
    noticeSent: prev.noticeSent === true,                             // the "starting" message of this cycle was sent
    cycleChecked: Array.isArray(prev.cycleChecked) ? prev.cycleChecked.map(String) : []   // catalogues looked at since the cycle began
  };
  const dirty = new Set();
  const counters = { added: 0 };

  let cfg;
  if (_costCfgMemo && Date.now() - _costCfgMemo.at < 5 * 60 * 1000) cfg = _costCfgMemo.cfg;
  else {
    const docs = await batchGetDocs(env, ['settings/g2bulk', 'settings/jcplays', 'settings/pricing']);
    budget.spend(1);
    cfg = buildCostCfg(docs);
    _costCfgMemo = { at: Date.now(), cfg };
  }

  // ---- 1. refresh the catalogue list now and then ----
  if (Date.now() - state.builtAt > COST_REBUILD_MS) {
    state.sources = await rebuildCostWatch(env, state.sources, cfg, budget);
    state.builtAt = Date.now();
    state.retry = state.retry.filter(k => state.sources.some(s => s.k === k));
    ['sources', 'builtAt', 'retry'].forEach(k => dirty.add(k));
  }

  // ---- 2. look at a few catalogues; act only on the ones whose fingerprint changed ----
  const order = [...state.retry];
  const n = state.sources.length;
  if (n) {
    const slot = Math.floor(Date.now() / 60000);
    const start = (slot * COST_SOURCES_PER_TICK) % n;
    for (let i = 0; i < Math.min(COST_SOURCES_PER_TICK, n); i++) order.push(state.sources[(start + i) % n].k);
  }
  const cache = new Map();
  const seen = new Set();
  const retryNext = [];
  const checkedNow = [];
  for (let idx = 0; idx < order.length; idx++) {
    const k = order[idx];
    if (seen.has(k)) continue;
    seen.add(k);
    const src = state.sources.find(s => s.k === k);
    if (!src) continue;
    if (budget.left() < COST_RESERVE + 3) {
      if (state.retry.includes(k)) retryNext.push(k);
      continue;
    }
    const map = await fetchLiveCostMap(env, src, cfg, cache, budget);
    checkedNow.push(k);                                             // looked at in this pass
    if (!map) continue;                                             // supplier unreachable - next pass
    const fp = costFingerprint(map);
    if (fp === src.fp) continue;                                    // nothing changed at the supplier
    // The first change starts a cycle (one "starting" message for the whole cycle, never one per supplier or per batch).
    // src.fp empty = first look at this catalogue (just learning its prices), not a real supplier change - no message.
    if (!state.noticeAt) {
      state.noticeAt = new Date().toISOString(); state.noticeSent = false; state.cycleChecked = [];
      ['noticeAt', 'noticeSent', 'cycleChecked'].forEach(x => dirty.add(x));
    }
    if (src.fp && !state.noticeSent) {
      if (budget.left() < COST_RESERVE + 5) { retryNext.push(k); continue; }   // cannot afford the message this tick - try again next tick
      budget.spend(1);
      try {
        const r = await sendRichAlert(env, {
          title: '💱 Cost Update starting',
          rows: [['🏭 Supplier', String(COST_KIND_LABEL[src.kind] || src.kind)], ['🎮 Games', `${src.g.length} game(s) use this catalogue`]],
          note: 'Supplier ဘက် Cost ပြောင်းလဲမှု တွေ့လို့ Update စတင်ပါပြီ။ Game အားလုံးပြီးမှ စာရင်းကို တစ်ခါတည်း ပို့ပေးပါမယ်။',
          html: '💱 <b>Cost Update starting</b>\n' +
            `Supplier: <b>${esc(COST_KIND_LABEL[src.kind] || src.kind)}</b> · ${src.g.length} game(s) use this catalogue\n` +
            'Supplier ဘက် Cost ပြောင်းလဲမှု တွေ့လို့ Update စတင်ပါပြီ။ Game အားလုံးပြီးမှ စာရင်းကို တစ်ခါတည်း ပို့ပေးပါမယ်။',
          replyMarkup: HEALTH_KB
        });
        if (!(r && r.ok)) noteWorkerError('cost', 'heads-up message failed: ' + JSON.stringify(r).slice(0, 100));
      } catch (e) { noteWorkerError('cost', 'heads-up message error: ' + (e && e.message)); }
      state.noticeSent = true; dirty.add('noticeSent');
    }
    const res = await applyCostChangeForSource(env, src, cfg, cache, budget, state, counters);
    if (res === 'ok') { src.fp = fp; dirty.add('sources'); }
    else if (res === 'defer') retryNext.push(k);
    else { const ix = checkedNow.lastIndexOf(k); if (ix >= 0) checkedNow.splice(ix, 1); }   // 'fail': not done - the cycle waits for the next pass
  }
  if (JSON.stringify(retryNext) !== JSON.stringify(state.retry)) { state.retry = retryNext; dirty.add('retry'); }

  // ---- 3. the cycle ends only when EVERY catalogue has been looked at once since it began and nothing is left to retry ----
  if (counters.added) ['rows', 'rowsPkgs', 'rowsGames'].forEach(x => dirty.add(x));
  if (!state.noticeAt && state.rows.length) { state.noticeAt = new Date().toISOString(); dirty.add('noticeAt'); }   // rows left over by an older version
  if (state.noticeAt) {
    const seenSet = new Set(state.cycleChecked);
    const before = seenSet.size;
    checkedNow.forEach(x => seenSet.add(x));
    if (seenSet.size !== before) { state.cycleChecked = [...seenSet]; dirty.add('cycleChecked'); }
    const allChecked = state.sources.every(s => seenSet.has(s.k));
    const expired = Date.now() - (Date.parse(state.noticeAt) || Date.now()) > COST_CYCLE_MAX_MS;
    if (((allChecked && state.retry.length === 0) || expired) && budget.left() > 3) {
      try {
        if (await finishCostCycle(env, state, budget)) {
          state.rows = []; state.rowsPkgs = 0; state.rowsGames = 0; state.noticeAt = ''; state.noticeSent = false; state.cycleChecked = [];
          ['rows', 'rowsPkgs', 'rowsGames', 'noticeAt', 'noticeSent', 'cycleChecked'].forEach(x => dirty.add(x));
        }
      } catch (e) { console.error('Cost update announce failed:', e); noteWorkerError('cost', 'announce failed: ' + (e && e.message)); }
    }
  }

  if (_errBuf.length && budget.left() >= 3) { budget.spend(2); await flushWorkerErrors(env); }

  // ---- save only what changed ----
  if (dirty.size) {
    const fields = {};
    dirty.forEach(k => { fields[k] = state[k]; });
    await patchDoc(env, COST_WATCH_DOC, fields, Object.keys(fields));
  }
}



// Inline-button labels are plain text (no emoji).
const BTN_EMOJI_RE = /[\p{Extended_Pictographic}\p{Regional_Indicator}\u200d\ufe0e\ufe0f\u20e3]/gu;
function stripBtnEmoji(text) {
  const t = String(text || '').replace(BTN_EMOJI_RE, '').replace(/\s+/g, ' ').trim();
  return t || String(text || '');
}
// Equal-width inline buttons (same model as the customer bot / store: every button in a row gets the same
// width and every row is stretched to the widest row, using invisible U+2800 filler).
const BTN_FILL = '\u2800';
const BTN_PX_PER_EM = 38.5;
const BTN_PAD_PX = 110;
const BTN_GAP_PX = 20;
const BTN_MAX_ROW_PX = 940;
const BTN_ICON_PX = 33;
const BTN_FILL_EM = 0.73;
const BTN_SPACE_EM = 0.278;
const BTN_EM_ASCII = [278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,278,278,584,584,584,556,1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,667,778,722,667,611,722,667,944,667,667,611,278,278,278,469,556,333,556,556,500,556,556,278,556,556,222,222,500,222,833,556,556,556,556,333,500,278,556,500,722,500,500,500,334,260,334,584];
function btnEm(s) {
  let w = 0;
  for (const ch of Array.from(String(s || ''))) {
    const c = ch.codePointAt(0);
    if (ch === BTN_FILL) w += BTN_FILL_EM;
    else if (c >= 32 && c <= 126) w += BTN_EM_ASCII[c - 32] / 1000;
    else if (ch === '\u00b7') w += 0.333;
    else if (ch === '\u2026' || ch === '\u2014') w += 1;
    else if (/[\u102b-\u103e\u1056-\u1059\u105e-\u1060\u1062-\u1064\u1067-\u106d\u1071-\u1074\u1082-\u108d\u108f\u109a-\u109d]/.test(ch)) continue; // Burmese marks sit on the base letter
    else w += 0.9;
  }
  return w;
}
const btnIconPx = (b) => (b && (b.url || b.web_app) ? BTN_ICON_PX : 0);
const btnNaturalPx = (b) => BTN_PX_PER_EM * btnEm(b && b.text) + BTN_PAD_PX + btnIconPx(b);
// Pads `text` with filler on both sides so its text width becomes about `targetEm`.
function padToEm(text, targetEm) {
  const gap = targetEm - btnEm(text);
  if (gap < 0.25) return text;
  let k = Math.floor(gap / BTN_FILL_EM);
  const rem = gap - k * BTN_FILL_EM;
  let m = Math.round(rem / BTN_SPACE_EM);
  if (Math.abs(BTN_FILL_EM - rem) < Math.abs(rem - m * BTN_SPACE_EM)) { k += 1; m = 0; }
  if (k === 0) { if (gap < BTN_FILL_EM / 2) return text; k = 1; m = 0; }
  const a = Math.ceil(k / 2), b = k - a;
  const sl = b ? Math.ceil(m / 2) : m, sr = m - sl; // spaces always sit between filler and text (edge spaces would be trimmed)
  return BTN_FILL.repeat(a) + ' '.repeat(sl) + text + ' '.repeat(sr) + BTN_FILL.repeat(b);
}
// Whole keyboard: every button in a row gets the same width, and every row is stretched to the same total
// width as the widest row, so the left and right edges line up (short and long names look the same).
function padKeyboardEven(rows) {
  rows = rows.filter((r) => Array.isArray(r) && r.length);
  const rowMax = rows.map((r) => Math.max(...r.map(btnNaturalPx)));
  const rowTotal = rows.map((r, i) => r.length * rowMax[i] + (r.length - 1) * BTN_GAP_PX);
  const R = Math.max(...rowTotal); // never narrower than the widest natural row
  return rows.map((r, i) => {
    const per = Math.max(rowMax[i], (R - (r.length - 1) * BTN_GAP_PX) / r.length);
    return r.map((b) => (b && typeof b.text === 'string' ? { ...b, text: padToEm(b.text, (per - BTN_PAD_PX - btnIconPx(b)) / BTN_PX_PER_EM) } : b));
  });
}
// Grid of NAME buttons (no more picking by number): 3 / 2 / 1 per row depending on the longest name so a
// row never gets wider than the screen, long names are cut with an ellipsis, the last row is padded with
// inert "·" buttons, and every button gets the same width.
function evenButtonGrid(btns, padCb, opts) {
  const cut = (text, cap) => {
    if (btnEm(text) <= cap) return text;
    let out = '';
    for (const ch of Array.from(text)) { if (btnEm(out + ch) > cap - 0.5) break; out += ch; }
    return out + '…';
  };
  const longest = btns.reduce((m, b) => Math.max(m, btnEm(b.text)), 0);
  const cols = opts && opts.cols ? opts.cols : longest <= 4.8 ? 3 : longest <= 9 ? 2 : 1; // opts.cols = fixed layout (same on every page)
  const cap = cols === 3 ? 4.8 : cols === 2 ? 9 : 20;
  let cells = btns.map((b) => ({ ...b, text: cut(String(b.text || ''), cap) }));
  if (cols > 1) while (cells.length % cols) cells.push({ text: '·', callback_data: padCb || 'noop' });
  const target = cells.reduce((m, b) => Math.max(m, btnEm(b.text)), 0);
  cells = cells.map((b) => ({ ...b, text: padToEm(b.text, target) }));
  const rows = [];
  for (let i = 0; i < cells.length; i += cols) rows.push(cells.slice(i, i + cols));
  return rows;
}
function cleanInlineMarkup(markup) {
  if (!markup || !Array.isArray(markup.inline_keyboard)) return markup;
  // A reply_markup keyboard hangs under the message and Telegram makes its rows equal itself: only clean labels.
  return { ...markup, inline_keyboard: markup.inline_keyboard.filter(r => Array.isArray(r) && r.length)
    .map(row => row.map(b => (b && typeof b.text === 'string' ? { ...b, text: stripBtnEmoji(b.text.replace(/\u2800/g, '')) } : b))) };
}
// No emoji anywhere: human-visible text (message text, captions, button labels, rich blocks) is cleaned just
// before it is sent. callback_data, URLs and ids are never touched.
const EMOJI_RUN_RE = /[0-9#*]\ufe0f?\u20e3 ?|[\p{Extended_Pictographic}\p{Regional_Indicator}\u200d\ufe0e\ufe0f\u20e3]+ ?/gu;
function stripEmojiText(s) { return String(s).replace(EMOJI_RUN_RE, ''); }
const TG_TEXT_KEYS = new Set(['text', 'caption', 'summary', 'title', 'html', 'input_field_placeholder']);
function stripEmojiDeep(v, inText) {
  if (typeof v === 'string') return inText ? stripEmojiText(v) : v;
  if (Array.isArray(v)) return v.map(x => stripEmojiDeep(x, inText));
  if (v && typeof v === 'object' && !(v instanceof Date)) {
    const o = {};
    for (const k of Object.keys(v)) o[k] = stripEmojiDeep(v[k], TG_TEXT_KEYS.has(k));
    return o;
  }
  return v;
}
async function tgApi(env, method, payload) {
  if (payload && payload.rich_message && payload.rich_message.__kb !== undefined) {
    const { __kb, ...rm } = payload.rich_message;
    payload = { ...payload, rich_message: rm };
    if (__kb && !payload.reply_markup) payload.reply_markup = __kb;
  }
  if (payload && payload.reply_markup) payload = { ...payload, reply_markup: cleanInlineMarkup(payload.reply_markup) };
  if (payload && typeof payload === 'object') payload = stripEmojiDeep(payload, false);
  const call = async (pl) => {
    const res = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(pl)
    });
    return res.json();
  };
  let out = await call(payload);
  // <tg-time> (Bot API 9.5 date/time) is a newer tag: if Telegram can't parse it, resend the
  // same message with the plain fallback text so a card is never lost because of it.
  const hasTime = (v) => typeof v === 'string' && v.includes('<tg-time');
  if (out && out.ok === false && /parse|entit/i.test(out.description || '') && (hasTime(payload.text) || hasTime(payload.caption))) {
    const strip = (v) => (typeof v === 'string' ? v.replace(/<tg-time\b[^>]*>([\s\S]*?)<\/tg-time>/g, '$1') : v);
    const pl = { ...payload };
    if ('text' in pl) pl.text = strip(pl.text);
    if ('caption' in pl) pl.caption = strip(pl.caption);
    out = await call(pl);
  }
  noteTgSent(env, method, payload, out);
  return out;
}

// ---------------------------------------------------------------------------
// Auto-clean for the admin Telegram chat: every message this Worker sends there (order / top-up cards,
// Cost updates, alerts, ...) is deleted 7 DAYS after it was sent. (The customer bot - pcastore.js - cleans its
// own store screens after 3 hours.) Cheap on subrequests: sends are only queued in memory, then written as ONE
// Firestore doc per request/cron tick ("tgSentLog"); a sweep every 10 minutes deletes what is due.
// Telegram may refuse to delete very old messages (the Bot API limits deleting to roughly 48 hours in some chats);
// anything it refuses is simply skipped and dropped from the log so it never blocks the sweep.
// The Firestore backup files (.gz) are sent separately and are never deleted.
// ---------------------------------------------------------------------------
const TG_KEEP_MS = 7 * 24 * 60 * 60 * 1000;
const TG_SWEEP_MAX = 5;            // deleteMessage calls per sweep (kept small so the cron tick stays under the subrequest limit; raise on a paid plan)
const TG_SWEEP_EVERY_MIN = 10;     // run the sweep when the minute is a multiple of this
let _tgSentQ = [];
function noteTgSent(env, method, payload, out) {
  try {
    if (!/^send/.test(method) || !out || out.ok !== true || !payload) return;
    if (String(payload.chat_id) !== String(env.TELEGRAM_CHAT_ID)) return; // admin chat only, never customer DMs
    const r = out.result;
    for (const m of (Array.isArray(r) ? r : [r])) if (m && m.message_id) _tgSentQ.push(`${payload.chat_id}:${m.message_id}`);
  } catch (e) { /* never block a send */ }
}
async function flushTgSent(env) {
  if (!_tgSentQ.length) return;
  const items = _tgSentQ; _tgSentQ = [];
  try {
    const id = `${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    await patchDoc(env, `tgSentLog/${id}`, { m: items, due: new Date(Date.now() + TG_KEEP_MS).toISOString() }, ['m', 'due']);
  } catch (e) { console.error('flushTgSent failed', e && e.message); }
}
async function sweepExpiredTgMessages(env, force = false) {
  try {
    if (!force && new Date().getUTCMinutes() % TG_SWEEP_EVERY_MIN !== 3) return;
    const token = await getAccessToken(env);
    const res = await fetch(`https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:runQuery`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ structuredQuery: { from: [{ collectionId: 'tgSentLog' }],
        where: { fieldFilter: { field: { fieldPath: 'due' }, op: 'LESS_THAN_OR_EQUAL', value: { stringValue: new Date().toISOString() } } }, limit: 3 } })
    });
    const rows = await res.json().catch(() => []);
    if (!res.ok || !Array.isArray(rows)) return;
    let left = TG_SWEEP_MAX;
    for (const r of rows) {
      if (!r.document || left <= 0) continue;
      const docId = r.document.name.split('/').pop();
      const m = (decodeFields(r.document.fields || {}).m) || [];
      const take = m.slice(0, left), rest = m.slice(left);
      for (const key of take) {
        const [chat, mid] = String(key).split(':');
        await tgApi(env, 'deleteMessage', { chat_id: chat, message_id: Number(mid) }); // a refusal (already gone / too old) is fine
        left--;
      }
      if (rest.length) await patchDoc(env, `tgSentLog/${docId}`, { m: rest }, ['m']);
      else await deleteFirestoreDoc(env, `tgSentLog/${docId}`);
    }
  } catch (e) { console.error('sweepExpiredTgMessages failed', e && e.message); }
}

// Date/time shown in every viewer's own time zone (Bot API 9.5). Fallback text is Yangon time.
function tgTime(iso) {
  const ms = Date.parse(iso);
  if (!ms) return '';
  const fallback = new Date(ms).toLocaleString('en-GB', { timeZone: 'Asia/Yangon', day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false });
  return `<tg-time unix="${Math.floor(ms / 1000)}" format="wDT">${esc(fallback)}</tg-time>`;
}

// Long notices: in a group, an ephemeral message (Bot API 10.3) visible only to the admin who
// tapped; in a private chat (or if Telegram refuses it) the usual alert popup.
async function answerCallbackLong(env, cb, text) {
  const chat = cb && cb.message && cb.message.chat;
  if (chat && (chat.type === 'group' || chat.type === 'supergroup') && cb.from && cb.from.id) {
    try {
      const r = await tgApi(env, 'sendMessage', { chat_id: chat.id, text, ephemeral_message_parameters: { receiver_user_id: cb.from.id, callback_query_id: cb.id } });
      if (r && r.ok) { await answerCallback(env, cb.id); return; }
    } catch (e) { /* fall back to the popup below */ }
  }
  await answerCallback(env, cb.id, String(text).slice(0, 200), true);
}

async function answerCallback(env, id, text, showAlert = false) {
  try { await tgApi(env, 'answerCallbackQuery', { callback_query_id: id, text, show_alert: showAlert }); } catch (e) { /* non-critical */ }
}

// Live G2Bulk balance (no caching - always fresh). Used to show the balance
// on the Telegram order card and to block auto-placement when it can't
// cover the order (see resolveOrder below) - G2Bulk accepts an order into
// its queue even when the balance can't cover it and never auto-fails it
// back, so without this check a confirmed order would just sit
// "Processing" forever with no further signal.
async function fetchG2BulkBalance(g2bulk) {
  if (!g2bulk || !g2bulk.apiKey) return null;
  try {
    const res = await fetch('https://api.g2bulk.com/api/v2', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: g2bulk.apiKey, action: 'balance' })
    });
    const data = await res.json();
    if (data.error) return null;
    const bal = Number(data.balance);
    return Number.isFinite(bal) ? bal : null; // missing/garbled balance = unknown, not 0 (0 would falsely block orders)
  } catch (err) {
    return null;
  }
}

function isG2BulkOrVoucherOrder(f) {
  return !!(f.g2bulkGameCode && f.g2bulkCatalogueName) || !!f.g2bulkVoucherProductId;
}

// balanceInfo: { balanceUsd, mmkEquivalent, insufficient } or null - built
// by sweepCollection() below from a live fetchG2BulkBalance() call, only
// for G2Bulk/voucher-linked orders.
async function buildBalanceInfo(g2bulk, priceMmk) {
  const liveBalanceUsd = await fetchG2BulkBalance(g2bulk);
  if (liveBalanceUsd === null) return null;
  const mmkEquivalent = liveBalanceUsd * (Number(g2bulk.usdRate) || 4500);
  return { balanceUsd: liveBalanceUsd, mmkEquivalent, insufficient: mmkEquivalent < Number(priceMmk || 0) };
}

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// Centred, bordered rich-message tables (same look as the order card). Block text is literal.
const rtHead = (text) => ({ text: String(text), is_header: true, align: 'center', valign: 'middle' });
const rtCell = (text) => ({ text: String(text), align: 'center', valign: 'middle' });
// label | value rows (label column = header cells); `note` = one merged full-width row.
function richKV(rows, note) {
  const cells = rows.map(([k, v]) => [rtHead(k), rtCell(v)]);
  if (note) cells.push([{ text: String(note), align: 'center', valign: 'middle', colspan: 2 }]);
  return { type: 'table', is_bordered: true, cells };
}
// header row + body rows; `note` = merged row spanning every column.
function richGrid(header, rows, note) {
  const cells = [header.map(rtHead), ...rows.map(r => r.map(rtCell))];
  if (note) cells.push([{ text: String(note), align: 'center', valign: 'middle', colspan: header.length }]);
  return { type: 'table', is_bordered: true, is_striped: true, cells };
}
// One alert as a rich table; falls back to the HTML text if Telegram refuses the rich message.
async function sendRichAlert(env, o) {
  const to = { chat_id: o.chatId || env.TELEGRAM_CHAT_ID, ...(o.threadId ? { message_thread_id: o.threadId } : {}) };
  const kb = o.replyMarkup ? { reply_markup: o.replyMarkup } : {};
  const blocks = [{ type: 'heading', size: 2, text: o.title }, o.table || richKV(o.rows, o.note)];
  let r = await tgApi(env, 'sendRichMessage', { ...to, rich_message: richWithButtons({ blocks }, o.replyMarkup) });
  if (!(r && r.ok) && o.replyMarkup) r = await tgApi(env, 'sendRichMessage', { ...to, rich_message: { blocks }, ...kb });
  if (r && r.ok) return r;
  console.error('rich alert failed, using HTML', JSON.stringify(r));
  return tgApi(env, 'sendMessage', { ...to, parse_mode: 'HTML', text: o.html, ...kb });
}

// Icon + bold-label rows meant to sit inside a <blockquote> (order/topup
// cards) - replaces the old padEnd-aligned "Label  -  Value" layout, which
// only lined up in a monospace font; Telegram's blockquote text is
// proportional, so the padding just added uneven gaps instead of real
// alignment. An emoji per row plus a bold label reads at a glance instead.
function buildFieldList(rows) {
  return rows.map(([icon, label, value]) => `${icon} <b>${label}</b>  ${value}`).join('\n');
}

// Prefer the name resolved by looking the order/topup's userId up in the
// users collection (resolvedCustomerName, set by resolveCustomerName below
// and persisted onto the doc alongside telegramMessageId) over the
// possibly-stale/unset userName field the client wrote at checkout time.
function resolvedCustomerLabel(f) {
  return (f.resolvedCustomerName && f.resolvedCustomerName.trim())
    || (f.userName && f.userName.trim())
    || 'Guest';
}

function buildOrderMessage(id, f, balanceInfo) {
  const rows = [
    ['🎮', 'Game', esc(f.game) + (f.serverRegion ? ` (${esc(f.serverRegion)})` : '')],
    ['📦', 'Package', esc(f.itemAmount) + (Number(f.quantity) > 1 ? ` <b>×${Number(f.quantity)}</b>` : '') + (f.packageTab ? ` · ${esc(f.packageTab)}` : '')],
    ['💵', 'Price', '<b>' + Number(f.price || 0).toLocaleString() + ' MMK</b>'],
    ['🆔', 'Player ID', esc(f.playerId || 'N/A')],
    f.inGameName ? ['🏷️', 'In-Game Name', esc(f.inGameName)] : null,
    f.serverId ? ['🌐', 'Server ID', esc(f.serverId)] : null,
    ['💳', 'Payment', esc(f.paymentMethod || 'N/A')],
    ['👤', 'Customer', esc(resolvedCustomerLabel(f)) + (f.userPhone ? ' · ' + esc(f.userPhone) : '')],
    f.timestamp && tgTime(f.timestamp) ? ['🕐', 'Time', tgTime(f.timestamp)] : null
  ].filter(Boolean);
  // Live balance snapshot (G2Bulk/voucher-linked orders only) - shown right
  // on the order card so the admin can judge fulfillability before tapping
  // Confirm, without opening the app.
  const balanceLine = !balanceInfo ? null
    : balanceInfo.insufficient
      ? `⚠️ <b>G2Bulk Balance LOW:</b> ${balanceInfo.balanceUsd.toFixed(2)} USD (~${Math.round(balanceInfo.mmkEquivalent).toLocaleString()} MMK) — not enough to cover this order`
      : `💰 G2Bulk Balance: ${balanceInfo.balanceUsd.toFixed(2)} USD (~${Math.round(balanceInfo.mmkEquivalent).toLocaleString()} MMK)`;
  const text = [
    '🛒 <b>New Order</b> ✨',
    `<blockquote>${buildFieldList(rows)}</blockquote>`,
    balanceLine,
    `🔖 Order ID: <code>${esc(id)}</code>`
  ].filter(Boolean).join('\n');
  const buttons = [
    { text: '✅ Confirm', style: 'success', callback_data: `confirm:${id}` },
    { text: '❌ Reject', style: 'danger', callback_data: `reject:${id}` }
  ];
  const pid = String(f.playerId || '').trim().slice(0, 256);
  const copyRow = pid ? [{ text: '📋 Copy Player ID', style: 'primary', copy_text: { text: pid } }] : [];
  return { text, buttons, copyRow, photo: f.receiptUrl || null, rich: buildOrderRich(id, f, balanceInfo) };
}

// Same card as a native bordered table (Bot API rich message): one "label | value" row per detail.
// Block text is literal, so no HTML escaping here. Sent by sweepCollection() (with the same buttons)
// and re-rendered by editResolvedMessage() when the order is confirmed / finished.
const ORDER_STATUS_LABEL = { Processing: '⏳ Processing', Success: '✅ Success', Fail: '❌ Failed' };
function buildOrderRich(id, f, balanceInfo) {
  const qty = Number(f.quantity) > 1 ? ` ×${Number(f.quantity)}` : '';
  const when = f.timestamp ? new Date(Date.parse(f.timestamp)).toLocaleString('en-GB', { timeZone: 'Asia/Yangon', day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false }) : '';
  const rows = [
    ['🎮 Game', String(f.game || '') + (f.serverRegion ? ` (${f.serverRegion})` : '')],
    ['📦 Package', String(f.itemAmount || '') + qty + (f.packageTab ? ` · ${f.packageTab}` : '')],
    ['💵 Price', Number(f.price || 0).toLocaleString() + ' MMK'],
    ['🆔 Player ID', String(f.playerId || 'N/A')],
    ORDER_STATUS_LABEL[f.status] ? ['📌 Status', ORDER_STATUS_LABEL[f.status]] : null,
    ['🔖 Order ID', String(id)]
  ].filter(Boolean);
  // Collapsible "Details" (closed by default): the rest of the order info.
  const more = [
    f.inGameName ? ['🏷️ In-Game Name', String(f.inGameName)] : null,
    f.serverId ? ['🌐 Server ID', String(f.serverId)] : null,
    ['💳 Payment', String(f.paymentMethod || 'N/A')],
    ['👤 Customer', resolvedCustomerLabel(f) + (f.userPhone ? ' · ' + f.userPhone : '')],
    when && when !== 'Invalid Date' ? ['🕐 Time', when] : null
  ].filter(Boolean);
  const cell = (text, header) => ({ text: String(text), is_header: !!header, align: 'center', valign: 'middle' });
  const kvTable = (rs) => ({ type: 'table', is_bordered: true, cells: rs.map(([k, v]) => [cell(k, true), cell(v, false)]) });
  const blocks = [
    { type: 'heading', size: 2, text: f.status && f.status !== 'Pending' ? '🛒 Order' : '🛒 New Order ✨' },
    kvTable(rows),
    { type: 'details', summary: '📋 Details', is_open: false, blocks: [kvTable(more)] }
  ];
  if (balanceInfo) {
    blocks.push({ type: 'paragraph', text: balanceInfo.insufficient
      ? `⚠️ G2Bulk Balance LOW: ${balanceInfo.balanceUsd.toFixed(2)} USD (~${Math.round(balanceInfo.mmkEquivalent).toLocaleString()} MMK) — not enough to cover this order`
      : `💰 G2Bulk Balance: ${balanceInfo.balanceUsd.toFixed(2)} USD (~${Math.round(balanceInfo.mmkEquivalent).toLocaleString()} MMK)` });
  }
  return { blocks };
}

function buildTopupMessage(id, f) {
  const rows = [
    ['💵', 'Amount', '<b>' + Number(f.amount || 0).toLocaleString() + ' MMK</b>'],
    ['💳', 'Payment', esc(f.paymentMethod || 'N/A')],
    ['👤', 'Customer', esc(resolvedCustomerLabel(f)) + (f.userPhone ? ' · ' + esc(f.userPhone) : '')],
    ...(f.timestamp && tgTime(f.timestamp) ? [['🕐', 'Time', tgTime(f.timestamp)]] : [])
  ];
  const text = [
    '💰 <b>Wallet Top Up Request</b>',
    `<blockquote>${buildFieldList(rows)}</blockquote>`,
    `🔖 Request ID: <code>${esc(id)}</code>`
  ].join('\n');
  const buttons = [
    { text: '✅ Confirm & Credit', style: 'success', callback_data: `wtopup_confirm:${id}` },
    { text: '❌ Reject', style: 'danger', callback_data: `wtopup_reject:${id}` }
  ];
  return { text, buttons, photo: f.receiptUrl || null, rich: buildTopupRich(id, f) };
}

// Same top-up card as a centred bordered table (rich message). Re-rendered by editResolvedMessage()
// when the top-up is credited / rejected, so the Status row always matches.
const TOPUP_STATUS_LABEL = { Completed: '✅ Completed — Wallet credited', Rejected: '❌ Rejected' };
function buildTopupRich(id, f) {
  const when = f.timestamp ? new Date(Date.parse(f.timestamp)).toLocaleString('en-GB', { timeZone: 'Asia/Yangon', day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false }) : '';
  const rows = [
    ['💵 Amount', Number(f.amount || 0).toLocaleString() + ' MMK'],
    TOPUP_STATUS_LABEL[f.status] ? ['📌 Status', TOPUP_STATUS_LABEL[f.status]] : null,
    ['🔖 Request ID', String(id)]
  ].filter(Boolean);
  // Collapsible "Details" (closed by default).
  const more = [
    ['💳 Payment', String(f.paymentMethod || 'N/A')],
    ['👤 Customer', resolvedCustomerLabel(f) + (f.userPhone ? ' · ' + f.userPhone : '')],
    when && when !== 'Invalid Date' ? ['🕐 Time', when] : null
  ].filter(Boolean);
  return { blocks: [
    { type: 'heading', size: 2, text: f.status && f.status !== 'Pending' ? '💰 Wallet Top Up' : '💰 Wallet Top Up Request' },
    richKV(rows),
    { type: 'details', summary: '📋 Details', is_open: false, blocks: [richKV(more)] }
  ] };
}

// ---------------------------------------------------------------------------
// Cron sweep — send new Pending items that haven't been sent yet
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Cron overlap guard. runCronSweep() does dozens of sequential network calls
// (Telegram sends, provider polling, Firestore reads/writes) and can
// occasionally run past the 1-minute cron interval. Without a guard, the
// next tick starts while the previous one is still mid-flight, and both can
// read the same order's status before either has written pushNotifiedAt —
// causing the same customer to get the same push notification twice.
// This uses a single Firestore doc as a simple mutex: a tick only proceeds
// if the lock is free or stale (previous run crashed/hung), and always
// releases the lock when done, success or failure.
const CRON_LOCK_STALE_MS = 55 * 1000; // shorter than the 60s cron interval

async function runCronSweepLocked(env) {
  const gotLock = await acquireCronLock(env);
  if (!gotLock) {
    console.log('Cron sweep skipped — previous run still in progress');
    return;
  }
  try {
    await runCronSweep(env);
  } finally {
    await releaseCronLock(env);
    await flushTgSent(env);
    await sweepExpiredTgMessages(env);
  }
}

async function acquireCronLock(env) {
  try {
    const lockDoc = await getDoc(env, 'settings/cronLock');
    const lockedAt = lockDoc && lockDoc.fields && lockDoc.fields.lockedAt;
    if (lockedAt) {
      const age = Date.now() - new Date(lockedAt).getTime();
      if (age < CRON_LOCK_STALE_MS) return false; // another run is genuinely still active
    }
    await patchDoc(env, 'settings/cronLock', { lockedAt: new Date().toISOString() }, ['lockedAt']);
    return true;
  } catch (err) {
    console.error('acquireCronLock error', err);
    return true; // fail open — a missed lock is better than notifications never sending at all
  }
}

async function releaseCronLock(env) {
  try {
    await patchDoc(env, 'settings/cronLock', { lockedAt: null }, ['lockedAt']);
  } catch (err) {
    console.error('releaseCronLock error', err);
  }
}

// Separate, SHORT lock just for sending order / top-up cards and wallet
// auto-fulfil. Before, the instant ping (a customer just placed an order) had
// to wait for the same lock the whole cron tick holds - and a tick also polls
// G2Bulk, refreshes caches, runs backups and cost updates - so a
// new order could sit 10-60 seconds behind that. Now the heavy steps hold
// only the cron lock; card sending holds this one, so pings never queue
// behind them. Cron and ping still share THIS lock, so a card is never sent twice.
const SEND_LOCK_STALE_MS = 40 * 1000;

async function acquireSendLock(env) {
  try {
    const lockDoc = await getDoc(env, 'settings/sendLock');
    const lockedAt = lockDoc && lockDoc.fields && lockDoc.fields.lockedAt;
    if (lockedAt) {
      const age = Date.now() - new Date(lockedAt).getTime();
      if (age < SEND_LOCK_STALE_MS) return false;
    }
    await patchDoc(env, 'settings/sendLock', { lockedAt: new Date().toISOString() }, ['lockedAt']);
    return true;
  } catch (err) {
    console.error('acquireSendLock error', err);
    return true; // fail open, same as the cron lock
  }
}

async function releaseSendLock(env) {
  try {
    await patchDoc(env, 'settings/sendLock', { lockedAt: null }, ['lockedAt']);
  } catch (err) {
    console.error('releaseSendLock error', err);
  }
}

async function runCronSweep(env) {
  _pendingQueryCache = new Map(); // per-tick memo for queryPending (cleared in the finally below)
  try {
    await runCronSweepBody(env);
  } finally {
    _pendingQueryCache = null;
  }
}

async function runCronSweepBody(env) {
  try {
    await runCronSweepSteps(env);
  } finally {
    // Runs even if an earlier step threw, so the 4-hourly Cost update can't be skipped by an unrelated failure.
    // It is last in the tick and only spends a small subrequest budget (see COST_TICK_BUDGET).
    try { await runAutoCostUpdateSweep(env); } catch (e) { console.error('runAutoCostUpdateSweep error', e); noteWorkerError('cost', 'sweep crashed: ' + (e && e.message)); await flushWorkerErrors(env); }
  }
}

async function runCronSweepSteps(env) {
  // Cards + wallet auto-fulfil first, under the short send lock. If a ping
  // already holds it, that ping is sending right now - skip, don't wait.
  if (await acquireSendLock(env)) {
    try {
      await sweepCollection(env, 'orders', buildOrderMessage);
      await sweepCollection(env, 'walletTopups', buildTopupMessage);
      await fulfillWalletOrders(env);
    } catch (e) {
      console.error('cron send steps failed', e); // don't let this block the polling steps below
      noteWorkerError('cron', 'send steps failed: ' + (e && e.message));   // written to settings/workerHealth at the end of this tick
    } finally {
      await releaseSendLock(env);
    }
  }
  await reconcileWalletDebits(env);
  await pollPendingVoucherOrders(env);
  try { await pollPendingJCPlaysOrders(env); } catch (e) { console.error('JCPlays poll failed', e); }
  try { await refreshG2BulkCache(env); } catch (e) { console.error('g2bulk cache refresh failed', e); }
  try { await pollPendingG2BulkDirectOrders(env); } catch (e) { console.error('direct G2Bulk poll failed', e); }
  try { await reconcileTelegramCards(env); } catch (e) { console.error('card reconcile failed', e); }
  await checkDailySummarySchedule(env);
  await checkWeeklySummarySchedule(env);
  await runFirestoreBackupSweep(env);
}

// ---------------------------------------------------------------------------
// Instant ping - POST /ping  { type: 'order' | 'topup', id }
// ---------------------------------------------------------------------------
// Called by Store.html right after it saves an order / wallet top-up. It runs
// the exact same sweep functions the cron tick runs for that item type
// (Telegram card for receipt orders/top-ups, auto-fulfil for wallet orders),
// so the ~1 minute cron wait is gone for the main customer flow. The cron is
// kept only as a safety net for anything a ping missed (browser closed right
// after submit, Worker briefly down, etc).
//
// The browser can't hold a secret, so this route is public. It stays cheap and
// harmless to spam because it (1) only accepts a real, still-Pending doc id,
// (2) does nothing for docs the cron would skip anyway, (3) de-dupes the same
// id per isolate, and (4) reuses the cron lock so it can never overlap a run.
const PING_RECENT = new Map(); // "type:id" -> last accepted ms (per isolate)
const PING_DEDUPE_MS = 15 * 1000;

async function handlePing(request, env, ctx) {
  const pingIp = request.headers.get('CF-Connecting-IP') || 'unknown';
  if (await rateLimitHit(env, 'ping', pingIp, 120, 60)) return corsJson({ ok: false, error: 'Too many requests' }, 429);
  let body;
  try { body = await request.json(); } catch (e) { return corsJson({ ok: false, error: 'Bad request' }, 400); }
  const type = String((body && body.type) || '');
  const id = String((body && body.id) || '');
  if ((type !== 'order' && type !== 'topup') || !/^[A-Za-z0-9_-]{1,64}$/.test(id)) {
    return corsJson({ ok: false, error: 'Bad request' }, 400);
  }

  const key = `${type}:${id}`;
  const now = Date.now();
  if (now - (PING_RECENT.get(key) || 0) < PING_DEDUPE_MS) return corsJson({ ok: true, skipped: 'recent' });
  PING_RECENT.set(key, now);
  if (PING_RECENT.size > 500) {
    for (const [k, t] of PING_RECENT) if (now - t > PING_DEDUPE_MS) PING_RECENT.delete(k);
  }

  const doc = await getDoc(env, type === 'order' ? `orders/${id}` : `walletTopups/${id}`);
  if (!doc || doc.fields.status !== 'Pending') return corsJson({ ok: true, skipped: 'not pending' });
  const f = doc.fields;
  const needsWork = type === 'order'
    ? (f.paidFromWallet === true || !f.telegramMessageId)
    : !f.telegramMessageId;
  if (!needsWork) return corsJson({ ok: true, skipped: 'already handled' });

  ctx.waitUntil(runPingSweep(env, type));
  return corsJson({ ok: true, accepted: true }, 202);
}

async function runPingSweep(env, type) {
  // If the cron's send step (or another ping) holds the send lock, wait ~1.5s and try
  // again (up to ~18s). A burst of pings coalesces naturally: the first one to get the lock
  // sweeps EVERY pending item, so the later ones usually find nothing left.
  for (let attempt = 0; attempt < 12; attempt++) {
    if (await acquireSendLock(env)) {
      _pendingQueryCache = new Map();
      try {
        if (type === 'order') {
          await sweepCollection(env, 'orders', buildOrderMessage);
          await fulfillWalletOrders(env);
        } else {
          await sweepCollection(env, 'walletTopups', buildTopupMessage);
        }
      } catch (err) {
        console.error('ping sweep failed', type, err);
      } finally {
        _pendingQueryCache = null;
        await releaseSendLock(env);
      }
      return;
    }
    await new Promise(r => setTimeout(r, 1500));
  }
  console.log('ping: cron lock stayed busy - leaving it to the next cron tick');
}

// Looks the order/topup's userId up in the users collection so the
// Telegram card can show the account's real name (users/{uid}.name),
// instead of just the userName string the client happened to send at
// checkout (which can be blank, stale, or spoofed). Falls back to
// guestId/uid. Cached per sweep
// call so the same customer isn't re-fetched for every pending doc.
async function resolveCustomerName(env, userId, cache) {
  if (!userId) return null;
  if (cache.has(userId)) return cache.get(userId);
  let name = null;
  try {
    const userDoc = await getDoc(env, `users/${userId}`);
    if (userDoc && userDoc.fields) {
      name = (userDoc.fields.name && userDoc.fields.name.trim())
        ? userDoc.fields.name.trim()
        : (userDoc.fields.guestId || userId);
    }
  } catch (err) {
    console.error('resolveCustomerName failed', userId, err);
  }
  cache.set(userId, name);
  return name;
}

async function sweepCollection(env, collectionId, buildMessage) {
  const docs = await queryPending(env, collectionId);
  let g2bulkSettings = null; // fetched lazily, once per sweep call, only if a G2Bulk/voucher order is actually seen
  const customerNameCache = new Map(); // userId -> resolved name, shared across this sweep call
  for (const d of docs) {
    const kind = collectionId === 'orders' ? 'order' : 'topup';
    try { if (!(await sealGate(env, kind, d.id, d.fields, d.createTime))) continue; }
    catch (e) { console.error('seal check failed', d.id, e && e.message); continue; }
    if (d.fields.telegramMessageId) continue; // already sent, skip

    // Wallet-paid orders skip Telegram entirely - the customer already paid
    // out of their wallet balance, so there's nothing for the admin to
    // review/approve. fulfillWalletOrders() (called right after this sweep)
    // handles placing/completing these automatically.
    if (collectionId === 'orders' && d.fields.paidFromWallet === true) continue;

    let balanceInfo = null;
    if (collectionId === 'orders' && isG2BulkOrVoucherOrder(d.fields)) {
      if (g2bulkSettings === null) {
        const g2bulkDoc = await getDoc(env, 'settings/g2bulk');
        g2bulkSettings = (g2bulkDoc && g2bulkDoc.fields) || {};
      }
      balanceInfo = await buildBalanceInfo(g2bulkSettings, d.fields.price);
    }

    const resolvedCustomerName = await resolveCustomerName(env, d.fields.userId, customerNameCache);
    if (resolvedCustomerName) d.fields.resolvedCustomerName = resolvedCustomerName;

    const { text, buttons, photo, copyRow, rich } = buildMessage(d.id, d.fields, balanceInfo);

    // Second row: one-tap "Copy Player ID" (native copy button) on order cards.
    const kb = (withCopy) => ({ inline_keyboard: [buttons, ...(withCopy && copyRow && copyRow.length ? [copyRow] : [])] });
    // Orders and wallet top-ups: bordered table card (receipt photo, if any, goes first as its own small message).
    // Anything Telegram refuses falls through to the classic text/photo card below, so a card is never lost.
    if (rich) {
      let receiptMsgId = null;
      if (photo) {
        const pr = await tgApi(env, 'sendPhoto', { chat_id: env.TELEGRAM_CHAT_ID, photo, caption: `🧾 Receipt · ${d.id.slice(0, 8)}` });
        if (pr && pr.ok) receiptMsgId = pr.result.message_id;
      }
      const richPayload = (withCopy) => ({ chat_id: env.TELEGRAM_CHAT_ID, rich_message: richWithButtons(rich, kb(withCopy)), ...(receiptMsgId ? { reply_parameters: { message_id: receiptMsgId, allow_sending_without_reply: true } } : {}) });
      let rr = await tgApi(env, 'sendRichMessage', richPayload(true));
      if (!(rr && rr.ok) && copyRow && copyRow.length && /button|markup|copy/i.test((rr && rr.description) || '')) rr = await tgApi(env, 'sendRichMessage', richPayload(false));
      if (rr && rr.ok) {
        const pf = { telegramMessageId: rr.result.message_id, telegramChatId: rr.result.chat.id, telegramMessageIsPhoto: false, telegramIsRich: true };
        const pm = ['telegramMessageId', 'telegramChatId', 'telegramMessageIsPhoto', 'telegramIsRich'];
        if (resolvedCustomerName) { pf.resolvedCustomerName = resolvedCustomerName; pm.push('resolvedCustomerName'); }
        await patchDoc(env, `${collectionId}/${d.id}`, pf, pm);
        continue;
      }
      console.error('rich order card failed, using classic card', d.id, JSON.stringify(rr));
    }
    const payload = { chat_id: env.TELEGRAM_CHAT_ID, parse_mode: 'HTML', reply_markup: kb(true) };
    const sendCard = () => photo
      ? tgApi(env, 'sendPhoto', { ...payload, photo, caption: text })
      : tgApi(env, 'sendMessage', { ...payload, text });
    let result = await sendCard();
    // If Telegram refuses the keyboard (e.g. the copy button), resend without the copy row so the
    // order card itself is never lost.
    if (!result.ok && copyRow && copyRow.length && /button|markup|copy/i.test(result.description || '')) {
      payload.reply_markup = kb(false);
      result = await sendCard();
    }
    // Whether the message Telegram actually created is a photo message
    // (caption) or a plain text message - starts matching the attempt
    // above, but gets corrected to false if the sendPhoto attempt fails
    // and we fall back to text below. This is persisted on the doc
    // (telegramMessageIsPhoto) so editResolvedMessage() later knows which
    // Telegram API method (editMessageCaption vs editMessageText) actually
    // applies to this message, instead of re-guessing from receiptUrl.
    let sentAsPhoto = !!photo && result.ok;

    // sendPhoto can fail on its own (bad/unreachable receipt URL, oversized
    // image, Telegram rejecting the host, etc.) even though the order itself
    // is completely fine. Without a fallback, that failure used to leave the
    // doc stuck in an infinite retry loop every cron tick - telegramMessageId
    // never gets set, so the admin NEVER sees a "New Order" card for it (the
    // order still shows up in the Daily Summary later, which pulls straight
    // from Firestore, not from this send-loop - that's why it can look like
    // only the summary "knows" about the order). If the photo send fails,
    // retry once as a plain text message so the order is never silently lost
    // - the admin can still open the order in the admin panel to see the
    // receipt image itself.
    if (!result.ok && photo) {
      console.error('sendPhoto failed, falling back to text', collectionId, d.id, JSON.stringify(result));
      const fallbackText = `${text}\n⚠️ <i>Receipt photo failed to load - check the order in the admin panel.</i>`;
      result = await tgApi(env, 'sendMessage', { ...payload, text: fallbackText });
      sentAsPhoto = false;
    }

    if (result.ok) {
      const patchFields = { telegramMessageId: result.result.message_id, telegramChatId: result.result.chat.id, telegramMessageIsPhoto: sentAsPhoto };
      const patchMask = ['telegramMessageId', 'telegramChatId', 'telegramMessageIsPhoto'];
      // Persist the resolved name onto the doc itself (same as
      // telegramMessageId) so that later reads - e.g. resolveOrder/
      // resolveTopup re-reading the doc before editResolvedMessage - still
      // have it and the Confirmed/Rejected message keeps showing the real
      // name instead of falling back to userName/Guest.
      if (resolvedCustomerName) {
        patchFields.resolvedCustomerName = resolvedCustomerName;
        patchMask.push('resolvedCustomerName');
      }
      await patchDoc(env, `${collectionId}/${d.id}`, patchFields, patchMask);
    } else {
      console.error('Telegram send failed', collectionId, d.id, JSON.stringify(result));
    }
  }
}

// ---------------------------------------------------------------------------
// Wallet order auto-fulfillment — no admin panel needed
// ---------------------------------------------------------------------------
// Wallet-paid orders (paidFromWallet: true) have nothing left to review -
// the customer already paid out of their wallet balance at checkout. This
// mirrors what clicking "Start Processing" in the admin panel does:
//   - G2Bulk-linked package  -> place the order with G2Bulk's API
//   - JCPlays-linked package -> place the order with JCPlays' API
//   - neither (manual game)  -> just move straight to "Processing"
// Reads the same settings/g2bulk and settings/jcplays Firestore docs the
// admin panel already writes to, so nothing needs configuring twice.
// Completion for G2Bulk orders (Processing -> Success/Fail) still comes
// through your existing G2Bulk webhook Worker, same as always - this only
// handles the initial placement, which used to require someone to have the
// admin panel open.

// ---------------------------------------------------------------------------
// Daily Order Summary — sent at exactly midnight (Yangon time), even with
// the admin panel fully closed
// ---------------------------------------------------------------------------
// Mirrors admin.html's sendDailySummaryToTelegram()/checkDailySummarySchedule()
// exactly (same message format, same settings/dailySummary.lastRunDate guard
// so the two never double-send), but runs off this Worker's 1-minute cron
// instead of a browser tab being open during the midnight hour — so "today's
// orders get sent the instant it turns 00:00" is guaranteed rather than
// best-effort. admin.html's own automatic scheduler has been turned off in
// favor of this (its manual "Send Today's Summary Now" test button still
// works, and doesn't touch the lastRunDate guard, same as before).

const YANGON_OFFSET_MINUTES = 6 * 60 + 30; // Asia/Yangon is a fixed +6:30, no DST

function yangonNow() {
  return new Date(Date.now() + YANGON_OFFSET_MINUTES * 60 * 1000);
}

function yangonDateStr(yangonShiftedDate) {
  // yangonShiftedDate is a Date object already shifted by +6:30 (see
  // yangonNow()/above) — read its UTC getters so the shift isn't re-applied.
  const y = yangonShiftedDate.getUTCFullYear();
  const m = String(yangonShiftedDate.getUTCMonth() + 1).padStart(2, '0');
  const d = String(yangonShiftedDate.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

// Real UTC instant for 00:00 Yangon time on the given Yangon calendar day.
function yangonMidnightUtcIso(yangonDateStrValue) {
  const [y, m, d] = yangonDateStrValue.split('-').map(Number);
  const utcMs = Date.UTC(y, m - 1, d) - YANGON_OFFSET_MINUTES * 60 * 1000;
  return new Date(utcMs).toISOString();
}

// Best-effort cost lookup for an order, mirroring admin.html's
// resolveOrderCost() exactly (see that function's comment): orders don't
// store a cost snapshot, so match the order back to its game's current
// package list (exact price match first, falling back to matching the
// package's amount label inside the order's itemAmount text). Returns null
// when no package can be matched, so that order can be excluded from the
// profit total instead of silently counting as 0 cost (which would inflate
// profit).
function resolveOrderCostWorker(games, o) {
  const g = games.find(x => x.fields.name === o.fields.game);
  if (!g || !Array.isArray(g.fields.packages)) return null;
  let p = g.fields.packages.find(pkg => Number(pkg.price) === Number(o.fields.price));
  if (!p && o.fields.itemAmount) {
    p = g.fields.packages.find(pkg => String(o.fields.itemAmount).includes(String(pkg.amount)));
  }
  return p ? (Number(p.cost) || 0) : null;
}

// Groups a period's Success orders by game and computes Sales/Cost/Profit/
// Margin% per game, using the same resolveOrderCostWorker() package-cost
// lookup the aggregate totals above use. Sorted worst-margin-first so a
// thinning or negative margin on any one game surfaces at the top instead
// of getting buried under high-volume winners.
function buildPerGameProfitReport(games, periodOrders) {
  const bySuccess = periodOrders.filter(o => o.fields.status === 'Success');
  const map = new Map();
  for (const o of bySuccess) {
    const name = o.fields.game || 'Unknown';
    if (!map.has(name)) map.set(name, { sales: 0, cost: 0, count: 0, unmatched: 0 });
    const entry = map.get(name);
    entry.count++;
    entry.sales += Number(o.fields.price || 0);
    const cost = resolveOrderCostWorker(games, o);
    if (cost === null) { entry.unmatched++; continue; }
    entry.cost += cost;
  }
  return [...map.entries()]
    .map(([game, v]) => ({
      game, count: v.count, sales: v.sales, cost: v.cost,
      profit: v.sales - v.cost,
      marginPct: v.sales > 0 ? ((v.sales - v.cost) / v.sales) * 100 : 0,
      unmatched: v.unmatched
    }))
    .sort((a, b) => a.marginPct - b.marginPct);
}

// Posts the per-game breakdown as its own message (chunked under Telegram's
// 4096-char limit), separate from the aggregate summary above so the
// aggregate stays short/glanceable and this stays a detail view under it.
async function sendGameProfitBreakdownToTelegram(env, games, periodOrders) {
  const report = buildPerGameProfitReport(games, periodOrders);
  if (!report.length) return;

  const rows = report.map((r, i) => {
    const marginFlag = r.marginPct < 0 ? '🔴' : r.marginPct < 5 ? '🟡' : '🟢';
    const unmatchedNote = r.unmatched ? ` (${r.unmatched} unmatched)` : '';
    return `${marginFlag} ${esc(r.game)} — ${r.count}x — Sales ${r.sales.toLocaleString()} — Profit ${r.profit.toLocaleString()} — ${r.marginPct.toFixed(1)}%${unmatchedNote}`;
  });

  const CHUNK = 12;
  for (let i = 0; i < rows.length; i += CHUNK) {
    const chunk = rows.slice(i, i + CHUNK);
    const text = i === 0
      ? `📦 <b>Per-Game Profit</b> (worst margin first)\n<blockquote>${chunk.join('\n')}</blockquote>`
      : `<blockquote>${chunk.join('\n')}</blockquote>`;
    await tgApi(env, 'sendMessage', { chat_id: env.TELEGRAM_CHAT_ID, text, parse_mode: 'HTML' });
  }
}

// Daily/Weekly summary as ONE native rich message: stats table, per-game profit table and a
// collapsible order list (times shown in each viewer's own time zone). Returns 'full' when
// everything was delivered, 'partial' when only stats + per-game went out (too many orders for
// one message), or false when Telegram refused it -> caller falls back to the old messages.
const ORDERS_IN_RICH = 250;
async function trySendRichSummary(env, { periodLabel, periodStr, statsRows, unmatchedCount, games, periodOrders }) {
  try {
    const hc = (text, align) => ({ text, is_header: true, align, valign: 'middle' });
    const c = (text, align = 'center') => ({ text, align, valign: 'middle' });
    const blocks = [
      { type: 'heading', size: 2, text: `📊 ${periodLabel} — ${periodStr}` },
      { type: 'table', is_bordered: true, is_striped: true, is_compact: true,
        cells: statsRows.map(([icon, label, value]) => [c(`${icon} ${label}`), c(String(value), 'center')]) }
    ];
    if (unmatchedCount > 0) blocks.push({ type: 'paragraph', text: `⚠️ ${unmatchedCount} order(s) couldn't be matched to a package cost — excluded from Cost/Profit above.` });
    const report = buildPerGameProfitReport(games, periodOrders).slice(0, 100);
    if (report.length) {
      blocks.push({ type: 'heading', size: 3, text: '📦 Per-Game Profit (worst margin first)' });
      blocks.push({ type: 'table', is_bordered: true, is_striped: true, is_compact: true, cells: [
        [hc('Game', 'center'), hc('Orders', 'center'), hc('Sales', 'center'), hc('Profit', 'center'), hc('Margin', 'center')],
        ...report.map(r => {
          const flag = r.marginPct < 0 ? '🔴' : r.marginPct < 5 ? '🟡' : '🟢';
          return [c(r.game + (r.unmatched ? ` (${r.unmatched} unmatched)` : '')), c(String(r.count), 'center'), c(r.sales.toLocaleString(), 'center'), c(r.profit.toLocaleString(), 'center'), c(`${flag} ${r.marginPct.toFixed(1)}%`, 'center')];
        })
      ] });
    }
    const withOrders = periodOrders.length > 0 && periodOrders.length <= ORDERS_IN_RICH;
    if (withOrders) {
      const sorted = periodOrders.slice().sort((a, b) => (a.fields.timestamp ? Date.parse(a.fields.timestamp) : 0) - (b.fields.timestamp ? Date.parse(b.fields.timestamp) : 0));
      const rows = sorted.map((o, i) => {
        const ms = o.fields.timestamp ? Date.parse(o.fields.timestamp) : 0;
        const fb = ms ? new Date(ms).toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', timeZone: 'Asia/Yangon' }) : '--:--';
        const timeCell = ms ? { type: 'date_time', text: fb, unix_time: Math.floor(ms / 1000), date_time_format: 't' } : fb;
        return [c(String(i + 1), 'center'), c(timeCell), c(String(o.fields.game || '')), c(String(o.fields.itemAmount || '')), c(Number(o.fields.price || 0).toLocaleString(), 'center'), c(String(o.fields.status || ''))];
      });
      blocks.push({ type: 'details', summary: `🧾 Orders (${sorted.length})`, is_open: false, blocks: [
        { type: 'table', is_bordered: true, is_striped: true, is_compact: true, cells: [
          [hc('#', 'center'), hc('Time', 'center'), hc('Game', 'center'), hc('Package', 'center'), hc('Price', 'center'), hc('Status', 'center')], ...rows] }
      ] });
    }
    const r = await tgApi(env, 'sendRichMessage', { chat_id: env.TELEGRAM_CHAT_ID, rich_message: { blocks } });
    if (!(r && r.ok)) { console.error('rich summary failed, using classic messages', JSON.stringify(r)); return false; }
    return periodOrders.length <= ORDERS_IN_RICH ? 'full' : 'partial';
  } catch (e) {
    console.error('rich summary error', e);
    return false;
  }
}

async function sendPeriodSummaryToTelegram(env, periodLabel, periodStr, periodOrders) {
  const bySuccess = periodOrders.filter(o => o.fields.status === 'Success');
  const byFail = periodOrders.filter(o => o.fields.status === 'Fail');
  const byPending = periodOrders.filter(o => o.fields.status === 'Pending');
  const byProcessing = periodOrders.filter(o => o.fields.status === 'Processing');
  const totalSales = bySuccess.reduce((sum, o) => sum + Number(o.fields.price || 0), 0);

  // Split Total Sales into Cost (what was paid to the fulfillment provider)
  // and Profit (what's actually kept), same package-cost lookup the
  // Dashboard's "Today's Profit" stat card uses - previously this summary
  // only ever showed the raw sale total, with cost and profit mixed
  // together and no way to tell them apart.
  const games = await queryAllDocs(env, 'games');
  let totalCost = 0, matchedSales = 0, unmatchedCount = 0;
  for (const o of bySuccess) {
    const cost = resolveOrderCostWorker(games, o);
    if (cost === null) { unmatchedCount++; continue; }
    totalCost += cost;
    matchedSales += Number(o.fields.price || 0);
  }
  const totalProfit = matchedSales - totalCost;

  const statsRows = [
    ['📦', 'Total Orders', String(periodOrders.length)],
    ['✅', 'Success', String(bySuccess.length)],
    ['⏳', 'Processing', String(byProcessing.length)],
    ['🕓', 'Pending', String(byPending.length)],
    ['❌', 'Fail', String(byFail.length)],
    ['💰', 'Total Sales', totalSales.toLocaleString() + ' MMK'],
    ['💵', 'Total Cost', totalCost.toLocaleString() + ' MMK'],
    ['📈', 'Net Profit', totalProfit.toLocaleString() + ' MMK']
  ];
  const caveat = unmatchedCount > 0
    ? `\n⚠️ <i>${unmatchedCount} order(s) couldn't be matched to a package cost — excluded from Cost/Profit above.</i>`
    : '';
  const headerText = [
    `📊 <b>${periodLabel}</b> — ${periodStr}`,
    `<blockquote>${buildFieldList(statsRows)}</blockquote>${caveat}`
  ].join('\n');

  const richRes = await trySendRichSummary(env, { periodLabel, periodStr, statsRows, unmatchedCount, games, periodOrders });
  if (richRes === 'full') return;

  if (richRes !== 'partial') await tgApi(env, 'sendMessage', { chat_id: env.TELEGRAM_CHAT_ID, text: headerText, parse_mode: 'HTML' });

  if (!periodOrders.length) return;

  if (richRes !== 'partial') await sendGameProfitBreakdownToTelegram(env, games, periodOrders);

  const sorted = periodOrders.slice().sort((a, b) => {
    const ta = a.fields.timestamp ? Date.parse(a.fields.timestamp) : 0;
    const tb = b.fields.timestamp ? Date.parse(b.fields.timestamp) : 0;
    return ta - tb;
  });
  const CHUNK = 10; // keep each Telegram message well under the 4096 char limit
  for (let i = 0; i < sorted.length; i += CHUNK) {
    const chunk = sorted.slice(i, i + CHUNK);
    const rows = chunk.map((o, idx) => {
      const timeStr = o.fields.timestamp
        ? new Date(o.fields.timestamp).toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', timeZone: 'Asia/Yangon' })
        : '--:--';
      return `${i + idx + 1}. ${timeStr} — ${esc(o.fields.game)} (${esc(o.fields.itemAmount)}) — ${Number(o.fields.price || 0).toLocaleString()} MMK — ${o.fields.status}`;
    });
    const text = `<blockquote>${rows.join('\n')}</blockquote>`;
    await tgApi(env, 'sendMessage', { chat_id: env.TELEGRAM_CHAT_ID, text, parse_mode: 'HTML' });
  }
}

async function checkDailySummarySchedule(env, force = false) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return;

  const now = yangonNow();
  if (!force && now.getUTCHours() !== 0) return; // only act during the 00:00–00:59 Yangon window
  const todayStr = yangonDateStr(now);

  if (!force) {
    const settingsDoc = await getDoc(env, 'settings/dailySummary');
    if (settingsDoc && settingsDoc.fields.lastRunDate === todayStr) return; // already sent today
  }

  const yesterdayStr = yangonDateStr(new Date(now.getTime() - 24 * 60 * 60 * 1000));
  const startIso = yangonMidnightUtcIso(yesterdayStr);
  const endIso = yangonMidnightUtcIso(todayStr);
  const dayOrders = await queryByTimestampRange(env, 'orders', startIso, endIso);

  await sendPeriodSummaryToTelegram(env, 'Daily Order Summary', yesterdayStr, dayOrders);
  await patchDoc(env, 'settings/dailySummary', { lastRunDate: todayStr }, ['lastRunDate']);
}

// Same dedupe pattern as checkDailySummarySchedule, gated to the Monday
// 00:00-00:59 Yangon window instead of every day, covering the 7 days just
// ended (last Monday 00:00 -> this Monday 00:00 Yangon). Dedup key is the
// ISO week's Monday date string, stored separately from
// settings/dailySummary so the two schedules never interfere.
// force=true (from /run-sweep?force=weekly) skips both the day/hour gate
// and the dedupe check, for testing without waiting for an actual Monday.
async function checkWeeklySummarySchedule(env, force = false) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return;

  const now = yangonNow();
  if (!force && (now.getUTCHours() !== 0 || now.getUTCDay() !== 1)) return; // only Monday 00:00-00:59 Yangon
  const thisMondayStr = yangonDateStr(now);

  if (!force) {
    const settingsDoc = await getDoc(env, 'settings/weeklySummary');
    if (settingsDoc && settingsDoc.fields.lastRunWeekStart === thisMondayStr) return; // already sent this week
  }

  const lastMondayStr = yangonDateStr(new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000));
  const startIso = yangonMidnightUtcIso(lastMondayStr);
  const endIso = yangonMidnightUtcIso(thisMondayStr);
  const weekOrders = await queryByTimestampRange(env, 'orders', startIso, endIso);

  await sendPeriodSummaryToTelegram(env, 'Weekly Order Summary', `${lastMondayStr} → ${thisMondayStr}`, weekOrders);
  await patchDoc(env, 'settings/weeklySummary', { lastRunWeekStart: thisMondayStr }, ['lastRunWeekStart']);
}

// ---------------------------------------------------------------------------
// Weekly Firestore backup — dumps every collection below to one JSON file
// (gzip'd) and sends it to the admin Telegram chat as a document. No GCS/R2
// setup needed since it reuses the Bot API token this Worker already has.
// Telegram's Bot API caps uploads at 50MB; past that this sweep should move
// to per-collection files or a Cloudflare R2 upload instead (see the
// oversize guard in runFirestoreBackupSweep below).
// ---------------------------------------------------------------------------

const BACKUP_COLLECTIONS = [
  'orders', 'ordersArchive', 'users', 'userStats', 'games', 'walletTopups',
  'notifications', 'paymentMethods',
  'announcements', 'adminUsernames', 'googleAccounts', 'settings'
];

async function sendTelegramDocument(env, filename, bytes, caption) {
  const form = new FormData();
  form.append('chat_id', env.TELEGRAM_CHAT_ID);
  if (caption) form.append('caption', caption);
  form.append('document', new Blob([bytes], { type: 'application/gzip' }), filename);
  const res = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendDocument`, {
    method: 'POST',
    body: form
  });
  return res.json();
}

// Keys, tokens and 2FA secrets never leave the database: a backup file sits in a Telegram chat forever.
const BACKUP_SECRET_KEY = /(token|secret|apikey|api_key|mkey|password|totp|private|linkcode)/i;
function stripSecrets(v) {
  if (Array.isArray(v)) return v.map(stripSecrets);
  if (!v || typeof v !== 'object') return v;
  const out = {};
  for (const k in v) out[k] = BACKUP_SECRET_KEY.test(k) ? '[removed]' : stripSecrets(v[k]);
  return out;
}

async function runFirestoreBackupSweep(env, force = false) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return;

  const now = yangonNow();
  if (!force && (now.getUTCHours() !== 0 || now.getUTCDay() !== 0)) return; // Sunday 00:00-00:59 Yangon only
  const todayStr = yangonDateStr(now);

  if (!force) {
    const settingsDoc = await getDoc(env, 'settings/firestoreBackup');
    if (settingsDoc && settingsDoc.fields.lastRunDate === todayStr) return; // already ran today
  }

  // Mark the run BEFORE doing the (slow, many-collection) export so a
  // second overlapping cron tick can't start a duplicate backup while this
  // one is still in flight - same guard pattern as the other schedule
  // checks above.
  await patchDoc(env, 'settings/firestoreBackup', { lastRunDate: todayStr }, ['lastRunDate']);

  const dump = {};
  let totalDocs = 0;
  for (const collectionId of BACKUP_COLLECTIONS) {
    try {
      const docs = await queryAllDocs(env, collectionId, 5000);
      dump[collectionId] = docs.map(d => ({ id: d.id, fields: stripSecrets(d.fields) }));
      totalDocs += docs.length;
    } catch (err) {
      console.error('runFirestoreBackupSweep: failed to dump', collectionId, err);
      dump[collectionId] = { error: String(err) };
    }
  }

  const json = JSON.stringify(dump);
  const rawBytes = new TextEncoder().encode(json);

  // Gzip before upload - JSON compresses heavily (mostly repeated field
  // names), which buys a lot of headroom under Telegram's 50MB cap as the
  // store's data grows.
  let uploadBytes = rawBytes;
  let filename = `pcastore-backup-${todayStr}.json`;
  try {
    const cs = new CompressionStream('gzip');
    const compressedStream = new Blob([rawBytes]).stream().pipeThrough(cs);
    uploadBytes = new Uint8Array(await new Response(compressedStream).arrayBuffer());
    filename += '.gz';
  } catch (err) {
    console.error('runFirestoreBackupSweep: gzip failed, uploading raw JSON', err);
  }

  const sizeMb = (uploadBytes.byteLength / (1024 * 1024)).toFixed(2);
  const caption = `🗄 Weekly Firestore backup — ${todayStr}\n${totalDocs} docs across ${BACKUP_COLLECTIONS.length} collections — ${sizeMb} MB`;

  if (uploadBytes.byteLength > 49 * 1024 * 1024) {
    await tgApi(env, 'sendMessage', {
      chat_id: env.TELEGRAM_CHAT_ID,
      text: `⚠️ Firestore backup for ${todayStr} is ${sizeMb} MB — over Telegram's 50MB upload limit, so it wasn't sent. Time to move backups to Cloudflare R2.`
    });
    return;
  }

  const result = await sendTelegramDocument(env, filename, uploadBytes, caption);
  if (!result.ok) console.error('runFirestoreBackupSweep: Telegram upload failed', JSON.stringify(result));
}

async function fulfillWalletOrders(env, onlyId) {
  // onlyId: fulfil just this order right now (called straight after /create-order). Safe without the
  // send lock because claimOrderForFulfillment() below is an atomic per-order claim.
  const pending = onlyId
    ? [{ id: String(onlyId) }]
    // At most WALLET_ORDERS_PER_RUN per run so one run stays inside Cloudflare's subrequest limit; never-tried /
    // longest-waiting first, so an order that stays Pending cannot block the others. The next cron tick takes the rest.
    : (await queryPending(env, 'orders')).filter(d => d.fields.paidFromWallet === true)
      .sort((a, b) => tsMs(a.fields.walletFulfillClaimedAt || 0) - tsMs(b.fields.walletFulfillClaimedAt || 0))
      .slice(0, Math.max(1, Number(env.WALLET_ORDERS_PER_RUN) || 3));
  if (!pending.length) return;

  const g2bulkDoc = await getDoc(env, 'settings/g2bulk');
  const jcplaysDoc = await getDoc(env, 'settings/jcplays');
  const g2bulk = (g2bulkDoc && g2bulkDoc.fields) || {};
  const jcplays = (jcplaysDoc && jcplaysDoc.fields) || {};

  for (const { id } of pending) {
    let lockedUser = '';
    try {
      // Re-fetch fresh (not the possibly-slightly-stale query result) and
      // atomically claim it before doing anything that costs real money.
      // If this loses the race - another overlapping sweep, or the admin
      // clicked Start Processing at the same instant - the precondition
      // fails, commitWrites comes back with an error, and we just skip it
      // this tick instead of risking a double G2Bulk/JCPlays placement.
      let doc = await getDoc(env, `orders/${id}`);
      if (!doc || doc.fields.status !== 'Pending' || doc.fields.paidFromWallet !== true) continue;
      if (!(await sealGate(env, 'order', id, doc.fields, doc.createTime))) continue;
      const owner = wStr(doc.fields.userId);
      if (!CLEAN_ID.test(owner)) continue;
      // Another order of this wallet is in progress: wait a little (fresh order), else leave it for the next tick.
      for (let i = 0; i < (onlyId ? 8 : 1) && !lockedUser; i++) {
        if (i) await new Promise(r => setTimeout(r, 1500));
        if (await acquireWalletLock(env, owner)) lockedUser = owner;
      }
      if (!lockedUser) continue;
      doc = await getDoc(env, `orders/${id}`); // re-read inside the lock: it may have changed
      if (!doc || doc.fields.status !== 'Pending') continue;
      const claimed = await claimOrderForFulfillment(env, id, doc.updateTime);
      if (!claimed) continue;

      // walletFlow 2: prove owner + price + balance BEFORE any provider is
      // called; the wallet is only debited afterwards (chargeWalletAfterProvider).
      let charge = null;
      if (doc.fields.walletFlow === WALLET_FLOW) {
        const gate = await gateWalletOrder(env, doc.fields, id);
        if (!gate.ok) {
          if (gate.retry) await recordFulfillFailure(env, id, Number(doc.fields.walletFulfillAttempts) || 0, gate.reason);
          else await finalizeWalletOrderFailure(env, id, 'Not charged: ' + gate.reason);
          continue;
        }
        charge = gate;
        // Safety net: remember that this order MUST be charged. If the Worker dies after the provider
        // accepted the order but before the debit below, reconcileWalletDebits() charges it on a later tick.
        await patchDoc(env, `orders/${id}`, { walletChargeDue: true }, ['walletChargeDue']);
      }

      if (doc.fields.g2bulkGameCode && doc.fields.g2bulkCatalogueName) {
        const g2r = await fulfillG2BulkOrder(env, id, doc.fields, g2bulk);
        if (g2r && g2r.partial && charge) charge = { ...charge, chargeAmount: g2r.chargeAmount, cost: g2r.cost };
      } else if (doc.fields.jcplaysProductId) {
        const jcr = await fulfillJCPlaysOrder(env, id, doc.fields, jcplays);
        if (jcr && jcr.partial && charge) charge = { ...charge, chargeAmount: jcr.chargeAmount, cost: jcr.cost };
      } else if (doc.fields.g2bulkVoucherProductId) {
        await fulfillG2BulkVoucherOrder(env, id, doc.fields, g2bulk);
      } else {
        // No provider linked - nothing can auto-deliver this, so it just
        // moves into the normal Processing queue for an admin to finish
        // by hand (still no Telegram message, still no "Confirm" needed).
        await patchDoc(env, `orders/${id}`, { status: 'Processing' }, ['status']);
      }
      if (charge) await chargeWalletAfterProvider(env, id, charge.chargeAmount, charge.cost);
    } catch (err) {
      console.error('fulfillWalletOrders error for', id, err);
    } finally {
      if (lockedUser) await releaseWalletLock(env, lockedUser);
    }
  }
}

// ---------------------------------------------------------------------------
// Wallet payments: PROVIDER FIRST, WALLET SECOND  (order.walletFlow === 2)
// ---------------------------------------------------------------------------
// The browser no longer touches wallet money at all. It only writes a Pending
// order (rules require a real Google sign-in and stamp authUid = the caller's
// uid). This Worker then, per order:
//   1. proves who owns the wallet   (Firebase Auth email == users/{id}.googleEmail)
//   2. re-derives the price from the games catalogue (never trusts the browser)
//   3. checks the wallet can cover it
//   4. places the order with the provider (G2Bulk / JCPlays / ... or manual queue)
//   5. ONLY THEN debits the wallet (atomic increment) and stamps walletDebited.
// Failure before step 5 costs the customer nothing; a later provider failure
// refunds exactly what was debited (see finalizeWalletOrderFailure).
// Orders WITHOUT walletFlow 2 are legacy ones already debited by the old
// browser code, and keep their old behaviour (no gate, refund on failure).
const WALLET_FLOW = 2;
let _gamesCache = null; // { at, docs } - short-lived, so a sweep of many orders reads the catalogue once

async function getGamesCached(env, maxAgeMs = 30000) {
  if (maxAgeMs > 0 && _gamesCache && Date.now() - _gamesCache.at < maxAgeMs) return _gamesCache.docs;
  const docs = await queryAllDocs(env, 'games');
  _gamesCache = { at: Date.now(), docs };
  return docs;
}

const wStr = v => (v === null || v === undefined) ? '' : String(v);
const wLower = v => wStr(v).trim().toLowerCase();

// ---------------------------------------------------------------------------
// Public catalogue mirror:  games/{id}  ->  gamesPublic/{id}
// ---------------------------------------------------------------------------
// The storefront must NOT read `games` (it holds Cost, margins and admin-only switches).
// firestore.rules: `games` = admin-only read/write; `gamesPublic` = public read, NO client write.
// This Worker is the only writer of gamesPublic:
//   * admin.html -> POST /admin-sync-games {ids:[...]} | {all:true}   after any games edit
//   * updateGamePackagesMerged() (cost cron) writes the mirror in the SAME atomic commit
// Same array order as the source doc, so ?code= package links (pkgIndex) keep working.
const PUBLIC_GAME_DROP = new Set(['autoUpdate', 'autoPriceMarginPct', 'charNameRequired', 'packageTabs']);
const PUBLIC_GAME_DROP_RE = /(cost|margin|profit|supplier|secret|token|apikey|api_key|password|note)/i;
const PUBLIC_PKG_DROP_RE = /^(cost|margin|profit|supplier|note|auto)/i;

function toPublicGame(fields) {
  const out = {};
  for (const k of Object.keys(fields || {})) {
    if (PUBLIC_GAME_DROP.has(k) || PUBLIC_GAME_DROP_RE.test(k)) continue;
    if (k === 'packages') {
      out.packages = (Array.isArray(fields.packages) ? fields.packages : []).map(p => {
        if (!p || typeof p !== 'object') return p;
        const q = {};
        for (const pk of Object.keys(p)) if (!PUBLIC_PKG_DROP_RE.test(pk)) q[pk] = p[pk];
        return q;
      });
      continue;
    }
    out[k] = fields[k];
  }
  return out;
}
function publicGameWrite(env, id, fields) {
  const pub = toPublicGame(fields);
  const enc = {};
  for (const k of Object.keys(pub)) enc[k] = encodeValue(pub[k]);
  // No updateMask = the whole mirror doc is replaced, so a field removed from games is removed here too.
  return { update: { name: docName(env, `gamesPublic/${id}`), fields: enc } };
}
function publicGameDelete(env, id) { return { delete: docName(env, `gamesPublic/${id}`) }; }

// ---------------------------------------------------------------------------
// READ-COST FIX: single-fetch catalogue.  gamesPublic/{id} stays (older cached storefronts + fallback), but the
// storefront now reads catalogPublic/cNN instead: the whole public catalogue packed into a few documents
// (one JSON string field each, <= ~700 KB). A new visitor pays 1-2 reads instead of ~180.
// ---------------------------------------------------------------------------
const CATALOG_COLLECTION = 'catalogPublic';
const CATALOG_MAX_BYTES = 700000;
const _catEnc = new TextEncoder();
const catChunkId = i => 'c' + String(i).padStart(2, '0');

function packCatalog(map) { // Map(id -> public fields)  ->  array of JSON strings, one per chunk doc
  const chunks = []; let cur = {}, n = 0, size = 2;
  for (const id of [...map.keys()].sort()) {
    const piece = JSON.stringify(map.get(id));
    const b = _catEnc.encode(piece).length + id.length + 6;
    if (n && size + b > CATALOG_MAX_BYTES) { chunks.push(cur); cur = {}; n = 0; size = 2; }
    cur[id] = map.get(id); n++; size += b;
  }
  if (n || !chunks.length) chunks.push(cur);
  return chunks.map(c => JSON.stringify(c));
}
async function loadCatalog(env) {
  const docs = await queryAllDocs(env, CATALOG_COLLECTION);
  const map = new Map();
  for (const d of docs) {
    try { const o = JSON.parse(d.fields.json || '{}'); for (const k of Object.keys(o)) map.set(k, o[k]); } catch (e) { /* skip a broken chunk */ }
  }
  return { map, docs };
}
async function writeCatalog(env, map, existingDocs) {
  const jsons = packCatalog(map);
  const old = new Map((existingDocs || []).map(d => [d.id, d.fields && d.fields.json]));
  const writes = [];
  jsons.forEach((j, i) => {
    const id = catChunkId(i);
    if (old.get(id) !== j) writes.push({ update: { name: docName(env, `${CATALOG_COLLECTION}/${id}`), fields: { json: { stringValue: j }, updatedAt: encodeValue(new Date()) } } });
  });
  const keep = new Set(jsons.map((_, i) => catChunkId(i)));
  (existingDocs || []).forEach(d => { if (!keep.has(d.id)) writes.push({ delete: docName(env, `${CATALOG_COLLECTION}/${d.id}`) }); });
  for (let i = 0; i < writes.length; i += 8) { // 8 x <=700 KB stays under the 10 MB commit limit
    const r = await commitWrites(env, writes.slice(i, i + 8));
    if (r && r.error) throw new Error('catalogue write failed');
  }
  return writes.length;
}
// changes: Map(gameId -> raw game fields | null to remove). Falls back to a full rebuild if the stored catalogue can't be read.
async function patchCatalog(env, changes) {
  let { map, docs } = await loadCatalog(env);
  if (!map.size) {
    const games = await queryAllDocs(env, 'games');
    if (!games.length) return 0; // nothing trustworthy to publish
    map = new Map(games.map(g => [g.id, toPublicGame(g.fields)]));
  }
  for (const [id, f] of changes) { if (f) map.set(id, toPublicGame(f)); else map.delete(id); }
  return writeCatalog(env, map, docs);
}

async function handleAdminSyncGames(request, env, url) {
  // Admin sign-in with the admin claim is enough (no extra Firestore read); otherwise fall back to the listed-admin check.
  let ok = false;
  const m = /^Bearer\s+(.+)$/i.exec(request.headers.get('Authorization') || '');
  if (m) { try { const pl = await verifyFirebaseIdToken(env, m[1]); ok = isMfaAdmin(env, pl); } catch (e) { ok = false; } }
  if (!ok) {
    const who = await authorizeAdminSync(request, env, url);
    // a password-only (no 2nd factor) admin session may not rewrite the public catalogue once MFA is required
    ok = !!who && (who.via === 'secret' || who.mfa || String(env.REQUIRE_ADMIN_MFA || '') !== '1');
  }
  if (!ok) return corsJsonAdmin({ ok: false, error: 'forbidden' }, 403);

  let body = {};
  try { body = await request.json(); } catch (e) { body = {}; }
  const writes = [];
  let written = 0, deleted = 0;

  if (body && body.all === true) {
    const [games, pubs] = await Promise.all([queryAllDocs(env, 'games'), queryAllDocs(env, 'gamesPublic')]);
    if (!games.length && pubs.length) return corsJsonAdmin({ ok: false, error: 'games read returned nothing - mirror left untouched' }, 500);
    const live = new Set(games.map(g => g.id));
    games.forEach(g => { writes.push(publicGameWrite(env, g.id, g.fields)); written++; });
    pubs.filter(p => !live.has(p.id)).forEach(p => { writes.push(publicGameDelete(env, p.id)); deleted++; });
    if (games.length) {
      try { const ex = await queryAllDocs(env, CATALOG_COLLECTION); await writeCatalog(env, new Map(games.map(g => [g.id, toPublicGame(g.fields)])), ex); }
      catch (e) { console.error('catalogue rebuild failed', e); }
    }
  } else {
    const ids = [...new Set((Array.isArray(body.ids) ? body.ids : []).map(String).filter(i => CLEAN_ID.test(i)))].slice(0, 400);
    if (!ids.length) return corsJsonAdmin({ ok: true, written: 0, deleted: 0 });
    const docs = await batchGetDocs(env, ids.map(id => `games/${id}`));
    const catChanges = new Map();
    for (const id of ids) {
      const gd = docs.get(`games/${id}`);
      if (gd) { writes.push(publicGameWrite(env, id, gd.fields)); written++; catChanges.set(id, gd.fields); }
      else { writes.push(publicGameDelete(env, id)); deleted++; catChanges.set(id, null); }
    }
    try { await patchCatalog(env, catChanges); } catch (e) { console.error('catalogue patch failed', e); }
  }
  for (let i = 0; i < writes.length; i += 40) {
    const r = await commitWrites(env, writes.slice(i, i + 40));
    if (r && r.error) return corsJsonAdmin({ ok: false, error: 'mirror write failed' }, 500);
  }
  return corsJsonAdmin({ ok: true, written, deleted });
}

// POST { idToken } -> { ok, methods: { id: {...} } }. The paymentMethods collection is admin-only in
// firestore.rules; a signed-in customer gets the list here (cached 30 s per isolate, so Firestore is read
// at most twice a minute however many customers ask).
let _pmCache = null;
const PM_DROP_RE = /(secret|token|apikey|api_key|password)/i;
async function handlePaymentMethods(request, env) {
  let body;
  try { body = await request.json(); } catch (e) { return badRequest('Bad request'); }
  let payload;
  try { payload = await verifyFirebaseIdToken(env, body && body.idToken); }
  catch (e) { return badRequest('Please sign in again.', 401); }
  if (!customerSignInKind(payload)) return badRequest('Please sign in with Google or Telegram.');
  if (await rateLimitHit(env, 'paymentMethods', payload.sub, 40, 300)) return badRequest('Too many requests. Please try again in a few minutes.', 429);
  if (!_pmCache || Date.now() - _pmCache.at > 30000) {
    const docs = await queryAllDocs(env, 'paymentMethods');
    const methods = {};
    for (const d of docs) {
      const o = {};
      for (const k of Object.keys(d.fields)) if (!PM_DROP_RE.test(k)) o[k] = d.fields[k];
      methods[d.id] = o;
    }
    _pmCache = { at: Date.now(), methods };
  }
  return corsJson({ ok: true, methods: _pmCache.methods });
}

// POST { gameId, pkgIndex } -> { ok, code }. The browser used to write packageLinks itself.
async function handleCreatePackageLink(request, env) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  if (await rateLimitHit(env, 'pkgLink', ip, 20, 300, true)) return badRequest('Too many requests. Please try again in a few minutes.', 429);
  let body;
  try { body = await request.json(); } catch (e) { return badRequest('Bad request'); }
  const gameId = wStr(body && body.gameId);
  const idx = Number(body && body.pkgIndex);
  if (!CLEAN_ID.test(gameId) || !Number.isInteger(idx) || idx < 0 || idx > 999) return badRequest('Bad request');
  const g = await getDoc(env, `games/${gameId}`);
  const pk = g && Array.isArray(g.fields.packages) ? g.fields.packages[idx] : null;
  if (!pk || typeof pk !== 'object') return badRequest('Package not found.', 404);
  for (let i = 0; i < 8; i++) {
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    const code = String(10000000 + (buf[0] % 90000000));
    if (await createDocIfAbsent(env, `packageLinks/${code}`, { gameId, pkgIndex: idx, createdAt: new Date() })) return corsJson({ ok: true, code });
  }
  return badRequest('Could not create the link. Please try again.', 500);
}

// True when the customer's wallet has really been charged for this order (or,
// for legacy orders, was charged up-front by the old browser code).
function walletWasCharged(fields, env, createTime) {
  if (fields.securityBlocked === true) return false;
  if (fields.walletDebited === true) return true;
  // Only genuinely old orders were charged by the browser; anything newer must carry walletDebited.
  return fields.walletFlow !== WALLET_FLOW && !createdAfterCutover(env, createTime);
}

// Firestore write that adds `amount` (may be negative) to users/{id}.walletBalance
// atomically on the server - no read-modify-write race.
function walletIncrementWrite(env, userPath, amount) {
  // A real (harmless) field sits in the mask on purpose: a transform-only write
  // with an EMPTY mask is easy to get wrong and could overwrite the whole doc.
  return {
    update: { name: docName(env, userPath), fields: { walletUpdatedAt: encodeValue(new Date()) } },
    updateMask: { fieldPaths: ['walletUpdatedAt'] },
    updateTransforms: [{ fieldPath: 'walletBalance', increment: { integerValue: String(Math.round(amount)) } }]
  };
}

// Who owns this wallet order? Not the browser's word for it: the order carries
// authUid (rules force it to equal the real signed-in uid), and that account's
// Firebase Auth e-mail must match the e-mail stored on the wallet's users doc.
async function verifyWalletOwner(env, f) {
  if (!f.authUid || !f.userId) return { ok: false, reason: 'Missing account identity.' };
  const uid = String(f.authUid);
  const user = await getDoc(env, `users/${f.userId}`);
  if (!user) return { ok: false, reason: 'Wallet account not found.' };
  if (user.fields.banned) return { ok: false, reason: 'Your account has been restricted.' };

  // Telegram login: Firebase custom-token uid is `tg_<telegramId>` and the
  // store links it in telegramAccounts/{uid}.guestId (same uid as doc id).
  // There is no e-mail on these accounts, so the link doc IS the proof.
  if (uid.startsWith('tg_')) {
    const tgLink = await getDoc(env, `telegramAccounts/${uid}`);
    if (tgLink && tgLink.fields.guestId === f.userId) return { ok: true, user };
    // Fallback: users doc already claimed by this Telegram uid.
    if (wStr(user.fields.authUid) === uid) return { ok: true, user };
    return { ok: false, reason: 'This Telegram sign-in is not linked to that wallet.' };
  }

  // Google / Facebook login: link doc must point at this wallet AND the real
  // Firebase Auth e-mail must match the e-mail stored on the wallet's user doc.
  const [gLink, fbLink] = await Promise.all([
    getDoc(env, `googleAccounts/${uid}`),
    getDoc(env, `facebookAccounts/${uid}`)
  ]);
  // Proof of link = the googleAccounts/facebookAccounts doc points at this
  // wallet, OR the wallet doc itself was claimed by this exact uid (authUid is
  // write-once and rules-protected). The e-mail check below still applies to
  // both, so the fallback never weakens ownership - it only covers accounts
  // whose link doc was never written (e.g. the client write was denied).
  const claimedByUid = wStr(user.fields.authUid) === uid;
  let viaGoogle = !!(gLink && gLink.fields.guestId === f.userId);
  let viaFacebook = !viaGoogle && !!(fbLink && fbLink.fields.guestId === f.userId);
  if (!viaGoogle && !viaFacebook && claimedByUid) {
    if (wLower(user.fields.googleEmail)) viaGoogle = true;
    else if (wLower(user.fields.facebookEmail)) viaFacebook = true;
  }
  if (!viaGoogle && !viaFacebook) return { ok: false, reason: 'This sign-in is not linked to that wallet.' };

  let authEmail = '';
  try {
    const res = await identityToolkit(env, 'accounts:lookup', { localId: [uid] });
    const u = (res.users || [])[0];
    if (u && u.emailVerified !== false) authEmail = wLower(u.email);
  } catch (e) {
    return { ok: false, retry: true, reason: 'Could not verify sign-in: ' + e.message };
  }
  const storedEmail = wLower(viaGoogle ? user.fields.googleEmail : user.fields.facebookEmail);
  if (!authEmail || storedEmail !== authEmail) {
    return { ok: false, reason: 'This wallet is not verified for your sign-in. Sign out and back in, then try again.' };
  }
  return { ok: true, user };
}

// The authoritative price. Finds the catalogue package this order is for and
// insists the order's price equals the catalogue's own list price.
async function verifyWalletPrice(env, f, maxAgeMs = 30000) {
  const price = Number(f.price);
  if (!Number.isInteger(price) || price < 0) return { ok: false, reason: 'Invalid price.' };
  const changed = { ok: false, reason: 'The price of this item has changed. Please reopen it and try again.' };

  // maxAgeMs 0 = always re-read the catalogue, so the price compared is the one live right now.
  const games = await getGamesCached(env, maxAgeMs);
  let best = null;
  for (const g of games) {
    const gf = g.fields;
    if (wStr(gf.name) !== wStr(f.game) || wStr(gf.serverName) !== wStr(f.serverRegion)) continue;
    // Any provider code the order names must be this game's own.
    if (f.jcplaysProduct && wStr(f.jcplaysProduct) !== wStr(gf.jcplaysProduct)) continue;
    for (const p of (Array.isArray(gf.packages) ? gf.packages : [])) {
      if (!p || typeof p !== 'object' || wStr(p.amount) !== wStr(f.itemAmount)) continue;
      if (f.g2bulkGameCode && wStr(f.g2bulkGameCode) !== (wStr(p.g2bulkGame) || wStr(gf.g2bulkCode))) continue;
      if (f.g2bulkCatalogueName && wStr(f.g2bulkCatalogueName) !== wStr(p.g2bulk)) continue;
      if (f.jcplaysProductId && wStr(f.jcplaysProductId) !== wStr(p.jcplays)) continue;
      if (f.g2bulkVoucherProductId && wStr(f.g2bulkVoucherProductId) !== wStr(p.voucherId)) continue;
      const pp = Number(p.price) || 0;
      if (!best || pp < best.price) best = { price: pp, cost: Number(p.cost) || 0 };
    }
  }
  if (!best) return { ok: false, reason: 'This item is no longer available.' };

  // Voucher orders buy `quantity` codes in one call: total = unit price x quantity.
  const qty = f.g2bulkVoucherProductId ? Math.max(1, Math.min(MAX_VOUCHER_QTY, parseInt(f.quantity, 10) || 1))
    : ((f.g2bulkGameCode && f.g2bulkCatalogueName) || f.jcplaysProductId) ? Math.max(1, Math.min(MAX_GAME_QTY, parseInt(f.quantity, 10) || 1))
    : 1;
  const expected = best.price * qty;
  if (price !== expected) return changed;
  return { ok: true, price, cost: best.cost * qty };
}

// Everything that must be true BEFORE any provider is called.
async function gateWalletOrder(env, f, orderId) {
  const owner = await verifyWalletOwner(env, f);
  if (!owner.ok) return owner;
  const priced = await verifyWalletPrice(env, f, 5000); // sweeps check many orders per tick: <=5 s old is still live
  if (!priced.ok) return priced;
  const sec = await walletSecurityCheck(env, String(f.userId), orderId);
  if (!sec.ok) return sec;
  const balance = sec.balance - sec.reserved;
  if (balance < priced.price) return { ok: false, reason: 'Insufficient wallet balance.' };
  return { ok: true, chargeAmount: priced.price, cost: priced.cost };
}

// Step 5: the provider has accepted the order (status is now Processing /
// Success) - take the money. Idempotent through walletDebited + the order-doc
// updateTime precondition, and atomic on the balance.
async function chargeWalletAfterProvider(env, orderId, chargeAmount, cost, quiet = false) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const doc = await getDoc(env, `orders/${orderId}`);
    if (!doc) return;
    const f = doc.fields;
    if (f.walletDebited === true) return;
    if (f.status === 'Pending') return;                       // provider call didn't go through - retried next tick, nothing to charge
    if (f.status === 'Fail' && !f.walletRefunded) return;     // failed cleanly - customer was never charged
    const result = await commitWrites(env, [
      {
        update: {
          name: docName(env, `orders/${orderId}`),
          fields: {
            walletDebited: encodeValue(true),
            walletDebitedAmount: encodeValue(chargeAmount),
            walletDebitedAt: encodeValue(new Date()),
            walletChargeDue: encodeValue(false),
            cost: encodeValue(cost)
          }
        },
        updateMask: { fieldPaths: ['walletDebited', 'walletDebitedAmount', 'walletDebitedAt', 'walletChargeDue', 'cost'] },
        currentDocument: { updateTime: doc.updateTime }
      },
      walletIncrementWrite(env, `users/${f.userId}`, -chargeAmount)
    ]);
    if (!result.error) return;
  }
  // The provider accepted the order but we could not take the money.
  console.error('chargeWalletAfterProvider: debit failed for', orderId);
  if (quiet) return;   // reconcile retries run every tick - the admin was already alerted the first time
  try {
    await patchDoc(env, `orders/${orderId}`, { walletDebitFailed: true }, ['walletDebitFailed']);
    await sendRichAlert(env, {
      title: '🚨 Wallet debit FAILED',
      rows: [['🔖 Order', String(orderId)], ['💵 Amount', Number(chargeAmount).toLocaleString() + ' MMK']],
      note: "Provider accepted the order but the customer's wallet could not be charged. Charge it by hand in the admin panel.",
      html: `🚨 <b>Wallet debit FAILED</b>\n\nOrder <code>${orderId}</code> was accepted by the provider but the customer's wallet could not be charged (${Number(chargeAmount).toLocaleString()} MMK). Charge it by hand in the admin panel.`
    });
  } catch (e) { console.error('debit-failed alert error', e); }
}

// Every tick: finds wallet orders that were marked walletChargeDue but never debited (Worker crashed or
// timed out between the provider accepting the order and the debit) and charges the exact order price now.
// Pending = still being placed (leave it); Fail = never charged (just clear the flag).
async function reconcileWalletDebits(env) {
  let rows = [];
  try {
    rows = await runQueryPaginated(env, (limit) => ({
      from: [{ collectionId: 'orders' }],
      where: { fieldFilter: { field: { fieldPath: 'walletChargeDue' }, op: 'EQUAL', value: { booleanValue: true } } },
      orderBy: [{ field: { fieldPath: '__name__' }, direction: 'ASCENDING' }],
      limit
    }), 'orders', 'reconcileWalletDebits', 100);
  } catch (e) { console.error('reconcileWalletDebits query failed', e); return; }
  for (const { id, fields: f } of rows) {
    try {
      if (f.walletDebited === true) { await patchDoc(env, `orders/${id}`, { walletChargeDue: false }, ['walletChargeDue']); continue; }
      if (f.status === 'Pending') continue;
      if (f.status === 'Fail') { await patchDoc(env, `orders/${id}`, { walletChargeDue: false }, ['walletChargeDue']); continue; }
      const amount = Math.round(Number(f.price));
      if (!f.userId || !(amount > 0)) continue;
      await chargeWalletAfterProvider(env, id, amount, Number(f.cost) || 0, f.walletDebitFailed === true);
    } catch (e) { console.error('reconcileWalletDebits error for', id, e); }
  }
}

// One-time helper (POST /admin-backfill-google-email?offset=0). Wallet orders
// prove ownership through users/{id}.googleEmail; older accounts may not have
// it yet. This copies the REAL Firebase Auth e-mail of each linked Google
// account onto its users doc where missing. Processes a small batch per call
// (Workers cap subrequests) - call again with the returned nextOffset until
// done:true. Auth: X-Sync-Secret header (TELEGRAM_WEBHOOK_SECRET) or a full-admin Bearer token.
async function handleBackfillGoogleEmail(request, env, url) {
  const who = await authorizeAdminSync(request, env, url);
  if (!who) return corsJsonAdmin({ ok: false, error: 'Unauthorized' }, 401);
  const offset = Math.max(0, parseInt(url.searchParams.get('offset') || '0', 10) || 0);
  const BATCH = 12;
  const links = (await queryAllDocs(env, 'googleAccounts', 5000)).sort((a, b) => (a.id < b.id ? -1 : 1));
  const slice = links.slice(offset, offset + BATCH);
  const out = { ok: true, total: links.length, updated: 0, skipped: 0, errors: [] };
  for (const l of slice) {
    try {
      const gid = l.fields.guestId;
      const u = gid ? await getDoc(env, `users/${gid}`) : null;
      if (!u || u.fields.googleEmail) { out.skipped++; continue; }
      const res = await identityToolkit(env, 'accounts:lookup', { localId: [l.id] });
      const email = wLower(((res.users || [])[0] || {}).email);
      if (!email) { out.skipped++; continue; }
      await patchDoc(env, `users/${gid}`, { googleEmail: email }, ['googleEmail']);
      out.updated++;
    } catch (e) { out.errors.push(`${l.id}: ${e.message}`); }
  }
  out.nextOffset = offset + BATCH;
  out.done = out.nextOffset >= links.length;
  return corsJsonAdmin(out);
}

// Atomic "I've got this one" marker so two overlapping cron sweeps (or a
// sweep racing an admin panel action) can't both start placing the same
// order. Fails harmlessly if the doc changed since we last read it.
async function claimOrderForFulfillment(env, orderId, updateTime) {
  const result = await commitWrites(env, [{
    update: {
      name: docName(env, `orders/${orderId}`),
      fields: { walletFulfillClaimedAt: { timestampValue: new Date().toISOString() } }
    },
    updateMask: { fieldPaths: ['walletFulfillClaimedAt'] },
    currentDocument: { updateTime }
  }]);
  return !result.error;
}

async function recordFulfillFailure(env, orderId, priorAttempts, message) {
  const attempts = priorAttempts + 1;
  console.error(`Wallet order ${orderId} fulfill attempt ${attempts} failed: ${message}`);
  if (attempts >= MAX_WALLET_FULFILL_ATTEMPTS) {
    await finalizeWalletOrderFailure(env, orderId, `Auto-fulfill failed after ${attempts} attempts: ${message}`, { walletFulfillAttempts: attempts });
  } else {
    // Left as "Pending" on purpose - queryPending will pick it up again on
    // the next cron tick and retry, which self-heals from transient errors
    // (network blip, G2Bulk momentarily out of balance, etc). The claim
    // marker from claimOrderForFulfillment does NOT block this retry since
    // the next tick only checks status === 'Pending', not the claim field.
    await patchDoc(env, `orders/${orderId}`, { walletFulfillAttempts: attempts }, ['walletFulfillAttempts']);
  }
}

// Marks a wallet-paid order Fail AND refunds the customer's wallet in the
// same atomic commit, so there's no window where the order reads "Fail"
// with the money still gone. Idempotent via the walletRefunded flag - safe
// to call more than once for the same order (e.g. a G2Bulk webhook retry
// racing this Worker's own cron sweep).
async function finalizeWalletOrderFailure(env, orderId, statusNote, extraOrderFields = {}) {
  const doc = await getDoc(env, `orders/${orderId}`);
  if (!doc) return;
  if (doc.fields.status === 'Fail' && doc.fields.walletRefunded) return; // already handled

  const orderFieldsEncoded = {
    status: { stringValue: 'Fail' },
    statusNote: { stringValue: statusNote }
  };
  for (const k in extraOrderFields) orderFieldsEncoded[k] = encodeValue(extraOrderFields[k]);
  const orderFieldPaths = ['status', 'statusNote', ...Object.keys(extraOrderFields)];

  // walletFlow 2 orders are charged only AFTER the provider accepts them, so
  // a failure before that point has nothing to refund (walletDebited unset).
  const eligibleForRefund = doc.fields.paidFromWallet === true
    && walletWasCharged(doc.fields, env, doc.createTime)
    && !doc.fields.walletRefunded
    && doc.fields.userId
    && typeof doc.fields.price === 'number';

  if (!eligibleForRefund) {
    await patchDoc(env, `orders/${orderId}`, { status: 'Fail', statusNote, ...extraOrderFields }, orderFieldPaths);
    await notifyOrderStatus(env, orderId, 'Fail');
    return;
  }

  const userPath = `users/${doc.fields.userId}`;
  const refundAmount = Math.round(Number(doc.fields.walletDebitedAmount || doc.fields.price));

  orderFieldsEncoded.walletRefunded = { booleanValue: true };
  orderFieldsEncoded.refundedAt = { timestampValue: new Date().toISOString() };
  orderFieldPaths.push('walletRefunded', 'refundedAt');

  const result = await commitWrites(env, [
    {
      update: { name: docName(env, `orders/${orderId}`), fields: orderFieldsEncoded },
      updateMask: { fieldPaths: orderFieldPaths },
      currentDocument: { updateTime: doc.updateTime } // race guard against a double refund
    },
    walletIncrementWrite(env, userPath, refundAmount)
  ]);
  if (result.error) {
    // Lost the race (doc changed since we read it, e.g. already refunded by
    // another path a moment ago) - don't retry blindly, next call will
    // re-read fresh state and see walletRefunded is already true.
    console.error(`finalizeWalletOrderFailure: commit failed for ${orderId}`, JSON.stringify(result.error));
    return;
  }
  await notifyOrderStatus(env, orderId, 'Fail');
  await notifyAdminAutoRefund(env, orderId, doc.fields, statusNote, refundAmount);
}

// Pings the admin Telegram chat whenever finalizeWalletOrderFailure actually
// refunds a customer's wallet - this branch only runs after auto-fulfill has
// already exhausted MAX_WALLET_FULFILL_ATTEMPTS retries, so it's worth an
// admin's attention (provider outage, bad game config, low provider
// balance, etc). Fire-and-forget: a Telegram hiccup here must never block
// or unwind the refund itself, which is why this is called after the
// commit above, not folded into it.
async function notifyAdminAutoRefund(env, orderId, fields, statusNote, amount) {
  try {
    const text = `⚠️ <b>Auto-Refund Issued</b>\n\n`
      + `Order: <code>${orderId}</code>\n`
      + `Game: ${fields.game || '-'}\n`
      + `User: <code>${fields.userId || '-'}</code>\n`
      + `Amount: ${Number(amount || 0).toLocaleString()} MMK\n`
      + `Reason: ${statusNote}\n\n`
      + `Wallet was auto-refunded after repeated fulfillment failures. Check the provider (balance/API status) before more orders hit the same wall.`;
    await sendRichAlert(env, {
      title: '⚠️ Auto-Refund Issued',
      rows: [
        ['🔖 Order', String(orderId)],
        ['🎮 Game', String(fields.game || '-')],
        ['👤 User', String(fields.userId || '-')],
        ['💵 Amount', Number(amount || 0).toLocaleString() + ' MMK'],
        ['📝 Reason', String(statusNote)]
      ],
      note: 'Wallet was auto-refunded after repeated fulfillment failures. Check the provider (balance/API status) before more orders hit the same wall.',
      html: text
    });
  } catch (err) {
    console.error('notifyAdminAutoRefund error', orderId, err);
  }
}

// Matches G2Bulk's documented POST /v1/games/:code/order (api.g2bulk.com/docs
// #order): catalogue_name/player_id/server_id/charname/remark/callback_url in
// the body, X-API-Key + optional X-Idempotency-Key (must be a 36-char UUID -
// crypto.randomUUID() already produces that format) as headers. Response is
// flat - { success, order_id, status: "PENDING", ... } at the top level, no
// "order" wrapper (confirmed against G2Bulk's docs and mirrored from
// admin.html's placeG2BulkOrder); the order later resolves via the
// callback_url webhook (handled by the separate g2bulk-function Worker), not
// by anything in this function.
//
// Mirrors admin.html's placeG2BulkOrder() exactly, including reading
// webhookUrl/webhookSecret from the same settings/g2bulk Firestore doc the
// G2Bulk Settings modal writes to — that stays the single place to configure
// it, whether an order is placed from here or from the admin panel.
// G2Bulk's game top-up ("SMM") endpoint only ever accepts quantity=1 per
// call - there's no quantity param on it (unlike the voucher/giftcard
// purchase endpoint used by fulfillG2BulkVoucherOrder below, which does
// take one). So a "60 UC x 5" order is placed here as 5 separate G2Bulk
// order calls, one per unit, each tagged with its own remark suffix
// (`#1`, `#2`, ...) so the webhook (g2bulk-function Worker) can tell which
// unit a given callback belongs to and update the right slot below.
//
// Progress is saved to orders/{id}.g2bulkSubOrders after every unit so a
// retry (recordFulfillFailure leaves the order "Pending" on transient
// failures) resumes from the first not-yet-placed unit instead of
// re-placing - and re-paying G2Bulk's balance for - units that already
// went through.
// The g2bulk-function webhook Worker can record a unit's COMPLETED/FAILED result
// into orders/{id}.g2bulkSubOrders while THIS function is still placing later units
// (instant top-ups finish in seconds). Writing our older local subOrders array back
// as-is would erase those results and strand the order in "Processing". So the
// read-merge-write is one optimistic-concurrency commit: the write carries the
// updateTime of the doc we merged from as a precondition, and if the webhook wrote
// in between, the commit is rejected and we re-read + re-merge (same pattern as
// recordSubOrderResult in the webhook Worker). buildFields({done, terminal}) returns
// the plain fields to write; `terminal` = the webhook already finished the order.
async function writeSubOrdersMerged(env, orderId, subOrders, buildFields) {
  for (let attempt = 0; attempt < 6; attempt++) {
    const fresh = await getDoc(env, `orders/${orderId}`);
    if (!fresh) break;
    const freshSubs = Array.isArray(fresh.fields.g2bulkSubOrders) ? fresh.fields.g2bulkSubOrders : [];
    for (const sub of subOrders) {
      const f = freshSubs.find(x => x && x.index === sub.index);
      if (f && f.result && !sub.result) sub.result = f.result;
    }
    const info = {
      done: subOrders.filter(s => s.result).length,
      terminal: fresh.fields.status === 'Success' || fresh.fields.status === 'Fail'
    };
    const fields = buildFields(info);
    const encoded = {};
    for (const k in fields) encoded[k] = encodeValue(fields[k]);
    const result = await commitWrites(env, [{
      update: { name: docName(env, `orders/${orderId}`), fields: encoded },
      updateMask: { fieldPaths: Object.keys(encoded) },
      currentDocument: { updateTime: fresh.updateTime }
    }]);
    if (!result.error) return info;
    await new Promise(r => setTimeout(r, 150 + Math.random() * 250)); // webhook won the race - re-read and re-merge
  }
  // Contention/permission trouble that never cleared: fall back to a plain write
  // (the pre-merge behaviour) rather than dropping the progress we just made.
  console.error('writeSubOrdersMerged: gave up after retries, writing without precondition for', orderId);
  const info = { done: subOrders.filter(s => s.result).length, terminal: false };
  const fields = buildFields(info);
  await patchDoc(env, `orders/${orderId}`, fields, Object.keys(fields));
  return info;
}

// Some units of a multi-unit G2Bulk order were bought but a later unit kept failing. The wallet has not been
// charged yet (provider first, wallet second), so: shrink the order to the units that really went through,
// bill only those, keep it Processing so the normal status checks finish it, and tell the admin.
async function settlePartialG2BulkOrder(env, orderId, fields, subOrders, quantity, reason, attempts) {
  const placedSubs = subOrders.filter(sb => sb.g2bulkOrderId);
  const placed = placedSubs.length;
  const fullPrice = Number(fields.price) || 0;
  const fullCost = Number(fields.cost) || 0;
  const chargeAmount = Math.round(fullPrice * placed / quantity);
  const cost = Math.round(fullCost * placed / quantity);
  const done = placedSubs.filter(sb => sb.result).length;
  await writeSubOrdersMerged(env, orderId, placedSubs, () => ({
    quantity: placed,
    price: chargeAmount,
    cost,
    requestedQuantity: quantity,
    g2bulkSubOrders: placedSubs,
    g2bulkSubOrdersTotal: placed,
    g2bulkSubOrdersDone: done,
    g2bulkOrderId: placedSubs[0].g2bulkOrderId || null,
    g2bulkStatus: placedSubs[0].status || 'PENDING',
    status: 'Processing',
    statusNote: `Partial: ${placed} of ${quantity} units were delivered, the rest could not be placed. The customer is charged for ${placed} only.`,
    walletFulfillAttempts: attempts
  }));
  try {
    await sendRichAlert(env, {
      title: '⚠️ Partial order',
      rows: [['🔖 Order', String(orderId)], ['📦 Units placed', `${placed} / ${quantity}`], ['💵 Charged', Number(chargeAmount).toLocaleString() + ' MMK']],
      note: reason,
      html: `⚠️ <b>Partial order</b>\n\nOrder <code>${orderId}</code>: ${placed} of ${quantity} units were placed at G2Bulk, the rest failed (${String(reason).replace(/[<>&]/g, '')}).\nThe customer is charged ${Number(chargeAmount).toLocaleString()} MMK for the ${placed} delivered unit(s) only.`
    });
  } catch (e) { console.error('partial order alert failed', e); }
  return { partial: true, chargeAmount, cost };
}

// G2Bulk docs: the game / voucher purchase endpoints do not promise to reject an order the balance cannot cover
// (SMM `add` does answer "Insufficient balance"), and a 5-unit order is placed as 5 separate calls. So the LIVE G2Bulk
// balance (getMe / action=balance, in USD) is checked BEFORE the first unit is placed: all units or none.
// requiredMmk is the order price (MMK) for the units still to place - the same conservative figure the admin
// Confirm button already uses (price >= cost). Unknown balance (API hiccup) = go ahead, the real call is the check.
// Returns true when it is safe to place; false after it has recorded a retry (order stays Pending, nothing was bought).
async function g2bulkBalanceGate(env, orderId, fields, g2bulk, requiredMmk, attempts) {
  let info = null;
  try { info = await buildBalanceInfo(g2bulk, requiredMmk); } catch (e) { return true; }
  if (!info || !info.insufficient) return true;
  const need = Math.round(Number(requiredMmk) || 0);
  const have = Math.round(info.mmkEquivalent);
  const msg = `G2Bulk balance too low: ${info.balanceUsd.toFixed(2)} USD (~${have.toLocaleString()} MMK), need ~${need.toLocaleString()} MMK. Nothing was placed.`;
  if (attempts === 0) { // alert the admin once per order, not on every retry
    try {
      await sendRichAlert(env, {
        title: '⚠️ G2Bulk balance too low',
        rows: [['🔖 Order', String(orderId)], ['💰 Needed', `~${need.toLocaleString()} MMK`], ['🏦 G2Bulk', `${info.balanceUsd.toFixed(2)} USD (~${have.toLocaleString()} MMK)`]],
        note: 'Order NOT placed (no partial buy). Top up G2Bulk - it retries automatically; the customer is not charged if it still fails.',
        html: `⚠️ <b>G2Bulk balance too low</b>\n\nOrder <code>${orderId}</code> needs ~${need.toLocaleString()} MMK but G2Bulk has ${info.balanceUsd.toFixed(2)} USD (~${have.toLocaleString()} MMK).\nNothing was placed. Top up G2Bulk - the order retries automatically; the customer is not charged if it still fails.`
      });
    } catch (e) { console.error('g2bulk balance alert failed', e); }
  }
  await recordFulfillFailure(env, orderId, attempts, msg);
  return false;
}

async function fulfillG2BulkOrder(env, orderId, fields, g2bulk) {
  if (!g2bulk.apiKey) return; // not configured yet - leave Pending for the admin to handle
  if (g2bulk.enabled === false) return; // explicitly turned off in the G2Bulk Settings modal

  const attempts = Number(fields.walletFulfillAttempts || 0);
  const quantity = Math.max(1, Number(fields.quantity) || 1);

  const existing = Array.isArray(fields.g2bulkSubOrders) ? fields.g2bulkSubOrders : [];
  const subOrders = [];
  for (let i = 1; i <= quantity; i++) {
    subOrders.push(existing.find(s => s && s.index === i) || { index: i });
  }

  const callbackUrl = g2bulk.webhookUrl
    ? `${g2bulk.webhookUrl}?secret=${encodeURIComponent(g2bulk.webhookSecret || '')}`
    : undefined;

  // All units or none: make sure G2Bulk can pay for every unit that is still to be placed.
  const unitsLeft = subOrders.filter(sb => !sb.g2bulkOrderId).length;
  if (unitsLeft > 0 && !(await g2bulkBalanceGate(env, orderId, fields, g2bulk, (Number(fields.price) || 0) * unitsLeft / quantity, attempts))) return;

  // Create AND save every unit's idempotency key BEFORE any G2Bulk call. If the Worker is
  // killed right after G2Bulk accepts a unit, the retry then reuses the same key instead of
  // generating a new one and buying that unit twice.
  let keysAdded = false;
  for (const sub of subOrders) {
    if (sub.g2bulkOrderId) continue;
    if (!sub.idempotencyKey || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(sub.idempotencyKey)) {
      sub.idempotencyKey = crypto.randomUUID();
      keysAdded = true;
    }
  }
  if (keysAdded) await writeSubOrdersMerged(env, orderId, subOrders, () => ({ quantity, g2bulkSubOrders: subOrders }));

  for (const sub of subOrders) {
    if (sub.g2bulkOrderId) continue; // already placed successfully on a prior attempt

    // Deterministic per-unit key (kept once generated) so re-sending THIS
    // same unit on retry reuses the same idempotency key, rather than
    // risking G2Bulk accepting - and charging for - it twice.
    // Docs: must be a 36-character UUID. Replace any old "<orderId>-u<n>-<hex>" key
    // left by an earlier attempt (that format isn't a UUID, so nothing was placed with it).
    // (idempotencyKey was generated and saved above, before the loop)

    let data;
    try {
      const res = await fetch(`https://api.g2bulk.com/v1/games/${encodeURIComponent(fields.g2bulkGameCode)}/order`, {
        method: 'POST',
        headers: { 'X-API-Key': g2bulk.apiKey, 'X-Idempotency-Key': sub.idempotencyKey, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          catalogue_name: fields.g2bulkCatalogueName,
          player_id: fields.playerId,
          server_id: fields.serverId || undefined,
          charname: fields.charName || fields.g2bulkCharname || undefined,
          remark: `PCA Game Store order ${orderId}#${sub.index}`,
          callback_url: callbackUrl
        })
      });
      data = await res.json();
      if (!res.ok || data.success === false) throw new Error(data.message || data.error || (data.detail && data.detail.message) || (typeof data.detail === 'string' ? data.detail : '') || data.msg || ('G2Bulk rejected the order (HTTP ' + res.status + ')'));
    } catch (err) {
      // Persist whatever units DID get placed before this failure, so the
      // next retry (below) resumes instead of restarting from unit 1.
      await writeSubOrdersMerged(env, orderId, subOrders, () => ({ quantity, g2bulkSubOrders: subOrders }));
      // Out of retries but some units are already bought at G2Bulk: settle for the units that really went
      // through (the customer pays for those only) instead of failing the whole order for free.
      if (attempts + 1 >= MAX_WALLET_FULFILL_ATTEMPTS && subOrders.some(sb => sb.g2bulkOrderId)) {
        return await settlePartialG2BulkOrder(env, orderId, fields, subOrders, quantity, `G2Bulk (unit ${sub.index}/${quantity}): ${err.message}`, attempts + 1);
      }
      await recordFulfillFailure(env, orderId, attempts, `G2Bulk (unit ${sub.index}/${quantity}): ${err.message}`);
      return;
    }

    sub.g2bulkOrderId = data.order_id ?? data.order?.order_id ?? null;
    sub.status = data.status || data.order?.status || 'PENDING';
    // G2Bulk top-ups usually answer COMPLETED straight away - remember it so the order can finish without another status call.
    if (String(sub.status).toUpperCase() === 'COMPLETED') sub.result = 'COMPLETED';
  }

  await writeSubOrdersMerged(env, orderId, subOrders, ({ done, terminal }) => {
    const finalPatch = {
      quantity,
      g2bulkSubOrders: subOrders,
      g2bulkSubOrdersTotal: quantity,
      g2bulkSubOrdersDone: done,
      // Kept for back-compat with anything still reading a single id/status
      // (e.g. an order detail view) - reflects unit #1.
      g2bulkOrderId: subOrders[0].g2bulkOrderId || null
    };
    // If the webhook already finished the whole order (every unit reported back before
    // we got here), don't drag it back to "Processing" or overwrite its g2bulkStatus.
    if (!terminal) { finalPatch.status = 'Processing'; finalPatch.g2bulkStatus = subOrders[0].status || 'PENDING'; }
    return finalPatch;
  });
}

// Voucher/giftcard purchase — different endpoint from the game top-up flow
// above (POST /v1/products/:id/purchase). Comes back COMPLETED immediately
// with codes attached, or PENDING with a poll_url to check a few seconds
// later. There's no webhook for this side of the G2Bulk API, so
// pollPendingVoucherOrders() (run every cron tick, see runCronSweep) is
// what eventually flips a still-PENDING voucher order to Success/Fail
// server-side, even with the admin panel closed. Mirrors admin.html's
// placeG2BulkVoucherOrder() exactly.
async function fulfillG2BulkVoucherOrder(env, orderId, fields, g2bulk) {
  if (!g2bulk.apiKey) return; // not configured yet - leave Pending for the admin to handle
  if (g2bulk.enabled === false) return; // explicitly turned off in the G2Bulk Settings modal

  const attempts = Number(fields.walletFulfillAttempts || 0);
  // The package this order was placed for has no G2Bulk product linked
  // (admin.html's pkg-voucher-id was never set) - hitting the purchase
  // endpoint with a "null" product id just burns all 5 retries on a
  // guaranteed-forever G2Bulk error. Fail fast with a clear reason instead
  // so the admin sees exactly what to fix (link the package) rather than a
  // generic G2Bulk error message after several minutes of retries.
  if (!fields.g2bulkVoucherProductId) {
    await finalizeWalletOrderFailure(env, orderId, 'This package has no G2Bulk product linked (pkg-voucher-id missing) - link it in the game editor.', { walletFulfillAttempts: attempts + 1 });
    return;
  }
  const voucherQty = Math.max(1, Number(fields.quantity) || Number(fields.voucherQuantity) || 1);
  // G2Bulk docs: re-read the single product right before buying. If we can see
  // there are fewer codes in stock than ordered, fail now (nothing was bought,
  // wallet orders are not charged) instead of sending a purchase that will bounce.
  // Any problem reading the product is ignored - the purchase call is the real check.
  try {
    const pres = await fetch(`https://api.g2bulk.com/v1/products/${encodeURIComponent(fields.g2bulkVoucherProductId)}`, { headers: { 'X-API-Key': g2bulk.apiKey } });
    if (pres.ok) {
      const pj = await pres.json().catch(() => ({}));
      const prod = (pj && pj.product) || pj || {};
      const stock = Number(prod.stock);
      if (prod.stock !== undefined && prod.stock !== null && Number.isFinite(stock) && stock < voucherQty) {
        await finalizeWalletOrderFailure(env, orderId, `Out of stock at G2Bulk (ordered ${voucherQty}, available ${stock}).`, { walletFulfillAttempts: attempts + 1 });
        return;
      }
    }
  } catch (e) { console.error('voucher stock pre-check skipped', e && e.message); }

  if (!(await g2bulkBalanceGate(env, orderId, fields, g2bulk, Number(fields.price) || 0, attempts))) return;

  const idempotencyKey = fields.g2bulkVoucherIdempotencyKey || crypto.randomUUID();
  if (!fields.g2bulkVoucherIdempotencyKey) {
    await patchDoc(env, `orders/${orderId}`, { g2bulkVoucherIdempotencyKey: idempotencyKey }, ['g2bulkVoucherIdempotencyKey']);
  }

  let data;
  try {
    const res = await fetch(`https://api.g2bulk.com/v1/products/${encodeURIComponent(fields.g2bulkVoucherProductId)}/purchase`, {
      method: 'POST',
      headers: { 'X-API-Key': g2bulk.apiKey, 'X-Idempotency-Key': idempotencyKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ quantity: voucherQty })
    });
    data = await res.json();
    if (!res.ok || data.success === false) throw new Error(data.message || data.error || (data.detail && data.detail.message) || (typeof data.detail === 'string' ? data.detail : '') || data.msg || ('G2Bulk rejected the order (HTTP ' + res.status + ')'));
  } catch (err) {
    await recordFulfillFailure(env, orderId, attempts, 'G2Bulk voucher: ' + err.message);
    return;
  }

  if (data.status === 'COMPLETED') {
    await patchDoc(env, `orders/${orderId}`, {
      status: 'Success',
      confirmedAt: new Date(),
      g2bulkVoucherOrderId: data.order_id || null,
      deliveredCodes: data.delivery_items || []
    }, ['status', 'confirmedAt', 'g2bulkVoucherOrderId', 'deliveredCodes']);
    await notifyOrderStatus(env, orderId, 'Success');
    return;
  }

  // PENDING - save the poll_url; pollPendingVoucherOrders() below checks it
  // every cron tick (~every 1 min) until G2Bulk finishes preparing the codes.
  await patchDoc(env, `orders/${orderId}`, {
    status: 'Processing',
    g2bulkVoucherOrderId: data.order_id || null,
    g2bulkVoucherPollUrl: data.poll_url || null,
    g2bulkStatus: 'PENDING'
  }, ['status', 'g2bulkVoucherOrderId', 'g2bulkVoucherPollUrl', 'g2bulkStatus']);
}

// Queries orders that are sitting in "Processing" with a saved voucher
// poll_url - i.e. G2Bulk accepted the purchase but hadn't prepared the
// codes yet. Needed because, unlike the game top-up endpoint, G2Bulk's
// voucher/giftcard purchase has no webhook - polling is the only way to
// ever find out it finished, and this Worker is the only thing that polls
// when the admin panel isn't open.
// Pages through every order stuck like this (see runQueryPaginated) instead
// of stopping at one page — with no filter and no orderBy on this, Firestore
// returns docs in a stable document-name order, so a single-page `limit`
// here would keep re-polling the exact same subset every tick forever and
// leave any order past that page permanently un-polled once the backlog
// grew past one page.
async function queryProcessingVoucherOrders(env) {
  return runQueryPaginated(env, (limit) => ({
    from: [{ collectionId: 'orders' }],
    where: {
      compositeFilter: {
        op: 'AND',
        filters: [
          { fieldFilter: { field: { fieldPath: 'status' }, op: 'EQUAL', value: { stringValue: 'Processing' } } },
          { unaryFilter: { field: { fieldPath: 'g2bulkVoucherPollUrl' }, op: 'IS_NOT_NULL' } }
        ]
      }
    },
    orderBy: [
      { field: { fieldPath: 'g2bulkVoucherPollUrl' }, direction: 'ASCENDING' },
      { field: { fieldPath: '__name__' }, direction: 'ASCENDING' }
    ],
    limit
  }), 'orders', 'queryProcessingVoucherOrders', 1000);
}

// Checks one PENDING voucher order's poll_url once. Per G2Bulk's /delivery
// endpoint docs the HTTP status code itself carries the meaning: 200 ready,
// 202 still processing, 410 failed+refunded. Mirrors admin.html's
// checkG2BulkVoucherDeliveryStatus().
async function checkVoucherDeliveryStatus(env, orderId, pollUrl, g2bulk) {
  try {
    const url = new URL(pollUrl, 'https://api.g2bulk.com').href;
    if (new URL(url).origin !== 'https://api.g2bulk.com') { console.error('refused foreign poll url', orderId); return; }
    const res = await fetch(url, { headers: { 'X-API-Key': g2bulk.apiKey } });
    if (res.status === 200) {
      const data = await res.json().catch(() => ({}));
      await patchDoc(env, `orders/${orderId}`, {
        status: 'Success',
        confirmedAt: new Date(),
        deliveredCodes: data.delivery_items || []
      }, ['status', 'confirmedAt', 'deliveredCodes']);
      await notifyOrderStatus(env, orderId, 'Success');
    } else if (res.status === 410) {
      await finalizeWalletOrderFailure(env, orderId, 'G2Bulk voucher order failed/refunded.', { g2bulkStatus: 'REFUNDED' });
    } else if (res.status === 401) {
      return 'AUTH_FAILED';   // docs: never loop on 401 (repeated auth failures can permanently ban the IP)
    } else if (res.status === 429 || res.status >= 500) {
      return 'BACKOFF';       // docs: back off on 429/5xx
    }
    // 202/404/anything else -> still processing or not ready yet; leave as
    // Processing, the next cron tick (~1 min later) will check again.
  } catch (err) {
    console.error('checkVoucherDeliveryStatus error', orderId, err);
  }
}

// Called once per cron tick (see runCronSweep). This is the piece that was
// completely missing before: without it, any voucher order that came back
// PENDING from G2Bulk had nothing left to ever re-check it once the initial
// purchase call returned - it just sat in "Processing" forever unless an
// admin happened to have the admin panel open (which polls for ~20s after
// clicking Auto-Fulfill) or manually pressed "Check Status".
async function pollPendingVoucherOrders(env) {
  const g2bulkDoc = await getDoc(env, 'settings/g2bulk');
  const g2bulk = (g2bulkDoc && g2bulkDoc.fields) || {};
  if (!g2bulk.apiKey) return;
  // After a 401 the key is bad: pause polling for 10 min instead of failing
  // once per stuck order on every 1-minute cron tick.
  const guardDoc = await getDoc(env, 'settings/g2bulkPollGuard');
  if (guardDoc && Number(guardDoc.fields.until) > Date.now()) return;
  const stuck = await queryProcessingVoucherOrders(env);
  for (const d of stuck) {
    const r = await checkVoucherDeliveryStatus(env, d.id, d.fields.g2bulkVoucherPollUrl, g2bulk);
    if (r === 'AUTH_FAILED') {
      await patchDoc(env, 'settings/g2bulkPollGuard', { until: Date.now() + 10 * 60 * 1000 }, ['until']);
      console.error('G2Bulk delivery poll got 401 - pausing voucher polling for 10 minutes');
      break;
    }
    if (r === 'BACKOFF') break;
  }
}

// ---------------------------------------------------------------------------
// JCPlays
// ---------------------------------------------------------------------------
// One createorder call = one unit (qty > 1 is SmileCode-only at JCPlays). Every unit has its own
// order_request_id, saved on the order BEFORE the call, so sending it again never buys twice.
// Unit states: new -> done | pending (unconfirmed, checked with /queryorder) | failed (nothing bought).
// admin.html's placeJCPlaysOrder must build the SAME ids and params.
const JCPLAYS_POLL_CAP = 3;                  // unconfirmed orders checked per cron tick
const JCPLAYS_STUCK_MS = 30 * 60 * 1000;     // alert the admin once if still unconfirmed after this

async function jcplaysCall(env, jcplays, endpointPath, extraParams) {
  try {
    const res = await fetch(jcplaysProxyUrl(env, jcplays), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        endpointPath, extraParams,
        uid: jcplays.uid, email: jcplays.email, mKey: jcplays.mKey,
        baseUrl: jcplays.baseUrl || 'https://jcplays.com/smilecoin/api'
      }),
      signal: AbortSignal.timeout(25000)
    });
    const data = await res.json();
    if (!data || data.error) return { status: 0, message: String((data && data.error) || 'empty response'), data };
    return { status: Number(data.status) || 0, message: String(data.message || ''), data };
  } catch (err) {
    return { status: 0, message: String((err && err.message) || err), data: null };
  }
}

function jcplaysCodes(data) {
  const d = data || {};
  const list = Array.isArray(d.codes) ? d.codes : (d.data && Array.isArray(d.data.codes) ? d.data.codes : []);
  const codes = list.filter(Boolean).map(String);
  if (codes.length) return codes;
  const one = d.info || (d.data && d.data.info) || d.code || d.pin || d.serial || d.voucher_code || d.card_code || '';
  return one ? [String(one)] : [];
}

// Moves one unit forward. allowCreate=false is never needed: a unit JCPlays has no record of (404) is sent again with the same id.
async function runJCPlaysUnit(env, jcplays, fields, unit) {
  const create = () => jcplaysCall(env, jcplays, 'createorder', {
    product: fields.jcplaysProduct,
    productid: fields.jcplaysProductId,
    order_request_id: unit.requestId,
    ...(fields.playerId ? { userid: fields.playerId } : {}),
    ...(fields.serverId ? { zoneid: fields.serverId } : {})
  });
  let r, rejected;
  if (unit.status === 'pending') {
    r = await jcplaysCall(env, jcplays, 'queryorder', { order_request_id: unit.requestId });
    rejected = r.status === 502 || r.status === 400;
    if (r.status === 404) { r = await create(); rejected = [400, 401, 403, 404, 502].includes(r.status); }
  } else {
    r = await create();
    rejected = [400, 401, 403, 404, 502].includes(r.status);
  }
  unit.note = r.message.slice(0, 200);
  if (r.status === 200) {
    unit.status = 'done';
    unit.codes = jcplaysCodes(r.data);
    unit.orderId = (r.data && r.data.order_id) || '';
  } else {
    unit.status = rejected ? 'failed' : 'pending';
  }
  return r;
}

// Called for a new purchase (wallet sweep / Telegram Confirm) and again by the cron while units are pending.
// Returns { partial, chargeAmount, cost } when only part of the order could be bought.
async function fulfillJCPlaysOrder(env, orderId, fields, jcplays, opts = {}) {
  if (!jcplays.uid || !jcplays.email || !jcplays.mKey) return; // not configured yet - leave Pending
  if (jcplays.enabled === false) return;

  const quantity = Math.max(1, Math.min(MAX_GAME_QTY, Number(fields.quantity) || 1));
  const saved = Array.isArray(fields.jcplaysUnits) ? fields.jcplaysUnits : [];
  const units = [];
  for (let i = 1; i <= quantity; i++) {
    const u = { ...(saved.find(s => s && s.index === i) || { index: i, status: 'new', tries: 0 }) };
    if (!u.requestId) u.requestId = `${orderId}-u${i}` + (u.tries ? `-r${u.tries}` : '');
    units.push(u);
  }
  await patchDoc(env, `orders/${orderId}`, { jcplaysUnits: units }, ['jcplaysUnits']);

  let raw = '';
  let stop = units.some(u => u.status === 'failed');
  for (const u of units) {
    if (u.status === 'done' || u.status === 'failed') continue;
    if (stop && u.status === 'new') { u.status = 'failed'; u.note = 'not sent - an earlier unit was refused'; continue; }
    const r = await runJCPlaysUnit(env, jcplays, fields, u);
    if (r.data) raw = JSON.stringify(r.data).slice(0, 2000);
    if (u.status === 'failed') stop = true;
    await patchDoc(env, `orders/${orderId}`, { jcplaysUnits: units }, ['jcplaysUnits']);
  }

  const done = units.filter(u => u.status === 'done');
  const pending = units.filter(u => u.status === 'pending');
  const failed = units.filter(u => u.status === 'failed');
  const codes = done.flatMap(u => u.codes || []);
  const why = (failed.find(u => u.note && !u.note.startsWith('not sent')) || pending[0] || {}).note || 'unknown error';
  const result = {
    jcplaysUnits: units,
    jcplaysOrderId: done.length ? done.map(u => u.orderId).filter(Boolean).join(', ') : '',
    jcplaysRedeemCode: codes.join(', '),
    deliveredCodes: codes,
    ...(raw ? { jcplaysRedeemRaw: raw } : {})
  };

  if (pending.length) {
    await patchDoc(env, `orders/${orderId}`, { ...result, status: 'Processing', jcplaysPending: true,
      jcplaysPendingSince: fields.jcplaysPendingSince || new Date(), statusNote: `Waiting for JCPlays to confirm (${done.length}/${quantity} delivered).` },
      [...Object.keys(result), 'status', 'jcplaysPending', 'jcplaysPendingSince', 'statusNote']);
    return;
  }

  if (!failed.length) {
    await patchDoc(env, `orders/${orderId}`, { ...result, status: 'Success', confirmedAt: new Date(), jcplaysPending: false, statusNote: '' },
      [...Object.keys(result), 'status', 'confirmedAt', 'jcplaysPending', 'statusNote']);
    await notifyOrderStatus(env, orderId, 'Success');
    return;
  }

  if (!done.length) {
    // Nothing was bought. A refused request id keeps answering "refused", so the next try needs a new one.
    const reset = units.map(u => ({ index: u.index, status: 'new', tries: (Number(u.tries) || 0) + 1 }));
    await jcplaysAlert(env, orderId, '⚠️ JCPlays order refused', `${why}. Nothing was bought.`);
    if (!opts.polled) {
      await patchDoc(env, `orders/${orderId}`, { jcplaysUnits: reset, jcplaysPending: false, statusNote: 'JCPlays refused: ' + why }, ['jcplaysUnits', 'jcplaysPending', 'statusNote']);
      if (fields.paidFromWallet === true) await recordFulfillFailure(env, orderId, Number(fields.walletFulfillAttempts) || 0, 'JCPlays: ' + why);
    } else if (fields.paidFromWallet === true) {
      await finalizeWalletOrderFailure(env, orderId, 'JCPlays order failed: ' + why, { jcplaysPending: false });
    } else {
      // Paid by receipt: the admin decides (refund by hand or retry).
      await patchDoc(env, `orders/${orderId}`, { jcplaysUnits: reset, jcplaysPending: false, status: 'Pending', statusNote: 'JCPlays refused: ' + why }, ['jcplaysUnits', 'jcplaysPending', 'status', 'statusNote']);
    }
    return;
  }

  return await settlePartialJCPlaysOrder(env, orderId, fields, result, done.length, quantity, why);
}

// Some units were delivered and the rest were refused: bill the delivered ones only.
async function settlePartialJCPlaysOrder(env, orderId, fields, result, placed, quantity, reason) {
  const chargeAmount = Math.round((Number(fields.price) || 0) * placed / quantity);
  const patch = { ...result, status: 'Success', confirmedAt: new Date(), jcplaysPending: false,
    quantity: placed, requestedQuantity: quantity, price: chargeAmount,
    statusNote: `Partial: ${placed} of ${quantity} delivered. Charged for ${placed} only.` };
  let cost = 0;
  for (let attempt = 0; attempt < 3; attempt++) {
    const doc = await getDoc(env, `orders/${orderId}`);
    if (!doc) return;
    cost = Math.round((Number(doc.fields.cost) || Number(fields.cost) || 0) * placed / quantity);
    const charged = doc.fields.walletDebited === true ? Number(doc.fields.walletDebitedAmount) || 0 : 0;
    const refund = Math.max(0, charged - chargeAmount);
    const all = { ...patch, ...(cost ? { cost } : {}), ...(charged ? { walletDebitedAmount: charged - refund } : {}) };
    const enc = {};
    for (const k in all) enc[k] = encodeValue(all[k]);
    const writes = [{ update: { name: docName(env, `orders/${orderId}`), fields: enc }, updateMask: { fieldPaths: Object.keys(all) }, currentDocument: { updateTime: doc.updateTime } }];
    if (refund) writes.push(walletIncrementWrite(env, `users/${doc.fields.userId}`, refund)); // already charged in full: give back the difference
    const res = await commitWrites(env, writes);
    if (!res.error) {
      await jcplaysAlert(env, orderId, '⚠️ JCPlays partial order', `${placed}/${quantity} delivered, charged ${chargeAmount.toLocaleString()} MMK. ${reason}`);
      await notifyOrderStatus(env, orderId, 'Success');
      // Not debited yet (same run as the purchase): the caller charges this smaller amount.
      return { partial: true, chargeAmount, cost };
    }
  }
  console.error('settlePartialJCPlaysOrder: commit failed', orderId);
}

async function jcplaysAlert(env, orderId, title, note) {
  try {
    await sendRichAlert(env, {
      title,
      rows: [['🔖 Order', String(orderId)]],
      note,
      html: `<b>${esc(title)}</b>\n\nOrder <code>${esc(orderId)}</code>\n${esc(note)}`
    });
  } catch (e) { console.error('jcplays alert failed', e); }
}

// Every cron tick: finish orders JCPlays has not confirmed yet.
async function pollPendingJCPlaysOrders(env) {
  const rows = await runQueryPaginated(env, (limit) => ({
    from: [{ collectionId: 'orders' }],
    where: { fieldFilter: { field: { fieldPath: 'jcplaysPending' }, op: 'EQUAL', value: { booleanValue: true } } },
    orderBy: [{ field: { fieldPath: '__name__' }, direction: 'ASCENDING' }],
    limit
  }), 'orders', 'pollPendingJCPlaysOrders', 500);
  if (!rows.length) return;
  const jd = await getDoc(env, 'settings/jcplays');
  const jcplays = (jd && jd.fields) || {};
  const start = (Math.floor(Date.now() / 60000) * JCPLAYS_POLL_CAP) % rows.length;
  for (const d of rows.slice(start).concat(rows.slice(0, start)).slice(0, JCPLAYS_POLL_CAP)) {
    if (d.fields.status !== 'Processing') { // resolved by hand meanwhile
      await patchDoc(env, `orders/${d.id}`, { jcplaysPending: false }, ['jcplaysPending']);
      continue;
    }
    await fulfillJCPlaysOrder(env, d.id, d.fields, jcplays, { polled: true });
    const since = tsMs(d.fields.jcplaysPendingSince || 0);
    if (since && !d.fields.jcplaysStuckAlerted && Date.now() - since > JCPLAYS_STUCK_MS) {
      const now = await getDoc(env, `orders/${d.id}`);
      if (now && now.fields.jcplaysPending === true) {
        await patchDoc(env, `orders/${d.id}`, { jcplaysStuckAlerted: true }, ['jcplaysStuckAlerted']);
        await jcplaysAlert(env, d.id, '⏳ JCPlays still unconfirmed', 'Over 30 minutes. Check the JCPlays dashboard.');
      }
    }
  }
}

// Direct (game top-up) G2Bulk orders: the only completion signal used to be the G2Bulk webhook (a
// different Worker) or an open admin panel. This checks the same /games/order/status endpoint the
// admin panel uses. Only unambiguous results are applied here: every unit COMPLETED -> Success,
// every unit FAILED/REFUNDED -> Fail (+ wallet refund). Mixed results are left to the webhook/admin.
async function checkG2BulkDirectOrderOnce(env, orderId, fields, g2bulk) {
  try {
    const subs = Array.isArray(fields.g2bulkSubOrders) && fields.g2bulkSubOrders.length
      ? fields.g2bulkSubOrders : [{ index: 1, g2bulkOrderId: fields.g2bulkOrderId }];
    if (subs.some(sb => !sb || !sb.g2bulkOrderId)) return;
    const results = [];
    for (const sb of subs) {
      if (sb.result) { results.push(sb.result); continue; }
      const res = await fetch('https://api.g2bulk.com/v1/games/order/status', {
        method: 'POST',
        headers: { 'X-API-Key': g2bulk.apiKey, 'Content-Type': 'application/json' },
        body: JSON.stringify({ order_id: sb.g2bulkOrderId })
      });
      if (res.status === 401) return 'AUTH_FAILED';
      if (res.status === 429 || res.status >= 500) return 'BACKOFF';
      const data = await res.json().catch(() => ({}));
      const st = String((data.order && data.order.status) || data.status || '').toUpperCase();
      const refunded = (data.order && data.order.is_refunded === true) || data.is_refunded === true; // docs: game order status has is_refunded
      results.push(refunded ? 'FAILED' : st === 'COMPLETED' ? 'COMPLETED' : (st === 'FAILED' || st === 'REFUNDED') ? 'FAILED' : null);
    }
    if (results.every(r => r === 'COMPLETED')) {
      await patchDoc(env, `orders/${orderId}`, { status: 'Success', confirmedAt: new Date(), g2bulkStatus: 'COMPLETED', g2bulkSubOrdersDone: subs.length }, ['status', 'confirmedAt', 'g2bulkStatus', 'g2bulkSubOrdersDone']);
      await notifyOrderStatus(env, orderId, 'Success');
    } else if (results.every(r => r === 'FAILED')) {
      await finalizeWalletOrderFailure(env, orderId, 'G2Bulk order failed/refunded.', { g2bulkStatus: 'FAILED' });
    }
  } catch (err) { console.error('checkG2BulkDirectOrderOnce error', orderId, err); }
}

const G2BULK_DIRECT_POLL_CAP = 5; // direct orders checked per cron tick (subrequest budget)
async function pollPendingG2BulkDirectOrders(env) {
  const g2bulkDoc = await getDoc(env, 'settings/g2bulk');
  const g2bulk = (g2bulkDoc && g2bulkDoc.fields) || {};
  if (!g2bulk.apiKey) return;
  const guardDoc = await getDoc(env, 'settings/g2bulkPollGuard');
  if (guardDoc && Number(guardDoc.fields.until) > Date.now()) return;
  const rows = await runQueryPaginated(env, (limit) => ({
    from: [{ collectionId: 'orders' }],
    where: { fieldFilter: { field: { fieldPath: 'status' }, op: 'EQUAL', value: { stringValue: 'Processing' } } },
    orderBy: [{ field: { fieldPath: '__name__' }, direction: 'ASCENDING' }],
    limit
  }), 'orders', 'pollPendingG2BulkDirectOrders', 1000);
  const waiting = rows.filter(d => d.fields && d.fields.g2bulkOrderId && !d.fields.g2bulkVoucherPollUrl);
  // Rotate the starting point every tick so a few stuck orders can't keep the later ones from ever being checked.
  const start = waiting.length ? (Math.floor(Date.now() / 60000) * G2BULK_DIRECT_POLL_CAP) % waiting.length : 0;
  const direct = waiting.slice(start).concat(waiting.slice(0, start)).slice(0, G2BULK_DIRECT_POLL_CAP);
  for (const d of direct) {
    const r = await checkG2BulkDirectOrderOnce(env, d.id, d.fields, g2bulk);
    if (r === 'AUTH_FAILED') { await patchDoc(env, 'settings/g2bulkPollGuard', { until: Date.now() + 10 * 60 * 1000 }, ['until']); break; }
    if (r === 'BACKOFF') break;
  }
}

// Right after an admin taps Confirm: re-check the provider a few times over ~20 s so a fast order shows
// Success within seconds instead of waiting for the next 1-minute cron tick. Stops as soon as the
// order is Success/Fail; anything still running afterwards is picked up by the cron polls.
async function burstCheckOrder(env, orderId, opts = {}) {
  const g2bulkDoc = await getDoc(env, 'settings/g2bulk');
  const g2bulk = (g2bulkDoc && g2bulkDoc.fields) || {};
  const waits = Array.isArray(opts.waits) && opts.waits.length ? opts.waits : [3000, 4000, 6000, 8000];
  for (const wait of waits) {
    if (opts.until && Date.now() + wait > opts.until) return; // out of time: the cron polls take over
    await new Promise(r => setTimeout(r, wait));
    const doc = await getDoc(env, `orders/${orderId}`);
    if (!doc || doc.fields.status !== 'Processing') return;
    const f = doc.fields;
    let r;
    if (f.g2bulkVoucherPollUrl && g2bulk.apiKey) r = await checkVoucherDeliveryStatus(env, orderId, f.g2bulkVoucherPollUrl, g2bulk);
    else if (f.g2bulkOrderId && g2bulk.apiKey) r = await checkG2BulkDirectOrderOnce(env, orderId, f, g2bulk);
    if (r === 'AUTH_FAILED' || r === 'BACKOFF') return;
  }
}

// ---------------------------------------------------------------------------
// Webhook — handle Confirm/Reject button presses
// ---------------------------------------------------------------------------

// Only the configured admin chat may press Confirm/Reject, and - if the optional
// TELEGRAM_ADMIN_IDS variable is set (comma-separated Telegram user ids) - only those people.
// Without TELEGRAM_ADMIN_IDS every member of the admin chat is still allowed (old behaviour).
function isAuthorizedTelegramActor(env, cb) {
  const chatId = cb && cb.message && cb.message.chat ? cb.message.chat.id : undefined;
  const configured = String(env.TELEGRAM_CHAT_ID || '');
  if (chatId !== undefined && /^-?\d+$/.test(configured) && String(chatId) !== configured) return false;
  const allow = String(env.TELEGRAM_ADMIN_IDS || '').split(',').map(x => x.trim()).filter(Boolean);
  if (allow.length && !allow.includes(String(cb && cb.from && cb.from.id))) return false;
  return true;
}

let _webhookCtx = null; // execution context of the current webhook call (used for the short follow-up poll after Confirm)
async function handleTelegramWebhook(request, env, ctx) {
  _webhookCtx = ctx || null;
  const secretHeader = request.headers.get('X-Telegram-Bot-Api-Secret-Token');
  // Timing-safe compare (was a plain !==) — this secret gates every order-
  // confirm / topup-approve button, so it deserves the same care as the
  // admin-sync secret check below.
  if (!timingSafeEqualStr(secretHeader || '', env.TELEGRAM_WEBHOOK_SECRET || '')) {
    return new Response('forbidden', { status: 403 });
  }

  let update;
  try {
    update = await request.json();
  } catch (err) {
    return new Response('bad json', { status: 400 });
  }

  const cb = update.callback_query;
  if (cb) {
    if (!isAuthorizedTelegramActor(env, cb)) {
      await answerCallback(env, cb.id, 'You are not allowed to do this.', true);
      return new Response('ok');
    }
    const raw = cb.data || '';
    const sep = raw.indexOf(':');
    if (sep === -1) { await answerCallback(env, cb.id, 'Unknown action.'); return new Response('ok'); }
    const action = raw.slice(0, sep);
    const targetId = raw.slice(sep + 1);
    if (action === 'noop') { await answerCallback(env, cb.id, ''); return new Response('ok'); }

    try {
      if (action === 'confirm') await resolveOrder(env, targetId, 'Processing', cb, '⏳ <b>MOVED TO PROCESSING</b>');
      else if (action === 'reject') await resolveOrder(env, targetId, 'Fail', cb, '❌ <b>REJECTED</b>');
      else if (action === 'cost') await showCostDetail(env, targetId, cb);
      else if (action === 'costback') await showCostIndex(env, targetId, cb);
      else if (action === 'costclose') await closeCostMessage(env, cb);
      else if (action === 'health') {
        await answerCallback(env, cb.id, 'Checking…');
        const hm = cb.message || {};
        await sendHealthReport(env, hm.chat && hm.chat.id ? hm.chat.id : env.TELEGRAM_CHAT_ID, hm.message_thread_id, targetId === 'errors');
      }
      else if (action === 'rate') {
        if (targetId !== 'ask') { await answerCallback(env, cb.id, 'Unknown action.'); }
        else {
          await answerCallback(env, cb.id, '');
          const rm = cb.message || {};
          await askUsdRate(env, rm.chat && rm.chat.id ? rm.chat.id : env.TELEGRAM_CHAT_ID, rm.message_thread_id, cb.from && cb.from.id);
        }
      }
      else if (action === 'wtopup_confirm') await resolveTopupConfirm(env, targetId, cb);
      else if (action === 'wgok' || action === 'wgban') await resolveWalletGuard(env, action, targetId, cb);
      else if (action === 'admok' || action === 'admno') await resolveAdminAdoption(env, ctx, targetId, action === 'admok', cb);
      else if (action === 'wtopup_reject') await resolveTopup(env, targetId, 'Rejected', cb, '❌ <b>REJECTED</b>');
      // The status button editResolvedMessage() leaves in place after
      // Confirm/Reject - just a label, nothing to do when tapped.
      else if (action === 'status') await answerCallback(env, cb.id, 'This order is already resolved.');
      else await answerCallback(env, cb.id, 'Unknown action.');
      if (['confirm', 'reject', 'wtopup_confirm', 'wtopup_reject'].includes(action)) {
        await writeAudit(env, action, action.startsWith('wtopup') ? 'walletTopup' : 'order', targetId, cb.from, 'Telegram button');
      }
    } catch (err) {
      console.error('webhook handler error', err);
      await answerCallback(env, cb.id, err.message || 'Failed to update — please use the admin panel.');
    }
    return new Response('ok');
  }

  // A plain text message: an admin linking their Telegram account
  // (/link CODE, or /start link_CODE from a deep-link tap - see
  // handleTelegramLinkCommand).
  const msg = update.message;
  if (msg && msg.text) {
    // /rate (show + set the USD->MMK rate) and the plain number an admin sends right after tapping the Rate button.
    const rateTxt = msg.text.trim();
    const rc = rateTxt.match(/^\/rate(?:@\w+)?(?:\s+(.+))?$/i);
    const looksNum = /^\d[\d,\s]*(?:\.\d+)?\s*(?:mmk|ks)?$/i.test(rateTxt);
    if (rc || looksNum) {
      const to = { chat_id: msg.chat.id, message_thread_id: msg.message_thread_id };
      try {
        const allow = String(env.TELEGRAM_ADMIN_IDS || '').split(',').map(x => x.trim()).filter(Boolean);
        const okActor = isAuthorizedTelegramActor(env, { message: msg, from: msg.from }) || (allow.length > 0 && msg.from && allow.includes(String(msg.from.id)));
        if (!okActor) {
          if (rc) await tgApi(env, 'sendMessage', { ...to, text: 'You are not allowed to do this.' });
        } else if (rc && !rc[1]) {
          await askUsdRate(env, msg.chat.id, msg.message_thread_id, msg.from && msg.from.id);
        } else if (rc) {
          await applyRateFromText(env, rc[1], msg);
        } else {
          const pd = await getDoc(env, RATE_PENDING_DOC);
          const pf = (pd && pd.fields) || {};
          if (pf.chatId === String(msg.chat.id) && pf.userId === String(msg.from && msg.from.id) && Date.now() - Number(pf.at || 0) < RATE_PENDING_MS) {
            await applyRateFromText(env, rateTxt, msg);
          }
        }
      } catch (err) {
        console.error('rate command error', err);
        try { await tgApi(env, 'sendMessage', { ...to, text: 'Rate သိမ်းမရပါ: ' + cleanStr(err && err.message, 120) }); } catch (e) { /* ignore */ }
      }
      return new Response('ok');
    }
    // /health (full check) and /errors (recent errors only) - admin chat / TELEGRAM_ADMIN_IDS only.
    const hc = msg.text.trim().match(/^\/(health|errors)(?:@\w+)?$/i);
    if (hc) {
      try {
        const allow = String(env.TELEGRAM_ADMIN_IDS || '').split(',').map(x => x.trim()).filter(Boolean);
        const okActor = isAuthorizedTelegramActor(env, { message: msg, from: msg.from }) || (allow.length > 0 && msg.from && allow.includes(String(msg.from.id)));
        if (!okActor) await tgApi(env, 'sendMessage', { chat_id: msg.chat.id, text: 'You are not allowed to do this.' });
        else await sendHealthReport(env, msg.chat.id, msg.message_thread_id, hc[1].toLowerCase() === 'errors');
      } catch (err) { console.error('health command error', err); }
      return new Response('ok');
    }
    try {
      await handleTelegramLinkCommand(env, msg);
    } catch (err) { console.error('telegram link command error', err); }
  }
  return new Response('ok');
}

// ---------------------------------------------------------------------------
// USD -> MMK rate, changed from Telegram only (the admin panel just shows it).
//   /rate            -> shows the current rate and asks for a new one
//   Rate button      -> same (button on the /health report)
//   /rate 5450       -> sets it right away
//   then send "5450" -> saved (within 5 minutes of being asked, same person, same chat)
// Saves settings/g2bulk.usdRate + the public mirror settings/publicRates, and rescales the Cost of every
// provider-linked package (G2Bulk / voucher / JCPlays) exactly like the old panel Save did.
// ---------------------------------------------------------------------------
const RATE_PENDING_DOC = 'settings/ratePending';
const RATE_PENDING_MS = 5 * 60 * 1000;
function parseRateInput(v) {
  const n = Number(String(v || '').replace(/mmk|ks/ig, '').replace(/[,\s]/g, ''));
  if (!Number.isFinite(n) || n < 100 || n > 100000) return null;
  return Math.round(n * 100) / 100;
}
async function currentUsdRate(env) {
  const d = await getDoc(env, 'settings/g2bulk');
  return Number(d && d.fields && d.fields.usdRate) || 4500;
}
async function askUsdRate(env, chatId, threadId, userId) {
  const cur = await currentUsdRate(env);
  const r = await patchDoc(env, RATE_PENDING_DOC, { chatId: String(chatId), userId: String(userId || ''), at: Date.now() }, ['chatId', 'userId', 'at']);
  if (r && r.error) throw new Error('could not start rate change');
  await tgApi(env, 'sendMessage', {
    chat_id: chatId, message_thread_id: threadId, parse_mode: 'HTML',
    text: `USD to MMK rate ဘယ်လောက် သတ်မှတ်မလဲ?\nလက်ရှိ: <b>${cur}</b>\nဂဏန်းပဲ ပို့ပါ (ဥပမာ 5400) - ၅ မိနစ်အတွင်း။`,
    reply_markup: { force_reply: true, selective: true, input_field_placeholder: String(cur) }
  });
}
async function applyRateFromText(env, text, msg) {
  const to = { chat_id: msg.chat.id, message_thread_id: msg.message_thread_id };
  const n = parseRateInput(text);
  if (n === null) {
    await tgApi(env, 'sendMessage', { ...to, text: 'Rate မမှန်ပါ - 100 နဲ့ 100000 ကြား ဂဏန်းပဲ ပို့ပါ (ဥပမာ 5400)' });
    return;
  }
  await setUsdRate(env, n, msg.from, to);
}
async function setUsdRate(env, newRate, actor, to) {
  const oldRate = await currentUsdRate(env);
  const a = await patchDoc(env, 'settings/g2bulk', { usdRate: newRate }, ['usdRate']);
  if (a && a.error) throw new Error('settings/g2bulk write failed');
  const b = await patchDoc(env, 'settings/publicRates', { usdRate: newRate, updatedAt: Date.now() }, ['usdRate', 'updatedAt']);
  if (b && b.error) throw new Error('settings/publicRates write failed');
  await patchDoc(env, RATE_PENDING_DOC, { at: 0 }, ['at']).catch(() => {});
  _costCfgMemo = null;
  let scaled = 0, scaleFailed = false;
  if (oldRate !== newRate) {
    try { scaled = await rescaleCostsForRate(env, oldRate, newRate); }
    catch (e) { scaleFailed = true; console.error('rescaleCostsForRate failed', e); }
  }
  await writeAudit(env, 'set_usd_rate', 'settings', 'g2bulk', actor, `${oldRate} -> ${newRate}; ${scaled} game(s) cost rescaled${scaleFailed ? '; RESCALE FAILED' : ''}`);
  await tgApi(env, 'sendMessage', {
    ...to, parse_mode: 'HTML',
    text: `Rate သိမ်းပြီးပါပြီ: <b>${oldRate} → ${newRate}</b>\n` + (scaleFailed ? 'Cost ပြန်တွက်တာ မအောင်မြင်ပါ - admin panel မှာ စစ်ပါ။' : `Cost ပြင်ပြီး game ${scaled} ခု`)
  });
}
// Cost = provider USD price x rate, so when the rate moves every provider-linked package Cost moves with it.
async function rescaleCostsForRate(env, oldRate, newRate) {
  if (!oldRate || !newRate || oldRate === newRate) return 0;
  const games = await queryAllDocs(env, 'games');
  const writes = [];
  const changes = new Map();
  let n = 0;
  for (const g of games) {
    const pk = g.fields && g.fields.packages;
    if (!Array.isArray(pk)) continue;
    let changed = false;
    const updated = pk.map(p => {
      if (!p || !(p.g2bulk || p.voucherId || p.jcplays)) return p;
      const c = Number(p.cost) || 0;
      const nc = c > 0 ? Math.round(c * newRate / oldRate) : c;
      if (nc === c) return p;
      changed = true;
      return { ...p, cost: nc };
    });
    if (!changed) continue;
    const fields = { ...g.fields, packages: updated };
    writes.push({ update: { name: docName(env, `games/${g.id}`), fields: { packages: encodeValue(updated) } }, updateMask: { fieldPaths: ['packages'] } });
    writes.push(publicGameWrite(env, g.id, fields));
    changes.set(g.id, fields);
    n++;
  }
  for (let i = 0; i < writes.length; i += 40) {
    const r = await commitWrites(env, writes.slice(i, i + 40));
    if (r && r.error) throw new Error('cost rescale write failed');
  }
  if (changes.size) { try { await patchCatalog(env, changes); } catch (e) { console.error('catalogue patch failed', e); } }
  return n;
}

// Tapped a game button on the Cost Update index message: the SAME message turns into that game's
// table (Cost, and Price if it moved) with Back / Close buttons - no new message is sent.
// callback data = "<cycleId>:<index>".
async function showCostDetail(env, data, cb) {
  const [cycleId, idxStr] = String(data).split(':');
  const i = Number(idxStr);
  if (!/^\d+$/.test(cycleId || '') || !Number.isInteger(i) || i < 0) { await answerCallback(env, cb.id, 'Unknown action.'); return; }
  const doc = await getDoc(env, `costUpdates/${cycleId}_${Math.floor(i / COST_DETAIL_CHUNK)}`);
  const row = doc && Array.isArray(doc.fields.items) ? doc.fields.items[i % COST_DETAIL_CHUNK] : null;
  if (!row) { await answerCallback(env, cb.id, 'This update is no longer available.', true); return; }
  await answerCallback(env, cb.id);
  const msg = cb.message || {};
  const chatId = msg.chat && msg.chat.id ? msg.chat.id : env.TELEGRAM_CHAT_ID;
  if (!msg.message_id) return sendCostRow(env, row, chatId, msg.message_thread_id); // nothing to edit - old behaviour
  let p = null;
  if (typeof row === 'string' && row.startsWith('RICH1:')) { try { p = JSON.parse(row.slice(6)); } catch (e) { p = null; } }
  const markup = { inline_keyboard: [[
    { text: '🔙 Back', callback_data: `costback:${cycleId}:${Math.floor(i / COST_BUTTONS_PER_MSG)}` },
    { text: '✖️ Close', style: 'danger', callback_data: 'costclose:x' },
  ]] };
  const base = { chat_id: chatId, message_id: msg.message_id };
  if (p && p.rich) {
    let r = await tgApi(env, 'editMessageText', { ...base, rich_message: richWithButtons(p.rich, markup) });
    if (r && r.ok === false && !/not modified/i.test(r.description || '')) r = await tgApi(env, 'editMessageText', { ...base, rich_message: p.rich, reply_markup: cleanInlineMarkup(markup) });
    if (!r || r.ok !== false || /not modified/i.test(r.description || '')) return;
  }
  await tgApi(env, 'editMessageText', { ...base, parse_mode: 'HTML', text: (p && p.html) || String(row), reply_markup: cleanInlineMarkup(markup) });
}

// "Back" from a game's table: puts the Cost Update index page back into the same message.
async function showCostIndex(env, data, cb) {
  const [cycleId, mStr] = String(data).split(':');
  const m = Number(mStr) || 0;
  if (!/^\d+$/.test(cycleId || '')) { await answerCallback(env, cb.id, 'Unknown action.'); return; }
  const items = [];
  let createdAt = '';
  for (let k = 0; k < 25; k++) {
    const doc = await getDoc(env, `costUpdates/${cycleId}_${k}`);
    if (!doc || !Array.isArray(doc.fields.items)) break;
    if (!createdAt) createdAt = doc.fields.createdAt || '';
    items.push(...doc.fields.items);
  }
  if (!items.length) { await answerCallback(env, cb.id, 'This update is no longer available.', true); return; }
  await answerCallback(env, cb.id);
  const msg = cb.message || {};
  if (!msg.message_id) return;
  const pkgs = items.reduce((n, row) => { try { return n + (Number(JSON.parse(String(row).slice(6)).n) || 0); } catch (e) { return n; } }, 0);
  const ms = Date.parse(createdAt);
  const y = new Date((Number.isFinite(ms) ? ms : Date.now()) + 6.5 * 3600 * 1000);
  const hhmm = `${String(y.getUTCHours()).padStart(2, '0')}:${String(y.getUTCMinutes()).padStart(2, '0')}`;
  const page = costIndexPage(items, cycleId, Math.min(m, Math.ceil(items.length / COST_BUTTONS_PER_MSG) - 1), hhmm, pkgs, items.length);
  const blocks = [{ type: 'heading', size: 2, text: page.title }, richKV(page.rows, page.note)];
  const base = { chat_id: msg.chat && msg.chat.id ? msg.chat.id : env.TELEGRAM_CHAT_ID, message_id: msg.message_id };
  let r = await tgApi(env, 'editMessageText', { ...base, rich_message: richWithButtons({ blocks }, page.markup) });
  if (r && r.ok === false && !/not modified/i.test(r.description || '')) r = await tgApi(env, 'editMessageText', { ...base, rich_message: { blocks }, reply_markup: cleanInlineMarkup(page.markup) });
  if (r && r.ok === false && !/not modified/i.test(r.description || '')) await tgApi(env, 'editMessageText', { ...base, parse_mode: 'HTML', text: page.html, reply_markup: cleanInlineMarkup(page.markup) });
}

// "Close" on an opened cost table: removes the message.
async function closeCostMessage(env, cb) {
  await answerCallback(env, cb.id);
  const msg = cb.message || {};
  if (!msg.message_id) return;
  const chatId = msg.chat && msg.chat.id ? msg.chat.id : env.TELEGRAM_CHAT_ID;
  const r = await tgApi(env, 'deleteMessage', { chat_id: chatId, message_id: msg.message_id });
  if (!(r && r.ok)) await tgApi(env, 'editMessageText', { chat_id: chatId, message_id: msg.message_id, text: '✖️ Closed', reply_markup: { inline_keyboard: [] } });
}

// Shows the resolved status as the card's button rather than burying it in
// the text - Confirm/Reject are swapped out for a single status button
// (not tappable for any real action; see the 'status' case in the webhook
// callback router) so it's the first thing the admin's eye lands on instead
// of a line at the bottom of the message. statusLine may still carry HTML
// (existing call sites do, e.g. '✅ <b>CONFIRMED</b>') - button labels can't
// render HTML, so it's stripped for the button and only the plain text is
// used.
async function editResolvedMessage(env, id, fields, buildMessage, statusLine) {
  if (!fields.telegramMessageId || !fields.telegramChatId) return;
  const base = { chat_id: fields.telegramChatId, message_id: fields.telegramMessageId };
  const { text, photo } = buildMessage(id, fields);
  const buttonLabel = statusLine.replace(/<[^>]+>/g, '').trim();
  // Bot API 10.3: a real disabled button (`disabled: {}`) instead of a tappable status button.
  // If Telegram rejects it for any reason, fall back to the old tappable `status:` button.
  const btnStyle = /reject|fail/i.test(buttonLabel) ? 'danger' : /confirm|credit|success/i.test(buttonLabel) ? 'success' : 'primary';
  const markupFor = (useDisabled) => ({ inline_keyboard: [[useDisabled
    ? { text: buttonLabel, style: btnStyle, disabled: {} }
    : { text: buttonLabel, callback_data: `status:${id}` }]] });
  // BUG FIX: this used to trust buildMessage()'s `photo` (= f.receiptUrl),
  // but receiptUrl stays set on the doc even when sendPhoto failed at send
  // time and sweepCollection() fell back to a plain text message. Calling
  // editMessageCaption on a message that has no caption (it's plain text)
  // fails with a Telegram Bad Request - tgApi() doesn't throw on that, so
  // the failure was silent: Firestore status updated fine, but the
  // Confirm/Reject buttons and badge in Telegram never changed, no matter
  // which button was tapped or how many times. Prefer the actually-sent
  // message type (telegramMessageIsPhoto, persisted at send time) when
  // it's present; only fall back to the receiptUrl guess for older docs
  // sent before this field existed.
  if (fields.telegramIsRich) {
    const built = buildMessage(id, fields);
    if (built.rich) {
      let r = await tgApi(env, 'editMessageText', { ...base, rich_message: richWithButtons(built.rich, markupFor(true)) });
      if (r && r.ok === false && !/not modified/i.test(r.description || '')) r = await tgApi(env, 'editMessageText', { ...base, rich_message: richWithButtons(built.rich, markupFor(false)) });
      if (r && r.ok === false && !/not modified/i.test(r.description || '')) r = await tgApi(env, 'editMessageText', { ...base, rich_message: built.rich, reply_markup: markupFor(false) });
      // Could not re-render the table: at least make sure the buttons show the new state.
      if (r && r.ok === false && !/not modified/i.test(r.description || '')) {
        console.error('rich card edit failed, updating buttons only', id, JSON.stringify(r));
        await tgApi(env, 'editMessageReplyMarkup', { ...base, reply_markup: markupFor(false) });
      }
      return;
    }
  }
  const isPhotoMessage = fields.telegramMessageIsPhoto !== undefined ? fields.telegramMessageIsPhoto : !!photo;
  const edit = (reply_markup) => isPhotoMessage
    ? tgApi(env, 'editMessageCaption', { ...base, caption: text, parse_mode: 'HTML', reply_markup })
    : tgApi(env, 'editMessageText', { ...base, text, parse_mode: 'HTML', reply_markup });
  const res = await edit(markupFor(true));
  if (res && res.ok === false && !/not modified/i.test(res.description || '')) await edit(markupFor(false));
}

async function resolveOrder(env, orderId, status, cb, statusLine) {
  const path = `orders/${orderId}`;
  const doc = await getDoc(env, path);
  if (!doc) { await answerCallback(env, cb.id, 'Order not found in app.'); return; }
  if (doc.fields.status === 'Success' || doc.fields.status === 'Fail') {
    await answerCallback(env, cb.id, `Already ${doc.fields.status}.`);
    return;
  }
  if ((doc.fields.status || 'Pending') === 'Pending' && !(await sealGate(env, 'order', orderId, doc.fields, doc.createTime))) {
    await answerCallback(env, cb.id, '🚫 Blocked: this order was not created by the Worker.', true);
    return;
  }

  // Confirm on a G2Bulk/JCPlays/voucher-linked order now actually places it
  // with the provider - same as tapping "Start Processing"/"Auto-Fulfill"
  // in the admin panel - instead of just writing status:"Processing" and
  // leaving the real purchase call for later. That gap used to mean a
  // voucher order confirmed via Telegram never got its G2Bulk purchase call
  // made at all, so it sat in "Processing" with nothing to move it forward
  // until an admin opened the panel and pressed the extra Auto-Fulfill
  // button by hand.
  if (status === 'Processing') {
    const isG2Bulk = !!(doc.fields.g2bulkGameCode && doc.fields.g2bulkCatalogueName);
    const isJCPlays = !isG2Bulk && !!doc.fields.jcplaysProductId;
    const isVoucher = !isG2Bulk && !isJCPlays && !!doc.fields.g2bulkVoucherProductId;

    if (isG2Bulk || isJCPlays || isVoucher) {
      const g2bulkDoc = await getDoc(env, 'settings/g2bulk');
      const jcplaysDoc = await getDoc(env, 'settings/jcplays');
      const g2bulk = (g2bulkDoc && g2bulkDoc.fields) || {};
      const jcplays = (jcplaysDoc && jcplaysDoc.fields) || {};
      const providerLabel = isG2Bulk ? 'G2Bulk' : isJCPlays ? 'JCPlays' : 'G2Bulk (Voucher)';

      // G2Bulk (direct and voucher) charges the wallet at order time but
      // accepts the order into its queue even when the balance can't cover
      // it - it never auto-fails that order back, so it would otherwise sit
      // "Processing" in Telegram forever with no further signal. Check the
      // LIVE balance before placing and block with a popup alert instead of
      // placing a doomed order. The Confirm/Reject buttons are deliberately
      // left in place (no editResolvedMessage call) so the admin can just
      // top up and tap Confirm again.
      if (isG2Bulk || isVoucher) {
        const balanceInfo = await buildBalanceInfo(g2bulk, doc.fields.price);
        if (balanceInfo && balanceInfo.insufficient) {
          await answerCallback(
            env, cb.id,
            `⚠️ G2Bulk balance low: ${balanceInfo.balanceUsd.toFixed(2)} USD (~${Math.round(balanceInfo.mmkEquivalent).toLocaleString()} MMK) — need ${Number(doc.fields.price || 0).toLocaleString()} MMK.\n\nOrder NOT placed. Top up G2Bulk then tap Confirm again.`,
            true
          );
          return;
        }
      }

      // Atomic claim: a double tap or a Telegram webhook retry must never place the same
      // order with the provider twice (JCPlays has no dedup key, so that would charge twice).
      const claimed = await claimOrderForFulfillment(env, orderId, doc.updateTime);
      if (!claimed) { await answerCallback(env, cb.id, 'Already being processed - please wait a moment.'); return; }
      await answerCallback(env, cb.id, `Confirmed — placing with ${providerLabel}...`);
      if (isG2Bulk) await fulfillG2BulkOrder(env, orderId, doc.fields, g2bulk);
      else if (isJCPlays) await fulfillJCPlaysOrder(env, orderId, doc.fields, jcplays);
      else if (isVoucher) await fulfillG2BulkVoucherOrder(env, orderId, doc.fields, g2bulk);

      // Re-read after fulfillment - it may have already resolved to
      // Success (JCPlays/instant voucher delivery) or Fail (rejected by the
      // provider), not just "Processing".
      const after = await getDoc(env, path);
      const finalFields = (after && after.fields) || { ...doc.fields, status: 'Processing' };
      if (isJCPlays && finalFields.status === 'Pending') return; // nothing was bought (admin already alerted) - Confirm can be tapped again
      const finalStatusLine = finalFields.status === 'Success' ? '✅ <b>CONFIRMED</b>'
        : finalFields.status === 'Fail' ? '❌ <b>REJECTED</b>'
        : '⏳ <b>SENT TO ' + providerLabel.toUpperCase() + ' — PROCESSING</b>';
      await editResolvedMessage(env, orderId, finalFields, buildOrderMessage, finalStatusLine);
      await markCardStatus(env, orderId, finalFields.status);
      await notifyOrderDm(env, orderId, finalFields, finalFields.status);
      // Don't wait for the 1-minute cron: check the provider again a few times right away.
      if (finalFields.status === 'Processing' && _webhookCtx) _webhookCtx.waitUntil(burstCheckOrder(env, orderId).catch(e => console.error('burst check failed', orderId, e)));
      return;
    }
  }

  if (!canTransition('order', doc.fields.status || 'Pending', status)) {
    await answerCallback(env, cb.id, `Already ${doc.fields.status || 'handled'}.`);
    return;
  }
  const orderWrite = await commitWrites(env, [{
    update: {
      name: docName(env, path),
      fields: { status: { stringValue: status }, statusNote: { stringValue: 'Updated via Telegram' } }
    },
    updateMask: { fieldPaths: ['status', 'statusNote'] },
    currentDocument: { updateTime: doc.updateTime } // race guard: fails if the doc changed since we read it
  }]);
  if (commitFailed(orderWrite)) { await answerCallback(env, cb.id, '⚠️ This order just changed - nothing was saved. Tap again.', true); return; }
  await answerCallback(env, cb.id, status === 'Processing' ? '✅ Moved to Processing' : '❌ Marked Fail');
  await editResolvedMessage(env, orderId, { ...doc.fields, status }, buildOrderMessage, statusLine);
  await markCardStatus(env, orderId, status);
  await notifyOrderDm(env, orderId, { ...doc.fields, status }, status);
}

// DMs the customer back inside pcagamestore_bot's own chat once a human
// resolves their order via the Telegram Confirm/Reject buttons here —
// calls gamestore-auth-worker.js's EXISTING /notify-order-status endpoint,
// the same one admin.html already calls when an order is resolved from
// the web panel, so this just closes the same gap for the Telegram-button
// path (mirrors notifyTopupCustomer() below for wallet top-ups). Looks up
// users/{userId}.telegramId - store.html writes that once a customer links
// Telegram via the Mini App; an order from someone who never linked
// Telegram simply has nothing to notify and is skipped. Best-effort: a
// failure here must never break the confirm/reject flow the admin just
// completed.
// Public "who bought what" line for the store's LIVE bar. One rolling doc (last 12 sales) inside
// announcements, so no new collection or rules change. The name is masked HERE - only the last 3
// characters ever leave the server.
function maskBuyerName(name) {
  const parts = [...new Intl.Segmenter().segment(String(name || '').trim())].map(x => x.segment);
  const keep = parts.length > 3 ? 3 : (parts.length > 1 ? 1 : 0);
  return '****' + (keep ? parts.slice(-keep).join('') : '');
}
async function pushSaleFeed(env, orderId, f) {
  try {
    if (!f || !f.game) return;
    const k = (await sha256Hex('feed|' + orderId)).slice(0, 12);
    const doc = await getDoc(env, 'announcements/_salesFeed');
    const list = (doc && Array.isArray(doc.fields.sales)) ? doc.fields.sales : [];
    if (list.some(x => x.k === k)) return;
    const pack = String(f.itemAmount || '') + (Number(f.quantity) > 1 ? ` ×${Number(f.quantity)}` : '');
    const sales = [{ k, n: maskBuyerName(f.userName), g: String(f.game), p: pack, t: Date.now() }, ...list].slice(0, 12);
    await patchDoc(env, 'announcements/_salesFeed', { sales, createdAt: new Date() }, ['sales', 'createdAt']);
  } catch (err) { console.error('pushSaleFeed error', orderId, err); }
}

async function notifyOrderDm(env, orderId, fields, status) {
  if (status === 'Success') await pushSaleFeed(env, orderId, fields);
  const userId = fields.userId;
  if (!userId) return;
  try {
    const userDoc = await getDoc(env, `users/${userId}`);
    const telegramId = userDoc && userDoc.fields.telegramId;
    if (!telegramId) return;
    const fresh = await getDoc(env, `orders/${orderId}`);
    if (fresh && fresh.fields.dmSentStatus === status) return; // this status was already sent to the customer
    const secretDoc = await getDoc(env, 'settings/adminBroadcast');
    const secret = (secretDoc && secretDoc.fields.secret) || env.ADMIN_BROADCAST_SECRET || '';
    if (!secret) { console.error('notifyOrderDm: no adminBroadcast secret configured'); return; }
    const res = await callAuthWorker(env, '/notify-order-status', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        secret, telegramId, orderId, status,
        game: fields.game || '', price: fields.price || 0,
        userName: resolvedCustomerLabel(fields), userId,
        inGameId: fields.playerId || '', serverId: fields.serverId || '',
        packageName: (fields.itemAmount || '') + (Number(fields.quantity) > 1 ? ` ×${Number(fields.quantity)}` : ''),
      }),
    });
    if (!res.ok) console.error('notifyOrderDm failed', res.status, await res.text());
    else await patchDoc(env, `orders/${orderId}`, { dmSentStatus: status }, ['dmSentStatus']);
  } catch (err) {
    console.error('notifyOrderDm error', err);
  }
}

// Credits the wallet and marks Completed. The currentDocument.updateTime
// precondition on the walletTopups write means a double press (or the cron
// and a click racing each other) can never credit the same request twice.
async function creditWalletTopup(env, topupId, doc, note) {
  const amount = Number(doc.fields.amount || 0);
  const userId = doc.fields.userId;
  if (!userId) throw new Error('Top up request has no userId.');

  if (!(amount > 0)) throw new Error('Top up request has an invalid amount.');
  const userPath = `users/${userId}`;

  const creditResult = await commitWrites(env, [
    {
      update: {
        name: docName(env, `walletTopups/${topupId}`),
        fields: {
          status: { stringValue: 'Completed' },
          confirmedAt: { timestampValue: new Date().toISOString() },
          statusNote: { stringValue: note ? cleanStr(note, 200) : 'Updated via Telegram' }
        }
      },
      updateMask: { fieldPaths: ['status', 'confirmedAt', 'statusNote'] },
      currentDocument: { updateTime: doc.updateTime }
    },
    // Atomic server-side increment (no read-then-write race with a wallet
    // order being charged at the same moment).
    walletIncrementWrite(env, userPath, Math.round(amount))
  ]);
  if (creditResult.error) throw new Error('Could not credit the wallet (request changed - try again).');
  return amount;
}

async function resolveTopupConfirm(env, topupId, cb) {
  const path = `walletTopups/${topupId}`;
  const doc = await getDoc(env, path);
  if (!doc) { await answerCallback(env, cb.id, 'Top up request not found.'); return; }
  if (doc.fields.status === 'Completed' || doc.fields.status === 'Rejected') {
    await answerCallback(env, cb.id, `Already ${doc.fields.status}.`);
    return;
  }
  if ((doc.fields.status || 'Pending') === 'Pending' && !(await sealGate(env, 'topup', topupId, doc.fields, doc.createTime))) {
    await answerCallback(env, cb.id, '🚫 Blocked: this top up was not created by the Worker.', true);
    return;
  }
  // FOUR EYES: from FOUR_EYES_MMK upwards, two DIFFERENT admins must press Confirm. The first press only records
  // who it was; the second (other person) credits. Leave FOUR_EYES_MMK unset/0 to switch it off.
  const feLimit = Number(env.FOUR_EYES_MMK) || 0;
  if (feLimit > 0 && Number(doc.fields.amount || 0) >= feLimit) {
    const me = 'tg:' + String((cb.from && cb.from.id) || '');
    const first = wStr(doc.fields.firstApprover);
    if (!first) {
      const stamp = await commitWrites(env, [{
        update: { name: docName(env, path), fields: { firstApprover: { stringValue: me }, firstApprovedAt: { timestampValue: new Date().toISOString() }, statusNote: { stringValue: 'Waiting for 2nd admin' } } },
        updateMask: { fieldPaths: ['firstApprover', 'firstApprovedAt', 'statusNote'] },
        currentDocument: { updateTime: doc.updateTime }
      }]);
      if (commitFailed(stamp)) { await answerCallback(env, cb.id, '⚠️ This top up just changed - nothing was saved. Tap again.', true); return; }
      await answerCallbackLong(env, cb, `1st approval saved (${Number(doc.fields.amount).toLocaleString()} MMK). A DIFFERENT admin must press Confirm to credit it.`);
      return;
    }
    if (first === me) { await answerCallbackLong(env, cb, 'You already gave the 1st approval. A different admin must confirm this top up.'); return; }
  }
  const amount = await creditWalletTopup(env, topupId, doc);
  await answerCallback(env, cb.id, `✅ Credited ${amount.toLocaleString()} MMK`);
  await editResolvedMessage(
    env, topupId, { ...doc.fields, status: 'Completed' }, buildTopupMessage,
    '✅ <b>COMPLETED — WALLET CREDITED</b>'
  );
  await notifyTopupCustomer(env, doc, 'Completed');
}

async function resolveTopup(env, topupId, status, cb, statusLine) {
  const path = `walletTopups/${topupId}`;
  const doc = await getDoc(env, path);
  if (!doc) { await answerCallback(env, cb.id, 'Top up request not found.'); return; }
  if (doc.fields.status === 'Completed' || doc.fields.status === 'Rejected') {
    await answerCallback(env, cb.id, `Already ${doc.fields.status}.`);
    return;
  }
  if (!canTransition('topup', doc.fields.status || 'Pending', status)) {
    await answerCallback(env, cb.id, `Already ${doc.fields.status || 'handled'}.`);
    return;
  }
  const rejectWrite = await commitWrites(env, [{
    update: { name: docName(env, path), fields: { status: { stringValue: status } } },
    updateMask: { fieldPaths: ['status'] },
    currentDocument: { updateTime: doc.updateTime }
  }]);
  if (commitFailed(rejectWrite)) { await answerCallback(env, cb.id, '⚠️ This top up just changed - nothing was saved. Tap again.', true); return; }
  await answerCallback(env, cb.id, '❌ Marked Rejected');
  await editResolvedMessage(env, topupId, { ...doc.fields, status }, buildTopupMessage, statusLine);
  await notifyTopupCustomer(env, doc, status);
}

// DMs the customer back inside pcagamestore_bot's own chat (via
// gamestore-auth-worker.js's /notify-topup-status) once a human resolves
// their wallet top-up here. Only fires when the topup doc actually has a
// telegramId (only true for top-ups submitted through that bot's own
// in-chat flow — a store.html web top-up has no Telegram chat to DM back
// into). Best-effort: a failure here must never break the confirm/reject
// flow the admin just completed, so every error is swallowed and logged.
async function notifyTopupCustomer(env, doc, status) {
  // Same lookup notifyOrderDm() uses for orders: the telegramId store.html
  // saved on users/{userId} when the customer logged in with Telegram. The
  // top-up doc's own telegramId (set by the bot's in-chat flow) wins if
  // present, but a Mini App / web top-up doesn't carry one, so fall back to
  // the user's account instead of skipping.
  let telegramId = doc.fields.telegramId;
  if (!telegramId && doc.fields.userId) {
    try {
      const userDoc = await getDoc(env, `users/${doc.fields.userId}`);
      telegramId = userDoc && userDoc.fields && userDoc.fields.telegramId;
    } catch (err) {
      console.error('notifyTopupCustomer: users lookup failed', err);
    }
  }
  if (!telegramId) {
    console.log('notifyTopupCustomer: skipped - no telegramId on the top-up doc or on users/' + (doc.fields.userId || '?') + ' (customer never linked Telegram)');
    return;
  }
  telegramId = String(telegramId);
  try {
    const secretDoc = await getDoc(env, 'settings/adminBroadcast');
    const secret = (secretDoc && secretDoc.fields.secret) || env.ADMIN_BROADCAST_SECRET || '';
    if (!secret) { console.error('notifyTopupCustomer: no adminBroadcast secret configured'); return; }
    const res = await callAuthWorker(env, '/notify-topup-status', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ secret, telegramId, amount: doc.fields.amount || 0, status }),
    });
    if (!res.ok) console.error('notifyTopupCustomer failed', res.status, await res.text());
    else console.log('notifyTopupCustomer: delivered request OK for telegramId', telegramId, 'status', status);
  } catch (err) {
    console.error('notifyTopupCustomer error', err);
  }
}

// ---------------------------------------------------------------------------
// Firebase Auth: ID-token verification + admin custom claims
// ---------------------------------------------------------------------------
// WHY THIS EXISTS: the admin panel signs in with Firebase email/password, but
// Firestore rules can only tell "a real admin" from "anyone who signed up with
// the public Firebase API key" if admins carry a custom claim that only THIS
// Worker (service account) can set. Rules then check
//   request.auth.token.admin == true
// All admins are equal - no per-admin role/permission tiers.
//
// Endpoints (both POST, CORS-enabled):
//   /admin-login-lookup  { username }            -> { ok, email }
//        Replaces the browser's pre-login read of adminUsernames/{username}
//        (which exposed every admin's TOTP secret to the world).
//        Returns ONLY the sign-in email.
//   /admin-sync-claims   (no body)               -> summary JSON
//        Reads adminUsernames, sets {admin:true, adminRole:'full'} on each
//        admin's Firebase Auth user, revokes claims from removed admins, and
//        mirrors each provider's `enabled` flag into the PUBLIC
//        settings/providerFlags doc (the storefront reads that instead of
//        the secret provider docs).
//        Auth: EITHER the TELEGRAM_WEBHOOK_SECRET (header X-Sync-Secret, or
//        ?secret=) for the one-time bootstrap, OR a Bearer ID token of a
//        currently signed-in admin.
//
// Needs no new secrets. The service account behind FIREBASE_CLIENT_EMAIL must be
// allowed to manage Firebase Auth users (the default "firebase-adminsdk"
// account is).

const GOOGLE_SECURETOKEN_JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const AUTH_ADMIN_SCOPE = 'https://www.googleapis.com/auth/cloud-platform';
const PROVIDER_FLAG_KEYS = ['g2bulk', 'jcplays'];

let cachedJwks = null;            // { keys: { [kid]: CryptoKey }, expires, fetchedAt }
let cachedAuthAdminToken = null;  // { token, expires }

// ---------------------------------------------------------------------------
// Admin MFA (Firebase Auth / Identity Platform TOTP)
// ---------------------------------------------------------------------------
// A token that passed the authenticator step carries firebase.sign_in_second_factor.
// REQUIRE_ADMIN_MFA=1 (Worker variable) makes every admin-only endpoint insist on it. Leave it
// unset while the admins enrol, then set it to 1 together with publishing the new firestore.rules.
// Two ways to count: Firebase's own MFA (Identity Platform) OR this Worker's check (/admin-mfa), which puts the
// sign-in's auth_time into the `mfaTimes` custom claim. A fresh password sign-in has a NEW auth_time, so it is
// locked out until it passes the authenticator step again. Keep in step with isAdmin() in firestore.rules.
function hasSecondFactor(payload) {
  if (!payload) return false;
  if (payload.firebase && payload.firebase.sign_in_second_factor) return true;
  return typeof payload.auth_time === 'number' && Array.isArray(payload.mfaTimes) && payload.mfaTimes.includes(payload.auth_time);
}

// ---- TOTP (RFC 6238, SHA-1, 6 digits, 30 s) - same maths as the admin page ----
const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32ToBytes(b32) {
  const clean = String(b32 || '').replace(/=+$/, '').toUpperCase();
  let bits = '';
  for (const c of clean) { const i = B32_ALPHABET.indexOf(c); if (i !== -1) bits += i.toString(2).padStart(5, '0'); }
  const out = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return new Uint8Array(out);
}
async function totpAt(secretBytes, counter) {
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  view.setUint32(0, Math.floor(counter / 2 ** 32));
  view.setUint32(4, counter % (2 ** 32));
  const key = await crypto.subtle.importKey('raw', secretBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
  const o = sig[sig.length - 1] & 0x0f;
  const n = ((sig[o] & 0x7f) << 24) | ((sig[o + 1] & 0xff) << 16) | ((sig[o + 2] & 0xff) << 8) | (sig[o + 3] & 0xff);
  return (n % 1000000).toString().padStart(6, '0');
}
async function verifyTotpServer(secretB32, code) {
  const bytes = b32ToBytes(secretB32);
  if (bytes.length < 10) return false;
  const c = Math.floor(Date.now() / 1000 / 30);
  let ok = false;
  for (let w = -1; w <= 1; w++) { if (timingSafeEqualStr(await totpAt(bytes, c + w), String(code))) ok = true; }
  return ok;
}

// Adds this sign-in's auth_time to the admin's `mfaTimes` claim (keeps the last 5, drops anything older than 9 h).
async function grantAdminMfa(env, payload) {
  const lookup = await identityToolkit(env, 'accounts:lookup', { localId: [payload.sub] });
  const user = (lookup.users || [])[0];
  if (!user) throw new Error('No Auth user');
  const current = safeParseJson(user.customAttributes) || {};
  const now = Math.floor(Date.now() / 1000);
  let times = Array.isArray(current.mfaTimes) ? current.mfaTimes.filter(t => Number.isInteger(t) && now - t < 9 * 3600) : [];
  if (!times.includes(payload.auth_time)) times.push(payload.auth_time);
  times = times.slice(-5);
  await identityToolkit(env, 'accounts:update', {
    localId: user.localId,
    emailVerified: true,
    customAttributes: JSON.stringify({ ...current, admin: true, adminRole: 'full', mfaTimes: times })
  });
}

// POST /admin-mfa  (Bearer = any valid Firebase sign-in whose e-mail is listed in adminUsernames)
//   { op:'status' }                          -> { ok, enrolled, username }
//   { op:'verify', code }                    -> { ok }   (sets the mfaTimes claim; page then refreshes its ID token)
//   { op:'enroll_confirm', secret, code }    -> { ok }   (first time only: saves totpSecret, then same as verify)
async function handleAdminMfa(request, env) {
  const m = /^Bearer\s+(.+)$/i.exec(request.headers.get('Authorization') || '');
  if (!m) return corsJsonAdmin({ ok: false, error: 'Sign in again.' }, 401);
  let payload;
  try { payload = await verifyFirebaseIdToken(env, m[1]); } catch (e) { return corsJsonAdmin({ ok: false, error: 'Sign in again.' }, 401); }
  if (!payload.email || !(await adminSessionAllowed(env, payload))) return corsJsonAdmin({ ok: false, error: 'NOT_ADMIN' }, 403);
  let b;
  try { b = await request.json(); } catch (e) { return corsJsonAdmin({ ok: false, error: 'Bad request' }, 400); }
  const op = String((b && b.op) || '');
  const rows = await queryEqualString(env, 'adminUsernames', 'email', String(payload.email).toLowerCase(), 5);
  if (!rows.length) return corsJsonAdmin({ ok: false, error: 'NOT_ADMIN' }, 403);
  const row = rows[0];
  if (!(await adminDocIsWorkerMade(env, row.id, row.fields))) return corsJsonAdmin({ ok: false, error: 'NOT_ADMIN' }, 403);
  const username = row.id;
  const secret = wStr(row.fields.totpSecret);

  if (op === 'status') {
    if (memRateHit('adminMfaStatus', payload.sub, 30, 60)) return corsJsonAdmin({ ok: false, error: 'TOO_MANY' }, 429);
    return corsJsonAdmin({ ok: true, enrolled: !!secret, username });
  }

  if (op !== 'verify' && op !== 'enroll_confirm') return corsJsonAdmin({ ok: false, error: 'Bad request' }, 400);
  // 8 wrong-or-right attempts per sign-in per 15 min, counted in Firestore (fails closed)
  if (await rateLimitHit(env, 'adminMfa', payload.sub, 8, 900, true)) return corsJsonAdmin({ ok: false, error: 'TOO_MANY' }, 429);
  const code = String(b.code || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(code)) return corsJsonAdmin({ ok: false, error: 'WRONG_CODE' }, 400);

  if (op === 'verify') {
    if (!secret) return corsJsonAdmin({ ok: false, error: 'NOT_ENROLLED' }, 409);
    if (!(await verifyTotpServer(secret, code))) return corsJsonAdmin({ ok: false, error: 'WRONG_CODE' }, 403);
  } else {
    if (secret) return corsJsonAdmin({ ok: false, error: 'ALREADY_ENROLLED' }, 409);
    if (String(env.ADMIN_ENROLL_OPEN || '') !== '1') return corsJsonAdmin({ ok: false, error: 'ENROLL_CLOSED' }, 403);
    const newSecret = String(b.secret || '').toUpperCase();
    if (!/^[A-Z2-7]{32}$/.test(newSecret)) return corsJsonAdmin({ ok: false, error: 'Bad secret' }, 400);
    if (!(await verifyTotpServer(newSecret, code))) return corsJsonAdmin({ ok: false, error: 'WRONG_CODE' }, 403);
    await patchDoc(env, `adminUsernames/${username}`, { totpSecret: newSecret }, ['totpSecret']);
  }
  await grantAdminMfa(env, payload);
  return corsJsonAdmin({ ok: true });
}
function isMfaAdmin(env, payload) {
  if (!payload || payload.admin !== true) return false;
  if (!hasSecondFactor(payload)) return false;
  return true;
}

async function handleAdminResetMfa(request, env) {
  const m = /^Bearer\s+(.+)$/i.exec(request.headers.get('Authorization') || '');
  let payload = null;
  if (m) { try { payload = await verifyFirebaseIdToken(env, m[1]); } catch (e) { payload = null; } }
  // always needs a real second factor, whatever REQUIRE_ADMIN_MFA says: this removes someone's 2FA
  if (!payload || payload.admin !== true || !hasSecondFactor(payload)) return corsJsonAdmin({ ok: false, error: 'Unauthorized' }, 401);
  let body;
  try { body = await request.json(); } catch (e) { return corsJsonAdmin({ ok: false }, 400); }
  const username = String((body && body.username) || '').trim().toLowerCase();
  if (!/^[a-z0-9_.]{3,64}$/.test(username)) return corsJsonAdmin({ ok: false, error: 'Bad username' }, 400);
  const doc = await getDoc(env, `adminUsernames/${username}`);
  if (!doc || !doc.fields.email) return corsJsonAdmin({ ok: false, error: 'Unknown admin' }, 404);
  const lookup = await identityToolkit(env, 'accounts:lookup', { email: [String(doc.fields.email).toLowerCase()] });
  const user = (lookup.users || [])[0];
  if (!user) return corsJsonAdmin({ ok: false, error: 'No Auth user' }, 404);
  await identityToolkit(env, 'accounts:update', {
    localId: user.localId,
    mfa: { enrollments: [] },                                // removes every enrolled factor
    validSince: String(Math.floor(Date.now() / 1000))        // and kills their current sessions
  });
  await patchDoc(env, `adminUsernames/${username}`, { mfaEnrolled: false }, ['mfaEnrolled']);
  console.warn('admin MFA reset', username, 'by', payload.email || payload.sub);
  return corsJsonAdmin({ ok: true });
}

// ---------------------------------------------------------------------------
// Bot / abuse gate for the customer endpoints: Cloudflare Turnstile + Firebase App Check
// ---------------------------------------------------------------------------
// Both are OFF until their variables exist, so deploying this file changes nothing by itself:
//   TURNSTILE_SECRET      (secret)  -> Turnstile enforced; the browser must send cfToken in the JSON body
//   APPCHECK_ENFORCE=1    (variable)-> App Check enforced; the browser must send X-Firebase-AppCheck
// With APPCHECK_ENFORCE unset, App Check runs in monitor mode (invalid/missing tokens are only logged).
// Turnstile is enforced ONLY on /register-user (login); orders/top-ups/check-player never need it (App Check + rate limits still apply).
// /check-player is NOT gated by Turnstile: it is read-only, needs a signed-in user and is rate-limited (STRICT_LIMIT),
// and Turnstile hangs for users on VPN / data-saver so the name check never finished.
const GATED_PATHS = new Set(['/register-user', '/create-order', '/create-topup', '/wallet-order-code']);
const APPCHECK_JWKS_URL = 'https://firebaseappcheck.googleapis.com/v1/jwks';
let cachedAppCheckKeys = null;

async function loadAppCheckKeys(force) {
  const nowMs = Date.now();
  if (cachedAppCheckKeys && !force && cachedAppCheckKeys.expires > nowMs) return cachedAppCheckKeys.keys;
  if (cachedAppCheckKeys && force && nowMs - cachedAppCheckKeys.fetchedAt < 60 * 1000) return cachedAppCheckKeys.keys;
  const res = await fetch(APPCHECK_JWKS_URL);
  if (!res.ok) throw new Error('Could not load App Check keys');
  const jwks = await res.json();
  const keys = {};
  for (const jwk of (jwks.keys || [])) {
    keys[jwk.kid] = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  }
  cachedAppCheckKeys = { keys, expires: nowMs + 3600 * 1000, fetchedAt: nowMs };
  return keys;
}

async function verifyAppCheckToken(env, token) {
  if (typeof token !== 'string' || token.length > 4096) return false;
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  try {
    const header = JSON.parse(new TextDecoder().decode(base64urlToBytes(parts[0])));
    const payload = JSON.parse(new TextDecoder().decode(base64urlToBytes(parts[1])));
    if (header.alg !== 'RS256' || !header.kid) return false;
    let keys = await loadAppCheckKeys(false);
    let key = keys[header.kid];
    if (!key) { keys = await loadAppCheckKeys(true); key = keys[header.kid]; }
    if (!key) return false;
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, base64urlToBytes(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]));
    if (!ok) return false;
    const projectNumber = String(env.FIREBASE_PROJECT_NUMBER || '666629360027');
    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== 'number' || payload.exp <= now) return false;
    if (payload.iss !== `https://firebaseappcheck.googleapis.com/${projectNumber}`) return false;
    const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!aud.includes(`projects/${projectNumber}`)) return false;
    if (env.FIREBASE_WEB_APP_ID && payload.sub !== env.FIREBASE_WEB_APP_ID) return false;
    return true;
  } catch (e) { return false; }
}

async function verifyTurnstileToken(env, token, ip, expectedAction) {
  if (typeof token !== 'string' || !token || token.length > 2048) return false;
  const form = new FormData();
  form.append('secret', env.TURNSTILE_SECRET);
  form.append('response', token);
  if (ip && ip !== 'unknown') form.append('remoteip', ip);
  try {
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: form });
    const d = await r.json();
    if (!d || d.success !== true) return false;
    if (expectedAction && d.action && d.action !== expectedAction) return false;
    const hosts = (storeOriginList(env) || []).map(o => { try { return new URL(o).hostname; } catch (e) { return ''; } });
    if (d.hostname && hosts.length && !hosts.includes(d.hostname)) return false;
    return true;
  } catch (e) { return false; }   // Turnstile unreachable -> fail closed
}

async function edgeGate(request, env, url) {
  if (request.method !== 'POST' || !GATED_PATHS.has(url.pathname)) return null;
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const deny = (code, msg) => corsJson({ ok: false, error: msg, code }, 403);

  // App Check
  const acTok = request.headers.get('X-Firebase-AppCheck') || '';
  const acOk = acTok ? await verifyAppCheckToken(env, acTok) : false;
  if (!acOk) {
    if (String(env.APPCHECK_ENFORCE || '') === '1') return deny('APPCHECK', 'This app could not be verified. Reload the page and try again.');
    console.warn('app-check (monitor): missing/invalid token on', url.pathname);
  }

  // Turnstile
  if (env.TURNSTILE_SECRET && url.pathname === '/register-user') {   // Turnstile = login only
    let cfToken = '', idTok = '';
    try { const b = await request.clone().json(); cfToken = b && b.cfToken; idTok = b && b.idToken; } catch (e) { cfToken = ''; }
    const action = url.pathname.slice(1).replace(/[^a-z0-9_-]/gi, '-');
    // Telegram sign-ins (Mini App / Telegram login) are already verified by Telegram: a valid Firebase token whose uid is tg_* needs no Turnstile.
    let tgSignIn = false;
    if (!cfToken && typeof idTok === 'string' && idTok) {
      try { const pl = await verifyFirebaseIdToken(env, idTok); tgSignIn = !!(pl && String(pl.sub || '').startsWith('tg_')); } catch (e) { tgSignIn = false; }
    }
    if (!tgSignIn && !(await verifyTurnstileToken(env, cfToken, ip, action))) {
      if (url.pathname === '/register-user' && String(env.FORM_ONLY || '') !== '0') return await banNonFormCaller(request, env, url, 'sign-up without a valid Turnstile check (not the login form)');
      return deny('BOT_CHECK', 'Security check failed. Please try again.');
    }
  }
  return null;
}

function corsHeadersAdmin() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Sync-Secret, X-API-Key, X-Idempotency-Key'
  };
}
function corsJsonAdmin(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeadersAdmin() }
  });
}
function corsPreflightAdmin() {
  return new Response(null, { status: 204, headers: corsHeadersAdmin() });
}

function base64urlToBytes(str) {
  let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
}

function timingSafeEqualStr(a, b) {
  const ea = new TextEncoder().encode(String(a));
  const eb = new TextEncoder().encode(String(b));
  if (ea.length !== eb.length) return false;
  let diff = 0;
  for (let i = 0; i < ea.length; i++) diff |= ea[i] ^ eb[i];
  return diff === 0;
}

function safeParseJson(str) {
  try { return str ? JSON.parse(str) : null; } catch (e) { return null; }
}

// Same JWT-bearer flow as getAccessToken(), but for an arbitrary scope, with
// its own cache. getAccessToken() is left untouched on purpose (it carries the
// whole cron/webhook load).
async function mintServiceAccountToken(env, scope) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const claim = {
    iss: env.FIREBASE_CLIENT_EMAIL,
    scope,
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600
  };
  const signingInput = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(claim))}`;
  const key = await importPrivateKey(env.FIREBASE_PRIVATE_KEY);
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(signingInput));
  const jwt = `${signingInput}.${base64url(signature)}`;
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${jwt}`
  });
  const data = await res.json();
  if (!data.access_token) throw new Error('Service-account auth failed: ' + JSON.stringify(data));
  return { token: data.access_token, expires: now + (data.expires_in || 3600) };
}

async function getAuthAdminToken(env) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedAuthAdminToken && cachedAuthAdminToken.expires > now + 60) return cachedAuthAdminToken.token;
  cachedAuthAdminToken = await mintServiceAccountToken(env, AUTH_ADMIN_SCOPE);
  return cachedAuthAdminToken.token;
}

async function identityToolkit(env, action, body) {
  const token = await getAuthAdminToken(env);
  const res = await fetch(`https://identitytoolkit.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/${action}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify(body)
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`identitytoolkit ${action} failed: ${res.status} ${JSON.stringify(data).slice(0, 300)}`);
  return data;
}

// Google's public keys that sign Firebase ID tokens. Cached per isolate; an
// unknown `kid` triggers at most one refetch per minute so garbage tokens
// can't turn this into a request amplifier.
async function loadGoogleSigningKeys(force) {
  const nowMs = Date.now();
  if (cachedJwks && !force && cachedJwks.expires > nowMs) return cachedJwks.keys;
  if (cachedJwks && force && nowMs - cachedJwks.fetchedAt < 60 * 1000) return cachedJwks.keys;
  const res = await fetch(GOOGLE_SECURETOKEN_JWKS_URL);
  if (!res.ok) throw new Error('Could not load Google signing keys');
  const jwks = await res.json();
  const keys = {};
  for (const jwk of (jwks.keys || [])) {
    keys[jwk.kid] = await crypto.subtle.importKey(
      'jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']
    );
  }
  const m = /max-age=(\d+)/.exec(res.headers.get('cache-control') || '');
  const ttlMs = (m ? Math.min(parseInt(m[1], 10), 24 * 3600) : 3600) * 1000;
  cachedJwks = { keys, expires: nowMs + ttlMs, fetchedAt: nowMs };
  return keys;
}

// Verifies a Firebase Auth ID token exactly as documented for custom backends:
// RS256 signature against Google's keys, then exp/iat/auth_time, aud === project
// id, iss === https://securetoken.google.com/<project>, non-empty sub.
// Returns the decoded payload (custom claims appear as top-level fields).
async function verifyFirebaseIdToken(env, idToken) {
  if (typeof idToken !== 'string') throw new Error('missing token');
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new Error('malformed token');
  let header, payload;
  try {
    header = JSON.parse(new TextDecoder().decode(base64urlToBytes(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(base64urlToBytes(parts[1])));
  } catch (e) { throw new Error('malformed token'); }
  if (header.alg !== 'RS256' || !header.kid) throw new Error('bad token header');

  let keys = await loadGoogleSigningKeys(false);
  let key = keys[header.kid];
  if (!key) { keys = await loadGoogleSigningKeys(true); key = keys[header.kid]; }
  if (!key) throw new Error('unknown signing key');

  const ok = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5', key, base64urlToBytes(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1])
  );
  if (!ok) throw new Error('bad signature');

  const now = Math.floor(Date.now() / 1000);
  const skew = 300;
  if (typeof payload.exp !== 'number' || payload.exp <= now) throw new Error('token expired');
  if (typeof payload.iat !== 'number' || payload.iat > now + skew) throw new Error('token issued in the future');
  if (typeof payload.auth_time === 'number' && payload.auth_time > now + skew) throw new Error('bad auth_time');
  if (payload.aud !== env.FIREBASE_PROJECT_ID) throw new Error('wrong audience');
  if (payload.iss !== `https://securetoken.google.com/${env.FIREBASE_PROJECT_ID}`) throw new Error('wrong issuer');
  if (typeof payload.sub !== 'string' || !payload.sub) throw new Error('missing subject');
  // Google service accounts (firebase-adminsdk-..., ...@developer.gserviceaccount.com) are NOT customers. Someone holding a
  // service-account key can mint a "Google" sign-in for it; refuse it on EVERY path (register, orders, my-state, admin).
  if (/@([a-z0-9-]+\.)*gserviceaccount\.com$/i.test(String(payload.email || '').trim())) throw new Error('service account sign-in not allowed');
  // A token claiming admin that fails the lockdown check is treated as a normal user.
  if (payload.admin === true && !(await adminSessionAllowed(env, payload))) { delete payload.admin; delete payload.adminRole; delete payload.mfaTimes; }
  return payload;
}

// ---------------------------------------------------------------------------
// Customer registration  (POST /register-user  { idToken } -> { ok, userId, created, banned })
// ---------------------------------------------------------------------------
// The browser never invents a customer ID. After a verified Google / Telegram
// sign-in the store posts the Firebase ID token here and the Worker:
//   1. verifies the token,
//   2. returns the customer's EXISTING ID if this sign-in already owns one
//      (every existing customer keeps their current ID and wallet),
//   3. otherwise issues a fresh random ID, creates users/{id} with a zero
//      wallet, links the sign-in to it, and sends the new customer's details
//      to the admin Telegram chat.
// A link doc (googleAccounts/telegramAccounts/...) is client-writable, so it is
// never trusted on its own: the users doc must also be owned by this sign-in
// (authUid, or the verified e-mail on it).
const CUSTOMER_ID_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // same alphabet the store used for guest IDs

function makeCustomerId() {
  const n = CUSTOMER_ID_ALPHABET.length;
  const limit = 256 - (256 % n); // rejection sampling: no modulo bias
  let out = '';
  while (out.length < 8) {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    for (const b of bytes) {
      if (b < limit && out.length < 8) out += CUSTOMER_ID_ALPHABET[b % n];
    }
  }
  return PCA_PREFIX + out; // every ID this Worker issues starts with PCA-
}

function customerSignInKind(payload) {
  const uid = String(payload.sub || '');
  const provider = payload.firebase && payload.firebase.sign_in_provider;
  if (uid.startsWith('tg_')) return { kind: 'telegram', coll: 'telegramAccounts', label: 'Telegram' };
  if (provider === 'google.com') return { kind: 'google', coll: 'googleAccounts', label: 'Google' };
  if (provider === 'facebook.com') return { kind: 'facebook', coll: 'facebookAccounts', label: 'Facebook' };
  return null;
}

function customerOwnsUserDoc(user, payload, kind) {
  const f = user.fields;
  if (wStr(f.authUid) === String(payload.sub)) return true;
  const email = wStr(payload.email).toLowerCase();
  const verified = payload.email_verified === true;
  if (kind === 'google' && verified && email && wStr(f.googleEmail).toLowerCase() === email) return true;
  if (kind === 'facebook' && verified && email && wStr(f.facebookEmail).toLowerCase() === email) return true;
  return false;
}

async function queryOneUserBy(env, field, value) {
  const token = await getAccessToken(env);
  const res = await fetch(`${firestoreDocsBase(env)}:runQuery`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ structuredQuery: {
      from: [{ collectionId: 'users' }],
      where: { fieldFilter: { field: { fieldPath: field }, op: 'EQUAL', value: { stringValue: String(value) } } },
      limit: 1
    } })
  });
  if (!res.ok) throw new Error('user lookup failed (' + res.status + ')');
  const rows = await res.json();
  const hit = Array.isArray(rows) ? rows.find(r => r && r.document) : null;
  if (!hit) return null;
  return { id: hit.document.name.split('/').pop(), fields: decodeFields(hit.document.fields || {}) };
}

async function findExistingCustomer(env, payload, sign) {
  const uid = String(payload.sub);
  if (sign) {
    const link = await getDoc(env, `${sign.coll}/${uid}`);
    const gid = link ? wStr(link.fields.guestId) : '';
    if (gid) {
      const user = await getDoc(env, `users/${gid}`);
      if (user) {
        let ok = customerOwnsUserDoc(user, payload, sign.kind);
        // Older Telegram accounts were linked before authUid was claimed on the doc.
        if (!ok && sign.kind === 'telegram' && !wStr(user.fields.authUid) && wStr(user.fields.telegramId) === uid.slice(3)) ok = true;
        if (ok) return { id: gid, fields: user.fields };
      }
    }
  }
  // A users doc already claimed by this exact sign-in (also covers e-mail accounts).
  const claimed = await queryOneUserBy(env, 'authUid', uid);
  if (claimed) return claimed;
  // Google / Facebook: a wallet already verified to this e-mail.
  const email = wStr(payload.email).toLowerCase();
  if (sign && email && payload.email_verified === true) {
    if (sign.kind === 'google') { const u = await queryOneUserBy(env, 'googleEmail', email); if (u) return u; }
    if (sign.kind === 'facebook') { const u = await queryOneUserBy(env, 'facebookEmail', email); if (u) return u; }
  }
  return null;
}

// PATCH with currentDocument.exists=false: true if created, false if it already exists.
async function createDocIfAbsent(env, path, fields) {
  const token = await getAccessToken(env);
  const encoded = {};
  for (const k in fields) encoded[k] = encodeValue(fields[k]);
  const res = await fetch(`${firestoreDocsBase(env)}/${path}?currentDocument.exists=false`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ fields: encoded })
  });
  if (res.ok) return true;
  const body = await res.json().catch(() => ({}));
  const status = body && body.error && body.error.status;
  if (status === 'ALREADY_EXISTS' || status === 'FAILED_PRECONDITION' || res.status === 409) return false;
  throw new Error('createDocIfAbsent failed (' + res.status + ')');
}

function notifyNewCustomer(env, ctx, info) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return;
  const nowStr = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  const custRows = [
    ['🆔 ID', String(info.id)],
    ['👤 Name', String(info.name || '-')],
    ['🔑 Sign-in', String(info.label)],
    info.email ? ['📧 Email', String(info.email)] : null,
    info.telegramId ? ['✈️ Telegram ID', String(info.telegramId)] : null,
    info.username ? ['🏷️ Username', '@' + info.username] : null,
    ['💼 Wallet', '0 MMK'],
    ['🕐 Time', nowStr]
  ].filter(Boolean);
  const lines = [
    'New customer registered',
    `ID: <code>${esc(info.id)}</code>`,
    `Name: ${esc(info.name || '-')}`,
    `Sign-in: ${esc(info.label)}`
  ];
  if (info.email) lines.push(`Email: ${esc(info.email)}`);
  if (info.telegramId) lines.push(`Telegram ID: <code>${esc(info.telegramId)}</code>`);
  if (info.username) lines.push(`Username: @${esc(info.username)}`);
  lines.push('Wallet: 0 MMK');
  lines.push(`Time: ${new Date().toISOString().replace('T', ' ').slice(0, 19)} UTC`);
  ctx.waitUntil(
    sendRichAlert(env, { title: '🆕 New customer registered', rows: custRows, html: lines.join('\n') })
      .catch(e => console.error('new-customer Telegram notice failed', e && e.message))
  );
}

// ---------------------------------------------------------------------------
// PCA guard  (customer ID must be one this Worker issued + a rotating device code)
// ---------------------------------------------------------------------------
// 1. ID rule.  Every ID the Worker issues is "PCA-XXXXXXXX". When a request names an ID (body.userId)
//    that is NOT the caller's own account (proven by the Firebase token):
//      - no "PCA-" in front                       -> banned at once
//      - "PCA-" but users/{id} was never created by this Worker (no registeredBy:'worker', no
//        pcaKeys record)                          -> banned at once
//      - a real Worker-issued ID of somebody else -> ignored (the token decides the account) and
//        counted; 5 of these in 10 minutes -> banned.
//    Older customers keep their old ID: it is accepted because the token proves they own it.
// 2. Code rule.  /register-user hands every device a private random code (pcaKey, max 5 devices); only its
//    HMAC is stored in pcaKeys/{id}. Each request must carry it. Once a code is verified and is at least
//    1 minute old it is replaced by a new one, which comes back in the reply as pcaKey (the old one still
//    works 5 minutes so a lost reply / second tab never locks anybody out).
// 3. Ban = users/{id}.banned = true (the customer's own account), plus pcaBans/{firebaseUid} so that sign-in
//    cannot register a new account. Admin: unban by clearing users/{id}.banned and deleting pcaBans/{uid}.
// Variables: ID_PEPPER (secret, 32+ random chars) - needed for codes.
//            PCA_KEY_ENFORCE=1 - requests without a valid code are refused (default: logged only, so the
//            store keeps working until it sends pcaKey).   PCA_BAN_MODE=monitor - alert only, never ban.
const PCA_PREFIX = 'PCA-';
const PCA_ROTATE_MS = 60 * 1000;
const PCA_GRACE_MS = 5 * 60 * 1000;
const PCA_MAX_DEVICES = 5;
const _pcaOut = new WeakMap();   // request -> new code to put in the reply
const _pcaCache = new Map();     // id -> { at, rec }
const _pcaBusy = new Set();      // ids being rotated right now in this isolate

function pcaNewCode() {
  const b = crypto.getRandomValues(new Uint8Array(24));
  return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function pcaHash(env, id, code) {
  const pepper = String(env.ID_PEPPER || '');
  if (pepper.length < 24) return '';
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pepper), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(id + ':' + code));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}
async function pcaLoad(env, id, fresh) {
  const hit = _pcaCache.get(id);
  if (!fresh && hit && Date.now() - hit.at < 30000) return hit.rec;
  const d = await getDoc(env, `pcaKeys/${id}`);
  const rec = d ? { keys: Array.isArray(d.fields.keys) ? d.fields.keys : [] } : null;
  _pcaCache.set(id, { at: Date.now(), rec });
  if (_pcaCache.size > 2000) _pcaCache.clear();
  return rec;
}
async function pcaSave(env, id, keys) {
  const r = await patchDoc(env, `pcaKeys/${id}`, { keys, legacy: !id.startsWith(PCA_PREFIX), createdBy: 'worker', updatedAt: new Date() }, ['keys', 'legacy', 'createdBy', 'updatedAt']);
  if (r && r.error) throw new Error('pcaKeys write failed');
  _pcaCache.set(id, { at: Date.now(), rec: { keys } });
}
// New device code for this customer (called only after a verified sign-in). '' = codes switched off / failed.
async function pcaIssue(env, id) {
  try {
    const code = pcaNewCode();
    const h = await pcaHash(env, id, code);
    if (!h) return '';
    const rec = await pcaLoad(env, id, true);
    await pcaSave(env, id, [{ h, at: Date.now() }, ...(rec ? rec.keys : [])].slice(0, PCA_MAX_DEVICES));
    return code;
  } catch (e) { console.error('pcaIssue failed', id, e && e.message); return ''; }
}
// -> { ok, newCode?, off? }
async function pcaCheck(env, id, code) {
  const given = String(code || '');
  if (given.length < 20 || given.length > 80) return { ok: false, known: !!(await pcaLoad(env, id, false)) };
  const h = await pcaHash(env, id, given);
  if (!h) return { ok: true, off: true };
  const find = (rec) => {
    if (!rec) return -1;
    const now = Date.now();
    return rec.keys.findIndex(k => (k.h && timingSafeEqualStr(String(k.h), h)) || (k.ph && Number(k.pu) > now && timingSafeEqualStr(String(k.ph), h)));
  };
  let rec = await pcaLoad(env, id, false), i = find(rec);
  if (i < 0) { rec = await pcaLoad(env, id, true); i = find(rec); } // another isolate may have rotated it
  if (i < 0) return { ok: false, known: !!rec };
  const k = rec.keys[i];
  const viaPrev = !(k.h && timingSafeEqualStr(String(k.h), h));
  // Only the CURRENT code rotates. The replaced one just keeps working for the grace time (a second tab
  // or a lost reply must not invalidate the new code the first tab already received).
  if (!viaPrev && Date.now() - Number(k.at || 0) >= PCA_ROTATE_MS && !_pcaBusy.has(id)) {
    _pcaBusy.add(id);
    try {
      const fresh = await pcaLoad(env, id, true);
      const j = find(fresh);
      if (j >= 0) {
        const nc = pcaNewCode(), nh = await pcaHash(env, id, nc), keys = fresh.keys.slice();
        keys[j] = { h: nh, at: Date.now(), ph: h, pu: Date.now() + PCA_GRACE_MS };
        await pcaSave(env, id, keys);
        return { ok: true, newCode: nc };
      }
    } catch (e) { console.error('pca rotate failed', id, e && e.message); }
    finally { _pcaBusy.delete(id); }
  }
  return { ok: true };
}
async function pcaIsBanned(env, uid) {
  try { return !!(await getDoc(env, `pcaBans/${encodeURIComponent(uid)}`)); }
  catch (e) { return false; }
}
async function pcaBan(env, request, payload, customer, hint, reason) {
  const monitor = String(env.PCA_BAN_MODE || '') === 'monitor';
  const ip = request.headers.get('CF-Connecting-IP') || '';
  console.warn('PCA guard:', monitor ? 'MONITOR' : 'BAN', reason, 'uid=' + payload.sub, 'id=' + (customer ? customer.id : '-'), 'hint=' + String(hint).slice(0, 40));
  try {
    if (!monitor) {
      await patchDoc(env, `pcaBans/${encodeURIComponent(String(payload.sub))}`, { uid: String(payload.sub), reason, hint: String(hint).slice(0, 80), userId: customer ? customer.id : '', ip, at: new Date() }, ['uid', 'reason', 'hint', 'userId', 'ip', 'at']);
      if (customer) await patchDoc(env, `users/${customer.id}`, { banned: true, bannedReason: 'PCA guard: ' + reason, bannedAt: new Date() }, ['banned', 'bannedReason', 'bannedAt']);
    }
    await sendRichAlert(env, {
      title: monitor ? '🟡 PCA guard (monitor)' : '🚫 PCA guard ban',
      rows: [['⚠️ Reason', reason], ['🆔 Own ID', customer ? customer.id : '-'], ['📨 ID sent', String(hint).slice(0, 40) || '-'], ['🔑 Sign-in', String(payload.sub).slice(0, 40)], ['🌐 IP', ip || '-']],
      html: `${monitor ? '🟡 PCA guard (monitor only)' : '🚫 PCA guard ban'}\nReason: ${esc(reason)}\nOwn ID: <code>${esc(customer ? customer.id : '-')}</code>\nID sent: <code>${esc(String(hint).slice(0, 40))}</code>\nIP: ${esc(ip)}`
    }).catch(() => {});
  } catch (e) { console.error('pcaBan failed', e && e.message); }
  return monitor ? {} : { error: badRequest('Your account has been restricted. Contact support.', 403) };
}
async function pcaGuard(env, request, payload, body, customer) {
  const uid = String(payload.sub);
  const hint = wStr(body && body.userId).trim();
  if (!customer && await pcaIsBanned(env, uid)) return { error: badRequest('Your account has been restricted. Contact support.', 403, 'BANNED') };

  // 1. ID rule
  if (hint && !(customer && customer.id === hint)) {
    let reason = '';
    if (!CLEAN_ID.test(hint)) reason = 'malformed ID';
    else if (!hint.startsWith(PCA_PREFIX)) reason = 'ID without PCA prefix';
    else {
      const u = await getDoc(env, `users/${hint}`);
      if (!u || (wStr(u.fields.registeredBy) !== 'worker' && !(await pcaLoad(env, hint, false)))) reason = 'PCA ID not created by the Worker';
    }
    if (reason) return pcaBan(env, request, payload, customer, hint, reason);
    // a real Worker-issued ID that belongs to somebody else: ignored, but repeated tries are banned
    if (await rateLimitHit(env, 'pcaMismatch', uid, 5, 600, true)) return pcaBan(env, request, payload, customer, hint, 'ID of another account used 5 times');
  }

  // 2. code rule
  if (customer) {
    const r = await pcaCheck(env, customer.id, body && body.pcaKey);
    if (r.ok) { if (r.newCode) _pcaOut.set(request, r.newCode); return {}; }
    if (String(env.PCA_KEY_ENFORCE || '') !== '1') { console.warn('PCA guard: missing/invalid code (not enforced)', customer.id); return {}; }
    return { error: badRequest('Please sign in again to verify this device.', 403, r.known ? 'BAD_KEY' : 'NEED_LOGIN') };
  }
  return {};
}
// Puts the rotated code into the JSON reply of a customer endpoint.
async function pcaOut(request, resPromise) {
  const res = await resPromise;
  const code = _pcaOut.get(request);
  if (!code) return res;
  try {
    const j = await res.clone().json();
    if (j && typeof j === 'object' && !Array.isArray(j)) {
      j.pcaKey = code;
      return new Response(JSON.stringify(j), { status: res.status, headers: res.headers });
    }
  } catch (e) { /* not JSON: leave as is */ }
  return res;
}

// POST /check-player  { idToken, game, serverRegion, playerId, serverId }  ->  { ok, name }
// The In-Game ID name check, done by the Worker (the same G2Bulk check the Telegram bot uses), so the
// website never calls the provider from the customer's phone and no VPN is needed.
async function handleCheckPlayer(request, env) {
  const auth = await authCustomerRequest(request, env, 'checkPlayer', 90, 300); // one name check can ask several regions of the same game
  if (auth.error) return auth.error;
  const b = auth.body;
  const f = { game: cleanStr(b.game, 120), serverRegion: cleanStr(b.serverRegion, 80), playerId: cleanStr(b.playerId, 64), serverId: cleanStr(b.serverId, 64) };
  if (!f.game || !f.playerId) return badRequest('Please enter your In-Game ID.');
  const games = await getGamesCached(env, 300000); // name check only needs game name / code: 5 min cache, not a full re-read every 30 s
  const g = games.find(x => wStr(x.fields.name) === f.game && wStr(x.fields.serverName) === f.serverRegion);
  if (!g || !g.fields.g2bulkCode) return corsJson({ ok: true, supported: false }); // other providers keep their own check
  const r = await verifyPlayerName(env, f, { gamesMaxAgeMs: 300000 });
  if (!r.ok && r.retry) return badRequest(r.reason, 503, 'ID_CHECK_UNAVAILABLE'); // provider down: the store treats it as "unknown"
  if (!r.ok) return corsJson({ ok: true, supported: true, valid: false });        // a real "this ID does not exist"
  return corsJson({ ok: true, supported: true, valid: true, name: r.name || '', info: r.info || {} });
}


// Public G2Bulk data (no API key needed). Kept 60 s in this isolate's memory and shared between simultaneous
// callers, so many customers opening the same voucher page cost ONE provider call a minute, not one each.
const _g2bCat = new Map(); // id -> { ts, text } | { promise }
const G2B_CAT_TTL_MS = 60 * 1000;
async function handleG2BulkCategory(request, env, url) {
  const id = String(url.searchParams.get('id') || '');
  if (!/^\d{1,8}$/.test(id)) return corsJson({ success: false, message: 'Bad category' }, 400);
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  if (memRateHit('g2bCategory', ip, 120, 60)) return corsJson({ success: false, message: 'Too many requests' }, 429);
  const json = (text, status = 200) => new Response(text, { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': status === 200 ? 'public, max-age=30' : 'no-store' } });
  const hit = _g2bCat.get(id);
  if (hit && hit.text && Date.now() - hit.ts < G2B_CAT_TTL_MS) return json(hit.text);
  if (hit && hit.promise) { const r = await hit.promise; return json(r.text, r.status); }
  const promise = (async () => {
    const res = await fetch(`https://api.g2bulk.com/v1/category/${id}`, { signal: AbortSignal.timeout(8000) });
    const text = await res.text();
    let data = null; try { data = JSON.parse(text); } catch (e) { data = null; }
    if (!res.ok || !data || data.success === false) {
      return { status: res.status >= 400 && res.status < 600 ? res.status : 502, text: JSON.stringify({ success: false, message: (data && data.message) || ('G2Bulk HTTP ' + res.status) }) };
    }
    return { status: 200, text };
  })();
  _g2bCat.set(id, { promise });
  try {
    const r = await promise;
    if (r.status === 200) _g2bCat.set(id, { ts: Date.now(), text: r.text }); else _g2bCat.delete(id);
    if (_g2bCat.size > 200) for (const [k, v] of _g2bCat) if (v.ts && Date.now() - v.ts > G2B_CAT_TTL_MS) _g2bCat.delete(k);
    return json(r.text, r.status);
  } catch (e) {
    _g2bCat.delete(id);
    return corsJson({ success: false, message: 'G2Bulk is unavailable right now' }, 503);
  }
}

// ---- Admin panel -> provider proxy ------------------------------------------------------------------------------
// The admin page rewrites every call to api.g2bulk.com / api.telegram.org into POST /admin-proxy?m=<METHOD>&u=<url>.
// Only a signed-in admin that passed MFA is served; only these two hosts are reachable (no open proxy); the
// original body and the headers Content-Type / X-API-Key / X-Idempotency-Key are passed through untouched.
// If the page sends no X-API-Key for G2Bulk, the Worker adds the one saved in settings/g2bulk.
// api.ipify.org (the admin's own IP) is answered from the connection itself.
const PROXY_HOSTS = new Set(['api.g2bulk.com', 'api.telegram.org']);
let _g2bKeyMem = { key: '', exp: 0 };
async function g2bulkKeyForProxy(env) {
  if (_g2bKeyMem.exp > Date.now()) return _g2bKeyMem.key;
  const d = await getDoc(env, 'settings/g2bulk');
  const key = d ? wStr(d.fields.apiKey) : '';
  _g2bKeyMem = { key, exp: Date.now() + 60000 };
  return key;
}
async function handleAdminProxy(request, env, url) {
  const m = /^Bearer\s+(.+)$/i.exec(request.headers.get('Authorization') || '');
  if (!m) return corsJsonAdmin({ ok: false, error: 'Sign in again.' }, 401);
  let payload;
  try { payload = await verifyFirebaseIdToken(env, m[1]); } catch (e) { return corsJsonAdmin({ ok: false, error: 'Sign in again.' }, 401); }
  if (payload.admin !== true || !hasSecondFactor(payload)) return corsJsonAdmin({ ok: false, error: 'Admin only.' }, 403);
  if (memRateHit('adminProxy', payload.sub, 900, 60)) return corsJsonAdmin({ ok: false, error: 'Too many requests' }, 429);

  let target;
  try { target = new URL(url.searchParams.get('u') || ''); } catch (e) { return corsJsonAdmin({ ok: false, error: 'Bad target' }, 400); }
  if (target.protocol === 'https:' && target.hostname === 'api.ipify.org') {
    return corsJsonAdmin({ ip: request.headers.get('CF-Connecting-IP') || 'unknown' });
  }
  // The JCPlays proxy Worker (settings/jcplays.proxyUrl or JCPLAYS_PROXY_URL) is allowed too - that exact URL only.
  let jcProxyOk = false;
  if (target.protocol === 'https:' && !PROXY_HOSTS.has(target.hostname)) {
    try {
      const jd = await getDoc(env, 'settings/jcplays');
      const pu = jcplaysProxyUrl(env, jd && jd.fields);
      if (pu) { const pr = new URL(pu); jcProxyOk = pr.protocol === 'https:' && pr.host === target.host && pr.pathname === target.pathname; }
    } catch (e) { jcProxyOk = false; }
  }
  if (target.protocol !== 'https:' || target.username || target.password || target.port || (!PROXY_HOSTS.has(target.hostname) && !jcProxyOk)) {
    return corsJsonAdmin({ ok: false, error: 'Target not allowed' }, 403);
  }
  if (target.hostname === 'api.telegram.org' && !/^\/bot\d+:[A-Za-z0-9_-]+\/[A-Za-z]+$/.test(target.pathname)) {
    return corsJsonAdmin({ ok: false, error: 'Target not allowed' }, 403);
  }
  // The panel never holds the bot token: it calls /bot0:WORKER/<method> and the Worker swaps in the real token.
  if (target.hostname === 'api.telegram.org' && /^\/bot0:WORKER\//.test(target.pathname) && env.TELEGRAM_BOT_TOKEN) {
    target = new URL(target.href.replace('/bot0:WORKER/', '/bot' + env.TELEGRAM_BOT_TOKEN + '/'));
  }
  const method = String(url.searchParams.get('m') || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'POST') return corsJsonAdmin({ ok: false, error: 'Method not allowed' }, 405);

  const headers = new Headers();
  for (const h of ['content-type', 'x-api-key', 'x-idempotency-key', 'accept']) { const v = request.headers.get(h); if (v) headers.set(h, v); }
  if (method === 'GET') headers.delete('content-type');
  if (target.hostname === 'api.g2bulk.com' && (!headers.has('x-api-key') || headers.get('x-api-key') === '__WORKER__') && target.pathname.startsWith('/v1/')) {
    headers.delete('x-api-key');
    try { const k = await g2bulkKeyForProxy(env); if (k) headers.set('X-API-Key', k); } catch (e) { /* public endpoints still work */ }
  }
  const init = { method, headers, signal: AbortSignal.timeout(target.hostname === 'api.telegram.org' ? 40000 : 25000) };
  if (method === 'POST') init.body = await request.arrayBuffer();
  // Placeholders sent by the panel are swapped for the real secrets here (they never reach the browser).
  if (method === 'POST' && (target.hostname === 'api.g2bulk.com' || jcProxyOk)) {
    try {
      let txt = new TextDecoder().decode(init.body);
      let touched = false;
      if (target.hostname === 'api.g2bulk.com') {
        if (txt.includes('__WORKER_WEBHOOK_SECRET__')) {
          const gd = await getDoc(env, 'settings/g2bulk');
          txt = txt.split('__WORKER_WEBHOOK_SECRET__').join(encodeURIComponent(wStr(gd && gd.fields && gd.fields.webhookSecret)));
          touched = true;
        }
        if (txt.includes('"key":"__WORKER__"')) {
          txt = txt.split('"key":"__WORKER__"').join('"key":' + JSON.stringify(await g2bulkKeyForProxy(env)));
          touched = true;
        }
      } else if (txt.includes('"mKey":"__WORKER__"')) {
        const jd2 = await getDoc(env, 'settings/jcplays');
        txt = txt.split('"mKey":"__WORKER__"').join('"mKey":' + JSON.stringify(wStr(jd2 && jd2.fields && jd2.fields.mKey)));
        touched = true;
      }
      if (touched) init.body = txt;
    } catch (e) { /* send as-is; the provider will reject a placeholder */ }
  }
  const res = await fetch(target.href, init);
  const out = new Headers(corsHeadersAdmin());
  const ct = res.headers.get('content-type'); if (ct) out.set('Content-Type', ct);
  out.set('Cache-Control', 'no-store');
  return new Response(res.body, { status: res.status, headers: out });
}

async function handleAdminConfig(request, env) {
  const m = /^Bearer\s+(.+)$/i.exec(request.headers.get('Authorization') || '');
  if (!m) return corsJsonAdmin({ ok: false, error: 'Sign in again.' }, 401);
  let payload;
  try { payload = await verifyFirebaseIdToken(env, m[1]); } catch (e) { return corsJsonAdmin({ ok: false, error: 'Sign in again.' }, 401); }
  if (payload.admin !== true || !hasSecondFactor(payload)) return corsJsonAdmin({ ok: false, error: 'Admin only.' }, 403);
  if (memRateHit('adminConfig', payload.sub, 120, 60)) return corsJsonAdmin({ ok: false, error: 'Too many requests' }, 429);
  const docs = await batchGetDocs(env, ['settings/g2bulk', 'settings/jcplays', 'settings/telegramBot']);
  const f = p => (docs.get(p) && docs.get(p).fields) || {};
  const g = f('settings/g2bulk'), j = f('settings/jcplays'), t = f('settings/telegramBot');
  return corsJsonAdmin({
    ok: true,
    g2bulk: { keySet: !!g.apiKey, webhookSecretSet: !!g.webhookSecret, usdRate: Number(g.usdRate) || 4500, webhookUrl: wStr(g.webhookUrl), lowBalanceAlert: Number(g.lowBalanceAlert) || 0, enabled: g.enabled !== false },
    jcplays: { keySet: !!j.mKey, baseUrl: wStr(j.baseUrl) || 'https://jcplays.com/smilecoin/api', proxyUrl: jcplaysProxyUrl(env, j), uid: wStr(j.uid), email: wStr(j.email), lowBalanceAlert: Number(j.lowBalanceAlert) || 0, enabled: j.enabled !== false },
    telegram: { tokenSet: !!env.TELEGRAM_BOT_TOKEN, chatId: wStr(t.chatId) || wStr(env.TELEGRAM_CHAT_ID), webhookUrl: wStr(t.webhookUrl), botUsername: wStr(t.botUsername), enabled: t.enabled !== undefined ? !!t.enabled : !!env.TELEGRAM_BOT_TOKEN }
  });
}

// Shared gate for the admin-only helpers below: valid Firebase sign-in + admin claim + passed 2nd factor.
async function requireMfaAdmin(request, env) {
  const m = /^Bearer\s+(.+)$/i.exec(request.headers.get('Authorization') || '');
  if (!m) return { err: corsJsonAdmin({ ok: false, error: 'Sign in again.' }, 401) };
  let payload;
  try { payload = await verifyFirebaseIdToken(env, m[1]); } catch (e) { return { err: corsJsonAdmin({ ok: false, error: 'Sign in again.' }, 401) }; }
  if (payload.admin !== true || !hasSecondFactor(payload)) return { err: corsJsonAdmin({ ok: false, error: 'Admin only.' }, 403) };
  return { payload };
}
// Optional allow-list for every URL an admin can save (webhook / proxy / base URL): ADMIN_URL_HOSTS = "a.com,*.workers.dev".
// Unset = any https URL. Set it: a stolen admin session then cannot point the JCPlays proxy at a stranger's server.
function adminUrlHostAllowed(env, hostname) {
  const list = String(env.ADMIN_URL_HOSTS || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
  if (!list.length) return true;
  const h = String(hostname).toLowerCase();
  return list.some(p => p.startsWith('*.') ? h.endsWith(p.slice(1)) : h === p);
}
const ADMIN_CFG = {
  g2bulk:   { path: 'settings/g2bulk',      f: { webhookUrl: 'url', lowBalanceAlert: 'num', enabled: 'bool' } },
  jcplays:  { path: 'settings/jcplays',     f: { baseUrl: 'url', proxyUrl: 'url', uid: 'str', email: 'email', lowBalanceAlert: 'num', enabled: 'bool' } },
  telegram: { path: 'settings/telegramBot', f: { chatId: 'chat', webhookUrl: 'url', botUsername: 'tgname', enabled: 'bool' } }
};
function cleanAdminCfgValue(env, kind, v) {
  if (kind === 'bool') { if (typeof v !== 'boolean') throw new Error('true/false only'); return v; }
  if (kind === 'num') { const n = Number(v); if (!Number.isFinite(n) || n < 0 || n > 1e9) throw new Error('number 0 - 1,000,000,000'); return n; }
  const t = String(v === null || v === undefined ? '' : v).trim();
  if (kind === 'str') { if (t.length > 64 || /[\u0000-\u001f<>"'\\]/.test(t)) throw new Error('text up to 64 chars, no < > quotes'); return t; }
  if (kind === 'email') { if (t && (t.length > 120 || !/^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']+$/.test(t))) throw new Error('not an e-mail'); return t; }
  if (kind === 'chat') { if (t && !/^-?\d{1,20}$/.test(t)) throw new Error('Chat ID is a number'); return t; }
  if (kind === 'tgname') { if (t && !/^[A-Za-z0-9_]{3,64}$/.test(t)) throw new Error('bot username: letters, digits, _'); return t; }
  if (kind === 'url') {
    if (!t) return '';
    if (t.length > 300) throw new Error('URL too long');
    let u; try { u = new URL(t); } catch (e) { throw new Error('not a valid URL'); }
    if (u.protocol !== 'https:' || u.username || u.password) throw new Error('URL must be plain https://');
    if (!adminUrlHostAllowed(env, u.hostname)) throw new Error('host not in ADMIN_URL_HOSTS');
    return u.href;
  }
  throw new Error('bad field');
}
async function handleAdminConfigSave(request, env, ctx) {
  const a = await requireMfaAdmin(request, env); if (a.err) return a.err;
  const payload = a.payload;
  if (memRateHit('adminConfigSave', payload.sub, 20, 60)) return corsJsonAdmin({ ok: false, error: 'Too many requests' }, 429);
  let b; try { b = await request.json(); } catch (e) { return corsJsonAdmin({ ok: false, error: 'Bad request' }, 400); }
  const spec = ADMIN_CFG[String(b && b.name)];
  if (!spec || !b.data || typeof b.data !== 'object') return corsJsonAdmin({ ok: false, error: 'Bad request' }, 400);
  const fields = {};
  for (const k of Object.keys(b.data)) {
    if (!(k in spec.f)) continue;                       // anything not on the list (keys, secrets, rate, ...) is ignored
    try { fields[k] = cleanAdminCfgValue(env, spec.f[k], b.data[k]); }
    catch (e) { return corsJsonAdmin({ ok: false, error: `${k}: ${e.message}` }, 400); }
  }
  const keys = Object.keys(fields);
  if (!keys.length) return corsJsonAdmin({ ok: true, saved: [] });
  const cur = await getDoc(env, spec.path);
  const before = (cur && cur.fields) || {};
  const changed = keys.filter(k => String(before[k] === undefined ? '' : before[k]) !== String(fields[k]));
  if (changed.length) {
    await patchDoc(env, spec.path, fields, keys);
    if (b.name !== 'telegram' && 'enabled' in fields) await patchDoc(env, 'settings/providerFlags', { [b.name]: fields.enabled }, [b.name]);
    const actor = cleanStr(payload.email || payload.sub, 80);
    await adminAuditWrite(env, 'config_save', 'settings', b.name, actor, { fields: changed.join(',') });
    const rows = [['👤 Admin', actor], ['⚙️ Provider', b.name]].concat(changed.map(k => [k, cleanStr(String(fields[k]), 80) || '(empty)']));
    adminWalletAlert(env, ctx, '⚙️ Provider settings changed', rows);
  }
  return corsJsonAdmin({ ok: true, saved: changed });
}

// ---- Admin accounts: create / re-pair authenticator / remove (Worker only) --------------------------------------------
//   { op:'create',     username }  -> { ok, username, totpSecret }   the Worker makes the Auth user, the private ID and the 2FA secret
//   { op:'reset_totp', username }  -> { ok, username, totpSecret }
//   { op:'revoke',     username }  -> { ok }
const ADMIN_MAX = 10;
async function handleAdminManage(request, env, ctx) {
  const a = await requireMfaAdmin(request, env); if (a.err) return a.err;
  const payload = a.payload;
  if (memRateHit('adminManage', payload.sub, 15, 60)) return corsJsonAdmin({ ok: false, error: 'Too many requests' }, 429);
  if (!adminIdSecretReady(env)) return corsJsonAdmin({ ok: false, error: 'ADMIN_ID_SECRET is not set (Worker Secret, 24+ characters).' }, 503);
  let b; try { b = await request.json(); } catch (e) { return corsJsonAdmin({ ok: false, error: 'Bad request' }, 400); }
  const op = String((b && b.op) || '');
  if (op === 'names') {   // admin chat contact list: names and avatars only, never secrets
    const all = await queryAllDocs(env, 'adminUsernames');
    return corsJsonAdmin({ ok: true, admins: all.map(d => ({ username: d.id, avatarUrl: d.fields.avatarUrl || '' })) });
  }
  const username = String((b && b.username) || '').trim().toLowerCase();
  if (!/^[a-z0-9_.]{3,32}$/.test(username)) return corsJsonAdmin({ ok: false, error: 'Username: 3-32 characters, a-z 0-9 . _ only.' }, 400);
  const myEmail = String(payload.email || '').toLowerCase();
  const actorRows = myEmail ? await queryEqualString(env, 'adminUsernames', 'email', myEmail, 5) : [];
  const actor = actorRows.length ? actorRows[0].id : cleanStr(myEmail || payload.sub, 80);

  if (op === 'create') {
    if (String(env.ADMIN_PASSWORD || '').length < 12) return corsJsonAdmin({ ok: false, error: 'ADMIN_PASSWORD is not set (Worker Secret, 12+ characters).' }, 503);
    const all = await queryAllDocs(env, 'adminUsernames');
    if (all.length >= ADMIN_MAX) return corsJsonAdmin({ ok: false, error: `At most ${ADMIN_MAX} admins.` }, 409);
    if (all.some(d => d.id === username)) return corsJsonAdmin({ ok: false, error: 'That username is already taken.' }, 409);
    const rnd = Array.from(crypto.getRandomValues(new Uint8Array(4)), x => x.toString(16).padStart(2, '0')).join('');
    const email = `${username}.${rnd}@admin.pcastore.local`;
    let uid = '';
    try {
      const created = await identityToolkit(env, 'accounts', { email, password: env.ADMIN_PASSWORD, emailVerified: true, disabled: false });
      uid = created.localId;
      const wid = newAdminWid();
      await identityToolkit(env, 'accounts:update', { localId: uid, customAttributes: JSON.stringify({ admin: true, adminRole: 'full', wid, wsig: await adminTokenSig(env, uid, wid) }) });
      const totpSecret = newTotpSecret();
      const made = await createDocIfAbsent(env, `adminUsernames/${username}`, {
        email, totpSecret, role: 'full', createdBy: actor, createdAt: new Date(),
        uid, wid, wsig: await adminDocSig(env, username, email, uid, wid), pwFp: await adminPwFp(env)
      });
      if (!made) throw new Error('username taken');
      await adminAuditWrite(env, 'admin_create', 'admin', username, actor, { uid });
      adminWalletAlert(env, ctx, '🆕 Admin created', [['👤 By', actor], ['🪪 New admin', username]]);
      return corsJsonAdmin({ ok: true, username, totpSecret });
    } catch (e) {
      console.error('admin create failed', e && e.message);
      if (uid) { try { await identityToolkit(env, 'accounts:delete', { localId: uid }); } catch (e2) { /* nothing more to do */ } }
      return corsJsonAdmin({ ok: false, error: 'Could not create the admin.' }, 500);
    }
  }

  const doc = await getDoc(env, `adminUsernames/${username}`);
  if (!doc || !doc.fields.email) return corsJsonAdmin({ ok: false, error: 'Unknown admin.' }, 404);
  const f = doc.fields;
  if (!(await adminDocIsWorkerMade(env, username, f))) return corsJsonAdmin({ ok: false, error: 'Not a Worker-issued admin.' }, 403);
  const uid = wStr(f.uid);

  if (op === 'reset_totp') {
    const totpSecret = newTotpSecret();
    await patchDoc(env, `adminUsernames/${username}`, { totpSecret, mfaEnrolled: false }, ['totpSecret', 'mfaEnrolled']);
    const lk = await identityToolkit(env, 'accounts:lookup', { localId: [uid] });
    const u = (lk.users || [])[0];
    if (u) {
      const cur = safeParseJson(u.customAttributes) || {};
      delete cur.mfaTimes;   // their old sign-ins lose the 2nd-factor mark
      await identityToolkit(env, 'accounts:update', { localId: uid, customAttributes: JSON.stringify(cur), validSince: String(Math.floor(Date.now() / 1000)) });
    }
    await adminAuditWrite(env, 'admin_reset_totp', 'admin', username, actor, {});
    adminWalletAlert(env, ctx, '🔁 Admin 2FA re-paired', [['👤 By', actor], ['🪪 Admin', username]]);
    return corsJsonAdmin({ ok: true, username, totpSecret });
  }

  if (op === 'revoke') {
    if (wStr(f.email).toLowerCase() === myEmail) return corsJsonAdmin({ ok: false, error: "You can't remove your own access - ask another admin." }, 403);
    const all = await queryAllDocs(env, 'adminUsernames');
    if (all.length < 2) return corsJsonAdmin({ ok: false, error: 'The last admin cannot be removed.' }, 409);
    await deleteFirestoreDoc(env, `adminUsernames/${username}`);
    try { await identityToolkit(env, 'accounts:delete', { localId: uid }); } catch (e) { console.error('admin auth delete failed', e && e.message); }
    await adminAuditWrite(env, 'admin_revoke', 'admin', username, actor, {});
    adminWalletAlert(env, ctx, '🚫 Admin removed', [['👤 By', actor], ['🪪 Removed', username]]);
    return corsJsonAdmin({ ok: true });
  }
  return corsJsonAdmin({ ok: false, error: 'Bad request' }, 400);
}

// ---- Admin wallet operations -----------------------------------------------------------------------------------
// The ONLY code path the admin panel uses to put money into / take money out of a customer wallet for top-ups.
// Done here (service account) instead of in the browser so that: four-eyes is enforced by the server, every credit
// is audited with the admin's e-mail and announced in Telegram, and a single manual credit has a ceiling.
//   { op:'topup_confirm', topupId, note }     -> credits a customer's pending top-up (4-eyes at FOUR_EYES_MMK+)
//   { op:'manual_credit', userId, amount }    -> admin top-up by UID
//   { op:'manual_deduct', userId, amount, note }
const MANUAL_WALLET_MAX_MMK = 10000000;
async function adminAuditWrite(env, action, targetType, targetId, actor, extra) {
  try {
    await createDoc(env, 'auditLog', Object.assign({ action, targetType, targetId: String(targetId), actor: actor || 'unknown', source: 'admin-panel', at: new Date() }, extra || {}));
  } catch (e) { console.error('admin audit write failed', action, targetId, e && e.message); }
}
function adminWalletAlert(env, ctx, title, rows) {
  ctx.waitUntil(sendRichAlert(env, { title, rows, note: '', html: `<b>${title}</b>\n` + rows.map(r => `${r[0]}: ${r[1]}`).join('\n') }).catch(() => {}));
}
async function handleAdminWallet(request, env, ctx) {
  const m = /^Bearer\s+(.+)$/i.exec(request.headers.get('Authorization') || '');
  if (!m) return corsJsonAdmin({ ok: false, error: 'Sign in again.' }, 401);
  let payload;
  try { payload = await verifyFirebaseIdToken(env, m[1]); } catch (e) { return corsJsonAdmin({ ok: false, error: 'Sign in again.' }, 401); }
  if (payload.admin !== true || !hasSecondFactor(payload)) return corsJsonAdmin({ ok: false, error: 'Admin only.' }, 403);
  if (memRateHit('adminWallet', payload.sub, 60, 60)) return corsJsonAdmin({ ok: false, error: 'Too many requests' }, 429);
  let b;
  try { b = await request.json(); } catch (e) { return corsJsonAdmin({ ok: false, error: 'Bad request' }, 400); }
  const op = String(b.op || '');
  const actor = cleanStr(payload.email || payload.sub, 80);
  const note = cleanStr(b.note || '', 200);
  const cleanId = (v) => String(v || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 64);

  if (op === 'topup_confirm') {
    const topupId = cleanId(b.topupId);
    if (!topupId) return corsJsonAdmin({ ok: false, error: 'Missing top up.' }, 400);
    const doc = await getDoc(env, `walletTopups/${topupId}`);
    if (!doc) return corsJsonAdmin({ ok: false, error: 'Top up request not found.' }, 404);
    const st = wStr(doc.fields.status) || 'Pending';
    if (st === 'Completed' || st === 'Rejected') return corsJsonAdmin({ ok: false, error: `Already ${st}.` }, 409);
    if (st === 'Pending' && !(await sealGate(env, 'topup', topupId, doc.fields, doc.createTime))) {
      return corsJsonAdmin({ ok: false, error: 'Blocked: this top up was not created by the Worker.' }, 403);
    }
    const amount = Number(doc.fields.amount || 0);
    const feLimit = Number(env.FOUR_EYES_MMK) || 0;
    if (feLimit > 0 && amount >= feLimit) {
      const me = String(payload.sub);
      const first = wStr(doc.fields.firstApprover);
      if (!first) {
        const stamp = await commitWrites(env, [{
          update: { name: docName(env, `walletTopups/${topupId}`), fields: { firstApprover: { stringValue: me }, firstApprovedAt: { timestampValue: new Date().toISOString() }, statusNote: { stringValue: 'Waiting for 2nd admin' } } },
          updateMask: { fieldPaths: ['firstApprover', 'firstApprovedAt', 'statusNote'] },
          currentDocument: { updateTime: doc.updateTime }
        }]);
        if (commitFailed(stamp)) return corsJsonAdmin({ ok: false, error: 'This top up just changed - nothing was saved. Try again.' }, 409);
        await adminAuditWrite(env, 'topup_first_approval', 'user', wStr(doc.fields.userId), actor, { amount, topupId });
        adminWalletAlert(env, ctx, '🕐 1st approval', [['🔖 Top-up', topupId], ['💵 Amount', amount.toLocaleString() + ' MMK'], ['👤 By', actor], ['ℹ️', 'A different admin must confirm']]);
        return corsJsonAdmin({ ok: true, waiting: true, amount });
      }
      if (first === me) return corsJsonAdmin({ ok: false, error: 'You gave the 1st approval. A different admin must confirm this top up.' }, 409);
    }
    let credited;
    try { credited = await creditWalletTopup(env, topupId, doc, note); }
    catch (e) { return corsJsonAdmin({ ok: false, error: (e && e.message) || 'Could not credit the wallet.' }, 409); }
    await adminAuditWrite(env, 'topup_credit', 'user', wStr(doc.fields.userId), actor, { amount: credited, topupId, detail: note });
    if (credited >= 500000) adminWalletAlert(env, ctx, '💳 Large top-up credited', [['🔖 Top-up', topupId], ['💵 Amount', credited.toLocaleString() + ' MMK'], ['👤 By', actor]]);
    return corsJsonAdmin({ ok: true, credited: true, amount: credited, userId: wStr(doc.fields.userId) });
  }

  if (op === 'manual_credit' || op === 'manual_deduct') {
    const userId = cleanId(b.userId);
    const amount = Number(b.amount);
    if (!userId) return corsJsonAdmin({ ok: false, error: 'Missing user.' }, 400);
    if (!Number.isInteger(amount) || amount <= 0) return corsJsonAdmin({ ok: false, error: 'Enter a valid amount (whole MMK).' }, 400);
    if (amount > MANUAL_WALLET_MAX_MMK) return corsJsonAdmin({ ok: false, error: `One manual change is limited to ${MANUAL_WALLET_MAX_MMK.toLocaleString()} MMK.` }, 400);
    const userPath = `users/${userId}`;

    if (op === 'manual_credit') {
      const user = await getDoc(env, userPath);
      if (!user) return corsJsonAdmin({ ok: false, error: 'NOT_REGISTERED' }, 404);
      const userName = cleanStr(wStr(user.fields.name) || wStr(user.fields.googleEmail) || userId, 80);
      const newId = [...crypto.getRandomValues(new Uint8Array(20))].map(x => CUSTOMER_ID_ALPHABET[x % CUSTOMER_ID_ALPHABET.length]).join('');
      const now = new Date();
      const inc = walletIncrementWrite(env, userPath, amount);
      const result = await commitWrites(env, [
        { update: { name: docName(env, `walletTopups/${newId}`), fields: {
            amount: encodeValue(amount), paymentMethod: encodeValue('Admin Top Up'), status: encodeValue('Completed'), source: encodeValue('admin'),
            userId: encodeValue(userId), userName: encodeValue(userName), timestamp: encodeValue(now), confirmedAt: encodeValue(now) } },
          currentDocument: { exists: false } },
        { ...inc, currentDocument: { exists: true } }
      ]);
      if (commitFailed(result)) return corsJsonAdmin({ ok: false, error: 'Could not credit the wallet. Nothing was changed.' }, 409);
      await adminAuditWrite(env, 'manual_credit', 'user', userId, actor, { amount });
      adminWalletAlert(env, ctx, '💳 Manual wallet credit', [['👤 User', userId + ' (' + userName + ')'], ['💵 Amount', amount.toLocaleString() + ' MMK'], ['🧑‍💼 By', actor]]);
      return corsJsonAdmin({ ok: true, amount, userId, userName });
    }

    // manual_deduct: re-read and retry a few times so a busy account (lastSeen updates) cannot fail it for good.
    for (let attempt = 0; attempt < 4; attempt++) {
      const user = await getDoc(env, userPath);
      if (!user) return corsJsonAdmin({ ok: false, error: 'NOT_REGISTERED' }, 404);
      if (Number(user.fields.walletBalance || 0) < amount) return corsJsonAdmin({ ok: false, error: 'INSUFFICIENT_BALANCE' }, 409);
      const dec = walletIncrementWrite(env, userPath, -amount);
      const result = await commitWrites(env, [{ ...dec, currentDocument: { updateTime: user.updateTime } }]);
      if (!commitFailed(result)) {
        await adminAuditWrite(env, 'manual_deduct', 'user', userId, actor, { amount, detail: note });
        adminWalletAlert(env, ctx, '➖ Manual wallet deduct', [['👤 User', userId], ['💵 Amount', amount.toLocaleString() + ' MMK'], ['🧑‍💼 By', actor], note ? ['📝 Note', note] : null].filter(Boolean));
        return corsJsonAdmin({ ok: true, amount, userId });
      }
      await new Promise(r => setTimeout(r, 120 + Math.random() * 200));
    }
    return corsJsonAdmin({ ok: false, error: 'The wallet changed at the same moment. Please try again.' }, 409);
  }
  if (op === 'order_fail' || op === 'order_partial' || op === 'archive_orders' || op === 'archive_topups') {
    if (payload.adminRole !== 'full') return corsJsonAdmin({ ok: false, error: 'Full admin only.' }, 403);
    if (op === 'archive_orders' || op === 'archive_topups') return adminArchive(env, op, b);
    return adminSettleOrder(env, ctx, op, b, actor);
  }
  return corsJsonAdmin({ ok: false, error: 'Unknown operation' }, 400);
}

// Admin panel: fail an order (full refund) or close a partly delivered one (partial refund).
// The refund amount always comes from the stored order, never from the browser.
async function adminSettleOrder(env, ctx, op, b, actor) {
  const orderId = String(b.orderId || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 64);
  const order = orderId ? await getDoc(env, `orders/${orderId}`) : null;
  if (!order) return corsJsonAdmin({ ok: false, error: 'Order not found.' }, 404);
  const f = order.fields;
  const partial = op === 'order_partial';
  if (partial ? (f.status === 'Success' || f.status === 'Fail') : (f.status === 'Fail' && f.walletRefunded)) {
    return corsJsonAdmin({ ok: true, changed: false });
  }
  const set = { status: partial ? 'Success' : 'Fail' };
  const input = b.fields && typeof b.fields === 'object' ? b.fields : {};
  for (const k of ['statusNote', 'g2bulkStatus', 'g2bulkSubOrders', 'g2bulkSubOrdersDone']) if (input[k] !== undefined) set[k] = input[k];
  const paid = Math.round(Number(f.walletDebitedAmount || f.price) || 0);
  const chargeable = f.paidFromWallet === true && walletWasCharged(f, env, order.createTime) && !f.walletRefunded && f.userId && paid > 0;
  let refund = 0;
  if (partial) {
    const total = Number(f.g2bulkSubOrdersTotal) || 0;
    const failed = Number(b.failed);
    if (!Number.isInteger(failed) || failed <= 0 || failed >= total) return corsJsonAdmin({ ok: false, error: 'Bad unit count.' }, 400);
    if (chargeable) refund = Math.min(paid, Math.round(paid / total) * failed);
    set.confirmedAt = new Date();
    set.g2bulkStatus = 'PARTIAL';
  } else if (chargeable) {
    refund = paid;
    set.walletRefunded = true;
    set.refundedAt = new Date();
  }
  const fields = {};
  for (const k in set) fields[k] = encodeValue(set[k]);
  const writes = [{
    update: { name: docName(env, `orders/${orderId}`), fields },
    updateMask: { fieldPaths: Object.keys(set) },
    currentDocument: { updateTime: order.updateTime }   // no double refund
  }];
  if (refund > 0) writes.push(walletIncrementWrite(env, `users/${f.userId}`, refund));
  if (commitFailed(await commitWrites(env, writes))) return corsJsonAdmin({ ok: false, error: 'The order changed at the same moment. Please try again.' }, 409);
  if (refund > 0) await adminAuditWrite(env, partial ? 'order_partial_refund' : 'order_refund', 'user', f.userId, actor, { amount: refund, detail: orderId });
  return corsJsonAdmin({ ok: true, changed: true, refunded: refund });
}

// Admin panel: move old orders to ordersArchive / drop old top-ups, keeping the customer's totals.
async function adminArchive(env, op, b) {
  const topups = op === 'archive_topups';
  const coll = topups ? 'walletTopups' : 'orders';
  const ids = (Array.isArray(b.ids) ? b.ids : []).filter(id => /^[A-Za-z0-9_-]{1,64}$/.test(String(id))).slice(0, 100);
  if (!ids.length) return corsJsonAdmin({ ok: true, moved: 0 });
  const token = await getAccessToken(env);
  const batchGet = async (names) => {
    const res = await fetch(`${firestoreDocsBase(env)}:batchGet`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ documents: names })
    });
    if (!res.ok) throw new Error('batchGet ' + res.status);
    return (await res.json()).filter(r => r.found).map(r => r.found);   // raw fields: timestamps stay timestamps
  };
  const docs = await batchGet(ids.map(id => docName(env, `${coll}/${id}`)));
  const per = new Map();
  const of = (uid) => { if (!per.has(uid)) per.set(uid, { amount: 0, n: 0, wallet: 0, games: new Set() }); return per.get(uid); };
  const writes = [];
  let moved = 0;
  for (const d of docs) {
    const id = d.name.split('/').pop();
    const f = decodeFields(d.fields || {});
    if (topups ? (f.status !== 'Completed' && f.status !== 'Rejected') : (f.status !== 'Success' && f.status !== 'Fail')) continue;
    const uid = /^[A-Za-z0-9_-]{1,64}$/.test(String(f.userId || '')) ? String(f.userId) : '';
    if (topups) {
      // same trust rule as auditWallet()
      if (uid && f.status === 'Completed' && Number(f.amount) > 0
        && (!createdAfterCutover(env, d.createTime) || f.source === 'admin' || await sealValid(env, 'topup', id, f))) of(uid).amount += Number(f.amount);
    } else {
      if (uid && f.status === 'Success') {
        const p = of(uid);
        p.amount += Number(f.price) || 0;
        p.n++;
        if (f.game) p.games.add(String(f.game));
        if (f.walletDebited === true && !f.walletRefunded && f.g2bulkStatus !== 'PARTIAL' && !f.requestedQuantity && !(Number(f.quantity) > 1)) p.wallet += Number(f.walletDebitedAmount) || 0;
      }
      writes.push({ update: { name: docName(env, `ordersArchive/${id}`), fields: { ...d.fields, archivedAt: encodeValue(new Date()) } } });
    }
    writes.push({ delete: d.name, currentDocument: { updateTime: d.updateTime } });
    moved++;
  }
  const users = per.size ? await batchGet([...per.keys()].map(uid => docName(env, `users/${uid}`))) : [];
  for (const u of users) {
    const p = per.get(u.name.split('/').pop());
    const add = (fieldPath, v) => ({ fieldPath, increment: encodeValue(v) });
    const updateTransforms = topups ? [add('archivedTopups', p.amount)] : [add('archivedSpent', p.amount), add('archivedOrders', p.n), add('archivedWalletSpent', p.wallet)];
    if (p.games.size) updateTransforms.push({ fieldPath: 'archivedGames', appendMissingElements: { values: [...p.games].map(encodeValue) } });
    writes.push({ update: { name: u.name, fields: { walletUpdatedAt: encodeValue(new Date()) } }, updateMask: { fieldPaths: ['walletUpdatedAt'] }, updateTransforms, currentDocument: { exists: true } });
  }
  if (writes.length && commitFailed(await commitWrites(env, writes))) return corsJsonAdmin({ ok: false, error: 'Archive failed. Nothing was changed.' }, 409);
  return corsJsonAdmin({ ok: true, moved });
}

// POST /reverse-geocode { idToken, lat, lng } -> { ok, locality, principalSubdivision, countryName }
async function handleReverseGeocode(request, env) {
  let body;
  try { body = await request.json(); } catch (e) { return corsJson({ ok: false, error: 'Bad request' }, 400); }
  let payload;
  try { payload = await verifyFirebaseIdToken(env, body && body.idToken); } catch (e) { return corsJson({ ok: false, error: 'Please sign in again.' }, 401); }
  if (memRateHit('revGeo', payload.sub, 30, 300)) return corsJson({ ok: false, error: 'Too many requests' }, 429);
  const lat = Number(body.lat), lng = Number(body.lng);
  if (!(Math.abs(lat) <= 90) || !(Math.abs(lng) <= 180)) return corsJson({ ok: false, error: 'Bad location' }, 400);
  try {
    const r = await fetch(`https://api.bigdatacloud.net/data/reverse-geocode-client?latitude=${lat}&longitude=${lng}&localityLanguage=en`, { signal: AbortSignal.timeout(6000) });
    const j = await r.json();
    return corsJson({ ok: true, locality: cleanStr(j.locality || j.city || '', 80), principalSubdivision: cleanStr(j.principalSubdivision || '', 80), countryName: cleanStr(j.countryName || '', 80) });
  } catch (e) { return corsJson({ ok: false, error: 'Unavailable' }, 503); }
}

async function handleRegisterUser(request, env, ctx) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  if (await rateLimitHit(env, 'registerUser', ip, 30, 300)) {
    return corsJson({ ok: false, error: 'Too many attempts. Try again in a few minutes.' }, 429);
  }
  let body;
  try { body = await request.json(); } catch (e) { return corsJson({ ok: false, error: 'Bad request' }, 400); }
  let payload;
  try { payload = await verifyFirebaseIdToken(env, body && body.idToken); }
  catch (e) { return corsJson({ ok: false, error: 'Sign-in could not be verified' }, 401); }

  const uid = String(payload.sub);
  if (await pcaIsBanned(env, uid)) return corsJson({ ok: false, error: 'Your account has been restricted. Contact support.', code: 'BANNED' }, 403);
  const sign = customerSignInKind(payload);
  if (sign && sign.kind === 'google' && !wStr(payload.name).trim()) {
    // A normal Google account always arrives with its profile name. No name = scripted / service-account sign-in: ban.
    const ex = await findExistingCustomer(env, payload, sign);
    return (await pcaBan(env, request, payload, ex, 'google sign-in without a name', 'Google sign-in without a profile name (scripted sign-up)')).error || corsJson({ ok: false, error: 'Your account has been restricted. Contact support.', code: 'BANNED' }, 403);
  }
  // Every sign-in gets a fresh private device code (pcaKey); only its hash is stored. See "PCA guard".
  const respond = async (c, created) => corsJson({
    ok: true, userId: c.id, created, banned: !!c.fields.banned, name: wStr(c.fields.name),
    pcaKey: (c.fields.banned ? '' : await pcaIssue(env, c.id)) || undefined
  });

  const existing = await findExistingCustomer(env, payload, sign);
  if (existing) {
    // Older accounts may not carry their owner uid yet; Firestore rules use it to let
    // the customer read their own wallet/orders. Proven ownership above, so claim it now.
    if (!wStr(existing.fields.authUid)) {
      try { await patchDoc(env, `users/${existing.id}`, { authUid: uid }, ['authUid']); }
      catch (e) { console.error('authUid claim failed', e && e.message); }
    }
    return respond(existing, false);
  }
  if (!sign) return corsJson({ ok: false, error: 'Please sign in with Google or Telegram.' }, 400);

  // One registration per sign-in at a time (double taps, two tabs).
  const claimPath = `registrationClaims/${uid}`;
  if (!(await createDocIfAbsent(env, claimPath, { at: new Date() }))) {
    for (let i = 0; i < 8; i++) {
      await new Promise(r => setTimeout(r, 700));
      const again = await findExistingCustomer(env, payload, sign);
      if (again) return respond(again, false);
    }
    // Take the claim over ONLY when it is really stale (an attempt that crashed half-way).
    // A claim younger than 30 s belongs to a request that is still running: answer "retry"
    // instead of issuing a second ID to the same sign-in.
    const claimDoc = await getDoc(env, claimPath);
    const claimAge = claimDoc && claimDoc.fields.at ? Date.now() - new Date(claimDoc.fields.at).getTime() : Infinity;
    if (claimAge < 30000) return corsJson({ ok: false, error: 'Your account is still being created, please try again.' }, 503);
    await patchDoc(env, claimPath, { at: new Date() }, ['at']);
  }

  const email = wStr(payload.email).toLowerCase();
  const name = cleanStr(payload.name, 60); // the name comes from the customer's Google / Telegram profile: no HTML
  const now = new Date();
  const buildUserFields = (cid) => {
    const f = {
      guestId: cid, authUid: uid, walletBalance: 0, createdAt: now, lastSeen: now,
      name, phone: '', photo: cleanHttpsUrl(payload.picture), registeredVia: sign.kind, registeredBy: 'worker'
    };
    if (sign.kind === 'google' && email && payload.email_verified === true) f.googleEmail = email;
    if (sign.kind === 'facebook' && email && payload.email_verified === true) f.facebookEmail = email;
    if (sign.kind === 'telegram') f.telegramId = uid.slice(3);
    return f;
  };

  // Issue the ID AND create users/{id} in one atomic step (currentDocument.exists=false):
  // two sign-ins can never end up sharing an ID, and a Firestore failure throws instead of
  // returning an ID whose users doc was never written.
  let id = null;
  for (let i = 0; i < 6 && !id; i++) {
    const candidate = makeCustomerId();
    if (await createDocIfAbsent(env, `users/${candidate}`, buildUserFields(candidate))) id = candidate;
  }
  if (!id) return corsJson({ ok: false, error: 'Could not issue an ID, please try again.' }, 500);

  const link = { guestId: id, linkedAt: now };
  if (email) link.email = email;
  let linked = false;
  for (let i = 0; i < 3 && !linked; i++) {
    const lr = await patchDoc(env, `${sign.coll}/${uid}`, link, Object.keys(link));
    if (lr && !lr.error) linked = true; else await new Promise(r => setTimeout(r, 300));
  }
  if (!linked) console.error('register-user: link doc write failed for', sign.coll, uid, '-> users/' + id);

  const tgUsername = sign.kind === 'telegram' ? wStr(payload.telegram_username || payload.username) : '';
  notifyNewCustomer(env, ctx, { id, name, label: sign.label, email, telegramId: sign.kind === 'telegram' ? uid.slice(3) : '', username: tgUsername });
  if (sign.kind === 'telegram') {
    // Welcome DM to the customer inside the bot chat (User ID / Name / Balance).
    ctx.waitUntil(
      getDoc(env, 'settings/adminBroadcast').then(d => callAuthWorker(env, '/notify-connected', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ secret: (d && d.fields.secret) || env.ADMIN_BROADCAST_SECRET || '', telegramId: uid.slice(3), guestId: id, name, username: tgUsername, balance: 0 })
      })).catch(e => console.error('new-customer Telegram DM failed', e && e.message))
    );
  }
  return corsJson({ ok: true, userId: id, created: true, banned: false, name, pcaKey: (await pcaIssue(env, id)) || undefined });
}

// ---------------------------------------------------------------------------
// Customer writes  (POST /create-order, /create-topup, /update-profile)
// ---------------------------------------------------------------------------
// Firestore rules no longer let a browser create or edit users / orders /
// walletTopups. Each request carries { idToken, userId?, ... }:
//   1. the Firebase ID token is verified (same check as /register-user),
//   2. the customer is found - and proven to own the account - from that sign-in,
//   3. only whitelisted fields are copied, every value is length/type checked,
//   4. fields the browser must never control (status, userId, timestamp, wallet
//      flags) are set here, and the doc is written with the service account.
const CLEAN_ID = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_VOUCHER_QTY = 10; // keep in sync with Store.html's MAX_VOUCHER_QTY
const MAX_GAME_QTY = 5;     // G2Bulk game top-up: units placed one after another (the upstream endpoint has no quantity)

function cleanStr(v, max) {
  return wStr(v).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/[<>`]/g, '').trim().slice(0, max); // no HTML / template characters in customer text
}
function cleanHttpsUrl(v) {
  const t = wStr(v).trim();
  return /^https:\/\/[^\s"'<>`\\]{4,900}$/.test(t) ? t : '';
}
function cleanLocation(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const out = {};
  for (const k of Object.keys(v).slice(0, 8)) {
    if (!/^[A-Za-z0-9_]{1,24}$/.test(k)) continue;
    const x = v[k];
    if (typeof x === 'number' && Number.isFinite(x)) out[k] = x;
    else if (typeof x === 'string') out[k] = x.slice(0, 100);
  }
  return Object.keys(out).length ? out : null;
}
function badRequest(msg, status = 400, code = '') {
  return corsJson({ ok: false, error: msg, ...(code ? { code } : {}) }, status);
}

async function resolveCustomer(env, payload, sign, hintId) {
  const hint = wStr(hintId);
  if (CLEAN_ID.test(hint)) {
    const user = await getDoc(env, `users/${hint}`);
    if (user) {
      let ok = customerOwnsUserDoc(user, payload, sign.kind);
      if (!ok && sign.kind === 'telegram' && !wStr(user.fields.authUid) && wStr(user.fields.telegramId) === String(payload.sub).slice(3)) ok = true;
      if (ok) return { id: hint, fields: user.fields };
    }
  }
  return findExistingCustomer(env, payload, sign);
}

async function authCustomerRequest(request, env, bucket, limit, windowSec, failClosed = false) {
  let body;
  try { body = await request.json(); } catch (e) { return { error: badRequest('Bad request') }; }
  let payload;
  try { payload = await verifyFirebaseIdToken(env, body && body.idToken); }
  catch (e) { return { error: badRequest('Please sign in again.', 401) }; }
  if (await rateLimitHit(env, bucket, payload.sub, limit, windowSec, failClosed)) {
    return { error: badRequest('Too many requests. Please try again in a few minutes.', 429) };
  }
  const sign = customerSignInKind(payload);
  if (!sign) return { error: badRequest('Please sign in with Google or Telegram.') };
  if (failClosed) { // money endpoints: the account must still be active right now
    try { if (!(await checkSignInActive(env, payload))) return { error: badRequest('Please sign in again.', 401) }; }
    catch (e) { console.error('sign-in check failed', e && e.message); return { error: badRequest('Could not verify your sign-in. Please try again.', 503) }; }
  }
  const customer = await resolveCustomer(env, payload, sign, body.userId);
  if (customer && customer.fields.banned) return { error: badRequest('Your account has been restricted. Contact support.', 403, 'BANNED') };
  const guard = await pcaGuard(env, request, payload, body, customer);
  if (guard.error) return { error: guard.error };
  if (!customer) return { error: badRequest('Account not found. Please sign in again.', 404, 'NO_ACCOUNT') };
  return { body, payload, customer };
}

// The In-Game ID must pass the game's name check before an order is saved.
//  * Direct G2Bulk games: the Worker calls G2Bulk's public checkPlayerId ITSELF and takes the player
//    name from that answer (the browser's name is never trusted).
//  * Games with no player ID (vouchers) and games without any name check are not touched.
async function verifyPlayerName(env, f, o) {
  const games = await getGamesCached(env, (o && o.gamesMaxAgeMs) || 30000);
  const g = games.find(x => wStr(x.fields.name) === wStr(f.game) && wStr(x.fields.serverName) === wStr(f.serverRegion));
  if (!g) return { ok: true }; // unknown game: the price check rejects it
  const gf = g.fields;
  let g2Code = gf.g2bulkCode;   // a package imported from another server is checked against that server's game code
  if (f.g2bulkGameCode && wStr(f.g2bulkGameCode) !== wStr(gf.g2bulkCode)) {
    const hit = (Array.isArray(gf.packages) ? gf.packages : []).find(p => p && wStr(p.amount) === wStr(f.itemAmount) && wStr(p.g2bulkGame) === wStr(f.g2bulkGameCode) && wStr(p.g2bulk) === wStr(f.g2bulkCatalogueName));
    if (hit) g2Code = f.g2bulkGameCode;
  }
  if (!f.playerId) {
    // A direct top-up game always needs a player ID: leaving it out must not skip the name check.
    // Voucher / gift-card orders carry no player ID and stay untouched.
    const isCodeOrder = !!(f.g2bulkVoucherProductId || f.jcplaysProduct);
    if (!isCodeOrder && g2Code) {
      return { ok: false, reason: 'Please enter your In-Game ID and check it first.' };
    }
    return { ok: true };
  }
  if (g2Code) {
    let data = null, lastWhy = '';
    let apiKey = '';
    try { apiKey = await g2bulkKeyForProxy(env); } catch (e) { apiKey = ''; }
    for (let attempt = 0; attempt < 2 && !data; attempt++) {
      try {
        const headers = { 'Content-Type': 'application/json', 'Accept': 'application/json' };
        if (apiKey) headers['X-API-Key'] = apiKey;
        const body = { game: String(g2Code), user_id: String(f.playerId) };
        if (f.serverId) body.server_id = String(f.serverId);
        const res = await fetch('https://api.g2bulk.com/v1/games/checkPlayerId', {
          method: 'POST', headers, body: JSON.stringify(body), signal: AbortSignal.timeout(12000)
        });
        const txt = await res.text();
        let j = null; try { j = JSON.parse(txt); } catch (e) { j = null; }
        if (res.ok && j) { data = j; break; }
        const msg = String((j && ((j.detail && (j.detail.message || j.detail)) || j.message || j.error)) || txt || '').slice(0, 120);
        console.error('checkPlayerId', res.status, msg);
        // 4xx with a body = the provider answered "this ID is not valid" (not an outage)
        if (res.status >= 400 && res.status < 500 && res.status !== 401 && res.status !== 403 && res.status !== 429) {
          return { ok: false, reason: 'ID not found. Please check your In-Game ID and try again.' };
        }
        lastWhy = 'G2Bulk ' + res.status + (msg ? ': ' + msg : '');
      } catch (e) {
        console.error('checkPlayerId fetch failed', e && e.message);
        lastWhy = 'G2Bulk unreachable: ' + (e && e.message ? e.message : e);
      }
    }
    if (!data) return { ok: false, retry: true, reason: lastWhy || 'Name check is unavailable right now. Please try again in a moment.' };
    if (data && (data.valid === 'valid' || data.valid === true)) {
      const info = {}; // what the Name Check page may show (region / country if the provider sends them); never the openid
      const flat = (o, depth) => { if (!o || typeof o !== 'object' || depth > 2) return; for (const k of Object.keys(o)) { if (/^(openid|open_id|token|key)$/i.test(k)) continue; const v = o[k]; if ((typeof v === 'string' || typeof v === 'number') && !(k in info)) info[k] = String(v).slice(0, 120); else if (v && typeof v === 'object' && !Array.isArray(v)) flat(v, depth + 1); } };
      flat(data, 0);
      return { ok: true, name: cleanStr(data.name, 80), info };
    }
    return { ok: false, reason: 'ID not found. Please check your In-Game ID and try again.' };
  }
  return { ok: true };
}

// ---- Abuse guards -----------------------------------------------------------
const MAX_PENDING_RECEIPT_ORDERS = 5;  // unpaid-approval orders one customer may have waiting
const MAX_PENDING_WALLET_ORDERS = 10;  // wallet orders waiting for the provider
const MAX_PENDING_TOPUPS = 3;
const DEFAULT_HIGH_VALUE_MMK = 300000;  // override with env.HIGH_VALUE_ALERT_MMK

// How many docs of `collectionId` this customer has with status Pending (stops counting at `cap`+1).
async function countPendingFor(env, collectionId, userId, cap) {
  const token = await getAccessToken(env);
  const res = await fetch(`https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:runQuery`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ structuredQuery: {
      from: [{ collectionId }],
      where: { compositeFilter: { op: 'AND', filters: [
        { fieldFilter: { field: { fieldPath: 'userId' }, op: 'EQUAL', value: { stringValue: String(userId) } } },
        { fieldFilter: { field: { fieldPath: 'status' }, op: 'EQUAL', value: { stringValue: 'Pending' } } }
      ] } },
      limit: cap + 1
    } })
  });
  const rows = await res.json();
  if (!res.ok || !Array.isArray(rows)) throw new Error('pending count failed');
  return rows.filter(r => r && r.document).length;
}

// Receipt fingerprint = 64-bit difference hash computed in the customer's browser (see pcaReceiptHash in index.html).
// Split into four 16-bit bands: two hashes that differ in <= 2 bits always share at least one band, so four cheap
// equality queries find near-duplicates. It only FLAGS (receiptDupOf + Telegram alert): receipts from the same
// bank app look alike, so it must never auto-reject a customer.
function cleanReceiptHash(v) { const s = String(v || '').toLowerCase(); return /^[0-9a-f]{16}$/.test(s) ? s : ''; }
function receiptHashFields(h) { return { receiptHash: h, rhA: h.slice(0, 4), rhB: h.slice(4, 8), rhC: h.slice(8, 12), rhD: h.slice(12, 16) }; }
function hashDistance(a, b) { let n = 0; for (let i = 0; i < 16; i++) { let x = parseInt(a[i], 16) ^ parseInt(b[i], 16); while (x) { n += x & 1; x >>= 1; } } return n; }
async function nearDuplicateReceipt(env, hash) {
  if (!hash) return '';
  const dead = new Set(['Fail', 'Rejected', 'Cancelled', 'Refunded']);
  const bands = receiptHashFields(hash);
  const probes = [];
  for (const k of ['rhA', 'rhB', 'rhC', 'rhD']) {
    probes.push(queryEqualString(env, 'walletTopups', k, bands[k], 10));
    probes.push(queryEqualString(env, 'orders', k, bands[k], 10));
  }
  const results = await Promise.all(probes);
  for (const list of results) for (const d of (list || [])) {
    const other = wStr(d.fields.receiptHash);
    if (other && !dead.has(wStr(d.fields.status)) && hashDistance(hash, other) <= 2) return d.id;
  }
  return '';
}
function alertReceiptLookalike(env, ctx, kind, id, otherId, userId) {
  const html = `🧾 <b>Similar receipt picture</b>\n\n${kind === 'order' ? 'Order' : 'Top-up'}: <code>${id}</code>\nLooks like: <code>${otherId}</code>\nUser: <code>${userId || '-'}</code>\n\nCould be a re-used screenshot - compare both receipts before approving.`;
  ctx.waitUntil(sendRichAlert(env, { title: '🧾 Similar receipt picture', rows: [['🔖 ' + (kind === 'order' ? 'Order' : 'Top-up'), String(id)], ['↔️ Looks like', String(otherId)], ['👤 User', String(userId || '-')]], note: 'Compare both receipts before approving.', html }).catch(() => {}));
}

// True when the same receipt image / transaction id is already on a live (not rejected) order or top-up.
async function receiptAlreadyUsed(env, receiptUrl, transactionId) {
  const dead = new Set(['Fail', 'Rejected', 'Cancelled', 'Refunded']);
  const probes = [];
  if (receiptUrl) { probes.push(queryEqualString(env, 'orders', 'receiptUrl', receiptUrl, 10)); probes.push(queryEqualString(env, 'walletTopups', 'receiptUrl', receiptUrl, 10)); }
  if (transactionId) { probes.push(queryEqualString(env, 'orders', 'transactionId', transactionId, 10)); probes.push(queryEqualString(env, 'walletTopups', 'transactionId', transactionId, 10)); }
  const results = await Promise.all(probes);
  return results.some(list => (list || []).some(d => !dead.has(wStr(d.fields.status))));
}

// Big-money alert to the admin's Telegram (never blocks the customer).
function alertHighValue(env, ctx, kind, id, f) {
  const limit = Number(env.HIGH_VALUE_ALERT_MMK) || DEFAULT_HIGH_VALUE_MMK;
  const amount = Number(kind === 'order' ? f.price : f.amount) || 0;
  if (amount < limit) return;
  const text = `💰 <b>High-value ${kind}</b>\n\n${kind === 'order' ? 'Order' : 'Top-up'}: <code>${id}</code>\n`
    + `User: <code>${f.userId || '-'}</code>\nAmount: ${amount.toLocaleString()} MMK`
    + (f.game ? `\nGame: ${f.game}` : '') + `\n\nCheck the receipt carefully before approving.`;
  const hvRows = [
    [kind === 'order' ? '🔖 Order' : '🔖 Top-up', String(id)],
    ['👤 User', String(f.userId || '-')],
    ['💵 Amount', amount.toLocaleString() + ' MMK'],
    f.game ? ['🎮 Game', String(f.game)] : null
  ].filter(Boolean);
  ctx.waitUntil(sendRichAlert(env, { title: `💰 High-value ${kind}`, rows: hvRows, note: 'Check the receipt carefully before approving.', html: text }).catch(() => {}));
}

// Who did what (Telegram Confirm/Reject buttons). Written with the service account; keep the
// auditLog collection admin-read-only / no client writes in firestore.rules.
async function writeAudit(env, action, targetType, targetId, actor, detail) {
  try {
    await createDoc(env, 'auditLog', {
      action, targetType, targetId: String(targetId), source: 'telegram',
      actorTelegramId: actor && actor.id ? String(actor.id) : '',
      actorName: actor ? cleanStr([actor.first_name, actor.last_name].filter(Boolean).join(' ') || actor.username || '', 80) : '',
      detail: cleanStr(detail || '', 200), at: new Date()
    });
  } catch (e) { console.error('audit write failed', action, targetId, e && e.message); }
}

async function handleCreateOrder(request, env, ctx) {
  const auth = await authCustomerRequest(request, env, 'createOrder', 10, 300, true);
  if (auth.error) return auth.error;
  return createOrderCore(env, ctx, auth);
}

// POST /bot-create-order - the customer Telegram bot (pcastore.js) buys with the customer's WALLET.
// Server-to-server only: authenticated with the same shared secret the two Workers already use
// (settings/adminBroadcast.secret or env.ADMIN_BROADCAST_SECRET). The bot says WHICH Telegram user is
// buying; the account is looked up through telegramAccounts/tg_<id> (the same link the store login
// writes), so a customer can only ever spend their own wallet. Everything after that - ID name check,
// catalogue price re-check, pending-order cap, idempotency, wallet auto-fulfil - is the SAME code
// path the website uses (createOrderCore), so the two can never drift apart.
// Body: { secret, telegramId, clientRequestId, order: { ...same fields as /create-order } }
async function handleBotCreateOrder(request, env, ctx) {
  let body;
  try { body = await request.json(); } catch (e) { return badRequest('Bad request'); }
  const secretDoc = await getDoc(env, 'settings/adminBroadcast');
  const secret = (secretDoc && secretDoc.fields.secret) || env.ADMIN_BROADCAST_SECRET || '';
  if (!secret || !timingSafeEqualStr(wStr(body && body.secret), secret)) return corsJson({ ok: false, error: 'forbidden' }, 403);
  const tgId = wStr(body.telegramId);
  if (!/^\d{1,20}$/.test(tgId)) return badRequest('Bad request');
  if (await rateLimitHit(env, 'botOrder', tgId, 10, 300, true)) return badRequest('Too many requests. Please try again in a few minutes.', 429);
  const link = await getDoc(env, `telegramAccounts/tg_${tgId}`);
  const guestId = link ? wStr(link.fields.guestId) : '';
  if (!CLEAN_ID.test(guestId)) return badRequest('Account not found. Please log in first.', 404, 'NO_ACCOUNT');
  const user = await getDoc(env, `users/${guestId}`);
  if (!user) return badRequest('Account not found. Please log in first.', 404, 'NO_ACCOUNT');
  if (user.fields.banned) return badRequest('Your account has been restricted. Contact support.', 403);
  const o = body.order && typeof body.order === 'object' ? body.order : null;
  if (!o) return badRequest('Bad request');
  if ((Number(user.fields.walletBalance) || 0) < Number(o.price)) return badRequest('Insufficient wallet balance.', 400, 'INSUFFICIENT_BALANCE');
  const clean = { ...o };
  delete clean.paymentMethod; delete clean.receiptUrl; delete clean.transactionId; // wallet only
  // The bot is server-to-server and trusted: it gets its wallet code from the Worker itself (no bot change needed).
  let botCode = '';
  if (String(env.WALLET_CODE_REQUIRED || '') !== '0') {
    const iss = await issueWalletCode(env, { id: guestId, fields: user.fields }, 'tg_' + tgId, clean);
    if (!iss.ok) return badRequest(iss.reason, iss.status || 403, 'WALLET_CODE');
    botCode = iss.code;
  }
  return createOrderCore(env, ctx, {
    body: { order: clean, wallet: true, clientRequestId: body.clientRequestId, walletCode: botCode },
    payload: { sub: 'tg_' + tgId },
    customer: { id: guestId, fields: user.fields }
  });
}


// =============================================================================
// WALLET PURCHASE CODE  (Worker-issued, one-time, bound to ONE wallet)
// =============================================================================
// Flow: the store asks POST /wallet-order-code (signed-in customer). The Worker audits that wallet
// (balance <= trusted top-ups - purchases, see auditWallet), records WHICH wallet it is and WHEN / by which
// top-up it was last funded, and hands back a random code (stored only as a SHA-256 hash, 2 minutes, single use).
// /create-order must then carry that code in `walletCode`; the Worker matches wallet owner, sign-in, order
// details and balance against the stored record before it creates the order. Browsers and the admin panel can
// not create an order (firestore.rules: orders create = false), so the code can not be skipped.
// Switch: WALLET_CODE_REQUIRED = "1" (Worker variable). Unset = a code is optional (old store page keeps working).
const WALLET_CODE_TTL_MS = 2 * 60 * 1000;
async function sha256Hex(str) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(str)));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
}
function walletBindOf(o) {
  if (!o || typeof o !== 'object') return '';
  return [wStr(o.playerId), wStr(o.serverId), wStr(o.game), wStr(o.itemAmount), String(Number(o.price) || 0)].join('|');
}
async function issueWalletCode(env, customer, authSub, order) {
  const userId = customer.id;
  let snap, a;
  try { snap = await walletSnapshot(env, userId); a = await auditWallet(env, userId, snap); }
  catch (e) { return { ok: false, status: 503, reason: 'Wallet check unavailable. Please try again.' }; }
  if (a.excess > 0) {
    const chk = await walletSecurityCheck(env, userId, 'wallet-code'); // alerts / holds / bans exactly like the order path
    if (!chk.ok) return { ok: false, status: chk.retry ? 503 : 403, reason: chk.reason || 'Your wallet is being reviewed. Please contact support.' };
  }
  let last = null;
  for (const t of snap.topups) {
    const f = t.fields;
    if (f.status !== 'Completed' || !(Number(f.amount) > 0)) continue;
    const at = new Date(f.confirmedAt || f.timestamp || t.createTime || 0).getTime() || 0;
    if (!last || at > last.at) last = { id: t.id, amount: Number(f.amount), at };
  }
  const code = [...crypto.getRandomValues(new Uint8Array(18))].map(b => b.toString(16).padStart(2, '0')).join('');
  const h = await sha256Hex('pcawc|' + code);
  const saved = await createDocIfAbsent(env, `walletCodes/${h}`, {
    userId, authUid: String(authSub), balance: a.balance, credits: a.credits, spent: a.spent,
    lastTopupId: last ? last.id : '', lastTopupAmount: last ? last.amount : 0, lastTopupAtMs: last ? last.at : 0,
    bind: walletBindOf(order), expiresAtMs: Date.now() + WALLET_CODE_TTL_MS, createdAt: new Date()
  });
  if (!saved) return { ok: false, status: 503, reason: 'Could not prepare the wallet check. Please try again.' };
  return { ok: true, code, expiresInSec: Math.round(WALLET_CODE_TTL_MS / 1000) };
}
async function consumeWalletCode(env, body, customer, payload, o) {
  const required = String(env.WALLET_CODE_REQUIRED || '') !== '0'; // ON by default; set WALLET_CODE_REQUIRED=0 only to switch off
  const code = wStr(body && body.walletCode);
  if (!code) return required ? { ok: false, status: 403, reason: 'Wallet confirmation missing. Please refresh the page and try again.' } : { ok: true, proof: {} };
  if (!/^[a-f0-9]{36}$/.test(code)) return { ok: false, status: 403, reason: 'Wallet confirmation is not valid. Please try again.' };
  const h = await sha256Hex('pcawc|' + code);
  const d = await getDoc(env, `walletCodes/${h}`);
  if (!d) return { ok: false, status: 403, reason: 'Wallet confirmation expired. Please try again.' };
  const f = d.fields;
  if (Date.now() > Number(f.expiresAtMs) || 0) return { ok: false, status: 403, reason: 'Wallet confirmation expired. Please try again.' };
  if (wStr(f.userId) !== customer.id || wStr(f.authUid) !== String(payload.sub)) return { ok: false, status: 403, reason: 'Wallet confirmation does not belong to this account.' };
  if (wStr(f.bind) && wStr(f.bind) !== walletBindOf(o)) return { ok: false, status: 403, reason: 'Order changed after the wallet check. Please try again.' };
  if ((Number(customer.fields.walletBalance) || 0) > (Number(f.balance) || 0)) return { ok: false, status: 409, reason: 'Wallet changed. Please try again.' };
  const won = await createDocIfAbsent(env, `walletCodesUsed/${h}`, { userId: customer.id, usedAt: new Date() });
  if (!won) return { ok: false, status: 409, reason: 'This wallet confirmation was already used.' };
  try { await deleteFirestoreDoc(env, `walletCodes/${h}`); } catch (e) { /* the used-marker already blocks reuse */ }
  return { ok: true, proof: {
    walletOwnerId: customer.id, walletCodeRef: h.slice(0, 12), walletBalanceBefore: Number(f.balance) || 0,
    walletFundedBy: wStr(f.lastTopupId), walletFundedAmount: Number(f.lastTopupAmount) || 0, walletFundedAtMs: Number(f.lastTopupAtMs) || 0
  } };
}
// POST /wallet-order-code  { order?: {playerId, serverId, game, itemAmount, price} }
async function handleWalletOrderCode(request, env) {
  const auth = await authCustomerRequest(request, env, 'walletCode', 20, 300, true);
  if (auth.error) return auth.error;
  const { body, payload, customer } = auth;
  if (customer.fields.banned) return badRequest('Your account has been restricted. Contact support.', 403, 'BANNED');
  if (!((Number(customer.fields.walletBalance) || 0) > 0) && String(env.PCA_BAN_MODE || '') !== 'monitor') {
    try { await securityBan(env, customer.id, 'wallet purchase code requested with an EMPTY wallet', 0, true); } catch (e) { console.error('empty-wallet ban failed', e && e.message); }
    return badRequest('Your account has been restricted. Contact support.', 403, 'BANNED');
  }
  const iss = await issueWalletCode(env, customer, payload.sub, body && body.order);
  if (!iss.ok) return badRequest(iss.reason, iss.status || 403, 'WALLET_CODE');
  return corsJson({ ok: true, code: iss.code, expiresInSec: iss.expiresInSec });
}

// =============================================================================
// RESET OLD ORDERS / WALLET HISTORY  (Worker only)
// =============================================================================
// Deletes every order, wallet top-up request and archived order that is OLDER than today 00:00 (Myanmar time),
// so only today's orders remain. Wallet MONEY is kept: before anything is deleted each customer's current
// balance becomes their opening balance (users.archivedTopups = balance - today's top-ups + today's purchases),
// so the wallet audit (balance <= trusted top-ups - purchases) still passes and nobody is held or banned.
// Safety: admin + MFA + role "full", and the Worker variable ADMIN_RESET_OPEN must be "1" (turn it on only for the reset).
// A snapshot of every changed balance is saved in resetSnapshots/ and the run is written to auditLog.
const YANGON_OFFSET_MS = 390 * 60 * 1000;
function yangonDayStartMs(now) { const l = now + YANGON_OFFSET_MS; return Math.floor(l / 86400000) * 86400000 - YANGON_OFFSET_MS; }
async function fsPost(env, suffix, body) {
  const token = await getAccessToken(env);
  const res = await fetch(`https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents${suffix}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, body: JSON.stringify(body)
  });
  const j = await res.json().catch(() => null);
  if (!res.ok) throw new Error('firestore ' + suffix + ' ' + res.status);
  return j;
}
const tsFilter = (field, op, iso) => ({ fieldFilter: { field: { fieldPath: field }, op, value: { timestampValue: iso } } });
async function fsCount(env, coll, where) {
  const sq = { from: [{ collectionId: coll }] };
  if (where) sq.where = where;
  const j = await fsPost(env, ':runAggregationQuery', { structuredAggregationQuery: { structuredQuery: sq, aggregations: [{ alias: 'n', count: {} }] } });
  const r = Array.isArray(j) ? j.find(x => x && x.result) : null;
  return r ? Number(r.result.aggregateFields.n.integerValue || 0) : 0;
}
async function fsDocs(env, sq, cap) {
  const rows = await fsPost(env, ':runQuery', { structuredQuery: { ...sq, limit: cap + 1 } });
  const docs = (Array.isArray(rows) ? rows : []).filter(r => r && r.document).map(r => r.document);
  if (docs.length > cap) throw new Error('too many documents for one pass (' + (sq.from[0].collectionId) + ')');
  return docs.map(d => ({ id: d.name.split('/').pop(), name: d.name, createTime: d.createTime, fields: decodeFields(d.fields || {}) }));
}
async function fsDeleteSome(env, coll, where, max) {
  let deleted = 0;
  while (deleted < max) {
    const sq = { from: [{ collectionId: coll }], select: { fields: [{ fieldPath: '__name__' }] }, limit: Math.min(500, max - deleted) };
    if (where) { sq.where = where; sq.orderBy = [{ field: { fieldPath: 'timestamp' }, direction: 'ASCENDING' }]; }
    const rows = await fsPost(env, ':runQuery', { structuredQuery: sq });
    const names = (Array.isArray(rows) ? rows : []).filter(r => r && r.document).map(r => r.document.name);
    if (!names.length) break;
    await fsPost(env, ':commit', { writes: names.map(n => ({ delete: n })) });
    deleted += names.length;
  }
  return deleted;
}
async function planResetBaseline(env, cutoffIso) {
  const keptOrders = await fsDocs(env, { from: [{ collectionId: 'orders' }], where: tsFilter('timestamp', 'GREATER_THAN_OR_EQUAL', cutoffIso) }, 3000);
  const keptTopups = await fsDocs(env, { from: [{ collectionId: 'walletTopups' }], where: tsFilter('timestamp', 'GREATER_THAN_OR_EQUAL', cutoffIso) }, 3000);
  const numFilter = (field) => ({ fieldFilter: { field: { fieldPath: field }, op: 'GREATER_THAN', value: { integerValue: '0' } } });
  const [a, b] = await Promise.all([
    fsDocs(env, { from: [{ collectionId: 'users' }], where: numFilter('walletBalance') }, 5000),
    fsDocs(env, { from: [{ collectionId: 'users' }], where: numFilter('archivedTopups') }, 5000)
  ]);
  const users = new Map(); for (const u of [...a, ...b]) users.set(u.id, u);
  const byUser = (list) => { const m = new Map(); for (const d of list) { const id = wStr(d.fields.userId); if (!m.has(id)) m.set(id, []); m.get(id).push(d); } return m; };
  const oBy = byUser(keptOrders), tBy = byUser(keptTopups);
  const changes = [], anomalies = [];
  let totalBalance = 0;
  for (const [id, u] of users) {
    const balance = Number(u.fields.walletBalance) || 0;
    const oldArch = Number(u.fields.archivedTopups) || 0;
    totalBalance += balance;
    const au = await auditWallet(env, id, { user: { fields: { ...u.fields, archivedTopups: 0, archivedWalletSpent: 0 } }, topups: tBy.get(id) || [], orders: oBy.get(id) || [], guard: null });
    let base = Math.round(balance - au.credits + au.spent);
    if (base < 0) { anomalies.push({ id, balance, credits: au.credits, spent: au.spent }); base = 0; }
    if (base !== oldArch || Number(u.fields.archivedWalletSpent)) changes.push({ id, balance, oldArch, newArch: base });
  }
  return { changes, anomalies, totalBalance, accounts: users.size };
}
async function handleAdminResetData(request, env) {
  const m = /^Bearer\s+(.+)$/i.exec(request.headers.get('Authorization') || '');
  if (!m) return corsJsonAdmin({ ok: false, error: 'Sign in again.' }, 401);
  let payload;
  try { payload = await verifyFirebaseIdToken(env, m[1]); } catch (e) { return corsJsonAdmin({ ok: false, error: 'Sign in again.' }, 401); }
  if (payload.admin !== true || !hasSecondFactor(payload) || payload.adminRole !== 'full') return corsJsonAdmin({ ok: false, error: 'Full admin only.' }, 403);
  if (memRateHit('adminReset', payload.sub, 30, 60)) return corsJsonAdmin({ ok: false, error: 'Too many requests' }, 429);
  let b; try { b = await request.json(); } catch (e) { return corsJsonAdmin({ ok: false, error: 'Bad request' }, 400); }
  const op = String(b.op || 'preview');
  const cutoffMs = yangonDayStartMs(Date.now());
  const cutoffIso = new Date(cutoffMs).toISOString();
  const before = tsFilter('timestamp', 'LESS_THAN', cutoffIso);
  const actor = cleanStr(payload.email || payload.sub, 80);

  const counts = async () => {
    const [orders, walletTopups, ordersArchive] = await Promise.all([fsCount(env, 'orders', before), fsCount(env, 'walletTopups', before), fsCount(env, 'ordersArchive', null)]);
    return { orders, walletTopups, ordersArchive };
  };

  if (op === 'preview') {
    const [c, plan] = await Promise.all([counts(), planResetBaseline(env, cutoffIso)]);
    return corsJsonAdmin({ ok: true, cutoffMs, cutoffIso, unlocked: String(env.ADMIN_RESET_OPEN || '') === '1', counts: c,
      wallets: { accounts: plan.accounts, toUpdate: plan.changes.length, totalBalance: plan.totalBalance, anomalies: plan.anomalies.length } });
  }
  if (op !== 'run') return corsJsonAdmin({ ok: false, error: 'Bad request' }, 400);
  if (String(env.ADMIN_RESET_OPEN || '') !== '1') return corsJsonAdmin({ ok: false, error: 'Reset is locked. Set the Worker variable ADMIN_RESET_OPEN = 1, then try again (and remove it afterwards).' }, 403);
  if (b.confirm !== 'RESET') return corsJsonAdmin({ ok: false, error: 'Type RESET to confirm.' }, 400);
  if (Number(b.cutoffMs) !== cutoffMs) return corsJsonAdmin({ ok: false, error: 'The day changed. Preview again.' }, 409);

  // 1) opening balances FIRST (idempotent: depends only on today's documents and the balance).
  const plan = await planResetBaseline(env, cutoffIso);
  if (plan.changes.length) {
    const docsBase = `projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents`;
    for (let i = 0; i < plan.changes.length; i += 200) {
      const writes = plan.changes.slice(i, i + 200).map(c => ({
        update: { name: `${docsBase}/users/${c.id}`, fields: { archivedTopups: encodeValue(c.newArch), archivedWalletSpent: encodeValue(0) } },
        updateMask: { fieldPaths: ['archivedTopups', 'archivedWalletSpent'] }, currentDocument: { exists: true }
      }));
      await fsPost(env, ':commit', { writes });
    }
    try { await createDoc(env, 'resetSnapshots', { at: new Date(), actor, cutoffIso, count: plan.changes.length, changes: JSON.stringify(plan.changes.slice(0, 4000)) }); }
    catch (e) { console.error('reset snapshot failed', e && e.message); }
  }
  // 2) stale admin allowances would hide unexplained money - remove them
  let budget = 3000;
  const deleted = {};
  deleted.walletGuard = await fsDeleteSome(env, 'walletGuard', null, 500);
  // 3) the history itself (budgeted: the panel calls again until nothing is left)
  for (const [coll, where] of [['orders', before], ['walletTopups', before], ['ordersArchive', null]]) {
    if (budget <= 0) break;
    deleted[coll] = await fsDeleteSome(env, coll, where, budget);
    budget -= deleted[coll];
  }
  const left = await counts();
  const done = left.orders + left.walletTopups + left.ordersArchive === 0;
  try {
    await createDoc(env, 'auditLog', { action: done ? 'reset-data-done' : 'reset-data-step', targetType: 'system', targetId: 'reset', source: 'worker-reset', actorName: actor,
      detail: cleanStr(`deleted ${JSON.stringify(deleted)} left ${JSON.stringify(left)} balances rebased ${plan.changes.length}`, 200), at: new Date() });
  } catch (e) { console.error('reset audit failed', e && e.message); }
  return corsJsonAdmin({ ok: true, done, deleted, left, rebased: plan.changes.length, anomalies: plan.anomalies.length });
}

// =============================================================================
// SCHEDULED CHIME  (07:00 / 16:00 / 22:00 Myanmar time, from the SERVER clock)
// =============================================================================
// A Telegram message makes the admin phones ring even when the PWA is closed. The cron already runs every
// minute; a marker doc (orderRequests/chime_<day><hour>) makes sure each slot is sent once.
const CHIME_HOURS = [7, 16, 22];
async function runChimeAlerts(env, scheduledMs) {
  try {
    const l = new Date(scheduledMs + YANGON_OFFSET_MS);
    const hh = l.getUTCHours(), mm = l.getUTCMinutes();
    if (!CHIME_HOURS.includes(hh) || mm >= 10 || !env.TELEGRAM_CHAT_ID) return;
    const key = `${l.getUTCFullYear()}${String(l.getUTCMonth() + 1).padStart(2, '0')}${String(l.getUTCDate()).padStart(2, '0')}${String(hh).padStart(2, '0')}`;
    if (!(await createDocIfAbsent(env, `orderRequests/chime_${key}`, { createdAt: new Date() }))) return;
    const pend = { fieldFilter: { field: { fieldPath: 'status' }, op: 'EQUAL', value: { stringValue: 'Pending' } } };
    const [po, pt] = await Promise.all([fsCount(env, 'orders', pend).catch(() => -1), fsCount(env, 'walletTopups', pend).catch(() => -1)]);
    await tgApi(env, 'sendMessage', {
      chat_id: env.TELEGRAM_CHAT_ID,
      text: `⏰ ${String(hh).padStart(2, '0')}:00 check\nPending orders: ${po < 0 ? '?' : po}\nPending top-ups: ${pt < 0 ? '?' : pt}`
    });
  } catch (e) { console.error('chime alert failed', e && e.message); }
}

async function createOrderCore(env, ctx, auth) {
  const { body, payload, customer } = auth;
  const o = body.order && typeof body.order === 'object' ? body.order : null;
  if (!o) return badRequest('Bad request');
  const wallet = body.wallet === true;

  // IDEMPOTENCY: the browser sends one random clientRequestId per purchase attempt. If the
  // first request really created the order but the reply was lost (network drop / timeout) and
  // the customer taps again, we hand back the SAME order instead of creating - and, for wallet
  // orders, charging - a second one. Checked first so a retry never trips the receipt/price checks.
  const reqId = /^[A-Za-z0-9_-]{8,64}$/.test(wStr(body.clientRequestId)) ? wStr(body.clientRequestId) : '';
  const reqPath = reqId ? `orderRequests/${customer.id}_${reqId}` : '';
  if (reqPath) {
    const prior = await getDoc(env, reqPath);
    if (prior && wStr(prior.fields.orderId)) return corsJson({ ok: true, orderId: wStr(prior.fields.orderId), duplicate: true });
  }

  const f = {
    playerId: cleanStr(o.playerId, 64),
    serverId: cleanStr(o.serverId, 64),
    serverRegion: cleanStr(o.serverRegion, 80),
    game: cleanStr(o.game, 120),
    itemAmount: cleanStr(o.itemAmount, 160)
  };
  if (!f.game || !f.itemAmount) return badRequest('Missing game or package.');
  const inGameName = cleanStr(o.inGameName, 80);
  if (inGameName) f.inGameName = inGameName;
  // Which price tab the package came from (Currency / Package / a custom tab) - display only.
  const packageTab = cleanStr(o.packageTab, 60);
  if (packageTab) f.packageTab = packageTab;
  const transactionId = cleanStr(o.transactionId, 80);
  if (transactionId) f.transactionId = transactionId;

  const price = Number(o.price);
  if (!Number.isInteger(price) || price < 0 || price > 50000000) return badRequest('Invalid price.');
  f.price = price;
  f.cost = 0; // Cost is NEVER taken from the browser - it is set below from the games catalogue.
  // Quantity is only meaningful for G2Bulk voucher packages (one purchase call
  // buys N codes). Every other order is always exactly 1, whatever the browser says.
  const qty = parseInt(o.quantity, 10);
  f.quantity = (cleanStr(o.g2bulkVoucherProductId, 160) && qty >= 1 && qty <= MAX_VOUCHER_QTY) ? qty : 1;

  // Provider links: a pair is kept only when both halves are present (same rule the store used).
  const pair = (a, b) => {
    const x = cleanStr(o[a], 160), y = cleanStr(o[b], 160);
    if (x && y) { f[a] = x; f[b] = y; }
  };
  pair('g2bulkGameCode', 'g2bulkCatalogueName');
  pair('jcplaysProduct', 'jcplaysProductId');
  const voucherId = cleanStr(o.g2bulkVoucherProductId, 160);
  if (voucherId) f.g2bulkVoucherProductId = voucherId;
  // G2Bulk game top-up: quantity 1..MAX_GAME_QTY. The Worker places the units one after another (fulfillG2BulkOrder).
  // JCPlays packages use the same limit (fulfillJCPlaysOrder also buys one unit per call).
  if (((f.g2bulkGameCode && f.g2bulkCatalogueName) || f.jcplaysProductId) && !voucherId) f.quantity = (qty >= 1 && qty <= MAX_GAME_QTY) ? qty : 1;

  const loc = cleanLocation(o.location);
  if (loc) f.location = loc;

  // Run the provider name check and the pending-orders count AT THE SAME TIME
  // (they used to run one after the other, adding their latencies together).
  const pendingMax = wallet ? MAX_PENDING_WALLET_ORDERS : MAX_PENDING_RECEIPT_ORDERS;
  const pendingP = countPendingFor(env, 'orders', customer.id, pendingMax).then(n => ({ n }), e => ({ e }));
  const idCheck = await verifyPlayerName(env, f, o);
  if (!idCheck.ok) return badRequest(idCheck.reason, idCheck.retry ? 503 : 400, 'ID_CHECK_FAILED');
  if (idCheck.name) f.inGameName = idCheck.name; // the checked name, straight from the provider
  // Admin's "Requires Character Name" switch (games/{id}.charNameRequired): the name sent to the provider
  // is the one the provider itself returned from the ID check - never a name typed in the browser.
  if (f.playerId) {
    const cg = (await getGamesCached(env)).find(x => wStr(x.fields.name) === wStr(f.game) && wStr(x.fields.serverName) === wStr(f.serverRegion));
    if (cg && cg.fields.charNameRequired === true) {
      if (!idCheck.name) return badRequest('Please check your In-Game ID first - the player name must appear before you can buy.', 400, 'ID_CHECK_FAILED');
      f.charName = idCheck.name;
    }
  }

  // Too many orders already waiting? (spam / Telegram flooding)
  const pendingRes = await pendingP;
  if (pendingRes.e) return badRequest('Could not verify your orders right now. Please try again.', 503);
  if (pendingRes.n >= pendingMax) {
    return badRequest('You already have several orders waiting. Please wait until they are processed.', 429, 'TOO_MANY_PENDING');
  }

  if (wallet) {
    // Wallet order = a REQUEST. fulfillWalletOrders() proves owner / price / balance,
    // calls the provider, and only then debits the wallet.
    f.paymentMethod = 'Wallet Balance';
    f.paidFromWallet = true;
    f.walletFlow = WALLET_FLOW;
    f.authUid = String(payload.sub);
  } else {
    f.paymentMethod = cleanStr(o.paymentMethod, 80);
    if (f.paymentMethod.toLowerCase() === 'wallet balance') return badRequest('Please choose a payment method.');
    f.receiptUrl = cleanHttpsUrl(o.receiptUrl);
    if (!f.paymentMethod) return badRequest('Please choose a payment method.');
    if (!f.receiptUrl) return badRequest('Payment receipt is required.');
    try {
      if (await receiptAlreadyUsed(env, f.receiptUrl, f.transactionId)) {
        return badRequest('This payment receipt / transaction ID has already been used.', 409, 'DUPLICATE_RECEIPT');
      }
    } catch (e) {
      return badRequest('Could not verify your receipt right now. Please try again.', 503);
    }
    const rHash = cleanReceiptHash(o.receiptHash);
    if (rHash) {
      Object.assign(f, receiptHashFields(rHash));
      try { const near = await nearDuplicateReceipt(env, rHash); if (near) f.receiptDupOf = near; } catch (e) { /* flag only - never block */ }
    }
  }

  // Price + Cost are re-derived from the games catalogue for EVERY order (receipt AND wallet) BEFORE the
  // order exists: a tampered price never reaches Telegram / the admin queue / the wallet sweep, and Cost
  // always comes from the catalogue, never from the browser. (Wallet orders get the same check again,
  // right before the provider call, in gateWalletOrder.)
  {
    const priced = await verifyWalletPrice(env, f, wallet ? 5000 : 0); // receipt: live price, never a cached one
    if (!priced.ok) return badRequest(priced.reason, 409, 'PRICE_CHANGED');
    f.price = priced.price;
    f.cost = priced.cost;
  }

  // Wallet orders: the wallet must already cover the price BEFORE an order document exists
  // (0 MMK wallet = no order at all, not a junk "Pending -> Fail" order). fulfillWalletOrders re-checks later.
  if (wallet) {
    const walletNow = Number(customer.fields.walletBalance) || 0;
    if (!(f.price > 0) || walletNow < f.price) {
      // The official store never sends this (it checks the balance first). Empty wallet = scripted call:
      // ban at once and ask the admin (Telegram button) whether to allow the account again.
      if (walletNow <= 0 && String(env.PCA_BAN_MODE || '') !== 'monitor') {
        try { await securityBan(env, customer.id, `wallet order with an EMPTY wallet (${f.game} / ${f.itemAmount} / ${f.price} MMK)`, 0, true); }
        catch (e) { console.error('empty-wallet ban failed', e && e.message); }
        return badRequest('Your account has been restricted. Contact support.', 403, 'BANNED');
      }
      return badRequest('Insufficient wallet balance.', 400, 'INSUFFICIENT_BALANCE');
    }
  }

  f.status = 'Pending';
  f.timestamp = new Date();
  f.userId = customer.id;
  f.userName = cleanStr(customer.fields.name, 60) || customer.id;
  f.userPhone = cleanStr(customer.fields.phone, 30);

  // WALLET PURCHASE CODE: a wallet order is only created with a one-time random code the Worker issued for THIS
  // wallet (/wallet-order-code). The code proves whose wallet it is and when / by which top-up it was funded.
  // Required when env.WALLET_CODE_REQUIRED = "1"; if the browser sends one it is always checked.
  if (wallet) {
    const wc = await consumeWalletCode(env, body, customer, payload, o);
    if (!wc.ok) return badRequest(wc.reason, wc.status || 403, 'WALLET_CODE');
    Object.assign(f, wc.proof);
  }

  // Claim this request id BEFORE writing the order, so two taps / retries arriving at the same
  // moment can't both get through. The claim is released if the order could not be saved.
  if (reqPath) {
    let claimed = false;
    try { claimed = await createDocIfAbsent(env, reqPath, { status: 'claiming', createdAt: new Date() }); }
    catch (e) { return badRequest('Could not save the order. Please try again.', 503); }
    if (!claimed) {
      const prior = await getDoc(env, reqPath);
      if (prior && wStr(prior.fields.orderId)) return corsJson({ ok: true, orderId: wStr(prior.fields.orderId), duplicate: true });
      return badRequest('Your previous request is still being processed. Please wait a moment and check History.', 409, 'IN_PROGRESS');
    }
  }

  let orderId = '';
  try {
    for (let i = 0; i < 8 && !orderId; i++) {
      const buf = new Uint32Array(1);
      crypto.getRandomValues(buf);
      const candidate = String(10000000 + (buf[0] % 90000000));
      const seal = await sealOf(env, 'order', candidate, f);
      if (await createDocIfAbsent(env, `orders/${candidate}`, seal ? { ...f, seal } : f)) orderId = candidate;
    }
  } catch (e) {
    if (reqPath) { try { await deleteFirestoreDoc(env, reqPath); } catch (_) {} }
    throw e;
  }
  if (!orderId) {
    if (reqPath) { try { await deleteFirestoreDoc(env, reqPath); } catch (_) {} }
    return badRequest('Could not save the order. Please try again.', 500);
  }
  if (reqPath) {
    try { await patchDoc(env, reqPath, { orderId }, ['orderId']); }
    catch (e) { console.error('orderRequests link failed', e); }
  }

  alertHighValue(env, ctx, 'order', orderId, f);
  if (f.receiptDupOf) alertReceiptLookalike(env, ctx, 'order', orderId, f.receiptDupOf, f.userId || (customer && customer.id));
  // Telegram card / wallet auto-fulfil right away (the cron stays as the safety net).
  // After the sweep, DM the customer's live order tracker (status as buttons) if they
  // linked Telegram. Done AFTER the sweep so our tracker writes can't race the wallet
  // claim, and skipped if the sweep already moved the order past Pending (that status
  // change sends its own tracker update).
  ctx.waitUntil((async () => {
    const t0 = Date.now();
    try {
      // Wallet orders: fulfil THIS order immediately - no waiting on the send lock the cron may be holding.
      if (f.paidFromWallet === true) await fulfillWalletOrders(env, orderId);
      else await runPingSweep(env, 'order');
    } catch (e) { console.error('post-create sweep failed', e); }
    // G2Bulk top-ups finish in seconds: check right away (every 1-6 s) instead of waiting for the 1-minute cron.
    // Bounded to ~27 s, the most a Worker may keep running after its response; the cron covers anything slower.
    if (f.paidFromWallet === true) {
      try { await burstCheckOrder(env, orderId, { waits: [1000, 1500, 2000, 2500, 3000, 4000, 5000, 6000], until: t0 + 27000 }); }
      catch (e) { console.error('post-create burst check failed', e); }
    }
    try {
      const fresh = await getDoc(env, `orders/${orderId}`);
      if (fresh && fresh.fields.status === 'Pending') await notifyOrderDm(env, orderId, fresh.fields, 'Pending');
    } catch (e) { console.error('pending order DM failed', e); }
  })());
  return corsJson({ ok: true, orderId });
}


// ---------------------------------------------------------------------------
// POST /my-state - the ONLY way a customer's browser reads its private data.
// Replaces direct Firestore reads/listeners on users, orders, walletTopups and
// users/{id}/inbox so those collections can be locked to admin-only in
// firestore.rules. ONE call returns everything (profile+balance, recent orders,
// top-ups, inbox) to keep the daily Worker request count low. The caller is
// verified by authCustomerRequest (Firebase ID token -> their own account), so a
// customer can only ever get their own data, and internal/provider fields are
// stripped before anything leaves the Worker.
// Body: { idToken, userId?, parts?: ['user','orders','topups','inbox'] }
// ---------------------------------------------------------------------------
const MY_STATE_DENY = /^(authUid|seal$|receiptHash$|receiptDupOf$|rh[a-d]$|firstApprov|securityBlocked|banned|adminNote|notes?|ip|userAgent|idempotency|cost|profit|supplier|provider|g2bulk(?!Status$|OrderId$)|jcplays(?!OrderId$)|aluu|bay2game|wallet(Fulfill|Refund|Claim)|claim)/i;
function publicFields(fields) {
  const out = {};
  for (const k in fields) if (!MY_STATE_DENY.test(k)) out[k] = fields[k];
  // The storefront only needs to know an order was code-linked (to show the "contact support" box when no code
  // was delivered), not which supplier product it maps to - so expose a boolean instead of the denied IDs.
  if (fields.g2bulkVoucherProductId || fields.jcplaysProductId) out.codeLinked = true;
  return out;
}
function tsMs(v) { const t = v instanceof Date ? v.getTime() : new Date(v).getTime(); return Number.isFinite(t) ? t : 0; }

async function queryOwned(env, collectionId, userId, cap, parentPath) {
  const token = await getAccessToken(env);
  const base = `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents`;
  const eq = { fieldFilter: { field: { fieldPath: 'userId' }, op: 'EQUAL', value: { stringValue: String(userId) } } };
  const run = async (sq) => {
    const res = await fetch(`${base}${parentPath ? '/' + parentPath : ''}:runQuery`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ structuredQuery: sq })
    });
    const rows = await res.json();
    return (res.ok && Array.isArray(rows)) ? rows : null;
  };
  let rows = null;
  if (parentPath) {
    rows = await run({ from: [{ collectionId }], limit: cap });
  } else {
    // READ-COST FIX: newest `cap` docs straight from Firestore (reads == docs returned). Needs the composite
    // index userId + timestamp; if it is missing Firestore refuses the query (no reads billed) and we fall back
    // to the old unordered read, with a log line carrying the "create index" link.
    rows = await run({ from: [{ collectionId }], where: eq, orderBy: [{ field: { fieldPath: 'timestamp' }, direction: 'DESCENDING' }], limit: cap });
    if (!rows) {
      console.error('queryOwned: add composite index ' + collectionId + ' (userId ASC, timestamp DESC) to cut reads');
      rows = await run({ from: [{ collectionId }], where: eq, limit: 300 });
    }
  }
  if (!rows) throw new Error('my-state query failed: ' + collectionId);
  return rows.filter(r => r.document)
    .map(r => ({ id: r.document.name.split('/').pop(), ...publicFields(decodeFields(r.document.fields || {})) }))
    .sort((a, b) => tsMs(b.timestamp) - tsMs(a.timestamp))   // newest first
    .slice(0, cap);
}


// Lifetime totals for the Profile VIP card, computed here so the browser never reads orders/top-ups.
async function statsFor(env, customer) {
  const token = await getAccessToken(env);
  const run = async (collectionId, status) => {
    const res = await fetch(`https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:runQuery`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ structuredQuery: { from: [{ collectionId }], limit: 2000, where: { compositeFilter: { op: 'AND', filters: [
        { fieldFilter: { field: { fieldPath: 'userId' }, op: 'EQUAL', value: { stringValue: String(customer.id) } } },
        { fieldFilter: { field: { fieldPath: 'status' }, op: 'EQUAL', value: { stringValue: status } } }
      ] } } } })
    });
    const rows = await res.json();
    if (!res.ok || !Array.isArray(rows)) throw new Error('stats query failed: ' + collectionId);
    return rows.filter(r => r.document).map(r => decodeFields(r.document.fields || {}));
  };
  const [orders, topups] = await Promise.all([run('orders', 'Success'), run('walletTopups', 'Completed')]);
  const f = customer.fields; const games = new Set();
  let total = 0, count = 0;
  orders.forEach(o => { total += Number(o.price) || 0; count++; if (o.game) games.add(o.game); });
  topups.forEach(t => { total += Number(t.amount) || 0; });
  total += (Number(f.archivedSpent) || 0) + (Number(f.legacyArchivedSpent) || 0) + (Number(f.archivedTopups) || 0);
  count += (Number(f.archivedOrders) || 0) + (Number(f.legacyArchivedOrders) || 0);
  [f.archivedGames, f.legacyArchivedGames].forEach(a => { if (Array.isArray(a)) a.forEach(g => { if (g) games.add(g); }); });
  return { total, count, games: games.size };
}

// g2bulk_cache is public-read / admin-write in firestore.rules, so customers can't fill it. The Worker
// (service account) does it from the 1-minute cron: each voucher category is refreshed about every 4 minutes
// (spread across ticks so a tick never makes more than a few subrequests). Error bodies are never cached.
// READ-COST FIX: this used to call getGamesCached() (30 s cache) from a 1-minute cron, so it re-read the WHOLE
// games collection (~180 docs) on every tick = ~250,000 reads/day. The category list almost never changes, so it is
// now kept in settings/g2bulkCats and rebuilt from `games` at most once per CATS_REFRESH_MS (1 read per tick, 0 when warm).
const CATS_REFRESH_MS = 30 * 60 * 1000;
let _catIdsMemo = null;
async function getG2BulkCategoryIds(env) {
  if (_catIdsMemo && Date.now() - _catIdsMemo.at < CATS_REFRESH_MS) return _catIdsMemo.ids;
  let ids = null, at = 0;
  try {
    const d = await getDoc(env, 'settings/g2bulkCats');
    at = Number(d && d.fields && d.fields.at) || 0;
    if (d && d.fields && Array.isArray(d.fields.ids) && Date.now() - at < CATS_REFRESH_MS) ids = d.fields.ids.map(String);
  } catch (e) { /* fall through to rebuild */ }
  if (!ids) {
    const games = await queryAllDocs(env, 'games');
    ids = [...new Set(games.map(g => g.fields && g.fields.g2bulkVoucherCategory).filter(Boolean).map(String))];
    try { await patchDoc(env, 'settings/g2bulkCats', { ids, at: Date.now() }, ['ids', 'at']); } catch (e) { console.error('g2bulkCats save failed', e); }
    at = Date.now();
  }
  _catIdsMemo = { at, ids };
  return ids;
}
async function refreshG2BulkCache(env) {
  const ids = await getG2BulkCategoryIds(env);
  const slot = Math.floor(Date.now() / 60000);
  for (let i = 0; i < ids.length; i++) {
    if ((slot + i) % 4 !== 0) continue;
    try {
      const res = await fetch(`https://api.g2bulk.com/v1/category/${encodeURIComponent(ids[i])}`, { signal: AbortSignal.timeout(8000) });
      const data = await res.json();
      if (!res.ok || !data || data.success === false) continue;
      await patchDoc(env, `g2bulk_cache/cat_${ids[i]}`, { data, fetchedAt: Date.now() }, ['data', 'fetchedAt']);
    } catch (e) { console.error('g2bulk cache refresh failed for', ids[i], e && e.message); }
  }
}


// ---- History is loaded one DAY at a time: "orders" = today's orders (+ any older order still Pending/Processing),
// "dayOrders" = one chosen past day, read only when the customer opens that day. ----
function dayRangeIso(day, tzMin) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(day || ''))) return null;
  const off = Number.isFinite(Number(tzMin)) ? Math.max(-840, Math.min(840, Number(tzMin))) : 390;
  const [y, m, d] = day.split('-').map(Number);
  const start = Date.UTC(y, m - 1, d) - off * 60000;
  return { start: new Date(start).toISOString(), end: new Date(start + 86400000).toISOString() };
}
async function ownedOrdersQuery(env, where) {
  const token = await getAccessToken(env);
  const res = await fetch(`https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:runQuery`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ structuredQuery: { from: [{ collectionId: 'orders' }], where: { compositeFilter: { op: 'AND', filters: where } }, limit: 200 } })
  });
  const rows = await res.json();
  if (!res.ok || !Array.isArray(rows)) throw new Error('orders query failed: ' + res.status + ' ' + JSON.stringify(rows).slice(0, 300));
  return rows.filter(r => r.document).map(r => ({ id: r.document.name.split('/').pop(), ...publicFields(decodeFields(r.document.fields || {})) }));
}
const eqUser = uid => ({ fieldFilter: { field: { fieldPath: 'userId' }, op: 'EQUAL', value: { stringValue: String(uid) } } });
async function ordersForDay(env, userId, range) {
  try {
    return await ownedOrdersQuery(env, [eqUser(userId),
      { fieldFilter: { field: { fieldPath: 'timestamp' }, op: 'GREATER_THAN_OR_EQUAL', value: { timestampValue: range.start } } },
      { fieldFilter: { field: { fieldPath: 'timestamp' }, op: 'LESS_THAN', value: { timestampValue: range.end } } }]);
  } catch (e) {
    // Composite index (orders: userId + timestamp) missing -> log Firestore's create-index link and fall back
    console.error('ordersForDay: needs composite index userId+timestamp:', e && e.message);
    const all = await queryOwned(env, 'orders', userId, 300);
    const a = Date.parse(range.start), b = Date.parse(range.end);
    return all.filter(o => { const t = tsMs(o.timestamp); return t >= a && t < b; });
  }
}
async function openOrders(env, userId) {
  try {
    return await ownedOrdersQuery(env, [eqUser(userId),
      { fieldFilter: { field: { fieldPath: 'status' }, op: 'IN', value: { arrayValue: { values: [{ stringValue: 'Pending' }, { stringValue: 'Processing' }] } } } }]);
  } catch (e) { console.error('openOrders failed:', e && e.message); return []; }
}
async function ordersToday(env, userId, range) {
  const [today, open] = await Promise.all([ordersForDay(env, userId, range), openOrders(env, userId)]);
  const map = new Map(); [...today, ...open].forEach(o => map.set(o.id, o));
  return [...map.values()].sort((a, b) => tsMs(b.timestamp) - tsMs(a.timestamp)).slice(0, 200);
}

// READ-COST FIX: the storefront polls /my-state every 5-60 s per signed-in customer and every poll re-read the
// customer's top-ups (up to 300 docs) and inbox (50 docs). Those change rarely, so they are cached per customer
// for a short time (orders + the user doc stay live). A new top-up clears its own entry straight away.
const _msPartCache = new Map(); // "topups:<id>" | "inbox:<id>" -> { at, data }
const MS_TOPUP_TTL = 30000, MS_INBOX_TTL = 60000;
async function msCached(key, ttl, fn) {
  const c = _msPartCache.get(key);
  if (c && Date.now() - c.at < ttl) return c.data;
  const data = await fn();
  _msPartCache.set(key, { at: Date.now(), data });
  if (_msPartCache.size > 400) { const now = Date.now(); for (const [k, v] of _msPartCache) if (now - v.at > 120000) _msPartCache.delete(k); }
  return data;
}

async function handleMyState(request, env) {
  const auth = await authCustomerRequest(request, env, 'myState', 60, 60);
  if (auth.error) return auth.error;
  const { body, customer } = auth;
  const want = new Set(Array.isArray(body.parts) && body.parts.length ? body.parts : ['user', 'orders', 'topups', 'inbox']);
  try {
    const range = dayRangeIso(body.day, body.tzMin);
    const [orders, topups, inbox, stats, dayOrders] = await Promise.all([
      want.has('orders') ? (range ? ordersToday(env, customer.id, range) : queryOwned(env, 'orders', customer.id, 100)) : null,
      want.has('topups') ? msCached('topups:' + customer.id, MS_TOPUP_TTL, () => queryOwned(env, 'walletTopups', customer.id, 50)) : null,
      want.has('inbox') ? msCached('inbox:' + customer.id, MS_INBOX_TTL, () => queryOwned(env, 'inbox', customer.id, 50, `users/${encodeURIComponent(customer.id)}`)) : null,
      want.has('stats') ? statsFor(env, customer) : null,
      (want.has('dayOrders') && range) ? ordersForDay(env, customer.id, range).then(a => a.sort((x, y) => tsMs(y.timestamp) - tsMs(x.timestamp))) : null
    ]);
    return corsJson({
      ok: true,
      user: want.has('user') ? { id: customer.id, ...publicFields(customer.fields) } : undefined,
      orders, topups, inbox, stats, dayOrders
    });
  } catch (err) {
    console.error('/my-state failed', err);
    return corsJson({ ok: false, error: 'Could not load your data. Please try again.' }, 503);
  }
}

async function handleCreateTopup(request, env, ctx) {
  const auth = await authCustomerRequest(request, env, 'createTopup', 5, 300, true);
  if (auth.error) return auth.error;
  return createTopupCore(env, ctx, auth.customer, auth.body);
}

// POST /bot-create-topup - same rules for top-ups sent through the customer Telegram bot (shared secret).
// Body: { secret, telegramId, topup: { amount, paymentMethod, receiptUrl } }
async function handleBotCreateTopup(request, env, ctx) {
  let body;
  try { body = await request.json(); } catch (e) { return badRequest('Bad request'); }
  const secretDoc = await getDoc(env, 'settings/adminBroadcast');
  const secret = (secretDoc && secretDoc.fields.secret) || env.ADMIN_BROADCAST_SECRET || '';
  if (!secret || !timingSafeEqualStr(wStr(body && body.secret), secret)) return corsJson({ ok: false, error: 'forbidden' }, 403);
  const tgId = wStr(body.telegramId);
  if (!/^\d{1,20}$/.test(tgId)) return badRequest('Bad request');
  if (await rateLimitHit(env, 'botTopup', tgId, 5, 300, true)) return badRequest('Too many requests. Please try again in a few minutes.', 429);
  const link = await getDoc(env, `telegramAccounts/tg_${tgId}`);
  const guestId = link ? wStr(link.fields.guestId) : '';
  const user = CLEAN_ID.test(guestId) ? await getDoc(env, `users/${guestId}`) : null;
  if (!user) return badRequest('Account not found. Please log in first.', 404, 'NO_ACCOUNT');
  if (user.fields.banned || await pcaIsBanned(env, 'tg_' + tgId)) return badRequest('Your account has been restricted. Contact support.', 403);
  return createTopupCore(env, ctx, { id: guestId, fields: user.fields }, body);
}

async function createTopupCore(env, ctx, customer, body) {
  const t = body.topup && typeof body.topup === 'object' ? body.topup : null;
  if (!t) return badRequest('Bad request');

  const amount = Number(t.amount);
  if (!Number.isInteger(amount) || amount <= 0 || amount > 10000000) return badRequest('Invalid top up amount.');
  const paymentMethod = cleanStr(t.paymentMethod, 80);
  const receiptUrl = cleanHttpsUrl(t.receiptUrl);
  if (!paymentMethod) return badRequest('Please choose a payment method.');
  if (!receiptUrl) return badRequest('Payment receipt is required.');
  const topupTxId = cleanStr(t.transactionId, 80);

  try {
    if ((await countPendingFor(env, 'walletTopups', customer.id, MAX_PENDING_TOPUPS)) >= MAX_PENDING_TOPUPS) {
      return badRequest('You already have top-ups waiting for approval. Please wait until they are processed.', 429, 'TOO_MANY_PENDING');
    }
    if (await receiptAlreadyUsed(env, receiptUrl, topupTxId)) {
      return badRequest('This payment receipt has already been used.', 409, 'DUPLICATE_RECEIPT');
    }
  } catch (e) {
    return badRequest('Could not verify your top-up right now. Please try again.', 503);
  }

  // IDEMPOTENCY (same idea as orders): one random clientRequestId per tap. A retry after a lost reply returns the
  // SAME top-up instead of creating a second pending request.
  const reqId = /^[A-Za-z0-9_-]{8,64}$/.test(wStr(body.clientRequestId)) ? wStr(body.clientRequestId) : '';
  const reqPath = reqId ? `orderRequests/tu_${customer.id}_${reqId}` : '';
  if (reqPath) {
    const prior = await getDoc(env, reqPath);
    if (prior && wStr(prior.fields.topupId)) return corsJson({ ok: true, topupId: wStr(prior.fields.topupId), duplicate: true });
  }
  const rHash = cleanReceiptHash(t.receiptHash);
  let dupOf = '';
  if (rHash) { try { dupOf = await nearDuplicateReceipt(env, rHash); } catch (e) { dupOf = ''; } }

  _msPartCache.delete('topups:' + customer.id);
  const data = {
    amount, paymentMethod, receiptUrl,
    ...(topupTxId ? { transactionId: topupTxId } : {}),
    ...(rHash ? receiptHashFields(rHash) : {}),
    ...(dupOf ? { receiptDupOf: dupOf } : {}),
    status: 'Pending',
    timestamp: new Date(),
    userId: customer.id,
    userName: cleanStr(customer.fields.name, 60) || customer.id,
    userPhone: cleanStr(customer.fields.phone, 30)
  };
  const newId = [...crypto.getRandomValues(new Uint8Array(20))].map(b => CUSTOMER_ID_ALPHABET[b % CUSTOMER_ID_ALPHABET.length]).join('');
  const seal = await sealOf(env, 'topup', newId, data);
  const saved = await createDocIfAbsent(env, `walletTopups/${newId}`, seal ? { ...data, seal } : data);
  _msPartCache.delete('topups:' + customer.id); // again AFTER the write, so a poll that raced it can't keep a stale list
  const topupId = saved ? newId : '';
  if (!topupId) return badRequest('Could not save the top up request. Please try again.', 500);

  if (reqPath) { try { await createDocIfAbsent(env, reqPath, { topupId, at: new Date(), expiresAt: new Date(Date.now() + 24 * 3600 * 1000) }); } catch (e) { /* best effort */ } }
  alertHighValue(env, ctx, 'topup', topupId, { amount, userId: customer.id });
  if (dupOf) alertReceiptLookalike(env, ctx, 'topup', topupId, dupOf, customer.id);
  ctx.waitUntil(runPingSweep(env, 'topup'));
  return corsJson({ ok: true, topupId });
}

// Profile-type edits only. Money / ban / role / ID fields can never be set from here.
async function handleUpdateProfile(request, env) {
  const auth = await authCustomerRequest(request, env, 'updateProfile', 60, 300);
  if (auth.error) return auth.error;
  const { body, payload, customer } = auth;

  const fields = { lastSeen: new Date() };
  if (typeof body.name === 'string') fields.name = cleanStr(body.name, 60);
  if (typeof body.phone === 'string') fields.phone = cleanStr(body.phone, 30);
  if (typeof body.photo === 'string') fields.photo = body.photo === '' ? '' : cleanHttpsUrl(body.photo);
  if (!wStr(customer.fields.authUid)) fields.authUid = String(payload.sub); // older account: claim owner uid (ownership proven above)

  const write = {
    update: { name: docName(env, `users/${customer.id}`), fields: {} },
    updateMask: { fieldPaths: Object.keys(fields) },
    currentDocument: { exists: true } // never re-create an account the admin deleted
  };
  for (const k in fields) write.update.fields[k] = encodeValue(fields[k]);

  const fav = body.favorite;
  if (fav && typeof fav === 'object' && CLEAN_ID.test(wStr(fav.gameId))) {
    const el = { values: [{ stringValue: String(fav.gameId) }] };
    write.updateTransforms = [{ fieldPath: 'favoriteGames', ...(fav.add === false ? { removeAllFromArray: el } : { appendMissingElements: el }) }];
  }

  const result = await commitWrites(env, [write]);
  if (result && result.error) return badRequest('Could not update your profile.', 500);
  return corsJson({ ok: true });
}

// POST { username, password } -> { ok:true, email } | { ok:false }
// Everything is rejected right here unless ALL of these hold: the password equals the Worker's ADMIN_PASSWORD, the username
// exists, and its adminUsernames doc was created by this Worker (valid signature). Unknown user / wrong password / unsigned
// doc all return the same { ok:false }, and the password is checked FIRST, so usernames cannot be probed without it.
async function handleAdminLoginLookup(request, env) {
  // No auth exists yet at this point in the login flow (this IS the first step), so an IP-based rate limit is the only guard
  // against a script guessing the password / usernames. 10 tries / 5 min per IP.
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  if (await rateLimitHit(env, 'adminLoginLookup', ip, 10, 300)) {
    return corsJsonAdmin({ ok: false, error: 'Too many attempts. Try again in a few minutes.' }, 429);
  }
  let body;
  try { body = await request.json(); } catch (e) { return corsJsonAdmin({ ok: false }, 400); }
  const username = String(body.username || '').trim().toLowerCase();
  const password = String(body.password || '').slice(0, 200);
  if (!(await adminPasswordOk(env, password))) return corsJsonAdmin({ ok: false });
  if (!adminIdSecretReady(env)) { console.error('admin login refused: ADMIN_ID_SECRET is not set'); return corsJsonAdmin({ ok: false }); }
  if (!/^[a-z0-9_.]{3,64}$/.test(username)) return corsJsonAdmin({ ok: false });
  const doc = await getDoc(env, `adminUsernames/${username}`);
  if (!doc || !doc.fields.email) return corsJsonAdmin({ ok: false });
  let f = doc.fields;
  if (!(await adminDocIsWorkerMade(env, username, f))) {
    // Not Worker-made: the only way in is the one-time Telegram approval (closed for good once every admin has an ID).
    let pending = false;
    try { pending = await requestAdminAdoption(env, username, ip); } catch (e) { console.error('adoption request failed', e && e.message); }
    console.warn('admin login held: no Worker-issued ID', username, pending ? '(approval requested)' : '(refused)');
    return corsJsonAdmin({ ok: false, pending });
  }
  // Keep the Firebase password identical to the Worker password (this is how a changed ADMIN_PASSWORD reaches every admin).
  const fp = await adminPwFp(env);
  if (wStr(f.pwFp) !== fp) {
    await identityToolkit(env, 'accounts:update', { localId: wStr(f.uid), password: env.ADMIN_PASSWORD });
    await patchDoc(env, `adminUsernames/${username}`, { pwFp: fp }, ['pwFp']);
  }
  return corsJsonAdmin({ ok: true, email: wStr(f.email) });
}

async function authorizeAdminSync(request, env, url) {
  // Header ONLY (a ?secret= in the URL ends up in logs / browser history). Its own secret: ADMIN_SYNC_SECRET.
  // Until ADMIN_SYNC_SECRET is set we still accept TELEGRAM_WEBHOOK_SECRET so nothing breaks;
  // the moment ADMIN_SYNC_SECRET exists, the Telegram secret stops working here.
  const secret = request.headers.get('X-Sync-Secret') || '';
  const syncSecret = env.ADMIN_SYNC_SECRET;
  if (secret && syncSecret && timingSafeEqualStr(secret, syncSecret)) {
    return { via: 'secret' };
  }
  const m = /^Bearer\s+(.+)$/i.exec(request.headers.get('Authorization') || '');
  if (!m) return null;
  let payload;
  try { payload = await verifyFirebaseIdToken(env, m[1]); } catch (e) { return null; }
  // NOTE: the token is NOT required to carry admin:true any more. That made a brand-new /
  // never-synced admin unable to ever get the claim (it needs the claim to ask for the claim).
  // A valid Firebase sign-in whose e-mail is listed in adminUsernames (checked just below) is enough;
  // the sync only copies adminUsernames -> custom claims, so it grants nothing that list doesn't.
  if (!payload.email || !(await adminSessionAllowed(env, payload)) || !hasSecondFactor(payload)) return null;
  // Confirm against Firestore that this person is a listed admin before running the sync.
  const rows = await queryEqualString(env, 'adminUsernames', 'email', String(payload.email).toLowerCase(), 5);
  return rows.length ? { via: 'admin', uid: payload.sub, mfa: hasSecondFactor(payload) } : null;
}

async function syncAdminClaims(env) {
  const summary = { updated: [], unchanged: [], missingAuthUser: [], revoked: [], errors: [] };

  const admins = await queryAllDocs(env, 'adminUsernames');
  // queryAllDocs() swallows errors and returns []. Never treat that as "there
  // are no admins" - it would revoke everyone.
  if (!admins.length) throw new Error('No adminUsernames found (or the read failed) - aborting without changes.');

  const desiredUids = [];
  summary.rejected = [];
  for (const a of admins) {
    const email = String(a.fields.email || '').trim().toLowerCase();
    if (!email) { summary.errors.push(`${a.id}: no email on the adminUsernames doc`); continue; }
    // Role/permission tiers removed: every admin gets full access.
    const role = 'full';
    try {
      const lookup = await identityToolkit(env, 'accounts:lookup', { email: [email] });
      const user = (lookup.users || [])[0];
      if (!user) { summary.missingAuthUser.push(a.id); continue; }
      const f = a.fields;
      const made = (await adminDocIsWorkerMade(env, a.id, f)) && wStr(f.uid) === user.localId;
      const current = safeParseJson(user.customAttributes) || {};
      if (!made) {
        // NOT created by the Worker -> no admin claim, and anything it already has is taken away.
        summary.rejected.push(a.id);
        if (current.admin || current.adminRole || current.mfaTimes || current.wid || current.wsig) {
          delete current.admin; delete current.adminRole; delete current.mfaTimes; delete current.wid; delete current.wsig;
          await identityToolkit(env, 'accounts:update', { localId: user.localId, customAttributes: JSON.stringify(current), validSince: String(Math.floor(Date.now() / 1000)) });
        }
        continue;
      }
      desiredUids.push(user.localId);
      const tokenSig = await adminTokenSig(env, user.localId, wStr(f.wid));
      if (user.emailVerified === true && current.admin === true && current.adminRole === role && current.wid === wStr(f.wid) && current.wsig === tokenSig) { summary.unchanged.push(a.id); continue; }
      await identityToolkit(env, 'accounts:update', {
        localId: user.localId,
        emailVerified: true,
        customAttributes: JSON.stringify({ ...current, admin: true, adminRole: role, wid: wStr(f.wid), wsig: tokenSig })
      });
      summary.updated.push(a.id);
    } catch (e) {
      summary.errors.push(`${a.id}: ${e.message}`);
    }
  }

  // Revoke claims from admins that were removed since the last sync. Only when
  // everything above went cleanly, so a partial failure can never lock people out.
  if (!summary.errors.length) {
    const prevDoc = await getDoc(env, 'settings/adminClaimUids');
    const previous = (prevDoc && Array.isArray(prevDoc.fields.uids)) ? prevDoc.fields.uids : [];
    for (const uid of previous.filter(u => !desiredUids.includes(u))) {
      try {
        const lookup = await identityToolkit(env, 'accounts:lookup', { localId: [uid] });
        const user = (lookup.users || [])[0];
        if (user) {
          const attrs = safeParseJson(user.customAttributes) || {};
          delete attrs.admin; delete attrs.adminRole; delete attrs.mfaTimes; delete attrs.wid; delete attrs.wsig;
          await identityToolkit(env, 'accounts:update', {
            localId: uid,
            customAttributes: JSON.stringify(attrs),
            validSince: String(Math.floor(Date.now() / 1000)) // also kills their refresh tokens
          });
        }
        summary.revoked.push(uid);
      } catch (e) { summary.errors.push(`revoke ${uid}: ${e.message}`); }
    }
    if (!summary.errors.length) {
      await patchDoc(env, 'settings/adminClaimUids', { uids: desiredUids, updatedAt: new Date().toISOString() }, ['uids', 'updatedAt']);
    }
  }

  // Public mirror of each provider's on/off switch. The storefront only needs
  // "is this provider enabled?", and must not read settings/g2bulk etc. (they
  // hold API keys) once the Firestore rules are tightened.
  const flags = {};
  for (const p of PROVIDER_FLAG_KEYS) {
    const d = await getDoc(env, `settings/${p}`);
    flags[p] = !(d && d.fields.enabled === false);
  }
  await patchDoc(env, 'settings/providerFlags', flags, PROVIDER_FLAG_KEYS);
  summary.providerFlags = flags;
  return summary;
}

async function handleAdminSyncClaims(request, env, url) {
  const who = await authorizeAdminSync(request, env, url);
  if (!who) return corsJsonAdmin({ ok: false, error: 'forbidden' }, 403);
  try {
    const summary = await syncAdminClaims(env);
    return corsJsonAdmin({ ok: true, via: who.via, ...summary });
  } catch (err) {
    console.error('syncAdminClaims failed', err);
    return corsJsonAdmin({ ok: false, error: err.message }, 500);
  }
}

// ---------------------------------------------------------------------------
// Cloudflare usage for the admin Dashboard - POST /cf-usage
// ---------------------------------------------------------------------------
// Returns today's (UTC) request/error totals for EVERY Worker on the account
// plus a per-Worker breakdown, straight from Cloudflare's GraphQL Analytics
// API - i.e. real numbers including storefront traffic, not just what the
// admin panel itself sends.
//
// Needs two secrets (nothing else):
//   wrangler secret put CF_API_TOKEN    - an Account API token with the single
//                                         permission  Account > Account Analytics > Read
//   wrangler secret put CF_ACCOUNT_ID   - Dashboard > Workers & Pages > Account ID
//
// Auth: a Bearer Firebase ID token carrying the `admin: true` custom claim
// (the same claim /admin-sync-claims sets), verified with verifyFirebaseIdToken()
// above. The Cloudflare API token never leaves this Worker. The response is
// cached at the edge for 60 s (every admin sees the same numbers), so tapping
// Refresh repeatedly costs one Analytics API call per minute.
const CF_USAGE_DAILY_LIMIT = 100000;   // Workers Free plan: 100,000 requests/day, resets 00:00 UTC
const CF_USAGE_CACHE_SECONDS = 60;

async function fetchCfWorkersUsage(env, sinceIso, untilIso) {
  const query = `query WorkersUsage($accountTag: string!, $since: string!, $until: string!) {
    viewer {
      accounts(filter: { accountTag: $accountTag }) {
        workersInvocationsAdaptive(limit: 500, filter: { datetime_geq: $since, datetime_leq: $until }) {
          dimensions { scriptName status }
          sum { requests errors subrequests }
        }
      }
    }
  }`;
  const res = await fetch('https://api.cloudflare.com/client/v4/graphql', {
    method: 'POST',
    headers: { Authorization: `Bearer ${env.CF_API_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ query, variables: { accountTag: env.CF_ACCOUNT_ID, since: sinceIso, until: untilIso } })
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data) throw new Error('Cloudflare Analytics API HTTP ' + res.status);
  if (data.errors && data.errors.length) throw new Error(String(data.errors[0].message || 'GraphQL error').slice(0, 200));
  const acct = (((data.data || {}).viewer || {}).accounts || [])[0];
  return (acct && acct.workersInvocationsAdaptive) || [];
}

async function handleCfUsage(request, env) {
  // Auth first, so an unauthenticated caller can't even learn whether the secrets are set.
  const m = /^Bearer\s+(.+)$/i.exec(request.headers.get('Authorization') || '');
  let payload = null;
  if (m) { try { payload = await verifyFirebaseIdToken(env, m[1]); } catch (e) { payload = null; } }
  if (!isMfaAdmin(env, payload)) return corsJsonAdmin({ ok: false, error: 'Unauthorized' }, 401);

  if (!env.CF_API_TOKEN || !env.CF_ACCOUNT_ID) {
    return corsJsonAdmin({ ok: false, error: 'CF_API_TOKEN / CF_ACCOUNT_ID secrets are not set on this Worker' }, 500);
  }

  const cacheKey = new Request('https://cf-usage.internal/today');
  const cache = (typeof caches !== 'undefined' && caches.default) ? caches.default : null;
  if (cache) {
    const hit = await cache.match(cacheKey);
    if (hit) return corsJsonAdmin(await hit.json());
  }

  try {
    const start = new Date();
    start.setUTCHours(0, 0, 0, 0);
    const now = new Date();
    const rows = await fetchCfWorkersUsage(env, start.toISOString(), now.toISOString());

    const scripts = {};
    const total = { requests: 0, errors: 0, subrequests: 0 };
    for (const r of rows) {
      const name = (r.dimensions && r.dimensions.scriptName) || '(unknown)';
      const sc = scripts[name] || (scripts[name] = { name, requests: 0, errors: 0 });
      const reqs = (r.sum && r.sum.requests) || 0;
      const errs = (r.sum && r.sum.errors) || 0;
      sc.requests += reqs; sc.errors += errs;
      total.requests += reqs; total.errors += errs; total.subrequests += (r.sum && r.sum.subrequests) || 0;
    }
    const body = {
      ok: true,
      dayStartUtc: start.toISOString(),
      generatedAt: now.toISOString(),
      dailyLimit: CF_USAGE_DAILY_LIMIT,
      total,
      scripts: Object.values(scripts).sort((a, b) => b.requests - a.requests)
    };
    if (cache) {
      await cache.put(cacheKey, new Response(JSON.stringify(body), {
        headers: { 'Content-Type': 'application/json', 'Cache-Control': `max-age=${CF_USAGE_CACHE_SECONDS}` }
      }));
    }
    return corsJsonAdmin(body);
  } catch (e) {
    return corsJsonAdmin({ ok: false, error: String((e && e.message) || e).slice(0, 200) }, 502);
  }
}

// ---------------------------------------------------------------------------
// Firestore usage for the admin Dashboard - POST /firestore-usage
// ---------------------------------------------------------------------------
// Total document reads / writes / deletes for the WHOLE Firebase project today
// - storefront customers, this Worker's cron/webhooks and every admin device
// together - straight from Google Cloud Monitoring (the same numbers as the
// Firebase Console's Usage tab). The admin panel's own counter can only see
// what that one device sends, so it misses the Worker and the storefront.
//
// One-time setup (no new secrets, it reuses the Firebase service account):
//   1. Google Cloud Console > APIs & Services > enable "Cloud Monitoring API"
//      (same project as Firebase).
//   2. IAM > the firebase-adminsdk service account (the FIREBASE_CLIENT_EMAIL
//      one) > add role "Monitoring Viewer".
//
// Auth: same as /cf-usage - a Bearer Firebase ID token with the admin claim.
// Cached at the edge for 60 s. Cloud Monitoring itself lags a few minutes
// behind real time, so the numbers trail live activity slightly.
const FS_USAGE_CACHE_SECONDS = 60;
const MONITORING_SCOPE = 'https://www.googleapis.com/auth/monitoring.read';
const FS_DAILY_LIMITS = { reads: 50000, writes: 20000, deletes: 20000 }; // Firestore free tier, per day
let cachedMonitoringToken = null;

async function getMonitoringToken(env) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedMonitoringToken && cachedMonitoringToken.expires > now + 60) return cachedMonitoringToken.token;
  cachedMonitoringToken = await mintServiceAccountToken(env, MONITORING_SCOPE);
  return cachedMonitoringToken.token;
}

// Firestore's free-tier quota resets at midnight Pacific time, so "today" for
// this card is measured from the last 00:00 America/Los_Angeles (DST-safe).
function pacificDayStartUtc(now) {
  const parts = {};
  new Intl.DateTimeFormat('en-US', {
    timeZone: 'America/Los_Angeles', hourCycle: 'h23',
    hour: '2-digit', minute: '2-digit', second: '2-digit'
  }).formatToParts(now).forEach(p => { parts[p.type] = parseInt(p.value, 10); });
  const sinceMidnightMs = (((parts.hour * 60) + parts.minute) * 60 + parts.second) * 1000 + now.getMilliseconds();
  return new Date(now.getTime() - sinceMidnightMs);
}

async function fetchFirestoreMetricTotal(env, metricType, startIso, endIso) {
  const token = await getMonitoringToken(env);
  const periodSec = Math.max(60, Math.ceil((Date.parse(endIso) - Date.parse(startIso)) / 1000));
  const qs = new URLSearchParams({
    filter: `metric.type="${metricType}"`,
    'interval.startTime': startIso,
    'interval.endTime': endIso,
    'aggregation.alignmentPeriod': `${periodSec}s`,
    'aggregation.perSeriesAligner': 'ALIGN_SUM',
    'aggregation.crossSeriesReducer': 'REDUCE_SUM'
  });
  const res = await fetch(
    `https://monitoring.googleapis.com/v3/projects/${env.FIREBASE_PROJECT_ID}/timeSeries?${qs}`,
    { headers: { Authorization: `Bearer ${token}` } }
  );
  const data = await res.json().catch(() => null);
  if (!res.ok || !data) {
    const msg = (data && data.error && data.error.message) || `HTTP ${res.status}`;
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  let total = 0;
  for (const ts of (data.timeSeries || [])) {
    for (const p of (ts.points || [])) total += Number((p.value && p.value.int64Value) || 0);
  }
  return total;
}

async function handleFirestoreUsage(request, env) {
  // Auth first, same as handleCfUsage.
  const m = /^Bearer\s+(.+)$/i.exec(request.headers.get('Authorization') || '');
  let payload = null;
  if (m) { try { payload = await verifyFirebaseIdToken(env, m[1]); } catch (e) { payload = null; } }
  if (!isMfaAdmin(env, payload)) return corsJsonAdmin({ ok: false, error: 'Unauthorized' }, 401);

  const cacheKey = new Request('https://firestore-usage.internal/today');
  const cache = (typeof caches !== 'undefined' && caches.default) ? caches.default : null;
  if (cache) {
    const hit = await cache.match(cacheKey);
    if (hit) return corsJsonAdmin(await hit.json());
  }

  try {
    const now = new Date();
    const start = pacificDayStartUtc(now);
    const startIso = start.toISOString(), endIso = now.toISOString();
    const [reads, writes, deletes] = await Promise.all([
      fetchFirestoreMetricTotal(env, 'firestore.googleapis.com/document/read_count', startIso, endIso),
      fetchFirestoreMetricTotal(env, 'firestore.googleapis.com/document/write_count', startIso, endIso),
      fetchFirestoreMetricTotal(env, 'firestore.googleapis.com/document/delete_count', startIso, endIso)
    ]);
    const body = {
      ok: true, dayStartUtc: startIso, generatedAt: endIso,
      limits: FS_DAILY_LIMITS, reads, writes, deletes
    };
    if (cache) {
      await cache.put(cacheKey, new Response(JSON.stringify(body), {
        headers: { 'Content-Type': 'application/json', 'Cache-Control': `max-age=${FS_USAGE_CACHE_SECONDS}` }
      }));
    }
    return corsJsonAdmin(body);
  } catch (e) {
    const status = e && e.status;
    const hint = (status === 403 || status === 401)
      ? 'Cloud Monitoring refused the request - enable the "Cloud Monitoring API" and give the Firebase service account the "Monitoring Viewer" role.'
      : null;
    return corsJsonAdmin({ ok: false, error: String((e && e.message) || e).slice(0, 200), hint }, 502);
  }
}

// ---------------------------------------------------------------------------
// Admin online status (public, cached) - GET /admin-status
// ---------------------------------------------------------------------------
// The admin panel already writes { lastActive: serverTimestamp() } to
// settings/presence on a heartbeat. The storefront used to listen to that doc
// directly, so EVERY heartbeat was billed as a Firestore read per open
// storefront. Now the storefront just fetches this route instead: the Worker
// reads the doc once and the answer is cached at the edge for
// ADMIN_STATUS_CACHE_SECONDS, so N visitors cost at most ~1 read per cache
// window per Cloudflare location - and nothing listens to settings/presence
// any more, so heartbeat writes cost no reads at all.
// No KV/D1 needed. Returns only { online, ageMs } - no other admin data.
const ADMIN_STATUS_ONLINE_MS = 12 * 60 * 1000; // same threshold the storefront used before
const ADMIN_STATUS_CACHE_SECONDS = 60;

function adminStatusHeaders(cacheSeconds) {
  return {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Cache-Control': cacheSeconds > 0 ? `public, max-age=${cacheSeconds}` : 'no-store'
  };
}
function adminStatusJson(body, status = 200, cacheSeconds = ADMIN_STATUS_CACHE_SECONDS) {
  return new Response(JSON.stringify(body), { status, headers: adminStatusHeaders(cacheSeconds) });
}
function adminStatusPreflight() {
  return new Response(null, { status: 204, headers: adminStatusHeaders(0) });
}

async function handleAdminStatus(env) {
  const cacheKey = new Request('https://admin-status.internal/v1');
  const cache = (typeof caches !== 'undefined' && caches.default) ? caches.default : null;
  if (cache) {
    const hit = await cache.match(cacheKey);
    if (hit) {
      const cached = await hit.json();
      // Age keeps growing while the answer sits in cache, so re-derive it here.
      const ageMs = cached.lastActiveMs ? Math.max(0, Date.now() - cached.lastActiveMs) : null;
      return adminStatusJson({
        ok: true, online: ageMs !== null && ageMs < ADMIN_STATUS_ONLINE_MS, ageMs,
        lastActiveMs: cached.lastActiveMs || null
      }, 200, ADMIN_STATUS_CACHE_SECONDS);
    }
  }

  const docSnap = await getDoc(env, 'settings/presence');
  let lastActiveMs = null;
  const la = docSnap && docSnap.fields && docSnap.fields.lastActive;
  if (la) {
    const t = typeof la === 'number' ? la : new Date(la).getTime();
    if (!isNaN(t)) lastActiveMs = t;
  }
  const ageMs = lastActiveMs ? Math.max(0, Date.now() - lastActiveMs) : null;
  const body = {
    ok: true, online: ageMs !== null && ageMs < ADMIN_STATUS_ONLINE_MS, ageMs, lastActiveMs
  };
  if (cache) {
    await cache.put(cacheKey, new Response(JSON.stringify(body), {
      headers: { 'Content-Type': 'application/json', 'Cache-Control': `max-age=${ADMIN_STATUS_CACHE_SECONDS}` }
    }));
  }
  return adminStatusJson(body, 200, ADMIN_STATUS_CACHE_SECONDS);
}


// ---------------------------------------------------------------------------
// One-time image migration: imgbb -> Cloudflare D1
// ---------------------------------------------------------------------------
// Open in a browser (needs the SWEEP_SECRET secret and a D1 binding named DB):
//   https://telegram-order.pca-game-store.workers.dev/migrate-images?secret=SWEEP_SECRET
// Optional: &c=games,paymentMethods,settings,adminUsernames   (collections to scan, in order)
//           &budget=40   (work per page load; raise it on a paid Workers plan)
// It copies every imgbb picture it finds into the D1 `images` table, then replaces the link
// inside the Firestore document (only that field, and only if nobody edited the doc meanwhile).
// The page reloads itself until everything is done. Safe to run again: finished pictures are
// remembered (img_map), failures are listed at the end and retried on the next run.
// Each scanned document costs 1 Firestore read - the default list is small on purpose. Add
// users / orders / walletTopups to &c= only if you also want those pictures moved.
const MIG_IBB_RE = /https?:\/\/(?:i\.ibb\.co(?:\.com)?|ibb\.co(?:\.com)?)\/[^\s"'<>)\]]+/g;
const MIG_MAX_BYTES = 1400 * 1024;
const MIG_DEFAULT_COLLECTIONS = 'games,paymentMethods,settings,adminUsernames';

function migWalkStrings(v, fn) {
  if (!v || typeof v !== 'object') return;
  if (typeof v.stringValue === 'string') {
    const r = fn(v.stringValue);
    if (r !== v.stringValue) v.stringValue = r;
    return;
  }
  if (v.mapValue && v.mapValue.fields) for (const k in v.mapValue.fields) migWalkStrings(v.mapValue.fields[k], fn);
  if (v.arrayValue && v.arrayValue.values) v.arrayValue.values.forEach(x => migWalkStrings(x, fn));
}

function migFindUrls(fields) {
  const set = new Set();
  for (const k in fields) {
    migWalkStrings(fields[k], (str) => { (str.match(MIG_IBB_RE) || []).forEach(u => set.add(u)); return str; });
  }
  return [...set];
}

// Rewrites links in place; returns the names of the top-level fields that changed.
function migApplyMap(fields, map) {
  const changed = [];
  for (const k in fields) {
    const before = JSON.stringify(fields[k]);
    migWalkStrings(fields[k], (str) => str.replace(MIG_IBB_RE, (u) => map.get(u) || u));
    if (JSON.stringify(fields[k]) !== before) changed.push(k);
  }
  return changed;
}

function migSniff(b) {
  if (b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return ['image/jpeg', 'jpg'];
  if (b.length > 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return ['image/png', 'png'];
  if (b.length > 5 && b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46) return ['image/gif', 'gif'];
  if (b.length > 12 && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) return ['image/webp', 'webp'];
  return null;
}

function migB64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

function migHtml(body, refreshUrl) {
  const head = refreshUrl ? `<meta http-equiv="refresh" content="1;url=${refreshUrl.replace(/&/g, '&amp;')}">` : '';
  const esc = (x) => x; // body is built from escaped pieces below
  return new Response(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">${head}<body style="font-family:sans-serif;padding:16px;line-height:1.6">${esc(body)}</body>`,
    { headers: { 'content-type': 'text/html; charset=utf-8' } });
}
const migEsc = (x) => String(x).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

async function handleMigrateImages(env, url) {
  const q = url.searchParams;
  const given = q.get('secret') || '';
  if (!env.SWEEP_SECRET || !timingSafeEqualStr(given, env.SWEEP_SECRET)) return new Response('forbidden', { status: 403 });
  if (!env.DB) return migHtml('D1 binding <b>DB</b> မရှိသေးပါ။ telegram-order worker မှာ D1 <b>pca-images</b> ကို DB အမည်နဲ့ ချိတ်ပါ။');

  const cols = (q.get('c') || MIG_DEFAULT_COLLECTIONS).split(',').map(x => x.trim()).filter(Boolean);
  const budget = Math.max(10, Number(q.get('budget')) || 40);
  let ci = Number(q.get('i')) || 0;
  let pageToken = q.get('t') || '';
  let skip = Number(q.get('skip')) || 0;
  let ok = Number(q.get('ok')) || 0;       // pictures moved
  let bad = Number(q.get('bad')) || 0;     // pictures / documents that failed
  let dp = Number(q.get('dp')) || 0;       // documents updated
  const base = (env.IMAGE_BASE_URL || 'https://imgbb-functions.pca-game-store.workers.dev').replace(/\/$/, '');
  const db = env.DB;

  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS images (id TEXT PRIMARY KEY, mime TEXT NOT NULL, size INTEGER NOT NULL, data TEXT NOT NULL, created_at INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS img_map (old_url TEXT PRIMARY KEY, new_url TEXT NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS img_fail (old_url TEXT PRIMARY KEY, reason TEXT, at INTEGER)'),
  ]);

  const at = await getAccessToken(env);
  const auth = { Authorization: `Bearer ${at}` };
  let used = 3;
  let currentToken = pageToken;
  let stoppedAt = -1;

  const here = (extra) => {
    const p = new URLSearchParams({ secret: given, c: cols.join(','), budget: String(budget), i: String(ci), t: currentToken, skip: String(extra), ok: String(ok), bad: String(bad), dp: String(dp) });
    return `${url.origin}/migrate-images?${p}`;
  };

  while (ci < cols.length) {
    const col = cols[ci];
    currentToken = pageToken;
    const listUrl = `${firestoreDocsBase(env)}/${col}?pageSize=20${pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : ''}`;
    const res = await fetch(listUrl, { headers: auth });
    used++;
    if (!res.ok) {
      const t = await res.text().catch(() => '');
      return migHtml(`❌ <b>${migEsc(col)}</b> ကို ဖတ်မရပါ (HTTP ${res.status})<br><small>${migEsc(t.slice(0, 200))}</small><br>ဒီ collection မရှိရင် &amp;c= ထဲကနေ ဖယ်ပါ။`);
    }
    const page = await res.json();
    const docs = page.documents || [];

    let idx = skip;
    for (; idx < docs.length; idx++) {
      const doc = docs[idx];
      const fields = doc.fields || {};
      const urls = migFindUrls(fields);
      if (!urls.length) continue;

      // 1) which of these pictures are already in D1?
      const map = new Map();
      for (let i = 0; i < urls.length; i += 80) {
        const chunk = urls.slice(i, i + 80);
        const r = await db.prepare(`SELECT old_url, new_url FROM img_map WHERE old_url IN (${chunk.map(() => '?').join(',')})`).bind(...chunk).all();
        used++;
        for (const row of r.results || []) map.set(row.old_url, row.new_url);
      }
      const todo = urls.filter(u => !map.has(u));
      const cost = todo.length + (todo.length ? 1 : 0) + 1;
      if (used + cost > budget && used > 6) { stoppedAt = idx; break; }

      // 2) download the missing ones and store them in D1
      const stmts = [];
      for (let i = 0; i < todo.length; i += 4) {
        await Promise.all(todo.slice(i, i + 4).map(async (u) => {
          try {
            const r = await fetch(u);
            if (!r.ok) throw new Error('HTTP ' + r.status);
            const bytes = new Uint8Array(await r.arrayBuffer());
            if (bytes.length > MIG_MAX_BYTES) throw new Error('too large (' + Math.round(bytes.length / 1024) + ' KB)');
            const kind = migSniff(bytes);
            if (!kind) throw new Error('not an image');
            const id = crypto.randomUUID().replace(/-/g, '');
            const newUrl = `${base}/i/${id}.${kind[1]}`;
            stmts.push(db.prepare('INSERT INTO images (id, mime, size, data, created_at) VALUES (?1, ?2, ?3, ?4, ?5)').bind(id, kind[0], bytes.length, migB64(bytes), Date.now()));
            stmts.push(db.prepare('INSERT OR REPLACE INTO img_map (old_url, new_url) VALUES (?1, ?2)').bind(u, newUrl));
            stmts.push(db.prepare('DELETE FROM img_fail WHERE old_url = ?1').bind(u));
            map.set(u, newUrl);
            ok++;
          } catch (e) {
            bad++;
            stmts.push(db.prepare('INSERT OR REPLACE INTO img_fail (old_url, reason, at) VALUES (?1, ?2, ?3)').bind(u, String(e.message || e).slice(0, 120), Date.now()));
          }
        }));
        used += Math.min(4, todo.length - i);
      }
      if (stmts.length) { await db.batch(stmts); used++; }

      // 3) point the document at the new links
      const changed = migApplyMap(fields, map);
      if (changed.length) {
        const docPath = doc.name.split('/documents/')[1];
        const mask = changed.map(f => `updateMask.fieldPaths=${encodeURIComponent(/^[A-Za-z_][A-Za-z0-9_]*$/.test(f) ? f : '`' + f.replace(/`/g, '\\`') + '`')}`).join('&');
        const body = { fields: {} };
        changed.forEach(f => { body.fields[f] = fields[f]; });
        const pr = await fetch(`${firestoreDocsBase(env)}/${docPath}?${mask}&currentDocument.updateTime=${encodeURIComponent(doc.updateTime)}`, {
          method: 'PATCH', headers: { ...auth, 'Content-Type': 'application/json' }, body: JSON.stringify(body),
        });
        used++;
        if (pr.ok) dp++;
        else {
          bad++;
          const t = await pr.text().catch(() => '');
          await db.prepare('INSERT OR REPLACE INTO img_fail (old_url, reason, at) VALUES (?1, ?2, ?3)').bind('doc:' + docPath, `PATCH ${pr.status} ${t.slice(0, 80)} (run again)`, Date.now()).run();
          used++;
        }
      }
    }

    if (stoppedAt >= 0) break;
    if (page.nextPageToken) { pageToken = page.nextPageToken; skip = 0; }
    else { ci++; pageToken = ''; skip = 0; }
    if (used >= budget) { currentToken = pageToken; stoppedAt = 0; break; }
  }

  const stats = `ပုံ ${ok} ပုံ ကူးပြီး · Firestore doc ${dp} ခု ပြင်ပြီး · မအောင်မြင် ${bad}`;
  if (ci < cols.length) {
    const col = migEsc(cols[Math.min(ci, cols.length - 1)]);
    return migHtml(`⏳ လုပ်နေဆဲ... (<b>${col}</b>)<br>${stats}<br><small>ဒီစာမျက်နှာ ကိုယ်တိုင် ဆက်သွားပါမယ်၊ မပိတ်ပါနဲ့။</small>`, here(stoppedAt > 0 ? stoppedAt : skip));
  }

  const fails = await db.prepare('SELECT old_url, reason FROM img_fail ORDER BY at DESC LIMIT 30').all();
  const list = (fails.results || []).map(r => `<li><small>${migEsc(r.old_url)}<br>→ ${migEsc(r.reason)}</small></li>`).join('');
  return migHtml(`✅ ပြီးပါပြီ<br>${stats}${list ? `<br><br>မအောင်မြင်တာတွေ (ပြန်လုပ်ရင် ထပ်စမ်းပါမယ်):<ul>${list}</ul>` : ''}`);
}
