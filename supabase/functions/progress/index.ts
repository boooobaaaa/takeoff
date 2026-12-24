// ============================================================
// Edge Function: progress  (staff module progress -> Firestore)
//
//   POST { action:"get",  session, module }
//        -> { ok:true, progress:{ done:[...], current } | null }
//
//   POST { action:"save", session, module, done:[...], current }
//        -> { ok:true }
//
// Identity comes from the SAME HMAC session token the `auth`
// function issues (no extra login). Firestore is written with a
// Google service account, so it can stay locked to server-only.
//
// Deploy with "Verify JWT" turned OFF.
// Secrets: APP_SECRET, FIREBASE_PROJECT_ID, FIREBASE_CLIENT_EMAIL,
//          FIREBASE_PRIVATE_KEY   (see FIREBASE_SETUP.md)
// ============================================================

const APP_SECRET   = Deno.env.get("APP_SECRET")!;
const PROJECT_ID   = Deno.env.get("FIREBASE_PROJECT_ID")!;
const CLIENT_EMAIL = Deno.env.get("FIREBASE_CLIENT_EMAIL")!;
const PRIVATE_KEY  = (Deno.env.get("FIREBASE_PRIVATE_KEY") || "")
  .replace(/\\r/g, "").replace(/\\n/g, "\n")   // turn literal \n / \r into real newlines
  .replace(/^\s*["']|["']\s*$/g, "");          // drop accidental surrounding quotes
const ADMIN_KEY    = Deno.env.get("ADMIN_KEY") || "";   // gate for the admin "all" view

const enc = new TextEncoder();

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
function json(obj: unknown, status = 200) {
  return new Response(JSON.stringify(obj), {
    status, headers: { ...CORS, "content-type": "application/json" },
  });
}

// ---------- base64url ----------
function b64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlStr(s: string): string { return b64url(enc.encode(s)); }
function b64urlDecode(s: string): string {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return atob(s);
}

// ---------- HMAC session (matches the auth function) ----------
async function hmac(data: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(APP_SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(data));
  return b64url(new Uint8Array(sig));
}
async function verifySession(token: string): Promise<{ uid: string; un: string; nick: string } | null> {
  if (!token || !token.includes(".")) return null;
  const i = token.lastIndexOf(".");
  const sp = token.slice(0, i), sig = token.slice(i + 1);
  if ((await hmac(sp)) !== sig) return null;
  try {
    const p = JSON.parse(b64urlDecode(sp));
    if (!p.uid || typeof p.exp !== "number" || Date.now() > p.exp) return null;
    return { uid: String(p.uid), un: String(p.un || ""), nick: String(p.nick || p.un || "") };
  } catch { return null; }
}

// ---------- Google service-account access token (cached) ----------
let _tok = { value: "", exp: 0 };
function pemToDer(pem: string): Uint8Array {
  // Keep only valid base64 characters, so it survives however the PEM newlines
  // were stored in the secret (real newlines, literal \n, stray quotes, etc.).
  const body = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/[^A-Za-z0-9+/=]/g, "");
  const bin = atob(body);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function accessToken(): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  if (_tok.value && now < _tok.exp - 60) return _tok.value;

  const header = b64urlStr(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = b64urlStr(JSON.stringify({
    iss: CLIENT_EMAIL,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: now, exp: now + 3600,
  }));
  const signingInput = `${header}.${claim}`;

  const key = await crypto.subtle.importKey(
    "pkcs8", pemToDer(PRIVATE_KEY),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"],
  );
  const sigBuf = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(signingInput));
  const jwt = `${signingInput}.${b64url(new Uint8Array(sigBuf))}`;

  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: jwt,
    }),
  }).then((r) => r.json());

  if (!res.access_token) throw new Error("token exchange failed");
  _tok = { value: res.access_token, exp: now + (res.expires_in || 3600) };
  return _tok.value;
}

// ---------- Firestore REST (whole-doc JSON kept in one string field) ----------
function docUrl(uid: string): string {
  return `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}` +
    `/databases/(default)/documents/progress/${encodeURIComponent(uid)}`;
}
async function readDoc(uid: string, at: string): Promise<Record<string, unknown>> {
  const r = await fetch(docUrl(uid), { headers: { Authorization: `Bearer ${at}` } });
  if (r.status === 404) return { modules: {} };
  const j = await r.json();
  const raw = j?.fields?.data?.stringValue;
  if (!raw) return { modules: {} };
  try { const o = JSON.parse(raw); if (!o.modules) o.modules = {}; return o; }
  catch { return { modules: {} }; }
}
async function writeDoc(uid: string, at: string, data: Record<string, unknown>): Promise<void> {
  const url = docUrl(uid) + "?updateMask.fieldPaths=data";
  await fetch(url, {
    method: "PATCH",
    headers: { Authorization: `Bearer ${at}`, "content-type": "application/json" },
    body: JSON.stringify({ fields: { data: { stringValue: JSON.stringify(data) } } }),
  });
}
async function listAll(at: string): Promise<Array<Record<string, unknown>>> {
  const base = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}` +
    `/databases/(default)/documents/progress`;
  const out: Array<Record<string, unknown>> = [];
  let pageToken = "";
  for (let i = 0; i < 50; i++) { // safety cap on pages
    const url = base + `?pageSize=300` + (pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : "");
    const j = await fetch(url, { headers: { Authorization: `Bearer ${at}` } }).then((r) => r.json());
    for (const d of (j.documents || [])) {
      const uid = String(d.name || "").split("/").pop() || "";
      let data: any = { modules: {} };
      try { data = JSON.parse(d?.fields?.data?.stringValue || "{}"); } catch { /* ignore */ }
      out.push({ uid, name: data.name || "", modules: data.modules || {} });
    }
    pageToken = j.nextPageToken || "";
    if (!pageToken) break;
  }
  return out;
}

// ---------- admin auth via GitHub token (repo owner, or push access) ----------
type AuthResult = { ok: boolean; who?: string; reason?: string };
async function adminAuth(body: any): Promise<AuthResult> {
  if (ADMIN_KEY && body.adminKey === ADMIN_KEY) return { ok: true, who: "admin" };
  const token = String(body.ghToken || "");
  const owner = String(body.ghOwner || ""), repo = String(body.ghRepo || "");
  if (!token) return { ok: false, reason: "no GitHub token was sent (did you update admin.html?)" };
  if (!owner) return { ok: false, reason: "no repo owner was sent" };
  const H = { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "User-Agent": "takeoff-lms" };
  try {
    const u = await fetch("https://api.github.com/user", { headers: H });
    if (!u.ok) return { ok: false, reason: `GitHub /user returned ${u.status} — token may be invalid or expired` };
    const uj = await u.json();
    const who = uj.login || owner;
    if (who && String(who).toLowerCase() === owner.toLowerCase()) return { ok: true, who };
    const r = await fetch(`https://api.github.com/repos/${owner}/${repo}`, { headers: H });
    if (!r.ok) return { ok: false, reason: `GitHub repo check returned ${r.status} for ${owner}/${repo}` };
    const j = await r.json();
    const p = j.permissions || {};
    if (p.push || p.admin || p.maintain) return { ok: true, who };
    return { ok: false, reason: `token user "${who}" has no push access to ${owner}/${repo}` };
  } catch (_) { return { ok: false, reason: "could not reach GitHub from the function" }; }
}

// ---------- audit log (kept in audit/log as one JSON field) ----------
function auditUrl(): string {
  return `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/audit/log`;
}
async function readLog(at: string): Promise<any[]> {
  try {
    const r = await fetch(auditUrl(), { headers: { Authorization: `Bearer ${at}` } });
    if (!r.ok) return [];
    const j = await r.json();
    return JSON.parse(j?.fields?.data?.stringValue || "{}").entries || [];
  } catch (_) { return []; }
}
function actorLabel(body: any, ghWho: string): { who: string; sub: string } {
  const opName = String(body.actorNick || "").trim();
  const opUn = String(body.actorUn || "").trim();
  if (opName) return { who: opName, sub: (opUn ? "@" + opUn + " · " : "") + "GitHub: " + ghWho };
  return { who: ghWho, sub: "GitHub" };
}
async function addLog(at: string, who: string, role: string, action: string, detail: string, sub = ""): Promise<void> {
  try {
    let entries = await readLog(at);
    entries.push({ ts: Date.now(), who: String(who || "").slice(0, 80), sub: String(sub || "").slice(0, 120), role, action: String(action).slice(0, 80), detail: String(detail || "").slice(0, 300) });
    if (entries.length > 500) entries = entries.slice(entries.length - 500);
    await fetch(auditUrl() + "?updateMask.fieldPaths=data", {
      method: "PATCH",
      headers: { Authorization: `Bearer ${at}`, "content-type": "application/json" },
      body: JSON.stringify({ fields: { data: { stringValue: JSON.stringify({ entries }) } } }),
    });
  } catch (_) { /* logging must never break the main action */ }
}

// ---------- handler ----------
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  try {
  if (req.method !== "POST") return json({ ok: false, error: "method" }, 405);

  let body: any;
  try { body = await req.json(); } catch { return json({ ok: false, error: "bad json" }, 400); }

  const at = await accessToken();

  // ----- admin: list every staff member's progress -----
  if (body.action === "all") {
    const admin = await adminAuth(body);
    if (!admin.ok) return json({ ok: false, error: "unauthorized: " + (admin.reason || "") }, 401);
    const staff = await listAll(at);
    return json({ ok: true, staff });
  }

  // ----- admin: read the audit log -----
  if (body.action === "logs") {
    const admin = await adminAuth(body);
    if (!admin.ok) return json({ ok: false, error: "unauthorized: " + (admin.reason || "") }, 401);
    const entries = await readLog(at);
    return json({ ok: true, entries: entries.slice().reverse() });   // newest first
  }

  // ----- admin: record a client-side event (e.g. a publish) -----
  if (body.action === "log") {
    const admin = await adminAuth(body);
    if (!admin.ok) return json({ ok: false, error: "unauthorized: " + (admin.reason || "") }, 401);
    { const a = actorLabel(body, admin.who); await addLog(at, a.who, "admin", String(body.event || "Action").slice(0, 80), String(body.detail || "").slice(0, 300), a.sub); }
    return json({ ok: true });
  }

  // ----- admin: set assignment + per-person due dates for one staff member -----
  if (body.action === "setdue") {
    const admin = await adminAuth(body);
    if (!admin.ok) return json({ ok: false, error: "unauthorized: " + (admin.reason || "") }, 401);
    const uid = String(body.uid || "");
    if (!uid) return json({ ok: false, error: "uid required" }, 400);
    const data = await readDoc(uid, at);
    const mods = (data.modules || {}) as Record<string, any>;
    const items = (body.items && typeof body.items === "object") ? body.items : null;
    if (items) {   // { "<title>": { assigned, due } }
      for (const [title, v] of Object.entries(items)) {
        const key = String(title).slice(0, 200);
        const prev = mods[key] || { done: [], current: 0, total: 0 };
        if (v && typeof v === "object") {
          if ("assigned" in (v as any)) prev.assigned = !!(v as any).assigned;
          if ("due" in (v as any)) prev.due = String((v as any).due || "").slice(0, 20);
        }
        mods[key] = prev;
      }
    } else {
      const dues = (body.dues && typeof body.dues === "object") ? body.dues : {};
      for (const [title, due] of Object.entries(dues)) {
        const key = String(title).slice(0, 200);
        const prev = mods[key] || { done: [], current: 0, total: 0 };
        prev.due = String(due || "").slice(0, 20);   // "" clears it
        mods[key] = prev;
      }
    }
    data.modules = mods;
    await writeDoc(uid, at, data);
    const touched = items ? Object.keys(items) : Object.keys(body.dues || {});
    { const a = actorLabel(body, admin.who); await addLog(at, a.who, "admin", "Updated assignment / due dates", `staff ${uid} · ${touched.join(", ")}`, a.sub); }
    return json({ ok: true });
  }

  // ----- admin: grade a quiz submission's open responses -----
  if (body.action === "grade") {
    const admin = await adminAuth(body);
    if (!admin.ok) return json({ ok: false, error: "unauthorized: " + (admin.reason || "") }, 401);
    const guid = String(body.uid || "");
    const gmod = String(body.module || "").slice(0, 200);
    const quizId = String(body.quizId || "").slice(0, 64);
    if (!guid || !gmod || !quizId) return json({ ok: false, error: "uid, module, quizId required" }, 400);
    const data = await readDoc(guid, at);
    const mods = (data.modules || {}) as Record<string, any>;
    const m = mods[gmod];
    if (!m || !m.submissions || !m.submissions[quizId]) return json({ ok: false, error: "submission not found" }, 404);
    const sub = m.submissions[quizId];
    sub.manual = (body.manual && typeof body.manual === "object") ? body.manual : {};
    sub.gradedScore = Number(body.gradedScore) || 0;
    sub.graded = true;
    sub.needsGrading = false;
    await writeDoc(guid, at, data);
    { const a = actorLabel(body, admin.who); await addLog(at, a.who, "admin", "Graded quiz", `staff ${guid} · ${gmod} → ${Number(body.gradedScore) || 0}`, a.sub); }
    return json({ ok: true });
  }

  // ----- staff: own progress (needs a valid session) -----
  const sess = await verifySession(body.session || "");
  if (!sess) return json({ ok: false, error: "unauthorized" }, 401);
  const uid = sess.uid;

  // whole module map for this person (dashboard uses it for status/transcript/hours)
  if (body.action === "mine") {
    const data = await readDoc(uid, at);
    return json({ ok: true, modules: (data.modules || {}) });
  }

  const mod = String(body.module || "").slice(0, 200);
  if (!mod) return json({ ok: false, error: "module required" }, 400);

  if (body.action === "get") {
    const data = await readDoc(uid, at);
    const mods = (data.modules || {}) as Record<string, any>;
    const p = mods[mod] || null;
    return json({ ok: true, progress: p ? { done: p.done || [], current: p.current || 0, seconds: p.seconds || 0, lessonSeconds: p.lessonSeconds || {}, videosWatched: p.videosWatched || [], submissions: p.submissions || {} } : null });
  }

  if (body.action === "save") {
    const data = await readDoc(uid, at);
    if (body.name) data.name = String(body.name).slice(0, 80);
    const mods = (data.modules || {}) as Record<string, any>;
    const prev = mods[mod] || {};
    const started = prev.started || Date.now();
    // merge per-lesson time: take the larger value per lesson so counts never regress
    const ls: Record<string, number> = { ...(prev.lessonSeconds || {}) };
    const incoming = (body.lessonSeconds && typeof body.lessonSeconds === "object") ? body.lessonSeconds : {};
    for (const [k, v] of Object.entries(incoming)) ls[String(k).slice(0, 200)] = Math.max(Number(v) || 0, Number(ls[k]) || 0);
    // merge finished-video keys (a video once watched to the end stays watched)
    const vw = new Set<string>([
      ...(Array.isArray(prev.videosWatched) ? prev.videosWatched : []),
      ...(Array.isArray(body.videosWatched) ? body.videosWatched.map((x: any) => String(x).slice(0, 300)) : []),
    ]);
    mods[mod] = {
      ...prev,                               // keep due, submissions, etc.
      done: Array.isArray(body.done) ? body.done.slice(0, 500) : [],
      current: Number(body.current) || 0,
      total: Number(body.total) || 0,
      seconds: Math.max(Number(body.seconds) || 0, Number(prev.seconds) || 0),
      lessonSeconds: ls,
      videosWatched: [...vw].slice(0, 500),
      started,
      updated: Date.now(),
    };
    data.modules = mods;
    await writeDoc(uid, at, data);
    return json({ ok: true });
  }

  // staff: submit a quiz (client sends the auto-graded score; open answers await review)
  if (body.action === "submit") {
    const data = await readDoc(uid, at);
    if (body.name) data.name = String(body.name).slice(0, 80);
    const mods = (data.modules || {}) as Record<string, any>;
    const quizId = String(body.quizId || "").slice(0, 64);
    if (!quizId) return json({ ok: false, error: "quizId required" }, 400);
    const prev = mods[mod] || { done: [], current: 0, total: 0 };
    const subs = prev.submissions || {};
    const needs = !!body.needsGrading;
    const autoScore = Number(body.autoScore) || 0;
    subs[quizId] = {
      answers: (body.answers && typeof body.answers === "object") ? body.answers : {},
      autoScore,
      autoMax: Number(body.autoMax) || 0,
      manualMax: Number(body.manualMax) || 0,
      manual: {},
      needsGrading: needs,
      gradedScore: needs ? null : autoScore,
      graded: !needs,
      submittedAt: Date.now(),
    };
    prev.submissions = subs;
    mods[mod] = prev;
    data.modules = mods;
    await writeDoc(uid, at, data);
    await addLog(at, sess.nick || body.name || uid, "staff", "Submitted quiz", `${mod} · auto ${autoScore}/${Number(body.autoMax) || 0}${needs ? " · needs grading" : ""}`, sess.un ? "@" + sess.un : "");
    return json({ ok: true });
  }

  return json({ ok: false, error: "unknown action" }, 400);
  } catch (e) {
    // Always answer with CORS headers so the browser shows the real error
    // instead of a generic "couldn't reach the server".
    return json({ ok: false, error: "server error: " + ((e && (e as any).message) ? (e as any).message : String(e)) }, 500);
  }
});
