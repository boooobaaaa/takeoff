// ============================================================
// Edge Function: auth  (single function, handles both steps)
//
//   POST  ->  verify username + password against StaffCodes,
//             return a Roblox authorize URL
//   GET   ->  Roblox Redirect URI: exchange the code, confirm the
//             Roblox UserID matches the staff row, send to dashboard
//
// Your Roblox Redirect URI is this function's own URL:
//   https://<PROJECT_REF>.supabase.co/functions/v1/auth
//
// Deploy with "Verify JWT" turned OFF.
// ============================================================

// Auto-provided by Supabase — do NOT set these:
const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE_KEY  = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;

// Secrets you set (see SETUP.md):
const CLIENT_ID     = Deno.env.get("ROBLOX_CLIENT_ID")!;
const CLIENT_SECRET = Deno.env.get("ROBLOX_CLIENT_SECRET")!;
const REDIRECT_URI  = Deno.env.get("ROBLOX_REDIRECT_URI")!;   // = this function's URL
const APP_SECRET    = Deno.env.get("APP_SECRET")!;
const FRONTEND_URL  = Deno.env.get("FRONTEND_URL")!;          // your GitHub Pages base

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

// ---------- helpers ----------
function b64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlStr(s: string): string { return b64url(new TextEncoder().encode(s)); }
function b64urlDecode(s: string): string {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return atob(s);
}
async function hmac(data: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(APP_SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  return b64url(new Uint8Array(sig));
}
function json(obj: unknown, status = 200) {
  return new Response(JSON.stringify(obj), {
    status, headers: { ...CORS, "content-type": "application/json" },
  });
}
function go(path: string) {
  return new Response(null, { status: 302, headers: { Location: `${FRONTEND_URL}${path}` } });
}

// ---------- POST: step 1, password ----------
async function handleLogin(req: Request): Promise<Response> {
  const { username, password } = await req.json().catch(() => ({}));
  if (!username || !password) return json({ error: "Missing credentials" }, 400);

  const url = `${SUPABASE_URL}/rest/v1/StaffCodes` +
    `?Username=eq.${encodeURIComponent(username)}&select=UserID,Username,Password`;
  const rows = await fetch(url, {
    headers: { apikey: SERVICE_KEY, Authorization: `Bearer ${SERVICE_KEY}` },
  }).then((r) => r.json()).catch(() => []);
  const row = Array.isArray(rows) ? rows[0] : null;

  if (!row || String(row.Password) !== String(password)) {
    return json({ error: "Invalid username or password." }, 401);
  }

  // Signed state: matched username + Roblox UserID + 2-min expiry.
  const payload = b64urlStr(JSON.stringify({
    u: row.Username, id: String(row.UserID), exp: Date.now() + 120_000,
  }));
  const state = `${payload}.${await hmac(payload)}`;

  const authUrl = new URL("https://apis.roblox.com/oauth/v1/authorize");
  authUrl.searchParams.set("client_id", CLIENT_ID);
  authUrl.searchParams.set("redirect_uri", REDIRECT_URI);
  authUrl.searchParams.set("scope", "openid profile");
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("nonce", crypto.randomUUID());

  return json({ robloxAuthUrl: authUrl.toString() });
}

// ---------- GET: step 2, Roblox redirect ----------
async function handleCallback(req: Request): Promise<Response> {
  const u = new URL(req.url);
  const code = u.searchParams.get("code");
  const state = u.searchParams.get("state");
  if (!code || !state) return go("/index.html?error=auth");

  const [payload, sig] = state.split(".");
  if (!payload || !sig || (await hmac(payload)) !== sig) return go("/index.html?error=state");
  let data: { u: string; id: string; exp: number };
  try { data = JSON.parse(b64urlDecode(payload)); } catch { return go("/index.html?error=state"); }
  if (Date.now() > data.exp) return go("/index.html?state=expired");

  const tok = await fetch("https://apis.roblox.com/oauth/v1/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code", code,
      client_id: CLIENT_ID, client_secret: CLIENT_SECRET,
    }),
  }).then((r) => r.json()).catch(() => ({}));
  if (!tok.access_token) return go("/index.html?error=token");

  const info = await fetch("https://apis.roblox.com/oauth/v1/userinfo", {
    headers: { Authorization: `Bearer ${tok.access_token}` },
  }).then((r) => r.json()).catch(() => ({}));
  const sub = String(info.sub || "");

  if (!sub || sub !== String(data.id)) return go("/index.html?error=mismatch");

  const sp = b64urlStr(JSON.stringify({
    uid: sub, un: data.u, nick: info.name || info.nickname || data.u,
    exp: Date.now() + 1000 * 60 * 60 * 8,
  }));
  const session = `${sp}.${await hmac(sp)}`;
  return go(`/dashboard.html#session=${session}`);
}

// ---------- router ----------
Deno.serve((req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method === "POST")    return handleLogin(req);
  if (req.method === "GET")     return handleCallback(req);
  return json({ error: "Method not allowed" }, 405);
});
