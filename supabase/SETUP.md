# Takeoff — backend setup (one Supabase Edge Function)

A single function, `auth`, powers the whole login + Roblox 2FA:

- **POST** to it → checks username/password against `StaffCodes`, returns a Roblox authorize URL
- **GET** to it → it's your Roblox **Redirect URI**; finishes the Roblox sign-in and sends the user to the dashboard

Everything runs server-side, so your Supabase key and Roblox client secret never touch the website.

---

## 1. Create the Roblox OAuth app

1. Creator Dashboard → **OAuth 2.0 Apps** (`create.roblox.com/dashboard/credentials?activeTab=OAuthTab`).
2. **Create App**, name it, agree, create.
3. **Copy the Client ID and Secret now** — the secret is shown only once.
4. In the app settings:
   - **Redirect URLs:** `https://<PROJECT_REF>.supabase.co/functions/v1/auth`
   - **Scopes:** `openid` and `profile`
   - (The owner must be ID-verified to create the app.)

`<PROJECT_REF>` is the subdomain in your REST link — the `xxxx` in `https://xxxx.supabase.co`.

---

## 2. Deploy the function (no CLI needed)

Supabase Dashboard → **Edge Functions**:

1. **Deploy a new function** → name it exactly `auth` → paste the contents of `auth/index.ts` → Deploy.
2. On the function, set **Verify JWT = OFF** (required — the browser and Roblox's redirect don't send a Supabase token).

---

## 3. Set the secrets

Dashboard → **Edge Functions → Secrets**, add:

| Name                   | Value                                                               |
|------------------------|---------------------------------------------------------------------|
| `ROBLOX_CLIENT_ID`     | from step 1                                                          |
| `ROBLOX_CLIENT_SECRET` | from step 1                                                          |
| `ROBLOX_REDIRECT_URI`  | `https://<PROJECT_REF>.supabase.co/functions/v1/auth`               |
| `APP_SECRET`           | any long random string (`openssl rand -hex 32`)                     |
| `FRONTEND_URL`         | your GitHub Pages base, e.g. `https://<user>.github.io/takeoff-lms`  |

`SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` are provided automatically — don't add them.

---

## 4. Point the website at the function

In `index.html` and `twofa.html`:

```js
apiBase: "https://<PROJECT_REF>.supabase.co/functions/v1"
```

(Leave it `""` to keep the clickable demo flow.)

---

## Flow recap

login → POST `auth` verifies password → returns Roblox authorize URL →
"Continue with Roblox" → user authorizes → Roblox → GET `auth` (same function) →
matches Roblox UserID to `StaffCodes.UserID` → dashboard with a signed 8h session.

## Why not query Supabase straight from the website?

The anon key in that REST link would be visible in the page source, and it isn't
limited by the `?Username=eq…` filter — anyone could re-run the query without the
filter and pull the whole table (all usernames + passwords). The key has to stay
server-side, which is what this function is for.
