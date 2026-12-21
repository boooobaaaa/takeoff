# Staff module progress → Firebase (Firestore)

This saves each staff member's module progress (which lessons they've
completed + where they are) to **Cloud Firestore**, keyed by their Roblox
UserID. It reuses the same login/session you already have — no second
sign-in, and no Firebase keys ever touch the browser.

How it fits together:

```
course.html  --(session token)-->  Supabase function "progress"  --(service account)-->  Firestore
```

The website only ever talks to your `progress` edge function (same as
`auth`). That function verifies the session, then reads/writes Firestore
with a Google **service account**, so Firestore can stay 100% locked down.

Until this is set up, progress still works — it just saves to the browser
(localStorage) only. Once set up, it follows the staff member across
devices.

---

## 1. Create the Firebase project + Firestore

1. Go to <https://console.firebase.google.com> → **Add project** (or reuse one).
2. In the project, open **Build → Firestore Database → Create database**.
3. Choose **Production mode** and pick a region close to you. Done.

## 2. Lock Firestore to server-only

Firestore → **Rules** tab, replace everything with this and **Publish**:

```
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if false;
    }
  }
}
```

`if false` blocks all browser/app access. Your service account (used by the
edge function) bypasses these rules, so the website keeps working while
nobody else can read or tamper with progress.

## 3. Get a service account key

1. Firebase Console → gear icon → **Project settings → Service accounts**.
2. Click **Generate new private key** → it downloads a `.json` file.
3. Open that file. You need three values from it:
   - `project_id`
   - `client_email`
   - `private_key`  (a long block that starts with `-----BEGIN PRIVATE KEY-----`)

Keep this file private — treat it like a password.

## 4. Add the secrets in Supabase

Supabase → **Edge Functions → Manage secrets** (same place you set
`APP_SECRET`). Add:

| Name | Value |
|------|-------|
| `FIREBASE_PROJECT_ID` | the `project_id` from the JSON |
| `FIREBASE_CLIENT_EMAIL` | the `client_email` from the JSON |
| `FIREBASE_PRIVATE_KEY` | the **entire** `private_key` value from the JSON |

> **Private key tip:** copy the `private_key` value exactly as it appears in
> the JSON, including the `\n` pieces and the BEGIN/END lines. The function
> turns those `\n` back into real newlines automatically. (`APP_SECRET` is
> already set from before — leave it as-is.)

## 5. Deploy the `progress` function

1. Supabase → **Edge Functions → Deploy a new function**, name it exactly
   **`progress`**.
2. Paste in `supabase/functions/progress/index.ts` from the project zip.
3. Turn **Verify JWT = OFF** (same as `auth`).
4. Deploy.

## 6. Test

1. Upload the latest website files to GitHub and hard-refresh.
2. Log in, open a module, click **Continue** a few times.
3. In Firebase → Firestore, you'll see a `progress` collection with a
   document named after your Roblox UserID. Open it — the `data` field holds
   your completed lessons per module.
4. Log in from another browser/device → the same progress loads.

---

## What's stored

Collection `progress`, one document per staff member (document ID = Roblox
UserID). A single `data` field holds JSON like:

```json
{
  "modules": {
    "737 Cargo Door Girt Bar": { "done": [0,1,2], "current": 3, "updated": 1766300000000 }
  }
}
```

Each module tracks which lesson indexes are completed and the current lesson.

## Seeing who finished what (optional, later)

Because every staff member's progress is one document keyed by UserID, a
small admin view could list completion across all staff. Say the word and I
can add a "Staff progress" screen to the admin console that reads this.
