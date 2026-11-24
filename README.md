# KeyVault

A password manager that is just a web page.

No backend, no account, no sync service, no analytics. The app is a handful of
static files you can host on GitHub Pages, and the vault is an encrypted blob
that lives in your browser's IndexedDB. Nothing is ever uploaded, and the app
makes zero network requests after it loads.

Built for the "I keep my passwords in a Google Doc" situation, without trading
one problem for another.

---

## Features

- **Logins, cards, secure notes** — plus arbitrary custom fields (PINs,
  recovery codes, account numbers).
- **Categories** with counts, **favorites**, full-text **search** (title,
  username, URL, notes, custom fields), and sorting.
- **Trash** with restore and permanent delete.
- **Password generator** using the browser's cryptographic RNG, with length,
  character sets, and a "avoid look-alikes" option.
- **Encrypted backups**: download a single `.keyvault` file, restore it later.
  Backup reminders and a status chip tell you when it is time.
- **CSV import** with automatic header detection, for exports from browsers and
  other managers. Unknown columns become custom fields; categories are created
  on the fly.
- **Change master password** without re-encrypting the whole vault.
- **Recovery key** (optional): a random 160-bit key that can open the vault if
  you forget the master password. It is shown once, meant to be printed, and
  stored only in a wrapped form inside the encrypted envelope and its backups.
- **Biometric unlock** with Windows Hello, Touch ID, Face ID, or a phone
  fingerprint reader (WebAuthn PRF), as a local convenience on top of the
  master password. It is never included in backups.
- **Light / dark / system theme**, responsive down to phone widths, installable
  as a PWA, works offline.
- **Auto-lock** after a preset interval or an exact number of seconds, optional
  **lock when the tab is hidden**, and **clipboard auto-clear** after a preset
  or custom delay (with a clear warning if the browser blocks it while the tab
  is in the background).
- **Multi-tab protection**: if the same vault is edited in two tabs, the second
  tab stops saving instead of silently overwriting the first.

---

## Security model

### What happens to your data

1. Your master password is stretched with **PBKDF2-HMAC-SHA-256**,
   **600,000 iterations**, and a random 16-byte salt, producing a
   non-extractable **AES-GCM-256** key.
2. A random **32-byte data encryption key (DEK)** is generated once. It is
   wrapped (encrypted) with the password-derived key. The DEK — not your
   password — encrypts the vault.
3. The whole vault (`settings`, `categories`, `items`) is encrypted as one
   AES-GCM message with a **fresh 12-byte IV on every save**, and additional
   authenticated data that ties the ciphertext to its purpose.
4. Only the encrypted envelope is written to IndexedDB. LocalStorage holds one
   thing: your theme preference.

Because the master password only wraps the DEK, changing the password re-wraps
32 bytes instead of re-encrypting everything.

A wrong password is detected by the AES-GCM authentication tag failing. There
is no password hash stored anywhere, and no "password check" value.

### Biometric unlock (optional)

Biometric unlock is a convenience layer, not a second way to recover the vault.

1. When you set it up, the browser creates a **platform passkey** (Windows
   Hello, Touch ID, Face ID, Android fingerprint) with the **PRF extension**.
2. The authenticator derives a stable secret for this site. HKDF-SHA-256 turns
   it into a non-extractable AES-GCM key, which wraps a **second copy of the
   DEK**.
3. That wrapped copy is stored beside the encrypted vault in IndexedDB. It is
   never exported, never sent anywhere, and cannot be opened without the
   authenticator.
4. The master password still unwraps the original copy, so it always works.

Limits worth knowing:

- It is bound to **this browser, this device, and this site origin**. Clearing
  site data, removing the passkey, or moving to another browser/device means
  setting it up again.
- **Restoring a backup replaces the DEK**, so biometric unlock is cleared and
  must be set up again. (The same is true after deleting the local vault.)
- It is only as strong as your device lock. Anyone who can unlock your computer
  or phone with your PIN, pattern, or biometrics can use it.
- A few browser/authenticator combinations do not support PRF. The app tests
  this during setup and reports it instead of storing something unusable.
- The master password still works, and a recovery key (if you set one) is a
  second path. Biometrics are not a backup and are not included in the
  `.keyvault` file.
- Removing biometric unlock in KeyVault deletes the local wrapped key, but the
  passkey itself may remain in Windows Hello, iCloud Keychain, or Google
  Password Manager. Remove it there too if you want it gone completely.

### Recovery key (optional)

A recovery key is a second, offline key to the same vault. It exists so that a
forgotten master password is not automatically a permanent loss.

1. When you create one, the app generates **160 random bits** and shows them
   once as 32 Crockford Base32 characters, grouped in fours
   (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`). The key itself is never stored
   by the app and never uploaded.
2. **HKDF-SHA-256** derives an AES-GCM key from it. That key wraps a **second
   copy of the DEK**. The wrapped copy is stored in the `recovery` block of the
   encrypted envelope, so every backup made afterward includes it.
3. The app shows a print-friendly emergency kit. Print it, or write the key down
   exactly. Keep the paper away from the backup file and away from the computer.
4. On the lock screen, or in the restore dialog, choose **Use recovery key** and
   enter it. After a recovery unlock, the app offers to set a new master
   password. If you choose **Later** instead, the old password still works, and
   so does the recovery key. Old backup files keep whatever password they had
   when they were made.

Things worth knowing:

- A recovery key is **not a password reset**. It is a second key. If you lose the
  paper **and** forget the master password, the vault is gone.
- The key is only as safe as the paper. Do not photograph it, put it in Google
  Drive, a notes app, email, or the same bag/USB as the backup.
- Print **two copies** if you can: one at home (ideally in a fire-resistant
  container) and one somewhere else — a trusted relative, a workplace locker, or
  a bank safe-deposit box. Two copies in the same house protect against
  misplacement, not against a house fire.
- **Replacing** the key invalidates the old key for the current vault and for
  future backups. **Old backup files still contain the old key**, so keep the old
  paper until you have downloaded a new backup, or delete the old backup files.
  The old master password (if known) still opens those old files.
- **Removing** the key removes it from the current vault and future backups, but
  not from old backup files.
- A backup made **before** you created the key does not contain it. Download a
  new backup after creating or replacing the key.
- The recovery key cannot be recovered from the vault, the backup, or GitHub. The
  only copies are the ones you make on paper.

### Envelope format

```json
{
  "format": "keyvault",
  "version": 1,
  "id": "…",
  "created": "…",
  "updatedAt": "…",
  "exportedAt": "…",
  "hint": "optional, NOT encrypted",
  "kdf": { "algo": "PBKDF2", "hash": "SHA-256", "iterations": 600000, "salt": "…" },
  "key":  { "iv": "…", "ct": "…" },
  "data": { "iv": "…", "ct": "…" },
  "recovery": {
    "algo": "HKDF-SHA-256",
    "salt": "…",
    "iv": "…",
    "ct": "…",
    "createdAt": "…"
  }
}
```

`key` is the wrapped DEK; `data` is the encrypted vault. `recovery` is optional:
it is a second copy of the DEK wrapped under the recovery key. Backup files use
the same structure, so a backup made after you create a recovery key includes
it. The recovery key **itself** is never in this file — only the wrapped copy
that the key can open.

### No network, enforced

The page is served with a strict Content Security Policy:

```
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:;
font-src 'self'; connect-src 'none'; manifest-src 'self'; worker-src 'self';
base-uri 'none'; form-action 'none'
```

`connect-src 'none'` means `fetch`, `XMLHttpRequest`, `WebSocket`, and
`EventSource` are blocked by the browser, not just avoided by convention. There
are no external fonts, scripts, images, or trackers. Downloading a backup uses
a `Blob` and a local `URL.createObjectURL`, not a network call.

You can confirm this: open DevTools → Network, use the app, and watch it stay
empty.

### What this does **not** protect against

Be honest about the threat model:

- **A compromised device.** Malware, a keylogger, or someone with access to
  your unlocked machine can read the vault while it is open.
- **A malicious browser extension** with access to the page. Use a clean
  browser profile for sensitive vaults.
- **Screen peeking or screen recording** while the vault is unlocked.
- **A forgotten master password with no recovery key.** If you never created a
  recovery key, or lost the paper, there is no reset and no backdoor. A backup
  file does not help without the password or key. Set up a recovery key and keep
  the paper safe.
- **A weak master password plus a leaked backup file.** The file can be attacked
  offline as long as the attacker wants. 600,000 PBKDF2 iterations raise the
  cost of guessing, but they cannot rescue a short or reused password. Use a
  long passphrase you have not used anywhere else.
- **Browser storage eviction.** Clearing site data, "clear cookies and site
  data", or some privacy tools will delete the local vault. Backups are the
  answer — that is why the app nags you.
- **The password hint is not encrypted.** It is stored in the envelope in
  plaintext, by design, so the lock screen can show it. Do not put the password
  itself in the hint.
- **Plaintext exports.** A CSV you import is not encrypted, and copies may
  linger in your Downloads folder or browser. Delete it after importing.
- **Old backups** keep using the master password and recovery key that were
  active when they were made. After changing the password or replacing the
  recovery key, download a new backup. If a recovery key was exposed, old backup
  files that contain it are still exposed; delete them or move to a new vault.
- **Old backup files are snapshots.** Changing the password now does not change
  the copy someone downloaded earlier. If an old file leaked, treat its contents
  as exposed even after you change the password.
- **Clipboard clearing is best-effort.** Browsers often refuse clipboard writes
  when the tab is not focused. The app clears when the timer fires if it can; if
  the tab is in the background, it clears as soon as you return, and tells you if
  the browser blocked it. The delay can be Never, 15/30 seconds, 1/2 minutes, or
  a custom 5–86400 seconds. Do not rely on it as your only protection.
- **A compromised GitHub account or app host.** The vault is not in the repo, but
  someone who can modify `app.js` or `index.html` can change the app to capture
  your master password the next time you unlock. Use a dedicated account, strong
  unique password, 2FA (ideally a hardware key), and review changes. The CSP is
  not a defense against someone who controls the page itself.
- This is a personal project, not audited cryptography. The primitives are the
  browser's own WebCrypto implementations, but the design has not been
  reviewed by a third party.

### If someone gets the backup file

The file contains ciphertext, salts, IVs, the password-wrapped DEK, and (if set)
the recovery-wrapped DEK. It does **not** contain the master password or the
recovery key. Without one of those, an attacker has to guess.

- The master password is stretched with PBKDF2-HMAC-SHA-256, 600,000 iterations.
  A long, random passphrase (say, five or six words) makes offline guessing
  impractical for a normal attacker. A short password, a common password, or one
  reused from another site does not; the iteration count slows guessing but
  cannot make a weak password strong.
- The recovery key is 160 random bits. Brute-forcing it is not realistic. If the
  attacker has the key **and** the file, they can open the vault — that is why
  the paper must be stored separately.
- The file reveals that it is a KeyVault file, its creation/update timestamps,
  an ID, its approximate size, and the password hint if you set one. Treat the
  hint as public.
- If the file leaks but the password is strong: change the important passwords
  anyway, download a new backup, and keep the new file private. The old file
  remains decryptable with the old password, so changing the master password
  does not retroactively protect a copy someone already has.
- If the file leaks **and** the recovery key leaks, assume the vault is open.
  The safe response is a new vault with a new DEK and new passwords. This app
  does not have a one-click "rotate the DEK" button; create a new vault, import
  or re-enter the items, and stop using the old backup.
- Malware, a keylogger, a malicious browser extension, or someone using your
  unlocked device bypasses file encryption entirely. Encryption at rest is not
  protection against a compromised endpoint.

---

## Running it

### Locally

WebCrypto and IndexedDB need a real origin. Use any static server:

```sh
python -m http.server 8123
```

Then open <http://localhost:8123>. (Opening `index.html` directly via `file://`
may work in some browsers, but service workers and some storage APIs will not.)

### On GitHub Pages

The repo only ever contains the app. Your vault never touches GitHub.

1. Create a repository and add these files at the root (no build step, no
   Actions, no dependencies).
2. In the repository: **Settings → Pages → Build and deployment →
   Deploy from a branch**, choose your branch and `/ (root)`.
3. Open `https://<your-user>.github.io/<repo>/`.

Notes:

- `.nojekyll` is included so GitHub serves the files as-is.
- Do **not** commit `.keyvault` backup files to the repository. Keep them in a
  cloud drive or on offline media — they are encrypted, but there is no reason
  to publish them.
- The service worker is scoped to the app directory and only caches the app
  shell, so the app opens offline. It never caches vault data.
- **Origin isolation:** all `https://<user>.github.io` project sites share one
  origin. A different project under the same account could therefore reach this
  app's IndexedDB, and HTML injected into any of them could impersonate this
  app's interface. For a password manager, use a **dedicated GitHub account**
  with only this repository, or serve it from a **custom domain** (for example,
  `vault.example.com`) so it gets its own origin. Never add other people's
  scripts or pages to the same account/domain.

---

## Backups

- **Download**: topbar backup chip → **Download encrypted backup** (or the
  banner, or Settings). The file is named
  `KeyVault-backup-YYYY-MM-DD-HHmm.keyvault`.
- **Restore**: **Restore from a backup file** on the lock screen or in the
  backup dialog. You are asked for the file's master password **or** its
  recovery key (if the file contains one), then asked to confirm replacing the
  vault in this browser. A recovery-key restore offers to set a new master
  password afterward.
- The app tracks the last export and the number of changes since, and shows a
  reminder banner according to the interval in Settings (off, daily, 3 days,
  weekly, 2 weeks, monthly).
- You can also download the stored encrypted vault **from the lock screen
  without unlocking** — useful for evacuating a vault you cannot open, since
  the file is already encrypted.

Store the file in Google Drive, on a USB stick, or both. It is AES-GCM
ciphertext; without the master password or recovery key it is useless.

The recovery key is included in the file only in **wrapped** form. The paper
copy is the only way to use it. Keep the paper somewhere else:

| Item | Good places | Bad places |
|------|-------------|------------|
| `.keyvault` file | Google Drive, a USB stick, an external drive | GitHub, a public link, email |
| Printed recovery key | A safe, a locked drawer, a trusted relative's house, a bank box | The same Drive account or USB as the backup, a photo, a notes app, email |

Two paper copies in two locations protect against losing one. Two copies in the
same house do not protect against a fire; a fire-resistant bag or safe helps,
but a different location is better.

---

## Importing from a CSV

The importer recognizes common header names:

| Field    | Recognized headers (examples)                              |
|----------|------------------------------------------------------------|
| Title    | `title`, `name`, `item name`, `site name`, `account`        |
| Username | `username`, `user`, `login`, `email`, `account id`          |
| Password | `password`, `pass`, `pwd`, `passphrase`                     |
| URL      | `url`, `website`, `site`, `link`                            |
| Notes    | `notes`, `comment`, `description`, `memo`                   |
| Category | `category`, `folder`, `group`, `collection`                 |

Any other column becomes a custom field on each imported item. The delimiter
(comma or semicolon) is detected automatically, and quoted fields with embedded
commas or newlines are handled.

The preview tells you exactly how many logins will be imported and which
columns will be kept as custom fields. **Delete the CSV after importing.**

---

## Files

| File | Purpose |
|------|---------|
| `index.html` | Markup, inline SVG icon sprite, CSP |
| `styles.css` | All styling, themes, responsive layout |
| `app.js` | Everything else: crypto, storage, UI, import/export |
| `theme-init.js` | Applies the saved theme before first paint |
| `manifest.webmanifest` | PWA metadata |
| `sw.js` | Offline app-shell cache (network-first) |
| `icon.svg`, `icon-180.png`, `icon-192.png`, `icon-512.png` | Icons |
| `.nojekyll` | Tells GitHub Pages to serve files directly |

No frameworks, no build step, no package manager, no external requests.

---

## Keyboard shortcuts

| Keys | Action |
|------|--------|
| `Ctrl`/`Cmd` + `K` | Focus search |
| `/` | Focus search (when not typing) |
| `N` | New item (when not typing) |
| `Esc` | Close dialog, clear search, or go back on mobile |

---

## A sensible first ten minutes

1. Open the app and create a master password you have not used anywhere else.
   A long passphrase (five or six random words) beats a short clever one.
2. Open **Settings → Recovery key → Create recovery key**. Print the emergency
   kit, or write the key down exactly. Print a second copy if you can. Store the
   paper away from the backup and away from the computer.
3. Write the master password down somewhere physical until you are sure you
   remember it. Without the password or the recovery key, there is no recovery.
4. Download the first backup **after** creating the recovery key, so the backup
   includes it. Store the file in Google Drive, on a USB stick, or both — but not
   with the paper key.
5. Create a couple of categories, add one real login, and try the generator.
6. Install it on your phone (Share → Add to Home Screen / Install app) and
   restore the backup there if you want a second copy. Set up biometric unlock
   separately on each device if you want it.
