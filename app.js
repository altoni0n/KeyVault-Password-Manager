/* ============================================================
   KeyVault — a zero-server, encrypted password vault.
   Everything runs in this page. No network requests, ever.
   ============================================================ */
(function () {
  'use strict';

  /* ---------------------------------------------------------
     Small DOM helpers
     --------------------------------------------------------- */
  var SVG_NS = 'http://www.w3.org/2000/svg';
  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  function icon(name, cls) {
    var svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('class', 'icon' + (cls ? ' ' + cls : ''));
    svg.setAttribute('aria-hidden', 'true');
    var use = document.createElementNS(SVG_NS, 'use');
    use.setAttribute('href', '#i-' + name);
    svg.appendChild(use);
    return svg;
  }

  function appendKid(el, kid) {
    if (kid === null || kid === undefined || kid === false) return;
    if (Array.isArray(kid)) { kid.forEach(function (k) { appendKid(el, k); }); return; }
    el.appendChild(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }

  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k === 'dataset') Object.assign(el.dataset, v);
        else if (k.slice(0, 2) === 'on' && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else if (v === true) el.setAttribute(k, '');
        else el.setAttribute(k, v);
      });
    }
    for (var i = 2; i < arguments.length; i++) appendKid(el, arguments[i]);
    return el;
  }

  /* ---------------------------------------------------------
     Constants
     --------------------------------------------------------- */
  var DB_NAME = 'keyvault';
  var DB_VERSION = 1;
  var STORE = 'vault';
  var RECORD_KEY = 'primary';
  var FORMAT = 'keyvault';
  var ENVELOPE_VERSION = 1;
  var SCHEMA_VERSION = 1;
  var KDF_ITERATIONS = 600000;
  var KEY_AAD = 'keyvault:v1:key';
  var DATA_AAD = 'keyvault:v1:data';
  var BIO_AAD = 'keyvault:v1:biokey';
  var BIO_INFO = 'keyvault:v1:biometric-unlock';
  var RECOVERY_AAD = 'keyvault:v1:recovery-key';
  var RECOVERY_INFO = 'keyvault:v1:recovery-unlock';
  var RECOVERY_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  var RECOVERY_CHARS = 32;
  var THEME_KEY = 'keyvault.theme';
  var MIN_MASTER_LENGTH = 10;
  var IS_MOBILE_MQ = window.matchMedia('(max-width: 760px)');
  var IS_NARROW_MQ = window.matchMedia('(max-width: 1023px)');

  var TE = new TextEncoder();
  var TD = new TextDecoder();

  var TYPES = {
    login: { label: 'Login', icon: 'key', fields: [
      { key: 'username', label: 'Username', type: 'text', copy: true, autocomplete: 'off' },
      { key: 'password', label: 'Password', type: 'password', secret: true, copy: true, gen: true },
      { key: 'url', label: 'Website', type: 'text', copy: true, open: true, placeholder: 'https://example.com' }
    ] },
    card: { label: 'Card', icon: 'card', fields: [
      { key: 'holder', label: 'Cardholder', type: 'text', copy: true },
      { key: 'number', label: 'Card number', type: 'password', secret: true, copy: true, mono: true },
      { key: 'expiry', label: 'Expiry', type: 'text', copy: true, mono: true, placeholder: 'MM / YY' },
      { key: 'cvc', label: 'Security code', type: 'password', secret: true, copy: true, mono: true }
    ] },
    note: { label: 'Secure note', icon: 'file', fields: [] }
  };

  var VIEWS = {
    all: { label: 'All items', icon: 'grid' },
    favorites: { label: 'Favorites', icon: 'star' },
    trash: { label: 'Trash', icon: 'trash' },
    uncategorized: { label: 'Uncategorized', icon: 'folder' }
  };

  /* ---------------------------------------------------------
     State
     --------------------------------------------------------- */
  var state = {
    locked: true,
    fatal: '',
    mode: 'unlock',
    envelope: null,
    payload: null,
    vaultKey: null,
    rawKey: null,
    meta: { lastExportAt: null, changeCount: 0, lastSaveAt: null, rev: 0 },
    ui: { view: 'all', categoryId: null, selectedId: null, query: '', sort: 'title' },
    dismissed: {},
    conflict: false,
    saveWarned: false,
    bio: null,
    bioAvailable: false,
    recoveryUnlocked: false
  };

  var saveTimer = null;
  var pendingBump = false;
  var saveChain = Promise.resolve();
  var idleTimer = null;
  var listTimer = null;
  var clipboardTimer = null;
  var clipboardValue = null;
  var clipboardPendingClear = false;
  var clipboardClearWarned = false;
  var fileIntent = null;
  var bc = null;

  /* ---------------------------------------------------------
     Encoding / random helpers
     --------------------------------------------------------- */
  function bytesToB64(bytes) {
    var s = '';
    var chunk = 0x8000;
    for (var i = 0; i < bytes.length; i += chunk) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(s);
  }

  function b64ToBytes(str) {
    if (typeof str !== 'string' || !str) throw new Error('Invalid base64');
    var bin = atob(str);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function randomBytes(n) {
    var b = new Uint8Array(n);
    crypto.getRandomValues(b);
    return b;
  }

  function bytesToB64url(bytes) {
    return bytesToB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64urlToBytes(str) {
    var s = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    return b64ToBytes(s);
  }

  function uid() {
    if (crypto.randomUUID) return crypto.randomUUID();
    var b = randomBytes(16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    var hex = Array.prototype.map.call(b, function (x) { return x.toString(16).padStart(2, '0'); }).join('');
    return hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' + hex.slice(12, 16) + '-' + hex.slice(16, 20) + '-' + hex.slice(20);
  }

  function nowISO() { return new Date().toISOString(); }
  function ts(iso) { var t = Date.parse(iso); return isFinite(t) ? t : 0; }
  function clampNum(n, lo, hi) { return Math.min(hi, Math.max(lo, n)); }

  function plural(n, one, many) { return n === 1 ? one : (many || one + 's'); }

  function fmtDate(iso) {
    var t = ts(iso);
    if (!t) return '—';
    try {
      return new Date(t).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
    } catch (e) {
      return new Date(t).toLocaleString();
    }
  }

  function timeAgo(iso) {
    var t = ts(iso);
    if (!t) return 'never';
    var diff = Date.now() - t;
    var min = 60000, hour = 3600000, day = 86400000;
    if (diff < 45000) return 'just now';
    if (diff < hour) { var m = Math.round(diff / min); return m + ' ' + plural(m, 'minute') + ' ago'; }
    if (diff < day) { var hh = Math.round(diff / hour); return hh + ' ' + plural(hh, 'hour') + ' ago'; }
    if (diff < 30 * day) { var d = Math.round(diff / day); return d + ' ' + plural(d, 'day') + ' ago'; }
    return fmtDate(iso).split(',')[0];
  }

  function digitsOnly(s) { return String(s || '').replace(/\D/g, ''); }
  function asString(v) { return typeof v === 'string' ? v : (v === null || v === undefined ? '' : String(v)); }

  /* ---------------------------------------------------------
     IndexedDB — only the encrypted envelope is ever stored
     --------------------------------------------------------- */
  var dbPromise = null;

  function openDB() {
    if (dbPromise) return dbPromise;
    dbPromise = new Promise(function (resolve, reject) {
      if (!('indexedDB' in window)) { reject(new Error('IndexedDB is not available')); return; }
      var req;
      try { req = indexedDB.open(DB_NAME, DB_VERSION); } catch (e) { reject(e); return; }
      req.onupgradeneeded = function () {
        var db = req.result;
        if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
      };
      req.onsuccess = function () { resolve(req.result); };
      req.onerror = function () { reject(req.error || new Error('Could not open local storage')); };
      req.onblocked = function () { reject(new Error('Local storage is blocked by another tab')); };
    });
    return dbPromise;
  }

  function idbGet(key) {
    return openDB().then(function (db) {
      return new Promise(function (resolve, reject) {
        var tx = db.transaction(STORE, 'readonly');
        var req = tx.objectStore(STORE).get(key);
        req.onsuccess = function () { resolve(req.result); };
        req.onerror = function () { reject(req.error); };
      });
    });
  }

  function idbPut(key, value) {
    return openDB().then(function (db) {
      return new Promise(function (resolve, reject) {
        var tx = db.transaction(STORE, 'readwrite');
        tx.objectStore(STORE).put(value, key);
        tx.oncomplete = function () { resolve(true); };
        tx.onerror = function () { reject(tx.error); };
        tx.onabort = function () { reject(tx.error || new Error('Write aborted')); };
      });
    });
  }

  function idbDel(key) {
    return openDB().then(function (db) {
      return new Promise(function (resolve, reject) {
        var tx = db.transaction(STORE, 'readwrite');
        tx.objectStore(STORE).delete(key);
        tx.oncomplete = function () { resolve(true); };
        tx.onerror = function () { reject(tx.error); };
      });
    });
  }

  /* ---------------------------------------------------------
     Crypto — PBKDF2-SHA-256 -> AES-GCM-256
     A random data key (DEK) encrypts the vault payload.
     The master password only wraps that DEK, so changing the
     password never requires re-encrypting the whole vault.
     --------------------------------------------------------- */
  function deriveWrapKey(password, salt, iterations) {
    return crypto.subtle.importKey('raw', TE.encode(password), { name: 'PBKDF2' }, false, ['deriveKey'])
      .then(function (material) {
        return crypto.subtle.deriveKey(
          { name: 'PBKDF2', salt: salt, iterations: iterations, hash: 'SHA-256' },
          material,
          { name: 'AES-GCM', length: 256 },
          false,
          ['encrypt', 'decrypt']
        );
      });
  }

  function encryptJSON(key, obj, aad) {
    var iv = randomBytes(12);
    var plain = TE.encode(JSON.stringify(obj));
    return crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv, additionalData: TE.encode(aad) },
      key,
      plain
    ).then(function (ct) {
      return { iv: bytesToB64(iv), ct: bytesToB64(new Uint8Array(ct)) };
    });
  }

  function decryptJSON(key, box, aad) {
    return crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(box.iv), additionalData: TE.encode(aad) },
      key,
      b64ToBytes(box.ct)
    ).then(function (plain) {
      try { return JSON.parse(TD.decode(plain)); }
      catch (e) { throw new Error('CORRUPT'); }
    });
  }

  function makeEnvelope(password, hint, payload) {
    var salt = randomBytes(16);
    var iterations = KDF_ITERATIONS;
    var raw = randomBytes(32);
    var wrapKey, dek;
    return deriveWrapKey(password, salt, iterations).then(function (wk) {
      wrapKey = wk;
      return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    }).then(function (k) {
      dek = k;
      var iv = randomBytes(12);
      return crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv, additionalData: TE.encode(KEY_AAD) },
        wrapKey,
        raw
      ).then(function (wrapped) {
        return encryptJSON(dek, payload, DATA_AAD).then(function (data) {
          return {
            envelope: {
              format: FORMAT,
              version: ENVELOPE_VERSION,
              id: uid(),
              created: nowISO(),
              updatedAt: nowISO(),
              exportedAt: null,
              hint: hint || '',
              kdf: { algo: 'PBKDF2', hash: 'SHA-256', iterations: iterations, salt: bytesToB64(salt) },
              key: { iv: bytesToB64(iv), ct: bytesToB64(new Uint8Array(wrapped)) },
              data: data
            },
            dek: dek,
            rawKey: raw
          };
        });
      });
    });
  }

  function unlockEnvelope(env, password) {
    validateEnvelope(env);
    var salt, iterations, wrapKey;
    try {
      salt = b64ToBytes(env.kdf.salt);
      iterations = env.kdf.iterations;
    } catch (e) {
      return Promise.reject(new Error('CORRUPT'));
    }
    return deriveWrapKey(password, salt, iterations).then(function (wk) {
      wrapKey = wk;
      return crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64ToBytes(env.key.iv), additionalData: TE.encode(KEY_AAD) },
        wrapKey,
        b64ToBytes(env.key.ct)
      );
    }).catch(function () {
      throw new Error('WRONG_PASSWORD');
    }).then(function (rawBuf) {
      var raw = new Uint8Array(rawBuf);
      return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']).then(function (dek) {
        return decryptJSON(dek, env.data, DATA_AAD).then(function (payload) {
          return { payload: payload, dek: dek, rawKey: raw };
        }).catch(function () {
          throw new Error('CORRUPT');
        });
      });
    });
  }

  function validateEnvelope(env) {
    var ok = env && typeof env === 'object' &&
      env.format === FORMAT && env.version === ENVELOPE_VERSION &&
      env.kdf && typeof env.kdf.iterations === 'number' &&
      env.kdf.iterations >= 50000 && env.kdf.iterations <= 5000000 &&
      typeof env.kdf.salt === 'string' &&
      env.key && typeof env.key.iv === 'string' && typeof env.key.ct === 'string' &&
      env.data && typeof env.data.iv === 'string' && typeof env.data.ct === 'string';
    if (!ok) return false;
    try { b64ToBytes(env.kdf.salt); b64ToBytes(env.key.iv); b64ToBytes(env.key.ct); b64ToBytes(env.data.iv); b64ToBytes(env.data.ct); }
    catch (e) { return false; }
    if (env.recovery !== undefined && env.recovery !== null) {
      if (typeof env.recovery !== 'object') return false;
      if (typeof env.recovery.salt !== 'string' || typeof env.recovery.iv !== 'string' || typeof env.recovery.ct !== 'string') return false;
      try { b64ToBytes(env.recovery.salt); b64ToBytes(env.recovery.iv); b64ToBytes(env.recovery.ct); }
      catch (e) { return false; }
    }
    return env.key.iv.length >= 16 && env.key.ct.length >= 16 && env.data.iv.length >= 16 && env.data.ct.length >= 8;
  }

  /* ---------------------------------------------------------
     Recovery key — a second, offline key to the same vault.

     The key is 160 random bits, shown once, and never stored.
     Only a copy of the DEK wrapped under that key is stored in
     the envelope (and therefore in backups). Losing the paper
     and forgetting the master password is the only way to lose
     access; there is no server and no reset.
     --------------------------------------------------------- */
  function base32Encode(bytes) {
    var out = '';
    var bits = 0;
    var value = 0;
    for (var i = 0; i < bytes.length; i++) {
      value = ((value << 8) | bytes[i]) & 0xFFFF;
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        out += RECOVERY_ALPHABET[(value >>> bits) & 31];
      }
    }
    if (bits > 0) out += RECOVERY_ALPHABET[(value << (5 - bits)) & 31];
    return out;
  }

  function base32Decode(text) {
    var clean = String(text || '').toUpperCase().replace(/[^0-9A-Z]/g, '');
    clean = clean.replace(/[IL]/g, '1').replace(/O/g, '0');
    if (clean.length !== RECOVERY_CHARS) return null;
    var bytes = new Uint8Array(20);
    var bits = 0;
    var value = 0;
    var pos = 0;
    for (var i = 0; i < clean.length; i++) {
      var idx = RECOVERY_ALPHABET.indexOf(clean[i]);
      if (idx < 0) return null;
      value = ((value << 5) | idx) & 0xFFFF;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        bytes[pos++] = (value >>> bits) & 0xFF;
      }
    }
    return pos === 20 && bits === 0 ? bytes : null;
  }

  function formatRecoveryKey(bytes) {
    return base32Encode(bytes).replace(/(.{4})(?=.)/g, '$1-');
  }

  function deriveRecoveryKey(keyBytes, salt) {
    return crypto.subtle.importKey('raw', keyBytes, 'HKDF', false, ['deriveKey']).then(function (base) {
      return crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: salt, info: TE.encode(RECOVERY_INFO) },
        base,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    });
  }

  function createRecoveryKey() {
    if (state.locked || !state.rawKey || !state.envelope) {
      return Promise.reject(new Error('NOT_UNLOCKED'));
    }
    var keyBytes = randomBytes(20);
    var keyText = formatRecoveryKey(keyBytes);
    var salt = randomBytes(16);
    var iv = randomBytes(12);
    var previous = state.envelope.recovery || null;
    var saved = false;
    return deriveRecoveryKey(keyBytes, salt).then(function (key) {
      return crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv, additionalData: TE.encode(RECOVERY_AAD) },
        key,
        state.rawKey
      );
    }).then(function (wrapped) {
      state.envelope.recovery = {
        algo: 'HKDF-SHA-256',
        salt: bytesToB64(salt),
        iv: bytesToB64(iv),
        ct: bytesToB64(new Uint8Array(wrapped)),
        createdAt: nowISO()
      };
      return persist(true, false);
    }).then(function (ok) {
      if (!ok) throw new Error('SAVE_FAILED');
      saved = true;
      return keyText;
    }).catch(function (err) {
      if (!saved && state.envelope) {
        if (previous) state.envelope.recovery = previous;
        else delete state.envelope.recovery;
      }
      throw err;
    });
  }

  function removeRecoveryKey() {
    if (state.locked || !state.envelope) return Promise.reject(new Error('NOT_UNLOCKED'));
    var previous = state.envelope.recovery || null;
    if (!previous) return Promise.resolve(false);
    delete state.envelope.recovery;
    var saved = false;
    return persist(true, false).then(function (ok) {
      if (!ok) throw new Error('SAVE_FAILED');
      saved = true;
      return true;
    }).catch(function (err) {
      if (!saved && state.envelope && previous) state.envelope.recovery = previous;
      throw err;
    });
  }

  function unlockEnvelopeWithRecovery(env, text) {
    if (!validateEnvelope(env)) return Promise.reject(new Error('CORRUPT'));
    if (!env.recovery) return Promise.reject(new Error('NO_RECOVERY_KEY'));
    var keyBytes = base32Decode(text);
    if (!keyBytes) return Promise.reject(new Error('BAD_RECOVERY_KEY'));
    var salt;
    try { salt = b64ToBytes(env.recovery.salt); }
    catch (e) { return Promise.reject(new Error('CORRUPT')); }
    return deriveRecoveryKey(keyBytes, salt).then(function (key) {
      return crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64ToBytes(env.recovery.iv), additionalData: TE.encode(RECOVERY_AAD) },
        key,
        b64ToBytes(env.recovery.ct)
      );
    }).catch(function (err) {
      if (err && (err.name === 'OperationError' || err.message === 'BAD_RECOVERY_KEY')) {
        throw new Error('BAD_RECOVERY_KEY');
      }
      throw err;
    }).then(function (rawBuf) {
      var raw = new Uint8Array(rawBuf);
      return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']).then(function (dek) {
        return decryptJSON(dek, env.data, DATA_AAD).then(function (payload) {
          return { payload: payload, dek: dek, rawKey: raw };
        }).catch(function () { throw new Error('CORRUPT'); });
      });
    });
  }

  function openRecoveryUnlockModal() {
    if (!state.envelope || !state.envelope.recovery) {
      toast('No recovery key is set for this vault.', { error: true });
      return;
    }
    var input = h('input', {
      class: 'input', type: 'text', autocomplete: 'off',
      autocapitalize: 'characters', spellcheck: 'false',
      placeholder: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX'
    });
    var err = h('div', { class: 'inline-msg', hidden: true });
    var body = h('div', { class: 'stack' },
      h('p', { class: 'fineprint-left' }, 'Enter the recovery key you saved when you set it up. Dashes and spaces are ignored.'),
      h('div', { class: 'field' }, h('label', {}, 'Recovery key'), input),
      err
    );
    createModal({
      title: 'Use recovery key',
      subtitle: 'No password needed — this key opens the vault by itself.',
      body: body,
      focus: 'input',
      enterAction: true,
      actions: [
        { label: 'Cancel', kind: 'ghost' },
        {
          label: 'Unlock', kind: 'primary',
          onClick: function (api, btn) {
            var text = input.value;
            if (!text.trim()) { showFormError(err, 'Enter your recovery key.'); return false; }
            btn.textContent = 'Unlocking…';
            return unlockEnvelopeWithRecovery(state.envelope, text).then(function (res) {
              state.vaultKey = res.dek;
              state.rawKey = res.rawKey;
              state.payload = normalizePayload(res.payload);
              state.recoveryUnlocked = true;
              enterApp();
              toast('Unlocked with your recovery key');
              setTimeout(function () { openChangePasswordModal(true); }, 260);
              return true;
            }).catch(function (e) {
              console.error(e);
              btn.textContent = 'Unlock';
              showFormError(err, e && e.message === 'BAD_RECOVERY_KEY'
                ? 'That recovery key does not match this vault. Check for typos.'
                : 'Could not unlock with that key. The file may be damaged.');
              return false;
            });
          }
        }
      ]
    });
  }

  function startRecoverySetup() {
    var replace = !!(state.envelope && state.envelope.recovery);
    confirmModal({
      title: replace ? 'Replace recovery key?' : 'Set up a recovery key?',
      message: replace
        ? 'A new key will be generated. The old key will stop working for this vault and for new backups. Old backup files still contain the old key.'
        : 'A long random key will be generated and shown once. It can open this vault if you forget the master password. You will need to print or write it down and keep it apart from the backup.',
      confirmLabel: replace ? 'Generate new key' : 'Generate key'
    }).then(function (ok) {
      if (!ok) return;
      createRecoveryKey().then(function (keyText) {
        showRecoveryKeyModal(keyText, { replaced: replace });
        toast('Recovery key created. Download a new backup so it is included.', { icon: 'check', duration: 6000 });
      }).catch(function (err) {
        console.error(err);
        toast('Could not create the recovery key. Try again.', { error: true });
      });
    });
  }

  function startRecoveryRemoval() {
    confirmModal({
      title: 'Remove recovery key?',
      message: 'This vault will have no recovery key. If you forget the master password, it cannot be recovered. Old backup files still contain the old recovery key.',
      confirmLabel: 'Remove recovery key',
      danger: true
    }).then(function (ok) {
      if (!ok) return;
      removeRecoveryKey().then(function () {
        toast('Recovery key removed');
        renderBanners();
      }).catch(function (err) {
        console.error(err);
        toast('Could not remove the recovery key.', { error: true });
      });
    });
  }

  function showRecoveryKeyModal(keyText, opts) {
    opts = opts || {};
    var check = h('input', { type: 'checkbox' });
    var warn = h('div', { class: 'inline-msg', hidden: true });
    var printBtn = h('button', { class: 'btn', type: 'button' }, icon('printer'), 'Print emergency kit');
    printBtn.addEventListener('click', function () { printRecoveryKit(keyText); });
    check.addEventListener('change', function () { if (check.checked) warn.hidden = true; });
    var body = h('div', { class: 'stack' },
      h('div', { class: 'recovery-callout' }, icon('alert'),
        h('div', {}, 'This is the only time the key will be shown. Print it or write it down exactly.')),
      h('div', { class: 'recovery-key-display' }, keyText),
      h('p', { class: 'fineprint-left faint' }, 'The key itself is not stored in this app. Only a locked copy is kept in the encrypted vault and its backups. Keep the paper away from the backup file and away from this computer.'),
      opts.replaced ? h('p', { class: 'fineprint-left faint' }, 'Old backup files still contain the previous recovery key. Keep the old paper until you have downloaded a new backup.') : null,
      h('p', { class: 'fineprint-left faint' }, 'Download a new encrypted backup after this so the recovery key is included in it.'),
      h('div', { class: 'row-flex wrap' }, printBtn),
      h('label', { class: 'recovery-check' }, check,
        h('span', {}, 'I have printed or written down this key. I understand it will not be shown again.')),
      warn
    );
    createModal({
      title: opts.replaced ? 'New recovery key' : 'Recovery key',
      subtitle: 'Print it. Store it apart from the backup.',
      body: body,
      wide: true,
      actions: [
        {
          label: 'Done', kind: 'primary',
          onClick: function () {
            if (!check.checked) {
              warn.textContent = 'Please confirm you have saved the key first.';
              warn.hidden = false;
              return false;
            }
            return true;
          }
        }
      ],
      onClose: function () {
        renderBackupChip();
        renderBanners();
      }
    });
  }

  function printRecoveryKit(keyText) {
    var kit = $('#printKit');
    if (!kit) { toast('Printing is not available here.', { error: true }); return; }
    var env = state.envelope || {};
    var created = env.recovery && env.recovery.createdAt ? fmtDate(env.recovery.createdAt) : fmtDate(nowISO());
    kit.replaceChildren(
      h('h1', {}, 'KeyVault — Recovery key'),
      h('p', { class: 'kit-warn' }, 'Keep this paper away from your backup file and away from the computer.'),
      h('p', {}, 'This key opens your KeyVault vault if you forget your master password. It only works together with a KeyVault backup file or the vault stored in the browser where it was created.'),
      h('div', { class: 'kit-label' }, 'Recovery key'),
      h('div', { class: 'kit-key' }, keyText),
      h('p', { class: 'kit-label' }, 'Where the backup file is kept'),
      h('hr', { class: 'kit-rule' }),
      h('p', {}, 'If you lose this paper and forget your master password, the vault cannot be recovered.'),
      h('p', {}, 'Do not photograph this page or store it in Google Drive, a notes app, or email. Store it in a safe, a locked drawer, or with a trusted person, separate from the backup file.'),
      h('p', { class: 'kit-meta' }, 'Vault ID: ' + (env.id || '—') + ' · Key created: ' + created)
    );
    var cleared = false;
    function clear() {
      if (cleared) return;
      cleared = true;
      kit.replaceChildren();
      window.removeEventListener('afterprint', clear);
    }
    window.addEventListener('afterprint', clear);
    try {
      window.print();
    } catch (e) {
      clear();
      toast('Could not open the print dialog.', { error: true });
    }
    setTimeout(clear, 120000);
  }

  /* ---------------------------------------------------------
     Biometric unlock — WebAuthn PRF, no server involved.

     The authenticator (Windows Hello, Touch ID, phone fingerprint)
     derives a stable secret from a credential with the PRF
     extension. That secret is used to wrap a *second copy* of the
     vault data key. Nothing is sent anywhere, and the master
     password always remains a valid way in.
     --------------------------------------------------------- */
  function normalizeBio(raw) {
    if (!raw || typeof raw !== 'object') return null;
    var keys = ['credentialId', 'prfSalt', 'hkdfSalt', 'iv', 'ct'];
    for (var i = 0; i < keys.length; i++) {
      if (typeof raw[keys[i]] !== 'string' || !raw[keys[i]]) return null;
    }
    return {
      credentialId: raw.credentialId,
      prfSalt: raw.prfSalt,
      hkdfSalt: raw.hkdfSalt,
      iv: raw.iv,
      ct: raw.ct,
      createdAt: typeof raw.createdAt === 'string' ? raw.createdAt : null,
      label: typeof raw.label === 'string' && raw.label ? raw.label : 'device biometrics'
    };
  }

  function bioLabel() {
    var ua = navigator.userAgent || '';
    if (/Windows/i.test(ua)) return 'Windows Hello';
    if (/iPhone|iPad|iPod/i.test(ua)) return 'Face ID or Touch ID';
    if (/Android/i.test(ua)) return 'fingerprint or face unlock';
    if (/Macintosh/i.test(ua)) return 'Touch ID';
    return 'device biometrics';
  }

  function platformAuthAvailable() {
    return Promise.resolve().then(function () {
      if (!window.PublicKeyCredential || !navigator.credentials) return false;
      if (!window.isSecureContext) return false;
      var fn = window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable;
      if (typeof fn !== 'function') return false;
      return Promise.resolve(fn.call(window.PublicKeyCredential)).then(function (v) {
        return !!v;
      }).catch(function () { return false; });
    }).catch(function () { return false; });
  }

  function readPrfOutput(credential) {
    if (!credential) return null;
    var results = null;
    try {
      results = typeof credential.getClientExtensionResults === 'function'
        ? credential.getClientExtensionResults()
        : credential.extensionResults;
    } catch (e) {
      return null;
    }
    var prf = results && results.prf;
    var first = prf && prf.results && prf.results.first;
    if (!first) return null;
    try {
      return first instanceof ArrayBuffer ? new Uint8Array(first) : new Uint8Array(first.buffer || first);
    } catch (e) {
      return null;
    }
  }

  function deriveBioKey(prfBytes, hkdfSalt) {
    return crypto.subtle.importKey('raw', prfBytes, 'HKDF', false, ['deriveKey']).then(function (baseKey) {
      return crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: hkdfSalt, info: TE.encode(BIO_INFO) },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    });
  }

  function enableBiometrics() {
    if (state.locked || !state.rawKey || !state.envelope) {
      return Promise.reject(new Error('NOT_UNLOCKED'));
    }
    var rawKey = state.rawKey;
    return platformAuthAvailable().then(function (available) {
      if (!available) throw new Error('NO_PLATFORM_AUTH');
      var prfSalt = randomBytes(32);
      var hkdfSalt = randomBytes(16);
      var created = null;
      return navigator.credentials.create({
        publicKey: {
          challenge: randomBytes(32),
          rp: { id: location.hostname, name: 'KeyVault' },
          user: { id: randomBytes(16), name: 'keyvault', displayName: 'KeyVault' },
          pubKeyCredParams: [
            { type: 'public-key', alg: -7 },
            { type: 'public-key', alg: -257 }
          ],
          authenticatorSelection: {
            authenticatorAttachment: 'platform',
            userVerification: 'required',
            residentKey: 'preferred'
          },
          timeout: 60000,
          attestation: 'none',
          extensions: { prf: { eval: { first: prfSalt } } }
        }
      }).then(function (cred) {
        created = cred;
        var prf = readPrfOutput(cred);
        if (prf) return prf;
        return navigator.credentials.get({
          publicKey: {
            challenge: randomBytes(32),
            allowCredentials: [{ id: cred.rawId, type: 'public-key' }],
            userVerification: 'required',
            timeout: 60000,
            extensions: { prf: { eval: { first: prfSalt } } }
          }
        }).then(function (assertion) {
          var out = readPrfOutput(assertion);
          if (!out) throw new Error('PRF_UNSUPPORTED');
          return out;
        });
      }).then(function (prfBytes) {
        return deriveBioKey(prfBytes, hkdfSalt).then(function (key) {
          var iv = randomBytes(12);
          return crypto.subtle.encrypt(
            { name: 'AES-GCM', iv: iv, additionalData: TE.encode(BIO_AAD) },
            key,
            rawKey
          ).then(function (wrapped) {
            state.bio = {
              credentialId: bytesToB64url(new Uint8Array(created.rawId)),
              prfSalt: bytesToB64(prfSalt),
              hkdfSalt: bytesToB64(hkdfSalt),
              iv: bytesToB64(iv),
              ct: bytesToB64(new Uint8Array(wrapped)),
              createdAt: nowISO(),
              label: bioLabel()
            };
            state.bioAvailable = true;
            updateBioLockUI();
            return flushSave().then(function () {
              return idbPut(RECORD_KEY, { envelope: state.envelope, meta: state.meta, bio: state.bio });
            });
          });
        });
      });
    }).catch(function (err) {
      if (err && err.message === 'NO_PLATFORM_AUTH') throw err;
      if (err && err.message === 'PRF_UNSUPPORTED') throw err;
      if (err && (err.name === 'NotAllowedError' || err.name === 'AbortError')) throw new Error('CANCELLED');
      if (err && err.name === 'NotSupportedError') throw new Error('PRF_UNSUPPORTED');
      if (err && err.name === 'SecurityError') throw new Error('INSECURE');
      throw err;
    });
  }

  function disableBiometrics() {
    state.bio = null;
    updateBioLockUI();
    if (state.locked || !state.envelope) return Promise.resolve(true);
    return idbPut(RECORD_KEY, { envelope: state.envelope, meta: state.meta, bio: null }).then(function () {
      return true;
    });
  }

  function unlockWithBiometrics() {
    if (!state.locked || !state.bio || !state.envelope) return Promise.resolve();
    var btn = $('#bioUnlockBtn');
    if (btn) { btn.disabled = true; btn.classList.add('busy'); }
    authError('');
    var bio = state.bio;
    return navigator.credentials.get({
      publicKey: {
        challenge: randomBytes(32),
        allowCredentials: [{ id: b64urlToBytes(bio.credentialId), type: 'public-key' }],
        userVerification: 'required',
        timeout: 60000,
        extensions: { prf: { eval: { first: b64ToBytes(bio.prfSalt) } } }
      }
    }).then(function (assertion) {
      var prf = readPrfOutput(assertion);
      if (!prf) throw new Error('PRF_UNAVAILABLE');
      return deriveBioKey(prf, b64ToBytes(bio.hkdfSalt));
    }).then(function (key) {
      return crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64ToBytes(bio.iv), additionalData: TE.encode(BIO_AAD) },
        key,
        b64ToBytes(bio.ct)
      );
    }).then(function (rawBuffer) {
      var raw = new Uint8Array(rawBuffer);
      return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']).then(function (dek) {
        return decryptJSON(dek, state.envelope.data, DATA_AAD).then(function (payload) {
          state.vaultKey = dek;
          state.rawKey = raw;
          state.payload = normalizePayload(payload);
          state.recoveryUnlocked = false;
          enterApp();
          toast('Unlocked with ' + (bio.label || 'biometrics'));
        });
      });
    }).catch(function (err) {
      if (err && (err.name === 'NotAllowedError' || err.name === 'AbortError')) {
        authError('');
      } else {
        console.error(err);
        authError('Biometric unlock failed. Use your master password, then set it up again in Settings.');
      }
    }).then(function () {
      if (btn) { btn.disabled = false; btn.classList.remove('busy'); }
    });
  }

  function bioErrorMessage(err) {
    var code = err && err.message;
    if (code === 'NOT_UNLOCKED') return 'Unlock the vault with your master password first.';
    if (code === 'CANCELLED') return 'Biometric setup was cancelled.';
    if (code === 'PRF_UNSUPPORTED') return 'This authenticator does not support the PRF extension, so KeyVault cannot use it. Your master password still works.';
    if (code === 'NO_PLATFORM_AUTH') return 'No Windows Hello, Touch ID, or fingerprint reader is available here. Biometric unlock needs HTTPS (or localhost) and a built-in authenticator.';
    if (code === 'INSECURE') return 'Biometric unlock needs HTTPS or localhost.';
    return 'Biometric setup failed' + (err && err.message ? ': ' + err.message : '.');
  }

  function updateBioLockUI() {
    var wrap = $('#bioWrap');
    if (!wrap) return;
    var show = state.mode === 'unlock' && !state.fatal && !!state.bio && state.bioAvailable;
    wrap.hidden = !show;
    if (!show) return;
    var label = state.bio && state.bio.label ? state.bio.label : bioLabel();
    var span = $('#bioUnlockLabel');
    if (span) span.textContent = 'Unlock with ' + label;
    var btn = $('#bioUnlockBtn');
    if (btn) btn.setAttribute('aria-label', 'Unlock vault with ' + label);
  }

  /* ---------------------------------------------------------
     Settings & payload normalisation
     --------------------------------------------------------- */
  function defaultGenerator() {
    return { length: 20, upper: true, lower: true, digits: true, symbols: true, avoidAmbiguous: true };
  }

  function defaultSettings() {
    return {
      autoLockSeconds: 300,
      lockOnHide: false,
      clipboardClearSeconds: 30,
      reminderDays: 7,
      generator: defaultGenerator()
    };
  }

  function normalizeSettings(raw) {
    var d = defaultSettings();
    raw = raw || {};
    var out = Object.assign({}, d, raw);
    out.generator = Object.assign({}, d.generator, raw.generator || {});
    out.generator.length = clampNum(parseInt(out.generator.length, 10) || 20, 8, 64);
    ['upper', 'lower', 'digits', 'symbols', 'avoidAmbiguous'].forEach(function (k) {
      out.generator[k] = !!out.generator[k];
    });
    if (!out.generator.upper && !out.generator.lower && !out.generator.digits && !out.generator.symbols) {
      out.generator.lower = true;
    }
    var legacyMinutes = Number(raw.autoLockMinutes);
    var lockSeconds;
    if (raw.autoLockSeconds === undefined || raw.autoLockSeconds === null || raw.autoLockSeconds === '') {
      lockSeconds = isFinite(legacyMinutes) && legacyMinutes > 0 ? legacyMinutes * 60 : (legacyMinutes === 0 ? 0 : 300);
    } else {
      lockSeconds = Number(raw.autoLockSeconds);
    }
    if (!isFinite(lockSeconds) || lockSeconds < 0) lockSeconds = 300;
    out.autoLockSeconds = lockSeconds === 0 ? 0 : clampNum(Math.round(lockSeconds), 5, 86400);
    delete out.autoLockMinutes;
    var clipRaw = raw.clipboardClearSeconds;
    var clipSeconds = clipRaw === undefined || clipRaw === null || clipRaw === '' ? 30 : Number(clipRaw);
    if (!isFinite(clipSeconds) || clipSeconds < 0) clipSeconds = 30;
    out.clipboardClearSeconds = clipSeconds === 0 ? 0 : clampNum(Math.round(clipSeconds), 5, 86400);
    out.reminderDays = [0, 1, 3, 7, 14, 30].indexOf(Number(out.reminderDays)) >= 0 ? Number(out.reminderDays) : 7;
    out.lockOnHide = !!out.lockOnHide;
    return out;
  }

  function normalizeItem(raw) {
    if (!raw || typeof raw !== 'object') return null;
    var type = TYPES[raw.type] ? raw.type : 'login';
    var fields = {};
    Object.keys(raw.fields || {}).forEach(function (k) { fields[k] = asString(raw.fields[k]); });
    if (type === 'login') {
      fields.username = asString(fields.username);
      fields.password = asString(fields.password);
      fields.url = asString(fields.url);
    } else if (type === 'card') {
      fields.holder = asString(fields.holder);
      fields.number = asString(fields.number);
      fields.expiry = asString(fields.expiry);
      fields.cvc = asString(fields.cvc);
    }
    var custom = Array.isArray(raw.custom) ? raw.custom.filter(function (c) { return c && typeof c === 'object'; }).map(function (c) {
      return { id: asString(c.id) || uid(), label: asString(c.label), value: asString(c.value) };
    }) : [];
    return {
      id: asString(raw.id) || uid(),
      type: type,
      title: asString(raw.title),
      favorite: !!raw.favorite,
      categoryId: raw.categoryId ? asString(raw.categoryId) : null,
      fields: fields,
      notes: asString(raw.notes),
      custom: custom,
      createdAt: asString(raw.createdAt) || nowISO(),
      updatedAt: asString(raw.updatedAt) || asString(raw.createdAt) || nowISO(),
      deletedAt: raw.deletedAt ? asString(raw.deletedAt) : null
    };
  }

  function normalizePayload(raw) {
    raw = raw || {};
    var categories = Array.isArray(raw.categories) ? raw.categories.filter(function (c) {
      return c && typeof c === 'object' && asString(c.name);
    }).map(function (c) {
      return { id: asString(c.id) || uid(), name: asString(c.name).slice(0, 80), createdAt: asString(c.createdAt) || nowISO() };
    }) : [];
    var ids = {};
    categories.forEach(function (c) { ids[c.id] = true; });
    var items = Array.isArray(raw.items) ? raw.items.map(normalizeItem).filter(Boolean) : [];
    items.forEach(function (it) {
      if (it.categoryId && !ids[it.categoryId]) it.categoryId = null;
    });
    return {
      schema: SCHEMA_VERSION,
      settings: normalizeSettings(raw.settings),
      categories: categories,
      items: items
    };
  }

  function normalizeMeta(raw) {
    raw = raw || {};
    return {
      lastExportAt: typeof raw.lastExportAt === 'string' ? raw.lastExportAt : null,
      changeCount: isFinite(raw.changeCount) ? Math.max(0, Number(raw.changeCount)) : 0,
      lastSaveAt: typeof raw.lastSaveAt === 'string' ? raw.lastSaveAt : null,
      rev: isFinite(raw.rev) ? Math.max(0, Number(raw.rev)) : 0
    };
  }

  function settings() {
    return state.payload ? state.payload.settings : defaultSettings();
  }

  function findItem(id) {
    if (!state.payload) return null;
    for (var i = 0; i < state.payload.items.length; i++) {
      if (state.payload.items[i].id === id) return state.payload.items[i];
    }
    return null;
  }

  function findCategory(id) {
    if (!state.payload || !id) return null;
    for (var i = 0; i < state.payload.categories.length; i++) {
      if (state.payload.categories[i].id === id) return state.payload.categories[i];
    }
    return null;
  }

  function categoryName(id) {
    var c = findCategory(id);
    return c ? c.name : 'Uncategorized';
  }

  /* ---------------------------------------------------------
     Toasts & clipboard
     --------------------------------------------------------- */
  function toast(message, opts) {
    opts = opts || {};
    var host = $('#toastHost');
    if (!host) return;
    var el = h('div', { class: 'toast' + (opts.error ? ' error' : '') + (opts.actionLabel ? ' has-action' : '') },
      icon(opts.error ? 'alert' : (opts.icon || 'check')),
      h('span', { class: 'toast-text' }, message)
    );
    if (opts.actionLabel) {
      var actionBtn = h('button', { class: 'link', type: 'button' }, opts.actionLabel);
      actionBtn.addEventListener('click', function () {
        el.remove();
        if (opts.onAction) opts.onAction();
      });
      el.appendChild(actionBtn);
    }
    host.appendChild(el);
    var life = opts.duration || (opts.actionLabel ? 6000 : 2800);
    setTimeout(function () {
      el.classList.add('out');
      setTimeout(function () { if (el.parentNode) el.remove(); }, 220);
    }, life);
  }

  function copyText(text, label) {
    if (!text) { toast('Nothing to copy', { error: true }); return; }
    var done = function () {
      var clear = settings().clipboardClearSeconds;
      var note = clear ? ' · clears in ' + humanDuration(clear) : '';
      toast((label || 'Copied') + note);
      scheduleClipboardClear(text, clear);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text, done); });
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, done) {
    try {
      var ta = document.createElement('textarea');
      ta.className = 'clipboard-helper';
      ta.value = text;
      ta.setAttribute('readonly', '');
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand('copy');
      ta.remove();
      if (ok) done(); else toast('Copy failed — select the text manually', { error: true });
    } catch (e) {
      toast('Copy failed — select the text manually', { error: true });
    }
  }

  function overwriteClipboard() {
    var canFallback = document.hasFocus();
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText('').then(function () { return true; }).catch(function () {
        return canFallback ? fallbackClipboardClear() : false;
      });
    }
    return Promise.resolve(canFallback ? fallbackClipboardClear() : false);
  }

  function fallbackClipboardClear() {
    var previous = document.activeElement;
    try {
      var ta = document.createElement('textarea');
      ta.className = 'clipboard-helper';
      ta.value = '';
      ta.setAttribute('readonly', '');
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand('copy');
      ta.remove();
      if (previous && previous !== document.body && typeof previous.focus === 'function') {
        try { previous.focus({ preventScroll: true }); } catch (e) { try { previous.focus(); } catch (e2) { /* ignore */ } }
      }
      return ok;
    } catch (e) {
      return false;
    }
  }

  function attemptClipboardClear() {
    if (!clipboardValue) { clipboardPendingClear = false; return; }
    var hadFocus = document.hasFocus();
    overwriteClipboard().then(function (ok) {
      if (ok) {
        clipboardValue = null;
        clipboardPendingClear = false;
        toast('Clipboard cleared');
      } else if (clipboardValue) {
        clipboardPendingClear = true;
        if (hadFocus && !clipboardClearWarned) {
          clipboardClearWarned = true;
          toast('Your browser blocked automatic clipboard clearing. Clear it manually when you can.', { error: true, duration: 7000 });
        }
      }
    });
  }

  function retryClipboardClear() {
    if (clipboardPendingClear && clipboardValue && document.hasFocus()) {
      attemptClipboardClear();
    }
  }

  function scheduleClipboardClear(text, seconds) {
    if (!seconds) {
      if (clipboardTimer) { clearTimeout(clipboardTimer); clipboardTimer = null; }
      clipboardValue = null;
      clipboardPendingClear = false;
      return;
    }
    if (clipboardTimer) clearTimeout(clipboardTimer);
    clipboardValue = text;
    clipboardPendingClear = false;
    clipboardTimer = setTimeout(function () {
      clipboardTimer = null;
      attemptClipboardClear();
    }, seconds * 1000);
  }

  /* ---------------------------------------------------------
     Theme
     --------------------------------------------------------- */
  function themePref() {
    try { return localStorage.getItem(THEME_KEY) || 'system'; } catch (e) { return 'system'; }
  }

  function applyTheme(pref) {
    var dark = pref === 'dark' || (pref === 'system' && !(window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches));
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
    var meta = $('#themeColor');
    if (meta) meta.setAttribute('content', dark ? '#0d1015' : '#f5f6f8');
    var btn = $('#themeBtn');
    if (btn) {
      btn.replaceChildren(icon(dark ? 'sun' : 'moon'));
      btn.setAttribute('title', dark ? 'Switch to light theme' : 'Switch to dark theme');
      btn.setAttribute('aria-label', dark ? 'Switch to light theme' : 'Switch to dark theme');
    }
    $$('.theme-seg button').forEach(function (b) {
      b.setAttribute('aria-pressed', String(b.dataset.theme === pref));
    });
  }

  function setThemePref(pref) {
    try { localStorage.setItem(THEME_KEY, pref); } catch (e) { /* ignore */ }
    applyTheme(pref);
  }

  function toggleTheme() {
    var current = document.documentElement.getAttribute('data-theme');
    setThemePref(current === 'dark' ? 'light' : 'dark');
  }

  /* ---------------------------------------------------------
     Boot + lock screen
     --------------------------------------------------------- */
  function boot() {
    applyTheme(themePref());
    wireUI();

    if (!window.crypto || !crypto.subtle) {
      showFatal('This browser cannot encrypt data here. Open KeyVault over HTTPS (or localhost) in a current browser.');
      return;
    }

    var load = Promise.resolve();
    if (!('indexedDB' in window)) {
      load = Promise.reject(new Error('IndexedDB unavailable'));
    } else {
      load = idbGet(RECORD_KEY).then(function (rec) {
        if (rec && rec.envelope) {
          if (!validateEnvelope(rec.envelope)) {
            throw new Error('BAD_RECORD');
          }
          state.envelope = rec.envelope;
          state.meta = normalizeMeta(rec.meta);
          state.bio = normalizeBio(rec.bio);
        }
      });
    }

    load.then(function () {
      return platformAuthAvailable().then(function (available) {
        state.bioAvailable = available;
      });
    }).then(function () {
      hideBoot();
      showLock(state.envelope ? 'unlock' : 'create');
      registerServiceWorker();
    }).catch(function (err) {
      console.error(err);
      hideBoot();
      if (err && err.message === 'BAD_RECORD') {
        state.envelope = null;
        showLock('create');
        authError('The stored vault could not be read. Restore a backup file, or delete the broken record.');
      } else {
        showFatal('This browser blocked local storage, so a vault cannot be kept here. Private browsing or a storage-blocking setting may be the cause.');
      }
    });
  }

  function showFatal(message) {
    state.fatal = message;
    hideBoot();
    showLock('unlock');
    authError(message);
    $('#authForm').hidden = true;
    $('#createNote').hidden = true;
    $('#restoreBtn').hidden = true;
    $('#lockDownloadBtn').hidden = true;
    $('#forgetBtn').hidden = !state.envelope;
  }

  function hideBoot() {
    var b = $('#boot');
    if (b) b.hidden = true;
  }

  function showLock(mode, reason) {
    state.mode = mode;
    state.locked = true;
    document.body.classList.remove('detail-open', 'sidebar-open');
    toggleSidebar(false);
    $('#app').hidden = true;
    $('#lockScreen').hidden = false;

    var creating = mode === 'create';
    $('#authPwLabel').textContent = 'Master password';
    $('#authPw').setAttribute('autocomplete', creating ? 'new-password' : 'current-password');
    $('#confirmWrap').hidden = !creating;
    $('#hintWrap').hidden = !creating;
    $('#meterWrap').hidden = !creating;
    $('#createNote').hidden = !creating;
    $('#authSubmit').textContent = creating ? 'Create vault' : 'Unlock';
    $('#forgetBtn').hidden = creating || !state.envelope;
    $('#lockDownloadBtn').hidden = creating || !state.envelope;
    $('#recoveryBtn').hidden = creating || !state.envelope || !state.envelope.recovery;

    $('#lockSub').textContent = creating
      ? 'Create a master password for your new vault.'
      : (reason || 'Your private, offline password vault.');

    $('#authForm').reset();
    var pwField = $('#authPw');
    if (pwField) pwField.type = 'password';
    var pwToggle = $('#authPwToggle');
    if (pwToggle) {
      pwToggle.replaceChildren(icon('eye'));
      pwToggle.setAttribute('aria-label', 'Show password');
      pwToggle.setAttribute('title', 'Show password');
    }
    authError('');
    $('#hintText').hidden = true;
    $('#hintText').textContent = '';
    $('#hintBtn').hidden = !(!creating && state.envelope && state.envelope.hint);
    $('#hintBtn').textContent = 'Show password hint';
    setMeter(0, 'Strength');
    renderLockBackup();
    updateBioLockUI();
    syncAuthSubmitState();

    setTimeout(function () {
      var el = $('#authPw');
      if (el && !el.hidden) el.focus();
    }, 40);
  }

  function syncAuthSubmitState() {
    var btn = $('#authSubmit');
    if (!btn) return;
    btn.disabled = !!state.fatal;
  }

  function authError(message) {
    var el = $('#authMsg');
    if (!el) return;
    if (!message) { el.hidden = true; el.textContent = ''; return; }
    el.textContent = message;
    el.hidden = false;
  }

  function setAuthBusy(busy, label) {
    var btn = $('#authSubmit');
    if (!btn) return;
    if (busy) {
      btn.dataset.idle = btn.textContent;
      btn.textContent = label || 'Working…';
      btn.disabled = true;
    } else {
      if (btn.dataset.idle) btn.textContent = btn.dataset.idle;
      delete btn.dataset.idle;
      btn.disabled = !!state.fatal;
    }
  }

  function setMeter(level, label) {
    var bar = $('#meterBar');
    var lab = $('#meterLabel');
    if (!bar || !lab) return;
    bar.className = 'meter-bar lvl-' + level;
    lab.textContent = label;
  }

  function passwordScore(pw) {
    if (!pw) return { level: 0, label: 'Strength' };
    var pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/[0-9]/.test(pw)) pool += 10;
    if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
    var bits = pw.length * Math.log2(Math.max(pool, 1));
    if (pw.length < MIN_MASTER_LENGTH) bits = Math.min(bits, 35);
    var level = bits < 30 ? 1 : bits < 45 ? 2 : bits < 60 ? 3 : bits < 80 ? 4 : 5;
    var label = ['Strength', 'Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'][level];
    return { level: level, label: label };
  }

  function updateAuthMeter() {
    if (state.mode !== 'create') return;
    var pw = $('#authPw').value;
    var s = passwordScore(pw);
    setMeter(s.level, s.label);
  }

  function onAuthSubmit(e) {
    e.preventDefault();
    if (state.fatal) return;
    var pw = $('#authPw').value;
    if (!pw) { authError('Enter your master password.'); return; }

    if (state.mode === 'create') {
      if (pw.length < MIN_MASTER_LENGTH) {
        authError('Use at least ' + MIN_MASTER_LENGTH + ' characters. A long passphrase is easiest to remember and hardest to guess.');
        return;
      }
      if (pw !== $('#authPw2').value) { authError('The two passwords do not match.'); return; }
      authError('');
      setAuthBusy(true, 'Creating vault…');
      var payload = { schema: SCHEMA_VERSION, settings: defaultSettings(), categories: [], items: [] };
      makeEnvelope(pw, $('#authHint').value.trim(), payload).then(function (made) {
        state.envelope = made.envelope;
        state.vaultKey = made.dek;
        state.rawKey = made.rawKey;
        state.payload = payload;
        state.meta = { lastExportAt: null, changeCount: 0, lastSaveAt: nowISO(), rev: 1 };
        return idbPut(RECORD_KEY, { envelope: state.envelope, meta: state.meta });
      }).then(function () {
        setAuthBusy(false);
        enterApp();
        toast('Vault created. Download your first backup when you can.');
      }).catch(function (err) {
        console.error(err);
        setAuthBusy(false);
        authError('Could not create the vault in this browser. ' + (err && err.message ? err.message : ''));
      });
      return;
    }

    authError('');
    setAuthBusy(true, 'Unlocking…');
    unlockEnvelope(state.envelope, pw).then(function (res) {
      state.vaultKey = res.dek;
      state.rawKey = res.rawKey;
      state.payload = normalizePayload(res.payload);
      state.recoveryUnlocked = false;
      setAuthBusy(false);
      $('#authPw').value = '';
      enterApp();
    }).catch(function (err) {
      setAuthBusy(false);
      if (err && err.message === 'WRONG_PASSWORD') {
        authError('That password does not match this vault.');
        $('#authPw').value = '';
        $('#authPw').focus();
      } else {
        authError('The vault could not be opened. The stored data may be damaged.');
      }
    });
  }

  function enterApp() {
    state.locked = false;
    $('#lockScreen').hidden = true;
    $('#app').hidden = false;
    document.title = 'KeyVault';
    state.ui.selectedId = null;
    state.ui.query = '';
    $('#searchInput').value = '';
    renderAll();
    if (IS_MOBILE_MQ.matches) document.body.classList.remove('detail-open');
    bumpActivity();
    setTimeout(function () {
      if (window.innerWidth > 760) {
        var s = $('#searchInput');
        if (s) s.blur();
      }
    }, 10);
  }

  function lockVault(reason) {
    if (state.locked || !state.payload) return Promise.resolve();
    return flushSave().then(function () {
      clearTimeout(idleTimer);
      idleTimer = null;
      if (state.rawKey) { state.rawKey.fill(0); }
      state.rawKey = null;
      state.vaultKey = null;
      state.payload = null;
      state.conflict = false;
      state.ui.selectedId = null;
      state.dismissed = {};
      $('#detailPane').replaceChildren();
      $('#list').replaceChildren();
      $('#viewList').replaceChildren();
      $('#catList').replaceChildren();
      $('#banners').replaceChildren();
      $('#banners').hidden = true;
      showLock('unlock', reason);
      document.title = 'KeyVault — locked';
      return true;
    });
  }

  function renderLockBackup() {
    var el = $('#lockBackup');
    if (!el) return;
    if (!state.envelope || state.mode === 'create') { el.hidden = true; return; }
    var meta = state.meta;
    var text;
    if (!meta.lastExportAt) {
      text = 'No backup has been downloaded yet.';
    } else {
      text = 'Last backup ' + timeAgo(meta.lastExportAt);
      if (meta.changeCount) text += ' · ' + meta.changeCount + ' ' + plural(meta.changeCount, 'change') + ' since';
    }
    el.textContent = text;
    el.hidden = false;
  }
  /* ---------------------------------------------------------
     Rendering — sidebar
     --------------------------------------------------------- */
  function renderAll() {
    if (!state.payload) return;
    renderSidebar();
    renderList();
    renderDetail();
    renderBackupChip();
    renderBanners();
  }

  function renderSidebar() {
    var viewHost = $('#viewList');
    var catHost = $('#catList');
    if (!viewHost || !catHost || !state.payload) return;
    viewHost.replaceChildren();
    catHost.replaceChildren();

    var live = state.payload.items.filter(function (i) { return !i.deletedAt; });
    var counts = {
      all: live.length,
      favorites: live.filter(function (i) { return i.favorite; }).length,
      trash: state.payload.items.length - live.length,
      uncategorized: live.filter(function (i) { return !i.categoryId || !findCategory(i.categoryId); }).length
    };

    ['all', 'favorites', 'trash'].forEach(function (key) {
      if (key === 'trash' && counts.trash === 0 && state.ui.view !== 'trash') return;
      viewHost.appendChild(navRow({
        icon: VIEWS[key].icon,
        label: VIEWS[key].label,
        count: counts[key],
        active: state.ui.view === key,
        onClick: function () { setView(key); }
      }));
    });

    state.payload.categories.forEach(function (cat) {
      var count = live.filter(function (i) { return i.categoryId === cat.id; }).length;
      var active = state.ui.view === 'category' && state.ui.categoryId === cat.id;
      var row = h('div', { class: 'cat-row' + (active ? ' active' : '') });
      row.appendChild(navRow({
        icon: 'folder',
        label: cat.name,
        count: count,
        active: active,
        noBg: true,
        onClick: function () { setView('category', cat.id); }
      }));
      var more = h('button', {
        class: 'icon-btn cat-more', type: 'button',
        'aria-label': 'Category options: ' + cat.name,
        title: 'Category options'
      }, icon('more'));
      more.addEventListener('click', function () { openCategoryModal(cat); });
      row.appendChild(more);
      catHost.appendChild(row);
    });

    if (counts.uncategorized > 0) {
      catHost.appendChild(navRow({
        icon: 'folder',
        label: 'Uncategorized',
        count: counts.uncategorized,
        active: state.ui.view === 'uncategorized',
        onClick: function () { setView('uncategorized'); }
      }));
    }

    if (!state.payload.categories.length && counts.uncategorized === 0) {
      catHost.appendChild(h('p', { class: 'side-empty' }, 'No categories yet.'));
    }
  }

  function navRow(opts) {
    var btn = h('button', {
      class: 'nav-item' + (opts.active ? ' active' : ''),
      type: 'button',
      'aria-current': opts.active ? 'page' : null,
      onclick: opts.onClick
    }, icon(opts.icon), h('span', { class: 'label' }, opts.label));
    if (typeof opts.count === 'number' && opts.count > 0) {
      btn.appendChild(h('span', { class: 'count' }, String(opts.count)));
    }
    return btn;
  }

  function setView(view, categoryId) {
    state.ui.view = view;
    state.ui.categoryId = categoryId || null;
    state.ui.selectedId = null;
    toggleSidebar(false);
    renderSidebar();
    renderList();
    renderDetail();
  }

  function viewTitle() {
    if (state.ui.view === 'category') return categoryName(state.ui.categoryId);
    return (VIEWS[state.ui.view] || VIEWS.all).label;
  }

  function currentItems() {
    if (!state.payload) return [];
    var all = state.payload.items;
    var view = state.ui.view;
    var items;
    if (view === 'trash') {
      items = all.filter(function (i) { return !!i.deletedAt; });
    } else {
      items = all.filter(function (i) { return !i.deletedAt; });
      if (view === 'favorites') items = items.filter(function (i) { return i.favorite; });
      else if (view === 'category') items = items.filter(function (i) { return i.categoryId === state.ui.categoryId; });
      else if (view === 'uncategorized') items = items.filter(function (i) { return !i.categoryId || !findCategory(i.categoryId); });
    }

    var q = state.ui.query.trim().toLowerCase();
    if (q) {
      var terms = q.split(/\s+/).filter(Boolean);
      items = items.filter(function (item) {
        var hay = searchText(item);
        return terms.every(function (t) { return hay.indexOf(t) >= 0; });
      });
    }

    var sort = state.ui.sort;
    items = items.slice();
    if (sort === 'updated') {
      items.sort(function (a, b) { return ts(b.updatedAt) - ts(a.updatedAt); });
    } else if (sort === 'created') {
      items.sort(function (a, b) { return ts(b.createdAt) - ts(a.createdAt); });
    } else if (view === 'trash') {
      items.sort(function (a, b) { return ts(b.deletedAt) - ts(a.deletedAt); });
    } else {
      items.sort(function (a, b) {
        return (a.title || 'Untitled').localeCompare(b.title || 'Untitled', undefined, { sensitivity: 'base', numeric: true });
      });
    }
    return items;
  }

  function searchText(item) {
    var parts = [item.title, item.notes, categoryName(item.categoryId)];
    Object.keys(item.fields || {}).forEach(function (k) {
      if (k === 'password' || k === 'number' || k === 'cvc') return;
      parts.push(item.fields[k]);
    });
    (item.custom || []).forEach(function (c) { parts.push(c.label, c.value); });
    return parts.join(' ').toLowerCase();
  }

  /* ---------------------------------------------------------
     Rendering — item list
     --------------------------------------------------------- */
  function renderList() {
    if (!state.payload) return;
    var listEl = $('#list');
    if (!listEl) return;
    var items = currentItems();
    var view = state.ui.view;

    $('#listTitle').textContent = state.ui.query.trim() ? 'Search' : viewTitle();
    $('#listCount').textContent = String(items.length);
    var sortSel = $('#sortSelect');
    if (sortSel) sortSel.value = state.ui.sort;
    var newBtn = $('#newItemBtn');
    if (newBtn) newBtn.hidden = view === 'trash';

    var scroll = listEl.scrollTop;
    listEl.replaceChildren();

    if (view === 'trash' && items.length) {
      var emptyBtn = h('button', { class: 'btn ghost sm trash-clear', type: 'button' }, icon('trash'), 'Empty trash');
      emptyBtn.addEventListener('click', emptyTrash);
      listEl.appendChild(emptyBtn);
    }

    if (!items.length) {
      listEl.appendChild(listEmptyState(view));
    } else {
      items.forEach(function (item) {
        listEl.appendChild(itemRow(item));
      });
    }
    listEl.scrollTop = scroll;
  }

  function listEmptyState(view) {
    var q = state.ui.query.trim();
    if (q) {
      return h('div', { class: 'empty' },
        h('span', { class: 'empty-ico' }, icon('search')),
        h('h3', {}, 'No matches'),
        h('p', {}, 'Nothing in this view matches “' + q + '”.')
      );
    }
    if (view === 'trash') {
      return h('div', { class: 'empty' },
        h('span', { class: 'empty-ico' }, icon('trash')),
        h('h3', {}, 'Trash is empty'),
        h('p', {}, 'Deleted items wait here until you remove them for good.')
      );
    }
    if (view === 'favorites') {
      return h('div', { class: 'empty' },
        h('span', { class: 'empty-ico' }, icon('star')),
        h('h3', {}, 'No favorites yet'),
        h('p', {}, 'Star an item to keep it close at hand.')
      );
    }
    var newBtn = h('button', { class: 'btn primary sm', type: 'button' }, icon('plus'), 'Add an item');
    newBtn.addEventListener('click', openNewItemModal);
    return h('div', { class: 'empty' },
      h('span', { class: 'empty-ico' }, icon('shield')),
      h('h3', {}, 'Nothing here yet'),
      h('p', {}, 'Add a login, a card, or a secure note. Everything is encrypted before it touches storage.'),
      newBtn
    );
  }

  function itemSubtitle(item) {
    if (item.type === 'login') {
      if (item.fields.username) return item.fields.username;
      if (item.fields.url) return item.fields.url.replace(/^https?:\/\//, '').replace(/\/$/, '');
      return 'Login';
    }
    if (item.type === 'card') {
      var d = digitsOnly(item.fields.number);
      return d ? '•••• ' + d.slice(-4) : 'Card';
    }
    var line = (item.notes || '').split('\n').map(function (s) { return s.trim(); }).filter(Boolean)[0];
    return line ? line.slice(0, 90) : 'Secure note';
  }

  function itemRow(item) {
    var active = state.ui.selectedId === item.id;
    var row = h('div', {
      class: 'row-item' + (active ? ' active' : ''),
      role: 'listitem',
      tabindex: '0',
      'data-id': item.id
    });

    row.appendChild(h('span', { class: 'row-ico' }, icon((TYPES[item.type] || TYPES.login).icon)));
    row.appendChild(h('span', { class: 'row-main' },
      h('span', { class: 'row-title' }, item.title || 'Untitled'),
      h('span', { class: 'row-sub' }, itemSubtitle(item))
    ));

    var tools = h('span', { class: 'row-tools' });

    var copyValue = item.type === 'login' ? item.fields.password : (item.type === 'card' ? item.fields.number : '');
    if (copyValue) {
      var copyBtn = h('button', { class: 'icon-btn', type: 'button', title: 'Copy secret', 'aria-label': 'Copy secret' }, icon('copy'));
      copyBtn.addEventListener('click', function (e) {
        e.stopPropagation();
        copyText(copyValue, item.type === 'card' ? 'Card number' : 'Password');
      });
      tools.appendChild(copyBtn);
    }

    var star = h('button', {
      class: 'icon-btn' + (item.favorite ? ' star-on' : ''),
      type: 'button',
      title: item.favorite ? 'Remove from favorites' : 'Add to favorites',
      'aria-label': item.favorite ? 'Remove from favorites' : 'Add to favorites'
    }, icon('star', item.favorite ? 'filled' : ''));
    star.addEventListener('click', function (e) {
      e.stopPropagation();
      toggleFavorite(item);
    });
    tools.appendChild(star);
    row.appendChild(tools);

    row.addEventListener('click', function () { selectItem(item.id); });
    row.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selectItem(item.id); }
    });
    return row;
  }

  function selectItem(id) {
    state.ui.selectedId = id;
    renderList();
    renderDetail();
    if (IS_MOBILE_MQ.matches) document.body.classList.add('detail-open');
  }

  function closeDetail() {
    state.ui.selectedId = null;
    document.body.classList.remove('detail-open');
    renderList();
    renderDetail();
  }

  function scheduleListRender() {
    clearTimeout(listTimer);
    listTimer = setTimeout(function () { renderList(); }, 180);
  }

  /* ---------------------------------------------------------
     Rendering — detail pane
     --------------------------------------------------------- */
  function renderDetail() {
    var pane = $('#detailPane');
    if (!pane) return;
    pane.replaceChildren();
    if (!state.payload) return;

    var item = state.ui.selectedId ? findItem(state.ui.selectedId) : null;
    if (!item) {
      document.body.classList.remove('detail-open');
      pane.appendChild(emptyDetail());
      return;
    }
    if (state.ui.selectedId) document.body.classList.add('detail-open');
    pane.appendChild(item.deletedAt ? trashDetail(item) : editorDetail(item));
  }

  function emptyDetail() {
    return h('div', { class: 'empty-detail' },
      h('div', { class: 'big-empty' },
        h('span', { class: 'empty-ico' }, icon('shield-check')),
        h('h3', {}, 'Your vault is locked and loaded'),
        h('p', {}, 'Pick something from the list, or add a new login, card or secure note. Everything stays encrypted on this device.')
      )
    );
  }

  function iconBtn(name, label, onClick, btnCls, iconCls) {
    var b = h('button', {
      class: 'icon-btn' + (btnCls ? ' ' + btnCls : ''), type: 'button',
      title: label, 'aria-label': label
    }, icon(name, iconCls));
    if (onClick) b.addEventListener('click', onClick);
    return b;
  }

  function editorDetail(item) {
    var type = TYPES[item.type] || TYPES.login;
    var wrap = h('div', { class: 'detail-inner' });

    var head = h('div', { class: 'detail-head' });
    head.appendChild(iconBtn('chevron-left', 'Back to list', closeDetail, 'only-narrow'));
    head.appendChild(h('span', { class: 'type-chip' }, icon(type.icon), type.label));
    head.appendChild(h('span', { class: 'spacer' }));

    var star = iconBtn('star', item.favorite ? 'Remove from favorites' : 'Add to favorites', function () {
      toggleFavorite(item);
    }, '', item.favorite ? 'filled' : '');
    head.appendChild(star);
    head.appendChild(iconBtn('trash', 'Move to trash', function () { moveToTrash(item); }));
    wrap.appendChild(head);

    var title = h('input', {
      class: 'title-input', type: 'text', placeholder: 'Untitled', autocomplete: 'off',
      spellcheck: 'false', 'aria-label': 'Item title'
    });
    title.value = item.title;
    title.addEventListener('input', function () {
      item.title = title.value;
      touch(item);
      scheduleListRender();
    });
    wrap.appendChild(title);

    var meta = h('div', { class: 'detail-meta' });
    var catSel = h('select', { class: 'select', 'aria-label': 'Category' });
    catSel.appendChild(h('option', { value: '' }, 'Uncategorized'));
    state.payload.categories.forEach(function (c) {
      catSel.appendChild(h('option', { value: c.id }, c.name));
    });
    catSel.value = item.categoryId && findCategory(item.categoryId) ? item.categoryId : '';
    catSel.addEventListener('change', function () {
      item.categoryId = catSel.value || null;
      touch(item);
      renderSidebar();
      renderList();
    });
    meta.appendChild(catSel);
    wrap.appendChild(meta);

    type.fields.forEach(function (def) {
      wrap.appendChild(fieldBlock(item, def));
    });

    if (item.type === 'note') {
      wrap.appendChild(notesBlock(item));
    } else {
      wrap.appendChild(notesBlock(item));
    }

    wrap.appendChild(customFieldsSection(item));
    wrap.appendChild(detailFoot(item));
    return wrap;
  }

  function fieldBlock(item, def) {
    var block = h('div', { class: 'field-block' });
    var inputId = 'field-' + item.id + '-' + def.key;
    var label = h('label', { class: 'field-label', for: inputId }, def.label);
    block.appendChild(label);

    var line = h('div', { class: 'value-line' });
    var input = h('input', {
      id: inputId,
      type: def.secret ? 'password' : 'text',
      class: def.mono ? 'mono' : '',
      autocomplete: def.autocomplete || 'off',
      spellcheck: 'false',
      placeholder: def.placeholder || ''
    });
    input.value = asString(item.fields[def.key]);
    input.addEventListener('input', function () {
      item.fields[def.key] = input.value;
      touch(item);
    });
    line.appendChild(input);

    if (def.secret) {
      var reveal = iconBtn('eye', 'Show ' + def.label, function () {
        var hidden = input.type === 'password';
        input.type = hidden ? 'text' : 'password';
        reveal.replaceChildren(icon(hidden ? 'eye-off' : 'eye'));
        reveal.setAttribute('aria-label', (hidden ? 'Hide ' : 'Show ') + def.label);
        reveal.setAttribute('title', (hidden ? 'Hide ' : 'Show ') + def.label);
      });
      line.appendChild(reveal);
    }
    if (def.copy) {
      line.appendChild(iconBtn('copy', 'Copy ' + def.label, function () {
        copyText(item.fields[def.key], def.label);
      }));
    }
    if (def.gen) {
      line.appendChild(iconBtn('refresh', 'Generate password', function () {
        openGenerator(function (pw) {
          item.fields[def.key] = pw;
          touch(item);
          renderDetail();
        });
      }));
    }
    if (def.open) {
      line.appendChild(iconBtn('external', 'Open website', function () {
        openExternal(item.fields[def.key]);
      }));
    }
    block.appendChild(line);
    return block;
  }

  function notesBlock(item) {
    var block = h('div', { class: 'field-block' });
    var inputId = 'notes-' + item.id;
    block.appendChild(h('label', { class: 'field-label', for: inputId }, item.type === 'note' ? 'Note' : 'Notes'));
    var ta = h('textarea', {
      id: inputId, class: 'textarea notes-area', spellcheck: 'true',
      placeholder: item.type === 'note' ? 'Write your secure note…' : 'Anything worth remembering…'
    });
    ta.value = item.notes || '';
    ta.addEventListener('input', function () {
      item.notes = ta.value;
      touch(item);
    });
    block.appendChild(ta);
    return block;
  }

  function customFieldsSection(item) {
    var section = h('div', { class: 'custom-section' });
    var addBtn = h('button', { class: 'link', type: 'button' }, '+ Add field');
    addBtn.addEventListener('click', function () {
      item.custom.push({ id: uid(), label: '', value: '' });
      touch(item);
      renderDetail();
    });
    section.appendChild(h('div', { class: 'section-title' }, h('span', {}, 'Custom fields'), addBtn));

    if (!item.custom.length) {
      section.appendChild(h('p', { class: 'faint small-note' }, 'Add extra fields like a PIN, recovery codes, or account numbers.'));
    } else {
      item.custom.forEach(function (cf) {
        section.appendChild(customFieldRow(item, cf));
      });
    }
    return section;
  }

  function customFieldRow(item, cf) {
    var row = h('div', { class: 'custom-row' });
    var label = h('input', {
      class: 'input c-label', type: 'text', placeholder: 'Label',
      'aria-label': 'Custom field label', autocomplete: 'off', spellcheck: 'false'
    });
    label.value = cf.label;
    label.addEventListener('input', function () { cf.label = label.value; touch(item); });

    var valueInput = h('input', {
      class: 'input', type: 'text', placeholder: 'Value',
      'aria-label': 'Custom field value', autocomplete: 'off', spellcheck: 'false'
    });
    valueInput.value = cf.value;
    valueInput.addEventListener('input', function () { cf.value = valueInput.value; touch(item); });

    var copyBtn = iconBtn('copy', 'Copy value', function () { copyText(cf.value, cf.label || 'Value'); });
    var delBtn = iconBtn('trash', 'Remove field', function () {
      item.custom = item.custom.filter(function (x) { return x.id !== cf.id; });
      touch(item);
      renderDetail();
    });

    row.append(label, h('div', { class: 'c-value' }, valueInput), copyBtn, delBtn);
    return row;
  }

  function detailFoot(item) {
    return h('div', { class: 'detail-foot' },
      h('span', {}, 'Created ' + fmtDate(item.createdAt)),
      h('span', {}, 'Updated ' + timeAgo(item.updatedAt)),
      h('div', { class: 'danger-zone' },
        h('button', {
          class: 'btn ghost sm danger-text', type: 'button',
          onclick: function () { moveToTrash(item); }
        }, icon('trash'), 'Move to trash')
      )
    );
  }

  function trashDetail(item) {
    var type = TYPES[item.type] || TYPES.login;
    var wrap = h('div', { class: 'detail-inner' });
    var head = h('div', { class: 'detail-head' });
    head.appendChild(iconBtn('chevron-left', 'Back to list', closeDetail, 'only-narrow'));
    head.appendChild(h('span', { class: 'type-chip' }, icon(type.icon), type.label));
    head.appendChild(h('span', { class: 'spacer' }));
    head.appendChild(iconBtn('restore', 'Restore item', function () { restoreItem(item); }));
    wrap.appendChild(head);

    wrap.appendChild(h('h2', { class: 'trash-title' }, item.title || 'Untitled'));
    wrap.appendChild(h('div', { class: 'notice' }, icon('alert'),
      h('p', {}, 'This item is in the trash. It will stay here until you restore it or delete it permanently.')));

    var fields = h('div', { class: 'trash-fields' });
    type.fields.forEach(function (def) {
      if (!item.fields[def.key]) return;
      fields.appendChild(readonlyBlock(def.label, item.fields[def.key], def.secret, def.mono));
    });
    (item.custom || []).forEach(function (cf) {
      if (cf.label || cf.value) fields.appendChild(readonlyBlock(cf.label || 'Field', cf.value, false, false));
    });
    if (item.notes) fields.appendChild(readonlyBlock(item.type === 'note' ? 'Note' : 'Notes', item.notes, false, false, true));
    wrap.appendChild(fields);

    wrap.appendChild(h('div', { class: 'detail-foot' },
      h('span', {}, 'Deleted ' + fmtDate(item.deletedAt)),
      h('div', { class: 'danger-zone' },
        h('button', {
          class: 'btn sm', type: 'button',
          onclick: function () { restoreItem(item); }
        }, icon('restore'), 'Restore'),
        h('button', {
          class: 'btn danger sm', type: 'button',
          onclick: function () { deleteForever(item); }
        }, icon('trash'), 'Delete permanently')
      )
    ));
    return wrap;
  }

  function readonlyBlock(label, value, secret, mono, multiline) {
    var block = h('div', { class: 'field-block' });
    block.appendChild(h('div', { class: 'field-label' }, label));
    if (secret) {
      var line = h('div', { class: 'value-line readonly' });
      var text = h('span', { class: 'value-text mono' }, '••••••••••••');
      line.appendChild(text);
      var shown = false;
      line.appendChild(iconBtn('eye', 'Show ' + label, function () {
        shown = !shown;
        text.textContent = shown ? value : '••••••••••••';
      }));
      line.appendChild(iconBtn('copy', 'Copy ' + label, function () { copyText(value, label); }));
      block.appendChild(line);
    } else {
      var line2 = h('div', { class: 'value-line readonly' });
      line2.appendChild(h('span', {
        class: 'value-text' + (mono ? ' mono' : '') + (multiline ? ' prewrap' : '')
      }, value));
      block.appendChild(line2);
    }
    return block;
  }

  /* ---------------------------------------------------------
     Backups UI
     --------------------------------------------------------- */
  function backupState() {
    if (!state.meta.lastExportAt) return 'none';
    if (state.meta.changeCount > 0) return 'dirty';
    return 'ok';
  }

  function renderBackupChip() {
    var chip = $('#backupChip');
    if (!chip) return;
    var s = backupState();
    var text;
    if (s === 'none') text = 'No backup';
    else if (s === 'dirty') text = state.meta.changeCount + ' ' + plural(state.meta.changeCount, 'change') + ' to back up';
    else text = 'Backed up';
    chip.dataset.state = s;
    var label = $('.backup-text', chip);
    if (label) label.textContent = text;
    chip.title = s === 'none'
      ? 'No backup downloaded yet — open to download one'
      : (state.meta.lastExportAt ? 'Last backup ' + timeAgo(state.meta.lastExportAt) : 'Backup status');
  }

  function reminderInfo() {
    if (!state.payload) return null;
    var s = state.payload.settings;
    if (!s.reminderDays) return null;
    if (!state.meta.lastExportAt) {
      return {
        key: 'never',
        kind: 'danger',
        icon: 'alert',
        title: 'No backup yet.',
        text: 'This vault exists only in this browser. Download an encrypted copy so clearing site data cannot wipe it out.'
      };
    }
    var days = (Date.now() - ts(state.meta.lastExportAt)) / 86400000;
    if (days >= s.reminderDays && state.meta.changeCount > 0) {
      return {
        key: 'stale:' + state.meta.lastExportAt,
        kind: 'warn',
        icon: 'alert',
        title: 'Backup is ' + Math.floor(days) + ' ' + plural(Math.floor(days), 'day') + ' old.',
        text: 'You have ' + state.meta.changeCount + ' ' + plural(state.meta.changeCount, 'change') + ' since the last download.'
      };
    }
    return null;
  }

  function renderBanners() {
    var host = $('#banners');
    if (!host) return;
    host.replaceChildren();
    if (!state.payload) { host.hidden = true; return; }
    var any = false;

    if (state.recoveryUnlocked) {
      any = true;
      host.appendChild(h('div', { class: 'banner danger' },
        icon('key'),
        h('div', { class: 'banner-text' },
          h('b', {}, 'Set a new master password. '),
          'You unlocked with a recovery key. Choose a new password so you can unlock normally next time.'
        ),
        h('div', { class: 'banner-actions' },
          h('button', { class: 'btn primary sm', type: 'button', onclick: function () { openChangePasswordModal(true); } }, 'Set new password')
        )
      ));
    }

    if (state.conflict) {
      any = true;
      host.appendChild(h('div', { class: 'banner danger' },
        icon('alert'),
        h('div', { class: 'banner-text' },
          h('b', {}, 'Changed in another tab. '),
          'Automatic saving is paused so those edits are not overwritten. Download this tab\'s copy, or reload to use the other version.'
        ),
        h('div', { class: 'banner-actions' },
          h('button', { class: 'btn sm', type: 'button', onclick: downloadConflictCopy }, icon('download'), 'Download mine'),
          h('button', { class: 'btn primary sm', type: 'button', onclick: function () { location.reload(); } }, 'Reload')
        )
      ));
    } else {
      var r = reminderInfo();
      if (r && !state.dismissed[r.key]) {
        any = true;
        var dismiss = h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Dismiss reminder', title: 'Dismiss for now' }, icon('x'));
        dismiss.addEventListener('click', function () { state.dismissed[r.key] = true; renderBanners(); });
        host.appendChild(h('div', { class: 'banner ' + (r.kind === 'danger' ? 'danger' : '') },
          icon(r.icon),
          h('div', { class: 'banner-text' }, h('b', {}, r.title + ' '), r.text),
          h('div', { class: 'banner-actions' },
            h('button', { class: 'btn primary sm', type: 'button', onclick: downloadBackup }, icon('download'), 'Download backup'),
            dismiss
          )
        ));
      }
    }

    host.hidden = !any;
  }

  function toggleSidebar(open) {
    var shouldOpen = arguments.length === 0 ? !document.body.classList.contains('sidebar-open') : !!open;
    document.body.classList.toggle('sidebar-open', shouldOpen);
    var scrim = $('#scrim');
    if (scrim) scrim.hidden = !shouldOpen;
  }
  /* ---------------------------------------------------------
     Saving — encrypt whole payload on every flush
     --------------------------------------------------------- */
  function touch(item) {
    if (item) item.updatedAt = nowISO();
    scheduleSave();
  }

  function scheduleSave() {
    if (state.locked) return;
    pendingBump = true;
    clearTimeout(saveTimer);
    saveTimer = setTimeout(function () { flushSave(); }, 420);
  }

  function flushSave() {
    clearTimeout(saveTimer);
    saveTimer = null;
    if (!pendingBump || state.locked) return Promise.resolve(true);
    pendingBump = false;
    saveChain = saveChain.then(function () {
      return persist(true, false);
    }).catch(function (err) { console.error(err); return false; });
    return saveChain;
  }

  function persist(bump, silent) {
    if (state.locked || !state.payload || !state.vaultKey) return Promise.resolve(false);
    if (state.conflict) return Promise.resolve(false);
    return idbGet(RECORD_KEY).then(function (rec) {
      if (rec && rec.meta && Number(rec.meta.rev || 0) > Number(state.meta.rev || 0)) {
        triggerConflict();
        return false;
      }
      return encryptJSON(state.vaultKey, state.payload, DATA_AAD).then(function (data) {
        state.envelope.data = data;
        state.envelope.updatedAt = nowISO();
        if (bump) state.meta.changeCount = (state.meta.changeCount || 0) + 1;
        state.meta.lastSaveAt = state.envelope.updatedAt;
        state.meta.rev = (state.meta.rev || 0) + 1;
        return idbPut(RECORD_KEY, { envelope: state.envelope, meta: state.meta, bio: rec.bio || null }).then(function () {
          renderBackupChip();
          renderBanners();
          if (!silent) broadcast({ type: 'saved' });
          return true;
        });
      });
    }).catch(function (err) {
      console.error('Save failed', err);
      if (!state.saveWarned) {
        state.saveWarned = true;
        toast('Could not write to this browser\'s storage. Keep a downloaded backup.', { error: true, duration: 7000 });
      }
      return false;
    });
  }

  function triggerConflict() {
    if (state.conflict) return;
    state.conflict = true;
    toast('Another tab changed this vault. Automatic saving is paused.', { error: true, duration: 7000 });
    renderBanners();
  }

  function broadcast(message) {
    try { if (bc) bc.postMessage(message); } catch (e) { /* ignore */ }
  }

  /* ---------------------------------------------------------
     Files
     --------------------------------------------------------- */
  function pad2(n) { return String(n).padStart(2, '0'); }

  function backupFilename(prefix) {
    var d = new Date();
    return 'KeyVault-' + (prefix || 'backup') + '-' + d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' +
      pad2(d.getDate()) + '-' + pad2(d.getHours()) + pad2(d.getMinutes()) + '.keyvault';
  }

  function downloadBlob(blob, filename) {
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.rel = 'noopener';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
  }

  function downloadEnvelope(env, filename) {
    downloadBlob(new Blob([JSON.stringify(env, null, 2)], { type: 'application/json' }), filename);
  }

  function downloadBackup() {
    if (state.locked || !state.payload) return Promise.resolve();
    return flushSave().then(function () {
      return encryptJSON(state.vaultKey, state.payload, DATA_AAD);
    }).then(function (data) {
      var exportedAt = nowISO();
      state.envelope.data = data;
      state.envelope.updatedAt = exportedAt;
      state.envelope.exportedAt = exportedAt;
      downloadEnvelope(state.envelope, backupFilename());
      state.meta.lastExportAt = exportedAt;
      state.meta.changeCount = 0;
      renderBackupChip();
      renderBanners();
      return persist(false, true).then(function () {
        renderBackupChip();
        renderBanners();
      });
    }).then(function () {
      toast('Encrypted backup downloaded', { icon: 'download' });
    }).catch(function (err) {
      console.error(err);
      toast('Could not create the backup file.', { error: true });
    });
  }

  function downloadConflictCopy() {
    if (state.locked || !state.payload) return;
    encryptJSON(state.vaultKey, state.payload, DATA_AAD).then(function (data) {
      var at = nowISO();
      var env = Object.assign({}, state.envelope, { data: data, updatedAt: at, exportedAt: at });
      downloadEnvelope(env, backupFilename('this-tab'));
      toast('Downloaded this tab\'s copy', { icon: 'download' });
    }).catch(function () {
      toast('Could not create the file.', { error: true });
    });
  }

  function downloadStoredEnvelope() {
    if (!state.envelope) { toast('There is no vault in this browser.', { error: true }); return; }
    var exportedAt = nowISO();
    var copy = Object.assign({}, state.envelope, { exportedAt: exportedAt });
    downloadEnvelope(copy, backupFilename('vault'));
    state.meta.lastExportAt = exportedAt;
    state.meta.changeCount = 0;
    idbGet(RECORD_KEY).then(function (rec) {
      if (!rec || !rec.envelope) return null;
      var meta = normalizeMeta(rec.meta);
      if (meta.rev !== state.meta.rev) return null;
      meta.lastExportAt = exportedAt;
      meta.changeCount = 0;
      return idbPut(RECORD_KEY, { envelope: rec.envelope, meta: meta, bio: rec.bio || null });
    }).catch(function () { /* ignore */ });
    renderLockBackup();
    toast('Encrypted vault downloaded', { icon: 'download' });
  }

  function pickFile(intent) {
    fileIntent = intent;
    var input = $('#fileInput');
    if (!input) return;
    input.accept = intent === 'csv' ? '.csv,text/csv,text/plain' : '.keyvault,.json,application/json';
    input.value = '';
    input.click();
  }

  function onFilePicked(e) {
    var input = e.target;
    var file = input.files && input.files[0];
    input.value = '';
    var intent = fileIntent;
    fileIntent = null;
    if (!file) return;
    if (intent === 'csv') {
      importCSVFile(file);
    } else {
      handleBackupFile(file);
    }
  }

  function readFileText(file) {
    if (file.text) return file.text();
    return new Promise(function (resolve, reject) {
      var reader = new FileReader();
      reader.onload = function () { resolve(String(reader.result)); };
      reader.onerror = function () { reject(reader.error || new Error('Could not read file')); };
      reader.readAsText(file);
    });
  }

  /* ---------------------------------------------------------
     Modals (each one is its own <dialog>, so they can stack)
     --------------------------------------------------------- */
  function createModal(opts) {
    opts = opts || {};
    var dlg = h('dialog', { class: 'modal' + (opts.wide ? ' wide' : '') });
    var card = h('div', { class: 'modal-card' });

    var head = h('div', { class: 'modal-head' });
    var titleWrap = h('div', { class: 'grow' },
      h('h3', {}, opts.title || ''),
      opts.subtitle ? h('p', { class: 'modal-sub' }, opts.subtitle) : null
    );
    var closeBtn = h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close dialog' }, icon('x'));
    head.append(titleWrap, closeBtn);

    var body = h('div', { class: 'modal-body' });
    if (opts.body) appendKid(body, opts.body);

    var foot = h('div', { class: 'modal-foot' });
    card.append(head, body, foot);
    dlg.appendChild(card);
    document.body.appendChild(dlg);

    var finalized = false;
    function finalize() {
      if (finalized) return;
      finalized = true;
      try { if (dlg.open) dlg.close(); } catch (e) { /* ignore */ }
      if (dlg.isConnected) dlg.remove();
      if (opts.onClose) opts.onClose();
    }

    var api = {
      dialog: dlg,
      body: body,
      foot: foot,
      close: finalize
    };

    closeBtn.addEventListener('click', finalize);
    dlg.addEventListener('click', function (e) { if (e.target === dlg) finalize(); });
    dlg.addEventListener('close', finalize);
    dlg.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        finalize();
      }
    });

    var busy = false;
    var actionButtons = [];

    (opts.actions || []).forEach(function (a) {
      var btn = h('button', { class: 'btn ' + (a.kind || 'ghost'), type: 'button' });
      if (a.icon) btn.appendChild(icon(a.icon));
      if (a.label) btn.appendChild(document.createTextNode(a.label));
      btn.addEventListener('click', function () {
        if (busy) return;
        busy = true;
        actionButtons.forEach(function (b) { b.disabled = true; });
        Promise.resolve().then(function () {
          return a.onClick ? a.onClick(api, btn) : undefined;
        }).then(function (keepOpen) {
          if (keepOpen !== false) api.close();
        }).catch(function (err) {
          console.error(err);
          if (err && err.message !== 'CANCELLED') {
            toast(err && err.message ? err.message : 'Something went wrong', { error: true });
          }
        }).then(function () {
          busy = false;
          actionButtons.forEach(function (b) { if (b.isConnected) b.disabled = false; });
        });
      });
      foot.appendChild(btn);
      actionButtons.push(btn);
    });

    if (opts.enterAction) {
      dlg.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' && e.target && e.target.tagName === 'INPUT') {
          var primary = foot.querySelector('.btn.primary, .btn.danger');
          if (primary && !primary.disabled) { e.preventDefault(); primary.click(); }
        }
      });
    }

    try { dlg.showModal(); }
    catch (e) { document.body.appendChild(dlg); dlg.setAttribute('open', ''); }

    if (opts.focus) {
      setTimeout(function () {
        var target = $(opts.focus, dlg);
        if (target) { target.focus(); if (target.select && opts.selectText) target.select(); }
      }, 30);
    }
    return api;
  }

  function confirmModal(opts) {
    return new Promise(function (resolve) {
      var result = false;
      createModal({
        title: opts.title,
        body: h('p', { class: 'confirm-text' }, opts.message),
        enterAction: true,
        actions: [
          { label: opts.cancelLabel || 'Cancel', kind: 'ghost', onClick: function () { result = false; } },
          { label: opts.confirmLabel || 'Confirm', kind: opts.danger ? 'danger' : 'primary', onClick: function () { result = true; } }
        ],
        onClose: function () { resolve(result); }
      });
    });
  }

  /* ---------------------------------------------------------
     Item actions
     --------------------------------------------------------- */
  function toggleFavorite(item) {
    item.favorite = !item.favorite;
    touch(item);
    renderList();
    if (state.ui.selectedId === item.id) renderDetail();
    renderSidebar();
  }

  function moveToTrash(item) {
    if (!item || item.deletedAt) return;
    item.deletedAt = nowISO();
    touch(item);
    if (state.ui.selectedId === item.id) state.ui.selectedId = null;
    renderSidebar();
    renderList();
    renderDetail();
    toast('Moved to trash', {
      actionLabel: 'Undo',
      onAction: function () {
        item.deletedAt = null;
        touch(item);
        renderAll();
      }
    });
  }

  function restoreItem(item) {
    item.deletedAt = null;
    touch(item);
    state.ui.selectedId = null;
    renderAll();
    toast('Item restored');
  }

  function deleteForever(item) {
    confirmModal({
      title: 'Delete permanently?',
      message: '“' + (item.title || 'Untitled') + '” will be removed from the vault for good. This cannot be undone.',
      confirmLabel: 'Delete permanently',
      danger: true
    }).then(function (ok) {
      if (!ok || !state.payload) return;
      state.payload.items = state.payload.items.filter(function (i) { return i.id !== item.id; });
      if (state.ui.selectedId === item.id) state.ui.selectedId = null;
      scheduleSave();
      renderAll();
      toast('Item deleted');
    });
  }

  function emptyTrash() {
    if (!state.payload) return;
    var count = state.payload.items.filter(function (i) { return i.deletedAt; }).length;
    if (!count) return;
    confirmModal({
      title: 'Empty the trash?',
      message: 'Permanently delete ' + count + ' ' + plural(count, 'item') + '? This cannot be undone.',
      confirmLabel: 'Empty trash',
      danger: true
    }).then(function (ok) {
      if (!ok || !state.payload) return;
      state.payload.items = state.payload.items.filter(function (i) { return !i.deletedAt; });
      state.ui.selectedId = null;
      scheduleSave();
      renderAll();
      toast('Trash emptied');
    });
  }

  function createItem(type, categoryId) {
    var item = normalizeItem({
      type: type,
      title: '',
      categoryId: categoryId || null,
      fields: {},
      custom: []
    });
    state.payload.items.push(item);
    state.ui.selectedId = item.id;
    touch(item);
    renderAll();
    if (IS_MOBILE_MQ.matches) document.body.classList.add('detail-open');
    setTimeout(function () {
      var title = $('.title-input');
      if (title) { title.focus(); if (type === 'note') title.select(); }
    }, 40);
  }

  function openNewItemModal() {
    if (!state.payload) return;
    var catId = state.ui.view === 'category' ? state.ui.categoryId : null;
    var body = h('div', { class: 'type-picker' });
    var m = null;
    Object.keys(TYPES).forEach(function (key) {
      var t = TYPES[key];
      var descriptions = {
        login: 'Username, password, website',
        card: 'Number, expiry, security code',
        note: 'Free-form encrypted text'
      };
      var btn = h('button', { class: 'type-option', type: 'button' },
        h('span', { class: 'type-ico' }, icon(t.icon)),
        h('span', { class: 'type-name' }, t.label),
        h('span', { class: 'type-desc' }, descriptions[key])
      );
      btn.addEventListener('click', function () {
        if (m) m.close();
        createItem(key, catId);
      });
      body.appendChild(btn);
    });
    m = createModal({ title: 'What are you adding?', body: body, actions: [{ label: 'Cancel', kind: 'ghost' }] });
  }

  /* ---------------------------------------------------------
     Categories
     --------------------------------------------------------- */
  function openCategoryModal(cat) {
    if (!state.payload) return;
    var nameInput = h('input', {
      class: 'input', type: 'text', maxlength: '80', placeholder: 'e.g. Banking, Work, Home',
      autocomplete: 'off', spellcheck: 'false'
    });
    if (cat) nameInput.value = cat.name;
    var err = h('div', { class: 'inline-msg', hidden: true });
    var body = h('div', { class: 'stack' },
      h('div', { class: 'field' }, h('label', {}, 'Category name'), nameInput),
      err
    );

    var actions = [{ label: 'Cancel', kind: 'ghost' }];
    if (cat) {
      actions.push({
        label: 'Delete', kind: 'ghost danger-text',
        onClick: function () {
          return confirmModal({
            title: 'Delete category?',
            message: 'Items in “' + cat.name + '” will be moved to Uncategorized. They will not be deleted.',
            confirmLabel: 'Delete category',
            danger: true
          }).then(function (ok) {
            if (!ok) return false;
            state.payload.categories = state.payload.categories.filter(function (c) { return c.id !== cat.id; });
            state.payload.items.forEach(function (i) { if (i.categoryId === cat.id) i.categoryId = null; });
            if (state.ui.view === 'category' && state.ui.categoryId === cat.id) {
              state.ui.view = 'all';
              state.ui.categoryId = null;
            }
            scheduleSave();
            renderAll();
            toast('Category deleted');
            return true;
          });
        }
      });
    }
    actions.push({
      label: cat ? 'Save' : 'Create category', kind: 'primary',
      onClick: function () {
        var name = nameInput.value.trim();
        if (!name) {
          err.textContent = 'Give the category a name.';
          err.hidden = false;
          nameInput.focus();
          return false;
        }
        if (cat) cat.name = name;
        else state.payload.categories.push({ id: uid(), name: name, createdAt: nowISO() });
        scheduleSave();
        renderAll();
        toast(cat ? 'Category renamed' : 'Category created');
      }
    });

    createModal({ title: cat ? 'Edit category' : 'New category', body: body, focus: '.input', selectText: true, enterAction: true, actions: actions });
  }

  /* ---------------------------------------------------------
     Backup / restore / CSV
     --------------------------------------------------------- */
  function openBackupModal() {
    if (!state.payload) return;
    var st = backupState();
    var statusClass = st === 'ok' ? 'ok' : (st === 'dirty' ? 'warn' : 'bad');
    var statusTitle = st === 'ok' ? 'Backup is up to date' : (st === 'dirty' ? 'Changes since your last backup' : 'No backup downloaded yet');
    var statusDesc = st === 'ok'
      ? 'Last download ' + timeAgo(state.meta.lastExportAt) + ' · ' + fmtDate(state.meta.lastExportAt)
      : (st === 'dirty'
        ? state.meta.changeCount + ' ' + plural(state.meta.changeCount, 'change') + ' since ' + timeAgo(state.meta.lastExportAt) + '. The file on disk does not include them yet.'
        : 'Your vault is safe in this browser, but it has never been written to a file. Clearing site data would erase it.');

    var actionsHost = h('div', { class: 'backup-actions' });
    var dl = h('button', { class: 'btn primary', type: 'button' }, icon('download'), 'Download encrypted backup');
    dl.addEventListener('click', function () {
      downloadBackup().then(function () {
        setTimeout(function () { m.close(); }, 120);
      });
    });
    actionsHost.appendChild(dl);

    var restoreBtn = h('button', { class: 'btn', type: 'button' }, icon('upload'), 'Restore from a backup file');
    restoreBtn.addEventListener('click', function () { m.close(); pickFile('restore'); });
    actionsHost.appendChild(restoreBtn);

    var csvBtn = h('button', { class: 'btn', type: 'button' }, icon('file'), 'Import logins from CSV');
    csvBtn.addEventListener('click', function () { m.close(); pickFile('csv'); });
    actionsHost.appendChild(csvBtn);

    var body = h('div', {},
      h('div', { class: 'backup-status ' + statusClass }, icon(st === 'ok' ? 'shield-check' : 'alert'),
        h('div', {}, h('div', { class: 't' }, statusTitle), h('div', { class: 'd' }, statusDesc))),
      actionsHost,
      h('p', { class: 'fineprint-left' }, 'The downloaded file is encrypted with your master password. It is safe to keep in cloud storage or email. Without the password, it is unreadable.'),
      h('p', { class: 'fineprint-left faint' }, 'Reminders are configured in Settings. KeyVault never uploads the file anywhere on its own.')
    );

    var m = createModal({
      title: 'Encrypted backup',
      subtitle: 'One file, encrypted on this device.',
      body: body,
      actions: [{ label: 'Done', kind: 'ghost' }]
    });
  }

  function handleBackupFile(file) {
    readFileText(file).then(function (text) {
      var env;
      try { env = JSON.parse(text); } catch (e) { throw new Error('NOT_BACKUP'); }
      if (!validateEnvelope(env)) throw new Error('NOT_BACKUP');
      openRestorePasswordModal(env);
    }).catch(function (err) {
      if (err && err.message === 'NOT_BACKUP') {
        toast('That file is not a KeyVault backup.', { error: true });
      } else {
        toast('Could not read that file.', { error: true });
      }
    });
  }

  function openRestorePasswordModal(env) {
    var secret = h('input', {
      class: 'input', type: 'password', autocomplete: 'current-password',
      autocapitalize: 'off', spellcheck: 'false', placeholder: 'Master password used by this file'
    });
    var err = h('div', { class: 'inline-msg', hidden: true });
    var label = h('label', {}, 'Master password');
    var mode = 'password';

    var seg = h('div', { class: 'seg' });
    var pwSeg = h('button', { type: 'button' }, 'Master password');
    var recSeg = h('button', { type: 'button' }, 'Recovery key');
    seg.append(pwSeg, recSeg);

    function setMode(next) {
      if (next === 'recovery' && !env.recovery) return;
      mode = next;
      pwSeg.setAttribute('aria-pressed', String(mode === 'password'));
      recSeg.setAttribute('aria-pressed', String(mode === 'recovery'));
      secret.type = mode === 'recovery' ? 'text' : 'password';
      secret.value = '';
      secret.placeholder = mode === 'recovery'
        ? 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX'
        : 'Master password used by this file';
      secret.autocapitalize = mode === 'recovery' ? 'characters' : 'off';
      secret.autocomplete = mode === 'recovery' ? 'off' : 'current-password';
      label.textContent = mode === 'recovery' ? 'Recovery key' : 'Master password';
      err.hidden = true;
    }

    pwSeg.addEventListener('click', function () { setMode('password'); });
    recSeg.addEventListener('click', function () { setMode('recovery'); });
    if (!env.recovery) {
      recSeg.disabled = true;
      recSeg.title = 'This backup has no recovery key.';
    }

    var info = h('div', { class: 'backup-status' }, icon('info'),
      h('div', {},
        h('div', { class: 't' }, 'Backup file'),
        h('div', { class: 'd' }, 'Created ' + fmtDate(env.created) + (env.exportedAt ? ' · exported ' + fmtDate(env.exportedAt) : '') +
          (env.hint ? ' · Hint: “' + env.hint + '”' : ''))
      )
    );

    var body = h('div', { class: 'stack' },
      info,
      env.recovery ? seg : null,
      h('div', { class: 'field' }, label, secret),
      err,
      h('p', { class: 'fineprint-left faint' }, 'This replaces the vault stored in this browser after you confirm.')
    );

    setMode('password');

    createModal({
      title: 'Open backup file',
      body: body,
      focus: 'input',
      enterAction: true,
      actions: [
        { label: 'Cancel', kind: 'ghost' },
        {
          label: 'Open backup', kind: 'primary',
          onClick: function (api, btn) {
            var value = mode === 'recovery' ? secret.value.trim() : secret.value;
            if (!value) {
              err.textContent = mode === 'recovery'
                ? 'Enter the recovery key for this file.'
                : 'Enter the master password for this file.';
              err.hidden = false;
              return false;
            }
            btn.textContent = 'Unlocking…';
            var attempt = mode === 'recovery'
              ? unlockEnvelopeWithRecovery(env, value)
              : unlockEnvelope(env, value);
            return attempt.then(function (res) {
              return tryInstallBackup(env, res, mode === 'recovery').then(function (installed) {
                if (!installed) { btn.textContent = 'Open backup'; return false; }
                return true;
              });
            }).catch(function (e) {
              console.error(e);
              btn.textContent = 'Open backup';
              if (mode === 'recovery') {
                err.textContent = e && e.message === 'BAD_RECOVERY_KEY'
                  ? 'That recovery key does not open this file. Check for typos.'
                  : 'This file could not be opened. It may be damaged.';
              } else {
                err.textContent = e && e.message === 'WRONG_PASSWORD'
                  ? 'That password does not open this file.'
                  : 'This file could not be opened. It may be damaged.';
              }
              err.hidden = false;
              return false;
            });
          }
        }
      ]
    });
  }

  function tryInstallBackup(env, res, viaRecovery) {
    var proceed = Promise.resolve(true);
    if (state.envelope) {
      proceed = confirmModal({
        title: 'Replace this browser\'s vault?',
        message: 'The vault currently stored in this browser will be replaced by the backup file. Anything you have not downloaded will be lost.',
        confirmLabel: 'Replace vault',
        danger: true
      });
    }
    return proceed.then(function (ok) {
      if (!ok) return false;
      return installBackup(env, res, viaRecovery).then(function () { return true; });
    });
  }

  function installBackup(env, res, viaRecovery) {
    return flushSave().then(function () {
      var exportedAt = env.exportedAt || nowISO();
      var meta = { lastExportAt: exportedAt, changeCount: 0, lastSaveAt: nowISO(), rev: 1 };
      return idbPut(RECORD_KEY, { envelope: env, meta: meta }).then(function () {
        if (state.rawKey) state.rawKey.fill(0);
        state.envelope = env;
        state.vaultKey = res.dek;
        state.rawKey = res.rawKey;
        state.payload = normalizePayload(res.payload);
        state.meta = meta;
        state.bio = null;
        updateBioLockUI();
        state.conflict = false;
        state.dismissed = {};
        state.saveWarned = false;
        state.locked = false;
        state.recoveryUnlocked = !!viaRecovery;
        state.ui = { view: 'all', categoryId: null, selectedId: null, query: '', sort: 'title' };
        enterApp();
        broadcast({ type: 'saved' });
        toast('Backup restored');
        if (viaRecovery) {
          setTimeout(function () { openChangePasswordModal(true); }, 320);
        }
      });
    });
  }

  /* --- CSV import --- */
  function parseCSV(text) {
    text = String(text || '').replace(/^\uFEFF/, '');
    var firstLine = text.split(/\r?\n/)[0] || '';
    var delim = firstLine.split(';').length > firstLine.split(',').length ? ';' : ',';
    var rows = [], row = [], field = '', inQuotes = false, i = 0;
    while (i < text.length) {
      var c = text[i];
      if (inQuotes) {
        if (c === '"') {
          if (text[i + 1] === '"') { field += '"'; i += 2; continue; }
          inQuotes = false; i++; continue;
        }
        field += c; i++; continue;
      }
      if (c === '"') { inQuotes = true; i++; continue; }
      if (c === delim) { row.push(field); field = ''; i++; continue; }
      if (c === '\r') { i++; continue; }
      if (c === '\n') { row.push(field); rows.push(row); row = []; field = ''; i++; continue; }
      field += c; i++;
    }
    if (field !== '' || row.length) { row.push(field); rows.push(row); }
    return rows.filter(function (r) {
      return r.some(function (x) { return String(x).trim() !== ''; });
    });
  }

  var CSV_MAP = [
    { key: 'title', re: /^(title|name|item|item name|site name|account|account name)$/i },
    { key: 'username', re: /^(username|user|user ?name|email|e-?mail|login|user ?id|account ?id|user)$/i },
    { key: 'password', re: /^(password|pass|pwd|passphrase|secret)$/i },
    { key: 'url', re: /^(url|uri|website|web ?site|site|link|web ?address)$/i },
    { key: 'notes', re: /^(notes?|comment|comments|description|memo|details)$/i },
    { key: 'category', re: /^(category|folder|group|collection|list)$/i }
  ];

  function mapCSV(rows) {
    if (rows.length < 2) throw new Error('CSV needs a header row and at least one data row.');
    var headers = rows[0].map(function (x) { return String(x).trim(); });
    var mapping = {};
    var extra = [];
    headers.forEach(function (header, idx) {
      var found = null;
      CSV_MAP.forEach(function (m) { if (!found && m.re.test(header)) found = m.key; });
      if (found && !(found in mapping)) mapping[found] = idx;
      else if (header) extra.push({ label: header, idx: idx });
    });

    if (!('title' in mapping) && !('username' in mapping)) {
      throw new Error('No title/name or username column found. Rename a column to “Title” or “Username”.');
    }

    var out = [];
    for (var r = 1; r < rows.length; r++) {
      var row = rows[r];
      var rowObj = {
        title: mapping.title !== undefined ? String(row[mapping.title] || '').trim() : '',
        username: mapping.username !== undefined ? String(row[mapping.username] || '').trim() : '',
        password: mapping.password !== undefined ? String(row[mapping.password] || '') : '',
        url: mapping.url !== undefined ? String(row[mapping.url] || '').trim() : '',
        notes: mapping.notes !== undefined ? String(row[mapping.notes] || '').trim() : '',
        category: mapping.category !== undefined ? String(row[mapping.category] || '').trim() : '',
        extra: []
      };
      extra.forEach(function (ex) {
        var val = String(row[ex.idx] === undefined ? '' : row[ex.idx]).trim();
        if (val) rowObj.extra.push({ label: ex.label, value: val });
      });
      if (!rowObj.title && rowObj.username) rowObj.title = rowObj.username;
      if (rowObj.title || rowObj.username || rowObj.password) out.push(rowObj);
    }
    return { rows: out, extraHeaders: extra.map(function (e) { return e.label; }), headers: headers };
  }

  function importCSVFile(file) {
    if (!state.payload) return;
    readFileText(file).then(function (text) {
      var mapped = mapCSV(parseCSV(text));
      if (!mapped.rows.length) throw new Error('No rows with data were found in that file.');
      showCSVPreview(mapped);
    }).catch(function (err) {
      console.error(err);
      toast(err && err.message ? err.message : 'Could not read that CSV file.', { error: true, duration: 6000 });
    });
  }

  function showCSVPreview(mapped) {
    var body = h('div', { class: 'stack' },
      h('div', { class: 'backup-status' }, icon('info'),
        h('div', {},
          h('div', { class: 't' }, mapped.rows.length + ' ' + plural(mapped.rows.length, 'login') + ' ready to import'),
          h('div', { class: 'd' }, 'Columns: ' + mapped.headers.join(', '))
        )
      ),
      h('div', { class: 'notice' }, icon('alert'),
        h('p', {}, 'The CSV file is not encrypted. After importing, delete it from your downloads — the vault keeps an encrypted copy.')
      )
    );
    if (mapped.extraHeaders.length) {
      body.appendChild(h('p', { class: 'fineprint-left' }, 'Extra columns will be kept as custom fields: ' + mapped.extraHeaders.join(', ')));
    }

    createModal({
      title: 'Import from CSV',
      body: body,
      actions: [
        { label: 'Cancel', kind: 'ghost' },
        {
          label: 'Import ' + mapped.rows.length + ' ' + plural(mapped.rows.length, 'item'), kind: 'primary',
          onClick: function () { commitCSVImport(mapped); }
        }
      ]
    });
  }

  function commitCSVImport(mapped) {
    if (!state.payload) return;
    var cache = {};
    state.payload.categories.forEach(function (c) { cache[c.name.toLowerCase()] = c.id; });
    var added = 0;
    mapped.rows.forEach(function (row) {
      var catId = null;
      if (row.category) {
        var key = row.category.toLowerCase();
        if (!cache[key]) {
          var cat = { id: uid(), name: row.category.slice(0, 80), createdAt: nowISO() };
          state.payload.categories.push(cat);
          cache[key] = cat.id;
        }
        catId = cache[key];
      }
      state.payload.items.push(normalizeItem({
        type: 'login',
        title: row.title || row.username || 'Imported login',
        categoryId: catId,
        fields: { username: row.username, password: row.password, url: row.url },
        notes: row.notes,
        custom: row.extra.map(function (x) { return { id: uid(), label: x.label, value: x.value }; })
      }));
      added++;
    });
    scheduleSave();
    state.ui.view = 'all';
    state.ui.selectedId = null;
    renderAll();
    toast('Imported ' + added + ' ' + plural(added, 'item') + '. Delete the CSV file.', { icon: 'upload', duration: 6000 });
  }

  /* ---------------------------------------------------------
     Misc
     --------------------------------------------------------- */
  function openExternal(raw) {
    var value = asString(raw).trim();
    if (!value) { toast('No website set', { error: true }); return; }
    if (!/^https?:\/\//i.test(value)) value = 'https://' + value;
    var url;
    try { url = new URL(value); } catch (e) { toast('That does not look like a valid web address', { error: true }); return; }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') { toast('Only http and https links can be opened', { error: true }); return; }
    window.open(url.href, '_blank', 'noopener,noreferrer');
  }

  function registerServiceWorker() {
    if (!('serviceWorker' in navigator)) return;
    var host = location.hostname;
    if (location.protocol !== 'https:' && host !== 'localhost' && host !== '127.0.0.1') return;
    navigator.serviceWorker.register('sw.js').catch(function () { /* offline cache is optional */ });
  }
  /* ---------------------------------------------------------
     Password generator
     --------------------------------------------------------- */
  var CHARS = {
    lower: 'abcdefghijklmnopqrstuvwxyz',
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    digits: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{};:,.?/'
  };
  var AMBIGUOUS = /[Il1O0o]/g;

  function randInt(max) {
    var limit = Math.floor(0x100000000 / max) * max;
    var buf = new Uint32Array(1);
    var x;
    do { crypto.getRandomValues(buf); x = buf[0]; } while (x >= limit);
    return x % max;
  }

  function charsetFor(opts, key) {
    var set = CHARS[key];
    if (opts.avoidAmbiguous) set = set.replace(AMBIGUOUS, '');
    return set;
  }

  function generatePassword(opts) {
    var sets = [];
    ['upper', 'lower', 'digits', 'symbols'].forEach(function (k) {
      if (opts[k]) {
        var set = charsetFor(opts, k);
        if (set) sets.push(set);
      }
    });
    if (!sets.length) sets.push(CHARS.lower);
    var length = clampNum(parseInt(opts.length, 10) || 20, 8, 64);
    var chars = [];
    sets.forEach(function (set) { chars.push(set[randInt(set.length)]); });
    var pool = sets.join('');
    while (chars.length < length) chars.push(pool[randInt(pool.length)]);
    for (var i = chars.length - 1; i > 0; i--) {
      var j = randInt(i + 1);
      var tmp = chars[i]; chars[i] = chars[j]; chars[j] = tmp;
    }
    return chars.slice(0, length).join('');
  }

  function generatorStrength(opts) {
    var pool = 0;
    ['upper', 'lower', 'digits', 'symbols'].forEach(function (k) {
      if (opts[k]) pool += charsetFor(opts, k).length;
    });
    var bits = (parseInt(opts.length, 10) || 20) * Math.log2(Math.max(pool, 1));
    var level = bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : bits < 110 ? 4 : 5;
    var label = ['Strength', 'Weak', 'Fair', 'Good', 'Strong', 'Excellent'][level];
    return { level: level, label: label, bits: Math.round(bits) };
  }

  function openGenerator(onUse) {
    var current = settings().generator;
    var opts = {
      length: current.length,
      upper: current.upper,
      lower: current.lower,
      digits: current.digits,
      symbols: current.symbols,
      avoidAmbiguous: current.avoidAmbiguous
    };

    var output = h('input', { type: 'text', readonly: true, spellcheck: 'false', 'aria-label': 'Generated password' });
    var regenBtn = iconBtn('refresh', 'Generate another', function () { regenerate(); });
    var copyBtn = iconBtn('copy', 'Copy password', function () { copyText(output.value, 'Password'); });
    var outputLine = h('div', { class: 'gen-output' }, output, regenBtn, copyBtn);

    var meterBar = h('div', { class: 'meter-bar lvl-0' });
    var meterLabel = h('span', { class: 'meter-label' });
    var meter = h('div', { class: 'meter-wrap' }, h('div', { class: 'meter' }, meterBar), meterLabel);

    var lengthOut = h('span', { class: 'mono length-out' }, String(opts.length));
    var range = h('input', {
      class: 'range', type: 'range', min: '8', max: '64', step: '1',
      value: String(opts.length), 'aria-label': 'Password length'
    });
    range.addEventListener('input', function () {
      opts.length = clampNum(parseInt(range.value, 10) || 20, 8, 64);
      lengthOut.textContent = String(opts.length);
      regenerate();
    });

    var checks = h('div', { class: 'gen-checks' });
    [
      ['upper', 'Uppercase A–Z'],
      ['lower', 'Lowercase a–z'],
      ['digits', 'Digits 0–9'],
      ['symbols', 'Symbols !@#$'],
      ['avoidAmbiguous', 'Avoid look-alikes (Il1O0o)']
    ].forEach(function (pair) {
      var box = h('input', { type: 'checkbox' });
      box.checked = !!opts[pair[0]];
      box.addEventListener('change', function () {
        opts[pair[0]] = box.checked;
        regenerate();
      });
      checks.appendChild(h('label', { class: 'check' }, box, pair[1]));
    });

    var body = h('div', {},
      outputLine,
      meter,
      h('div', { class: 'gen-controls' },
        h('div', { class: 'gen-row' }, h('span', { class: 'lbl' }, 'Length'), h('div', { class: 'row-flex' }, range, lengthOut)),
        checks
      )
    );

    var regenerate = function () {
      output.value = generatePassword(opts);
      var st = generatorStrength(opts);
      meterBar.className = 'meter-bar lvl-' + st.level;
      meterLabel.textContent = st.label + ' · ' + st.bits + ' bits';
      var g = settings().generator;
      var changed = ['length', 'upper', 'lower', 'digits', 'symbols', 'avoidAmbiguous'].some(function (k) {
        return g[k] !== opts[k];
      });
      if (changed) {
        Object.assign(g, opts);
        scheduleSave();
      }
    };

    var primary = onUse
      ? { label: 'Use password', kind: 'primary', onClick: function () { onUse(output.value); } }
      : { label: 'Copy password', kind: 'primary', onClick: function () { copyText(output.value, 'Password'); } };

    createModal({
      title: 'Password generator',
      subtitle: 'Generated locally with the browser’s cryptographic random source.',
      body: body,
      enterAction: true,
      actions: [{ label: 'Cancel', kind: 'ghost' }, primary]
    });

    regenerate();
    setTimeout(function () { output.focus(); output.select(); }, 40);
  }

  /* ---------------------------------------------------------
     Settings
     --------------------------------------------------------- */
  function settingRow(title, desc, control) {
    return h('div', { class: 'setting' },
      h('div', { class: 'setting-text' }, h('div', { class: 't' }, title), desc ? h('div', { class: 'd' }, desc) : null),
      h('div', { class: 'control' }, control)
    );
  }

  function selectControl(value, options, onChange, label) {
    var sel = h('select', { class: 'input', 'aria-label': label || '' });
    options.forEach(function (o) {
      sel.appendChild(h('option', { value: String(o[0]) }, o[1]));
    });
    sel.value = String(value);
    sel.addEventListener('change', function () { onChange(sel.value); });
    return sel;
  }

  function switchControl(checked, onChange, label) {
    var box = h('input', { type: 'checkbox', 'aria-label': label || '' });
    box.checked = !!checked;
    box.addEventListener('change', function () { onChange(box.checked); });
    return h('label', { class: 'switch' }, box, h('span', { class: 'track' }));
  }

  function openSettingsModal() {
    if (!state.payload) return;
    var s = state.payload.settings;
    var body = h('div', {});

    var themeSeg = h('div', { class: 'seg theme-seg' });
    [['system', 'System'], ['light', 'Light'], ['dark', 'Dark']].forEach(function (pair) {
      var btn = h('button', { type: 'button', 'data-theme': pair[0] }, pair[1]);
      btn.setAttribute('aria-pressed', String(themePref() === pair[0]));
      btn.addEventListener('click', function () { setThemePref(pair[0]); });
      themeSeg.appendChild(btn);
    });
    body.appendChild(settingRow('Appearance', 'Match your system, or pin a theme.', themeSeg));

    var lockPresets = [
      [0, 'Never'], [15, '15 seconds'], [30, '30 seconds'], [60, '1 minute'],
      [300, '5 minutes'], [900, '15 minutes'], [1800, '30 minutes'], [3600, '1 hour']
    ];
    var lockSel = h('select', { class: 'input', 'aria-label': 'Auto-lock' });
    lockPresets.forEach(function (o) { lockSel.appendChild(h('option', { value: String(o[0]) }, o[1])); });
    lockSel.appendChild(h('option', { value: 'custom' }, 'Custom…'));
    var lockCustom = h('input', {
      class: 'input', type: 'number', min: '5', max: '86400', step: '1',
      inputmode: 'numeric', 'aria-label': 'Auto-lock seconds', placeholder: 'e.g. 45'
    });
    var lockCustomWrap = h('div', { class: 'field seconds-custom', hidden: true },
      h('label', {}, 'Lock after (seconds)'), lockCustom);
    var lockControl = h('div', { class: 'control-stack' }, lockSel, lockCustomWrap);

    function applyCustomLock() {
      var n = parseInt(lockCustom.value, 10);
      if (!isFinite(n) || n < 5) n = 5;
      if (n > 86400) n = 86400;
      lockCustom.value = String(n);
      s.autoLockSeconds = n;
      scheduleSave();
      bumpActivity();
    }
    function syncLockControl() {
      var sec = s.autoLockSeconds;
      var isPreset = lockPresets.some(function (o) { return o[0] === sec; });
      if (sec > 0 && !isPreset) {
        lockSel.value = 'custom';
        lockCustom.value = String(sec);
        lockCustomWrap.hidden = false;
      } else {
        lockSel.value = String(sec);
        lockCustomWrap.hidden = true;
      }
    }
    lockSel.addEventListener('change', function () {
      if (lockSel.value === 'custom') {
        lockCustomWrap.hidden = false;
        if (!lockCustom.value) lockCustom.value = String(s.autoLockSeconds > 0 && s.autoLockSeconds < 60 ? s.autoLockSeconds : 45);
        lockCustom.focus();
        lockCustom.select();
        applyCustomLock();
      } else {
        s.autoLockSeconds = Number(lockSel.value);
        lockCustomWrap.hidden = true;
        scheduleSave();
        bumpActivity();
      }
    });
    lockCustom.addEventListener('change', applyCustomLock);
    lockCustom.addEventListener('blur', applyCustomLock);
    syncLockControl();

    body.appendChild(settingRow('Auto-lock', 'Lock automatically after this much inactivity. Choose Custom for an exact number of seconds (5–86400).', lockControl));

    body.appendChild(settingRow('Lock when hidden', 'Lock as soon as the tab or window loses focus.', switchControl(
      s.lockOnHide,
      function (v) { s.lockOnHide = v; scheduleSave(); },
      'Lock when hidden'
    )));

    var clipPresets = [[0, 'Never'], [15, '15 seconds'], [30, '30 seconds'], [60, '1 minute'], [120, '2 minutes']];
    var clipSel = h('select', { class: 'input', 'aria-label': 'Clear clipboard' });
    clipPresets.forEach(function (o) { clipSel.appendChild(h('option', { value: String(o[0]) }, o[1])); });
    clipSel.appendChild(h('option', { value: 'custom' }, 'Custom…'));
    var clipCustom = h('input', {
      class: 'input', type: 'number', min: '5', max: '86400', step: '1',
      inputmode: 'numeric', 'aria-label': 'Clear clipboard seconds', placeholder: 'e.g. 45'
    });
    var clipCustomWrap = h('div', { class: 'field seconds-custom', hidden: true },
      h('label', {}, 'Clear after (seconds)'), clipCustom);
    var clipControl = h('div', { class: 'control-stack' }, clipSel, clipCustomWrap);

    function applyCustomClip() {
      var n = parseInt(clipCustom.value, 10);
      if (!isFinite(n) || n < 5) n = 5;
      if (n > 86400) n = 86400;
      clipCustom.value = String(n);
      s.clipboardClearSeconds = n;
      scheduleSave();
    }
    function syncClipControl() {
      var sec = s.clipboardClearSeconds;
      var isPreset = clipPresets.some(function (o) { return o[0] === sec; });
      if (sec > 0 && !isPreset) {
        clipSel.value = 'custom';
        clipCustom.value = String(sec);
        clipCustomWrap.hidden = false;
      } else {
        clipSel.value = String(sec);
        clipCustomWrap.hidden = true;
      }
    }
    clipSel.addEventListener('change', function () {
      if (clipSel.value === 'custom') {
        clipCustomWrap.hidden = false;
        if (!clipCustom.value) clipCustom.value = String(s.clipboardClearSeconds > 0 ? s.clipboardClearSeconds : 45);
        clipCustom.focus();
        clipCustom.select();
        applyCustomClip();
      } else {
        s.clipboardClearSeconds = Number(clipSel.value);
        clipCustomWrap.hidden = true;
        scheduleSave();
      }
    });
    clipCustom.addEventListener('change', applyCustomClip);
    clipCustom.addEventListener('blur', applyCustomClip);
    syncClipControl();

    body.appendChild(settingRow('Clear clipboard', 'Empty the clipboard after copying a secret. If this tab is in the background, the browser clears it as soon as you return. Choose Custom for an exact number of seconds (5–86400).', clipControl));

    body.appendChild(settingRow('Backup reminders', 'Show a banner when the vault has not been downloaded recently.', selectControl(
      s.reminderDays,
      [[0, 'Off'], [1, 'Every day'], [3, 'Every 3 days'], [7, 'Every week'], [14, 'Every 2 weeks'], [30, 'Every month']],
      function (v) { s.reminderDays = Number(v); scheduleSave(); renderBanners(); },
      'Backup reminders'
    )));

    body.appendChild(h('div', { class: 'modal-section' }, 'Unlock'));
    var bioBlock = h('div', { class: 'setting-block' });
    var bioRow = h('div', { class: 'row-flex wrap' });
    if (state.bio) {
      bioBlock.appendChild(h('div', { class: 'bio-status-line' }, icon('fingerprint'),
        h('span', {}, 'Set up on this device — unlocks with ' + (state.bio.label || 'biometrics') + '.')));
      var bioOff = h('button', { class: 'btn danger-text', type: 'button' }, icon('trash'), 'Remove biometric unlock');
      bioOff.addEventListener('click', function () {
        confirmModal({
          title: 'Remove biometric unlock?',
          message: 'You will keep unlocking with your master password. You can set it up again at any time.',
          confirmLabel: 'Remove',
          danger: true
        }).then(function (ok) {
          if (!ok) return;
          disableBiometrics().then(function () {
            m.close();
            toast('Biometric unlock removed');
          }).catch(function () {
            toast('Could not remove biometric unlock.', { error: true });
          });
        });
      });
      bioRow.appendChild(bioOff);
    } else {
      var bioOn = h('button', { class: 'btn', type: 'button' }, icon('fingerprint'), 'Set up biometric unlock');
      bioOn.addEventListener('click', function () {
        bioOn.disabled = true;
        enableBiometrics().then(function () {
          m.close();
          toast('Biometric unlock is set up. Use ' + bioLabel() + ' next time.');
        }).catch(function (err) {
          bioOn.disabled = false;
          toast(bioErrorMessage(err), { error: true });
        });
      });
      bioRow.appendChild(bioOn);
    }
    bioBlock.appendChild(bioRow);
    bioBlock.appendChild(h('p', { class: 'fineprint-left faint' },
      'Uses Windows Hello, Touch ID, Face ID, or your phone\'s fingerprint reader instead of typing the master password. ' +
      'It is tied to this browser and this site address, is never included in backups, and is cleared if you restore a backup or clear site data. ' +
      'Your master password always still works.'));
    body.appendChild(bioBlock);

    body.appendChild(h('div', { class: 'modal-section' }, 'Recovery key'));
    var recBlock = h('div', { class: 'setting-block' });
    var recRow = h('div', { class: 'row-flex wrap' });
    if (state.envelope && state.envelope.recovery) {
      recBlock.appendChild(h('div', { class: 'bio-status-line' }, icon('key'),
        h('span', {}, 'Set up — created ' + (state.envelope.recovery.createdAt ? fmtDate(state.envelope.recovery.createdAt) : 'earlier') + '.')));
      var recReplace = h('button', { class: 'btn', type: 'button' }, icon('refresh'), 'Replace key');
      recReplace.addEventListener('click', function () { m.close(); startRecoverySetup(); });
      var recRemove = h('button', { class: 'btn danger-text', type: 'button' }, icon('trash'), 'Remove key');
      recRemove.addEventListener('click', function () { m.close(); startRecoveryRemoval(); });
      recRow.append(recReplace, recRemove);
    } else {
      var recCreate = h('button', { class: 'btn', type: 'button' }, icon('key'), 'Create recovery key');
      recCreate.addEventListener('click', function () { m.close(); startRecoverySetup(); });
      recRow.appendChild(recCreate);
    }
    recBlock.appendChild(recRow);
    recBlock.appendChild(h('p', { class: 'fineprint-left faint' },
      'A second key that opens this vault if you forget the master password. It is shown once, never stored in this app, and kept in a locked form inside the encrypted backup. ' +
      'Print it and store the paper away from the backup file.'));
    body.appendChild(recBlock);

    body.appendChild(h('div', { class: 'modal-section' }, 'Security'));
    var changeBtn = h('button', { class: 'btn', type: 'button' }, icon('key'), 'Change master password');
    changeBtn.addEventListener('click', function () { openChangePasswordModal(false); });
    body.appendChild(h('div', { class: 'setting-block' }, changeBtn,
      h('p', { class: 'fineprint-left faint' }, 'Old backup files keep using the password they were made with.')));

    body.appendChild(h('div', { class: 'modal-section' }, 'Backup'));
    var backupBtn = h('button', { class: 'btn', type: 'button' }, icon('download'), 'Download encrypted backup');
    backupBtn.addEventListener('click', function () { downloadBackup().then(function () { setTimeout(function () { m.close(); }, 120); }); });
    var restoreBtn = h('button', { class: 'btn', type: 'button' }, icon('upload'), 'Restore from backup file');
    restoreBtn.addEventListener('click', function () { m.close(); pickFile('restore'); });
    body.appendChild(h('div', { class: 'setting-block' }, h('div', { class: 'row-flex wrap' }, backupBtn, restoreBtn),
      h('p', { class: 'fineprint-left faint' }, 'The file is encrypted. Store it anywhere you like.')));

    body.appendChild(h('div', { class: 'modal-section' }, 'This browser'));
    var delBtn = h('button', { class: 'btn danger-text', type: 'button' }, icon('trash'), 'Delete vault from this browser');
    delBtn.addEventListener('click', deleteLocalVault);
    body.appendChild(h('div', { class: 'setting-block' }, delBtn,
      h('p', { class: 'fineprint-left faint' }, 'Removes the encrypted copy from this browser. Downloaded backups are untouched.')));

    body.appendChild(h('p', { class: 'about-line' }, 'KeyVault · zero servers · no tracking · no network requests'));

    var m = createModal({
      title: 'Settings',
      subtitle: 'Preferences are stored inside the encrypted vault.',
      body: body,
      wide: true,
      actions: [{ label: 'Done', kind: 'ghost' }]
    });
  }

  function openChangePasswordModal(skipCurrent) {
    if (!state.payload || !state.rawKey) return;
    var cur = h('input', { class: 'input', type: 'password', autocomplete: 'current-password', spellcheck: 'false' });
    var nw = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', spellcheck: 'false' });
    var nw2 = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', spellcheck: 'false' });
    var hint = h('input', { class: 'input', type: 'text', maxlength: '120', autocomplete: 'off', spellcheck: 'false' });
    hint.value = state.envelope.hint || '';
    var err = h('div', { class: 'inline-msg', hidden: true });

    var body = h('div', { class: 'stack' },
      skipCurrent ? h('p', { class: 'fineprint-left' }, 'You unlocked with a recovery key. Choose a new master password so you can unlock normally next time.') : null,
      skipCurrent ? null : h('div', { class: 'field' }, h('label', {}, 'Current master password'), cur),
      h('div', { class: 'field' }, h('label', {}, 'New master password'), nw),
      h('div', { class: 'field' }, h('label', {}, 'Confirm new master password'), nw2),
      h('div', { class: 'field' }, h('label', {}, 'Password hint', h('span', { class: 'muted normal-case' }, ' (optional, not encrypted)')), hint),
      err,
      h('p', { class: 'fineprint-left faint' }, 'Only the key around your data changes. Existing backups still need the password they were created with.')
    );

    createModal({
      title: skipCurrent ? 'Set a new master password' : 'Change master password',
      body: body,
      focus: 'input[type=password]',
      enterAction: true,
      actions: [
        { label: skipCurrent ? 'Later' : 'Cancel', kind: 'ghost' },
        {
          label: skipCurrent ? 'Set password' : 'Change password', kind: 'primary',
          onClick: function (api, btn) {
            var currentPw = skipCurrent ? '' : cur.value;
            var newPw = nw.value;
            if (!skipCurrent && !currentPw) { showFormError(err, 'Enter your current password.'); cur.focus(); return false; }
            if (newPw.length < MIN_MASTER_LENGTH) { showFormError(err, 'Use at least ' + MIN_MASTER_LENGTH + ' characters for the new password.'); nw.focus(); return false; }
            if (newPw !== nw2.value) { showFormError(err, 'The new passwords do not match.'); nw2.focus(); return false; }
            err.hidden = true;
            btn.textContent = skipCurrent ? 'Saving…' : 'Changing…';
            var verify = skipCurrent ? Promise.resolve(true) : verifyMasterPassword(currentPw);
            return verify.then(function () {
              return rewrapKey(newPw, hint.value.trim());
            }).then(function () {
              return persist(false, true);
            }).then(function (ok) {
              if (!ok) throw new Error('SAVE_FAILED');
              if (skipCurrent) state.recoveryUnlocked = false;
              toast(skipCurrent ? 'New master password set. Download a fresh backup.' : 'Master password changed. Download a fresh backup.', { icon: 'check', duration: 6000 });
              renderBanners();
            }).catch(function (e) {
              console.error(e);
              btn.textContent = skipCurrent ? 'Set password' : 'Change password';
              showFormError(err, e && e.message === 'WRONG_PASSWORD'
                ? 'That is not the current master password.'
                : 'Could not change the password. Try again.');
              return false;
            });
          }
        }
      ]
    });
  }

  function showFormError(el, message) {
    el.textContent = message;
    el.hidden = false;
  }

  function verifyMasterPassword(password) {
    var env = state.envelope;
    return deriveWrapKey(password, b64ToBytes(env.kdf.salt), env.kdf.iterations).then(function (key) {
      return crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64ToBytes(env.key.iv), additionalData: TE.encode(KEY_AAD) },
        key,
        b64ToBytes(env.key.ct)
      );
    }).then(function () { return true; }).catch(function () { throw new Error('WRONG_PASSWORD'); });
  }

  function rewrapKey(newPassword, hint) {
    var env = state.envelope;
    var salt = randomBytes(16);
    var iterations = KDF_ITERATIONS;
    return deriveWrapKey(newPassword, salt, iterations).then(function (wrapKey) {
      var iv = randomBytes(12);
      return crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv, additionalData: TE.encode(KEY_AAD) },
        wrapKey,
        state.rawKey
      ).then(function (wrapped) {
        env.kdf = { algo: 'PBKDF2', hash: 'SHA-256', iterations: iterations, salt: bytesToB64(salt) };
        env.key = { iv: bytesToB64(iv), ct: bytesToB64(new Uint8Array(wrapped)) };
        env.hint = hint || '';
        env.updatedAt = nowISO();
      });
    });
  }

  function deleteLocalVault() {
    confirmModal({
      title: 'Delete this browser\'s vault?',
      message: 'The encrypted vault will be removed from this browser. This cannot be undone. Download a backup first if there is any chance you want it back.',
      confirmLabel: 'Delete from this browser',
      danger: true
    }).then(function (ok) {
      if (!ok) return;
      idbDel(RECORD_KEY).then(function () {
        if (state.rawKey) state.rawKey.fill(0);
        state.envelope = null;
        state.vaultKey = null;
        state.rawKey = null;
        state.payload = null;
        state.bio = null;
        state.meta = { lastExportAt: null, changeCount: 0, lastSaveAt: null, rev: 0 };
        state.conflict = false;
        $('#detailPane').replaceChildren();
        $('#list').replaceChildren();
        showLock('create');
        toast('Vault deleted from this browser');
      }).catch(function () {
        toast('Could not delete the vault.', { error: true });
      });
    });
  }

  /* ---------------------------------------------------------
     Auto-lock, visibility, shortcuts
     --------------------------------------------------------- */
  function humanDuration(seconds) {
    seconds = Math.max(0, Math.round(seconds));
    if (seconds < 60) return seconds + ' ' + plural(seconds, 'second');
    var parts = [];
    var d = Math.floor(seconds / 86400);
    var h = Math.floor((seconds % 86400) / 3600);
    var m = Math.floor((seconds % 3600) / 60);
    var s = seconds % 60;
    if (d) parts.push(d + ' ' + plural(d, 'day'));
    if (h) parts.push(h + ' ' + plural(h, 'hour'));
    if (m) parts.push(m + ' ' + plural(m, 'minute'));
    if (s) parts.push(s + ' ' + plural(s, 'second'));
    return parts.join(' ');
  }

  function bumpActivity() {
    if (state.locked || !state.payload) return;
    clearTimeout(idleTimer);
    var seconds = settings().autoLockSeconds;
    if (seconds > 0) {
      idleTimer = setTimeout(function () {
        lockVault('Locked after ' + humanDuration(seconds) + ' of inactivity.');
      }, seconds * 1000);
    }
  }

  function onVisibility() {
    if (state.locked || !state.payload) return;
    if (document.hidden) {
      flushSave();
      if (settings().lockOnHide) {
        setTimeout(function () {
          if (document.hidden) lockVault('Locked because the window was hidden.');
        }, 200);
      }
    } else {
      bumpActivity();
    }
  }

  function isTyping(el) {
    if (!el) return false;
    var tag = el.tagName;
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || el.isContentEditable;
  }

  function onGlobalKey(e) {
    if (e.defaultPrevented) return;
    var openDialog = document.querySelector('dialog[open]');

    if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
      e.preventDefault();
      if (!state.locked) { var s = $('#searchInput'); if (s) { s.focus(); s.select(); } }
      return;
    }
    if (openDialog) return;

    if (e.key === 'Escape') {
      var search = $('#searchInput');
      if (document.activeElement === search && search.value) {
        search.value = '';
        state.ui.query = '';
        renderList();
        return;
      }
      if (IS_MOBILE_MQ.matches && state.ui.selectedId && !state.locked) {
        closeDetail();
      }
      return;
    }

    if (state.locked || isTyping(e.target)) return;
    if (e.ctrlKey || e.metaKey || e.altKey) return;

    if (e.key === '/') {
      e.preventDefault();
      var input = $('#searchInput');
      if (input) input.focus();
    } else if (e.key === 'n' || e.key === 'N') {
      e.preventDefault();
      openNewItemModal();
    }
  }

  /* ---------------------------------------------------------
     Wiring
     --------------------------------------------------------- */
  function wireUI() {
    var authForm = $('#authForm');
    if (authForm) authForm.addEventListener('submit', onAuthSubmit);

    var authPw = $('#authPw');
    if (authPw) authPw.addEventListener('input', updateAuthMeter);

    var authPwToggle = $('#authPwToggle');
    if (authPwToggle) {
      authPwToggle.addEventListener('click', function () {
        var input = $('#authPw');
        if (!input) return;
        var hidden = input.type === 'password';
        input.type = hidden ? 'text' : 'password';
        authPwToggle.replaceChildren(icon(hidden ? 'eye-off' : 'eye'));
        authPwToggle.setAttribute('aria-label', hidden ? 'Hide password' : 'Show password');
      });
    }

    var hintBtn = $('#hintBtn');
    if (hintBtn) {
      hintBtn.addEventListener('click', function () {
        var el = $('#hintText');
        if (!el) return;
        var showing = !el.hidden;
        el.hidden = showing;
        if (!showing) el.textContent = state.envelope && state.envelope.hint ? state.envelope.hint : '';
        hintBtn.textContent = showing ? 'Show password hint' : 'Hide password hint';
      });
    }

    var restoreBtn = $('#restoreBtn');
    if (restoreBtn) restoreBtn.addEventListener('click', function () { pickFile('restore'); });

    var recoveryBtn = $('#recoveryBtn');
    if (recoveryBtn) recoveryBtn.addEventListener('click', openRecoveryUnlockModal);

    var lockDownload = $('#lockDownloadBtn');
    if (lockDownload) lockDownload.addEventListener('click', downloadStoredEnvelope);

    var bioUnlock = $('#bioUnlockBtn');
    if (bioUnlock) bioUnlock.addEventListener('click', unlockWithBiometrics);

    var forgetBtn = $('#forgetBtn');
    if (forgetBtn) forgetBtn.addEventListener('click', deleteLocalVault);

    var themeBtn = $('#themeBtn');
    if (themeBtn) themeBtn.addEventListener('click', toggleTheme);

    var lockBtn = $('#lockBtn');
    if (lockBtn) lockBtn.addEventListener('click', function () { lockVault('Locked manually.'); });

    var backupChip = $('#backupChip');
    if (backupChip) backupChip.addEventListener('click', openBackupModal);

    var settingsBtn = $('#settingsBtn');
    if (settingsBtn) settingsBtn.addEventListener('click', openSettingsModal);

    var addCat = $('#addCatBtn');
    if (addCat) addCat.addEventListener('click', function () { openCategoryModal(); });

    var menuBtn = $('#menuBtn');
    if (menuBtn) menuBtn.addEventListener('click', function () { toggleSidebar(); });

    var scrim = $('#scrim');
    if (scrim) scrim.addEventListener('click', function () { toggleSidebar(false); });

    var newBtn = $('#newItemBtn');
    if (newBtn) newBtn.addEventListener('click', openNewItemModal);

    var search = $('#searchInput');
    if (search) {
      search.addEventListener('input', function () {
        state.ui.query = search.value;
        renderList();
      });
    }

    var sortSel = $('#sortSelect');
    if (sortSel) {
      sortSel.addEventListener('change', function () {
        state.ui.sort = sortSel.value;
        renderList();
      });
    }

    var fileInput = $('#fileInput');
    if (fileInput) fileInput.addEventListener('change', onFilePicked);

    ['pointerdown', 'keydown', 'wheel', 'touchstart'].forEach(function (evt) {
      document.addEventListener(evt, bumpActivity, { passive: true });
    });
    document.addEventListener('pointerdown', retryClipboardClear, { passive: true });
    document.addEventListener('keydown', retryClipboardClear);
    window.addEventListener('focus', retryClipboardClear);
    document.addEventListener('visibilitychange', function () {
      if (!document.hidden) retryClipboardClear();
    });
    document.addEventListener('visibilitychange', onVisibility);
    document.addEventListener('keydown', onGlobalKey);
    window.addEventListener('pagehide', function () { flushSave(); });

    window.addEventListener('resize', function () {
      if (!IS_NARROW_MQ.matches) toggleSidebar(false);
      if (!state.locked) {
        if (!IS_MOBILE_MQ.matches) document.body.classList.remove('detail-open');
        else if (state.ui.selectedId) document.body.classList.add('detail-open');
      }
    });

    var mq = window.matchMedia('(prefers-color-scheme: dark)');
    if (mq.addEventListener) {
      mq.addEventListener('change', function () {
        if (themePref() === 'system') applyTheme('system');
      });
    }

    try {
      if ('BroadcastChannel' in window) {
        bc = new BroadcastChannel('keyvault');
        bc.onmessage = function (ev) {
          var msg = ev.data || {};
          if (msg.type === 'saved' && !state.locked) triggerConflict();
        };
      }
    } catch (e) { bc = null; }
  }

  /* ---------------------------------------------------------
     Start
     --------------------------------------------------------- */
  try {
    boot();
  } catch (e) {
    console.error(e);
    hideBoot();
    var screen = $('#lockScreen');
    if (screen) screen.hidden = false;
    authError('KeyVault could not start in this browser.');
  }
})();
