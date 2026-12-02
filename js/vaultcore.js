// CipherVault core v2 — master-key design.
// vault = header + blobs. header: {salt-less wraps:[{m:'pin'|'bio', salt, iv, ct(wrapped master)}],
//   entries:[{n,sz,iv}], policy}. Blobs encrypted under AES-256-GCM(master).
// unlock with ANY configured credential (PIN, password or biometric seed) unwraps the master.
(function (root) {
  'use strict';
  const enc = new TextEncoder();
  const MAGIC = [0x43, 0x56, 0x4c, 0x54, 0x02]; // "CVLT" v2

  const u8 = b => (b instanceof Uint8Array ? b : new Uint8Array(b));
  const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; };
  function b64(u) { let s = ''; for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s); }
  function unb64(s) { const bin = atob(s); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; }
  async function randBytes(n) { const b = new Uint8Array(n); crypto.getRandomValues(b); return b; }

  async function kdf(pass, salt, iter) {
    const base = await crypto.subtle.importKey('raw', enc.encode(String(pass)), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: u8(salt), iterations: iter }, base, 256);
    return crypto.subtle.importKey('raw', bits, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }
  async function aesKeyFromBytes(b32) { return crypto.subtle.importKey('raw', u8(b32), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']); }

  // credentials: [{m:'pin'|'password'|'bio', pass:string}, ...]
  async function seal(files, credentials, policy) {
    const master = await randBytes(32);
    const mkey = await aesKeyFromBytes(master);
    const wraps = [];
    for (const cr of credentials) {
      const salt = await randBytes(16);
      const k = await kdf(cr.pass, salt, 150000);
      const iv = await randBytes(12);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, master));
      wraps.push({ m: cr.m, salt: b64(salt), iv: b64(iv), ct: b64(ct) });
    }
    const entries = [];
    let blob = new Uint8Array(0);
    for (const f of files) {
      const iv = await randBytes(12);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, mkey, u8(f.data)));
      entries.push({ n: f.name, sz: ct.length, iv: b64(iv) });
      blob = concat(blob, ct);
    }
    const header = { wraps, entries, policy: policy || { maxTries: 5, onExceed: 'vault', targets: [], passes: 3 } };
    const hb = enc.encode(JSON.stringify(header));
    const head = new Uint8Array(MAGIC.length + 4 + hb.length);
    head.set(MAGIC, 0);
    head.set([(hb.length >> 24) & 255, (hb.length >> 16) & 255, (hb.length >> 8) & 255, hb.length & 255], MAGIC.length);
    head.set(hb, MAGIC.length + 4);
    return concat(head, blob);
  }

  function peek(vaultBuf) {
    const v = u8(vaultBuf);
    for (let i = 0; i < MAGIC.length; i++) if (v[i] !== MAGIC[i]) throw new Error('Not a CipherVault file (v2)');
    const hlen = (v[5] << 24) | (v[6] << 16) | (v[7] << 8) | v[8];
    const header = JSON.parse(new TextDecoder().decode(v.slice(MAGIC.length + 4, MAGIC.length + 4 + hlen)));
    return { header, dataStart: MAGIC.length + 4 + hlen };
  }

  // try to unwrap the master with this pass against every wrap.
  //
  // Wraps marked m:'duress' are SKIPPED here on purpose. A duress PIN must be
  // verifiable (so we can detect it) but must NEVER open the vault - otherwise
  // entering it would hand over the contents instead of destroying them.
  async function unwrap(header, pass) {
    for (const w of header.wraps) {
      if (w.m === 'duress') continue;
      try {
        const k = await kdf(pass, unb64(w.salt), 150000);
        const m = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(w.iv) }, k, unb64(w.ct));
        return m;
      } catch (e) { /* try next wrap */ }
    }
    throw new Error('Wrong PIN / password / biometric');
  }

  // Does this pass match the duress credential? Tested separately from unwrap so
  // the two paths can never be confused. Returns true only on an exact match
  // against a wrap explicitly marked as duress.
  async function isDuress(header, pass) {
    const duress = (header.wraps || []).filter(w => w.m === 'duress');
    if (!duress.length) return false;
    for (const w of duress) {
      try {
        const k = await kdf(pass, unb64(w.salt), 150000);
        await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(w.iv) }, k, unb64(w.ct));
        return true;
      } catch (e) { /* not this one */ }
    }
    return false;
  }

  async function openVault(vaultBuf, pass) {
    const { header, dataStart } = peek(vaultBuf);
    const v = u8(vaultBuf);
    const master = await unwrap(header, pass);
    const mkey = await aesKeyFromBytes(master);
    const out = [];
    let off = dataStart;
    for (const e of header.entries) {
      const ct = v.slice(off, off + e.sz); off += e.sz;
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(e.iv) }, mkey, ct);
      out.push({ name: e.n, data: new Uint8Array(pt) });
    }
    return { entries: out, policy: header.policy };
  }

  function setTries(vaultBuf, triesLeft) {
    const { header, dataStart } = peek(vaultBuf);
    const v = u8(vaultBuf).slice();
    header.triesLeft = triesLeft;
    const hb = enc.encode(JSON.stringify(header));
    const head = new Uint8Array(MAGIC.length + 4 + hb.length);
    head.set(MAGIC, 0);
    head.set([(hb.length >> 24) & 255, (hb.length >> 16) & 255, (hb.length >> 8) & 255, hb.length & 255], MAGIC.length);
    head.set(hb, MAGIC.length + 4);
    return concat(head, v.slice(dataStart));
  }
  function shredBytes(buf, passes) {
    const b = u8(buf);
    for (let p = 0; p < passes; p++) b.fill(p % 3 === 0 ? 0 : (p % 3 === 1 ? 0xFF : 0x5A));
    crypto.getRandomValues(b.subarray(0, Math.min(b.length, 64)));
    return b;
  }

  root.Vault = { seal, peek, openVault, setTries, isDuress, deriveKey: kdf, randBytes, shredBytes, b64, unb64, MAGIC };
})(typeof window !== 'undefined' ? window : globalThis);
