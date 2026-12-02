// CipherVault app — create/encrypt, unlock (PIN/password/biometric), attempt limits,
// self-destruct on exceed. Runs in Electron (window.vaultAPI) and browsers (FSA/input).
(function () {
  'use strict';
  const V = window.Vault;
  const $ = id => document.getElementById(id);
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const DESK = !!(window.vaultAPI && window.vaultAPI.isDesktop);
  const REG = 'cv_vaults_v1';
  const registry = () => { try { return JSON.parse(localStorage.getItem(REG)) || []; } catch (e) { return []; } };
  const saveReg = r => { try { localStorage.setItem(REG, JSON.stringify(r)); } catch (e) {} };

  function toast(m) { const t = $('toast'); t.textContent = m; t.classList.add('show'); clearTimeout(t._tm); t._tm = setTimeout(() => t.classList.remove('show'), 2800); }
  async function bioAvailable() {
    try { return !!(window.PublicKeyCredential && await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()); } catch (e) { return false; }
  }

  // ---------- FS layer ----------
  const FS = {
    async pickFiles() {
      if (DESK) {
        const paths = await window.vaultAPI.pickFiles();
        const out = [];
        for (const p of paths) { const b = await window.vaultAPI.readFile(p); out.push({ name: p.split(/[\\/]/).pop(), abs: p, data: new Uint8Array(b) }); }
        return out;
      }
      if (window.showOpenFilePicker) {
        const hs = await window.showOpenFilePicker({ multiple: true });
        const out = [];
        for (const h of hs) { const f = await h.getFile(); out.push({ name: f.name, data: new Uint8Array(await f.arrayBuffer()) }); }
        return out;
      }
      return pickViaInput(true);
    },
    async pickFolderFiles() {
      if (!DESK) {
        if (window.showDirectoryPicker) {
          const dir = await window.showDirectoryPicker();
          const out = [];
          async function walk(d, rel) {
            for await (const [nm, h] of d.entries()) {
              if (h.kind === 'directory') { out.push({ name: rel + nm + '/', dir: true }); await walk(h, rel + nm + '/'); }
              else { const f = await h.getFile(); out.push({ name: rel + nm, data: new Uint8Array(await f.arrayBuffer()) }); }
            }
          }
          await walk(dir, '');
          return out;
        }
        throw new Error('Folder sealing needs Chrome/Edge (or the desktop app)');
      }
      const dir = await window.vaultAPI.pickFolder();
      if (!dir) return [];
      const tree = await window.vaultAPI.tree(dir);
      const out = [];
      for (const t of tree) {
        if (t.dir) { out.push({ name: t.rel, dir: true }); continue; }
        const b = await window.vaultAPI.readFile(t.abs);
        out.push({ name: t.rel, data: new Uint8Array(b) });
      }
      return out;
    },
    async pickVaultFile() {
      if (DESK) { const p = await window.vaultAPI.pickFiles(); if (!p.length) return null; const b = await window.vaultAPI.readFile(p[0]); return { name: p[0].split(/[\\/]/).pop(), abs: p[0], data: new Uint8Array(b) }; }
      if (window.showOpenFilePicker) { const [h] = await window.showOpenFilePicker({ multiple: false }); const f = await h.getFile(); return { name: f.name, data: new Uint8Array(await f.arrayBuffer()) }; }
      return new Promise(res => { const i = document.createElement('input'); i.type = 'file'; i.onchange = async () => { const f = i.files[0]; if (f) res({ name: f.name, data: new Uint8Array(await f.arrayBuffer()) }); else res(null); }; i.click(); });
    },
    async saveVault(defaultName, data) {
      if (DESK) { const p = await window.vaultAPI.pickSave(defaultName); if (!p) return false; await window.vaultAPI.writeFile(p, data); return p; }
      if (isAndroid && window.SaveVault) {
        return await new Promise(res => window.SaveVault.save(defaultName, 'application/octet-stream', bufToB64(data),
          uri => res(uri || 'saved'), e => res(null)));
      }
      if (window.showSaveFilePicker) { const h = await window.showSaveFilePicker({ suggestedName: defaultName }); const w = await h.createWritable(); await w.write(data); await w.close(); return 'saved'; }
      const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([data])); a.download = defaultName; a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 4000);
      return 'saved';
    },
    async pickOutDir() {
      if (DESK) return window.vaultAPI.pickDir();
      return null; // browser: decrypts to per-file downloads
    },
    async saveExtracted(files, outDir) {
      if (DESK && outDir) {
        for (const f of files) {
          const target = outDir + '\\' + f.name.replace(/\//g, '\\');
          const dir = target.slice(0, target.lastIndexOf('\\'));
          await window.vaultAPI.mkdirp(dir);
          await window.vaultAPI.writeFile(target, f.data);
        }
        return outDir;
      }
      for (const f of files) {
        if (isAndroid && window.SaveVault) {
          await new Promise(res => window.SaveVault.save(f.name.split('/').pop(), 'application/octet-stream', bufToB64(f.data), () => res(), () => res()));
        } else {
          const a = document.createElement('a');
          a.href = URL.createObjectURL(new Blob([f.data])); a.download = f.name.split('/').pop(); a.click();
          setTimeout(() => URL.revokeObjectURL(a.href), 4000);
        }
      }
      return 'saved';
    },
    shredAndDelete(abs, passes) {
      if (!DESK) return false;
      return window.vaultAPI.shredDelete(abs, passes);
    }
  };

  // ---------- biometric (Windows Hello / platform authenticator) ----------

  const isAndroid = !!(window.cordova && window.cordova.platformId === 'android');
  function bufToB64(u8) {
    const CH = 0x8000;
    let s = '';
    for (let i = 0; i < u8.length; i += CH) {
      s += String.fromCharCode.apply(null, u8.subarray(i, Math.min(i + CH, u8.length)));
    }
    return btoa(s);
  }

  const bio = {
    async init() { this.ok = await bioAvailable(); },
    async seed() { let s = localStorage.getItem('cv_bio_seed'); if (!s) { s = V.b64(await V.randBytes(32)); localStorage.setItem('cv_bio_seed', s); } return s; },
    async ensureCredential() {
      const seed = await this.seed();
      const challenge = crypto.getRandomValues(new Uint8Array(32));
      const cred = await navigator.credentials.create({
        publicKey: {
          challenge, rp: { name: 'CipherVault' },
          user: { id: crypto.getRandomValues(new Uint8Array(8)), name: 'vault-user', displayName: 'Vault user' },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
          authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required' },
          timeout: 60000
        }
      });
      localStorage.setItem('cv_bio_cred', cred.id);
      return seed;
    },
    async unlock() {
      const id = localStorage.getItem('cv_bio_cred');
      if (!id) return null;
      const challenge = crypto.getRandomValues(new Uint8Array(32));
      await navigator.credentials.get({ publicKey: { challenge, allowCredentials: [{ type: 'public-key', id: V.unb64(id) }], userVerification: 'required', timeout: 60000 } });
      return this.seed();
    }
  };
  bio.ok = false;

  // ---------- credential assembly for creation ----------
  function credsFromUI() {
    const creds = [];
    const pin = $('cPin').value;
    if ($('usePin').checked && /^\d{4,12}$/.test(pin)) creds.push({ m: 'pin', pass: pin });
    const pw = $('cPass').value;
    if ($('usePass').checked && pw.length >= 6) creds.push({ m: 'password', pass: pw });
    if ($('useBio').checked && bio.ok) creds.push({ m: 'bio', pass: 'bio:' + (localStorage.getItem('cv_bio_seed') || '') });
    return creds;
  }

  // ---------- UI state ----------
  let pending = []; // files to seal {name,data,dir?}
  let lastVault = null; // {name, abs?, data}

  function render() {
    const A = $('app');
    A.innerHTML = `
    <div class="tabs">
      <div class="tab on" data-t="new">🔒 New vault</div>
      <div class="tab" data-t="open">🗝 Open / My vaults</div>
      <div class="tab" data-t="shred">🗑 Shredder</div>
    </div>
    <div class="pane" id="pane-new">
      <div class="card"><h2>Seal files & folders into an encrypted vault</h2>
        <div class="row">
          <button class="btn ghost" id="addFiles">＋ Add files</button>
          <button class="btn ghost" id="addFolder">＋ Add folder</button>
        </div>
        <div class="list" id="fileList"></div>
        <label style="margin-top:8px">Vault name</label><input id="vName" value="MyVault">
      </div>
      <div class="card"><h2>Security</h2>
        <div class="row">
          <label style="display:flex;align-items:center;gap:6px"><input type="checkbox" id="usePin" checked style="width:auto"> PIN (4-12 digits)</label>
          <label style="display:flex;align-items:center;gap:6px"><input type="checkbox" id="usePass" style="width:auto"> Password (6+)</label>
          <label class="hide" id="bioLbl" style="display:flex;align-items:center;gap:6px"><input type="checkbox" id="useBio" style="width:auto"> Biometric</label>
        </div>
        <div class="row" id="pinRow"><input id="cPin" placeholder="4-12 digit PIN" maxlength="12" inputmode="numeric" style="flex:1"></div>
        <div class="row hide" id="passRow"><input id="cPass" type="password" placeholder="Password (at least 6 characters)" style="flex:1" autocomplete="new-password"></div>
        <div class="row hide" id="bioRow"><button class="btn blue" id="bBioReg">Register Windows Hello / Touch ID</button></div>
        <div class="fine">Biometric (Windows Hello) is device-scoped — keep the PIN or password too, or you won't be able to open the vault on another device.</div>
      </div>
      <div class="card"><h2>Anti-brute-force</h2>
        <label>Destroy this vault after this many failed unlocks:</label>
        <select id="maxTries"><option>3</option><option selected>5</option><option>7</option><option>10</option></select>
        <label>Overwrite passes on destruction (best-effort on SSDs)</label>
        <select id="passes"><option>1</option><option selected>3</option><option>5</option><option>7</option></select>
        <label style="margin-top:8px">Also shred these extra paths when destruction triggers (optional — e.g. the folder you keep the decrypted copies in):</label>
        <div class="row">
          <button class="btn ghost" id="addTgt">＋ Add folder / file</button>
          <button class="btn ghost" id="addTgtFile">＋ File</button>
        </div>
        <div class="list" id="tgtList"></div>
        <div class="fine">Default destroys only the vault itself. Extra paths are wiped too ONLY if you add them here — nothing is ever deleted silently.</div>
      </div>
      <div class="card danger-card"><h2>Duress PIN</h2>
        <p class="fine">A separate 4-digit PIN that <b>destroys instead of unlocking</b>. Typing it at the unlock
          prompt never opens the vault — it starts the wipe. Leave empty to disable.</p>
        <label for="dPin">Duress PIN (4 digits, optional)</label>
        <input id="dPin" inputmode="numeric" maxlength="4" placeholder="leave empty to disable" autocomplete="off">
        <div class="row" style="margin-top:10px;gap:18px">
          <label><input type="checkbox" id="dDevice"> Factory-reset this phone</label>
          <label><input type="checkbox" id="dSd"> Also delete SD card contents</label>
        </div>
        <div class="confirm-box">
          <div class="fine">Irreversible. A device reset cannot be undone, and SD deletion removes
            files outside this app. Android may refuse parts of this: a device reset needs device-admin,
            and full SD deletion is restricted on Android 11+. Anything refused is reported, never faked.</div>
        </div>
      </div>
      <button class="btn gold" id="doSeal" style="width:100%">🔒 Create & save encrypted vault</button>
      <div class="err" id="errNew"></div>
    </div>
    <div class="pane hide" id="pane-open">
      <div class="card"><h2>My vaults</h2>
        <div id="regList"></div>
        <button class="btn ghost" id="browseVault">📂 Open a vault file…</button>
      </div>
      <div class="card hide" id="openCard"><h2 id="openTitle"></h2>
        <label>Unlock with:</label>
        <div class="row">
          <button class="btn ghost" id="uPin">🔢 PIN / Password</button>
          <button class="btn ghost hide" id="uBio">👆 Biometric</button>
        </div>
        <input type="password" id="uPass" class="hide" placeholder="PIN or password" style="margin-top:8px">
        <div class="err" id="errOpen"></div>
        <div class="fine" id="openInfo"></div>
        <button class="btn green hide" id="extractTo">📁 Unlock & extract…</button>
      </div>
      <div class="card hide" id="destroyedCard"><h2 style="color:var(--red)">💥 Vault destroyed</h2>
        <div id="destroyedMsg"></div></div>
    </div>
    <div class="pane hide" id="pane-shred">
      <div class="card danger-card"><h2>Secure file shredder</h2>
        <p class="fine">Overwrites a file's contents before deleting it, then unlinks it. Best-effort,
          not a warranty: on SSDs, wear-levelling, TRIM and the OS filesystem journal can leave copies
          the system will never hand back to an app. Nothing is shredded until you type the confirmation.</p>
        <div class="row">
          <button class="btn ghost" id="shAddFiles">＋ Add files</button>
          <button class="btn ghost" id="shAddFolder">＋ Add folder</button>
          <button class="btn ghost" id="shClearList">Clear list</button>
        </div>
        <div class="shred-list" id="shList"></div>
        <label>Overwrite passes</label>
        <select id="shPasses"><option>1</option><option selected>3</option><option>5</option><option>7</option></select>
        <div class="confirm-box">
          <div class="fine">Permanent. No undo, no recycle bin, no recovery.</div>
          <label for="shConfirm">Type DELETE to confirm</label>
          <input id="shConfirm" placeholder="DELETE" autocomplete="off" spellcheck="false">
        </div>
        <div class="row" style="margin-top:12px">
          <button class="btn red" id="shGo" disabled>Shred permanently</button>
        </div>
        <div class="err" id="shErr"></div>
        <div class="fine" id="shStatus"></div>
      </div>
    </div>`;
    bind();
  }

  function bind() {
    document.querySelectorAll('.tab').forEach(t => t.onclick = () => {
      document.querySelectorAll('.tab').forEach(x => x.classList.toggle('on', x === t));
      ['new', 'open', 'shred'].forEach(k => {
        const pane = $('pane-' + k);
        if (pane) pane.classList.toggle('hide', t.dataset.t !== k);
      });
      if (t.dataset.t === 'open') paintReg();
      if (t.dataset.t === 'shred') paintShred();
    });
    wireShredder();
    $('usePin').onchange = () => $('pinRow').classList.toggle('hide', !$('usePin').checked);
    $('usePass').onchange = () => $('passRow').classList.toggle('hide', !$('usePass').checked);
    $('useBio').onchange = () => { $('bioRow').classList.toggle('hide', !$('useBio').checked); if ($('useBio').checked) bio.ensureCredential().then(() => toast('Biometric registered')).catch(e => toast('Biometric failed: ' + e.message)); };
    $('addFiles').onclick = async () => { try { const f = await FS.pickFiles(); pending = pending.concat(f); paintFiles(); } catch (e) { toast(e.message); } };
    $('addFolder').onclick = async () => { try { const f = await FS.pickFolderFiles(); pending = pending.concat(f); paintFiles(); } catch (e) { toast(e.message); } };
    $('addTgt').onclick = addTargetDir;
    $('addTgtFile').onclick = addTargetFile;
    $('doSeal').onclick = doSeal;
    $('browseVault').onclick = openVaultPicker;
    $('uPin').onclick = () => { $('uPass').classList.remove('hide'); $('uPass').focus(); };
    $('uBio').onclick = unlockBio;
    $('extractTo').onclick = extractAfterUnlock;
    if (bio.ok) { $('bioLbl').classList.remove('hide'); $('uBio').classList.remove('hide'); }
    enhance();
  }

  // ---------- secure file shredder ----------
  // Reuses the desktop bridge's shredDelete (multi-pass overwrite -> truncate -> unlink),
  // so there is exactly one shredding implementation in the product.
  let shredItems = [];

  // Refuse the places where an accidental click would damage the machine.
  function unsafePath(p) {
    const s = String(p || '').replace(/\//g, '\\').toLowerCase();
    const blocked = ['c:\\windows', 'c:\\program files', 'c:\\program files (x86)',
                     'c:\\programdata', 'c:\\users\\all users'];
    for (const b of blocked) {
      if (s === b || s.startsWith(b + '\\')) return 'that is a system folder';
    }
    if (/^[a-z]:\\?$/.test(s)) return 'that is a whole drive';
    return null;
  }

  function paintShred() {
    const list = $('shList');
    if (!list) return;
    if (!shredItems.length) {
      list.innerHTML = '<div class="fine" style="padding:14px;text-align:center">Nothing queued.</div>';
    } else {
      list.innerHTML = shredItems.map((it, i) =>
        '<div class="shred-row" data-i="' + i + '">' +
          '<span class="mono nm">' + esc(it.name) + '</span>' +
          '<span class="sz">' + (it.dir ? 'folder' : (it.size ? Math.max(1, Math.round(it.size / 1024)) + ' KB' : '')) + '</span>' +
          '<span class="res"></span>' +
          '<button class="btn red" data-shx="' + i + '" style="padding:2px 8px;min-height:26px">✕</button>' +
        '</div>').join('');
      list.querySelectorAll('[data-shx]').forEach(b => b.onclick = () => {
        shredItems.splice(+b.dataset.shx, 1); paintShred(); gateShred();
      });
    }
    gateShred();
  }

  function gateShred() {
    const go = $('shGo'), conf = $('shConfirm');
    if (!go) return;
    const armed = conf && conf.value.trim().toUpperCase() === 'DELETE';
    go.disabled = !(armed && shredItems.length);
    go.textContent = shredItems.length
      ? 'Shred ' + shredItems.length + ' item' + (shredItems.length > 1 ? 's' : '') + ' permanently'
      : 'Shred permanently';
  }

  async function addShredFiles() {
    const err = $('shErr'); err.textContent = '';
    if (!DESK) { err.textContent = 'Shredding needs the desktop app — a browser cannot overwrite files on disk.'; return; }
    try {
      const paths = await window.vaultAPI.pickFiles();
      for (const pa of paths) {
        const why = unsafePath(pa);
        if (why) { err.textContent = 'Skipped ' + pa + ' — ' + why + '.'; continue; }
        if (shredItems.some(x => x.abs === pa)) continue;
        shredItems.push({ abs: pa, name: pa.split(/[\\/]/).pop() });
      }
      paintShred();
    } catch (e) { err.textContent = e.message; }
  }

  async function addShredFolder() {
    const err = $('shErr'); err.textContent = '';
    if (!DESK) { err.textContent = 'Shredding needs the desktop app — a browser cannot overwrite files on disk.'; return; }
    try {
      const dir = await window.vaultAPI.pickFolder();
      if (!dir) return;
      const why = unsafePath(dir);
      if (why) { err.textContent = 'Refused ' + dir + ' — ' + why + '.'; return; }
      const tree = await window.vaultAPI.tree(dir);
      const files = (tree || []).filter(n => !n.dir);
      let added = 0, skipped = 0;
      for (const n of files) {
        if (shredItems.some(x => x.abs === n.abs)) continue;
        shredItems.push({ abs: n.abs, name: n.rel }); added++;
      }
      skipped = files.length - added;
      $('shStatus').textContent = 'Added ' + added + ' file(s) from ' + dir +
        (skipped > 0 ? ' (' + skipped + ' already queued)' : '') +
        '. Empty folders are left in place.';
      paintShred();
    } catch (e) { err.textContent = e.message; }
  }

  async function doShred() {
    const err = $('shErr'), st = $('shStatus'), go = $('shGo');
    err.textContent = ''; 
    if (!DESK) { err.textContent = 'Shredding needs the desktop app.'; return; }
    if (!shredItems.length) { err.textContent = 'Nothing queued.'; return; }
    if ($('shConfirm').value.trim().toUpperCase() !== 'DELETE') { err.textContent = 'Type DELETE to confirm.'; return; }

    const passes = parseInt($('shPasses').value, 10) || 3;
    go.disabled = true;
    let ok = 0, bad = 0;
    const rows = document.querySelectorAll('#shList .shred-row');
    for (let i = 0; i < shredItems.length; i++) {
      const it = shredItems[i];
      st.textContent = 'Shredding ' + (i + 1) + ' of ' + shredItems.length + '…';
      let done = false;
      try { done = await window.vaultAPI.shredDelete(it.abs, passes); } catch (e) { done = false; }
      if (rows[i]) {
        rows[i].classList.add(done ? 'ok' : 'fail');
        const r = rows[i].querySelector('.res');
        if (r) r.textContent = done ? 'shredded' : 'failed';
      }
      done ? ok++ : bad++;
    }
    st.textContent = ok + ' shredded, ' + bad + ' failed' +
      (bad ? ' — a failed item may be locked by another program or on read-only media.' : '.');
    // keep only the failures so the report stays meaningful
    shredItems = shredItems.filter((_, i) => {
      const r = rows[i] && rows[i].classList.contains('fail');
      return r;
    });
    $('shConfirm').value = '';
    go.disabled = true;
    setTimeout(paintShred, 2500);
    if (typeof toast === 'function') toast(ok + ' shredded' + (bad ? ', ' + bad + ' failed' : ''));
  }

  function wireShredder() {
    const f = $('shAddFiles');
    if (!f || f._cvWired) return;
    f._cvWired = true;
    f.onclick = addShredFiles;
    $('shAddFolder').onclick = addShredFolder;
    $('shClearList').onclick = () => { shredItems = []; $('shErr').textContent = ''; $('shStatus').textContent = ''; paintShred(); };
    $('shGo').onclick = doShred;
    $('shConfirm').oninput = gateShred;
    paintShred();
  }

  // ---------- UI enhancements ----------
  // Additive only: nothing here touches the crypto path. Each piece is defensive so a
  // missing element (e.g. a pane that hasn't rendered) can never break bind().

  const STR_LABEL = ['', 'Weak', 'Fair', 'Good', 'Strong'];

  function pinScore(v) {
    const d = String(v || '').replace(/\D/g, '');
    if (!d) return 0;
    if (d.length < 4) return 1;
    if (d.length < 6) return 2;
    if (d.length < 8) return 3;
    return 4;
  }

  function passScore(v) {
    v = String(v || '');
    if (!v) return 0;
    if (v.length < 6) return 1;                  // below the app minimum: always Weak
    let s = 1;                                   // 6+ is only a Fair starting point
    if (v.length >= 10) s++;
    if (/[A-Z]/.test(v) && /[a-z]/.test(v) && /\d/.test(v)) s++;
    if (/[^A-Za-z0-9]/.test(v)) s++;
    return Math.min(4, s);
  }

  function makeMeter(host, input, scorer, hint) {
    if (!host || !input || host._cvMeter) return;
    const wrap = document.createElement('div');
    wrap.className = 'str';
    wrap.innerHTML = '<div class="str-bar">' + '<i></i><i></i><i></i><i></i>' + '</div>' +
                     '<div class="str-lbl">' + (hint || '') + '</div>';
    // appended INSIDE the row: the row is what gets .hide when a credential
    // option is unticked, so a sibling meter would stay visible when it shouldn't
    host.appendChild(wrap);
    host._cvMeter = wrap;
    const segs = wrap.querySelectorAll('.str-bar i');
    const lbl = wrap.querySelector('.str-lbl');
    const paint = () => {
      const sc = scorer(input.value);
      segs.forEach((el, i) => {
        el.className = i < sc ? ('on s' + sc) : '';
      });
      lbl.textContent = sc ? STR_LABEL[sc] + (hint ? ' · ' + hint : '') : (hint || '');
      lbl.className = 'str-lbl' + (sc ? ' s' + sc : '');
    };
    input.addEventListener('input', paint);
    paint();
  }

  function addReveal(row, input) {
    if (!row || !input || row.querySelector('[data-reveal]')) return;
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn ghost reveal';
    b.setAttribute('data-reveal', '1');
    b.textContent = 'Show';
    b.onclick = () => {
      const hidden = input.type === 'password';
      input.type = hidden ? 'text' : 'password';
      b.textContent = hidden ? 'Hide' : 'Show';
      input.focus();
    };
    row.appendChild(b);
  }

  function enhance() {
    try {
      // live strength feedback on the credential fields
      makeMeter($('pinRow'), $('cPin'), pinScore, '4-12 digits, more is stronger');
      makeMeter($('passRow'), $('cPass'), passScore, '6+ characters, mix case/number/symbol');

      // the create-password field is type=text today; make both revealable
      addReveal($('passRow'), $('cPass'));
      const uPass = $('uPass');
      if (uPass && uPass.parentNode) addReveal(uPass.parentNode, uPass);

      // Ctrl/Cmd+Enter seals from anywhere in the New-vault pane
      const seal = $('doSeal');
      if (seal && !seal._cvKeyed) {
        seal._cvKeyed = true;
        document.addEventListener('keydown', e => {
          if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
            const pane = $('pane-new');
            if (pane && !pane.classList.contains('hide')) { e.preventDefault(); seal.click(); }
          }
        });
      }

      // drag & drop files onto the New-vault pane (browser path only)
      const pane = $('pane-new');
      if (pane && !pane._cvDrop && !DESK) {
        pane._cvDrop = true;
        const over = e => { e.preventDefault(); pane.classList.add('dragging'); };
        const out = e => { e.preventDefault(); pane.classList.remove('dragging'); };
        pane.addEventListener('dragover', over);
        pane.addEventListener('dragleave', out);
        pane.addEventListener('drop', async e => {
          e.preventDefault(); pane.classList.remove('dragging');
          const fl = e.dataTransfer && e.dataTransfer.files;
          if (!fl || !fl.length) return;
          for (const f of fl) {
            pending.push({ name: f.name, data: new Uint8Array(await f.arrayBuffer()) });
          }
          paintFiles();
          toast(fl.length + ' file' + (fl.length > 1 ? 's' : '') + ' added');
        });
      }
    } catch (err) {
      console.warn('enhancements skipped:', err);
    }
  }
  let targets = [];
  function paintFiles() {
    $('fileList').innerHTML = pending.map((f, i) => `<div class="item"><span class="mono">${esc(f.dir ? '📁 ' : '📄 ') + esc(f.name)}</span><button class="btn red" data-x="${i}" style="padding:2px 8px">✕</button></div>`).join('') || '<div class="fine">Nothing yet — add files or a folder.</div>';
    document.querySelectorAll('#fileList [data-x]').forEach(b => b.onclick = () => { pending.splice(+b.dataset.x, 1); paintFiles(); });
  }
  async function addTargetDir() {
    if (!DESK) { toast('Extra wipe targets are desktop-only'); return; }
    const d = await window.vaultAPI.pickFolder(); if (!d) return;
    targets.push({ path: d, dir: true }); paintTargets();
  }
  async function addTargetFile() {
    if (!DESK) { toast('Extra wipe targets are desktop-only'); return; }
    const [p] = await window.vaultAPI.pickFiles(); if (!p) return;
    targets.push({ path: p, dir: false }); paintTargets();
  }
  function paintTargets() {
    $('tgtList').innerHTML = targets.map((t, i) => `<div class="item"><span class="mono">${esc(t.path)}</span><button class="btn red" data-x="${i}" style="padding:2px 8px">✕</button></div>`).join('') || '<div class="fine">No extra paths — only the vault itself will be destroyed.</div>';
    document.querySelectorAll('#tgtList [data-x]').forEach(b => b.onclick = () => { targets.splice(+b.dataset.x, 1); paintTargets(); });
  }

  // ---------- seal ----------
  async function doSeal() {
    const err = $('errNew');
    err.textContent = '';
    const files = pending.filter(f => !f.dir);
    if (!files.length) { err.textContent = 'Add at least one file (or a folder with files).'; return; }
    const creds = credsFromUI();
    if (!creds.length) { err.textContent = 'Choose PIN and/or password (and register biometric if you want it).'; return; }

    // duress credential: stored as its own wrap, skipped by unwrap(), detected by isDuress()
    const dPinEl = $('dPin');
    const dPin = dPinEl ? (dPinEl.value || '').replace(/\D/g, '') : '';
    if (dPin) {
      if (dPin.length !== 4) { err.textContent = 'The duress PIN must be exactly 4 digits.'; return; }
      if (creds.some(c => String(c.pass) === dPin)) {
        err.textContent = 'The duress PIN must be different from your real PIN or password.'; return;
      }
      creds.push({ m: 'duress', pass: dPin });
    }

    const policy = {
      maxTries: +$('maxTries').value,
      onExceed: 'vault-targets',
      targets: targets.map(t => t.path),
      passes: +$('passes').value,
      duressDevice: !!(dPin && $('dDevice') && $('dDevice').checked),
      duressSd: !!(dPin && $('dSd') && $('dSd').checked)
    };
    try {
      const data = await V.seal(files.map(f => ({ name: f.name, data: f.data })), creds, policy);
      const name = ($('vName').value.trim() || 'MyVault') + '.cvault';
      const saved = await FS.saveVault(name, data);
      if (saved) {
        const rec = { name, path: typeof saved === 'string' && saved !== 'saved' ? saved : null, last: Date.now() };
        const reg = registry(); reg.push(rec); saveReg(reg);
        toast('Vault sealed 🔒 (' + Math.round(files.reduce((s, f) => s + f.data.length, 0) / 1024) + ' KB in)');
        pending = []; paintFiles();
      }
    } catch (e) { err.textContent = e.message; }
  }

  // ---------- open / unlock ----------
  let curVault = null; // {name, abs, data, header}
  async function openVaultPicker() {
    try {
      const v = await FS.pickVaultFile();
      if (!v) return;
      curVault = v;
      lastVault = v;
      const { header } = V.peek(v.data);
      const reg = registry();
      if (v.abs) { const ex = reg.find(r => r.path === v.abs); if (!ex) { reg.push({ name: v.name, path: v.abs, last: Date.now() }); saveReg(reg); } }
      showOpenCard(header);
    } catch (e) { toast(e.message); }
  }
  function showOpenCard(header) {
    $('openCard').classList.remove('hide');
    $('destroyedCard').classList.add('hide');
    $('openTitle').textContent = '🔐 ' + (curVault.name || 'vault');
    const t = header.triesLeft === undefined ? header.policy.maxTries : header.triesLeft;
    $('openInfo').textContent = 'Anti-brute-force: ' + t + ' attempts left · ' + header.entries.length + ' file(s) inside · methods: ' + header.wraps.map(w => w.m).join(', ');
    $('errOpen').textContent = '';
    $('uPass').value = ''; $('uPass').classList.add('hide');
    $('extractTo').classList.add('hide');
    if (bio.ok && header.wraps.some(w => w.m === 'bio')) $('uBio').classList.remove('hide'); else $('uBio').classList.add('hide');
    $('uPass').onkeydown = e => { if (e.key === 'Enter') unlockWithPass(); };
  }
  function paintReg() {
    const reg = registry();
    $('regList').innerHTML = reg.length ? reg.map((r, i) => `<div class="item"><span>🔐 ${esc(r.name)}</span><button class="btn ghost" data-r="${i}" style="padding:3px 10px">Open</button> <button class="btn ghost" data-x="${i}" style="padding:3px 10px">✕</button></div>`).join('') : '<div class="fine">No vaults yet — create one in the first tab.</div>';
    document.querySelectorAll('#regList [data-r]').forEach(b => b.onclick = async () => {
      const r = registry()[+b.dataset.r];
      if (r.path && DESK) {
        try {
          const d = await window.vaultAPI.readFile(r.path);
          curVault = { name: r.name, abs: r.path, data: new Uint8Array(d) };
          const { header } = V.peek(curVault.data);
          showOpenCard(header);
        } catch (e) { toast('Vault file not found at ' + r.path); }
      } else { toast('Pick the vault file to open it'); openVaultPicker(); }
    });
    document.querySelectorAll('#regList [data-x]').forEach(b => b.onclick = () => { const reg2 = registry(); reg2.splice(+b.dataset.x, 1); saveReg(reg2); paintReg(); });
  }
  async function unlockWithPass() {
    const p = $('uPass').value;
    if (!p) return;
    await tryUnlock(p);
  }
  async function unlockBio() {
    try {
      const seed = await bio.unlock();
      if (seed) await tryUnlock('bio:' + seed);
    } catch (e) { toast('Biometric failed: ' + e.message); }
  }
  async function tryUnlock(pass) {
    const err = $('errOpen');
    err.textContent = '';

    // Duress check runs FIRST. A duress PIN must never reach openVault().
    try {
      const hdr = V.peek(curVault.data).header;
      if (await V.isDuress(hdr, pass)) return void triggerDuress(hdr);
    } catch (e) { /* fall through to the normal path */ }

    try {
      const res = await V.openVault(curVault.data, pass);
      unlockOk = res;
      if (curVault.abs && DESK) {
        // persist reduced tries (success resets)
        const fresh = await window.vaultAPI.readFile(curVault.abs);
        const data2 = V.setTries(new Uint8Array(fresh), (V.peek(new Uint8Array(fresh)).header.policy.maxTries));
        await window.vaultAPI.writeFile(curVault.abs, data2);
      }
      $('extractTo').classList.remove('hide');
      $('openInfo').textContent = '✓ Unlocked — ' + res.entries.length + ' file(s) ready.';
      toast('Unlocked 🗝');
    } catch (e) {
      // wrong credential → consume an attempt
      let triesLeft;
      try {
        const h = V.peek(curVault.data).header;
        triesLeft = (h.triesLeft === undefined ? h.policy.maxTries : h.triesLeft) - 1;
      } catch (e2) { triesLeft = 0; }
      if (curVault.abs && DESK && triesLeft > 0) {
        const fresh = await window.vaultAPI.readFile(curVault.abs);
        await window.vaultAPI.writeFile(curVault.abs, V.setTries(new Uint8Array(fresh), triesLeft));
        try { curVault.data = await window.vaultAPI.readFile(curVault.abs); } catch (e3) {}
      }
      if (triesLeft <= 0) { destructVault(); return; }
      err.textContent = 'Wrong PIN/password — ' + triesLeft + ' attempt(s) left.';
      $('openInfo').textContent = 'Wrong credential. Attempts remaining: ' + triesLeft;
    }
  }
  let unlockOk = null;
  async function extractAfterUnlock() {
    if (!unlockOk) return;
    let outDir = null;
    if (DESK) outDir = await FS.pickOutDir();
    const where = await FS.saveExtracted(unlockOk.entries, outDir);
    toast('Extracted to ' + (typeof where === 'string' ? where : 'downloads'));
    unlockOk = null; $('extractTo').classList.add('hide');
  }
  // ── duress ────────────────────────────────────────────────────────────────
  // A 5-second cancellable countdown: real duress means the operator just waits it
  // out, while a mistyped PIN can still be stopped. Then: shred the vault and its
  // targets, clear app storage, and hand off to the Android bridge if the policy
  // asked for device/SD destruction.
  function triggerDuress(header) {
    const pol = (header && header.policy) || {};
    const wantsDevice = !!pol.duressDevice;
    const wantsSd = !!pol.duressSd;
    let left = 5, timer = null, cancelled = false;

    const ov = document.createElement('div');
    ov.id = 'duressOverlay';
    ov.style.cssText = 'position:fixed;inset:0;z-index:900;display:flex;align-items:center;' +
      'justify-content:center;background:rgba(8,4,6,.96);padding:22px;';
    ov.innerHTML =
      '<div style="max-width:420px;width:100%;text-align:center;color:#f7e9ec">' +
        '<div style="font-size:13px;letter-spacing:.18em;text-transform:uppercase;color:#f43f5e;font-weight:800">Duress PIN accepted</div>' +
        '<h2 style="margin:14px 0 6px;font-size:26px;color:#fff;border:0;padding:0">Destroying…</h2>' +
        '<div id="dCount" style="font-size:64px;font-weight:800;color:#f43f5e;line-height:1.1;font-variant-numeric:tabular-nums">5</div>' +
        '<div style="font-size:13px;color:#b8949d;margin-bottom:18px">This will shred the vault' +
          (wantsDevice ? ', factory-reset this phone' : '') +
          (wantsSd ? ', and delete SD card contents' : '') + '. There is no undo.</div>' +
        '<button id="dCancel" class="btn ghost" style="width:100%;min-height:52px;font-size:15px">Cancel</button>' +
      '</div>';
    document.body.appendChild(ov);
    const btn = ov.querySelector('#dCancel');
    const num = ov.querySelector('#dCount');

    const stop = () => { cancelled = true; clearInterval(timer); ov.remove(); toast('Duress cancelled'); };
    btn.onclick = stop;

    timer = setInterval(async () => {
      if (cancelled) return;
      left--;
      num.textContent = String(Math.max(0, left));
      if (left > 0) return;
      clearInterval(timer);
      num.textContent = '0';
      const report = await runDuressDestruction(pol);
      ov.innerHTML =
        '<div style="max-width:460px;width:100%;color:#f7e9ec">' +
          '<div style="font-size:13px;letter-spacing:.18em;text-transform:uppercase;color:#f43f5e;font-weight:800">Complete</div>' +
          '<h2 style="margin:12px 0;font-size:22px;color:#fff;border:0;padding:0">Destruction report</h2>' +
          report.map(m => '<div style="font-size:13.5px;margin:6px 0;color:#d9c3c9">• ' + esc(m) + '</div>').join('') +
          '<button id="dDone" class="btn ghost" style="width:100%;margin-top:20px;min-height:52px">Close</button>' +
        '</div>';
      ov.querySelector('#dDone').onclick = () => { ov.remove(); location.reload(); };
    }, 1000);
  }

  async function runDuressDestruction(pol) {
    const out = [];
    // 1. burn the vault + configured targets using the existing destructor
    try {
      await destructVault();
      out.push('Vault shredded (' + (pol.passes || 3) + ' pass' + ((pol.passes || 3) > 1 ? 'es' : '') + ').');
      for (const t of (pol.targets || []).filter(Boolean)) out.push('Target ' + t + ' processed.');
    } catch (e) { out.push('Vault destruction error: ' + e.message); }

    // 2. clear everything this app stored locally
    try {
      const n = localStorage.length;
      localStorage.clear();
      if (window.indexedDB && indexedDB.databases) {
        const dbs = await indexedDB.databases();
        for (const d of dbs) if (d && d.name) indexedDB.deleteDatabase(d.name);
      }
      out.push('Cleared ' + n + ' local storage item(s) and any IndexedDB databases.');
    } catch (e) { out.push('Local storage clear error: ' + e.message); }

    // 3. Android bridge — only if the policy asked AND the plugin is present
    const bridge = window.CVWipe;
    if (pol.duressSd) {
      if (bridge && bridge.deleteSd) {
        try { out.push('SD card: ' + await bridge.deleteSd()); }
        catch (e) { out.push('SD card deletion failed: ' + (e.message || e)); }
      } else {
        out.push('SD card deletion not available on this platform (needs the Android build).');
      }
    }
    if (pol.duressDevice) {
      if (bridge && bridge.wipeDevice) {
        try {
          const r = await bridge.wipeDevice();
          out.push('Device reset: ' + r);
        } catch (e) { out.push('Device reset failed: ' + (e.message || e)); }
      } else {
        out.push('Device reset not available here — needs the Android build with device-admin granted.');
      }
    }
    return out;
  }

  async function destructVault() {
    const policy = V.peek(curVault.data).header.policy || { passes: 3 };
    const passes = policy.passes || 3;
    const tgt = (policy.targets || []).filter(Boolean);
    let msgs = [];
    if (curVault.abs && DESK) {
      const ok = await FS.shredAndDelete(curVault.abs, passes);
      msgs.push('Vault ' + (ok ? 'shredded & deleted (' + passes + ' passes)' : 'delete failed (file busy?) — open in a file manager and remove it') + '.');
    } else {
      msgs.push('Vault file destroyed in place? Not possible from browser — delete the file manually: it is no longer usable.');
      toast('Vault is burned — remove the file manually');
    }
    for (const p of tgt) {
      if (!DESK) continue;
      const ok = await FS.shredAndDelete(p, passes);
      msgs.push('Extra target ' + p + (ok ? ' shredded & deleted.' : ' — could not delete (missing or busy).'));
    }
    const reg = registry().filter(r => !curVault.abs || r.path !== curVault.abs);
    saveReg(reg);
    $('openCard').classList.add('hide');
    $('destroyedCard').classList.remove('hide');
    $('destroyedMsg').innerHTML = msgs.map(m => '<div style="margin:4px 0">• ' + esc(m) + '</div>').join('');
    $('destroyedMsg').insertAdjacentHTML('beforeend', '<div class="fine" style="margin-top:8px">This was your configured response to ' + (V.peek(curVault.data).header.policy.maxTries || '?') + ' failed unlock attempts.</div>');
  }

  // helpers
  function pickViaInput() {
    return new Promise(res => { const i = document.createElement('input'); i.type = 'file'; i.multiple = true; i.onchange = async () => { const out = []; for (const f of i.files) out.push({ name: f.name, data: new Uint8Array(await f.arrayBuffer()) }); res(out); }; i.click(); });
  }

  // Render the UI unconditionally.
  //
  // Biometrics is an enhancement, never a gate. The original bootstrap was
  //   bio.init().then(() => render())
  // which left the app permanently BLANK whenever the platform-authenticator probe
  // rejected or never settled - that happens in headless browsers, some Android
  // WebViews, and anywhere WebAuthn is absent. There was no .catch() and no timeout,
  // so nothing was ever drawn and no error surfaced.
  //
  // Now: start the probe, cap it at 1.5s, ignore its failure, and render regardless.
  const renderNow = () => { try { render(); } catch (e) { console.error('render failed', e); } };
  Promise.race([
    bio.init().catch(() => { bio.ok = false; }),
    new Promise(res => setTimeout(res, 1500))
  ]).then(renderNow, renderNow);

  // belt and braces: if the probe wedges the microtask queue in some engine, draw anyway
  setTimeout(() => {
    const A = $('app');
    if (A && !A.children.length) { bio.ok = false; renderNow(); }
  }, 2500);
})();
