// CipherVault — appearance: theme packs + uploaded background photo.
//
// Themes are token overrides on <html data-theme>, so switching is one attribute
// write: no stylesheet swap, no reload, no flash.
//
// The background photo is stored as a downscaled data URL in localStorage. A raw
// phone photo is 3-6 MB and localStorage tops out around 5 MB for the whole
// origin, so every image is resized and re-encoded before it is saved. If it
// still will not fit, it is refused with a clear reason rather than silently
// failing to persist.
(function () {
  'use strict';

  var LS_THEME = 'cv_theme';
  var LS_BG = 'cv_bg';
  var LS_OP = 'cv_bg_op';
  var LS_DIM = 'cv_bg_dim';
  var MAX_SIDE = 1600;          // plenty for a background
  var MAX_BYTES = 3.2 * 1024 * 1024;
  var LS_BUDGET = 4.4 * 1024 * 1024;

  var THEMES = [
    { key: 'midnight', name: 'Midnight', bg: '#0b0e15', accent: '#f0b90b' },
    { key: 'slate',    name: 'Slate',    bg: '#0d1117', accent: '#38bdf8' },
    { key: 'emerald',  name: 'Emerald',  bg: '#08120e', accent: '#34d399' },
    { key: 'crimson',  name: 'Crimson',  bg: '#120a0c', accent: '#f43f5e' },
    { key: 'violet',   name: 'Violet',   bg: '#0d0a16', accent: '#a78bfa' },
    { key: 'daylight', name: 'Daylight', bg: '#f4f6fa', accent: '#b8860b' }
  ];

  function ls(key, def) {
    try { var v = localStorage.getItem(key); return v === null ? def : v; }
    catch (e) { return def; }
  }
  function lsSet(key, val) {
    try { localStorage.setItem(key, val); return true; }
    catch (e) { return false; }
  }
  function lsDel(key) { try { localStorage.removeItem(key); } catch (e) {} }

  // ---------- theme ----------
  function applyTheme(key) {
    var t = THEMES.filter(function (x) { return x.key === key; })[0] || THEMES[0];
    document.documentElement.setAttribute('data-theme', t.key);
    lsSet(LS_THEME, t.key);
    var sws = document.querySelectorAll('.theme-sw');
    for (var i = 0; i < sws.length; i++) {
      sws[i].classList.toggle('sel', sws[i].getAttribute('data-theme-key') === t.key);
    }
    return t;
  }

  // ---------- background photo ----------
  function applyBg(dataUrl, op, dim) {
    var root = document.documentElement.style;
    if (dataUrl) {
      root.setProperty('--bg-photo', 'url("' + dataUrl + '")');
      root.setProperty('--bg-photo-op', String(op));
      root.setProperty('--bg-photo-dim', String(dim));
    } else {
      root.setProperty('--bg-photo', 'none');
      root.setProperty('--bg-photo-op', '0');
      root.setProperty('--bg-photo-dim', '0');
    }
  }

  function num(v, def) {
    var n = parseFloat(v);
    return isFinite(n) ? Math.min(1, Math.max(0, n)) : def;
  }

  // resize + re-encode so a phone photo actually fits in storage
  function prepareImage(file) {
    return new Promise(function (resolve, reject) {
      if (!file || !/^image\//.test(file.type)) {
        return reject(new Error('That file is not an image.'));
      }
      var url = URL.createObjectURL(file);
      var img = new Image();
      img.onload = function () {
        try {
          var w = img.naturalWidth, h = img.naturalHeight;
          var scale = Math.min(1, MAX_SIDE / Math.max(w, h));
          var cw = Math.max(1, Math.round(w * scale));
          var ch = Math.max(1, Math.round(h * scale));
          var c = document.createElement('canvas');
          c.width = cw; c.height = ch;
          var ctx = c.getContext('2d');
          ctx.drawImage(img, 0, 0, cw, ch);
          var out = c.toDataURL('image/jpeg', 0.82);
          URL.revokeObjectURL(url);
          resolve({ dataUrl: out, w: cw, h: ch });
        } catch (e) {
          URL.revokeObjectURL(url);
          reject(e);
        }
      };
      img.onerror = function () { URL.revokeObjectURL(url); reject(new Error('Could not read that image.')); };
      img.src = url;
    });
  }

  function sizeOf(str) { return str ? str.length : 0; }

  // ---------- UI ----------
  function buildPanel() {
    var bar = document.querySelector('.appbar');
    if (!bar || document.getElementById('appearanceBtn')) return;

    var actions = document.createElement('div');
    actions.style.cssText = 'display:flex;align-items:center;gap:10px';

    var btn = document.createElement('button');
    btn.id = 'appearanceBtn';
    btn.type = 'button';
    btn.title = 'Appearance — themes & background';
    btn.setAttribute('aria-label', 'Appearance settings');
    btn.textContent = '\u25D1';

    // keep any existing badge to the right of the new button
    var badge = bar.querySelector('.badge');
    if (badge) { bar.removeChild(badge); actions.appendChild(btn); actions.appendChild(badge); }
    else { actions.appendChild(btn); }
    bar.appendChild(actions);

    var panel = document.createElement('div');
    panel.className = 'appearance-panel hide';
    panel.id = 'appearancePanel';
    panel.innerHTML =
      '<h3>Appearance</h3>' +
      '<div class="theme-grid" id="themeGrid"></div>' +
      '<label for="bgFile">Background photo</label>' +
      '<div class="row">' +
        '<button class="btn ghost" id="bgPick" type="button">Choose image…</button>' +
        '<button class="btn ghost" id="bgClear" type="button">Clear</button>' +
      '</div>' +
      '<input type="file" id="bgFile" accept="image/*" class="hide">' +
      '<div class="bg-thumb" id="bgThumb"></div>' +
      '<label for="bgOp">Photo strength</label>' +
      '<input type="range" id="bgOp" min="0" max="100" value="55">' +
      '<label for="bgDim">Darken for readability</label>' +
      '<input type="range" id="bgDim" min="0" max="100" value="55">' +
      '<div class="fine" id="bgNote">Images are resized before saving locally. Nothing is uploaded.</div>';
    document.body.appendChild(panel);

    var grid = panel.querySelector('#themeGrid');
    THEMES.forEach(function (t) {
      var d = document.createElement('div');
      d.className = 'theme-sw';
      d.setAttribute('data-theme-key', t.key);
      d.innerHTML = '<i style="background:linear-gradient(135deg,' + t.bg + ',' + t.accent + ')"></i>' + t.name;
      d.onclick = function () { applyTheme(t.key); };
      grid.appendChild(d);
    });

    // open / close
    btn.onclick = function (e) {
      e.stopPropagation();
      panel.classList.toggle('hide');
    };
    document.addEventListener('click', function (e) {
      if (!panel.classList.contains('hide') && !panel.contains(e.target) && e.target !== btn) {
        panel.classList.add('hide');
      }
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') panel.classList.add('hide');
    });

    var file = panel.querySelector('#bgFile');
    var thumb = panel.querySelector('#bgThumb');
    var op = panel.querySelector('#bgOp');
    var dim = panel.querySelector('#bgDim');
    var note = panel.querySelector('#bgNote');

    panel.querySelector('#bgPick').onclick = function () { file.click(); };

    file.onchange = function () {
      var f = file.files && file.files[0];
      file.value = '';
      if (!f) return;
      note.textContent = 'Preparing image…';
      prepareImage(f).then(function (res) {
        if (sizeOf(res.dataUrl) > MAX_BYTES) {
          note.textContent = 'That image is still too large after resizing. Try a smaller one.';
          return;
        }
        // make room: the background is the only big item we store
        lsDel(LS_BG);
        if (!lsSet(LS_BG, res.dataUrl)) {
          note.textContent = 'Not enough local storage for that image. Try a smaller one.';
          return;
        }
        var o = num(op.value, 55) / 100;
        var d = num(dim.value, 55) / 100;
        lsSet(LS_OP, String(o)); lsSet(LS_DIM, String(d));
        applyBg(res.dataUrl, o, d);
        thumb.style.backgroundImage = 'url("' + res.dataUrl + '")';
        note.textContent = 'Saved (' + res.w + '\u00D7' + res.h + ', ' +
          Math.round(sizeOf(res.dataUrl) / 1024) + ' KB). Stored on this device only.';
      }).catch(function (err) {
        note.textContent = err.message || 'Could not use that image.';
      });
    };

    panel.querySelector('#bgClear').onclick = function () {
      lsDel(LS_BG);
      applyBg(null, 0, 0);
      thumb.style.backgroundImage = 'none';
      note.textContent = 'Background cleared.';
    };

    function saveStrength() {
      var o = num(op.value, 55) / 100;
      var d = num(dim.value, 55) / 100;
      lsSet(LS_OP, String(o)); lsSet(LS_DIM, String(d));
      if (ls(LS_BG, '')) applyBg(ls(LS_BG, ''), o, d);
    }
    op.oninput = saveStrength;
    dim.oninput = saveStrength;

    // restore
    var savedBg = ls(LS_BG, '');
    var o = num(ls(LS_OP, '0.55'), 0.55);
    var d = num(ls(LS_DIM, '0.55'), 0.55);
    op.value = Math.round(o * 100);
    dim.value = Math.round(d * 100);
    if (savedBg) {
      applyBg(savedBg, o, d);
      thumb.style.backgroundImage = 'url("' + savedBg + '")';
      note.textContent = 'Using your saved background (' +
        Math.round(sizeOf(savedBg) / 1024) + ' KB). Stored on this device only.';
    }
  }

  function init() {
    applyTheme(ls(LS_THEME, 'midnight'));
    buildPanel();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();

  // expose for the shredder / future settings screens
  window.CVAppearance = { themes: THEMES, applyTheme: applyTheme };
})();
