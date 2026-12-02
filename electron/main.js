// CipherVault — Electron main: static server on http://127.0.0.1:8174 (secure context,
// so Windows Hello WebAuthn works), FS bridge over IPC, and a --selftest CLI.
const { app, BrowserWindow, Menu, dialog, ipcMain, screen } = require('electron');
const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');

const APP = path.join(__dirname, 'app');
const PORT = 8174;
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.png': 'image/png', '.ico': 'image/x-icon', '.icns': 'image/x-icon', '.md': 'text/markdown', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };

function serve(req, res) {
  let p = decodeURIComponent((req.url || '/').split('?')[0]);
  if (p === '/') p = '/index.html';
  const file = path.join(APP, p.replace(/^\/+/, ''));
  if (!file.startsWith(APP)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' });
    res.end(data);
  });
}

// ---------- shred (multi-pass overwrite then delete) ----------
function shredDelete(abs, passes) {
  let fd = null;
  try { fd = fs.openSync(abs, 'r+'); } catch (e) { try { fs.unlinkSync(abs); } catch (e2) {} return false; }
  try {
    const size = fs.fstatSync(fd).size;
    const buf = Buffer.alloc(1 << 20);
    for (let p = 0; p < passes; p++) {
      const fill = p % 3 === 0 ? 0 : (p % 3 === 1 ? 0xFF : 0x5A);
      let left = size;
      while (left > 0) {
        const chunk = Math.min(buf.length, left);
        if (p === passes - 1) require('crypto').randomFillSync(buf.subarray(0, chunk));
        else buf.fill(fill, 0, chunk);
        fs.writeSync(fd, buf, 0, chunk, Math.max(0, size - left));
        left -= chunk;
      }
      fs.fsyncSync(fd);
    }
    fs.ftruncateSync(fd, 0);
  } catch (e) {}
  try { fs.closeSync(fd); } catch (e) {}
  try { fs.unlinkSync(abs); return true; } catch (e) { return false; }
}

function listTree(dir) {
  const out = [];
  (function walk(d, rel) {
    let items = [];
    try { items = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
    for (const it of items) {
      const abs = path.join(d, it.name);
      const r = rel ? rel + '/' + it.name : it.name;
      if (it.isDirectory()) { out.push({ rel: r + '/', abs, dir: true }); walk(abs, r); }
      else out.push({ rel: r, abs, dir: false });
    }
  })(dir, '');
  return out;
}

let win = null;

// Fit the window inside the usable desktop (work area accounts for taskbar and
// for Windows display scaling, which is what broke the old fixed size).
function workAreaSize() {
  try {
    const wa = screen.getPrimaryDisplay().workAreaSize;
    const w = Math.max(720, Math.min(1240, Math.round(wa.width * 0.96)));
    const h = Math.max(520, Math.min(820, Math.round(wa.height * 0.94)));
    return { width: w, height: h };
  } catch (e) {
    return { width: 1000, height: 680 };
  }
}

function createWindow() {
  win = new BrowserWindow({
    // Hardcoded 1240x820 did not fit a 1280x720 screen at Windows display scaling,
    // so the right column was clipped and the primary action fell below the fold.
    // Size to the real work area instead of guessing.
    ...workAreaSize(), backgroundColor: '#0b0e15',
    icon: path.join(APP, 'icons', 'icon.ico'),
    autoHideMenuBar: true,
    webPreferences: { contextIsolation: true, nodeIntegration: false, preload: path.join(__dirname, 'preload.js') }
  });
  Menu.setApplicationMenu(null);
  win.loadURL('http://127.0.0.1:' + PORT + '/index.html');
  win.on('closed', () => { win = null; });
}

// ---------- IPC fs bridge ----------
ipcMain.handle('pick-files', async () => { const r = await dialog.showOpenDialog(win, { properties: ['openFile', 'multiSelections'] }); return r.canceled ? [] : r.filePaths; });
ipcMain.handle('pick-folder', async () => { const r = await dialog.showOpenDialog(win, { properties: ['openDirectory'] }); return r.canceled ? null : r.filePaths[0]; });
ipcMain.handle('pick-save', async (e, def) => { const r = await dialog.showSaveDialog(win, { defaultPath: def || 'vault.cvault', filters: [{ name: 'CipherVault', extensions: ['cvault'] }] }); return r.canceled ? null : r.filePath; });
ipcMain.handle('pick-dir', async () => { const r = await dialog.showOpenDialog(win, { properties: ['openDirectory'] }); return r.canceled ? null : r.filePaths[0]; });
ipcMain.handle('read-file', (e, abs) => fs.promises.readFile(abs));
ipcMain.handle('write-file', (e, abs, data) => fs.promises.writeFile(abs, Buffer.from(data)));
ipcMain.handle('tree', (e, dir) => listTree(dir));
ipcMain.handle('shred-delete', (e, abs, passes) => shredDelete(abs, passes));
ipcMain.handle('unlink', (e, abs) => { try { fs.unlinkSync(abs); return true; } catch (err) { return false; } });
ipcMain.handle('mkdirp', (e, dir) => { fs.mkdirSync(dir, { recursive: true }); return true; });
ipcMain.handle('exists', (e, abs) => { try { return fs.existsSync(abs); } catch (err) { return false; } });
ipcMain.handle('tmp', () => path.join(os.tmpdir(), 'ciphervault-extract-' + Date.now()));

// ---------- self test ----------
async function selftest() {
  const { createHash, randomBytes } = require('crypto');
  const g = global;
  global.crypto = require('crypto').webcrypto;
  const src = fs.readFileSync(path.join(__dirname, 'app', 'js', 'vaultcore.js'), 'utf8');
  eval(src);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cvselftest-'));
  const f1 = path.join(dir, 'a.txt');
  fs.writeFileSync(f1, 'hello cipher vault');
  const vaultBuf = await Vault.seal([{ name: 'a.txt', data: fs.readFileSync(f1) }],
    [{ m: 'pin', pass: '1234' }, { m: 'password', pass: 'recovery phrase' }],
    { maxTries: 3, onExceed: 'vault', targets: [], passes: 3 });
  const vp = path.join(dir, 'v.cvault');
  fs.writeFileSync(vp, vaultBuf);
  let ok = false, openErr = '', dbg = '';
  try { const o = await Vault.openVault(fs.readFileSync(vp), '1234'); const txt0 = new TextDecoder().decode(o.entries[0].data); ok = o.entries.length === 1 && txt0.includes('cipher'); dbg = 'openLen=' + o.entries.length + ' txt=' + JSON.stringify(txt0.slice(0, 40)); } catch (e) { openErr = (e && e.message) || String(e); }
  let wrongRejected = false;
  try { await Vault.openVault(fs.readFileSync(vp), 'bad'); } catch (e) { wrongRejected = true; }
  const out = path.join(os.tmpdir(), 'ciphervault_selftest.txt');
  fs.writeFileSync(out, 'pin_open=' + (ok ? 1 : 0) + '\nwrong_rejected=' + (wrongRejected ? 1 : 0) + '\nvault_tested=' + vp + '\nopen_err=' + openErr + '\nseal_len=' + vaultBuf.length + '\n' + dbg + '\n');
  fs.rmSync(dir, { recursive: true, force: true });
  console.log('selftest', ok && wrongRejected ? 'PASS' : 'FAIL');
  return ok && wrongRejected ? 0 : 1;
}

app.whenReady().then(async () => {
  if (process.argv.includes('--selftest')) { const code = await selftest(); app.exit(code); return; }
  http.createServer(serve).listen(PORT, '127.0.0.1');
  createWindow();
  app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
});
app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
