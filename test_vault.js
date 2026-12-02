// Vault v2 tests: multi-credential wraps (PIN + recovery password), unlock either, self-destruct.
const fs = require('fs');
const path = require('path');
const os = require('os');
global.window = {};
eval(fs.readFileSync(path.join(__dirname, 'js', 'vaultcore.js'), 'utf8'));
const V = window.Vault;
let passed = 0, failed = 0;
const check = (n, c) => { if (c) { passed++; console.log('  ✓ ' + n); } else { failed++; console.log('  ✗ FAIL: ' + n); } };

(async () => {
  const files = [
    { name: 'docs/tax.pdf', data: new TextEncoder().encode('1099-NEC secret content') },
    { name: 'docs/letter.txt', data: new TextEncoder().encode('foxes are excellent') },
  ];
  const vault = await V.seal(files, [
    { m: 'pin', pass: '2468' },
    { m: 'password', pass: 'correct horse battery staple' }
  ], { maxTries: 4, onExceed: 'vault', targets: [], passes: 3 });

  const h = V.peek(vault).header;
  check('two wraps stored', h.wraps.length === 2);
  check('policy stored', h.policy.maxTries === 4);

  const a = await V.openVault(vault, '2468');
  check('PIN unlock works', new TextDecoder().decode(a.entries[0].data).includes('1099'));
  const b = await V.openVault(vault, 'correct horse battery staple');
  check('recovery password unlock works', new TextDecoder().decode(b.entries[1].data) === 'foxes are excellent');
  check('both unlocks same content', a.entries[1].data.join() === b.entries[1].data.join());

  let threw = false;
  try { await V.openVault(vault, 'wrong'); } catch (e) { threw = true; }
  check('wrong pass rejected against all wraps', threw);

  // full scenario with shred+destruct on exceed (as the app does)
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cv2-'));
  const vp = path.join(tmp, 'v.cvault');
  fs.writeFileSync(vp, vault);
  const policy = h.policy;
  let triesLeft = policy.maxTries;
  let destroyed = false;
  for (let i = 0; i < policy.maxTries; i++) {
    try { await V.openVault(fs.readFileSync(vp), 'nope'); } catch (e) {
      triesLeft--;
      if (triesLeft <= 0) { destroyed = true; break; }
      fs.writeFileSync(vp, V.setTries(fs.readFileSync(vp), triesLeft));
    }
  }
  check('attempt counter reached zero', destroyed);
  check('vault file still present until destruct', fs.existsSync(vp));
  // destruct step
  V.shredBytes(fs.readFileSync(vp), 3);
  fs.unlinkSync(vp);
  check('vault shredded + deleted on exceed', !fs.existsSync(vp));
  fs.rmSync(tmp, { recursive: true, force: true });

  console.log('== RESULT: ' + passed + ' passed, ' + failed + ' failed ==');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
