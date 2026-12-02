// test_duress.js — proves the duress PIN destroys without ever unlocking.
//
// The property that matters: a duress credential must be DETECTABLE but must never
// unwrap the master key. If it could, entering it under coercion would hand over
// the contents instead of triggering destruction - the exact opposite of the intent.
const fs = require('fs');
const path = require('path');
require('./js/vaultcore.js');
const V = globalThis.Vault;

let pass = 0, fail = 0;
function ok(name, cond, extra) {
  if (cond) { pass++; console.log('  \u2713 ' + name); }
  else { fail++; console.log('  \u2717 ' + name + (extra ? '  [' + extra + ']' : '')); }
}

(async () => {
  const files = [{ name: 'secret.txt', data: new TextEncoder().encode('the launch codes') }];
  const creds = [
    { m: 'pin', pass: '8421' },
    { m: 'duress', pass: '0007' }
  ];
  const policy = {
    maxTries: 5, onExceed: 'vault', targets: [], passes: 3,
    duressDevice: true, duressSd: true
  };

  const buf = await V.seal(files, creds, policy);
  const { header } = V.peek(buf);

  ok('header stores both wraps', header.wraps.length === 2,
     'got ' + header.wraps.length);
  ok('policy records duress options',
     header.policy.duressDevice === true && header.policy.duressSd === true);

  // 1. the normal PIN still opens the vault
  let opened = null, err1 = null;
  try { opened = await V.openVault(buf, '8421'); } catch (e) { err1 = e; }
  ok('normal PIN unlocks', !!opened && !err1, err1 && err1.message);
  ok('content round-trips',
     opened && new TextDecoder().decode(opened.entries[0].data) === 'the launch codes');

  // 2. THE CRITICAL ONE: the duress PIN must not unlock
  let leaked = null, err2 = null;
  try { leaked = await V.openVault(buf, '0007'); } catch (e) { err2 = e; }
  ok('duress PIN does NOT unlock', leaked === null && !!err2,
     leaked ? 'VAULT OPENED WITH DURESS PIN' : '');

  // 3. but it is detectable
  ok('duress PIN is detected', await V.isDuress(header, '0007') === true);
  ok('normal PIN is not flagged as duress', await V.isDuress(header, '8421') === false);
  ok('random PIN is not flagged as duress', await V.isDuress(header, '9999') === false);

  // 4. no duress configured -> never flagged
  const buf2 = await V.seal(files, [{ m: 'pin', pass: '1111' }], { maxTries: 3, onExceed: 'vault', targets: [], passes: 1 });
  const h2 = V.peek(buf2).header;
  ok('no duress wrap -> isDuress false', await V.isDuress(h2, '1111') === false);
  ok('vault without duress still opens', !!(await V.openVault(buf2, '1111')));

  // 5. duress PIN and real PIN must differ, or the vault would be unopenable
  const dup = await V.seal(files, [{ m: 'pin', pass: '0007' }, { m: 'duress', pass: '0007' }],
                           { maxTries: 5, onExceed: 'vault', targets: [], passes: 1 });
  const dupH = V.peek(dup).header;
  let dupOpened = null;
  try { dupOpened = await V.openVault(dup, '0007'); } catch (e) { dupOpened = null; }
  ok('same PIN for both still opens (duress wrap ignored)',
     await V.isDuress(dupH, '0007') === true && dupOpened !== null);

  console.log('  == RESULT: ' + pass + ' passed, ' + fail + ' failed ==');
  process.exit(fail ? 1 : 0);
})().catch(e => { console.log('  FATAL ' + e.message); process.exit(2); });
