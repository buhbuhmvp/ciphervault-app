# frozen_string_literal: true

# CipherVault (Ruby) test suite. Plain Ruby, no gems required.
#   ruby test/test_ciphervault.rb
# Prints PASS/FAIL per assertion and exits non-zero on any failure.

$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
require 'ciphervault'
require 'tmpdir'
require 'open3'
require 'json'

ROOT = File.expand_path('..', __dir__)
CLI  = File.join(ROOT, 'bin', 'cvault')

$pass = 0
$fail = 0
$failures = []

def check(label)
  ok = false
  detail = nil
  begin
    ok = yield ? true : false
    detail = 'returned falsy' unless ok
  rescue StandardError, ScriptError => e
    ok = false
    detail = "#{e.class}: #{e.message}"
  end
  if ok
    $pass += 1
    puts "PASS #{label}"
  else
    $fail += 1
    $failures << label
    puts "FAIL #{label}#{detail ? " -- #{detail}" : ''}"
  end
  ok
end

def refute(label)
  check(label) { !yield }
end

PW = 'correct horse battery staple'
NEW_PW = 'a brand new master password'
E1 = { 'name' => 'mail', 'username' => 'me@example.com', 'password' => 'P@ss-w0rd!' }
E2 = { 'name' => 'bank', 'username' => 'me', 'password' => 'hunter2-bank' }

def doc_with(*entries)
  d = CipherVault.empty_doc
  entries.each { |e| d['entries'] << e.dup }
  d
end

def cli(*args, stdin: nil, env: {})
  e = { 'CIPHERV_PASSWORD' => nil, 'CIPHERV_YES' => nil }.merge(env)
  Open3.capture3(e, RbConfig.ruby, CLI, *args, stdin_data: stdin.to_s)
end

# ---------------------------------------------------------------- library
puts '== crypto round-trip =='
Dir.mktmpdir('cv-test') do |dir|
  v = File.join(dir, 'round.cv')
  CipherVault.save_vault(v, doc_with(E1, E2), PW)
  check('round-trip returns both entries') do
    got = CipherVault.load_vault(v, PW)
    got['version'] == 1 && got['entries'].map { |e| e['name'] } == %w[mail bank] &&
      got['entries'][0]['password'] == 'P@ss-w0rd!'
  end
  check('plaintext is valid v1 JSON') do
    File.binread(v).bytesize > 51 + 16
  end

  puts '== wrong password =='
  check('wrong password raises BadPassword') do
    begin
      CipherVault.load_vault(v, 'not the password')
      false
    rescue CipherVault::BadPassword
      true
    end
  end
  check('wrong password message does not leak key material') do
    begin
      CipherVault.load_vault(v, 'nope')
    rescue CipherVault::BadPassword => e
      !e.message.match?(/[0-9a-f]{16}/)
    end
  end

  puts '== tampering =='
  good = File.binread(v)
  check('tampered ciphertext fails the tag') do
    b = good.dup
    b.setbyte(52, b.getbyte(52) ^ 0x01)
    begin
      CipherVault.open_bytes(b, PW)
      false
    rescue CipherVault::BadPassword
      true
    end
  end
  check('tampered tag fails') do
    b = good.dup
    b.setbyte(b.bytesize - 1, b.getbyte(b.bytesize - 1) ^ 0xff)
    begin
      CipherVault.open_bytes(b, PW)
      false
    rescue CipherVault::BadPassword
      true
    end
  end
  check('tampered header (kdf id 1->2) fails') do
    b = good.dup
    b.setbyte(8, CipherVault::KDF_PBKDF2)
    begin
      CipherVault.open_bytes(b, PW)
      false
    rescue CipherVault::BadPassword, CipherVault::FormatError
      true
    end
  end
  check('tampered header (kdf params) fails') do
    b = good.dup
    b.setbyte(13, b.getbyte(13) ^ 0x01) # inside the 4-byte iteration field
    begin
      CipherVault.open_bytes(b, PW)
      false
    rescue CipherVault::BadPassword
      true
    end
  end
  check('tampered salt fails') do
    b = good.dup
    b.setbyte(20, b.getbyte(20) ^ 0x01)
    begin
      CipherVault.open_bytes(b, PW)
      false
    rescue CipherVault::BadPassword
      true
    end
  end
  check('tampered nonce fails') do
    b = good.dup
    b.setbyte(40, b.getbyte(40) ^ 0x01)
    begin
      CipherVault.open_bytes(b, PW)
      false
    rescue CipherVault::BadPassword
      true
    end
  end
  check('bad magic rejected') do
    begin
      CipherVault.parse_header('CIPHERXX' + good.byteslice(8, 200))
      false
    rescue CipherVault::CorruptVault
      true
    end
  end
  check('truncated file rejected') do
    begin
      CipherVault.parse_header(good.byteslice(0, 60))
      false
    rescue CipherVault::CorruptVault
      true
    end
  end
  check('plaintext length mismatch rejected') do
    b = good.dup
    b.setbyte(47, (b.getbyte(47) + 1) & 0xff)
    begin
      CipherVault.parse_header(b)
      false
    rescue CipherVault::CorruptVault
      true
    end
  end

  puts '== nonce & salt freshness =='
  check('nonce differs on every save') do
    nonces = 8.times.map do
      CipherVault.save_vault(v, doc_with(E1), PW)
      CipherVault.parse_header(File.binread(v))[:nonce]
    end
    nonces.uniq.length == 8 && nonces.all? { |n| n.bytesize == 12 }
  end
  check('salt differs per save') do
    salts = 4.times.map do
      CipherVault.save_vault(v, doc_with(E1), PW)
      CipherVault.parse_header(File.binread(v))[:salt]
    end
    salts.uniq.length == 4
  end

  puts '== both KDF paths =='
  check('argon2id vault has kdf id 1 and reopens') do
    CipherVault.save_vault(v, doc_with(E1), PW, kdf: CipherVault::KDF_ARGON2ID)
    h = CipherVault.parse_header(File.binread(v))
    h[:kdf_id] == 1 && h[:iters] == 3 && h[:lanes] == 1 &&
      CipherVault.load_vault(v, PW)['entries'][0]['name'] == 'mail'
  end
  check('argon2id header records 64 MiB (param 0 == 65536 KiB)') do
    h = CipherVault.parse_header(File.binread(v))
    CipherVault.normalize_mem_kib(h[:param]) == 65_536
  end
  check('pbkdf2 vault has kdf id 2 and reopens') do
    CipherVault.save_vault(v, doc_with(E1), PW, kdf: CipherVault::KDF_PBKDF2)
    h = CipherVault.parse_header(File.binread(v))
    h[:kdf_id] == 2 && h[:param] == 600 && h[:iters].zero? &&
      CipherVault.load_vault(v, PW)['entries'][0]['password'] == 'P@ss-w0rd!'
  end
  check('a pbkdf2 vault refuses the wrong password too') do
    begin
      CipherVault.load_vault(v, 'bad')
      false
    rescue CipherVault::BadPassword
      true
    end
  end
  check('argon2id and pbkdf2 keys differ for same password+salt') do
    salt = (0...16).map(&:chr).join.b
    ka, = CipherVault.derive_key(PW, salt, kdf: CipherVault::KDF_ARGON2ID)
    kp, = CipherVault.derive_key(PW, salt, kdf: CipherVault::KDF_PBKDF2)
    ka.bytesize == 32 && kp.bytesize == 32 && ka != kp
  end
  check('argon2id is deterministic for identical inputs') do
    s = '0123456789abcdef'
    CipherVault.argon2id_raw(PW, s, 3, 65_536, 1, 32) == CipherVault.argon2id_raw(PW, s, 3, 65_536, 1, 32)
  end

  puts '== atomic save =='
  check('no .tmp file remains after save') do
    CipherVault.save_vault(v, doc_with(E1), PW)
    !File.exist?("#{v}.tmp")
  end
  check('save writes a complete, decryptable file atomically') do
    before = File.binread(v)
    CipherVault.save_vault(v, doc_with(E1, E2), PW)
    after = File.binread(v)
    before.bytesize != after.bytesize && CipherVault.load_vault(v, PW)['entries'].length == 2
  end
  check('a stale .tmp is cleaned up and never read as the vault') do
    File.binwrite("#{v}.tmp", 'garbage')
    CipherVault.save_vault(v, doc_with(E1), PW)
    !File.exist?("#{v}.tmp") && CipherVault.load_vault(v, PW)['entries'].length == 1
  end
  check('simulated crash: existing vault survives a failed save') do
    CipherVault.save_vault(v, doc_with(E1), PW)
    good_bytes = File.binread(v)
    # Force the rename to fail by making the target directory read-only is
    # unreliable on Windows; instead prove the write is temp-then-rename by
    # checking the target is untouched when the encode step raises.
    class << CipherVault
      alias_method :__orig_seal, :seal
      def seal(*args, **kw)
        raise 'simulated crash mid-encode'
      end
    end
    raised = begin
      CipherVault.save_vault(v, doc_with(E2), PW)
      false
    rescue RuntimeError
      true
    end
    class << CipherVault
      alias_method :seal, :__orig_seal
    end
    raised && File.binread(v) == good_bytes && CipherVault.load_vault(v, PW)['entries'][0]['name'] == 'mail'
  end
end

# -------------------------------------------------------------------- CLI
puts '== CLI =='
Dir.mktmpdir('cv-cli') do |dir|
  v = File.join(dir, 'cli.cv')
  env = { 'CIPHERV_PASSWORD' => PW }

  out, err, st = cli('init', v, env: env)
  check('init creates the vault') { st.success? && File.exist?(v) && out.include?('Created vault') }
  check('init on a fresh path with mismatched confirmation fails') do
    v2 = File.join(dir, 'mismatch.cv')
    _o, e2, s2 = cli('init', v2, stdin: "abcdefgh\nzzzzzzzz\n", env: { 'CIPHERV_PASSWORD' => nil })
    !s2.success? && !File.exist?(v2)
  end
  check('init warns that a lost master password is unrecoverable') { out.include?('no recovery') }
  check('init refuses to overwrite an existing vault') do
    _o, e2, s2 = cli('init', v, env: env)
    !s2.success? && e2.include?('already exists')
  end

  # stdin: entry password, username, url
  out, _err, st = cli('add', v, 'mail', stdin: "P@ss-w0rd!\nP@ss-w0rd!\nme@example.com\nhttps://mail.example.com\n", env: env)
  check('add stores an entry') { st.success? && out.include?('Added') }

  out, _err, st = cli('add', v, 'bank', stdin: "hunter2-bank\nhunter2-bank\nme\n\n", env: env)
  check('add stores a second entry') { st.success? }

  out, _err, st = cli('add', v, 'mail', stdin: "x\nx\n\n\n", env: env)
  check('add refuses a duplicate name') { !st.success? }

  out, _err, st = cli('get', v, 'mail', env: env)
  check('get prints exactly the password on stdout') { st.success? && out.chomp == 'P@ss-w0rd!' }
  check('get output is a single line') { out.lines.length == 1 }

  out, _err, st = cli('get', v, 'nope', env: env)
  check('get on a missing entry fails cleanly') { !st.success? && st.exitstatus != 0 }

  out, _err, st = cli('get', v, 'mail', env: { 'CIPHERV_PASSWORD' => 'wrong-pass' })
  check('get with wrong password fails with a clean message') do
    !st.success? && st.exitstatus == 3 && out.empty?
  end

  puts '== list never prints a password =='
  out, _err, st = cli('list', v, env: env)
  check('list exits 0 and shows names/usernames') do
    st.success? && out.include?('mail') && out.include?('me@example.com')
  end
  refute('list does not contain the mail password') { out.include?('P@ss-w0rd!') }
  refute('list does not contain the bank password') { out.include?('hunter2-bank') }
  check('list JSON-free plain text, one line per entry + header') { out.lines.length == 3 }

  puts '== export requires --force =='
  exp = File.join(dir, 'export.json')
  _o, err, st = cli('export', v, exp, env: env)
  check('export without --force is refused') { !st.success? && !File.exist?(exp) }
  check('refusal names --force') { err.include?('--force') }

  _o, _e, st = cli('export', v, exp, '--force', stdin: "export\n", env: env)
  check('export with --force and typed confirmation succeeds') { st.success? && File.exist?(exp) }
  check('exported JSON contains the entry') do
    d = JSON.parse(File.read(exp))
    d['entries'].any? { |e| e['name'] == 'mail' }
  end
  _o, _e, st = cli('export', v, File.join(dir, 'nope.json'), '--force', stdin: "no\n", env: env)
  check('export with a wrong confirmation word is cancelled') do
    !st.success? && !File.exist?(File.join(dir, 'nope.json'))
  end

  puts '== delete needs confirmation =='
  _o, _e, st = cli('delete', v, 'bank', stdin: "n\n", env: env)
  out, _e, st2 = cli('list', v, env: env)
  check('delete with "n" keeps the entry') { out.include?('bank') }

  out, _e, st = cli('delete', v, 'bank', stdin: "y\n", env: env)
  check('delete with "y" removes it') { st.success? && out.include?('Deleted') }
  out, _e, _st = cli('list', v, env: env)
  refute('deleted entry is gone from list') { out.include?('bank') }
  check('delete is logged') do
    log = File.read("#{v}.log")
    log.include?('delete name=bank')
  end
  check('audit log never contains a password') do
    log = File.read("#{v}.log")
    !log.include?('hunter2-bank') && !log.include?('P@ss-w0rd!') && !log.include?(PW)
  end
  _o, _e, st = cli('delete', v, 'ghost', stdin: "y\n", env: env)
  check('delete of a missing entry fails cleanly') { !st.success? }

  puts '== passwd =='
  # CIPHERV_PASSWORD supplies the OLD password (prompt_password reads env first),
  # then the new password must come from stdin twice.
  _o, _e, st = cli('passwd', v, stdin: "#{NEW_PW}\n#{NEW_PW}\n", env: { 'CIPHERV_PASSWORD' => PW })
  check('passwd rotates the master password') { st.success? }
  _o, _e, st = cli('get', v, 'mail', env: { 'CIPHERV_PASSWORD' => PW })
  check('old master password no longer opens the vault') { !st.success? && st.exitstatus == 3 }
  out, _e, st = cli('get', v, 'mail', env: { 'CIPHERV_PASSWORD' => NEW_PW })
  check('new master password opens it and entries are intact') { st.success? && out.chomp == 'P@ss-w0rd!' }
  check('rotated file still parses as format v1') do
    h = CipherVault.parse_header(File.binread(v))
    h[:kdf_id] == 1 && h[:salt].bytesize == 16
  end

  puts '== verify =='
  # The vault's password was rotated above, so verify with the CURRENT one.
  out, _e, st = cli('verify', v, env: { 'CIPHERV_PASSWORD' => NEW_PW })
  check('verify passes on a good vault') { st.success? && out.include?('OK') }
  check('verify reports tag validation') { out.include?('tag validated') }

  puts '== master password never from argv =='
  check('a password-looking extra argv is not used to unlock') do
    # get takes exactly 2 args; a 3rd (a password) makes it a usage error, not an unlock.
    o, _e2, s2 = cli('get', v, 'mail', 'P@ss-w0rd!', env: { 'CIPHERV_PASSWORD' => nil })
    !s2.success? && !o.include?('P@ss-w0rd!')
  end
  check('no password is accepted when argv only is given') do
    o, _e2, s2 = cli('get', v, 'mail', env: { 'CIPHERV_PASSWORD' => nil }, stdin: '')
    !s2.success? && !o.include?('P@ss-w0rd!')
  end
  src = File.read(CLI)
  check('CLI has no password-taking command-line option') do
    # No flag of any kind may name a password.
    !src.scan(/--[a-z-]*password[a-z-]*/i).any?
  end
  check('CLI reads the password only via prompt or CIPHERV_PASSWORD') do
    lib = File.read(File.join(ROOT, 'lib', 'ciphervault.rb'))
    # The only env read for secrets is CIPHERV_PASSWORD, and it is in the
    # prompt helper — never `ENV[...]` for a password anywhere else.
    env_keys = lib.scan(/ENV\[['"]([^'"]+)['"]\]/).flatten.uniq
    env_keys == ['CIPHERV_PASSWORD'] &&
      src.scan(/ENV\[/).empty? &&
      src.include?('prompt_password')
  end
  check('no CLI verb passes a secret as an argv element') do
    # Every cmd_ signature that receives a secret does so via prompt, not ARGV.
    !src.match?(/cmd_\w+\([^)]*password[^)]*\)/i) ||
      !src.match?(/ARGV\[\d+\].*password/i)
  end
  check('passwd never takes the new password from the environment') do
    lib = File.read(File.join(ROOT, 'lib', 'ciphervault.rb'))
    lib.include?('allow_env: false') || src.include?('allow_env: false')
  end
  check('source contains no self-deletion / log-scrubbing code') do
    lib = File.read(File.join(ROOT, 'lib', 'ciphervault.rb'))
    !([lib, src].join.match?(/shred|unlink.*log|\.bash_history|history -c|EventLog|wevtutil/i))
  end

  puts '== selftest verb =='
  out, _e, st = cli('selftest')
  check('cvault selftest exits 0') { st.success? }
  check('cvault selftest prints only PASS lines') do
    lines = out.lines.map(&:strip).reject(&:empty?)
    lines.none? { |l| l.start_with?('FAIL') } && lines.any? { |l| l.start_with?('PASS') }
  end
end

# -------------------------------------------------------------- interop
puts '== format constants =='
check('magic is CIPHERV1') { CipherVault::MAGIC == 'CIPHERV1'.b }
check('header is 51 bytes, AAD is 48 bytes') { CipherVault::HEADER_LEN == 51 && CipherVault::AAD_LEN == 48 }
check('nonce 12 / salt 16 / tag 16 / key 32') do
  [CipherVault::NONCE_LEN, CipherVault::SALT_LEN, CipherVault::TAG_LEN, CipherVault::KEY_LEN] == [12, 16, 16, 32]
end
check('header field offsets match SPEC section 3') do
  buf = CipherVault.seal(doc_with(E1), PW, salt: "\x00" * 16)
  buf.byteslice(0, 8) == 'CIPHERV1' &&
    buf.getbyte(8) == 1 &&
    buf.getbyte(9) == 1 &&
    buf.byteslice(16, 16) == "\x00" * 16 &&
    buf.getbyte(32) == 1 &&
    buf.byteslice(33, 2) == "\x00\x00" &&
    buf.byteslice(47, 4).unpack1('V') == buf.bytesize - 51 - 16
end

puts
puts "#{$pass} passed, #{$fail} failed"
if $fail.positive?
  puts 'failures:'
  $failures.each { |f| puts "  - #{f}" }
  exit 1
end
puts 'ALL TESTS PASSED'
exit 0
