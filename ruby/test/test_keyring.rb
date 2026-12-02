# frozen_string_literal: true

# test/test_keyring.rb — proves every behaviour in the multi-method brief.
#   ruby test/test_keyring.rb
#
# minitest from stdlib. Each test builds its own temp vault; nothing touches
# the user's real vaults. Cross-process tests invoke bin/cvault as separate
# OS processes (Open3), which is the point: the failure counter must survive a
# process exit.

$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
require 'minitest/autorun'
require 'tmpdir'
require 'open3'
require 'fileutils'
require 'json'
require 'rbconfig'
require 'securerandom'
require 'ciphervault/features'

class TestKeyring < Minitest::Test
  CV       = File.expand_path('../bin/cvault', __dir__)
  RUBY     = RbConfig.ruby
  PASSWORD = 'correct horse battery staple'
  PIN      = '4821'

  def setup
    @dir = Dir.mktmpdir('cvtest')
    @vault = File.join(@dir, 'v.cv')
    @slots = File.join(@dir, 'v.cv.slots')
  end

  def teardown
    FileUtils.rm_rf(@dir)
  end

  # -------------------------------------------------------------- helpers
  def make_vault(with_pin: true, with_totp: false)
    specs = [{ type: 'password', secret: PASSWORD, label: 'master' }]
    specs << { type: 'pin', secret: PIN, label: 'door' } if with_pin
    if with_totp
      @totp_secret = SecureRandom.random_bytes(20)
      specs << { type: 'totp', secret: @totp_secret, label: 'phone' }
    end
    CipherVault::Vault.create_keyring(@vault, specs)
  end

  # Run the real CLI as a separate process.
  def cli(args, stdin: '', env: {}, timeout: 180)
    base = { 'CIPHERV_PASSWORD' => nil }
    Open3.capture3(base.merge(env), RUBY, CV, *args, stdin_data: stdin, chdir: @dir)
  end

  def slots_state
    CipherVault::SlotFile.read(@vault, CipherVault::SidecarKey.for(@vault))
  end

  def lockout_state
    slots_state['lockout']
  end

  # The exact path cvault will resolve for a name in @dir.
  def confirm_arg(name = 'v.cv')
    ['--confirm-path', File.expand_path(File.join(@dir, name))]
  end

  # Expire the pending penalty window without altering the failure count.
  def wait_out_window!
    st = slots_state
    st['lockout']['next_allowed_at'] = 0.0
    CipherVault::SlotFile.chained_write(@vault, st, CipherVault::SidecarKey.for(@vault))
  end

  # Time just past the current penalty window, for simulated-time retries.
  def after_window
    lockout_state['next_allowed_at'].to_f + 0.01
  end

  # Run a CLI unlock in a temp copy of the vault whose lockout window has been
  # cleared, when earlier assertions in the same test left a penalty pending.
  def clear_lockout!
    st = slots_state
    st['lockout'] = CipherVault::Lockout.default_state
    CipherVault::SlotFile.chained_write(@vault, st, CipherVault::SidecarKey.for(@vault))
  end

  # ================================================================== A
  def test_a1_each_method_alone_unlocks
    make_vault(with_pin: true, with_totp: true)

    via_pw = CipherVault::Vault.unlock(@vault, method: 'password', secret: PASSWORD)
    assert_equal 'password', via_pw.method
    assert_equal 'pw:master', via_pw.slot['id']

    via_pin = CipherVault::Vault.unlock(@vault, method: 'pin', secret: PIN)
    assert_equal 'pin', via_pin.method
    assert_equal 'pin:door', via_pin.slot['id']

    at = Time.now.to_i
    code = CipherVault::Totp.code(@totp_secret, time: Time.at(at))
    via_totp = CipherVault::Vault.unlock(@vault, method: 'totp', secret: code, now: at.to_f + 0.5)
    assert_equal 'totp', via_totp.method

    # All three reached the SAME data key.
    assert_equal via_pw.data_key, via_pin.data_key
    assert_equal via_pw.data_key, via_totp.data_key
  end

  def test_a2_each_method_alone_unlocks_cli
    make_vault(with_pin: true, with_totp: true)

    out, err, st = cli(['unlock', 'v.cv', '--method', 'pin'], stdin: "#{PIN}\n")
    assert st.success?, out + err
    assert_match(/UNLOCKED .* via pin/, out)

    out, err, st = cli(['unlock', 'v.cv', '--method', 'password'], stdin: "#{PASSWORD}\n")
    assert st.success?, out + err
    assert_match(/via password/, out)

    code = CipherVault::Totp.code(@totp_secret)
    out, err, st = cli(['unlock', 'v.cv', '--method', 'totp'], stdin: "#{code}\n")
    assert st.success?, out + err
    assert_match(/via totp/, out)
  end

  def test_a3_one_method_does_not_accept_anothers_secret
    make_vault(with_pin: true)
    assert_raises(CipherVault::BadPassword) { CipherVault::Vault.unlock(@vault, method: 'pin', secret: PASSWORD, now: Time.now.to_f + 100) }
    assert_raises(CipherVault::BadPassword) { CipherVault::Vault.unlock(@vault, method: 'password', secret: PIN, now: Time.now.to_f + 200) }
  end

  def test_a4_biometric_slot_uses_external_verifier
    make_vault(with_pin: false)
    # A real external program (portable across Windows/POSIX): a ruby script
    # that prints a token. cvault runs it via the shell and uses its stdout.
    verifier = File.join(@dir, 'verifier.rb')
    File.write(verifier, "print 'verifier-token-9f2a'\n")
    cmd = "#{RUBY} #{verifier}"
    out, _err = Open3.capture2(cmd)
    v = CipherVault::Vault.unlock(@vault, method: 'password', secret: PASSWORD)
    v.add_method(type: 'biometric', secret: out.strip, label: 'winhello',
                 extra: { 'external_cmd' => cmd })

    via_bio = CipherVault::Vault.unlock(@vault, method: 'biometric', secret: 'verifier-token-9f2a')
    assert_equal 'biometric', via_bio.method
    assert_equal v.data_key, via_bio.data_key
  end

  def test_a5_added_method_takes_effect_in_a_new_process
    make_vault(with_pin: false)
    out, err, st = cli(['add-method', 'v.cv', '--pin', '--label', 'later'],
                       stdin: "#{PASSWORD}\n#{PIN}\n#{PIN}\n")
    assert st.success?, out + err

    out, err, st = cli(['unlock', 'v.cv', '--method', 'pin'], stdin: "#{PIN}\n")
    assert st.success?, out + err
    assert_match(/via pin/, out)
  end

  # ================================================================== B
  def test_b1_delay_escalates_exponentially_and_caps
    assert_equal [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300],
                 (1..11).map { |n| CipherVault::Lockout.delay_for(n) }
    assert_equal 0, CipherVault::Lockout.delay_for(0)
    assert_equal 300, CipherVault::Lockout::MAX_DELAY
  end

  def test_b2_wrong_pin_increments_and_persists_across_processes
    make_vault(with_pin: true)
    assert_equal 0, lockout_state['failures']

    _o, err, st = cli(['unlock', 'v.cv', '--method', 'pin'], stdin: "0000\n")
    assert_equal 3, st.exitstatus, err
    assert_match(/failure #1/, err)

    # Separate process #2 must SEE the failure process #1 wrote. A second
    # immediate attempt would be BLOCKED by the 1s window (proved in b3), so
    # let the window elapse first — without touching the counter.
    wait_out_window!
    _o, err, st = cli(['unlock', 'v.cv', '--method', 'pin'], stdin: "1111\n")
    assert_match(/failure #2/, err)

    # Separate process #3.
    wait_out_window!
    _o, err, st = cli(['unlock', 'v.cv', '--method', 'pin'], stdin: "2222\n")
    assert_match(/failure #3/, err)

    assert_equal 3, lockout_state['failures'], 'counter did not persist to the sidecar'
    assert_operator lockout_state['next_allowed_at'].to_f, :>, Time.now.to_f
  end

  def test_b3_lockout_window_blocks_even_the_right_secret
    make_vault(with_pin: true)
    t0 = Time.now.to_f
    assert_raises(CipherVault::BadPassword) do
      CipherVault::Vault.unlock(@vault, method: 'pin', secret: '0000', now: t0)
    end
    # Failure #2 one second later is OUTSIDE the 1s window: counted.
    assert_raises(CipherVault::BadPassword) do
      CipherVault::Vault.unlock(@vault, method: 'pin', secret: '0000', now: t0 + 1.1)
    end
    assert_equal 2, lockout_state['failures']

    # Immediately after (inside the 2s window) even the RIGHT secret is blocked.
    err = assert_raises(CipherVault::LockedError) do
      CipherVault::Vault.unlock(@vault, method: 'pin', secret: PIN, now: t0 + 1.2)
    end
    assert_match(/wait \d+s/, err.message)
    assert_equal 2, lockout_state['failures'], 'a blocked attempt must not increment'

    # The block is real wall-clock state, so a fresh process sees it too.
    pending_until = lockout_state['next_allowed_at'].to_f
    _o, stderr, st = cli(['unlock', 'v.cv', '--method', 'pin'], stdin: "#{PIN}\n")
    assert_operator pending_until, :>, Time.now.to_f, 'window expired before the CLI ran' 
    assert_equal 5, st.exitstatus, stderr
    assert_match(/too many failed unlock attempts/, stderr)

    # After the window the correct PIN works and resets the counter.
    v = CipherVault::Vault.unlock(@vault, method: 'pin', secret: PIN, now: lockout_state['next_allowed_at'].to_f + 0.5)
    assert_equal 'pin', v.method
    assert_equal 2, v.failures_before
    assert_equal 0, lockout_state['failures']
    assert_equal 0.0, lockout_state['next_allowed_at']
  end

  def test_b4_success_resets_the_counter_midway
    make_vault(with_pin: true)
    assert_raises(CipherVault::BadPassword) { CipherVault::Vault.unlock(@vault, method: 'pin', secret: '9') }
    CipherVault::Vault.unlock(@vault, method: 'pin', secret: PIN, now: Time.now.to_f + 5)
    assert_equal 0, lockout_state['failures']
    assert_raises(CipherVault::BadPassword) { CipherVault::Vault.unlock(@vault, method: 'pin', secret: '8') }
    assert_equal 1, lockout_state['failures'], 'counter should restart at 1, not continue'
  end

  def test_b5_no_auto_wipe_on_failed_login
    make_vault(with_pin: true)
    v = CipherVault::Vault.unlock(@vault, method: 'password', secret: PASSWORD)
    v.doc['entries'] << { 'name' => 'mail', 'password' => 's3cret!' }
    v.save!

    before = File.binread(@vault)
    t = Time.now.to_f
    20.times do |i|
      CipherVault::Vault.unlock(@vault, method: 'pin', secret: "bad#{i}", now: t)
    rescue CipherVault::BadPassword
      t = lockout_state['next_allowed_at'].to_f + 0.01 # wait the window out
    end
    assert_equal 20, lockout_state['failures']
    assert File.exist?(@vault), 'vault file was deleted by failed logins'
    assert_equal before, File.binread(@vault), 'vault contents changed during failures'
    fresh = CipherVault::Vault.unlock(@vault, method: 'password', secret: PASSWORD, now: after_window)
    assert_equal 's3cret!', fresh.doc['entries'].first['password']
  end

  # ================================================================== C
  def test_c1_audit_chain_verifies
    make_vault(with_pin: true)
    CipherVault::Vault.unlock(@vault, method: 'pin', secret: PIN)
    assert_raises(CipherVault::BadPassword) { CipherVault::Vault.unlock(@vault, method: 'pin', secret: '0000') }
    CipherVault::Vault.unlock(@vault, method: 'password', secret: PASSWORD, now: after_window)

    path = CipherVault::Audit.log_path(@vault)
    r = CipherVault::Audit.verify(path)
    assert r[:ok], r[:errors].join("\n")
    assert_operator r[:count], :>=, 6
    entries = CipherVault::Audit.read(path)
    assert_equal (1..entries.length).to_a, entries.map { |e| e['seq'] }
    assert_equal '0000000000000000000000000000000000000000000000000000000000000000', entries.first['prev']
    entries.each_cons(2) { |a, b| assert_equal a['hash'], b['prev'] }
  end

  def test_c2_audit_detects_a_tampered_entry
    make_vault(with_pin: true)
    CipherVault::Vault.unlock(@vault, method: 'pin', secret: PIN)
    path = CipherVault::Audit.log_path(@vault)
    lines = File.readlines(path, chomp: true)

    idx = 1 # an interior entry
    e = JSON.parse(lines[idx])
    e['label'] = 'attacker'
    lines[idx] = JSON.generate(e)
    File.write(path, lines.join("\n") + "\n")

    r = CipherVault::Audit.verify(path)
    refute r[:ok], 'tampering was not detected'
    assert(r[:errors].any? { |x| x.include?("line #{idx + 1}") }, r[:errors].inspect)
  end

  def test_c3_audit_detects_deleted_entries
    make_vault(with_pin: true)
    3.times { CipherVault::Vault.unlock(@vault, method: 'pin', secret: PIN) }
    path = CipherVault::Audit.log_path(@vault)
    lines = File.readlines(path, chomp: true)
    File.write(path, lines[1..].join("\n") + "\n")
    refute CipherVault::Audit.verify(path)[:ok]
  end

  def test_c4_audit_refuses_secret_material
    path = CipherVault::Audit.log_path(@vault)
    %w[password pin secret data_key totp_secret].each do |k|
      assert_raises(ArgumentError) { CipherVault::Audit.append(path, 'x', k => 'oops') }
    end
    refute File.exist?(path), 'a refused audit write still created the file'
  end

  def test_c5_cli_audit_verify_exit_codes
    make_vault(with_pin: true)
    out, err, st = cli(['audit-verify', 'v.cv'])
    assert st.success?, out + err
    assert_match(/CHAIN OK/, out)

    path = CipherVault::Audit.log_path(@vault)
    lines = File.readlines(path, chomp: true)
    e = JSON.parse(lines[0])
    e['event'] = 'vault_deleted'
    lines[0] = JSON.generate(e)
    File.write(path, lines.join("\n") + "\n")
    out, _e, st = cli(['audit-verify', 'v.cv'])
    assert_equal 4, st.exitstatus
    assert_match(/CHAIN BROKEN/, out)
  end

  # ================================================================== D
  def test_d1_destroy_needs_password_and_typed_word
    make_vault(with_pin: true)

    out, err, st = cli(['destroy', 'v.cv', *confirm_arg], stdin: "wrong password\nDESTROY\n")
    assert_equal 6, st.exitstatus, out + err
    assert_match(/password rejected/, err)
    assert File.exist?(@vault), 'vault deleted despite a wrong password'

    out, err, st = cli(['destroy', 'v.cv', *confirm_arg], stdin: "#{PASSWORD}\nyes\n")
    assert_equal 6, st.exitstatus, out + err
    assert_match(/cancelled/, err)
    assert File.exist?(@vault)
    assert File.exist?(@slots)

    _o, err, st = cli(['destroy', 'v.cv', *confirm_arg], stdin: "#{PASSWORD}\ndestroy\n")
    assert_equal 6, st.exitstatus
    assert File.exist?(@vault)

    out, err, st = cli(['destroy', 'v.cv', *confirm_arg], stdin: "#{PASSWORD}\nDESTROY\n")
    assert st.success?, out + err
    refute File.exist?(@vault), 'vault still present after a valid destroy'
    refute File.exist?(@slots), 'sidecar still present after a valid destroy'
    audit = CipherVault::Audit.log_path(@vault)
    assert File.exist?(audit), 'audit log was deleted with the vault'
    r = CipherVault::Audit.verify(audit)
    assert r[:ok], r[:errors].inspect
    events = CipherVault::Audit.read(audit).map { |e| e['event'] }
    assert_includes events, 'destroy_final'
    assert_includes events, 'destroy_final_sidecar'
    assert_equal 'destroy_final_sidecar', events.last
  end

  def test_d1b_destroy_without_confirm_path_is_refused
    make_vault(with_pin: true)
    out, err, st = cli(['destroy', 'v.cv'], stdin: "#{PASSWORD}\nDESTROY\n")
    assert_equal 6, st.exitstatus, out + err
    assert_match(/confirm-path/, err)
    assert File.exist?(@vault), 'destroyed without --confirm-path'
  end

  def test_d2_destroy_refuses_a_directory
    sub = File.join(@dir, 'folder')
    FileUtils.mkdir_p(sub)
    out, err, st = cli(['destroy', 'folder'], stdin: "#{PASSWORD}\nDESTROY\n")
    assert_equal 6, st.exitstatus, out
    assert_match(/is a directory/, err)
    assert File.directory?(sub)
  end

  def test_d3_destroy_refuses_non_vault_file
    junk = File.join(@dir, 'notes.txt')
    File.write(junk, 'CIPHER' * 20) # close, but not the magic
    out, err, st = cli(['destroy', 'notes.txt'], stdin: "#{PASSWORD}\nDESTROY\n")
    assert_equal 6, st.exitstatus, out
    assert_match(/magic/, err)
    assert File.exist?(junk)
  end

  def test_d4_destroy_refuses_globs_and_symlinks
    make_vault(with_pin: true)
    # NOTE: on Windows the C runtime expands "*.cv" in ARGV before Ruby starts,
    # so cvault sees several paths. It must refuse a multi-path invocation.
    # On POSIX the literal pattern arrives intact and hits the glob check.
    # (a) no --confirm-path: refused even if the CRT turned "*.cv" into "v.cv".
    _o, err, st = cli(['destroy', '*.cv'], stdin: "#{PASSWORD}\nDESTROY\n")
    assert_equal 6, st.exitstatus, "expected refusal, got stderr: #{err.inspect}"
    assert_match(/glob|exactly one vault path|confirm-path/, err)
    assert File.exist?(@vault), 'glob invocation destroyed a vault' 

    link = File.join(@dir, 'link.cv')
    begin
      File.symlink(@vault, link)
      _o, err, st = cli(['destroy', 'link.cv'], stdin: "#{PASSWORD}\nDESTROY\n")
      assert_equal 6, st.exitstatus, err
      assert_match(/symbolic link/, err)
      assert File.exist?(@vault)
    rescue NotImplementedError, Errno::EPERM, Errno::EACCES
      # Windows needs SeCreateSymbolicLinkPrivilege or Developer Mode. Rather
      # than silently skipping the guarantee, drive validate_target! with a
      # stubbed lstat that reports a symlink, and assert it refuses.
      fake = Struct.new(:symlink?, :directory?).new(true, false)
      real = File.method(:lstat)
      File.define_singleton_method(:lstat) { |_p| fake }
      begin
        err2 = assert_raises(CipherVault::DestroyRefused) do
          CipherVault::Destroy.validate_target!(@vault)
        end
        assert_match(/symbolic link/, err2.message)
      ensure
        File.define_singleton_method(:lstat, real)
      end
      warn '  [note] this account cannot create symlinks; refusal proved with a stubbed lstat'
    end
  end

  def test_d5_destroy_refuses_missing_file_and_lib_level_confirmation
    _o, err, st = cli(['destroy', 'nope.cv'], stdin: "#{PASSWORD}\nDESTROY\n")
    assert_equal 6, st.exitstatus
    assert_match(/no such file/, err)

    make_vault
    assert_raises(CipherVault::DestroyRefused) do
      CipherVault::Destroy.execute!(path: @vault, password: PASSWORD, typed: 'YES',
                                    opener: CipherVault::Vault.open_for_destroy(@vault))
    end
    assert File.exist?(@vault)
  end

  def test_d6_destroy_overwrites_before_unlink
    make_vault
    size = File.size(@vault)
    original = File.binread(@vault)
    copy = File.join(@dir, 'copy.cv')
    FileUtils.cp(@vault, copy)
    Dir.mktmpdir('cvscramble') do |d|
      target = File.join(d, 'c.cv')
      FileUtils.cp(@vault, target)
      n = CipherVault::Destroy.scramble_and_unlink(target)
      assert_equal size, n
      refute File.exist?(target)
      assert_empty Dir.glob(File.join(d, '*.destroy-*')), 'scrambled temp left behind'
    end
    assert_equal original, File.binread(@vault), 'original vault modified by the copy test'
  end

  # ================================================================== TOTP
  def test_totp_rfc6238_vectors
    t = CipherVault::Totp
    assert_equal 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', t.base32_encode(t::RFC6238_SEED_ASCII.b)
    assert_equal t::RFC6238_SEED_ASCII.b, t.base32_decode(t::RFC6238_BASE32)
    t.rfc6238_results.each do |r|
      assert_equal r[:expected], r[:got8], "8-digit code at t=#{r[:t]}"
      assert_equal r[:expected][-6..], r[:got6], "6-digit code at t=#{r[:t]}"
    end
    assert t.rfc6238_all_pass?
  end

  def test_totp_skew_window_and_replay
    t = CipherVault::Totp
    seed = t::RFC6238_SEED_ASCII.b
    at = 1_234_567_890
    c = t.counter_at(at)
    assert t.verify(seed, t.hotp(seed, c), time: Time.at(at))[0], 'current step'
    assert t.verify(seed, t.hotp(seed, c - 1), time: Time.at(at))[0], 'previous step'
    assert t.verify(seed, t.hotp(seed, c + 1), time: Time.at(at))[0], 'next step'
    refute t.verify(seed, t.hotp(seed, c - 2), time: Time.at(at))[0], 'two steps back'
    refute t.verify(seed, t.hotp(seed, c + 2), time: Time.at(at))[0], 'two steps ahead'
    refute t.verify(seed, 'abc', time: Time.at(at))[0], 'non-numeric'
    refute t.verify(seed, t.hotp(seed, c), time: Time.at(at), last_counter: c)[0], 'replay'
    ok, used = t.verify(seed, t.hotp(seed, c), time: Time.at(at))
    assert ok
    assert_equal c, used
  end

  def test_totp_code_is_six_digits_and_rotates
    s = '12345678901234567890'.b
    a = CipherVault::Totp.code(s, time: Time.at(30 * 1000))
    b = CipherVault::Totp.code(s, time: Time.at(30 * 1000 + 29))
    c = CipherVault::Totp.code(s, time: Time.at(30 * 1001))
    assert_match(/\A\d{6}\z/, a)
    assert_equal a, b, 'code must be stable within its 30s step'
    refute_equal a, c, 'code must rotate between steps'
  end

  # ================================================================== misc
  def test_pin_slot_uses_argon2id_with_per_slot_salt_and_no_plaintext_secret
    make_vault(with_pin: true)
    st = slots_state
    pin_slot = st['slots'].find { |s| s['type'] == 'pin' }
    pw_slot = st['slots'].find { |s| s['type'] == 'password' }
    assert_equal CipherVault::KDF_ARGON2ID, pin_slot['kdf']['id']
    assert_equal CipherVault::ARGON2_MEM_KIB, pin_slot['kdf']['mem']
    assert_equal 3, pin_slot['kdf']['time']
    refute_equal pin_slot['kdf']['salt'], pw_slot['kdf']['salt'], 'salt must differ per slot'
    refute_includes File.binread(@slots), PIN
    refute_includes File.binread(@slots), PASSWORD
    refute_includes File.binread(@vault), PASSWORD
  end

  def test_removing_last_password_slot_is_refused
    make_vault(with_pin: true)
    assert_raises(CipherVault::Keyring::SlotError) do
      CipherVault::Vault.unlock(@vault, method: 'pin', secret: PIN).remove_method('pw:master')
    end
    v2 = CipherVault::Vault.unlock(@vault, method: 'password', secret: PASSWORD)
    v2.remove_method('pin:door')
    after = CipherVault::Vault.unlock(@vault, method: 'password', secret: PASSWORD)
    assert_equal ['pw:master'], after.slots.map { |s| s['id'] }
  end

  def test_sidecar_tamper_is_detected
    make_vault(with_pin: true)
    raw = File.read(@slots)
    File.write(@slots, raw.sub('"pin:door"', '"pin:doot"'))
    assert_raises(CipherVault::SlotFile::Corrupt) do
      CipherVault::Vault.unlock(@vault, method: 'pin', secret: PIN)
    end
  end

  def test_missing_sidecar_fails_clearly
    make_vault(with_pin: true)
    File.delete(@slots)
    err = assert_raises(CipherVault::SlotFile::Missing) do
      CipherVault::Vault.unlock(@vault, method: 'password', secret: PASSWORD)
    end
    assert_match(/slot file missing/, err.message)
  end
end
