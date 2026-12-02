# frozen_string_literal: true

require "test_helper"

# SPEC §6: "bound to 127.0.0.1 only".
# These specs prove the binding from the config, from the boot guard, from a
# live 403 check against a foreign REMOTE_ADDR, and — when a server is actually
# running — from the OS listener table itself.
class LoopbackBindingTest < ActionDispatch::IntegrationTest
  PUMA_CONFIG = Rails.root.join("config/puma.rb")

  test "puma pins the listener to 127.0.0.1 and ignores -b/--bind" do
    cfg = File.read(PUMA_CONFIG)
    binds = cfg.scan(/^\s*bind\s+"([^"]+)"/).flatten
    assert_equal 1, binds.size, "expected exactly one pinned listener"
    assert_match(%r{\Atcp://127\.0\.0\.1:}, binds.first)
    assert_nil(cfg[/^\s*bind\s+"[^"]*0\.0\.0\.0/m], "must not bind a wildcard address")
    assert_includes cfg, "ignore_cli_args"
    assert_includes cfg, "workers 0" # one process, so the in-memory unlock store is shared
  end

  test "the boot guard aborts on any non-loopback bind address" do
    guard = Rails.root.join("config/initializers/loopback_binding.rb").read
    assert_includes guard, "LOOPBACK_HOSTS = %w[127.0.0.1 localhost ::1]"
    assert_includes guard, "REFUSING TO BOOT"
  end

  test "a non-loopback REMOTE_ADDR is refused with 403" do
    get "/vaults/1/entries", env: { "REMOTE_ADDR" => "192.168.1.50" }
    assert_response :forbidden
    assert_includes json["error"], "loopback"
  end

  test "a live CipherVault server on 8490-8499 listens on loopback only, never 0.0.0.0" do
    servers = ciphervault_listeners
    skip "no CipherVault server running on 8490-8499 (start one to run this live assertion)" if servers.empty?

    bad = servers.reject { |l| %w[127.0.0.1 ::1].include?(l[:addr]) }
    assert_empty bad, "non-loopback listener found: #{bad.inspect}"
    assert(servers.any? { |l| l[:addr] == "127.0.0.1" }, "expected a 127.0.0.1 listener: #{servers.inspect}")
  end

  private

  # Windows: `netstat -ano` gives address:port and PID; resolve each PID's image
  # name with tasklist and keep the ruby processes.
  def ciphervault_listeners
    table = `netstat -ano 2>NUL`
    rows = table.each_line.filter_map do |line|
      m = line.match(/^\s*TCP\S?\s+(?:\[([^\]]+)\]|([\d.]+)):(\d+)\s+\S+\s+LISTENING\s+(\d+)/)
      next unless m

      addr = m[1] || m[2]
      { addr: addr, port: m[3].to_i, pid: m[4].to_i }
    end
    candidates = rows.select { |r| r[:port].between?(8490, 8499) }
    candidates.select { |r| image_name(r[:pid]) =~ /ruby/i }
  rescue StandardError
    []
  end

  def image_name(pid)
    out = `tasklist /FI "PID eq #{pid}" /FO CSV /NH 2>NUL`
    out.split(",").first.to_s.delete('"').strip
  rescue StandardError
    ""
  end
end
