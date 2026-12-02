# Binding guard — SPEC.md §6: "bound to 127.0.0.1 only".
#
# Two independent layers:
#   1. config/puma.rb binds the TCP listener to 127.0.0.1 and disables argv
#      binding, so `bin/rails server -b 0.0.0.0` cannot expose the app.
#   2. This initializer refuses to boot if the effective bind address is not a
#      loopback address, so a misconfiguration fails loudly at startup rather
#      than silently listening on a LAN interface.

LOOPBACK_HOSTS = %w[127.0.0.1 localhost ::1].freeze

Rails.application.config.to_prepare do
  requested = ENV.fetch("CIPHERV_BIND", "127.0.0.1")
  unless LOOPBACK_HOSTS.include?(requested)
    abort "[ciphervault] REFUSING TO BOOT: CIPHERV_BIND=#{requested.inspect} " \
          "is not a loopback address. This app binds 127.0.0.1 only (SPEC §6)."
  end
end

# Refuse an unlock TTL that is not short.
ttl = Rails.application.config.x.unlock_ttl
if ttl.nil? || ttl <= 0 || ttl > 900
  abort "[ciphervault] REFUSING TO BOOT: CIPHERV_UNLOCK_TTL=#{ttl.inspect} " \
        "must be 1..900 seconds (short session-scoped unlock, SPEC §6)."
end
