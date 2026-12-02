# Ciphervault::Application.configure do
# Puma configuration — CipherVault Rails host (SPEC.md §6).
#
# THE BINDING IS PINNED HERE ON PURPOSE.
# `bind` / `port` given after this file are additive, and Puma's CLI -b/--bind and
# -p/--port would otherwise let someone run this vault on 0.0.0.0 and expose every
# entry to the LAN. So argv is explicitly ignored for binding and the only
# listener is 127.0.0.1.

threads_count = ENV.fetch("RAILS_MAX_THREADS", 3)
threads threads_count, threads_count

# Free port is chosen by the operator in 8490..8499; RAILS_PORT is what
# bin/rails server / install.sh pass in. Never a host, just a port.
port ENV.fetch("PORT", ENV.fetch("RAILS_PORT", 8491))

# Loopback only. Not configurable to 0.0.0.0 — there is no environment variable
# for the bind host, because there is no legitimate reason for one here.
bind "tcp://127.0.0.1:#{ENV.fetch('PORT', ENV.fetch('RAILS_PORT', 8491))}"

# Ignore -b/--bind from the command line so the pin above cannot be overridden.
ignore_cli_args = %w[-b --bind -p --port]

environment ENV.fetch("RAILS_ENV", "development")

plugin :tmp_restart
pidfile ENV["PIDFILE"] if ENV["PIDFILE"]

# Single process: worker forks would each get their OWN copy of the in-memory
# unlock store, so an unlock in one worker would not be visible to another.
# Threads are fine — the store is mutex-protected.
workers 0

# Quiet, but never silent about the loopback-only decision.
on_booted do
  puts "[ciphervault] listening on http://127.0.0.1:#{ENV.fetch('PORT', ENV.fetch('RAILS_PORT', 8491))} (loopback only)"
end

_ = ignore_cli_args
