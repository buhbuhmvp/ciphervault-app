# CipherVault — Rails host for the Ruby vault implementation (SPEC.md §6).
#
# Security posture, enforced from config rather than from controller code
# someone can forget to call:
#   * HTTP binding is 127.0.0.1 ONLY — config/puma.rb pins the listener and
#     config/initializers/loopback_binding.rb aborts boot on any other address.
#   * :master_password / :password are filtered from logs — see
#     config/initializers/filter_parameter_logging.rb.
#   * Nothing secret is persisted in the database: passwords live only inside the
#     encrypted vault file, and an unlocked key only ever exists in process
#     memory (see app/lib/unlock_store.rb).

require_relative "boot"

require "rails"
require "active_model/railtie"
require "active_record/railtie"
require "action_controller/railtie"
require "action_view/railtie"
require "rails/test_unit/railtie"

Bundler.require(*Rails.groups)

module Ciphervault
  class Application < Rails::Application
    config.load_defaults 8.1

    config.autoload_lib(ignore: %w[assets tasks])

    # We are not a public host. Loopback binding is enforced in puma.rb and
    # checked again at boot, so there is no vhost allowlist to maintain.
    config.hosts.clear

    # Never render a detailed exception page: those pages echo request
    # parameters, and one of those may be a master password. JSON clients get a
    # generic JSON error instead (see ApplicationController#generic_error).
    config.action_dispatch.show_detailed_exceptions = false

    # Session cookie carries only a random session id. The vault key is held in
    # a process-local memory store keyed by that id, never in the cookie.
    config.session_store :cookie_store, key: "_ciphervault_session", httponly: true,
                                        same_site: :strict

    # Where vault files live (override with CIPHERV_VAULTS_DIR).
    config.x.vaults_dir = ENV.fetch("CIPHERV_VAULTS_DIR") do
      Rails.root.join("storage", "vaults").to_s
    end

    # Session-scoped unlock TTL, seconds. Short by design (SPEC §6).
    config.x.unlock_ttl = Integer(ENV.fetch("CIPHERV_UNLOCK_TTL", "120"))

    config.generators.system_tests = nil
  end
end
