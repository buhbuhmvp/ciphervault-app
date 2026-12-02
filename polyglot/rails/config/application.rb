# CipherVault — minimal Rails host.
#
# No ActiveRecord is loaded: this shell serves the shared manifest, so there is
# no database to migrate and no Gemfile/bundler step. Rails 8.1, puma and
# sqlite3 are installed system-wide on this machine.
require "rails"
require "action_controller/railtie"
require "action_view/railtie"

module PolyCipherVault
  class Application < Rails::Application
    config.load_defaults 8.0
    config.eager_load = false
    config.secret_key_base = ENV.fetch("SECRET_KEY_BASE", "PolyCipherVault-dev-only-secret-0123456789abcdef")
    config.hosts.clear
  end
end
