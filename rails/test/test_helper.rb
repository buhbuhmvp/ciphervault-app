# frozen_string_literal: true

ENV["RAILS_ENV"] ||= "test"
require_relative "../config/environment"
require "rails/test_help"

# Isolate every run: vault files live in a throwaway dir, never in storage/vaults.
TEST_VAULTS = File.join(Dir.mktmpdir("cv_rails_test"), "vaults")

module ActiveSupport
  class TestCase
    parallelize(workers: 1)

    MASTER = "CorrectHorseBattery9"

    setup do
      FileUtils.rm_rf(TEST_VAULTS)
      FileUtils.mkdir_p(TEST_VAULTS)
      Rails.application.config.x.vaults_dir = TEST_VAULTS
      UnlockStore.reset!
      VaultAdapter.load!
    end

    teardown do
      UnlockStore.reset!
    end

    # Boot-level facts the specs assert on.
    def self.backend
      VaultAdapter.load!
      VaultAdapter.backend
    end
  end
end

class ActionDispatch::IntegrationTest
  include ActiveSupport::Testing::TimeHelpers

  # A vault with a live SQLite row and a real encrypted file on disk.
  def create_vault!(name: "spec", password: MASTER)
    path = Vault.resolve_path(name)
    VaultAdapter.create(path, password)
    Vault.new(name: name, path: path).tap(&:save!)
  end

  def unlock!(vault, password: MASTER)
    post "/vaults/#{vault.id}/unlock", params: { master_password: password }, as: :json
    assert_response :success
  end

  def json
    JSON.parse(response.body)
  end
end
