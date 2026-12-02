# frozen_string_literal: true

require "test_helper"

# SPEC §6: "no password in any log line".
#
# Three layers, all asserted here:
#   1. the filter config contains master_password / password / passw;
#   2. the filter redacts every password-shaped key;
#   3. a real create+unlock+entry+reveal request, driven through the live Rails
#      logger the parameter subscriber writes to, produces log text that
#      contains the password zero times and does contain "[FILTERED]".
class NoPasswordInLogTest < ActionDispatch::IntegrationTest
  SECRET = "Quokka-Iron-42"

  test "master_password and password are configured as filtered parameters" do
    patterns = Rails.application.config.filter_parameters.map(&:to_s)
    %w[master_password password password_confirmation entry_password].each do |key|
      assert(patterns.any? { |p| Regexp.new(p).match?(key) }, "#{key} is not matched by any filter")
    end
  end

  test "the parameter filter redacts every password-shaped key" do
    f = ActiveSupport::ParameterFilter.new(Rails.application.config.filter_parameters)
    filtered = f.filter(
      "master_password" => SECRET, "password" => SECRET, "password_confirmation" => SECRET,
      "entry_password" => SECRET, "name" => "zeppelin"
    )
    refute_includes filtered.values.map(&:to_s).join, SECRET
    assert_equal "zeppelin", filtered["name"]
    assert_equal "[FILTERED]", filtered["master_password"]
  end

  test "a real create+unlock+entry+reveal request never logs the password" do
    # Rails' request instrumentation logs through the object returned by
    # Rails.logger, so swapping that (and keeping level at DEBUG) captures
    # exactly what the app would write.
    logfile = Rails.root.join("log", "no_password_in_log_spec.log")
    logfile.unlink if File.exist?(logfile)
    # Two sinks matter: Rack logs "Started ..." via Rails.logger, and
    # ActionController::LogSubscriber writes "Processing by" + the parameter
    # dump via ActionController::Base.logger. Both must be captured.
    old = Rails.logger
    old_ac = ActionController::Base.logger
    logger = ActiveSupport::Logger.new(logfile)
    logger.level = Logger::DEBUG
    Rails.logger = logger
    ActionController::Base.logger = logger

    vault_id = nil
    begin
      post "/vaults", params: { name: "logspec", master_password: SECRET }, as: :json
      assert_response :created
      vault_id = json["id"]
      post "/vaults/#{vault_id}/unlock", params: { master_password: SECRET }, as: :json
      assert_response :success
      post "/vaults/#{vault_id}/entries",
           params: { name: "logmail", username: "u", password: SECRET }, as: :json
      assert_response :created
      post "/vaults/#{vault_id}/entries/logmail/reveal", params: { confirm: "reveal" }, as: :json
      assert_response :success
      assert_equal SECRET, json["password"]
    ensure
      logger.close
      Rails.logger = old
      ActionController::Base.logger = old_ac
    end

    text = logfile.read
    refute_empty text, "expected the requests to have logged something"
    refute_includes text, SECRET, "password leaked into the log"
    assert_includes text, "[FILTERED]", "the parameter filter did not run"
    assert_match(/Parameters: .*\[FILTERED\]/, text)
  ensure
    logfile.unlink if logfile && File.exist?(logfile)
  end

  test "audit rows never contain a password" do
    vault = create_vault!(name: "auditspec")
    unlock!(vault)
    post "/vaults/#{vault.id}/entries", params: { name: "a", password: SECRET }, as: :json
    assert_response :created
    delete "/vaults/#{vault.id}/entries/a", params: { confirm: "1" }, as: :json
    assert AuditLog.count.positive?
    AuditLog.all.each { |row| refute_includes "#{row.action} #{row.detail}", SECRET }
  end

  test "the vault's own audit .log file never contains a password" do
    vault = create_vault!(name: "filelog")
    unlock!(vault)
    post "/vaults/#{vault.id}/entries", params: { name: "b", password: SECRET }, as: :json
    delete "/vaults/#{vault.id}/entries/b", params: { confirm: "1" }, as: :json
    log = File.read("#{vault.path}.log")
    refute_includes log, SECRET
    assert_includes log, "delete name=b"
  end

  test "a password in the query string is refused, not silently accepted" do
    post "/vaults?master_password=#{SECRET}&name=nope", as: :json
    assert_response :bad_request
    assert_includes json["error"], "query string"
  end
end
