# frozen_string_literal: true

require "test_helper"

# SPEC §6: DELETE is explicit and recorded in an audit log.
class AuditLogTest < ActionDispatch::IntegrationTest
  setup do
    @vault = create_vault!
    unlock!(@vault)
    post "/vaults/#{@vault.id}/entries",
         params: { name: "github", username: "alice", password: "tok-1" }, as: :json
    assert_response :created
  end

  test "DELETE without confirm=1 is refused and writes nothing" do
    before = AuditLog.where(action: "entry_delete").count
    delete "/vaults/#{@vault.id}/entries/github", as: :json
    assert_response :bad_request
    assert_equal before, AuditLog.where(action: "entry_delete").count
  end

  test "explicit DELETE writes an audit row with the entry name" do
    before = AuditLog.where(action: "entry_delete").count
    delete "/vaults/#{@vault.id}/entries/github", params: { confirm: "1" }, as: :json
    assert_response :success

    row = AuditLog.where(action: "entry_delete").order(:id).last
    assert_equal before + 1, AuditLog.where(action: "entry_delete").count
    assert_equal @vault.id, row.vault_id
    assert_includes row.detail, "name=github"
    assert_equal row.id, json["audit_log_id"]
  end

  test "the deleted entry is gone from the vault file and the index" do
    delete "/vaults/#{@vault.id}/entries/github", params: { confirm: "1" }, as: :json
    get "/vaults/#{@vault.id}/entries", as: :json
    assert_empty json["entries"]

    doc = VaultAdapter.load_doc(@vault.path, MASTER)
    assert_empty doc["entries"]
  end

  test "unlock, reveal and failed auth are audited too" do
    post "/vaults/#{@vault.id}/entries/github/reveal", params: { confirm: "reveal" }, as: :json
    assert_response :success
    post "/vaults/#{@vault.id}/unlock", params: { master_password: "wrong-password" }, as: :json
    assert_response :unauthorized

    actions = @vault.audit_logs.pluck(:action)
    assert_includes actions, "entry_reveal"
    assert_includes actions, "auth_fail"
  end

  test "there is no route that edits or deletes an audit row" do
    paths = Rails.application.routes.routes.map { |r| "#{r.verb} #{r.path.spec}" }
    refute(paths.any? { |p| p.match?(/audit/) && p.match?(/PATCH|PUT|DELETE|POST/) },
           "audit must be append-only: #{paths.grep(/audit/)}")
  end
end
