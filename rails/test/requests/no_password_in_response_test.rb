# frozen_string_literal: true

require "test_helper"

# SPEC §6: no password in any response body except an explicit authenticated
# reveal.
class NoPasswordInResponseTest < ActionDispatch::IntegrationTest
  SECRET = "Zebra-Banana-77"

  setup do
    @vault = create_vault!
    unlock!(@vault)
    post "/vaults/#{@vault.id}/entries",
         params: { name: "mail", username: "alice", password: SECRET }, as: :json
    assert_response :created
  end

  test "GET entries returns names and usernames and no password field" do
    get "/vaults/#{@vault.id}/entries", as: :json
    assert_response :success
    refute_includes response.body, SECRET
    refute_match(/"password"/, response.body)
    assert_equal [{ "name" => "mail", "username" => "alice", "updated_at" => json["entries"][0]["updated_at"] }],
                 json["entries"]
    assert_equal false, json["password_included"]
  end

  test "GET entries stays password-free while the vault is unlocked and after lock" do
    delete "/vaults/#{@vault.id}/lock", as: :json
    assert_response :success
    get "/vaults/#{@vault.id}/entries", as: :json
    assert_response :success
    refute_includes response.body, SECRET
    assert_includes json["entries"].map { |e| e["name"] }, "mail"
  end

  test "HTML index lists entries without passwords" do
    get "/"
    assert_response :success
    refute_includes response.body, SECRET
    assert_includes response.body, "mail"
  end

  test "vault metadata and audit endpoints never contain the password" do
    get "/vaults/#{@vault.id}", as: :json
    refute_includes response.body, SECRET
    get "/audit", as: :json
    assert_response :success
    refute_includes response.body, SECRET
  end

  test "only the explicit confirmed reveal returns the password" do
    post "/vaults/#{@vault.id}/entries/mail/reveal", params: {}, as: :json
    assert_response :bad_request
    refute_includes response.body, SECRET

    post "/vaults/#{@vault.id}/entries/mail/reveal", params: { confirm: "reveal" }, as: :json
    assert_response :success
    assert_equal SECRET, json["password"]
  end

  test "reveal without a live session returns 401 even with confirm" do
    reset!
    post "/vaults/#{@vault.id}/entries/mail/reveal", params: { confirm: "reveal" }, as: :json
    assert_response :unauthorized
    refute_includes response.body, SECRET
  end

  test "PATCH and DELETE responses never echo the password" do
    patch "/vaults/#{@vault.id}/entries/mail", params: { password: "New-#{SECRET}" }, as: :json
    assert_response :success
    refute_includes response.body, "New-#{SECRET}"
    delete "/vaults/#{@vault.id}/entries/mail", params: { confirm: "1" }, as: :json
    assert_response :success
    refute_includes response.body, SECRET
  end

  test "no password column exists on any model" do
    %w[vaults vault_entries audit_logs].each do |t|
      cols = ActiveRecord::Base.connection.columns(t).map(&:name)
      refute_includes cols, "password"
      refute(cols.any? { |c| c.match?(/passw|secret/i) }, "#{t} has a secret-looking column: #{cols}")
    end
  end
end
