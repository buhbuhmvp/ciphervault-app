# frozen_string_literal: true

require "test_helper"

# SPEC §6: session-scoped unlock with a short TTL, key held in memory only.
class SessionExpiryTest < ActionDispatch::IntegrationTest
  setup do
    @vault = create_vault!
    post "/vaults/#{@vault.id}/entries", params: { name: "t", password: "pw-1" }, as: :json
    assert_response :unauthorized # nothing is open before unlock
  end

  test "unlock reports the TTL and the session is locked again after it elapses" do
    unlock!(@vault)
    assert_equal UnlockStore.effective_ttl, json["ttl_seconds"]
    sid = UnlockStore.store.keys.last
    refute_nil UnlockStore.password_for(sid, @vault.id)

    UnlockStore.advance!(UnlockStore.effective_ttl + 0.5)

    assert UnlockStore.locked?(sid, @vault.id), "store must expire on read"
    assert_nil UnlockStore.password_for(sid, @vault.id)
  end

  test "reveal works before the TTL and is refused after it" do
    unlock!(@vault)
    post "/vaults/#{@vault.id}/entries", params: { name: "t", password: "pw-1" }, as: :json
    assert_response :created

    post "/vaults/#{@vault.id}/entries/t/reveal", params: { confirm: "reveal" }, as: :json
    assert_response :success
    assert_equal "pw-1", json["password"]

    UnlockStore.advance!(UnlockStore.effective_ttl + 0.5)

    post "/vaults/#{@vault.id}/entries/t/reveal", params: { confirm: "reveal" }, as: :json
    assert_response :unauthorized
    refute_includes response.body, "pw-1"

    # and the write path is closed too
    patch "/vaults/#{@vault.id}/entries/t", params: { username: "nope" }, as: :json
    assert_response :unauthorized
  end

  test "TTL is short by default and cannot be configured long" do
    assert UnlockStore.effective_ttl.between?(1, 900)
    assert_operator UnlockStore.effective_ttl, :<=, 300, "default unlock window should be short"
    guard = Rails.root.join("config/initializers/loopback_binding.rb").read
    assert_includes guard, "must be 1..900 seconds"
  end

  test "unlock is scoped per vault, not to the whole browser session" do
    other = create_vault!(name: "other")
    unlock!(@vault)
    sid = UnlockStore.store.keys.last
    refute UnlockStore.locked?(sid, @vault.id)
    assert UnlockStore.locked?(sid, other.id)
    get "/vaults/#{other.id}/entries", as: :json
    assert_equal true, json["locked"]
  end

  test "lock wipes the in-memory key immediately" do
    unlock!(@vault)
    sid = UnlockStore.store.keys.last
    refute_nil UnlockStore.password_for(sid, @vault.id)
    delete "/vaults/#{@vault.id}/lock", as: :json
    assert_response :success
    assert_nil UnlockStore.password_for(sid, @vault.id)
    refute_includes UnlockStore.store.values.map(&:password).join, "CorrectHorse"
  end

  test "the cookie carries an opaque session id, never the password" do
    unlock!(@vault)
    cookie = response.headers["Set-Cookie"].to_s
    refute_includes cookie, MASTER
    refute_match(/master_password|password=/, cookie)
  end
end
