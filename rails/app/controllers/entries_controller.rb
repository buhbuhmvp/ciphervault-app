# frozen_string_literal: true

# Entries API (SPEC §6).
#
#   GET    /vaults/:id/entries                    names + usernames ONLY
#   POST   /vaults/:id/entries                   add      (password in body)
#   PATCH  /vaults/:id/entries/:name             update
#   POST   /vaults/:id/entries/:name/reveal      explicit reveal (the ONLY password response)
#   DELETE /vaults/:id/entries/:name?confirm=1   explicit delete + audit row
class EntriesController < ApplicationController
  before_action :load_vault!
  before_action :assert_unlocked!, except: %i[index reveal]
  before_action :assert_explicit_reveal!, only: %i[reveal]

  # GET — safe to call while locked. Never includes a password.
  def index
    render json: {
      vault_id: @vault.id,
      vault_name: @vault.name,
      locked: vault_locked?(@vault),
      unlock_ttl_seconds: vault_ttl_seconds(@vault),
      password_included: false,
      entries: @vault.safe_entries,
      backend: VaultAdapter.backend
    }
  end

  # POST /vaults/:id/entries  {name, username, password}
  def create
    name = params[:name].to_s
    epw = (params[:password].presence || params[:entry_password].presence).to_s
    return render json: { error: "name is required" }, status: :bad_request if name.blank?
    return render json: { error: "password is required in the body" }, status: :bad_request if epw.blank?

    doc = current_doc
    return render json: { error: "entry already exists" }, status: :conflict if VaultAdapter.find_idx(doc, name)

    entry = { "name" => name }
    entry["username"] = params[:username].to_s if params[:username].present?
    entry["url"] = params[:url].to_s if params[:url].present?
    entry["notes"] = params[:notes].to_s if params[:notes].present?
    entry["password"] = epw

    doc["entries"] << entry
    persist!(doc)
    @vault.audit!("entry_create", "name=#{name}")

    render json: { name: name, username: params[:username].to_s.presence, password_included: false },
           status: :created
  end

  # POST /vaults/:id/entries/:name/reveal  {confirm: "reveal"}
  # The ONLY endpoint that returns a password. Two gates: a live unlocked
  # session (key in memory) AND an explicit confirmation in the body, so it
  # cannot be fired by a cross-site GET or a stray form submission.
  def reveal
    unless params[:confirm].to_s == "reveal"
      return render json: { error: "confirm=reveal is required in the request body" },
                    status: :bad_request
    end

    name = params[:name].to_s
    doc = current_doc
    idx = VaultAdapter.find_idx(doc, name)
    return render json: { error: "no such entry" }, status: :not_found if idx.nil?

    @vault.audit!("entry_reveal", "name=#{name}")
    render json: {
      name: name,
      username: doc["entries"][idx]["username"],
      password: doc["entries"][idx]["password"],
      revealed: true,
      audit: "recorded"
    }
  end

  # PATCH /vaults/:id/entries/:name
  def update
    name = params[:name].to_s
    doc = current_doc
    idx = VaultAdapter.find_idx(doc, name)
    return render json: { error: "no such entry" }, status: :not_found if idx.nil?

    new_name = (params[:new_name].presence || params[:entry_name].presence || name).to_s
    if new_name != name && VaultAdapter.find_idx(doc, new_name)
      return render json: { error: "an entry named #{new_name} already exists" }, status: :conflict
    end

    entry = doc["entries"][idx].dup
    changed = []
    entry["name"] = new_name if new_name != name
    %w[username url notes].each do |k|
      next unless params.key?(k)

      entry[k] = params[k].to_s
      changed << k
    end
    if params[:password].present? || params[:entry_password].present?
      entry["password"] = params[:password].presence || params[:entry_password]
      changed << "password"
    end

    doc["entries"][idx] = entry
    persist!(doc)
    @vault.audit!("entry_update", "name=#{name} fields=#{changed.join(',')}")

    render json: { name: entry["name"], username: entry["username"],
                   updated_fields: changed, password_included: false }
  end

  # DELETE /vaults/:id/entries/:name?confirm=1
  # Explicit, confirmed, audited. The audit row and the vault's append-only .log
  # line are the permanent record — nothing here scrubs or self-deletes.
  def destroy
    unless params[:confirm].to_s == "1"
      return render json: { error: "confirm=1 is required (explicit delete)" }, status: :bad_request
    end

    name = params[:name].to_s
    doc = current_doc
    idx = VaultAdapter.find_idx(doc, name)
    return render json: { error: "no such entry" }, status: :not_found if idx.nil?

    doc["entries"].delete_at(idx)
    persist!(doc)
    log = @vault.audit!("entry_delete", "name=#{name}")
    VaultAdapter.audit(@vault.path, "delete name=#{name} via rails")

    render json: { deleted: name, audit_log_id: log.id, logged: true }
  end

  private

  # The reveal action needs BOTH a live unlocked session and an explicit
  # confirmation field; check the cheap one first so the error is accurate.
  def assert_explicit_reveal!
    if params[:confirm].to_s != "reveal"
      return render json: { error: "confirm=reveal is required in the request body" },
                    status: :bad_request
    end

    assert_unlocked!
  end

  def assert_unlocked!
    require_unlock!(@vault)
  end

  def load_vault!
    @vault = Vault.find_by(id: params[:vault_id])
    render json: { error: "vault not found" }, status: :not_found if @vault.nil?
  end

  def current_password
    UnlockStore.password_for(session_sid, @vault.id)
  end

  def current_doc
    @current_doc ||= VaultAdapter.load_doc(@vault.path, current_password)
  end

  def persist!(doc)
    VaultAdapter.save_doc(@vault.path, doc, current_password)
    sync_index(doc)
  end

  # Mirror names/usernames into SQLite. Passwords are never copied.
  def sync_index(doc)
    keep = doc["entries"].map { |e| e["name"].to_s }
    @vault.vault_entries.where.not(name: keep).delete_all
    doc["entries"].each do |e|
      rec = @vault.vault_entries.find_or_initialize_by(name: e["name"].to_s)
      rec.username = e["username"].to_s.presence
      rec.save! if rec.new_record? || rec.changed?
    end
  end
end
