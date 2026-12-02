# frozen_string_literal: true

class VaultsController < ApplicationController
  # POST /vaults — master password in the BODY only (never a query string).
  def create
    pw = params[:master_password].presence
    if pw.blank? && params[:password].blank?
      return respond_error("master_password is required in the request body", :bad_request)
    end
    pw = params[:master_password].presence || params[:password].to_s
    return respond_error("master password must be at least 8 characters", :unprocessable_entity) if pw.length < 8

    name = params[:name].to_s
    probe = Vault.new(name: name, path: "x")
    unless probe.valid?
      return respond_error("invalid vault name", :unprocessable_entity, probe.errors.full_messages)
    end

    path = Vault.resolve_path(name, params[:path].presence)
    VaultAdapter.create(path, pw)

    vault = Vault.new(name: name, path: path)
    if vault.save
      vault.audit!("vault_create", "backend=#{VaultAdapter.backend}")
      respond do
        render json: { id: vault.id, name: vault.name, kdf: VaultAdapter.kdf_label(path),
                       backend: VaultAdapter.backend, locked: true },
               status: :created, location: vault_path(vault)
      end
    else
      File.unlink(path) if File.exist?(path)
      respond_error("vault not created", :unprocessable_entity, vault.errors.full_messages)
    end
  rescue VaultAdapter::VaultExists
    respond_error("vault file already exists", :conflict)
  end

  # GET /vaults/:id — metadata only, never contents.
  def show
    vault = Vault.find(params[:id])
    respond do
      render json: {
        id: vault.id, name: vault.name, kdf: VaultAdapter.kdf_label(vault.path),
        locked: vault_locked?(vault), unlock_ttl_seconds: vault_ttl_seconds(vault),
        entry_count: vault.vault_entries.count, backend: VaultAdapter.backend
      }
    end
  end

  # POST /vaults/:id/unlock — session-scoped, short TTL, key in memory only.
  def unlock
    vault = Vault.find(params[:id])
    pw = params[:master_password].presence || params[:password].presence
    return respond_error("master_password is required in the request body", :bad_request) if pw.blank?

    doc = VaultAdapter.load_doc(vault.path, pw) # raises BadPasswordError

    sid = UnlockStore.unlock!(vault.id, pw)
    session[:unlock_sid] = sid
    sync_entries(vault, doc)

    vault.audit!("vault_unlock", "entries=#{doc['entries'].length}")
    respond do
      render json: { id: vault.id, unlocked: true, ttl_seconds: UnlockStore.effective_ttl,
                     entries: vault.safe_entries, backend: VaultAdapter.backend }
    end
  rescue VaultAdapter::BadPasswordError
    vault.audit!("auth_fail", "unlock")
    respond_error("wrong master password", :unauthorized)
  end

  # DELETE /vaults/:id/lock
  def lock
    vault = Vault.find(params[:id])
    UnlockStore.lock!(session_sid)
    session.delete(:unlock_sid)
    vault.audit!("vault_lock", nil)
    respond { render json: { id: vault.id, unlocked: false } }
  end

  private

  def respond(&blk)
    respond_to do |fmt|
      fmt.json(&blk)
      fmt.html { redirect_to root_path }
    end
  end

  def respond_error(msg, status, details = nil)
    body = { error: msg }
    body[:details] = details if details
    respond_to do |fmt|
      fmt.json { render json: body, status: status }
      fmt.html { redirect_to root_path, alert: msg }
    end
  end

  # Mirror the encrypted document into SQLite: name/username only, never password.
  def sync_entries(vault, doc)
    doc["entries"].each do |e|
      rec = vault.vault_entries.find_or_initialize_by(name: e["name"].to_s)
      rec.username = e["username"].to_s.presence
      rec.save!
    end
  rescue ActiveRecord::RecordInvalid => err
    Rails.logger.warn("[ciphervault] entry index skipped: #{err.class}")
  end
end
