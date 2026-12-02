# frozen_string_literal: true

class HomeController < ApplicationController
  # GET / — HTML index: vaults and their entry names/usernames. No passwords.
  def index
    @vaults = Vault.order(:name).includes(:vault_entries)
    @backend = VaultAdapter.backend_label
    @ttl = UnlockStore.effective_ttl
    @audit_tail = AuditLog.order(id: :desc).limit(8)
  end
end
