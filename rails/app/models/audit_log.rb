# frozen_string_literal: true

class AuditLog < ApplicationRecord
  belongs_to :vault, optional: true

  ACTIONS = %w[
    vault_create vault_unlock vault_lock auth_fail
    entry_create entry_update entry_reveal entry_delete
  ].freeze

  validates :action, presence: true, inclusion: { in: ACTIONS }

  def public_h
    { id: id, vault_id: vault_id, action: action, detail: detail, created_at: created_at.utc.iso8601 }
  end
end
