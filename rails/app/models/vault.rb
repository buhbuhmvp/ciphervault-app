# frozen_string_literal: true

# A vault's metadata lives in SQLite; its contents live encrypted in the vault
# file. Nothing in this table is secret.
class Vault < ApplicationRecord
  NAME_FORMAT = /\A[A-Za-z0-9][A-Za-z0-9 _.-]{0,62}\z/

  has_many :vault_entries, dependent: :destroy
  has_many :audit_logs, dependent: :destroy

  validates :name, presence: true, uniqueness: true,
                   format: { with: NAME_FORMAT, message: "may only contain letters, digits, space, dot, dash, underscore" }
  validates :path, presence: true

  # Vault files live under config.x.vaults_dir unless an absolute path is given.
  def self.resolve_path(name, given = nil)
    dir = Rails.application.config.x.vaults_dir
    FileUtils.mkdir_p(dir)
    if given.present?
      abs = File.expand_path(given)
      parent = File.expand_path(File.dirname(abs))
      unless parent == File.expand_path(dir) || parent.start_with?(File.expand_path(dir) + File::SEPARATOR)
        raise ArgumentError, "vault path must live under #{dir}"
      end
      return abs
    end
    safe = name.to_s.gsub(/[^A-Za-z0-9_.-]/, "_")
    File.join(dir, "#{safe}.cv")
  end

  def audit!(action, detail = nil)
    audit_logs.create!(action: action, detail: detail)
  end

  # Names+usernames only. Deliberately does not touch the password field.
  def safe_entries
    vault_entries.order(:name).map(&:public_h)
  end
end
