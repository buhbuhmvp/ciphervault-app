# frozen_string_literal: true

# Index of an entry. NEVER stores the password — passwords live only inside the
# encrypted vault file. `public_h` is the only representation exposed by list
# endpoints; `password` is not a column, so it cannot leak from here.
class VaultEntry < ApplicationRecord
  NAME_FORMAT = /\A[A-Za-z0-9][A-Za-z0-9 _.-]{0,62}\z/

  belongs_to :vault

  validates :name, presence: true, format: { with: NAME_FORMAT, message: "safe charset only" }
  validates :name, uniqueness: { scope: :vault_id }

  def public_h
    { name: name, username: username, updated_at: updated_at&.utc&.iso8601 }
  end
end
