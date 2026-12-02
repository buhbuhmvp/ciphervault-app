# frozen_string_literal: true

class CreateVaults < ActiveRecord::Migration[8.1]
  def change
    create_table :vaults do |t|
      t.string :name, null: false
      t.string :path, null: false
      t.timestamps
    end
    add_index :vaults, :name, unique: true

    # Index only. There is deliberately NO password column anywhere: entry
    # passwords live encrypted inside the vault file and nowhere else.
    create_table :vault_entries do |t|
      t.references :vault, null: false, foreign_key: true
      t.string :name, null: false
      t.string :username
      t.timestamps
    end
    add_index :vault_entries, %i[vault_id name], unique: true

    create_table :audit_logs do |t|
      t.references :vault, null: true, foreign_key: true
      t.string :action, null: false
      t.text :detail
      t.datetime :created_at, null: false
    end
    add_index :audit_logs, :created_at
    add_index :audit_logs, :action
  end
end
