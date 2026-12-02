# This file is auto-generated from the current state of the database. Instead
# of editing this file, please use the migrations feature of Active Record to
# incrementally modify your database, and then regenerate this schema definition.
#
# This file is the source Rails uses to define your schema when running `bin/rails
# db:schema:load`. When creating a new database, `bin/rails db:schema:load` tends to
# be faster and is potentially less error prone than running all of your
# migrations from scratch. Old migrations may fail to apply correctly if those
# migrations use external dependencies or application code.
#
# It's strongly recommended that you check this file into your version control system.

ActiveRecord::Schema[8.1].define(version: 2026_11_13_000001) do
  create_table "audit_logs", force: :cascade do |t|
    t.integer "vault_id"
    t.string "action", null: false
    t.text "detail"
    t.datetime "created_at", null: false
    t.index ["action"], name: "index_audit_logs_on_action"
    t.index ["created_at"], name: "index_audit_logs_on_created_at"
    t.index ["vault_id"], name: "index_audit_logs_on_vault_id"
  end

  create_table "vault_entries", force: :cascade do |t|
    t.integer "vault_id", null: false
    t.string "name", null: false
    t.string "username"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["vault_id", "name"], name: "index_vault_entries_on_vault_id_and_name", unique: true
    t.index ["vault_id"], name: "index_vault_entries_on_vault_id"
  end

  create_table "vaults", force: :cascade do |t|
    t.string "name", null: false
    t.string "path", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["name"], name: "index_vaults_on_name", unique: true
  end

  add_foreign_key "audit_logs", "vaults"
  add_foreign_key "vault_entries", "vaults"
end
