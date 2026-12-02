# frozen_string_literal: true

# CipherVault Rails host routes (SPEC.md §6).
#
# The master password is only ever accepted in a request BODY. No route takes a
# password in the path and none reads one from the query string.
#
# /vaults, /vaults/:id/* and /audit are JSON-only API routes. / is the HTML page.
Rails.application.routes.draw do
  root "home#index"

  scope defaults: { format: :json } do
    resources :vaults, only: %i[create show] do
      member do
        post :unlock
        delete :lock
      end

      # Entry name is a path segment, constrained to a safe charset.
      resources :entries, only: %i[index create update destroy], param: :name
      post "entries/:name/reveal", to: "entries#reveal", as: :reveal_entry
    end

    # Read-only view of the audit trail (explicit deletes are recorded there).
    get "audit", to: "audit_logs#index", as: :audit_log
  end
end
