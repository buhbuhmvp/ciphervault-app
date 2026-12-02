# frozen_string_literal: true

class ApplicationController < ActionController::Base
  protect_from_forgery with: :exception

  # JSON clients are API callers, not browser forms; CSRF tokens do not apply
  # (an attacker's page cannot set Content-Type: application/json and read the
  # response cross-origin, and every mutating action also needs the unlocked
  # session cookie, which SameSite=strict withholds from cross-site POSTs).
  # The HTML forms in this app still send and verify a token.
  skip_forgery_protection if: -> { request.format.json? || request.content_mime_type&.json? }

  before_action :require_loopback_request!
  before_action :reject_password_in_query!
  before_action :set_no_store
  after_action  :lock_after_html_request

  rescue_from VaultAdapter::BadPasswordError, with: :render_bad_password
  rescue_from VaultAdapter::CorruptVaultError, with: :render_corrupt
  rescue_from VaultAdapter::VaultNotFound, with: :render_not_found_error
  rescue_from VaultAdapter::Error, with: :render_vault_error

  # Catch-all: a JSON client never receives an HTML exception page, and the
  # exception message is never echoed back (it can quote a request parameter).
  rescue_from StandardError do |e|
    raise e if e.is_a?(ActionController::InvalidAuthenticityToken)

    Rails.logger.error("[ciphervault] #{e.class} in #{controller_name}##{action_name}")
    generic_error(e)
  end

  rescue_from ActionController::ParameterMissing, ActiveRecord::RecordNotFound do |e|
    render json: { error: e.message }, status: :bad_request
  end

  helper_method :vault_locked?, :vault_ttl_seconds, :backend_label

  private

  # Defence in depth: even if something puts a proxy in front of this app, a
  # non-loopback client is refused.
  def require_loopback_request!
    remote = request.remote_ip.to_s
    return if request.local? || %w[127.0.0.1 ::1].include?(remote)

    render json: { error: "loopback only" }, status: :forbidden
  end

  # SPEC §6: the master password is accepted in the request BODY only. A password
  # in a URL lands in access logs, shell history and Referer headers, so a
  # request that carries one in the query string is refused outright rather
  # than silently accepted.
  PASSWORD_PARAM_RE = /passw|secret|master/i

  def reject_password_in_query!
    leaked = request.query_parameters.keys.select { |k| k.to_s.match?(PASSWORD_PARAM_RE) }
    return if leaked.empty?

    render json: {
      error: "passwords are not accepted in the query string",
      hint: "send the master password in the request body (application/json)"
    }, status: :bad_request
  end

  def set_no_store
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
  end

  # An HTML page never keeps a vault unlocked after it renders.
  def lock_after_html_request
    return unless request.format.html?
    return unless request.post?

    UnlockStore.lock!(session_sid)
    session.delete(:unlock_sid)
  end

  def backend_label
    VaultAdapter.backend_label
  end

  def session_sid
    session[:unlock_sid]
  end

  def vault_locked?(vault)
    UnlockStore.locked?(session_sid, vault.id)
  end

  def vault_ttl_seconds(vault)
    UnlockStore.seconds_left(session_sid, vault.id)
  end

  def require_unlock!(vault = @vault)
    return unless vault_locked?(vault)

    respond_to do |fmt|
      fmt.json do
        render json: { error: "vault is locked", hint: "POST /vaults/#{vault.id}/unlock" },
               status: :unauthorized
      end
      fmt.html { redirect_to root_path, alert: "Vault is locked." }
    end
  end

  def render_bad_password(_e = nil)
    render json: { error: "wrong master password or corrupted vault" }, status: :unauthorized
  end

  def render_corrupt(_e = nil)
    render json: { error: "vault file is corrupt or not a CipherVault v1 file" },
           status: :unprocessable_entity
  end

  def render_not_found_error(_e = nil)
    render json: { error: "not found" }, status: :not_found
  end

  def generic_error(err = nil)
    status = err.is_a?(ActiveRecord::RecordNotFound) ? :not_found : :internal_server_error
    render json: { error: status == :not_found ? "not found" : "internal error" }, status: status
  end

  def render_vault_error(e = nil)
    render json: { error: e&.message || "vault error" }, status: :unprocessable_entity
  end
end
