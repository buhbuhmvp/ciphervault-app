# frozen_string_literal: true

class AuditLogsController < ApplicationController
  # GET /audit — the record of what happened. Read-only: there is no route to
  # edit or delete an audit row, by design (SPEC §1: no log scrubbing).
  def index
    logs = AuditLog.order(id: :desc).limit(200)
    respond_to do |fmt|
      fmt.json { render json: { count: logs.size, read_only: true, logs: logs.map(&:public_h) } }
      fmt.html { @logs = logs; render :index }
    end
  end
end
