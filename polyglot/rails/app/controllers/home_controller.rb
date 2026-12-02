# frozen_string_literal: true

# CipherVault — reads the shared polyglot manifest so the Rails host cannot drift
# from the four native hosts beside it.
class HomeController < ApplicationController
  MANIFEST = Rails.root.join('..', 'project.json')

  def index
    @manifest = JSON.parse(File.read(MANIFEST))
  rescue StandardError => e
    @error = "#{e.class}: #{e.message}"
    @manifest = { 'name' => 'CipherVault', 'version' => '?' }
  end
end
