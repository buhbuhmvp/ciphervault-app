#!/usr/bin/env ruby
# frozen_string_literal: true
# CipherVault — Tk host. Generated shell; reads ../project.json.
require 'json'
require 'tk'

HERE = File.dirname(File.expand_path(__FILE__))
MANIFEST = File.join(HERE, '..', 'project.json')

def manifest
  JSON.parse(File.read(MANIFEST))
rescue StandardError => e
  warn "manifest unreadable: {e.class}: {e.message}"
  {}
end

def selftest
  m = manifest
  puts "selftest: manifest = #{MANIFEST}"
  puts "  name    = #{m['name']}"
  puts "  version = #{m['version']}"
  ok = !m['name'].to_s.empty? && !m['version'].to_s.empty?
  puts(ok ? '  OK' : '  FAILED')
  ok ? 0 : 1
end

def gui
  m = manifest
  root = TkRoot.new do
    title "#{m['name']} — #{m['version']}"
    geometry '760x520'
    background '#14100c'
  end
  TkLabel.new(root) do
    text m['name'].to_s
    font TkFont.new('Segoe 20 bold')
    foreground '#e8a33d'
    background '#14100c'
    pack('padx' => 28, 'pady' => [26, 4], 'anchor' => 'w')
  end
  TkLabel.new(root) do
    text "version #{m['version']} · Ruby/Tk host · Copper Spice"
    foreground '#a89383'
    background '#14100c'
    pack('padx' => 30, 'anchor' => 'w')
  end
  Tk.mainloop
  0
end

if ARGV.include?('--selftest')
  exit selftest
else
  exit gui
end
