$LOAD_PATH.unshift(File.expand_path('lib', __dir__))
require 'ciphervault'

blob = File.binread(File.expand_path('tmp_interop_py.cv', __dir__))
h = CipherVault.parse_header(blob)
puts "ruby sees ct=#{h[:ciphertext].unpack1('H*')[0, 32]}... (#{h[:ciphertext].bytesize})"
puts "ruby sees tag=#{h[:tag].unpack1('H*')}"
key = CipherVault.key_for_header(h, 'correct horse battery staple')

# Encrypt the known python plaintext under the same key/nonce/AAD and compare
pt = %q({"entries":[{"name":"mail","notes":"","password":"P@ss-w0rd!","updated":"2026-11-13T19:44:36Z","url":"","username":"me@example.com"}],"version":1}).b
ct, tag = CipherVault.aes_gcm_encrypt(key, h[:nonce], pt, h[:aad])
puts "ruby ct for same pt=#{ct.unpack1('H*')[0, 32]}... (#{ct.bytesize})"
puts "ruby tag=#{tag.unpack1('H*')}   match=#{tag == h[:tag]}"
