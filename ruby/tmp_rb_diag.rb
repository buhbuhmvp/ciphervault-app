$LOAD_PATH.unshift(File.expand_path('lib', __dir__))
require 'ciphervault'

blob = File.binread(File.expand_path('tmp_interop_py.cv', __dir__))
h = CipherVault.parse_header(blob)
key = CipherVault.key_for_header(h, 'correct horse battery staple')
pt = %q({"entries":[{"name":"mail","notes":"","password":"P@ss-w0rd!","updated":"2026-11-13T19:44:36Z","url":"","username":"me@example.com"}],"version":1}).b

puts "h[:aad].bytesize = #{h[:aad].bytesize}"
puts "h[:aad] == blob[0,48] ? #{h[:aad] == blob.byteslice(0, 48)}"
puts "h[:nonce].bytesize = #{h[:nonce].bytesize}  nonce=#{h[:nonce].unpack1('H*')}"
puts "ct from parse = #{h[:ciphertext].unpack1('H*')[0, 24]}"
puts "tag from parse = #{h[:tag].unpack1('H*')}"
puts "ct from blob  = #{blob.byteslice(51, 146).unpack1('H*')[0, 24]}"
puts "tag from blob = #{blob.byteslice(197, 16).unpack1('H*')}"

# encrypt with parse-derived aad, compare tag
_ct, tag_p = CipherVault.aes_gcm_encrypt(key, h[:nonce], pt, h[:aad])
puts "enc w/ parsed aad tag = #{tag_p.unpack1('H*')}"

# decrypt using blob slices directly
begin
  r = CipherVault.aes_gcm_decrypt(key, h[:nonce], blob.byteslice(51, 146), blob.byteslice(197, 16), blob.byteslice(0, 48))
  puts "decrypt w/ blob slices: #{r == pt ? 'OK' : 'WRONG'}"
rescue OpenSSL::Cipher::CipherError
  puts 'decrypt w/ blob slices FAILED'
end
