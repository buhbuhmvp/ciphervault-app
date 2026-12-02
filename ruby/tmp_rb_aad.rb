$LOAD_PATH.unshift(File.expand_path('lib', __dir__))
require 'ciphervault'

pw = 'correct horse battery staple'
path = File.expand_path('tmp_interop_py.cv', __dir__)
blob = File.binread(path)
h = CipherVault.parse_header(blob)
key = CipherVault.key_for_header(h, pw)

puts "file bytes=#{blob.bytesize} expected=#{CipherVault::HEADER_LEN + h[:length] + CipherVault::TAG_LEN}"

# try AAD = 48 (header through nonce)
begin
  pt = CipherVault.aes_gcm_decrypt(key, h[:nonce], h[:ciphertext], h[:tag], h[:aad])
  puts "AAD=48 OK: #{pt}"
rescue OpenSSL::Cipher::CipherError => e
  puts "AAD=48 FAIL: #{e.class}: #{e.message}"
end

# try AAD = full 51-byte header
begin
  pt = CipherVault.aes_gcm_decrypt(key, h[:nonce], h[:ciphertext], h[:tag], blob.byteslice(0, 51))
  puts "AAD=51 OK"
rescue OpenSSL::Cipher::CipherError => e
  puts "AAD=51 FAIL"
end

# try empty AAD
begin
  pt = CipherVault.aes_gcm_decrypt(key, h[:nonce], h[:ciphertext], h[:tag], '')
  puts "AAD=0 OK"
rescue OpenSSL::Cipher::CipherError
  puts "AAD=0 FAIL"
end

puts "aad hex(first 16)=#{h[:aad].byteslice(0, 16).unpack1('H*')}"
puts "cid: #{OpenSSL::OPENSSL_VERSION} #{OpenSSL::VERSION}"
