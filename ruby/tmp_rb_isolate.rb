$LOAD_PATH.unshift(File.expand_path('lib', __dir__))
require 'ciphervault'

pt = 'hello world, this is a test payload'.b
k = (0..31).map(&:chr).join.b
iv = (0..11).map(&:chr).join.b
aad = 'headerbytes'.b
ct, tag = CipherVault.aes_gcm_encrypt(k, iv, pt, aad)
puts "enc ct=#{ct.bytesize} tag=#{tag.unpack1('H*')}"

begin
  r = CipherVault.aes_gcm_decrypt(k, iv, ct, tag, aad)
  puts "decrypt helper: #{r == pt ? 'OK' : 'WRONG PLAINTEXT'}"
rescue OpenSSL::Cipher::CipherError => e
  puts "decrypt helper FAILED"
end

# manual, order: key, iv, auth_tag, auth_data (same as helper)
c = OpenSSL::Cipher.new('aes-256-gcm'); c.decrypt; c.key = k; c.iv = iv
c.auth_tag = tag; c.auth_data = aad
begin
  r = c.update(ct) + c.final
  puts "manual order A: #{r == pt ? 'OK' : 'WRONG'}"
rescue OpenSSL::Cipher::CipherError
  puts 'manual order A FAILED'
end

# manual, order: key, iv, auth_data, auth_tag
c = OpenSSL::Cipher.new('aes-256-gcm'); c.decrypt; c.key = k; c.iv = iv
c.auth_data = aad; c.auth_tag = tag
begin
  r = c.update(ct) + c.final
  puts "manual order B: #{r == pt ? 'OK' : 'WRONG'}"
rescue OpenSSL::Cipher::CipherError
  puts 'manual order B FAILED'
end

# Is it the empty-AAD round trip that accidentally works?
begin
  ct0, tag0 = CipherVault.aes_gcm_encrypt(k, iv, pt, '')
  r0 = CipherVault.aes_gcm_decrypt(k, iv, ct0, tag0, '')
  puts "empty-aad round trip: #{r0 == pt ? 'OK' : 'WRONG'}"
rescue OpenSSL::Cipher::CipherError
  puts 'empty-aad round trip FAILED'
end
