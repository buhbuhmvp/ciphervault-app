$LOAD_PATH.unshift(File.expand_path('lib', __dir__))
require 'ciphervault'

key = ['0d1a3c6523c8f06e4e0af9c515aa5b5448cfebd6838f2d52c3d8b6ef8ddc3c2e'].pack('H*')
nonce = ['74c917846c8bd0c9b4a1dc76'].pack('H*')

# Known-answer test: NIST GCM test vector (AES-256-GCM, empty plaintext)
# key=00..1f, iv=00..0b, tag should be 530f8afbc74536b9a963b4f1c4cb738b
k2 = (0..31).map(&:chr).join.b
iv2 = (0..11).map(&:chr).join.b
ct2, tag2 = CipherVault.aes_gcm_encrypt(k2, iv2, ''.b, '')
puts "NIST KAT aes256gcm empty pt: tag=#{tag2.unpack1('H*')} expected=530f8afbc74536b9a963b4f1c4cb738b ct=#{ct2.bytesize}"

# Ruby self round-trip with the interop key/nonce
pt = 'hello world'.b
ct, tag = CipherVault.aes_gcm_encrypt(key, nonce, pt, 'aad')
back = CipherVault.aes_gcm_decrypt(key, nonce, ct, tag, 'aad')
puts "self round-trip: #{back == pt}"

# Does OpenSSL accept the python tag at all? Print python tag via env
puts "ruby tag for interop key: #{tag.unpack1('H*')}"
