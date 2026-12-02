$LOAD_PATH.unshift(File.expand_path('lib', __dir__))
require 'ciphervault'

blob = File.binread(File.expand_path('tmp_interop_py.cv', __dir__))
h = CipherVault.parse_header(blob)
key = CipherVault.key_for_header(h, 'correct horse battery staple')
pt = %q({"entries":[{"name":"mail","notes":"","password":"P@ss-w0rd!","updated":"2026-11-13T19:44:36Z","url":"","username":"me@example.com"}],"version":1}).b

cands = {
  'aad 0..48' => blob.byteslice(0, 48),
  'aad 0..51' => blob.byteslice(0, 51),
  'aad 0..47 (47 bytes)' => blob.byteslice(0, 47),
  'empty' => ''.b
}
(0..52).each { |n| cands["aad 0..#{n}"] ||= blob.byteslice(0, n) }
cands.each do |name, a|
  _ct, tag = CipherVault.aes_gcm_encrypt(key, h[:nonce], pt, a)
  puts "MATCH #{name} (#{a.bytesize} bytes)" if tag == h[:tag]
end
