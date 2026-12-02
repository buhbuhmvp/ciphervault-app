$LOAD_PATH.unshift(File.expand_path('lib', __dir__))
require 'ciphervault'

pw = 'correct horse battery staple'
salt = (0...16).map(&:chr).join.b
blob = File.binread(File.expand_path('tmp_interop_py.cv', __dir__))
h = CipherVault.parse_header(blob)
puts "header kdf=#{h[:kdf_id]} param=#{h[:param]} iters=#{h[:iters]} lanes=#{h[:lanes]}"
puts "salt=#{h[:salt].unpack1('H*')}"
puts "nonce=#{h[:nonce].unpack1('H*')}"
key = CipherVault.key_for_header(h, pw)
puts "key hex: #{key.unpack1('H*')}"
puts "ptlen=#{h[:length]}"
