import sys, binascii
sys.path.insert(0, r"F:/Projects/CipherVault/python")
import ciphervault as cv
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

pw = "correct horse battery staple"
salt = bytes(range(16))
blob = open(r"F:/Projects/CipherVault/ruby/tmp_interop_py.cv", "rb").read()
aad, kdf, nonce, ptlen = cv.parse_header(blob)
key = cv.derive_key(pw, salt, kdf)
print("kdf obj:", kdf)
print("key hex:", key.hex())
print("nonce:", nonce.hex())
print("ptlen:", ptlen, "ct+tag len:", len(blob) - 51)
pt = AESGCM(key).decrypt(nonce, blob[51:], aad)
print("plaintext:", pt.decode())
