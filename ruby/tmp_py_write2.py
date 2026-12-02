import sys
sys.path.insert(0, r"F:/Projects/CipherVault/python")
import ciphervault as cv

pw = "correct horse battery staple"
entries = [cv.Entry(name="mail", username="me@example.com", password="P@ss-w0rd!")]
out = r"F:/Projects/CipherVault/ruby/tmp_interop_py.cv"
blob = cv.seal(entries, pw, salt=bytes(range(16)))
open(out, "wb").write(blob)
hdr = blob[:51]
print("python wrote", out, len(blob), "bytes")
print("  magic=", hdr[:8], "kdf=", hdr[8], "cipher=", hdr[9],
      "mem=%d iters=%d p=%d" % (int.from_bytes(hdr[10:12], 'little'),
                                int.from_bytes(hdr[12:16], 'little'), hdr[32]))
print("  ptlen=", int.from_bytes(hdr[47:51], 'little'))
print("python reopens:", cv.open_vault(blob, pw)[0]["password"] if isinstance(cv.open_vault(blob, pw), list) else cv.open_vault(blob, pw))
