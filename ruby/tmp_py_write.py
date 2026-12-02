import sys, json, os
sys.path.insert(0, r"F:/Projects/CipherVault/python")
import ciphervault as cv

pw = "correct horse battery staple"
doc = cv.empty_document() if hasattr(cv, "empty_document") else {"version": 1, "entries": []}
doc["entries"].append({"name": "mail", "username": "me@example.com", "password": "P@ss-w0rd!"})
out = r"F:/Projects/CipherVault/ruby/tmp_interop_py.cv"
blob = cv.seal(doc, pw, salt=bytes(range(16)), nonce=bytes(range(12)))
open(out, "wb").write(blob)
print("python wrote", out, len(blob), "bytes")
print("python reopens:", cv.open_vault(blob, pw)["entries"][0]["password"])
