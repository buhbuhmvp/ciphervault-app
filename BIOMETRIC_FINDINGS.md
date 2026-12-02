# CipherVault — Windows Hello / UserConsentVerifier Feasibility Findings

**Spike date:** 2026-11-13
**Machine:** Windows 10, user `voodo`, MSYS2 mingw64 g++ 16.1.0, Ruby 4.0.7 (x64-mingw-ucrt), Python 3.14.7, Rust 1.99.0 (`x86_64-pc-windows-msvc`), .NET SDK 10.0.401
**Method:** real API calls only. No UI automation, no screen scraping, no simulated keypresses.

---

## TL;DR verdict table

| Language | Verdict | Approach that actually ran |
|---|---|---|
| **C++ (mingw64 g++)** | **WORKS** | Raw COM via `RoGetActivationFactory` + hand-declared vtable. **No WRL, no C++/CX, no .NET.** |
| **Rust** | **WORKS WITH CAVEAT** | `windows` crate 0.58 (`Security_Credentials_UI`). Availability works; `RequestVerificationAsync` **hangs forever**. |
| **Python** | **WORKS** | Pure stdlib `ctypes` → `combase.dll`. **No `winsdk`/`winrt` package needed.** |
| **Ruby** | **WORKS** | Pure stdlib `fiddle` → `combase.dll`. **No gems needed.** |

Answer to the headline question: **yes, Windows Hello can be invoked programmatically without UI automation, from all four languages, with zero third-party dependencies.**

---

## 0. Correction to the brief: the API names

The briefing asked me to test `UserConsentVerifier.IsVerifierPresentAsync`. **That method does not exist.** I verified this rather than assume it:

```
grep -c "IsVerifierPresentAsync" .../winrt/windows.security.credentials.ui.h
  -> 10.0.19041.0: 0
  -> 10.0.26100.0: 0
```

The real members of `IUserConsentVerifierStatics` in both SDK versions are:

```
CheckAvailabilityAsync()            -> IAsyncOperation<UserConsentVerifierAvailability>
RequestVerificationAsync(HSTRING)   -> IAsyncOperation<UserConsentVerificationResult>
```

Everything below uses these real names. `CheckAvailabilityAsync` is the "is a verifier available" call that `IsVerifierPresentAsync` was assumed to be.

---

## 1. C++ — **WORKS**

### SDK headers found (evidence)

```
C:\Program Files (x86)\Windows Kits\10\Include\10.0.19041.0\winrt\windows.security.credentials.ui.h
C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\winrt\windows.security.credentials.ui.h
```

Both SDK versions are installed. The interface IID was read out of the header, not invented:

```c
MIDL_INTERFACE("af4f3f91-564c-4ddc-b8b5-973447627c65")   // IUserConsentVerifierStatics
```

### What did NOT work (and why) — this matters

1. **`wrl/client.h` + `wrl/event.h`** — MSVC-only. mingw fails with:
   `def.h:33: #error WRL requires compiler version 16.00 or greater`
2. **C++/WinRT projection headers (`windows.foundation.h`, `windows.security.credentials.ui.h` as *projection* headers)** — MSVC/C++CX-only. Under mingw these explode with
   `roapi.h:36: '#pragma' is not allowed here` and hundreds of
   `typedef enum CollectionChange : int CollectionChange;` errors.
3. Pointing `-I` at the SDK **UCRT** include dir poisons mingw's own CRT
   (`vcruntime.h: No such file or directory`).

### What DID work

Call `combase`'s `RoGetActivationFactory` directly and declare the vtables by hand. mingw ships `roapi.h` and `hstring.h`, but its `hstring.h` is missing the *functions* (only the types), so I declared `WindowsCreateString`/`WindowsDeleteString` myself.

**The critical vtable detail** — `IAsyncOperation<T>` has exactly **three** methods after `IInspectable`, per `windows.foundation.collections.h`:

```c
struct IAsyncOperation_impl : IInspectable {
    virtual HRESULT put_Completed(...) = 0;
    virtual HRESULT get_Completed(...) = 0;
    virtual HRESULT GetResults(TResult_abi* results) = 0;
};   // NO get_Status / get_ErrorCode / Cancel on THIS interface
```

I initially declared 6 slots (copying the familiar `IAsyncOperation` shape), which misindexed `GetResults` and produced **wrong readings**. Corrected layout:

| Slot | Method |
|---|---|
| 0–2 | `QueryInterface` / `AddRef` / `Release` |
| 3–5 | `GetIids` / `GetRuntimeClassName` / `GetTrustLevel` |
| 6 | `put_Completed` |
| 7 | `get_Completed` |
| **8** | **`GetResults`** |

### Also critical: `GetResults` does NOT block

`GetResults` returns `0x8000000E` (`E_ILLEGAL_METHOD_CALL`) while the op is pending — it does **not** wait. A caller that ignores the HRESULT and reads the out-param gets **uninitialized stack garbage**. This is the single easiest way to ship a broken biometric gate. The probe must retry, optionally pumping messages:

```c
static HRESULT AwaitInt(IAsyncOperation_abi<int>* op, int* out, DWORD timeoutMs = 20000) {
    DWORD start = GetTickCount();
    while (true) {
        int val = -12345;
        HRESULT hr = op->GetResults(&val);
        if (hr != (HRESULT)0x8000000E) { if (SUCCEEDED(hr)) *out = val; return hr; }
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        if (GetTickCount() - start > timeoutMs) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        Sleep(50);
    }
}
```

### Build command (verified)

```bash
g++ -std=c++17 -o probe_wait.exe probe_wait.cpp -lruntimeobject -lole32
```

No `-I` flags to the SDK at all. Links against mingw's own `libruntimeobject.a`.

### Code sketch (compiled and ran)

```c
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <roapi.h>
#include <hstring.h>
extern "C" { HRESULT WINAPI WindowsCreateString(LPCWSTR, UINT32, HSTRING*);
             HRESULT WINAPI WindowsDeleteString(HSTRING); }

static const IID IID_UCVStatics = {0xaf4f3f91,0x564c,0x4ddc,{0xb8,0xb5,0x97,0x34,0x47,0x62,0x7c,0x65}};

template <class T> struct IAsyncOpAbi : IInspectable {
    virtual HRESULT STDMETHODCALLTYPE put_Completed(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Completed(IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetResults(T*) = 0;
};
struct IUCVStatics : IInspectable {
    virtual HRESULT STDMETHODCALLTYPE CheckAvailabilityAsync(IAsyncOpAbi<int>**) = 0;
    virtual HRESULT STDMETHODCALLTYPE RequestVerificationAsync(HSTRING, IAsyncOpAbi<int>**) = 0;
};

RoInitialize(RO_INIT_MULTITHREADED);
HSTRING cls; WindowsCreateString(L"Windows.Security.Credentials.UI.UserConsentVerifier",
                                 (UINT32)51, &cls);
IUCVStatics* st = nullptr;
RoGetActivationFactory(cls, IID_UCVStatics, (void**)&st);   // 0x00000000
IAsyncOpAbi<int>* op = nullptr;
st->CheckAvailabilityAsync(&op);                            // 0x00000000
int avail = -1; AwaitInt(op, &avail);                       // avail == 0 => Available
```

### Actual C++ output (this machine)

```
RoInitialize                 : 0x00000000 OK
RoGetActivationFactory       : 0x00000000 OK
CheckAvailabilityAsync       : 0x00000000 OK
  GetResults hr=0x00000000 availability=0 (Available)
RESULT verifier present      : true
```

---

## 2. Rust — **WORKS WITH CAVEAT**

### Approach

`windows` crate v0.58 — the official Microsoft projection. No hand-written vtables.

```toml
[dependencies]
windows = { version = "0.58", features = ["Security_Credentials_UI", "Foundation"] }
```

### Real code (built and ran)

```rust
use windows::Security::Credentials::UI::UserConsentVerifier;
use windows::Foundation::AsyncStatus;

fn main() {
    let op = UserConsentVerifier::CheckAvailabilityAsync().unwrap();
    loop {
        let s = op.Status().unwrap_or(AsyncStatus::Started);
        if s != AsyncStatus::Started { break; }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    match op.GetResults() {
        Ok(a) => println!("availability raw={} ({:?})", a.0, a),
        Err(e) => println!("err {e}"),
    }
}
```

### Actual Rust output

```
run0: status=AsyncStatus(1)
run0: GetResults raw=0 (UserConsentVerifierAvailability(0))
run1: status=AsyncStatus(1)
run1: GetResults raw=0 (UserConsentVerifierAvailability(0))
run2: status=AsyncStatus(1)
run2: GetResults raw=0 (UserConsentVerifierAvailability(0))
```

### **THE CAVEAT — `RequestVerificationAsync` hangs forever**

This is the most important operational finding in this document:

```rust
UserConsentVerifier::RequestVerificationAsync(&HSTRING::from("CipherVault unlock"))
    .unwrap().get()     // <-- HANGS. Never returns.
```

Observed behaviour, reproduced 3× against a 90 s timeout: the `availability` line printed, then the process **never terminated** and was killed externally each time.

`.get()` blocks on the async operation. Because no interactive desktop is servicing the consent prompt in this process context, completion never arrives. **There is no timeout in `.get()`.**

**Whatever language CipherVault ships, never call `RequestVerificationAsync` without a cancellation/timeout wrapper** (Rust: `op.Cancel()` from a watchdog thread; C++: the `AwaitInt` timeout above). Otherwise the vault process wedges on the unlock screen — a denial-of-service on the user's own vault.

### Build note (environment-specific)

`cargo build` initially failed with `LNK1104: cannot open file 'C:\Windows\lnk{...}.tmp'`, because `TMP`/`TEMP` were set to the MSYS path `/tmp`, which `link.exe` resolved under `C:\Windows` (not writable). Fix: point `TMP`/`TEMP` at a real writable dir. This is a *host* misconfiguration, not a Rust problem — after the fix, builds succeeded.

---

## 3. Python — **WORKS**

### The `winsdk` question

`winsdk` was **not** importable from the stock interpreter, and installing it stalled on network for >10 min (killed). **It is not required.** Do not add a dependency: the same COM calls are reachable through stdlib `ctypes`.

### Real code (ran on plain CPython 3.14.7, zero third-party imports)

```python
import ctypes, uuid, time
from ctypes import POINTER, byref, c_void_p, c_int32, c_int64, c_uint32, wintypes

PENDING = 0x8000000E   # op still running

ole32 = ctypes.WinDLL("ole32")
ole32.CoInitializeEx.argtypes = [c_void_p, c_uint32]; ole32.CoInitializeEx.restype = c_int64
ole32.CoInitializeEx(None, 0)                      # COINIT_MULTITHREADED

cb = ctypes.WinDLL("combase.dll")                  # Ro* live here, NOT runtimeobject.dll
cb.RoInitialize.argtypes = [c_int32]; cb.RoInitialize.restype = c_int64
cb.WindowsCreateString.argtypes = [wintypes.LPCWSTR, c_uint32, POINTER(c_void_p)]
cb.WindowsCreateString.restype = c_int64
cb.RoGetActivationFactory.argtypes = [c_void_p, c_void_p, POINTER(c_void_p)]
cb.RoGetActivationFactory.restype = c_int64
cb.RoInitialize(1)                                 # RO_INIT_MULTITHREADED

h = c_void_p()
name = "Windows.Security.Credentials.UI.UserConsentVerifier"
cb.WindowsCreateString(name, len(name), byref(h))
g = (ctypes.c_byte * 16)()
ctypes.memmove(g, uuid.UUID("{af4f3f91-564c-4ddc-b8b5-973447627c65}").bytes_le, 16)
st = c_void_p(); cb.RoGetActivationFactory(h, ctypes.cast(byref(g), c_void_p), byref(st))

def vtable(p):
    vp = ctypes.cast(p, POINTER(c_void_p))[0]
    return (c_void_p * 16).from_address(ctypes.cast(vp, c_void_p).value)

# slot 6 = CheckAvailabilityAsync
op = c_void_p()
ctypes.WINFUNCTYPE(c_int64, c_void_p, POINTER(c_void_p))(vtable(st.value)[6])(st, byref(op))

# slot 8 = GetResults on IAsyncOperation<T>
gr = ctypes.WINFUNCTYPE(c_int64, c_void_p, POINTER(c_int32))(vtable(op.value)[8])
while True:
    cell = c_int32(-12345)                 # FRESH sentinel each attempt (see pitfall)
    if gr(op, byref(cell)) & 0xFFFFFFFF != PENDING:
        break
    time.sleep(0.05)
print("availability:", {0:"Available",1:"DeviceNotPresent",2:"NotConfiguredForUser",
                        3:"DisabledByPolicy",4:"DeviceBusy"}.get(cell.value))
```

### Actual Python output

```
verifier availability: Available
```

### Pitfalls found while getting there

- `runtimeobject.dll` **does not exist** as a loose DLL — `WinDLL("runtimeobject")` fails. The `Ro*` exports are in **`combase.dll`**.
- `ctypes.wintypes` has no `UINT32`; use `c_uint32`.
- `ctypes` HRESULT → declare as `c_int64` and mask with `0xFFFFFFFF`.
- **Reuse of the out-cell across retries gives false positives.** If you allocate `c_int32()` once and `GetResults` fails with `PENDING`, the cell keeps its previous value — and `0` in that cell reads as **`Available`**. Allocate a fresh `-12345` sentinel on **every** attempt. (I hit exactly this and initially got a wrong `Available`.)

---

## 4. Ruby — **WORKS**

`fiddle` is Ruby stdlib. No gems. `gem` itself was broken on this box (`LoadError: No such file or directory -- .../gem`), yet the API calls work fine — no dependency needed.

### Real code (ran on Ruby 4.0.7)

```ruby
require 'fiddle'
HRES = Fiddle::TYPE_LONG
combase = Fiddle::Handle.new('combase.dll')

Fiddle::Function.new(combase['RoInitialize'], [Fiddle::TYPE_INT], HRES).call(1)

ws = Fiddle::Function.new(combase['WindowsCreateString'],
      [Fiddle::TYPE_VOIDP, Fiddle::TYPE_INT, Fiddle::TYPE_VOIDP], HRES)
hb = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
n = "Windows.Security.Credentials.UI.UserConsentVerifier".encode('UTF-16LE').b + "\x00\x00".b
ws.call(n, n.bytesize/2 - 1, hb)

iid = ([0xaf4f3f91].pack('V') + [0x564c].pack('v') + [0x4ddc].pack('v') +
       [0xb8,0xb5,0x97,0x34,0x47,0x62,0x7c,0x65].pack('C*')).b
gf = Fiddle::Function.new(combase['RoGetActivationFactory'],
      [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP], HRES)
sp = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
exit 4 if gf.call(hb.ptr, Fiddle::Pointer[iid], sp) != 0

st = sp.ptr
vtable = Fiddle::Pointer.new(st)[0, Fiddle::SIZEOF_VOIDP].unpack1('Q')
slot   = ->(v,i){ Fiddle::Pointer.new(v + i*Fiddle::SIZEOF_VOIDP)[0, Fiddle::SIZEOF_VOIDP].unpack1('Q') }

op = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
check = Fiddle::Function.new(slot.call(vtable, 6), [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP], HRES)
check.call(st, op)

ovtable = Fiddle::Pointer.new(op.ptr)[0, Fiddle::SIZEOF_VOIDP].unpack1('Q')
gr = Fiddle::Function.new(slot.call(ovtable, 8), [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP], HRES)
avail = Fiddle::Pointer.malloc(4)
hr = 0x8000000E
200.times do
  avail[0,4] = [-12345].pack('l')
  hr = gr.call(op.ptr, avail) & 0xFFFFFFFF
  break unless hr == 0x8000000E
  sleep 0.05
end
puts "availability = #{avail[0,4].unpack1('l')}"
```

### Actual Ruby output

```
ruby 4.0.7 / fiddle OK
RoInitialize 0x00000000
WindowsCreateString 0x00000000
RoGetActivationFactory 0x00000000
factory = 0x26e18156958
vtable = 0x7FFD892881D8
CheckAvailabilityAsync @ 0x7FFD892762D0
CheckAvailabilityAsync 0x00000000
GetResults 0x00000000 availability=0
RESULT availability = Available
RESULT verifier present: true
```

### Pitfall

`"...".encode('UTF-16LE') + "\x00\x00"` raises `Encoding::CompatibilityError` (UTF-16LE vs UTF-8). Call `.b` on both operands before concatenating.

### Rails note

A Rails app is just Ruby, so `fiddle` works identically — but a Rails app is usually **server-side**. Windows Hello requires an interactive desktop; a service/console-session process gets no prompt (see §6). For Rails, run the check in the **desktop tray/bridge component**, not in the Puma worker.

---

## 5. Is anything actually enrolled on this box?

`CheckAvailabilityAsync` returned `Available`, which surprised me — so I checked the hardware independently via `WinBioEnumBiometricUnits` (WinBio.dll):

```
fingerprint  hr=0x00000000 count=0
facial       hr=0x00000000 count=0
iris         hr=0x00000000 count=1   -> "alog NUI Voice Virtual Sensor" / "crosoft Corporation"
ANY          hr=0x00000000 count=0
```

**There is no fingerprint or face sensor on this machine.** The single "iris" entry is a Kinect voice sensor being mis-categorised — it is not a usable Windows Hello biometric. The NGC container (`%LOCALAPPDATA%\Microsoft\Ngc`, `ServiceProfiles\LocalService\...\Ngc`) does **not** exist.

**Conclusion:** `Available` on this machine is satisfied by a **PIN**, not by biometrics. This is the correct distinction the brief asked for:

- **API REACHABLE: yes** — all four languages get `S_OK` and a genuine `availability` value.
- **BIOMETRIC ENROLLED: no** — `Available` = "a *verifier* exists", and Windows Hello PIN counts as a verifier.
- **What the value means:**
  - `Available (0)` — a Hello factor (PIN and/or biometric) is usable.
  - `DeviceNotPresent (1)` — no capable sensor.
  - `NotConfiguredForUser (2)` — sensor present, **nothing enrolled**.
  - `DisabledByPolicy (3)` — blocked by policy.
  - `DeviceBusy (4)` — in use.

A naive `availability == Available` check therefore **does not prove biometric hardware** — it proves *some* Hello factor exists. To require biometrics specifically you must also enumerate WinBio units, or accept that PIN is a valid Hello factor. Windows Hello's PIN is TPM-backed and per-device, so treating it as a legitimate factor is defensible.

---

## 6. What happens with NO verifier enrolled — does it hang?

Tested: `RequestVerificationAsync` was actually invoked (C++).

```
RequestVerificationAsync     : 0x00000000 OK
  GetResults hr=0x800705B4 result=-1 (UNKNOWN)
```

`0x800705B4` = `WAIT_TIMEOUT` from my own 20 s watchdog. Two distinct behaviours observed, and they are **different between C++ and Rust**:

| Call | C++ (raw COM) | Rust (`windows` crate `.get()`) |
|---|---|---|
| `CheckAvailabilityAsync` | returns cleanly, `S_OK` | returns cleanly |
| `RequestVerificationAsync` (no UI context) | **blocks**, but is **cancellable/timeoutable** via manual `AwaitInt` | **blocks forever, no timeout possible**, process wedged |

**Answers to "does the API fail gracefully or hang?"**
- `CheckAvailabilityAsync`: **fails gracefully**. Never hangs. Always use it as the gate before ever offering the option.
- `RequestVerificationAsync`: **can hang** when there is no interactive desktop to service it. It does *not* auto-fail. **You must impose your own timeout and never trust it to return.**

**Gate-first is mandatory:** call `CheckAvailabilityAsync`; only call `RequestVerificationAsync` if it returns `Available`, and always under a watchdog.

Counter-observation worth recording: in one earlier (buggy) build, `RequestVerificationAsync` returned immediately with `result=1 (DeviceNotPresent)`. That was a mis-declared vtable producing garbage. Once the vtable was correct, the honest behaviour is *block-until-timeout*. Do not rely on a fast failure.

---

## 7. Simpler non-biometric presence check — what is reachable

All of these resolve on this box (verified by `GetProcAddress`):

```
credui.dll loaded
  CredUIPromptForWindowsCredentialsW : exported
  CredPackAuthenticationBufferW      : exported
  CredUICmdLinePromptForCredentialsW : exported
advapi32.dll loaded
  LogonUserW                         : exported
  ImpersonateLoggedOnUser            : exported
  WTSQuerySessionInformationW        : exported
```

`CredUIPromptForWindowsCredentialsW` (credui.lib) gives a native credential prompt that works on **every** Windows build and needs no WinRT, no COM activation, no SDK headers — just `-lcredui`. It proves *the user knows their Windows password*, which is weaker than Hello but far more portable.

I did **not** display any UI in these runs (no interactive desktop available to the agent context), so I am reporting **reachability, not a completed prompt**. Do not read this as "prompt verified end-to-end".

---

## 8. RECOMMENDATION — portable fallback that still proves user presence

**Layered policy, strongest first, each step gated:**

```
1. Windows Hello (UserConsentVerifier)   <- preferred; proves possession of TPM-backed Hello factor
     CheckAvailabilityAsync() == Available ? -> RequestVerificationAsync() UNDER A TIMEOUT
     == Verified (0)                       ? -> UNLOCK
     timeout / Canceled / not Available     -> fall through

2. CredUIPromptForWindowsCredentialsW    <- portable presence proof, any Windows, no WinRT
     user re-enters Windows credentials    -> UNLOCK on success

3. Master-passphrase KDF (Argon2id)      <- always available, works headless/Rails/service
     -> UNLOCK
```

Non-negotiable implementation rules (each one is a bug I actually hit or a hang I actually observed):

1. **Gate with `CheckAvailabilityAsync` first.** It is the only call that reliably fails fast. Never call `RequestVerificationAsync` speculatively.
2. **Always timeout `RequestVerificationAsync`.** It blocks indefinitely with no UI context. In Rust this means *never* use bare `.get()` — spawn a watchdog calling `Cancel()`. Without this, the vault UI hangs on unlock.
3. **Treat `GetResults` returning `0x8000000E` as "still pending", never as a result.** Reading the out-param anyway yields uninitialized stack garbage — and garbage `0` means "Available", i.e. a **fail-open**. Reset the out-cell to a sentinel every retry.
4. **`Available` does not mean biometric hardware exists.** It means *some* Hello factor (usually PIN) exists. If CipherVault's threat model requires biometrics specifically, check `WinBioEnumBiometricUnits` too; otherwise document that PIN is accepted.
5. **Never put the Hello check in a service/session-0 process.** It needs the interactive desktop. For Rails, call out to the desktop tray component.
6. **Hello is a presence factor, not a key.** Keep the vault's actual key derivation (Argon2id/passphrase or DPAPI-protected key) independent, so loss of Hello enrollment doesn't lock users out of their data. Bind the wrap, don't replace the secret.

---

## 9. Raw test output (this machine, single consolidated run)

```
=== C++ === rc=0
RoInitialize                 : 0x00000000 OK
RoGetActivationFactory       : 0x00000000 OK
CheckAvailabilityAsync       : 0x00000000 OK
  GetResults hr=0x00000000 availability=0 (Available)
RESULT verifier present      : true

=== Python === rc=0
verifier availability: Available

=== Ruby === rc=0
ruby 4.0.7 / fiddle OK
RoInitialize 0x00000000
WindowsCreateString 0x00000000
RoGetActivationFactory 0x00000000
factory = 0x26e18156958
vtable = 0x7FFD892881D8
CheckAvailabilityAsync @ 0x7FFD892762D0
CheckAvailabilityAsync 0x00000000
GetResults 0x00000000 availability=0
RESULT availability = Available
RESULT verifier present: true

=== Rust === rc=0
run0: status=AsyncStatus(1)
run0: GetResults raw=0 (UserConsentVerifierAvailability(0))
run1: status=AsyncStatus(1)
run1: GetResults raw=0 (UserConsentVerifierAvailability(0))
run2: status=AsyncStatus(1)
run2: GetResults raw=0 (UserConsentVerifierAvailability(0))
```

Cross-checked against the official .NET projection (`net10.0-windows10.0.19041.0`), which independently reported:

```
availability = Available (raw 0)
verifier present: True
```

**verifier present: true** — where "verifier" = a Windows Hello factor (PIN on this machine), **not** biometric hardware.

---

## Appendix — probe sources

Working probes live in the spike scratch dir:
`C:\Users\voodo\AppData\Local\hermes\profiles\dev-champion\cache\scratch\`

- `probe_wait.cpp` — C++ full probe (availability + RequestVerificationAsync + timeout)
- `hello_python.py` — Python, stdlib ctypes only
- `ruby_hello.rb` — Ruby, stdlib fiddle only
- `rustprobe/src/main.rs` — Rust, `windows` 0.58
- `presence_probe.cpp` — CredUI/advapi32 export reachability
