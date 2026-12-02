// CipherVault — C++ port. biometric.hpp
//
// HONEST LABELLING, READ THIS BEFORE TRUSTING A "biometric" UNLOCK:
//
// A Win32 C++ process cannot call WinRT's UserConsentVerifier (Windows.Security.Credentials.UI)
// through MinGW headers — there is no winrt/ projection header set in MSYS2 and no C++/WinRT
// support for this toolchain. Building a COM in-process server shim to reach it would add a
// second, separately-signed binary, which the "single static exe" requirement excludes.
//
// So the biometric slot here is an EXTERNAL VERIFIER: the user configures a command that exits 0
// only when the OS has verified them (Windows Hello via a helper, an HSM/PIV touch, a FIDO2
// tool, a smartcard PIN prompt...). CipherVault runs it, accepts 0 as "verified" and nothing
// else, and prints which command it ran. This is a real possession check *if and only if* the
// configured command is a real one. It is NOT the OS biometry API, and it does not bind to any
// particular sensor. That is stated in `slot add biometric` output and in the audit log entry
// (method "biometric-external").
#pragma once

#include <string>

namespace cv {

// argv[1..] for the verifier: run with no shell, no inherited stdin (so it cannot read a password).
// Returns the child's exit code, or -1 if it could not be started. stderr of the child is passed
// through so the user sees the OS prompt.
int run_external_verifier(const std::string& command_line);

// Describes the platform honestly for `selftest` and `slot list` output.
std::string biometric_backend_description();

} // namespace cv
