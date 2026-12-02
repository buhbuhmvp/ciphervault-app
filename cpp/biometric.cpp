// CipherVault — C++ port. biometric.cpp
#include "biometric.hpp"

#include <cstdio>

#ifdef _WIN32
#include <windows.h>

namespace cv {

int run_external_verifier(const std::string& command_line) {
    if (command_line.empty()) return -1;
    std::wstring cmd;
    {
        int need = MultiByteToWideChar(CP_UTF8, 0, command_line.c_str(), (int)command_line.size(), nullptr, 0);
        cmd.resize((size_t)need);
        MultiByteToWideChar(CP_UTF8, 0, command_line.c_str(), (int)command_line.size(), &cmd[0], need);
    }
    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    // CREATE_NO_WINDOW keeps a console helper from stealing the user's terminal; the verifier
    // is expected to raise its own GUI prompt if it needs one.
    if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return -1;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = (DWORD)-1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

std::string biometric_backend_description() {
    return "external verifier command (UserConsentVerifier/WinRT not reachable from a MinGW "
           "Win32 exe; the slot stores a command whose exit status 0 means 'OS verified this user')";
}

} // namespace cv

#else

#include <sys/wait.h>
#include <unistd.h>

namespace cv {

int run_external_verifier(const std::string& command_line) {
    if (command_line.empty()) return -1;
    std::fflush(nullptr);
    pid_t p = fork();
    if (p < 0) return -1;
    if (p == 0) {
        execl("/bin/sh", "sh", "-c", command_line.c_str(), (char*)nullptr);
        _exit(127);
    }
    int st = 0;
    if (waitpid(p, &st, 0) < 0) return -1;
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    return -1;
}

std::string biometric_backend_description() {
    return "external verifier command, run via /bin/sh -c; exit status 0 means 'verified'";
}

} // namespace cv

#endif
