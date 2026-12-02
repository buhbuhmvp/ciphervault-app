// CipherVault — Win32 host (Copper Spice)
// Generated shell. Reads project.json beside the exe so all five hosts agree.
//
// Build: g++ -O2 -municode -o app.exe main.cpp -lgdi32 -luser32 ^
//        -static -static-libgcc -static-libstdc++
#include <windows.h>
#include <string>
#include <fstream>
#include <sstream>

static const COLORREF CS_BG     = RGB(20, 16, 12);
static const COLORREF CS_TEXT   = RGB(242, 232, 218);
static const COLORREF CS_ACCENT = RGB(232, 163, 61);
static const COLORREF CS_MUTED  = RGB(168, 147, 131);

static std::wstring g_name = L"CipherVault", g_version = L"?", g_status = L"manifest not found";
static std::wstring g_tried = L"";

static std::wstring exeDir() {
    wchar_t b[MAX_PATH]; GetModuleFileNameW(nullptr, b, MAX_PATH);
    std::wstring p(b); size_t s = p.find_last_of(L'\\');
    return s == std::wstring::npos ? L"." : p.substr(0, s);
}

// MinGW's std::ifstream has no wchar_t* overload (that is an MSVC extension), so
// opening the manifest by wide path silently fails there. CreateFileW works.
static bool readFileW(const std::wstring& path, std::string& out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD size = GetFileSize(h, nullptr);
    if (size == INVALID_FILE_SIZE || size > (16u << 20)) { CloseHandle(h); return false; }
    out.resize(size);
    DWORD got = 0;
    BOOL ok = ReadFile(h, &out[0], size, &got, nullptr);
    CloseHandle(h);
    if (!ok) return false;
    out.resize(got);
    return true;
}

static void loadManifest() {
    std::wstring path = exeDir() + L"\\..\\project.json";
    g_tried = path;
    std::string raw;
    if (!readFileW(path, raw)) return;
    int need = MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), (int)raw.size(), nullptr, 0);
    std::wstring w(need, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), (int)raw.size(), &w[0], need);
    auto grab = [&](const wchar_t* key) -> std::wstring {
        std::wstring k = std::wstring(L"\"") + key + L"\"";
        size_t p = w.find(k);
        if (p == std::wstring::npos) return L"";
        p = w.find(L':', p); if (p == std::wstring::npos) return L"";
        size_t q1 = w.find(L'"', p); if (q1 == std::wstring::npos) return L"";
        size_t q2 = w.find(L'"', q1 + 1); if (q2 == std::wstring::npos) return L"";
        return w.substr(q1 + 1, q2 - q1 - 1);
    };
    std::wstring n = grab(L"name"), v = grab(L"version");
    if (!n.empty()) g_name = n;
    if (!v.empty()) { g_version = v; g_status = L"manifest loaded"; }
}

static HFONT g_font, g_big;

static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CREATE:
        g_font = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                             0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
        g_big  = CreateFontW(-26, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET,
                             0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI Semibold");
        return 0;
    case WM_ERASEBKGND: {
        HDC dc = (HDC)w; RECT rc; GetClientRect(h, &rc);
        HBRUSH b = CreateSolidBrush(CS_BG); FillRect(dc, &rc, b); DeleteObject(b);
        return 1;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        SetBkMode(dc, TRANSPARENT);
        SelectObject(dc, g_big); SetTextColor(dc, CS_ACCENT);
        TextOutW(dc, 28, 26, g_name.c_str(), (int)g_name.size());
        SelectObject(dc, g_font); SetTextColor(dc, CS_MUTED);
        std::wstring v = L"version " + g_version + L"  ·  C++ / Win32 host  ·  Copper Spice";
        TextOutW(dc, 30, 64, v.c_str(), (int)v.size());
        SetTextColor(dc, CS_TEXT);
        std::wstring body = L"Generated shell. Replace this window with the real UI for this project.";
        TextOutW(dc, 30, 96, body.c_str(), (int)body.size());
        SetTextColor(dc, CS_MUTED);
        TextOutW(dc, 30, 124, g_status.c_str(), (int)g_status.size());
        EndPaint(h, &ps);
        return 0;
    }
    case WM_DESTROY:
        if (g_font) DeleteObject(g_font);
        if (g_big) DeleteObject(g_big);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

int WINAPI wWinMain(HINSTANCE hi, HINSTANCE, PWSTR, int ns) {
    SetProcessDPIAware();
    loadManifest();
    if (wcsstr(GetCommandLineW(), L"--selftest")) {
        std::wstring msg = L"selftest: manifest = " + g_tried +
                           L"\n  name    = " + g_name +
                           L"\n  version = " + g_version +
                           L"\n  " + (g_status == L"manifest loaded" ? L"OK" : L"FAILED");
        HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
        if (out && out != INVALID_HANDLE_VALUE) {
            std::string n; int need = WideCharToMultiByte(CP_UTF8, 0, msg.c_str(),
                (int)msg.size(), nullptr, 0, nullptr, nullptr);
            n.resize(need);
            WideCharToMultiByte(CP_UTF8, 0, msg.c_str(), (int)msg.size(),
                                &n[0], need, nullptr, nullptr);
            DWORD wr; WriteFile(out, n.c_str(), (DWORD)n.size(), &wr, nullptr);
        } else MessageBoxW(nullptr, msg.c_str(), L"selftest", MB_OK);
        return g_status == L"manifest loaded" ? 0 : 1;
    }
    WNDCLASSEXW wc = {0};
    wc.cbSize = sizeof(wc); wc.lpfnWndProc = WndProc; wc.hInstance = hi;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(CS_BG);
    wc.lpszClassName = L"PolyCipherVault";
    RegisterClassExW(&wc);
    HWND h = CreateWindowExW(0, L"PolyCipherVault", g_name.c_str(), WS_OVERLAPPEDWINDOW,
                             CW_USEDEFAULT, CW_USEDEFAULT, 820, 560,
                             nullptr, nullptr, hi, nullptr);
    ShowWindow(h, ns); UpdateWindow(h);
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    return (int)msg.wParam;
}
