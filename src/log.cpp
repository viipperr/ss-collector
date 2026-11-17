#include "log.h"
#include "util.h"

static std::string g_text;
static bool g_silencio = false;

void console_write(const std::wstring& text) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h == nullptr || h == INVALID_HANDLE_VALUE) return;
    DWORD mode, done;
    if (GetConsoleMode(h, &mode)) {
        WriteConsoleW(h, text.data(), (DWORD)text.size(), &done, nullptr);
    } else {
        std::string s = utf8(text);
        WriteFile(h, s.data(), (DWORD)s.size(), &done, nullptr);
    }
}

static void add(const wchar_t* level, const std::wstring& msg) {
    if (g_silencio) return;
    g_text += utf8(ft_iso(now_ft()) + L"  " + level + L"  " + msg + L"\r\n");
}

void log_info(const std::wstring& msg) { add(L"INFO", msg); }
void log_warn(const std::wstring& msg) { add(L"WARN", msg); }
const std::string& log_text() { return g_text; }
void log_silencio(bool on) { g_silencio = on; }

std::wstring fmt_bytes(uint64_t bytes) {
    wchar_t buf[32];
    if (bytes >= 1024ULL * 1024 * 1024) swprintf_s(buf, L"%.1f GB", bytes / (1024.0 * 1024 * 1024));
    else if (bytes >= 1024ULL * 1024) swprintf_s(buf, L"%.1f MB", bytes / (1024.0 * 1024));
    else swprintf_s(buf, L"%llu KB", (unsigned long long)((bytes + 1023) / 1024));
    return buf;
}

void console_step(const std::wstring& what, size_t files, uint64_t bytes, size_t errors) {
    std::wstring t;
    if (files) t = L"[+] " + what + L" collected  " + fmt_bytes(bytes);
    else if (errors) t = L"[!] " + what + L" not collected";
    else t = L"[-] " + what + L" not found";
    if (errors) t += L"  (" + std::to_wstring(errors) + (errors == 1 ? L" error)" : L" errors)");
    console_write(t + L"\r\n");
}
