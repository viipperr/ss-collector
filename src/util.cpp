#include "util.h"
#include <cstdio>

std::string utf8(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n, nullptr, nullptr);
    return out;
}

static std::wstring widen(UINT cp, const char* s, int len) {
    if (len == 0) return {};
    int n = MultiByteToWideChar(cp, 0, s, len, nullptr, 0);
    std::wstring out(n, L'\0');
    MultiByteToWideChar(cp, 0, s, len, out.data(), n);
    return out;
}

std::wstring widen_utf8(const std::string& s) { return widen(CP_UTF8, s.data(), (int)s.size()); }
std::wstring widen_acp(const char* s) { return widen(CP_ACP, s, (int)strlen(s)); }

std::wstring win32_message(DWORD code) {
    wchar_t* buf = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, code, 0, (wchar_t*)&buf, 0, nullptr);
    std::wstring out;
    if (n && buf) {
        out.assign(buf, n);
        while (!out.empty() && (out.back() == L'\r' || out.back() == L'\n' || out.back() == L' ')) out.pop_back();
    }
    if (buf) LocalFree(buf);
    return out;
}

FILETIME now_ft() {
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    return ft;
}

std::wstring ft_iso(const FILETIME& ft) {
    if (ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0) return {};
    SYSTEMTIME st;
    if (!FileTimeToSystemTime(&ft, &st)) return {};
    ULARGE_INTEGER u;
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    wchar_t buf[40];
    swprintf_s(buf, L"%04u-%02u-%02uT%02u:%02u:%02u.%07lluZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
               st.wSecond, (unsigned long long)(u.QuadPart % 10000000ULL));
    return buf;
}

std::wstring hex_str(uint64_t v) {
    wchar_t buf[24];
    swprintf_s(buf, L"0x%llX", (unsigned long long)v);
    return buf;
}

std::wstring long_path(const std::wstring& path) {
    if (path.rfind(L"\\\\", 0) == 0) return path;
    return L"\\\\?\\" + path;
}

bool reg_str(HKEY root, const wchar_t* key, const wchar_t* name, std::wstring& out) {
    DWORD size = 0;
    if (RegGetValueW(root, key, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, nullptr, &size) != ERROR_SUCCESS)
        return false;
    std::wstring buf(size / sizeof(wchar_t) + 1, L'\0');
    if (RegGetValueW(root, key, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, buf.data(), &size) != ERROR_SUCCESS)
        return false;
    buf.resize(wcsnlen(buf.c_str(), buf.size()));
    out = buf;
    return true;
}

bool reg_dword(HKEY root, const wchar_t* key, const wchar_t* name, DWORD& out) {
    DWORD size = sizeof(out);
    return RegGetValueW(root, key, name, RRF_RT_REG_DWORD, nullptr, &out, &size) == ERROR_SUCCESS;
}
