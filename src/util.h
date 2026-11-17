#pragma once
#include <windows.h>
#include <cstdint>
#include <string>

std::string utf8(const std::wstring& s);
std::wstring widen_utf8(const std::string& s);
std::wstring widen_acp(const char* s);

std::wstring win32_message(DWORD code);

FILETIME now_ft();
std::wstring ft_iso(const FILETIME& ft);
std::wstring hex_str(uint64_t v);

std::wstring long_path(const std::wstring& path);

bool reg_str(HKEY root, const wchar_t* key, const wchar_t* name, std::wstring& out);
bool reg_dword(HKEY root, const wchar_t* key, const wchar_t* name, DWORD& out);
