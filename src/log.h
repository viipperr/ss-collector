#pragma once
#include <cstdint>
#include <string>

void log_info(const std::wstring& msg);
void log_warn(const std::wstring& msg);
const std::string& log_text();
void log_silencio(bool on);

void console_write(const std::wstring& text);

void console_step(const std::wstring& what, size_t files, uint64_t bytes, size_t errors);
std::wstring fmt_bytes(uint64_t bytes);
