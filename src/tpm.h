#pragma once
#include "util.h"
#include <string>
#include <vector>

struct PcrBank {
    uint16_t alg = 0;
    std::wstring name;
    std::vector<uint32_t> counters;
    std::vector<std::wstring> values;
};

struct PcrRead {
    bool ok = false;
    std::wstring error;
    FILETIME time{};
    std::vector<PcrBank> banks;
};

struct BootInfo {
    bool fast_startup_known = false, fast_startup = false;
    bool event_known = false;
    DWORD boot_type = 0;
    std::wstring event_time;
    bool logs_known = false;
    bool log_differs_from_boot = false;
    std::wstring current_boot;
};

PcrRead read_pcrs();
bool read_tcg_log(std::string& out, std::wstring& error);
BootInfo read_boot_info(const std::string& current_log);
std::string pcr_json(const PcrRead& first, const PcrRead& last);
bool pcrs_changed(const PcrBank& a, const PcrBank& b);

std::string tpm_identity_json();

extern const wchar_t* const kPcrUnsignedNote;
