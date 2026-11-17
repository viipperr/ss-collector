#pragma once
#include "snapshot.h"
#include "tpm.h"
#include "util.h"
#include <string>
#include <vector>

struct FileRecord {
    std::wstring source;
    std::wstring zip_path;
    std::wstring method;
    std::wstring status = L"ok";
    bool critical = false;
    int reads = 0;
    bool unstable = false;
    int attempt = 0;
    std::wstring hive_state;
    bool usable = false;
    bool in_zip = false;
    uint64_t source_size = 0;
    uint64_t copied = 0;
    std::wstring sha256;
    FILETIME created{}, modified{}, accessed{}, changed{};
    uint64_t duration_ms = 0;
    DWORD win32_error = 0;
    std::wstring message;
};

struct Finding {
    std::wstring code;
    std::wstring message;
};

struct DumpRec {
    std::wstring path, program, name;
    uint64_t size = 0;
    FILETIME modified{};
    bool selected = false;
    bool automatic = false;
    std::wstring reason;
    std::wstring zip_path;
};

struct ProfileRec {
    std::wstring sid, path, zip_name;
};

struct VssRecord {
    bool attempted = false, created_ok = false, deleted = false;
    std::wstring context, volume, id, set_id, device;
    FILETIME created{};
    int retries = 0;
    std::vector<std::wstring> errors;
    bool list_before_ok = false, list_after_ok = false;
    std::vector<ShadowRec> before, after;
    std::vector<DiffAreaRec> diff_areas;
    uint64_t free_bytes_before = 0;
};

struct SpaceRec {
    bool checked = false;
    uint64_t estimate = 0;
    uint64_t expected = 0;
    std::wstring folder;
    std::wstring first_folder;
    std::wstring volume;
    uint64_t free_bytes = 0;
    int64_t reserve_room = -1;
    size_t shadows = 0;
    uint64_t safe_bytes = 0;
    std::vector<std::wstring> warnings;
    std::wstring choice;
};

struct ShadowCopyRec {
    ShadowRec shadow;
    std::wstring volume_letter;
    std::wstring status;
    std::wstring reason;
    std::wstring zip_prefix;
    std::wstring mft_status;
    std::wstring mft_reason;
    uint64_t zip_bytes = 0, files = 0, duration_ms = 0;
};

struct TpmRecord {
    bool attempted = false;
    PcrRead first, last;
    bool log_ok = false;
    std::wstring log_error, log_sha256;
    uint64_t log_size = 0;
    BootInfo boot;
};

struct Manifest {
    std::wstring exe_path, exe_sha256, collection_id, zip_name;
    std::wstring offline_target;
    DWORD pid = 0;
    FILETIME start{}, end{};
    bool se_backup = false, se_debug = false, solo_sistema = false;
    bool non_critical_failure = false;
    std::vector<FileRecord> files;
    std::vector<Finding> findings;
    std::vector<DumpRec> dumps;
    std::vector<ProfileRec> profiles;
    VssRecord vss;
    TpmRecord tpm;
    bool shadows_enabled = false;
    uint64_t shadows_limit_count = 0, shadows_limit_bytes = 0;
    std::vector<ShadowCopyRec> shadow_copies;
    SpaceRec space;

    void finding(const std::wstring& code, const std::wstring& message);
    int exit_code() const;
    std::string to_json() const;
};

extern const wchar_t* const kVersion;
extern const wchar_t* const kUrl;
