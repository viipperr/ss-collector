#include "sysinfo.h"
#include <bcrypt.h>
#include <tlhelp32.h>
#include <winsvc.h>
#include <vector>

namespace {

typedef LONG(NTAPI* NtQuerySystemInformation_t)(ULONG, PVOID, ULONG, PULONG);
typedef LONG(NTAPI* NtQueryInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG(NTAPI* RtlGetVersion_t)(OSVERSIONINFOEXW*);

const LONG kInfoLengthMismatch = (LONG)0xC0000004;
const ULONG kSystemModuleInformation = 11;
const ULONG kSystemTimeOfDayInformation = 3;
const ULONG kSystemSecureBootInformation = 145;
const ULONG kProcessCommandLineInformation = 60;

struct TimeOfDay {
    LARGE_INTEGER boot_time, current_time, bias;
    ULONG zone_id, reserved;
    ULONGLONG boot_bias, sleep_bias;
};

struct SecureBootInfo {
    BOOLEAN enabled, capable;
};

struct ModuleInfo {
    HANDLE section;
    PVOID mapped_base, image_base;
    ULONG image_size, flags;
    USHORT load_order, init_order, load_count, name_offset;
    UCHAR path[256];
};

struct ModuleList {
    ULONG count;
    ModuleInfo items[1];
};

struct UnicodeStr {
    USHORT length, max_length;
    PWSTR buffer;
};

template <typename T>
T ntdll(const char* name) {
    return (T)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name);
}

const wchar_t* const kCurrentVersion = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

void str_or_null(Json& j, const char* key, bool ok, const std::wstring& v) {
    if (ok) j.str(key, v);
    else j.null(key);
}

void write_timezone(Json& j) {
    DYNAMIC_TIME_ZONE_INFORMATION tz{};
    DWORD mode = GetDynamicTimeZoneInformation(&tz);
    j.begin_obj("timezone");
    if (mode == TIME_ZONE_ID_INVALID) {
        j.num("win32_error", GetLastError());
    } else {
        LONG bias = tz.Bias;
        if (mode == TIME_ZONE_ID_STANDARD) bias += tz.StandardBias;
        else if (mode == TIME_ZONE_ID_DAYLIGHT) bias += tz.DaylightBias;
        j.str("key", tz.TimeZoneKeyName);
        j.str("standard_name", tz.StandardName);
        j.str("daylight_name", tz.DaylightName);
        j.str("mode", mode == TIME_ZONE_ID_DAYLIGHT ? L"daylight" : mode == TIME_ZONE_ID_STANDARD ? L"standard" : L"unknown");
        j.inum("utc_offset_minutes", -(int64_t)bias);
    }
    j.end_obj();
}

void write_windows(Json& j) {
    j.begin_obj("windows");
    OSVERSIONINFOEXW v{};
    v.dwOSVersionInfoSize = sizeof(v);
    auto get_version = ntdll<RtlGetVersion_t>("RtlGetVersion");
    if (get_version && get_version(&v) == 0) {
        j.num("major", v.dwMajorVersion);
        j.num("minor", v.dwMinorVersion);
        j.num("build", v.dwBuildNumber);
        j.num("product_type", v.wProductType);
    }
    DWORD ubr = 0;
    if (reg_dword(HKEY_LOCAL_MACHINE, kCurrentVersion, L"UBR", ubr)) j.num("ubr", ubr);
    else j.null("ubr");
    std::wstring s;
    bool ok = reg_str(HKEY_LOCAL_MACHINE, kCurrentVersion, L"ProductName", s);
    str_or_null(j, "product_name", ok, s);
    ok = reg_str(HKEY_LOCAL_MACHINE, kCurrentVersion, L"EditionID", s);
    str_or_null(j, "edition", ok, s);
    ok = reg_str(HKEY_LOCAL_MACHINE, kCurrentVersion, L"DisplayVersion", s);
    str_or_null(j, "display_version", ok, s);

    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    j.boolean("is_64bit", si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 || si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64);

    TimeOfDay tod{};
    auto query = ntdll<NtQuerySystemInformation_t>("NtQuerySystemInformation");
    LONG st = query ? query(kSystemTimeOfDayInformation, &tod, sizeof(tod), nullptr) : -1;
    if (st == 0) {
        FILETIME ft;
        ft.dwLowDateTime = tod.boot_time.LowPart;
        ft.dwHighDateTime = (DWORD)tod.boot_time.HighPart;
        j.time("last_boot_utc", ft);
    } else {
        j.null("last_boot_utc");
    }
    j.end_obj();
}

void write_security(Json& j) {
    j.begin_obj("secure_boot");
    FIRMWARE_TYPE fw = FirmwareTypeUnknown;
    if (GetFirmwareType(&fw)) j.str("firmware", fw == FirmwareTypeUefi ? L"uefi" : fw == FirmwareTypeBios ? L"bios" : L"unknown");
    else j.null("firmware");
    SecureBootInfo sb{};
    auto query = ntdll<NtQuerySystemInformation_t>("NtQuerySystemInformation");
    LONG st = query ? query(kSystemSecureBootInformation, &sb, sizeof(sb), nullptr) : -1;
    if (st == 0) {
        j.boolean("enabled", sb.enabled != 0);
        j.boolean("capable", sb.capable != 0);
        j.null("reason");
    } else {
        j.null("enabled");
        j.null("capable");
        j.str("reason", L"NtQuerySystemInformation: " + hex_str((uint32_t)st));
    }
    j.end_obj();

    struct TpmInfo {
        UINT32 struct_version, tpm_version, tpm_interface, impl_revision;
    } tpm{};
    typedef UINT32(WINAPI * Tbsi_t)(UINT32, PVOID);
    j.begin_obj("tpm");
    HMODULE tbs = LoadLibraryExW(L"tbs.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    auto fn = tbs ? (Tbsi_t)GetProcAddress(tbs, "Tbsi_GetDeviceInfo") : nullptr;
    if (!fn) {
        j.null("version");
        j.str("reason", L"tbs.dll not available");
    } else {
        UINT32 r = fn(sizeof(tpm), &tpm);
        if (r == 0) {
            j.num("version", tpm.tpm_version);
            j.null("reason");
        } else {
            j.null("version");
            j.str("reason", L"Tbsi_GetDeviceInfo: " + hex_str(r));
        }
    }
    j.end_obj();
    if (tbs) FreeLibrary(tbs);
}

const wchar_t* drive_type_name(UINT t) {
    switch (t) {
    case DRIVE_REMOVABLE: return L"extraible";
    case DRIVE_FIXED: return L"fijo";
    case DRIVE_REMOTE: return L"red";
    case DRIVE_CDROM: return L"cdrom";
    case DRIVE_RAMDISK: return L"ramdisk";
    default: return L"unknown";
    }
}

void write_volumes(Json& j) {
    j.begin_arr("volumes");
    wchar_t name[MAX_PATH];
    HANDLE h = FindFirstVolumeW(name, MAX_PATH);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            j.begin_obj();
            j.str("guid_path", name);
            j.begin_arr("mount_points");
            DWORD len = 0;
            GetVolumePathNamesForVolumeNameW(name, nullptr, 0, &len);
            std::vector<wchar_t> paths(len + 1);
            if (GetVolumePathNamesForVolumeNameW(name, paths.data(), len, &len))
                for (wchar_t* p = paths.data(); *p; p += wcslen(p) + 1) j.str(nullptr, p);
            j.end_arr();
            j.str("drive_type", drive_type_name(GetDriveTypeW(name)));
            wchar_t label[MAX_PATH + 1] = L"", fs[MAX_PATH + 1] = L"";
            DWORD serial = 0;
            if (GetVolumeInformationW(name, label, MAX_PATH + 1, &serial, nullptr, nullptr, fs, MAX_PATH + 1)) {
                j.str("label", label);
                j.str("file_system", fs);
                j.str("serial", hex_str(serial));
                ULARGE_INTEGER total, avail;
                if (GetDiskFreeSpaceExW(name, nullptr, &total, &avail)) {
                    j.num("total_bytes", total.QuadPart);
                    j.num("free_bytes", avail.QuadPart);
                }
            } else {
                DWORD err = GetLastError();
                j.num("win32_error", err);
                j.str("message", win32_message(err));
            }
            j.end_obj();
        } while (FindNextVolumeW(h, name, MAX_PATH));
        FindVolumeClose(h);
    }
    j.end_arr();
}

std::wstring process_cmdline(HANDLE p, DWORD& err) {
    auto query = ntdll<NtQueryInformationProcess_t>("NtQueryInformationProcess");
    if (!query) return {};
    std::vector<char> buf(4096);
    ULONG need = 0;
    LONG st = query(p, kProcessCommandLineInformation, buf.data(), (ULONG)buf.size(), &need);
    if (st == kInfoLengthMismatch) {
        buf.resize(need);
        st = query(p, kProcessCommandLineInformation, buf.data(), (ULONG)buf.size(), &need);
    }
    if (st != 0) {
        err = (DWORD)st;
        return {};
    }
    auto* u = (UnicodeStr*)buf.data();
    return std::wstring(u->buffer, u->length / sizeof(wchar_t));
}

template <typename F>
std::string wrap_items(const char* key, F body) {
    Json j;
    j.begin_obj();
    j.time("captured_utc", now_ft());
    j.begin_arr(key);
    body(j);
    j.end_arr();
    j.end_obj();
    return j.text();
}

}

void write_sysinfo(Json& j) {
    wchar_t host[MAX_COMPUTERNAME_LENGTH + 64];
    DWORD n = ARRAYSIZE(host);
    if (GetComputerNameExW(ComputerNamePhysicalDnsHostname, host, &n)) j.str("hostname", host);
    else j.null("hostname");
    write_timezone(j);
    write_windows(j);
    write_security(j);
    write_volumes(j);
}

std::wstring random_id() {
    UCHAR b[3] = {};
    BCryptGenRandom(nullptr, b, sizeof(b), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    wchar_t buf[8];
    swprintf_s(buf, L"%02X%02X%02X", b[0], b[1], b[2]);
    return buf;
}

std::string live_processes() {
    return wrap_items("processes", [](Json& j) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return;
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        for (BOOL more = Process32FirstW(snap, &pe); more; more = Process32NextW(snap, &pe)) {
            j.begin_obj();
            j.num("pid", pe.th32ProcessID);
            j.num("parent_pid", pe.th32ParentProcessID);
            j.num("threads", pe.cntThreads);
            j.str("name", pe.szExeFile);
            DWORD session = 0;
            if (ProcessIdToSessionId(pe.th32ProcessID, &session)) j.num("session", session);
            else j.null("session");

            HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (!p) {
                j.null("path");
                j.null("command_line");
                j.null("created_utc");
                j.num("open_error", GetLastError());
            } else {
                wchar_t path[32768];
                DWORD len = ARRAYSIZE(path);
                if (QueryFullProcessImageNameW(p, 0, path, &len)) j.str("path", std::wstring(path, len));
                else j.null("path");
                DWORD cmd_err = 0;
                std::wstring cmd = process_cmdline(p, cmd_err);
                if (cmd_err) {
                    j.null("command_line");
                    j.str("command_line_error", hex_str(cmd_err));
                } else {
                    j.str("command_line", cmd);
                }
                FILETIME c, e, k, u;
                if (GetProcessTimes(p, &c, &e, &k, &u)) j.time("created_utc", c);
                else j.null("created_utc");
                CloseHandle(p);
            }
            j.end_obj();
        }
        CloseHandle(snap);
    });
}

std::string live_drivers() {
    return wrap_items("drivers", [](Json& j) {
        auto query = ntdll<NtQuerySystemInformation_t>("NtQuerySystemInformation");
        if (!query) return;
        std::vector<char> buf(1 << 20);
        ULONG need = 0;
        LONG st;
        while ((st = query(kSystemModuleInformation, buf.data(), (ULONG)buf.size(), &need)) == kInfoLengthMismatch)
            buf.resize(need > buf.size() ? need : buf.size() * 2);
        if (st != 0) return;
        auto* list = (ModuleList*)buf.data();
        for (ULONG i = 0; i < list->count; i++) {
            const ModuleInfo& m = list->items[i];
            j.begin_obj();
            j.num("load_order", m.load_order);
            j.str("base", hex_str((uint64_t)m.image_base));
            j.num("size", m.image_size);
            j.str("name", widen_acp((const char*)m.path + m.name_offset));
            j.str("path", widen_acp((const char*)m.path));
            j.end_obj();
        }
    });
}

std::string live_services() {
    return wrap_items("services", [](Json& j) {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
        if (!scm) return;
        std::vector<char> buf;
        DWORD need = 0, count = 0, resume = 0;
        BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_TYPE_ALL, SERVICE_STATE_ALL, nullptr, 0, &need, &count, &resume, nullptr);
        bool more = !ok && GetLastError() == ERROR_MORE_DATA;
        while (more) {
            buf.resize(need);
            ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_TYPE_ALL, SERVICE_STATE_ALL, (LPBYTE)buf.data(), (DWORD)buf.size(), &need, &count, &resume, nullptr);
            if (!ok && GetLastError() != ERROR_MORE_DATA) break;
            more = !ok;
            auto* items = (ENUM_SERVICE_STATUS_PROCESSW*)buf.data();
            for (DWORD i = 0; i < count; i++) {
                const auto& s = items[i];
                j.begin_obj();
                j.str("name", s.lpServiceName);
                j.str("display_name", s.lpDisplayName);
                j.num("type", s.ServiceStatusProcess.dwServiceType);
                j.num("state", s.ServiceStatusProcess.dwCurrentState);
                j.num("pid", s.ServiceStatusProcess.dwProcessId);
                SC_HANDLE svc = OpenServiceW(scm, s.lpServiceName, SERVICE_QUERY_CONFIG);
                DWORD cfg_need = 0;
                std::vector<char> cfg;
                bool have = false;
                if (svc) {
                    QueryServiceConfigW(svc, nullptr, 0, &cfg_need);
                    if (GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                        cfg.resize(cfg_need);
                        have = QueryServiceConfigW(svc, (LPQUERY_SERVICE_CONFIGW)cfg.data(), cfg_need, &cfg_need) != FALSE;
                    }
                }
                if (have) {
                    auto* c = (LPQUERY_SERVICE_CONFIGW)cfg.data();
                    j.num("start_type", c->dwStartType);
                    j.str("binary_path", c->lpBinaryPathName ? c->lpBinaryPathName : L"");
                    j.str("account", c->lpServiceStartName ? c->lpServiceStartName : L"");
                } else {
                    j.null("start_type");
                    j.null("binary_path");
                    j.num("config_error", GetLastError());
                }
                if (svc) CloseServiceHandle(svc);
                j.end_obj();
            }
        }
        CloseServiceHandle(scm);
    });
}
