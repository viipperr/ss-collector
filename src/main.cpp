#include "artifacts.h"
#include "dma.h"
#include "espacio.h"
#include "log.h"
#include "sysinfo.h"
#include <shlobj.h>
#include <cstdio>

static bool is_elevated() {
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION e{};
    DWORD n = 0;
    bool ok = GetTokenInformation(token, TokenElevation, &e, sizeof(e), &n) && e.TokenIsElevated;
    CloseHandle(token);
    return ok;
}

static DWORD enable_privilege(const wchar_t* name) {
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return GetLastError();
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    DWORD result = ERROR_SUCCESS;
    if (!LookupPrivilegeValueW(nullptr, name, &tp.Privileges[0].Luid) ||
        !AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) || GetLastError() != ERROR_SUCCESS)
        result = GetLastError();
    CloseHandle(token);
    return result;
}

static void wait_if_own_console() {
    DWORD list[2];
    if (GetConsoleProcessList(list, 2) != 1) return;
    console_write(L"\r\nPress ENTER to close.\r\n");
    HANDLE in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (in == INVALID_HANDLE_VALUE) return;
    wchar_t c[8];
    DWORD n;
    ReadConsoleW(in, c, ARRAYSIZE(c), &n, nullptr);
    CloseHandle(in);
}

static int fail_start(const std::wstring& msg) {
    console_write(L"[!] Error: " + msg + L"\r\nNothing was created.\r\n");
    wait_if_own_console();
    return 2;
}

static std::wstring downloads_dir(bool& created) {
    PWSTR p = nullptr;
    std::wstring out;
    created = false;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Downloads, KF_FLAG_DONT_VERIFY, nullptr, &p))) {
        created = GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES;
        CoTaskMemFree(p);
        p = nullptr;
    }
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Downloads, KF_FLAG_CREATE, nullptr, &p))) out = p;
    CoTaskMemFree(p);
    return out;
}

static std::wstring unir(const std::wstring& dir, const std::wstring& name) {
    return !dir.empty() && dir.back() == L'\\' ? dir + name : dir + L"\\" + name;
}

static std::wstring zip_file_name(const FILETIME& start, const std::wstring& id) {
    SYSTEMTIME st;
    FileTimeToSystemTime(&start, &st);
    wchar_t buf[64];
    swprintf_s(buf, L"SS_%04u%02u%02u-%02u%02u_%s.zip", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, id.c_str());
    return buf;
}

int wmain(int argc, wchar_t** argv) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

    bool solo_sistema = false, sin_instantaneas = false;
    std::wstring offline, carpeta;
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        if (a == L"-h" || a == L"--help" || a == L"/?") {
            console_write(std::wstring(L"ss_collector ") + kVersion + L" - read-only data collector\r\n" + kUrl + L"\r\n\r\n"
                          L"Leaves a zip with the data and its manifest in Downloads. Over 990 MB it is split into .zip.001, .002...\r\n"
                          L"Before starting it estimates the size; if disk space is tight, it warns and lets you choose another folder (60 s).\r\n"
                          L"  --system-only    copy only the $MFT of the system volume ($J of all volumes).\r\n"
                          L"  --offline E:     collect a Windows that is not running, on another volume, reading everything raw.\r\n"
                          L"  --no-shadows     copy nothing from existing shadow copies.\r\n"
                          L"  --folder DEST    instead of a zip, leave the files in DEST (must not exist), with their dates.\r\n"
                          L"Exit codes: 0 ok, 1 non-critical failure, 2 critical failure.\r\n");
            return 0;
        }
        if (a == L"--system-only") {
            solo_sistema = true;
            continue;
        }
        if (a == L"--no-shadows") {
            sin_instantaneas = true;
            continue;
        }
        if (a == L"--offline" && i + 1 < argc) {
            std::wstring t = argv[++i];
            if (t.size() < 2 || t.size() > 3 || !iswalpha(t[0]) || t[1] != L':' || (t.size() == 3 && t[2] != L'\\')) {
                console_write(L"--offline needs a drive letter, like E:\r\nNothing was created.\r\n");
                return 2;
            }
            offline = std::wstring(1, towupper(t[0]));
            continue;
        }
        if (a == L"--folder" && i + 1 < argc) {
            wchar_t full[32768];
            DWORD n = GetFullPathNameW(argv[++i], ARRAYSIZE(full), full, nullptr);
            if (n == 0 || n >= ARRAYSIZE(full)) {
                console_write(L"--folder: invalid path\r\nNothing was created.\r\n");
                return 2;
            }
            carpeta.assign(full, n);
            while (carpeta.size() > 3 && carpeta.back() == L'\\') carpeta.pop_back();
            continue;
        }
        console_write(L"Unknown option: " + a + L"\r\nNothing was created.\r\n");
        return 2;
    }

    console_write(std::wstring(L"ss_collector ") + kVersion + L"\r\n" + kUrl + L"\r\n\r\n");
    if (!is_elevated()) return fail_start(L"it must be run as administrator.");
    DWORD priv = enable_privilege(SE_BACKUP_NAME);
    if (priv != ERROR_SUCCESS)
        return fail_start(L"could not enable SeBackupPrivilege: " + win32_message(priv) + L" (" + std::to_wstring(priv) + L").");

    bool out_created = false;
    std::wstring out_dir;
    if (carpeta.empty()) {
        out_dir = downloads_dir(out_created);
        if (out_dir.empty()) return fail_start(L"the Downloads folder was not found and could not be created.");
    }

    wchar_t win_dir[MAX_PATH] = L"C:";
    GetSystemWindowsDirectoryW(win_dir, MAX_PATH);

    std::vector<NtfsVolume> volumes;
    RawTree offline_tree;
    if (!offline.empty()) {
        if (towupper(win_dir[0]) == offline[0]) return fail_start(L"--offline is for another Windows; " + offline + L": is the one running.");
        NtfsVolume target;
        std::wstring error;
        if (!open_offline_volume(offline, target, error) || !offline_tree.load(*target.raw, error)) return fail_start(error);
        volumes.push_back(std::move(target));
    }

    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IDENTIFY, nullptr, EOAC_NONE, nullptr);

    Manifest m;
    m.solo_sistema = solo_sistema;
    if (!offline.empty()) m.offline_target = offline + L":";
    m.start = now_ft();
    m.pid = GetCurrentProcessId();
    m.se_backup = true;
    m.collection_id = random_id();
    m.zip_name = zip_file_name(m.start, m.collection_id);
    wchar_t exe[32768];
    DWORD exe_len = GetModuleFileNameW(nullptr, exe, ARRAYSIZE(exe));
    m.exe_path.assign(exe, exe_len);

    ZipOut zip;
    log_info(std::wstring(L"ss_collector ") + kVersion + L", collection " + m.collection_id);
    console_write(L"[*] Preparing\r\n");
    if (!offline.empty())
        log_info(L"Offline mode: " + m.offline_target + L", everything raw and without VSS. Computer, TPM and Windows in the manifest are those of the Windows running this, not of " + m.offline_target);

    if (offline.empty()) volumes = scan_ntfs_volumes(m);
    show_mft_estimate(volumes, solo_sistema);
    bool has_system = false;
    for (const auto& v : volumes) has_system |= v.is_system;
    if (!has_system) {
        FileRecord r;
        r.source = L"$J of the system volume";
        r.method = L"raw";
        r.critical = true;
        r.status = L"error";
        r.message = L"The system volume could not be read as NTFS";
        log_warn(r.message);
        m.files.push_back(r);
    }

    DWORD err = 0;
    m.exe_sha256 = sha256_file(m.exe_path, err);

    Collect c{zip, m, offline.empty() ? std::wstring(win_dir, 2) : m.offline_target, L"", &volumes};
    if (!offline.empty()) c.offline = &offline_tree;

    std::string procesos, drivers, servicios, tcg_log, tpm_identity;
    LiveDma dma;
    if (offline.empty()) {
        DWORD dbg = enable_privilege(SE_DEBUG_NAME);
        m.se_debug = dbg == ERROR_SUCCESS;
        if (!m.se_debug) log_warn(L"Could not enable SeDebugPrivilege: " + win32_message(dbg));

        log_info(L"Live state: processes, drivers and services");
        procesos = live_processes();
        drivers = live_drivers();
        servicios = live_services();
        log_info(L"Live state: PnP devices, disks, DMA protections, hardware and Secure Boot");
        DWORD env = enable_privilege(SE_SYSTEM_ENVIRONMENT_NAME);
        if (env != ERROR_SUCCESS) log_warn(L"Could not enable SeSystemEnvironmentPrivilege: " + win32_message(env));
        dma = live_dma();

        log_info(L"TPM: PCR 0 to 23 and the current boot log");
        m.tpm.attempted = true;
        m.tpm.first = read_pcrs();
        if (!m.tpm.first.ok) m.finding(L"tpm_unreadable", L"Could not read the PCRs: " + m.tpm.first.error);
        m.tpm.log_ok = read_tcg_log(tcg_log, m.tpm.log_error);
        if (m.tpm.log_ok) m.tpm.log_size = tcg_log.size();
        else m.finding(L"tcg_log_unreadable", L"Could not read the current boot log: " + m.tpm.log_error);
        m.tpm.boot = read_boot_info(tcg_log);
        tpm_identity = tpm_identity_json();
    }

    vss_list_before(c);
    list_diff_areas(c);
    prepare_shadows(c, !sin_instantaneas);

    log_info(L"Estimating the zip size");
    const Estimacion estimado = estimate_zip(c, solo_sistema);
    std::wstring destino = out_dir;
    if (!carpeta.empty()) {
        destino = carpeta.substr(0, carpeta.find_last_of(L'\\'));
        if (destino.size() == 2) destino += L"\\";
    }
    destino = elegir_carpeta(m, destino, estimado);
    if (!carpeta.empty()) {
        m.zip_name = carpeta.substr(carpeta.find_last_of(L'\\') + 1);
        carpeta = unir(destino, m.zip_name);
        if (!zip.create_folder(carpeta))
            return fail_start(L"could not create the folder " + carpeta + L": " + win32_message(zip.last_error()));
    } else if (!zip.create(unir(destino, m.zip_name))) {
        return fail_start(L"could not create the zip in " + destino + L": " + win32_message(zip.last_error()));
    }
    log_info(L"Output: " + zip.path());
    if (out_created && destino == out_dir) m.finding(L"downloads_created", L"The Downloads folder did not exist and was created: " + out_dir);

    collect_shadows(c);

    if (offline.empty()) {
        size_t first = m.files.size();
        collect_memory(c, L"api:processes", L"live/processes.json", procesos);
        report_step(c, L"Processes", first);
        first = m.files.size();
        collect_memory(c, L"api:drivers", L"live/drivers.json", drivers);
        report_step(c, L"Drivers", first);
        first = m.files.size();
        collect_memory(c, L"api:services", L"live/services.json", servicios);
        report_step(c, L"Services", first);
        first = m.files.size();
        collect_memory(c, L"api:pnp_devices", L"live/pnp_devices.json", dma.pnp);
        report_step(c, L"PnP devices", first);
        first = m.files.size();
        collect_memory(c, L"api:disks", L"live/disks.json", dma.disks);
        report_step(c, L"Disks", first);
        first = m.files.size();
        collect_memory(c, L"api:protections", L"live/protections.json", dma.protections);
        for (const auto& [name, data] : dma.acpi) collect_memory(c, L"firmware:ACPI " + name, L"live/acpi/" + name + L".bin", data);
        report_step(c, L"DMA protections and ACPI tables", first);
        first = m.files.size();
        collect_memory(c, L"api:hardware", L"live/hardware.json", dma.hardware);
        report_step(c, L"Hardware (SMBIOS and registry)", first);
        first = m.files.size();
        collect_memory(c, L"api:secure_boot", L"live/secureboot.json", dma.secure_boot);
        for (const auto& [name, data] : dma.secure_boot_vars) collect_memory(c, L"firmware:UEFI " + name, L"live/secureboot/" + name + L".bin", data);
        report_step(c, L"Secure Boot (UEFI variables and state)", first);
    }

    for (auto& v : volumes) collect_ntfs(c, v, solo_sistema);

    VssSnapshot snapshot;
    if (offline.empty()) vss_begin(c, snapshot, false);
    collect_system(c);
    collect_dumps(c);
    vss_end(c, snapshot);

    if (m.tpm.attempted) {
        size_t first = m.files.size();
        if (m.tpm.log_ok) {
            collect_memory(c, L"api:tcg_log_srtm_current", L"tpm/tcg_log_current.bin", tcg_log);
            m.tpm.log_sha256 = m.files.back().sha256;
        }
        m.tpm.last = read_pcrs();
        if (!m.tpm.last.ok && m.tpm.first.ok) m.finding(L"tpm_unreadable", L"Could not read the PCRs again: " + m.tpm.last.error);
        for (size_t i = 0; i < m.tpm.first.banks.size() && i < m.tpm.last.banks.size(); i++) {
            if (pcrs_changed(m.tpm.first.banks[i], m.tpm.last.banks[i]))
                m.finding(L"pcrs_changed", L"PCRs 0 to 23 of bank " + m.tpm.first.banks[i].name + L" changed during the collection");
        }
        if (m.tpm.first.ok || m.tpm.last.ok) collect_memory(c, L"api:pcr", L"tpm/pcr.json", pcr_json(m.tpm.first, m.tpm.last));
        collect_memory(c, L"api:tpm_identity", L"tpm/ek.json", tpm_identity);
        report_step(c, L"TPM", first);
    }

    size_t raw_files = 0;
    for (const auto& f : m.files) raw_files += f.method == L"raw" && f.message.rfind(L"Raw read", 0) == 0;
    if (raw_files) m.finding(L"raw_read", std::to_wstring(raw_files) + L" files in use copied raw: they may be incomplete");

    m.end = now_ft();
    int code = m.exit_code();
    log_info(L"Collection finished. Exit code: " + std::to_wstring(code));
    collect_memory(c, L"log", L"collector_log.txt", log_text());
    collect_memory(c, L"manifest", L"manifest.json", m.to_json());
    if (m.exit_code() > code) code = m.exit_code();

    if (!zip.finish()) {
        console_write(L"[!] Error: could not close the zip: " + win32_message(zip.last_error()) + L"\r\n");
        wait_if_own_console();
        return 2;
    }

    console_write(L"\r\n" + std::wstring(code == 0 ? L"[+] Done" : code == 1 ? L"[!] Done with errors (details in collector_log.txt)" : L"[!] Done with critical errors (details in collector_log.txt)") + L"\r\n");
    if (!carpeta.empty()) {
        console_write(L"Folder: " + carpeta + L"\r\n");
        wait_if_own_console();
        return code;
    }
    const auto& salida = zip.ficheros();
    if (salida.size() > 1) console_write(L"The zip was split into " + std::to_wstring(salida.size()) + L" parts of less than 1 GB. All of them are needed.\r\n");
    for (const auto& f : salida) {
        err = 0;
        std::wstring hash = sha256_file(f, err);
        console_write(L"Zip: " + f + L"\r\nSHA-256: " + (hash.empty() ? L"not calculated: " + win32_message(err) : hash) + L"\r\n");
    }
    wait_if_own_console();
    return code;
}
