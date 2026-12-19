#include "dlls.h"
#include "json.h"
#include "log.h"
#include "ntfs.h"
#include "zipout.h"
#include <softpub.h>
#include <wintrust.h>
#include <mscat.h>
#include <algorithm>
#include <cstring>
#include <map>
#include <set>
#include <unordered_map>

namespace {

constexpr uint64_t kMaxCopia = 300ULL * 1024 * 1024;
const uint32_t kStdInfo = 0x10, kFileName = 0x30;

template <typename T>
T get(const uint8_t* p) {
    T v;
    memcpy(&v, p, sizeof(T));
    return v;
}

std::wstring lower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), towlower);
    return s;
}

void dll_names(const std::wstring& dir, std::set<std::wstring>& out) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW(long_path(dir + L"\\*.dll").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) out.insert(lower(fd.cFileName));
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

struct Times {
    FILETIME t[4]{};
    bool ok = false;
};

void read_times(const uint8_t* p, Times& t) {
    for (int i = 0; i < 4; i++) {
        const uint64_t v = get<uint64_t>(p + i * 8);
        t.t[i].dwLowDateTime = (DWORD)v;
        t.t[i].dwHighDateTime = (DWORD)(v >> 32);
    }
    t.ok = true;
}

void write_times(Json& j, const char* key, const Times& t) {
    if (!t.ok) {
        j.null(key);
        return;
    }
    j.begin_obj(key);
    j.time("created", t.t[0]);
    j.time("modified", t.t[1]);
    j.time("mft_changed", t.t[2]);
    j.time("accessed", t.t[3]);
    j.end_obj();
}

struct Dir {
    uint64_t parent = 0;
    uint16_t parent_seq = 0;
    std::wstring name;
};

struct Candidate {
    uint64_t entry = 0, parent = 0;
    uint16_t seq = 0, parent_seq = 0;
    std::wstring name;
    Times fn;
};

struct RecInfo {
    uint16_t seq = 0;
    uint8_t flags = 0;
};

bool walk_mft(RawVolume& v, const std::set<std::wstring>& names, std::vector<RecInfo>& info, std::unordered_map<uint64_t, Dir>& dirs,
              std::vector<Candidate>& cands, std::unordered_map<uint64_t, Times>& si, std::wstring& error) {
    const uint64_t total = v.mft().real_size / v.record_size;
    info.assign((size_t)total, {});
    const uint32_t per_block = 1024 * 1024 / v.record_size;
    std::vector<uint8_t> block((size_t)per_block * v.record_size);
    std::vector<uint8_t> rec(v.record_size);
    for (uint64_t first = 0; first < total; first += per_block) {
        const size_t want = (size_t)std::min<uint64_t>(per_block, total - first) * v.record_size;
        size_t done = 0;
        while (done < want) {
            DWORD got = 0;
            uint64_t gap = 0;
            if (!v.read_mapped(v.mft(), first * v.record_size + done, block.data() + done, (DWORD)(want - done), got, gap) || got == 0) {
                error = L"could not read the MFT";
                return false;
            }
            done += got;
        }
        for (size_t k = 0; k * v.record_size < want; k++) {
            memcpy(rec.data(), block.data() + k * v.record_size, v.record_size);
            const uint16_t flags = get<uint16_t>(rec.data() + 0x16);
            if (!v.fixup(rec) || !(flags & 1)) continue;
            const uint64_t entry = first + k;
            const uint64_t base = get<uint64_t>(rec.data() + 0x20) & 0xFFFFFFFFFFFFULL;
            const uint64_t owner = base ? base : entry;
            const bool directory = flags & 2;
            if (!base) {
                info[(size_t)entry].flags = (uint8_t)(1 | (directory ? 2 : 0));
                info[(size_t)entry].seq = get<uint16_t>(rec.data() + 0x10);
            }
            Times std_info;
            bool candidate = false;
            ntfs_attrs(rec, [&](uint32_t type, const std::wstring&, const uint8_t* a, uint32_t len) {
                if (a[8] != 0) return;
                const uint16_t voff = get<uint16_t>(a + 0x14);
                if (type == kStdInfo && !base && (size_t)voff + 32 <= len) read_times(a + voff, std_info);
                if (type != kFileName || (size_t)voff + 0x42 > len) return;
                const uint8_t* fn = a + voff;
                const size_t chars = fn[0x40];
                if (fn[0x41] == 2 || (size_t)voff + 0x42 + chars * 2 > len) return;
                const uint64_t parent_ref = get<uint64_t>(fn);
                std::wstring name((const wchar_t*)(fn + 0x42), chars);
                if (directory) {
                    dirs[owner] = {parent_ref & 0xFFFFFFFFFFFFULL, (uint16_t)(parent_ref >> 48), name};
                    return;
                }
                if (names.count(lower(name))) {
                    Candidate cd;
                    cd.entry = owner;
                    cd.parent = parent_ref & 0xFFFFFFFFFFFFULL;
                    cd.parent_seq = (uint16_t)(parent_ref >> 48);
                    cd.name = std::move(name);
                    read_times(fn + 8, cd.fn);
                    cands.push_back(std::move(cd));
                    candidate = true;
                }
            });
            if (candidate && std_info.ok) si[owner] = std_info;
        }
    }
    for (auto& cd : cands) cd.seq = cd.entry < total ? info[(size_t)cd.entry].seq : 0;
    return true;
}

std::wstring build_path(uint64_t parent, uint16_t parent_seq, const std::wstring& name, const std::vector<RecInfo>& info, const std::unordered_map<uint64_t, Dir>& dirs) {
    std::wstring path = L"\\" + name;
    for (int depth = 0; depth < 256; depth++) {
        if (parent >= info.size()) return {};
        const RecInfo& p = info[(size_t)parent];
        if (!(p.flags & 1) || !(p.flags & 2) || p.seq != parent_seq) return {};
        if (parent == 5) return path;
        auto it = dirs.find(parent);
        if (it == dirs.end()) return {};
        path = L"\\" + it->second.name + path;
        parent_seq = it->second.parent_seq;
        parent = it->second.parent;
    }
    return {};
}

bool excluded(const std::wstring& rel) {
    const std::wstring l = lower(rel);
    for (const wchar_t* p : {L"\\windows\\winsxs\\", L"\\windows\\system32\\", L"\\windows\\syswow64\\", L"\\windows\\servicing\\lcu\\"})
        if (l.rfind(p, 0) == 0) return true;
    return false;
}

struct Firma {
    std::wstring status, signer, kind, root, root_sha1;
    LONG code = 0;
};

void signer_of(HANDLE state, Firma& f) {
    CRYPT_PROVIDER_DATA* pd = WTHelperProvDataFromStateData(state);
    CRYPT_PROVIDER_SGNR* sg = pd ? WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : nullptr;
    CRYPT_PROVIDER_CERT* cert = sg ? WTHelperGetProvCertFromChain(sg, 0) : nullptr;
    wchar_t n[256] = L"";
    if (cert && cert->pCert) CertGetNameStringW(cert->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, n, ARRAYSIZE(n));
    f.signer = n;
    CRYPT_PROVIDER_CERT* root = sg && sg->csCertChain ? WTHelperGetProvCertFromChain(sg, sg->csCertChain - 1) : nullptr;
    if (!root || !root->pCert) return;
    n[0] = 0;
    CertGetNameStringW(root->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, n, ARRAYSIZE(n));
    f.root = n;
    BYTE h[20];
    DWORD hl = sizeof h;
    if (CertGetCertificateContextProperty(root->pCert, CERT_SHA1_HASH_PROP_ID, h, &hl) && hl == 20) {
        wchar_t x[41];
        for (int i = 0; i < 20; i++) swprintf(x + i * 2, 3, L"%02X", h[i]);
        f.root_sha1 = x;
    }
}

Firma check_signature(const std::wstring& path) {
    Firma f;
    const std::wstring lp = long_path(path);
    WINTRUST_FILE_INFO fi{sizeof fi};
    fi.pcwszFilePath = lp.c_str();
    WINTRUST_DATA wd{sizeof wd};
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG r = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    const bool signed_file = r != TRUST_E_NOSIGNATURE && r != TRUST_E_SUBJECT_FORM_UNKNOWN && r != TRUST_E_PROVIDER_UNKNOWN;
    if (signed_file) signer_of(wd.hWVTStateData, f);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    if (signed_file) {
        f.kind = L"embedded";
        f.code = r;
        f.status = r == 0 ? L"valid" : L"invalid";
        return f;
    }
    HANDLE h = CreateFileW(lp.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        f.status = L"error";
        f.code = (LONG)GetLastError();
        return f;
    }
    f.status = L"unsigned";
    for (const wchar_t* alg : {BCRYPT_SHA256_ALGORITHM, (const wchar_t*)nullptr}) {
        HCATADMIN ca = nullptr;
        if (!CryptCATAdminAcquireContext2(&ca, nullptr, alg, nullptr, 0)) continue;
        DWORD n = 0;
        CryptCATAdminCalcHashFromFileHandle2(ca, h, &n, nullptr, 0);
        std::vector<BYTE> hash(n);
        HCATINFO ci = n && CryptCATAdminCalcHashFromFileHandle2(ca, h, &n, hash.data(), 0) ? CryptCATAdminEnumCatalogFromHash(ca, hash.data(), n, 0, nullptr) : nullptr;
        if (ci) {
            CATALOG_INFO inf{sizeof inf};
            std::wstring tag;
            for (BYTE b : hash) {
                wchar_t x[3];
                swprintf(x, 3, L"%02X", b);
                tag += x;
            }
            if (CryptCATCatalogInfoFromContext(ci, &inf, 0)) {
                WINTRUST_CATALOG_INFO wc{sizeof wc};
                wc.pcwszCatalogFilePath = inf.wszCatalogFile;
                wc.pcwszMemberFilePath = lp.c_str();
                wc.pcwszMemberTag = tag.c_str();
                wc.pbCalculatedFileHash = hash.data();
                wc.cbCalculatedFileHash = n;
                wc.hCatAdmin = ca;
                WINTRUST_DATA cd = wd;
                cd.dwUnionChoice = WTD_CHOICE_CATALOG;
                cd.pCatalog = &wc;
                cd.dwStateAction = WTD_STATEACTION_VERIFY;
                LONG rc = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &cd);
                signer_of(cd.hWVTStateData, f);
                cd.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &cd);
                f.kind = L"catalog";
                f.code = rc;
                f.status = rc == 0 ? L"valid" : L"invalid";
            }
            CryptCATAdminReleaseCatalogContext(ca, ci, 0);
        }
        CryptCATAdminReleaseContext(ca, 0);
        if (ci) break;
    }
    CloseHandle(h);
    return f;
}

const wchar_t* const kRaicesMicrosoft[] = {
    L"A43489159A520F0D93D032CCAF37E7FE20A8B419",
    L"CDD4EEAE6000AC7F40C3802C171E30148030C072",
    L"3B1EFD3A66EA28B16697394703A72CA340A05BD5",
    L"8F43288AD272F3103B6FB1428485EA3014C0BCFE",
    L"06F1AA330B927B753A40E68CDF22E34BCBEF3352",
};
const wchar_t* const kWhql = L"Microsoft Windows Hardware Compatibility Publisher";

bool microsoft_root(const Firma& f) {
    for (const wchar_t* r : kRaicesMicrosoft)
        if (_wcsicmp(f.root_sha1.c_str(), r) == 0) return true;
    return false;
}

const wchar_t* const kRaizTrustedSigning = L"F40042E2E5F7E8EF8189FED15519AECE42C3BFA2";
bool third_party_microsoft(const Firma& f) {
    return _wcsicmp(f.signer.c_str(), kWhql) == 0 || _wcsicmp(f.root_sha1.c_str(), kRaizTrustedSigning) == 0;
}

bool microsoft_valid(const Firma& f) { return f.status == L"valid" && microsoft_root(f) && _wcsicmp(f.signer.c_str(), kWhql) != 0; }

bool pe_header(const std::wstring& path, uint32_t& stamp, uint16_t& machine) {
    HANDLE h = CreateFileW(long_path(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    uint8_t b[4096];
    DWORD got = 0;
    const bool ok = ReadFile(h, b, sizeof b, &got, nullptr);
    CloseHandle(h);
    if (!ok || got < 0x40 || b[0] != 'M' || b[1] != 'Z') return false;
    const uint32_t pe = get<uint32_t>(b + 0x3C);
    if ((uint64_t)pe + 24 > got || memcmp(b + pe, "PE\0\0", 4) != 0) return false;
    machine = get<uint16_t>(b + pe + 4);
    stamp = get<uint32_t>(b + pe + 8);
    return true;
}

}

void collect_system_dlls(Collect& c) {
    if (c.offline || c.medir || c.in_shadow) return;
    const ULONGLONG t0 = GetTickCount64();
    log_info(L"DLLs named like System32/SysWOW64 ones outside their folder");
    const size_t first = c.manifest.files.size();
    wchar_t buf[MAX_PATH];
    GetSystemWindowsDirectoryW(buf, MAX_PATH);
    const std::wstring win = buf, sys32 = win + L"\\System32", wow = win + L"\\SysWOW64";
    std::set<std::wstring> names;
    dll_names(sys32, names);
    dll_names(wow, names);

    std::map<std::wstring, std::wstring> sys_hash;
    auto reference = [&](const std::wstring& dir, const std::wstring& name) -> std::wstring {
        const std::wstring key = dir + L"|" + lower(name);
        auto it = sys_hash.find(key);
        if (it != sys_hash.end()) return it->second;
        DWORD err = 0;
        std::wstring h = sha256_file(dir + L"\\" + name, err);
        if (err) h.clear();
        return sys_hash[key] = h;
    };

    Json j;
    j.begin_obj();
    j.time("taken_utc", now_ft());
    j.num("system_dll_names", names.size());
    j.num("max_copy_bytes", kMaxCopia);
    j.begin_arr("volumes");
    size_t found = 0, copied = 0;
    for (auto& v : *c.volumes) {
        if (v.letter.empty() || !v.raw) continue;
        j.begin_obj();
        j.str("volume", v.letter + L":");
        std::vector<RecInfo> info;
        std::unordered_map<uint64_t, Dir> dirs;
        std::vector<Candidate> cands;
        std::unordered_map<uint64_t, Times> si;
        std::wstring error;
        const ULONGLONG tv = GetTickCount64();
        if (!walk_mft(*v.raw, names, info, dirs, cands, si, error)) {
            j.str("error", error);
            log_warn(v.letter + L": " + error);
            j.end_obj();
            continue;
        }
        j.num("mft_walk_ms", GetTickCount64() - tv);
        j.begin_arr("files");
        for (const auto& cd : cands) {
            const std::wstring rel = build_path(cd.parent, cd.parent_seq, cd.name, info, dirs);
            if (rel.empty() || excluded(rel)) continue;
            const std::wstring path = v.letter + L":" + rel;
            found++;
            j.begin_obj();
            j.str("path", path);
            j.num("mft_entry", cd.entry);
            j.num("mft_sequence", cd.seq);
            WIN32_FILE_ATTRIBUTE_DATA fa{};
            uint64_t size = 0;
            const bool exists = GetFileAttributesExW(long_path(path).c_str(), GetFileExInfoStandard, &fa);
            if (exists) {
                size = ((uint64_t)fa.nFileSizeHigh << 32) | fa.nFileSizeLow;
                j.num("size", size);
            } else {
                j.null("size");
                j.str("open_error", win32_message(GetLastError()));
            }
            DWORD err = 0;
            const std::wstring hash = exists ? sha256_file(path, err) : std::wstring();
            if (hash.empty()) j.null("sha256");
            else j.str("sha256", hash);
            uint32_t stamp = 0;
            uint16_t machine = 0;
            const bool pe = exists && pe_header(path, stamp, machine);
            j.boolean("not_pe", exists && !pe);
            if (pe) {
                j.num("pe_timestamp", stamp);
                FILETIME ft;
                const uint64_t t = (uint64_t)stamp * 10000000ULL + 116444736000000000ULL;
                ft.dwLowDateTime = (DWORD)t;
                ft.dwHighDateTime = (DWORD)(t >> 32);
                j.time("pe_timestamp_utc", ft);
                j.str("pe_machine", hex_str(machine));
            } else {
                j.null("pe_timestamp");
            }
            Firma f;
            if (pe) f = check_signature(path);
            j.begin_obj("signature");
            if (!exists) {
                j.str("status", L"error");
            } else if (!pe) {
                j.str("status", L"not_checked");
            } else {
                j.str("status", f.status);
                if (f.kind.empty()) j.null("kind");
                else j.str("kind", f.kind);
                if (f.signer.empty()) j.null("signer");
                else j.str("signer", f.signer);
                if (f.root.empty()) j.null("root");
                else j.str("root", f.root);
                if (f.root_sha1.empty()) j.null("root_sha1");
                else j.str("root_sha1", f.root_sha1);
                j.boolean("microsoft", microsoft_valid(f));
                j.str("result", hex_str((uint32_t)f.code));
            }
            j.end_obj();
            auto it = si.find(cd.entry);
            write_times(j, "si", it == si.end() ? Times{} : it->second);
            write_times(j, "fn", cd.fn);
            for (const auto& [dir, key] : {std::pair<std::wstring, const char*>{sys32, "identical_to_system32"}, {wow, "identical_to_syswow64"}}) {
                const std::wstring ref = reference(dir, cd.name);
                if (ref.empty() || hash.empty()) j.null(key);
                else j.boolean(key, _wcsicmp(ref.c_str(), hash.c_str()) == 0);
            }
            if (!exists) {
                j.boolean("copied", false);
                j.str("reason", L"could not open");
            } else if (!pe) {
                j.boolean("copied", false);
                j.str("reason", L"not a PE file");
            } else if (microsoft_valid(f)) {
                j.boolean("copied", false);
                j.str("reason", L"valid Microsoft signature");
            } else if (f.status == L"valid" && !third_party_microsoft(f)) {
                j.boolean("copied", false);
                j.str("reason", L"valid signature of another company");
            } else if (size > kMaxCopia) {
                j.boolean("copied", false);
                j.str("reason", L"larger than 300 MB");
            } else {
                std::wstring zip = L"dlls/" + v.letter + rel;
                std::replace(zip.begin(), zip.end(), L'\\', L'/');
                collect_file(c, path, zip, false);
                const bool ok = !c.manifest.files.empty() && c.manifest.files.back().in_zip;
                j.boolean("copied", ok);
                j.str("zip_path", zip);
                copied += ok;
            }
            j.end_obj();
        }
        j.end_arr();
        j.end_obj();
    }
    j.end_arr();
    j.num("duration_ms", GetTickCount64() - t0);
    j.end_obj();
    collect_memory(c, L"extract:system DLL names", L"dlls/list.json", j.text(), L"extract");
    log_info(L"  " + std::to_wstring(found) + L" found, " + std::to_wstring(copied) + L" copied, " + std::to_wstring((GetTickCount64() - t0) / 1000) + L" s");
    report_step(c, L"DLLs named like system ones (" + std::to_wstring(found) + L", " + std::to_wstring(copied) + L" copied)", first);
}
