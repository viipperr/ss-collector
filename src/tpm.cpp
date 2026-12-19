#include "tpm.h"
#include "json.h"
#include <winevt.h>
#include <algorithm>
#include <map>

const wchar_t* const kPcrUnsignedNote = L"The PCR read is not signed (no TPM2_Quote): a kernel driver could fake it.";

namespace {

const uint16_t kStNoSessions = 0x8001;
const uint32_t kCcGetCapability = 0x17A, kCcPcrRead = 0x17E, kCapPcrs = 5;
const UINT32 kTcgLogSrtmCurrent = 0, kTcgLogSrtmBoot = 2;
const UINT32 kPriorityNormal = 200;
const int kPcrCount = 24;

struct ContextParams {
    UINT32 version;
    UINT32 flags;
};
const UINT32 kContextVersionTwo = 2, kIncludeTpm20 = 4;

typedef UINT32(WINAPI* ContextCreate_t)(const ContextParams*, PVOID*);
typedef UINT32(WINAPI* ContextClose_t)(PVOID);
typedef UINT32(WINAPI* Submit_t)(PVOID, UINT32, UINT32, const BYTE*, UINT32, BYTE*, UINT32*);
typedef UINT32(WINAPI* GetLog_t)(UINT32, BYTE*, UINT32*);

HMODULE tbs_dll() {
    static HMODULE h = LoadLibraryExW(L"tbs.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    return h;
}

void put16(std::string& s, uint16_t v) {
    s += (char)(v >> 8);
    s += (char)v;
}

void put32(std::string& s, uint32_t v) {
    put16(s, (uint16_t)(v >> 16));
    put16(s, (uint16_t)v);
}

class Reader {
public:
    Reader(const std::string& s, size_t pos) : s_(s), pos_(pos) {}
    bool u8(uint8_t& v) {
        if (pos_ + 1 > s_.size()) return false;
        v = (uint8_t)s_[pos_++];
        return true;
    }
    bool u16(uint16_t& v) {
        uint8_t a, b;
        if (!u8(a) || !u8(b)) return false;
        v = (uint16_t)((a << 8) | b);
        return true;
    }
    bool u32(uint32_t& v) {
        uint16_t a, b;
        if (!u16(a) || !u16(b)) return false;
        v = ((uint32_t)a << 16) | b;
        return true;
    }
    bool bytes(size_t n, std::string& out) {
        if (pos_ + n > s_.size()) return false;
        out = s_.substr(pos_, n);
        pos_ += n;
        return true;
    }

private:
    const std::string& s_;
    size_t pos_;
};

const wchar_t* alg_name(uint16_t a) {
    switch (a) {
    case 0x0004: return L"sha1";
    case 0x000B: return L"sha256";
    case 0x000C: return L"sha384";
    case 0x000D: return L"sha512";
    case 0x0012: return L"sm3_256";
    default: return nullptr;
    }
}

std::wstring to_hex(const std::string& b) {
    static const wchar_t* d = L"0123456789abcdef";
    std::wstring out;
    for (unsigned char c : b) {
        out += d[c >> 4];
        out += d[c & 15];
    }
    return out;
}

class Session {
public:
    ~Session() {
        if (ctx_ && close_) close_(ctx_);
    }

    bool open(std::wstring& error) {
        HMODULE h = tbs_dll();
        auto create = h ? (ContextCreate_t)GetProcAddress(h, "Tbsi_Context_Create") : nullptr;
        close_ = h ? (ContextClose_t)GetProcAddress(h, "Tbsip_Context_Close") : nullptr;
        submit_ = h ? (Submit_t)GetProcAddress(h, "Tbsip_Submit_Command") : nullptr;
        if (!create || !close_ || !submit_) {
            error = L"tbs.dll not available";
            return false;
        }
        ContextParams p{kContextVersionTwo, kIncludeTpm20};
        UINT32 r = create(&p, &ctx_);
        if (r) {
            ctx_ = nullptr;
            error = L"Tbsi_Context_Create: " + hex_str(r);
            return false;
        }
        return true;
    }

    bool command(uint32_t code, const std::string& body, std::string& out, std::wstring& error) {
        std::string cmd;
        put16(cmd, kStNoSessions);
        put32(cmd, (uint32_t)(10 + body.size()));
        put32(cmd, code);
        cmd += body;
        out.resize(8192);
        UINT32 n = (UINT32)out.size();
        UINT32 r = submit_(ctx_, 0, kPriorityNormal, (const BYTE*)cmd.data(), (UINT32)cmd.size(), (BYTE*)out.data(), &n);
        if (r) {
            error = L"Tbsip_Submit_Command: " + hex_str(r);
            return false;
        }
        out.resize(n);
        Reader rd(out, 6);
        uint32_t rc;
        if (!rd.u32(rc)) {
            error = L"TPM response too short";
            return false;
        }
        if (rc) {
            error = L"The TPM returned " + hex_str(rc);
            return false;
        }
        out.erase(0, 10);
        return true;
    }

private:
    PVOID ctx_ = nullptr;
    ContextClose_t close_ = nullptr;
    Submit_t submit_ = nullptr;
};

bool active_banks(Session& s, std::vector<uint16_t>& out, std::wstring& error) {
    std::string body, resp;
    put32(body, kCapPcrs);
    put32(body, 0);
    put32(body, 16);
    if (!s.command(kCcGetCapability, body, resp, error)) return false;
    Reader rd(resp, 0);
    uint8_t more;
    uint32_t cap, count;
    if (!rd.u8(more) || !rd.u32(cap) || !rd.u32(count)) {
        error = L"Unreadable bank list";
        return false;
    }
    for (uint32_t i = 0; i < count; i++) {
        uint16_t alg;
        uint8_t size;
        std::string sel;
        if (!rd.u16(alg) || !rd.u8(size) || !rd.bytes(size, sel)) {
            error = L"Unreadable bank list";
            return false;
        }
        bool any = false;
        for (char c : sel) any |= c != 0;
        if (any) out.push_back(alg);
    }
    return true;
}

bool read_bank(Session& s, uint16_t alg, PcrBank& bank, std::wstring& error) {
    bank.alg = alg;
    const wchar_t* name = alg_name(alg);
    bank.name = name ? name : hex_str(alg);
    bank.values.assign(kPcrCount, L"");
    int pending = kPcrCount;
    while (pending > 0) {
        uint8_t mask[3] = {0, 0, 0};
        for (int i = 0; i < kPcrCount; i++)
            if (bank.values[i].empty()) mask[i / 8] |= (uint8_t)(1 << (i % 8));
        std::string body, resp;
        put32(body, 1);
        put16(body, alg);
        body += (char)3;
        for (uint8_t m : mask) body += (char)m;
        if (!s.command(kCcPcrRead, body, resp, error)) return false;
        Reader rd(resp, 0);
        uint32_t counter, nsel;
        if (!rd.u32(counter) || !rd.u32(nsel)) {
            error = L"Unreadable PCR_Read response";
            return false;
        }
        bank.counters.push_back(counter);
        std::vector<int> got;
        for (uint32_t i = 0; i < nsel; i++) {
            uint16_t a;
            uint8_t size;
            std::string sel;
            if (!rd.u16(a) || !rd.u8(size) || !rd.bytes(size, sel)) {
                error = L"Unreadable PCR_Read response";
                return false;
            }
            for (size_t b = 0; b < sel.size() * 8; b++)
                if (((unsigned char)sel[b / 8] >> (b % 8)) & 1) got.push_back((int)b);
        }
        uint32_t ndig;
        if (!rd.u32(ndig) || ndig != got.size() || got.empty()) {
            error = L"The TPM did not return the requested PCRs";
            return false;
        }
        for (int pcr : got) {
            uint16_t size;
            std::string dig;
            if (!rd.u16(size) || !rd.bytes(size, dig) || pcr >= kPcrCount || !bank.values[pcr].empty()) {
                error = L"Unreadable PCR_Read response";
                return false;
            }
            bank.values[pcr] = to_hex(dig);
            pending--;
        }
    }
    return true;
}

bool get_log(UINT32 type, std::string& out, UINT32& result) {
    HMODULE h = tbs_dll();
    auto fn = h ? (GetLog_t)GetProcAddress(h, "Tbsi_Get_TCG_Log_Ex") : nullptr;
    if (!fn) {
        result = 0;
        return false;
    }
    UINT32 n = 0;
    result = fn(type, nullptr, &n);
    if (result || n == 0) return false;
    out.resize(n);
    result = fn(type, (BYTE*)out.data(), &n);
    if (result) return false;
    out.resize(n);
    return true;
}

void read_boot_event(BootInfo& b) {
    HMODULE h = LoadLibraryExW(L"wevtapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!h) return;
    auto query = (decltype(&EvtQuery))GetProcAddress(h, "EvtQuery");
    auto next = (decltype(&EvtNext))GetProcAddress(h, "EvtNext");
    auto render = (decltype(&EvtRender))GetProcAddress(h, "EvtRender");
    auto close = (decltype(&EvtClose))GetProcAddress(h, "EvtClose");
    if (query && next && render && close) {
        EVT_HANDLE q = query(nullptr, L"System", L"*[System[Provider[@Name='Microsoft-Windows-Kernel-Boot'] and (EventID=27)]]", EvtQueryChannelPath | EvtQueryReverseDirection);
        if (q) {
            EVT_HANDLE ev = nullptr;
            DWORD got = 0;
            if (next(q, 1, &ev, 2000, 0, &got) && got == 1) {
                std::wstring xml(16384, L'\0');
                DWORD used = 0, props = 0;
                if (render(nullptr, ev, EvtRenderEventXml, (DWORD)(xml.size() * sizeof(wchar_t)), xml.data(), &used, &props)) {
                    xml.resize(used / sizeof(wchar_t));
                    const std::wstring key = L"Name='BootType'>";
                    size_t p = xml.find(key);
                    if (p != std::wstring::npos) {
                        b.boot_type = wcstoul(xml.c_str() + p + key.size(), nullptr, 10);
                        b.event_known = true;
                    }
                    const std::wstring tkey = L"SystemTime='";
                    p = xml.find(tkey);
                    if (p != std::wstring::npos) {
                        size_t e = xml.find(L'\'', p + tkey.size());
                        if (e != std::wstring::npos) b.event_time = xml.substr(p + tkey.size(), e - p - tkey.size());
                    }
                }
                close(ev);
            }
            close(q);
        }
    }
    FreeLibrary(h);
}

void write_read(Json& j, const char* key, const PcrRead& r) {
    j.begin_obj(key);
    j.boolean("ok", r.ok);
    j.time("time_utc", r.time);
    if (r.ok) j.null("error");
    else j.str("error", r.error);
    j.begin_arr("banks");
    for (const auto& b : r.banks) {
        j.begin_obj();
        j.str("alg", b.name);
        j.num("alg_id", b.alg);
        j.begin_arr("pcr_update_counter");
        for (uint32_t c : b.counters) j.num(nullptr, c);
        j.end_arr();
        j.begin_obj("pcrs");
        for (size_t i = 0; i < b.values.size(); i++) j.str(std::to_string(i).c_str(), b.values[i]);
        j.end_obj();
        j.end_obj();
    }
    j.end_arr();
    j.end_obj();
}

}

PcrRead read_pcrs() {
    PcrRead r;
    r.time = now_ft();
    Session s;
    std::vector<uint16_t> algs;
    if (!s.open(r.error) || !active_banks(s, algs, r.error)) return r;
    if (algs.empty()) {
        r.error = L"The TPM has no active PCR bank";
        return r;
    }
    for (uint16_t a : algs) {
        PcrBank b;
        if (!read_bank(s, a, b, r.error)) return r;
        r.banks.push_back(b);
    }
    r.ok = true;
    return r;
}

bool read_tcg_log(std::string& out, std::wstring& error) {
    UINT32 result = 0;
    if (get_log(kTcgLogSrtmCurrent, out, result)) return true;
    error = result ? L"Tbsi_Get_TCG_Log_Ex: " + hex_str(result) : std::wstring(L"tbs.dll not available or empty log");
    return false;
}

BootInfo read_boot_info(const std::string& current_log) {
    BootInfo b;
    DWORD v = 0;
    if (reg_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power", L"HiberbootEnabled", v)) {
        b.fast_startup_known = true;
        b.fast_startup = v != 0;
    }
    read_boot_event(b);
    std::string boot_log;
    UINT32 result = 0;
    if (!current_log.empty() && get_log(kTcgLogSrtmBoot, boot_log, result)) {
        b.logs_known = true;
        b.log_differs_from_boot = boot_log != current_log;
    }
    if (b.event_known && b.logs_known && (b.boot_type != 0) != b.log_differs_from_boot) b.current_boot = L"unknown";
    else if (b.event_known) b.current_boot = b.boot_type == 0 ? L"full" : L"resume";
    else if (b.logs_known) b.current_boot = b.log_differs_from_boot ? L"resume" : L"full";
    else b.current_boot = L"unknown";
    return b;
}

std::string pcr_json(const PcrRead& first, const PcrRead& last) {
    Json j;
    j.begin_obj();
    j.str("note", kPcrUnsignedNote);
    j.str("log", L"tcg_log_current.bin");
    j.str("log_type", L"SRTM_CURRENT");
    write_read(j, "first", first);
    write_read(j, "last", last);
    j.end_obj();
    return j.text();
}

bool pcrs_changed(const PcrBank& a, const PcrBank& b) {
    return a.values != b.values;
}

namespace {
const uint32_t kCcReadPublic = 0x173, kCapHandles = 1, kCapTpmProperties = 6;
const uint32_t kEkRsa = 0x81010001, kEkEcc = 0x81010002, kNvEkCertRsa = 0x01C00002, kNvEkCertEcc = 0x01C0000A;

bool list_handles(Session& s, uint32_t first, std::vector<uint32_t>& out, std::wstring& error) {
    uint32_t start = first;
    for (int round = 0; round < 64; round++) {
        std::string body, resp;
        put32(body, kCapHandles);
        put32(body, start);
        put32(body, 128);
        if (!s.command(kCcGetCapability, body, resp, error)) return false;
        Reader rd(resp, 0);
        uint8_t more;
        uint32_t cap, count;
        if (!rd.u8(more) || !rd.u32(cap) || !rd.u32(count)) {
            error = L"Unreadable handle list";
            return false;
        }
        uint32_t h = 0;
        for (uint32_t i = 0; i < count; i++) {
            if (!rd.u32(h)) {
                error = L"Unreadable handle list";
                return false;
            }
            if ((h & 0xFF000000) != (first & 0xFF000000)) return true;
            out.push_back(h);
        }
        if (!more || !count) return true;
        start = h + 1;
    }
    return true;
}

std::wstring hex32w(uint32_t v) {
    wchar_t b[12];
    swprintf(b, 12, L"0x%08X", v);
    return b;
}

void write_public(Json& j, const std::string& area) {
    Reader rd(area, 0);
    uint16_t type, name_alg, sym, scheme;
    uint32_t attrs;
    uint16_t pol_size;
    std::string pol;
    if (!rd.u16(type) || !rd.u16(name_alg) || !rd.u32(attrs) || !rd.u16(pol_size) || !rd.bytes(pol_size, pol) || !rd.u16(sym)) {
        j.str("parse_error", L"Unreadable public area");
        return;
    }
    j.str("type", type == 0x0001 ? L"rsa" : type == 0x0023 ? L"ecc" : hex_str(type));
    j.str("name_alg", alg_name(name_alg) ? alg_name(name_alg) : hex_str(name_alg));
    j.str("object_attributes", hex32w(attrs));
    j.str("auth_policy", to_hex(pol));
    uint16_t x16;
    if (sym != 0x0010 && (!rd.u16(x16) || !rd.u16(x16))) return;
    if (!rd.u16(scheme) || (scheme != 0x0010 && !rd.u16(x16))) return;
    if (type == 0x0001) {
        uint16_t bits, n;
        uint32_t exp;
        std::string mod;
        if (!rd.u16(bits) || !rd.u32(exp) || !rd.u16(n) || !rd.bytes(n, mod)) {
            j.str("parse_error", L"Unreadable RSA parameters");
            return;
        }
        j.num("key_bits", bits);
        j.num("exponent", exp ? exp : 65537);
        j.str("modulus", to_hex(mod));
    } else if (type == 0x0023) {
        uint16_t curve, kdf, nx, ny;
        std::string x, y;
        if (!rd.u16(curve) || !rd.u16(kdf) || (kdf != 0x0010 && !rd.u16(x16)) || !rd.u16(nx) || !rd.bytes(nx, x) || !rd.u16(ny) || !rd.bytes(ny, y)) {
            j.str("parse_error", L"Unreadable ECC parameters");
            return;
        }
        j.str("curve", hex_str(curve));
        j.str("x", to_hex(x));
        j.str("y", to_hex(y));
    }
}

void write_ek(Json& j, Session& s, uint32_t handle, const std::vector<uint32_t>& persistent) {
    j.str("handle", hex32w(handle));
    if (std::find(persistent.begin(), persistent.end(), handle) == persistent.end()) {
        j.boolean("present", false);
        j.str("note", L"Not persistent: it is not read (it would have to be created, and the collector does not create anything in the TPM)");
        return;
    }
    std::string body, resp;
    std::wstring error;
    put32(body, handle);
    if (!s.command(kCcReadPublic, body, resp, error)) {
        j.boolean("present", true);
        j.str("error", error);
        return;
    }
    Reader rd(resp, 0);
    uint16_t n;
    std::string area, name, qname;
    if (!rd.u16(n) || !rd.bytes(n, area) || !rd.u16(n) || !rd.bytes(n, name) || !rd.u16(n) || !rd.bytes(n, qname)) {
        j.boolean("present", true);
        j.str("error", L"Unreadable ReadPublic response");
        return;
    }
    j.boolean("present", true);
    j.str("public_area", to_hex(area));
    j.str("name", to_hex(name));
    j.str("qualified_name", to_hex(qname));
    write_public(j, area);
}
}

std::string tpm_identity_json() {
    Json j;
    j.begin_obj();
    j.time("taken_utc", now_ft());
    j.str("source", L"TPM2_GetCapability and TPM2_ReadPublic through TBS");
    Session s;
    std::wstring error;
    if (!s.open(error)) {
        j.str("error", error);
        j.end_obj();
        return j.text();
    }
    std::string body, resp;
    put32(body, kCapTpmProperties);
    put32(body, 0x100);
    put32(body, 13);
    std::map<uint32_t, uint32_t> props;
    if (!s.command(kCcGetCapability, body, resp, error)) {
        j.str("properties_error", error);
    } else {
        Reader rd(resp, 0);
        uint8_t more;
        uint32_t cap, count;
        if (rd.u8(more) && rd.u32(cap) && rd.u32(count)) {
            for (uint32_t i = 0; i < count; i++) {
                uint32_t id, v;
                if (!rd.u32(id) || !rd.u32(v)) break;
                props[id] = v;
            }
        }
    }
    auto chars = [&](std::initializer_list<uint32_t> ids) {
        std::wstring out;
        for (uint32_t id : ids) {
            auto it = props.find(id);
            if (it == props.end()) continue;
            for (int sh = 24; sh >= 0; sh -= 8) {
                const wchar_t ch = (wchar_t)((it->second >> sh) & 0xFF);
                if (ch >= 0x20 && ch < 0x7F) out += ch;
            }
        }
        return out;
    };
    j.begin_obj("properties");
    for (const auto& [id, v] : props) j.str(utf8(hex32w(id)).c_str(), hex32w(v));
    j.end_obj();
    j.str("family", chars({0x100}));
    if (props.count(0x105)) j.str("manufacturer_id", hex32w(props[0x105]));
    j.str("manufacturer", chars({0x105}));
    j.str("vendor_string", chars({0x106, 0x107, 0x108, 0x109}));
    if (props.count(0x10B) && props.count(0x10C)) {
        const uint32_t a = props[0x10B], b = props[0x10C];
        j.str("firmware_version", std::to_wstring(a >> 16) + L"." + std::to_wstring(a & 0xFFFF) + L"." + std::to_wstring(b >> 16) + L"." + std::to_wstring(b & 0xFFFF));
    }

    std::vector<uint32_t> persistent, nv;
    std::wstring herr, nerr;
    const bool hok = list_handles(s, 0x81000000, persistent, herr);
    const bool nok = list_handles(s, 0x01000000, nv, nerr);
    j.begin_arr("persistent_handles");
    for (uint32_t h : persistent) j.str(nullptr, hex32w(h));
    j.end_arr();
    if (!hok) j.str("persistent_handles_error", herr);
    j.begin_arr("nv_indices");
    for (uint32_t h : nv) j.str(nullptr, hex32w(h));
    j.end_arr();
    if (!nok) j.str("nv_indices_error", nerr);
    j.begin_obj("ek_certificate_in_nv");
    j.boolean("rsa_0x01C00002", std::find(nv.begin(), nv.end(), kNvEkCertRsa) != nv.end());
    j.boolean("ecc_0x01C0000A", std::find(nv.begin(), nv.end(), kNvEkCertEcc) != nv.end());
    j.end_obj();
    j.begin_obj("ek_rsa");
    write_ek(j, s, kEkRsa, persistent);
    j.end_obj();
    j.begin_obj("ek_ecc");
    write_ek(j, s, kEkEcc, persistent);
    j.end_obj();
    j.end_obj();
    return j.text();
}
