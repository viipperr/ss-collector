#include "ntfs.h"
#include <winioctl.h>
#include <shobjidl.h>
#include <propsys.h>
#include <propvarutil.h>
#include <algorithm>
#include <cstring>

namespace {

const DWORD kAlign = 4096;
const DWORD kCacheSize = 1024 * 1024;
const uint32_t kAttrStdInfo = 0x10, kAttrList = 0x20, kAttrFileName = 0x30, kAttrData = 0x80, kAttrReparse = 0xC0, kAttrEnd = 0xFFFFFFFF;
const uint32_t kStride = 512;

template <typename T>
T get(const uint8_t* p) {
    T v;
    memcpy(&v, p, sizeof(T));
    return v;
}

FILETIME to_ft(uint64_t v) {
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)v;
    ft.dwHighDateTime = (DWORD)(v >> 32);
    return ft;
}

template <typename F>
void for_attrs(const std::vector<uint8_t>& rec, F fn) {
    if (rec.size() < 0x18) return;
    size_t off = get<uint16_t>(rec.data() + 0x14);
    while (off + 0x10 <= rec.size()) {
        const uint8_t* a = rec.data() + off;
        uint32_t type = get<uint32_t>(a);
        uint32_t len = get<uint32_t>(a + 4);
        if (type == kAttrEnd || len < 0x10 || off + len > rec.size()) break;
        std::wstring name;
        uint8_t name_len = a[9];
        uint16_t name_off = get<uint16_t>(a + 10);
        if (name_len && (size_t)name_off + 2ULL * name_len <= len) name.assign((const wchar_t*)(a + name_off), name_len);
        fn(type, name, a, len);
        off += len;
    }
}

bool decode_runs(const uint8_t* a, uint32_t len, uint16_t run_off, uint64_t start_vcn, std::vector<Extent>& out) {
    size_t p = run_off;
    uint64_t vcn = start_vcn;
    int64_t lcn = 0;
    while (p < len && a[p]) {
        uint8_t h = a[p];
        uint8_t ls = h & 0xF, os = h >> 4;
        if (ls == 0 || ls > 8 || os > 8 || p + 1 + ls + os > len) return false;
        uint64_t length = 0;
        memcpy(&length, a + p + 1, ls);
        Extent e;
        e.vcn = vcn;
        e.length = length;
        if (os) {
            int64_t delta = 0;
            memcpy(&delta, a + p + 1 + ls, os);
            if (a[p + ls + os] & 0x80 && os < 8) delta |= -1LL << (os * 8);
            lcn += delta;
            if (lcn < 0) return false;
            e.lcn = lcn;
        }
        out.push_back(e);
        vcn += length;
        p += 1 + ls + os;
    }
    return true;
}

class RawStream : public Source {
public:
    RawStream(std::shared_ptr<RawVolume> v, const NtfsStream& s, uint64_t start, uint64_t length)
        : vol_(std::move(v)), stream_(s), start_(start) {
        size = length;
        created = s.created;
        modified = s.modified;
        accessed = s.accessed;
        changed = s.changed;
    }

    bool read(void* buf, DWORD n, DWORD& got) override {
        got = 0;
        if (pos_ >= size) return true;
        uint64_t left = size - pos_;
        if (n > left) n = (DWORD)left;
        if (!vol_->read_mapped(stream_, start_ + pos_, buf, n, got, gap_bytes)) return false;
        pos_ += got;
        return true;
    }

private:
    std::shared_ptr<RawVolume> vol_;
    NtfsStream stream_;
    uint64_t start_, pos_ = 0;
};

}

void ntfs_attrs(const std::vector<uint8_t>& rec, const std::function<void(uint32_t, const std::wstring&, const uint8_t*, uint32_t)>& fn) {
    for_attrs(rec, fn);
}

bool ntfs_runs(const uint8_t* a, uint32_t len, uint16_t run_off, uint64_t start_vcn, std::vector<Extent>& out) {
    return decode_runs(a, len, run_off, start_vcn, out);
}

std::shared_ptr<RawVolume> RawVolume::open(const std::wstring& device, DWORD& err) {
    HANDLE h = CreateFileW(device.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        return nullptr;
    }
    std::shared_ptr<RawVolume> v(new RawVolume());
    v->h_ = h;
    v->cache_ = (uint8_t*)VirtualAlloc(nullptr, kCacheSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!v->cache_) {
        err = GetLastError();
        return nullptr;
    }
    return v;
}

RawVolume::~RawVolume() {
    if (cache_) VirtualFree(cache_, 0, MEM_RELEASE);
    if (h_ != INVALID_HANDLE_VALUE) CloseHandle(h_);
}

bool RawVolume::fill_cache(uint64_t base, DWORD len) {
    OVERLAPPED ov{};
    ov.Offset = (DWORD)base;
    ov.OffsetHigh = (DWORD)(base >> 32);
    DWORD done = 0;
    cache_len_ = 0;
    if (!ReadFile(h_, cache_, len, &done, &ov)) return false;
    if (done == 0) {
        SetLastError(ERROR_HANDLE_EOF);
        return false;
    }
    cache_off_ = base;
    cache_len_ = done;
    return true;
}

bool RawVolume::read_at(uint64_t ofs, void* out, DWORD n, DWORD& got) {
    got = 0;
    if (!(cache_len_ && ofs >= cache_off_ && ofs < cache_off_ + cache_len_)) {
        uint64_t base = ofs - ofs % kAlign;
        if (!fill_cache(base, kCacheSize)) {
            uint64_t end = ofs + n;
            end += (kAlign - end % kAlign) % kAlign;
            uint64_t want = end - base;
            if (want > kCacheSize) want = kCacheSize;
            if (!fill_cache(base, (DWORD)want)) return false;
        }
        if (ofs >= cache_off_ + cache_len_) {
            SetLastError(ERROR_HANDLE_EOF);
            return false;
        }
    }
    uint64_t avail = cache_off_ + cache_len_ - ofs;
    got = n > avail ? (DWORD)avail : n;
    memcpy(out, cache_ + (ofs - cache_off_), got);
    return true;
}

bool RawVolume::read_boot(DWORD& err) {
    char buf[512];
    DWORD got = 0;
    if (!read_at(0, buf, sizeof(buf), got) || got != sizeof(buf)) {
        err = GetLastError();
        return false;
    }
    boot_.assign(buf, sizeof(buf));
    const uint8_t* b = (const uint8_t*)buf;
    if (memcmp(b + 3, "NTFS    ", 8) != 0) return true;
    uint32_t bps = get<uint16_t>(b + 0x0B);
    uint32_t spc = b[0x0D];
    if (spc > 0x80) spc = 1u << (256 - spc);
    int8_t cpr = (int8_t)b[0x40];
    if (bps < 512 || bps > 4096 || spc == 0) return true;
    sector_size = bps;
    cluster_size = bps * spc;
    uint64_t rec = cpr > 0 ? (uint64_t)cpr * cluster_size : (cpr > -31 ? 1ULL << -cpr : 0);
    if (rec < 512 || rec > 65536) return true;
    record_size = (uint32_t)rec;
    total_sectors = get<uint64_t>(b + 0x28);
    mft_lcn = get<uint64_t>(b + 0x30);
    serial = get<uint64_t>(b + 0x48);
    is_ntfs_ = true;
    return true;
}

bool RawVolume::fixup(std::vector<uint8_t>& rec) const {
    if (rec.size() < 0x30 || memcmp(rec.data(), "FILE", 4) != 0) return false;
    uint16_t uso = get<uint16_t>(rec.data() + 4);
    uint16_t usc = get<uint16_t>(rec.data() + 6);
    if (usc == 0 || (size_t)uso + 2ULL * usc > rec.size()) return false;
    for (uint32_t i = 1; i < usc; i++) {
        size_t p = (size_t)i * kStride - 2;
        if (p + 2 > rec.size()) break;
        rec[p] = rec[uso + 2 * i];
        rec[p + 1] = rec[uso + 2 * i + 1];
    }
    return true;
}

bool RawVolume::read_mapped(const NtfsStream& s, uint64_t ofs, void* buf, DWORD n, DWORD& got, uint64_t& gap) {
    got = 0;
    if (n == 0) return true;
    if (s.resident) {
        if (ofs >= s.data.size()) return true;
        got = (DWORD)std::min<uint64_t>(n, s.data.size() - ofs);
        memcpy(buf, s.data.data() + ofs, got);
        return true;
    }
    if (ofs >= s.init_size) {
        memset(buf, 0, n);
        got = n;
        return true;
    }
    if (ofs + n > s.init_size) n = (DWORD)(s.init_size - ofs);

    uint64_t vcn = ofs / cluster_size;
    auto it = std::upper_bound(s.extents.begin(), s.extents.end(), vcn, [](uint64_t v, const Extent& e) { return v < e.vcn; });
    const Extent* e = it == s.extents.begin() ? nullptr : &*(it - 1);
    if (!e || vcn >= e->vcn + e->length) {
        uint64_t next = it == s.extents.end() ? ~0ULL : it->vcn * cluster_size;
        if (next - ofs < n) n = (DWORD)(next - ofs);
        memset(buf, 0, n);
        got = n;
        gap += n;
        return true;
    }
    uint64_t in_run = (e->vcn + e->length) * cluster_size - ofs;
    if (in_run < n) n = (DWORD)in_run;
    if (e->lcn < 0) {
        memset(buf, 0, n);
        got = n;
        return true;
    }
    return read_at((uint64_t)e->lcn * cluster_size + (ofs - e->vcn * cluster_size), buf, n, got);
}

bool RawVolume::read_record(uint64_t entry, std::vector<uint8_t>& rec) {
    rec.resize(record_size);
    uint64_t ofs = entry * record_size;
    if (ofs + record_size > mft_.real_size) return false;
    uint32_t done = 0;
    while (done < record_size) {
        DWORD got = 0;
        uint64_t gap = 0;
        if (!read_mapped(mft_, ofs + done, rec.data() + done, record_size - done, got, gap) || got == 0 || gap) return false;
        done += got;
    }
    return fixup(rec);
}

bool RawVolume::get_stream(uint64_t entry, const std::wstring& name, NtfsStream& out, std::wstring& error) {
    std::vector<uint8_t> base;
    if (!read_record(entry, base)) {
        error = L"could not read MFT record " + std::to_wstring(entry);
        return false;
    }
    NtfsStream s;
    bool have_sizes = false;

    auto gather = [&](const std::vector<uint8_t>& rec) {
        for_attrs(rec, [&](uint32_t type, const std::wstring& n, const uint8_t* a, uint32_t len) {
            if (type != kAttrData || n != name) return;
            if (a[8] == 0) {
                uint32_t vlen = get<uint32_t>(a + 0x10);
                uint16_t voff = get<uint16_t>(a + 0x14);
                if ((size_t)voff + vlen > len) return;
                s.resident = true;
                s.data.assign(a + voff, a + voff + vlen);
                s.real_size = s.init_size = vlen;
                s.flags = get<uint16_t>(a + 0x0C);
                have_sizes = true;
                return;
            }
            if (len < 0x40) return;
            uint64_t low = get<uint64_t>(a + 0x10);
            uint16_t run_off = get<uint16_t>(a + 0x20);
            decode_runs(a, len, run_off, low, s.extents);
            if (low == 0) {
                s.real_size = get<uint64_t>(a + 0x30);
                s.init_size = get<uint64_t>(a + 0x38);
                s.flags = get<uint16_t>(a + 0x0C);
                have_sizes = true;
            }
        });
    };

    std::vector<uint64_t> refs;
    bool list_failed = false;
    for_attrs(base, [&](uint32_t type, const std::wstring&, const uint8_t* a, uint32_t len) {
        if (type == kAttrStdInfo && a[8] == 0 && len >= 0x18) {
            uint32_t vlen = get<uint32_t>(a + 0x10);
            uint16_t voff = get<uint16_t>(a + 0x14);
            if (vlen >= 0x20 && (size_t)voff + vlen <= len) {
                s.created = to_ft(get<uint64_t>(a + voff));
                s.modified = to_ft(get<uint64_t>(a + voff + 8));
                s.changed = to_ft(get<uint64_t>(a + voff + 0x10));
                s.accessed = to_ft(get<uint64_t>(a + voff + 0x18));
            }
        } else if (type == kAttrReparse && a[8] == 0 && len >= 0x18) {
            uint16_t voff = get<uint16_t>(a + 0x14);
            if ((size_t)voff + 4 <= len) s.reparse_tag = get<uint32_t>(a + voff);
        } else if (type == kAttrList) {
            std::vector<uint8_t> al;
            if (a[8] == 0) {
                uint32_t vlen = get<uint32_t>(a + 0x10);
                uint16_t voff = get<uint16_t>(a + 0x14);
                if ((size_t)voff + vlen <= len) al.assign(a + voff, a + voff + vlen);
            } else if (len >= 0x40) {
                NtfsStream ls;
                decode_runs(a, len, get<uint16_t>(a + 0x20), 0, ls.extents);
                ls.real_size = get<uint64_t>(a + 0x30);
                ls.init_size = get<uint64_t>(a + 0x38);
                al.resize((size_t)ls.real_size);
                size_t done = 0;
                while (done < al.size()) {
                    DWORD got = 0;
                    uint64_t gap = 0;
                    if (!read_mapped(ls, done, al.data() + done, (DWORD)(al.size() - done), got, gap) || got == 0) {
                        list_failed = true;
                        break;
                    }
                    done += got;
                }
            }
            size_t p = 0;
            while (p + 0x1A <= al.size()) {
                uint32_t at = get<uint32_t>(al.data() + p);
                uint16_t el = get<uint16_t>(al.data() + p + 4);
                if (el < 0x1A || p + el > al.size()) break;
                uint8_t nl = al[p + 6], no = al[p + 7];
                std::wstring an;
                if (nl && (size_t)no + 2ULL * nl <= el) an.assign((const wchar_t*)(al.data() + p + no), nl);
                uint64_t ref = get<uint64_t>(al.data() + p + 0x10) & 0xFFFFFFFFFFFFULL;
                if (at == kAttrData && an == name && ref != entry && std::find(refs.begin(), refs.end(), ref) == refs.end())
                    refs.push_back(ref);
                p += el;
            }
        }
    });

    gather(base);
    for (uint64_t r : refs) {
        std::vector<uint8_t> rec;
        if (!read_record(r, rec) || (get<uint64_t>(rec.data() + 0x20) & 0xFFFFFFFFFFFFULL) != entry) {
            s.missing_records++;
            continue;
        }
        gather(rec);
    }
    if (list_failed) s.missing_records++;
    if (!have_sizes) {
        error = L"record " + std::to_wstring(entry) + L" does not have the stream";
        return false;
    }
    std::sort(s.extents.begin(), s.extents.end(), [](const Extent& a, const Extent& b) { return a.vcn < b.vcn; });
    out = std::move(s);
    return true;
}

bool RawVolume::load_mft(std::wstring& error) {
    std::vector<uint8_t> rec(record_size);
    uint32_t done = 0;
    while (done < record_size) {
        DWORD got = 0;
        if (!read_at(mft_lcn * cluster_size + done, rec.data() + done, record_size - done, got) || got == 0) {
            error = L"could not read MFT record 0";
            return false;
        }
        done += got;
    }
    if (!fixup(rec)) {
        error = L"MFT record 0 is not valid";
        return false;
    }
    NtfsStream s;
    for_attrs(rec, [&](uint32_t type, const std::wstring& n, const uint8_t* a, uint32_t len) {
        if (type != kAttrData || !n.empty() || a[8] == 0 || len < 0x40) return;
        uint64_t low = get<uint64_t>(a + 0x10);
        decode_runs(a, len, get<uint16_t>(a + 0x20), low, s.extents);
        if (low == 0) {
            s.real_size = get<uint64_t>(a + 0x30);
            s.init_size = get<uint64_t>(a + 0x38);
            s.flags = get<uint16_t>(a + 0x0C);
        }
    });
    if (s.extents.empty() || s.real_size == 0) {
        error = L"MFT record 0 has no $DATA";
        return false;
    }
    std::sort(s.extents.begin(), s.extents.end(), [](const Extent& a, const Extent& b) { return a.vcn < b.vcn; });
    mft_ = s;

    int last_missing = -1;
    for (int pass = 0; pass < 8; pass++) {
        NtfsStream full;
        if (!get_stream(0, L"", full, error)) return false;
        mft_ = std::move(full);
        if (mft_.missing_records == 0 || mft_.missing_records == last_missing) break;
        last_missing = mft_.missing_records;
    }
    return true;
}

bool RawVolume::find_entry(const std::wstring& name, uint64_t parent, uint64_t& entry) {
    const uint32_t per_block = (kCacheSize / record_size);
    std::vector<uint8_t> block((size_t)per_block * record_size);
    for (uint64_t ofs = 0; ofs < mft_.real_size; ofs += block.size()) {
        size_t want = (size_t)std::min<uint64_t>(block.size(), mft_.real_size - ofs);
        size_t done = 0;
        while (done < want) {
            DWORD got = 0;
            uint64_t gap = 0;
            if (!read_mapped(mft_, ofs + done, block.data() + done, (DWORD)(want - done), got, gap) || got == 0) return false;
            done += got;
        }
        for (size_t k = 0; k + record_size <= want; k += record_size) {
            if (memcmp(block.data() + k, "FILE", 4) != 0) continue;
            std::vector<uint8_t> rec(block.begin() + k, block.begin() + k + record_size);
            if (!fixup(rec) || !(get<uint16_t>(rec.data() + 0x16) & 1)) continue;
            bool match = false;
            for_attrs(rec, [&](uint32_t type, const std::wstring&, const uint8_t* a, uint32_t len) {
                if (type != kAttrFileName || a[8] != 0) return;
                uint16_t voff = get<uint16_t>(a + 0x14);
                if ((size_t)voff + 0x42 > len) return;
                const uint8_t* fn = a + voff;
                size_t chars = fn[0x40];
                if ((size_t)voff + 0x42 + chars * 2 > len) return;
                if ((get<uint64_t>(fn) & 0xFFFFFFFFFFFFULL) == parent && name == std::wstring((const wchar_t*)(fn + 0x42), chars)) match = true;
            });
            if (match) {
                entry = (ofs + k) / record_size;
                return true;
            }
        }
    }
    return false;
}

std::unique_ptr<Source> RawVolume::open_stream(const NtfsStream& s, uint64_t start, uint64_t length) {
    return std::make_unique<RawStream>(shared_from_this(), s, start, length);
}

std::unique_ptr<Source> open_raw_file(const std::shared_ptr<RawVolume>& v, const std::wstring& path, DWORD& err, std::wstring& error) {
    HANDLE h = CreateFileW(long_path(path).c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        error = L"could not find its MFT entry: " + win32_message(err);
        return nullptr;
    }
    BY_HANDLE_FILE_INFORMATION info;
    BOOL ok = GetFileInformationByHandle(h, &info);
    err = GetLastError();
    CloseHandle(h);
    if (!ok) {
        error = L"could not find its MFT entry: " + win32_message(err);
        return nullptr;
    }
    err = 0;
    return open_raw_entry(v, (((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow) & 0xFFFFFFFFFFFFULL, error);
}

std::unique_ptr<Source> open_raw_entry(const std::shared_ptr<RawVolume>& v, uint64_t entry, std::wstring& error) {
    NtfsStream s;
    if (!v->get_stream(entry, L"", s, error)) return nullptr;
    if (s.flags & 0x0001) error = L"NTFS-compressed, not read raw";
    else if (s.flags & 0x4000) error = L"EFS-encrypted, not read raw";
    else if (s.reparse_tag) error = L"reparse point " + hex_str(s.reparse_tag) + L" (WOF or other), not read raw";
    else if (s.missing_records) error = std::to_wstring(s.missing_records) + L" extension records missing";
    if (!error.empty()) return nullptr;
    return v->open_stream(s, 0, s.real_size);
}

bool RawTree::load(RawVolume& v, std::wstring& error) {
    struct Link {
        uint64_t owner, parent;
        uint16_t parent_seq;
        std::wstring name;
    };
    struct Info {
        bool in_use = false, directory = false;
        uint16_t seq = 0;
        uint32_t reparse_tag = 0;
    };
    const uint64_t total = v.mft().real_size / v.record_size;
    std::vector<Info> info((size_t)total);
    std::vector<Link> links;

    const uint32_t per_block = 1024 * 1024 / v.record_size;
    std::vector<uint8_t> block((size_t)per_block * v.record_size);
    std::vector<uint8_t> rec(v.record_size);
    for (uint64_t first = 0; first < total; first += per_block) {
        size_t want = (size_t)std::min<uint64_t>(per_block, total - first) * v.record_size;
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
            if (!v.fixup(rec) || !(get<uint16_t>(rec.data() + 0x16) & 1)) continue;
            const uint64_t entry = first + k;
            const uint64_t base = get<uint64_t>(rec.data() + 0x20) & 0xFFFFFFFFFFFFULL;
            const uint64_t owner = base ? base : entry;
            if (!base) {
                info[(size_t)entry].in_use = true;
                info[(size_t)entry].directory = get<uint16_t>(rec.data() + 0x16) & 2;
                info[(size_t)entry].seq = get<uint16_t>(rec.data() + 0x10);
            }
            for_attrs(rec, [&](uint32_t type, const std::wstring&, const uint8_t* a, uint32_t len) {
                if (type == kAttrReparse && a[8] == 0 && len >= 0x18 && owner < total) {
                    uint16_t voff = get<uint16_t>(a + 0x14);
                    if ((size_t)voff + 4 <= len) info[(size_t)owner].reparse_tag = get<uint32_t>(a + voff);
                }
                if (type != kAttrFileName || a[8] != 0) return;
                uint16_t voff = get<uint16_t>(a + 0x14);
                if ((size_t)voff + 0x42 > len) return;
                const uint8_t* fn = a + voff;
                size_t chars = fn[0x40];
                if (fn[0x41] == 2 || (size_t)voff + 0x42 + chars * 2 > len) return;
                const uint64_t parent_ref = get<uint64_t>(fn);
                links.push_back({owner, parent_ref & 0xFFFFFFFFFFFFULL, (uint16_t)(parent_ref >> 48), std::wstring((const wchar_t*)(fn + 0x42), chars)});
            });
        }
    }

    children_.assign((size_t)total, {});
    for (auto& l : links) {
        if (l.owner >= total || l.parent >= total || !info[(size_t)l.owner].in_use) continue;
        const Info& parent = info[(size_t)l.parent];
        if (!parent.in_use || !parent.directory || parent.seq != l.parent_seq || l.owner == l.parent) continue;
        RawEntry e;
        e.name = std::move(l.name);
        e.entry = l.owner;
        e.directory = info[(size_t)l.owner].directory;
        e.reparse_tag = info[(size_t)l.owner].reparse_tag;
        children_[(size_t)l.parent].push_back(std::move(e));
    }
    return true;
}

const std::vector<RawEntry>* RawTree::children(uint64_t entry) const {
    if (entry >= children_.size() || children_[(size_t)entry].empty()) return nullptr;
    return &children_[(size_t)entry];
}

bool RawTree::find(const std::wstring& path, RawEntry& out) const {
    RawEntry cur;
    cur.entry = 5;
    cur.directory = true;
    size_t p = 0;
    while (p < path.size()) {
        size_t end = path.find(L'\\', p);
        if (end == std::wstring::npos) end = path.size();
        if (end > p) {
            const std::wstring part = path.substr(p, end - p);
            const auto* kids = children(cur.entry);
            bool found = false;
            if (kids) {
                for (const auto& k : *kids) {
                    if (_wcsicmp(k.name.c_str(), part.c_str()) == 0) {
                        cur = k;
                        found = true;
                        break;
                    }
                }
            }
            if (!found) return false;
        }
        p = end + 1;
    }
    out = cur;
    return true;
}

UsnInfo RawVolume::query_usn() {
    UsnInfo u;
    USN_JOURNAL_DATA_V0 d{};
    DWORD n = 0;
    if (!DeviceIoControl(h_, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &d, sizeof(d), &n, nullptr)) {
        u.error = GetLastError();
        return u;
    }
    u.ok = true;
    u.journal_id = d.UsnJournalID;
    u.first = d.FirstUsn;
    u.next = d.NextUsn;
    u.lowest = d.LowestValidUsn;
    u.max = d.MaxUsn;
    u.max_size = d.MaximumSize;
    u.delta = d.AllocationDelta;
    return u;
}

bool bitlocker_value(const std::wstring& letter, long& value) {
    std::wstring root = letter + L":\\";
    PROPERTYKEY key;
    if (FAILED(PSGetPropertyKeyFromName(L"System.Volume.BitLockerProtection", &key))) return false;
    IPropertyStore* store = nullptr;
    if (FAILED(SHGetPropertyStoreFromParsingName(root.c_str(), nullptr, GPS_DEFAULT, IID_PPV_ARGS(&store)))) return false;
    PROPVARIANT pv;
    PropVariantInit(&pv);
    bool ok = false;
    if (SUCCEEDED(store->GetValue(key, &pv))) {
        if (pv.vt == VT_I4) {
            value = pv.lVal;
            ok = true;
        } else if (pv.vt == VT_UI4) {
            value = (long)pv.ulVal;
            ok = true;
        }
    }
    PropVariantClear(&pv);
    store->Release();
    return ok;
}
