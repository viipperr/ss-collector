#include "i30.h"
#include "json.h"
#include "log.h"
#include <algorithm>
#include <cstring>
#include <shlobj.h>

namespace {

const uint32_t kAttrList = 0x20, kIndexRoot = 0x90, kIndexAlloc = 0xA0, kBitmap = 0xB0, kReparse = 0xC0;
const uint64_t kRefMask = 0xFFFFFFFFFFFFULL;

template <typename T>
T get(const uint8_t* p) {
    T v;
    memcpy(&v, p, sizeof(T));
    return v;
}

struct Carpeta {
    std::wstring path;
    std::wstring id;
};

struct Indice {
    uint64_t entry = 0;
    uint16_t seq = 0;
    uint32_t reparse_tag = 0;
    std::vector<uint64_t> records;
    std::string records_raw;
    bool attribute_list = false;
    int missing_records = 0;
    bool root = false, root_large = false;
    uint32_t block_size = 0;
    int8_t clusters_per_block = 0;
    bool alloc = false, alloc_sizes = false;
    std::vector<Extent> runs;
    uint64_t alloc_size = 0, data_size = 0, init_size = 0;
    bool bitmap = false, bitmap_resident = false;
    std::string bitmap_data;
    std::vector<Extent> bitmap_runs;
    uint64_t bitmap_size = 0, bitmap_init = 0;
};

bool read_raw_record(RawVolume& v, uint64_t entry, std::vector<uint8_t>& raw) {
    raw.assign(v.record_size, 0);
    const uint64_t ofs = entry * v.record_size;
    if (ofs + v.record_size > v.mft().real_size) return false;
    uint32_t done = 0;
    while (done < v.record_size) {
        DWORD got = 0;
        uint64_t gap = 0;
        if (!v.read_mapped(v.mft(), ofs + done, raw.data() + done, v.record_size - done, got, gap) || got == 0 || gap) return false;
        done += got;
    }
    return true;
}

bool read_content(RawVolume& v, std::vector<Extent> runs, uint64_t size, uint64_t init, std::string& out) {
    NtfsStream s;
    std::sort(runs.begin(), runs.end(), [](const Extent& a, const Extent& b) { return a.vcn < b.vcn; });
    s.extents = std::move(runs);
    s.real_size = size;
    s.init_size = init;
    out.assign((size_t)size, '\0');
    size_t done = 0;
    while (done < out.size()) {
        DWORD got = 0;
        uint64_t gap = 0;
        if (!v.read_mapped(s, done, out.data() + done, (DWORD)(out.size() - done), got, gap) || got == 0) return false;
        done += got;
    }
    return true;
}

bool read_index(RawVolume& v, uint64_t entry, Indice& ix, std::wstring& error) {
    const std::wstring rec_name = L"MFT record " + std::to_wstring(entry);
    std::vector<uint8_t> raw;
    if (!read_raw_record(v, entry, raw)) {
        error = L"could not read " + rec_name;
        return false;
    }
    std::vector<uint8_t> base = raw;
    if (!v.fixup(base)) {
        error = rec_name + L" has no FILE signature";
        return false;
    }
    const uint16_t flags = get<uint16_t>(base.data() + 0x16);
    if (!(flags & 1)) {
        error = rec_name + L" is not in use";
        return false;
    }
    if (!(flags & 2)) {
        error = rec_name + L" is not a folder";
        return false;
    }
    ix.entry = entry;
    ix.seq = get<uint16_t>(base.data() + 0x10);
    ix.records.push_back(entry);
    ix.records_raw.append((const char*)raw.data(), raw.size());

    auto gather = [&](const std::vector<uint8_t>& rec) {
        ntfs_attrs(rec, [&](uint32_t type, const std::wstring& name, const uint8_t* a, uint32_t len) {
            if (type == kReparse && a[8] == 0 && len >= 0x18) {
                const uint16_t voff = get<uint16_t>(a + 0x14);
                if ((size_t)voff + 4 <= len) ix.reparse_tag = get<uint32_t>(a + voff);
                return;
            }
            if (name != L"$I30") return;
            if (type == kIndexRoot && a[8] == 0 && len >= 0x18) {
                const uint32_t vlen = get<uint32_t>(a + 0x10);
                const uint16_t voff = get<uint16_t>(a + 0x14);
                if (vlen < 0x20 || (size_t)voff + vlen > len) return;
                const uint8_t* r = a + voff;
                ix.root = true;
                ix.block_size = get<uint32_t>(r + 0x08);
                ix.clusters_per_block = (int8_t)r[0x0C];
                ix.root_large = r[0x1C] & 1;
            } else if (type == kIndexAlloc && a[8] == 1 && len >= 0x40) {
                const uint64_t low = get<uint64_t>(a + 0x10);
                ntfs_runs(a, len, get<uint16_t>(a + 0x20), low, ix.runs);
                ix.alloc = true;
                if (low == 0) {
                    ix.alloc_size = get<uint64_t>(a + 0x28);
                    ix.data_size = get<uint64_t>(a + 0x30);
                    ix.init_size = get<uint64_t>(a + 0x38);
                    ix.alloc_sizes = true;
                }
            } else if (type == kBitmap) {
                if (a[8] == 0 && len >= 0x18) {
                    const uint32_t vlen = get<uint32_t>(a + 0x10);
                    const uint16_t voff = get<uint16_t>(a + 0x14);
                    if ((size_t)voff + vlen > len) return;
                    ix.bitmap = ix.bitmap_resident = true;
                    ix.bitmap_data.assign((const char*)a + voff, vlen);
                    ix.bitmap_size = ix.bitmap_init = vlen;
                } else if (a[8] == 1 && len >= 0x40) {
                    const uint64_t low = get<uint64_t>(a + 0x10);
                    ntfs_runs(a, len, get<uint16_t>(a + 0x20), low, ix.bitmap_runs);
                    ix.bitmap = true;
                    if (low == 0) {
                        ix.bitmap_size = get<uint64_t>(a + 0x30);
                        ix.bitmap_init = get<uint64_t>(a + 0x38);
                    }
                }
            }
        });
    };

    std::vector<uint64_t> refs;
    ntfs_attrs(base, [&](uint32_t type, const std::wstring&, const uint8_t* a, uint32_t len) {
        if (type != kAttrList) return;
        ix.attribute_list = true;
        std::string al;
        if (a[8] == 0 && len >= 0x18) {
            const uint32_t vlen = get<uint32_t>(a + 0x10);
            const uint16_t voff = get<uint16_t>(a + 0x14);
            if ((size_t)voff + vlen <= len) al.assign((const char*)a + voff, vlen);
        } else if (a[8] == 1 && len >= 0x40) {
            std::vector<Extent> runs;
            ntfs_runs(a, len, get<uint16_t>(a + 0x20), 0, runs);
            if (!read_content(v, runs, get<uint64_t>(a + 0x30), get<uint64_t>(a + 0x38), al)) ix.missing_records++;
        }
        const uint8_t* p0 = (const uint8_t*)al.data();
        size_t p = 0;
        while (p + 0x1A <= al.size()) {
            const uint32_t at = get<uint32_t>(p0 + p);
            const uint16_t el = get<uint16_t>(p0 + p + 4);
            if (el < 0x1A || p + el > al.size()) break;
            const uint8_t nl = p0[p + 6], no = p0[p + 7];
            std::wstring an;
            if (nl && (size_t)no + 2ULL * nl <= el) an.assign((const wchar_t*)(p0 + p + no), nl);
            const uint64_t ref = get<uint64_t>(p0 + p + 0x10) & kRefMask;
            if ((at == kIndexRoot || at == kIndexAlloc || at == kBitmap) && an == L"$I30" && ref != entry &&
                std::find(refs.begin(), refs.end(), ref) == refs.end())
                refs.push_back(ref);
            p += el;
        }
    });

    gather(base);
    for (uint64_t r : refs) {
        std::vector<uint8_t> ext_raw;
        if (!read_raw_record(v, r, ext_raw)) {
            ix.missing_records++;
            continue;
        }
        std::vector<uint8_t> ext = ext_raw;
        if (!v.fixup(ext) || (get<uint64_t>(ext.data() + 0x20) & kRefMask) != entry) {
            ix.missing_records++;
            continue;
        }
        ix.records.push_back(r);
        ix.records_raw.append((const char*)ext_raw.data(), ext_raw.size());
        gather(ext);
    }
    auto by_vcn = [](const Extent& a, const Extent& b) { return a.vcn < b.vcn; };
    std::sort(ix.runs.begin(), ix.runs.end(), by_vcn);
    std::sort(ix.bitmap_runs.begin(), ix.bitmap_runs.end(), by_vcn);
    if (!ix.root) {
        error = rec_name + L" has no $INDEX_ROOT:$I30";
        return false;
    }
    return true;
}

struct Copia {
    std::string data;
    uint64_t sparse = 0;
    uint64_t unmapped = 0;
    DWORD error = 0;
};

void copy_clusters(RawVolume& v, const std::vector<Extent>& runs, uint64_t clusters, Copia& out) {
    const uint64_t cs = v.cluster_size;
    out.data.reserve((size_t)(clusters * cs));
    uint64_t vcn = 0;
    auto zeros = [&](uint64_t n, uint64_t& counter) {
        out.data.append((size_t)(n * cs), '\0');
        counter += n * cs;
        vcn += n;
    };
    for (const auto& e : runs) {
        if (vcn >= clusters) break;
        if (e.vcn < vcn) continue;
        if (e.vcn > vcn) zeros(std::min(e.vcn, clusters) - vcn, out.unmapped);
        if (vcn >= clusters) break;
        const uint64_t n = std::min(e.length, clusters - vcn);
        if (e.lcn < 0) {
            zeros(n, out.sparse);
            continue;
        }
        uint64_t ofs = (uint64_t)e.lcn * cs, left = n * cs;
        while (left) {
            const DWORD want = (DWORD)std::min<uint64_t>(left, 1u << 20);
            const size_t at = out.data.size();
            out.data.resize(at + want);
            DWORD got = 0;
            if (!v.read_at(ofs, out.data.data() + at, want, got) || got == 0) {
                out.error = GetLastError() ? GetLastError() : ERROR_READ_FAULT;
                out.data.resize(at);
                return;
            }
            out.data.resize(at + got);
            ofs += got;
            left -= got;
        }
        vcn += n;
    }
    if (vcn < clusters) zeros(clusters - vcn, out.unmapped);
}

FILETIME to_ft(const LARGE_INTEGER& v) {
    FILETIME ft;
    ft.dwLowDateTime = v.LowPart;
    ft.dwHighDateTime = (DWORD)v.HighPart;
    return ft;
}

DWORD list_api(const std::wstring& dir, Json& j, size_t& count) {
    HANDLE h = CreateFileW(long_path(dir).c_str(), FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    std::vector<uint64_t> buf(64 * 1024 / sizeof(uint64_t));
    FILE_INFO_BY_HANDLE_CLASS cls = FileIdBothDirectoryRestartInfo;
    DWORD err = 0;
    for (;;) {
        if (!GetFileInformationByHandleEx(h, cls, buf.data(), (DWORD)(buf.size() * sizeof(uint64_t)))) {
            err = GetLastError();
            break;
        }
        cls = FileIdBothDirectoryInfo;
        const uint8_t* p = (const uint8_t*)buf.data();
        for (;;) {
            const auto* e = (const FILE_ID_BOTH_DIR_INFO*)p;
            std::wstring name(e->FileName, e->FileNameLength / sizeof(wchar_t));
            if (name != L"." && name != L"..") {
                const uint64_t id = (uint64_t)e->FileId.QuadPart;
                j.begin_obj();
                j.str("name", name);
                if (e->ShortNameLength) j.str("short_name", std::wstring(e->ShortName, e->ShortNameLength / sizeof(wchar_t)));
                else j.null("short_name");
                j.num("record", id & kRefMask);
                j.num("sequence", id >> 48);
                j.num("attributes", e->FileAttributes);
                j.num("size", (uint64_t)e->EndOfFile.QuadPart);
                j.num("allocated_size", (uint64_t)e->AllocationSize.QuadPart);
                j.time("created", to_ft(e->CreationTime));
                j.time("modified", to_ft(e->LastWriteTime));
                j.time("accessed", to_ft(e->LastAccessTime));
                j.time("changed", to_ft(e->ChangeTime));
                j.end_obj();
                count++;
            }
            if (!e->NextEntryOffset) break;
            p += e->NextEntryOffset;
        }
    }
    CloseHandle(h);
    return err == ERROR_NO_MORE_FILES ? 0 : err;
}

std::vector<Carpeta> folders(const Collect& c) {
    std::wstring win;
    if (c.offline) {
        win = c.system_root + L"\\Windows";
    } else {
        wchar_t buf[MAX_PATH];
        GetSystemWindowsDirectoryW(buf, MAX_PATH);
        win = buf;
    }
    std::vector<Carpeta> out;
    for (const auto& p : c.manifest.profiles) out.push_back({p.path + L"\\AppData\\Local\\Temp", L"Temp_" + p.zip_name});
    out.push_back({win + L"\\Temp", L"Windows_Temp"});
    out.push_back({win + L"\\Prefetch", L"Windows_Prefetch"});
    auto add = [&](const std::wstring& path, const std::wstring& id) {
        for (const auto& o : out)
            if (_wcsicmp(o.path.c_str(), path.c_str()) == 0) return;
        out.push_back({path, id});
    };
    for (const auto& p : c.manifest.profiles) {
        add(p.path + L"\\Desktop", L"Desktop_" + p.zip_name);
        add(p.path + L"\\Downloads", L"Downloads_" + p.zip_name);
        if (c.offline || p.sid.empty()) continue;
        const std::wstring key = p.sid + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders";
        const std::pair<const wchar_t*, const wchar_t*> shell[] = {{L"Desktop", L"Desktop_"}, {L"{374DE290-123F-4565-9164-39C4925E467B}", L"Downloads_"}};
        for (const auto& [value, id] : shell) {
            wchar_t buf[MAX_PATH];
            DWORD size = sizeof(buf);
            if (RegGetValueW(HKEY_USERS, key.c_str(), value, RRF_RT_REG_SZ, nullptr, buf, &size) == ERROR_SUCCESS && buf[0])
                add(buf, id + p.zip_name + L"_shell");
        }
    }
    std::wstring pf = c.system_root + L"\\Program Files", pf86 = c.system_root + L"\\Program Files (x86)";
    if (!c.offline) {
        PWSTR k = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64, 0, nullptr, &k))) pf = k;
        CoTaskMemFree(k);
        k = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFilesX86, 0, nullptr, &k))) pf86 = k;
        CoTaskMemFree(k);
    }
    add(pf, L"Program_Files");
    add(pf86, L"Program_Files_x86");
    return out;
}

NtfsVolume* volume_of(Collect& c, const std::wstring& path) {
    if (c.offline) return &(*c.volumes)[0];
    if (path.size() < 2 || path[1] != L':') return nullptr;
    for (auto& v : *c.volumes)
        if (!v.letter.empty() && towupper(v.letter[0]) == towupper(path[0])) return &v;
    return nullptr;
}

DWORD find_folder(const Collect& c, const std::wstring& path, uint64_t& ref, bool& from_api) {
    if (c.offline) {
        RawEntry e;
        if (!c.offline->find(path.substr(c.system_root.size()), e) || !e.directory) return ERROR_PATH_NOT_FOUND;
        ref = e.entry;
        from_api = false;
        return 0;
    }
    HANDLE h = CreateFileW(long_path(path).c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    BY_HANDLE_FILE_INFORMATION info;
    const BOOL ok = GetFileInformationByHandle(h, &info);
    const DWORD err = ok ? 0 : GetLastError();
    CloseHandle(h);
    if (!ok) return err;
    if (!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return ERROR_DIRECTORY;
    ref = ((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow;
    from_api = true;
    return 0;
}

void push_record(Collect& c, const std::wstring& source, const wchar_t* status, DWORD err, const std::wstring& message) {
    FileRecord r;
    r.source = source;
    r.method = L"raw";
    r.status = status;
    r.win32_error = err;
    r.message = message;
    if (!message.empty()) log_warn(source + L": " + message);
    c.manifest.files.push_back(r);
}

void mark_partial(Collect& c, DWORD err, const std::wstring& message) {
    FileRecord& r = c.manifest.files.back();
    if (r.status != L"ok") return;
    r.status = L"partial";
    r.win32_error = err;
    r.message = message;
    log_warn(r.source + L": " + message);
}

void write_runs(Json& j, const std::vector<Extent>& runs) {
    j.begin_arr("runs");
    for (const auto& e : runs) {
        j.begin_obj();
        j.num("vcn", e.vcn);
        if (e.lcn < 0) j.null("lcn");
        else j.num("lcn", (uint64_t)e.lcn);
        j.num("length", e.length);
        j.end_obj();
    }
    j.end_arr();
}

}

void collect_i30(Collect& c) {
    if (c.in_shadow) return;
    const size_t first = c.manifest.files.size();
    log_info(L"$I30 indexes");
    for (const auto& f : folders(c)) {
        const std::wstring source = f.path + L":$I30";
        NtfsVolume* v = volume_of(c, f.path);
        if (!v) {
            if (!c.medir) push_record(c, source, L"error", 0, L"Not on a collected NTFS volume");
            continue;
        }
        const std::wstring prefix = v->zip_dir + L"/i30/" + f.id;
        uint64_t ref = 0;
        bool from_api = false;
        DWORD err = find_folder(c, f.path, ref, from_api);
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            if (!c.medir) push_record(c, source, L"missing", err, L"");
            continue;
        }
        if (err) {
            if (!c.medir) push_record(c, source, L"error", err, L"Could not find its MFT record: " + win32_message(err));
            continue;
        }
        RawVolume& raw = *v->raw;
        const uint64_t entry = ref & kRefMask;
        const FILETIME raw_time = now_ft();
        Indice ix;
        std::wstring error;
        if (!read_index(raw, entry, ix, error)) {
            if (!c.medir) push_record(c, source, L"error", 0, error);
            continue;
        }
        const uint64_t cs = raw.cluster_size;
        uint64_t clusters = 0;
        if (ix.alloc) clusters = ix.alloc_sizes ? (ix.alloc_size + cs - 1) / cs : (ix.runs.empty() ? 0 : ix.runs.back().vcn + ix.runs.back().length);
        if (c.medir) {
            c.medir->sumar(clusters * cs);
            c.medir->sumar(ix.records_raw.size());
            c.medir->sumar(ix.bitmap_size);
            c.medir->sumar(clusters * cs * 4 + 16384);
            continue;
        }

        const std::wstring records_zip = prefix + L"_records.bin";
        collect_memory(c, source + L" MFT records", records_zip, ix.records_raw, L"raw");

        Copia copia;
        uint64_t blocks = 0, not_indx = 0;
        const std::wstring indx_zip = prefix + L"_INDX.bin";
        if (ix.alloc) {
            copy_clusters(raw, ix.runs, clusters, copia);
            collect_memory(c, f.path + L":$I30:$INDEX_ALLOCATION", indx_zip, copia.data, L"raw");
            if (copia.error) mark_partial(c, copia.error, L"Read error after " + std::to_wstring(copia.data.size()) + L" bytes: " + win32_message(copia.error));
            if (ix.block_size)
                for (size_t o = 0; o + ix.block_size <= copia.data.size(); o += ix.block_size) {
                    blocks++;
                    not_indx += memcmp(copia.data.data() + o, "INDX", 4) != 0;
                }
        }

        std::string bitmap;
        const std::wstring bitmap_zip = prefix + L"_bitmap.bin";
        if (ix.bitmap) {
            bool ok = true;
            if (ix.bitmap_resident) bitmap = ix.bitmap_data;
            else ok = read_content(raw, ix.bitmap_runs, ix.bitmap_size, ix.bitmap_init, bitmap);
            collect_memory(c, f.path + L":$I30:$BITMAP", bitmap_zip, bitmap, L"raw");
            if (!ok) mark_partial(c, GetLastError(), L"Could not read the whole $BITMAP");
        }

        const std::wstring api_zip = prefix + L"_api.json";
        size_t api_entries = 0;
        DWORD api_err = 0;
        FILETIME api_time{};
        if (!c.offline) {
            Json a;
            a.begin_obj();
            a.str("path", f.path);
            api_time = now_ft();
            a.time("listed_utc", api_time);
            a.begin_arr("entries");
            api_err = list_api(f.path, a, api_entries);
            a.end_arr();
            if (api_err) {
                a.num("win32_error", api_err);
                a.str("error", win32_message(api_err));
            }
            a.end_obj();
            collect_memory(c, L"api:" + f.path, api_zip, a.text());
            if (api_err) mark_partial(c, api_err, L"Listing interrupted: " + win32_message(api_err));
        }

        Json j;
        j.begin_obj();
        j.str("path", f.path);
        j.str("volume", v->display);
        j.num("record", ix.entry);
        j.num("sequence", ix.seq);
        if (from_api) {
            j.num("api_record", ref & kRefMask);
            j.num("api_sequence", ref >> 48);
            j.boolean("sequence_matches_api", (ref >> 48) == ix.seq);
        } else {
            j.null("api_record");
            j.null("api_sequence");
            j.null("sequence_matches_api");
        }
        j.time("raw_read_utc", raw_time);
        j.num("cluster_size", cs);
        j.num("record_size", raw.record_size);
        j.num("index_block_size", ix.block_size);
        j.inum("clusters_per_index_block", ix.clusters_per_block);
        j.boolean("index_root_has_subnodes", ix.root_large);
        if (ix.reparse_tag) j.str("reparse_tag", hex_str(ix.reparse_tag));
        else j.null("reparse_tag");
        j.boolean("attribute_list", ix.attribute_list);
        j.begin_arr("records");
        for (uint64_t r : ix.records) j.num(nullptr, r);
        j.end_arr();
        j.num("missing_extension_records", (uint64_t)ix.missing_records);
        j.str("records_file", records_zip);
        j.boolean("index_in_mft_only", !ix.alloc);
        if (ix.alloc) {
            j.begin_obj("index_allocation");
            if (ix.alloc_sizes) {
                j.num("allocated_size", ix.alloc_size);
                j.num("data_size", ix.data_size);
                j.num("initialized_size", ix.init_size);
            } else {
                j.null("allocated_size");
                j.null("data_size");
                j.null("initialized_size");
            }
            write_runs(j, ix.runs);
            j.num("bytes_copied", copia.data.size());
            j.num("sparse_bytes", copia.sparse);
            j.num("unmapped_bytes", copia.unmapped);
            if (copia.error) j.str("error", win32_message(copia.error));
            else j.null("error");
            j.num("blocks", blocks);
            j.num("blocks_not_indx", not_indx);
            j.str("file", indx_zip);
            j.end_obj();
        } else {
            j.null("index_allocation");
        }
        if (ix.bitmap) {
            j.begin_obj("bitmap");
            j.boolean("resident", ix.bitmap_resident);
            j.num("size", ix.bitmap_size);
            if (!ix.bitmap_resident) write_runs(j, ix.bitmap_runs);
            j.num("bytes_copied", bitmap.size());
            j.str("file", bitmap_zip);
            j.end_obj();
        } else {
            j.null("bitmap");
        }
        if (c.offline) {
            j.null("api_listing");
        } else {
            j.begin_obj("api_listing");
            j.time("listed_utc", api_time);
            j.num("entries", api_entries);
            if (api_err) j.str("error", win32_message(api_err));
            else j.null("error");
            j.str("file", api_zip);
            j.end_obj();
        }
        j.end_obj();
        collect_memory(c, source + L" info", prefix + L".json", j.text());

        log_info(L"  " + f.path + L" - record " + std::to_wstring(ix.entry) + L", " +
                 (ix.alloc ? std::to_wstring(copia.data.size()) + L" bytes, " + std::to_wstring(blocks) + L" blocks (" + std::to_wstring(not_indx) + L" not INDX)"
                           : std::wstring(L"index only in the MFT")) +
                 (c.offline ? L"" : L", API " + std::to_wstring(api_entries) + L" entries"));
    }
    report_step(c, L"$I30 indexes", first);
}
