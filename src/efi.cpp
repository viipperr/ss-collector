#include "efi.h"
#include "json.h"
#include "log.h"
#include <winioctl.h>
#include <objbase.h>
#include <algorithm>
#include <cstring>
#include <cwctype>

namespace {

const GUID kEspType = {0xC12A7328, 0xF81F, 0x11D2, {0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B}};

template <typename T>
T get(const uint8_t* p) {
    T v;
    memcpy(&v, p, sizeof(T));
    return v;
}

std::wstring guid_str(const GUID& g) {
    wchar_t b[64] = L"";
    StringFromGUID2(g, b, 64);
    return b;
}

std::wstring trimmed(const std::string& s) {
    size_t n = s.size();
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\0')) n--;
    return widen_acp(s.substr(0, n).c_str());
}

struct Particion {
    DWORD disk = 0, number = 0;
    uint64_t offset = 0, size = 0, attributes = 0;
    GUID id{};
    std::wstring name;
    size_t esp_count = 0;
};

DWORD system_disk(const std::wstring& root, DWORD& disk) {
    HANDLE h = CreateFileW((L"\\\\.\\" + root).c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    std::vector<uint8_t> buf(sizeof(VOLUME_DISK_EXTENTS) + 32 * sizeof(DISK_EXTENT));
    DWORD n = 0;
    const BOOL ok = DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0, buf.data(), (DWORD)buf.size(), &n, nullptr);
    const DWORD err = ok ? 0 : GetLastError();
    CloseHandle(h);
    if (err) return err;
    const auto* ext = (const VOLUME_DISK_EXTENTS*)buf.data();
    if (ext->NumberOfDiskExtents == 0) return ERROR_NOT_FOUND;
    disk = ext->Extents[0].DiskNumber;
    return 0;
}

DWORD find_esp(DWORD disk, Particion& p, std::wstring& style) {
    HANDLE h = CreateFileW((L"\\\\.\\PhysicalDrive" + std::to_wstring(disk)).c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    std::vector<uint8_t> buf(64 * 1024);
    DWORD n = 0, err = 0;
    while (!DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, nullptr, 0, buf.data(), (DWORD)buf.size(), &n, nullptr)) {
        err = GetLastError();
        if (err != ERROR_INSUFFICIENT_BUFFER || buf.size() >= (16u << 20)) break;
        buf.resize(buf.size() * 2);
        err = 0;
    }
    CloseHandle(h);
    if (err) return err;
    const auto* l = (const DRIVE_LAYOUT_INFORMATION_EX*)buf.data();
    style = l->PartitionStyle == PARTITION_STYLE_GPT ? L"GPT" : l->PartitionStyle == PARTITION_STYLE_MBR ? L"MBR" : L"RAW";
    for (DWORD i = 0; i < l->PartitionCount; i++) {
        const PARTITION_INFORMATION_EX& pi = l->PartitionEntry[i];
        if (pi.PartitionStyle != PARTITION_STYLE_GPT || !IsEqualGUID(pi.Gpt.PartitionType, kEspType)) continue;
        if (p.esp_count++ == 0) {
            p.disk = disk;
            p.number = pi.PartitionNumber;
            p.offset = (uint64_t)pi.StartingOffset.QuadPart;
            p.size = (uint64_t)pi.PartitionLength.QuadPart;
            p.id = pi.Gpt.PartitionId;
            p.attributes = pi.Gpt.Attributes;
            p.name.assign(pi.Gpt.Name, wcsnlen(pi.Gpt.Name, ARRAYSIZE(pi.Gpt.Name)));
        }
    }
    return p.esp_count ? 0 : ERROR_NOT_FOUND;
}

class Fat {
public:
    Fat(RawVolume& v, uint64_t base) : v_(v), base_(base) {}

    bool open(std::wstring& error) {
        uint8_t b[512];
        if (!read(0, b, sizeof(b))) {
            error = L"could not read its boot sector: " + win32_message(last_error);
            return false;
        }
        oem.assign((const char*)b + 3, 8);
        fs_type.assign((const char*)b + 0x52, 8);
        label.assign((const char*)b + 0x47, 11);
        bps = get<uint16_t>(b + 0x0B);
        spc = b[0x0D];
        reserved = get<uint16_t>(b + 0x0E);
        fats = b[0x10];
        const uint16_t root_entries = get<uint16_t>(b + 0x11), total16 = get<uint16_t>(b + 0x13), fat16 = get<uint16_t>(b + 0x16);
        fat_sectors = get<uint32_t>(b + 0x24);
        total_sectors = total16 ? total16 : get<uint32_t>(b + 0x20);
        root = get<uint32_t>(b + 0x2C);
        serial = get<uint32_t>(b + 0x43);
        const bool bps_ok = bps == 512 || bps == 1024 || bps == 2048 || bps == 4096;
        const bool spc_ok = spc && !(spc & (spc - 1));
        if (get<uint16_t>(b + 510) != 0xAA55 || !bps_ok || !spc_ok || fat16 || root_entries || !fat_sectors || !fats || !reserved) {
            error = L"not FAT32 (boot sector: \"" + trimmed(oem) + L"\", \"" + trimmed(fs_type) + L"\")";
            return false;
        }
        cluster = bps * spc;
        const uint64_t meta = reserved + (uint64_t)fats * fat_sectors;
        if (total_sectors <= meta) {
            error = L"the FAT32 sizes do not fit in the partition";
            return false;
        }
        data_start = meta * bps;
        clusters = (uint32_t)((total_sectors - meta) / spc);
        const uint64_t fat_bytes = std::min<uint64_t>((uint64_t)fat_sectors * bps, ((uint64_t)clusters + 2) * 4);
        table_.resize((size_t)(fat_bytes / 4));
        if (!read((uint64_t)reserved * bps, table_.data(), table_.size() * 4)) {
            error = L"could not read the FAT: " + win32_message(last_error);
            return false;
        }
        return true;
    }

    bool read(uint64_t ofs, void* out, size_t n) {
        uint8_t* p = (uint8_t*)out;
        while (n) {
            DWORD got = 0;
            const DWORD want = (DWORD)std::min<size_t>(n, 1u << 20);
            if (!v_.read_at(base_ + ofs, p, want, got) || got == 0) {
                last_error = GetLastError() ? GetLastError() : ERROR_READ_FAULT;
                return false;
            }
            p += got;
            ofs += got;
            n -= got;
        }
        return true;
    }

    std::vector<uint32_t> chain(uint32_t n, size_t limit, bool& broken) const {
        std::vector<uint32_t> out;
        broken = false;
        for (;;) {
            if (n < 2 || (uint64_t)n >= (uint64_t)clusters + 2 || n >= table_.size() || out.size() >= clusters) {
                broken = true;
                break;
            }
            out.push_back(n);
            if (limit && out.size() >= limit) break;
            const uint32_t next = table_[n] & 0x0FFFFFFF;
            if (next >= 0x0FFFFFF8) break;
            if (next == 0 || next == 0x0FFFFFF7) {
                broken = true;
                break;
            }
            n = next;
        }
        return out;
    }

    bool read_chain(const std::vector<uint32_t>& ch, uint64_t size, std::string& out) {
        const uint64_t want = std::min<uint64_t>(size, (uint64_t)ch.size() * cluster);
        out.assign((size_t)want, '\0');
        uint64_t done = 0;
        size_t i = 0;
        while (done < want) {
            size_t j = i + 1;
            while (j < ch.size() && ch[j] == ch[j - 1] + 1) j++;
            const uint64_t bytes = std::min<uint64_t>((uint64_t)(j - i) * cluster, want - done);
            if (!read(data_start + (uint64_t)(ch[i] - 2) * cluster, out.data() + done, (size_t)bytes)) {
                out.resize((size_t)done);
                return false;
            }
            done += bytes;
            i = j;
        }
        return true;
    }

    uint32_t bps = 0, spc = 0, cluster = 0, reserved = 0, fats = 0, fat_sectors = 0, root = 0, serial = 0, clusters = 0;
    uint64_t total_sectors = 0, data_start = 0;
    std::string oem, fs_type, label;
    DWORD last_error = 0;

private:
    RawVolume& v_;
    uint64_t base_;
    std::vector<uint32_t> table_;
};

struct Item {
    std::wstring path, parent, short_name, long_fragments;
    bool dir = false, broken = false;
    uint8_t attr = 0, ctenth = 0;
    uint16_t ctime = 0, cdate = 0, adate = 0, mtime = 0, mdate = 0;
    uint32_t size = 0, first_cluster = 0;
    size_t clusters = 0;
    std::wstring sha256, zip_path, status;
};

std::wstring oem_wide(const uint8_t* s, int n) {
    if (n <= 0) return {};
    wchar_t buf[16];
    const int m = MultiByteToWideChar(CP_OEMCP, 0, (const char*)s, n, buf, ARRAYSIZE(buf));
    return std::wstring(buf, m > 0 ? m : 0);
}

std::wstring short_name(const uint8_t* e, bool deleted) {
    uint8_t base[8], ext[3];
    memcpy(base, e, 8);
    memcpy(ext, e + 8, 3);
    if (base[0] == 0x05) base[0] = 0xE5;
    int bl = 8, el = 3;
    while (bl && base[bl - 1] == ' ') bl--;
    while (el && ext[el - 1] == ' ') el--;
    std::wstring b = oem_wide(base, bl), x = oem_wide(ext, el);
    if (e[12] & 0x08) std::transform(b.begin(), b.end(), b.begin(), [](wchar_t ch) { return (wchar_t)towlower(ch); });
    if (e[12] & 0x10) std::transform(x.begin(), x.end(), x.begin(), [](wchar_t ch) { return (wchar_t)towlower(ch); });
    if (deleted && !b.empty()) b[0] = L'?';
    return x.empty() ? b : b + L"." + x;
}

std::wstring lfn_part(const uint8_t* e) {
    static const int offs[] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
    std::wstring s;
    for (int o : offs) {
        const wchar_t ch = get<uint16_t>(e + o);
        if (ch == 0 || ch == 0xFFFF) break;
        s += ch;
    }
    return s;
}

uint8_t sfn_sum(const uint8_t* e) {
    uint8_t s = 0;
    for (int i = 0; i < 11; i++) s = (uint8_t)(((s & 1) << 7) + (s >> 1) + e[i]);
    return s;
}

Item entry(const uint8_t* e, const std::wstring& parent, bool deleted) {
    Item x;
    x.short_name = short_name(e, deleted);
    x.parent = parent.empty() ? L"\\" : parent;
    x.path = parent + L"\\" + x.short_name;
    x.attr = e[11];
    x.dir = e[11] & 0x10;
    x.ctenth = e[13];
    x.ctime = get<uint16_t>(e + 14);
    x.cdate = get<uint16_t>(e + 16);
    x.adate = get<uint16_t>(e + 18);
    x.first_cluster = ((uint32_t)get<uint16_t>(e + 20) << 16) | get<uint16_t>(e + 26);
    x.mtime = get<uint16_t>(e + 22);
    x.mdate = get<uint16_t>(e + 24);
    x.size = get<uint32_t>(e + 28);
    return x;
}

struct Walk {
    Fat& fat;
    std::vector<Item> items, deleted;
    std::vector<uint32_t> seen;
    std::wstring label;
    size_t broken_dirs = 0, unreadable_dirs = 0;

    void dir(uint32_t first, const std::wstring& path) {
        if (std::find(seen.begin(), seen.end(), first) != seen.end()) return;
        seen.push_back(first);
        bool broken = false;
        const auto ch = fat.chain(first, 0, broken);
        std::string d;
        if (!fat.read_chain(ch, (uint64_t)ch.size() * fat.cluster, d)) unreadable_dirs++;
        if (broken) broken_dirs++;
        std::vector<std::wstring> parts, del_parts;
        uint8_t sum = 0;
        for (size_t o = 0; o + 32 <= d.size(); o += 32) {
            const uint8_t* e = (const uint8_t*)d.data() + o;
            if (e[0] == 0x00) break;
            const uint8_t attr = e[11];
            const bool lfn = (attr & 0x3F) == 0x0F;
            if (e[0] == 0xE5) {
                if (lfn) {
                    del_parts.push_back(lfn_part(e));
                    continue;
                }
                Item x = entry(e, path, true);
                for (auto it = del_parts.rbegin(); it != del_parts.rend(); ++it) x.long_fragments += *it;
                del_parts.clear();
                parts.clear();
                deleted.push_back(std::move(x));
                continue;
            }
            del_parts.clear();
            if (lfn) {
                if (e[0] & 0x40) {
                    parts.assign(e[0] & 0x1F, std::wstring());
                    sum = e[13];
                }
                const int idx = (e[0] & 0x1F) - 1;
                if (idx >= 0 && idx < (int)parts.size() && e[13] == sum) parts[idx] = lfn_part(e);
                continue;
            }
            std::wstring long_name;
            if (!parts.empty() && sfn_sum(e) == sum)
                for (const auto& s : parts) long_name += s;
            parts.clear();
            if (attr & 0x08) {
                if (label.empty()) label = oem_wide(e, 11);
                continue;
            }
            Item x = entry(e, path, false);
            if (x.short_name == L"." || x.short_name == L"..") continue;
            if (!long_name.empty()) x.path = path + L"\\" + long_name;
            const bool sub = x.dir && x.first_cluster >= 2;
            const uint32_t fc = x.first_cluster;
            const std::wstring p = x.path;
            items.push_back(std::move(x));
            if (sub) dir(fc, p);
        }
    }
};

std::wstring fat_time(uint16_t date, uint16_t time, int tenth) {
    if (!date) return {};
    wchar_t b[40];
    const unsigned y = 1980 + (date >> 9), mo = (date >> 5) & 15, d = date & 31, h = time >> 11, mi = (time >> 5) & 63;
    unsigned s = (time & 31) * 2;
    if (tenth >= 0) {
        s += tenth / 100;
        swprintf_s(b, L"%04u-%02u-%02u %02u:%02u:%02u.%02u", y, mo, d, h, mi, s, (unsigned)(tenth % 100));
    } else {
        swprintf_s(b, L"%04u-%02u-%02u %02u:%02u:%02u", y, mo, d, h, mi, s);
    }
    return b;
}

std::wstring fat_date(uint16_t date) {
    if (!date) return {};
    wchar_t b[16];
    swprintf_s(b, L"%04u-%02u-%02u", 1980u + (date >> 9), (unsigned)((date >> 5) & 15), (unsigned)(date & 31));
    return b;
}

std::wstring attr_text(uint8_t a) {
    std::wstring s;
    if (a & 0x01) s += L'R';
    if (a & 0x02) s += L'H';
    if (a & 0x04) s += L'S';
    if (a & 0x08) s += L'V';
    if (a & 0x10) s += L'D';
    if (a & 0x20) s += L'A';
    return s;
}

void str_or_null(Json& j, const char* key, const std::wstring& v) {
    if (v.empty()) j.null(key);
    else j.str(key, v);
}

void write_times(Json& j, const Item& i) {
    str_or_null(j, "created", fat_time(i.cdate, i.ctime, i.ctenth));
    str_or_null(j, "modified", fat_time(i.mdate, i.mtime, -1));
    str_or_null(j, "accessed", fat_date(i.adate));
}

std::wstring slashes(std::wstring s) {
    std::replace(s.begin(), s.end(), L'\\', L'/');
    return s;
}

}

void collect_efi(Collect& c) {
    if (c.in_shadow) return;
    if (c.offline) {
        log_info(L"EFI partition: not collected with --offline");
        return;
    }
    const size_t first = c.manifest.files.size();
    log_info(L"EFI partition");
    DWORD disk = 0;
    DWORD err = system_disk(c.system_root, disk);
    if (err) {
        if (!c.medir) c.manifest.finding(L"efi_unreadable", L"Could not find the disk of " + c.system_root + L": " + win32_message(err));
        return;
    }
    Particion p;
    std::wstring style;
    err = find_esp(disk, p, style);
    if (err) {
        if (!c.medir) {
            if (err == ERROR_NOT_FOUND) c.manifest.finding(L"efi_not_found", L"No EFI system partition on disk " + std::to_wstring(disk) + L" (" + style + L")");
            else c.manifest.finding(L"efi_unreadable", L"Could not read the partitions of disk " + std::to_wstring(disk) + L": " + win32_message(err));
        }
        return;
    }
    const std::wstring where = L"PhysicalDrive" + std::to_wstring(disk) + L" partition " + std::to_wstring(p.number);
    auto raw = RawVolume::open(L"\\\\.\\PhysicalDrive" + std::to_wstring(disk), err);
    if (!raw) {
        if (!c.medir) c.manifest.finding(L"efi_unreadable", L"Could not open " + where + L": " + win32_message(err));
        return;
    }
    const FILETIME read_time = now_ft();
    Fat fat(*raw, p.offset);
    std::wstring error;
    const bool fat_ok = fat.open(error);
    Walk w{fat};
    if (fat_ok) w.dir(fat.root, L"");
    if (c.medir) {
        for (const auto& i : w.items)
            if (!i.dir) c.medir->sumar(i.size);
        c.medir->sumar(256 * 1024);
        return;
    }
    if (!fat_ok) c.manifest.finding(L"efi_not_fat32", L"EFI partition (" + where + L"): " + error);

    const std::wstring source = where + L" (EFI):";
    uint64_t total = 0;
    size_t files = 0, dirs = 0;
    for (auto& i : w.items) {
        if (i.dir) {
            dirs++;
            continue;
        }
        files++;
        const uint64_t need = ((uint64_t)i.size + fat.cluster - 1) / fat.cluster;
        bool broken = false;
        std::vector<uint32_t> ch;
        if (i.size) ch = fat.chain(i.first_cluster, (size_t)need, broken);
        i.clusters = ch.size();
        i.broken = broken || ch.size() < need;
        std::string data;
        const bool read_ok = fat.read_chain(ch, i.size, data);
        i.zip_path = L"efi" + slashes(i.path);
        collect_memory(c, source + i.path, i.zip_path, data, L"raw");
        FileRecord& r = c.manifest.files.back();
        if (r.status == L"ok" && data.size() < i.size) {
            r.status = L"partial";
            r.win32_error = read_ok ? 0 : fat.last_error;
            r.message = read_ok ? L"Cluster chain ends early: " + std::to_wstring(data.size()) + L" of " + std::to_wstring(i.size) + L" bytes"
                                : L"Read error after " + std::to_wstring(data.size()) + L" bytes: " + win32_message(fat.last_error);
            log_warn(r.source + L": " + r.message);
        }
        i.status = r.status;
        i.sha256 = r.sha256;
        total += data.size();
    }

    Json j;
    j.begin_obj();
    j.num("disk", p.disk);
    j.num("partition_number", p.number);
    j.num("partition_offset", p.offset);
    j.num("partition_size", p.size);
    j.str("partition_guid", guid_str(p.id));
    j.str("partition_type", guid_str(kEspType));
    j.str("partition_name", p.name);
    j.str("gpt_attributes", hex_str(p.attributes));
    j.num("efi_partitions_on_disk", p.esp_count);
    std::wstring sp;
    if (reg_str(HKEY_LOCAL_MACHINE, L"SYSTEM\\Setup", L"SystemPartition", sp)) j.str("system_partition_registry", sp);
    else j.null("system_partition_registry");
    j.time("read_utc", read_time);
    str_or_null(j, "error", error);
    j.str("oem_name", trimmed(fat.oem));
    j.str("file_system_label", trimmed(fat.fs_type));
    if (fat_ok) {
        wchar_t serial[16];
        swprintf_s(serial, L"%04X-%04X", fat.serial >> 16, fat.serial & 0xFFFF);
        j.str("volume_serial", serial);
        j.str("label_boot_sector", trimmed(fat.label));
        str_or_null(j, "label_root_directory", w.label);
        j.num("bytes_per_sector", fat.bps);
        j.num("sectors_per_cluster", fat.spc);
        j.num("cluster_size", fat.cluster);
        j.num("reserved_sectors", fat.reserved);
        j.num("fat_count", fat.fats);
        j.num("fat_size_sectors", fat.fat_sectors);
        j.num("root_cluster", fat.root);
        j.num("total_sectors", fat.total_sectors);
        j.num("data_clusters", fat.clusters);
    }
    j.str("times", L"Local time as stored by FAT, not converted to UTC. Access: date only");
    j.num("file_count", files);
    j.num("folder_count", dirs);
    j.num("total_bytes", total);
    j.num("deleted_count", w.deleted.size());
    j.num("folders_with_broken_chain", w.broken_dirs);
    j.num("folders_unreadable", w.unreadable_dirs);
    j.begin_arr("entries");
    for (const auto& i : w.items) {
        j.begin_obj();
        j.str("path", i.path);
        j.str("type", i.dir ? L"folder" : L"file");
        j.str("short_name", i.short_name);
        j.num("size", i.size);
        j.num("attributes", i.attr);
        j.str("attributes_text", attr_text(i.attr));
        write_times(j, i);
        j.num("first_cluster", i.first_cluster);
        if (i.dir) {
            j.null("clusters");
            j.null("chain_broken");
            j.null("sha256");
            j.null("zip_path");
            j.null("status");
        } else {
            j.num("clusters", i.clusters);
            j.boolean("chain_broken", i.broken);
            j.str("sha256", i.sha256);
            j.str("zip_path", i.zip_path);
            j.str("status", i.status);
        }
        j.end_obj();
    }
    j.end_arr();
    j.begin_arr("deleted");
    for (const auto& i : w.deleted) {
        j.begin_obj();
        j.str("parent", i.parent);
        j.str("short_name", i.short_name);
        str_or_null(j, "long_name_fragments", i.long_fragments);
        j.str("type", i.dir ? L"folder" : L"file");
        j.num("size", i.size);
        j.num("attributes", i.attr);
        j.str("attributes_text", attr_text(i.attr));
        write_times(j, i);
        j.num("first_cluster", i.first_cluster);
        j.end_obj();
    }
    j.end_arr();
    j.end_obj();
    collect_memory(c, source + L" listing", L"efi/listing.json", j.text());

    log_info(L"EFI partition: " + where + L", " + std::to_wstring(files) + L" files and " + std::to_wstring(dirs) + L" folders, " +
             std::to_wstring(total) + L" bytes in total (" + fmt_bytes(total) + L"), " + std::to_wstring(w.deleted.size()) + L" deleted entries");
    report_step(c, L"EFI partition", first);
}
