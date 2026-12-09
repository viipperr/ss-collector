#pragma once
#include "source.h"
#include <functional>
#include <memory>
#include <string>
#include <vector>

struct Extent {
    uint64_t vcn = 0;
    uint64_t length = 0;
    int64_t lcn = -1;
};

struct NtfsStream {
    std::vector<Extent> extents;
    uint64_t real_size = 0;
    uint64_t init_size = 0;
    uint16_t flags = 0;
    uint32_t reparse_tag = 0;
    bool resident = false;
    std::vector<uint8_t> data;
    FILETIME created{}, modified{}, accessed{}, changed{};
    int missing_records = 0;
};

struct UsnInfo {
    bool ok = false;
    DWORD error = 0;
    uint64_t journal_id = 0;
    int64_t first = 0, next = 0, lowest = 0, max = 0;
    uint64_t max_size = 0, delta = 0;
};

class RawVolume : public std::enable_shared_from_this<RawVolume> {
public:
    static std::shared_ptr<RawVolume> open(const std::wstring& device, DWORD& err);
    ~RawVolume();

    bool read_boot(DWORD& err);
    bool is_ntfs() const { return is_ntfs_; }
    const std::string& boot() const { return boot_; }
    std::string oem() const { return boot_.size() >= 11 ? boot_.substr(3, 8) : std::string(); }

    bool load_mft(std::wstring& error);
    const NtfsStream& mft() const { return mft_; }

    bool get_stream(uint64_t entry, const std::wstring& name, NtfsStream& out, std::wstring& error);
    bool find_entry(const std::wstring& name, uint64_t parent, uint64_t& entry);

    std::unique_ptr<Source> open_stream(const NtfsStream& s, uint64_t start, uint64_t length);

    UsnInfo query_usn();

    uint32_t sector_size = 0, cluster_size = 0, record_size = 0;
    uint64_t mft_lcn = 0, serial = 0, total_sectors = 0;

    bool read_at(uint64_t ofs, void* out, DWORD n, DWORD& got);
    bool read_mapped(const NtfsStream& s, uint64_t ofs, void* buf, DWORD n, DWORD& got, uint64_t& gap);
    bool fixup(std::vector<uint8_t>& rec) const;

private:
    RawVolume() = default;
    bool fill_cache(uint64_t base, DWORD len);
    bool read_record(uint64_t entry, std::vector<uint8_t>& rec);

    HANDLE h_ = INVALID_HANDLE_VALUE;
    uint8_t* cache_ = nullptr;
    uint64_t cache_off_ = 0;
    DWORD cache_len_ = 0;
    std::string boot_;
    bool is_ntfs_ = false;
    NtfsStream mft_;
};

void ntfs_attrs(const std::vector<uint8_t>& rec, const std::function<void(uint32_t type, const std::wstring& name, const uint8_t* a, uint32_t len)>& fn);
bool ntfs_runs(const uint8_t* a, uint32_t len, uint16_t run_off, uint64_t start_vcn, std::vector<Extent>& out);

std::unique_ptr<Source> open_raw_file(const std::shared_ptr<RawVolume>& v, const std::wstring& path, DWORD& err, std::wstring& error);
std::unique_ptr<Source> open_raw_entry(const std::shared_ptr<RawVolume>& v, uint64_t entry, std::wstring& error);

const uint32_t kReparseWof = 0x80000017;

struct RawEntry {
    std::wstring name;
    uint64_t entry = 0;
    bool directory = false;
    uint32_t reparse_tag = 0;
};

class RawTree {
public:
    bool load(RawVolume& v, std::wstring& error);
    bool find(const std::wstring& path, RawEntry& out) const;
    const std::vector<RawEntry>* children(uint64_t entry) const;

private:
    std::vector<std::vector<RawEntry>> children_;
};

bool bitlocker_value(const std::wstring& letter, long& value);
