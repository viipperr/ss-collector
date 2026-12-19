#pragma once
#include "espacio.h"
#include "manifest.h"
#include "ntfs.h"
#include "snapshot.h"
#include "zipout.h"
#include <memory>
#include <vector>

struct Medida {
    uint64_t total = 0, mayor = 0;
    void sumar(uint64_t n) {
        total += n;
        if (n > mayor) mayor = n;
    }
};

struct NtfsVolume {
    std::shared_ptr<RawVolume> raw;
    std::wstring guid_path;
    std::wstring letter;
    std::wstring id;
    std::wstring zip_dir;
    std::wstring display;
    bool is_system = false;
};

struct Collect {
    ZipOut& zip;
    Manifest& manifest;
    std::wstring system_root;
    std::wstring vss_device;
    std::vector<NtfsVolume>* volumes = nullptr;
    const RawTree* offline = nullptr;
    uint64_t zip_limit = 0;
    bool in_shadow = false;
    Medida* medir = nullptr;
};

struct TreeOpts {
    const wchar_t* only_ext = nullptr;
    bool dumps_only = false;
    bool skip_dumps = false;
    uint64_t max_size = 0;
    std::vector<std::wstring> critical_names;
};

void collect_memory(Collect& c, const std::wstring& source, const std::wstring& zip_path, const std::string& data, const wchar_t* method = L"api");
void report_step(const Collect& c, const std::wstring& what, size_t first);
void collect_file(Collect& c, const std::wstring& path, const std::wstring& zip_path, bool critical);
long long collect_tree(Collect& c, const std::wstring& dir, const std::wstring& zip_prefix, const TreeOpts& opts = {});

std::vector<NtfsVolume> scan_ntfs_volumes(Manifest& m);
bool open_offline_volume(const std::wstring& letter, NtfsVolume& v, std::wstring& error);
void show_mft_estimate(const std::vector<NtfsVolume>& vols, bool solo_sistema);
void collect_ntfs(Collect& c, NtfsVolume& v, bool solo_sistema);

void vss_list_before(Collect& c);
void list_diff_areas(Collect& c);
Estimacion estimate_zip(Collect& c, bool solo_sistema);
void prepare_shadows(Collect& c, bool enabled);
void collect_shadows(Collect& c);
void vss_begin(Collect& c, VssSnapshot& snap, bool create);
void vss_end(Collect& c, VssSnapshot& snap);
void collect_system(Collect& c);
void collect_dumps(Collect& c);
