#pragma once
#include "util.h"
#include <string>
#include <vector>

class IVssBackupComponents;

struct ShadowRec {
    std::wstring id, set_id, device, volume, machine;
    FILETIME created{};
    long attributes = 0;
};

struct DiffAreaRec {
    std::wstring volume, diff_volume;
    int64_t maximum = 0, allocated = 0, used = 0;
};

HRESULT vss_list(std::vector<ShadowRec>& out);
HRESULT vss_diff_areas(const std::wstring& volume, std::vector<DiffAreaRec>& out);
std::wstring vss_error_name(HRESULT hr);

class VssSnapshot {
public:
    ~VssSnapshot();
    HRESULT create(const std::wstring& volume);
    HRESULT remove(bool& deleted);

    std::wstring id, set_id, device;
    FILETIME created{};
    int retries = 0;

private:
    IVssBackupComponents* b_ = nullptr;
    GUID snap_{};
};
