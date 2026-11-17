#include "snapshot.h"
#include <vss.h>
#include <vswriter.h>
#include <vsbackup.h>
#include <vsmgmt.h>

namespace {

const GUID kSwProvider = {0xb5946137, 0x7b9f, 0x4925, {0xaf, 0x80, 0x51, 0xab, 0xd6, 0x0b, 0x20, 0xd5}};
const int kRetries = 3;
const DWORD kRetryMs = 10000;

std::wstring guid_str(const GUID& g) {
    wchar_t buf[64];
    StringFromGUID2(g, buf, 64);
    return buf;
}

FILETIME to_ft(LONGLONG v) {
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)v;
    ft.dwHighDateTime = (DWORD)((ULONGLONG)v >> 32);
    return ft;
}

}

std::wstring vss_error_name(HRESULT hr) {
    switch (hr) {
    case VSS_E_SNAPSHOT_SET_IN_PROGRESS: return L"VSS_E_SNAPSHOT_SET_IN_PROGRESS";
    case VSS_E_VOLUME_NOT_SUPPORTED: return L"VSS_E_VOLUME_NOT_SUPPORTED";
    case VSS_E_PROVIDER_VETO: return L"VSS_E_PROVIDER_VETO";
    case VSS_E_INSUFFICIENT_STORAGE: return L"VSS_E_INSUFFICIENT_STORAGE";
    case VSS_E_MAXIMUM_NUMBER_OF_SNAPSHOTS_REACHED: return L"VSS_E_MAXIMUM_NUMBER_OF_SNAPSHOTS_REACHED";
    case VSS_E_UNEXPECTED: return L"VSS_E_UNEXPECTED";
    case VSS_E_BAD_STATE: return L"VSS_E_BAD_STATE";
    case VSS_E_OBJECT_NOT_FOUND: return L"VSS_E_OBJECT_NOT_FOUND";
    default: return win32_message((DWORD)hr);
    }
}

HRESULT vss_list(std::vector<ShadowRec>& out) {
    IVssBackupComponents* b = nullptr;
    HRESULT hr = CreateVssBackupComponents(&b);
    if (FAILED(hr)) return hr;
    if (SUCCEEDED(hr = b->InitializeForBackup()) && SUCCEEDED(hr = b->SetContext(VSS_CTX_ALL))) {
        IVssEnumObject* en = nullptr;
        hr = b->Query(GUID_NULL, VSS_OBJECT_NONE, VSS_OBJECT_SNAPSHOT, &en);
        if (hr == VSS_E_OBJECT_NOT_FOUND) {
            hr = S_OK;
        } else if (SUCCEEDED(hr) && en) {
            VSS_OBJECT_PROP prop;
            ULONG n = 0;
            while (en->Next(1, &prop, &n) == S_OK && n) {
                VSS_SNAPSHOT_PROP& s = prop.Obj.Snap;
                ShadowRec r;
                r.id = guid_str(s.m_SnapshotId);
                r.set_id = guid_str(s.m_SnapshotSetId);
                r.device = s.m_pwszSnapshotDeviceObject ? s.m_pwszSnapshotDeviceObject : L"";
                r.volume = s.m_pwszOriginalVolumeName ? s.m_pwszOriginalVolumeName : L"";
                r.machine = s.m_pwszOriginatingMachine ? s.m_pwszOriginatingMachine : L"";
                r.created = to_ft(s.m_tsCreationTimestamp);
                r.attributes = s.m_lSnapshotAttributes;
                out.push_back(r);
                VssFreeSnapshotProperties(&s);
            }
        }
        if (en) en->Release();
    }
    b->Release();
    return hr;
}

HRESULT vss_diff_areas(const std::wstring& volume, std::vector<DiffAreaRec>& out) {
    IVssSnapshotMgmt* mgmt = nullptr;
    HRESULT hr = CoCreateInstance(__uuidof(VssSnapshotMgmt), nullptr, CLSCTX_ALL, __uuidof(IVssSnapshotMgmt), (void**)&mgmt);
    if (FAILED(hr)) return hr;
    IUnknown* unk = nullptr;
    hr = mgmt->GetProviderMgmtInterface(kSwProvider, __uuidof(IVssDifferentialSoftwareSnapshotMgmt), &unk);
    if (SUCCEEDED(hr)) {
        auto* d = (IVssDifferentialSoftwareSnapshotMgmt*)unk;
        std::wstring vol = volume;
        IVssEnumMgmtObject* en = nullptr;
        hr = d->QueryDiffAreasForVolume(vol.data(), &en);
        if (hr == VSS_E_OBJECT_NOT_FOUND) {
            hr = S_OK;
        } else if (SUCCEEDED(hr) && en) {
            VSS_MGMT_OBJECT_PROP prop;
            ULONG n = 0;
            while (en->Next(1, &prop, &n) == S_OK && n) {
                VSS_DIFF_AREA_PROP& a = prop.Obj.DiffArea;
                DiffAreaRec r;
                r.volume = a.m_pwszVolumeName ? a.m_pwszVolumeName : L"";
                r.diff_volume = a.m_pwszDiffAreaVolumeName ? a.m_pwszDiffAreaVolumeName : L"";
                r.maximum = a.m_llMaximumDiffSpace;
                r.allocated = a.m_llAllocatedDiffSpace;
                r.used = a.m_llUsedDiffSpace;
                out.push_back(r);
                CoTaskMemFree(a.m_pwszVolumeName);
                CoTaskMemFree(a.m_pwszDiffAreaVolumeName);
            }
        }
        if (en) en->Release();
        unk->Release();
    }
    mgmt->Release();
    return hr;
}

VssSnapshot::~VssSnapshot() {
    if (b_) b_->Release();
}

HRESULT VssSnapshot::create(const std::wstring& volume) {
    HRESULT hr = S_OK;
    for (int attempt = 0; attempt <= kRetries; attempt++) {
        if (b_) {
            b_->Release();
            b_ = nullptr;
        }
        if (attempt) {
            retries = attempt;
            Sleep(kRetryMs);
        }
        hr = CreateVssBackupComponents(&b_);
        if (FAILED(hr)) return hr;
        if (FAILED(hr = b_->InitializeForBackup())) return hr;
        if (FAILED(hr = b_->SetContext(VSS_CTX_FILE_SHARE_BACKUP))) return hr;
        if (FAILED(hr = b_->SetBackupState(FALSE, FALSE, VSS_BT_COPY, FALSE))) return hr;

        GUID set{};
        hr = b_->StartSnapshotSet(&set);
        if (hr == VSS_E_SNAPSHOT_SET_IN_PROGRESS) continue;
        if (FAILED(hr)) return hr;
        std::wstring vol = volume;
        if (FAILED(hr = b_->AddToSnapshotSet(vol.data(), GUID_NULL, &snap_))) return hr;

        IVssAsync* async = nullptr;
        hr = b_->DoSnapshotSet(&async);
        if (SUCCEEDED(hr)) {
            hr = async->Wait();
            HRESULT st = S_OK;
            if (SUCCEEDED(hr)) hr = async->QueryStatus(&st, nullptr);
            if (SUCCEEDED(hr) && FAILED(st)) hr = st;
            async->Release();
        }
        if (hr == VSS_E_SNAPSHOT_SET_IN_PROGRESS) continue;
        if (FAILED(hr)) return hr;

        VSS_SNAPSHOT_PROP prop{};
        if (FAILED(hr = b_->GetSnapshotProperties(snap_, &prop))) return hr;
        id = guid_str(prop.m_SnapshotId);
        set_id = guid_str(prop.m_SnapshotSetId);
        device = prop.m_pwszSnapshotDeviceObject ? prop.m_pwszSnapshotDeviceObject : L"";
        created = to_ft(prop.m_tsCreationTimestamp);
        VssFreeSnapshotProperties(&prop);
        return S_OK;
    }
    return hr;
}

HRESULT VssSnapshot::remove(bool& deleted) {
    deleted = false;
    if (!b_) return S_OK;
    LONG count = 0;
    GUID failed{};
    HRESULT hr = b_->DeleteSnapshots(snap_, VSS_OBJECT_SNAPSHOT, TRUE, &count, &failed);
    deleted = SUCCEEDED(hr) && count == 1;
    return hr;
}
