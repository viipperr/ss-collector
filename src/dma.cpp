#include "dma.h"
#include "devpkey_names.h"
#include "json.h"
#include "log.h"
#include <setupapi.h>
#include <cfgmgr32.h>
#include <winioctl.h>
#include <objbase.h>
#include <algorithm>
#include <cstring>
#include <map>

namespace {

typedef LONG(NTAPI* NtQuerySystemInformation_t)(ULONG, PVOID, ULONG, PULONG);

const LONG kInfoLengthMismatch = (LONG)0xC0000004;
const ULONG kSystemCodeIntegrityInformation = 103;
const ULONG kSystemSecureBootInformation = 145;
const ULONG kSystemIsolatedUserModeInformation = 165;
const ULONG kSystemDmaGuardPolicyInformation = 202;
const DWORD kAcpi = 0x41435049;
const DWORD kRsmb = 0x52534D42;

const wchar_t* const kEnumerators[] = {L"PCI", L"USB", L"USBSTOR", L"DISPLAY", L"SCSI", L"NVME", L"STORAGE", L"ACPI", L"ROOT"};

const GUID kDiskInterface = {0x53F56307, 0xB6BF, 0x11D0, {0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B}};

NtQuerySystemInformation_t ntqsi() {
    return (NtQuerySystemInformation_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
}

std::wstring guid_str(const GUID& g) {
    wchar_t b[64] = L"";
    StringFromGUID2(g, b, 64);
    return b;
}

std::wstring hex_bytes(const uint8_t* p, size_t n) {
    static const wchar_t* d = L"0123456789abcdef";
    std::wstring s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; i++) {
        s += d[p[i] >> 4];
        s += d[p[i] & 15];
    }
    return s;
}

std::wstring hex32(uint32_t v) {
    wchar_t b[16];
    swprintf_s(b, L"0x%08X", v);
    return b;
}

const wchar_t* prop_name(const DEVPROPKEY& k) {
    for (const auto& e : kDevPkeyNames)
        if (e.pid == k.pid && IsEqualGUID(e.fmtid, k.fmtid)) return e.name;
    return nullptr;
}

void put_value(Json& j, const char* key, DEVPROPTYPE t, const std::vector<uint8_t>& v) {
    const DEVPROPTYPE base = t & DEVPROP_MASK_TYPE, mod = t & DEVPROP_MASK_TYPEMOD;
    const uint8_t* p = v.data();
    const size_t n = v.size();
    if (mod == DEVPROP_TYPEMOD_LIST && (base == DEVPROP_TYPE_STRING || base == DEVPROP_TYPE_STRING_INDIRECT)) {
        j.begin_arr(key);
        const wchar_t* w = (const wchar_t*)p;
        const size_t m = n / 2;
        for (size_t i = 0; i < m && w[i];) {
            const size_t l = wcsnlen(w + i, m - i);
            j.str(nullptr, std::wstring(w + i, l));
            i += l + 1;
        }
        j.end_arr();
        return;
    }
    if (mod == DEVPROP_TYPEMOD_ARRAY && base == DEVPROP_TYPE_GUID) {
        j.begin_arr(key);
        for (size_t i = 0; i + sizeof(GUID) <= n; i += sizeof(GUID)) {
            GUID g;
            memcpy(&g, p + i, sizeof(g));
            j.str(nullptr, guid_str(g));
        }
        j.end_arr();
        return;
    }
    if (mod == 0) {
        auto u = [&](size_t size) {
            uint64_t x = 0;
            memcpy(&x, p, size);
            return x;
        };
        switch (base) {
        case DEVPROP_TYPE_EMPTY:
        case DEVPROP_TYPE_NULL:
            j.null(key);
            return;
        case DEVPROP_TYPE_STRING:
        case DEVPROP_TYPE_STRING_INDIRECT:
        case DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING: {
            std::wstring s((const wchar_t*)p, n / 2);
            while (!s.empty() && s.back() == 0) s.pop_back();
            j.str(key, s);
            return;
        }
        case DEVPROP_TYPE_BOOLEAN:
            if (n >= 1) return j.boolean(key, p[0] != 0);
            break;
        case DEVPROP_TYPE_BYTE:
            if (n >= 1) return j.num(key, p[0]);
            break;
        case DEVPROP_TYPE_SBYTE:
            if (n >= 1) return j.inum(key, (int8_t)p[0]);
            break;
        case DEVPROP_TYPE_UINT16:
            if (n >= 2) return j.num(key, u(2));
            break;
        case DEVPROP_TYPE_INT16:
            if (n >= 2) return j.inum(key, (int16_t)u(2));
            break;
        case DEVPROP_TYPE_UINT32:
        case DEVPROP_TYPE_ERROR:
        case DEVPROP_TYPE_DEVPROPTYPE:
            if (n >= 4) return j.num(key, u(4));
            break;
        case DEVPROP_TYPE_INT32:
            if (n >= 4) return j.inum(key, (int32_t)u(4));
            break;
        case DEVPROP_TYPE_NTSTATUS:
            if (n >= 4) return j.str(key, hex32((uint32_t)u(4)));
            break;
        case DEVPROP_TYPE_UINT64:
            if (n >= 8) return j.num(key, u(8));
            break;
        case DEVPROP_TYPE_INT64:
            if (n >= 8) return j.inum(key, (int64_t)u(8));
            break;
        case DEVPROP_TYPE_FILETIME:
            if (n >= 8) {
                FILETIME ft;
                memcpy(&ft, p, sizeof(ft));
                return j.time(key, ft);
            }
            break;
        case DEVPROP_TYPE_GUID:
            if (n >= sizeof(GUID)) {
                GUID g;
                memcpy(&g, p, sizeof(g));
                return j.str(key, guid_str(g));
            }
            break;
        case DEVPROP_TYPE_DEVPROPKEY:
            if (n >= sizeof(DEVPROPKEY)) {
                DEVPROPKEY k;
                memcpy(&k, p, sizeof(k));
                return j.str(key, guid_str(k.fmtid) + L"," + std::to_wstring(k.pid));
            }
            break;
        }
    }
    j.str(key, hex_bytes(p, n));
}

struct Prop {
    DEVPROPKEY key{};
    DEVPROPTYPE type = 0;
    std::vector<uint8_t> data;
};

std::vector<Prop> all_props(HDEVINFO s, SP_DEVINFO_DATA& d, DWORD& err) {
    std::vector<Prop> out;
    err = 0;
    DWORD n = 0;
    if (!SetupDiGetDevicePropertyKeys(s, &d, nullptr, 0, &n, 0) && GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        err = GetLastError();
        return out;
    }
    std::vector<DEVPROPKEY> keys(n);
    if (n && !SetupDiGetDevicePropertyKeys(s, &d, keys.data(), n, &n, 0)) {
        err = GetLastError();
        return out;
    }
    for (const auto& k : keys) {
        Prop p;
        p.key = k;
        DWORD need = 0;
        if (!SetupDiGetDevicePropertyW(s, &d, &k, &p.type, nullptr, 0, &need, 0)) {
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) continue;
            p.data.resize(need);
            if (!SetupDiGetDevicePropertyW(s, &d, &k, &p.type, p.data.data(), need, &need, 0)) continue;
            p.data.resize(need);
        }
        out.push_back(std::move(p));
    }
    return out;
}

const Prop* find_prop(const std::vector<Prop>& props, const wchar_t* name) {
    for (const auto& p : props) {
        const wchar_t* n = prop_name(p.key);
        if (n && wcscmp(n, name) == 0) return &p;
    }
    return nullptr;
}

std::wstring prop_string(const std::vector<Prop>& props, const wchar_t* name) {
    const Prop* p = find_prop(props, name);
    if (!p || (p->type & DEVPROP_MASK_TYPE) != DEVPROP_TYPE_STRING || (p->type & DEVPROP_MASK_TYPEMOD)) return {};
    std::wstring s((const wchar_t*)p->data.data(), p->data.size() / 2);
    while (!s.empty() && s.back() == 0) s.pop_back();
    return s;
}

std::wstring cm_id(DEVINST di) {
    wchar_t b[MAX_DEVICE_ID_LEN + 1] = L"";
    if (CM_Get_Device_IDW(di, b, ARRAYSIZE(b), 0) != CR_SUCCESS) return {};
    return b;
}

void reg_value(Json& j, const char* key, HKEY root, const wchar_t* sub, const wchar_t* name) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) return j.null(key);
    DWORD type = 0, size = 0;
    std::vector<uint8_t> b;
    LSTATUS st = RegQueryValueExW(k, name, nullptr, &type, nullptr, &size);
    if (st == ERROR_SUCCESS) {
        b.resize(size);
        st = RegQueryValueExW(k, name, nullptr, &type, b.data(), &size);
        b.resize(size);
    }
    RegCloseKey(k);
    if (st != ERROR_SUCCESS) return j.null(key);
    uint64_t x = 0;
    if ((type == REG_DWORD && b.size() == 4) || (type == REG_QWORD && b.size() == 8)) {
        memcpy(&x, b.data(), b.size());
        return j.num(key, x);
    }
    if (type == REG_SZ || type == REG_EXPAND_SZ) {
        std::wstring s((const wchar_t*)b.data(), b.size() / 2);
        while (!s.empty() && s.back() == 0) s.pop_back();
        return j.str(key, s);
    }
    j.str(key, hex_bytes(b.data(), b.size()));
}

void write_resources(Json& j, DEVINST di) {
    LOG_CONF lc = 0;
    CONFIGRET cr = CM_Get_First_Log_Conf(&lc, di, ALLOC_LOG_CONF);
    j.num("resources_cr", cr);
    j.begin_arr("resources");
    if (cr == CR_SUCCESS) {
        RES_DES rd = 0;
        RESOURCEID rid = 0;
        cr = CM_Get_Next_Res_Des(&rd, lc, ResType_All, &rid, 0);
        while (cr == CR_SUCCESS) {
            ULONG size = 0;
            std::vector<uint8_t> b;
            if (CM_Get_Res_Des_Data_Size(&size, rd, 0) == CR_SUCCESS && size) {
                b.resize(size);
                if (CM_Get_Res_Des_Data(rd, b.data(), size, 0) != CR_SUCCESS) b.clear();
            }
            j.begin_obj();
            auto range = [&](const char* type, uint64_t start, uint64_t end) {
                j.str("type", widen_acp(type));
                j.str("start", hex_str(start));
                j.str("end", hex_str(end));
                j.num("size", end >= start ? end - start + 1 : 0);
            };
            if (rid == ResType_Mem && b.size() >= sizeof(MEM_DES)) {
                const auto* m = (const MEM_DES*)b.data();
                range("memory", m->MD_Alloc_Base, m->MD_Alloc_End);
                j.str("flags", hex32(m->MD_Flags));
            } else if (rid == ResType_MemLarge && b.size() >= sizeof(MEM_LARGE_DES)) {
                const auto* m = (const MEM_LARGE_DES*)b.data();
                range("memory_large", m->MLD_Alloc_Base, m->MLD_Alloc_End);
                j.str("flags", hex32(m->MLD_Flags));
            } else if (rid == ResType_IO && b.size() >= sizeof(IO_DES)) {
                const auto* io = (const IO_DES*)b.data();
                range("io", io->IOD_Alloc_Base, io->IOD_Alloc_End);
                j.str("flags", hex32(io->IOD_DesFlags));
            } else if (rid == ResType_IRQ && b.size() >= sizeof(IRQ_DES_64)) {
                const auto* q = (const IRQ_DES_64*)b.data();
                j.str("type", L"irq");
                j.inum("vector", (LONG)q->IRQD_Alloc_Num);
                j.str("flags", hex32(q->IRQD_Flags));
                j.str("affinity", hex_str(q->IRQD_Affinity));
            } else if (rid == ResType_DMA && b.size() >= sizeof(DMA_DES)) {
                const auto* m = (const DMA_DES*)b.data();
                j.str("type", L"dma");
                j.num("channel", m->DD_Alloc_Chan);
                j.str("flags", hex32(m->DD_Flags));
            } else if (rid == ResType_BusNumber && b.size() >= sizeof(BUSNUMBER_DES)) {
                const auto* m = (const BUSNUMBER_DES*)b.data();
                range("bus_number", m->BUSD_Alloc_Base, m->BUSD_Alloc_End);
            } else {
                j.str("type", L"other");
                j.num("resource_type", rid);
                j.str("data", hex_bytes(b.data(), b.size()));
            }
            j.end_obj();
            RES_DES next = 0;
            RESOURCEID next_id = 0;
            cr = CM_Get_Next_Res_Des(&next, rd, ResType_All, &next_id, 0);
            CM_Free_Res_Des_Handle(rd);
            rd = next;
            rid = next_id;
        }
        CM_Free_Log_Conf_Handle(lc);
    }
    j.end_arr();
}

const std::pair<const char*, const wchar_t*> kFields[] = {
    {"description", L"Device_DeviceDesc"},          {"hardware_ids", L"Device_HardwareIds"},
    {"compatible_ids", L"Device_CompatibleIds"},    {"class", L"Device_Class"},
    {"class_guid", L"Device_ClassGuid"},            {"service", L"Device_Service"},
    {"driver", L"Device_Driver"},                   {"driver_inf", L"Device_DriverInfPath"},
    {"location_info", L"Device_LocationInfo"},      {"location_paths", L"Device_LocationPaths"},
    {"container_id", L"Device_ContainerId"},        {"install_date", L"Device_InstallDate"},
    {"first_install_date", L"Device_FirstInstallDate"}, {"last_arrival_date", L"Device_LastArrivalDate"},
    {"last_removal_date", L"Device_LastRemovalDate"},
};

void write_device(Json& j, const wchar_t* enumerator, HDEVINFO s, SP_DEVINFO_DATA& d) {
    j.begin_obj();
    j.str("enumerator", enumerator);
    wchar_t id[MAX_DEVICE_ID_LEN + 1] = L"";
    DWORD need = 0;
    if (SetupDiGetDeviceInstanceIdW(s, &d, id, ARRAYSIZE(id), &need)) j.str("instance_id", id);
    else j.null("instance_id");

    ULONG status = 0, problem = 0;
    const CONFIGRET st = CM_Get_DevNode_Status(&status, &problem, d.DevInst, 0);
    const bool present = st == CR_SUCCESS;
    j.boolean("present", present);
    j.num("status_cr", st);
    if (present) {
        j.str("status", hex32(status));
        j.num("problem", problem);
    } else {
        j.null("status");
        j.null("problem");
    }
    DEVINST rel = 0;
    CONFIGRET cr = CM_Get_Parent(&rel, d.DevInst, 0);
    if (cr == CR_SUCCESS) j.str("parent", cm_id(rel));
    else j.null("parent");
    j.num("parent_cr", cr);
    j.begin_arr("children");
    for (cr = CM_Get_Child(&rel, d.DevInst, 0); cr == CR_SUCCESS; cr = CM_Get_Sibling(&rel, rel, 0)) j.str(nullptr, cm_id(rel));
    j.end_arr();

    DWORD err = 0;
    const auto props = all_props(s, d, err);
    for (const auto& [field, name] : kFields) {
        const Prop* p = find_prop(props, name);
        if (p) put_value(j, field, p->type, p->data);
        else j.null(field);
    }

    j.begin_obj("dma_registry");
    HKEY dev = SetupDiOpenDevRegKey(s, &d, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ);
    if (dev != INVALID_HANDLE_VALUE) {
        reg_value(j, "remapping_supported", dev, L"DMA Management", L"RemappingSupported");
        RegCloseKey(dev);
    } else {
        j.null("remapping_supported");
    }
    const std::wstring service = prop_string(props, L"Device_Service");
    if (!service.empty())
        reg_value(j, "dma_remapping_compatible", HKEY_LOCAL_MACHINE, (L"SYSTEM\\CurrentControlSet\\Services\\" + service + L"\\Parameters").c_str(),
                  L"DmaRemappingCompatible");
    else j.null("dma_remapping_compatible");
    j.end_obj();

    if (present) write_resources(j, d.DevInst);

    if (err) j.str("properties_error", win32_message(err));
    j.begin_obj("properties");
    for (const auto& p : props) {
        const wchar_t* name = prop_name(p.key);
        const std::string k = name ? utf8(name) : utf8(guid_str(p.key.fmtid) + L"," + std::to_wstring(p.key.pid));
        j.begin_obj(k.c_str());
        j.num("type", p.type);
        put_value(j, "value", p.type, p.data);
        j.end_obj();
    }
    j.end_obj();
    j.end_obj();
}

std::string pnp_json() {
    Json j;
    j.begin_obj();
    j.time("taken_utc", now_ft());
    j.str("source", L"SetupDiGetClassDevs(DIGCF_ALLCLASSES, without DIGCF_PRESENT) for each enumerator; CM_* for status, relations and resources");
    size_t total = 0, present = 0;
    std::vector<std::pair<std::wstring, std::wstring>> summary;
    j.begin_arr("devices");
    for (const wchar_t* e : kEnumerators) {
        HDEVINFO s = SetupDiGetClassDevsW(nullptr, e, nullptr, DIGCF_ALLCLASSES);
        if (s == INVALID_HANDLE_VALUE) {
            summary.push_back({e, L"error: " + win32_message(GetLastError())});
            continue;
        }
        SP_DEVINFO_DATA d{sizeof(d)};
        size_t n = 0;
        for (DWORD i = 0; SetupDiEnumDeviceInfo(s, i, &d); i++) {
            write_device(j, e, s, d);
            ULONG st = 0, pr = 0;
            if (CM_Get_DevNode_Status(&st, &pr, d.DevInst, 0) == CR_SUCCESS) present++;
            n++;
        }
        SetupDiDestroyDeviceInfoList(s);
        total += n;
        summary.push_back({e, std::to_wstring(n) + L" devices"});
    }
    j.end_arr();
    j.begin_arr("enumerators");
    for (const auto& [e, r] : summary) {
        j.begin_obj();
        j.str("name", e);
        j.str("result", r);
        j.end_obj();
    }
    j.end_arr();
    j.num("device_count", total);
    j.num("present_count", present);
    j.end_obj();
    log_info(L"PnP devices: " + std::to_wstring(total) + L" (" + std::to_wstring(present) + L" present)");
    return j.text();
}

const wchar_t* const kBusTypes[] = {L"Unknown", L"Scsi", L"Atapi", L"Ata", L"1394", L"Ssa", L"Fibre", L"Usb", L"RAID", L"iScsi",
                                    L"Sas", L"Sata", L"Sd", L"Mmc", L"Virtual", L"FileBackedVirtual", L"Spaces", L"Nvme", L"SCM", L"Ufs"};

void bus_type(Json& j, const char* key, const char* name_key, uint32_t t) {
    j.num(key, t);
    if (t < ARRAYSIZE(kBusTypes)) j.str(name_key, kBusTypes[t]);
    else j.null(name_key);
}

DWORD query_storage(HANDLE h, STORAGE_PROPERTY_ID id, std::vector<uint8_t>& out) {
    STORAGE_PROPERTY_QUERY q{};
    q.PropertyId = id;
    q.QueryType = PropertyStandardQuery;
    out.assign(1024, 0);
    for (int i = 0; i < 2; i++) {
        DWORD got = 0;
        if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), out.data(), (DWORD)out.size(), &got, nullptr)) return GetLastError();
        const auto* hd = (const STORAGE_DESCRIPTOR_HEADER*)out.data();
        if (got >= sizeof(*hd) && hd->Size > out.size() && hd->Size < (1u << 20)) {
            out.assign(hd->Size, 0);
            continue;
        }
        out.resize(std::min<size_t>(got, out.size()));
        return 0;
    }
    return 0;
}

std::wstring desc_string(const std::vector<uint8_t>& b, DWORD ofs) {
    if (!ofs || ofs >= b.size()) return {};
    const char* s = (const char*)b.data() + ofs;
    std::string a(s, strnlen(s, b.size() - ofs));
    const size_t f = a.find_first_not_of(' '), l = a.find_last_not_of(' ');
    return f == std::string::npos ? std::wstring() : widen_acp(a.substr(f, l - f + 1).c_str());
}

struct DiskPnp {
    std::wstring instance_id;
    std::vector<std::wstring> parents;
};

std::map<DWORD, DiskPnp> disk_instances() {
    std::map<DWORD, DiskPnp> out;
    HDEVINFO s = SetupDiGetClassDevsW(&kDiskInterface, nullptr, nullptr, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (s == INVALID_HANDLE_VALUE) return out;
    SP_DEVICE_INTERFACE_DATA ifd{sizeof(ifd)};
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(s, nullptr, &kDiskInterface, i, &ifd); i++) {
        DWORD need = 0;
        SetupDiGetDeviceInterfaceDetailW(s, &ifd, nullptr, 0, &need, nullptr);
        if (need < sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W)) continue;
        std::vector<uint8_t> b(need);
        auto* det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W*)b.data();
        det->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);
        SP_DEVINFO_DATA dd{sizeof(dd)};
        if (!SetupDiGetDeviceInterfaceDetailW(s, &ifd, det, need, nullptr, &dd)) continue;
        HANDLE h = CreateFileW(det->DevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        STORAGE_DEVICE_NUMBER num{};
        DWORD got = 0;
        const BOOL ok = DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0, &num, sizeof(num), &got, nullptr);
        CloseHandle(h);
        if (!ok) continue;
        DiskPnp p;
        p.instance_id = cm_id(dd.DevInst);
        DEVINST cur = dd.DevInst, up = 0;
        for (int k = 0; k < 16 && CM_Get_Parent(&up, cur, 0) == CR_SUCCESS; k++) {
            p.parents.push_back(cm_id(up));
            cur = up;
        }
        out[num.DeviceNumber] = std::move(p);
    }
    SetupDiDestroyDeviceInfoList(s);
    return out;
}

std::string disks_json() {
    Json j;
    j.begin_obj();
    j.time("taken_utc", now_ft());
    const auto pnp = disk_instances();
    j.begin_arr("disks");
    size_t count = 0;
    for (DWORD n = 0; n < 64; n++) {
        const std::wstring dev = L"\\\\.\\PhysicalDrive" + std::to_wstring(n);
        HANDLE h = CreateFileW(dev.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            if (!pnp.count(n)) continue;
        }
        count++;
        j.begin_obj();
        j.num("number", n);
        j.str("device", dev);
        auto it = pnp.find(n);
        if (it != pnp.end()) {
            j.str("instance_id", it->second.instance_id);
            j.begin_arr("parents");
            for (const auto& p : it->second.parents) j.str(nullptr, p);
            j.end_arr();
        } else {
            j.null("instance_id");
            j.null("parents");
        }
        if (h == INVALID_HANDLE_VALUE) {
            j.str("error", L"could not open it: " + win32_message(GetLastError()));
            j.end_obj();
            continue;
        }
        std::vector<uint8_t> b;
        DWORD err = query_storage(h, StorageDeviceProperty, b);
        if (!err && b.size() >= offsetof(STORAGE_DEVICE_DESCRIPTOR, RawPropertiesLength)) {
            const auto* sd = (const STORAGE_DEVICE_DESCRIPTOR*)b.data();
            j.str("vendor", desc_string(b, sd->VendorIdOffset));
            j.str("model", desc_string(b, sd->ProductIdOffset));
            j.str("firmware_revision", desc_string(b, sd->ProductRevisionOffset));
            j.str("serial_number", desc_string(b, sd->SerialNumberOffset));
            bus_type(j, "bus_type", "bus_type_name", sd->BusType);
            j.boolean("removable", sd->RemovableMedia != 0);
        } else {
            j.str("device_error", win32_message(err ? err : ERROR_INVALID_DATA));
        }
        err = query_storage(h, StorageAdapterProperty, b);
        j.begin_obj("adapter");
        if (!err && b.size() >= offsetof(STORAGE_ADAPTER_DESCRIPTOR, BusMajorVersion)) {
            const auto* ad = (const STORAGE_ADAPTER_DESCRIPTOR*)b.data();
            bus_type(j, "bus_type", "bus_type_name", ad->BusType);
            j.num("max_transfer_length", ad->MaximumTransferLength);
            j.num("max_physical_pages", ad->MaximumPhysicalPages);
            j.num("alignment_mask", ad->AlignmentMask);
            if (b.size() >= offsetof(STORAGE_ADAPTER_DESCRIPTOR, SrbType)) {
                j.num("bus_major_version", ad->BusMajorVersion);
                j.num("bus_minor_version", ad->BusMinorVersion);
            }
        } else {
            j.str("error", win32_message(err ? err : ERROR_INVALID_DATA));
        }
        j.end_obj();
        uint8_t g[sizeof(DISK_GEOMETRY_EX) + 256] = {};
        DWORD got = 0;
        if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0, g, sizeof(g), &got, nullptr))
            j.num("size", (uint64_t)((const DISK_GEOMETRY_EX*)g)->DiskSize.QuadPart);
        else j.null("size");
        CloseHandle(h);
        j.end_obj();
    }
    j.end_arr();
    j.end_obj();
    log_info(L"Disks: " + std::to_wstring(count));
    return j.text();
}

LONG query_info(ULONG cls, std::vector<uint8_t>& b, ULONG& rl) {
    auto q = ntqsi();
    rl = 0;
    if (!q) return (LONG)0xC0000002;
    LONG st = q(cls, b.data(), (ULONG)b.size(), &rl);
    if (st == kInfoLengthMismatch && rl > b.size() && rl <= 4096) {
        b.assign(rl, 0);
        st = q(cls, b.data(), (ULONG)b.size(), &rl);
    }
    return st;
}

void write_query(Json& j, ULONG cls, const wchar_t* name, LONG st, ULONG rl, const std::vector<uint8_t>& b) {
    j.str("source", L"NtQuerySystemInformation " + std::to_wstring(cls) + L" (" + name + L")");
    j.str("status", hex32((uint32_t)st));
    j.num("return_length", rl);
    if (st == 0) j.str("bytes", hex_bytes(b.data(), std::min<size_t>(rl, b.size())));
    else j.null("bytes");
}

struct Smbios {
    bool ok = false;
    uint8_t major = 0, minor = 0;
    std::wstring bios_vendor, bios_version, bios_date, board_maker, board_product, board_version;
};

struct SmbiosTable {
    bool ok = false;
    uint8_t major = 0, minor = 0;
    std::vector<uint8_t> raw;
};

SmbiosTable read_smbios_table(std::wstring& error) {
    SmbiosTable t;
    const UINT n = GetSystemFirmwareTable(kRsmb, 0, nullptr, 0);
    if (!n) {
        error = win32_message(GetLastError());
        return t;
    }
    std::vector<uint8_t> b(n);
    if (GetSystemFirmwareTable(kRsmb, 0, b.data(), n) != n || n < 8) {
        error = win32_message(GetLastError());
        return t;
    }
    t.ok = true;
    t.major = b[1];
    t.minor = b[2];
    uint32_t len = 0;
    memcpy(&len, b.data() + 4, 4);
    t.raw.assign(b.begin() + 8, b.begin() + 8 + std::min<size_t>(len, n - 8));
    return t;
}

struct SmbiosStruct {
    uint8_t type = 0;
    uint16_t handle = 0;
    const uint8_t* f = nullptr;
    size_t flen = 0;
    std::vector<std::string> strs;
    std::wstring str(size_t off) const {
        if (off >= flen) return {};
        const uint8_t i = f[off];
        return i && i <= strs.size() ? widen_acp(strs[i - 1].c_str()) : std::wstring();
    }
    bool has(size_t off, size_t n) const { return off + n <= flen; }
    uint8_t u8(size_t off) const { return has(off, 1) ? f[off] : 0; }
    uint16_t u16(size_t off) const {
        uint16_t v = 0;
        if (has(off, 2)) memcpy(&v, f + off, 2);
        return v;
    }
    uint32_t u32(size_t off) const {
        uint32_t v = 0;
        if (has(off, 4)) memcpy(&v, f + off, 4);
        return v;
    }
};

std::vector<SmbiosStruct> smbios_structs(const std::vector<uint8_t>& raw) {
    std::vector<SmbiosStruct> out;
    const uint8_t* d = raw.data();
    const size_t size = raw.size();
    for (size_t p = 0; p + 4 <= size;) {
        SmbiosStruct st;
        st.type = d[p];
        st.flen = d[p + 1];
        if (st.flen < 4 || p + st.flen > size) break;
        memcpy(&st.handle, d + p + 2, 2);
        st.f = d + p;
        size_t q = p + st.flen;
        while (q < size) {
            size_t e = q;
            while (e < size && d[e]) e++;
            if (e == q) {
                q++;
                break;
            }
            st.strs.emplace_back((const char*)d + q, e - q);
            q = e + 1;
        }
        if (st.strs.empty()) q = p + st.flen + 2;
        const bool end = st.type == 127;
        out.push_back(std::move(st));
        if (end) break;
        p = q;
    }
    return out;
}

Smbios read_smbios(std::wstring& error) {
    Smbios s;
    const SmbiosTable t = read_smbios_table(error);
    if (!t.ok) return s;
    s.ok = true;
    s.major = t.major;
    s.minor = t.minor;
    for (const auto& st : smbios_structs(t.raw)) {
        if (st.type == 0 && s.bios_vendor.empty()) {
            s.bios_vendor = st.str(4);
            s.bios_version = st.str(5);
            s.bios_date = st.str(8);
        } else if (st.type == 2 && s.board_maker.empty()) {
            s.board_maker = st.str(4);
            s.board_product = st.str(5);
            s.board_version = st.str(6);
        }
    }
    return s;
}

std::wstring smbios_uuid(const SmbiosStruct& st) {
    if (!st.has(8, 16)) return {};
    const uint8_t* u = st.f + 8;
    wchar_t buf[40];
    swprintf(buf, 40, L"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X", u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6], u[8], u[9],
             u[10], u[11], u[12], u[13], u[14], u[15]);
    return buf;
}

void reg_values_json(Json& j, HKEY h) {
    j.begin_arr("values");
    for (DWORD i = 0;; i++) {
        wchar_t name[16384];
        DWORD nlen = 16384, type = 0, dlen = 0;
        LONG r = RegEnumValueW(h, i, name, &nlen, nullptr, &type, nullptr, &dlen);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS && r != ERROR_MORE_DATA) break;
        std::vector<uint8_t> data(dlen + 4, 0);
        nlen = 16384;
        if (RegEnumValueW(h, i, name, &nlen, nullptr, &type, data.data(), &dlen) != ERROR_SUCCESS) continue;
        j.begin_obj();
        j.str("name", name);
        j.num("type", type);
        if ((type == REG_SZ || type == REG_EXPAND_SZ) && dlen >= 2) {
            j.str("data", std::wstring((const wchar_t*)data.data(), wcsnlen((const wchar_t*)data.data(), dlen / 2)));
        } else if (type == REG_MULTI_SZ) {
            j.begin_arr("data");
            const wchar_t* w = (const wchar_t*)data.data();
            const size_t n = dlen / 2;
            for (size_t k = 0; k < n && w[k];) {
                const size_t l = wcsnlen(w + k, n - k);
                j.str(nullptr, std::wstring(w + k, l));
                k += l + 1;
            }
            j.end_arr();
        } else if (type == REG_DWORD && dlen == 4) {
            uint32_t v;
            memcpy(&v, data.data(), 4);
            j.num("data", v);
        } else if (type == REG_QWORD && dlen == 8) {
            uint64_t v;
            memcpy(&v, data.data(), 8);
            j.num("data", v);
        } else {
            j.str("data", hex_bytes(data.data(), dlen));
        }
        j.end_obj();
    }
    j.end_arr();
}

void reg_tree_json(Json& j, HKEY parent, const std::wstring& path, const std::wstring& name) {
    HKEY h;
    LONG r = RegOpenKeyExW(parent, path.c_str(), 0, KEY_READ, &h);
    j.begin_obj();
    j.str("key", name);
    if (r != ERROR_SUCCESS) {
        j.str("error", win32_message(r));
        j.end_obj();
        return;
    }
    FILETIME ft{};
    RegQueryInfoKeyW(h, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &ft);
    j.time("last_write_utc", ft);
    reg_values_json(j, h);
    std::vector<std::wstring> subs;
    for (DWORD i = 0;; i++) {
        wchar_t sub[256];
        DWORD n = 256;
        if (RegEnumKeyExW(h, i, sub, &n, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        subs.push_back(sub);
    }
    j.begin_arr("subkeys");
    for (const auto& s : subs) reg_tree_json(j, h, s, s);
    j.end_arr();
    RegCloseKey(h);
    j.end_obj();
}

std::string hardware_json() {
    Json j;
    j.begin_obj();
    j.time("taken_utc", now_ft());
    std::wstring error;
    const SmbiosTable t = read_smbios_table(error);
    j.begin_obj("smbios");
    j.str("source", L"GetSystemFirmwareTable RSMB");
    if (!t.ok) {
        j.str("error", error);
    } else {
        j.str("version", std::to_wstring(t.major) + L"." + std::to_wstring(t.minor));
        const auto all = smbios_structs(t.raw);
        auto head = [&](const SmbiosStruct& st) {
            j.num("handle", st.handle);
            j.num("length", st.flen);
        };
        j.begin_arr("system");
        for (const auto& st : all) {
            if (st.type != 1) continue;
            j.begin_obj();
            head(st);
            j.str("manufacturer", st.str(4));
            j.str("product", st.str(5));
            j.str("version", st.str(6));
            j.str("serial", st.str(7));
            j.str("uuid", smbios_uuid(st));
            if (st.has(0x18, 1)) j.num("wake_up_type", st.u8(0x18));
            j.str("sku", st.str(0x19));
            j.str("family", st.str(0x1A));
            j.end_obj();
        }
        j.end_arr();
        j.begin_arr("baseboard");
        for (const auto& st : all) {
            if (st.type != 2) continue;
            j.begin_obj();
            head(st);
            j.str("manufacturer", st.str(4));
            j.str("product", st.str(5));
            j.str("version", st.str(6));
            j.str("serial", st.str(7));
            j.str("asset_tag", st.str(8));
            j.str("location_in_chassis", st.str(0x0A));
            if (st.has(0x0D, 1)) j.num("board_type", st.u8(0x0D));
            j.end_obj();
        }
        j.end_arr();
        j.begin_arr("processors");
        for (const auto& st : all) {
            if (st.type != 4) continue;
            j.begin_obj();
            head(st);
            j.str("socket", st.str(4));
            j.num("processor_type", st.u8(5));
            j.num("family", st.u8(6) == 0xFE && st.has(0x28, 2) ? st.u16(0x28) : st.u8(6));
            j.str("manufacturer", st.str(7));
            if (st.has(8, 8)) {
                wchar_t id[20];
                swprintf(id, 20, L"%08X%08X", st.u32(12), st.u32(8));
                j.str("processor_id", id);
            }
            j.str("version", st.str(0x10));
            j.num("external_clock_mhz", st.u16(0x12));
            j.num("max_speed_mhz", st.u16(0x14));
            j.num("current_speed_mhz", st.u16(0x16));
            j.num("status", st.u8(0x18));
            j.str("serial", st.str(0x20));
            j.str("asset_tag", st.str(0x21));
            j.str("part_number", st.str(0x22));
            if (st.has(0x23, 3)) {
                j.num("core_count", st.u8(0x23) == 0xFF && st.has(0x2A, 2) ? st.u16(0x2A) : st.u8(0x23));
                j.num("core_enabled", st.u8(0x24) == 0xFF && st.has(0x2C, 2) ? st.u16(0x2C) : st.u8(0x24));
                j.num("thread_count", st.u8(0x25) == 0xFF && st.has(0x2E, 2) ? st.u16(0x2E) : st.u8(0x25));
            }
            j.end_obj();
        }
        j.end_arr();
        j.begin_arr("memory");
        for (const auto& st : all) {
            if (st.type != 17) continue;
            j.begin_obj();
            head(st);
            const uint16_t sz = st.u16(0x0C);
            if (sz == 0xFFFF || !st.has(0x0C, 2)) j.null("size_mb");
            else if (sz == 0x7FFF && st.has(0x1C, 4)) j.num("size_mb", st.u32(0x1C) & 0x7FFFFFFF);
            else if (sz & 0x8000) j.num("size_mb", (sz & 0x7FFF) / 1024);
            else j.num("size_mb", sz);
            j.num("form_factor", st.u8(0x0E));
            j.str("device_locator", st.str(0x10));
            j.str("bank_locator", st.str(0x11));
            j.num("memory_type", st.u8(0x12));
            j.num("speed_mts", st.u16(0x15));
            j.str("manufacturer", st.str(0x17));
            j.str("serial", st.str(0x18));
            j.str("asset_tag", st.str(0x19));
            j.str("part_number", st.str(0x1A));
            if (st.has(0x20, 2)) j.num("configured_speed_mts", st.u16(0x20));
            j.end_obj();
        }
        j.end_arr();
    }
    j.end_obj();
    j.begin_arr("registry");
    reg_tree_json(j, HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System", L"HKLM\\HARDWARE\\DESCRIPTION\\System");
    j.end_arr();
    j.end_obj();
    return j.text();
}

std::string protections_json(std::vector<std::pair<std::wstring, std::string>>& acpi_out) {
    Json j;
    j.begin_obj();
    j.time("taken_utc", now_ft());

    std::vector<uint8_t> b(1, 0);
    ULONG rl = 0;
    LONG st = query_info(kSystemDmaGuardPolicyInformation, b, rl);
    j.begin_obj("kernel_dma_protection");
    write_query(j, kSystemDmaGuardPolicyInformation, L"SystemDmaGuardPolicyInformation", st, rl, b);
    if (st == 0 && rl >= 1) j.boolean("enabled", b[0] != 0);
    else j.null("enabled");
    j.end_obj();

    b.assign(8, 0);
    b[0] = 8;
    st = query_info(kSystemCodeIntegrityInformation, b, rl);
    j.begin_obj("code_integrity");
    write_query(j, kSystemCodeIntegrityInformation, L"SystemCodeIntegrityInformation", st, rl, b);
    if (st == 0 && b.size() >= 8) {
        uint32_t opt = 0;
        memcpy(&opt, b.data() + 4, 4);
        j.str("options", hex32(opt));
        static const std::pair<uint32_t, const wchar_t*> bits[] = {
            {0x1, L"ENABLED"}, {0x2, L"TESTSIGN"}, {0x4, L"UMCI_ENABLED"}, {0x8, L"UMCI_AUDITMODE_ENABLED"},
            {0x10, L"UMCI_EXCLUSIONPATHS_ENABLED"}, {0x20, L"TEST_BUILD"}, {0x40, L"PREPRODUCTION_BUILD"}, {0x80, L"DEBUGMODE_ENABLED"},
            {0x100, L"FLIGHT_BUILD"}, {0x200, L"FLIGHTING_ENABLED"}, {0x400, L"HVCI_KMCI_ENABLED"}, {0x800, L"HVCI_KMCI_AUDITMODE_ENABLED"},
            {0x1000, L"HVCI_KMCI_STRICTMODE_ENABLED"}, {0x2000, L"HVCI_IUM_ENABLED"}};
        j.begin_arr("options_set");
        for (const auto& [v, name] : bits)
            if (opt & v) j.str(nullptr, name);
        j.end_arr();
        j.boolean("hvci_running", (opt & 0x400) != 0);
    } else {
        j.null("options");
        j.null("hvci_running");
    }
    j.end_obj();

    b.assign(16, 0);
    st = query_info(kSystemIsolatedUserModeInformation, b, rl);
    j.begin_obj("isolated_user_mode");
    write_query(j, kSystemIsolatedUserModeInformation, L"SystemIsolatedUserModeInformation", st, rl, b);
    j.end_obj();

    j.begin_obj("acpi");
    const UINT n = EnumSystemFirmwareTables(kAcpi, nullptr, 0);
    std::vector<DWORD> ids(n / sizeof(DWORD));
    if (n && EnumSystemFirmwareTables(kAcpi, ids.data(), (DWORD)(ids.size() * sizeof(DWORD))) == n) {
        j.null("error");
        j.begin_arr("tables");
        for (DWORD id : ids) j.str(nullptr, widen_acp(std::string((const char*)&id, 4).c_str()));
        j.end_arr();
        for (const char* sig : {"DMAR", "IVRS", "TPM2"}) {
            DWORD id = 0;
            memcpy(&id, sig, 4);
            const bool listed = std::find(ids.begin(), ids.end(), id) != ids.end();
            std::string lower(sig);
            std::transform(lower.begin(), lower.end(), lower.begin(), [](char ch) { return (char)tolower(ch); });
            j.begin_obj(lower.c_str());
            if (!listed) {
                j.boolean("present", false);
            } else {
                std::string t(GetSystemFirmwareTable(kAcpi, id, nullptr, 0), '\0');
                const UINT got = t.empty() ? 0 : GetSystemFirmwareTable(kAcpi, id, t.data(), (DWORD)t.size());
                j.boolean("present", true);
                if (got && got == t.size()) {
                    const std::wstring name = widen_acp(sig);
                    j.num("size", got);
                    j.str("file", L"live/acpi/" + name + L".bin");
                    acpi_out.push_back({name, std::move(t)});
                } else {
                    j.str("error", win32_message(GetLastError()));
                }
            }
            j.end_obj();
        }
    } else {
        j.str("error", win32_message(GetLastError()));
    }
    j.end_obj();

    std::wstring error;
    const Smbios s = read_smbios(error);
    j.begin_obj("smbios");
    if (s.ok) {
        j.str("version", std::to_wstring(s.major) + L"." + std::to_wstring(s.minor));
        j.str("bios_vendor", s.bios_vendor);
        j.str("bios_version", s.bios_version);
        j.str("bios_release_date", s.bios_date);
        j.str("baseboard_manufacturer", s.board_maker);
        j.str("baseboard_product", s.board_product);
        j.str("baseboard_version", s.board_version);
    } else {
        j.str("error", error);
    }
    j.end_obj();
    j.end_obj();
    return j.text();
}

std::string secure_boot_json(std::vector<std::pair<std::wstring, std::string>>& vars) {
    Json j;
    j.begin_obj();
    j.time("taken_utc", now_ft());

    std::vector<uint8_t> b(2, 0);
    ULONG rl = 0;
    LONG st = query_info(kSystemSecureBootInformation, b, rl);
    j.begin_obj("secure_boot_information");
    write_query(j, kSystemSecureBootInformation, L"SystemSecureBootInformation", st, rl, b);
    if (st == 0 && rl >= 2) {
        j.boolean("enabled", b[0] != 0);
        j.boolean("capable", b[1] != 0);
    }
    j.end_obj();

    const wchar_t* const kGlobal = L"{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";
    const wchar_t* const kDb = L"{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}";
    const std::pair<const wchar_t*, const wchar_t*> names[] = {{L"SecureBoot", kGlobal}, {L"SetupMode", kGlobal}, {L"PK", kGlobal},
                                                                {L"KEK", kGlobal},        {L"db", kDb},             {L"dbx", kDb}};
    j.begin_arr("uefi_variables");
    for (const auto& [name, guid] : names) {
        j.begin_obj();
        j.str("name", name);
        j.str("guid", guid);
        std::string data(64 * 1024, '\0');
        DWORD attr = 0, n = 0;
        for (;;) {
            n = GetFirmwareEnvironmentVariableExW(name, guid, data.data(), (DWORD)data.size(), &attr);
            if (n || GetLastError() != ERROR_INSUFFICIENT_BUFFER || data.size() >= 4 * 1024 * 1024) break;
            data.resize(data.size() * 4);
        }
        if (!n) {
            const DWORD err = GetLastError();
            j.boolean("present", false);
            j.num("win32_error", err);
            j.str("error", win32_message(err));
        } else {
            data.resize(n);
            j.boolean("present", true);
            j.num("size", n);
            j.str("attributes", hex32(attr));
            if (n == 1) j.num("value", (uint8_t)data[0]);
            j.str("file", std::wstring(L"live/secureboot/") + name + L".bin");
            vars.push_back({name, std::move(data)});
        }
        j.end_obj();
    }
    j.end_arr();

    j.begin_arr("registry");
    reg_tree_json(j, HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State");
    j.end_arr();
    j.end_obj();
    return j.text();
}

}

LiveDma live_dma() {
    LiveDma d;
    d.pnp = pnp_json();
    d.disks = disks_json();
    d.protections = protections_json(d.acpi);
    d.hardware = hardware_json();
    d.secure_boot = secure_boot_json(d.secure_boot_vars);
    return d;
}
