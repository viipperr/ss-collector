#include "artifacts.h"
#include "dlls.h"
#include "hive.h"
#include "i30.h"
#include "efi.h"
#include "json.h"
#include "log.h"
#include <algorithm>
#include <cstring>
#include <functional>
#include <shlobj.h>

static std::wstring zip_entry(const std::wstring& path) { return widen_utf8(zip_name(path)); }

static std::wstring fmt_mb(uint64_t bytes) {
    wchar_t buf[32];
    swprintf_s(buf, L"%.1f MB", bytes / (1024.0 * 1024.0));
    return buf;
}

static void apply_result(FileRecord& r, const ZipOut::Added& a) {
    r.in_zip = a.ok;
    if (!a.ok) {
        r.status = L"error";
        r.win32_error = a.write_error;
        r.message = L"Could not write to the zip: " + a.zip_error;
        if (a.write_error) r.message += L" (" + win32_message(a.write_error) + L")";
        return;
    }
    r.copied = a.bytes;
    r.sha256 = a.sha256;
    if (a.read_error) {
        r.status = L"partial";
        r.win32_error = a.read_error;
        r.message = L"Read error after " + std::to_wstring(a.bytes) + L" bytes: " + win32_message(a.read_error);
    }
}

void collect_memory(Collect& c, const std::wstring& source, const std::wstring& zip_path, const std::string& data, const wchar_t* method) {
    if (c.medir) {
        c.medir->sumar(data.size());
        return;
    }
    FileRecord r;
    r.source = source;
    r.zip_path = zip_entry(zip_path);
    r.method = method;
    r.source_size = data.size();
    apply_result(r, c.zip.add_memory(zip_name(zip_path), data));
    if (r.status != L"ok") log_warn(r.zip_path + L": " + r.message);
    c.manifest.files.push_back(r);
}

void report_step(const Collect& c, const std::wstring& what, size_t first) {
    if (c.medir || c.in_shadow) return;
    size_t files = 0, errors = 0;
    uint64_t bytes = 0;
    for (size_t i = first; i < c.manifest.files.size(); i++) {
        const FileRecord& f = c.manifest.files[i];
        if (f.in_zip) {
            files++;
            bytes += f.copied;
        }
        errors += f.status == L"error" || f.status == L"partial";
    }
    console_step(what, files, bytes, errors);
}

namespace {
constexpr int kLecturasMax = 5;
constexpr uint64_t kMaxEstable = 256ULL * 1024 * 1024;

class MemSource : public Source {
public:
    std::vector<uint8_t> d;
    size_t pos = 0;
    bool read(void* buf, DWORD n, DWORD& got) override {
        got = (DWORD)std::min<size_t>(n, d.size() - pos);
        if (got) memcpy(buf, d.data() + pos, got);
        pos += got;
        return true;
    }
};

bool read_all(Source& s, std::vector<uint8_t>& out) {
    out.clear();
    out.reserve((size_t)s.size);
    std::vector<uint8_t> b(1u << 20);
    for (;;) {
        DWORD got = 0;
        if (!s.read(b.data(), (DWORD)b.size(), got)) return false;
        if (!got) break;
        out.insert(out.end(), b.data(), b.data() + got);
    }
    return true;
}

void copy_meta(Source& to, const Source& from) {
    to.gap_bytes = from.gap_bytes;
    to.created = from.created;
    to.modified = from.modified;
    to.accessed = from.accessed;
    to.changed = from.changed;
}

std::unique_ptr<Source> stabilize(std::unique_ptr<Source> first, const std::function<std::unique_ptr<Source>()>& reopen, FileRecord& r) {
    if (first->size > kMaxEstable) return first;
    auto mem = std::make_unique<MemSource>();
    copy_meta(*mem, *first);
    if (!read_all(*first, mem->d)) return reopen();
    r.reads = 1;
    std::vector<uint8_t> other;
    bool changed = false;
    while (r.reads < kLecturasMax) {
        auto s = reopen();
        if (!s || !read_all(*s, other)) break;
        r.reads++;
        if (other == mem->d) {
            mem->size = mem->d.size();
            return mem;
        }
        changed = true;
        mem->d.swap(other);
        copy_meta(*mem, *s);
    }
    r.unstable = changed;
    mem->size = mem->d.size();
    return mem;
}
}

static void collect_source(Collect& c, FileRecord r, Source& src, const std::wstring& zip_path) {
    r.source_size = src.size;
    r.created = src.created;
    r.modified = src.modified;
    r.accessed = src.accessed;
    r.changed = src.changed;
    ULONGLONG t0 = GetTickCount64();
    apply_result(r, c.zip.add_stream(zip_name(zip_path), src));
    r.duration_ms = GetTickCount64() - t0;
    if (r.status == L"ok" && r.copied < r.source_size) {
        r.status = L"partial";
        r.message = L"Read " + std::to_wstring(r.copied) + L" of " + std::to_wstring(r.source_size) + L" bytes";
    }
    if (r.status == L"ok" && src.gap_bytes) {
        r.status = L"partial";
        r.message = std::to_wstring(src.gap_bytes) + L" bytes with no data in the source, filled with zeros";
    }
    if (r.status == L"ok" && r.unstable) {
        r.status = L"unstable";
        r.message = L"Kept changing while being read (" + std::to_wstring(r.reads) + L" reads): copied the last one" +
                    (r.message.empty() ? L"" : L". " + r.message);
    }
    if (r.status != L"ok") log_warn(r.source + L": " + r.message);
    c.manifest.files.push_back(r);
}

static void record_error(Collect& c, const std::wstring& source, const std::wstring& zip_path, const wchar_t* method, bool critical, DWORD err, const std::wstring& message) {
    FileRecord r;
    r.source = source;
    r.zip_path = zip_entry(zip_path);
    r.method = method;
    r.critical = critical;
    r.status = L"error";
    r.win32_error = err;
    r.message = message;
    log_warn(source + L": " + message);
    c.manifest.files.push_back(r);
}

static bool not_found(DWORD err) { return err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND; }

static std::wstring in_snapshot(const Collect& c, const std::wstring& path) {
    if (c.vss_device.empty() || path.size() < 3 || _wcsnicmp(path.c_str(), c.system_root.c_str(), 2) != 0) return {};
    return c.vss_device + path.substr(2);
}

static void record_absent(Collect& c, const std::wstring& path, const wchar_t* method, bool critical, DWORD err) {
    FileRecord r;
    r.source = path;
    r.method = method;
    r.status = L"missing";
    r.critical = critical;
    r.win32_error = err;
    if (critical) log_warn(path + L": does not exist");
    c.manifest.files.push_back(r);
}

static bool over_limit(const Collect& c) { return c.zip_limit && c.zip.bytes_written() >= c.zip_limit; }

static void record_omitted(Collect& c, const std::wstring& source, const std::wstring& zip_path) {
    FileRecord r;
    r.source = source;
    r.zip_path = zip_entry(zip_path);
    r.method = L"raw";
    r.status = L"skipped";
    r.message = L"Not copied: the shadow copy size limit was reached";
    c.manifest.files.push_back(r);
}

static void collect_file_offline(Collect& c, const std::wstring& path, const std::wstring& zip_path, bool critical) {
    if (c.in_shadow) {
        DWORD err = 0;
        auto direct = open_direct(path, err);
        if (!direct && not_found(err)) {
            record_absent(c, path, L"vss", critical, err);
            return;
        }
        if (direct) {
            if (over_limit(c)) {
                record_omitted(c, path, zip_path);
                return;
            }
            FileRecord r;
            r.source = path;
            r.zip_path = zip_entry(zip_path);
            r.method = L"vss";
            r.critical = critical;
            collect_source(c, r, *direct, zip_path);
            return;
        }
    }
    RawEntry e;
    if (!c.offline->find(path.substr(c.system_root.size()), e)) {
        record_absent(c, path, L"raw", critical, ERROR_FILE_NOT_FOUND);
        return;
    }
    if (over_limit(c)) {
        record_omitted(c, path, zip_path);
        return;
    }
    std::wstring error;
    auto src = open_raw_entry((*c.volumes)[0].raw, e.entry, error);
    if (!src) {
        if (error.find(L"not read raw") != std::wstring::npos) error += L"; offline mode does not use normal file access, so nothing is written to the disk";
        record_error(c, path, zip_path, L"raw", critical, 0, error);
        return;
    }
    FileRecord r;
    r.source = path;
    r.zip_path = zip_entry(zip_path);
    r.method = L"raw";
    r.critical = critical;
    collect_source(c, r, *src, zip_path);
}

static uint64_t size_for_estimate(const Collect& c, const std::wstring& path);

namespace {
struct Apertura {
    std::unique_ptr<Source> src;
    const wchar_t* method = L"direct";
    std::wstring note;
    std::wstring by_path;
    NtfsVolume* raw_vol = nullptr;
    DWORD err = 0;
    std::wstring raw_error;

    std::unique_ptr<Source> reopen(const std::wstring& path) const {
        DWORD e = 0;
        if (raw_vol) {
            std::wstring er;
            return open_raw_file(raw_vol->raw, path, e, er);
        }
        return open_direct(by_path, e);
    }
};

Apertura open_live(Collect& c, const std::wstring& path) {
    Apertura a;
    DWORD vss_err = 0;
    std::wstring snap = in_snapshot(c, path);
    if (!snap.empty()) {
        a.src = open_direct(snap, vss_err);
        if (a.src) {
            a.method = L"vss";
            a.by_path = snap;
        }
    }
    if (!a.src) {
        a.src = open_direct(path, a.err);
        a.by_path = path;
    }
    if (!a.src && !not_found(a.err)) {
        std::wstring direct_error = win32_message(a.err);
        for (auto& v : *c.volumes) {
            if (v.letter.empty() || _wcsnicmp(path.c_str(), (v.letter + L":").c_str(), 2) != 0) continue;
            DWORD raw_err = 0;
            std::wstring raw_error;
            a.src = open_raw_file(v.raw, path, raw_err, raw_error);
            a.method = L"raw";
            if (a.src) {
                a.raw_vol = &v;
                a.note = L"Raw read of a file in use (" + direct_error + L"): data not yet written to disk may be missing";
            } else {
                a.raw_error = direct_error + L" Raw: " + raw_error;
            }
            break;
        }
    }
    if (a.src && a.note.empty() && vss_err && !not_found(vss_err)) a.note = L"Snapshot: " + win32_message(vss_err);
    return a;
}
}

static void record_open_failure(Collect& c, const Apertura& a, const std::wstring& path, const std::wstring& zip_path, bool critical) {
    if (!a.raw_error.empty()) record_error(c, path, zip_path, L"raw", critical, a.err, a.raw_error);
    else if (not_found(a.err)) record_absent(c, path, a.method, critical, a.err);
    else record_error(c, path, zip_path, a.method, critical, a.err, win32_message(a.err));
}

void collect_file(Collect& c, const std::wstring& path, const std::wstring& zip_path, bool critical) {
    if (c.medir) {
        c.medir->sumar(size_for_estimate(c, path));
        return;
    }
    if (c.offline) {
        collect_file_offline(c, path, zip_path, critical);
        return;
    }
    Apertura a = open_live(c, path);
    if (!a.src) {
        record_open_failure(c, a, path, zip_path, critical);
        return;
    }
    FileRecord r;
    r.source = path;
    r.zip_path = zip_entry(zip_path);
    r.method = a.method;
    r.critical = critical;
    r.message = a.note;
    auto src = stabilize(std::move(a.src), [&]() { return a.reopen(path); }, r);
    if (!src) {
        record_error(c, path, zip_path, a.method, critical, 0, L"Could not reopen it to read it whole");
        return;
    }
    collect_source(c, r, *src, zip_path);
}

static bool has_ext(const std::wstring& name, const wchar_t* ext) {
    size_t n = wcslen(ext);
    return name.size() >= n && _wcsicmp(name.c_str() + name.size() - n, ext) == 0;
}

static bool is_dump(const std::wstring& name) { return has_ext(name, L".dmp") || has_ext(name, L".hdmp") || has_ext(name, L".mdmp"); }

static std::wstring dump_program(const std::wstring& dir, const std::wstring& name) {
    std::wstring folder = dir.substr(dir.find_last_of(L'\\') + 1);
    size_t a = folder.find(L'_');
    if (a != std::wstring::npos && (folder.rfind(L"AppCrash", 0) == 0 || folder.rfind(L"Critical", 0) == 0 || folder.rfind(L"AppHang", 0) == 0 || folder.rfind(L"Kernel", 0) == 0)) {
        size_t b = folder.find(L'_', a + 1);
        return folder.substr(a + 1, b == std::wstring::npos ? b : b - a - 1);
    }
    std::wstring lower = name;
    for (auto& ch : lower) ch = towlower(ch);
    size_t e = lower.find(L".exe");
    if (e != std::wstring::npos) return name.substr(0, e + 4);
    return name.substr(0, name.find_last_of(L'.'));
}

namespace {
struct DirItem {
    std::wstring name;
    bool directory = false, reparse = false;
    DWORD tag = 0;
    uint64_t size = 0;
    FILETIME modified{};
};
}

static void raw_size_and_date(const Collect& c, uint64_t entry, uint64_t& size, FILETIME& modified) {
    NtfsStream s;
    std::wstring error;
    if (!(*c.volumes)[0].raw->get_stream(entry, L"", s, error)) return;
    size = s.real_size;
    modified = s.modified;
}

static DWORD list_dir(const Collect& c, const std::wstring& dir, std::vector<DirItem>& items) {
    bool by_path = !c.offline || c.in_shadow;
    if (c.in_shadow) {
        WIN32_FIND_DATAW probe;
        HANDLE h = FindFirstFileExW((dir + L"\\*").c_str(), FindExInfoBasic, &probe, FindExSearchNameMatch, nullptr, 0);
        if (h == INVALID_HANDLE_VALUE) {
            DWORD err = GetLastError();
            if (not_found(err)) return err;
            by_path = false;
        } else {
            FindClose(h);
        }
    }
    if (!by_path) {
        RawEntry e;
        if (!c.offline->find(dir.substr(c.system_root.size()), e) || !e.directory) return ERROR_PATH_NOT_FOUND;
        const auto* kids = c.offline->children(e.entry);
        if (!kids) return 0;
        for (const auto& k : *kids) {
            DirItem i;
            i.name = k.name;
            i.directory = k.directory;
            i.reparse = k.reparse_tag && k.reparse_tag != kReparseWof;
            i.tag = k.reparse_tag;
            if (!k.directory && is_dump(k.name)) raw_size_and_date(c, k.entry, i.size, i.modified);
            items.push_back(std::move(i));
        }
        return 0;
    }
    WIN32_FIND_DATAW fd;
    std::wstring snap = in_snapshot(c, dir);
    HANDLE h = INVALID_HANDLE_VALUE;
    if (!snap.empty()) h = FindFirstFileExW((snap + L"\\*").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) h = FindFirstFileExW(long_path(dir + L"\\*").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        DirItem i;
        i.name = std::move(name);
        i.directory = fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY;
        i.reparse = fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT;
        i.tag = fd.dwReserved0;
        i.size = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        i.modified = fd.ftLastWriteTime;
        items.push_back(std::move(i));
    } while (FindNextFileW(h, &fd));
    DWORD err = GetLastError();
    FindClose(h);
    if (err != ERROR_NO_MORE_FILES) log_warn(dir + L": listing interrupted: " + win32_message(err));
    return 0;
}

long long collect_tree(Collect& c, const std::wstring& dir, const std::wstring& zip_prefix, const TreeOpts& opts) {
    const wchar_t* method = c.in_shadow ? L"vss" : c.offline ? L"raw" : L"direct";
    std::vector<DirItem> items;
    DWORD err = list_dir(c, dir, items);
    if (err) {
        FileRecord r;
        r.source = dir;
        r.method = method;
        r.win32_error = err;
        if (not_found(err)) {
            r.status = L"missing";
            c.manifest.files.push_back(r);
            return -2;
        }
        r.status = L"error";
        r.message = L"Could not list the folder: " + win32_message(err);
        log_warn(dir + L": " + r.message);
        c.manifest.files.push_back(r);
        return -1;
    }
    long long count = 0;
    for (const auto& i : items) {
        std::wstring path = dir + L"\\" + i.name;
        std::wstring entry = zip_prefix + L"/" + i.name;
        if (i.reparse) {
            FileRecord r;
            r.source = path;
            r.method = method;
            r.message = L"Reparse point, not followed. Tag " + hex_str(i.tag);
            c.manifest.files.push_back(r);
        } else if (i.directory) {
            long long sub = collect_tree(c, path, entry, opts);
            if (sub > 0) count += sub;
        } else if (is_dump(i.name) && opts.skip_dumps) {
            continue;
        } else if (is_dump(i.name)) {
            DumpRec d;
            d.path = path;
            d.name = i.name;
            d.program = dump_program(dir, i.name);
            d.size = i.size;
            d.modified = i.modified;
            c.manifest.dumps.push_back(d);
        } else if (!opts.dumps_only && opts.max_size && i.size > opts.max_size && (!opts.only_ext || has_ext(i.name, opts.only_ext))) {
            if (c.medir) continue;
            FileRecord r;
            r.source = path;
            r.method = method;
            r.source_size = i.size;
            r.status = L"skipped";
            r.message = L"Larger than " + std::to_wstring(opts.max_size / (1024 * 1024)) + L" MB: not copied";
            log_info(path + L": " + r.message);
            c.manifest.files.push_back(r);
        } else if (!opts.dumps_only && (!opts.only_ext || has_ext(i.name, opts.only_ext))) {
            bool critical = false;
            for (const auto& k : opts.critical_names) critical |= _wcsicmp(k.c_str(), i.name.c_str()) == 0;
            collect_file(c, path, entry, critical);
            count++;
        }
    }
    return count;
}

static void collect_prefetch(Collect& c, const std::wstring& win) {
    std::wstring dir = win + L"\\Prefetch";
    long long n = collect_tree(c, dir, L"prefetch");
    if (n < 0) {
        c.manifest.finding(L"prefetch_unreadable", L"Could not read the Prefetch folder: " + dir);
    } else if (n == 0) {
        DWORD v = 0;
        bool ok = !c.offline && reg_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters", L"EnablePrefetcher", v);
        c.manifest.finding(L"prefetch_empty", L"The Prefetch folder is empty. EnablePrefetcher = " + (ok ? std::to_wstring(v) : std::wstring(L"not available")));
    } else {
        log_info(L"Prefetch: " + std::to_wstring(n) + L" files");
    }
}

namespace {
constexpr int kIntentosHive = 10;
constexpr uint64_t kMaxConjunto = 512ULL * 1024 * 1024;

struct Leido {
    bool presente = false;
    std::vector<uint8_t> d;
    uint64_t gap_bytes = 0;
    FILETIME created{}, modified{}, accessed{}, changed{};
};

struct Conjunto {
    int intento = 0;
    Leido f[3];
    HiveCheck check;
};

bool iguales(const Conjunto& a, const Conjunto& b) {
    for (int i = 0; i < 3; i++)
        if (a.f[i].presente != b.f[i].presente || a.f[i].d != b.f[i].d) return false;
    return true;
}

void esperar_entre_intentos() {
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    Sleep(1000 + (DWORD)(t.QuadPart % 1001));
}
}

static void collect_hive(Collect& c, const std::wstring& path, const std::wstring& zip_path, bool critical) {
    const std::wstring rutas[3] = {path, path + L".LOG1", path + L".LOG2"};
    const std::wstring zips[3] = {zip_path, zip_path + L".LOG1", zip_path + L".LOG2"};
    auto por_separado = [&] {
        collect_file(c, rutas[0], zips[0], critical);
        collect_file(c, rutas[1], zips[1], false);
        collect_file(c, rutas[2], zips[2], false);
    };
    if (c.offline || c.medir) {
        por_separado();
        return;
    }
    Apertura a[3];
    for (int i = 0; i < 3; i++) a[i] = open_live(c, rutas[i]);
    bool hay[3], juntos = a[0].src != nullptr;
    uint64_t total = 0;
    for (int i = 0; i < 3; i++) {
        hay[i] = a[i].src != nullptr;
        if (hay[i]) total += a[i].src->size;
        else if (i > 0 && !(a[i].raw_error.empty() && not_found(a[i].err))) juntos = false;
    }
    if (!juntos || total > kMaxConjunto) {
        for (auto& x : a) x.src.reset();
        por_separado();
        return;
    }

    auto leer = [&](int intento, Conjunto& s) -> bool {
        s.intento = intento;
        for (int i = 0; i < 3; i++) {
            Leido& l = s.f[i];
            l = Leido();
            if (!hay[i]) continue;
            std::unique_ptr<Source> src = intento == 1 ? std::move(a[i].src) : a[i].reopen(rutas[i]);
            if (!src || !read_all(*src, l.d)) return false;
            l.presente = true;
            l.gap_bytes = src->gap_bytes;
            l.created = src->created;
            l.modified = src->modified;
            l.accessed = src->accessed;
            l.changed = src->changed;
        }
        s.check = check_hive(s.f[0].d, s.f[1].presente ? &s.f[1].d : nullptr, s.f[2].presente ? &s.f[2].d : nullptr);
        return true;
    };

    auto prev = std::make_shared<Conjunto>(), cur = std::make_shared<Conjunto>();
    if (!leer(1, *prev)) {
        prev.reset();
        por_separado();
        return;
    }
    int hechos = 1;
    bool estable = false, sin_releer = false;
    std::shared_ptr<Conjunto> mejor = prev->check.usable() ? prev : nullptr, guardar;
    while (hechos < kIntentosHive) {
        if (hechos >= 2) esperar_entre_intentos();
        if (!leer(hechos + 1, *cur)) {
            sin_releer = true;
            break;
        }
        hechos++;
        if (iguales(*cur, *prev)) {
            estable = true;
            guardar = cur;
            break;
        }
        if (cur->check.usable()) mejor = cur;
        std::swap(prev, cur);
        if (cur == mejor) cur = std::make_shared<Conjunto>();
    }
    if (!guardar) guardar = mejor ? mejor : prev;

    std::wstring motivo;
    if (estable) {
        motivo = L"Stable: attempts " + std::to_wstring(hechos - 1) + L" and " + std::to_wstring(hechos) + L" identical";
    } else {
        motivo = L"Kept changing over " + std::to_wstring(hechos) + L" attempts" + (sin_releer ? L" (could not read it again)" : L"") +
                 L"; saved attempt " + std::to_wstring(guardar->intento) +
                 (guardar->check.usable() ? L", the last clean or repairable one" : L", the last one: none could be repaired with its .LOG files");
    }
    for (int i = 0; i < 3; i++) {
        Leido& l = guardar->f[i];
        if (!l.presente) {
            record_open_failure(c, a[i], rutas[i], zips[i], i == 0 && critical);
            continue;
        }
        FileRecord r;
        r.source = rutas[i];
        r.zip_path = zip_entry(zips[i]);
        r.method = a[i].method;
        r.critical = i == 0 && critical;
        r.reads = hechos;
        r.attempt = guardar->intento;
        if (i == 0) {
            r.hive_state = guardar->check.nombre();
            r.message = motivo + L". " + guardar->check.detalle;
        } else {
            r.message = L"From attempt " + std::to_wstring(guardar->intento) + L", the same as the hive";
        }
        if (!estable) {
            r.status = L"unstable";
            r.usable = guardar->check.usable();
        }
        MemSource m;
        m.d = std::move(l.d);
        m.size = m.d.size();
        m.gap_bytes = l.gap_bytes;
        m.created = l.created;
        m.modified = l.modified;
        m.accessed = l.accessed;
        m.changed = l.changed;
        collect_source(c, r, m, zips[i]);
    }
}

static void load_profiles(Manifest& m) {
    const wchar_t* key = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
    HKEY h;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_READ, &h) != ERROR_SUCCESS) {
        m.finding(L"profiles_unreadable", L"Could not read ProfileList");
        return;
    }
    wchar_t sid[256];
    for (DWORD i = 0;; i++) {
        DWORD n = ARRAYSIZE(sid);
        if (RegEnumKeyExW(h, i, sid, &n, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wstring raw;
        if (!reg_str(h, sid, L"ProfileImagePath", raw)) continue;
        wchar_t path[MAX_PATH * 4];
        DWORD len = ExpandEnvironmentStringsW(raw.c_str(), path, ARRAYSIZE(path));
        if (len == 0 || len > ARRAYSIZE(path)) continue;
        ProfileRec p;
        p.sid = sid;
        p.path = path;
        p.zip_name = p.path.substr(p.path.find_last_of(L'\\') + 1);
        for (const auto& o : m.profiles)
            if (_wcsicmp(o.zip_name.c_str(), p.zip_name.c_str()) == 0) p.zip_name += L"_" + p.sid;
        m.profiles.push_back(p);
    }
    RegCloseKey(h);
}

static void load_profiles_offline(Collect& c) {
    std::vector<DirItem> items;
    const std::wstring users = c.system_root + L"\\Users";
    if (list_dir(c, users, items)) {
        c.manifest.finding(L"profiles_unreadable", L"Could not read " + users);
    } else {
        for (const auto& i : items) {
            if (!i.directory || i.reparse) continue;
            ProfileRec p;
            p.path = users + L"\\" + i.name;
            p.zip_name = i.name;
            c.manifest.profiles.push_back(p);
        }
    }
    const std::pair<const wchar_t*, const wchar_t*> servicio[] = {{L"LocalService", L"S-1-5-19"}, {L"NetworkService", L"S-1-5-20"}};
    for (const auto& [name, sid] : servicio) {
        ProfileRec p;
        p.sid = sid;
        p.path = c.system_root + L"\\Windows\\ServiceProfiles\\" + name;
        RawEntry e;
        if (!c.offline->find(p.path.substr(c.system_root.size()), e) || !e.directory) {
            c.manifest.finding(L"service_profile_missing", L"Does not exist: " + p.path);
            continue;
        }
        p.zip_name = name;
        for (const auto& o : c.manifest.profiles)
            if (_wcsicmp(o.zip_name.c_str(), p.zip_name.c_str()) == 0) p.zip_name += L"_" + p.sid;
        c.manifest.profiles.push_back(p);
    }
}

namespace {
bool name_ends(const std::wstring& s, const wchar_t* suf) {
    const size_t n = wcslen(suf);
    return s.size() >= n && _wcsicmp(s.c_str() + s.size() - n, suf) == 0;
}
bool name_starts(const std::wstring& s, const wchar_t* pre) { return _wcsnicmp(s.c_str(), pre, wcslen(pre)) == 0; }
bool anydesk_log(const std::wstring& n) {
    std::wstring l = n;
    std::transform(l.begin(), l.end(), l.begin(), towlower);
    return l.find(L".trace") != std::wstring::npos || name_ends(l, L"_trace.txt");
}
bool rustdesk_log(const std::wstring& n) { return name_ends(n, L".log"); }
bool teamviewer_log(const std::wstring& n) { return name_ends(n, L".log") || (name_starts(n, L"Connections") && name_ends(n, L".txt")); }
bool parsec_log(const std::wstring& n) { return name_starts(n, L"log"); }

long long collect_matching(Collect& c, const std::wstring& dir, const std::wstring& zip_prefix, bool (*want)(const std::wstring&), bool recursive) {
    std::vector<DirItem> items;
    DWORD err = list_dir(c, dir, items);
    if (err) {
        if (not_found(err)) return -2;
        FileRecord r;
        r.source = dir;
        r.method = c.in_shadow ? L"vss" : c.offline ? L"raw" : L"direct";
        r.win32_error = err;
        r.status = L"error";
        r.message = L"Could not list the folder: " + win32_message(err);
        log_warn(dir + L": " + r.message);
        c.manifest.files.push_back(r);
        return -1;
    }
    long long n = 0;
    for (const auto& i : items) {
        if (i.reparse) continue;
        const std::wstring path = dir + L"\\" + i.name, entry = zip_prefix + L"/" + i.name;
        if (i.directory) {
            if (!recursive) continue;
            long long sub = collect_matching(c, path, entry, want, true);
            if (sub > 0) n += sub;
        } else if (want(i.name)) {
            collect_file(c, path, entry, false);
            n++;
        }
    }
    return n;
}

struct RemoteRoots {
    std::wstring program_data, program_files, program_files_x86;
    std::vector<std::pair<std::wstring, std::wstring>> profiles;
};

void collect_remote_logs(Collect& c, const RemoteRoots& r, const std::wstring& prefix) {
    struct Place {
        std::wstring dir, zip;
        bool (*want)(const std::wstring&);
        bool recursive;
    };
    struct Tool {
        const wchar_t* name;
        std::vector<Place> places;
    };
    Tool tools[4] = {{L"AnyDesk", {}}, {L"RustDesk", {}}, {L"TeamViewer", {}}, {L"Parsec", {}}};
    tools[0].places.push_back({r.program_data + L"\\AnyDesk", L"ProgramData", anydesk_log, false});
    tools[2].places.push_back({r.program_files + L"\\TeamViewer", L"Program Files", teamviewer_log, false});
    if (!r.program_files_x86.empty()) tools[2].places.push_back({r.program_files_x86 + L"\\TeamViewer", L"Program Files (x86)", teamviewer_log, false});
    tools[3].places.push_back({r.program_data + L"\\Parsec", L"ProgramData", parsec_log, false});
    for (const auto& [path, zip] : r.profiles) {
        const std::wstring roaming = path + L"\\AppData\\Roaming", z = L"users/" + zip;
        tools[0].places.push_back({roaming + L"\\AnyDesk", z, anydesk_log, false});
        tools[1].places.push_back({roaming + L"\\RustDesk\\log", z, rustdesk_log, true});
        tools[2].places.push_back({roaming + L"\\TeamViewer", z, teamviewer_log, false});
        tools[3].places.push_back({roaming + L"\\Parsec", z, parsec_log, false});
    }
    for (const auto& t : tools) {
        long long files = 0;
        int folders = 0;
        for (const auto& p : t.places) {
            long long n = collect_matching(c, p.dir, prefix + L"remote/" + t.name + L"/" + p.zip, p.want, p.recursive);
            if (n == -2) continue;
            folders++;
            if (n > 0) files += n;
        }
        if (c.in_shadow) continue;
        if (folders == 0) log_info(std::wstring(L"  ") + t.name + L": not present");
        else log_info(std::wstring(L"  ") + t.name + L": " + std::to_wstring(files) + L" log files in " + std::to_wstring(folders) + L" folders");
    }
}

DWORD read_small(Collect& c, const std::wstring& path, std::vector<uint8_t>& out, FILETIME& modified) {
    std::unique_ptr<Source> src;
    DWORD err = 0;
    if (!c.offline) {
        Apertura a = open_live(c, path);
        src = std::move(a.src);
        err = a.err;
    } else {
        if (c.in_shadow) {
            src = open_direct(path, err);
            if (!src && not_found(err)) return err;
        }
        if (!src) {
            RawEntry e;
            if (!c.offline->find(path.substr(c.system_root.size()), e)) return ERROR_FILE_NOT_FOUND;
            std::wstring error;
            src = open_raw_entry((*c.volumes)[0].raw, e.entry, error);
        }
    }
    if (!src) return err ? err : ERROR_READ_FAULT;
    if (src->size > 64ULL * 1024 * 1024) return ERROR_FILE_TOO_LARGE;
    modified = src->modified;
    return read_all(*src, out) ? 0 : ERROR_READ_FAULT;
}

std::string discord_user_id(const std::string& t) {
    std::vector<std::string> stack;
    std::string key;
    for (size_t i = 0; i < t.size(); i++) {
        const char ch = t[i];
        if (ch == '"') {
            std::string str;
            size_t j = i + 1;
            while (j < t.size() && t[j] != '"') {
                if (t[j] == '\\' && j + 1 < t.size()) j++;
                str += t[j++];
            }
            const size_t k = t.find_first_not_of(" \t\r\n", j + 1);
            if (k != std::string::npos && t[k] == ':') {
                key = str;
                if (str == "id" && stack.size() == 3 && stack[1] == "scope" && stack[2] == "user") {
                    size_t v = t.find_first_not_of(" \t\r\n", k + 1);
                    if (v == std::string::npos) return {};
                    if (t[v] == '"') v++;
                    size_t w = v;
                    while (w < t.size() && t[w] >= '0' && t[w] <= '9') w++;
                    const std::string id = t.substr(v, w - v);
                    return id.size() >= 15 && id.size() <= 21 ? id : std::string();
                }
            }
            i = j;
            continue;
        }
        if (ch == '{' || ch == '[') {
            stack.push_back(key);
            key.clear();
        } else if (ch == '}' || ch == ']') {
            if (!stack.empty()) stack.pop_back();
            key.clear();
        } else if (ch == ',') {
            key.clear();
        }
    }
    return {};
}

int collect_discord_ids(Collect& c, const std::vector<std::pair<std::wstring, std::wstring>>& profiles, const std::wstring& prefix) {
    const std::pair<const wchar_t*, const wchar_t*> clients[] = {{L"Discord", L"discord"}, {L"Discord PTB", L"discordptb"}, {L"Discord Canary", L"discordcanary"}};
    int found = 0;
    if (c.medir) return 0;
    for (const auto& [path, zip] : profiles) {
        Json j;
        j.begin_obj();
        j.str("source", L"AppData\\Roaming\\<client>\\sentry\\scope_v3.json, scope.user.id (the file is not copied)");
        j.begin_arr("clients");
        int present = 0;
        for (const auto& [name, folder] : clients) {
            const std::wstring file = path + L"\\AppData\\Roaming\\" + folder + L"\\sentry\\scope_v3.json";
            std::vector<uint8_t> data;
            FILETIME modified{};
            const DWORD err = read_small(c, file, data, modified);
            if (err && not_found(err)) continue;
            present++;
            j.begin_obj();
            j.str("client", name);
            j.str("file", file);
            if (err) {
                j.null("user_id");
                j.num("win32_error", err);
                j.str("error", win32_message(err));
            } else {
                j.time("file_modified_utc", modified);
                const std::string id = discord_user_id(std::string(data.begin(), data.end()));
                if (id.empty()) j.null("user_id");
                else {
                    j.str("user_id", std::wstring(id.begin(), id.end()));
                    found++;
                }
            }
            j.end_obj();
        }
        j.end_arr();
        j.end_obj();
        if (present) collect_memory(c, L"extract:" + path + L" Discord", prefix + L"users/" + zip + L"/discord.json", j.text(), L"extract");
    }
    return found;
}
}

void collect_system(Collect& c) {
    std::wstring win, program_data = L"C:\\ProgramData";
    if (c.offline) {
        win = c.system_root + L"\\Windows";
        program_data = c.system_root + L"\\ProgramData";
    } else {
        wchar_t buf[MAX_PATH];
        GetSystemWindowsDirectoryW(buf, MAX_PATH);
        win = buf;
        PWSTR pd = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &pd))) program_data = pd;
        CoTaskMemFree(pd);
    }
    const std::wstring sys = win + L"\\System32";

    log_info(L"Registry and Amcache");
    size_t first = c.manifest.files.size();
    collect_hive(c, sys + L"\\config\\SYSTEM", L"registry/SYSTEM", true);
    collect_hive(c, sys + L"\\config\\SOFTWARE", L"registry/SOFTWARE", false);
    report_step(c, L"Registry (SYSTEM, SOFTWARE)", first);
    first = c.manifest.files.size();
    collect_hive(c, win + L"\\AppCompat\\Programs\\Amcache.hve", L"registry/Amcache.hve", false);
    report_step(c, L"Amcache", first);

    log_info(L"Event logs");
    first = c.manifest.files.size();
    TreeOpts evtx;
    evtx.critical_names = {L"Microsoft-Windows-PowerShell%4Operational.evtx", L"Windows PowerShell.evtx"};
    const std::wstring logs = sys + L"\\winevt\\Logs";
    long long n = collect_tree(c, logs, L"evtx", evtx);
    log_info(L"  " + std::to_wstring(n) + L" files");
    for (const auto& k : evtx.critical_names) {
        const std::wstring want = L"\\" + k;
        bool found = false;
        for (const auto& f : c.manifest.files) found |= f.source.size() >= want.size() && _wcsicmp(f.source.c_str() + f.source.size() - want.size(), want.c_str()) == 0;
        if (!found) {
            FileRecord r;
            r.source = logs + want;
            r.method = L"direct";
            r.status = L"missing";
            r.critical = true;
            log_warn(r.source + L": does not exist");
            c.manifest.files.push_back(r);
        }
    }
    report_step(c, L"Event logs", first);

    log_info(L"SRUM and Prefetch");
    first = c.manifest.files.size();
    collect_tree(c, sys + L"\\sru", L"srum");
    report_step(c, L"SRUM", first);
    first = c.manifest.files.size();
    collect_prefetch(c, win);
    report_step(c, L"Prefetch", first);

    log_info(L"Measured Boot, setupapi and Defender");
    TreeOpts logs_only;
    logs_only.only_ext = L".log";
    first = c.manifest.files.size();
    n = collect_tree(c, win + L"\\Logs\\MeasuredBoot", L"measuredboot", logs_only);
    if (n <= 0) c.manifest.finding(L"measured_boot_missing", L"No Measured Boot logs");
    report_step(c, L"Measured Boot logs", first);
    first = c.manifest.files.size();
    {
        std::vector<DirItem> inf;
        std::vector<std::wstring> names;
        if (list_dir(c, win + L"\\INF", inf) == 0) {
            for (const auto& i : inf) {
                std::wstring l = i.name;
                std::transform(l.begin(), l.end(), l.begin(), towlower);
                const bool log = l.size() > 4 && l.compare(l.size() - 4, 4, L".log") == 0;
                if (!i.directory && log && (l.rfind(L"setupapi.dev", 0) == 0 || l.rfind(L"setupapi.app", 0) == 0)) names.push_back(i.name);
            }
        }
        if (std::none_of(names.begin(), names.end(), [](const std::wstring& s) { return _wcsicmp(s.c_str(), L"setupapi.dev.log") == 0; }))
            names.push_back(L"setupapi.dev.log");
        std::sort(names.begin(), names.end());
        for (const auto& name : names) collect_file(c, win + L"\\INF\\" + name, L"setupapi/" + name, false);
    }
    report_step(c, L"setupapi", first);
    first = c.manifest.files.size();
    collect_tree(c, program_data + L"\\Microsoft\\Windows Defender\\Support", L"defender/Support");
    collect_tree(c, program_data + L"\\Microsoft\\Windows Defender\\Scans\\History", L"defender/Scans/History");
    report_step(c, L"Windows Defender history", first);
    first = c.manifest.files.size();
    {
        TreeOpts q;
        q.skip_dumps = true;
        q.max_size = 50ULL * 1024 * 1024;
        const std::wstring quarantine = program_data + L"\\Microsoft\\Windows Defender\\Quarantine";
        collect_tree(c, quarantine + L"\\Entries", L"defender/Quarantine/Entries", q);
        collect_tree(c, quarantine + L"\\ResourceData", L"defender/Quarantine/ResourceData", q);
    }
    report_step(c, L"Windows Defender quarantine", first);

    log_info(L"WER reports, scheduled tasks and PCA");
    first = c.manifest.files.size();
    collect_tree(c, program_data + L"\\Microsoft\\Windows\\WER", L"wer");
    report_step(c, L"WER reports", first);
    first = c.manifest.files.size();
    collect_tree(c, sys + L"\\Tasks", L"tasks/System32");
    collect_tree(c, win + L"\\Tasks", L"tasks/legacy");
    report_step(c, L"Scheduled tasks", first);
    first = c.manifest.files.size();
    collect_tree(c, win + L"\\appcompat\\pca", L"pca");
    report_step(c, L"PCA", first);

    log_info(L"User profiles");
    first = c.manifest.files.size();
    if (c.offline) load_profiles_offline(c);
    else load_profiles(c.manifest);
    TreeOpts dumps;
    dumps.dumps_only = true;
    for (const auto& p : c.manifest.profiles) {
        const std::wstring u = L"users/" + p.zip_name;
        collect_hive(c, p.path + L"\\NTUSER.DAT", u + L"/NTUSER.DAT", false);
        collect_hive(c, p.path + L"\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat", u + L"/UsrClass.dat", false);
        collect_tree(c, p.path + L"\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine", u + L"/PSReadLine");
        collect_tree(c, p.path + L"\\AppData\\Local\\Microsoft\\Windows\\PowerShell", u + L"/PowerShell_Local");
        collect_tree(c, p.path + L"\\AppData\\Roaming\\Microsoft\\Windows\\Recent", u + L"/Recent");
        collect_tree(c, p.path + L"\\AppData\\Local\\Microsoft\\Windows\\WER", u + L"/WER");
        collect_tree(c, p.path + L"\\AppData\\Local\\CrashDumps", u + L"/CrashDumps", dumps);
    }
    report_step(c, L"User profiles (" + std::to_wstring(c.manifest.profiles.size()) + L")", first);

    log_info(L"Remote access logs");
    first = c.manifest.files.size();
    {
        RemoteRoots r;
        r.program_data = program_data;
        r.program_files = c.system_root + L"\\Program Files";
        r.program_files_x86 = c.system_root + L"\\Program Files (x86)";
        if (!c.offline) {
            PWSTR pf = nullptr;
            if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64, 0, nullptr, &pf))) r.program_files = pf;
            CoTaskMemFree(pf);
            pf = nullptr;
            if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFilesX86, 0, nullptr, &pf))) r.program_files_x86 = pf;
            CoTaskMemFree(pf);
        }
        for (const auto& p : c.manifest.profiles) r.profiles.emplace_back(p.path, p.zip_name);
        collect_remote_logs(c, r, L"");
    }
    report_step(c, L"Remote access logs", first);

    first = c.manifest.files.size();
    {
        std::vector<std::pair<std::wstring, std::wstring>> profiles;
        for (const auto& p : c.manifest.profiles) profiles.emplace_back(p.path, p.zip_name);
        const int ids = collect_discord_ids(c, profiles, L"");
        log_info(L"Discord account IDs: " + std::to_wstring(ids));
    }
    report_step(c, L"Discord account IDs", first);

    collect_system_dlls(c);

    collect_i30(c);
    collect_efi(c);

    size_t before = c.manifest.dumps.size();
    collect_tree(c, win + L"\\Minidump", L"minidump", dumps);
    WIN32_FILE_ATTRIBUTE_DATA fa;
    std::wstring memory = win + L"\\MEMORY.DMP";
    RawEntry mem_entry;
    if (c.offline) {
        if (c.offline->find(memory.substr(c.system_root.size()), mem_entry)) {
            DumpRec d;
            d.path = memory;
            d.name = L"MEMORY.DMP";
            raw_size_and_date(c, mem_entry.entry, d.size, d.modified);
            c.manifest.dumps.push_back(d);
        }
    } else if (GetFileAttributesExW(long_path(memory).c_str(), GetFileExInfoStandard, &fa)) {
        DumpRec d;
        d.path = memory;
        d.name = L"MEMORY.DMP";
        d.size = ((uint64_t)fa.nFileSizeHigh << 32) | fa.nFileSizeLow;
        d.modified = fa.ftLastWriteTime;
        c.manifest.dumps.push_back(d);
    }
    for (size_t i = before; i < c.manifest.dumps.size(); i++) c.manifest.dumps[i].program = L"Windows (blue screen)";
}

void vss_list_before(Collect& c) {
    VssRecord& v = c.manifest.vss;
    HRESULT hr = vss_list(v.before);
    v.list_before_ok = SUCCEEDED(hr);
    if (FAILED(hr)) {
        v.errors.push_back(L"List shadow copies: " + hex_str((uint32_t)hr) + L" " + vss_error_name(hr));
        c.manifest.finding(L"shadow_copies_not_listed", L"Could not list the shadow copies: " + vss_error_name(hr) + L" (" + hex_str((uint32_t)hr) + L"). There may be some");
    } else {
        log_info(L"Existing shadow copies: " + std::to_wstring(v.before.size()));
    }
}

void list_diff_areas(Collect& c) {
    VssRecord& v = c.manifest.vss;
    v.diff_areas.clear();
    wchar_t name[MAX_PATH];
    HANDLE h = FindFirstVolumeW(name, MAX_PATH);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        HRESULT hr = vss_diff_areas(name, v.diff_areas);
        if (FAILED(hr) && hr != E_INVALIDARG) v.errors.push_back(std::wstring(L"Shadow storage of ") + name + L": " + hex_str((uint32_t)hr));
    } while (FindNextVolumeW(h, name, MAX_PATH));
    FindVolumeClose(h);
}

void vss_begin(Collect& c, VssSnapshot& snap, bool create) {
    VssRecord& v = c.manifest.vss;
    v.attempted = create;
    if (create) v.context = L"VSS_CTX_FILE_SHARE_BACKUP";
    const std::wstring root = c.system_root + L"\\";
    v.volume = root;
    HRESULT hr;
    ULARGE_INTEGER avail{};
    GetDiskFreeSpaceExW(root.c_str(), &avail, nullptr, nullptr);
    v.free_bytes_before = avail.QuadPart;

    if (!create) {
        log_info(L"No snapshot of its own: files Windows has in use are read raw");
        return;
    }
    log_info(L"Creating a snapshot of " + c.system_root + L" (no writers, not persistent)");
    hr = snap.create(root);
    v.retries = snap.retries;
    if (FAILED(hr)) {
        v.errors.push_back(L"Create snapshot: " + hex_str((uint32_t)hr) + L" " + vss_error_name(hr));
        c.manifest.non_critical_failure = true;
        c.manifest.finding(L"vss_unavailable", L"Could not create the snapshot: " + vss_error_name(hr) + L" (" + hex_str((uint32_t)hr) + L")");
        return;
    }
    v.created_ok = true;
    v.id = snap.id;
    v.set_id = snap.set_id;
    v.device = snap.device;
    v.created = snap.created;
    c.vss_device = snap.device;
    log_info(L"Snapshot " + snap.id);
}

void vss_end(Collect& c, VssSnapshot& snap) {
    VssRecord& v = c.manifest.vss;
    c.vss_device.clear();
    if (v.created_ok) {
        bool deleted = false;
        HRESULT hr = snap.remove(deleted);
        v.deleted = deleted;
        if (FAILED(hr) || !deleted) {
            v.errors.push_back(L"Delete snapshot: " + hex_str((uint32_t)hr) + L" " + vss_error_name(hr));
            log_warn(L"Could not delete snapshot " + v.id + L"; Windows releases it on exit");
        }
    }
    HRESULT hr = vss_list(v.after);
    v.list_after_ok = SUCCEEDED(hr);
    if (FAILED(hr)) {
        v.errors.push_back(L"List shadow copies at the end: " + hex_str((uint32_t)hr) + L" " + vss_error_name(hr));
        return;
    }
    if (!v.list_before_ok) return;
    for (const auto& b : v.before) {
        bool still = false;
        for (const auto& a : v.after) still |= a.id == b.id;
        if (!still) c.manifest.finding(L"shadow_copy_disappeared", L"Shadow copy disappeared during the collection: " + b.id + L" (" + ft_iso(b.created) + L", " + b.volume + L")");
    }
}

std::vector<NtfsVolume> scan_ntfs_volumes(Manifest& m) {
    std::vector<NtfsVolume> out;
    wchar_t win[MAX_PATH] = L"";
    GetSystemWindowsDirectoryW(win, MAX_PATH);
    wchar_t name[MAX_PATH];
    HANDLE h = FindFirstVolumeW(name, MAX_PATH);
    if (h == INVALID_HANDLE_VALUE) {
        log_warn(L"Could not enumerate the volumes: " + win32_message(GetLastError()));
        return out;
    }
    do {
        std::wstring guid = name;
        if (!guid.empty() && guid.back() == L'\\') guid.pop_back();

        NtfsVolume v;
        v.guid_path = guid;
        DWORD len = 0;
        GetVolumePathNamesForVolumeNameW(name, nullptr, 0, &len);
        std::vector<wchar_t> paths(len + 1);
        if (GetVolumePathNamesForVolumeNameW(name, paths.data(), len, &len)) {
            for (wchar_t* p = paths.data(); *p; p += wcslen(p) + 1) {
                if (wcslen(p) == 3 && p[1] == L':') {
                    v.letter = std::wstring(1, p[0]);
                    break;
                }
            }
        }
        v.display = v.letter.empty() ? guid : v.letter + L":";

        DWORD err = 0;
        v.raw = RawVolume::open(guid, err);
        if (!v.raw) {
            log_info(v.display + L" - skipped, could not open: " + win32_message(err));
            continue;
        }
        if (!v.raw->read_boot(err)) {
            if ((HRESULT)err == (HRESULT)0x80310000L) m.finding(L"bitlocker_locked", v.display + L" - BitLocker-locked volume, cannot be read");
            else log_info(v.display + L" - skipped, could not read: " + win32_message(err));
            continue;
        }
        if (!v.raw->is_ntfs()) {
            log_info(v.display + L" - skipped, not NTFS (" + widen_utf8(v.raw->oem()) + L")");
            continue;
        }
        wchar_t id[32];
        swprintf_s(id, L"VOL_%016llX", (unsigned long long)v.raw->serial);
        v.id = v.letter.empty() ? id : v.letter;
        v.zip_dir = L"ntfs/" + v.id;
        v.is_system = !v.letter.empty() && win[0] == v.letter[0];
        std::wstring error;
        if (!v.raw->load_mft(error)) {
            m.finding(L"mft_unreadable", v.display + L" - " + error);
            continue;
        }
        out.push_back(std::move(v));
    } while (FindNextVolumeW(h, name, MAX_PATH));
    FindVolumeClose(h);
    std::stable_sort(out.begin(), out.end(), [](const NtfsVolume& a, const NtfsVolume& b) { return a.is_system && !b.is_system; });
    return out;
}

bool open_offline_volume(const std::wstring& letter, NtfsVolume& v, std::wstring& error) {
    wchar_t guid[MAX_PATH];
    if (!GetVolumeNameForVolumeMountPointW((letter + L":\\").c_str(), guid, MAX_PATH)) {
        error = letter + L": is not a volume: " + win32_message(GetLastError());
        return false;
    }
    v.guid_path = guid;
    if (!v.guid_path.empty() && v.guid_path.back() == L'\\') v.guid_path.pop_back();
    v.letter = v.id = letter;
    v.zip_dir = L"ntfs/" + letter;
    v.display = letter + L":";
    v.is_system = true;

    DWORD err = 0;
    v.raw = RawVolume::open(v.guid_path, err);
    if (!v.raw) {
        error = L"could not open " + v.display + L": " + win32_message(err);
        return false;
    }
    if (!v.raw->read_boot(err)) {
        error = (HRESULT)err == (HRESULT)0x80310000L ? v.display + L" is BitLocker-locked" : L"could not read " + v.display + L": " + win32_message(err);
        return false;
    }
    if (!v.raw->is_ntfs()) {
        error = v.display + L" is not NTFS";
        return false;
    }
    if (!v.raw->load_mft(error)) {
        error = v.display + L": " + error;
        return false;
    }
    return true;
}

void show_mft_estimate(const std::vector<NtfsVolume>& vols, bool solo_sistema) {
    uint64_t total = 0;
    log_info(L"Size of each $MFT:");
    for (const auto& v : vols) {
        uint64_t s = v.raw->mft().real_size;
        bool skip = solo_sistema && !v.is_system;
        log_info(L"  " + v.display + L" - " + fmt_mb(s) + (skip ? L" (not copied: --system-only)" : L""));
        if (!skip) total += s;
    }
    log_info(L"  Total to copy: " + fmt_mb(total));
}

static void collect_stream(Collect& c, NtfsVolume& v, const NtfsStream& s, uint64_t start, uint64_t length, const std::wstring& source, const std::wstring& zip_path, bool critical) {
    if (c.medir) {
        c.medir->sumar(length);
        return;
    }
    if (s.flags & 0x4001) {
        record_error(c, source, zip_path, L"raw", critical, 0, L"The stream is compressed or encrypted: its raw bytes are not its content. Not copied");
        return;
    }
    if (over_limit(c)) {
        record_omitted(c, source, zip_path);
        return;
    }
    FileRecord r;
    r.source = source;
    r.zip_path = zip_entry(zip_path);
    r.method = L"raw";
    r.critical = critical;
    auto src = v.raw->open_stream(s, start, length);
    collect_source(c, r, *src, zip_path);
}

static bool usnjrnl_entry(const Collect& c, NtfsVolume& v, uint64_t& entry) {
    if (c.offline) {
        RawEntry e;
        if (!c.offline->find(L"\\$Extend\\$UsnJrnl", e)) return false;
        entry = e.entry;
        return true;
    }
    HANDLE h = CreateFileW((v.guid_path + L"\\$Extend\\$UsnJrnl").c_str(), FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION info;
        BOOL ok = GetFileInformationByHandle(h, &info);
        CloseHandle(h);
        if (ok) {
            entry = (((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow) & 0xFFFFFFFFFFFFULL;
            return true;
        }
    }
    log_info(v.display + L" - looking for $UsnJrnl in the MFT");
    return v.raw->find_entry(L"$UsnJrnl", 11, entry);
}

static void collect_journal(Collect& c, NtfsVolume& v, UsnInfo& before, UsnInfo& after) {
    const std::wstring zip_path = v.zip_dir + L"/J.bin";
    const std::wstring source = v.display + L"\\$Extend\\$UsnJrnl:$J";
    before = v.raw->query_usn();
    if (!before.ok && (before.error == ERROR_JOURNAL_NOT_ACTIVE || before.error == ERROR_JOURNAL_DELETE_IN_PROGRESS)) {
        c.manifest.finding(L"journal_inactive", v.display + L" - USN Journal disabled or being deleted: " + win32_message(before.error));
        if (v.is_system) record_error(c, source, zip_path, L"raw", true, before.error, win32_message(before.error));
        return;
    }
    uint64_t entry = 0;
    if (!usnjrnl_entry(c, v, entry)) {
        c.manifest.finding(L"journal_not_found", v.display + L" - $UsnJrnl not found in the MFT");
        if (v.is_system) record_error(c, source, zip_path, L"raw", true, 0, L"$UsnJrnl not found");
        return;
    }
    NtfsStream s;
    std::wstring error;
    if (!v.raw->get_stream(entry, L"$J", s, error)) {
        record_error(c, source, zip_path, L"raw", v.is_system, 0, error);
        return;
    }
    uint64_t first = 0, end = s.real_size;
    if (before.ok) {
        first = (uint64_t)before.first;
        if ((uint64_t)before.next < end) end = (uint64_t)before.next;
    } else {
        log_warn(v.display + L" - could not query the journal: " + win32_message(before.error));
        for (const auto& e : s.extents) {
            if (e.lcn >= 0) {
                first = e.vcn * v.raw->cluster_size;
                break;
            }
        }
    }
    uint64_t length = end > first ? end - first : 0;
    log_info(v.display + L" - $J, " + fmt_mb(length));
    collect_stream(c, v, s, first, length, source, zip_path, v.is_system);

    after = v.raw->query_usn();
    if (before.ok && after.ok && after.first != before.first)
        c.manifest.finding(L"journal_wrapped_during_copy", v.display + L" - FirstUsn changed while copying $J: the oldest records may have been overwritten");
    if (s.missing_records)
        c.manifest.finding(L"journal_extension_records", v.display + L" - " + std::to_wstring(s.missing_records) + L" $J extension records could not be read");
}

static void write_usn(Json& j, const char* key, const UsnInfo& u) {
    j.begin_obj(key);
    j.boolean("ok", u.ok);
    if (u.ok) {
        j.str("journal_id", hex_str(u.journal_id));
        j.inum("first_usn", u.first);
        j.inum("next_usn", u.next);
        j.inum("lowest_valid_usn", u.lowest);
        j.inum("max_usn", u.max);
        j.num("maximum_size", u.max_size);
        j.num("allocation_delta", u.delta);
    } else if (u.error) {
        j.num("win32_error", u.error);
        j.str("message", win32_message(u.error));
    }
    j.end_obj();
}

static void collect_mft(Collect& c, NtfsVolume& v) {
    RawVolume& raw = *v.raw;
    log_info(v.display + L" - $MFT, " + fmt_mb(raw.mft().real_size));
    collect_stream(c, v, raw.mft(), 0, raw.mft().real_size, v.display + L"\\$MFT", v.zip_dir + L"/MFT.bin", false);
    if (raw.mft().missing_records)
        c.manifest.finding(L"mft_extension_records", v.display + L" - " + std::to_wstring(raw.mft().missing_records) + L" $MFT extension records could not be read");
}

static void collect_volume_data(Collect& c, NtfsVolume& v, const UsnInfo& before, const UsnInfo& after) {
    const std::wstring& prefix = v.zip_dir;
    RawVolume& raw = *v.raw;
    collect_memory(c, v.display + L" boot sector", prefix + L"/boot_sector.bin", raw.boot(), L"raw");

    Json j;
    j.begin_obj();
    j.str("id", v.id);
    if (v.letter.empty()) j.null("letter");
    else j.str("letter", v.letter);
    j.str("guid_path", v.guid_path);
    j.boolean("is_system", v.is_system);
    j.str("file_system", L"NTFS");
    j.str("serial", hex_str(raw.serial));
    j.num("sector_size", raw.sector_size);
    j.num("cluster_size", raw.cluster_size);
    j.num("record_size", raw.record_size);
    j.num("total_sectors", raw.total_sectors);
    j.num("mft_lcn", raw.mft_lcn);
    j.num("mft_size", raw.mft().real_size);
    j.num("mft_extents", raw.mft().extents.size());
    write_usn(j, "usn_before", before);
    write_usn(j, "usn_after", after);
    long bl = 0;
    if (!c.offline && !v.letter.empty() && bitlocker_value(v.letter, bl)) j.inum("bitlocker_shell_value", bl);
    else j.null("bitlocker_shell_value");
    j.end_obj();
    collect_memory(c, v.display + L" volume info", prefix + L"/volume_info.json", j.text());
}

void collect_ntfs(Collect& c, NtfsVolume& v, bool solo_sistema) {
    UsnInfo before, after;
    const bool show = !v.letter.empty();
    size_t first = c.manifest.files.size();
    collect_journal(c, v, before, after);
    if (show) report_step(c, v.display + L" USN Journal ($J)", first);

    first = c.manifest.files.size();
    if (solo_sistema && !v.is_system) log_info(v.display + L" - $MFT not copied (--system-only)");
    else collect_mft(c, v);
    if (show && first < c.manifest.files.size()) report_step(c, v.display + L" $MFT", first);

    first = c.manifest.files.size();
    NtfsStream logfile;
    std::wstring error;
    if (v.raw->get_stream(2, L"", logfile, error)) {
        log_info(v.display + L" - $LogFile, " + fmt_mb(logfile.real_size));
        collect_stream(c, v, logfile, 0, logfile.real_size, v.display + L"\\$LogFile", v.zip_dir + L"/LogFile.bin", false);
    } else {
        record_error(c, v.display + L"\\$LogFile", v.zip_dir + L"/LogFile.bin", L"raw", false, 0, error);
    }
    if (show) report_step(c, v.display + L" $LogFile", first);

    collect_volume_data(c, v, before, after);
}

namespace {

#ifndef SS_SHADOW_LIMIT_MB
#define SS_SHADOW_LIMIT_MB 3072
#endif
const size_t kShadowLimitCount = 5;
const uint64_t kShadowLimitBytes = (uint64_t)SS_SHADOW_LIMIT_MB * 1024 * 1024;
const uint64_t kMftZipDivisor = 5;

struct ShadowWork {
    size_t index = 0;
    std::vector<NtfsVolume> vols;
    RawTree tree;
};

std::wstring without_braces(const std::wstring& id) {
    std::wstring out;
    for (wchar_t ch : id)
        if (ch != L'{' && ch != L'}') out += ch;
    return out;
}

std::wstring letter_of(const std::wstring& volume) {
    std::wstring name = volume;
    if (name.empty() || name.back() != L'\\') name += L'\\';
    DWORD len = 0;
    GetVolumePathNamesForVolumeNameW(name.c_str(), nullptr, 0, &len);
    std::vector<wchar_t> paths(len + 1);
    if (len && GetVolumePathNamesForVolumeNameW(name.c_str(), paths.data(), len, &len)) {
        for (wchar_t* p = paths.data(); *p; p += wcslen(p) + 1)
            if (wcslen(p) == 3 && p[1] == L':') return std::wstring(1, p[0]);
    }
    return L"";
}

bool same_volume(const std::wstring& shadow_volume, const std::wstring& guid_path) {
    std::wstring a = shadow_volume;
    if (!a.empty() && a.back() == L'\\') a.pop_back();
    return _wcsicmp(a.c_str(), guid_path.c_str()) == 0;
}

void copy_shadow_small(Collect& s, NtfsVolume& v, const std::wstring& prefix) {
    const std::wstring win = s.system_root + L"\\Windows";
    const std::wstring sys = win + L"\\System32";
    UsnInfo before, after;
    collect_journal(s, v, before, after);
    collect_volume_data(s, v, before, after);

    TreeOpts plain;
    plain.skip_dumps = true;
    collect_tree(s, win + L"\\Prefetch", prefix + L"/prefetch", plain);
    collect_tree(s, win + L"\\appcompat\\pca", prefix + L"/pca", plain);
    collect_tree(s, sys + L"\\winevt\\Logs", prefix + L"/evtx", plain);
    collect_tree(s, sys + L"\\sru", prefix + L"/srum", plain);
    TreeOpts logs = plain;
    logs.only_ext = L".log";
    collect_tree(s, win + L"\\Logs\\MeasuredBoot", prefix + L"/measuredboot", logs);
    collect_hive(s, sys + L"\\config\\SYSTEM", prefix + L"/registry/SYSTEM", false);
    collect_hive(s, sys + L"\\config\\SOFTWARE", prefix + L"/registry/SOFTWARE", false);
    collect_hive(s, win + L"\\AppCompat\\Programs\\Amcache.hve", prefix + L"/registry/Amcache.hve", false);

    std::vector<DirItem> users;
    const std::wstring users_dir = s.system_root + L"\\Users";
    if (list_dir(s, users_dir, users)) return;
    for (const auto& u : users) {
        if (!u.directory || u.reparse) continue;
        const std::wstring p = users_dir + L"\\" + u.name;
        const std::wstring z = prefix + L"/users/" + u.name;
        collect_hive(s, p + L"\\NTUSER.DAT", z + L"/NTUSER.DAT", false);
        collect_hive(s, p + L"\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat", z + L"/UsrClass.dat", false);
        collect_tree(s, p + L"\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine", z + L"/PSReadLine", plain);
    }

    RemoteRoots r;
    r.program_data = s.system_root + L"\\ProgramData";
    r.program_files = s.system_root + L"\\Program Files";
    r.program_files_x86 = s.system_root + L"\\Program Files (x86)";
    for (const auto& u : users)
        if (u.directory && !u.reparse) r.profiles.emplace_back(users_dir + L"\\" + u.name, u.name);
    for (const wchar_t* name : {L"LocalService", L"NetworkService"}) r.profiles.emplace_back(win + L"\\ServiceProfiles\\" + name, name);
    collect_remote_logs(s, r, prefix + L"/");
    collect_discord_ids(s, r.profiles, prefix + L"/");
}

}

static std::vector<std::unique_ptr<ShadowWork>> g_shadow_work;
static size_t g_shadow_eligible = 0, g_shadow_omitted = 0;

void prepare_shadows(Collect& c, bool enabled) {
    Manifest& m = c.manifest;
    m.shadows_enabled = enabled;
    m.shadows_limit_count = kShadowLimitCount;
    m.shadows_limit_bytes = kShadowLimitBytes;
    g_shadow_work.clear();
    g_shadow_eligible = g_shadow_omitted = 0;
    if (!m.vss.list_before_ok || m.vss.before.empty()) return;

    std::vector<const ShadowRec*> eligible;
    auto volume_of = [&](const ShadowRec& s) -> NtfsVolume* {
        for (auto& v : *c.volumes)
            if (same_volume(s.volume, v.guid_path)) return &v;
        return nullptr;
    };
    auto of_system = [&](const ShadowRec& s) {
        NtfsVolume* v = volume_of(s);
        return v && v->is_system;
    };
    for (const auto& s : m.vss.before)
        if (of_system(s)) eligible.push_back(&s);
    std::sort(eligible.begin(), eligible.end(), [](const ShadowRec* a, const ShadowRec* b) { return CompareFileTime(&a->created, &b->created) < 0; });
    auto chosen = [&](const ShadowRec* s) {
        if (eligible.size() <= kShadowLimitCount) return true;
        size_t pos = std::find(eligible.begin(), eligible.end(), s) - eligible.begin();
        return pos == 0 || pos >= eligible.size() - (kShadowLimitCount - 1);
    };
    g_shadow_eligible = eligible.size();

    for (const ShadowRec* s : eligible) {
        ShadowCopyRec rec;
        rec.shadow = *s;
        rec.volume_letter = volume_of(*s)->letter;
        if (!enabled) {
            rec.status = L"skipped";
            rec.reason = L"--no-shadows";
        } else if (!chosen(s)) {
            rec.status = L"skipped";
            rec.reason = L"Over the shadow copy count limit";
            g_shadow_omitted++;
        } else {
            auto w = std::make_unique<ShadowWork>();
            NtfsVolume v;
            NtfsVolume* parent = volume_of(*s);
            v.guid_path = parent->guid_path;
            v.letter = parent->letter;
            v.id = without_braces(s->id);
            rec.zip_prefix = L"shadows/" + v.id;
            v.zip_dir = rec.zip_prefix + L"/ntfs";
            v.display = s->device;
            DWORD err = 0;
            std::wstring error;
            v.raw = RawVolume::open(s->device, err);
            if (!v.raw) error = L"Could not open: " + win32_message(err);
            else if (!v.raw->read_boot(err)) error = L"Could not read: " + win32_message(err);
            else if (!v.raw->is_ntfs()) error = L"Not NTFS";
            else if (!v.raw->load_mft(error) || !w->tree.load(*v.raw, error)) error = L"MFT: " + error;
            if (!error.empty()) {
                rec.status = L"error";
                rec.reason = error;
                m.non_critical_failure = true;
                m.finding(L"shadow_copy_unreadable", s->id + L": " + error);
            } else {
                rec.status = L"copied";
                w->index = m.shadow_copies.size();
                w->vols.push_back(std::move(v));
                g_shadow_work.push_back(std::move(w));
            }
        }
        m.shadow_copies.push_back(rec);
    }
    size_t other = 0;
    for (const auto& s : m.vss.before) {
        if (of_system(s)) continue;
        ShadowCopyRec rec;
        rec.shadow = s;
        rec.volume_letter = letter_of(s.volume);
        rec.status = L"skipped";
        rec.reason = L"Not the system volume being collected";
        m.shadow_copies.push_back(rec);
        other++;
    }
    if (other) log_info(L"Shadow copies of other disks, not copied (manifest only): " + std::to_wstring(other));
}

void collect_shadows(Collect& c) {
    Manifest& m = c.manifest;
    auto& work = g_shadow_work;
    const size_t omitted = g_shadow_omitted;
    if (work.empty()) {
        if (omitted) m.finding(L"shadow_copies_skipped", std::to_wstring(omitted) + L" shadow copies not copied because of the limit");
        return;
    }

    const uint64_t limit = c.zip.bytes_written() + kShadowLimitBytes;
    const size_t first = m.files.size(), copying = work.size();
    log_info(L"Existing shadow copies: copying " + std::to_wstring(work.size()) + L" of " + std::to_wstring(g_shadow_eligible));
    auto account = [&](ShadowCopyRec& rec, uint64_t zip0, size_t files0, ULONGLONG t0) {
        rec.zip_bytes += c.zip.bytes_written() - zip0;
        rec.files += m.files.size() - files0;
        rec.duration_ms += GetTickCount64() - t0;
    };

    size_t files_omitted = 0;
    for (auto& w : work) {
        ShadowCopyRec& rec = m.shadow_copies[w->index];
        log_info(rec.shadow.id + L" (" + ft_iso(rec.shadow.created) + L") - Prefetch, PCA, logs, SRUM, hives and $J");
        Collect s{c.zip, m, rec.shadow.device, L"", &w->vols};
        s.offline = &w->tree;
        s.in_shadow = true;
        s.zip_limit = limit;
        uint64_t zip0 = c.zip.bytes_written();
        size_t files0 = m.files.size();
        ULONGLONG t0 = GetTickCount64();
        copy_shadow_small(s, w->vols[0], rec.zip_prefix);
        account(rec, zip0, files0, t0);
        for (size_t i = files0; i < m.files.size(); i++) files_omitted += m.files[i].status == L"skipped";
        for (size_t i = files0; i < m.files.size(); i++) {
            if (m.files[i].status == L"skipped") {
                rec.status = L"partial";
                rec.reason = L"The size limit was reached before finishing";
                break;
            }
        }
        w->tree = RawTree();
    }

    size_t mft_omitted = 0;
    for (auto& w : work) {
        ShadowCopyRec& rec = m.shadow_copies[w->index];
        NtfsVolume& v = w->vols[0];
        const uint64_t estimate = v.raw->mft().real_size / kMftZipDivisor;
        Collect s{c.zip, m, rec.shadow.device, L"", &w->vols};
        s.offline = &w->tree;
        if (c.zip.bytes_written() + estimate > limit) {
            rec.mft_status = L"skipped";
            rec.mft_reason = L"Size limit: does not fit (" + fmt_mb(v.raw->mft().real_size) + L")";
            record_omitted(s, v.display + L"\\$MFT", v.zip_dir + L"/MFT.bin");
            rec.files++;
            mft_omitted++;
            log_warn(rec.shadow.id + L" - $MFT skipped because of the limit");
            continue;
        }
        uint64_t zip0 = c.zip.bytes_written();
        size_t files0 = m.files.size();
        ULONGLONG t0 = GetTickCount64();
        collect_mft(s, v);
        account(rec, zip0, files0, t0);
        const FileRecord& f = m.files.back();
        rec.mft_status = f.status == L"ok" ? L"copied" : L"error";
        if (f.status != L"ok") rec.mft_reason = f.message;
    }
    work.clear();
    report_step(c, L"Shadow copies (" + std::to_wstring(copying) + L")", first);
    if (omitted || mft_omitted || files_omitted)
        m.finding(L"shadow_copies_skipped", std::to_wstring(omitted) + L" shadow copies, " + std::to_wstring(files_omitted) + L" files and " + std::to_wstring(mft_omitted) + L" $MFT not copied because of the limit");
}

static uint64_t size_for_estimate(const Collect& c, const std::wstring& path) {
    if (c.offline) {
        RawEntry e;
        if (!c.offline->find(path.substr(c.system_root.size()), e)) return 0;
        uint64_t size = 0;
        FILETIME modified{};
        raw_size_and_date(c, e.entry, size, modified);
        return size;
    }
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!GetFileAttributesExW(long_path(path).c_str(), GetFileExInfoStandard, &fa)) return 0;
    return ((uint64_t)fa.nFileSizeHigh << 32) | fa.nFileSizeLow;
}

static uint64_t journal_bytes(const Collect& c, NtfsVolume& v) {
    UsnInfo u = v.raw->query_usn();
    if (u.ok) return u.next > u.first ? (uint64_t)(u.next - u.first) : 0;
    uint64_t entry = 0;
    NtfsStream s;
    std::wstring error;
    if (!usnjrnl_entry(c, v, entry) || !v.raw->get_stream(entry, L"$J", s, error)) return 0;
    uint64_t first = 0;
    for (const auto& e : s.extents) {
        if (e.lcn >= 0) {
            first = e.vcn * v.raw->cluster_size;
            break;
        }
    }
    return s.real_size > first ? s.real_size - first : 0;
}

constexpr double kEsperadoNtfs = 0.30, kEsperadoSistema = 0.44, kEsperadoVolcados = 0.63, kEsperadoInstantaneas = 0.33;

Estimacion estimate_zip(Collect& c, bool solo_sistema) {
    const uint64_t kMb = 1024ULL * 1024;
    Estimacion e;
    for (auto& v : *c.volumes) {
        e.ntfs += journal_bytes(c, v);
        if (!solo_sistema || v.is_system) e.ntfs += v.raw->mft().real_size;
        NtfsStream logfile;
        std::wstring error;
        if (v.raw->get_stream(2, L"", logfile, error)) e.ntfs += logfile.real_size;
    }
    log_silencio(true);
    Medida sombras;
    for (auto& w : g_shadow_work) {
        const ShadowCopyRec& rec = c.manifest.shadow_copies[w->index];
        Manifest scratch;
        Collect s{c.zip, scratch, rec.shadow.device, L"", &w->vols};
        s.offline = &w->tree;
        s.in_shadow = true;
        s.medir = &sombras;
        copy_shadow_small(s, w->vols[0], rec.zip_prefix);
        sombras.sumar(w->vols[0].raw->mft().real_size);
    }
    e.instantaneas = sombras.total;
    e.instantaneas_mayor = sombras.mayor;
    Manifest scratch;
    Medida sistema;
    Collect m{c.zip, scratch, c.system_root, L"", c.volumes};
    m.offline = c.offline;
    m.medir = &sistema;
    collect_system(m);
    log_silencio(false);
    e.sistema = sistema.total;
    for (const auto& d : scratch.dumps)
        if (d.size <= 50 * kMb) e.volcados += d.size;
    e.volcados = std::min<uint64_t>(e.volcados, 300 * kMb);

    const uint64_t fijo = 16 * kMb;
    e.estricto = fijo + e.ntfs + e.sistema + e.volcados + std::min(e.instantaneas, kShadowLimitBytes + e.instantaneas_mayor);
    e.estricto += e.estricto / 1000;
    e.esperado = fijo + (uint64_t)(e.ntfs * kEsperadoNtfs + e.sistema * kEsperadoSistema + e.volcados * kEsperadoVolcados) +
                 std::min((uint64_t)(e.instantaneas * kEsperadoInstantaneas), kShadowLimitBytes + (uint64_t)(e.instantaneas_mayor * kEsperadoInstantaneas));
    return e;
}
