#include "artifacts.h"
#include "espacio.h"
#include "log.h"
#include <algorithm>
#include <map>
#include <set>

namespace {

bool read_line(std::wstring& out) {
    out.clear();
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    if (h == nullptr || h == INVALID_HANDLE_VALUE) return false;
    DWORD mode, n = 0;
    if (GetConsoleMode(h, &mode)) {
        wchar_t buf[512];
        if (!ReadConsoleW(h, buf, ARRAYSIZE(buf), &n, nullptr) || n == 0) return false;
        out.assign(buf, n);
    } else {
        std::string line;
        char c;
        while (ReadFile(h, &c, 1, &n, nullptr) && n == 1 && c != '\n') line += c;
        if (line.empty() && n == 0) return false;
        out = widen_utf8(line);
    }
    while (!out.empty() && (out.back() == L'\r' || out.back() == L'\n' || out.back() == L' ')) out.pop_back();
    while (!out.empty() && out.front() == L' ') out.erase(out.begin());
    return true;
}

std::wstring fmt_size(uint64_t bytes) {
    wchar_t buf[32];
    if (bytes >= 1024ULL * 1024 * 1024) swprintf_s(buf, L"%.2f GB", bytes / (1024.0 * 1024 * 1024));
    else swprintf_s(buf, L"%.1f MB", bytes / (1024.0 * 1024));
    return buf;
}

std::wstring short_date(const FILETIME& ft) { return ft_iso(ft).substr(0, 16) + L"Z"; }

bool newer(const FILETIME& a, const FILETIME& b) { return CompareFileTime(&a, &b) > 0; }

constexpr uint64_t kAutoMaxBytes = 50ULL * 1024 * 1024;
constexpr uint64_t kAutoTotalBytes = 300ULL * 1024 * 1024;
const wchar_t* const kReasonBig = L"Over 50 MB: not copied automatically";
const wchar_t* const kReasonLimit = L"Does not fit in the 300 MB limit for automatic dumps";

bool parse_numbers(const std::wstring& s, size_t max, std::set<size_t>& out) {
    size_t i = 0;
    bool any = false;
    while (i < s.size()) {
        if (s[i] == L',' || s[i] == L' ') {
            i++;
            continue;
        }
        size_t v = 0, start = i;
        while (i < s.size() && iswdigit(s[i])) v = v * 10 + (s[i++] - L'0');
        if (start == i || v == 0 || v > max) return false;
        out.insert(v - 1);
        any = true;
    }
    return any;
}

}

void collect_dumps(Collect& c) {
    auto& dumps = c.manifest.dumps;
    if (dumps.empty()) {
        log_info(L".dmp dumps: none");
        report_step(c, L"Crash dumps", c.manifest.files.size());
        return;
    }
    std::vector<size_t> by_date(dumps.size());
    for (size_t i = 0; i < dumps.size(); i++) by_date[i] = i;
    std::sort(by_date.begin(), by_date.end(), [&](size_t a, size_t b) { return newer(dumps[a].modified, dumps[b].modified); });
    uint64_t automatic = 0, automatic_count = 0;
    for (size_t i : by_date) {
        DumpRec& d = dumps[i];
        if (d.size > kAutoMaxBytes) d.reason = kReasonBig;
        else if (automatic + d.size > kAutoTotalBytes) d.reason = kReasonLimit;
        else {
            d.selected = d.automatic = true;
            automatic += d.size;
            automatic_count++;
        }
    }

    std::map<std::wstring, std::vector<size_t>> groups;
    for (size_t i = 0; i < dumps.size(); i++) groups[dumps[i].program].push_back(i);
    for (auto& [name, idx] : groups)
        std::sort(idx.begin(), idx.end(), [&](size_t a, size_t b) { return newer(dumps[a].modified, dumps[b].modified); });
    std::vector<std::wstring> order;
    for (const auto& g : groups) order.push_back(g.first);

    log_info(L".dmp dumps found: " + std::to_wstring(dumps.size()) + L"; chosen automatically: " + std::to_wstring(automatic_count) + L" (" + fmt_size(automatic) +
             L", those of 50 MB or less, newest first, up to 300 MB)");
    bool done = false;
    while (!done) {
        console_write(L"\r\nCrash dumps by program:\r\n");
        for (size_t i = 0; i < order.size(); i++) {
            const auto& idx = groups[order[i]];
            uint64_t total = 0, chosen = 0;
            for (size_t k : idx) {
                total += dumps[k].size;
                chosen += dumps[k].selected;
            }
            console_write(L"  " + std::to_wstring(i + 1) + L". " + order[i] + L" - " + std::to_wstring(idx.size()) + (idx.size() == 1 ? L" dump, " : L" dumps, ") + fmt_size(total) + L", latest " + short_date(dumps[idx[0]].modified) +
                          (chosen ? L"  [" + std::to_wstring(chosen) + L" chosen]" : L"") + L"\r\n");
        }
        console_write(L"Program number, or F to finish and copy the chosen ones: ");
        std::wstring line;
        if (!read_line(line)) {
            console_write(L"\r\n");
            break;
        }
        if (_wcsicmp(line.c_str(), L"f") == 0) break;
        std::set<size_t> pick;
        if (!parse_numbers(line, order.size(), pick) || pick.size() != 1) {
            console_write(L"Not understood.\r\n");
            continue;
        }
        const std::wstring program = order[*pick.begin()];
        const auto& idx = groups[program];

        while (true) {
            console_write(L"\r\n" + program + L":\r\n");
            for (size_t i = 0; i < idx.size(); i++) {
                const DumpRec& d = dumps[idx[i]];
                console_write(L"  " + std::to_wstring(i + 1) + L". " + d.name + L" - " + fmt_size(d.size) + L", " + short_date(d.modified) + (d.selected ? L"  [chosen]" : L"") + L"\r\n");
            }
            console_write(L"L = latest, A = all, numbers separated by commas, B = back without changes: ");
            if (!read_line(line)) {
                done = true;
                break;
            }
            if (_wcsicmp(line.c_str(), L"b") == 0) break;
            std::set<size_t> sel;
            if (_wcsicmp(line.c_str(), L"l") == 0) sel.insert(0);
            else if (_wcsicmp(line.c_str(), L"a") == 0) for (size_t i = 0; i < idx.size(); i++) sel.insert(i);
            else if (!parse_numbers(line, idx.size(), sel)) {
                console_write(L"Not understood.\r\n");
                continue;
            }
            uint64_t size = 0;
            for (size_t i : sel) size += dumps[idx[i]].size;
            if (no_cabe_con_margen(c.manifest, size))
                console_write(L"[!] With this the zip may not fit safely in " + c.manifest.space.folder +
                              L" (Windows could delete shadow copies, or it may not fit).\r\n");
            console_write(std::to_wstring(sel.size()) + (sel.size() == 1 ? L" dump, " : L" dumps, ") + fmt_size(size) + L". Confirm? Y/N: ");
            if (!read_line(line)) {
                done = true;
                break;
            }
            if (_wcsicmp(line.c_str(), L"y") != 0) continue;
            for (size_t i = 0; i < idx.size(); i++) dumps[idx[i]].selected = sel.count(i) != 0;
            log_info(L"Chosen from " + program + L": " + std::to_wstring(sel.size()) + L" (" + fmt_size(size) + L")");
            break;
        }
    }

    uint64_t total = 0, count = 0;
    for (auto& d : dumps) {
        if (d.selected) {
            total += d.size;
            count++;
            d.reason.clear();
        } else if (d.reason.empty()) {
            d.reason = L"Not chosen in the menu";
        }
        if (!d.selected) d.automatic = false;
    }
    log_info(L"Dumps to copy: " + std::to_wstring(count) + L" of " + std::to_wstring(dumps.size()) + L" (" + fmt_size(total) + L")");
    size_t n = 0, first = c.manifest.files.size();
    for (auto& d : dumps) {
        if (!d.selected) continue;
        d.zip_path = L"dumps/" + d.program + L"/" + std::to_wstring(++n) + L"_" + d.name;
        collect_file(c, d.path, d.zip_path, false);
    }
    if (count) report_step(c, L"Crash dumps (" + std::to_wstring(count) + L")", first);
    else console_write(L"[-] Crash dumps: none chosen\r\n");
}
