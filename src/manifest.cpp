#include "manifest.h"
#include "json.h"
#include "log.h"
#include "sysinfo.h"

const wchar_t* const kVersion = L"0.10.0";
const wchar_t* const kUrl = L"https://github.com/viipperr/ss-collector";

void Manifest::finding(const std::wstring& code, const std::wstring& message) {
    findings.push_back({code, message});
    log_warn(message);
}

int Manifest::exit_code() const {
    int code = non_critical_failure ? 1 : 0;
    for (const auto& f : files) {
        if (f.status == L"ok") continue;
        if (f.critical && !f.usable) return 2;
        if (f.status != L"missing" && f.status != L"skipped") code = 1;
    }
    return code;
}

static void write_shadows(Json& j, const char* key, const std::vector<ShadowRec>& list) {
    j.begin_arr(key);
    for (const auto& s : list) {
        j.begin_obj();
        j.str("id", s.id);
        j.str("set_id", s.set_id);
        j.str("volume", s.volume);
        j.str("device", s.device);
        j.str("machine", s.machine);
        j.time("created_utc", s.created);
        j.str("attributes", hex_str((uint32_t)s.attributes));
        j.end_obj();
    }
    j.end_arr();
}

static void write_vss(Json& j, const VssRecord& v) {
    j.begin_obj("vss");
    j.boolean("attempted", v.attempted);
    j.boolean("created", v.created_ok);
    j.str("context", v.context);
    j.boolean("without_writers", v.created_ok);
    j.boolean("persistent", false);
    j.str("volume", v.volume);
    j.str("id", v.id);
    j.str("set_id", v.set_id);
    j.str("device", v.device);
    j.time("created_utc", v.created);
    j.num("retries", (uint64_t)v.retries);
    j.boolean("deleted", v.deleted);
    j.begin_arr("errors");
    for (const auto& e : v.errors) j.str(nullptr, e);
    j.end_arr();
    j.boolean("list_before_ok", v.list_before_ok);
    write_shadows(j, "shadows_before", v.before);
    j.boolean("list_after_ok", v.list_after_ok);
    write_shadows(j, "shadows_after", v.after);
    j.num("free_bytes_before", v.free_bytes_before);
    j.begin_arr("reserved_space");
    for (const auto& d : v.diff_areas) {
        j.begin_obj();
        j.str("volume", d.volume);
        j.str("diff_volume", d.diff_volume);
        j.inum("maximum_bytes", d.maximum);
        j.inum("allocated_bytes", d.allocated);
        j.inum("used_bytes", d.used);
        j.end_obj();
    }
    j.end_arr();
    j.end_obj();
}

static void write_space(Json& j, const SpaceRec& s) {
    j.begin_obj("space");
    j.boolean("checked", s.checked);
    j.num("zip_estimate_bytes", s.estimate);
    j.num("zip_expected_bytes", s.expected);
    j.str("first_folder", s.first_folder);
    j.str("folder", s.folder);
    j.str("volume", s.volume);
    j.num("free_bytes", s.free_bytes);
    j.inum("shadow_reserve_room_bytes", s.reserve_room);
    j.num("shadows_on_volume", s.shadows);
    j.num("safe_bytes", s.safe_bytes);
    j.begin_arr("warnings");
    for (const auto& w : s.warnings) j.str(nullptr, w);
    j.end_arr();
    j.str("choice", s.choice);
    j.end_obj();
}

static void write_shadow_copies(Json& j, const Manifest& m) {
    j.begin_obj("shadow_copies");
    j.boolean("enabled", m.shadows_enabled);
    j.str("note", L"created_utc is the date Windows gives, as is: it comes from the computer clock, which may be wrong.");
    j.num("limit_count", m.shadows_limit_count);
    j.num("limit_zip_bytes", m.shadows_limit_bytes);
    j.begin_arr("items");
    for (const auto& s : m.shadow_copies) {
        j.begin_obj();
        j.str("id", s.shadow.id);
        j.str("set_id", s.shadow.set_id);
        j.str("volume", s.shadow.volume);
        j.str("volume_letter", s.volume_letter);
        j.str("device", s.shadow.device);
        j.str("machine", s.shadow.machine);
        j.time("created_utc", s.shadow.created);
        j.str("attributes", hex_str((uint32_t)s.shadow.attributes));
        j.str("status", s.status);
        j.str("reason", s.reason);
        j.str("zip_prefix", s.zip_prefix);
        j.str("mft_status", s.mft_status);
        j.str("mft_reason", s.mft_reason);
        j.num("files", s.files);
        j.num("zip_bytes", s.zip_bytes);
        j.num("duration_ms", s.duration_ms);
        j.end_obj();
    }
    j.end_arr();
    j.end_obj();
}

static void write_tpm(Json& j, const TpmRecord& t) {
    j.begin_obj("tpm_pcr");
    j.boolean("attempted", t.attempted);
    j.str("note", kPcrUnsignedNote);
    if (t.attempted) {
        j.boolean("read_ok", t.first.ok && t.last.ok);
        if (t.first.ok && t.last.ok) j.null("error");
        else j.str("error", t.first.ok ? t.last.error : t.first.error);
        j.str("pcr_file", L"tpm/pcr.json");
        j.begin_arr("banks");
        for (size_t i = 0; i < t.first.banks.size(); i++) {
            const PcrBank& a = t.first.banks[i];
            j.begin_obj();
            j.str("alg", a.name);
            j.num("pcr_update_counter_first", a.counters.empty() ? 0 : a.counters[0]);
            if (i < t.last.banks.size()) {
                const PcrBank& b = t.last.banks[i];
                j.num("pcr_update_counter_last", b.counters.empty() ? 0 : b.counters[0]);
                j.boolean("values_changed", pcrs_changed(a, b));
            }
            j.end_obj();
        }
        j.end_arr();
        j.boolean("log_ok", t.log_ok);
        j.str("log_type", L"SRTM_CURRENT");
        j.str("log_file", L"tpm/tcg_log_current.bin");
        j.num("log_size", t.log_size);
        j.str("log_sha256", t.log_sha256);
        if (t.log_ok) j.null("log_error");
        else j.str("log_error", t.log_error);
    }
    j.end_obj();

    j.begin_obj("boot");
    if (t.attempted) {
        if (t.boot.fast_startup_known) j.boolean("fast_startup_enabled", t.boot.fast_startup);
        else j.null("fast_startup_enabled");
        j.str("current_boot", t.boot.current_boot);
        if (t.boot.event_known) {
            j.num("kernel_boot_27_boot_type", t.boot.boot_type);
            j.str("kernel_boot_27_time_utc", t.boot.event_time);
        } else {
            j.null("kernel_boot_27_boot_type");
            j.null("kernel_boot_27_time_utc");
        }
        if (t.boot.logs_known) j.boolean("log_differs_from_boot_log", t.boot.log_differs_from_boot);
        else j.null("log_differs_from_boot_log");
    }
    j.end_obj();
}

std::string Manifest::to_json() const {
    Json j;
    j.begin_obj();

    j.begin_obj("tool");
    j.str("name", L"ss_collector");
    j.str("version", kVersion);
    j.str("url", kUrl);
    j.str("path", exe_path);
    j.str("sha256", exe_sha256);
    j.num("pid", pid);
    j.end_obj();

    j.begin_obj("collection");
    j.str("id", collection_id);
    j.str("zip", zip_name);
    j.time("start_utc", start);
    j.time("end_utc", end);
    j.inum("exit_code", exit_code());
    j.boolean("se_backup_privilege", se_backup);
    j.boolean("se_debug_privilege", se_debug);
    j.boolean("system_only", solo_sistema);
    if (offline_target.empty()) j.null("offline_target");
    else j.str("offline_target", offline_target);
    j.end_obj();

    write_sysinfo(j);
    write_space(j, space);
    write_vss(j, vss);
    write_shadow_copies(j, *this);
    write_tpm(j, tpm);

    j.begin_arr("profiles");
    for (const auto& p : profiles) {
        j.begin_obj();
        j.str("sid", p.sid);
        j.str("path", p.path);
        j.str("zip_name", p.zip_name);
        j.end_obj();
    }
    j.end_arr();

    j.begin_arr("files");
    for (const auto& f : files) {
        j.begin_obj();
        j.str("source", f.source);
        j.str("zip_path", f.zip_path);
        j.str("method", f.method);
        j.str("status", f.status);
        j.boolean("critical", f.critical);
        j.boolean("in_zip", f.in_zip);
        j.num("source_size", f.source_size);
        j.num("copied", f.copied);
        j.str("sha256", f.sha256);
        j.time("created_utc", f.created);
        j.time("modified_utc", f.modified);
        j.time("accessed_utc", f.accessed);
        j.time("changed_utc", f.changed);
        j.num("duration_ms", f.duration_ms);
        if (f.reads) j.num("reads", (uint64_t)f.reads);
        if (f.attempt) j.num("attempt", (uint64_t)f.attempt);
        if (!f.hive_state.empty()) j.str("hive_state", f.hive_state);
        if (f.win32_error) j.num("win32_error", f.win32_error);
        else j.null("win32_error");
        j.str("message", f.message);
        j.end_obj();
    }
    j.end_arr();

    j.begin_arr("dumps");
    for (const auto& d : dumps) {
        j.begin_obj();
        j.str("source", d.path);
        j.str("name", d.name);
        j.str("program", d.program);
        j.num("size", d.size);
        j.time("modified_utc", d.modified);
        j.boolean("copied", d.selected);
        j.boolean("automatic", d.automatic);
        j.str("reason", d.reason);
        j.str("zip_path", d.zip_path);
        j.end_obj();
    }
    j.end_arr();

    j.begin_arr("findings");
    for (const auto& f : findings) {
        j.begin_obj();
        j.str("code", f.code);
        j.str("message", f.message);
        j.end_obj();
    }
    j.end_arr();

    j.end_obj();
    return j.text();
}
