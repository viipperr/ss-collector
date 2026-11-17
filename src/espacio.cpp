#include "espacio.h"
#include "log.h"
#include <algorithm>

namespace {

constexpr uint64_t kGb = 1024ULL * 1024 * 1024;
constexpr uint64_t kMargen = kGb;
constexpr DWORD kEsperaEleccion = 60000;

std::wstring tam(uint64_t b) {
    wchar_t buf[32];
    if (b >= kGb) swprintf_s(buf, L"%.1f GB", b / (double)kGb);
    else swprintf_s(buf, L"%.0f MB", b / (1024.0 * 1024));
    return buf;
}

std::wstring sin_barra(std::wstring v) {
    while (!v.empty() && v.back() == L'\\') v.pop_back();
    return v;
}

bool mismo_volumen(const std::wstring& a, const std::wstring& b) { return !a.empty() && _wcsicmp(sin_barra(a).c_str(), sin_barra(b).c_str()) == 0; }

struct Aviso {
    const wchar_t* code;
    std::wstring text;
};

struct Disco {
    std::wstring carpeta, raiz, volumen;
    UINT tipo = DRIVE_UNKNOWN;
    uint64_t libre = 0, seguro = 0;
    int64_t hueco = -1;
    size_t sombras = 0;
    NivelEspacio nivel = NivelEspacio::SinAviso;
    std::vector<Aviso> avisos;
};

Disco mirar(const Manifest& m, const std::wstring& carpeta, const Estimacion& e) {
    Disco d;
    d.carpeta = carpeta;
    wchar_t raiz[MAX_PATH] = L"", vol[MAX_PATH] = L"";
    if (GetVolumePathNameW(carpeta.c_str(), raiz, MAX_PATH)) d.raiz = raiz;
    if (!d.raiz.empty() && GetVolumeNameForVolumeMountPointW(d.raiz.c_str(), vol, MAX_PATH)) d.volumen = vol;
    d.tipo = d.raiz.empty() ? DRIVE_UNKNOWN : GetDriveTypeW(d.raiz.c_str());
    const std::wstring nombre = d.raiz.empty() ? carpeta : d.raiz;

    ULARGE_INTEGER libre{};
    bool libre_ok = GetDiskFreeSpaceExW(nombre.c_str(), &libre, nullptr, nullptr);
    d.libre = libre.QuadPart;
    for (const auto& s : m.vss.before) d.sombras += mismo_volumen(s.volume, d.volumen);
    size_t ajenas = 0;
    for (const auto& a : m.vss.diff_areas) {
        if (mismo_volumen(a.volume, d.volumen)) {
            if (a.maximum >= 0) d.hueco = a.maximum - a.used;
        } else if (mismo_volumen(a.diff_volume, d.volumen)) {
            for (const auto& s : m.vss.before) ajenas += mismo_volumen(s.volume, a.volume);
        }
    }

    d.seguro = libre_ok && d.libre > kMargen ? d.libre - kMargen : 0;
    const bool puede_haber = d.sombras || !m.vss.list_before_ok;
    d.nivel = nivel_espacio(e, libre_ok, d.libre, d.hueco, puede_haber);
    const std::wstring hasta = L"the zip may take up to " + tam(e.estricto) + L" (usually about " + tam(e.esperado) + L")";
    if (!libre_ok) {
        d.avisos.push_back({L"low_space", L"Could not find out how much free space " + nombre + L" has"});
    } else if (d.libre < e.estricto + kMargen) {
        d.avisos.push_back({L"low_space", nombre + L" has " + tam(d.libre) + L" free and " + hasta + L": it may not fit" +
                                                  (d.sombras + ajenas ? L", and with a full disk Windows deletes shadow copies" : L"")});
    }
    if (puede_haber && d.hueco >= 0) {
        uint64_t h = (uint64_t)d.hueco;
        d.seguro = std::min(d.seguro, h > kMargen ? h - kMargen : 0);
        if (h < e.estricto + kMargen) {
            std::wstring cuantas = d.sombras ? std::to_wstring(d.sombras) + (d.sombras == 1 ? L" shadow copy" : L" shadow copies") : L"maybe shadow copies (they could not be listed)";
            d.avisos.push_back({L"low_shadow_reserve", nombre + L" has " + cuantas + L" and its shadow storage has " + tam(h) + L" left; " + hasta +
                                                      L". If it fills up, Windows deletes the oldest one"});
        }
    }
    return d;
}

std::vector<Disco> otros_discos(const Manifest& m, const Disco& actual, const Estimacion& e) {
    std::vector<Disco> out;
    DWORD letras = GetLogicalDrives();
    for (int i = 0; i < 26; i++) {
        if (!(letras & (1u << i))) continue;
        const wchar_t raiz[4] = {wchar_t(L'A' + i), L':', L'\\', 0};
        UINT t = GetDriveTypeW(raiz);
        if (t != DRIVE_FIXED && t != DRIVE_REMOVABLE) continue;
        wchar_t vol[MAX_PATH];
        if (!GetVolumeNameForVolumeMountPointW(raiz, vol, MAX_PATH) || mismo_volumen(vol, actual.volumen)) continue;
        ULARGE_INTEGER libre{};
        if (!GetDiskFreeSpaceExW(raiz, &libre, nullptr, nullptr)) continue;
        out.push_back(mirar(m, raiz, e));
    }
    return out;
}

enum class Respuesta { Linea, Nada, SinEntrada };

Respuesta leer_con_espera(std::wstring& out, DWORD ms) {
    out.clear();
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    if (h == nullptr || h == INVALID_HANDLE_VALUE) return Respuesta::SinEntrada;
    const ULONGLONG fin = GetTickCount64() + ms;
    DWORD mode;
    if (GetConsoleMode(h, &mode)) {
        for (;;) {
            ULONGLONG ahora = GetTickCount64();
            if (ahora >= fin || WaitForSingleObject(h, (DWORD)(fin - ahora)) != WAIT_OBJECT_0) return Respuesta::Nada;
            INPUT_RECORD rec;
            DWORD n = 0;
            if (!PeekConsoleInputW(h, &rec, 1, &n) || n == 0) continue;
            if (rec.EventType == KEY_EVENT && rec.Event.KeyEvent.bKeyDown) break;
            ReadConsoleInputW(h, &rec, 1, &n);
        }
        wchar_t buf[1024];
        DWORD n = 0;
        if (!ReadConsoleW(h, buf, ARRAYSIZE(buf), &n, nullptr)) return Respuesta::SinEntrada;
        out.assign(buf, n);
    } else {
        if (GetFileType(h) == FILE_TYPE_PIPE) {
            for (;;) {
                DWORD disponibles = 0;
                if (!PeekNamedPipe(h, nullptr, 0, nullptr, &disponibles, nullptr)) return Respuesta::SinEntrada;
                if (disponibles) break;
                if (GetTickCount64() >= fin) return Respuesta::Nada;
                Sleep(100);
            }
        }
        std::string linea;
        char ch;
        DWORD n = 0;
        while (ReadFile(h, &ch, 1, &n, nullptr) && n == 1 && ch != '\n') linea += ch;
        if (linea.empty() && n == 0) return Respuesta::SinEntrada;
        out = widen_utf8(linea);
    }
    while (!out.empty() && (out.back() == L'\r' || out.back() == L'\n' || out.back() == L' ')) out.pop_back();
    while (!out.empty() && out.front() == L' ') out.erase(out.begin());
    return Respuesta::Linea;
}

std::wstring linea_disco(const Disco& d) {
    std::wstring s = d.raiz + L"  " + (d.tipo == DRIVE_REMOVABLE ? L"USB" : L"disk") + L", " + tam(d.libre) + L" free, ";
    s += d.sombras ? std::to_wstring(d.sombras) + (d.sombras == 1 ? L" shadow copy" : L" shadow copies") : std::wstring(L"no shadow copies");
    return s + (d.nivel == NivelEspacio::SinAviso ? L": fits" : L": also tight");
}

bool preparar_carpeta(const std::wstring& escrita, std::wstring& carpeta, std::wstring& error) {
    wchar_t full[32768];
    DWORD n = GetFullPathNameW(escrita.c_str(), ARRAYSIZE(full), full, nullptr);
    if (n == 0 || n >= ARRAYSIZE(full)) {
        error = L"invalid path";
        return false;
    }
    carpeta.assign(full, n);
    while (carpeta.size() > 3 && carpeta.back() == L'\\') carpeta.pop_back();
    DWORD a = GetFileAttributesW(carpeta.c_str());
    if (a != INVALID_FILE_ATTRIBUTES) {
        if (a & FILE_ATTRIBUTE_DIRECTORY) return true;
        error = L"it is a file, not a folder";
        return false;
    }
    if (CreateDirectoryW(carpeta.c_str(), nullptr)) return true;
    error = win32_message(GetLastError());
    return false;
}

}

NivelEspacio nivel_espacio(const Estimacion& e, bool libre_ok, uint64_t libre, int64_t hueco_reserva, bool hay_instantaneas) {
    auto nivel = [&](uint64_t disponible) {
        if (disponible >= e.estricto + kMargen) return NivelEspacio::SinAviso;
        if (disponible >= e.esperado + kMargen) return NivelEspacio::AvisoSinParar;
        return NivelEspacio::AvisoYEspera;
    };
    NivelEspacio n = libre_ok ? nivel(libre) : NivelEspacio::AvisoYEspera;
    if (hay_instantaneas && hueco_reserva >= 0) n = std::max(n, nivel((uint64_t)hueco_reserva));
    return n;
}

std::wstring elegir_carpeta(Manifest& m, const std::wstring& propuesta, const Estimacion& e) {
    SpaceRec& sp = m.space;
    sp.checked = true;
    sp.estimate = e.estricto;
    sp.expected = e.esperado;
    sp.first_folder = propuesta;
    log_info(L"The zip may take up to " + tam(e.estricto) + L" uncompressed; usually about " + tam(e.esperado));
    log_info(L"  Uncompressed: NTFS " + tam(e.ntfs) + L", system " + tam(e.sistema) + L", shadow copies " + tam(e.instantaneas) +
             L" (largest file, " + tam(e.instantaneas_mayor) + L"), dumps " + tam(e.volcados));
    std::wstring carpeta = propuesta;
    bool cambiada = false;
    for (;;) {
        Disco d = mirar(m, carpeta, e);
        sp.folder = carpeta;
        sp.volume = d.volumen;
        sp.free_bytes = d.libre;
        sp.reserve_room = d.hueco;
        sp.shadows = d.sombras;
        sp.safe_bytes = d.seguro;
        if (d.nivel == NivelEspacio::SinAviso) {
            sp.choice = cambiada ? L"other folder" : L"no warning";
            return carpeta;
        }
        for (const auto& a : d.avisos) sp.warnings.push_back(carpeta + L": " + a.text);
        if (d.nivel == NivelEspacio::AvisoSinParar) {
            std::wstring t = L"\r\n[!] Disk space may be tight:\r\n";
            for (const auto& a : d.avisos) t += L"  - " + a.text + L".\r\n";
            t += L"It should fit: continuing in " + carpeta + L".\r\n";
            console_write(t);
            sp.choice = cambiada ? L"other folder, warned and continued" : L"warned and continued";
            for (const auto& a : d.avisos) m.finding(a.code, a.text);
            return carpeta;
        }

        std::wstring t = L"\r\n[!] Not enough disk space:\r\n";
        t += L"Output folder: " + carpeta + L".\r\n";
        for (const auto& a : d.avisos) t += L"  - " + a.text + L".\r\n";
        auto otros = otros_discos(m, d, e);
        if (otros.empty()) {
            t += L"No other disk connected. Connect a USB drive and type its folder (for example E:\\).\r\n";
        } else {
            t += L"Better on another disk (a USB drive, for example):\r\n";
            for (size_t i = 0; i < otros.size(); i++) t += L"  " + std::to_wstring(i + 1) + L". " + linea_disco(otros[i]) + L"\r\n";
            t += L"Type the number or a folder and press ENTER.";
        }
        t += L" ENTER alone: continue in " + carpeta + L".\r\nIf nothing is typed in " + std::to_wstring(kEsperaEleccion / 1000) + L" s, it continues there.\r\n> ";
        console_write(t);

        std::wstring linea;
        Respuesta r = leer_con_espera(linea, kEsperaEleccion);
        if (r != Respuesta::Linea || linea.empty()) {
            if (r != Respuesta::Linea) console_write(L"(no answer)\r\n");
            sp.choice = cambiada ? L"other folder, also tight" : r == Respuesta::Linea ? L"kept the proposed folder" : L"no answer";
            for (const auto& a : d.avisos) m.finding(a.code, a.text);
            log_info(L"Continuing in " + carpeta);
            return carpeta;
        }
        std::wstring nueva, error;
        size_t num = 0;
        bool es_numero = linea.size() <= 2 && std::all_of(linea.begin(), linea.end(), iswdigit);
        if (es_numero) num = (size_t)_wtoi(linea.c_str());
        if (es_numero && num >= 1 && num <= otros.size()) {
            nueva = sin_barra(otros[num - 1].raiz) + L"\\";
        } else if (es_numero) {
            console_write(L"That number is not in the list.\r\n");
            continue;
        } else if (!preparar_carpeta(linea, nueva, error)) {
            console_write(L"Cannot use " + linea + L": " + error + L".\r\n");
            continue;
        }
        log_info(L"Folder chosen: " + nueva);
        carpeta = nueva;
        cambiada = true;
    }
}

bool no_cabe_con_margen(const Manifest& m, uint64_t mas) { return m.space.checked && m.space.estimate + mas > m.space.safe_bytes; }
