#include "hive.h"
#include <cstring>

namespace {

constexpr uint64_t kSemillaMarvin = 0x82EF4D887A4E55C5ULL;
constexpr size_t kBaseHive = 4096, kBaseLog = 512;
constexpr uint32_t kTipoPrimario = 0, kTipoLogViejo = 1, kTipoLogMuyViejo = 2, kTipoLogNuevo = 6;

uint32_t u32(const uint8_t* p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

uint64_t u64(const uint8_t* p) {
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

uint32_t rotl(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

void mezclar(uint32_t& lo, uint32_t& hi, uint32_t v) {
    lo += v;
    hi ^= lo;
    lo = rotl(lo, 20) + hi;
    hi = rotl(hi, 9) ^ lo;
    lo = rotl(lo, 27) + hi;
    hi = rotl(hi, 19);
}

uint64_t marvin32(const uint8_t* p, size_t n) {
    uint32_t lo = (uint32_t)(kSemillaMarvin & 0xFFFFFFFF), hi = (uint32_t)(kSemillaMarvin >> 32);
    size_t pos = 0;
    while (n - pos >= 4) {
        mezclar(lo, hi, u32(p + pos));
        pos += 4;
    }
    uint32_t fin = 0x80;
    size_t resto = n - pos;
    if (resto == 3) fin = (fin << 8) | p[pos + 2];
    else if (resto == 2) fin = (fin << 8) | p[pos + 1];
    else if (resto == 1) fin = (fin << 8) | p[pos];
    mezclar(lo, hi, fin);
    mezclar(lo, hi, 0);
    return ((uint64_t)hi << 32) | lo;
}

struct Cabecera {
    bool regf = false, checksum = false, sucia = true;
    uint32_t s1 = 0, s2 = 0, tipo = 0;
};

Cabecera cabecera(const std::vector<uint8_t>& d) {
    Cabecera c;
    if (d.size() < kBaseLog || memcmp(d.data(), "regf", 4) != 0) return c;
    c.regf = true;
    c.s1 = u32(&d[4]);
    c.s2 = u32(&d[8]);
    c.tipo = u32(&d[28]);
    uint32_t x = 0;
    for (size_t i = 0; i < 508; i += 4) x ^= u32(&d[i]);
    if (x == 0) x = 1;
    else if (x == 0xFFFFFFFF) x = 0xFFFFFFFE;
    c.checksum = x == u32(&d[508]);
    c.sucia = !c.checksum || c.s1 != c.s2;
    return c;
}

struct Log {
    const wchar_t* nombre = L"";
    bool valido = false, viejo = false;
    uint32_t s1 = 0;
    size_t entradas = 0;
    uint32_t ultima = 0;
    std::wstring motivo;
};

Log leer_log(const wchar_t* nombre, const std::vector<uint8_t>* d) {
    Log l;
    l.nombre = nombre;
    if (!d) {
        l.motivo = L"does not exist";
        return l;
    }
    Cabecera c = cabecera(*d);
    if (!c.regf) {
        l.motivo = L"no header";
        return l;
    }
    if (c.tipo == kTipoLogViejo || c.tipo == kTipoLogMuyViejo) {
        l.viejo = true;
        l.motivo = L"old format";
        return l;
    }
    if (c.tipo != kTipoLogNuevo) {
        l.motivo = L"tipo " + std::to_wstring(c.tipo);
        return l;
    }
    if (c.sucia) {
        l.motivo = L"dirty header";
        return l;
    }
    if (d->size() <= kBaseLog + 40) {
        l.motivo = L"no room for entries";
        return l;
    }
    l.valido = true;
    l.s1 = c.s1;
    uint32_t esperada = c.s1;
    size_t pos = kBaseLog;
    const uint8_t* b = d->data();
    while (pos + 40 <= d->size()) {
        const uint8_t* e = b + pos;
        uint32_t tam = u32(e + 4), datos_hives = u32(e + 16), paginas = u32(e + 20);
        if (memcmp(e, "HvLE", 4) != 0 || tam < 512 || tam % 512 || datos_hives < 4096 || datos_hives % 4096 || paginas == 0) break;
        if (pos + tam > d->size()) break;
        if (u64(e + 32) != marvin32(e, 32) || u64(e + 24) != marvin32(e + 40, tam - 40)) break;
        if (u32(e + 12) != esperada) break;
        l.entradas++;
        l.ultima = esperada;
        esperada++;
        pos += tam;
    }
    return l;
}

bool empieza_antes(uint32_t este, uint32_t otro) {
    uint32_t delta;
    bool antes;
    if (este >= otro) {
        delta = este - otro;
        antes = false;
    } else {
        delta = otro - este;
        antes = true;
    }
    return delta <= 0x7FFFFFFF ? antes : !antes;
}

std::wstring rango(const Log& l) {
    if (!l.entradas) return std::wstring(l.nombre) + L" (no valid entries)";
    return std::wstring(l.nombre) + L" (" + std::to_wstring(l.s1) + L"–" + std::to_wstring(l.ultima) + L")";
}

}

const wchar_t* HiveCheck::nombre() const {
    switch (estado) {
    case Limpio: return L"clean";
    case Reparable: return L"repairable";
    case NoReparable: return L"not_repairable";
    default: return L"not_checked";
    }
}

HiveCheck check_hive(const std::vector<uint8_t>& hive, const std::vector<uint8_t>* log1, const std::vector<uint8_t>* log2) {
    HiveCheck r;
    Cabecera h = cabecera(hive);
    if (!h.regf || h.tipo != kTipoPrimario || hive.size() < 2 * kBaseHive || memcmp(&hive[kBaseHive], "hbin", 4) != 0) {
        r.estado = HiveCheck::NoReparable;
        r.detalle = L"Does not look like a hive (no regf header or no first hbin)";
        return r;
    }
    const std::wstring secuencias = L"sequences " + std::to_wstring(h.s1) + L"/" + std::to_wstring(h.s2);
    if (!h.sucia) {
        r.estado = HiveCheck::Limpio;
        r.detalle = L"Clean hive (" + secuencias + L"): the .LOG files are not needed";
        return r;
    }
    const std::wstring sucio = L"Hive partly written (" + (h.checksum ? secuencias : std::wstring(L"header with a bad checksum")) + L")";
    if ((log1 == nullptr) != (log2 == nullptr)) {
        r.estado = HiveCheck::NoReparable;
        r.detalle = sucio + L" and only one of the two .LOG files exists";
        return r;
    }
    Log l1 = leer_log(L"LOG1", log1), l2 = leer_log(L"LOG2", log2);
    std::vector<const Log*> aplicados;
    auto elegible = [&](const Log& l) { return !h.checksum || l.s1 >= h.s2; };
    if (l1.valido && l2.valido) {
        const Log& primero = empieza_antes(l1.s1, l2.s1) ? l1 : l2;
        const Log& segundo = &primero == &l1 ? l2 : l1;
        if (!h.checksum) {
            aplicados.push_back(&segundo);
        } else if (!elegible(primero)) {
            if (elegible(segundo)) aplicados.push_back(&segundo);
        } else {
            aplicados.push_back(&primero);
            if (primero.entradas && segundo.s1 == primero.ultima + 1) aplicados.push_back(&segundo);
        }
    } else if (l1.valido || l2.valido) {
        const Log& l = l1.valido ? l1 : l2;
        if (elegible(l)) aplicados.push_back(&l);
    } else {
        r.estado = l1.viejo || l2.viejo ? HiveCheck::SinComprobar : HiveCheck::NoReparable;
        r.detalle = sucio + L"; .LOG1: " + l1.motivo + L"; .LOG2: " + l2.motivo;
        return r;
    }
    size_t entradas = 0;
    for (const Log* l : aplicados) entradas += l->entradas;
    if (aplicados.empty() || entradas == 0) {
        r.estado = HiveCheck::NoReparable;
        r.detalle = sucio + L"; its .LOG files do not repair it (" + (aplicados.empty() ? std::wstring(L"they are older than the hive") : L"no valid entries") +
                    L": " + rango(l1) + L", " + rango(l2) + L")";
        return r;
    }
    r.estado = HiveCheck::Reparable;
    r.detalle = sucio + L", repairable with " + rango(*aplicados[0]) + (aplicados.size() > 1 ? L" and " + rango(*aplicados[1]) : L"");
    return r;
}
