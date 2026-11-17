#pragma once
#include "manifest.h"
#include <string>

struct Estimacion {
    uint64_t estricto = 0, esperado = 0;
    uint64_t ntfs = 0, sistema = 0, volcados = 0, instantaneas = 0, instantaneas_mayor = 0;
};

enum class NivelEspacio { SinAviso, AvisoSinParar, AvisoYEspera };
NivelEspacio nivel_espacio(const Estimacion& e, bool libre_ok, uint64_t libre, int64_t hueco_reserva, bool hay_instantaneas);

std::wstring elegir_carpeta(Manifest& m, const std::wstring& propuesta, const Estimacion& e);

bool no_cabe_con_margen(const Manifest& m, uint64_t mas);
