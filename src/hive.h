#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct HiveCheck {
    enum Estado { Limpio, Reparable, NoReparable, SinComprobar } estado = SinComprobar;
    std::wstring detalle;
    bool usable() const { return estado == Limpio || estado == Reparable; }
    const wchar_t* nombre() const;
};

HiveCheck check_hive(const std::vector<uint8_t>& hive, const std::vector<uint8_t>* log1, const std::vector<uint8_t>* log2);
