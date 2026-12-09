#pragma once
#include <string>
#include <utility>
#include <vector>

struct LiveDma {
    std::string pnp, disks, protections;
    std::vector<std::pair<std::wstring, std::string>> acpi;
};

LiveDma live_dma();
