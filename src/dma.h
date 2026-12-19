#pragma once
#include <string>
#include <utility>
#include <vector>

struct LiveDma {
    std::string pnp, disks, protections;
    std::vector<std::pair<std::wstring, std::string>> acpi;
    std::string secure_boot;
    std::vector<std::pair<std::wstring, std::string>> secure_boot_vars;
    std::string hardware;
};

LiveDma live_dma();
