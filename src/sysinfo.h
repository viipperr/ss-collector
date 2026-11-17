#pragma once
#include "json.h"

void write_sysinfo(Json& j);

std::wstring random_id();

std::string live_processes();
std::string live_drivers();
std::string live_services();
