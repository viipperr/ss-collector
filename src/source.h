#pragma once
#include "util.h"
#include <memory>
#include <string>

class Source {
public:
    virtual ~Source() = default;
    virtual bool read(void* buf, DWORD n, DWORD& got) = 0;

    uint64_t size = 0;
    uint64_t gap_bytes = 0;
    FILETIME created{}, modified{}, accessed{}, changed{};
};

std::unique_ptr<Source> open_direct(const std::wstring& path, DWORD& err);
