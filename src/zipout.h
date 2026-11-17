#pragma once
#include "source.h"
#include <memory>
#include <string>
#include <vector>

std::wstring sha256_file(const std::wstring& path, DWORD& err);

std::string zip_name(const std::wstring& path);

constexpr uint64_t kTamTrozoZip = 990000000;

class ZipOut {
public:
    struct Added {
        bool ok = false;
        uint64_t bytes = 0;
        std::wstring sha256;
        DWORD read_error = 0;
        DWORD write_error = 0;
        std::wstring zip_error;
    };

    ZipOut();
    ~ZipOut();

    bool create(const std::wstring& path, uint64_t tam_trozo = kTamTrozoZip);
    bool create_folder(const std::wstring& dir);
    Added add_stream(const std::string& name, Source& src);
    Added add_memory(const std::string& name, const std::string& data);
    bool finish();

    uint64_t bytes_written() const;
    DWORD last_error() const;
    const std::wstring& path() const;
    const std::vector<std::wstring>& ficheros() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
