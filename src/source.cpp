#include "source.h"

namespace {

FILETIME to_ft(const LARGE_INTEGER& v) {
    FILETIME ft;
    ft.dwLowDateTime = v.LowPart;
    ft.dwHighDateTime = (DWORD)v.HighPart;
    return ft;
}

class DirectSource : public Source {
public:
    explicit DirectSource(HANDLE h) : h_(h) {}
    ~DirectSource() override { CloseHandle(h_); }
    bool read(void* buf, DWORD n, DWORD& got) override { return ReadFile(h_, buf, n, &got, nullptr) != FALSE; }

private:
    HANDLE h_;
};

}

std::unique_ptr<Source> open_direct(const std::wstring& path, DWORD& err) {
    HANDLE h = CreateFileW(long_path(path).c_str(), FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        return nullptr;
    }
    auto src = std::make_unique<DirectSource>(h);
    LARGE_INTEGER size;
    FILE_BASIC_INFO info;
    if (!GetFileSizeEx(h, &size) || !GetFileInformationByHandleEx(h, FileBasicInfo, &info, sizeof(info))) {
        err = GetLastError();
        return nullptr;
    }
    src->size = (uint64_t)size.QuadPart;
    src->created = to_ft(info.CreationTime);
    src->modified = to_ft(info.LastWriteTime);
    src->accessed = to_ft(info.LastAccessTime);
    src->changed = to_ft(info.ChangeTime);
    return src;
}
