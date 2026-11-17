#include "zipout.h"
#include "../third_party/miniz/miniz.h"
#include <bcrypt.h>
#include <algorithm>
#include <ctime>
#include <vector>

namespace {

class Sha256 {
public:
    Sha256() {
        if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg_, BCRYPT_SHA256_ALGORITHM, nullptr, 0)))
            BCryptCreateHash(alg_, &hash_, nullptr, 0, nullptr, 0, 0);
    }
    ~Sha256() {
        if (hash_) BCryptDestroyHash(hash_);
        if (alg_) BCryptCloseAlgorithmProvider(alg_, 0);
    }
    void update(const void* p, size_t n) {
        if (hash_) BCryptHashData(hash_, (PUCHAR)p, (ULONG)n, 0);
    }
    std::wstring finish() {
        UCHAR d[32];
        if (!hash_ || !BCRYPT_SUCCESS(BCryptFinishHash(hash_, d, sizeof(d), 0))) return {};
        std::wstring out;
        const wchar_t* hex = L"0123456789abcdef";
        for (UCHAR b : d) {
            out += hex[b >> 4];
            out += hex[b & 15];
        }
        return out;
    }

private:
    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
};

struct ReadCtx {
    Source* src;
    Sha256 sha;
    uint64_t total = 0;
    DWORD error = 0;
};

size_t read_cb(void* opaque, mz_uint64, void* buf, size_t n) {
    auto* c = (ReadCtx*)opaque;
    uint64_t left = c->src->size - c->total;
    if (left == 0) return 0;
    if (n > left) n = (size_t)left;
    DWORD got = 0;
    if (!c->src->read(buf, (DWORD)n, got)) {
        c->error = GetLastError();
        return 0;
    }
    c->sha.update(buf, got);
    c->total += got;
    return got;
}

bool to_time_t(const FILETIME& ft, time_t& out) {
    ULARGE_INTEGER u;
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    const uint64_t epoch = 116444736000000000ULL;
    if (u.QuadPart < epoch) return false;
    out = (time_t)((u.QuadPart - epoch) / 10000000ULL);
    return true;
}

}

std::wstring sha256_file(const std::wstring& path, DWORD& err) {
    HANDLE h = CreateFileW(long_path(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        return {};
    }
    Sha256 sha;
    std::vector<char> buf(1024 * 1024);
    DWORD got = 0;
    bool ok;
    while ((ok = ReadFile(h, buf.data(), (DWORD)buf.size(), &got, nullptr) != FALSE) && got) sha.update(buf.data(), got);
    if (!ok) err = GetLastError();
    CloseHandle(h);
    return ok ? sha.finish() : std::wstring();
}

std::string zip_name(const std::wstring& path) {
    std::wstring out;
    for (size_t i = 0; i < path.size(); i++) {
        wchar_t c = path[i];
        if (c == L'\\') {
            out += L'/';
        } else if (c == L':') {
            out += L'_';
        } else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < path.size() && path[i + 1] >= 0xDC00 && path[i + 1] <= 0xDFFF) {
            out += c;
            out += path[++i];
        } else if (c >= 0xD800 && c <= 0xDFFF) {
            wchar_t buf[8];
            swprintf_s(buf, L"_u%04X", (unsigned)c);
            out += buf;
        } else {
            out += c;
        }
    }
    return utf8(out);
}

struct ZipOut::Impl {
    mz_zip_archive zip{};
    std::vector<HANDLE> trozos;
    std::vector<std::wstring> ficheros;
    uint64_t tam_trozo = kTamTrozoZip;
    uint64_t pos = 0;
    size_t trozo_actual = 0;
    DWORD error = 0;
    bool open = false;
    bool carpeta = false;
    std::wstring path;

    Added escribir_fichero(const std::string& name, Source* src, const std::string* data) {
        Added a;
        error = 0;
        std::wstring rel = widen_utf8(name);
        std::replace(rel.begin(), rel.end(), L'/', L'\\');
        std::wstring destino = path + L"\\" + rel;
        for (size_t i = path.size() + 1; i < destino.size(); i++) {
            if (destino[i] != L'\\') continue;
            std::wstring sub = destino.substr(0, i);
            if (!CreateDirectoryW(long_path(sub).c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
                a.write_error = error = GetLastError();
                a.zip_error = L"could not create the folder " + sub;
                return a;
            }
        }
        HANDLE h = CreateFileW(long_path(destino).c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            a.write_error = error = GetLastError();
            a.zip_error = L"could not create " + destino;
            return a;
        }
        Sha256 sha;
        bool ok = true;
        auto escribir = [&](const void* p, DWORD n) {
            DWORD hecho = 0;
            if (!WriteFile(h, p, n, &hecho, nullptr) || hecho != n) {
                a.write_error = error = GetLastError();
                return false;
            }
            sha.update(p, n);
            a.bytes += n;
            pos += n;
            return true;
        };
        if (data) {
            ok = escribir(data->data(), (DWORD)data->size());
        } else {
            std::vector<char> buf(1 << 20);
            while (ok && a.bytes < src->size) {
                DWORD quiero = (DWORD)std::min<uint64_t>(buf.size(), src->size - a.bytes), got = 0;
                if (!src->read(buf.data(), quiero, got)) {
                    a.read_error = GetLastError();
                    break;
                }
                if (got == 0) break;
                ok = escribir(buf.data(), got);
            }
            auto t = [](const FILETIME& f) { return f.dwLowDateTime || f.dwHighDateTime ? &f : nullptr; };
            if (ok) SetFileTime(h, t(src->created), t(src->accessed), t(src->modified));
        }
        if (!FlushFileBuffers(h) && ok) {
            a.write_error = error = GetLastError();
            ok = false;
        }
        CloseHandle(h);
        a.ok = ok;
        a.sha256 = sha.finish();
        if (!ok && a.zip_error.empty()) a.zip_error = L"could not write " + destino;
        return a;
    }

    std::wstring nombre_trozo(size_t i) const {
        wchar_t sufijo[16];
        swprintf_s(sufijo, L".%03zu", i + 1);
        return path + sufijo;
    }

    bool abrir_hasta(size_t i) {
        while (trozos.size() <= i) {
            std::wstring n = nombre_trozo(trozos.size());
            HANDLE h = CreateFileW(long_path(n).c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW,
                                   FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
            if (h == INVALID_HANDLE_VALUE) {
                error = GetLastError();
                return false;
            }
            trozos.push_back(h);
            ficheros.push_back(n);
        }
        return true;
    }

    size_t write_at(uint64_t ofs, const void* p, size_t n) {
        const char* c = (const char*)p;
        size_t left = n;
        while (left) {
            size_t i = (size_t)(ofs / tam_trozo);
            uint64_t dentro = ofs % tam_trozo;
            if (!abrir_hasta(i)) return n - left;
            if (i != trozo_actual || ofs != pos) {
                LARGE_INTEGER li;
                li.QuadPart = (LONGLONG)dentro;
                if (!SetFilePointerEx(trozos[i], li, nullptr, FILE_BEGIN)) {
                    error = GetLastError();
                    return n - left;
                }
                trozo_actual = i;
            }
            uint64_t cabe = tam_trozo - dentro;
            DWORD chunk = (DWORD)std::min<uint64_t>({left, cabe, 1u << 30});
            DWORD done = 0;
            if (!WriteFile(trozos[i], c, chunk, &done, nullptr) || done == 0) {
                error = GetLastError();
                pos = ofs;
                return n - left;
            }
            c += done;
            left -= done;
            ofs += done;
            pos = ofs;
        }
        return n;
    }

    static size_t write_cb(void* opaque, mz_uint64 ofs, const void* p, size_t n) {
        return ((Impl*)opaque)->write_at(ofs, p, n);
    }

    void cerrar_trozos() {
        for (HANDLE h : trozos)
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        trozos.clear();
    }
};

ZipOut::ZipOut() : impl_(std::make_unique<Impl>()) {}

ZipOut::~ZipOut() {
    if (impl_->open) mz_zip_writer_end(&impl_->zip);
    impl_->cerrar_trozos();
}

bool ZipOut::create(const std::wstring& path, uint64_t tam_trozo) {
    impl_->path = path;
    impl_->tam_trozo = tam_trozo;
    HANDLE h = CreateFileW(long_path(path).c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        impl_->error = GetLastError();
        return false;
    }
    impl_->trozos.push_back(h);
    impl_->ficheros.push_back(path);
    mz_zip_zero_struct(&impl_->zip);
    impl_->zip.m_pWrite = Impl::write_cb;
    impl_->zip.m_pIO_opaque = impl_.get();
    if (!mz_zip_writer_init_v2(&impl_->zip, 0, MZ_ZIP_FLAG_WRITE_ZIP64)) {
        impl_->error = ERROR_INTERNAL_ERROR;
        return false;
    }
    impl_->open = true;
    return true;
}

bool ZipOut::create_folder(const std::wstring& dir) {
    impl_->path = dir;
    impl_->carpeta = true;
    if (!CreateDirectoryW(long_path(dir).c_str(), nullptr)) {
        impl_->error = GetLastError();
        return false;
    }
    impl_->ficheros.push_back(dir);
    return true;
}

ZipOut::Added ZipOut::add_stream(const std::string& name, Source& src) {
    if (impl_->carpeta) return impl_->escribir_fichero(name, &src, nullptr);
    Added a;
    ReadCtx ctx;
    ctx.src = &src;
    impl_->error = 0;
    time_t t;
    bool has_time = to_time_t(src.modified, t);
    a.ok = mz_zip_writer_add_read_buf_callback(&impl_->zip, name.c_str(), read_cb, &ctx, src.size, has_time ? &t : nullptr,
                                               nullptr, 0, MZ_BEST_SPEED, nullptr, 0, nullptr, 0) != MZ_FALSE;
    a.bytes = ctx.total;
    a.sha256 = ctx.sha.finish();
    a.read_error = ctx.error;
    a.write_error = impl_->error;
    if (!a.ok) a.zip_error = widen_utf8(mz_zip_get_error_string(mz_zip_get_last_error(&impl_->zip)));
    return a;
}

ZipOut::Added ZipOut::add_memory(const std::string& name, const std::string& data) {
    if (impl_->carpeta) return impl_->escribir_fichero(name, nullptr, &data);
    Added a;
    Sha256 sha;
    sha.update(data.data(), data.size());
    impl_->error = 0;
    a.ok = mz_zip_writer_add_mem(&impl_->zip, name.c_str(), data.data(), data.size(), MZ_BEST_SPEED) != MZ_FALSE;
    a.bytes = data.size();
    a.sha256 = sha.finish();
    a.write_error = impl_->error;
    if (!a.ok) a.zip_error = widen_utf8(mz_zip_get_error_string(mz_zip_get_last_error(&impl_->zip)));
    return a;
}

bool ZipOut::finish() {
    impl_->error = 0;
    if (impl_->carpeta) return true;
    bool ok = mz_zip_writer_finalize_archive(&impl_->zip) != MZ_FALSE;
    uint64_t final_size = impl_->zip.m_archive_size;
    mz_zip_writer_end(&impl_->zip);
    impl_->open = false;
    if (ok) {
        const size_t ultimo = final_size ? (size_t)((final_size - 1) / impl_->tam_trozo) : 0;
        while (impl_->trozos.size() > ultimo + 1) {
            CloseHandle(impl_->trozos.back());
            impl_->trozos.pop_back();
            if (!DeleteFileW(long_path(impl_->ficheros.back()).c_str())) {
                impl_->error = GetLastError();
                ok = false;
            }
            impl_->ficheros.pop_back();
        }
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)(final_size - ultimo * impl_->tam_trozo);
        if (ultimo < impl_->trozos.size() &&
            (!SetFilePointerEx(impl_->trozos[ultimo], li, nullptr, FILE_BEGIN) || !SetEndOfFile(impl_->trozos[ultimo]))) {
            impl_->error = GetLastError();
            ok = false;
        }
        for (HANDLE h : impl_->trozos) {
            if (!FlushFileBuffers(h)) {
                impl_->error = GetLastError();
                ok = false;
            }
        }
    }
    impl_->cerrar_trozos();
    if (impl_->ficheros.size() > 1) {
        std::wstring primero = impl_->nombre_trozo(0);
        if (MoveFileW(long_path(impl_->path).c_str(), long_path(primero).c_str())) {
            impl_->ficheros[0] = primero;
        } else {
            impl_->error = GetLastError();
            ok = false;
        }
    }
    return ok;
}

uint64_t ZipOut::bytes_written() const { return impl_->pos; }
DWORD ZipOut::last_error() const { return impl_->error; }
const std::wstring& ZipOut::path() const { return impl_->path; }
const std::vector<std::wstring>& ZipOut::ficheros() const { return impl_->ficheros; }
