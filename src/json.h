#pragma once
#include "util.h"
#include <string>
#include <vector>

class Json {
public:
    void begin_obj(const char* key = nullptr) { open(key, '{'); }
    void end_obj() { close('}'); }
    void begin_arr(const char* key = nullptr) { open(key, '['); }
    void end_arr() { close(']'); }

    void str(const char* key, const std::wstring& v) {
        prefix(key);
        escape(v);
    }
    void num(const char* key, uint64_t v) {
        prefix(key);
        out_ += std::to_string(v);
    }
    void inum(const char* key, int64_t v) {
        prefix(key);
        out_ += std::to_string(v);
    }
    void boolean(const char* key, bool v) {
        prefix(key);
        out_ += v ? "true" : "false";
    }
    void null(const char* key) {
        prefix(key);
        out_ += "null";
    }
    void time(const char* key, const FILETIME& ft) {
        std::wstring s = ft_iso(ft);
        if (s.empty()) null(key);
        else str(key, s);
    }

    const std::string& text() const { return out_; }

private:
    void indent() { out_.append(first_.size() * 2, ' '); }

    void prefix(const char* key) {
        if (!first_.empty()) {
            if (!first_.back()) out_ += ',';
            first_.back() = false;
            out_ += "\r\n";
            indent();
        }
        if (key) {
            out_ += '"';
            out_ += key;
            out_ += "\": ";
        }
    }

    void open(const char* key, char c) {
        prefix(key);
        out_ += c;
        first_.push_back(true);
    }

    void close(char c) {
        bool empty = first_.back();
        first_.pop_back();
        if (!empty) {
            out_ += "\r\n";
            indent();
        }
        out_ += c;
    }

    void put_u(unsigned v) {
        char buf[8];
        sprintf_s(buf, "\\u%04x", v);
        out_ += buf;
    }

    void put_utf8(uint32_t c) {
        if (c < 0x80) {
            out_ += (char)c;
        } else if (c < 0x800) {
            out_ += (char)(0xC0 | (c >> 6));
            out_ += (char)(0x80 | (c & 0x3F));
        } else if (c < 0x10000) {
            out_ += (char)(0xE0 | (c >> 12));
            out_ += (char)(0x80 | ((c >> 6) & 0x3F));
            out_ += (char)(0x80 | (c & 0x3F));
        } else {
            out_ += (char)(0xF0 | (c >> 18));
            out_ += (char)(0x80 | ((c >> 12) & 0x3F));
            out_ += (char)(0x80 | ((c >> 6) & 0x3F));
            out_ += (char)(0x80 | (c & 0x3F));
        }
    }

    void escape(const std::wstring& s) {
        out_ += '"';
        for (size_t i = 0; i < s.size(); i++) {
            wchar_t c = s[i];
            if (c == L'"') out_ += "\\\"";
            else if (c == L'\\') out_ += "\\\\";
            else if (c < 0x20) put_u(c);
            else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s.size() && s[i + 1] >= 0xDC00 && s[i + 1] <= 0xDFFF) {
                put_utf8(0x10000 + (((uint32_t)c - 0xD800) << 10) + ((uint32_t)s[i + 1] - 0xDC00));
                i++;
            } else if (c >= 0xD800 && c <= 0xDFFF) put_u(c);
            else put_utf8(c);
        }
        out_ += '"';
    }

    std::string out_;
    std::vector<bool> first_;
};
