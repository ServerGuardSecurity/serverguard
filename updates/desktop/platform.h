// What the updater and the launcher need from Windows.
#pragma once

#include "core.h"

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <filesystem>
#include <functional>

namespace sg {

namespace fs = std::filesystem;

std::wstring wide(const std::string& text);
std::string utf8(const std::wstring& text);
std::string utc_now();
std::wstring random_name();
std::string windows_version();  // "10.0.26100"

std::optional<Bytes> read_file(const fs::path& path, uint64_t limit = 600ull * 1024 * 1024);
void write_file(const fs::path& path, const Bytes& data);  // complete or not at all

class FileStore : public Store {
public:
    explicit FileStore(fs::path directory) : directory_(std::move(directory)) {}
    std::optional<Bytes> load(const std::string& name) override { return read_file(directory_ / name, 8 * 1024 * 1024); }
    void save(const std::string& name, const Bytes& data) override { write_file(directory_ / name, data); }
    void remove(const std::string& name) override { std::error_code ignored; fs::remove(directory_ / name, ignored); }

private:
    fs::path directory_;
};

// done, total. Returns false to cancel.
using Progress = std::function<bool(uint64_t, uint64_t)>;
Fetch http_source(const std::string& base_url, Progress progress = {});
Fetch directory_source(const fs::path& repository);

// The programs are started without a shell: every argument arrives as it is.
std::wstring quote(const std::wstring& argument);
std::wstring join(const std::vector<std::wstring>& arguments);

class Handle {
public:
    Handle(HANDLE value = nullptr) : value_(value == INVALID_HANDLE_VALUE ? nullptr : value) {}
    Handle(Handle&& other) noexcept : value_(other.value_) { other.value_ = nullptr; }
    Handle& operator=(Handle&& other) noexcept { std::swap(value_, other.value_); return *this; }
    ~Handle() { if (value_) CloseHandle(value_); }
    HANDLE get() const { return value_; }
    explicit operator bool() const { return value_ != nullptr; }

private:
    HANDLE value_;
};

Handle start_process(const fs::path& program, const std::vector<std::wstring>& arguments, bool elevated = false);

// Lines over a named pipe. Both sides notice when the other process has gone.
class Pipe {
public:
    static Pipe serve(const std::wstring& name);
    static Pipe connect(const std::wstring& name, DWORD timeout);
    bool accept(HANDLE process, DWORD timeout);
    bool send(const std::string& line);
    std::optional<std::string> receive(HANDLE process, DWORD timeout);

private:
    bool finish(OVERLAPPED& operation, bool started, HANDLE process, DWORD timeout, DWORD& count);
    Handle pipe_;
    std::string rest_;
};

}  // namespace sg
