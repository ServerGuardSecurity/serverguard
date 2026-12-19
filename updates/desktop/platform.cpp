#include "platform.h"

#include <objbase.h>
#include <shellapi.h>
#include <winhttp.h>

#include <algorithm>
#include <cstdio>
#include <memory>

namespace sg {

namespace {

[[noreturn]] void fail(const std::string& code, const std::string& what, DWORD error = GetLastError()) {
    throw TrustError(code, what + " (Windows " + std::to_string(error) + ")");
}

}  // namespace

std::wstring wide(const std::string& text) {
    if (text.empty()) return {};
    std::wstring out(size_t(MultiByteToWideChar(CP_UTF8, 0, text.data(), int(text.size()), nullptr, 0)), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), int(text.size()), out.data(), int(out.size()));
    return out;
}

std::string utf8(const std::wstring& text) {
    if (text.empty()) return {};
    std::string out(size_t(WideCharToMultiByte(CP_UTF8, 0, text.data(), int(text.size()), nullptr, 0, nullptr, nullptr)), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), int(text.size()), out.data(), int(out.size()), nullptr, nullptr);
    return out;
}

std::string utc_now() {
    SYSTEMTIME now;
    GetSystemTime(&now);
    char text[32];
    snprintf(text, sizeof text, "%04d-%02d-%02dT%02d:%02d:%02dZ", now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);
    return text;
}

std::wstring random_name() {
    GUID id;
    if (FAILED(CoCreateGuid(&id))) fail("internal", "No random number");
    wchar_t text[64];
    swprintf(text, 64, L"%08lx%04x%04x%02x%02x%02x%02x%02x%02x%02x%02x", static_cast<unsigned long>(id.Data1), id.Data2, id.Data3, id.Data4[0], id.Data4[1],
             id.Data4[2], id.Data4[3], id.Data4[4], id.Data4[5], id.Data4[6], id.Data4[7]);
    return text;
}

std::string windows_version() {
    using Function = LONG(WINAPI*)(OSVERSIONINFOW*);
    OSVERSIONINFOW info{};
    info.dwOSVersionInfoSize = sizeof info;
    const auto function = reinterpret_cast<Function>(reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion")));
    if (!function || function(&info) != 0) return "0.0.0";
    return std::to_string(info.dwMajorVersion) + "." + std::to_string(info.dwMinorVersion) + "." + std::to_string(info.dwBuildNumber);
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

std::optional<Bytes> read_file(const fs::path& path, uint64_t limit) {
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr));
    if (!file) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return {};
        fail("file_error", "Cannot read " + path.filename().u8string(), error);
    }
    LARGE_INTEGER size;
    if (!GetFileSizeEx(file.get(), &size)) fail("file_error", "Cannot read " + path.filename().u8string());
    if (uint64_t(size.QuadPart) > limit) throw TrustError("file_error", path.filename().u8string() + " is too large.");
    Bytes data(size_t(size.QuadPart), '\0');
    size_t position = 0;
    while (position < data.size()) {
        DWORD count = 0;
        if (!ReadFile(file.get(), data.data() + position, DWORD(std::min<size_t>(data.size() - position, 1 << 24)), &count, nullptr) || !count)
            fail("file_error", "Cannot read " + path.filename().u8string());
        position += count;
    }
    return data;
}

void write_file(const fs::path& path, const Bytes& data) {
    std::error_code ignored;
    fs::create_directories(path.parent_path(), ignored);
    const fs::path temporary = path.wstring() + L".new";
    {
        Handle file(CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr));
        if (!file) fail("file_error", "Cannot write " + path.filename().u8string());
        size_t position = 0;
        while (position < data.size()) {
            DWORD count = 0;
            if (!WriteFile(file.get(), data.data() + position, DWORD(std::min<size_t>(data.size() - position, 1 << 24)), &count, nullptr)) {
                const DWORD error = GetLastError();
                fail(error == ERROR_DISK_FULL ? "disk_full" : "file_error", "Cannot write " + path.filename().u8string(), error);
            }
            position += count;
        }
        if (!FlushFileBuffers(file.get())) fail("file_error", "Cannot write " + path.filename().u8string());
    }
    if (!MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        fail("file_error", "Cannot replace " + path.filename().u8string());
}

Fetch directory_source(const fs::path& repository) {
    return [repository](const std::string& path, uint64_t limit) {
        auto data = read_file(repository / fs::path(wide(path)).make_preferred());
        if (data && data->size() > limit) throw TrustError("metadata_invalid", path + " is larger than announced.");
        return data;
    };
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

namespace {

struct Internet {
    HINTERNET handle = nullptr;
    Internet(HINTERNET value) : handle(value) {}
    Internet(const Internet&) = delete;
    ~Internet() { if (handle) WinHttpCloseHandle(handle); }
};

// One attempt. Appends to data, which may already hold the beginning of the file.
// Returns the HTTP status; 0 means that the connection broke.
DWORD download(HINTERNET session, const URL_COMPONENTS& url, const std::wstring& host, const std::wstring& path, uint64_t limit, Bytes& data, const Progress& progress) {
    Internet connection(WinHttpConnect(session, host.c_str(), url.nPort, 0));
    if (!connection.handle) return 0;
    Internet request(WinHttpOpenRequest(connection.handle, L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                        url.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0));
    if (!request.handle) return 0;
    if (!data.empty()) {
        const std::wstring range = L"Range: bytes=" + std::to_wstring(data.size()) + L"-";
        WinHttpAddRequestHeaders(request.handle, range.c_str(), DWORD(-1), WINHTTP_ADDREQ_FLAG_ADD);
    }
    if (!WinHttpSendRequest(request.handle, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) || !WinHttpReceiveResponse(request.handle, nullptr)) return 0;
    DWORD status = 0, size = sizeof status;
    if (!WinHttpQueryHeaders(request.handle, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, nullptr, &status, &size, nullptr)) return 0;
    if (status != 200 && status != 206) return status;
    if (status == 200) data.clear();
    // A connection that ends early looks like the end of the file, only the length tells.
    wchar_t length[32];
    DWORD length_size = sizeof length;
    const bool known = WinHttpQueryHeaders(request.handle, WINHTTP_QUERY_CONTENT_LENGTH, nullptr, length, &length_size, nullptr);
    const uint64_t expected = known ? data.size() + wcstoull(length, nullptr, 10) : 0;
    while (true) {
        char buffer[65536];
        DWORD count = 0;
        if (!WinHttpReadData(request.handle, buffer, sizeof buffer, &count)) return 0;
        if (!count) return !known || data.size() == expected ? 200 : 0;
        if (data.size() + count > limit) throw TrustError("metadata_invalid", "The server sends more than announced.");
        data.append(buffer, count);
        if (progress && limit > 1024 * 1024 && !progress(data.size(), limit)) throw TrustError("cancelled", "Cancelled.");
    }
}

}  // namespace

Fetch http_source(const std::string& base_url, Progress progress) {
    const std::wstring base = wide(base_url);
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof parts;
    parts.dwHostNameLength = parts.dwUrlPathLength = DWORD(-1);
    if (!WinHttpCrackUrl(base.c_str(), 0, 0, &parts)) throw TrustError("network", "The address of the update server is not valid.");
    const std::wstring host(parts.lpszHostName, parts.dwHostNameLength), folder(parts.lpszUrlPath, parts.dwUrlPathLength);
    if (parts.nScheme != INTERNET_SCHEME_HTTPS && host != L"127.0.0.1") throw TrustError("network", "The update server is only used over HTTPS.");
    const auto session = std::make_shared<Internet>(WinHttpOpen(L"ServerGuardUpdater", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, nullptr, nullptr, 0));
    if (!session->handle) fail("network", "No network");
    WinHttpSetTimeouts(session->handle, 15000, 15000, 30000, 30000);
    parts.lpszHostName = parts.lpszUrlPath = nullptr;

    return [=](const std::string& path, uint64_t limit) -> std::optional<Bytes> {
        Bytes data;
        for (int attempt = 0; attempt < 4; ++attempt) {
            if (attempt) Sleep(DWORD(500 * attempt));
            const DWORD status = download(session->handle, parts, host, folder + L"tuf/" + wide(path), limit, data, progress);
            if (status == 200) return data;
            if (status == 404) return {};
            if (status >= 400 && status < 500 && status != 429 && status != 416) throw TrustError("network", "The update server answered " + std::to_string(status) + ".");
            if (status == 416) data.clear();
        }
        throw TrustError("network", "The update server is unreachable.");
    };
}

// ---------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------

std::wstring quote(const std::wstring& argument) {
    if (!argument.empty() && argument.find_first_of(L" \t\"") == std::wstring::npos) return argument;
    std::wstring out = L"\"";
    size_t backslashes = 0;
    for (wchar_t c : argument) {
        if (c == L'\\') ++backslashes;
        else {
            if (c == L'"') out.append(backslashes + 1, L'\\');
            backslashes = 0;
        }
        out += c;
    }
    return out.append(backslashes, L'\\') + L"\"";
}

std::wstring join(const std::vector<std::wstring>& arguments) {
    std::wstring out;
    for (const auto& argument : arguments) out += (out.empty() ? L"" : L" ") + quote(argument);
    return out;
}

Handle start_process(const fs::path& program, const std::vector<std::wstring>& arguments, bool elevated) {
    const std::wstring folder = program.parent_path().wstring();
    if (elevated) {
        const std::wstring parameters = join(arguments);
        SHELLEXECUTEINFOW info{};
        info.cbSize = sizeof info;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = L"runas";
        info.lpFile = program.c_str();
        info.lpParameters = parameters.c_str();
        info.lpDirectory = folder.c_str();
        info.nShow = SW_HIDE;
        if (!ShellExecuteExW(&info)) {
            if (GetLastError() == ERROR_CANCELLED) throw TrustError("cancelled", "Administrator rights were refused.");
            fail("start_failed", "Cannot start " + program.filename().u8string());
        }
        return Handle(info.hProcess);
    }
    std::wstring command = quote(program.wstring()) + L" " + join(arguments);
    STARTUPINFOW startup{};
    startup.cb = sizeof startup;
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(program.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr, folder.c_str(), &startup, &process))
        fail("start_failed", "Cannot start " + program.filename().u8string());
    CloseHandle(process.hThread);
    return Handle(process.hProcess);
}

// ---------------------------------------------------------------------------
// Pipe
// ---------------------------------------------------------------------------

Pipe Pipe::serve(const std::wstring& name) {
    Pipe result;
    result.pipe_ = Handle(CreateNamedPipeW((L"\\\\.\\pipe\\" + name).c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                           PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, nullptr));
    if (!result.pipe_) fail("internal", "Cannot create a pipe");
    return result;
}

Pipe Pipe::connect(const std::wstring& name, DWORD timeout) {
    Pipe result;
    const std::wstring full = L"\\\\.\\pipe\\" + name;
    const ULONGLONG end = GetTickCount64() + timeout;
    do {
        // Identification only: the other side must not act with the rights of this process.
        result.pipe_ = Handle(CreateFileW(full.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                          FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
        if (result.pipe_) return result;
        if (GetLastError() == ERROR_FILE_NOT_FOUND) break;
        Sleep(50);
    } while (GetTickCount64() < end);
    fail("internal", "Cannot connect to the pipe");
}

bool Pipe::finish(OVERLAPPED& operation, bool started, HANDLE process, DWORD timeout, DWORD& count) {
    if (!started && GetLastError() != ERROR_IO_PENDING) return GetLastError() == ERROR_PIPE_CONNECTED;
    HANDLE handles[] = {operation.hEvent, process};
    if (WaitForMultipleObjects(process ? 2 : 1, handles, FALSE, timeout) != WAIT_OBJECT_0) {
        // The last words of a process that has just ended are still worth reading.
        if (WaitForSingleObject(operation.hEvent, process ? 200 : 0) != WAIT_OBJECT_0) {
            CancelIo(pipe_.get());
            GetOverlappedResult(pipe_.get(), &operation, &count, TRUE);
            return false;
        }
    }
    return GetOverlappedResult(pipe_.get(), &operation, &count, FALSE);
}

bool Pipe::accept(HANDLE process, DWORD timeout) {
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    OVERLAPPED operation{};
    operation.hEvent = event.get();
    DWORD count = 0;
    const bool started = ConnectNamedPipe(pipe_.get(), &operation);
    return finish(operation, started, process, timeout, count);
}

bool Pipe::send(const std::string& line) {
    const std::string data = line + "\n";
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    OVERLAPPED operation{};
    operation.hEvent = event.get();
    DWORD count = 0;
    const bool started = WriteFile(pipe_.get(), data.data(), DWORD(data.size()), nullptr, &operation);
    return finish(operation, started, nullptr, 10000, count) && count == data.size();
}

std::optional<std::string> Pipe::receive(HANDLE process, DWORD timeout) {
    const ULONGLONG end = GetTickCount64() + timeout;
    while (rest_.find('\n') == std::string::npos) {
        char buffer[1024];
        Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        OVERLAPPED operation{};
        operation.hEvent = event.get();
        DWORD count = 0;
        const ULONGLONG now = GetTickCount64();
        const bool started = ReadFile(pipe_.get(), buffer, sizeof buffer, nullptr, &operation);
        if (!finish(operation, started, process, now < end ? DWORD(end - now) : 0, count) || !count || rest_.size() > 65536) return {};
        rest_.append(buffer, count);
    }
    const size_t position = rest_.find('\n');
    std::string line = rest_.substr(0, position);
    rest_.erase(0, position + 1);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    return line;
}

}  // namespace sg
