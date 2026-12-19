// ServerGuardLauncher.exe: what the shortcuts point to. Starts the version named in
// current.json. If that one dies at once, it offers the previous version.
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdio>
#include <string>

namespace {

constexpr wchar_t TITLE[] = L"ServerGuard Central";
constexpr DWORD WATCH_MILLISECONDS = 10000;

std::wstring program_directory() {
    std::wstring path(32768, L'\0');
    path.resize(GetModuleFileNameW(nullptr, path.data(), DWORD(path.size())));
    return path.substr(0, path.find_last_of(L'\\') + 1);
}

// The file is written by the updater only and has one form: {"previous":"1.2.0","updater":"1.0.0","version":"1.3.0"}
std::wstring read_version(const std::string& json, const std::string& key) {
    const std::string start = "\"" + key + "\":\"";
    const size_t begin = json.find(start);
    if (begin == std::string::npos) return {};
    const size_t end = json.find('"', begin + start.size());
    const std::string value = json.substr(begin + start.size(), end - begin - start.size());
    if (value.empty() || value.size() > 40 || value.find_first_not_of("0123456789.-beta") != std::string::npos || value.find("..") != std::string::npos) return {};
    return std::wstring(value.begin(), value.end());
}

std::string read_current(const std::wstring& path) {
    FILE* file = _wfopen(path.c_str(), L"rb");
    if (!file) return {};
    char buffer[4096];
    const size_t size = fread(buffer, 1, sizeof buffer, file);
    fclose(file);
    return std::string(buffer, size);
}

// Returns false when the program could not be started or ended with an error at once.
bool start(const std::wstring& root, const std::wstring& version, const std::wstring& arguments) {
    const std::wstring folder = root + L"versions\\" + version + L"\\bin\\", program = folder + L"Server.exe";
    std::wstring command = L"\"" + program + L"\" " + arguments;
    STARTUPINFOW startup{};
    startup.cb = sizeof startup;
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(program.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr, folder.c_str(), &startup, &process)) return false;
    CloseHandle(process.hThread);
    DWORD code = STILL_ACTIVE;
    if (WaitForSingleObject(process.hProcess, WATCH_MILLISECONDS) == WAIT_OBJECT_0) GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hProcess);
    return code == STILL_ACTIVE || code == 0;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR arguments, int) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    const std::wstring root = program_directory();
    const std::string current = read_current(root + L"current.json");
    const std::wstring version = read_version(current, "version"), previous = read_version(current, "previous");
    if (!version.empty() && start(root, version, arguments)) return 0;
    if (previous.empty()) {
        MessageBoxW(nullptr, L"ServerGuard Central не запускается.\n\nУстановите программу заново с помощью ServerGuardSetup.exe. Настройки сохранятся.", TITLE, MB_ICONERROR);
        return 1;
    }
    const std::wstring question = L"Версия " + version + L" не запускается.\n\nЗапустить прежнюю версию " + previous + L"?";
    if (MessageBoxW(nullptr, question.c_str(), TITLE, MB_ICONWARNING | MB_YESNO) != IDYES) return 1;
    return start(root, previous, arguments) ? 0 : 1;
}
