// Stands for Server.exe in the tests of the updater. A file "behavior.txt" next to
// it decides: ok, crash, hang (never reports), busy (refuses to close).
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdio>
#include <string>

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR arguments, int) {
    wchar_t path[MAX_PATH];
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring file(path);
    file = file.substr(0, file.find_last_of(L'\\') + 1) + L"behavior.txt";
    char buffer[32] = "ok";
    if (FILE* input = _wfopen(file.c_str(), L"rb")) {
        buffer[fread(buffer, 1, sizeof buffer - 1, input)] = 0;
        fclose(input);
    }
    const std::string behavior = buffer;
    if (behavior == "crash") return 3;
    const std::wstring line(arguments), start = L"--update-check ";
    if (behavior != "hang" && line.compare(0, start.size(), start) == 0)
        if (HANDLE event = OpenEventW(EVENT_MODIFY_STATE, FALSE, (L"Local\\ServerGuardUpdate-" + line.substr(start.size())).c_str())) SetEvent(event);

    const std::wstring name = L"\\\\.\\pipe\\ServerGuardCentral-" + std::to_wstring(GetCurrentProcessId());
    for (const ULONGLONG end = GetTickCount64() + 120000; GetTickCount64() < end;) {
        const HANDLE pipe = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 256, 256, 0, nullptr);
        if (!ConnectNamedPipe(pipe, nullptr) && GetLastError() != ERROR_PIPE_CONNECTED) return 4;
        DWORD count = 0;
        char request[16] = {};
        ReadFile(pipe, request, sizeof request - 1, &count, nullptr);
        const std::string answer = behavior == "busy" ? "busy\n" : "closing\n";
        WriteFile(pipe, answer.data(), DWORD(answer.size()), &count, nullptr);
        FlushFileBuffers(pipe);
        CloseHandle(pipe);
        if (behavior != "busy") return 0;
    }
    return 0;
}
