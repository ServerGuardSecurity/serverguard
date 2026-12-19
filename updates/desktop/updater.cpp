// ServerGuardUpdater.exe installs and updates ServerGuard Central for Windows.
// ServerGuardSetup.exe is the same program under another name.
//
//   ServerGuardUpdater.exe                       window: look for an update and install it
//   ServerGuardUpdater.exe --check --json        look only, used by the desktop
//   ServerGuardUpdater.exe --update              install without asking again, used by the desktop
//   ServerGuardUpdater.exe --rollback            return to the previous version
//   ServerGuardUpdater.exe --uninstall
//   ServerGuardUpdater.exe --fetch-kit DIRECTORY  verified files for installing servers over SSH
//   ServerGuardSetup.exe --offline DIRECTORY     take everything from a copy of the update server
//
// Two processes: the coordinator runs with the rights of the user, downloads,
// shows the window, closes and starts the desktop. The installer (--apply) runs
// with administrator rights. It reads what the coordinator downloaded, but
// believes nothing: it verifies everything again, with its own memory of what it
// has seen before, and only writes what it has verified in its own memory.
//
//   Program Files/ServerGuard Central/
//     ServerGuardLauncher.exe, current.json, versions/<v>/, updater/<v>/, state/

#include "platform.h"

#include <commctrl.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#include <tlhelp32.h>

#include <algorithm>
#include <atomic>
#include <mutex>
#include <thread>

using namespace sg;

extern const char SG_ROOT_JSON[];    // installer/sg_trust/root.json, built in
extern const char SG_VERSION[];      // of the updater
extern const char SG_BUILD_TIME[];   // of the commit

namespace {

constexpr wchar_t TITLE[] = L"ServerGuard Central";
constexpr wchar_t UNINSTALL_KEY[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ServerGuard Central";
constexpr char DEFAULT_URL[] = "https://updates.serverguard.site/";
constexpr DWORD HEALTH_TIMEOUT = 60000;

struct Options {
    std::vector<std::wstring> arguments;
    bool check = false, update = false, rollback = false, uninstall = false, apply = false, selftest = false, silent = false;
    std::string channel = "stable", central, pin, app, updater;
    fs::path offline, source, kit;
    std::wstring pipe;
#ifdef SG_TESTING
    fs::path root, cache;
    std::string url, now;
#endif
};

Options parse(const std::vector<std::wstring>& arguments) {
    Options options;
    options.arguments = arguments;
    for (size_t i = 0; i < arguments.size(); ++i) {
        const std::wstring& name = arguments[i];
        const auto value = [&] {
            if (i + 1 >= arguments.size()) throw TrustError("usage", "A value is missing.");
            return arguments[++i];
        };
        if (name == L"--check") options.check = true;
        else if (name == L"--json") {}
        else if (name == L"--update") options.update = true;
        else if (name == L"--rollback") options.rollback = true;
        else if (name == L"--uninstall") options.uninstall = true;
        else if (name == L"--apply") options.apply = true;
        else if (name == L"--selftest") options.selftest = true;
        else if (name == L"--silent") options.silent = true;
        else if (name == L"--channel") options.channel = utf8(value());
        else if (name == L"--central") options.central = utf8(value());
        else if (name == L"--pin") options.pin = utf8(value());
        else if (name == L"--app") options.app = utf8(value());
        else if (name == L"--updater") options.updater = utf8(value());
        else if (name == L"--offline") options.offline = value();
        else if (name == L"--source") options.source = value();
        else if (name == L"--fetch-kit") options.kit = value();
        else if (name == L"--pipe") options.pipe = value();
#ifdef SG_TESTING
        else if (name == L"--root") options.root = value();
        else if (name == L"--cache") options.cache = value();
        else if (name == L"--url") options.url = utf8(value());
        else if (name == L"--now") options.now = utf8(value());
#endif
        else throw TrustError("usage", "Unknown argument " + utf8(name) + ".");
    }
    if (options.channel != "stable" && options.channel != "beta") throw TrustError("usage", "The channel is unknown.");
    for (const std::string* version : {&options.central, &options.pin}) if (!version->empty()) parse_version(*version);
    return options;
}

fs::path known_folder(const KNOWNFOLDERID& id) {
    PWSTR text = nullptr;
    const HRESULT result = SHGetKnownFolderPath(id, 0, nullptr, &text);
    fs::path path = SUCCEEDED(result) ? text : L"";
    CoTaskMemFree(text);
    if (path.empty()) throw TrustError("internal", "A system folder was not found.");
    return path;
}

fs::path this_program() {
    std::wstring path(32768, L'\0');
    path.resize(GetModuleFileNameW(nullptr, path.data(), DWORD(path.size())));
    return path;
}

fs::path version_directory(const fs::path& parent, const std::string& version) {
    parse_version(version);  // becomes a part of a path
    return parent / wide(version);
}

std::string text_of(const Json& object, const std::string& key) {
    const Json* value = object.find(key);
    return value && value->type == Json::String ? value->text : "";
}

// ---------------------------------------------------------------------------
// The installation on this computer
// ---------------------------------------------------------------------------

struct Installation {
    fs::path root;
    std::string version, previous, updater;

    explicit Installation(const Options& options) {
#ifdef SG_TESTING
        root = options.root;
#else
        (void)options;
        root = known_folder(FOLDERID_ProgramFilesX64) / L"ServerGuard Central";
#endif
        if (const auto data = read_file(root / L"current.json", 4096)) {
            const Json current = Json::parse(*data);
            version = text_of(current, "version");
            previous = text_of(current, "previous");
            updater = text_of(current, "updater");
            for (const std::string* item : {&version, &previous, &updater}) if (!item->empty()) parse_version(*item);
        }
    }

    fs::path app(const std::string& number) const { return version_directory(root / L"versions", number); }
    fs::path updater_directory(const std::string& number) const { return version_directory(root / L"updater", number); }
    fs::path state() const { return root / L"state"; }  // writable for administrators only, like all of Program Files

    void save() const {
        write_file(root / L"current.json", Json::object({{"version", version}, {"previous", previous}, {"updater", updater}}).canonical());
    }
};

std::string now_of(const Options& options) {
#ifdef SG_TESTING
    if (!options.now.empty()) return options.now;
#else
    (void)options;
#endif
    const std::string now = utc_now();
    if (now < SG_BUILD_TIME) throw TrustError("clock_wrong", "The clock of this computer is wrong: " + now + ".");
    return now;
}

// ---------------------------------------------------------------------------
// Choosing releases
// ---------------------------------------------------------------------------

struct Catalog {
    Json manifest, keys;

    Catalog(TufClient& client, const std::string& channel, const std::string& product = "desktop") {
        if (product == "desktop") client.refresh();
        keys = Json::parse(client.target("trust/release-keys.json"));
        manifest = Json::parse(client.target(product + "/" + channel + ".json"));
        check_manifest(manifest, product, channel);
    }

    const Json* artifact(const Json& release) const {
        for (const Json& item : release["artifacts"].array_items())
            if (item["os"].string() == "windows" && item["arch"].string() == "x86_64" && parse_system_version(item["os_min"].string()) <= parse_system_version(windows_version()))
                return &item;
        return nullptr;
    }

    // Verified, not revoked and made for this computer.
    Json find(const std::string& component, const std::string& version) const {
        for (const Json& entry : manifest["releases"].array_items()) {
            const Json& release = entry["release"];
            if (release["component"].string() != component || release["version"].string() != version) continue;
            if (is_revoked(manifest, release["release_id"].string())) throw TrustError("release_revoked", release["release_id"].string() + " was revoked.");
            verify_release(release, entry["signature"], keys);
            if (!artifact(release)) throw TrustError("incompatible", "The release does not fit this version of Windows.");
            return release;
        }
        throw TrustError("not_published", component + " " + version + " is not published.");
    }

    // The newest one that may be installed here, or null. reason tells why newer ones were passed over.
    Json newest(const std::string& component, const std::string& installed, const std::string& central, const std::string& pin,
                const std::string& updater, std::string& reason) const {
        Json best;
        for (const Json& entry : manifest["releases"].array_items()) {
            const Json& release = entry["release"];
            const std::string& version = release["version"].string();
            if (release["component"].string() != component || is_revoked(manifest, release["release_id"].string())) continue;
            if ((!installed.empty() && parse_version(version) <= parse_version(installed))
                || (best.type == Json::Object && parse_version(version) <= parse_version(best["version"].string()))) continue;
            verify_release(release, entry["signature"], keys);
            const Json& needs = release["requires"];
            if (!artifact(release)) reason = "os";
            else if (!pin.empty() && parse_version(version) > parse_version(pin)) reason = reason.empty() ? "pinned" : reason;
            else if (!central.empty() && needs.find("central") && parse_version(central) < parse_version(needs["central"].string())) reason = "central";
            else if (!updater.empty() && needs.find("updater") && parse_version(updater) < parse_version(needs["updater"].string())) reason = "updater";
            else best = release;
        }
        return best;
    }
};

Bytes download_package(TufClient& client, const Catalog& catalog, const Json& release) {
    return client.target((*catalog.artifact(release))["url"].string());
}

// ---------------------------------------------------------------------------
// The installer: administrator rights, no network, no window
// ---------------------------------------------------------------------------

void write_tree(const std::map<std::string, Bytes>& files, const fs::path& target) {
    const fs::path temporary = target.wstring() + L".new";
    std::error_code ignored;
    fs::remove_all(temporary, ignored);
    fs::create_directories(temporary);
    uint64_t total = 0;
    for (const auto& file : files) total += file.second.size();
    if (fs::space(temporary).available < total * 2 + 50 * 1024 * 1024) throw TrustError("disk_full", "There is not enough space on the disk.");
    for (const auto& [path, data] : files) write_file(temporary / fs::path(wide(path)).make_preferred(), data);
    fs::remove_all(target, ignored);  // left by an attempt that was interrupted
    fs::rename(temporary, target);
}

int run_and_wait(const fs::path& program, const std::vector<std::wstring>& arguments) {
    Handle process;
    try {
        process = start_process(program, arguments);
    } catch (const TrustError&) {
        return 1;
    }
    DWORD code = 1;
    if (WaitForSingleObject(process.get(), 60000) != WAIT_OBJECT_0) {
        TerminateProcess(process.get(), 1);
        return 1;
    }
    GetExitCodeProcess(process.get(), &code);
    return int(code);
}

[[maybe_unused]] void create_shortcut(const fs::path& folder, const fs::path& program) {
    IShellLinkW* link = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void**>(&link)))) return;
    link->SetPath(program.c_str());
    link->SetWorkingDirectory(program.parent_path().c_str());
    IPersistFile* file = nullptr;
    if (SUCCEEDED(link->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&file)))) {
        file->Save((folder / (std::wstring(TITLE) + L".lnk")).c_str(), TRUE);
        file->Release();
    }
    link->Release();
}

void register_installation(const Installation& installation, bool first) {
#ifdef SG_TESTING
    (void)installation, (void)first;
#else
    const fs::path launcher = installation.root / L"ServerGuardLauncher.exe", updater = installation.updater_directory(installation.updater) / L"ServerGuardUpdater.exe";
    HKEY key;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, UNINSTALL_KEY, 0, nullptr, 0, KEY_WRITE | KEY_WOW64_64KEY, nullptr, &key, nullptr) == ERROR_SUCCESS) {
        const auto set = [&](const wchar_t* name, const std::wstring& value) {
            RegSetValueExW(key, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()), DWORD((value.size() + 1) * sizeof(wchar_t)));
        };
        set(L"DisplayName", TITLE);
        set(L"DisplayVersion", wide(installation.version));
        set(L"Publisher", L"ServerGuard");
        set(L"DisplayIcon", launcher.wstring());
        set(L"InstallLocation", installation.root.wstring());
        set(L"UninstallString", quote(updater.wstring()) + L" --uninstall");
        RegCloseKey(key);
    }
    if (first) {
        create_shortcut(known_folder(FOLDERID_CommonPrograms), launcher);
        create_shortcut(known_folder(FOLDERID_PublicDesktop), launcher);
    }
#endif
}

void remove_other_versions(const fs::path& parent, const std::vector<std::string>& keep) {
    std::error_code ignored;
    for (const auto& item : fs::directory_iterator(parent, ignored)) {
        const std::string name = utf8(item.path().filename().wstring());
        if (std::find(keep.begin(), keep.end(), name) == keep.end()) fs::remove_all(item.path(), ignored);  // fails while in use: next time
    }
}

void replace_launcher(const Installation& installation) {
    const fs::path launcher = installation.root / L"ServerGuardLauncher.exe", old = launcher.wstring() + L".old";
    const auto wanted = read_file(installation.updater_directory(installation.updater) / L"ServerGuardLauncher.exe");
    if (!wanted || read_file(launcher) == wanted) return;
    std::error_code ignored;
    fs::remove(old, ignored);
    MoveFileExW(launcher.c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING);  // works while it is running
    try {
        write_file(launcher, *wanted);
    } catch (...) {
        MoveFileExW(old.c_str(), launcher.c_str(), MOVEFILE_REPLACE_EXISTING);
        throw;
    }
}

void apply(const Options& options, Pipe& pipe) {
    Installation installation(options);
    const Installation before = installation;
    const auto expect = [&](const std::string& word) {
        const auto line = pipe.receive(nullptr, 30 * 60 * 1000);
        if (!line) throw TrustError("cancelled", "The other process has gone.");
        if (*line != word) throw TrustError("cancelled", "Cancelled.");
    };

    if (options.rollback) {
        if (installation.previous.empty() || !fs::exists(installation.app(installation.previous) / L"bin" / L"Server.exe"))
            throw TrustError("no_previous", "There is no previous version.");
        const auto blocked = read_file(installation.state() / L"revoked.json");
        if (blocked && blocked->find("\"desktop-app-" + installation.previous + "\"") != Bytes::npos) throw TrustError("release_revoked", "The previous version was revoked.");
        std::swap(installation.version, installation.previous);
    } else {
        FileStore store(installation.state() / L"trust");
        TufClient client(store, directory_source(options.source), SG_ROOT_JSON, now_of(options));
        const Catalog catalog(client, options.channel);
        Json revoked = Json::array();
        for (const Json& item : catalog.manifest["revoked"].array_items()) revoked.items.push_back(item["release_id"]);
        write_file(installation.state() / L"revoked.json", revoked.canonical());

        // Whatever the coordinator asks for, an older version than ever confirmed here is refused.
        const auto floor_file = read_file(installation.state() / L"floor.json", 4096);
        const Json floor = floor_file ? Json::parse(*floor_file) : Json::object();
        const auto check_newer = [&](const std::string& component, const std::string& version, const std::string& installed) {
            for (const std::string& known : {installed, text_of(floor, component)})
                if (!known.empty() && (parse_version(version) < parse_version(known) || version == installed))
                    throw TrustError("downgrade", "Version " + version + " is not newer than " + known + ".");
        };
        if (!options.updater.empty()) {
            check_newer("updater", options.updater, installation.updater);
            const Json release = catalog.find("updater", options.updater);
            const auto files = read_package(download_package(client, catalog, release), *catalog.artifact(release), release["release_id"].string());
            const fs::path target = installation.updater_directory(options.updater);
            write_tree(files, target);
            if (run_and_wait(target / L"ServerGuardUpdater.exe", {L"--selftest"}) != 0) {
                std::error_code ignored;
                fs::remove_all(target, ignored);
                throw TrustError("selftest_failed", "The new updater does not work on this computer.");
            }
            installation.updater = options.updater;
        }
        if (!options.app.empty()) {
            check_newer("app", options.app, installation.version);
            const Json release = catalog.find("app", options.app);
            if (const Json* needed = release["requires"].find("updater"); needed && parse_version(installation.updater) < parse_version(needed->string()))
                throw TrustError("incompatible", "The release needs a newer updater.");
            const auto files = read_package(download_package(client, catalog, release), *catalog.artifact(release), release["release_id"].string());
            if (!files.count("bin/Server.exe")) throw TrustError("archive_unsafe", "The package contains no program.");
            write_tree(files, installation.app(options.app));
            installation.previous = installation.version;
            installation.version = options.app;
        }
        if (installation.updater.empty()) throw TrustError("incompatible", "The first installation needs the updater.");
    }

    // From here on nothing can fail that depends on the download.
    pipe.send("ready");
    const auto undo = [&] {
        std::error_code ignored;
        if (before.version.empty()) fs::remove(before.root / L"current.json", ignored);
        else before.save();
        if (!options.rollback && !options.app.empty()) fs::remove_all(before.app(options.app), ignored);
    };
    try {
        expect("switch");
        installation.save();
        pipe.send("switched");
        expect("commit");
    } catch (const TrustError&) {
        undo();
        throw;
    }

    // After a rollback the floor sinks: the user decided so.
    const Json floor = Json::object({{"app", installation.version}, {"updater", installation.updater}});
    write_file(installation.state() / L"floor.json", floor.canonical());
    replace_launcher(installation);
    register_installation(installation, before.version.empty());
    remove_other_versions(installation.root / L"versions", {installation.version, installation.previous});
    remove_other_versions(installation.root / L"updater", {installation.updater, before.updater});
    pipe.send("done");
}

int run_installer(const Options& options) {
    Pipe pipe = Pipe::connect(options.pipe, 10000);
    try {
        apply(options, pipe);
        return 0;
    } catch (const TrustError& error) {
        pipe.send("error " + error.code + " " + error.what());
    } catch (const std::exception& error) {
        pipe.send(std::string("error internal ") + error.what());
    }
    return 1;
}

// ---------------------------------------------------------------------------
// The coordinator
// ---------------------------------------------------------------------------

struct Status {  // shared with the window
    std::mutex mutex;
    std::wstring text;
    int percent = -1;
    std::atomic<bool> cancelled{false}, can_cancel{true};

    void set(const std::wstring& value, int done = -1) {
        const std::lock_guard<std::mutex> lock(mutex);
        text = value;
        percent = done;
    }
};

struct Found {
    Json app, updater;  // null when there is nothing to install
    std::string reason, expires;
    bool current_revoked = false;
};

class Coordinator {
public:
    Coordinator(const Options& options, Status& status) : options_(options), status_(status), installation_(options) {
#ifdef SG_TESTING
        cache_ = options.cache;
#else
        cache_ = known_folder(FOLDERID_LocalAppData) / L"ServerGuard" / L"Central" / L"updates";
#endif
    }

    const Installation& installation() const { return installation_; }

    Found look() {
        connect();
        Found found;
        catalog_ = std::make_unique<Catalog>(*client_, options_.channel);
        save_endpoints();
        found.expires = client_->expires();
        std::string ignored;
        found.updater = catalog_->newest("updater", installation_.updater, "", "", "", ignored);
        const std::string updater = found.updater.type == Json::Object ? found.updater["version"].string() : installation_.updater;
        found.app = catalog_->newest("app", installation_.version, options_.central, options_.pin, updater.empty() ? "0.0.0" : updater, found.reason);
        found.current_revoked = !installation_.version.empty() && is_revoked(catalog_->manifest, "desktop-app-" + installation_.version);
        return found;
    }

    void install(const Found& found) {
        // The installer cannot reach the network: it gets a copy of the needed part of the server.
        std::error_code ignored;
        fs::remove_all(cache_ / L"repository", ignored);
        mirror_ = cache_ / L"repository";
        connect();
        catalog_ = std::make_unique<Catalog>(*client_, options_.channel);
        for (int64_t version = 2; version <= client_->root_version(); ++version) source_("metadata/" + std::to_string(version) + ".root.json", 512 * 1024);
        std::vector<std::wstring> arguments = {L"--apply", L"--channel", wide(options_.channel), L"--source", mirror_.wstring()};
        for (const auto& [name, release] : {std::pair{std::wstring(L"--updater"), &found.updater}, {std::wstring(L"--app"), &found.app}}) {
            if (release->type != Json::Object) continue;
            what_ = release == &found.app ? L"Загрузка версии " + wide((*release)["version"].string()) : L"Загрузка программы обновления";
            download_package(*client_, *catalog_, *release);
            arguments.insert(arguments.end(), {name, wide((*release)["version"].string())});
        }
        work(arguments, found.app.type == Json::Object);
        fs::remove_all(mirror_, ignored);
    }

    // What an administrator needs to install Central and agents over SSH, in the form of the folder "installer".
    // The servers get finished, verified files; the sources never belong to this program.
    void fetch_kit(const fs::path& target) {
        connect();
        catalog_ = std::make_unique<Catalog>(*client_, options_.channel);
        std::map<std::string, Bytes> kit;
        const auto add = [&](const std::string& product, const std::string& component, const std::map<std::string, std::string>& places) {
            const Catalog catalog(*client_, "stable", product);
            const Json* best = nullptr;
            for (const Json& entry : catalog.manifest["releases"].array_items()) {
                const Json& release = entry["release"];
                if (release["component"].string() != component || is_revoked(catalog.manifest, release["release_id"].string())) continue;
                verify_release(release, entry["signature"], catalog.keys);
                if (!best || parse_version((*best)["version"].string()) < parse_version(release["version"].string())) best = &release;
            }
            if (!best) throw TrustError("not_published", product + " " + component + " is not published.");
            const Json& artifact = (*best)["artifacts"].array_items().front();  // they differ in the Python packages only
            for (auto& [path, data] : read_package(client_->target(artifact["url"].string()), artifact, (*best)["release_id"].string()))
                for (const auto& [from, to] : places)
                    if (path.compare(0, from.size(), from) == 0) {
                        kit[to + path.substr(from.size())] = data;
                        break;
                    }
        };
        add("agent", "core", {{"sg_agent/", "sg_agent/"}, {"serverguard_agent.py", "serverguard_agent.py"}});
        add("agent", "updater", {{"sg_trust/", "sg_trust/"}, {"serverguard", "agent_updater/serverguard"}});
        add("central", "updater", {{"sg_trust/", "sg_trust/"}, {"serverguard", "central_updater/serverguard"}});
        add("central", "api", {{"app/sg_trust/", "sg_trust/"}, {"app/", "fastapi/"}, {"modules/", "modules/"}});
        write_tree(kit, target);
    }

    void roll_back() { work({L"--apply", L"--rollback"}, true); }

    // Asks the window to be closed. Throws "busy" when the desktop must not be interrupted.
    void close_desktop() {
        const ULONGLONG end = GetTickCount64() + 20000;
        bool asked = false;
        while (true) {
            const std::vector<DWORD> running = desktop_processes();
            if (running.empty()) return;
            if (!asked) {
                for (DWORD id : running) {
                    DWORD session = 0, own = 0;
                    ProcessIdToSessionId(id, &session);
                    ProcessIdToSessionId(GetCurrentProcessId(), &own);
                    if (session != own) throw TrustError("busy", "Another user of this computer is working with ServerGuard.");
                    std::optional<std::string> answer;
                    try {
                        Pipe pipe = Pipe::connect(L"ServerGuardCentral-" + std::to_wstring(id), 2000);
                        pipe.send("quit");
                        answer = pipe.receive(nullptr, 5000);
                    } catch (const TrustError&) {
                    }
                    if (answer != "closing") throw TrustError("busy", answer == "busy" ? "ServerGuard is installing something on a server." : "ServerGuard is still running.");
                }
                asked = true;
            }
            if (GetTickCount64() > end) throw TrustError("busy", "ServerGuard is still running.");
            Sleep(100);
        }
    }

    std::function<bool(const std::string&)> retry;  // asks the user after "busy"

private:
    void connect() {
        std::string url = DEFAULT_URL;
        if (const auto saved = read_file(cache_ / L"endpoints.json", 65536)) url = Json::parse(*saved)["api_base_urls"].array_items().at(0).string();
        if (const auto fixed = read_file(installation_.state() / L"config.json", 65536)) url = Json::parse(*fixed)["url"].string();  // set by an administrator
#ifdef SG_TESTING
        url = options_.url;
#endif
        const Progress progress = [this](uint64_t done, uint64_t total) {
            status_.set(what_, total ? int(done * 100 / total) : -1);
            return !status_.cancelled;
        };
        const Fetch origin = options_.offline.empty() ? http_source(url, progress) : directory_source(options_.offline);
        source_ = [this, origin](const std::string& path, uint64_t limit) {
            auto data = origin(path, limit);
            if (data && !mirror_.empty()) write_file(mirror_ / fs::path(wide(path)).make_preferred(), *data);
            return data;
        };
        store_ = std::make_unique<FileStore>(cache_ / L"trust");
        client_ = std::make_unique<TufClient>(*store_, source_, SG_ROOT_JSON, now_of(options_));
    }

    void save_endpoints() {
        const Bytes data = client_->target("trust/endpoints.json");
        const Json fresh = Json::parse(data);
        const auto saved = read_file(cache_ / L"endpoints.json", 65536);
        if (!saved || Json::parse(*saved)["serial"].integer() < fresh["serial"].integer()) write_file(cache_ / L"endpoints.json", data);
    }

    std::vector<DWORD> desktop_processes() const {
        std::vector<DWORD> found;
        const std::wstring start = (installation_.root / L"versions").wstring() + L"\\";
        const Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof entry;
        for (BOOL more = Process32FirstW(snapshot.get(), &entry); more; more = Process32NextW(snapshot.get(), &entry)) {
            if (_wcsicmp(entry.szExeFile, L"Server.exe") != 0) continue;
            const Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID));
            std::wstring path(32768, L'\0');
            DWORD size = DWORD(path.size());
            if (!process || !QueryFullProcessImageNameW(process.get(), 0, path.data(), &size)) continue;
            if (_wcsnicmp(path.c_str(), start.c_str(), start.size()) == 0) found.push_back(entry.th32ProcessID);
        }
        return found;
    }

    std::string need_line(Pipe& pipe, HANDLE process, DWORD timeout) {
        const auto line = pipe.receive(process, timeout);
        if (!line) throw TrustError("installer_failed", "The installer has stopped.");
        if (line->compare(0, 6, "error ") == 0) {
            const size_t space = line->find(' ', 6);
            throw TrustError(line->substr(6, space - 6), space == std::string::npos ? "" : line->substr(space + 1));
        }
        return *line;
    }

    void work(std::vector<std::wstring> arguments, bool replaces_desktop) {
        const std::wstring name = L"ServerGuardUpdate-" + random_name();
        Pipe pipe = Pipe::serve(name);
        arguments.insert(arguments.end(), {L"--pipe", name});
        bool elevated = true;
#ifdef SG_TESTING
        elevated = false;
        arguments.insert(arguments.end(), {L"--root", options_.root.wstring(), L"--now", wide(options_.now)});
#endif
        status_.set(L"Windows попросит разрешение на установку");
        const Handle process = start_process(this_program(), arguments, elevated);
        if (!pipe.accept(process.get(), 60000)) throw TrustError("installer_failed", "The installer did not start.");
        status_.set(L"Проверка подписей и распаковка");
        need_line(pipe, process.get(), 15 * 60 * 1000);  // ready

        const bool was_installed = !installation_.version.empty();
        if (replaces_desktop && was_installed) {
            status_.set(L"Закрытие ServerGuard");
            while (true) {
                try {
                    close_desktop();
                    break;
                } catch (const TrustError& error) {
                    if (error.code != "busy" || !retry || !retry(error.what())) {
                        pipe.send("cancel");
                        throw;
                    }
                }
            }
        }
        status_.can_cancel = false;
        status_.set(L"Переключение на новую версию");
        pipe.send("switch");
        need_line(pipe, process.get(), 60000);  // switched

        if (replaces_desktop && !start_and_watch()) {
            pipe.send("rollback");
            WaitForSingleObject(process.get(), 60000);
            installation_ = Installation(options_);
            if (!installation_.version.empty()) start_process(installation_.app(installation_.version) / L"bin" / L"Server.exe", {});
            throw TrustError("health_timeout", "The new version did not start. The previous one was restored.");
        }
        pipe.send("commit");
        need_line(pipe, process.get(), 5 * 60 * 1000);  // done
        installation_ = Installation(options_);
    }

    // The desktop reports that its window works. Until then the update counts as failed.
    bool start_and_watch() {
        status_.set(L"Проверка запуска");
        const Installation fresh(options_);
        const std::wstring token = random_name();
        const Handle event(CreateEventW(nullptr, TRUE, FALSE, (L"Local\\ServerGuardUpdate-" + token).c_str()));
        try {
            const Handle desktop = start_process(fresh.app(fresh.version) / L"bin" / L"Server.exe", {L"--update-check", token});
            HANDLE handles[] = {event.get(), desktop.get()};
            if (WaitForMultipleObjects(2, handles, FALSE, HEALTH_TIMEOUT) == WAIT_OBJECT_0) return true;
            TerminateProcess(desktop.get(), 1);
            WaitForSingleObject(desktop.get(), 5000);
        } catch (const TrustError&) {
        }
        return false;
    }

    Options options_;
    Status& status_;
    Installation installation_;
    fs::path cache_, mirror_;
    std::wstring what_;
    Fetch source_;
    std::unique_ptr<FileStore> store_;
    std::unique_ptr<TufClient> client_;
    std::unique_ptr<Catalog> catalog_;
};

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

std::wstring explain(const TrustError& error) {
    static const std::map<std::string, const wchar_t*> texts = {
        {"network", L"Сервер обновлений недоступен. Проверьте интернет и повторите."},
        {"metadata_expired", L"Сервер обновлений давно не обновлялся. Установка остановлена, программа продолжает работать. Сообщите администратору ServerGuard."},
        {"metadata_rollback", L"Сервер предлагает более старые данные, чем раньше. Установка остановлена из соображений безопасности."},
        {"metadata_invalid", L"Подпись данных обновления неверна. Установка остановлена."},
        {"manifest_invalid", L"Данные обновления повреждены. Установка остановлена."},
        {"release_signature_invalid", L"Подпись версии неверна. Установка остановлена."},
        {"release_revoked", L"Эта версия отозвана разработчиком."},
        {"package_invalid", L"Файл обновления повреждён. Повторите загрузку."},
        {"archive_unsafe", L"Файл обновления небезопасен. Установка остановлена."},
        {"incompatible", L"Эта версия не подходит для вашего компьютера."},
        {"downgrade", L"Установлена более новая версия."},
        {"clock_wrong", L"На компьютере неверная дата. Исправьте её и повторите."},
        {"disk_full", L"На диске мало места."},
        {"busy", L"ServerGuard ещё работает. Закройте его и повторите."},
        {"cancelled", L"Установка отменена."},
        {"health_timeout", L"Новая версия не запустилась. Возвращена прежняя."},
        {"selftest_failed", L"Новая программа обновления не работает на этом компьютере. Ничего не изменено."},
        {"not_published", L"На сервере ещё нет версий этого канала."},
        {"no_previous", L"Прежней версии нет."},
    };
    const auto found = texts.find(error.code);
    return (found == texts.end() ? L"Не удалось выполнить действие." : found->second) + std::wstring(L"\n\n") + wide(error.code + ": " + error.what());
}

void print(const Json& value) {
    std::string line;
    for (char c : value.canonical()) line += c == '\n' ? std::string("\\n") : std::string(1, c);  // the only control character in our texts
    line += "\n";
    DWORD count = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line.data(), DWORD(line.size()), &count, nullptr);
}

Json describe(const Coordinator& coordinator, const Found& found) {
    std::map<std::string, Json> fields = {{"success", true}, {"current", coordinator.installation().version}, {"updater", SG_VERSION},
                                          {"expires", found.expires}, {"reason", found.reason}, {"current_revoked", found.current_revoked},
                                          {"updater_update", found.updater.type == Json::Object}};
    if (found.app.type == Json::Object) {
        fields["available"] = found.app["version"];
        fields["severity"] = found.app["severity"];
        fields["mandatory"] = found.app["mandatory"];
        fields["changelog"] = found.app["info"]["changelog"];
        fields["size"] = found.app["artifacts"].items[0]["size"];
    }
    return Json::object(fields);
}

// A window of Windows itself: text, progress bar and one button.
class Window {
public:
    explicit Window(Status& status) : status_(status) {}

    void run(const std::function<void()>& action) {
        std::exception_ptr error;
        std::thread worker([&] {
            CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
            try {
                action();
            } catch (...) {
                error = std::current_exception();
            }
            CoUninitialize();
            done_ = true;
        });
        TASKDIALOGCONFIG config{};
        config.cbSize = sizeof config;
        config.dwFlags = TDF_SHOW_PROGRESS_BAR | TDF_CALLBACK_TIMER;
        config.pszWindowTitle = TITLE;
        config.pszMainInstruction = L"Обновление ServerGuard Central";
        config.pszContent = L"Подготовка";
        config.dwCommonButtons = TDCBF_CANCEL_BUTTON;
        config.pfCallback = callback;
        config.lpCallbackData = reinterpret_cast<LONG_PTR>(this);
        if (FAILED(TaskDialogIndirect(&config, nullptr, nullptr, nullptr))) done_wait();
        worker.join();
        if (error) std::rethrow_exception(error);
    }

    static int ask(const std::wstring& heading, const std::wstring& text, const wchar_t* yes, PCWSTR icon = nullptr) {
        const TASKDIALOG_BUTTON button{IDYES, yes};
        TASKDIALOGCONFIG config{};
        config.cbSize = sizeof config;
        config.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION;
        config.pszWindowTitle = TITLE;
        config.pszMainInstruction = heading.c_str();
        config.pszContent = text.c_str();
        config.pszMainIcon = icon;
        config.cButtons = yes ? 1 : 0;
        config.pButtons = &button;
        config.dwCommonButtons = yes ? TDCBF_CANCEL_BUTTON : TDCBF_OK_BUTTON;
        int pressed = 0;
        TaskDialogIndirect(&config, &pressed, nullptr, nullptr);
        return pressed;
    }

private:
    void done_wait() { while (!done_) Sleep(100); }

    static HRESULT CALLBACK callback(HWND window, UINT message, WPARAM button, LPARAM, LONG_PTR data) {
        Window& self = *reinterpret_cast<Window*>(data);
        if (message == TDN_BUTTON_CLICKED && !self.done_) {
            if (self.status_.can_cancel) self.status_.cancelled = true;
            return button == IDCANCEL ? S_FALSE : S_OK;  // closes itself when the work has ended
        }
        if (message == TDN_TIMER) {
            const std::lock_guard<std::mutex> lock(self.status_.mutex);
            SendMessageW(window, TDM_SET_ELEMENT_TEXT, TDE_CONTENT, reinterpret_cast<LPARAM>(self.status_.text.c_str()));
            const bool busy = self.status_.percent < 0;
            if (busy != self.marquee_) {
                self.marquee_ = busy;
                SendMessageW(window, TDM_SET_MARQUEE_PROGRESS_BAR, busy, 0);
                SendMessageW(window, TDM_SET_PROGRESS_BAR_MARQUEE, busy, 0);
            }
            if (!busy) SendMessageW(window, TDM_SET_PROGRESS_BAR_POS, WPARAM(self.status_.percent), 0);
            SendMessageW(window, TDM_ENABLE_BUTTON, IDCANCEL, self.status_.can_cancel && !self.status_.cancelled);
            if (self.done_) {
                SendMessageW(window, TDM_ENABLE_BUTTON, IDCANCEL, TRUE);
                SendMessageW(window, TDM_CLICK_BUTTON, IDCANCEL, 0);
            }
        }
        return S_OK;
    }

    Status& status_;
    std::atomic<bool> done_{false};
    bool marquee_ = false;
};

std::wstring changelog(const Json& release) {
    std::wstring text;
    const Json& all = release["info"]["changelog"];
    const Json* lines = all.find("ru");
    for (const Json& line : (lines ? *lines : all.fields.begin()->second).items) text += L"• " + wide(line.text) + L"\n";
    return text.substr(0, 3000);
}

int uninstall(const Options& options) {
    const Installation installation(options);
    if (!IsUserAnAdmin()) {
        if (Window::ask(L"Удалить ServerGuard Central?", L"Ваши настройки и адрес сервера останутся на компьютере.", L"Удалить") != IDYES) return 1;
        Status status;
        Coordinator(options, status).close_desktop();
        const Handle process = start_process(this_program(), {L"--uninstall", L"--silent"}, true);
        WaitForSingleObject(process.get(), 120000);
        return 0;
    }
    std::error_code ignored;
    const std::wstring link = std::wstring(TITLE) + L".lnk";
    fs::remove(known_folder(FOLDERID_CommonPrograms) / link, ignored);
    fs::remove(known_folder(FOLDERID_PublicDesktop) / link, ignored);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, UNINSTALL_KEY, KEY_WOW64_64KEY, 0);
    // This program is inside the directory and can only go with the next start of Windows.
    for (const auto& item : fs::recursive_directory_iterator(installation.root, ignored))
        if (!item.is_directory(ignored) && !fs::remove(item.path(), ignored)) MoveFileExW(item.path().c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    std::vector<fs::path> folders = {installation.root};
    for (const auto& item : fs::recursive_directory_iterator(installation.root, ignored)) if (item.is_directory(ignored)) folders.push_back(item.path());
    std::sort(folders.rbegin(), folders.rend());
    for (const auto& folder : folders) if (!fs::remove(folder, ignored)) MoveFileExW(folder.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    return 0;
}

int selftest() {
    // Reads the built-in root and checks its own signatures: JSON, SHA-256 and Ed25519 work here.
    struct Nothing : Store {
        std::optional<Bytes> load(const std::string&) override { return {}; }
        void save(const std::string&, const Bytes&) override {}
        void remove(const std::string&) override {}
    } store;
    try {
        const Bytes root = SG_ROOT_JSON;
        TufClient client(store, [&](const std::string&, uint64_t) { return std::optional<Bytes>(); }, root, "2000-01-01T00:00:00Z");
        client.refresh();
    } catch (const TrustError& error) {
        // Without a server the attempt has to end exactly at the missing timestamp.
        return std::string(error.what()) == "timestamp.json is missing." ? 0 : 1;
    }
    return 1;
}

int run(const Options& options) {
    if (options.selftest) return selftest();
    if (options.apply) return run_installer(options);
    if (options.uninstall) return uninstall(options);

    Status status;
    Coordinator coordinator(options, status);
    if (options.check) {
        try {
            print(describe(coordinator, coordinator.look()));
            return 0;
        } catch (const TrustError& error) {
            print(Json::object({{"success", false}, {"code", error.code}, {"message", utf8(explain(error))}, {"current", coordinator.installation().version}, {"updater", SG_VERSION}}));
            return 1;
        }
    }
    if (!options.kit.empty()) {
        try {
            coordinator.fetch_kit(options.kit);
            print(Json::object({{"success", true}}));
            return 0;
        } catch (const TrustError& error) {
            print(Json::object({{"success", false}, {"code", error.code}, {"message", utf8(explain(error))}}));
            return 1;
        }
    }
    if (options.silent) {  // tests and software distribution
        try {
            if (options.rollback) coordinator.roll_back();
            else {
                const Found found = coordinator.look();
                if (found.app.type == Json::Object || found.updater.type == Json::Object) coordinator.install(found);
            }
            print(Json::object({{"success", true}, {"current", coordinator.installation().version}, {"updater", coordinator.installation().updater}}));
            return 0;
        } catch (const TrustError& error) {
            print(Json::object({{"success", false}, {"code", error.code}, {"message", error.what()}}));
            return 1;
        }
    }

    // Only one window at a time.
    const Handle single(CreateMutexW(nullptr, TRUE, L"Local\\ServerGuardUpdaterWindow"));
    if (GetLastError() == ERROR_ALREADY_EXISTS) return 0;
    coordinator.retry = [](const std::string& why) {
        return Window::ask(L"Закройте ServerGuard", wide(why) + L"\n\nЗавершите работу в программе, закройте её и нажмите «Повторить».", L"Повторить", TD_WARNING_ICON) == IDYES;
    };
    Window window(status);
    try {
        if (options.rollback) {
            if (Window::ask(L"Вернуть версию " + wide(coordinator.installation().previous) + L"?", L"ServerGuard закроется и откроется снова.", L"Вернуть") != IDYES) return 1;
            window.run([&] { coordinator.roll_back(); });
            return 0;
        }
        Found found;
        window.run([&] {
            status.set(L"Поиск новой версии");
            found = coordinator.look();
        });
        const bool installed = !coordinator.installation().version.empty();
        if (found.app.type != Json::Object && found.updater.type != Json::Object) {
            if (installed) Window::ask(L"Установлена последняя версия", L"ServerGuard Central " + wide(coordinator.installation().version), nullptr, TD_INFORMATION_ICON);
            else Window::ask(L"Нет подходящей версии", L"На сервере обновлений нет версии для этого компьютера.", nullptr, TD_WARNING_ICON);
            return installed ? 0 : 1;
        }
        if (found.app.type == Json::Object && !options.update) {
            const std::wstring version = wide(found.app["version"].string());
            if (Window::ask(installed ? L"Доступна версия " + version : L"Установить ServerGuard Central " + version + L"?", changelog(found.app), installed ? L"Обновить" : L"Установить") != IDYES) return 1;
        }
        window.run([&] { coordinator.install(found); });
        return 0;
    } catch (const TrustError& error) {
        if (error.code != "cancelled") Window::ask(L"Обновление не выполнено", explain(error), nullptr, TD_ERROR_ICON);
        return 1;
    }
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    // A library lying next to a downloaded setup program must not be loaded.
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    int count = 0;
    PWSTR* list = CommandLineToArgvW(GetCommandLineW(), &count);
    const std::vector<std::wstring> arguments(list + 1, list + count);
    LocalFree(list);
    try {
        return run(parse(arguments));
    } catch (const TrustError& error) {
        MessageBoxW(nullptr, explain(error).c_str(), TITLE, MB_ICONERROR);
    } catch (const std::exception& error) {
        MessageBoxW(nullptr, wide(error.what()).c_str(), TITLE, MB_ICONERROR);
    }
    return 2;
}
