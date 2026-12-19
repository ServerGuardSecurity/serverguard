// Test program, never delivered: runs the shared examples and the TUF client from the command line.
//   tool vectors vectors.json
//   tool tuf STATE_DIRECTORY ROOT.json REPOSITORY_OR_URL NOW TARGET...
#include "platform.h"

#include <cstdio>

using namespace sg;

namespace {

int failures = 0;

void expect(const std::string& name, const std::string& wanted, const std::function<void()>& action) {
    std::string got = "ok";
    try {
        action();
    } catch (const TrustError& error) {
        got = error.code;
    } catch (const std::exception& error) {
        got = std::string("crash: ") + error.what();
    }
    if (got != wanted) {
        ++failures;
        printf("FAILED %s: wanted %s, got %s\n", name.c_str(), wanted.c_str(), got.c_str());
    }
}

void check(bool good, const std::string& name) {
    expect(name, "ok", [&] { if (!good) throw TrustError("wrong", name); });
}

int vectors(const fs::path& path) {
    // The file holds a few values the strict parser refuses on purpose, so it is kept in strings.
    const Json all = Json::parse(*read_file(path), 64 * 1024 * 1024);
    int count = 0;
    for (const Json& item : all["documents"].array_items()) {
        ++count;
        const std::string text = *base64(item["json"].string());
        if (item["canonical"].type == Json::Null) expect("document " + text.substr(0, 30), "manifest_invalid", [&] { Json::parse(text); });
        else expect("document " + text.substr(0, 30), "ok", [&] { if (Json::parse(text).canonical() != *base64(item["canonical"].string())) throw TrustError("wrong", ""); });
    }
    for (const Json& item : all["signatures"].array_items()) {
        ++count;
        expect("signature " + item["name"].string(), item["expect"].string(), [&] { verify_release(item["release"], item["signature"], all["release_keys"]); });
    }
    for (const Json& item : all["archives"].array_items()) {
        ++count;
        expect("archive " + item["name"].string(), item["expect"].string(), [&] { read_package(*base64(item["data"].string()), item["artifact"], all["release_id"].string()); });
    }
    const auto& ascending = all["versions_ascending"].array_items();
    for (size_t i = 1; i < ascending.size(); ++i, ++count) check(parse_version(ascending[i - 1].string()) < parse_version(ascending[i].string()), "order of " + ascending[i].text);
    for (const Json& item : all["versions_invalid"].array_items()) ++count, expect("version " + item.text, "manifest_invalid", [&] { parse_version(*base64(item.string())); });
    for (const Json& item : all["ranges"].array_items()) ++count, check(in_range(item.items[1].string(), item.items[0].string()) == item.items[2].boolean(), "range " + item.items[0].text);
    for (const Json& item : all["ranges_invalid"].array_items()) ++count, expect("range " + item.text, "manifest_invalid", [&] { in_range("1.0.0", item.string()); });
    printf("%d examples, %d failures\n", count, failures);
    return failures ? 1 : 0;
}

}  // namespace

int wmain(int count, wchar_t** arguments) {
    if (count == 3 && std::wstring(arguments[1]) == L"vectors") return vectors(arguments[2]);
    if (count < 7) return 2;
    try {
        FileStore store(arguments[2]);
        const std::string place = utf8(arguments[4]);
        const Fetch source = place.compare(0, 4, "http") == 0 ? http_source(place) : directory_source(arguments[4]);
        TufClient client(store, source, *read_file(arguments[3]), utf8(arguments[5]));
        client.refresh();
        for (int i = 6; i < count; ++i) printf("%s\n", sha256(client.target(utf8(arguments[i]))).c_str());
        return 0;
    } catch (const TrustError& error) {
        printf("%s: %s\n", error.code.c_str(), error.what());
        return 1;
    }
}
