#include "core.h"

#include <algorithm>
#include <cstring>
#include <set>

#define MINIZ_NO_ZLIB_COMPATIBLE_NAMES
#include <miniz.h>
#include <openssl/evp.h>

namespace sg {

namespace {

[[noreturn]] void invalid(const std::string& text) { throw TrustError("manifest_invalid", text); }
void need(bool condition, const std::string& text) {
    if (!condition) invalid(text);
}

bool digits(const std::string& text) {
    return !text.empty() && std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; });
}

bool only(const std::string& text, const char* allowed) { return text.find_first_not_of(allowed) == std::string::npos; }

std::vector<std::string> split(const std::string& text, char separator) {
    std::vector<std::string> parts(1);
    for (char c : text) {
        if (c == separator) parts.emplace_back();
        else parts.back() += c;
    }
    return parts;
}

bool starts_with(const std::string& text, const std::string& start) { return text.compare(0, start.size(), start) == 0; }

constexpr char LOWER_HEX[] = "0123456789abcdef";
constexpr char NAME_CHARACTERS[] = "abcdefghijklmnopqrstuvwxyz0123456789_";

// ---------------------------------------------------------------------------
// JSON parser
// ---------------------------------------------------------------------------

constexpr int64_t MAX_INTEGER = (int64_t(1) << 53) - 1;

class Parser {
public:
    explicit Parser(const Bytes& data) : data_(data) {}

    Json run() {
        Json value = parse(0);
        space();
        need(position_ == data_.size(), "Something follows the document.");
        return value;
    }

private:
    void space() {
        while (position_ < data_.size() && strchr(" \t\r\n", data_[position_]) && data_[position_]) ++position_;
    }
    char peek() {
        need(position_ < data_.size(), "The document ends too early.");
        return data_[position_];
    }
    void expect(char c) {
        need(peek() == c, "The document is not valid JSON.");
        ++position_;
    }
    bool take(const char* word) {
        if (data_.compare(position_, strlen(word), word) != 0) return false;
        position_ += strlen(word);
        return true;
    }

    Json parse(int depth) {
        need(depth <= 32, "The document is nested too deeply.");
        space();
        const char c = peek();
        if (c == '{') return object(depth);
        if (c == '[') return list(depth);
        if (c == '"') {
            need(depth <= 32, "The document is nested too deeply.");
            return Json(string());
        }
        if (take("true")) return Json(true);
        if (take("false")) return Json(false);
        if (take("null")) return Json();
        return number();
    }

    Json object(int depth) {
        Json result = Json::object();
        expect('{');
        space();
        if (peek() == '}') {
            ++position_;
            return result;
        }
        while (true) {
            space();
            std::string key = string();
            space();
            expect(':');
            Json value = parse(depth + 1);
            need(result.fields.emplace(std::move(key), std::move(value)).second, "A key occurs twice in one object.");
            space();
            if (peek() == '}') break;
            expect(',');
        }
        ++position_;
        return result;
    }

    Json list(int depth) {
        Json result = Json::array();
        expect('[');
        space();
        if (peek() == ']') {
            ++position_;
            return result;
        }
        while (true) {
            result.items.push_back(parse(depth + 1));
            space();
            if (peek() == ']') break;
            expect(',');
        }
        ++position_;
        return result;
    }

    Json number() {
        const size_t start = position_;
        if (peek() == '-') ++position_;
        while (position_ < data_.size() && data_[position_] >= '0' && data_[position_] <= '9') ++position_;
        const std::string text = data_.substr(start, position_ - start);
        const std::string magnitude = text[0] == '-' ? text.substr(1) : text;
        need(digits(magnitude) && magnitude.size() <= 16 && (magnitude.size() == 1 || magnitude[0] != '0') && text != "-0",
             "A number is not a plain integer.");
        need(position_ == data_.size() || !strchr(".eE", data_[position_]) || !data_[position_], "Only integers are allowed.");
        const int64_t value = std::stoll(text);
        need(value <= MAX_INTEGER && value >= -MAX_INTEGER, "An integer is out of range.");
        return Json(value);
    }

    uint32_t hex4() {
        need(position_ + 4 <= data_.size(), "The document ends too early.");
        uint32_t value = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = data_[position_++];
            const char* digit = strchr("0123456789abcdef", c >= 'A' && c <= 'F' ? c + 32 : c);
            need(digit && c, "An escape sequence is not valid.");
            value = value * 16 + uint32_t(digit - "0123456789abcdef");
        }
        return value;
    }

    static void append(std::string& out, uint32_t code) {
        need(code >= 32 && !(code >= 127 && code < 160) && !(code >= 0xD800 && code < 0xE000) && code < 0x110000,
             "A string contains control characters.");
        if (code < 0x80) out += char(code);
        else if (code < 0x800) (out += char(0xC0 | code >> 6)) += char(0x80 | (code & 63));
        else if (code < 0x10000) ((out += char(0xE0 | code >> 12)) += char(0x80 | (code >> 6 & 63))) += char(0x80 | (code & 63));
        else (((out += char(0xF0 | code >> 18)) += char(0x80 | (code >> 12 & 63))) += char(0x80 | (code >> 6 & 63))) += char(0x80 | (code & 63));
    }

    uint32_t utf8() {
        const auto next = [&] {
            need(position_ < data_.size(), "The document ends too early.");
            return uint8_t(data_[position_++]);
        };
        const uint32_t first = next();
        if (first < 0x80) return first;
        const int more = first >= 0xF0 && first < 0xF8 ? 3 : first >= 0xE0 && first < 0xF0 ? 2 : first >= 0xC0 && first < 0xE0 ? 1 : 0;
        need(more, "The document is not UTF-8.");
        uint32_t code = first & (0x3F >> more);
        for (int i = 0; i < more; ++i) {
            const uint32_t byte = next();
            need((byte & 0xC0) == 0x80, "The document is not UTF-8.");
            code = code << 6 | (byte & 63);
        }
        need(code >= (more == 1 ? 0x80u : more == 2 ? 0x800u : 0x10000u), "The document is not UTF-8.");
        return code;
    }

    std::string string() {
        expect('"');
        std::string out;
        while (true) {
            uint32_t code = utf8();
            if (code == '"') return out;
            if (code == '\\') {
                const char c = peek();
                ++position_;
                if (c == 'u') {
                    code = hex4();
                    if (code >= 0xD800 && code < 0xDC00) {
                        need(take("\\u"), "Half of a surrogate pair.");
                        const uint32_t low = hex4();
                        need(low >= 0xDC00 && low < 0xE000, "Half of a surrogate pair.");
                        code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                    }
                } else {
                    // \b \f \n \r \t stand for control characters, which are refused anyway.
                    need(c == '"' || c == '\\' || c == '/', "An escape sequence is not allowed.");
                    code = uint32_t(c);
                }
            }
            append(out, code);
        }
    }

    const Bytes& data_;
    size_t position_ = 0;
};

void write(const Json& value, Bytes& out) {
    switch (value.type) {
    case Json::Null: out += "null"; break;
    case Json::Bool: out += value.number ? "true" : "false"; break;
    case Json::Integer: out += std::to_string(value.number); break;
    case Json::String:
        out += '"';
        for (char c : value.text) {
            if (c == '"' || c == '\\') out += '\\';
            out += c;
        }
        out += '"';
        break;
    case Json::Array: {
        out += '[';
        bool first = true;
        for (const Json& item : value.items) {
            if (!first) out += ',';
            first = false;
            write(item, out);
        }
        out += ']';
        break;
    }
    case Json::Object: {
        out += '{';
        bool first = true;
        for (const auto& [key, item] : value.fields) {
            if (!first) out += ',';
            first = false;
            write(Json(key), out);
            out += ':';
            write(item, out);
        }
        out += '}';
        break;
    }
    }
}

}  // namespace

Json Json::array(std::vector<Json> values) {
    Json result;
    result.type = Array;
    result.items = std::move(values);
    return result;
}

Json Json::object(std::map<std::string, Json> values) {
    Json result;
    result.type = Object;
    result.fields = std::move(values);
    return result;
}

Json Json::parse(const Bytes& data, size_t limit) {
    need(data.size() <= limit, "The document is too large.");
    return Parser(data).run();
}

Bytes Json::canonical() const {
    Bytes out;
    write(*this, out);
    return out;
}

const Json* Json::find(const std::string& key) const {
    const auto found = fields.find(key);
    return type == Object && found != fields.end() ? &found->second : nullptr;
}

const Json& Json::operator[](const std::string& key) const {
    const Json* found = find(key);
    need(found, "The field " + key + " is missing.");
    return *found;
}

const std::string& Json::string() const {
    need(type == String, "A text was expected.");
    return text;
}

int64_t Json::integer() const {
    need(type == Integer, "An integer was expected.");
    return number;
}

bool Json::boolean() const {
    need(type == Bool, "true or false was expected.");
    return number != 0;
}

const std::vector<Json>& Json::array_items() const {
    need(type == Array, "A list was expected.");
    return items;
}

const std::map<std::string, Json>& Json::object_items() const {
    need(type == Object, "An object was expected.");
    return fields;
}

bool Json::operator==(const Json& other) const {
    return type == other.type && number == other.number && text == other.text && items == other.items && fields == other.fields;
}

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

namespace {

int64_t small_number(const std::string& text) {
    need(digits(text) && text.size() <= 9 && (text.size() == 1 || text[0] != '0'), "A version is not valid.");
    return std::stoll(text);
}

}  // namespace

Version parse_version(const std::string& text) {
    std::string core = text;
    int64_t beta = 0;
    if (const size_t dash = text.find('-'); dash != std::string::npos) {
        core = text.substr(0, dash);
        const std::string suffix = text.substr(dash);
        need(starts_with(suffix, "-beta."), "A version is not valid.");
        beta = small_number(suffix.substr(6));
        need(beta > 0, "A version is not valid.");
    }
    const auto parts = split(core, '.');
    need(parts.size() == 3, "A version is not valid.");
    return {small_number(parts[0]), small_number(parts[1]), small_number(parts[2]), beta ? 0 : 1, beta};
}

bool is_beta(const std::string& text) { return std::get<3>(parse_version(text)) == 0; }

std::vector<int64_t> parse_system_version(const std::string& text) {
    std::vector<int64_t> numbers;
    for (const auto& part : split(text, '.')) numbers.push_back(small_number(part));
    need(numbers.size() <= 4, "A version is not valid.");
    numbers.resize(4);
    return numbers;
}

namespace {

std::pair<Version, Version> parse_range(const std::string& text) {
    const auto parts = split(text, ',');
    need(parts.size() == 2 && starts_with(parts[0], ">=") && starts_with(parts[1], "<"), "A version range is not valid.");
    std::pair<Version, Version> range{parse_version(parts[0].substr(2)), parse_version(parts[1].substr(1))};
    need(range.first < range.second, "A version range is empty.");
    return range;
}

}  // namespace

bool in_range(const std::string& version, const std::string& range) {
    const auto [low, high] = parse_range(range);
    const Version value = parse_version(version);
    return low <= value && value < high;
}

// ---------------------------------------------------------------------------
// Cryptography
// ---------------------------------------------------------------------------

std::string sha256(const Bytes& data) {
    unsigned char digest[32];
    unsigned int size = 0;
    if (EVP_Digest(data.data(), data.size(), digest, &size, EVP_sha256(), nullptr) != 1 || size != 32)
        throw std::runtime_error("SHA-256 is not available.");
    std::string hex;
    for (unsigned char byte : digest) (hex += LOWER_HEX[byte >> 4]) += LOWER_HEX[byte & 15];
    return hex;
}

std::optional<Bytes> unhex(const std::string& text) {
    if (text.size() % 2 || !only(text, LOWER_HEX)) return {};
    Bytes out;
    for (size_t i = 0; i < text.size(); i += 2)
        out += char((strchr(LOWER_HEX, text[i]) - LOWER_HEX) << 4 | (strchr(LOWER_HEX, text[i + 1]) - LOWER_HEX));
    return out;
}

std::optional<Bytes> base64(const std::string& text) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (text.size() % 4) return {};
    if (text.empty()) return Bytes();
    const size_t padding = text.size() - text.find_last_not_of('=') - 1;
    if (padding > 2 || !only(text.substr(0, text.size() - padding), alphabet)) return {};
    Bytes out;
    uint32_t bits = 0;
    int count = 0;
    for (size_t i = 0; i < text.size() - padding; ++i) {
        bits = bits << 6 | uint32_t(strchr(alphabet, text[i]) - alphabet);
        if ((count += 6) >= 8) out += char(bits >> (count -= 8) & 255);
    }
    return out;
}

bool verify_ed25519(const Bytes& public_key, const Bytes& signature, const Bytes& message) {
    if (public_key.size() != 32 || signature.size() != 64) return false;
    EVP_PKEY* key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, reinterpret_cast<const unsigned char*>(public_key.data()), 32);
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    const bool good = key && context && EVP_DigestVerifyInit(context, nullptr, nullptr, nullptr, key) == 1
        && EVP_DigestVerify(context, reinterpret_cast<const unsigned char*>(signature.data()), 64,
                            reinterpret_cast<const unsigned char*>(message.data()), message.size()) == 1;
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(key);
    return good;
}

std::string key_id(const Bytes& public_key) {
    std::string hex;
    for (unsigned char byte : public_key) (hex += LOWER_HEX[byte >> 4]) += LOWER_HEX[byte & 15];
    return sha256(Json::object({{"keytype", "ed25519"}, {"scheme", "ed25519"},
                                {"keyval", Json::object({{"public", hex}})}}).canonical());
}

// ---------------------------------------------------------------------------
// Form of releases and manifests
// ---------------------------------------------------------------------------

namespace {

constexpr int64_t MAX_PACKAGE = 512LL * 1024 * 1024, MAX_UNPACKED = 2048LL * 1024 * 1024, MAX_FILES = 20000;

void check_fields(const Json& value, const std::string& where, std::set<std::string> required, const std::set<std::string>& optional = {}) {
    for (const auto& [key, item] : value.object_items())
        need(required.erase(key) || optional.count(key), where + " has the unknown field " + key.substr(0, 40) + ".");
    need(required.empty(), where + " is not complete.");
}

void check_number(const Json& value, const std::string& where, int64_t low, int64_t high) {
    need(value.integer() >= low && value.integer() <= high, where + " is out of range.");
}

void check_hex(const Json& value, const std::string& where, size_t size) {
    need(value.string().size() == size && only(value.string(), LOWER_HEX), where + " is not valid.");
}

void check_time(const Json& value, const std::string& where) {
    const std::string& text = value.string();
    need(text.size() == 20 && text[4] == '-' && text[7] == '-' && text[10] == 'T' && text[13] == ':' && text[16] == ':' && text[19] == 'Z', where + " is not a date.");
    const std::string numbers = text.substr(0, 4) + text.substr(5, 2) + text.substr(8, 2) + text.substr(11, 2) + text.substr(14, 2) + text.substr(17, 2);
    need(digits(numbers), where + " is not a date.");
    const int year = std::stoi(text.substr(0, 4)), month = std::stoi(text.substr(5, 2)), day = std::stoi(text.substr(8, 2));
    static const int lengths[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    need(year > 0 && month >= 1 && month <= 12 && day >= 1 && day <= lengths[month - 1] + (month == 2 && leap)
         && std::stoi(text.substr(11, 2)) < 24 && std::stoi(text.substr(14, 2)) < 60 && std::stoi(text.substr(17, 2)) < 60, where + " is not a date.");
}

bool module_name(const std::string& text) {
    for (const auto& part : split(text, '.'))
        if (part.empty() || !only(part, NAME_CHARACTERS)) return false;
    return true;
}

void check_component(const std::string& product, const std::string& component) {
    static const std::map<std::string, std::set<std::string>> known = {
        {"desktop", {"app", "updater", "launcher"}}, {"central", {"api", "updater"}}, {"agent", {"core", "updater"}}};
    need(component.size() <= 128, "The component is not valid.");
    if (product == "agent" && starts_with(component, "module:")) need(module_name(component.substr(7)), "The module name is not valid.");
    else need(known.at(product).count(component), product + " has no such component.");
}

void check_requirement(const std::string& name, const std::string& minimum) {
    if (name == "python" || name == "openssl") parse_system_version(minimum);
    else parse_version(minimum);
}

void check_artifact(const Json& artifact, const std::string& directory, std::set<std::string>& platforms) {
    check_fields(artifact, "artifact", {"os", "arch", "url", "size", "sha256", "unpacked_size", "file_count"}, {"os_min", "os_versions", "python"});
    const std::string &os = artifact["os"].string(), &arch = artifact["arch"].string(), &url = artifact["url"].string();
    need(os == "windows" || os == "ubuntu" || os == "linux", "The operating system is unknown.");
    need(arch == "x86_64" || arch == "aarch64" || arch == "any", "The architecture is unknown.");
    if (os == "windows") {
        need(artifact.find("os_min") && !artifact.find("os_versions"), "A Windows package needs os_min only.");
        parse_system_version(artifact["os_min"].string());
        need(platforms.insert(os + arch).second, "A platform occurs twice.");
    } else {
        need(artifact.find("os_versions") && !artifact.find("os_min"), "A Linux package needs os_versions only.");
        const auto& names = artifact["os_versions"].array_items();
        need(!names.empty() && names.size() <= 20, "os_versions is not valid.");
        for (const Json& name : names) {
            const auto parts = split(name.string(), '.');
            need(name.string() == "any" || (parts.size() == 2 && digits(parts[0]) && parts[0].size() <= 2 && digits(parts[1]) && parts[1].size() == 2),
                 "os_versions is not valid.");
            need(platforms.insert(os + arch + " " + name.string()).second, "A platform occurs twice.");
        }
    }
    if (const Json* python = artifact.find("python")) parse_system_version(python->string());
    need(starts_with(url, directory), "The package is in another directory.");
    const std::string name = url.substr(directory.size());
    need(name.size() > 4 && name.size() <= 185 && name.substr(name.size() - 4) == ".zip" && only(name, "abcdefghijklmnopqrstuvwxyz0123456789._-")
         && !strchr("._-", name[0]) && name.find("..") == std::string::npos, "The name of the package is not valid.");
    check_number(artifact["size"], "size", 1, MAX_PACKAGE);
    check_hex(artifact["sha256"], "sha256", 64);
    check_number(artifact["unpacked_size"], "unpacked_size", 1, MAX_UNPACKED);
    check_number(artifact["file_count"], "file_count", 2, MAX_FILES);
}

void check_migration(const Json& migration) {
    check_fields(migration, "migration", {"schema_from", "schema_to", "class", "expected_minutes"});
    const Version target = parse_version(migration["schema_to"].string());
    const auto& sources = migration["schema_from"].array_items();
    need(!sources.empty() && sources.size() <= 50, "schema_from is not valid.");
    std::set<Version> seen;
    for (const Json& source : sources) {
        need(parse_version(source.string()) <= target, "A migration must not lead to an older schema.");
        need(seen.insert(parse_version(source.string())).second, "Duplicates in schema_from.");
    }
    const std::string& kind = migration["class"].string();
    need(kind == "none" || kind == "compatible" || kind == "reversible" || kind == "irreversible", "The migration class is unknown.");
    need(kind != "none" || seen == std::set<Version>{target}, "Without a migration the schema stays the same.");
    check_number(migration["expected_minutes"], "expected_minutes", 0, 1440);
}

void check_signature(const Json& signature) {
    check_fields(signature, "signature", {"keyid", "alg", "sig"});
    check_hex(signature["keyid"], "keyid", 64);
    need(signature["alg"].string() == "ed25519", "Only Ed25519 signatures are accepted.");
    const auto raw = base64(signature["sig"].string());
    need(raw && raw->size() == 64, "The signature is not valid.");
}

}  // namespace

void check_release(const Json& release) {
    check_fields(release, "release", {"release_id", "product", "component", "version", "channel", "released_at", "source_commit", "mandatory",
                                      "severity", "requires", "dependencies", "artifacts", "info"}, {"migration", "module", "provides"});
    const std::string &product = release["product"].string(), &component = release["component"].string(),
                      &version = release["version"].string(), &channel = release["channel"].string();
    need(product == "desktop" || product == "central" || product == "agent", "The product is unknown.");
    check_component(product, component);
    need(channel == "stable" || channel == "beta", "The channel is unknown.");
    need(is_beta(version) == (channel == "beta"), "The version does not belong to the channel.");
    std::string dotted = component;
    std::replace(dotted.begin(), dotted.end(), ':', '.');
    need(release["release_id"].string() == product + "-" + dotted + "-" + version, "release_id does not match.");
    check_time(release["released_at"], "released_at");
    check_hex(release["source_commit"], "source_commit", 40);
    release["mandatory"].boolean();
    need(release["severity"].string() == "normal" || release["severity"].string() == "security", "severity is unknown.");

    for (const auto& [name, minimum] : release["requires"].object_items()) {
        need(name == "updater" || name == "central" || name == "desktop" || name == "agent" || name == "python" || name == "openssl",
             "requires has an unknown field.");
        check_requirement(name, minimum.string());
    }
    std::set<std::string> dependencies;
    need(release["dependencies"].array_items().size() <= 100, "Too many dependencies.");
    for (const Json& item : release["dependencies"].array_items()) {
        check_fields(item, "dependency", {"component", "range"});
        check_component(product, item["component"].string());
        need(item["component"].string() != component, "A release depends on itself.");
        parse_range(item["range"].string());
        need(dependencies.insert(item["component"].string()).second, "Duplicates in dependencies.");
    }

    std::set<std::string> platforms, urls;
    const auto& artifacts = release["artifacts"].array_items();
    need(!artifacts.empty() && artifacts.size() <= 20, "artifacts is not valid.");
    for (const Json& artifact : artifacts) {
        check_artifact(artifact, "packages/" + product + "/" + channel + "/" + version + "/", platforms);
        need(urls.insert(artifact["url"].string()).second, "Duplicate package names.");
    }

    const auto& changelog = release["info"]["changelog"].object_items();
    need(!changelog.empty(), "The changelog is missing.");
    for (const auto& [language, lines] : changelog) {
        need(language.size() == 2 && only(language, "abcdefghijklmnopqrstuvwxyz"), "The changelog is not valid.");
        need(!lines.array_items().empty() && lines.items.size() <= 200, "The changelog is not valid.");
        for (const Json& line : lines.items) need(!line.string().empty() && line.text.size() <= 4000, "The changelog is not valid.");
    }

    const Json* migration = release.find("migration");
    need((migration != nullptr) == (product == "central" && component == "api"), "Exactly the Central API describes a migration.");
    if (migration) check_migration(*migration);
    const Json* module = release.find("module");
    need((module != nullptr) == starts_with(component, "module:"), "Exactly modules describe a module.");
    if (module) {
        check_fields(*module, "module", {"name", "module_api", "state_reversible"});
        need((*module)["name"].string() == component.substr(7), "The module name does not match.");
        check_number((*module)["module_api"], "module_api", 1, 1000);
        (*module)["state_reversible"].boolean();
    }
    if (const Json* provides = release.find("provides")) {
        need(product == "agent" && component == "core", "Only the agent core provides modules.");
        check_fields(*provides, "provides", {"module_api", "modules"});
        check_number((*provides)["module_api"], "module_api", 1, 1000);
        for (const auto& [name, module_version] : (*provides)["modules"].object_items()) {
            need(module_name(name), "The module name is not valid.");
            parse_version(module_version.string());
        }
    }
}

void check_manifest(const Json& manifest, const std::string& product, const std::string& channel) {
    check_fields(manifest, "manifest", {"schema", "product", "channel", "manifest_version", "releases", "revoked"});
    need(manifest["schema"].integer() == 1, "The manifest has an unknown schema.");
    need(manifest["product"].string() == product && manifest["channel"].string() == channel, "The manifest belongs to another stream.");
    check_number(manifest["manifest_version"], "manifest_version", 1, int64_t(1) << 31);
    std::set<std::string> seen;
    need(manifest["releases"].array_items().size() <= 1000 && manifest["revoked"].array_items().size() <= 10000, "The manifest is too long.");
    for (const Json& entry : manifest["releases"].items) {
        check_fields(entry, "entry", {"release", "signature", "published_at"});
        check_release(entry["release"]);
        need(entry["release"]["product"].string() == product && entry["release"]["channel"].string() == channel, "A release belongs to another stream.");
        check_signature(entry["signature"]);
        check_time(entry["published_at"], "published_at");
        need(seen.insert(entry["release"]["release_id"].string()).second, "A release occurs twice.");
    }
    for (const Json& item : manifest["revoked"].items) {
        check_fields(item, "revoked", {"release_id", "reason", "revoked_at"});
        const std::string& id = item["release_id"].string();
        need(!id.empty() && id.size() <= 160 && only(id, "abcdefghijklmnopqrstuvwxyz0123456789._-"), "A revocation is not valid.");
        need(!item["reason"].string().empty() && item["reason"].text.size() <= 4000, "A revocation is not valid.");
        check_time(item["revoked_at"], "revoked_at");
    }
}

void verify_release(const Json& release, const Json& signature, const Json& release_keys) {
    check_release(release);
    check_signature(signature);
    const std::string& id = signature["keyid"].string();
    const auto refuse = [&] {
        throw TrustError("release_signature_invalid", release["release_id"].string() + " is not signed by a key of its channel.");
    };
    const auto& allowed = release_keys["channels"][release["channel"].string()].array_items();
    if (std::find(allowed.begin(), allowed.end(), Json(id)) == allowed.end()) refuse();
    const Json* key = release_keys["keys"].find(id);
    if (!key) refuse();
    const auto public_key = base64((*key)["public"].string()), raw = base64(signature["sig"].string());
    if (!public_key || key_id(*public_key) != id || !raw || !verify_ed25519(*public_key, *raw, "ServerGuard-Release-v1\n" + release.canonical())) refuse();
}

bool is_revoked(const Json& manifest, const std::string& release_id) {
    for (const Json& item : manifest["revoked"].array_items())
        if (item["release_id"].string() == release_id) return true;
    return false;
}

// ---------------------------------------------------------------------------
// Packages
// ---------------------------------------------------------------------------

namespace {

[[noreturn]] void unsafe(const std::string& text) { throw TrustError("archive_unsafe", text); }

uint32_t little(const Bytes& data, size_t position, int bytes) {
    if (position > data.size() || data.size() - position < size_t(bytes)) unsafe("The archive ends too early.");
    uint32_t value = 0;
    for (int i = bytes - 1; i >= 0; --i) value = value << 8 | uint8_t(data[position + size_t(i)]);
    return value;
}

std::string lower(std::string text) {
    for (char& c : text) if (c >= 'A' && c <= 'Z') c += 32;
    return text;
}

void check_path(const std::string& path) {
    if (path.empty() || path.size() > 240 || !only(path, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+@ /-"))
        unsafe("A path is not allowed.");
    for (const std::string& part : split(path, '/')) {
        const std::string base = lower(part.substr(0, part.find('.')));
        const bool device = base == "con" || base == "prn" || base == "aux" || base == "nul"
            || (base.size() == 4 && (starts_with(base, "com") || starts_with(base, "lpt")) && base[3] >= '0' && base[3] <= '9');
        if (part.empty() || part == "." || part == ".." || part.back() == '.' || part.back() == ' ' || part[0] == ' ' || device)
            unsafe("The path " + path + " is not allowed.");
    }
}

struct Entry {
    std::string name;
    uint32_t method, crc, packed, size, offset;
};

std::vector<Entry> read_directory(const Bytes& data) {
    size_t end = std::string::npos;
    for (size_t back = 22; back <= data.size() && back <= 22 + 65535 && end == std::string::npos; ++back)
        if (little(data, data.size() - back, 4) == 0x06054b50) end = data.size() - back;
    if (end == std::string::npos) unsafe("This is not a ZIP archive.");
    const uint32_t count = little(data, end + 10, 2), start = little(data, end + 16, 4);
    if (little(data, end + 4, 4) != 0 || little(data, end + 8, 2) != count || count == 0xFFFF) unsafe("The archive has several parts.");
    std::vector<Entry> entries;
    size_t position = start;
    for (uint32_t i = 0; i < count; ++i) {
        if (little(data, position, 4) != 0x02014b50) unsafe("The directory of the archive is damaged.");
        const uint32_t flags = little(data, position + 8, 2), attributes = little(data, position + 38, 4), kind = attributes >> 16 & 0170000;
        const uint32_t name = little(data, position + 28, 2), extra = little(data, position + 30, 2), comment = little(data, position + 32, 2);
        little(data, position + 46 + name - (name ? 1 : 0), 1);
        Entry entry{data.substr(position + 46, name), little(data, position + 10, 2), little(data, position + 16, 4),
                    little(data, position + 20, 4), little(data, position + 24, 4), little(data, position + 42, 4)};
        if ((kind != 0 && kind != 0100000) || attributes & 0x410) unsafe("The archive contains something else than files.");
        if (flags & 1 || (entry.method != 0 && entry.method != 8)) unsafe("A file is encrypted or compressed in an unknown way.");
        entries.push_back(std::move(entry));
        position += 46 + name + extra + comment;
    }
    if (position != end) unsafe("The directory of the archive is damaged.");
    return entries;
}

Bytes unpack(const Bytes& data, const Entry& entry) {
    if (little(data, entry.offset, 4) != 0x04034b50) unsafe("A file header is damaged.");
    const size_t name = little(data, entry.offset + 26, 2), begin = entry.offset + 30 + name + little(data, entry.offset + 28, 2);
    if (data.compare(entry.offset + 30, name, entry.name) != 0 || begin > data.size() || data.size() - begin < entry.packed) unsafe("A file header is damaged.");
    Bytes out(entry.size, '\0');
    if (entry.method == 0) {
        if (entry.packed != entry.size) unsafe("A file has another size than announced.");
        out.assign(data, begin, entry.size);
    } else {
        char spare = 0;  // an empty string has no buffer to write to
        const size_t written = tinfl_decompress_mem_to_mem(entry.size ? out.data() : &spare, entry.size ? entry.size : 1, data.data() + begin, entry.packed, 0);
        if (written != entry.size) unsafe("A file has another size than announced.");
    }
    if (mz_crc32(MZ_CRC32_INIT, reinterpret_cast<const unsigned char*>(out.data()), out.size()) != entry.crc) unsafe("A file is damaged.");
    return out;
}

}  // namespace

std::map<std::string, Bytes> read_package(const Bytes& data, const Json& artifact, const std::string& release_id) {
    if (int64_t(data.size()) != artifact["size"].integer() || sha256(data) != artifact["sha256"].string())
        throw TrustError("package_invalid", "Size or SHA-256 of the package is wrong.");
    const std::vector<Entry> entries = read_directory(data);
    if (int64_t(entries.size()) != artifact["file_count"].integer() || int64_t(entries.size()) > MAX_FILES) unsafe("The number of files is not the signed one.");
    uint64_t total = 0;
    std::set<std::string> files;
    std::map<std::string, std::string> folders;
    for (const Entry& entry : entries) {
        total += entry.size;
        check_path(entry.name);
        if (!files.insert(lower(entry.name)).second) unsafe("A path occurs twice.");
        for (size_t slash = entry.name.find('/'); slash != std::string::npos; slash = entry.name.find('/', slash + 1)) {
            const std::string folder = entry.name.substr(0, slash);
            if (folders.emplace(lower(folder), folder).first->second != folder) unsafe("A directory is spelled in two ways.");
        }
    }
    for (const auto& folder : folders) if (files.count(folder.first)) unsafe("A file has the name of a directory.");
    if (int64_t(total) != artifact["unpacked_size"].integer()) unsafe("The unpacked size is not the signed one.");

    std::map<std::string, Bytes> content;
    for (const Entry& entry : entries) content.emplace(entry.name, unpack(data, entry));
    const auto found = content.find("package.json");
    if (found == content.end()) unsafe("package.json is missing.");
    const Json listing = Json::parse(found->second, 8 * 1024 * 1024);
    content.erase(found);
    try {
        check_fields(listing, "package.json", {"schema", "release_id", "files"});
        need(listing["schema"].integer() == 1 && listing["release_id"].string() == release_id, "The package belongs to another release.");
        std::set<std::string> listed;
        for (const Json& item : listing["files"].array_items()) {
            check_fields(item, "file", {"path", "size", "sha256"});
            const auto file = content.find(item["path"].string());
            need(file != content.end() && listed.insert(file->first).second && int64_t(file->second.size()) == item["size"].integer()
                 && sha256(file->second) == item["sha256"].string(), "package.json does not match the content.");
        }
        need(listed.size() == content.size(), "package.json does not match the content.");
    } catch (const TrustError& error) {
        unsafe(error.what());
    }
    return content;
}

// ---------------------------------------------------------------------------
// TUF
// ---------------------------------------------------------------------------

namespace {

[[noreturn]] void bad_metadata(const std::string& text) { throw TrustError("metadata_invalid", text); }

constexpr uint64_t ROOT_LIMIT = 512 * 1024, TIMESTAMP_LIMIT = 16 * 1024, METADATA_LIMIT = 5 * 1024 * 1024;

void check_content(const Json& meta, const Bytes& data, const std::string& name) {
    const Json* length = meta.find("length");
    if ((length && int64_t(data.size()) != length->integer()) || sha256(data) != meta["hashes"]["sha256"].string())
        bad_metadata(name + " has another content than signed.");
}

// "*" does not match a slash, as in TUF.
bool matches(const std::string& path, const std::string& pattern) {
    const auto parts = split(path, '/'), patterns = split(pattern, '/');
    if (parts.size() != patterns.size()) return false;
    for (size_t i = 0; i < parts.size(); ++i)
        if (patterns[i] != "*" && patterns[i] != parts[i]) return false;
    return true;
}

}  // namespace

TufClient::TufClient(Store& store, Fetch fetch, const Bytes& first_root, std::string now)
    : store_(store), fetch_(std::move(fetch)), now_(std::move(now)) {
    root_ = open(first_root, "root")["signed"];
    if (const auto saved = store_.load("root.json")) {
        // Written by this program after checking, but a damaged file must not lock the machine out.
        try {
            const Json document = open(*saved, "root");
            verify_by_root(document["signed"], "root", document);
            if (document["signed"]["version"].integer() >= root_["version"].integer()) root_ = document["signed"];
        } catch (const TrustError&) {
            store_.remove("root.json");
        }
    }
}

Json TufClient::open(const Bytes& data, const std::string& type) const {
    Json document;
    try {
        document = Json::parse(data, METADATA_LIMIT);
        need(document["signed"]["_type"].string() == type, "This is not " + type + " metadata.");
        need(document["signed"]["version"].integer() > 0, "The version is not valid.");
        need(starts_with(document["signed"]["spec_version"].string(), "1."), "The format of the metadata is too new.");
        check_time(document["signed"]["expires"], "expires");
    } catch (const TrustError& error) {
        bad_metadata(type + ": " + error.what());
    }
    return document;
}

void TufClient::verify(const Json& keys, const Json& role, const Json& document, const std::string& name) const {
    const Bytes message = document["signed"].canonical();
    std::set<std::string> good;
    for (const Json& signature : document["signatures"].array_items()) {
        const std::string& id = signature["keyid"].string();
        const auto& allowed = role["keyids"].array_items();
        const Json* key = keys.find(id);
        if (!key || std::find(allowed.begin(), allowed.end(), Json(id)) == allowed.end()) continue;
        if ((*key)["keytype"].string() != "ed25519" || (*key)["scheme"].string() != "ed25519") continue;
        const auto public_key = unhex((*key)["keyval"]["public"].string()), raw = unhex(signature["sig"].string());
        // The identifier is computed, so one key under two names still counts once.
        if (public_key && raw && key_id(*public_key) == id && verify_ed25519(*public_key, *raw, message)) good.insert(id);
    }
    if (role["threshold"].integer() < 1 || int64_t(good.size()) < role["threshold"].integer()) bad_metadata(name + " is not signed by its keys.");
}

void TufClient::verify_by_root(const Json& root, const std::string& role, const Json& document) const {
    verify(root["keys"], root["roles"][role], document, role);
}

void TufClient::check_expiry(const Json& signed_part, const std::string& name) const {
    if (signed_part["expires"].string() <= now_) throw TrustError("metadata_expired", name + " expired on " + signed_part["expires"].string() + ".");
}

void TufClient::update_root() {
    const Json before = root_;
    for (int count = 0; count < 256; ++count) {
        const int64_t next = root_["version"].integer() + 1;
        const auto data = fetch_("metadata/" + std::to_string(next) + ".root.json", ROOT_LIMIT);
        if (!data) break;
        const Json document = open(*data, "root");
        verify_by_root(root_, "root", document);
        verify_by_root(document["signed"], "root", document);
        if (document["signed"]["version"].integer() != next) throw TrustError("metadata_rollback", "A root has another version than its name.");
        root_ = document["signed"];
        store_.save("root.json", *data);
    }
    check_expiry(root_, "root");
    const Json* flag = root_.find("consistent_snapshot");
    if (!flag || !flag->boolean()) bad_metadata("root does not use consistent snapshots.");
    // After a change of these keys old versions say nothing: an attacker may have signed very high ones.
    for (const char* role : {"timestamp", "snapshot"})
        if (before["roles"][role] != root_["roles"][role]) {
            store_.remove("timestamp.json");
            store_.remove("snapshot.json");
        }
}

void TufClient::update_timestamp() {
    Json old;
    if (const auto saved = store_.load("timestamp.json")) {
        try {
            const Json document = open(*saved, "timestamp");
            verify_by_root(root_, "timestamp", document);
            old = document["signed"];
        } catch (const TrustError&) {
            old = Json();
        }
    }
    const auto data = fetch_("metadata/timestamp.json", TIMESTAMP_LIMIT);
    if (!data) bad_metadata("timestamp.json is missing.");
    const Json document = open(*data, "timestamp");
    verify_by_root(root_, "timestamp", document);
    const Json& fresh = document["signed"];
    if (old.type == Json::Object) {
        const int64_t version = fresh["version"].integer(), known = old["version"].integer();
        if (version < known || (version == known && fresh != old)
            || fresh["meta"]["snapshot.json"]["version"].integer() < old["meta"]["snapshot.json"]["version"].integer())
            throw TrustError("metadata_rollback", "The server offers an older state than it did before.");
    }
    timestamp_ = fresh;
    check_expiry(timestamp_, "timestamp");
    store_.save("timestamp.json", *data);
}

void TufClient::update_snapshot() {
    const Json& meta = timestamp_["meta"]["snapshot.json"];
    Json old;
    if (const auto saved = store_.load("snapshot.json")) {
        try {
            const Json document = open(*saved, "snapshot");
            verify_by_root(root_, "snapshot", document);
            old = document["signed"];
        } catch (const TrustError&) {
            old = Json();
        }
    }
    const auto data = fetch_("metadata/" + std::to_string(meta["version"].integer()) + ".snapshot.json", METADATA_LIMIT);
    if (!data) bad_metadata("The snapshot is missing.");
    check_content(meta, *data, "snapshot");
    const Json document = open(*data, "snapshot");
    verify_by_root(root_, "snapshot", document);
    snapshot_ = document["signed"];
    if (snapshot_["version"] != meta["version"]) bad_metadata("The snapshot has another version than announced.");
    if (old.type == Json::Object)
        for (const auto& [name, item] : old["meta"].object_items()) {
            const Json* now = snapshot_["meta"].find(name);
            if (!now || (*now)["version"].integer() < item["version"].integer()) throw TrustError("metadata_rollback", name + " went back to an older version.");
        }
    check_expiry(snapshot_, "snapshot");
    store_.save("snapshot.json", *data);
}

Json TufClient::load_role(const std::string& name, const std::function<void(const Json&)>& check) {
    const Json& meta = snapshot_["meta"][name + ".json"];
    const auto data = fetch_("metadata/" + std::to_string(meta["version"].integer()) + "." + name + ".json", METADATA_LIMIT);
    if (!data) bad_metadata(name + " is missing.");
    check_content(meta, *data, name);
    const Json document = open(*data, "targets");
    check(document);
    if (document["signed"]["version"] != meta["version"]) bad_metadata(name + " has another version than announced.");
    check_expiry(document["signed"], name);
    return document["signed"];
}

void TufClient::refresh() {
    update_root();
    update_timestamp();
    update_snapshot();
    targets_ = load_role("targets", [&](const Json& document) { verify_by_root(root_, "targets", document); });
    roles_.clear();
}

Bytes TufClient::target(const std::string& path) {
    const Json* found = targets_["targets"].find(path);
    Json role;
    if (!found) {
        for (const Json& delegated : targets_["delegations"]["roles"].array_items()) {
            const auto& patterns = delegated["paths"].array_items();
            if (std::none_of(patterns.begin(), patterns.end(), [&](const Json& pattern) { return matches(path, pattern.string()); })) continue;
            const std::string name = delegated["name"].string();
            if (!snapshot_["meta"].find(name + ".json")) break;  // nothing was published in this stream yet
            if (!roles_.count(name))
                roles_[name] = load_role(name, [&](const Json& document) { verify(targets_["delegations"]["keys"], delegated, document, name); });
            role = roles_[name];
            found = role["targets"].find(path);
            break;  // every delegation is terminating
        }
    }
    if (!found) throw TrustError("not_published", path + " is not published.");
    const size_t slash = path.rfind('/');
    const std::string folder = slash == std::string::npos ? "" : path.substr(0, slash + 1), file = path.substr(folder.size());
    const int64_t length = (*found)["length"].integer();
    if (length < 0 || length > MAX_PACKAGE) bad_metadata(path + " is too large.");
    const auto data = fetch_("targets/" + folder + (*found)["hashes"]["sha256"].string() + "." + file, uint64_t(length));
    if (!data) bad_metadata(path + " is missing on the server.");
    check_content(*found, *data, path);
    return *data;
}

}  // namespace sg
