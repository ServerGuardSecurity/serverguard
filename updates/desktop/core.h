// Verification of ServerGuard releases for Windows programs: strict JSON, TUF,
// release signatures, versions and packages. The same rules as in
// installer/sg_trust, checked with the same examples (testdata/vectors.json).
// Nothing in here touches the network, the registry or processes.
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

namespace sg {

using Bytes = std::string;

// A release, manifest or package is refused. The codes are those of the architecture document.
struct TrustError : std::runtime_error {
    TrustError(std::string code_, const std::string& detail) : std::runtime_error(detail), code(std::move(code_)) {}
    std::string code;
};

// ---------------------------------------------------------------------------
// JSON without floats, duplicate keys and control characters
// ---------------------------------------------------------------------------

class Json {
public:
    enum Type { Null, Bool, Integer, String, Array, Object };
    Type type = Null;
    int64_t number = 0;  // also the bool
    std::string text;
    std::vector<Json> items;
    std::map<std::string, Json> fields;  // sorted by bytes, which is the order of code points

    Json() = default;
    Json(std::string value) : type(String), text(std::move(value)) {}
    Json(const char* value) : type(String), text(value) {}
    Json(int64_t value) : type(Integer), number(value) {}
    Json(int value) : type(Integer), number(value) {}
    Json(bool value) : type(Bool), number(value) {}
    static Json array(std::vector<Json> values = {});
    static Json object(std::map<std::string, Json> values = {});

    static Json parse(const Bytes& data, size_t limit = 4 * 1024 * 1024);
    Bytes canonical() const;

    const Json& operator[](const std::string& key) const;  // throws manifest_invalid when missing
    const Json* find(const std::string& key) const;
    const std::string& string() const;
    int64_t integer() const;
    bool boolean() const;
    const std::vector<Json>& array_items() const;
    const std::map<std::string, Json>& object_items() const;
    bool operator==(const Json& other) const;
    bool operator!=(const Json& other) const { return !(*this == other); }
};

// ---------------------------------------------------------------------------
// Versions and cryptography
// ---------------------------------------------------------------------------

using Version = std::tuple<int64_t, int64_t, int64_t, int, int64_t>;
Version parse_version(const std::string& text);
bool is_beta(const std::string& text);
std::vector<int64_t> parse_system_version(const std::string& text);  // always four numbers
bool in_range(const std::string& version, const std::string& range);

std::string sha256(const Bytes& data);  // hex
std::optional<Bytes> base64(const std::string& text);
std::optional<Bytes> unhex(const std::string& text);
bool verify_ed25519(const Bytes& public_key, const Bytes& signature, const Bytes& message);
std::string key_id(const Bytes& public_key);

// ---------------------------------------------------------------------------
// Releases
// ---------------------------------------------------------------------------

void check_release(const Json& release);
void check_manifest(const Json& manifest, const std::string& product, const std::string& channel);
void verify_release(const Json& release, const Json& signature, const Json& release_keys);
bool is_revoked(const Json& manifest, const std::string& release_id);

// Unpacks a package in memory after checking everything. Path with '/' -> content.
std::map<std::string, Bytes> read_package(const Bytes& data, const Json& artifact, const std::string& release_id);

// ---------------------------------------------------------------------------
// TUF client. Profile: Ed25519, consistent snapshots, one level of delegation.
// ---------------------------------------------------------------------------

// Returns nothing when the file does not exist. Throws when the source is out of order.
using Fetch = std::function<std::optional<Bytes>(const std::string& path, uint64_t limit)>;

class Store {  // where the client keeps what it trusts
public:
    virtual ~Store() = default;
    virtual std::optional<Bytes> load(const std::string& name) = 0;
    virtual void save(const std::string& name, const Bytes& data) = 0;
    virtual void remove(const std::string& name) = 0;
};

class TufClient {
public:
    // now: "2027-01-31T12:00:00Z"
    TufClient(Store& store, Fetch fetch, const Bytes& first_root, std::string now);
    void refresh();
    Bytes target(const std::string& path);
    int64_t root_version() const { return root_["version"].integer(); }
    std::string expires() const { return timestamp_["expires"].string(); }

private:
    Json open(const Bytes& data, const std::string& type) const;
    void verify(const Json& keys, const Json& role, const Json& document, const std::string& name) const;
    void verify_by_root(const Json& root, const std::string& role, const Json& document) const;
    void update_root();
    void update_timestamp();
    void update_snapshot();
    Json load_role(const std::string& name, const std::function<void(const Json&)>& check);
    void check_expiry(const Json& signed_part, const std::string& name) const;

    Store& store_;
    Fetch fetch_;
    std::string now_;
    Json root_, timestamp_, snapshot_, targets_;
    std::map<std::string, Json> roles_;
};

}  // namespace sg
