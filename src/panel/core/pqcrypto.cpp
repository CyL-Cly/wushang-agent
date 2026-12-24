#include "pqcrypto.hpp"
#include "../store.hpp"
#include "../util.hpp"
#include "crypto.hpp"
#include <algorithm>
#include <atomic>
#include <map>
#include <mutex>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>

namespace panel::pq {
namespace {

constexpr const char *kWebKey = "pq_web_mode";
constexpr const char *kSshKey = "pq_ssh_mode";
constexpr const char *kStoreKey = "pq_store_mode";

Mode readMode(const char *key, Mode def) {
  Mode m = def;
  return parseMode(getSetting(key), m) ? m : def;
}

bool probeHybridGroup() {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  if (!ctx) return false;
  bool ok = SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") == 1;
  SSL_CTX_free(ctx);
  return ok;
}

// Preferred order: the standardized hybrid first, then the older NTRU Prime
// hybrid, then the NIST-curve hybrids. All of them keep a classical component,
// so a session stays secure as long as either half holds.
const char *const kPqKex[] = {"mlkem768x25519-sha256",     "sntrup761x25519-sha512@openssh.com",
                              "sntrup761x25519-sha512",    "mlkem768nistp256-sha256",
                              "mlkem1024nistp384-sha384"};

const char *const kClassicalKex[] = {"curve25519-sha256",         "curve25519-sha256@libssh.org",
                                     "ecdh-sha2-nistp256",        "ecdh-sha2-nistp384",
                                     "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512"};

struct Throttle {
  int failures = 0;
  int64_t windowStart = 0;
};
std::mutex throttleMu;
std::map<std::string, Throttle> throttle;
constexpr int kMaxFailures = 5;
constexpr int64_t kWindowSec = 300;

} // namespace

const char *modeName(Mode m) {
  switch (m) {
    case Mode::Hybrid: return "hybrid";
    case Mode::PqOnly: return "pq";
    case Mode::Legacy: return "legacy";
  }
  return "hybrid";
}

bool parseMode(const std::string &s, Mode &out) {
  auto v = util::lower(util::trim(s));
  if (v == "hybrid") {
    out = Mode::Hybrid;
    return true;
  }
  if (v == "pq" || v == "pq-only" || v == "pqonly") {
    out = Mode::PqOnly;
    return true;
  }
  if (v == "legacy" || v == "classical") {
    out = Mode::Legacy;
    return true;
  }
  return false;
}

bool allowsClassical(Mode m) { return m != Mode::PqOnly; }

namespace {
// Only static string literals (modeName or inactive/plaintext).
std::atomic<const char *> listenerMode{"inactive"};
}
void setPanelListenerMode(const char *mode) { listenerMode.store(mode); }
const char *panelListenerMode() { return listenerMode.load(); }

Mode webMode() { return readMode(kWebKey, Mode::Hybrid); }
Mode sshMode() { return readMode(kSshKey, Mode::PqOnly); }
Mode storeMode() {
  auto m = readMode(kStoreKey, Mode::PqOnly);
  // The store has no meaningful middle ground: a signature is either required to
  // carry the post-quantum half or it is not.
  return m == Mode::Legacy ? Mode::Legacy : Mode::PqOnly;
}

void setWebMode(Mode m) { setSetting(kWebKey, modeName(m)); }
void setSshMode(Mode m) { setSetting(kSshKey, modeName(m)); }
void setStoreMode(Mode m) { setSetting(kStoreKey, m == Mode::Legacy ? "legacy" : "pq"); }

bool opensslHybridGroup() {
  static const bool supported = probeHybridGroup();
  return supported;
}

std::string opensslVersion() { return OpenSSL_version(OPENSSL_VERSION_STRING); }

std::vector<std::string> sshKexSupported() {
  auto r = util::execEnv({"ssh", "-Q", "kex"}, {{"LC_ALL", "C"}}, 10);
  std::vector<std::string> out;
  if (r.code != 0) return out;
  for (auto &line : util::splitLines(r.out)) {
    auto v = util::trim(line);
    if (!v.empty()) out.push_back(v);
  }
  return out;
}

std::string tlsGroups(Mode m) {
  if (m == Mode::Legacy) return "X25519:P-256:P-384";
  if (!opensslHybridGroup()) return {};
  // Hybrid keeps the classical curves so clients without ML-KEM still connect.
  return m == Mode::Hybrid ? "X25519MLKEM768:X25519:P-256:P-384" : "X25519MLKEM768";
}

std::string sshKexValue(Mode m, std::string *why) {
  auto supported = sshKexSupported();
  if (supported.empty()) {
    if (why) *why = "Cannot determine supported OpenSSH key exchange algorithms";
    return {};
  }
  auto has = [&](const std::string &alg) {
    return std::find(supported.begin(), supported.end(), alg) != supported.end();
  };
  auto pick = [&](const char *const *list, size_t count) {
    std::string out;
    for (size_t i = 0; i < count; ++i) {
      if (!has(list[i])) continue;
      if (!out.empty()) out += ",";
      out += list[i];
    }
    return out;
  };
  auto pq = pick(kPqKex, sizeof(kPqKex) / sizeof(kPqKex[0]));
  auto classical = pick(kClassicalKex, sizeof(kClassicalKex) / sizeof(kClassicalKex[0]));
  if (m != Mode::Legacy && pq.empty()) {
    if (why) *why = "当前 OpenSSH 不支持后量子密钥交换（需要 9.9+ 的 mlkem768x25519-sha256 或 9.0+ 的 sntrup761x25519-sha512）";
    return {};
  }
  if (m == Mode::PqOnly) return pq;
  if (m == Mode::Legacy) return classical;
  if (classical.empty()) {
    if (why) *why = "No supported classical key exchange algorithm for hybrid policy";
    return {};
  }
  return pq + "," + classical;
}

bool verifyPanelPassword(const std::string &user, const std::string &password, const std::string &ip,
                         std::string &err) {
  if (user.empty() || password.empty()) {
    err = "请输入面板密码";
    return false;
  }
  auto now = util::nowSec();
  auto resetWindow = [&](Throttle &t) {
    if (now - t.windowStart > kWindowSec) {
      t.failures = 0;
      t.windowStart = now;
    }
  };
  {
    std::lock_guard lk(throttleMu);
    auto &t = throttle[ip];
    resetWindow(t);
    if (t.failures >= kMaxFailures) {
      err = "密码验证失败次数过多，请 5 分钟后再试";
      return false;
    }
  }
  auto rows = db().query("SELECT password,disabled FROM users WHERE name=?", {user});
  bool ok = !rows.empty() && rows[0].getInt("disabled") != 1 &&
            crypto::verifyPassword(password, rows[0].get("password"));
  std::lock_guard lk(throttleMu);
  auto &t = throttle[ip];
  resetWindow(t);
  if (!ok) {
    ++t.failures;
    err = "面板密码错误";
    return false;
  }
  t.failures = 0;
  err.clear();
  return true;
}

} // namespace panel::pq
