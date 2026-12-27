#include "auth.hpp"
#include "api.hpp"
#include "audit.hpp"
#include "crypto.hpp"
#include "monitor.hpp"
#include "store.hpp"
#include "util.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <memory>
#include <mutex>
#include <set>
#include <sys/eventfd.h>
#include <unistd.h>
#include <unordered_map>

namespace panel::auth {

namespace {

constexpr const char *kCookie = "ws_panel";
constexpr const char *kEntrySetting = "panel_entry";
constexpr size_t kMaxCachedSessions = 256;
constexpr int64_t kTouchDbIntervalSec = 60;

struct CachedSession {
  std::string user;
  std::string role;
  int64_t expires = 0;
  int64_t lastSeen = 0;
  int64_t lastDbTouch = 0;
};

std::mutex g_sessCacheMu;
std::unordered_map<std::string, CachedSession> g_sessCache;
std::once_flag g_sessHookOnce;

// Bumped on every revocation and cache invalidation. A session lookup captures
// it before querying the database and refuses to publish its result when the
// epoch moved, so a revoke that lands between query and cache insert can never
// be undone by backfilling a stale row.
std::atomic<uint64_t> g_sessEpoch{0};

void bumpSessionEpoch() { g_sessEpoch.fetch_add(1, std::memory_order_seq_cst); }

// Live connections keyed by session token hash.
std::mutex g_liveMu;
std::unordered_map<std::string, std::vector<std::weak_ptr<LiveSession>>> g_live;

void signalLive(const std::vector<std::weak_ptr<LiveSession>> &entries) {
  // Hold g_liveMu while touching wakeFd so a concurrent unregisterLiveSession
  // cannot close (and let the OS reuse) the fd between check and write.
  std::lock_guard lk(g_liveMu);
  for (auto &weak : entries) {
    auto live = weak.lock();
    if (!live) continue;
    live->revoked->store(true);
    if (live->wakeFd >= 0) {
      uint64_t one = 1;
      ssize_t written = ::write(live->wakeFd, &one, sizeof one);
      (void)written;
    }
  }
}

void closeLiveForHash(const std::string &hash) {
  std::vector<std::weak_ptr<LiveSession>> entries;
  {
    std::lock_guard lk(g_liveMu);
    auto it = g_live.find(hash);
    if (it == g_live.end()) return;
    entries = it->second;
  }
  signalLive(entries);
}

void closeLiveForUser(const std::string &user, const std::string &keepHash) {
  std::vector<std::weak_ptr<LiveSession>> entries;
  {
    std::lock_guard lk(g_liveMu);
    for (auto &[hash, vec] : g_live) {
      if (!keepHash.empty() && hash == keepHash) continue;
      for (auto &weak : vec) {
        auto live = weak.lock();
        if (live && live->user == user) entries.push_back(weak);
      }
    }
  }
  signalLive(entries);
}

void closeAllLive() {
  std::vector<std::weak_ptr<LiveSession>> entries;
  {
    std::lock_guard lk(g_liveMu);
    for (auto &[hash, vec] : g_live)
      for (auto &weak : vec) entries.push_back(weak);
  }
  signalLive(entries);
}

void ensureSessionHooks() {
  std::call_once(g_sessHookOnce, [] {
    setDbResetHook([] { invalidateSessionCache(); });
    setAuthTableChangedHook([] { invalidateSessionCache(); });
  });
}

std::string cookieValue(const Request &req, const std::string &name) {
  for (auto &part : util::split(req.header("cookie"), ';')) {
    auto eq = part.find('=');
    if (eq == std::string::npos) continue;
    if (util::trim(part.substr(0, eq)) == name) return util::trim(part.substr(eq + 1));
  }
  return "";
}

std::string bearerToken(const Request &req) {
  auto a = req.header("authorization");
  if (util::startsWith(a, "Bearer ")) return util::trim(a.substr(7));
  return "";
}

int64_t settingInt(const std::string &key, int64_t def, int64_t minValue) {
  try {
    int64_t v = std::stoll(getSetting(key, std::to_string(def)));
    return v < minValue ? minValue : v;
  } catch (...) {
    return def;
  }
}

std::string sessionCookie(const Request &req, const std::string &token, int64_t maxAge) {
  std::string c = std::string(kCookie) + "=" + token + "; Path=" + entryPrefix() +
                  "/; HttpOnly; SameSite=Strict; Max-Age=" + std::to_string(maxAge);
  if (req.tls || getSetting("panel_https", "1") != "0") c += "; Secure";
  return c;
}

bool readonlyAllowedPost(const std::string &path) {
  return path == "/api/auth/password" || path == "/api/auth/logout" || path == "/api/monitor/presence";
}

} // namespace

// ------------------------- secure entry -------------------------

bool isValidEntry(const std::string &entry) {
  if (entry.size() < 16 || entry.size() > 64) return false;
  for (char c : entry)
    if (!(isalnum((unsigned char)c) || c == '-' || c == '_')) return false;
  return true;
}

std::string entry() { return getSetting(kEntrySetting); }

std::string entryPrefix() {
  std::string e = entry();
  return e.empty() ? std::string("") : "/" + e;
}

std::string resetEntry() {
  // 16 random bytes = 128 bits of entropy.
  std::string e = crypto::randomHex(16);
  setSetting(kEntrySetting, e);
  setSetting("panel_entry_changed", std::to_string(util::nowSec()));
  auditLogSystem("panel.entry.reset", "panel", "ok", "安全入口已重新生成");
  return e;
}

bool setEntry(const std::string &value, std::string &err) {
  if (!isValidEntry(value)) {
    err = "安全入口需为 16-64 位字母、数字、连字符或下划线";
    return false;
  }
  setSetting(kEntrySetting, value);
  setSetting("panel_entry_changed", std::to_string(util::nowSec()));
  auditLogSystem("panel.entry.set", "panel", "ok", "安全入口已自定义");
  return true;
}

std::string ensureEntry() {
  std::string e = entry();
  if (isValidEntry(e)) return e;
  return resetEntry();
}

bool matchEntry(const std::string &path, std::string &stripped) {
  std::string prefix = entryPrefix();
  if (prefix.empty()) return false;
  if (path == prefix || path == prefix + "/") {
    stripped = "/";
    return true;
  }
  if (path.size() > prefix.size() && path.compare(0, prefix.size(), prefix) == 0 && path[prefix.size()] == '/') {
    stripped = path.substr(prefix.size());
    return true;
  }
  return false;
}

// ------------------------- policy -------------------------

PasswordPolicy passwordPolicy() {
  PasswordPolicy p;
  p.minLength = int(settingInt("password_min_len", 10, 8));
  p.requireMixed = getSetting("password_complexity", "1") != "0";
  return p;
}

bool checkPasswordPolicy(const std::string &pw, std::string &reason) {
  auto p = passwordPolicy();
  if (int(pw.size()) < p.minLength) {
    reason = "密码长度至少 " + std::to_string(p.minLength) + " 位";
    return false;
  }
  if (!p.requireMixed) return true;
  bool lower = false, upper = false, digit = false, other = false;
  for (unsigned char c : pw) {
    if (islower(c)) lower = true;
    else if (isupper(c)) upper = true;
    else if (isdigit(c)) digit = true;
    else other = true;
  }
  int classes = int(lower) + int(upper) + int(digit) + int(other);
  if (classes < 3) {
    reason = "密码需至少包含大写字母、小写字母、数字、符号中的三类";
    return false;
  }
  return true;
}

std::string generatePassword(size_t len) {
  if (len < 4) len = 4; // must have room for one character of each class
  static const std::string lower = "abcdefghijkmnpqrstuvwxyz";
  static const std::string upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  static const std::string digits = "23456789";
  static const std::string symbols = "!@#$%^&*-_=+";
  std::string all = lower + upper + digits + symbols;
  std::string pw = crypto::randomFromAlphabet(len, all);
  // Guarantee one character of each class so the result always passes policy.
  auto force = [&](const std::string &set, size_t index) {
    std::string one = crypto::randomFromAlphabet(1, set);
    pw[index % pw.size()] = one[0];
  };
  force(lower, 0);
  force(upper, 1);
  force(digits, 2);
  force(symbols, 3);
  return pw;
}

// ------------------------- bootstrap -------------------------

std::string generateUsername(size_t len) {
  if (len < 4) len = 4;
  static const std::string letters = "abcdefghijkmnpqrstuvwxyz";
  static const std::string body = "abcdefghijkmnpqrstuvwxyz23456789";
  return crypto::randomFromAlphabet(1, letters) + crypto::randomFromAlphabet(len - 1, body);
}

std::string primaryAdminUsername() {
  auto rows = db().query("SELECT name FROM users WHERE role='admin' ORDER BY disabled ASC, id ASC LIMIT 1");
  if (rows.empty()) rows = db().query("SELECT name FROM users ORDER BY id ASC LIMIT 1");
  return rows.empty() ? "" : rows[0].get("name");
}

std::string ensureAdmin(std::string *createdUsername) {
  auto cnt = db().query("SELECT COUNT(*) AS c FROM users");
  if (!cnt.empty() && cnt[0].getInt("c") > 0) {
    if (createdUsername) *createdUsername = primaryAdminUsername();
    return "";
  }
  std::string user = generateUsername(8);
  std::string pw = generatePassword(24);
  db().insert("INSERT INTO users(name,password,role,created,must_change,password_changed) VALUES(?,?,?,?,?,?)",
              {user, crypto::hashPassword(pw), "admin", std::to_string(util::nowSec()), "1", "0"});
  auditLogSystem("user.create", user, "ok", "初始化管理员账号");
  if (createdUsername) *createdUsername = user;
  return pw;
}

// ------------------------- sessions -------------------------

int64_t sessionTimeout() { return settingInt("session_timeout", 86400, 300); }
int64_t sessionIdle() { return settingInt("session_idle", 7200, 60); }

std::string tokenHash(const std::string &token) { return util::sha256Hex(token); }

std::string createSession(const std::string &user, const Request &req) {
  std::string token = crypto::randomBase64Url(32);
  int64_t now = util::nowSec();
  db().insert("INSERT INTO auth_sessions(token_hash,user,created,last_seen,expires,ip,ua) VALUES(?,?,?,?,?,?,?)",
              {tokenHash(token), user, std::to_string(now), std::to_string(now),
               std::to_string(now + sessionTimeout()), req.remote_ip, req.header("user-agent").substr(0, 255)});
  db().insert("UPDATE users SET last_login=? WHERE name=?", {std::to_string(now), user});
  return token;
}

void invalidateSessionCache() {
  // Bump the epoch and clear entries inside one lock acquisition. Releasing the
  // lock before bumping the epoch leaves a window where a reader whose DB query
  // predates the revoke sees the old epoch and backfills a stale cache entry.
  std::lock_guard lk(g_sessCacheMu);
  bumpSessionEpoch();
  g_sessCache.clear();
}

void pruneExpiredSessions(int64_t now) {
  if (now == 0) now = util::nowSec();
  try {
    db().insert("DELETE FROM auth_sessions WHERE expires < ?", {std::to_string(now)});
  } catch (...) {
  }
  bool erased = false;
  {
    std::lock_guard lk(g_sessCacheMu);
    for (auto it = g_sessCache.begin(); it != g_sessCache.end();) {
      if (it->second.expires < now) {
        it = g_sessCache.erase(it);
        erased = true;
      } else {
        ++it;
      }
    }
    if (erased) bumpSessionEpoch();
  }
}

Session sessionFromRequest(const Request &req) {
  ensureSessionHooks();
  Session s;
  std::string token = cookieValue(req, kCookie);
  if (token.empty()) token = bearerToken(req);
  if (token.empty()) return s;
  std::string hash = tokenHash(token);
  int64_t now = util::nowSec();
  int64_t idleLimit = sessionIdle();
  bool staleCached = false;
  uint64_t epoch = 0;
  {
    std::lock_guard lk(g_sessCacheMu);
    epoch = g_sessEpoch.load();
    auto it = g_sessCache.find(hash);
    if (it != g_sessCache.end()) {
      if (it->second.expires < now || now - it->second.lastSeen > idleLimit) {
        g_sessCache.erase(it);
        staleCached = true;
      } else {
        s.ok = true;
        s.user = it->second.user;
        s.role = it->second.role;
        s.token = token;
        s.expires = it->second.expires;
        return s;
      }
    }
  }
  if (staleCached) {
    db().insert("DELETE FROM auth_sessions WHERE token_hash=?", {hash});
    {
      std::lock_guard lk(g_sessCacheMu);
      g_sessCache.erase(hash);
      bumpSessionEpoch();
    }
    return s;
  }
  // Capture the epoch before querying (under g_sessCacheMu): any revocation
  // that happens while the query is in flight invalidates the result below.
  auto rows = db().query("SELECT s.user, s.expires, s.last_seen, u.role, u.disabled FROM auth_sessions s "
                         "JOIN users u ON u.name=s.user WHERE s.token_hash=?",
                         {hash});
  if (rows.empty()) return s;
  int64_t expires = rows[0].getInt("expires");
  int64_t lastSeen = rows[0].getInt("last_seen");
  if (rows[0].getInt("disabled") == 1 || expires < now || now - lastSeen > idleLimit) {
    db().insert("DELETE FROM auth_sessions WHERE token_hash=?", {hash});
    {
      std::lock_guard lk(g_sessCacheMu);
      g_sessCache.erase(hash);
      bumpSessionEpoch();
    }
    return s;
  }
  s.ok = true;
  s.user = rows[0].get("user");
  s.role = rows[0].get("role");
  s.token = token;
  s.expires = expires;
  {
    std::lock_guard lk(g_sessCacheMu);
    // Never backfill a result that a concurrent revoke already invalidated.
    if (g_sessEpoch.load() == epoch) {
      if (g_sessCache.size() >= kMaxCachedSessions) g_sessCache.erase(g_sessCache.begin());
      g_sessCache[hash] = CachedSession{s.user, s.role, s.expires, lastSeen, lastSeen};
    }
  }
  return s;
}

void touchSession(const std::string &token) {
  std::string hash = tokenHash(token);
  int64_t now = util::nowSec();
  // Keep the DB last_seen well inside half the idle window: with a short idle
  // limit (down to 60s) a fixed 60s throttle would let active sessions time out
  // between the first DB touch and the next one.
  int64_t touchInterval = std::min<int64_t>(kTouchDbIntervalSec, std::max<int64_t>(5, sessionIdle() / 2));
  bool needDb = true;
  {
    std::lock_guard lk(g_sessCacheMu);
    auto it = g_sessCache.find(hash);
    if (it != g_sessCache.end()) {
      it->second.lastSeen = now;
      if (now - it->second.lastDbTouch < touchInterval) {
        needDb = false;
      } else {
        it->second.lastDbTouch = now;
      }
    }
  }
  if (needDb) {
    db().insert("UPDATE auth_sessions SET last_seen=? WHERE token_hash=? AND last_seen < ?",
                {std::to_string(now), hash, std::to_string(now - touchInterval)});
  }
}

void destroySession(const std::string &token) {
  std::string hash = tokenHash(token);
  // Commit the DB delete before publishing the invalidation: a reader that
  // captured the previous epoch then either sees no DB row or gets erased here.
  db().insert("DELETE FROM auth_sessions WHERE token_hash=?", {hash});
  {
    std::lock_guard lk(g_sessCacheMu);
    g_sessCache.erase(hash);
    bumpSessionEpoch();
  }
  closeLiveForHash(hash);
}

void destroyOtherSessions(const std::string &user, const std::string &keepToken) {
  std::string keepHash = tokenHash(keepToken);
  db().insert("DELETE FROM auth_sessions WHERE user=? AND token_hash<>?", {user, keepHash});
  {
    std::lock_guard lk(g_sessCacheMu);
    for (auto it = g_sessCache.begin(); it != g_sessCache.end();) {
      if (it->second.user == user && it->first != keepHash) it = g_sessCache.erase(it);
      else ++it;
    }
    bumpSessionEpoch();
  }
  closeLiveForUser(user, keepHash);
}

void destroyAllSessions() {
  invalidateSessionCache();
  db().exec("DELETE FROM auth_sessions");
  closeAllLive();
}

// ------------------------- live connections -------------------------

std::shared_ptr<LiveSession> registerLiveSession(const std::string &token, const std::string &user) {
  auto live = std::make_shared<LiveSession>();
  live->revoked = std::make_shared<std::atomic_bool>(false);
  live->tokenHash = tokenHash(token);
  live->user = user;
  live->wakeFd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  {
    std::lock_guard lk(g_liveMu);
    auto &entries = g_live[live->tokenHash];
    entries.erase(std::remove_if(entries.begin(), entries.end(),
                                 [](const std::weak_ptr<LiveSession> &weak) { return weak.expired(); }),
                  entries.end());
    entries.push_back(live);
  }
  return live;
}

void unregisterLiveSession(const std::shared_ptr<LiveSession> &live) {
  if (!live) return;
  {
    std::lock_guard lk(g_liveMu);
    auto it = g_live.find(live->tokenHash);
    if (it != g_live.end()) {
      auto &entries = it->second;
      entries.erase(std::remove_if(entries.begin(), entries.end(),
                                   [&](const std::weak_ptr<LiveSession> &weak) {
                                     auto other = weak.lock();
                                     return !other || other == live;
                                   }),
                    entries.end());
      if (entries.empty()) g_live.erase(it);
    }
    // Close under g_liveMu, serialized with signalLive's non-blocking writes.
    if (live->wakeFd >= 0) {
      ::close(live->wakeFd);
      live->wakeFd = -1;
    }
  }
}

void closeUserLiveSessions(const std::string &user) { closeLiveForUser(user, ""); }

bool revalidateSession(const std::string &token, const std::string &user, std::string &role) {
  if (token.empty() || user.empty()) return false;
  std::string hash = tokenHash(token);
  int64_t now = util::nowSec();
  int64_t idleLimit = sessionIdle();
  // Deliberately bypasses the cache: a long-lived connection must observe the
  // current database state, not a cached snapshot taken before the revoke.
  auto rows = db().query("SELECT s.user, s.expires, s.last_seen, u.role, u.disabled FROM auth_sessions s "
                         "JOIN users u ON u.name=s.user WHERE s.token_hash=?",
                         {hash});
  if (rows.empty()) return false;
  if (rows[0].get("user") != user) return false;
  if (rows[0].getInt("disabled") == 1) return false;
  if (rows[0].getInt("expires") < now) return false;
  if (now - rows[0].getInt("last_seen") > idleLimit) return false;
  role = rows[0].get("role");
  return true;
}

// ------------------------- guards -------------------------

bool readonlyAllowed(const std::string &method, const std::string &path) {
  if (method == "POST") return readonlyAllowedPost(path);
  if (method != "GET" && method != "HEAD") return false;
  return path == "/api/overview" || path == "/api/monitor/history" ||
         path == "/api/monitor/network" || path == "/api/auth/status";
}

bool isAdmin(const Request &req) { return req.role == "admin"; }

namespace {

// Matches an address against "ip" or "ip/prefix" entries.
bool ipMatches(const std::string &ip, const std::string &rule) {
  std::string r = util::trim(rule);
  if (r.empty()) return false;
  auto slash = r.find('/');
  std::string base = slash == std::string::npos ? r : r.substr(0, slash);
  if (slash == std::string::npos) return ip == base;
  int prefix = 0;
  try {
    prefix = std::stoi(r.substr(slash + 1));
  } catch (...) {
    return false;
  }
  bool v6 = ip.find(':') != std::string::npos;
  if (v6 != (base.find(':') != std::string::npos)) return false;
  if (v6) {
    if (prefix < 0 || prefix > 128) return false;
    std::string ipText = ip, baseText = base;
    auto stripZone = [](std::string &t) {
      auto p = t.find('%');
      if (p != std::string::npos) t.resize(p);
    };
    auto stripBrackets = [](std::string &t) {
      if (t.size() >= 2 && t.front() == '[' && t.back() == ']') t = t.substr(1, t.size() - 2);
    };
    stripBrackets(ipText);
    stripBrackets(baseText);
    stripZone(ipText);
    stripZone(baseText);
    in6_addr addrA{}, addrB{};
    if (inet_pton(AF_INET6, ipText.c_str(), &addrA) != 1) return false;
    if (inet_pton(AF_INET6, baseText.c_str(), &addrB) != 1) return false;
    int bits = prefix;
    for (size_t i = 0; i < 16 && bits > 0; ++i) {
      int take = std::min(8, bits);
      int mask = (0xff << (8 - take)) & 0xff;
      if ((addrA.s6_addr[i] & mask) != (addrB.s6_addr[i] & mask)) return false;
      bits -= take;
    }
    return true;
  }
  auto toInt = [](const std::string &s, int &out) {
    if (s.empty() || s.size() > 3 || s.find_first_not_of("0123456789") != std::string::npos) return false;
    int v = 0;
    for (char c : s) v = v * 10 + (c - '0');
    if (v > 255) return false;
    out = v;
    return true;
  };
  auto parts = util::split(ip, '.');
  auto baseParts = util::split(base, '.');
  if (parts.size() != 4 || baseParts.size() != 4) return false;
  uint32_t a = 0, b = 0;
  for (int i = 0; i < 4; ++i) {
    int av = 0, bv = 0;
    // Reject malformed octets (empty, >255, sign, junk) instead of masking
    // them into an arbitrary byte.
    if (!toInt(parts[i], av) || !toInt(baseParts[i], bv)) return false;
    a = (a << 8) | uint32_t(av);
    b = (b << 8) | uint32_t(bv);
  }
  if (prefix < 0 || prefix > 32) return false;
  if (prefix == 0) return true;
  uint32_t mask = prefix == 32 ? 0xffffffffu : ~((1u << (32 - prefix)) - 1);
  return (a & mask) == (b & mask);
}

bool listMatches(const std::string &value, const std::string &ip) {
  for (auto &entry : util::split(value, ','))
    if (ipMatches(ip, entry)) return true;
  for (auto &entry : util::split(value, '\n'))
    if (ipMatches(ip, entry)) return true;
  return false;
}

Response featureless404() {
  Response r;
  r.status = 404;
  r.content_type = "text/html";
  r.body = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
           "</body>\r\n</html>\r\n";
  return r;
}

// Returns the bare address of one X-Forwarded-For element, or an empty string
// when the element is not a plain IPv4 / IPv6 literal (junk must never be
// mistaken for a client address).
std::string normalizeHop(const std::string &raw) {
  std::string t = util::trim(raw);
  if (t.empty() || t.size() > 64) return "";
  if (t.size() >= 2 && t.front() == '[' && t.back() == ']') t = t.substr(1, t.size() - 2);
  auto zone = t.find('%');
  if (zone != std::string::npos) t.resize(zone);
  in_addr a4{};
  in6_addr a6{};
  if (inet_pton(AF_INET, t.c_str(), &a4) == 1) return t;
  if (inet_pton(AF_INET6, t.c_str(), &a6) == 1) return t;
  return "";
}

// Resolves the client address from X-Forwarded-For. The peer we actually
// connected to is a trusted proxy, so it is the one that appended the
// right-most element; anything further left may have been supplied by the
// client itself. Walking right to left and stopping at the first address that
// is not a trusted proxy yields the real client, while a forged
// "X-Forwarded-For: 1.2.3.4" sent by the client stays ignored.
// Returns an empty string when no usable address can be derived.
std::string clientIpFromXff(const std::string &xff, const std::string &proxies) {
  auto hops = util::split(xff, ',');
  for (size_t i = hops.size(); i > 0; --i) {
    std::string hop = normalizeHop(hops[i - 1]);
    // A malformed element means nothing to its left can be trusted either.
    if (hop.empty()) return "";
    if (!listMatches(proxies, hop)) return hop;
  }
  return "";
}

} // namespace

bool networkGuard(Request &req, Response &resp) {
  // A trusted reverse proxy may rewrite the client address.
  std::string proxies = getSetting("panel_trusted_proxies");
  if (!proxies.empty() && listMatches(proxies, req.remote_ip)) {
    std::string xff = req.header("x-forwarded-for");
    if (!xff.empty()) {
      std::string client = clientIpFromXff(xff, proxies);
      if (!client.empty()) req.remote_ip = client;
    }
  }
  std::string domain = util::lower(util::trim(getSetting("panel_domain")));
  if (!domain.empty()) {
    std::string host = util::lower(req.header("host"));
    auto colon = host.find(':');
    if (colon != std::string::npos) host = host.substr(0, colon);
    if (host != domain) {
      resp = featureless404();
      return false;
    }
  }
  std::string allowed = getSetting("panel_allowed_ips");
  if (!allowed.empty() && !listMatches(allowed, req.remote_ip)) {
    resp = featureless404();
    return false;
  }
  return true;
}

bool guard(Request &req, Response &resp) {
  auto s = sessionFromRequest(req);
  if (!s.ok) {
    resp = Response::error("未登录或会话已过期", 401);
    return false;
  }
  const bool mutating = req.method != "GET" && req.method != "HEAD";
  if (mutating && util::lower(req.header("x-wushang")) != "1") {
    resp = Response::error("缺少防跨站请求头", 403);
    return false;
  }
  if (s.role != "admin" && (s.role != "readonly" || !readonlyAllowed(req.method, req.path))) {
    resp = Response::error("当前账号无权访问该资源", 403);
    return false;
  }
  req.user = s.user;
  req.role = s.role;
  req.session_token = s.token;
  touchSession(s.token);
  if (req.header("x-panel-visible") == "1") {
    std::string tabId = req.header("x-panel-tab");
    if (!tabId.empty()) touchPanelTab(tabId);
  }
  return true;
}

// ------------------------- routes -------------------------

namespace {

void recordLogin(const std::string &ip, const std::string &user, bool ok, const std::string &reason) {
  auto id = db().insert("INSERT INTO login_events(t,ip,user,ok,reason) VALUES(?,?,?,?,?)",
                        {std::to_string(util::nowSec()), ip, user, ok ? "1" : "0", reason});
  if (id % 100 == 0) {
    db().exec("DELETE FROM login_events WHERE id <= " + std::to_string(id - 50000) +
              " OR t < " + std::to_string(util::nowSec() - 30 * 86400));
  }
}

bool rateLimited(const std::string &ip, const std::string &user) {
  const int64_t maxFail = std::min<int64_t>(settingInt("login_max_fail", 5, 1), 100);
  const int64_t window = std::min<int64_t>(settingInt("login_window", 300, 30), 86400);
  const int64_t ban = std::min<int64_t>(settingInt("login_ban_sec", 900, 30), 86400);
  const int64_t now = util::nowSec();
  if (!db().query("SELECT 1 FROM login_events WHERE ok=0 AND t>? LIMIT 1 OFFSET 59",
                  {std::to_string(now - 60)}).empty()) return true;
  // Anchor each window at the last failure. Rejected retries neither
  // extend a ban nor create additional audit records.
  auto blocked = [&](bool account) {
    std::string filter = account ? "user=? AND id>COALESCE((SELECT MAX(id) FROM login_events WHERE user=? AND ok=1),0)"
                                 : "ip=?";
    std::vector<std::string> args = account ? std::vector<std::string>{user, user} : std::vector<std::string>{ip};
    args.push_back(std::to_string(now - window - ban));
    auto rows = db().query("SELECT t FROM login_events WHERE " + filter +
                           " AND ok=0 AND t>? ORDER BY t DESC LIMIT " + std::to_string(maxFail), args);
    return rows.size() == size_t(maxFail) && now - rows.front().getInt("t") < ban &&
           rows.front().getInt("t") - rows.back().getInt("t") < window;
  };
  return blocked(false) || blocked(true);
}

Response loginHandler(Request &req) {
  auto body = req.json();
  std::string username = util::trim(body.at("username").str());
  std::string password = body.at("password").str();
  if (username.empty() || password.empty() || username.size() > 256 || password.size() > 4096)
    fail("请输入有效的用户名和密码");
  // Argon2 is already serialized. Keep check and failure accounting atomic too.
  static std::mutex loginMu;
  std::lock_guard lock(loginMu);
  if (rateLimited(req.remote_ip, username)) fail("登录失败次数过多，请稍后重试", 429);
  static const std::string dummy = crypto::hashPassword(crypto::randomBase64Url(32));
  auto rows = db().query("SELECT id,name,password,role,disabled,must_change FROM users WHERE name=?", {username});
  bool eligible = !rows.empty() && rows[0].getInt("disabled") != 1;
  bool ok = crypto::verifyPassword(password, eligible ? rows[0].get("password") : dummy) && eligible;
  if (!ok) {
    recordLogin(req.remote_ip, username, false, "bad-credentials");
    auditLog("auth.login", username, "failed", "用户名或密码错误", &req);
    fail("用户名或密码错误", 401);
  }
  if (crypto::needsRehash(rows[0].get("password")))
    db().insert("UPDATE users SET password=? WHERE id=?", {crypto::hashPassword(password), rows[0].get("id")});
  recordLogin(req.remote_ip, username, true, "");
  std::string token = createSession(username, req);
  auditLog("auth.login", username, "ok", "", &req);
  Json data = Json::object();
  Json user = Json::object();
  user["name"] = username;
  user["role"] = rows[0].get("role");
  user["must_change"] = rows[0].getInt("must_change") == 1;
  data["user"] = user;
  data["panel_name"] = getSetting("panel_name", "Wushang 服务器面板");
  data["version"] = WUSHANG_VERSION;
  Response r = Response::ok(data);
  r.headers["Set-Cookie"] = sessionCookie(req, token, sessionTimeout());
  return r;
}

Response logoutHandler(Request &req) {
  auto s = sessionFromRequest(req);
  if (s.ok) destroySession(s.token);
  Response r = Response::ok();
  r.headers["Set-Cookie"] = sessionCookie(req, "", 0);
  return r;
}

Response statusHandler(Request &req) {
  auto s = sessionFromRequest(req);
  Json data = Json::object();
  data["logged_in"] = s.ok;
  if (s.ok) {
    data["panel_name"] = getSetting("panel_name", "Wushang 服务器面板");
    data["version"] = WUSHANG_VERSION;
    Json user = Json::object();
    user["name"] = s.user;
    user["role"] = s.role;
    auto rows = db().query("SELECT must_change FROM users WHERE name=?", {s.user});
    user["must_change"] = !rows.empty() && rows[0].getInt("must_change") == 1;
    data["user"] = user;
  }
  return Response::ok(data);
}

Response changePasswordHandler(Request &req) {
  auto body = req.json();
  std::string oldPw = body.at("old").str();
  std::string newPw = body.at("new").str();
  std::string reason;
  if (!checkPasswordPolicy(newPw, reason)) fail(reason);
  if (oldPw == newPw) fail("新密码不能与原密码相同");
  auto rows = db().query("SELECT id,password,must_change FROM users WHERE name=?", {req.user});
  if (rows.empty() || !crypto::verifyPassword(oldPw, rows[0].get("password"))) fail("原密码错误");
  db().insert("UPDATE users SET password=?,must_change=0,password_changed=? WHERE id=?",
              {crypto::hashPassword(newPw), std::to_string(util::nowSec()), rows[0].get("id")});
  if (req.user == primaryAdminUsername() || rows[0].getInt("must_change") == 1)
    std::remove((dataDir() + "/initial-password.txt").c_str());
  destroyOtherSessions(req.user, req.session_token);
  auditLog("user.password", req.user, "ok", "修改密码并撤销其他会话", &req);
  return Response::ok();
}

Response listSessionsHandler(Request &req) {
  check(isAdmin(req), "仅管理员可访问", 403);
  Json arr = Json::array();
  for (auto &r : db().query("SELECT id,user,created,last_seen,expires,ip,ua FROM auth_sessions ORDER BY last_seen DESC")) {
    Json o = Json::object();
    o["id"] = r.getInt("id");
    o["user"] = r.get("user");
    o["created"] = r.getInt("created");
    o["last_seen"] = r.getInt("last_seen");
    o["expires"] = r.getInt("expires");
    o["ip"] = r.get("ip");
    o["ua"] = r.get("ua");
    arr.push(o);
  }
  return Response::ok(arr);
}

Response revokeSessionHandler(Request &req) {
  std::string id = req.param("id");
  auto rows = db().query("SELECT id,user,token_hash FROM auth_sessions WHERE id=?", {id});
  if (rows.empty()) fail("会话不存在", 404);
  std::string hash = rows[0].get("token_hash");
  db().insert("DELETE FROM auth_sessions WHERE id=?", {id});
  // A revoked session must stop working immediately, including for requests that
  // would still hit the in-process cache and for terminals that are already open.
  {
    std::lock_guard lk(g_sessCacheMu);
    g_sessCache.erase(hash);
    bumpSessionEpoch();
  }
  closeLiveForHash(hash);
  auditLog("session.revoke", rows[0].get("user"), "ok", "会话 #" + id, &req);
  return Response::ok();
}

Response revokeOthersHandler(Request &req) {
  if (req.user == primaryAdminUsername()) std::remove((dataDir() + "/initial-password.txt").c_str());
  destroyOtherSessions(req.user, req.session_token);
  auditLog("session.revoke-others", req.user, "ok", "", &req);
  return Response::ok();
}

Response loginEventsHandler(Request &req) {
  check(isAdmin(req), "仅管理员可访问", 403);
  size_t limit = 200;
  try {
    limit = std::clamp<size_t>(std::stoull(req.queryParam("limit", "200")), 1, 1000);
  } catch (...) {
  }
  Json arr = Json::array();
  for (auto &r : db().query("SELECT t,ip,user,ok,reason FROM login_events ORDER BY id DESC LIMIT ?",
                             {std::to_string(limit)})) {
    Json o = Json::object();
    o["t"] = r.getInt("t");
    o["ip"] = r.get("ip");
    o["user"] = r.get("user");
    o["ok"] = r.getInt("ok") == 1;
    o["reason"] = r.get("reason");
    arr.push(o);
  }
  return Response::ok(arr);
}

Response unbanHandler(Request &req) {
  auto body = req.json();
  std::string ip = util::trim(body.at("ip").str());
  check(!ip.empty(), "缺少 ip");
  db().insert("DELETE FROM login_events WHERE ip=? AND ok=0", {ip});
  auditLog("auth.unban", ip, "ok", "", &req);
  return Response::ok();
}

Response entryGetHandler(Request &req) {
  (void)req;
  Json data = Json::object();
  data["entry"] = entry();
  data["changed"] = std::atoll(getSetting("panel_entry_changed", "0").c_str());
  return Response::ok(data);
}

Response entrySetHandler(Request &req) {
  auto body = req.json();
  std::string err;
  if (body.at("reset").asBool()) {
    resetEntry();
  } else {
    std::string value = util::trim(body.at("entry").str());
    check(setEntry(value, err), err);
  }
  // The old URL stops working immediately, so every existing session is dropped.
  destroyAllSessions();
  Json data = Json::object();
  data["entry"] = entry();
  return Response::ok(data);
}

} // namespace

void registerAuthRoutes() {
  auto &r = router();
  r.add("POST", "/api/auth/login", loginHandler, false);
  r.add("POST", "/api/auth/logout", logoutHandler, false);
  r.add("GET", "/api/auth/status", statusHandler, false);
  r.add("POST", "/api/auth/password", changePasswordHandler);
  r.add("GET", "/api/sessions", listSessionsHandler);
  r.add("DELETE", "/api/sessions/:id", revokeSessionHandler);
  r.add("POST", "/api/sessions/revoke-others", revokeOthersHandler);
  r.add("GET", "/api/sessions/login-events", loginEventsHandler);
  r.add("POST", "/api/access/unban", unbanHandler);
  r.add("GET", "/api/access/entry", entryGetHandler);
  r.add("POST", "/api/access/entry", entrySetHandler);
}

} // namespace panel::auth
