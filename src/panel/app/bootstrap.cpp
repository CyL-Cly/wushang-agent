#include "bootstrap.hpp"
#include "api.hpp"
#include "auth.hpp"
#include "crypto.hpp"
#include "selfcert.hpp"
#include "store.hpp"
#include "util.hpp"
#include <filesystem>
#include <iostream>
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <curl/curl.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/file.h>
#include <sys/socket.h>

namespace fs = std::filesystem;

namespace panel {

namespace {

std::mutex g_publicIpMutex;
std::string g_publicIp;
int64_t g_publicIpAt = 0;      // epoch seconds of the last successful detection
int64_t g_publicIpRetryAt = 0; // no request before this moment
bool g_publicIpLoaded = false;

constexpr int64_t kPublicIpFreshSec = 3600;    // reuse a detected address for an hour
constexpr int64_t kPublicIpRetrySec = 300;     // transport or parse failure
constexpr int64_t kPublicIpThrottleSec = 3600; // the endpoint answers 429 when queried too often

size_t publicIpSink(char *data, size_t size, size_t count, void *arg) {
  auto &out = *static_cast<std::string *>(arg);
  const size_t bytes = size * count;
  if (out.size() + bytes > 4096) return 0; // an address never needs more than a few bytes
  out.append(data, bytes);
  return bytes;
}

bool validIpLiteral(const std::string &ip) {
  unsigned char buf[16];
  return inet_pton(AF_INET, ip.c_str(), buf) == 1 || inet_pton(AF_INET6, ip.c_str(), buf) == 1;
}

bool canBindPortV4(const std::string &addr, int port) {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return false;
  sockaddr_in sin{};
  sin.sin_family = AF_INET;
  sin.sin_port = htons(uint16_t(port));
  bool ok = inet_pton(AF_INET, addr.c_str(), &sin.sin_addr) == 1 &&
            ::bind(fd, reinterpret_cast<sockaddr *>(&sin), sizeof(sin)) == 0;
  ::close(fd);
  return ok;
}

bool canBindPortV6(const std::string &addr, int port) {
  int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
  if (fd < 0) return false;
  int one = 1;
  ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
  sockaddr_in6 sin{};
  sin.sin6_family = AF_INET6;
  sin.sin6_port = htons(uint16_t(port));
  bool ok = inet_pton(AF_INET6, addr.c_str(), &sin.sin6_addr) == 1 &&
            ::bind(fd, reinterpret_cast<sockaddr *>(&sin), sizeof(sin)) == 0;
  ::close(fd);
  return ok;
}

bool canBindPanelPort(const std::string &bind, int port) {
  if (bind.empty() || bind == "0.0.0.0") return canBindPortV4("0.0.0.0", port);
  if (bind == "::") {
    // Dual-stack listener. A host without IPv6 falls back to IPv4 only at start
    // time, so the port then only has to be free on IPv4.
    if (!canBindPortV6("::", 0)) return canBindPortV4("0.0.0.0", port);
    return canBindPortV4("0.0.0.0", port) && canBindPortV6("::", port);
  }
  if (bind.find(':') != std::string::npos) return canBindPortV6(bind, port);
  return canBindPortV4(bind, port);
}

struct FdGuard {
  int fd = -1;
  ~FdGuard() {
    if (fd >= 0) ::close(fd);
  }
};

int randomPortInRange(int minPort, int maxPort) {
  const uint32_t span = uint32_t(maxPort - minPort + 1);
  const uint32_t limit = (0xffffffffu / span) * span;
  for (;;) {
    std::string raw = crypto::randomBytes(4);
    auto b = [&](size_t k) { return static_cast<uint32_t>(static_cast<unsigned char>(raw[k])); };
    uint32_t v = b(0) | (b(1) << 8) | (b(2) << 16) | (b(3) << 24);
    if (v >= limit) continue;
    int port = minPort + int(v % span);
    if (port == 10080) continue; // WHATWG browser-unsafe port
    return port;
  }
}

} // namespace

bool panelIpv6Enabled() { return getSetting("panel_ipv6", "1") != "0"; }

std::string effectivePanelBind(const std::string &bindOverride) {
  // An explicit --bind is an operator decision and is never rewritten.
  if (!bindOverride.empty()) return bindOverride;
  const std::string bind = getSetting("panel_bind", "0.0.0.0");
  // "::" with IPV6_V6ONLY off serves IPv4 and IPv6 on the same port.
  if (bind.empty() || bind == "*" || bind == "0.0.0.0") return panelIpv6Enabled() ? "::" : "0.0.0.0";
  return bind;
}

int pickRandomPanelPort(const std::string &bind) {
  constexpr int kMinPort = 10000;
  constexpr int kMaxPort = 32000;
  int last = kMinPort;
  for (int i = 0; i < 64; ++i) {
    int candidate = randomPortInRange(kMinPort, kMaxPort);
    last = candidate;
    if (canBindPanelPort(bind, candidate)) return candidate;
  }
  return last;
}

int configuredPanelPort() {
  std::string raw = util::trim(getSetting("panel_port"));
  if (raw.empty() || raw.find_first_not_of("0123456789") != std::string::npos) return 0;
  try {
    int port = std::stoi(raw);
    return (port >= 1 && port <= 65535) ? port : 0;
  } catch (...) {
    return 0;
  }
}

int ensurePanelPort(const std::string &bind, int portOverride) {
  int stored = configuredPanelPort();
  if (portOverride >= 1 && portOverride <= 65535) {
    if (stored == 0) setSetting("panel_port", std::to_string(portOverride));
    return portOverride;
  }
  if (stored != 0) return stored;
  std::string target = effectivePanelBind(bind);
  int picked = pickRandomPanelPort(target);
  setSetting("panel_port", std::to_string(picked));
  return picked;
}

std::string parsePublicIpBody(const std::string &body) {
  const std::string s = util::trim(body);
  if (validIpLiteral(s)) return s;
  // JSON shape: {"ip":"1.2.3.4", ...}
  const auto key = s.find("\"ip\"");
  if (key == std::string::npos) return "";
  const auto colon = s.find(':', key + 4);
  if (colon == std::string::npos) return "";
  const auto open = s.find('"', colon + 1);
  if (open == std::string::npos) return "";
  const auto close = s.find('"', open + 1);
  if (close == std::string::npos) return "";
  const std::string candidate = s.substr(open + 1, close - open - 1);
  return validIpLiteral(candidate) ? candidate : "";
}

std::string defaultRoot() { return geteuid() == 0 ? "/var/lib/wushang/panel" : "./wushang-panel-data"; }

std::string masterKeyPathFor(const std::string &root) {
  // A root install keeps the key outside the data directory so an ordinary data
  // backup can never be used to decrypt stored credentials.
  if (geteuid() == 0 && root == defaultRoot()) return "/etc/wushang/master.key";
  return root + "/master.key";
}

bool openPanelStorage(const std::string &root, std::string &err) {
  setPanelRoot(root);
  for (auto &d : {root, dataDir(), logsDir(), certsDir(), trashDir(), backupDir(), composeDir()})
    if (!util::mkdirp(d)) {
      err = "无法创建目录 " + d;
      return false;
    }
  crypto::setMasterKeyPath(masterKeyPathFor(root));
  if (!crypto::ensureMasterKey(err)) return false;
  if (!db().open(dataDir() + "/panel.db", err)) return false;
  db().exec("PRAGMA journal_mode=WAL;");
  try {
    initSchema();
  } catch (const std::exception &e) {
    err = std::string("初始化数据库失败：") + e.what();
    return false;
  }
  return true;
}

std::string panelCertFile() {
  std::string f = getSetting("panel_cert_file");
  if (!f.empty() && util::exists(f)) return f;
  return dataDir() + "/panel-cert.pem";
}

std::string panelKeyFile() {
  std::string f = getSetting("panel_key_file");
  if (!f.empty() && util::exists(f)) return f;
  return dataDir() + "/panel-key.pem";
}

bool ensurePanelTls(std::string &err) {
  if (getSetting("panel_https", "1") == "0") return true;
  std::string cert = panelCertFile(), key = panelKeyFile();
  auto usable = [&](const std::string &c, const std::string &k) {
    std::error_code ec;
    return fs::exists(c, ec) && fs::exists(k, ec) && fs::file_size(c, ec) > 0 && fs::file_size(k, ec) > 0;
  };
  if (usable(cert, key)) return true;
  if (!selfcert::generate(cert, key, selfcert::localSans(), 3650, err)) return false;
  return true;
}

bool cleanupStaleUpgradeArchives(const std::string &lockFile, const std::string &lockDir) {
  const std::string archive = dataDir() + "/upgrade.tgz";
  const std::string tmpArchive = dataDir() + "/upgrade.tgz.tmp";
  std::error_code ec;
  const bool hasArchive = fs::exists(archive, ec);
  ec.clear();
  const bool hasTmp = fs::exists(tmpArchive, ec);
  if (!hasArchive && !hasTmp) return false;

  // update.sh holds flock on fd 9 from before staging until its EXIT trap (and
  // any rollback extraction from upgrade.tgz) has finished. Acquiring that lock
  // exclusively ourselves and keeping it held while unlinking makes snapshot
  // removal atomic with respect to a concurrent update or rollback.
  ec.clear();
  if (fs::exists(lockDir, ec)) return false;
  FdGuard lockFd{::open(lockFile.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600)};
  if (lockFd.fd < 0) return false;
  if (::flock(lockFd.fd, LOCK_EX | LOCK_NB) != 0) return false;

  bool removed = false;
  ec.clear();
  if (hasArchive && fs::remove(archive, ec)) removed = true;
  ec.clear();
  if (hasTmp && fs::remove(tmpArchive, ec)) removed = true;
  return removed;
}

std::string publicIp(bool allowNetwork) {
  std::lock_guard<std::mutex> lock(g_publicIpMutex);
  const int64_t now = util::nowSec();
  if (!g_publicIpLoaded) {
    g_publicIpLoaded = true;
    try {
      g_publicIp = getSetting("public_ip");
      const std::string at = getSetting("public_ip_at");
      if (!at.empty()) g_publicIpAt = std::stoll(at);
    } catch (...) {
      // Storage is unavailable here; fall back to a live lookup only.
    }
  }
  if (!g_publicIp.empty() && now - g_publicIpAt < kPublicIpFreshSec) return g_publicIp;
  if (!allowNetwork) return g_publicIp;   // never block a request handler
  if (now < g_publicIpRetryAt) return g_publicIp;

  std::string body;
  CURL *c = curl_easy_init();
  if (!c) return g_publicIp;
  curl_easy_setopt(c, CURLOPT_URL, "https://lite.ipcheck.ing/");
  curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
  curl_easy_setopt(c, CURLOPT_REDIR_PROTOCOLS_STR, "https");
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(c, CURLOPT_MAXREDIRS, 2L);
  curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 3L);
  curl_easy_setopt(c, CURLOPT_TIMEOUT, 5L);
  curl_easy_setopt(c, CURLOPT_SSL_OPTIONS, long(CURLSSLOPT_NATIVE_CA));
  curl_easy_setopt(c, CURLOPT_USERAGENT, "wushang-agent");
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, publicIpSink);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &body);
  long status = 0;
  const bool ok = curl_easy_perform(c) == CURLE_OK &&
                  curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status) == CURLE_OK;
  curl_easy_cleanup(c);

  const std::string ip = ok && status == 200 ? parsePublicIpBody(body) : "";
  if (!ip.empty()) {
    g_publicIp = ip;
    g_publicIpAt = now;
    g_publicIpRetryAt = 0;
    try {
      setSetting("public_ip", ip);
      setSetting("public_ip_at", std::to_string(now));
    } catch (...) {
      // Keep the in-memory value when the settings table cannot be written.
    }
    return g_publicIp;
  }
  // Keep the previous address; a throttled endpoint must not be queried again.
  g_publicIpRetryAt = now + (status == 429 ? kPublicIpThrottleSec : kPublicIpRetrySec);
  return g_publicIp;
}

std::string panelUrl(const std::string &bind, int port, bool https, bool allowNetwork) {
  std::string host = !https && bind != "::1" ? "127.0.0.1" : bind;
  if (host.empty() || host == "0.0.0.0" || host == "::") {
    host = publicIp(allowNetwork);
    if (host.empty()) host = "<服务器IP>";
  }
  if (host.find(':') != std::string::npos) host = "[" + host + "]";
  std::string base = std::string(https ? "https" : "http") + "://" + host + ":" + std::to_string(port);
  std::string prefix = auth::entryPrefix();
  return prefix.empty() ? base + "/" : base + prefix + "/";
}

PanelInfo preparePanel(const std::string &bindOverride, int portOverride) {
  PanelInfo info;
  info.root = panelRoot();
  std::string createdUser;
  info.initialPassword = auth::ensureAdmin(&createdUser);
  info.username = createdUser.empty() ? auth::primaryAdminUsername() : createdUser;
  if (getSetting("installed_at").empty()) setSetting("installed_at", std::to_string(util::nowSec()));
  info.entry = auth::ensureEntry();
  info.https = getSetting("panel_https", "1") != "0";
  std::string bind = effectivePanelBind(bindOverride);
  int port = ensurePanelPort(bind, portOverride);
  info.url = panelUrl(bind, port, info.https);
  return info;
}

void printPanelInfo(const PanelInfo &info) {
  std::cout << "Wushang 服务器面板\n";
  std::cout << "  数据目录：" << info.root << "\n";
  std::cout << "  访问地址：" << info.url << "\n";
  if (info.url.find("<服务器IP>") != std::string::npos)
    std::cout << "  提示：未能探测公网 IP，请将 <服务器IP> 替换为服务器公网地址\n";
  std::cout << "  用户名：" << info.username << "\n";
  if (!info.initialPassword.empty())
    std::cout << "  初始密码：" << info.initialPassword << "\n"
              << "  请立即登录并修改密码，该密码不会再次显示。\n";
  std::cout << std::flush;
}

} // namespace panel
