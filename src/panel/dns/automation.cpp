#include "automation.hpp"
#include "api.hpp"
#include "records.hpp"
#include "store.hpp"
#include "util.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <atomic>
#include <chrono>
#include <cstring>
#include <curl/curl.h>
#include <mutex>
#include <fstream>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <set>
#include <sstream>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <fcntl.h>

#include "agent.hpp"
#include <condition_variable>
#include <functional>

namespace panel::dns {

namespace {

std::string lowerStr(std::string s) {
  for (auto &c : s) c = char(tolower((unsigned char)c));
  return s;
}

std::string upperStr(std::string s) {
  for (auto &c : s) c = char(toupper((unsigned char)c));
  return s;
}

std::string trimIp(std::string s) {
  while (!s.empty() && (isspace((unsigned char)s.front()))) s.erase(s.begin());
  while (!s.empty() && (isspace((unsigned char)s.back()))) s.pop_back();
  return s;
}

bool validV4(const std::string &v) {
  in_addr a{};
  return inet_pton(AF_INET, v.c_str(), &a) == 1;
}

bool validV6(const std::string &v) {
  in6_addr a{};
  return inet_pton(AF_INET6, v.c_str(), &a) == 1;
}

bool validAddressForFamily(const std::string &ip, const std::string &family) {
  return upperStr(family) == "AAAA" ? validV6(ip) : validV4(ip);
}

void appendAlert(const std::string &category, const std::string &message) {
  try {
    util::mkdirp(logsDir());
    std::ofstream out(logsDir() + "/notifications.log", std::ios::app);
    if (out) out << util::formatTime(util::nowSec()) << " [" << category << "] " << message << "\n";
  } catch (...) {
  }
}

// ------------------------- HTTP fetch (public IP) -------------------------

size_t fetchWrite(char *data, size_t size, size_t count, void *arg) {
  auto *out = static_cast<std::string *>(arg);
  size_t n = size * count;
  if (out->size() + n > 4096) return 0;
  out->append(data, n);
  return n;
}

bool defaultFetch(const std::string &url, bool ipv6, int timeoutSec, std::string &body, std::string &err) {
  CURL *c = curl_easy_init();
  if (!c) {
    err = "初始化 HTTP 客户端失败";
    return false;
  }
  body.clear();
  curl_easy_setopt(c, CURLOPT_URL, url.c_str());
  curl_easy_setopt(c, CURLOPT_IPRESOLVE, long(ipv6 ? CURL_IPRESOLVE_V6 : CURL_IPRESOLVE_V4));
  curl_easy_setopt(c, CURLOPT_PROXY, "");
  curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, long(timeoutSec));
  curl_easy_setopt(c, CURLOPT_TIMEOUT, long(timeoutSec));
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
  curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
  curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);
  curl_easy_setopt(c, CURLOPT_USERAGENT, "WushangPanel/1.0");
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, fetchWrite);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &body);
  CURLcode rc = curl_easy_perform(c);
  long status = 0;
  curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
  curl_easy_cleanup(c);
  if (rc != CURLE_OK) {
    err = curl_easy_strerror(rc);
    return false;
  }
  if (status != 200) {
    err = "HTTP " + std::to_string(status);
    return false;
  }
  return true;
}

HttpFetcher &httpFetcher() {
  static HttpFetcher f = defaultFetch;
  return f;
}

// ------------------------- interface addresses -------------------------

std::string defaultRouteInterface(bool v6) {
  if (!v6) {
    std::ifstream in("/proc/net/route");
    std::string line;
    std::getline(in, line);
    while (std::getline(in, line)) {
      std::istringstream ss(line);
      std::string iface, dest;
      ss >> iface >> dest;
      if (dest == "00000000") return iface;
    }
    return "";
  }
  std::ifstream in("/proc/net/ipv6_route");
  std::string line;
  while (std::getline(in, line)) {
    std::istringstream ss(line);
    std::vector<std::string> f;
    std::string tok;
    while (ss >> tok) f.push_back(tok);
    if (f.size() < 10 || f[0] != std::string(32, '0') || f[1] != "00") continue;
    if (f[9] == "lo") continue;
    return f[9];
  }
  return "";
}

std::string interfaceAddress(const std::string &iface, const std::string &family, std::string &err) {
  bool v6 = upperStr(family) == "AAAA";
  std::string preferred = iface.empty() ? defaultRouteInterface(v6) : iface;
  std::string fallback;
  struct ifaddrs *ifa = nullptr;
  if (getifaddrs(&ifa) != 0) {
    err = "读取网卡地址失败";
    return "";
  }
  for (auto *p = ifa; p; p = p->ifa_next) {
    if (!p->ifa_addr) continue;
    std::string name = p->ifa_name ? p->ifa_name : "";
    if (!iface.empty()) {
      if (name != iface) continue;
    } else if (name == "lo") {
      continue;
    }
    char buf[INET6_ADDRSTRLEN] = {0};
    if (!v6 && p->ifa_addr->sa_family == AF_INET) {
      inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in *>(p->ifa_addr)->sin_addr, buf, sizeof buf);
    } else if (v6 && p->ifa_addr->sa_family == AF_INET6) {
      auto *a6 = &reinterpret_cast<sockaddr_in6 *>(p->ifa_addr)->sin6_addr;
      if (IN6_IS_ADDR_LINKLOCAL(a6) || IN6_IS_ADDR_LOOPBACK(a6)) continue;
      inet_ntop(AF_INET6, a6, buf, sizeof buf);
    } else {
      continue;
    }
    std::string ip = buf;
    if (ip.empty()) continue;
    if (!preferred.empty() && name == preferred) {
      freeifaddrs(ifa);
      return ip;
    }
    if (fallback.empty()) fallback = ip;
  }
  freeifaddrs(ifa);
  if (!fallback.empty()) return fallback;
  err = iface.empty() ? "未找到可用的网卡地址" : "网卡 " + iface + " 上没有匹配的地址";
  return "";
}

// ------------------------- record helpers -------------------------

bool setRecordValue(const ZoneRef &zone, std::string &recordId, const std::string &name, const std::string &type,
                    const std::string &newIp, const std::string &user, std::string &err) {
  std::vector<Record> recs;
  if (!refreshRecords(zone, recs, err)) return false;
  std::string wantName = lowerStr(util::trim(name));
  std::string wantType = upperStr(util::trim(type));
  Record *found = nullptr;
  for (auto &r : recs) {
    if (upperStr(r.type) != wantType) continue;
    if (lowerStr(r.name) != wantName) continue;
    if (!recordId.empty() && r.id == recordId) {
      found = &r;
      break;
    }
    // Stored record id may be stale (record re-created at the provider);
    // fall back to the first record matching name + type.
    if (!found) found = &r;
  }
  if (!found) {
    err = "未在域名 " + zone.domain + " 中找到记录 " + name + " (" + type + ")";
    return false;
  }
  recordId = found->id;
  if (found->value == newIp) return true;
  Record upd = *found;
  upd.value = newIp;
  upd.values.clear();
  return updateRecord(zone, upd, found->value, user, err);
}

void insertDdnsHistory(int64_t ruleId, int64_t now, const std::string &oldIp, const std::string &newIp, bool ok,
                       int verified, const std::string &message) {
  db().insert("INSERT INTO ddns_history(rule_id,t,old_ip,new_ip,ok,verified,message) VALUES(?,?,?,?,?,?,?)",
              {std::to_string(ruleId), std::to_string(now), oldIp, newIp, ok ? "1" : "0", std::to_string(verified),
               message});
  db().exec("DELETE FROM ddns_history WHERE rule_id=" + std::to_string(ruleId) +
            " AND id <= (SELECT COALESCE(MAX(id),0)-1000 FROM ddns_history WHERE rule_id=" + std::to_string(ruleId) +
            ")");
}

void insertFailoverHistory(int64_t ruleId, int64_t now, const std::string &event, const std::string &fromIp,
                           const std::string &toIp, bool ok, const std::string &message) {
  db().insert("INSERT INTO failover_history(rule_id,t,event,from_ip,to_ip,ok,message) VALUES(?,?,?,?,?,?,?)",
              {std::to_string(ruleId), std::to_string(now), event, fromIp, toIp, ok ? "1" : "0", message});
  db().exec("DELETE FROM failover_history WHERE rule_id=" + std::to_string(ruleId) +
            " AND id <= (SELECT COALESCE(MAX(id),0)-1000 FROM failover_history WHERE rule_id=" +
            std::to_string(ruleId) + ")");
}

// ------------------------- probe helpers -------------------------

size_t probeWrite(char *data, size_t size, size_t count, void *arg) {
  auto *out = static_cast<std::string *>(arg);
  size_t n = size * count;
  if (out->size() + n > 512 * 1024) return 0;
  out->append(data, n);
  return n;
}

HealthResult probeTcp(const std::string &ip, int port, int timeoutSec) {
  HealthResult out;
  int64_t start = util::nowMs();
  bool v6 = ip.find(':') != std::string::npos;
  int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    out.error = "创建套接字失败";
    return out;
  }
  int flags = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  sockaddr_storage ss{};
  socklen_t len = 0;
  if (v6) {
    auto *a = reinterpret_cast<sockaddr_in6 *>(&ss);
    a->sin6_family = AF_INET6;
    a->sin6_port = htons(uint16_t(port));
    inet_pton(AF_INET6, ip.c_str(), &a->sin6_addr);
    len = sizeof(sockaddr_in6);
  } else {
    auto *a = reinterpret_cast<sockaddr_in *>(&ss);
    a->sin_family = AF_INET;
    a->sin_port = htons(uint16_t(port));
    inet_pton(AF_INET, ip.c_str(), &a->sin_addr);
    len = sizeof(sockaddr_in);
  }
  int rc = connect(fd, reinterpret_cast<sockaddr *>(&ss), len);
  if (rc != 0 && errno != EINPROGRESS) {
    out.error = std::string("连接失败：") + strerror(errno);
    close(fd);
    return out;
  }
  if (rc != 0) {
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    int pr = poll(&pfd, 1, timeoutSec * 1000);
    if (pr <= 0) {
      out.error = pr == 0 ? "连接超时" : "等待连接失败";
      close(fd);
      return out;
    }
    int soErr = 0;
    socklen_t sl = sizeof(soErr);
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &sl);
    if (soErr != 0) {
      out.error = std::string("连接失败：") + strerror(soErr);
      close(fd);
      return out;
    }
  }
  close(fd);
  out.latencyMs = int(util::nowMs() - start);
  out.ok = true;
  return out;
}

HealthResult defaultProbe(const std::string &proto, const std::string &ip, int port, const std::string &host,
                          const std::string &path, const std::string &expectStatus, const std::string &expectBody,
                          int timeoutSec) {
  if (proto == "tcp") return probeTcp(ip, port, timeoutSec);
  HealthResult out;
  int64_t start = util::nowMs();
  bool https = proto == "https";
  std::string urlHost = host.empty() ? ip : host;
  if (urlHost.find(':') != std::string::npos && urlHost.front() != '[') urlHost = "[" + urlHost + "]";
  std::string p = path.empty() ? "/" : path;
  if (p.front() != '/') p = "/" + p;
  std::string url = std::string(https ? "https://" : "http://") + urlHost + ":" + std::to_string(port) + p;
  CURL *c = curl_easy_init();
  if (!c) {
    out.error = "初始化 HTTP 客户端失败";
    return out;
  }
  struct curl_slist *resolve = nullptr;
  // Force the connection to the probed IP while keeping Host / SNI for `host`.
  if (!host.empty() && host != ip) {
    std::string addr = ip.find(':') != std::string::npos ? "[" + ip + "]" : ip;
    std::string entry = host + ":" + std::to_string(port) + ":" + addr;
    resolve = curl_slist_append(resolve, entry.c_str());
    curl_easy_setopt(c, CURLOPT_RESOLVE, resolve);
  }
  std::string body;
  curl_easy_setopt(c, CURLOPT_URL, url.c_str());
  curl_easy_setopt(c, CURLOPT_PROXY, "");
  curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, long(timeoutSec));
  curl_easy_setopt(c, CURLOPT_TIMEOUT, long(timeoutSec));
  // Certificate validation stays on by default: a failover decision that only
  // proves "something answers on port 443" can move traffic to an impostor.
  // The explicit opt-out exists only for self-signed / connectivity-only checks.
  bool verifyTls = util::lower(getSetting("dns_probe_verify_tls", "1")) != "0";
  curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, verifyTls ? 1L : 0L);
  curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, verifyTls ? 2L : 0L);
  curl_easy_setopt(c, CURLOPT_USERAGENT, "WushangPanel-HealthCheck/1.0");
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, probeWrite);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &body);
  char curlErr[CURL_ERROR_SIZE] = {0};
  curl_easy_setopt(c, CURLOPT_ERRORBUFFER, curlErr);
  CURLcode rc = curl_easy_perform(c);
  long status = 0;
  curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
  curl_easy_cleanup(c);
  if (resolve) curl_slist_free_all(resolve);
  out.latencyMs = int(util::nowMs() - start);
  out.statusCode = int(status);
  if (rc != CURLE_OK) {
    // Error buffer gives the concrete cause (expired, self-signed, hostname
    // mismatch), whereas curl_easy_strerror is the same generic text for all.
    std::string detail = curlErr[0] ? std::string(curlErr) : std::string(curl_easy_strerror(rc));
    switch (rc) {
    case CURLE_PEER_FAILED_VERIFICATION:
    case CURLE_SSL_CACERT_BADFILE:
    case CURLE_SSL_CERTPROBLEM:
      out.error = std::string("TLS 证书校验失败：") + detail;
      break;
    case CURLE_SSL_CONNECT_ERROR:
      out.error = std::string("TLS 握手失败：") + detail;
      break;
    default:
      out.error = std::string("请求失败：") + detail;
      break;
    }
    return out;
  }
  if (!statusMatches(expectStatus, int(status))) {
    out.error = "HTTP 状态码 " + std::to_string(status) + " 不符合预期";
    return out;
  }
  if (!expectBody.empty() && body.find(expectBody) == std::string::npos) {
    out.error = "响应内容不包含期望的文本";
    return out;
  }
  out.ok = true;
  return out;
}

ProbeFn &probeFn() {
  static ProbeFn f = defaultProbe;
  return f;
}

struct FoRule {
  int64_t id = 0, zoneId = 0;
  std::string recordId, name, type = "A", primaryIp, activeIp, proto = "http", path = "/", checkHost, expectStatus,
      expectBody, mode = "auto", state = "unknown", lastError;
  std::vector<std::string> backups;
  int port = 80, interval = 60, timeout = 5, failThreshold = 3, recoverThreshold = 5, cooldown = 600;
  bool autoFailback = false, enabled = true;
  int failCount = 0, okCount = 0;
  int64_t lastCheck = 0, lastSwitch = 0, lastLatency = 0;
};

bool loadFoRule(int64_t id, FoRule &r, std::string &err) {
  auto rows = db().query("SELECT * FROM failover_rules WHERE id=?", {std::to_string(id)});
  if (rows.empty()) {
    err = "故障切换策略不存在";
    return false;
  }
  auto &x = rows[0];
  r.id = id;
  r.zoneId = x.getInt("zone_id");
  r.recordId = x.get("record_id");
  r.name = x.get("name");
  r.type = x.get("type");
  r.primaryIp = x.get("primary_ip");
  r.activeIp = x.get("active_ip");
  r.proto = x.get("proto");
  r.port = int(x.getInt("port", 80));
  r.path = x.get("path");
  r.checkHost = x.get("check_host");
  r.expectStatus = x.get("expect_status");
  r.expectBody = x.get("expect_body");
  r.interval = int(x.getInt("interval", 60));
  r.timeout = int(x.getInt("timeout", 5));
  r.failThreshold = int(x.getInt("fail_threshold", 3));
  r.recoverThreshold = int(x.getInt("recover_threshold", 5));
  r.cooldown = int(x.getInt("cooldown", 600));
  r.autoFailback = x.getInt("auto_failback", 1) == 1;
  r.mode = x.get("mode", "auto");
  r.enabled = x.getInt("enabled", 1) == 1;
  r.state = x.get("state", "unknown");
  r.lastError = x.get("last_error");
  r.failCount = int(x.getInt("fail_count", 0));
  r.okCount = int(x.getInt("ok_count", 0));
  r.lastCheck = x.getInt("last_check", 0);
  r.lastSwitch = x.getInt("last_switch", 0);
  r.lastLatency = x.getInt("last_latency", 0);
  Json jb = Json::parseOr(x.get("backups"), Json::array());
  for (auto &b : jb.arr()) {
    std::string ip = util::trim(b.str());
    if (!ip.empty()) r.backups.push_back(ip);
  }
  if (r.activeIp.empty()) r.activeIp = r.primaryIp;
  return true;
}

void saveFoRule(const FoRule &r, int64_t now) {
  db().insert("UPDATE failover_rules SET active_ip=?,state=?,fail_count=?,ok_count=?,last_check=?,last_latency=?,"
              "last_error=?,last_switch=?,updated=? WHERE id=?",
              {r.activeIp, r.state, std::to_string(r.failCount), std::to_string(r.okCount),
               std::to_string(r.lastCheck), std::to_string(r.lastLatency), r.lastError, std::to_string(r.lastSwitch),
               std::to_string(now), std::to_string(r.id)});
}

// Serializes DDNS / failover evaluations: the background scheduler and API
// handlers (manual run/check/switch) may otherwise drive the same rule at once
// and double-write the provider record or history table.
std::mutex &ruleMutex() {
  static std::mutex m;
  return m;
}

} // namespace

// ------------------------- public API: address -------------------------

void setHttpFetcher(HttpFetcher f) { httpFetcher() = f ? std::move(f) : HttpFetcher(defaultFetch); }

std::string detectAddress(const std::string &source, const std::string &iface, const std::string &family,
                          std::string &err) {
  std::string src = util::lower(util::trim(source));
  std::string fam = upperStr(util::trim(family));
  if (fam != "A" && fam != "AAAA") fam = "A";
  if (src == "public4" || src == "public6") {
    if ((src == "public4" && fam != "A") || (src == "public6" && fam != "AAAA")) {
      err = src == "public4" ? "IPv4 检测源只能用于 A 记录" : "IPv6 检测源只能用于 AAAA 记录";
      return "";
    }
    const bool ipv6 = src == "public6";
    std::string body, lastErr;
    if (httpFetcher()("https://lite.ipcheck.ing/ip", ipv6, 5, body, lastErr)) {
      std::string ip = trimIp(body);
      if (ip.find('\0') == std::string::npos && validAddressForFamily(ip, fam)) return ip;
      lastErr = "返回内容不是有效地址";
    }
    err = std::string(src == "public4" ? "公网 IPv4" : "公网 IPv6") + " 地址检测失败" +
          (lastErr.empty() ? "" : "：" + lastErr);
    return "";
  }
  if (src == "interface") return interfaceAddress(util::trim(iface), fam, err);
  err = "不支持的地址来源：" + source;
  return "";
}

// ------------------------- public API: DDNS -------------------------

DdnsResult runDdnsRule(int64_t ruleId) {
  std::lock_guard ruleLock(ruleMutex());
  DdnsResult out;
  auto rows = db().query("SELECT * FROM ddns_rules WHERE id=?", {std::to_string(ruleId)});
  if (rows.empty()) {
    out.message = "DDNS 规则不存在";
    return out;
  }
  auto &row = rows[0];
  std::string name = row.get("name");
  std::string type = upperStr(row.get("type"));
  std::string source = row.get("source");
  std::string iface = row.get("iface");
  std::string recordId = row.get("record_id");
  int64_t zoneId = row.getInt("zone_id");
  int64_t now = util::nowSec();

  auto finish = [&](bool ok, const std::string &msg) {
    out.ok = ok;
    out.message = msg;
    db().insert("UPDATE ddns_rules SET last_run=?,last_ok=?,last_result=?,updated=? WHERE id=?",
                {std::to_string(now), ok ? "1" : "0", msg, std::to_string(now), std::to_string(ruleId)});
    return out;
  };

  std::string err;
  ZoneRef zone;
  if (!loadZone(std::to_string(zoneId), zone, err)) {
    insertDdnsHistory(ruleId, now, row.get("last_ip"), "", false, -1, err);
    appendAlert("ddns", "DDNS 规则 " + name + " 失败：" + err);
    return finish(false, err);
  }
  std::string ip = detectAddress(source, iface, type, err);
  if (ip.empty()) {
    insertDdnsHistory(ruleId, now, row.get("last_ip"), "", false, -1, err);
    appendAlert("ddns", "DDNS 规则 " + name + " 失败：" + err);
    return finish(false, err);
  }
  out.ip = ip;
  std::string oldIp = row.get("last_ip");

  std::vector<Record> recs;
  if (!refreshRecords(zone, recs, err)) {
    insertDdnsHistory(ruleId, now, oldIp, ip, false, -1, err);
    appendAlert("ddns", "DDNS 规则 " + name + " 失败：" + err);
    return finish(false, err);
  }
  Record *found = nullptr;
  for (auto &r : recs)
    if (upperStr(r.type) == type && lowerStr(r.name) == lowerStr(name)) {
      found = &r;
      break;
    }
  bool changed = false;
  if (found) {
    recordId = found->id;
    if (found->value == ip) {
      out.skipped = true;
    } else {
      Record upd = *found;
      upd.value = ip;
      upd.values.clear();
      if (!updateRecord(zone, upd, found->value, "ddns", err)) {
        insertDdnsHistory(ruleId, now, found->value, ip, false, -1, err);
        appendAlert("ddns", "DDNS 规则 " + name + " 更新失败：" + err);
        return finish(false, err);
      }
      changed = true;
    }
  } else {
    Record rec;
    rec.type = type;
    rec.name = name;
    rec.value = ip;
    if (!createRecord(zone, rec, "ddns", err)) {
      insertDdnsHistory(ruleId, now, oldIp, ip, false, -1, err);
      appendAlert("ddns", "DDNS 规则 " + name + " 新增失败：" + err);
      return finish(false, err);
    }
    changed = true;
    std::vector<Record> again;
    if (refreshRecords(zone, again, err)) {
      for (auto &r : again)
        if (upperStr(r.type) == type && lowerStr(r.name) == lowerStr(name)) recordId = r.id;
    }
  }

  // Verify what the name resolves to (best effort: propagation can lag).
  bool verified = false;
  if (!changed) {
    verified = false;
  } else {
    auto check = resolveCheck(name, type);
    if (check.ok) {
      for (auto &v : check.values)
        if (trimIp(v) == ip) verified = true;
    }
  }
  out.changed = changed;
  out.verified = verified;
  std::string msg = out.skipped ? "地址未变化，跳过更新（" + ip + "）"
                                : "已更新为 " + ip + (verified ? "，解析已验证" : "，解析尚未生效");
  insertDdnsHistory(ruleId, now, oldIp, ip, true, changed ? (verified ? 1 : 0) : -1, msg);
  db().insert("UPDATE ddns_rules SET record_id=?,last_ip=?,last_change=CASE WHEN ?=1 THEN ? ELSE last_change END,"
              "updated=? WHERE id=?",
              {recordId, ip, changed ? "1" : "0", std::to_string(now), std::to_string(now), std::to_string(ruleId)});
  return finish(true, msg);
}

int runDueDdns(int64_t now) {
  if (now == 0) now = util::nowSec();
  int processed = 0;
  std::vector<int64_t> due;
  for (auto &r : db().query("SELECT id,interval,last_run FROM ddns_rules WHERE enabled=1")) {
    int64_t interval = r.getInt("interval", 300);
    int64_t last = r.getInt("last_run", 0);
    if (last == 0 || last + interval <= now) due.push_back(r.getInt("id"));
  }
  for (auto id : due) {
    try {
      runDdnsRule(id);
      processed++;
    } catch (...) {
    }
  }
  return processed;
}

// ------------------------- public API: health check -------------------------

void setProbe(ProbeFn fn) { probeFn() = fn ? std::move(fn) : ProbeFn(defaultProbe); }

bool statusMatches(const std::string &expect, int code) {
  std::string e = util::trim(expect);
  if (e.empty()) return code >= 200 && code < 400;
  for (auto &part : util::split(e, ',')) {
    std::string p = util::trim(part);
    if (p.empty()) continue;
    auto dash = p.find('-');
    if (dash == std::string::npos) {
      if (p == std::to_string(code)) return true;
    } else {
      try {
        int lo = std::stoi(p.substr(0, dash));
        int hi = std::stoi(p.substr(dash + 1));
        if (code >= lo && code <= hi) return true;
      } catch (...) {
      }
    }
  }
  return false;
}

HealthResult probeTarget(const std::string &proto, const std::string &targetIp, int port, const std::string &host,
                         const std::string &path, const std::string &expectStatus, const std::string &expectBody,
                         int timeoutSec) {
  return probeFn()(proto, targetIp, port, host, path, expectStatus, expectBody, timeoutSec);
}

// ------------------------- public API: failover -------------------------

FailoverOutcome evaluateFailoverRule(int64_t ruleId, int64_t now) {
  std::lock_guard ruleLock(ruleMutex());
  FailoverOutcome out;
  if (now == 0) now = util::nowSec();
  FoRule r;
  std::string err;
  if (!loadFoRule(ruleId, r, err)) {
    out.message = err;
    return out;
  }
  std::string probeHost = r.checkHost.empty() ? r.name : r.checkHost;
  HealthResult hr = probeTarget(r.proto, r.primaryIp, r.port, probeHost, r.path, r.expectStatus, r.expectBody, r.timeout);
  out.ok = hr.ok;
  out.statusCode = hr.statusCode;
  out.latencyMs = hr.latencyMs;

  db().insert("INSERT INTO health_checks(rule_id,t,target_ip,ok,latency_ms,status_code,error) VALUES(?,?,?,?,?,?,?)",
              {std::to_string(ruleId), std::to_string(now), r.primaryIp, hr.ok ? "1" : "0",
               std::to_string(hr.latencyMs), std::to_string(hr.statusCode), hr.error});
  db().exec("DELETE FROM health_checks WHERE rule_id=" + std::to_string(ruleId) +
            " AND id <= (SELECT COALESCE(MAX(id),0)-1000 FROM health_checks WHERE rule_id=" +
            std::to_string(ruleId) + ")");

  r.lastCheck = now;
  r.lastLatency = hr.latencyMs;
  r.lastError = hr.ok ? "" : hr.error;
  bool cooldownOk = r.lastSwitch == 0 || now - r.lastSwitch >= r.cooldown;

  ZoneRef zone;
  bool zoneLoaded = loadZone(std::to_string(r.zoneId), zone, err);
  auto switchTo = [&](const std::string &targetIp, std::string &serr) -> bool {
    if (!zoneLoaded) {
      serr = err;
      return false;
    }
    return setRecordValue(zone, r.recordId, r.name, r.type, targetIp, "failover", serr);
  };

  if (hr.ok) {
    r.okCount++;
    r.failCount = 0;
    if (r.activeIp != r.primaryIp) {
      if (r.autoFailback && r.okCount >= r.recoverThreshold && cooldownOk) {
        std::string serr;
        if (switchTo(r.primaryIp, serr)) {
          std::string from = r.activeIp;
          r.activeIp = r.primaryIp;
          r.state = "healthy";
          r.lastSwitch = now;
          r.okCount = 0;
          r.failCount = 0;
          out.switched = true;
          out.event = "failback";
          out.message = "主服务器 " + r.primaryIp + " 已恢复，已切回";
          insertFailoverHistory(ruleId, now, "failback", from, r.primaryIp, true, out.message);
          appendAlert("failover", r.name + " 自动回切至主服务器 " + r.primaryIp);
        } else {
          r.state = "switched";
          r.lastError = "回切失败：" + serr;
          out.event = "failback-failed";
          out.message = r.lastError;
          insertFailoverHistory(ruleId, now, "failback-failed", r.activeIp, r.primaryIp, false, serr);
          appendAlert("failover", r.name + " 自动回切失败：" + serr);
        }
      } else {
        r.state = "switched";
      }
    } else {
      r.state = "healthy";
      out.message = "检查通过";
    }
  } else {
    r.failCount++;
    r.okCount = 0;
    if (r.activeIp == r.primaryIp) {
      r.state = "failing";
      if (r.mode == "auto" && r.failCount >= r.failThreshold && cooldownOk) {
        std::string candidate;
        for (auto &b : r.backups)
          if (b != r.activeIp) {
            candidate = b;
            break;
          }
        if (candidate.empty()) {
          out.message = hr.error + "；未配置可用的备用 IP";
        } else {
          std::string serr;
          if (switchTo(candidate, serr)) {
            std::string from = r.activeIp;
            r.activeIp = candidate;
            r.state = "switched";
            r.lastSwitch = now;
            r.failCount = 0;
            r.okCount = 0;
            out.switched = true;
            out.event = "switch";
            out.message = "主服务器连续 " + std::to_string(r.failThreshold) + " 次检查失败，已切换至备用 IP " + candidate;
            insertFailoverHistory(ruleId, now, "switch", from, candidate, true, out.message);
            appendAlert("failover", r.name + " " + out.message);
          } else {
            r.lastError = hr.error + "；切换失败：" + serr;
            out.event = "switch-failed";
            out.message = r.lastError;
            insertFailoverHistory(ruleId, now, "switch-failed", r.activeIp, candidate, false, serr);
            appendAlert("failover", r.name + " 切换失败：" + serr);
          }
        }
      } else if (r.mode != "auto" && r.failCount >= r.failThreshold) {
        out.message = hr.error + "；当前为手动模式，未自动切换";
      } else {
        out.message = hr.error;
      }
    } else {
      // Still running on the backup; the primary is still down.
      r.state = "switched";
      out.message = "主服务器仍不可用：" + hr.error;
    }
  }
  saveFoRule(r, now);
  return out;
}

bool manualSwitchFailover(int64_t ruleId, const std::string &targetIp, const std::string &user, std::string &err) {
  std::lock_guard ruleLock(ruleMutex());
  FoRule r;
  if (!loadFoRule(ruleId, r, err)) return false;
  std::string target = util::trim(targetIp);
  bool allowed = target == r.primaryIp;
  for (auto &b : r.backups)
    if (b == target) allowed = true;
  if (!allowed) {
    err = "目标地址必须是主服务器 IP 或已配置的备用 IP";
    return false;
  }
  ZoneRef zone;
  if (!loadZone(std::to_string(r.zoneId), zone, err)) return false;
  int64_t now = util::nowSec();
  std::string from = r.activeIp;
  if (target != r.activeIp) {
    if (!setRecordValue(zone, r.recordId, r.name, r.type, target, user.empty() ? "manual" : user, err)) return false;
  }
  r.activeIp = target;
  r.state = target == r.primaryIp ? "healthy" : "switched";
  r.lastSwitch = now;
  r.failCount = 0;
  r.okCount = 0;
  r.lastError.clear();
  saveFoRule(r, now);
  insertFailoverHistory(ruleId, now, "manual", from, target, true,
                        std::string("管理员") + (user.empty() ? "" : " " + user) + " 手动切换至 " + target);
  appendAlert("failover", r.name + " 已手动切换至 " + target);
  return true;
}

int runDueFailover(int64_t now) {
  if (now == 0) now = util::nowSec();
  int processed = 0;
  std::vector<int64_t> due;
  for (auto &r : db().query("SELECT id,interval,last_check FROM failover_rules WHERE enabled=1")) {
    int64_t interval = r.getInt("interval", 60);
    int64_t last = r.getInt("last_check", 0);
    if (last == 0 || last + interval <= now) due.push_back(r.getInt("id"));
  }
  for (auto id : due) {
    try {
      evaluateFailoverRule(id, 0);
      processed++;
    } catch (...) {
    }
  }
  return processed;
}

bool checkRecordControlConflict(int64_t zoneId, const std::string &name, const std::string &type, bool failover,
                                int64_t ignoreRuleId, std::string &err) {
  std::string table = failover ? "ddns_rules" : "failover_rules";
  auto rows = db().query("SELECT id FROM " + table +
                             " WHERE zone_id=? AND lower(name)=lower(?) AND upper(type)=upper(?) AND id<>?",
                         {std::to_string(zoneId), name, type, std::to_string(ignoreRuleId)});
  if (!rows.empty()) {
    err = failover ? "该记录已由 DDNS 规则控制，不能同时添加故障切换策略"
                   : "该记录已由故障切换策略控制，不能同时添加 DDNS 规则";
    return false;
  }
  return true;
}

std::string findRecordId(int64_t zoneId, const std::string &name, const std::string &type, std::string &err) {
  ZoneRef zone;
  if (!loadZone(std::to_string(zoneId), zone, err)) return "";
  std::vector<Record> recs;
  if (!refreshRecords(zone, recs, err)) return "";
  std::string wantType = upperStr(util::trim(type));
  std::string wantName = lowerStr(util::trim(name));
  for (auto &r : recs)
    if (upperStr(r.type) == wantType && lowerStr(r.name) == wantName) return r.id;
  return "";
}

namespace {
std::mutex g_autoHookMu;
std::function<void()> g_autoHook;
std::mutex g_autoLocalMu;
std::condition_variable g_autoLocalCv;
bool g_autoLocalWake = false;
} // namespace

int64_t nextAutomationDueSec(int64_t now) {
  (void)now;
  int64_t earliest = -1;
  auto consider = [&](int64_t due) {
    if (earliest < 0 || due < earliest) earliest = due;
  };
  try {
    db().queryEach(
        "SELECT MIN(CASE WHEN last_run=0 THEN 0 ELSE last_run + interval END) AS due FROM ddns_rules WHERE enabled=1",
        {}, [&](sqlite3_stmt *stmt) {
          if (sqlite3_column_type(stmt, 0) != SQLITE_NULL) consider(sqlite3_column_int64(stmt, 0));
        });
  } catch (...) {
  }
  try {
    db().queryEach(
        "SELECT MIN(CASE WHEN last_check=0 THEN 0 ELSE last_check + interval END) AS due FROM failover_rules WHERE enabled=1",
        {}, [&](sqlite3_stmt *stmt) {
          if (sqlite3_column_type(stmt, 0) != SQLITE_NULL) consider(sqlite3_column_int64(stmt, 0));
        });
  } catch (...) {
  }
  return earliest;
}

void setAutomationNotifyHook(std::function<void()> fn) {
  std::lock_guard lk(g_autoHookMu);
  g_autoHook = std::move(fn);
}

void notifyAutomationScheduler() {
  std::function<void()> h;
  {
    std::lock_guard lk(g_autoHookMu);
    h = g_autoHook;
  }
  if (h) h();
  {
    std::lock_guard lk(g_autoLocalMu);
    g_autoLocalWake = true;
  }
  g_autoLocalCv.notify_all();
}

void startAutomationScheduler() {
  static std::atomic_bool started{false};
  if (started.exchange(true)) return;
  std::thread([]() {
    {
      std::unique_lock lk(g_autoLocalMu);
      g_autoLocalCv.wait_for(lk, std::chrono::seconds(15), [] { return agent::stopping.load() || g_autoLocalWake; });
      g_autoLocalWake = false;
    }
    while (!agent::stopping.load()) {
      int64_t now = util::nowSec();
      try {
        runDueDdns(now);
        runDueFailover(now);
      } catch (...) {
      }
      int64_t due = nextAutomationDueSec(util::nowSec());
      std::unique_lock lk(g_autoLocalMu);
      g_autoLocalWake = false;
      if (due < 0) {
        g_autoLocalCv.wait(lk, [] { return agent::stopping.load() || g_autoLocalWake; });
      } else {
        int64_t waitSec = std::max<int64_t>(1, due - util::nowSec());
        g_autoLocalCv.wait_for(lk, std::chrono::seconds(waitSec),
                               [] { return agent::stopping.load() || g_autoLocalWake; });
      }
    }
  }).detach();
}

} // namespace panel::dns