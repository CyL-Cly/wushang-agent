#include "api.hpp"
#include "auth.hpp"
#include "core/audit.hpp"
#include "dns/automation.hpp"
#include "dns/records.hpp"
#include "monitor.hpp"
#include "sites/baota.hpp"
#include "sites/model.hpp"
#include "sites/proxy.hpp"
#include "sites/render.hpp"
#include "sites/settings.hpp"
#include "sites/waf.hpp"
#include "sites/web.hpp"
#include "ssl/cert.hpp"
#include "webserver/manager.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <curl/curl.h>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

// Site routes. The data model, rendering, proxy rules and settings live in
// src/panel/sites; this file only wires HTTP handlers onto them and keeps the
// helper functions declared in api.hpp for certificate deployment.

namespace panel {
using namespace sites;

namespace {

// ------------------------- web server handlers -------------------------

Response webInfo(Request &req) {
  (void)req;
  auto ws = detectWebServer();
  Json j = Json::object();
  j["installed"] = ws.installed;
  j["id"] = ws.id;
  j["display"] = ws.display;
  j["prefix"] = ws.prefix;
  j["bin"] = ws.bin;
  j["config_path"] = ws.confPath;
  j["sites_dir"] = ws.sitesDir;
  j["version"] = webVersion(ws);
  int64_t pid = webPid(ws);
  j["pid"] = pid;
  j["running"] = pid > 0;
  j["openresty_installed"] = makeWebServer("openresty").installed;
  j["nginx_installed"] = makeWebServer("nginx").installed;
  j["log_dir"] = ws.logDir;
  return Response::ok(j);
}

// Resolves the web server a request refers to. An explicit `id` (query string
// or JSON body) selects one of the two servers; without it the currently
// active one is used.
WebServer pickWebServer(Request &req) {
  std::string id = util::trim(req.queryParam("id"));
  if (id.empty() && req.method != "GET") {
    auto body = req.json();
    if (body.isObject()) id = util::trim(body.at("id").str());
  }
  if (id.empty()) return detectWebServer();
  check(webserver::validId(id), "id 只能是 openresty 或 nginx");
  return makeWebServer(id);
}

Response webAction(Request &req) {
  auto body = req.json();
  auto ws = pickWebServer(req);
  check(ws.installed, "尚未安装 OpenResty 或 Nginx，请先到软件管理编译安装");
  std::string action = body.at("action").str();
  Json data = Json::object();
  if (action == "test") {
    data["output"] = testWeb(ws);
    return Response::ok(data);
  }
  check(action == "start" || action == "stop" || action == "reload" || action == "restart", "未知操作");
  std::string out;
  controlWebServer(ws, action, out);
  data["output"] = out;
  data["running"] = webPid(ws) > 0;
  return Response::ok(data);
}

Response webConfigGet(Request &req) {
  auto ws = pickWebServer(req);
  check(ws.installed, "尚未安装 Web 服务器");
  std::string content;
  util::readFile(ws.confPath, content, 4 << 20);
  Json j = Json::object();
  j["path"] = ws.confPath;
  j["content"] = content;
  return Response::ok(j);
}

Response webConfigSet(Request &req) {
  auto body = req.json();
  auto ws = pickWebServer(req);
  check(ws.installed, "尚未安装 Web 服务器");
  std::string content = body.at("content").str();
  check(!content.empty(), "配置不能为空");
  std::string previous;
  util::readFile(ws.confPath, previous, 4 << 20);
  util::mkdirp(ws.logDir);
  util::writeFileAtomic(ws.confPath + ".bak", previous, 0644);
  util::writeFileAtomic(ws.confPath, content, 0644);
  std::string out;
  if (!testWebOk(ws, out)) {
    util::writeFileAtomic(ws.confPath, previous, 0644);
    fail("配置测试失败，已恢复原配置：\n" + out);
  }
  if (webPid(ws)) reloadWeb(ws, false);
  webserver::recordHistory("main", ws.id, content, "save");
  Json j = Json::object();
  j["output"] = out;
  return Response::ok(j);
}

// ------------------------- site handlers -------------------------

Response sitesList(Request &req) {
  (void)req;
  auto ws = detectWebServer();
  Json arr = Json::array();
  std::set<std::string> managedNames;
  for (const auto &s : listSites()) {
    managedNames.insert(util::lower(s.name));
    Json j = siteJson(s);
    j["config_exists"] = util::exists(siteFile(ws, s.name));
    arr.push(j);
  }
  for (auto &s : baotaSites(managedNames)) arr.push(baotaSiteJson(std::move(s)));
  return Response::ok(arr);
}

Response siteTakeover(Request &req) {
  check(auth::isAdmin(req), "仅管理员可接管站点", 403);
  auto body = req.json();
  check(body.at("confirm").asBool() && body.at("id").isInt() && body.at("id").asInt() < 0 &&
            !body.at("name").str().empty(), "请确认要接管的宝塔站点");
  auto id = body.at("id").asInt();
  auto target = "baota:" + std::to_string(id);
  std::lock_guard lock(siteEditLock());
  try {
    auto result = takeOverBaota(id, body.at("name").str(), detectWebServer(), req.user);
    invalidateSiteCountsCache();
    auditLog("site.takeover", target, "ok", result.at("name").str(), &req);
    return Response::ok(result);
  } catch (const std::exception &e) {
    auditLog("site.takeover", target, "error", e.what(), &req);
    throw;
  }
}

Response siteDnsIp(Request &req) {
  const auto source = req.json().at("source").str();
  check(source == "public4" || source == "public6", "请选择本机公网 IPv4 或 IPv6");
  std::string err;
  auto ip = dns::detectAddress(source, "", source == "public6" ? "AAAA" : "A", err);
  check(!ip.empty(), err, 502);
  Json result = Json::object();
  result["ip"] = ip;
  return Response::ok(result);
}

// ------------------------- live site selftest -------------------------
//
// Creates a real static site together with its DNS record, verifies it is
// served locally and (when possible) from the public network, then removes the
// temporary resources unless the operator asked to keep them. Every step is
// reported individually so a failure points at the exact stage.

namespace {

constexpr const char *kSelftestMarker = "建站实测成功";

size_t selftestWriteCb(char *ptr, size_t size, size_t nmemb, void *userdata) {
  auto *out = static_cast<std::string *>(userdata);
  const size_t n = size * nmemb;
  const size_t room = out->size() < 65536 ? 65536 - out->size() : 0;
  if (room > 0) out->append(ptr, std::min(n, room));
  return n;
}

bool selftestHttpGet(const std::string &url, const std::string &accept, std::string &body, std::string &err,
                     int timeoutSec) {
  CURL *c = curl_easy_init();
  if (!c) {
    err = "初始化 HTTP 客户端失败";
    return false;
  }
  struct curl_slist *headers = nullptr;
  if (!accept.empty()) headers = curl_slist_append(headers, ("Accept: " + accept).c_str());
  curl_easy_setopt(c, CURLOPT_URL, url.c_str());
  curl_easy_setopt(c, CURLOPT_HTTPHEADER, headers);
  curl_easy_setopt(c, CURLOPT_PROXY, "");
  curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, long(std::min(timeoutSec, 4)));
  curl_easy_setopt(c, CURLOPT_TIMEOUT, long(timeoutSec));
  curl_easy_setopt(c, CURLOPT_USERAGENT, "WushangPanel-SiteSelfTest/1.0");
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, selftestWriteCb);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &body);
  CURLcode rc = curl_easy_perform(c);
  long status = 0;
  curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
  curl_easy_cleanup(c);
  if (headers) curl_slist_free_all(headers);
  if (rc != CURLE_OK) {
    err = curl_easy_strerror(rc);
    return false;
  }
  if (status < 200 || status >= 300) {
    err = "HTTP " + std::to_string(status);
    return false;
  }
  return true;
}

struct DohAnswer {
  bool answered = false;
  std::vector<std::string> values;
  std::string error;
};

// Asks public DNS-over-HTTPS resolvers what `host` currently resolves to.
// Cloudflare is tried first and Google is the fallback.
DohAnswer selftestResolvePublic(const std::string &host, const std::string &type) {
  DohAnswer out;
  const int qtype = type == "AAAA" ? 28 : 1;
  const std::vector<std::pair<std::string, std::string>> endpoints = {
      {"https://cloudflare-dns.com/dns-query?name=" + util::urlEncode(host) + "&type=" + std::to_string(qtype),
       "application/dns-json"},
      {"https://dns.google/resolve?name=" + util::urlEncode(host) + "&type=" + std::to_string(qtype),
       "application/json"},
  };
  std::string lastErr = "未知错误";
  for (const auto &[url, accept] : endpoints) {
    std::string body, err;
    if (!selftestHttpGet(url, accept, body, err, 6)) {
      lastErr = err;
      continue;
    }
    Json j = Json::parseOr(body, Json::object());
    if (!j.isObject()) {
      lastErr = "响应格式无效";
      continue;
    }
    for (const auto &a : j.at("Answer").arr()) {
      if (int(a.at("type").asInt(0)) != qtype) continue;
      const std::string v = util::trim(a.at("data").str());
      if (!v.empty()) out.values.push_back(v);
    }
    if (!out.values.empty()) {
      out.answered = true;
      return out;
    }
    const int status = int(j.at("Status").asInt(0));
    out.error = status == 3 ? "NXDOMAIN（域名不存在）"
                            : (status != 0 ? "DNS 状态码 " + std::to_string(status) : "尚无解析答案");
    return out;
  }
  out.error = "公共 DNS 查询失败：" + lastErr;
  return out;
}

bool selftestIsIp(const std::string &value, bool &v6) {
  in_addr v4{};
  in6_addr v6addr{};
  if (inet_pton(AF_INET, value.c_str(), &v4) == 1) {
    v6 = false;
    return true;
  }
  if (inet_pton(AF_INET6, value.c_str(), &v6addr) == 1) {
    v6 = true;
    return true;
  }
  return false;
}

} // namespace

Response sitesSelftest(Request &req) {
  auto body = req.json();
  const int64_t started = util::nowMs();
  Json steps = Json::array();
  Json data = Json::object();
  const bool keep = body.at("keep").asBool(false);
  const bool verifyPublic = body.contains("verify_public") ? body.at("verify_public").asBool(true) : true;
  int waitSec = int(body.at("wait_seconds").asInt(20));
  if (waitSec < 0) waitSec = 0;
  if (waitSec > 60) waitSec = 60;
  data["domain"] = "";
  data["ip"] = "";
  data["record_type"] = "";
  data["keep"] = keep;
  data["kept"] = false;
  data["url"] = "";
  data["site_id"] = 0;
  data["site_name"] = "";
  data["duration_ms"] = 0;
  data["steps"] = steps;

  auto addStep = [&](const std::string &id, const std::string &title, bool ok, const std::string &detail,
                     int64_t begin) {
    Json st = Json::object();
    st["id"] = id;
    st["title"] = title;
    st["ok"] = ok;
    st["detail"] = detail;
    st["duration_ms"] = static_cast<int64_t>(util::nowMs() - begin);
    steps.push(st);
  };
  auto finish = [&]() -> Response {
    bool allOk = true;
    for (const auto &s : steps.arr())
      if (!s.at("ok").asBool()) allOk = false;
    data["ok"] = allOk;
    data["steps"] = steps;
    data["duration_ms"] = static_cast<int64_t>(util::nowMs() - started);
    return Response::ok(data);
  };

  // 1. Target domain and the managed DNS zone that hosts it.
  int64_t t0 = util::nowMs();
  std::string domain = util::lower(util::trim(body.at("domain").str()));
  while (!domain.empty() && domain.back() == '.') domain.pop_back();
  dns::ZoneRef zone;
  std::string err;
  if (domain.empty()) {
    std::string zoneRow;
    if (body.contains("zone_id")) {
      const Json &zv = body.at("zone_id");
      zoneRow = zv.isNumber() ? std::to_string(zv.asInt()) : util::trim(zv.str());
    }
    if (zoneRow.empty()) {
      auto rows = db().query("SELECT id FROM dns_zones WHERE lost=0 AND authoritative=1 AND domain<>'' ORDER BY id LIMIT 1");
      if (rows.empty()) {
        addStep("domain", "域名与托管区域", false,
                "没有可用的托管域名，请先在「域名管理」添加 DNS 账号并同步", t0);
        return finish();
      }
      zoneRow = rows[0].get("id");
    }
    if (!dns::loadZone(zoneRow, zone, err)) {
      addStep("domain", "域名与托管区域", false, "托管域名不可用：" + err, t0);
      return finish();
    }
    std::string prefix = util::lower(util::trim(body.at("prefix").str()));
    if (prefix.empty()) prefix = "wstest-" + util::lower(util::randomHex(3));
    bool prefixOk = !prefix.empty() && prefix.size() <= 50 && prefix.front() != '-' && prefix.back() != '-';
    for (char c : prefix)
      if (!(std::isalnum((unsigned char)c) || c == '-')) prefixOk = false;
    if (!prefixOk) {
      addStep("domain", "域名与托管区域", false, "子域名前缀只能包含字母、数字和连字符，长度不超过 50", t0);
      return finish();
    }
    domain = prefix + "." + zone.domain;
  } else {
    bool valid = !domain.empty() && domain.size() <= 253 && domain.find("..") == std::string::npos &&
                 domain.find('*') == std::string::npos && domain.find('/') == std::string::npos &&
                 domain.find(':') == std::string::npos && domain.find('.') != std::string::npos;
    for (char c : domain)
      if (!(std::isalnum((unsigned char)c) || c == '.' || c == '-' || c == '_')) valid = false;
    if (!valid) {
      addStep("domain", "域名与托管区域", false, "域名格式无效，请填写不含端口和通配符的主机名，如 test.example.com", t0);
      return finish();
    }
    if (!dns::findZoneForHost(domain, zone, err)) {
      addStep("domain", "域名与托管区域", false, err, t0);
      return finish();
    }
  }
  data["domain"] = domain;
  addStep("domain", "域名与托管区域", true, domain + " 属于托管域名 " + zone.domain + "（" + zone.provider + "）", t0);

  // 2. Web server present and running.
  t0 = util::nowMs();
  auto ws = detectWebServer();
  if (!ws.installed) {
    addStep("web", "Web 服务器", false, "尚未安装 OpenResty 或 Nginx，请先到软件商店安装", t0);
    return finish();
  }
  bool startedNow = false;
  try {
    if (webPid(ws) == 0) {
      reloadWeb(ws, true);
      startedNow = true;
    }
  } catch (const std::exception &e) {
    addStep("web", "Web 服务器", false, std::string("Web 服务器启动/检查失败：") + e.what(), t0);
    return finish();
  }
  if (webPid(ws) == 0) {
    addStep("web", "Web 服务器", false, ws.display + " 启动后仍未运行", t0);
    return finish();
  }
  addStep("web", "Web 服务器", true,
          ws.display + " 运行中（PID " + std::to_string(webPid(ws)) + (startedNow ? "，已自动启动" : "") + "）", t0);

  // 3. Target address + DNS record.
  t0 = util::nowMs();
  std::string ip = util::trim(body.at("ip").str());
  bool v6 = false;
  if (ip.empty()) {
    std::string detectErr;
    ip = dns::detectAddress("public4", "", "A", detectErr);
    if (ip.empty()) {
      addStep("dns", "创建 DNS 解析", false, "未填写目标 IP，且自动探测本机公网 IPv4 失败：" + detectErr, t0);
      return finish();
    }
  }
  if (!selftestIsIp(ip, v6)) {
    addStep("dns", "创建 DNS 解析", false, "目标 IP 格式无效：" + ip, t0);
    return finish();
  }
  const std::string recordType = v6 ? "AAAA" : "A";
  data["ip"] = ip;
  data["record_type"] = recordType;

  dns::Record rec;
  rec.type = recordType;
  rec.name = domain;
  rec.value = ip;
  rec.ttl = 60;
  rec.proxied = 0; // DNS only: verification must hit the origin server directly.
  std::vector<dns::Record> existing;
  if (!dns::refreshRecords(zone, existing, err)) {
    addStep("dns", "创建 DNS 解析", false, "读取现有 DNS 记录失败：" + err, t0);
    return finish();
  }
  auto conflicts = dns::detectConflicts(existing, rec, "");
  if (!conflicts.empty()) {
    addStep("dns", "创建 DNS 解析", false, conflicts[0].detail, t0);
    return finish();
  }
  bool recordCreated = false;
  if (!dns::createRecord(zone, rec, req.user, err)) {
    addStep("dns", "创建 DNS 解析", false, "创建 " + recordType + " 记录失败：" + err, t0);
    return finish();
  }
  recordCreated = true;
  addStep("dns", "创建 DNS 解析", true, "已创建 " + recordType + " 记录 " + domain + " → " + ip + "（TTL 60，未开启代理）", t0);

  // 4. Create the static site (same model as POST /api/sites).
  t0 = util::nowMs();
  int64_t siteId = 0;
  std::string siteName;
  try {
    std::lock_guard lock(siteEditLock());
    Site s;
    s.type = "static";
    s.enabled = 1;
    s.created = util::nowSec();
    s.settings = defaultSettings();
    Json siteBody = Json::object();
    Json doms = Json::array();
    doms.push(domain);
    siteBody["domains"] = doms;
    siteBody["type"] = "static";
    siteBody["remark"] = "建站实测（自动创建）";
    s.domains = parseDomains(siteBody);
    s.name = util::sanitizeName(domain);
    if (!db().query("SELECT id FROM sites WHERE name=?", {s.name}).empty())
      s.name = util::sanitizeName(domain + "-" + util::randomHex(2));
    fillFromBody(s, siteBody);
    util::mkdirp(s.root);
    const std::string html =
        "<!doctype html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>建站实测 · " + domain +
        "</title></head><body style=\"font-family:sans-serif;text-align:center;padding:80px\">"
        "<h1>" + kSelftestMarker + "</h1><p>" + domain + " → " + ip +
        "</p><p>由 Wushang Panel 建站实测自动创建，可随时删除。</p></body></html>\n";
    check(util::writeFileAtomic(s.root + "/index.html", html, 0644), "无法写入站点首页文件");
    insertSite(s);
    siteId = s.id;
    siteName = s.name;
    try {
      applySite(s, ws);
    } catch (...) {
      // applySite already rolled the config file back; drop the database row too.
      deleteSite(s.id);
      siteId = 0;
      throw;
    }
    recordSiteHistory(ws, s, "create", req.user);
  } catch (const std::exception &e) {
    addStep("site", "创建站点", false, std::string("创建站点失败：") + e.what(), t0);
  }
  if (siteId == 0) {
    if (!steps.arr().empty() && steps.arr().back().at("id").str() == "site") return finish(); // step already recorded
    addStep("site", "创建站点", false, "创建站点失败", t0);
    return finish();
  }
  data["site_id"] = siteId;
  data["site_name"] = siteName;
  addStep("site", "创建站点", true, "已创建静态站点 " + siteName + "（目录 " + std::string(kWebRoot) + "/" + siteName + "，配置已测试并重载）", t0);

  bool siteOk = true;
  // 5. Local HTTP check: connect to loopback with the site's Host header.
  t0 = util::nowMs();
  auto local = dns::probeTarget("http", "127.0.0.1", 80, domain, "/", "200", kSelftestMarker, 6);
  if (local.ok) {
    addStep("http_local", "本机 HTTP 校验", true,
            "127.0.0.1:80（Host: " + domain + "）返回 200，页面包含「" + kSelftestMarker + "」（" +
                std::to_string(local.latencyMs) + " ms）",
            t0);
  } else {
    siteOk = false;
    addStep("http_local", "本机 HTTP 校验", false,
            "本机访问失败：" + local.error + (local.statusCode ? "（HTTP " + std::to_string(local.statusCode) + "）" : ""),
            t0);
  }

  // 6. Public DNS answer (DoH) and public HTTP reachability.
  if (verifyPublic && siteOk) {
    t0 = util::nowMs();
    bool resolved = false;
    DohAnswer last;
    const int64_t deadline = util::nowMs() + static_cast<int64_t>(waitSec) * 1000;
    while (true) {
      last = selftestResolvePublic(domain, recordType);
      if (last.answered && std::find(last.values.begin(), last.values.end(), ip) != last.values.end()) {
        resolved = true;
        break;
      }
      if (util::nowMs() >= deadline) break;
      std::this_thread::sleep_for(std::chrono::milliseconds(1000));
    }
    if (resolved) {
      addStep("dns_public", "公网 DNS 校验", true,
              "公共 DNS（DoH）已解析到 " + ip + "（" + std::to_string(util::nowMs() - t0) + " ms）", t0);
    } else {
      std::string got = last.values.empty() ? (last.error.empty() ? "无解析结果" : last.error) : util::join(last.values, ", ");
      addStep("dns_public", "公网 DNS 校验", false,
              "等待 " + std::to_string(waitSec) + " 秒后公共 DNS 仍未解析到 " + ip + "（当前：" + got +
                  "；权威记录已创建，稍后会自动生效）",
              t0);
    }
    if (resolved) {
      t0 = util::nowMs();
      auto pub = dns::probeTarget("http", ip, 80, domain, "/", "200", kSelftestMarker, 8);
      if (pub.ok) {
        addStep("http_public", "公网 HTTP 校验", true,
                "通过公网 " + ip + ":80 访问 http://" + domain + "/ 返回 200，页面包含「" + kSelftestMarker + "」（" +
                    std::to_string(pub.latencyMs) + " ms）",
                t0);
      } else {
        addStep("http_public", "公网 HTTP 校验", false,
                "公网访问失败：" + pub.error + (pub.statusCode ? "（HTTP " + std::to_string(pub.statusCode) + "）" : "") +
                    "。请检查服务器安全组/防火墙是否放行 80 端口",
                t0);
      }
    }
  }

  data["url"] = "http://" + domain + "/";
  if (keep) {
    data["kept"] = true;
    invalidateSiteCountsCache();
    addStep("keep", "保留测试资源", true, "已保留站点与 DNS 记录：" + data["url"].str(), util::nowMs());
    auditLog("site.selftest", "site:" + std::to_string(siteId), "ok", domain + " 建站实测（保留）", &req);
    return finish();
  }

  // 7. Remove the temporary site and DNS record.
  t0 = util::nowMs();
  std::vector<std::string> cleanErrors;
  try {
    std::lock_guard lock(siteEditLock());
    auto s = loadSite(std::to_string(siteId));
    ::unlink(siteFile(ws, s.name).c_str());
    ::unlink(htpasswdFile(ws, s.name).c_str());
    deleteSite(s.id);
    invalidateSiteCountsCache();
    util::execArgs({"rm", "-rf", certsDir() + "/" + s.name}, 10);
    reloadWeb(ws);
    data["site_id"] = 0;
    data["site_name"] = "";
  } catch (const std::exception &e) {
    cleanErrors.push_back(std::string("删除站点失败：") + e.what());
  }
  if (recordCreated) {
    try {
      std::vector<dns::Record> live;
      std::string derr;
      if (!dns::refreshRecords(zone, live, derr)) {
        cleanErrors.push_back("刷新 DNS 记录失败：" + derr);
      } else {
        bool removed = false;
        for (const auto &r : live) {
          if (r.name == domain && r.type == recordType && r.value == ip) {
            if (dns::deleteRecord(zone, r.id, ip, req.user, derr)) removed = true;
            else cleanErrors.push_back("删除 DNS 记录失败：" + derr);
            break;
          }
        }
        if (!removed && cleanErrors.empty()) cleanErrors.push_back("未找到刚创建的 DNS 记录，无法删除");
      }
    } catch (const std::exception &e) {
      cleanErrors.push_back(std::string("删除 DNS 记录异常：") + e.what());
    }
  }
  if (cleanErrors.empty()) {
    addStep("cleanup", "清理测试资源", true, "已删除测试站点与 DNS 记录（" + domain + "）", t0);
  } else {
    addStep("cleanup", "清理测试资源", false, "部分测试资源未清理：" + util::join(cleanErrors, "；"), t0);
  }
  auditLog("site.selftest", "domain:" + domain, cleanErrors.empty() && steps.arr().back().at("ok").asBool() ? "ok" : "warn",
           "建站实测：" + domain, &req);
  data["url"] = "";
  return finish();
}

// Serialize site edits across the read/modify/reload sequence. Do not hold
// the panel-wide SQLite lock while invoking nginx.
std::mutex siteEditMutex;

void checkDomainConflicts(const Site &s, const Json &previous = Json::array()) {
  // All hosts in a generated server block share its listeners, including 80.
  std::set<std::string> hosts;
  auto hostOf = [](const Json &d) {
    std::string host, port;
    splitDomain(d.str(), host, port);
    return util::lower(host);
  };
  for (const auto &d : previous.arr()) hosts.insert(hostOf(d));
  for (const auto &d : s.domains.arr()) {
    auto host = hostOf(d);
    if (!hosts.insert(host).second) continue;
    auto rows = db().query("SELECT s.name FROM site_domains d JOIN sites s ON s.id=d.site_id "
                           "WHERE d.site_id<>? AND d.host=? COLLATE NOCASE LIMIT 1",
                           {std::to_string(s.id), host});
    if (!rows.empty()) fail("域名 " + host + " 已被站点 " + rows[0].get("name") + " 绑定", 409);
  }
}

Response sitesCreate(Request &req) {
  std::unique_lock lock(siteEditLock());
  auto body = req.json();
  auto ws = detectWebServer();
  check(ws.installed, "请先在软件管理中编译安装 OpenResty 或 Nginx");
  Site s;
  s.type = "static";
  s.enabled = 1;
  s.created = util::nowSec();
  s.settings = defaultSettings();
  s.domains = parseDomains(body);
  std::string name = util::trim(body.at("name").str());
  if (name.empty()) {
    std::string host, port;
    splitDomain(s.domains.arr()[0].str(), host, port);
    if (host.rfind("*.", 0) == 0) host = host.substr(2);
    name = util::sanitizeName(host);
  } else {
    name = util::sanitizeName(name);
  }
  check(!name.empty(), "站点名称无效");
  s.name = name;
  if (!db().query("SELECT id FROM sites WHERE name=?", {name}).empty()) fail("站点名称已存在");
  fillFromBody(s, body);
  checkDomainConflicts(s);
  util::mkdirp(s.root);
  if (s.type == "static" && !util::exists(s.root + "/index.html")) {
    util::writeFileAtomic(s.root + "/index.html",
                          "<!doctype html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>" + name +
                              "</title></head><body style=\"font-family:sans-serif;text-align:center;padding:80px\">"
                              "<h1>" +
                              name +
                              "</h1><p>站点创建成功，请将网站文件上传到 " + s.root + "</p></body></html>\n",
                          0644);
  }
  insertSite(s);
  try {
    applySite(s, ws);
  } catch (...) {
    deleteSite(s.id);
    throw;
  }
  invalidateSiteCountsCache();
  recordSiteHistory(ws, s, "create", req.user);
  lock.unlock();
  Json j = siteJson(s);
  // Optional DNS linkage: create A / AAAA records for every site domain that
  // belongs to an authoritative hosted zone.
  if (body.at("create_dns").asBool()) {
    std::string ip = util::trim(body.at("dns_ip").str());
    if (ip.empty()) ip = getSetting("server_ip");
    std::set<std::string> hosts;
    for (auto &d : s.domains.arr()) {
      std::string host, port;
      splitDomain(d.str(), host, port);
      if (!host.empty() && host.back() == '.')
        host.pop_back();
      hosts.insert(host);
    }
    auto dnsInfo = dns::createSiteRecords(hosts, ip, req.user);
    auto errors = dnsInfo.at("errors").size();
    auditLog("dns.site-records", "site:" + std::to_string(s.id), errors == 0 ? "ok" : "warn",
             "创建 " + std::to_string(dnsInfo.at("created").size()) + " 条解析记录，失败 " + std::to_string(errors), &req);
    j["dns"] = dnsInfo;
  }
  return Response::ok(j);
}

Response sitesDetail(Request &req) {
  auto s = loadSite(req.param("id"));
  auto ws = detectWebServer();
  Json j = siteJson(s);
  std::string conf;
  if (util::readFile(siteFile(ws, s.name), conf, 2 << 20)) j["config"] = conf;
  j["config_exists"] = util::exists(siteFile(ws, s.name));
  return Response::ok(j);
}

void prepareDomainChange(Site &s, const Json &previous, const WebServer &ws) {
  if (s.domains.dump() == previous.dump()) return;
  checkDomainConflicts(s, previous);
  if (!s.ssl) {
    for (const auto &d : s.domains.arr())
      if (util::endsWith(d.str(), ":443") &&
          std::none_of(previous.arr().begin(), previous.arr().end(),
                       [&](const Json &old) { return old.str() == d.str(); }))
        fail("请先为站点启用 HTTPS，再使用 443 端口");
  }
  if (!s.customConfig) return;
  // Prefer the active file: it may have been edited outside the panel.
  const auto path = siteFile(ws, s.name);
  if (s.enabled && util::exists(path)) {
    check(util::readFile(path, s.customConf, (2 << 20) + 1) && s.customConf.size() <= (2 << 20),
          "无法完整读取站点配置，请检查文件和大小");
  }
  s.customConf = syncCustomConfDomains(s.customConf, previous, s.domains);
  check(s.customConf.size() <= (2 << 20), "站点配置过大");
}

std::string domainField(const Json &body, const std::string &key) {
  auto value = util::trim(body.at(key).str());
  check(!value.empty(), "域名不能为空");
  const auto &port = body.at("port");
  if (!port.isNull() && key != "old_domain") {
    check(value.find(':') == std::string::npos && (port.isInt() || port.isString()), "请填写有效的端口");
    value += ":" + (port.isInt() ? std::to_string(port.asInt()) : util::trim(port.str()));
  }
  return normalizeDomain(value);
}

enum class DomainAction { Add, Update, Delete };

Response changeSiteDomains(Request &req, DomainAction action) {
  std::lock_guard lock(siteEditLock());
  auto s = loadSite(req.param("id"));
  auto body = req.json();
  const auto previous = s.domains;
  auto &domains = s.domains.arr();
  std::set<std::string> bound;
  for (const auto &d : domains) bound.insert(normalizeDomain(d.str()));
  std::string operation, detail;
  if (action == DomainAction::Add) {
    auto incoming = body.contains("domains") ? parseDomains(body) : Json::array({domainField(body, "domain")});
    for (const auto &d : incoming.arr()) {
      check(!bound.count(d.str()), "域名已存在：" + d.str(), 409);
      s.domains.push(d);
    }
    operation = "site.domains.add";
    detail = incoming.dump();
  } else {
    bool remove = action == DomainAction::Delete;
    auto old = domainField(body, remove ? "domain" : "old_domain");
    auto it = std::find_if(domains.begin(), domains.end(), [&](const Json &d) {
      return normalizeDomain(d.str()) == old;
    });
    check(it != domains.end(), "原域名不存在，请刷新站点", 404);
    if (remove) {
      check(domains.size() > 1, "站点至少需要保留一个域名");
      domains.erase(it);
      operation = "site.domains.delete";
      detail = old;
    } else {
      auto next = domainField(body, "new_domain");
      if (next == old) return Response::ok(siteJson(s));
      check(!bound.count(next), "域名已存在：" + next, 409);
      *it = next;
      operation = "site.domains.update";
      detail = old + " -> " + next;
    }
  }

  auto ws = detectWebServer();
  const auto oldConf = s.customConf;
  prepareDomainChange(s, previous, ws);
  // Domain edits must not rewrite proxy rules, auth settings or the site name.
  auto persist = [&] {
    db().transaction([&] {
      db().insert("UPDATE sites SET domains=?,custom_conf=? WHERE id=?",
                  {s.domains.dump(), s.customConf, std::to_string(s.id)});
      syncSiteDomains(s);
    });
  };
  persist();
  if (s.enabled) {
    try {
      applySite(s, ws);
    } catch (...) {
      s.domains = previous;
      s.customConf = oldConf;
      persist();
      throw;
    }
    recordSiteHistory(ws, s, "domains", req.user);
  } else {
    recordSiteVersion(s, s.customConf, "domains", req.user);
  }
  invalidateSiteCountsCache();
  auditLog(operation, s.name, "ok", detail, &req);
  return Response::ok(siteJson(s));
}

Response sitesUpdate(Request &req) {
  std::lock_guard lock(siteEditLock());
  auto s = loadSite(req.param("id"));
  Site before = s;
  auto body = req.json();
  auto ws = detectWebServer();
  fillFromBody(s, body);
  if (body.contains("domains")) prepareDomainChange(s, before.domains, ws);
  if (body.contains("name")) {
    std::string newName = util::sanitizeName(util::trim(body.at("name").str()));
    if (newName != s.name) {
      if (!db().query("SELECT id FROM sites WHERE name=? AND id<>?", {newName, std::to_string(s.id)}).empty())
        fail("站点名称已存在");
      auto old = siteFile(ws, s.name);
      if (util::exists(old)) ::rename(old.c_str(), siteFile(ws, newName).c_str());
      // The new password file is written by applySite(); drop the stale one.
      ::unlink(htpasswdFile(ws, s.name).c_str());
      if (util::isDir(certsDir() + "/" + s.name)) {
        util::execArgs({"mv", certsDir() + "/" + s.name, certsDir() + "/" + newName}, 10);
      }
      s.name = newName;
    }
  }
  updateSite(s);
  try {
    applySite(s, ws);
  } catch (...) {
    updateSite(before);
    throw;
  }
  invalidateSiteCountsCache();
  recordSiteHistory(ws, s, "update", req.user);
  return Response::ok(siteJson(s));
}

Response sitesAction(Request &req) {
  std::lock_guard lock(siteEditLock());
  auto s = loadSite(req.param("id"));
  auto body = req.json();
  auto ws = detectWebServer();
  std::string action = body.at("action").str();
  Json data = Json::object();
  if (action == "enable") {
    s.enabled = 1;
    db().insert("UPDATE sites SET enabled=1 WHERE id=?", {std::to_string(s.id)});
    applySite(s, ws);
    invalidateSiteCountsCache();
  } else if (action == "disable") {
    s.enabled = 0;
    db().insert("UPDATE sites SET enabled=0 WHERE id=?", {std::to_string(s.id)});
    applySite(s, ws);
    invalidateSiteCountsCache();
  } else if (action == "reload") {
    reloadWeb(ws);
  } else if (action == "clear_log") {
    std::ofstream a(std::string(kWebLogs) + "/" + s.name + ".log", std::ios::trunc);
    std::ofstream e(std::string(kWebLogs) + "/" + s.name + ".error.log", std::ios::trunc);
  } else if (action == "delete") {
    ::unlink(siteFile(ws, s.name).c_str());
    ::unlink(htpasswdFile(ws, s.name).c_str());
    db().transaction([&] {
      // The optional FRPS schema is created lazily on first use.
      if (!db().query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='frps_links'").empty())
        db().insert("DELETE FROM frps_links WHERE site_id=?", {std::to_string(s.id)});
      deleteSite(s.id);
    });
    invalidateSiteCountsCache();
    util::execArgs({"rm", "-rf", certsDir() + "/" + s.name}, 10);
    reloadWeb(ws);
    data["deleted"] = true;
  } else {
    fail("未知操作");
  }
  data["ok"] = true;
  return Response::ok(data);
}

Response sitesConfigGet(Request &req) {
  auto s = loadSite(req.param("id"));
  auto ws = detectWebServer();
  std::string conf;
  util::readFile(siteFile(ws, s.name), conf, 2 << 20);
  Json j = Json::object();
  j["path"] = siteFile(ws, s.name);
  j["content"] = conf;
  j["custom"] = s.customConfig == 1;
  return Response::ok(j);
}

Response sitesConfigSet(Request &req) {
  std::lock_guard lock(siteEditLock());
  auto s = loadSite(req.param("id"));
  auto ws = detectWebServer();
  auto body = req.json();
  bool reset = body.contains("reset") && body.at("reset").asBool(false);
  std::string content = body.contains("content") ? body.at("content").str() : "";
  if (!reset) check(!content.empty(), "配置不能为空");
  int oldCustom = s.customConfig;
  std::string oldConf = s.customConf;
  if (reset) {
    s.customConfig = 0;
    s.customConf.clear();
  } else {
    s.customConfig = 1;
    s.customConf = content;
  }
  db().insert("UPDATE sites SET custom_config=?,custom_conf=? WHERE id=?",
              {std::to_string(s.customConfig), s.customConf, std::to_string(s.id)});
  try {
    applySite(s, ws);
  } catch (...) {
    // applySite rolled the configuration file back; keep the database in sync.
    s.customConfig = oldCustom;
    s.customConf = oldConf;
    db().insert("UPDATE sites SET custom_config=?,custom_conf=? WHERE id=?",
                {std::to_string(oldCustom), oldConf, std::to_string(s.id)});
    throw;
  }
  recordSiteHistory(ws, s, "save", req.user);
  Json j = Json::object();
  j["saved"] = true;
  return Response::ok(j);
}

Response sitesSettingsGet(Request &req) {
  auto s = loadSite(req.param("id"));
  auto ws = detectWebServer();
  WebCaps caps = detectWebCaps(ws);
  Json c = Json::object();
  c["gzip"] = caps.gzip;
  c["brotli"] = caps.brotli;
  c["http2_directive"] = caps.http2Directive;
  c["http3"] = caps.http3;
  c["auth_basic"] = caps.authBasic;
  c["access"] = caps.access;
  c["referer"] = caps.referer;
  c["limit_req"] = caps.limitReq;
  Json j = Json::object();
  j["settings"] = publicSettings(s.settings);
  j["default_site"] = s.defaultSite == 1;
  j["expires_at"] = s.expiresAt;
  j["expired"] = s.expiresAt > 0 && s.expiresAt <= util::nowSec();
  // Lets the UI grey out options this build cannot render.
  j["capabilities"] = c;
  return Response::ok(j);
}

Response sitesSettingsSet(Request &req) {
  std::lock_guard lock(siteEditLock());
  auto s = loadSite(req.param("id"));
  auto ws = detectWebServer();
  auto body = req.json();
  Site before = s;
  fillFromBody(s, body);
  updateSite(s);
  try {
    applySite(s, ws);
  } catch (...) {
    // Keep the persisted model consistent with the configuration file applySite restored.
    updateSite(before);
    throw;
  }
  recordSiteHistory(ws, s, "settings", req.user);
  return Response::ok(siteJson(s));
}

Response sitesProxyRulesGet(Request &req) {
  auto s = loadSite(req.param("id"));
  Json j = Json::object();
  j["rules"] = proxyRulesJson(s.proxyRules);
  j["proxy_target"] = s.proxyTarget;
  return Response::ok(j);
}

Response sitesProxyRulesSet(Request &req) {
  std::lock_guard lock(siteEditLock());
  auto s = loadSite(req.param("id"));
  auto ws = detectWebServer();
  auto body = req.json();
  const Json &arr = body.isArray() ? body : body.at("rules");
  check(arr.isArray(), "请提供代理规则数组");
  s.proxyRules = parseProxyRules(arr);
  s.rewrite = legacyRewriteFromRules(s.proxyRules);
  updateSite(s);
  applySite(s, ws);
  recordSiteHistory(ws, s, "proxy", req.user);
  return Response::ok(siteJson(s));
}

Response sitesVersionsList(Request &req) {
  auto s = loadSite(req.param("id"));
  Json j = Json::object();
  j["site"] = s.name;
  j["items"] = listSiteVersions(s.id);
  return Response::ok(j);
}

Response sitesVersionGet(Request &req) {
  auto s = loadSite(req.param("id"));
  std::string vid = req.param("vid");
  int64_t vidNum = 0;
  try {
    size_t used = 0;
    vidNum = std::stoll(vid, &used);
    check(used == vid.size(), "历史版本不存在");
  } catch (const ApiError &) {
    throw;
  } catch (...) {
    fail("历史版本不存在", 404);
  }
  std::string snapshot;
  Json meta;
  check(readSiteVersion(s.id, vidNum, snapshot, &meta), "历史版本不存在", 404);
  Json j = Json::object();
  j["id"] = meta.at("id");
  j["ts"] = meta.at("ts");
  j["action"] = meta.at("action");
  j["user"] = meta.at("user");
  j["created"] = meta.at("created");
  j["conf"] = meta.at("conf");
  Json snap = Json::parseOr(snapshot, Json::object());
  if (snap.isObject() && snap.contains("settings")) snap["settings"] = publicSettings(snap.at("settings"));
  j["snapshot"] = snap;
  return Response::ok(j);
}

Response sitesVersionRestore(Request &req) {
  std::lock_guard lock(siteEditLock());
  auto s = loadSite(req.param("id"));
  auto ws = detectWebServer();
  check(ws.installed, "请先在软件管理中编译安装 OpenResty 或 Nginx");
  auto body = req.json();
  int64_t vidNum = 0;
  const Json &vidVal = body.contains("vid") ? body.at("vid") : body.at("id");
  if (vidVal.isNumber()) {
    vidNum = vidVal.asInt();
  } else {
    std::string vid = util::trim(vidVal.str());
    try {
      size_t used = 0;
      vidNum = std::stoll(vid, &used);
      check(used == vid.size(), "历史版本不存在");
    } catch (const ApiError &) {
      throw;
    } catch (...) {
      fail("历史版本不存在", 404);
    }
  }
  std::string snapshot;
  check(readSiteVersion(s.id, vidNum, snapshot), "历史版本不存在", 404);
  Json snap = Json::parseOr(snapshot, Json());
  check(snap.isObject(), "历史版本数据无效");
  fillFromBody(s, snap);
  if (snap.contains("custom_config")) s.customConfig = snap.at("custom_config").asBool() ? 1 : 0;
  if (snap.contains("custom_conf")) s.customConf = snap.at("custom_conf").str();
  updateSite(s);
  applySite(s, ws);
  recordSiteHistory(ws, s, "restore", req.user);
  auditLog("site.version.restore", s.name, "ok", "v" + std::to_string(vidNum), &req);
  return Response::ok(siteJson(s));
}

Response sitesLogs(Request &req) {
  auto s = loadSite(req.param("id"));
  std::string type = req.queryParam("type", "access");
  std::string path = std::string(kWebLogs) + "/" + s.name + (type == "error" ? ".error.log" : ".log");
  size_t lines = 200;
  try {
    lines = std::clamp<size_t>(std::stoull(req.queryParam("lines", "200")), 1, 3000);
  } catch (...) {
  }
  Json arr = Json::array();
  for (const auto &line : util::tailLines(path, 512 * 1024, lines)) arr.push(line);
  Json data = Json::object();
  data["lines"] = arr;
  data["path"] = path;
  return Response::ok(data);
}

Response sitesStats(Request &req) {
  auto s = loadSite(req.param("id"));
  std::string path = std::string(kWebLogs) + "/" + s.name + ".log";
  int64_t total = 0, bytes = 0, s2 = 0, s3 = 0, s4 = 0, s5 = 0;
  constexpr size_t kMaxKeys = 10000;
  std::map<std::string, int64_t> ips, paths, hours, statusCount, uas;
  auto incCapped = [](std::map<std::string, int64_t> &m, const std::string &key) {
    auto it = m.find(key);
    if (it != m.end()) {
      ++it->second;
    } else if (m.size() < kMaxKeys) {
      m.emplace(key, 1);
    }
  };
  if (util::exists(path)) {
    std::ifstream in(path, std::ios::binary);
    in.seekg(0, std::ios::end);
    std::streamoff size = in.tellg();
    if (size < 0) size = 0;
    std::streamoff start = size > std::streamoff(8 * 1024 * 1024) ? size - 8 * 1024 * 1024 : 0;
    in.seekg(start);
    std::string line;
    if (start > 0) std::getline(in, line); // discard partial leading line
    while (std::getline(in, line)) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      if (line.empty()) continue;
      // combined: ip - - [time] "req" status bytes "ref" "ua"
      auto b1 = line.find('[');
      auto b2 = line.find(']', b1 == std::string::npos ? 0 : b1);
      auto q1 = line.find('"', b2 == std::string::npos ? 0 : b2);
      auto q2 = q1 == std::string::npos ? std::string::npos : line.find('"', q1 + 1);
      if (b1 == std::string::npos || b2 == std::string::npos || q1 == std::string::npos || q2 == std::string::npos)
        continue;
      size_t ipStart = 0;
      while (ipStart < b1 && (line[ipStart] == ' ' || line[ipStart] == '\t')) ++ipStart;
      size_t ipEnd = ipStart;
      while (ipEnd < b1 && line[ipEnd] != ' ' && line[ipEnd] != '\t') ++ipEnd;
      std::string ip = line.substr(ipStart, ipEnd - ipStart);

      const char *p = line.c_str() + q2 + 1;
      char *endp = nullptr;
      long status = std::strtol(p, &endp, 10);
      if (endp == p) status = 0;
      p = endp;
      long long len = std::strtoll(p, &endp, 10);
      if (endp == p) len = 0;

      total++;
      if (len > 0) bytes += len;
      if (status >= 500) s5++;
      else if (status >= 400) s4++;
      else if (status >= 300) s3++;
      else if (status >= 200) s2++;
      if (!ip.empty()) incCapped(ips, ip);
      incCapped(statusCount, std::to_string(status));

      auto sp1 = line.find(' ', q1 + 1);
      size_t uriStart = (sp1 != std::string::npos && sp1 < q2) ? sp1 + 1 : q1 + 1;
      auto sp2 = line.find(' ', uriStart);
      size_t uriEnd = (sp2 != std::string::npos && sp2 < q2) ? sp2 : q2;
      auto qm = line.find('?', uriStart);
      if (qm != std::string::npos && qm < uriEnd) uriEnd = qm;
      incCapped(paths, line.substr(uriStart, uriEnd - uriStart));

      // "18/Dec/2026:01:23:45 +0800" -> "Dec 18 01:00"
      if (b2 - b1 - 1 >= 17) {
        std::string key;
        key.reserve(12);
        key.append(line, b1 + 4, 3);
        key.push_back(' ');
        key.append(line, b1 + 1, 2);
        key.push_back(' ');
        key.append(line, b1 + 13, 2);
        key.append(":00");
        incCapped(hours, key);
      }
      auto lq = line.rfind('"');
      if (lq != std::string::npos && lq > q2 + 2) {
        auto prev = line.rfind('"', lq - 1);
        if (prev != std::string::npos && prev > q2) incCapped(uas, line.substr(prev + 1, lq - prev - 1));
      }
    }
  }
  auto top = [&](std::map<std::string, int64_t> &m, size_t n) {
    std::vector<std::pair<std::string, int64_t>> v(m.begin(), m.end());
    std::sort(v.begin(), v.end(), [](auto &a, auto &b) { return a.second > b.second; });
    Json arr = Json::array();
    for (size_t i = 0; i < v.size() && i < n; ++i) {
      Json o = Json::object();
      o["key"] = v[i].first;
      o["count"] = v[i].second;
      arr.push(o);
    }
    return arr;
  };
  Json data = Json::object();
  data["total"] = total;
  data["bytes"] = bytes;
  Json st = Json::object();
  st["2xx"] = s2;
  st["3xx"] = s3;
  st["4xx"] = s4;
  st["5xx"] = s5;
  data["status"] = st;
  data["top_ips"] = top(ips, 10);
  data["top_paths"] = top(paths, 10);
  data["top_uas"] = top(uas, 5);
  data["hourly"] = top(hours, 48);
  return Response::ok(data);
}

// ------------------------- SSL -------------------------

Json certInfo(const std::string &site) {
  std::string cert = certPath(site);
  if (!util::exists(cert)) return Json();
  auto ci = ssl::readCertInfo(cert);
  if (!ci.valid) return Json();
  auto fmtGmt = [](int64_t epoch) -> std::string {
    if (epoch <= 0) return "";
    struct tm tmv {};
    time_t t = static_cast<time_t>(epoch);
    gmtime_r(&t, &tmv);
    char buf[64];
    return strftime(buf, sizeof(buf), "%b %e %H:%M:%S %Y GMT", &tmv) > 0 ? std::string(buf) : "";
  };
  Json o = Json::object();
  if (!ci.subject.empty()) o["subject"] = ci.subject;
  if (!ci.issuer.empty()) o["issuer"] = ci.issuer;
  std::string nb = fmtGmt(ci.notBefore);
  std::string na = fmtGmt(ci.notAfter);
  if (!nb.empty()) o["not_before"] = nb;
  if (!na.empty()) o["not_after"] = na;
  if (ci.notAfter > 0) o["days_left"] = (ci.notAfter - util::nowSec()) / 86400;
  return o;
}

Response sitesSslGet(Request &req) {
  auto s = loadSite(req.param("id"));
  Json data = Json::object();
  data["ssl"] = s.ssl == 1;
  data["ssl_mode"] = s.sslMode;
  data["force_https"] = s.forceHttps == 1;
  data["cert"] = certInfo(s.name);
  return Response::ok(data);
}

// Validates a PEM certificate/key pair on staging files, then atomically replaces
// the live pair of a site. The previous pair is restored if either rename fails.
bool installSiteCertPair(const std::string &siteName, const std::string &cert, const std::string &key,
                         const std::string &writeError, std::string &err) {
  std::string liveCert = certPath(siteName), liveKey = keyPath(siteName);
  std::string stageCert = liveCert + ".stage." + util::randomHex(4);
  std::string stageKey = liveKey + ".stage." + util::randomHex(4);
  auto cleanupStage = [&] {
    ::unlink(stageCert.c_str());
    ::unlink(stageKey.c_str());
  };
  if (!util::writeFileAtomic(stageCert, cert, 0644) || !util::writeFileAtomic(stageKey, key, 0600)) {
    cleanupStage();
    err = writeError;
    return false;
  }
  auto c = util::execArgs({"openssl", "x509", "-in", stageCert, "-noout"}, 10);
  auto k = util::execArgs({"openssl", "pkey", "-in", stageKey, "-noout"}, 10);
  auto m1 = util::execArgs({"openssl", "x509", "-in", stageCert, "-noout", "-pubkey"}, 10);
  auto m2 = util::execArgs({"openssl", "pkey", "-in", stageKey, "-pubout"}, 10);
  if (c.code != 0) {
    cleanupStage();
    err = "证书解析失败：" + c.out;
    return false;
  }
  if (k.code != 0) {
    cleanupStage();
    err = "私钥解析失败：" + k.out;
    return false;
  }
  if (m1.code == 0 && m2.code == 0 && util::trim(m1.out) != util::trim(m2.out)) {
    cleanupStage();
    err = "证书与私钥不匹配";
    return false;
  }
  util::FileBackup oldCert = util::backupFile(liveCert), oldKey = util::backupFile(liveKey);
  if (oldCert.failed || oldKey.failed) {
    cleanupStage();
    err = "无法备份现有证书：" + (oldCert.failed ? oldCert.error : oldKey.error);
    return false;
  }
  bool movedCert = ::rename(stageCert.c_str(), liveCert.c_str()) == 0;
  bool movedKey = movedCert && ::rename(stageKey.c_str(), liveKey.c_str()) == 0;
  if (!movedCert || !movedKey) {
    std::string certErr, keyErr;
    bool certRestored = util::restoreFile(liveCert, oldCert, 0644, &certErr);
    bool keyRestored = util::restoreFile(liveKey, oldKey, 0600, &keyErr);
    cleanupStage();
    err = writeError;
    if (!certRestored || !keyRestored) err += "；回滚失败：" + (certRestored ? keyErr : certErr);
    return false;
  }
  ::chmod(liveKey.c_str(), 0600);
  return true;
}

Response sitesSslSet(Request &req) {
  std::lock_guard lock(siteEditLock());
  auto s = loadSite(req.param("id"));
  auto body = req.json();
  auto ws = detectWebServer();
  std::string mode = body.at("mode").str();
  check(ws.installed, "请先安装 Web 服务器");
  if (body.contains("force_https")) s.forceHttps = body.at("force_https").asBool() ? 1 : 0;
  std::string dir = certsDir() + "/" + s.name;
  if (mode == "off") {
    s.ssl = 0;
    s.sslMode.clear();
    s.forceHttps = 0;
    db().insert("UPDATE sites SET ssl=0,ssl_mode='',force_https=0 WHERE id=?", {std::to_string(s.id)});
    applySite(s, ws);
    return Response::ok(siteJson(s));
  }
  check(!s.domains.arr().empty(), "站点没有域名，无法签发证书");
  util::mkdirp(dir);
  if (mode == "self_signed") {
    std::string cn, port;
    splitDomain(s.domains.arr()[0].str(), cn, port);
    std::string san;
    for (auto &d : s.domains.arr()) {
      std::string h, p;
      splitDomain(d.str(), h, p);
      bool isIp = h.find_first_not_of("0123456789.") == std::string::npos;
      if (!san.empty()) san += ",";
      san += (isIp ? "IP:" : "DNS:") + h;
    }
    auto r = util::execArgs({"openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", keyPath(s.name),
                             "-out", certPath(s.name), "-days", "3650", "-subj", "/CN=" + cn, "-addext",
                             "subjectAltName=" + san},
                            60);
    if (r.code != 0) fail("生成自签名证书失败：" + r.out);
    ::chmod(keyPath(s.name).c_str(), 0600);
    s.ssl = 1;
    s.sslMode = "self_signed";
  } else if (mode == "custom") {
    std::string cert = body.at("cert").str(), key = body.at("key").str();
    check(cert.find("BEGIN CERTIFICATE") != std::string::npos, "证书内容无效（需要 PEM 格式）");
    check(key.find("PRIVATE KEY") != std::string::npos, "私钥内容无效（需要 PEM 格式）");
    // Validate the uploaded pair on staging files first so an invalid upload
    // never clobbers the certificate the site is currently serving.
    std::string err;
    if (!installSiteCertPair(s.name, cert, key, "无法写入证书", err)) fail(err);
    s.ssl = 1;
    s.sslMode = "custom";
  } else if (mode == "letsencrypt") {
    std::string email = util::trim(body.at("email").str("admin@example.com"));
    if (email.empty()) email = "admin@example.com";
    std::string acme = "$HOME/.acme.sh/acme.sh";
    std::string cmd = "ACME=$HOME/.acme.sh/acme.sh; if [ ! -x \"$ACME\" ]; then curl -fsSL https://get.acme.sh | sh -s email=" +
                      util::shellQuote(email) + " || exit 1; fi; ";
    cmd += "\"$ACME\" --set-default-ca --server letsencrypt >/dev/null 2>&1 || true; ";
    cmd += "\"$ACME\" --issue";
    std::string first;
    for (auto &d : s.domains.arr()) {
      std::string h, p;
      splitDomain(d.str(), h, p);
      if (h.find('*') != std::string::npos) fail("通配符域名无法使用 HTTP-01 验证，请使用 custom 上传 DNS 验证证书");
      cmd += " -d " + util::shellQuote(h);
      if (first.empty()) first = h;
    }
    cmd += " -w " + util::shellQuote(s.root.empty() ? std::string(kWebRoot) : s.root) + " --keylength ec-384 --force; ";
    // The key is elliptic-curve, so acme.sh keeps it in the _ecc directory.
    cmd += "\"$ACME\" --install-cert --ecc -d " + util::shellQuote(first) + " --fullchain-file " +
           util::shellQuote(certPath(s.name)) + " --key-file " + util::shellQuote(keyPath(s.name)) +
           " --reloadcmd " + util::shellQuote(ws.bin + " -s reload -c " + ws.confPath);
    auto r = util::exec(cmd, 240);
    if (r.code != 0 || !util::exists(certPath(s.name)))
      fail("Let's Encrypt 签发失败（请确认域名已解析到本服务器且 80 端口可从公网访问，网站根目录可写）：\n" + r.out.substr(0, 3000));
    ::chmod(keyPath(s.name).c_str(), 0600);
    s.ssl = 1;
    s.sslMode = "letsencrypt";
  } else {
    fail("未知的证书模式");
  }
  db().insert("UPDATE sites SET ssl=?,ssl_mode=?,force_https=? WHERE id=?",
              {std::to_string(s.ssl), s.sslMode, std::to_string(s.forceHttps), std::to_string(s.id)});
  applySite(s, ws);
  Json data = siteJson(s);
  data["cert"] = certInfo(s.name);
  return Response::ok(data);
}

} // namespace

std::mutex &sites::siteEditLock() { return siteEditMutex; }

// ------------------------- certificate deployment helpers -------------------------

bool stageSiteCertFiles(const std::string &siteId, const std::string &certFile, const std::string &keyFile,
                        std::string &err, bool *touched) {
  if (touched) *touched = false;
  try {
    std::lock_guard lock(siteEditLock());
    auto s = loadSite(siteId);
    auto ws = detectWebServer();
    if (!ws.installed) {
      err = "未安装 Web 服务器";
      return false;
    }
    std::string cert, key;
    if (!util::readFile(certFile, cert, 4 << 20) || !util::readFile(keyFile, key, 4 << 20)) {
      err = "无法读取证书文件";
      return false;
    }
    if (cert.find("BEGIN CERTIFICATE") == std::string::npos || key.find("PRIVATE KEY") == std::string::npos) {
      err = "证书或私钥不是 PEM 格式";
      return false;
    }
    std::string dir = certsDir() + "/" + s.name;
    util::mkdirp(dir);
    // Validate the pair on staging files before touching the live certificate.
    std::string certErr;
    if (!installSiteCertPair(s.name, cert, key, "写入站点证书失败", certErr)) {
      err = certErr;
      return false;
    }
    // From here on the live certificate files are the new pair: a later failure
    // (for example applySite throwing) leaves the site modified and has to be
    // rolled back by the caller.
    if (touched) *touched = true;
    s.ssl = 1;
    s.sslMode = "dns";
    db().insert("UPDATE sites SET ssl=1,ssl_mode='dns' WHERE id=?", {siteId});
    applySite(s, ws, false); // configuration is tested and reloaded by the caller
    return true;
  } catch (const std::exception &e) {
    err = e.what();
    return false;
  }
}

bool applySiteCertFiles(const std::string &siteId, const std::string &certFile, const std::string &keyFile,
                        std::string &err) {
  if (!stageSiteCertFiles(siteId, certFile, keyFile, err)) return false;
  try {
    reloadWeb(detectWebServer());
  } catch (const std::exception &e) {
    err = e.what();
    return false;
  }
  return true;
}

bool backupSiteCert(const std::string &siteId, std::string &certPem, std::string &keyPem, bool &hadCert,
                    std::string &err) {
  try {
    auto s = loadSite(siteId);
    hadCert = util::readFile(certPath(s.name), certPem, 4 << 20) && util::readFile(keyPath(s.name), keyPem, 4 << 20);
    return true;
  } catch (const std::exception &e) {
    err = e.what();
    return false;
  }
}

bool restoreSiteCert(const std::string &siteId, const std::string &certPem, const std::string &keyPem, bool hadCert,
                     std::string &err, const std::string *sslMode) {
  try {
    std::lock_guard lock(siteEditLock());
    auto s = loadSite(siteId);
    auto ws = detectWebServer();
    if (hadCert) {
      util::mkdirp(certsDir() + "/" + s.name);
      util::writeFileAtomic(certPath(s.name), certPem, 0644);
      util::writeFileAtomic(keyPath(s.name), keyPem, 0600);
      s.ssl = 1;
      if (sslMode) {
        // Staging switched the mode to 'dns'; put the site's own mode back so a
        // failed deployment leaves no trace in the database or the UI.
        s.sslMode = *sslMode;
        db().insert("UPDATE sites SET ssl=1,ssl_mode=? WHERE id=?", {*sslMode, siteId});
      } else {
        db().insert("UPDATE sites SET ssl=1 WHERE id=?", {siteId});
      }
    } else {
      ::unlink(certPath(s.name).c_str());
      ::unlink(keyPath(s.name).c_str());
      s.ssl = 0;
      s.sslMode.clear();
      db().insert("UPDATE sites SET ssl=0,ssl_mode='' WHERE id=?", {siteId});
    }
    if (ws.installed) applySite(s, ws, false);
    return true;
  } catch (const std::exception &e) {
    err = e.what();
    return false;
  }
}

bool testWebServerConfig(std::string &out) {
  auto ws = detectWebServer();
  if (!ws.installed) {
    out = "未安装 Web 服务器";
    return false;
  }
  return testWebOk(ws, out);
}

bool reloadWebServer(std::string &err) {
  auto ws = detectWebServer();
  if (!ws.installed) {
    err = "未安装 Web 服务器";
    return false;
  }
  try {
    reloadWeb(ws);
  } catch (const std::exception &e) {
    err = e.what();
    return false;
  }
  return true;
}

void afterWebServerInstalled(const std::string &which) {
  auto ws = makeWebServer(which);
  if (!ws.installed) return;
  ensureWebConfigs(ws);
  if (ws.isOpenResty) writeWafLua(ws);
}

void applyWebServerSwitch(const std::string &target) {
  if (target != "openresty" && target != "nginx") return;
  std::lock_guard lock(siteEditLock());
  auto targetWs = makeWebServer(target);
  // stop the other web server so the target can bind port 80/443
  auto otherWs = makeWebServer(target == "openresty" ? "nginx" : "openresty");
  if (otherWs.installed && otherWs.bin != targetWs.bin) {
    std::string ignore;
    controlWebServer(otherWs, "stop", ignore);
    if (webPid(otherWs)) {
      util::execArgs({"pkill", "-f", otherWs.bin}, 10);
      for (int i = 0; i < 30 && webPid(otherWs); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }
  auto ws = detectWebServer();
  if (!ws.installed || ws.id != target) return;
  ensureWebConfigs(ws);
  if (ws.isOpenResty) writeWafLua(ws);
  for (auto &row : db().query("SELECT id FROM sites ORDER BY id")) {
    try {
      auto s = loadSite(row.get("id"));
      applySite(s, ws, false);
    } catch (...) {
    }
  }
  reloadWeb(ws, true);
}

void registerSiteRoutes() {
  auto &r = router();
  r.add("GET", "/api/webserver", webInfo);
  r.add("POST", "/api/webserver/action", webAction);
  r.add("GET", "/api/webserver/config", webConfigGet);
  r.add("POST", "/api/webserver/config", webConfigSet);
  r.add("GET", "/api/sites", sitesList);
  r.add("POST", "/api/sites", sitesCreate);
  r.add("POST", "/api/sites/dns-ip", siteDnsIp);
  r.add("POST", "/api/sites/takeover", siteTakeover);
  r.add("POST", "/api/sites/selftest", sitesSelftest);
  r.add("GET", "/api/sites/:id", sitesDetail);
  r.add("POST", "/api/sites/:id", sitesUpdate);
  r.add("POST", "/api/sites/:id/domains", [](Request &req) {
    return changeSiteDomains(req, DomainAction::Add);
  });
  r.add("POST", "/api/sites/:id/domains/update", [](Request &req) {
    return changeSiteDomains(req, DomainAction::Update);
  });
  r.add("POST", "/api/sites/:id/domains/delete", [](Request &req) {
    return changeSiteDomains(req, DomainAction::Delete);
  });
  r.add("POST", "/api/sites/:id/action", sitesAction);
  r.add("GET", "/api/sites/:id/config", sitesConfigGet);
  r.add("POST", "/api/sites/:id/config", sitesConfigSet);
  r.add("GET", "/api/sites/:id/settings", sitesSettingsGet);
  r.add("POST", "/api/sites/:id/settings", sitesSettingsSet);
  r.add("GET", "/api/sites/:id/proxy-rules", sitesProxyRulesGet);
  r.add("POST", "/api/sites/:id/proxy-rules", sitesProxyRulesSet);
  r.add("POST", "/api/sites/:id/versions/restore", sitesVersionRestore);
  r.add("GET", "/api/sites/:id/versions", sitesVersionsList);
  r.add("GET", "/api/sites/:id/versions/:vid", sitesVersionGet);
  r.add("GET", "/api/sites/:id/logs", sitesLogs);
  r.add("GET", "/api/sites/:id/stats", sitesStats);
  r.add("GET", "/api/sites/:id/ssl", sitesSslGet);
  r.add("POST", "/api/sites/:id/ssl", sitesSslSet);
  registerWafRoutes();
}

} // namespace panel
