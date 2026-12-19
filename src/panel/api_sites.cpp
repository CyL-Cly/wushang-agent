#include "api.hpp"
#include "core/audit.hpp"
#include "dns/automation.hpp"
#include "dns/records.hpp"
#include "sites/model.hpp"
#include "sites/proxy.hpp"
#include "sites/render.hpp"
#include "sites/settings.hpp"
#include "sites/waf.hpp"
#include "sites/web.hpp"
#include "webserver/manager.hpp"
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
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
  util::ExecResult r;
  std::string unit = ws.isOpenResty ? "openresty" : "wushang-nginx";
  // Without systemd as init (containers) the binary is controlled directly.
  bool hasUnit = util::isDir("/run/systemd/system") && util::exists("/etc/systemd/system/" + unit + ".service");
  // Already running: starting a second master would fail to bind the listening
  // ports, and stopping a server that is not running only yields a stray error.
  if (action == "start" && webPid(ws) > 0) {
    data["output"] = "Web 服务器已在运行";
    data["running"] = true;
    return Response::ok(data);
  }
  if (action == "stop" && webPid(ws) == 0) {
    data["output"] = "Web 服务器未在运行";
    data["running"] = false;
    return Response::ok(data);
  }
  if (action == "start") {
    r = hasUnit ? util::execArgs({"systemctl", "start", unit}, 30) : util::execArgs({ws.bin, "-c", ws.confPath}, 20);
  } else if (action == "stop") {
    r = hasUnit ? util::execArgs({"systemctl", "stop", unit}, 30) : util::execArgs({ws.bin, "-s", "quit", "-c", ws.confPath}, 20);
  } else if (action == "reload") {
    r = hasUnit ? util::execArgs({"systemctl", "reload", unit}, 30) : util::execArgs({ws.bin, "-s", "reload", "-c", ws.confPath}, 20);
  } else if (action == "restart") {
    r = hasUnit ? util::execArgs({"systemctl", "restart", unit}, 30) : util::execArgs({ws.bin, "-s", "reload", "-c", ws.confPath}, 20);
    if (!hasUnit) {
      if (webPid(ws)) util::execArgs({ws.bin, "-s", "quit", "-c", ws.confPath}, 10);
      for (int i = 0; i < 30 && webPid(ws); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
      r = util::execArgs({ws.bin, "-c", ws.confPath}, 20);
    }
  } else {
    fail("未知操作");
  }
  data["output"] = r.out + (r.code == 0 ? "" : "\n(exit " + std::to_string(r.code) + ")");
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
  for (const auto &s : listSites()) {
    Json j = siteJson(s);
    j["config_exists"] = util::exists(siteFile(ws, s.name));
    arr.push(j);
  }
  return Response::ok(arr);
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

Response sitesCreate(Request &req) {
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
  applySite(s, ws);
  recordSiteHistory(ws, s, "create", req.user);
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
      if (host.ends_with('.')) host.pop_back();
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

Response sitesUpdate(Request &req) {
  auto s = loadSite(req.param("id"));
  auto body = req.json();
  auto ws = detectWebServer();
  fillFromBody(s, body);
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
  applySite(s, ws);
  recordSiteHistory(ws, s, "update", req.user);
  return Response::ok(siteJson(s));
}

Response sitesAction(Request &req) {
  auto s = loadSite(req.param("id"));
  auto body = req.json();
  auto ws = detectWebServer();
  std::string action = body.at("action").str();
  Json data = Json::object();
  if (action == "enable") {
    s.enabled = 1;
    db().insert("UPDATE sites SET enabled=1 WHERE id=?", {std::to_string(s.id)});
    applySite(s, ws);
  } else if (action == "disable") {
    s.enabled = 0;
    db().insert("UPDATE sites SET enabled=0 WHERE id=?", {std::to_string(s.id)});
    applySite(s, ws);
  } else if (action == "reload") {
    reloadWeb(ws);
  } else if (action == "clear_log") {
    std::ofstream a(std::string(kWebLogs) + "/" + s.name + ".log", std::ios::trunc);
    std::ofstream e(std::string(kWebLogs) + "/" + s.name + ".error.log", std::ios::trunc);
  } else if (action == "delete") {
    ::unlink(siteFile(ws, s.name).c_str());
    ::unlink(htpasswdFile(ws, s.name).c_str());
    deleteSite(s.id);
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
  std::map<std::string, int64_t> ips, paths, hours, statusCount, uas;
  if (util::exists(path)) {
    std::ifstream in(path, std::ios::binary);
    in.seekg(0, std::ios::end);
    std::streamoff size = in.tellg();
    if (size < 0) size = 0;
    std::streamoff start = size > std::streamoff(8 * 1024 * 1024) ? size - 8 * 1024 * 1024 : 0;
    in.seekg(start);
    std::string content(size_t(size - start), '\0');
    in.read(content.data(), std::streamsize(content.size()));
    content.resize(size_t(in.gcount()));
    for (auto &line : util::splitLines(content)) {
      if (line.empty()) continue;
      // combined: ip - - [time] "req" status bytes "ref" "ua"
      auto b1 = line.find('[');
      auto b2 = line.find(']');
      auto q1 = line.find('"', b2 == std::string::npos ? 0 : b2);
      auto q2 = q1 == std::string::npos ? std::string::npos : line.find('"', q1 + 1);
      if (b1 == std::string::npos || b2 == std::string::npos || q1 == std::string::npos || q2 == std::string::npos)
        continue;
      std::string ip = util::split(util::trim(line.substr(0, b1)), ' ')[0];
      std::string tm = line.substr(b1 + 1, b2 - b1 - 1);
      std::string reqLine = line.substr(q1 + 1, q2 - q1 - 1);
      std::istringstream rest(line.substr(q2 + 1));
      int status = 0;
      int64_t len = 0;
      rest >> status >> len;
      total++;
      if (len > 0) bytes += len;
      if (status >= 500) s5++;
      else if (status >= 400) s4++;
      else if (status >= 300) s3++;
      else if (status >= 200) s2++;
      ips[ip]++;
      statusCount[std::to_string(status)]++;
      auto sp1 = reqLine.find(' ');
      std::string uri = sp1 == std::string::npos ? reqLine : reqLine.substr(sp1 + 1);
      auto sp2 = uri.find(' ');
      if (sp2 != std::string::npos) uri = uri.substr(0, sp2);
      auto qm = uri.find('?');
      if (qm != std::string::npos) uri = uri.substr(0, qm);
      paths[uri]++;
      // "18/Dec/2026:01:23:45 +0800" -> "Dec 18 01:00"
      if (tm.size() >= 17) {
        std::string key = tm.substr(3, 3) + " " + tm.substr(0, 2) + " " + tm.substr(12, 2) + ":00";
        hours[key]++;
      }
      auto lq = line.rfind('"');
      if (lq != std::string::npos && lq > q2 + 2) {
        auto prev = line.rfind('"', lq - 1);
        if (prev != std::string::npos && prev > q2) uas[line.substr(prev + 1, lq - prev - 1)]++;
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
  Json info = Json::object();
  std::string cert = certPath(site);
  if (!util::exists(cert)) return Json();
  auto r = util::execArgs({"openssl", "x509", "-in", cert, "-noout", "-subject", "-issuer", "-startdate", "-enddate"}, 10);
  if (r.code != 0) return Json();
  Json o = Json::object();
  std::string end;
  for (auto &line : util::splitLines(r.out)) {
    if (util::startsWith(line, "subject=")) o["subject"] = util::trim(line.substr(8));
    else if (util::startsWith(line, "issuer=")) o["issuer"] = util::trim(line.substr(7));
    else if (util::startsWith(line, "notBefore=")) o["not_before"] = util::trim(line.substr(10));
    else if (util::startsWith(line, "notAfter=")) {
      o["not_after"] = util::trim(line.substr(9));
      end = util::trim(line.substr(9));
    }
  }
  if (!end.empty()) {
    auto er = util::exec("date -d " + util::shellQuote(end) + " +%s", 5);
    try {
      if (er.code == 0) o["days_left"] = (std::stoll(util::trim(er.out)) - util::nowSec()) / 86400;
    } catch (...) {
    }
  }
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
  bool movedCert = ::rename(stageCert.c_str(), liveCert.c_str()) == 0;
  bool movedKey = movedCert && ::rename(stageKey.c_str(), liveKey.c_str()) == 0;
  if (!movedCert || !movedKey) {
    util::restoreFile(liveCert, oldCert, 0644);
    util::restoreFile(liveKey, oldKey, 0600);
    cleanupStage();
    err = writeError;
    return false;
  }
  ::chmod(liveKey.c_str(), 0600);
  return true;
}

Response sitesSslSet(Request &req) {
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
    cmd += " -w " + util::shellQuote(s.root.empty() ? std::string(kWebRoot) : s.root) + " --keylength ec-256 --force; ";
    cmd += "\"$ACME\" --install-cert -d " + util::shellQuote(first) + " --fullchain-file " +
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

// ------------------------- certificate deployment helpers -------------------------

bool stageSiteCertFiles(const std::string &siteId, const std::string &certFile, const std::string &keyFile,
                        std::string &err, bool *touched) {
  if (touched) *touched = false;
  try {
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
  // stop the other web server so the target can bind port 80/443
  std::string otherUnit = target == "openresty" ? "wushang-nginx" : "openresty";
  auto otherWs = makeWebServer(target == "openresty" ? "nginx" : "openresty");
  util::execArgs({"systemctl", "stop", otherUnit}, 20);
  if (otherWs.installed && webPid(otherWs)) {
    util::execArgs({otherWs.bin, "-s", "quit", "-c", otherWs.confPath}, 15);
    for (int i = 0; i < 30 && webPid(otherWs); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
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
  r.add("GET", "/api/sites/:id", sitesDetail);
  r.add("POST", "/api/sites/:id", sitesUpdate);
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