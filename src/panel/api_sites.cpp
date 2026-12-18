#include "api.hpp"
#include "core/audit.hpp"
#include "dns/records.hpp"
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

namespace fs = std::filesystem;

namespace panel {
namespace {

struct WebServer {
  std::string id;      // openresty | nginx
  std::string display; // OpenResty | Nginx
  std::string prefix;
  std::string bin;
  std::string confPath;
  std::string sitesDir;
  std::string wafDir;
  std::string logDir;
  std::string pidFile;
  bool installed = false;
  bool isOpenResty = false;
};

WebServer makeWebServer(const std::string &id) {
  WebServer ws;
  ws.id = id;
  if (id == "openresty") {
    ws.display = "OpenResty";
    ws.prefix = "/www/server/openresty";
    ws.bin = ws.prefix + "/nginx/sbin/nginx";
    ws.confPath = ws.prefix + "/nginx/conf/nginx.conf";
    ws.logDir = ws.prefix + "/nginx/logs";
    ws.pidFile = ws.logDir + "/nginx.pid";
    ws.isOpenResty = true;
  } else {
    ws.display = "Nginx";
    ws.prefix = "/www/server/nginx";
    ws.bin = ws.prefix + "/sbin/nginx";
    ws.confPath = ws.prefix + "/conf/nginx.conf";
    ws.logDir = ws.prefix + "/logs";
    ws.pidFile = ws.logDir + "/nginx.pid";
  }
  ws.sitesDir = ws.prefix + (ws.isOpenResty ? "/nginx" : "") + "/conf/wushang/sites";
  ws.wafDir = ws.prefix + (ws.isOpenResty ? "/nginx" : "") + "/conf/wushang/waf";
  ws.installed = access(ws.bin.c_str(), X_OK) == 0;
  return ws;
}

WebServer detectWebServer() {
  std::string prefer = getSetting("webserver", "auto");
  if (prefer == "openresty") return makeWebServer("openresty");
  if (prefer == "nginx") return makeWebServer("nginx");
  auto ws = makeWebServer("openresty");
  if (ws.installed) return ws;
  return makeWebServer("nginx");
}

int64_t webPid(const WebServer &ws) {
  std::string pid = util::trim(util::readSmall(ws.pidFile, 64));
  int64_t p = 0;
  if (!pid.empty()) {
    try {
      p = std::stoll(pid);
    } catch (...) {
      p = 0;
    }
  }
  if (p > 0 && util::isDir("/proc/" + std::to_string(p))) return p;
  // pid file missing/stale: locate the master process by its binary path
  auto r = util::execArgs({"pgrep", "-o", "-f", ws.bin}, 5);
  if (r.code == 0) {
    auto lines = util::splitLines(r.out);
    if (!lines.empty()) {
      try {
        int64_t q = std::stoll(util::trim(lines[0]));
        if (q > 0 && util::isDir("/proc/" + std::to_string(q))) return q;
      } catch (...) {
      }
    }
  }
  return 0;
}

std::string webVersion(const WebServer &ws) {
  if (!ws.installed) return "";
  auto r = util::execArgs({ws.bin, "-v"}, 5);
  std::string out = util::trim(r.out);
  auto p = out.find(':');
  return p == std::string::npos ? out : util::trim(out.substr(p + 1));
}

void ensureWebConfigs(const WebServer &ws) {
  if (!ws.installed) return;
  util::mkdirp(ws.sitesDir);
  util::mkdirp(ws.wafDir);
  util::mkdirp(kWebRoot);
  util::mkdirp(kWebLogs);
  util::mkdirp(ws.logDir);
  std::string content;
  if (!util::readFile(ws.confPath, content, 4 << 20)) return;
  bool changed = false;
  // make sure the pid file path is explicit so the panel can track the master process
  std::string pidLine = "pid " + ws.pidFile + ";";
  if (content.find(pidLine) == std::string::npos) {
    auto pos = content.find("#pid");
    if (pos != std::string::npos) {
      auto eol = content.find('\n', pos);
      content.replace(pos, eol == std::string::npos ? std::string::npos : eol - pos, pidLine);
    } else {
      content = pidLine + "\n" + content;
    }
    changed = true;
  }
  if (content.find("wushang/sites") == std::string::npos) {
    auto backup = ws.confPath + ".before-wushang";
    if (!util::exists(backup)) util::writeFileAtomic(backup, content, 0644);
    std::string snippet = "\n    # wushang-panel begin\n";
    if (ws.isOpenResty) snippet += "    lua_shared_dict wushang_waf 10m;\n";
    snippet += "    include " + ws.sitesDir + "/*.conf;\n    # wushang-panel end\n";
    auto pos = content.rfind('}');
    if (pos == std::string::npos) return;
    content.insert(pos, snippet);
    changed = true;
  }
  if (changed) util::writeFileAtomic(ws.confPath, content, 0644);
}

std::string testWeb(const WebServer &ws) {
  if (!ws.installed) return "未安装 Web 服务器";
  auto r = util::execArgs({ws.bin, "-t", "-c", ws.confPath}, 15);
  return r.out + (r.code == 0 ? "" : "\n(exit " + std::to_string(r.code) + ")");
}

bool testWebOk(const WebServer &ws, std::string &out) {
  auto r = util::execArgs({ws.bin, "-t", "-c", ws.confPath}, 15);
  out = r.out;
  return r.code == 0;
}

void reloadWeb(const WebServer &ws, bool allowStart = true) {
  if (!ws.installed) return;
  std::string out;
  if (!testWebOk(ws, out)) fail("Nginx 配置测试失败：\n" + out);
  if (webPid(ws)) {
    auto r = util::execArgs({ws.bin, "-s", "reload", "-c", ws.confPath}, 15);
    if (r.code != 0) fail("重载失败：" + r.out);
    // give workers time to pick up the new config before the API returns
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
  } else if (allowStart) {
    std::string unit = ws.isOpenResty ? "openresty" : "wushang-nginx";
    util::ExecResult r;
    if (util::exists("/etc/systemd/system/" + unit + ".service")) r = util::execArgs({"systemctl", "start", unit}, 30);
    else r = util::execArgs({ws.bin, "-c", ws.confPath}, 15);
    if (r.code != 0) fail("启动 Web 服务器失败：" + r.out);
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
  }
}

std::string normalizeDomain(const std::string &in) {
  std::string d = util::lower(util::trim(in));
  if (d.find("://") != std::string::npos) fail("域名格式无效：" + in);
  std::string host = d;
  std::string port;
  auto colon = d.rfind(':');
  if (colon != std::string::npos && d.find(':') == colon) {
    host = d.substr(0, colon);
    port = d.substr(colon + 1);
    int p = 0;
    try {
      p = std::stoi(port);
    } catch (...) {
      fail("域名端口无效：" + in);
    }
    if (p < 1 || p > 65535) fail("域名端口无效：" + in);
    port = std::to_string(p);
  }
  if (host.empty() || host.size() > 253) fail("域名格式无效：" + in);
  for (char c : host)
    if (!(isalnum((unsigned char)c) || c == '.' || c == '-' || c == '*' || c == '_')) fail("域名格式无效：" + in);
  if (host.find("..") != std::string::npos) fail("域名格式无效：" + in);
  auto star = host.find('*');
  if (star != std::string::npos && !(star == 0 && host.size() > 2 && host[1] == '.')) fail("通配符只能出现在开头：*." + in);
  return port.empty() ? host : host + ":" + port;
}

Json parseDomains(const Json &body) {
  Json arr = Json::array();
  const Json &d = body.at("domains");
  if (d.isArray()) {
    for (auto &x : d.arr()) {
      std::string v = util::trim(x.str());
      if (!v.empty()) arr.push(normalizeDomain(v));
    }
  } else if (d.isString()) {
    for (auto &line : util::split(d.asString(), '\n')) {
      for (auto &part : util::split(line, ',')) {
        std::string v = util::trim(part);
        if (!v.empty()) arr.push(normalizeDomain(v));
      }
    }
  }
  check(arr.size() > 0, "至少填写一个域名");
  return arr;
}

void splitDomain(const std::string &d, std::string &host, std::string &port) {
  auto colon = d.rfind(':');
  if (colon != std::string::npos && d.find(':') == colon) {
    host = d.substr(0, colon);
    port = d.substr(colon + 1);
  } else {
    host = d;
    port.clear();
  }
}

struct SiteFields {
  int64_t id = 0;
  std::string name, type, root, proxyTarget, sslMode, rewriteRules, remark, customConf;
  Json domains = Json::array();
  Json proxyOpts = Json::object();
  Json rewrite = Json::array();
  int ssl = 0, forceHttps = 0, waf = 0, enabled = 1, customConfig = 0;
  int64_t created = 0;
};

SiteFields siteFromRow(const Db::Row &r) {
  SiteFields s;
  s.id = r.getInt("id");
  s.name = r.get("name");
  s.type = r.get("type", "static");
  s.domains = Json::parseOr(r.get("domains"), Json::array());
  s.root = r.get("root");
  s.proxyTarget = r.get("proxy_target");
  s.proxyOpts = Json::parseOr(r.get("proxy_opts"), Json::object());
  s.rewrite = Json::parseOr(r.get("rewrite"), Json::array());
  s.ssl = int(r.getInt("ssl"));
  s.sslMode = r.get("ssl_mode");
  s.forceHttps = int(r.getInt("force_https"));
  s.rewriteRules = r.get("rewrite_rules");
  s.waf = int(r.getInt("waf"));
  s.remark = r.get("remark");
  s.enabled = int(r.getInt("enabled"));
  s.customConfig = int(r.getInt("custom_config"));
  s.customConf = r.get("custom_conf");
  s.created = r.getInt("created");
  return s;
}

std::string certPath(const std::string &site) { return certsDir() + "/" + site + "/fullchain.pem"; }
std::string keyPath(const std::string &site) { return certsDir() + "/" + site + "/privkey.pem"; }

std::string locationSection(const SiteFields &s, const WebServer &ws) {
  std::string out;
  if (!s.root.empty() && s.type != "proxy") {
    out += "    root " + s.root + ";\n";
    out += "    index index.html index.htm;\n";
  }
  if (s.type == "proxy") {
    check(util::startsWith(s.proxyTarget, "http://") || util::startsWith(s.proxyTarget, "https://"),
          "代理目标必须以 http:// 或 https:// 开头");
    check(s.proxyTarget.find_first_of(" \t\r\n;{}#$") == std::string::npos, "代理目标包含非法字符");
    std::string target = s.proxyTarget;
    bool websocket = s.proxyOpts.at("websocket").asBool(false);
    std::string sendHost = s.proxyOpts.at("send_host").str("$http_host");
    if (sendHost.empty()) sendHost = "$http_host";
    for (char c : sendHost)
      if (!(isalnum((unsigned char)c) || c == '_' || c == '$' || c == '.' || c == ':' || c == '-'))
        fail("发送主机包含非法字符");
    int timeout = int(s.proxyOpts.at("timeout").asInt(60));
    if (timeout < 1 || timeout > 3600) timeout = 60;

    auto proxyHeaders = [&](const std::string &indent) {
      std::string h;
      h += indent + "proxy_set_header Host " + sendHost + ";\n";
      h += indent + "proxy_set_header X-Real-IP $remote_addr;\n";
      h += indent + "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n";
      h += indent + "proxy_set_header X-Forwarded-Proto $scheme;\n";
      if (websocket) {
        h += indent + "proxy_set_header Upgrade $http_upgrade;\n";
        h += indent + "proxy_set_header Connection \"upgrade\";\n";
      } else {
        h += indent + "proxy_set_header Connection \"\";\n";
      }
      if (s.proxyOpts.at("headers").isArray()) {
        for (auto &kv : s.proxyOpts.at("headers").arr()) {
          std::string k = kv.at("k").str(), v = kv.at("v").str();
          if (k.empty() || k.find_first_of(" \t\r\n;") != std::string::npos) continue;
          if (v.find_first_of("\r\n;") != std::string::npos) continue;
          h += indent + "proxy_set_header " + k + " " + v + ";\n";
        }
      }
      return h;
    };

    for (auto &rw : s.rewrite.arr()) {
      std::string from = rw.at("from").str(), to = rw.at("to").str();
      if (from.empty() || to.empty()) continue;
      if (from[0] != '/' || to[0] != '/') fail("URL 重写必须以 / 开头");
      if (from.find_first_of(" \t\r\n;{}") != std::string::npos || to.find_first_of(" \t\r\n;{}") != std::string::npos)
        fail("URL 重写包含非法字符");
      std::string base = target;
      while (!base.empty() && base.back() == '/') base.pop_back();
      out += "\n    location ^~ " + from + " {\n";
      out += "        proxy_pass " + base + to + ";\n";
      out += "        proxy_http_version 1.1;\n";
      out += proxyHeaders("        ");
      out += "        proxy_connect_timeout 30s;\n";
      out += "        proxy_read_timeout " + std::to_string(timeout) + "s;\n";
      out += "        proxy_send_timeout " + std::to_string(timeout) + "s;\n";
      out += "    }\n";
    }
    out += "\n    location / {\n";
    out += "        proxy_pass " + target + ";\n";
    out += "        proxy_http_version 1.1;\n";
    out += proxyHeaders("        ");
    out += "        proxy_connect_timeout 30s;\n";
    out += "        proxy_read_timeout " + std::to_string(timeout) + "s;\n";
    out += "        proxy_send_timeout " + std::to_string(timeout) + "s;\n";
    if (s.proxyOpts.at("buffering").isBool() && !s.proxyOpts.at("buffering").asBool()) {
      out += "        proxy_buffering off;\n";
    }
    out += "    }\n";
  } else {
    out += "\n    location / {\n        try_files $uri $uri/ =404;\n    }\n";
    out += "    location ~ /\\.ht {\n        deny all;\n    }\n";
  }
  if (!util::trim(s.rewriteRules).empty()) {
    out += "\n    # custom rewrite / rules\n" + s.rewriteRules + "\n";
  }
  return out;
}

std::string renderConf(const SiteFields &s, const WebServer &ws) {
  std::vector<std::string> names, extraPorts;
  for (auto &d : s.domains.arr()) {
    std::string host, port;
    splitDomain(d.str(), host, port);
    names.push_back(host);
    if (!port.empty() && port != "80" && port != "443") extraPorts.push_back(port);
  }
  check(!names.empty(), "站点缺少域名");
  std::string out = "# managed by wushang-panel site=" + s.name + ", regenerate will overwrite this file\n";
  std::string body = locationSection(s, ws);
  if (s.waf && ws.isOpenResty) {
    body += "\n    access_by_lua_file " + ws.wafDir + "/waf.lua;\n";
  }
  std::string serverName = util::join(names, " ");
  std::string base = "    server_name " + serverName + ";\n";
  base += "    client_max_body_size 64m;\n";
  base += "    access_log " + std::string(kWebLogs) + "/" + s.name + ".log;\n";
  base += "    error_log " + std::string(kWebLogs) + "/" + s.name + ".error.log;\n";
  base += body;

  if (s.ssl) {
    if (s.forceHttps) {
      out += "server {\n    listen 80;\n";
      for (auto &p : extraPorts) out += "    listen " + p + ";\n";
      out += base;
      out += "\n    return 301 https://$host$request_uri;\n}\n\n";
    } else {
      out += "server {\n    listen 80;\n";
      for (auto &p : extraPorts) out += "    listen " + p + ";\n";
      out += base;
      out += "}\n\n";
    }
    out += "server {\n    listen 443 ssl;\n    http2 on;\n";
    for (auto &p : extraPorts) out += "    listen " + p + " ssl;\n";
    out += base;
    out += "    ssl_certificate " + certPath(s.name) + ";\n";
    out += "    ssl_certificate_key " + keyPath(s.name) + ";\n";
    out += "    ssl_protocols TLSv1.2 TLSv1.3;\n";
    out += "    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n";
    out += "    ssl_prefer_server_ciphers on;\n";
    out += "    ssl_session_cache shared:SSL:10m;\n    ssl_session_timeout 10m;\n";
    out += "    add_header Strict-Transport-Security \"max-age=31536000\" always;\n";
    out += "}\n";
  } else {
    out += "server {\n    listen 80;\n";
    for (auto &p : extraPorts) out += "    listen " + p + ";\n";
    out += base;
    out += "}\n";
  }
  return out;
}

std::string siteFile(const WebServer &ws, const std::string &name) { return ws.sitesDir + "/" + name + ".conf"; }

// Stores the configuration currently on disk in the site history store.
void recordSiteHistory(const WebServer &ws, const std::string &name, const std::string &note) {
  std::string saved;
  if (util::readFile(siteFile(ws, name), saved, 2 << 20)) webserver::recordHistory("site", name, saved, note);
}

void writeWafConfig(const WebServer &ws);
void writeWafLua(const WebServer &ws);

void applySite(const SiteFields &s, const WebServer &ws, bool reload = true) {
  if (!ws.installed) fail("请先在软件管理中编译安装 OpenResty 或 Nginx");
  ensureWebConfigs(ws);
  if (ws.isOpenResty) writeWafLua(ws);
  auto file = siteFile(ws, s.name);
  if (!s.enabled) {
    ::unlink(file.c_str());
    if (reload) reloadWeb(ws);
    return;
  }
  std::string previous;
  bool hadPrevious = util::readFile(file, previous, 4 << 20);
  std::string content = s.customConfig ? s.customConf : renderConf(s, ws);
  check(util::writeFileAtomic(file, content, 0644), "无法写入站点配置");
  if (reload) {
    std::string out;
    if (!testWebOk(ws, out)) {
      if (hadPrevious) util::writeFileAtomic(file, previous, 0644);
      else ::unlink(file.c_str());
      fail("配置测试失败：\n" + out);
    }
    reloadWeb(ws);
  }
}

SiteFields loadSite(const std::string &id) {
  auto rows = db().query("SELECT * FROM sites WHERE id=?", {id});
  if (rows.empty()) fail("站点不存在", 404);
  return siteFromRow(rows[0]);
}

Json siteJson(const SiteFields &s) {
  Json j = Json::object();
  j["id"] = s.id;
  j["name"] = s.name;
  j["type"] = s.type;
  j["domains"] = s.domains;
  j["root"] = s.root;
  j["proxy_target"] = s.proxyTarget;
  j["proxy_opts"] = s.proxyOpts;
  j["rewrite"] = s.rewrite;
  j["ssl"] = s.ssl == 1;
  j["ssl_mode"] = s.sslMode;
  j["force_https"] = s.forceHttps == 1;
  j["rewrite_rules"] = s.rewriteRules;
  j["waf"] = s.waf == 1;
  j["remark"] = s.remark;
  j["enabled"] = s.enabled == 1;
  j["custom_config"] = s.customConfig == 1;
  j["created"] = s.created;
  std::string log = std::string(kWebLogs) + "/" + s.name + ".log";
  j["access_log"] = log;
  j["error_log"] = std::string(kWebLogs) + "/" + s.name + ".error.log";
  return j;
}

void fillFromBody(SiteFields &s, const Json &body, const WebServer &ws) {
  if (body.contains("type")) {
    std::string t = body.at("type").str();
    check(t == "static" || t == "proxy", "站点类型只能是 static 或 proxy");
    s.type = t;
  }
  if (body.contains("domains")) s.domains = parseDomains(body);
  if (body.contains("root")) s.root = util::trim(body.at("root").str());
  if (body.contains("proxy_target")) s.proxyTarget = util::trim(body.at("proxy_target").str());
  if (body.contains("remark")) s.remark = body.at("remark").str();
  if (body.contains("rewrite_rules")) s.rewriteRules = body.at("rewrite_rules").str();
  if (body.contains("force_https")) s.forceHttps = body.at("force_https").asBool() ? 1 : 0;
  if (body.contains("waf")) s.waf = body.at("waf").asBool() ? 1 : 0;
  if (body.contains("proxy_opts") && body.at("proxy_opts").isObject()) {
    for (auto &[k, v] : body.at("proxy_opts").obj()) {
      if (k == "send_host" || k == "websocket" || k == "timeout" || k == "buffering" || k == "headers") s.proxyOpts[k] = v;
    }
  }
  if (body.contains("rewrite")) {
    Json rw = Json::array();
    if (body.at("rewrite").isArray()) {
      for (auto &item : body.at("rewrite").arr()) {
        std::string from = util::trim(item.at("from").str()), to = util::trim(item.at("to").str());
        if (from.empty() && to.empty()) continue;
        if (from.empty() || to.empty()) fail("URL 重写需要同时填写源路径和目标路径");
        Json o = Json::object();
        o["from"] = from;
        o["to"] = to;
        rw.push(o);
      }
    }
    s.rewrite = rw;
  }
  if (s.type == "proxy") {
    check(!s.proxyTarget.empty(), "反向代理需要填写目标地址");
  } else if (s.root.empty()) {
    s.root = std::string(kWebRoot) + "/" + s.name;
  }
  check(s.root.empty() || s.root[0] == '/', "站点目录必须是绝对路径");
  (void)ws;
}

// ------------------------- handlers -------------------------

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

Response sitesList(Request &req) {
  (void)req;
  auto ws = detectWebServer();
  Json arr = Json::array();
  for (auto &r : db().query("SELECT * FROM sites ORDER BY id DESC")) {
    auto s = siteFromRow(r);
    Json j = siteJson(s);
    j["config_exists"] = util::exists(siteFile(ws, s.name));
    arr.push(j);
  }
  return Response::ok(arr);
}

Response sitesCreate(Request &req) {
  auto body = req.json();
  auto ws = detectWebServer();
  check(ws.installed, "请先在软件管理中编译安装 OpenResty 或 Nginx");
  SiteFields s;
  s.type = "static";
  s.enabled = 1;
  s.created = util::nowSec();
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
  fillFromBody(s, body, ws);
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
  auto id = db().insert(
      "INSERT INTO sites(name,type,domains,root,proxy_target,proxy_opts,rewrite,remark,enabled,created) "
      "VALUES(?,?,?,?,?,?,?,?,1,?)",
      {s.name, s.type, s.domains.dump(), s.root, s.proxyTarget, s.proxyOpts.dump(), s.rewrite.dump(), s.remark,
       std::to_string(s.created)});
  s.id = id;
  applySite(s, ws);
  recordSiteHistory(ws, s.name, "create");
  Json j = siteJson(s);
  // Optional DNS linkage: create A / AAAA records for every site domain that
  // belongs to an authoritative hosted zone.
  if (body.at("create_dns").asBool()) {
    std::string ip = util::trim(body.at("dns_ip").str());
    if (ip.empty()) ip = getSetting("server_ip");
    Json created = Json::array(), errors = Json::array();
    int count = 0, errorCount = 0;
    std::set<std::string> seenZones;
    for (auto &d : s.domains.arr()) {
      std::string host, port;
      splitDomain(d.str(), host, port);
      if (host.rfind("*.", 0) == 0) continue;
      dns::ZoneRef zone;
      std::string err;
      if (!dns::findZoneForHost(host, zone, err)) continue;
      seenZones.insert(zone.id);
      std::vector<std::string> one = {host};
      std::vector<std::string> recErrors;
      int n = dns::createSiteRecords(zone, one, ip, req.user, recErrors);
      count += n;
      if (n > 0) created.push(host);
      for (auto &e : recErrors) {
        errors.push(e);
        errorCount++;
      }
    }
    if (!seenZones.empty()) {
      auditLog("dns.site-records", "site:" + std::to_string(s.id), errorCount == 0 ? "ok" : "warn",
               "创建 " + std::to_string(count) + " 条解析记录，失败 " + std::to_string(errorCount), &req);
    }
    Json dnsInfo = Json::object();
    dnsInfo["created"] = created;
    dnsInfo["errors"] = errors;
    dnsInfo["count"] = count;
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
  fillFromBody(s, body, ws);
  if (body.contains("name")) {
    std::string newName = util::sanitizeName(util::trim(body.at("name").str()));
    if (newName != s.name) {
      if (!db().query("SELECT id FROM sites WHERE name=? AND id<>?", {newName, std::to_string(s.id)}).empty())
        fail("站点名称已存在");
      auto old = siteFile(ws, s.name);
      if (util::exists(old)) ::rename(old.c_str(), siteFile(ws, newName).c_str());
      if (util::isDir(certsDir() + "/" + s.name)) {
        util::execArgs({"mv", certsDir() + "/" + s.name, certsDir() + "/" + newName}, 10);
      }
      s.name = newName;
    }
  }
  db().insert("UPDATE sites SET name=?,type=?,domains=?,root=?,proxy_target=?,proxy_opts=?,rewrite=?,remark=?,"
              "force_https=?,rewrite_rules=?,waf=? WHERE id=?",
              {s.name, s.type, s.domains.dump(), s.root, s.proxyTarget, s.proxyOpts.dump(), s.rewrite.dump(), s.remark,
               std::to_string(s.forceHttps), s.rewriteRules, std::to_string(s.waf), std::to_string(s.id)});
  applySite(s, ws);
  recordSiteHistory(ws, s.name, "update");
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
    db().insert("DELETE FROM sites WHERE id=?", {std::to_string(s.id)});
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
  if (reset) {
    s.customConfig = 0;
    s.customConf.clear();
  } else {
    s.customConfig = 1;
    s.customConf = content;
  }
  db().insert("UPDATE sites SET custom_config=?,custom_conf=? WHERE id=?", {std::to_string(s.customConfig), s.customConf, std::to_string(s.id)});
  applySite(s, ws);
  recordSiteHistory(ws, s.name, "save");
  Json j = Json::object();
  j["saved"] = true;
  return Response::ok(j);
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
  if (util::exists(path)) {
    std::ifstream in(path, std::ios::binary);
    in.seekg(0, std::ios::end);
    std::streamoff size = in.tellg();
    std::streamoff start = size > std::streamoff(512 * 1024) ? size - 512 * 1024 : 0;
    in.seekg(start);
    std::string content(size_t(size - start), '\0');
    in.read(content.data(), std::streamsize(content.size()));
    content.resize(size_t(in.gcount()));
    auto all = util::splitLines(content);
    size_t from = all.size() > lines ? all.size() - lines : 0;
    for (size_t i = from; i < all.size(); ++i) arr.push(all[i]);
  }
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
      // "18/Dec/2026:01:23:45 +0800" -> "12-18 01:00"
      if (tm.size() >= 17) {
        std::string key = tm.substr(3, 3) + " " + tm.substr(7, 2) + " " + tm.substr(12, 2) + ":00";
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
    check(util::writeFileAtomic(certPath(s.name), cert, 0644), "无法写入证书");
    check(util::writeFileAtomic(keyPath(s.name), key, 0600), "无法写入私钥");
    auto c = util::execArgs({"openssl", "x509", "-in", certPath(s.name), "-noout"}, 10);
    if (c.code != 0) fail("证书解析失败：" + c.out);
    auto k = util::execArgs({"openssl", "pkey", "-in", keyPath(s.name), "-noout"}, 10);
    if (k.code != 0) fail("私钥解析失败：" + k.out);
    auto m1 = util::execArgs({"openssl", "x509", "-in", certPath(s.name), "-noout", "-pubkey"}, 10);
    auto m2 = util::execArgs({"openssl", "pkey", "-in", keyPath(s.name), "-pubout"}, 10);
    if (m1.code == 0 && m2.code == 0 && util::trim(m1.out) != util::trim(m2.out))
      fail("证书与私钥不匹配");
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

// ------------------------- WAF -------------------------

const char *kWafLua = R"LUA(
-- Wushang Panel WAF (OpenResty access_by_lua_file)
local cfg = dofile(WAF_CONFIG_PATH)
if cfg.enabled == false then return end
local ip = ngx.var.remote_addr or ""
if cfg.ip_whitelist[ip] then return end
local function block(rule)
    local ua = ngx.var.http_user_agent or "-"
    local f = io.open(cfg.log_file, "a")
    if f then
        f:write(string.format("%s\t%s\t%s\t%s\t%s\t%s\n", os.date("%Y-%m-%d %H:%M:%S"), ip,
            ngx.var.host or "-", ngx.var.request_uri or "-", rule, string.gsub(ua, "[\r\n\t]", " ")))
        f:close()
    end
    ngx.status = cfg.block_status
    ngx.header["Content-Type"] = "text/html; charset=utf-8"
    ngx.say("<html><head><title>" .. tostring(cfg.block_status) .. " Forbidden</title></head><body><h1>" ..
        tostring(cfg.block_status) .. " Forbidden</h1><p>Request blocked by Wushang WAF: " .. rule .. "</p></body></html>")
    return ngx.exit(cfg.block_status)
end
if cfg.ip_blacklist[ip] then return block("ip_blacklist") end
if cfg.rules.cc then
    local dict = ngx.shared.wushang_waf
    if dict then
        local key = "cc:" .. ip .. ":" .. os.date("%Y%m%d%H%M")
        local n = dict:incr(key, 1, 0, 120)
        if n and n > cfg.cc_rate then return block("cc_rate") end
    end
end
local uri = ngx.var.request_uri or ""
local okd, decoded = pcall(ngx.unescape_uri, uri)
if not okd or not decoded then decoded = uri end
decoded = decoded:gsub("+", " ")
local body = ""
if ngx.req.get_method() == "POST" then
    ngx.req.read_body()
    body = ngx.req.get_body_data()
    if not body then
        local fname = ngx.req.get_body_file()
        if fname then
            local f = io.open(fname, "rb")
            if f then body = f:read("*a") or ""; f:close() end
        end
    end
    if not body then body = "" end
end
if #body > 65536 then body = string.sub(body, 1, 65536) end
local target = uri .. " " .. decoded .. " " .. body
local function match(pattern)
    if not pattern or pattern == "" then return false end
    local ok, from = pcall(ngx.re.find, target, pattern, "ijo")
    return ok and from ~= nil
end
if cfg.rules.sql and match([[(\bunion\b.{0,20}\bselect\b|\bselect\b.{0,40}\bfrom\b|\binsert\s+into\b|\bdelete\s+from\b|\bdrop\s+table\b|\bupdate\b.{0,30}\bset\b|\bsleep\s*\(|\bbenchmark\s*\(|information_schema|\bload_file\s*\(|into\s+outfile|\bwaitfor\s+delay\b|order\s+by\s+\d+)]]) then return block("sql_injection") end
if cfg.rules.xss and match([[(\<script|javascript\s*:|onerror\s*=|onload\s*=|eval\s*\(|document\.cookie|alert\s*\(|\<iframe|srcdoc=)]]) then return block("xss") end
if cfg.rules.path and match([[(\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self/environ|\.\.%2f|\.\.%5c)]]) then return block("path_traversal") end
if cfg.rules.cmd and match([[(;\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh)\b|\$\(|\|\s*(cat|ls|id|whoami|bash|sh|nc)\b)]]) then return block("command_injection") end
if cfg.rules.scanner then
    local ua = ngx.var.http_user_agent or ""
    if ua ~= "" then
        local ok, from = pcall(ngx.re.find, ua, [[(sqlmap|nikto|nmap|masscan|acunetix|nessus|openvas|dirbuster|gobuster|wpscan|zmeu|w3af)]], "ijo")
        if ok and from ~= nil then return block("scanner_ua") end
    end
end
for i = 1, #cfg.custom do
    local pat = cfg.custom[i]
    if pat ~= "" then
        local ok, res = pcall(ngx.re.find, target, pat, "ijo")
        if ok and res ~= nil then return block("custom_" .. tostring(i)) end
    end
end
)LUA";

std::string wafLogPath();
void writeWafLua(const WebServer &ws) {
  if (!ws.isOpenResty) return;
  util::mkdirp(ws.wafDir);
  util::mkdirp(logsDir());
  auto script = std::string(kWafLua);
  script = util::replaceAll(script, "WAF_CONFIG_PATH", util::jsonQuote(ws.wafDir + "/waf_config.lua"));
  util::writeFileAtomic(ws.wafDir + "/waf.lua", script, 0644);
  writeWafConfig(ws);
  std::string lp = wafLogPath();
  if (!util::exists(lp)) {
    std::ofstream f(lp, std::ios::app);
    f.close();
  }
  ::chmod(lp.c_str(), 0666);
}

bool wafRuleOn(const Json &rules, const std::string &id) {
  if (rules.isObject() && rules.contains(id)) return rules.at(id).asBool(true);
  if (rules.isArray()) {
    if (rules.size() == 0) return true;
    for (auto &x : rules.arr())
      if (x.str() == id) return true;
    return false;
  }
  return true;
}

void writeWafConfig(const WebServer &ws) {
  if (!ws.isOpenResty) return;
  util::mkdirp(ws.wafDir);
  Json rules = Json::parseOr(getSetting("waf_rules", "[]"), Json::array());
  auto ruleOn = [&](const std::string &id) { return wafRuleOn(rules, id); };
  std::string s;
  s += "-- generated by wushang-panel, do not edit\nreturn {\n";
  s += std::string("  enabled = ") + (getSetting("waf_enabled", "0") == "1" ? "true" : "false") + ",\n";
  s += "  rules = { sql = " + std::string(ruleOn("sql") ? "true" : "false") + ", xss = " +
       (ruleOn("xss") ? "true" : "false") + ", path = " + (ruleOn("path") ? "true" : "false") + ", cmd = " +
       (ruleOn("cmd") ? "true" : "false") + ", scanner = " + (ruleOn("scanner") ? "true" : "false") + ", cc = " +
       (getSetting("waf_cc_enabled", "1") == "1" ? "true" : "false") + " },\n";
  int rate = 120;
  try {
    rate = std::stoi(getSetting("waf_cc_rate", "120"));
  } catch (...) {
  }
  s += "  cc_rate = " + std::to_string(rate) + ",\n  block_status = 403,\n";
  s += "  log_file = " + util::jsonQuote(panelRoot() + "/logs/waf.log") + ",\n";
  std::string blacklist, whitelist;
  for (auto &r : db().query("SELECT ip,mode FROM waf_ips")) {
    if (r.get("mode") == "block") blacklist += "[\"" + r.get("ip") + "\"] = true, ";
    else whitelist += "[\"" + r.get("ip") + "\"] = true, ";
  }
  s += "  ip_blacklist = { " + blacklist + "},\n  ip_whitelist = { " + whitelist + "},\n";
  s += "  custom = {\n";
  Json custom = Json::parseOr(getSetting("waf_custom", "[]"), Json::array());
  for (auto &c : custom.arr()) {
    std::string pat = c.str();
    if (pat.empty()) continue;
    // Lua long-bracket string: use [==[ ]==] to avoid collisions
    s += "    [==[" + pat + "]==],\n";
  }
  s += "  },\n}\n";
  util::writeFileAtomic(ws.wafDir + "/waf_config.lua", s, 0644);
}

const char *kRuleIds[] = {"sql", "xss", "path", "cmd", "scanner", "cc"};
const char *kRuleNames[] = {"SQL 注入防护", "XSS 跨站脚本防护", "目录穿越防护", "命令注入防护", "恶意扫描器 UA 拦截", "CC 频率限制"};

std::string wafLogPath() { return panelRoot() + "/logs/waf.log"; }

Json parseWafLogs(size_t maxLines) {
  Json arr = Json::array();
  std::string path = wafLogPath();
  if (!util::exists(path)) return arr;
  std::ifstream in(path, std::ios::binary);
  in.seekg(0, std::ios::end);
  std::streamoff size = in.tellg();
  std::streamoff start = size > std::streamoff(512 * 1024) ? size - 512 * 1024 : 0;
  in.seekg(start);
  std::string content(size_t(size - start), '\0');
  in.read(content.data(), std::streamsize(content.size()));
  content.resize(size_t(in.gcount()));
  auto lines = util::splitLines(content);
  size_t from = lines.size() > maxLines ? lines.size() - maxLines : 0;
  for (size_t i = lines.size(); i > from; --i) {
    auto &line = lines[i - 1];
    auto parts = util::split(line, '\t', true);
    if (parts.size() < 5) continue;
    Json o = Json::object();
    o["time"] = parts[0];
    o["ip"] = parts[1];
    o["host"] = parts[2];
    o["uri"] = parts[3];
    o["rule"] = parts[4];
    o["ua"] = parts.size() > 5 ? parts[5] : "";
    arr.push(o);
  }
  return arr;
}

Response wafGet(Request &req) {
  (void)req;
  auto ws = detectWebServer();
  Json rules = Json::parseOr(getSetting("waf_rules", "[]"), Json::object());
  auto ruleOn = [&](const std::string &id) { return wafRuleOn(rules, id); };
  Json data = Json::object();
  data["openresty"] = ws.isOpenResty && ws.installed;
  data["enabled"] = getSetting("waf_enabled", "0") == "1";
  data["cc_enabled"] = getSetting("waf_cc_enabled", "1") == "1";
  data["cc_rate"] = getSetting("waf_cc_rate", "120");
  Json rl = Json::array();
  for (size_t i = 0; i < 6; ++i) {
    Json r = Json::object();
    r["id"] = kRuleIds[i];
    r["name"] = kRuleNames[i];
    r["enabled"] = ruleOn(kRuleIds[i]);
    rl.push(r);
  }
  data["rules"] = rl;
  data["custom"] = Json::parseOr(getSetting("waf_custom", "[]"), Json::array());
  Json ips = Json::array();
  for (auto &row : db().query("SELECT id,ip,mode,remark,created FROM waf_ips ORDER BY id DESC")) {
    Json o = Json::object();
    o["id"] = row.getInt("id");
    o["ip"] = row.get("ip");
    o["mode"] = row.get("mode");
    o["remark"] = row.get("remark");
    o["created"] = row.getInt("created");
    ips.push(o);
  }
  data["ips"] = ips;
  data["attacks"] = parseWafLogs(50);
  return Response::ok(data);
}

Response wafSet(Request &req) {
  auto body = req.json();
  auto ws = detectWebServer();
  check(ws.isOpenResty && ws.installed, "WAF 依赖 OpenResty，请先编译安装 OpenResty");
  if (body.contains("enabled")) setSetting("waf_enabled", body.at("enabled").asBool() ? "1" : "0");
  if (body.contains("cc_enabled")) setSetting("waf_cc_enabled", body.at("cc_enabled").asBool() ? "1" : "0");
  if (body.contains("cc_rate")) {
    int r = int(body.at("cc_rate").asInt(120));
    check(r >= 1 && r <= 100000, "CC 阈值范围 1-100000");
    setSetting("waf_cc_rate", std::to_string(r));
  }
  if (body.contains("rules") && body.at("rules").isObject()) {
    Json rules = Json::object();
    for (auto &[k, v] : body.at("rules").obj()) rules[k] = v.asBool();
    setSetting("waf_rules", rules.dump());
  }
  if (body.contains("custom")) {
    Json arr = Json::array();
    if (body.at("custom").isArray()) {
      for (auto &c : body.at("custom").arr()) {
        std::string pat = util::trim(c.isString() ? c.asString() : c.dump());
        if (!pat.empty()) arr.push(pat);
      }
    }
    setSetting("waf_custom", arr.dump());
  }
  ensureWebConfigs(ws);
  writeWafLua(ws);
  if (webPid(ws)) reloadWeb(ws, false);
  Json data = Json::object();
  data["saved"] = true;
  return Response::ok(data);
}

Response wafIpAdd(Request &req) {
  auto body = req.json();
  std::string ip = util::trim(body.at("ip").str());
  std::string mode = body.at("mode").str("block");
  std::string remark = body.at("remark").str();
  check(!ip.empty() && ip.size() <= 64, "请输入 IP 地址");
  for (char c : ip)
    if (!(isxdigit((unsigned char)c) || c == ':' || c == '.' || c == '/')) fail("IP 格式无效");
  check(mode == "block" || mode == "allow", "模式无效");
  db().insert("INSERT INTO waf_ips(ip,mode,remark,created) VALUES(?,?,?,?)",
              {ip, mode, remark, std::to_string(util::nowSec())});
  auto ws = detectWebServer();
  if (ws.isOpenResty && ws.installed) {
    writeWafLua(ws);
    if (webPid(ws)) reloadWeb(ws, false);
  }
  return Response::ok();
}

Response wafIpDelete(Request &req) {
  db().insert("DELETE FROM waf_ips WHERE id=?", {req.param("id")});
  auto ws = detectWebServer();
  if (ws.isOpenResty && ws.installed) {
    writeWafLua(ws);
    if (webPid(ws)) reloadWeb(ws, false);
  }
  return Response::ok();
}

Response wafLogs(Request &req) {
  size_t lines = 200;
  try {
    lines = std::clamp<size_t>(std::stoull(req.queryParam("lines", "200")), 1, 2000);
  } catch (...) {
  }
  return Response::ok(parseWafLogs(lines));
}

Response wafLogsClear(Request &req) {
  (void)req;
  std::ofstream out(wafLogPath(), std::ios::trunc);
  return Response::ok();
}

} // namespace

bool stageSiteCertFiles(const std::string &siteId, const std::string &certFile, const std::string &keyFile,
                        std::string &err) {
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
    if (!util::writeFileAtomic(certPath(s.name), cert, 0644) || !util::writeFileAtomic(keyPath(s.name), key, 0600)) {
      err = "写入站点证书失败";
      return false;
    }
    auto c = util::execArgs({"openssl", "x509", "-in", certPath(s.name), "-noout"}, 10);
    if (c.code != 0) {
      err = "证书解析失败：" + c.out;
      return false;
    }
    auto k = util::execArgs({"openssl", "pkey", "-in", keyPath(s.name), "-noout"}, 10);
    if (k.code != 0) {
      err = "私钥解析失败：" + k.out;
      return false;
    }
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
                     std::string &err) {
  try {
    auto s = loadSite(siteId);
    auto ws = detectWebServer();
    if (hadCert) {
      util::mkdirp(certsDir() + "/" + s.name);
      util::writeFileAtomic(certPath(s.name), certPem, 0644);
      util::writeFileAtomic(keyPath(s.name), keyPem, 0600);
      s.ssl = 1;
      db().insert("UPDATE sites SET ssl=1 WHERE id=?", {siteId});
    } else {
      ::unlink(certPath(s.name).c_str());
      ::unlink(keyPath(s.name).c_str());
      s.ssl = 0;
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
  r.add("GET", "/api/sites/:id", sitesDetail);
  r.add("POST", "/api/sites/:id", sitesUpdate);
  r.add("POST", "/api/sites/:id/action", sitesAction);
  r.add("GET", "/api/sites/:id/config", sitesConfigGet);
  r.add("POST", "/api/sites/:id/config", sitesConfigSet);
  r.add("GET", "/api/sites/:id/logs", sitesLogs);
  r.add("GET", "/api/sites/:id/stats", sitesStats);
  r.add("GET", "/api/sites/:id/ssl", sitesSslGet);
  r.add("POST", "/api/sites/:id/ssl", sitesSslSet);
  r.add("GET", "/api/waf", wafGet);
  r.add("POST", "/api/waf/settings", wafSet);
  r.add("POST", "/api/waf/ips", wafIpAdd);
  r.add("DELETE", "/api/waf/ips/:id", wafIpDelete);
  r.add("GET", "/api/waf/logs", wafLogs);
  r.add("POST", "/api/waf/logs/clear", wafLogsClear);
}

} // namespace panel