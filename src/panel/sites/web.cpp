#include "sites/web.hpp"
#include "webserver/manager.hpp"
#include <chrono>
#include <filesystem>
#include <thread>
#include <unistd.h>

namespace panel::sites {

namespace {

// Only the first line ("nginx version: openresty/1.27.1.2") carries the version;
// the configure arguments below it contain slashes that would confuse parsing.
std::string firstLine(const std::string &s) {
  auto eol = s.find('\n');
  return eol == std::string::npos ? s : s.substr(0, eol);
}

} // namespace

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

WebCaps capsFromOutput(const std::string &vOut) {
  WebCaps c;
  auto args = webserver::parseConfigureArgs(vOut);
  auto has = [&](const std::string &needle) {
    for (const auto &a : args)
      if (a == needle || util::startsWith(a, needle + "=")) return true;
    return false;
  };
  c.gzip = !has("--without-http_gzip_module");
  c.authBasic = !has("--without-http_auth_basic_module");
  c.access = !has("--without-http_access_module");
  c.referer = !has("--without-http_referer_module");
  c.limitReq = !has("--without-http_limit_req_module");
  c.http3 = has("--with-http_v3_module");
  for (const auto &a : args)
    if (util::lower(a).find("brotli") != std::string::npos) c.brotli = true;

  std::string version = webserver::parseVersionBanner(firstLine(vOut));
  // Unknown version: assume a current build so `http2 on;` stays the default.
  if (!version.empty()) {
    c.http2Directive = webserver::compareVersions(version, "1.25.1") >= 0;
    if (c.http3) c.http3 = webserver::compareVersions(version, "1.25.0") >= 0;
  }
  return c;
}

WebCaps detectWebCaps(const WebServer &ws) {
  WebCaps c;
  if (!ws.installed) return c;
  auto r = util::execArgs({ws.bin, "-V"}, 10);
  return capsFromOutput(r.out);
}

std::string htpasswdDir(const WebServer &ws) {
  return ws.prefix + (ws.isOpenResty ? "/nginx" : "") + "/conf/wushang/htpasswd";
}

std::string htpasswdFile(const WebServer &ws, const std::string &site) {
  return htpasswdDir(ws) + "/" + site + ".htpasswd";
}

int64_t webPid(const WebServer &ws) {
  auto looksLikeWeb = [&](int64_t pid) -> bool {
    std::string dir = "/proc/" + std::to_string(pid);
    if (!util::isDir(dir)) return false;
    std::string cmd = util::readSmall(dir + "/cmdline", 4096);
    // Guard against pid reuse: only trust the pid if it is actually the web server binary.
    std::string binName = std::filesystem::path(ws.bin).filename().string();
    return (!ws.bin.empty() && cmd.find(ws.bin) != std::string::npos) ||
           (!binName.empty() && cmd.find(binName) != std::string::npos);
  };
  std::string pid = util::trim(util::readSmall(ws.pidFile, 64));
  int64_t p = 0;
  if (!pid.empty() && pid.find_first_not_of("0123456789") == std::string::npos) {
    try {
      p = std::stoll(pid);
    } catch (...) {
      p = 0;
    }
  }
  if (p > 0 && looksLikeWeb(p)) return p;
  // pid file missing/stale: locate the master process by its binary path
  auto r = util::execArgs({"pgrep", "-o", "-f", ws.bin}, 5);
  if (r.code == 0) {
    auto lines = util::splitLines(r.out);
    if (!lines.empty()) {
      try {
        int64_t q = std::stoll(util::trim(lines[0]));
        if (q > 0 && looksLikeWeb(q)) return q;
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
    // Replace an active `pid ...;` directive in place: prepending another one
    // (or only handling the commented `#pid` form) leaves duplicate / stale
    // pid paths in the main configuration.
    size_t lineStart = 0;
    bool replaced = false;
    while (lineStart <= content.size()) {
      auto eol = content.find('\n', lineStart);
      if (eol == std::string::npos) eol = content.size();
      std::string line = content.substr(lineStart, eol - lineStart);
      auto first = line.find_first_not_of(" \t");
      if (first != std::string::npos) {
        auto last = line.find_last_not_of(" \t\r");
        std::string trimmed = line.substr(first, last - first + 1);
        // Ignore a trailing comment: `pid /run/nginx.pid; # managed` is still active.
        auto hash = trimmed.find('#');
        std::string code = hash == std::string::npos ? trimmed : trimmed.substr(0, hash);
        while (!code.empty() && (code.back() == ' ' || code.back() == '\t' || code.back() == '\r')) code.pop_back();
        bool activePid = code.rfind("pid", 0) == 0 && code.size() > 3 &&
                         (code[3] == ' ' || code[3] == '\t') && code.back() == ';';
        bool commentedPid = false;
        if (hash != std::string::npos) {
          std::string after = util::trim(trimmed.substr(hash + 1));
          commentedPid = after.rfind("pid", 0) == 0 && after.size() > 3 && (after[3] == ' ' || after[3] == '\t');
        }
        if (activePid || commentedPid) {
          content.replace(lineStart + first, eol - lineStart - first, pidLine);
          replaced = true;
          break;
        }
      }
      if (eol == content.size()) break;
      lineStart = eol + 1;
    }
    if (!replaced) content = pidLine + "\n" + content;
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

void reloadWeb(const WebServer &ws, bool allowStart) {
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
    bool hasUnit = util::isDir("/run/systemd/system") &&
                   util::exists("/etc/systemd/system/" + unit + ".service");
    if (hasUnit) r = util::execArgs({"systemctl", "start", unit}, 30);
    else r = util::execArgs({ws.bin, "-c", ws.confPath}, 15);
    if (r.code != 0) fail("启动 Web 服务器失败：" + r.out);
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
  }
}

std::string siteFile(const WebServer &ws, const std::string &name) { return ws.sitesDir + "/" + name + ".conf"; }
std::string certPath(const std::string &site) { return certsDir() + "/" + site + "/fullchain.pem"; }
std::string keyPath(const std::string &site) { return certsDir() + "/" + site + "/privkey.pem"; }

} // namespace panel::sites