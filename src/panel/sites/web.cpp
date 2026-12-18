#include "sites/web.hpp"
#include <chrono>
#include <thread>
#include <unistd.h>

namespace panel::sites {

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