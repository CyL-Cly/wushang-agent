#include "sites/web.hpp"
#include "webserver/manager.hpp"
#include <cctype>
#include <chrono>
#include <dirent.h>
#include <filesystem>
#include <fstream>
#include <sstream>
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

// The last brace may belong to a stream/mail block or to a commented example.
size_t httpBlockEnd(const std::string &text) {
  size_t depth = 0;
  char quote = 0;
  std::string header;
  for (size_t i = 0; i < text.size(); ++i) {
    const char c = text[i];
    if (c == '\\') {
      ++i;
    } else if (quote) {
      if (c == quote) quote = 0;
    } else if (c == '"' || c == '\'') {
      quote = c;
    } else if (c == '#') {
      i = text.find('\n', i);
      if (i == std::string::npos) break;
    } else if (c == '{') {
      ++depth;
    } else if (c == '}') {
      if (!depth) break;
      if (--depth == 0) {
        if (header == "http") return i;
        header.clear();
      }
    } else if (!depth && c == ';') {
      header.clear();
    } else if (!depth && !std::isspace(static_cast<unsigned char>(c))) {
      header += c;
    }
  }
  return std::string::npos;
}

bool includesSniFallback(const std::string &main, const std::string &http) {
  std::istringstream input(main);
  std::string line;
  while (std::getline(input, line)) {
    std::istringstream tokens(line.substr(0, line.find('#')));
    std::string directive, path;
    if (tokens >> directive >> path && directive == "include" &&
        (path == http + "/*.conf;" || path == http + "/0.sni_reject.conf;"))
      return true;
  }
  return false;
}

} // namespace

WebServer makeWebServer(const std::string &id) {
  auto d = webserver::resolveWebServer(id);
  WebServer ws;
  ws.id = d.id;
  ws.display = d.display;
  ws.prefix = d.prefix;
  ws.bin = d.bin;
  ws.confDir = d.confDir;
  ws.confPath = d.confPath;
  ws.sitesDir = d.sitesDir;
  ws.wafDir = d.wafDir;
  ws.logDir = d.logDir;
  ws.pidFile = d.pidFile;
  ws.unit = d.unit;
  ws.version = d.version;
  ws.rawVersion = d.rawVersion;
  ws.installed = d.installed;
  ws.isOpenResty = d.isOpenResty;
  ws.managed = d.managed;
  ws.systemPackage = d.systemPackage;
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

  // `nginx -V` reports the TLS library the binary was linked against, e.g.
  // "built with OpenSSL 3.5.1 1 Jul 2025". Only OpenSSL 3.5+ accepts the
  // X25519MLKEM768 group; a BoringSSL / LibreSSL build has no such group.
  static const std::string marker = "built with OpenSSL ";
  auto at = vOut.find(marker);
  if (at != std::string::npos) {
    auto rest = vOut.substr(at + marker.size());
    auto end = rest.find_first_of(" \t\r\n");
    auto tls = rest.substr(0, end);
    if (!tls.empty()) c.pqGroups = webserver::compareVersions(tls, "3.5.0") >= 0;
  }
  return c;
}

WebCaps detectWebCaps(const WebServer &ws) {
  WebCaps c;
  if (!ws.installed) return c;
  auto r = util::execArgs({ws.bin, "-V"}, 10);
  c = capsFromOutput(r.out);
  const auto http = ws.confDir + "/wushang/http";
  c.sniRejectDefault = ws.isOpenResty && util::exists(http + "/0.sni_reject.conf") &&
                       includesSniFallback(util::readSmall(ws.confPath, 4 << 20), http);
  return c;
}

std::string htpasswdDir(const WebServer &ws) {
  return ws.confDir + "/wushang/htpasswd";
}

std::string htpasswdFile(const WebServer &ws, const std::string &site) {
  return htpasswdDir(ws) + "/" + site + ".htpasswd";
}

int64_t webPid(const WebServer &ws) {
  if (!ws.installed) return 0;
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
  // pid file missing/stale: scan /proc directly to find the oldest (lowest PID) matching master process.
  int64_t best = 0;
  DIR *d = ::opendir("/proc");
  if (d) {
    while (struct dirent *ent = ::readdir(d)) {
      const char *name = ent->d_name;
      if (!std::isdigit(static_cast<unsigned char>(name[0]))) continue;
      bool allDigits = true;
      for (const char *c = name; *c; ++c) {
        if (!std::isdigit(static_cast<unsigned char>(*c))) {
          allDigits = false;
          break;
        }
      }
      if (!allDigits) continue;
      int64_t q = 0;
      try {
        q = std::stoll(name);
      } catch (...) {
        continue;
      }
      if (q <= 0 || (best > 0 && q >= best)) continue;
      if (looksLikeWeb(q)) best = q;
    }
    ::closedir(d);
  }
  return best;
}

std::string webVersion(const WebServer &ws) {
  if (!ws.installed) return "";
  if (!ws.rawVersion.empty()) return ws.rawVersion;
  auto r = util::execArgs({ws.bin, "-v"}, 5);
  std::string out = util::trim(firstLine(r.out));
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
    if (ws.isOpenResty) {
      snippet += "    lua_shared_dict wushang_waf 10m;\n";
      const auto http = ws.confDir + "/wushang/http";
      if (ws.prefix == webserver::prefixOf("openresty") && util::exists(http + "/0.sni_reject.conf") &&
          !includesSniFallback(content, http))
        snippet += "    include " + http + "/*.conf;\n";
    }
    snippet += "    include " + ws.sitesDir + "/*.conf;\n    # wushang-panel end\n";
    auto pos = httpBlockEnd(content);
    if (pos == std::string::npos) return;
    content.insert(pos, snippet);
    changed = true;
  }
  if (changed) check(util::writeFileAtomic(ws.confPath, content, 0644), "无法写入 Web 服务器主配置");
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

bool controlWebServer(const WebServer &ws, const std::string &action, std::string &output) {
  output.clear();
  if (!ws.installed) {
    output = "尚未安装 " + ws.display;
    return false;
  }
  bool hasUnit = util::isDir("/run/systemd/system") && webserver::isNativeSystemdUnit(ws.unit);
  util::ExecResult r;
  if (action == "start") {
    if (webPid(ws) > 0) {
      output = "Web 服务器已在运行";
      return true;
    }
    r = hasUnit ? util::execArgs({"systemctl", "start", ws.unit}, 30) : util::execArgs({ws.bin, "-c", ws.confPath}, 20);
  } else if (action == "stop") {
    if (webPid(ws) == 0) {
      output = "Web 服务器未在运行";
      return true;
    }
    r = hasUnit ? util::execArgs({"systemctl", "stop", ws.unit}, 30)
                : util::execArgs({ws.bin, "-s", "quit", "-c", ws.confPath}, 20);
    if (!hasUnit && r.code == 0) {
      for (int i = 0; i < 30 && webPid(ws) > 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  } else if (action == "reload") {
    if (webPid(ws) == 0) {
      output = "Web 服务器未在运行";
      return false;
    }
    r = hasUnit ? util::execArgs({"systemctl", "reload", ws.unit}, 30)
                : util::execArgs({ws.bin, "-s", "reload", "-c", ws.confPath}, 20);
  } else if (action == "restart") {
    if (hasUnit) {
      r = util::execArgs({"systemctl", "restart", ws.unit}, 30);
    } else {
      std::string testOut;
      if (!testWebOk(ws, testOut)) {
        output = "配置测试失败，已取消重启：\n" + testOut;
        return false;
      }
      if (webPid(ws) > 0) {
        util::execArgs({ws.bin, "-s", "quit", "-c", ws.confPath}, 15);
        for (int i = 0; i < 30 && webPid(ws) > 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
      }
      r = util::execArgs({ws.bin, "-c", ws.confPath}, 20);
    }
  } else {
    output = "未知操作：" + action;
    return false;
  }
  output = r.out + (r.code == 0 ? "" : "\n(exit " + std::to_string(r.code) + ")");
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
    bool hasUnit = util::isDir("/run/systemd/system") && webserver::isNativeSystemdUnit(ws.unit);
    util::ExecResult r;
    if (hasUnit) r = util::execArgs({"systemctl", "start", ws.unit}, 30);
    else r = util::execArgs({ws.bin, "-c", ws.confPath}, 15);
    if (r.code != 0) fail("启动 Web 服务器失败：" + r.out);
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
  }
}

std::string siteFile(const WebServer &ws, const std::string &name) { return ws.sitesDir + "/" + name + ".conf"; }
std::string certPath(const std::string &site) { return certsDir() + "/" + site + "/fullchain.pem"; }
std::string keyPath(const std::string &site) { return certsDir() + "/" + site + "/privkey.pem"; }

} // namespace panel::sites
