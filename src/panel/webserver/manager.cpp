#include "safe_archive.hpp"
#include "webserver/manager.hpp"
#include "api.hpp"
#include "util.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <regex>
#include <set>
#include <unistd.h>

namespace fs = std::filesystem;

namespace panel::webserver {

// ------------------------- catalogue -------------------------

const std::vector<ModuleInfo> &moduleCatalog() {
  static const std::vector<ModuleInfo> catalog = {
      {"http_ssl", "SSL/TLS", "--with-http_ssl_module", "HTTPS 站点与证书部署必需"},
      {"http_v2", "HTTP/2", "--with-http_v2_module", "HTTP/2 支持"},
      {"http_v3", "HTTP/3", "--with-http_v3_module", "QUIC 与 HTTP/3，需 1.25.0 及以上版本"},
      {"stream", "Stream", "--with-stream --with-stream_ssl_module", "TCP/UDP 转发与四层代理"},
      {"stream_ssl_preread", "TLS 预读", "--with-stream_ssl_preread_module", "在四层代理中读取 SNI 和 ALPN，自动启用 Stream"},
      {"image_filter", "图片处理", "--with-http_image_filter_module", "通过 GD 缩放和裁剪图片"},
      {"realip", "真实 IP", "--with-http_realip_module", "从反向代理头还原客户端 IP"},
      {"gzip_static", "Gzip 静态", "--with-http_gzip_static_module", "直接发送预压缩文件"},
      {"stub_status", "状态页", "--with-http_stub_status_module", "连接数与请求统计"},
      {"sub", "内容替换", "--with-http_sub_module", "响应内容字符串替换"},
      {"secure_link", "安全链接", "--with-http_secure_link_module", "带签名与过期时间的下载链接"},
      {"mp4", "流媒体", "--with-http_mp4_module --with-http_flv_module", "MP4/FLV 伪流"},
      {"dav", "WebDAV", "--with-http_dav_module", "PUT/DELETE 等 WebDAV 方法"},
      {"addition", "追加内容", "--with-http_addition_module", "在响应前后追加内容"},
      {"gunzip", "Gunzip", "--with-http_gunzip_module", "为不支持 gzip 的客户端解压"},
      {"auth_request", "鉴权子请求", "--with-http_auth_request_module", "把鉴权交给后端接口"},
      {"random_index", "随机首页", "--with-http_random_index_module", "目录随机首页"},
      {"slice", "分片", "--with-http_slice_module", "大文件分片缓存"},
  };
  return catalog;
}

const std::vector<AddonInfo> &addonCatalog() {
  static const std::vector<AddonInfo> catalog = {
      {"brotli", "Brotli 压缩", "ngx_brotli：Google Brotli 压缩，站点设置中的 Brotli 依赖此模块", true, true, "ngx_brotli"},
      {"vts", "流量统计 VTS", "nginx-module-vts：按虚拟主机统计请求数、流量与状态码", true, true, "nginx-module-vts"},
      {"cache-purge", "缓存清理", "ngx_cache_purge：proxy_cache_purge 按 URL 清理代理缓存", true, true, "ngx_cache_purge"},
      {"concat", "静态资源合并", "nginx-http-concat：用 ?__go 语法合并多个静态文件", true, true, "nginx-http-concat"},
      {"rtmp", "RTMP 流媒体", "nginx-rtmp-module：RTMP / HLS 推拉流", true, true, "nginx-rtmp-module"},
      {"echo", "Echo 模块", "echo / echo_location 等指令（OpenResty 已内置）", true, false, "echo-nginx-module"},
      {"headers-more", "Headers More", "更灵活的请求/响应头操作（OpenResty 已内置）", true, false, "headers-more-nginx-module"},
      {"set-misc", "Set Misc", "更多变量设置指令，依赖 ngx_devel_kit（OpenResty 已内置）", true, false, "set-misc-nginx-module"},
  };
  return catalog;
}

namespace {

const AddonInfo *findAddon(const std::string &id) {
  for (const auto &a : addonCatalog())
    if (id == a.id) return &a;
  return nullptr;
}

} // namespace

bool knownModule(const std::string &id) {
  for (const auto &m : moduleCatalog())
    if (id == m.id) return true;
  return false;
}

bool knownAddon(const std::string &id) { return findAddon(id) != nullptr; }

bool addonAvailable(const std::string &serverId, const std::string &addonId) {
  const AddonInfo *a = findAddon(addonId);
  if (!a) return false;
  if (serverId == "openresty") return a->openresty;
  if (serverId == "nginx") return a->nginx;
  return false;
}

std::vector<std::string> defaultModules() {
  return {"http_ssl", "http_v2", "realip", "gzip_static", "stub_status", "sub"};
}

std::vector<std::string> fixedModules(const std::string &id) {
  auto m = defaultModules();
  m.push_back("stream");
  if (id == "openresty")
    m.insert(m.end(), {"stream_ssl_preread", "auth_request", "http_v3", "gunzip", "addition", "mp4", "dav", "image_filter"});
  return m;
}

std::vector<std::string> fixedAddons(const std::string &id) {
  // OpenResty already bundles echo / headers-more / set-misc; plain Nginx needs them compiled in.
  if (id == "nginx") return {"echo", "headers-more", "set-misc"};
  return {};
}

std::vector<std::string> sanitizeModules(const std::vector<std::string> &in, const std::string &id) {
  std::vector<std::string> out;
  for (const auto &m : in) {
    if (!knownModule(m)) continue;
    if (std::find(out.begin(), out.end(), m) != out.end()) continue;
    out.push_back(m);
  }
  if (out.empty()) out = fixedModules(id);
  return out;
}

std::vector<std::string> sanitizeAddons(const std::string &id, const std::vector<std::string> &in) {
  std::vector<std::string> out;
  for (const auto &a : in) {
    if (!addonAvailable(id, a)) continue;
    if (std::find(out.begin(), out.end(), a) != out.end()) continue;
    out.push_back(a);
  }
  // OpenResty ships echo / headers-more / set-misc; adding them again breaks the
  // build. Other addons (brotli, vts, ...) are compiled for both servers.
  if (out.empty() && id == "nginx") out = fixedAddons(id);
  return out;
}

// ------------------------- custom modules -------------------------

namespace {

constexpr size_t kMaxCustomModules = 16;
constexpr size_t kMaxCustomModuleLen = 512;

std::string slugOf(const std::string &raw, size_t maxLen) {
  std::string out;
  for (unsigned char c : raw) {
    if (std::isalnum(c)) out.push_back(static_cast<char>(std::tolower(c)));
    else if (c == '-' || c == '_' || c == '.') out.push_back(static_cast<char>(c));
    else if (!out.empty() && out.back() != '-') out.push_back('-');
    if (out.size() >= maxLen) break;
  }
  while (!out.empty() && (out.back() == '-' || out.back() == '.')) out.pop_back();
  return out;
}

std::string fnvHex8(const std::string &s) {
  uint32_t h = 2166136261u;
  for (unsigned char c : s) {
    h ^= c;
    h *= 16777619u;
  }
  char buf[16];
  std::snprintf(buf, sizeof(buf), "%08x", h);
  return buf;
}

struct CustomArchive {
  std::string stem; // cm-<slug>-<hash>
  std::string ext;  // .tar.gz | .tgz | .zip
};

CustomArchive customArchiveOf(const std::string &url) {
  std::string lower = util::lower(url);
  auto cut = lower.find_first_of("?#");
  if (cut != std::string::npos) lower.resize(cut);
  auto slash = lower.rfind('/');
  std::string file = slash == std::string::npos ? lower : lower.substr(slash + 1);
  std::string ext = ".tar.gz";
  if (util::endsWith(file, ".tar.gz")) {
    file.resize(file.size() - 7);
  } else if (util::endsWith(file, ".tgz")) {
    ext = ".tgz";
    file.resize(file.size() - 4);
  } else if (util::endsWith(file, ".zip")) {
    ext = ".zip";
    file.resize(file.size() - 4);
  }
  std::string slug = slugOf(file, 28);
  if (slug.empty()) slug = "module";
  return {"cm-" + slug + "-" + fnvHex8(url), ext};
}

} // namespace

bool validCustomModule(const std::string &spec) {
  if (spec.empty() || spec.size() > kMaxCustomModuleLen) return false;
  if (spec[0] == '/') {
    if (spec.size() > 256 || spec.back() == '/') return false;
    if (spec.find("..") != std::string::npos || spec.find("//") != std::string::npos) return false;
    for (unsigned char c : spec)
      if (!(std::isalnum(c) || c == '/' || c == '.' || c == '_' || c == '-' || c == '+')) return false;
    return spec.size() > 1;
  }
  std::string lower = util::lower(spec);
  if (!validStoreSourceUrl(spec)) return false;
  for (unsigned char c : spec)
    if (c <= 0x20 || c >= 0x7f) return false;
  auto scheme = lower.find("://");
  auto pathStart = lower.find('/', scheme + 3);
  if (pathStart == std::string::npos) return false;
  std::string path = lower.substr(pathStart);
  auto cut = path.find_first_of("?#");
  if (cut != std::string::npos) path.resize(cut);
  return util::endsWith(path, ".tar.gz") || util::endsWith(path, ".tgz") || util::endsWith(path, ".zip");
}

bool normalizeCustomModules(const std::vector<std::string> &in, std::vector<std::string> &out, std::string &err) {
  out.clear();
  for (const auto &raw : in) {
    std::string s = util::trim(raw);
    if (s.empty()) continue;
    static const std::string kPrefix = "--add-module=";
    if (util::startsWith(s, kPrefix)) s = util::trim(s.substr(kPrefix.size()));
    if (!validCustomModule(s)) {
      err = "自定义模块无效（需为服务器上的源码目录绝对路径，或 .tar.gz / .tgz / .zip 下载地址）：" +
            raw.substr(0, 120);
      return false;
    }
    if (std::find(out.begin(), out.end(), s) == out.end()) out.push_back(s);
  }
  if (out.size() > kMaxCustomModules) {
    err = "自定义模块最多添加 " + std::to_string(kMaxCustomModules) + " 个";
    return false;
  }
  err.clear();
  return true;
}

// ------------------------- versions -------------------------

bool validVersion(const std::string &v) {
  if (v.empty() || v.size() > 24) return false;
  if (v.find_first_not_of("0123456789.") != std::string::npos) return false;
  if (v.find("..") != std::string::npos) return false;
  if (v.front() == '.' || v.back() == '.') return false;
  return true;
}

int compareVersions(const std::string &a, const std::string &b) {
  auto pa = util::split(a, '.'), pb = util::split(b, '.');
  for (size_t i = 0; i < 5; ++i) {
    int x = i < pa.size() ? std::atoi(pa[i].c_str()) : 0;
    int y = i < pb.size() ? std::atoi(pb[i].c_str()) : 0;
    if (x != y) return x < y ? -1 : 1;
  }
  return 0;
}

// ------------------------- layout -------------------------

bool validId(const std::string &id) { return id == "openresty" || id == "nginx"; }

std::string displayName(const std::string &id) { return id == "openresty" ? "OpenResty" : "Nginx"; }

std::string prefixOf(const std::string &id) { return "/www/server/" + id; }

std::string binOf(const std::string &id) {
  return id == "openresty" ? prefixOf(id) + "/nginx/sbin/nginx" : prefixOf(id) + "/sbin/nginx";
}

std::string confDirOf(const std::string &id) {
  return id == "openresty" ? prefixOf(id) + "/nginx/conf" : prefixOf(id) + "/conf";
}

std::string confFileOf(const std::string &id) { return confDirOf(id) + "/nginx.conf"; }

std::string logDirOf(const std::string &id) {
  return id == "openresty" ? prefixOf(id) + "/nginx/logs" : prefixOf(id) + "/logs";
}

std::string pidFileOf(const std::string &id) { return logDirOf(id) + "/nginx.pid"; }

std::string unitOf(const std::string &id) { return id == "openresty" ? "openresty" : "wushang-nginx"; }

std::string metaDirOf(const std::string &id) { return prefixOf(id) + "/.wushang"; }

std::string versionStoreOf(const std::string &id) { return metaDirOf(id) + "/versions"; }

std::string versionDirOf(const std::string &id, const std::string &version) {
  return versionStoreOf(id) + "/" + version;
}

std::string stagingPrefixOf(const std::string &id, const std::string &version) {
  return prefixOf(id) + ".staging-" + version;
}

std::string stagingRootOf(const std::string &id, const std::string &version) {
  return stagingPrefixOf(id, version) + prefixOf(id);
}

std::vector<std::string> versionedPaths(const std::string &id) {
  if (id == "openresty") return {"nginx/sbin", "nginx/modules", "luajit", "lualib"};
  return {"sbin", "modules"};
}

// ------------------------- parsing -------------------------

std::string parseVersionBanner(const std::string &out) {
  std::string s = util::trim(out);
  if (s.empty()) return "";
  auto eol = s.find('\n');
  if (eol != std::string::npos) s = util::trim(s.substr(0, eol));
  auto slash = s.rfind('/');
  if (slash != std::string::npos) return util::trim(s.substr(slash + 1));
  auto colon = s.find(':');
  if (colon != std::string::npos) return util::trim(s.substr(colon + 1));
  return s;
}

std::string detectFlavorFromBanner(const std::string &banner) {
  std::string s = banner;
  auto eol = s.find('\n');
  if (eol != std::string::npos) s = s.substr(0, eol);
  s = util::lower(util::trim(s));
  if (s.empty()) return "";
  if (s.find("openresty/") != std::string::npos || s.find("openresty ") != std::string::npos) return "openresty";
  if (s.find("nginx/") != std::string::npos) return "nginx";
  return "";
}

std::string detectFlavorOfBin(const std::string &bin) {
  if (bin.empty() || ::access(bin.c_str(), X_OK) != 0) return "";
  auto r = util::execArgs({bin, "-v"}, 5);
  return detectFlavorFromBanner(r.out);
}

std::string parsePidDirective(const std::string &confContent) {
  size_t lineStart = 0;
  while (lineStart <= confContent.size()) {
    auto eol = confContent.find('\n', lineStart);
    if (eol == std::string::npos) eol = confContent.size();
    std::string line = confContent.substr(lineStart, eol - lineStart);
    auto hash = line.find('#');
    if (hash != std::string::npos) line = line.substr(0, hash);
    std::string trimmed = util::trim(line);
    if (trimmed.size() > 5 && trimmed.rfind("pid", 0) == 0 && (trimmed[3] == ' ' || trimmed[3] == '\t') &&
        trimmed.back() == ';') {
      std::string val = util::trim(trimmed.substr(3, trimmed.size() - 4));
      if (!val.empty() && val.front() == '/') return val;
    }
    if (eol == confContent.size()) break;
    lineStart = eol + 1;
  }
  return "";
}

static std::string firstTrimmedLine(const std::string &out) {
  auto eol = out.find('\n');
  return util::trim(eol == std::string::npos ? out : out.substr(0, eol));
}

std::string parseDockerVersion(const std::string &out) {
  std::string line = firstTrimmedLine(out);
  const std::string key = "Docker version ";
  auto pos = line.find(key);
  if (pos != std::string::npos) {
    size_t start = pos + key.size();
    size_t end = line.find_first_of(", \t\r", start);
    std::string ver = util::trim(line.substr(start, end == std::string::npos ? std::string::npos : end - start));
    if (!ver.empty()) return ver;
  }
  return line;
}

std::string parseRedisVersion(const std::string &out) {
  std::string line = firstTrimmedLine(out);
  const std::string key = "v=";
  auto pos = line.find(key);
  if (pos != std::string::npos) {
    size_t start = pos + key.size();
    size_t end = line.find_first_of(", \t\r", start);
    std::string ver = util::trim(line.substr(start, end == std::string::npos ? std::string::npos : end - start));
    if (!ver.empty()) return ver;
  }
  return line;
}

bool isNativeSystemdUnit(const std::string &unit) {
  if (unit.empty()) return false;
  std::string name = util::endsWith(unit, ".service") ? unit : unit + ".service";
  for (const char *dir : {"/etc/systemd/system/", "/lib/systemd/system/", "/usr/lib/systemd/system/"}) {
    if (util::exists(std::string(dir) + name)) return true;
  }
  return false;
}

DetectedWebServer resolveWebServer(const std::string &id) {
  const bool isOr = (id == "openresty");
  auto makeBase = [&]() {
    DetectedWebServer ws;
    ws.id = id;
    ws.display = displayName(id);
    ws.isOpenResty = isOr;
    ws.prefix = prefixOf(id);
    ws.bin = binOf(id);
    ws.confDir = confDirOf(id);
    ws.confPath = ws.confDir + "/nginx.conf";
    ws.logDir = logDirOf(id);
    ws.pidFile = ws.logDir + "/nginx.pid";
    ws.sitesDir = ws.confDir + "/wushang/sites";
    ws.wafDir = ws.confDir + "/wushang/waf";
    ws.unit = unitOf(id);
    ws.managed = true;
    ws.systemPackage = false;
    return ws;
  };

  struct Probe {
    bool executable = false;
    std::string flavor;
    std::string rawVersion;
    std::string version;
  };
  auto probeBin = [](const std::string &bin) -> Probe {
    Probe p;
    if (bin.empty() || ::access(bin.c_str(), X_OK) != 0) return p;
    p.executable = true;
    auto r = util::execArgs({bin, "-v"}, 5);
    std::string line = firstTrimmedLine(r.out);
    p.flavor = detectFlavorFromBanner(line);
    auto colon = line.find(':');
    p.rawVersion = colon == std::string::npos ? line : util::trim(line.substr(colon + 1));
    p.version = parseVersionBanner(line);
    return p;
  };

  auto finalize = [&](DetectedWebServer ws, const Probe &p, const std::string &fallbackPid) {
    ws.installed = true;
    ws.confPath = ws.confDir + "/nginx.conf";
    ws.sitesDir = ws.confDir + "/wushang/sites";
    ws.wafDir = ws.confDir + "/wushang/waf";
    ws.rawVersion = p.rawVersion;
    ws.version = p.version;
    std::string confContent = util::readSmall(ws.confPath, 1 << 20);
    std::string parsedPid = parsePidDirective(confContent);
    ws.pidFile = !parsedPid.empty() ? parsedPid : fallbackPid;
    return ws;
  };

  if (isOr) {
    // 1. Wushang standard /www/server/openresty
    {
      DetectedWebServer ws = makeBase();
      Probe p = probeBin(ws.bin);
      if (p.executable && p.flavor != "nginx") {
        return finalize(ws, p, ws.logDir + "/nginx.pid");
      }
    }
    // 2. Baota / legacy OpenResty installed inside /www/server/nginx
    {
      std::string btBin = "/www/server/nginx/sbin/nginx";
      if (::access(btBin.c_str(), X_OK) != 0) btBin = "/www/server/nginx/nginx/sbin/nginx";
      Probe p = probeBin(btBin);
      if (p.executable && p.flavor == "openresty") {
        DetectedWebServer ws = makeBase();
        ws.prefix = "/www/server/nginx";
        ws.bin = btBin;
        ws.confDir = util::exists("/www/server/nginx/conf/nginx.conf") ? "/www/server/nginx/conf"
                                                                       : "/www/server/nginx/nginx/conf";
        ws.logDir = util::isDir("/www/server/nginx/logs") ? "/www/server/nginx/logs"
                                                          : "/www/server/nginx/nginx/logs";
        ws.unit = isNativeSystemdUnit("openresty") ? "openresty" : "";
        ws.managed = true;
        ws.systemPackage = false;
        return finalize(ws, p, ws.logDir + "/nginx.pid");
      }
    }
    // 3. Upstream /usr/local/openresty
    {
      std::string bin = "/usr/local/openresty/nginx/sbin/nginx";
      Probe p = probeBin(bin);
      if (p.executable && p.flavor == "openresty") {
        DetectedWebServer ws = makeBase();
        ws.prefix = "/usr/local/openresty";
        ws.bin = bin;
        ws.confDir = "/usr/local/openresty/nginx/conf";
        ws.logDir = "/usr/local/openresty/nginx/logs";
        ws.unit = "openresty";
        ws.managed = false;
        ws.systemPackage = true;
        return finalize(ws, p, ws.logDir + "/nginx.pid");
      }
    }
    // 4. Distro/package /usr/bin/openresty
    {
      std::string bin = "/usr/bin/openresty";
      Probe p = probeBin(bin);
      if (p.executable && p.flavor == "openresty") {
        DetectedWebServer ws = makeBase();
        ws.prefix = "/usr/local/openresty";
        ws.bin = bin;
        ws.confDir = util::isDir("/etc/openresty") ? "/etc/openresty" : "/usr/local/openresty/nginx/conf";
        ws.logDir = "/var/log/openresty";
        ws.unit = "openresty";
        ws.managed = false;
        ws.systemPackage = true;
        return finalize(ws, p, ws.logDir + "/nginx.pid");
      }
    }
    return makeBase();
  }

  // id == "nginx"
  // 1. Wushang / local /www/server/nginx (must actually be plain Nginx)
  {
    DetectedWebServer ws = makeBase();
    Probe p = probeBin(ws.bin);
    if (p.executable && p.flavor == "nginx") {
      return finalize(ws, p, ws.logDir + "/nginx.pid");
    }
  }
  // 2. Distro /usr/sbin/nginx, then /usr/bin/nginx (must actually be plain Nginx)
  for (const char *bin : {"/usr/sbin/nginx", "/usr/bin/nginx"}) {
    Probe p = probeBin(bin);
    if (p.executable && p.flavor == "nginx") {
      DetectedWebServer ws = makeBase();
      ws.prefix = "/etc/nginx";
      ws.bin = bin;
      ws.confDir = "/etc/nginx";
      ws.logDir = "/var/log/nginx";
      ws.unit = "nginx";
      ws.managed = false;
      ws.systemPackage = true;
      return finalize(ws, p, "/run/nginx.pid");
    }
  }
  return makeBase();
}

std::vector<std::string> parseConfigureArgs(const std::string &vOut) {
  auto pos = vOut.find("configure arguments:");
  if (pos == std::string::npos) return {};
  std::string rest = vOut.substr(pos + std::string("configure arguments:").size());
  auto eol = rest.find('\n');
  if (eol != std::string::npos) rest = rest.substr(0, eol);
  std::vector<std::string> args;
  std::string cur;
  char quote = 0;
  for (char c : rest) {
    if (quote) {
      // Quoted values (for example --with-cc-opt='-O2') stay in one token.
      if (c == quote) quote = 0;
      else cur.push_back(c);
      continue;
    }
    if (c == '\'' || c == '"') {
      quote = c;
      continue;
    }
    if (c == ' ' || c == '\t' || c == '\r') {
      if (!cur.empty()) args.push_back(cur);
      cur.clear();
      continue;
    }
    cur.push_back(c);
  }
  if (!cur.empty()) args.push_back(cur);
  return args;
}

std::vector<std::string> modulesFromArgs(const std::vector<std::string> &args) {
  auto has = [&](const std::string &needle) {
    for (const auto &a : args)
      if (a == needle || util::startsWith(a, needle + "=")) return true;
    return false;
  };
  std::vector<std::string> out;
  for (const auto &m : moduleCatalog()) {
    // A catalogue entry may map to several flags; the first one identifies it.
    std::string flag = m.flag;
    auto space = flag.find(' ');
    if (space != std::string::npos) flag = flag.substr(0, space);
    if (has(flag)) out.push_back(m.id);
  }
  for (const auto &addon : addonCatalog()) {
    for (const auto &a : args) {
      if (util::startsWith(a, "--add-module=") && a.find(addon.match) != std::string::npos) {
        out.push_back(addon.id);
        break;
      }
    }
  }
  return out;
}

// ------------------------- install script -------------------------

std::vector<std::string> upstreamVersions(const std::string &id, std::string &err) {
  bool isOr = id == "openresty";
  std::string url = isOr ? "https://openresty.org/download/" : "https://nginx.org/download/";
  auto r = util::execArgs({"curl", "-fsSL", "--max-time", "30", "--connect-timeout", "15", url}, 45);
  if (r.code != 0 || util::trim(r.out).empty()) {
    err = "无法从上游获取版本列表（" + url + "）：" + util::trim(r.out).substr(0, 300);
    return {};
  }
  std::regex re(isOr ? R"(openresty-([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\.tar\.gz)"
                     : R"(nginx-([0-9]+\.[0-9]+\.[0-9]+)\.tar\.gz)");
  std::set<std::string> uniq;
  for (auto it = std::sregex_iterator(r.out.begin(), r.out.end(), re); it != std::sregex_iterator(); ++it)
    uniq.insert((*it)[1].str());
  if (uniq.empty()) {
    err = "上游页面未解析到版本号：" + url;
    return {};
  }
  std::vector<std::string> out(uniq.begin(), uniq.end());
  std::sort(out.begin(), out.end(),
            [](const std::string &a, const std::string &b) { return compareVersions(a, b) > 0; });
  if (out.size() > 30) out.resize(30);
  return out;
}

// Interrupted downloads must not leave a partial cache file behind.
static std::string curlFetchCmd(const std::string &url, const std::string &dest) {
  return "rm -f " + dest + ".part; curl -fL --retry 3 --connect-timeout 20 -o " + dest + ".part " + url +
         " && mv -f " + dest + ".part " + dest;
}

static std::string downloadAndExtractCmd(const std::string &dir, const std::string &url) {
  std::string tarball = dir + ".tar.gz";
  return "if [ ! -d " + dir + " ]; then " + curlFetchCmd(url, tarball) + " && (tar xzf " + tarball +
         " || { rm -rf " + dir + "; exit 1; }); fi\n";
}

std::string buildAddonCmd(const std::vector<std::string> &addons, std::string &addLine) {
  auto want = [&](const std::string &id) { return std::find(addons.begin(), addons.end(), id) != addons.end(); };
  struct Addon {
    const char *id, *dir, *url;
  };
  const Addon table[] = {
      {"echo", "echo-nginx-module-0.63", "https://github.com/openresty/echo-nginx-module/archive/refs/tags/v0.63.tar.gz"},
      {"headers-more", "headers-more-nginx-module-0.37",
       "https://github.com/openresty/headers-more-nginx-module/archive/refs/tags/v0.37.tar.gz"},
      {"set-misc", "set-misc-nginx-module-0.33",
       "https://github.com/openresty/set-misc-nginx-module/archive/refs/tags/v0.33.tar.gz"},
      {"vts", "nginx-module-vts-0.2.7", "https://github.com/vozlt/nginx-module-vts/archive/refs/tags/v0.2.7.tar.gz"},
      {"cache-purge", "ngx_cache_purge-4.0.4",
       "https://github.com/nginx-modules/ngx_cache_purge/archive/refs/tags/4.0.4.tar.gz"},
      {"concat", "nginx-http-concat-1.2.2",
       "https://github.com/alibaba/nginx-http-concat/archive/refs/tags/1.2.2.tar.gz"},
      {"rtmp", "nginx-rtmp-module-1.2.2", "https://github.com/arut/nginx-rtmp-module/archive/refs/tags/v1.2.2.tar.gz"},
  };
  std::string s;
  if (want("set-misc")) {
    // set-misc requires ngx_devel_kit, which must be listed before it
    s += downloadAndExtractCmd("ngx_devel_kit-0.3.3",
                               "https://github.com/vision5/ngx_devel_kit/archive/refs/tags/v0.3.3.tar.gz");
    addLine += " --add-module=/www/server/src/ngx_devel_kit-0.3.3";
  }
  if (want("brotli")) {
    // ngx_brotli compiles against Google's brotli library unpacked under deps/brotli.
    s += downloadAndExtractCmd("ngx_brotli-1.0.0rc",
                               "https://github.com/google/ngx_brotli/archive/refs/tags/v1.0.0rc.tar.gz");
    s += downloadAndExtractCmd("brotli-1.1.0", "https://github.com/google/brotli/archive/refs/tags/v1.1.0.tar.gz");
    s += "rm -rf /www/server/src/ngx_brotli-1.0.0rc/deps/brotli && mkdir -p /www/server/src/ngx_brotli-1.0.0rc/deps/brotli"
         " && cp -a /www/server/src/brotli-1.1.0/. /www/server/src/ngx_brotli-1.0.0rc/deps/brotli/\n";
    addLine += " --add-module=/www/server/src/ngx_brotli-1.0.0rc";
  }
  for (const auto &a : table) {
    if (!want(a.id)) continue;
    s += downloadAndExtractCmd(a.dir, a.url);
    addLine += " --add-module=/www/server/src/" + std::string(a.dir);
  }
  return s;
}

std::string buildCustomModuleCmd(const std::vector<std::string> &customModules, std::string &addLine) {
  std::string s;
  if (std::any_of(customModules.begin(), customModules.end(), [](const std::string &spec) {
        return !spec.empty() && spec.front() != '/';
      })) {
    s = "ws_archive() { /usr/bin/python3 -I -S -c " + util::shellQuote(kArchiveHelper) + " \"$@\"; }\n";
  }
  for (const auto &spec : customModules) {
    if (!validCustomModule(spec)) continue;
    if (spec[0] == '/') {
      s += "test -d " + util::shellQuote(spec) + " || { echo " +
           util::shellQuote("自定义模块目录不存在：" + spec) + " >&2; exit 1; }\n";
      addLine += " --add-module=" + spec;
      continue;
    }
    CustomArchive a = customArchiveOf(spec);
    const std::string root = "/www/server/src/";
    const std::string dir = root + a.stem;
    const std::string archive = root + a.stem + a.ext;
    const std::string part = archive + ".part";
    const std::string tmp = root + a.stem + ".tmp";
    std::string qdir = util::shellQuote(dir), qarchive = util::shellQuote(archive), qpart = util::shellQuote(part),
                qtmp = util::shellQuote(tmp);
    // Skip the download when a previous build already unpacked the module.
    s += "if [ ! -d " + qdir + " ]; then\n";
    s += "rm -f " + qpart + "\n";
    s += "ws_archive download " + util::shellQuote(spec) + " " + qpart + " || exit 1\n";
    s += "mv -f " + qpart + " " + qarchive + "\n";
    s += "rm -rf " + qtmp + " && mkdir -p " + qtmp + "\n";
    s += "ws_archive extract " + qarchive + " " + qtmp + " || exit 1\n";
    s += "src=$(find " + qtmp + " -mindepth 1 -maxdepth 1 -type d | head -n 1)\n";
    s += "if [ -n \"$src\" ]; then mv \"$src\" " + qdir + "; else mv " + qtmp + " " + qdir + "; fi\n";
    s += "rm -rf " + qtmp + " " + qarchive + "\n";
    s += "fi\n";
    addLine += " --add-module=" + dir;
  }
  return s;
}

std::string buildFlags(const std::vector<std::string> &modules) {
  auto on = [&](const std::string &m) { return std::find(modules.begin(), modules.end(), m) != modules.end(); };
  std::string flags = "--with-threads --with-file-aio";
  for (const auto &m : moduleCatalog()) {
    std::string id = m.id;
    if (on(id) || (id == "stream" && on("stream_ssl_preread")) || (id == "http_ssl" && on("http_v3")))
      flags += std::string(" ") + m.flag;
  }
  flags += " --with-compat";
  return flags;
}

std::string buildStagingScript(const std::string &id, const std::string &version,
                               const std::vector<std::string> &modules,
                               const std::vector<std::string> &addons, const std::string &stagingPrefix,
                               const std::vector<std::string> &customModules) {
  bool isOr = id == "openresty";
  std::string tarball = isOr ? "openresty-" + version + ".tar.gz" : "nginx-" + version + ".tar.gz";
  std::string url = isOr ? "https://openresty.org/download/" + tarball : "https://nginx.org/download/" + tarball;
  std::string srcdir = isOr ? "openresty-" + version : "nginx-" + version;
  // The binary is configured with the stable prefix and installed through
  // DESTDIR, so compiled-in paths (temp dirs, default logs, lua libraries)
  // keep working after the staging tree is removed.
  std::string prefix = prefixOf(id);
  std::string stagedRoot = stagingPrefix + prefix;
  std::string addLine;
  // OpenResty already bundles echo / headers-more / set-misc modules; sanitizeAddons
  // filters those out, so only addons supported by each server reach this list.
  std::vector<std::string> usableAddons;
  for (const auto &a : addons)
    if (addonAvailable(id, a)) usableAddons.push_back(a);
  std::string addCmd = buildAddonCmd(usableAddons, addLine);
  addCmd += buildCustomModuleCmd(customModules, addLine);
  auto selected = modules;
  if (compareVersions(version, "1.25.0") < 0)
    selected.erase(std::remove(selected.begin(), selected.end(), "http_v3"), selected.end());
  std::string flags = buildFlags(selected);
  std::string script;
  script += "set -e\nexport DEBIAN_FRONTEND=noninteractive\n";
  // PCRE2 is what current releases build against; the legacy PCRE package is
  // only available on older distributions and is therefore best effort.
  if (selected.size() != modules.size()) script += "echo '[面板] 版本低于 1.25.0，跳过 HTTP/3'\n";
  script += "need=\"\"\nfor p in build-essential libssl-dev zlib1g-dev libpcre2-dev perl curl wget unzip";
  if (flags.find("--with-http_image_filter_module") != std::string::npos) script += " libgd-dev";
  script += "; do dpkg -s $p >/dev/null 2>&1 || need=\"$need $p\"; done\n";
  script += "[ -z \"$need\" ] || (exec 9>/var/lock/wushang-apt.lock; flock 9; apt-get -o DPkg::Lock::Timeout=300 update -qq && apt-get -o DPkg::Lock::Timeout=300 install -y -qq $need)\n";
  script += "(exec 9>/var/lock/wushang-apt.lock; flock 9; apt-get -o DPkg::Lock::Timeout=300 install -y -qq libpcre3-dev >/dev/null 2>&1 || true)\n";
  script += "mkdir -p /www/server/src\ncd /www/server/src\n";
  script += "if [ -f " + tarball + " ] && ! tar tzf " + tarball + " >/dev/null 2>&1; then rm -f " + tarball + "; fi\n";
  script += "if [ ! -f " + tarball + " ]; then " + curlFetchCmd(url, tarball) + " || { rm -f " + tarball +
            ".part; exit 1; }; fi\n";
  script += "rm -rf " + srcdir + " && tar xzf " + tarball + "\n";
  script += addCmd;
  script += "cd " + srcdir + "\n";
  script += "rm -rf " + stagingPrefix + "\n";
  script += "./configure --prefix=" + prefix + " --with-cc-opt='-O2'";
  if (isOr)
    script += " --with-ld-opt='-Wl,-rpath," + prefix + "/luajit/lib -Wl,-rpath," + stagedRoot + "/luajit/lib'";
  script += " " + flags + addLine + "\n";
  script += "make -j$(nproc)\nmake install DESTDIR=" + stagingPrefix + "\n";
  script += "test -x " + stagedRoot + (isOr ? "/nginx/sbin/nginx" : "/sbin/nginx") + "\n";
  script += stagedRoot + (isOr ? "/nginx/sbin/nginx" : "/sbin/nginx") + " -v\n";
  if (isOr) {
    // Only a fresh install copies staged conf/. Upgrades retain operator policy.
    const std::string nginx = stagedRoot + "/nginx";
    const std::string http = nginx + "/conf/wushang/http";
    const bool rejectSni = compareVersions(version, "1.19.4") >= 0 &&
                           flags.find("--with-http_ssl_module") != std::string::npos;
    script += "mkdir -p " + http + "\n";
    if (rejectSni) {
      script += "cat > " + http + "/0.sni_reject.conf <<'SNI'\n"
                "server {\n"
                "    listen 443 ssl default_server;\n"
                "    server_name _;\n"
                "    ssl_protocols TLSv1.2 TLSv1.3;\n"
                "    ssl_reject_handshake on;\n"
                "    return 444;\n"
                "}\nSNI\n";
    }
    // Check actual directives before replacing the running binary. Resolve
    // LuaJIT and resty.core from this build even on the first installation.
    script += "cat > " + nginx + "/waf-test.conf <<'WAF'\n"
              "events {}\nhttp {\n"
              "    lua_package_path '" + stagedRoot + "/lualib/?.lua;" + stagedRoot + "/lualib/?/init.lua;;';\n"
              "    lua_package_cpath '" + stagedRoot + "/lualib/?.so;;';\n"
              "    lua_shared_dict wushang_waf 10m;\n"
              "    include " + http + "/*.conf;\n"
              "    server {\n"
              "        listen 127.0.0.1:8080;\n"
              "        access_by_lua_block { return }\n"
              "        log_by_lua_block { return }\n";
    if (flags.find("--with-http_auth_request_module") != std::string::npos)
      script += "        auth_request /auth_check;\n";
    script += "    }\n}\nWAF\n"
              "LD_LIBRARY_PATH=" + stagedRoot + "/luajit/lib " + nginx + "/sbin/nginx -t -p " + nginx +
              "/ -c waf-test.conf\n";
  }
  return script;
}

std::string serviceUnitContent(const std::string &id) {
  std::string bin = binOf(id), conf = confFileOf(id), pid = pidFileOf(id);
  return "[Unit]\nDescription=" + displayName(id) +
         " web server (managed by Wushang Panel)\nAfter=network-online.target\nWants=network-online.target\n\n"
         "[Service]\nType=forking\nPIDFile=" +
         pid + "\nExecStartPre=" + bin + " -t -c " + conf + "\nExecStart=" + bin + " -c " + conf +
         "\nExecReload=" + bin + " -s reload -c " + conf + "\nExecStop=" + bin + " -s quit -c " + conf +
         "\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n";
}

// ------------------------- configuration history -------------------------

namespace {

std::string sanitizeNote(const std::string &note) {
  std::string out;
  for (char c : note) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')
      out.push_back(c);
    else if (!out.empty() && out.back() != '_')
      out.push_back('_');
    if (out.size() >= 40) break;
  }
  while (!out.empty() && out.back() == '_') out.pop_back();
  return out.empty() ? "manual" : out;
}

std::string historyRoot() { return dataDir() + "/webserver-history"; }

} // namespace

std::string historyDir(const std::string &kind, const std::string &key) {
  return historyRoot() + "/" + sanitizeNote(kind) + "-" + sanitizeNote(key);
}

bool parseHistoryName(const std::string &fileName, int64_t &ts, std::string &note) {
  if (!util::endsWith(fileName, ".conf")) return false;
  std::string base = fileName.substr(0, fileName.size() - 5);
  auto sep = base.find("__");
  if (sep == std::string::npos || sep == 0) return false;
  std::string digits = base.substr(0, sep);
  if (digits.find_first_not_of("0123456789") != std::string::npos) return false;
  try {
    ts = std::stoll(digits);
  } catch (...) {
    return false;
  }
  note = base.substr(sep + 2);
  return true;
}

bool recordHistory(const std::string &kind, const std::string &key, const std::string &content,
                   const std::string &note, int keep) {
  std::string dir = historyDir(kind, key);
  if (!util::mkdirp(dir)) return false;
  int64_t ts = util::nowSec();
  std::string n = sanitizeNote(note);
  std::string file = dir + "/" + std::to_string(ts) + "__" + n + ".conf";
  for (int i = 2; util::exists(file) && i < 100; ++i)
    file = dir + "/" + std::to_string(ts) + "__" + n + "-" + std::to_string(i) + ".conf";
  if (!util::writeFileAtomic(file, content, 0600)) return false;
  auto entries = listHistory(kind, key);
  if (keep > 0 && entries.size() > static_cast<size_t>(keep)) {
    std::error_code ec;
    for (size_t i = static_cast<size_t>(keep); i < entries.size(); ++i) fs::remove(entries[i].file, ec);
  }
  return true;
}

std::vector<HistoryEntry> listHistory(const std::string &kind, const std::string &key) {
  std::vector<HistoryEntry> out;
  std::string dir = historyDir(kind, key);
  std::error_code ec;
  if (!fs::is_directory(dir, ec)) return out;
  for (const auto &e : fs::directory_iterator(dir, ec)) {
    if (!e.is_regular_file(ec)) continue;
    HistoryEntry h;
    if (!parseHistoryName(e.path().filename().string(), h.ts, h.note)) continue;
    h.file = e.path().string();
    h.size = static_cast<size_t>(e.file_size(ec));
    out.push_back(h);
  }
  std::sort(out.begin(), out.end(), [](const HistoryEntry &a, const HistoryEntry &b) {
    if (a.ts != b.ts) return a.ts > b.ts;
    return a.file > b.file;
  });
  return out;
}

bool readHistory(const std::string &kind, const std::string &key, int64_t ts, std::string &content) {
  for (const auto &h : listHistory(kind, key)) {
    if (h.ts != ts) continue;
    return util::readFile(h.file, content, 4 << 20);
  }
  return false;
}

} // namespace panel::webserver
