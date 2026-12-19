#include "webserver/manager.hpp"
#include "api.hpp"
#include "util.hpp"
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <regex>
#include <set>

namespace fs = std::filesystem;

namespace panel::webserver {

// ------------------------- catalogue -------------------------

const std::vector<ModuleInfo> &moduleCatalog() {
  static const std::vector<ModuleInfo> catalog = {
      {"http_ssl", "SSL/TLS", "--with-http_ssl_module", "HTTPS 站点与证书部署必需"},
      {"http_v2", "HTTP/2", "--with-http_v2_module", "HTTP/2 支持"},
      {"stream", "Stream", "--with-stream --with-stream_ssl_module", "TCP/UDP 转发与四层代理"},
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

const std::vector<std::string> &addonCatalog() {
  static const std::vector<std::string> addons = {"echo", "headers-more", "set-misc"};
  return addons;
}

bool knownModule(const std::string &id) {
  for (const auto &m : moduleCatalog())
    if (id == m.id) return true;
  return false;
}

bool knownAddon(const std::string &id) {
  const auto &a = addonCatalog();
  return std::find(a.begin(), a.end(), id) != a.end();
}

std::vector<std::string> defaultModules() {
  return {"http_ssl", "http_v2", "realip", "gzip_static", "stub_status", "sub"};
}

std::vector<std::string> fixedModules() {
  auto m = defaultModules();
  m.push_back("stream");
  return m;
}

std::vector<std::string> fixedAddons(const std::string &id) {
  // OpenResty already bundles echo / headers-more / set-misc; plain Nginx needs them compiled in.
  if (id == "nginx") return {"echo", "headers-more", "set-misc"};
  return {};
}

std::vector<std::string> sanitizeModules(const std::vector<std::string> &in) {
  std::vector<std::string> out;
  for (const auto &m : in) {
    if (!knownModule(m)) continue;
    if (std::find(out.begin(), out.end(), m) != out.end()) continue;
    out.push_back(m);
  }
  if (out.empty()) out = fixedModules();
  return out;
}

std::vector<std::string> sanitizeAddons(const std::string &id, const std::vector<std::string> &in) {
  std::vector<std::string> out;
  for (const auto &a : in) {
    if (!knownAddon(a)) continue;
    if (std::find(out.begin(), out.end(), a) != out.end()) continue;
    out.push_back(a);
  }
  // OpenResty ships these modules; adding them again breaks the build.
  if (id == "openresty") out.clear();
  if (out.empty() && id == "nginx") out = fixedAddons(id);
  return out;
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
  auto slash = s.rfind('/');
  if (slash != std::string::npos) return util::trim(s.substr(slash + 1));
  auto colon = s.find(':');
  if (colon != std::string::npos) return util::trim(s.substr(colon + 1));
  return s;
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
  struct Addon {
    const char *id, *dir, *url;
  };
  const Addon table[] = {
      {"echo", "echo-nginx-module-0.63", "https://github.com/openresty/echo-nginx-module/archive/refs/tags/v0.63.tar.gz"},
      {"headers-more", "headers-more-nginx-module-0.37",
       "https://github.com/openresty/headers-more-nginx-module/archive/refs/tags/v0.37.tar.gz"},
      {"set-misc", "set-misc-nginx-module-0.33",
       "https://github.com/openresty/set-misc-nginx-module/archive/refs/tags/v0.33.tar.gz"},
  };
  std::string s;
  if (std::find(addons.begin(), addons.end(), "set-misc") != addons.end()) {
    // set-misc requires ngx_devel_kit, which must be listed before it
    s += downloadAndExtractCmd("ngx_devel_kit-0.3.3",
                               "https://github.com/vision5/ngx_devel_kit/archive/refs/tags/v0.3.3.tar.gz");
    addLine += " --add-module=/www/server/src/ngx_devel_kit-0.3.3";
  }
  for (const auto &a : table) {
    bool want = std::find(addons.begin(), addons.end(), a.id) != addons.end();
    if (!want) continue;
    s += downloadAndExtractCmd(a.dir, a.url);
    addLine += " --add-module=/www/server/src/" + std::string(a.dir);
  }
  return s;
}

std::string buildFlags(const std::vector<std::string> &modules) {
  auto on = [&](const std::string &m) { return std::find(modules.begin(), modules.end(), m) != modules.end(); };
  std::string flags = "--with-threads --with-file-aio";
  if (on("http_ssl")) flags += " --with-http_ssl_module";
  if (on("http_v2")) flags += " --with-http_v2_module";
  if (on("stream")) flags += " --with-stream --with-stream_ssl_module";
  if (on("realip")) flags += " --with-http_realip_module";
  if (on("gzip_static")) flags += " --with-http_gzip_static_module";
  if (on("stub_status")) flags += " --with-http_stub_status_module";
  if (on("sub")) flags += " --with-http_sub_module";
  if (on("secure_link")) flags += " --with-http_secure_link_module";
  if (on("mp4")) flags += " --with-http_mp4_module --with-http_flv_module";
  if (on("dav")) flags += " --with-http_dav_module";
  if (on("addition")) flags += " --with-http_addition_module";
  if (on("gunzip")) flags += " --with-http_gunzip_module";
  if (on("auth_request")) flags += " --with-http_auth_request_module";
  if (on("random_index")) flags += " --with-http_random_index_module";
  if (on("slice")) flags += " --with-http_slice_module";
  flags += " --with-compat";
  return flags;
}

std::string buildStagingScript(const std::string &id, const std::string &version,
                               const std::vector<std::string> &modules,
                               const std::vector<std::string> &addons, const std::string &stagingPrefix) {
  bool isOr = id == "openresty";
  std::string tarball = isOr ? "openresty-" + version + ".tar.gz" : "nginx-" + version + ".tar.gz";
  std::string url = isOr ? "https://openresty.org/download/" + tarball : "https://nginx.org/download/" + tarball;
  std::string srcdir = isOr ? "openresty-" + version : "nginx-" + version;
  // The binary is configured with the stable prefix and installed through
  // DESTDIR, so compiled-in paths (temp dirs, default logs, lua libraries)
  // keep working after the staging tree is removed.
  std::string prefix = prefixOf(id);
  std::string stagedRoot = stagingPrefix + prefix;
  std::string addCmd;
  std::string addLine;
  // OpenResty already bundles echo / headers-more / set-misc modules; adding them again causes duplicate symbols.
  if (!isOr) addCmd = buildAddonCmd(addons, addLine);
  std::string flags = buildFlags(modules);
  std::string script;
  script += "set -e\nexport DEBIAN_FRONTEND=noninteractive\n";
  // PCRE2 is what current releases build against; the legacy PCRE package is
  // only available on older distributions and is therefore best effort.
  script += "need=\"\"\nfor p in build-essential libssl-dev zlib1g-dev libpcre2-dev perl curl wget unzip; do dpkg -s $p >/dev/null 2>&1 || need=\"$need $p\"; done\n";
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
