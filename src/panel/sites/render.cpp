#include "sites/render.hpp"
#include "core/pqcrypto.hpp"
#include "sites/settings.hpp"
#include "sites/waf.hpp"
#include <algorithm>
#include <cctype>
#include <set>
#include <unistd.h>

namespace panel::sites {

namespace {

const Json &optValue(const Json &siteOpts, const Json &ruleOpts, const char *key) {
  if (ruleOpts.isObject() && ruleOpts.contains(key)) return ruleOpts.at(key);
  return siteOpts.at(key);
}

std::string proxyHeaders(const Site &site, const Json &ruleOpts, const std::string &target,
                         const std::string &indent) {
  const auto &siteOpts = site.proxyOpts;
  bool websocket = optValue(siteOpts, ruleOpts, "websocket").asBool(false);
  std::string sendHost = optValue(siteOpts, ruleOpts, "send_host").str("$http_host");
  if (sendHost.empty()) sendHost = "$http_host";
  for (char c : sendHost)
    if (!(isalnum((unsigned char)c) || c == '_' || c == '$' || c == '.' || c == ':' || c == '-'))
      fail("发送主机包含非法字符");
  std::string h;
  if (util::startsWith(target, "https://")) {
    h += indent + "proxy_ssl_server_name on;\n";
    // A rule pointing to a different upstream must not inherit the site's SNI override.
    const bool same =
        target.substr(0, target.find('/', 8)) == site.proxyTarget.substr(0, site.proxyTarget.find('/', 8));
    const auto &name = same ? optValue(siteOpts, ruleOpts, "ssl_name") : ruleOpts.at("ssl_name");
    if (!name.isNull()) {
      check(validProxySslName(name.str()), "上游 TLS 主机名无效");
      h += indent + "proxy_ssl_name " + name.str() + ";\n";
    } else if (same && util::startsWith(target, "https://127.0.0.1:") && sendHost == "$http_host" &&
               !site.domains.arr().empty() && util::startsWith(site.domains.arr().front().str(), "*.")) {
      // Wildcard loopback gateways route TLS by the concrete host. Never interpolate a user expression.
      h += indent + "proxy_ssl_name $host;\n";
    }
  }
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
  const Json &headers = optValue(siteOpts, ruleOpts, "headers");
  if (headers.isArray()) {
    for (auto &kv : headers.arr()) {
      std::string k = kv.at("k").str(), v = kv.at("v").str();
      if (k.empty() || k.find_first_of(" \t\r\n;") != std::string::npos) continue;
      if (v.find_first_of("\r\n;") != std::string::npos) continue;
      h += indent + "proxy_set_header " + k + " " + v + ";\n";
    }
  }
  return h;
}

int proxyTimeout(const Json &siteOpts, const Json &ruleOpts) {
  int timeout = int(optValue(siteOpts, ruleOpts, "timeout").asInt(60));
  if (timeout < 1 || timeout > 3600) timeout = 60;
  return timeout;
}

// ------------------------- settings helpers -------------------------

const char *kCompressTypes =
    "text/plain text/css text/xml application/json application/javascript application/xml image/svg+xml";
const char *kCacheExtensions[] = {"js",    "css",   "png",  "jpg",  "jpeg", "gif",  "ico",
                                  "svg",   "webp",  "woff", "woff2", "ttf", "eot",  "map"};

// Stored settings are normalised leniently (legacy documents may carry junk),
// so every value is re-checked here before it reaches the configuration file.
bool onlyChars(const std::string &s, const std::string &allowed) {
  if (s.empty()) return false;
  for (unsigned char c : s)
    if (allowed.find(static_cast<char>(c)) == std::string::npos) return false;
  return true;
}

const std::string kPathChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~/";
const std::string kTokenChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._";
const std::string kIpChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._:/";
const std::string kDigits = "0123456789";

bool validSpeedToken(const std::string &s) {
  if (s.empty() || s.size() > 10) return false;
  size_t digits = 0;
  while (digits < s.size() && isdigit((unsigned char)s[digits])) ++digits;
  if (digits == 0 || digits == s.size()) return false;
  std::string unit = util::lower(s.substr(digits));
  return unit == "k" || unit == "m" || unit == "g";
}

bool validExpiresToken(const std::string &s) {
  if (s == "max") return true;
  if (s.empty() || s.size() > 8) return false;
  size_t digits = 0;
  while (digits < s.size() && isdigit((unsigned char)s[digits])) ++digits;
  if (digits == 0 || digits > 6) return false;
  if (digits == s.size()) return true;
  if (s.size() != digits + 1) return false;
  char u = s[digits];
  return u == 's' || u == 'm' || u == 'h' || u == 'd' || u == 'w';
}

bool validLocationPath(const std::string &s) {
  return !s.empty() && s.size() <= 512 && s[0] == '/' && s.find("..") == std::string::npos &&
         onlyChars(s, kPathChars);
}

// nginx quoted string: `"` and `\` are the only characters that need escaping.
std::string quoted(const std::string &v) {
  std::string out = "\"";
  for (char c : v) {
    if (c == '"' || c == '\\') out.push_back('\\');
    out.push_back(c);
  }
  out += "\"";
  return out;
}

// A setting that cannot be honoured is reported in the file instead of being
// written blindly: an unsupported directive would fail `nginx -t` and roll back
// the whole save.
void skipped(std::string &out, const std::string &what, const std::string &why) {
  out += "    # skipped: " + what + " (" + why + ")\n";
}

bool expiredStop(const Site &s) {
  if (s.expiresAt <= 0 || s.expiresAt > util::nowSec()) return false;
  return s.settings.at("expire_action").str("stop") == "stop";
}

// Shared memory zone names must be unique across the http block, so the site id
// (stable across renames) is used instead of the site name.
std::string rateZoneName(const Site &s) {
  std::string base = s.id > 0 ? "s" + std::to_string(s.id) : s.name;
  std::string out;
  for (char c : base) out.push_back(isalnum((unsigned char)c) ? c : '_');
  return "wushang_" + out + "_rate";
}

// Document root of a static site: the site directory plus the optional run
// directory (运行目录). Empty for reverse proxy sites.
std::string documentRoot(const Site &s) {
  if (s.root.empty() || s.type == "proxy") return "";
  std::string root = s.root;
  while (!root.empty() && root.back() == '/') root.pop_back();
  std::string runDir = s.settings.at("run_dir").str();
  if (!runDir.empty() && runDir.find("..") == std::string::npos && onlyChars(runDir, kPathChars))
    root += "/" + runDir;
  return root;
}

// `limit_req_zone` only exists in the http context; site files are included
// there, so it is emitted before the server blocks.
std::string httpDirectives(const Site &s, const WebCaps &caps) {
  const Json &rate = s.settings.at("rate_limit");
  if (!rate.at("enabled").asBool() || !caps.limitReq) return "";
  int r = int(rate.at("rate").asInt(10));
  if (r < 1) r = 1;
  return "limit_req_zone $binary_remote_addr zone=" + rateZoneName(s) + ":10m rate=" + std::to_string(r) +
         "r/s;\n";
}

std::string serverDirectives(const Site &s, const WebServer &ws, const WebCaps &caps) {
  const Json &st = s.settings;
  std::string out;

  if (st.at("access_log").asBool(true))
    out += "    access_log " + std::string(kWebLogs) + "/" + s.name + ".log;\n";
  else
    out += "    access_log off;\n";
  if (st.at("error_log").asBool(true))
    out += "    error_log " + std::string(kWebLogs) + "/" + s.name + ".error.log;\n";
  else
    out += "    error_log /dev/null crit;\n";

  // IP rules: `allow` wins over `deny`, and a non-empty allow list closes the
  // site for everybody else.
  const Json &ip = st.at("ip_rules");
  if (ip.at("allow").size() > 0 || ip.at("deny").size() > 0) {
    if (!caps.access) {
      skipped(out, "ip_rules", "ngx_http_access_module missing");
    } else {
      for (auto &v : ip.at("allow").arr())
        if (onlyChars(v.str(), kIpChars)) out += "    allow " + v.str() + ";\n";
      for (auto &v : ip.at("deny").arr())
        if (onlyChars(v.str(), kIpChars)) out += "    deny " + v.str() + ";\n";
      if (ip.at("allow").size() > 0) out += "    deny all;\n";
    }
  }

  // Basic Auth: the password file is written by applySite() from the stored
  // htpasswd hashes; plaintext never reaches the configuration.
  const Json &auth = st.at("basic_auth");
  if (auth.at("enabled").asBool()) {
    if (!caps.authBasic)
      skipped(out, "basic_auth", "ngx_http_auth_basic_module missing");
    else if (auth.at("users").size() == 0)
      skipped(out, "basic_auth", "no users configured");
    else {
      std::string realm = auth.at("realm").str("Restricted");
      if (realm.empty()) realm = "Restricted";
      out += "    auth_basic " + quoted(realm) + ";\n";
      out += "    auth_basic_user_file " + htpasswdFile(ws, s.name) + ";\n";
    }
  }

  const Json &gzip = st.at("gzip");
  if (gzip.at("enabled").asBool()) {
    if (!caps.gzip) {
      skipped(out, "gzip", "ngx_http_gzip_module missing");
    } else {
      out += "    gzip on;\n";
      int level = int(gzip.at("level").asInt(5));
      if (level < 1 || level > 9) level = 5;
      out += "    gzip_comp_level " + std::to_string(level) + ";\n";
      int minLen = int(gzip.at("min_length").asInt(1024));
      if (minLen < 0) minLen = 0;
      out += "    gzip_min_length " + std::to_string(minLen) + ";\n";
      out += "    gzip_vary on;\n";
      out += "    gzip_types " + std::string(kCompressTypes) + ";\n";
    }
  }

  const Json &brotli = st.at("brotli");
  if (brotli.at("enabled").asBool()) {
    if (!caps.brotli) {
      skipped(out, "brotli", "ngx_brotli module missing");
    } else {
      out += "    brotli on;\n";
      int blevel = int(brotli.at("level").asInt(5));
      if (blevel < 0 || blevel > 11) blevel = 5;
      out += "    brotli_comp_level " + std::to_string(blevel) + ";\n";
      out += "    brotli_types " + std::string(kCompressTypes) + ";\n";
    }
  }

  for (auto &kv : st.at("response_headers").arr()) {
    std::string k = kv.at("k").str(), v = kv.at("v").str();
    if (!onlyChars(k, kTokenChars + "$")) continue;
    out += "    add_header " + k + " " + quoted(v) + " always;\n";
  }

  const Json &bw = st.at("bandwidth_limit");
  if (bw.at("enabled").asBool()) {
    std::string speed = bw.at("speed").str("1m");
    if (validSpeedToken(speed))
      out += "    limit_rate " + speed + ";\n";
    else
      skipped(out, "bandwidth_limit", "invalid speed value");
  }

  const Json &rate = st.at("rate_limit");
  if (rate.at("enabled").asBool()) {
    if (!caps.limitReq)
      skipped(out, "rate_limit", "ngx_http_limit_req_module missing");
    else {
      int burst = int(rate.at("burst").asInt(20));
      if (burst < 0) burst = 0;
      out += "    limit_req zone=" + rateZoneName(s) + " burst=" + std::to_string(burst) + " nodelay;\n";
    }
  }

  // Custom error pages: only wired up when the target file really exists,
  // otherwise nginx would loop on the internal redirect and answer 500.
  std::string root = documentRoot(s);
  for (auto &ep : st.at("error_pages").arr()) {
    std::string code = ep.at("code").str();
    std::string path = ep.at("path").str();
    if (!onlyChars(code, kDigits) || !validLocationPath(path)) continue;
    if (root.empty()) {
      skipped(out, "error_page " + code, "site has no root directory");
      continue;
    }
    if (!util::exists(root + path)) {
      skipped(out, "error_page " + code, "file " + root + path + " not found");
      continue;
    }
    out += "    error_page " + code + " " + path + ";\n";
  }

  // Pseudo static rules run in the server rewrite phase, before location
  // matching, exactly like the snippets users paste from their framework docs.
  for (auto &r : st.at("pseudo_static").arr()) {
    std::string pattern = r.at("pattern").str(), replacement = r.at("replacement").str();
    if (pattern.empty() || replacement.empty()) continue;
    if (pattern.find_first_of(" \t\r\n;{}\"\\") != std::string::npos) continue;
    if (replacement.find_first_of(" \t\r\n;{}\"\\") != std::string::npos) continue;
    out += "    rewrite " + pattern + " " + replacement + " last;\n";
  }

  return out;
}

std::string locationSection(const Site &s, const WebServer &ws, const WebCaps &caps) {
  (void)ws;
  const Json &st = s.settings;
  std::string out;
  std::string root = documentRoot(s);
  if (!root.empty()) {
    out += "    root " + root + ";\n";
    std::string indexFiles;
    Json files = st.at("index_files");
    for (auto &f : files.arr()) {
      if (!indexFiles.empty()) indexFiles += " ";
      indexFiles += f.str();
    }
    if (indexFiles.empty()) indexFiles = "index.html index.htm";
    out += "    index " + indexFiles + ";\n";
  }

  // Redirects apply to every site type; the source path is matched exactly.
  for (auto &r : st.at("redirects").arr()) {
    std::string from = r.at("from").str(), to = r.at("to").str();
    if (!validLocationPath(from) || to.empty()) continue;
    if (to.find_first_of(" \t\r\n;{}\"\\") != std::string::npos) continue;
    int code = int(r.at("code").asInt(301));
    if (code != 301 && code != 302 && code != 307 && code != 308) code = 301;
    out += "\n    location = " + from + " {\n        return " + std::to_string(code) + " " + to + ";\n    }\n";
  }

  if (st.at("deny_paths").size() > 0) {
    if (!caps.access) {
      skipped(out, "deny_paths", "ngx_http_access_module missing");
    } else {
      for (auto &p : st.at("deny_paths").arr()) {
        if (!validLocationPath(p.str())) continue;
        out += "\n    location ^~ " + p.str() + " {\n        deny all;\n    }\n";
      }
    }
  }

  if (s.type == "proxy") {
    check(util::startsWith(s.proxyTarget, "http://") || util::startsWith(s.proxyTarget, "https://"),
          "代理目标必须以 http:// 或 https:// 开头");
    check(s.proxyTarget.find_first_of(" \t\r\n;{}#$") == std::string::npos, "代理目标包含非法字符");
    std::string base = s.proxyTarget;
    while (!base.empty() && base.back() == '/') base.pop_back();

    for (const auto &r : s.proxyRules) {
      if (!r.enabled) continue;
      check(!r.path.empty() && (r.matchType == "regex" || r.path[0] == '/'), "代理规则路径无效");
      check(r.path.find_first_of(" \t\r\n;{}#\"\\") == std::string::npos, "代理规则路径包含非法字符");
      check(!r.target.empty(), "代理目标无效");
      std::string pass;
      if (util::startsWith(r.target, "http://") || util::startsWith(r.target, "https://")) {
        check(r.target.find_first_of(" \t\r\n;{}#$\"\\") == std::string::npos, "代理规则目标包含非法字符");
        pass = r.target;
      } else {
        check(r.target[0] == '/', "代理规则目标必须以 http://、https:// 或 / 开头");
        check(r.target.find_first_of(" \t\r\n;{}#\"\\") == std::string::npos, "代理规则目标包含非法字符");
        pass = base + r.target;
      }
      std::string loc = "location ^~ " + r.path;
      if (r.matchType == "exact") loc = "location = " + r.path;
      else if (r.matchType == "regex") loc = "location ~ " + r.path;
      out += "\n    " + loc + " {\n";
      out += "        proxy_pass " + pass + ";\n";
      out += "        proxy_http_version 1.1;\n";
      out += proxyHeaders(s, r.opts, pass, "        ");
      out += "        proxy_connect_timeout 30s;\n";
      int timeout = proxyTimeout(s.proxyOpts, r.opts);
      out += "        proxy_read_timeout " + std::to_string(timeout) + "s;\n";
      out += "        proxy_send_timeout " + std::to_string(timeout) + "s;\n";
      const Json &buf = optValue(s.proxyOpts, r.opts, "buffering");
      if (buf.isBool() && !buf.asBool()) out += "        proxy_buffering off;\n";
      out += "    }\n";
    }
    const Json &noRuleOpts = Json::object();
    out += "\n    location / {\n";
    out += "        proxy_pass " + s.proxyTarget + ";\n";
    out += "        proxy_http_version 1.1;\n";
    out += proxyHeaders(s, noRuleOpts, s.proxyTarget, "        ");
    out += "        proxy_connect_timeout 30s;\n";
    int timeout = proxyTimeout(s.proxyOpts, noRuleOpts);
    out += "        proxy_read_timeout " + std::to_string(timeout) + "s;\n";
    out += "        proxy_send_timeout " + std::to_string(timeout) + "s;\n";
    if (s.proxyOpts.at("buffering").isBool() && !s.proxyOpts.at("buffering").asBool()) {
      out += "        proxy_buffering off;\n";
    }
    out += "    }\n";
  } else {
    out += "\n    location / {\n";
    if (st.at("dir_listing").asBool()) out += "        autoindex on;\n";
    out += "        try_files $uri $uri/ =404;\n    }\n";
    out += "    location ~ /\\.ht {\n        deny all;\n    }\n";
  }

  // Hotlink protection and static caching both need regex locations, and nginx
  // only evaluates the first matching one. Extensions are therefore split into
  // three disjoint blocks: hotlink + cache, hotlink only, cache only.
  const Json &cache = st.at("static_cache");
  const Json &hotlink = st.at("hotlink");
  bool staticSite = s.type != "proxy";
  bool cacheOn = staticSite && cache.at("enabled").asBool();
  bool hotlinkOn = staticSite && hotlink.at("enabled").asBool();
  auto isCacheable = [](const std::string &e) {
    for (const char *c : kCacheExtensions)
      if (e == c) return true;
    return false;
  };
  std::vector<std::string> hotExts, hotCached, hotPlain, cacheOnly;
  auto addExt = [](std::vector<std::string> &list, const std::string &e) {
    if (e.empty() || !onlyChars(e, kTokenChars)) return;
    for (const auto &x : list)
      if (x == e) return;
    list.push_back(e);
  };
  if (hotlinkOn)
    for (auto &e : hotlink.at("extensions").arr()) addExt(hotExts, util::lower(e.str()));
  for (const auto &e : hotExts) {
    if (cacheOn && isCacheable(e))
      hotCached.push_back(e);
    else
      hotPlain.push_back(e);
  }
  if (cacheOn)
    for (const char *e : kCacheExtensions) {
      std::string ext = e;
      bool covered = false;
      for (const auto &x : hotExts)
        if (x == ext) covered = true;
      if (!covered) addExt(cacheOnly, ext);
    }
  auto regexOf = [](const std::vector<std::string> &exts) {
    std::string re;
    for (const auto &e : exts) {
      if (!re.empty()) re += "|";
      re += e;
    }
    return re;
  };
  std::string cacheExpires = cache.at("expires").str("7d");
  bool expiresOk = validExpiresToken(cacheExpires);
  auto emitHotlink = [&](const std::vector<std::string> &exts, bool withCache) {
    std::string re = regexOf(exts);
    if (re.empty()) return;
    out += "\n    location ~* \\.(" + re + ")$ {\n";
    if (withCache) {
      if (expiresOk)
        out += "        expires " + cacheExpires + ";\n";
      else
        out += "        # skipped: static_cache (invalid expires value)\n";
    }
    if (!caps.referer) {
      out += "        # skipped: hotlink (ngx_http_referer_module missing)\n";
    } else {
      std::string refs = "        valid_referers";
      if (hotlink.at("allow_empty").asBool(true)) refs += " none blocked";
      refs += " server_names";
      for (auto &a : hotlink.at("allow").arr())
        if (onlyChars(a.str(), kIpChars + "*")) refs += " " + a.str();
      refs += ";\n";
      out += refs;
      out += "        if ($invalid_referer) {\n            return 403;\n        }\n";
    }
    out += "    }\n";
  };
  emitHotlink(hotCached, true);
  emitHotlink(hotPlain, false);
  std::string cacheRe = regexOf(cacheOnly);
  if (!cacheRe.empty()) {
    out += "\n    location ~* \\.(" + cacheRe + ")$ {\n";
    if (expiresOk)
      out += "        expires " + cacheExpires + ";\n";
    else
      out += "        # skipped: static_cache (invalid expires value)\n";
    out += "    }\n";
  }

  if (!util::trim(s.rewriteRules).empty()) {
    out += "\n    # custom rewrite / rules\n" + s.rewriteRules + "\n";
  }
  return out;
}

std::string listenLine(const std::string &port, bool ssl, bool quic, bool isDefault, bool legacyHttp2) {
  std::string line = "    listen " + port;
  if (quic)
    line += " quic";
  else if (ssl) {
    line += " ssl";
    if (legacyHttp2) line += " http2";
  }
  if (isDefault) line += " default_server";
  line += ";\n";
  return line;
}

// Post-quantum key exchange for browser-facing TLS. Web keeps the classical
// curves in the list unless the operator explicitly asks for post-quantum only,
// so clients without ML-KEM keep connecting. Nothing is emitted when the web
// server's own TLS library does not know the hybrid group: an unknown group
// name would make `nginx -t` fail and roll the whole save back.
std::string tlsGroupsDirective(const WebCaps &caps) {
  auto mode = pq::webMode();
  if (mode == pq::Mode::Legacy) return "    ssl_ecdh_curve X25519:prime256v1:secp384r1;\n";
  if (mode == pq::Mode::PqOnly && !caps.pqGroups)
    throw std::runtime_error("Web server cannot enforce PQ-only TLS");
  if (!caps.pqGroups) return {};
  return std::string("    ssl_ecdh_curve ") +
         (mode == pq::Mode::Hybrid ? "X25519MLKEM768:X25519:prime256v1:secp384r1" : "X25519MLKEM768") + ";\n";
}

// A hybrid key exchange only exists in TLS 1.3, so post-quantum-only mode must
// not offer TLS 1.2. It stays offered whenever the build cannot do the hybrid
// group at all, so an unsupported build never silently drops every client.
std::string tlsProtocolsDirective(const WebCaps &caps) {
  if (pq::webMode() == pq::Mode::PqOnly) return "    ssl_protocols TLSv1.3;\n";
  return "    ssl_protocols TLSv1.2 TLSv1.3;\n";
}

} // namespace

std::string htpasswdContent(const Site &s) {
  const Json &auth = s.settings.at("basic_auth");
  std::string body = "# managed by wushang-panel site=" + s.name + ", regenerate will overwrite this file\n";
  for (auto &u : auth.at("users").arr()) {
    std::string user = u.at("user").str(), hash = u.at("hash").str();
    if (user.empty() || hash.empty()) continue;
    body += user + ":" + hash + "\n";
  }
  return body;
}

bool basicAuthEnabled(const Site &s) {
  const Json &auth = s.settings.at("basic_auth");
  return auth.at("enabled").asBool() && auth.at("users").size() > 0;
}

std::string renderConf(const Site &s, const WebServer &ws) { return renderConf(s, ws, detectWebCaps(ws)); }

std::string renderConf(const Site &s, const WebServer &ws, const WebCaps &caps) {
  std::vector<std::string> names, extraPorts;
  std::set<std::string> seenNames, seenPorts;
  for (auto &d : s.domains.arr()) {
    std::string host, port;
    splitDomain(d.str(), host, port);
    if (!host.empty() && seenNames.insert(host).second) names.push_back(host);
    if (!port.empty() && port != "80" && port != "443" && seenPorts.insert(port).second) extraPorts.push_back(port);
  }
  check(!names.empty(), "站点缺少域名");
  std::string out = "# managed by wushang-panel site=" + s.name + ", regenerate will overwrite this file\n";
  std::string serverName = util::join(names, " ");
  bool isDefault = s.defaultSite == 1;

  // Expired sites with expire_action=stop keep answering on their ports so no
  // other site silently takes over the traffic, but serve 503 only.
  if (expiredStop(s)) {
    out += "# site expired at " + std::to_string(s.expiresAt) + " (expire_action=stop)\n";
    std::string body = "    server_name " + serverName + ";\n    return 503;\n";
    out += "server {\n";
    out += listenLine("80", false, false, isDefault, false);
    for (auto &p : extraPorts) out += listenLine(p, false, false, isDefault, false);
    out += body + "}\n";
    if (s.ssl && util::exists(certPath(s.name)) && util::exists(keyPath(s.name))) {
      out += "server {\n";
      out += listenLine("443", true, false, isDefault && !caps.sniRejectDefault, false);
      for (auto &p : extraPorts) out += listenLine(p, true, false, isDefault, false);
      out += body;
      out += "    ssl_certificate " + certPath(s.name) + ";\n";
      out += "    ssl_certificate_key " + keyPath(s.name) + ";\n";
      out += tlsProtocolsDirective(caps);
      out += tlsGroupsDirective(caps);
      out += "}\n";
    }
    return out;
  }

  out += httpDirectives(s, caps);

  std::string base = "    server_name " + serverName + ";\n";
  base += "    client_max_body_size 64m;\n";
  base += serverDirectives(s, ws, caps);
  base += locationSection(s, ws, caps);
  if (s.waf && ws.isOpenResty) {
    base += "\n    access_by_lua_file " + ws.wafDir + "/waf.lua;\n";
  }

  bool http2 = s.settings.at("http2").asBool(true);
  // nginx before 1.25.1 has no `http2 on;` directive and needs the listen flag.
  bool legacyHttp2 = http2 && !caps.http2Directive;
  const Json &http3 = s.settings.at("http3");
  bool http3On = s.ssl && http3.at("enabled").asBool() && caps.http3;
  std::string http3Port = std::to_string(http3.at("port").asInt(443));

  if (s.ssl) {
    if (s.forceHttps) {
      out += "server {\n";
      out += listenLine("80", false, false, isDefault, false);
      for (auto &p : extraPorts) out += listenLine(p, false, false, isDefault, false);
      out += base;
      out += "\n    return 301 https://$host$request_uri;\n}\n\n";
    } else {
      out += "server {\n";
      out += listenLine("80", false, false, isDefault, false);
      for (auto &p : extraPorts) out += listenLine(p, false, false, isDefault, false);
      out += base;
      out += "}\n\n";
    }
    out += "server {\n";
    out += listenLine("443", true, false, isDefault && !caps.sniRejectDefault, legacyHttp2);
    if (http2 && caps.http2Directive) out += "    http2 on;\n";
    for (auto &p : extraPorts) out += listenLine(p, true, false, isDefault, legacyHttp2);
    if (http3On) {
      out += listenLine(http3Port, false, true, false, false);
      out += "    http3 on;\n";
    }
    out += base;
    out += "    ssl_certificate " + certPath(s.name) + ";\n";
    out += "    ssl_certificate_key " + keyPath(s.name) + ";\n";
    out += tlsProtocolsDirective(caps);
    out += tlsGroupsDirective(caps);
    out += "    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n";
    out += "    ssl_prefer_server_ciphers on;\n";
    out += "    ssl_session_cache shared:SSL:10m;\n    ssl_session_timeout 10m;\n";
    out += "    add_header Strict-Transport-Security \"max-age=31536000\" always;\n";
    if (http3On) out += "    add_header Alt-Svc 'h3=\":" + http3Port + "\"; ma=86400' always;\n";
    out += "}\n";
  } else {
    out += "server {\n";
    out += listenLine("80", false, false, isDefault, false);
    for (auto &p : extraPorts) out += listenLine(p, false, false, isDefault, false);
    out += base;
    out += "}\n";
  }
  if (s.ssl && http3.at("enabled").asBool() && !caps.http3) {
    out += "# skipped: http3 (no --with-http_v3_module / quic support in this build)\n";
  }
  return out;
}

void applySite(const Site &s, const WebServer &ws, bool reload) {
  if (!ws.installed) fail("请先在软件管理中编译安装 OpenResty 或 Nginx");
  ensureWebConfigs(ws);
  if (ws.isOpenResty) writeWafLua(ws);
  auto file = siteFile(ws, s.name);
  auto htpasswd = htpasswdFile(ws, s.name);
  if (!s.enabled) {
    ::unlink(file.c_str());
    ::unlink(htpasswd.c_str());
    if (reload) reloadWeb(ws);
    return;
  }
  if (basicAuthEnabled(s)) {
    util::mkdirp(htpasswdDir(ws));
    check(util::writeFileAtomic(htpasswd, htpasswdContent(s), 0644), "无法写入 Basic Auth 密码文件");
  } else {
    ::unlink(htpasswd.c_str());
  }
  auto previous = util::backupFile(file);
  // Without a complete snapshot a rollback is impossible, so refuse before the
  // live configuration is touched.
  check(!previous.failed, "无法备份站点配置：" + previous.error);
  std::string content = s.customConfig ? s.customConf : renderConf(s, ws);
  check(util::writeFileAtomic(file, content, 0644), "无法写入站点配置");
  if (reload) {
    try {
      reloadWeb(ws); // Tests the configuration before reloading or starting.
    } catch (...) {
      std::string restoreErr;
      if (!util::restoreFile(file, previous, 0644, &restoreErr))
        fail("配置测试失败，且回滚站点配置失败：" + restoreErr);
      throw;
    }
  }
}

namespace {

struct Directive {
  size_t start, end;
  std::vector<std::string> args;
};
struct ServerBlock {
  std::vector<Directive> names, listeners;
};

// Keep source offsets so unrelated virtual hosts, location rules, comments and
// quoted text survive edits. Only accept directives directly inside server {}.
std::vector<ServerBlock> serverBlocks(const std::string &conf) {
  std::vector<ServerBlock> blocks;
  int depth = 0;
  bool server = false;
  size_t start = 0;
  std::vector<std::string> words;
  const std::string invalid = "无法解析自定义配置，请先检查「配置文件」";
  for (size_t i = 0; i < conf.size();) {
    char c = conf[i];
    if (isspace((unsigned char)c)) {
      ++i;
    } else if (c == '#') {
      i = conf.find('\n', i);
    } else if (c == '{' || c == '}' || c == ';') {
      if (c == '{') {
        if (depth++ == 0) {
          server = words.size() == 1 && words.front() == "server";
          if (server) blocks.emplace_back();
        }
      } else if (c == '}') {
        check(--depth >= 0, invalid);
        if (!depth) server = false;
      } else if (server && depth == 1 && words.size() > 1) {
        if (words.front() == "server_name") blocks.back().names.push_back({start, i + 1, words});
        if (words.front() == "listen") blocks.back().listeners.push_back({start, i + 1, words});
      }
      words.clear();
      ++i;
    } else {
      if (words.empty()) start = i;
      size_t begin = i;
      char quote = 0;
      while (i < conf.size()) {
        char ch = conf[i];
        if (ch == '\\' && i + 1 < conf.size()) {
          i += 2;
          continue;
        }
        if (quote) {
          if (ch == quote) quote = 0;
        } else if (ch == '"' || ch == '\'') {
          quote = ch;
        } else if (ch == '$' && i + 1 < conf.size() && conf[i + 1] == '{') {
          i = conf.find('}', i + 2);
          check(i != std::string::npos, invalid);
        } else if (isspace((unsigned char)ch) || ch == ';' || ch == '{' || ch == '}') {
          break;
        }
        ++i;
      }
      check(!quote, invalid);
      words.push_back(conf.substr(begin, i - begin));
    }
  }
  check(depth == 0, invalid);
  return blocks;
}

std::string unquote(const std::string &word) {
  if (word.size() >= 2 && (word.front() == '"' || word.front() == '\'') && word.front() == word.back())
    return word.substr(1, word.size() - 2);
  return word;
}

struct Bindings {
  std::vector<std::string> hosts;
  std::set<std::string> names, ports;

  explicit Bindings(const Json &domains) {
    for (const auto &d : domains.arr()) {
      std::string host, port;
      splitDomain(normalizeDomain(d.str()), host, port);
      if (names.insert(host).second) hosts.push_back(host);
      if (!port.empty() && port != "443") ports.insert(port);
    }
  }
};

} // namespace

std::string syncCustomConfDomains(const std::string &conf, const Json &oldDomains, const Json &newDomains) {
  Bindings before(oldDomains), after(newDomains);
  check(!after.hosts.empty(), "站点缺少域名");
  if (before.hosts == after.hosts && before.ports == after.ports) return conf;

  struct Edit {
    size_t start, end;
    std::string text;
  };
  std::vector<Edit> edits;
  std::set<std::string> existingPorts;
  size_t insertAt = std::string::npos;
  bool hasHttp = false;
  for (const auto &block : serverBlocks(conf)) {
    bool matched = false;
    for (const auto &name : block.names) {
      std::set<std::string> found;
      bool hasNewHost = false;
      std::vector<std::string> aliases;
      for (size_t i = 1; i < name.args.size(); ++i) {
        auto host = util::lower(unquote(name.args[i]));
        if (!host.empty() && host.back() == '.')
          host.pop_back();
        if (before.names.count(host)) found.insert(host);
        else if (after.names.count(host)) hasNewHost = true;
        else aliases.push_back(name.args[i]);
      }
      if (found.empty()) {
        check(!hasNewHost,
              "新域名已在其他 server 块中使用，请核对「配置文件」");
        continue;
      }
      check(found == before.names, "配置中的 server_name 与站点绑定不一致，请先核对「配置文件」");
      matched = true;
      if (before.hosts != after.hosts) {
        auto names = after.hosts;
        names.insert(names.end(), aliases.begin(), aliases.end());
        edits.push_back({name.start, name.end, "server_name " + util::join(names, " ") + ";"});
      }
    }
    if (!matched) continue;
    bool http = block.listeners.empty();
    for (const auto &listener : block.listeners) {
      std::string addr = unquote(listener.args[1]);
      auto port = addr.substr(addr.rfind(':') + 1);
      if (port == "80") http = true;
      existingPorts.insert(port);
      if (before.ports.count(port) && !after.ports.count(port)) {
        check(listener.args.size() == 2 && (addr == port || addr == "[::]:" + port || addr == "0.0.0.0:" + port),
              "端口 " + port + " 使用特殊监听配置，请在「配置文件」中核对");
        edits.push_back({listener.start, listener.end, ""});
      }
    }
    // Prefer the HTTP block when a site has separate HTTP and TLS vhosts.
    if (insertAt == std::string::npos || (http && !hasHttp)) {
      insertAt = block.names.front().start;
      hasHttp = http;
    }
  }
  check(insertAt != std::string::npos, "自定义配置中没有匹配的 server_name，请核对「配置文件」");
  const auto lineStart = conf.rfind('\n', insertAt) + 1;
  auto indent = conf.substr(lineStart, insertAt - lineStart);
  if (indent.find_first_not_of(" \t") != std::string::npos) indent = "    ";
  std::string added;
  for (const auto &port : after.ports) {
    if (before.ports.count(port)) continue;
    check(!existingPorts.count(port), "自定义配置已监听端口 " + port + "，请直接添加域名");
    added += "listen " + port + ";\n" + indent;
  }
  if (!added.empty()) edits.push_back({insertAt, insertAt, added});

  std::sort(edits.begin(), edits.end(), [](const Edit &a, const Edit &b) {
    return a.start == b.start ? a.end < b.end : a.start < b.start;
  });
  std::string out;
  size_t pos = 0;
  for (auto &edit : edits) {
    out.append(conf, pos, edit.start - pos);
    out += edit.text;
    pos = edit.end;
  }
  return out.append(conf, pos);
}

} // namespace panel::sites
