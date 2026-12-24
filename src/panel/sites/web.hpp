#pragma once
// Web server (OpenResty / Nginx) process helpers shared by the site model,
// the renderer and the site routes.
#include "api.hpp"

namespace panel::sites {

struct WebServer {
  std::string id;      // openresty | nginx
  std::string display; // OpenResty | Nginx
  std::string prefix;
  std::string bin;
  std::string confDir;
  std::string confPath;
  std::string sitesDir;
  std::string wafDir;
  std::string logDir;
  std::string pidFile;
  std::string unit;
  std::string version;
  std::string rawVersion;
  bool installed = false;
  bool isOpenResty = false;
  bool managed = true;
  bool systemPackage = false;
};

// Directives the renderer may emit. Everything is probed from `nginx -V`
// before it is written: an unsupported directive would make `nginx -t` fail and
// roll back the whole save.
struct WebCaps {
  bool gzip = true;          // ngx_http_gzip_module
  bool brotli = false;       // ngx_brotli (third party module)
  bool http2Directive = true; // "http2 on;" (nginx >= 1.25.1)
  bool http3 = false;        // --with-http_v3_module + "http3 on;" (nginx >= 1.25)
  bool sniRejectDefault = false; // managed TLS fallback already owns 443 default_server
  bool authBasic = true;     // ngx_http_auth_basic_module
  bool access = true;        // ngx_http_access_module (allow / deny)
  bool referer = true;       // ngx_http_referer_module (valid_referers)
  bool limitReq = true;      // ngx_http_limit_req_module
  // The build's TLS library knows the X25519MLKEM768 group (OpenSSL 3.5+).
  // An unknown group name makes `nginx -t` fail, so it is probed, never assumed.
  bool pqGroups = false;
};

WebServer makeWebServer(const std::string &id);
WebServer detectWebServer();
// Pure helper: derives the capabilities from raw `nginx -V` output.
WebCaps capsFromOutput(const std::string &vOut);
WebCaps detectWebCaps(const WebServer &ws);
std::string htpasswdDir(const WebServer &ws);
std::string htpasswdFile(const WebServer &ws, const std::string &site);
int64_t webPid(const WebServer &ws);
std::string webVersion(const WebServer &ws);
void ensureWebConfigs(const WebServer &ws);
std::string testWeb(const WebServer &ws);
bool testWebOk(const WebServer &ws, std::string &out);
void reloadWeb(const WebServer &ws, bool allowStart = true);
bool controlWebServer(const WebServer &ws, const std::string &action, std::string &output);
std::string siteFile(const WebServer &ws, const std::string &name);
std::string certPath(const std::string &site);
std::string keyPath(const std::string &site);

} // namespace panel::sites
