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
  std::string confPath;
  std::string sitesDir;
  std::string wafDir;
  std::string logDir;
  std::string pidFile;
  bool installed = false;
  bool isOpenResty = false;
};

WebServer makeWebServer(const std::string &id);
WebServer detectWebServer();
int64_t webPid(const WebServer &ws);
std::string webVersion(const WebServer &ws);
void ensureWebConfigs(const WebServer &ws);
std::string testWeb(const WebServer &ws);
bool testWebOk(const WebServer &ws, std::string &out);
void reloadWeb(const WebServer &ws, bool allowStart = true);
std::string siteFile(const WebServer &ws, const std::string &name);
std::string certPath(const std::string &site);
std::string keyPath(const std::string &site);

} // namespace panel::sites