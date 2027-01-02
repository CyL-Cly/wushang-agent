#pragma once
#include "http.hpp"
#include "json.hpp"
#include "store.hpp"
#include "tasks/tasks.hpp"
#include "util.hpp"
#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace panel {

struct ApiError : std::runtime_error {
  int status;
  explicit ApiError(const std::string &m, int s = 400) : std::runtime_error(m), status(s) {}
};
[[noreturn]] inline void fail(const std::string &msg, int status = 400) { throw ApiError(msg, status); }
inline void check(bool cond, const std::string &msg, int status = 400) {
  if (!cond) throw ApiError(msg, status);
}
inline Response okJ(const Json &data = Json::object()) { return Response::ok(data); }
inline void checkNoNewline(const std::string &s, const std::string &msg) { check(!util::hasNewline(s), msg); }
// Trims raw input and sanitizes it into a safe project name, rejecting empty
// values and inputs that only sanitize into the fallback placeholder.
inline std::string requireResourceName(const std::string &raw, size_t maxLen) {
  std::string trimmed = util::trim(raw);
  check(!trimmed.empty(), "请填写项目名称");
  std::string name = util::sanitizeName(trimmed, maxLen);
  check(!name.empty() && name != "." && name != ".." && (name != "item" || util::lower(trimmed) == "item"),
        "项目名称无效");
  return name;
}

class Router {
public:
  using Guard = std::function<bool(Request &, Response &)>;
  void add(const std::string &method, const std::string &pattern, HttpServer::Handler handler, bool auth = true);
  void setGuard(Guard g) { guard_ = std::move(g); }
  // Returns false when no route matched. matched is set when a route (or 405) was handled.
  bool dispatch(Request &req, Response &resp, bool &matched);

private:
  struct Segment {
    bool isParam = false;
    std::string text;
  };
  struct Route {
    std::string method, pattern;
    std::vector<Segment> segments;
    HttpServer::Handler handler;
    bool auth;
  };
  std::unordered_map<std::string, std::vector<Route>> staticRoutes_;
  std::vector<Route> dynamicRoutes_;
  Guard guard_;
};
Router &router();
void applyWebServerSwitch(const std::string &target);
std::atomic_bool &rebindRequested();
std::atomic_bool &restartRequested();
void setMainWakeFn(std::function<void()> fn);
void notifyMainLoop();
void requestRebind();
void requestRestart();
// Set while the database file is being replaced (backup restore): new requests
// are refused and the connection is closed, so nothing can write through a
// handle that still points at the old file.
std::atomic_bool &maintenanceMode();

// Layout
constexpr const char *kServerDir = "/www/server";
constexpr const char *kWebRoot = "/www/wwwroot";
constexpr const char *kWebLogs = "/www/wwwlogs";
constexpr const char *kEtcCron = "/etc/cron.d/wushang-panel";
void setPanelRoot(const std::string &dir);
std::string panelRoot();
std::string dataDir();
std::string logsDir();
std::string certsDir();
std::string trashDir();
std::string backupDir();
std::string composeDir();

// Long-running background tasks live in tasks/tasks.hpp (persistent, restart safe).

// Route modules
void registerCoreRoutes();
bool isStandardPanelServiceUnit(const std::string &unitContent);
void registerSiteRoutes();
void registerFileRoutes();
void registerSoftwareRoutes();
void invalidateSoftwareCache();
// Managed Node.js helpers (exported for unit tests).
struct ManagedNodeVersion {
  std::string version;
  std::string path;
};
std::string parseNodeVersion(const std::string &raw);
std::vector<ManagedNodeVersion> scanManagedNodeVersions(const std::string &rootDir = "/www/server/nodejs");
std::string currentManagedNodeVersion(const std::string &symlinkPath = "/usr/local/bin/node",
                                      const std::string &rootDir = "/www/server/nodejs");
// Remote app store helpers (exported for unit tests).
constexpr const char *kDefaultAppStoreUrl = "https://wushang.dagongren.tech/app-store/apps.json";
bool validStoreSourceUrl(const std::string &url);
bool validStoreAppId(const std::string &id);
bool validStoreCheckPath(const std::string &path);
bool validStoreServiceName(const std::string &unit);
std::string currentHostArch();
bool parseAppStoreCatalog(const std::string &body, Json &appsOut, std::string &storeNameOut, std::string &err);
void registerWebServerRoutes();
void registerFrpsRoutes();
void registerDockerRoutes();
void registerSecurityRoutes();
void registerTerminalRoutes();
void registerDnsRoutes();
// Starts the DNS sync and certificate renewal schedulers; call only after the
// panel is listening.
void startDnsSchedulers();
void stopDnsSchedulers();
// Call after task recovery: releases certificates whose issuance was
// interrupted by a restart or a crash.
void resetInterruptedCerts();
void afterWebServerInstalled(const std::string &which);
// Compiles and activates one OpenResty / Nginx version. Returns nullptr when
// another installation for the same web server is still running.
std::shared_ptr<Task> startWebServerInstall(const std::string &id, const std::string &version,
                                            const std::vector<std::string> &modules,
                                            const std::vector<std::string> &addons,
                                            const std::vector<std::string> &customModules, const std::string &user);
// Copies an issued certificate (PEM files) onto a site and enables SSL for it.
bool applySiteCertFiles(const std::string &siteId, const std::string &certFile, const std::string &keyFile,
                        std::string &err);
// Writes the certificate onto a site without testing or reloading the web
// server, so several sites can be switched and verified in one go.
// `touched`, when given, reports whether the site's live certificate files or
// database row were already modified when the call failed, so the caller knows
// it still has to roll that site back.
bool stageSiteCertFiles(const std::string &siteId, const std::string &certFile, const std::string &keyFile,
                        std::string &err, bool *touched = nullptr);
// Reads the certificate currently installed on a site (empty when none).
bool backupSiteCert(const std::string &siteId, std::string &certPem, std::string &keyPem, bool &hadCert,
                    std::string &err);
// Puts a previously taken backup back and restores the SSL flag. When
// `sslMode` is given, the certificate mode the site had before deployment is
// restored as well instead of leaving it on the deployed 'dns' mode.
bool restoreSiteCert(const std::string &siteId, const std::string &certPem, const std::string &keyPem, bool hadCert,
                     std::string &err, const std::string *sslMode = nullptr);
// Web server configuration test / reload used by certificate deployment.
bool testWebServerConfig(std::string &out);
bool reloadWebServer(std::string &err);
void handleTerminalWs(Conn &conn, const Request &req);

} // namespace panel