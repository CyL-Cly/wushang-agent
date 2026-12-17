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

class Router {
public:
  using Guard = std::function<bool(Request &, Response &)>;
  void add(const std::string &method, const std::string &pattern, HttpServer::Handler handler, bool auth = true);
  void setGuard(Guard g) { guard_ = std::move(g); }
  // Returns false when no route matched. matched is set when a route (or 405) was handled.
  bool dispatch(Request &req, Response &resp, bool &matched);

private:
  struct Route {
    std::string method, pattern;
    HttpServer::Handler handler;
    bool auth;
  };
  std::vector<Route> routes_;
  Guard guard_;
};
Router &router();
void applyWebServerSwitch(const std::string &target);
std::atomic_bool &rebindRequested();
std::atomic_bool &restartRequested();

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
void registerSiteRoutes();
void registerFileRoutes();
void registerSoftwareRoutes();
void registerDockerRoutes();
void registerSecurityRoutes();
void registerTerminalRoutes();
void registerDnsRoutes();
void afterWebServerInstalled(const std::string &which);
// Copies an issued certificate (PEM files) onto a site and enables SSL for it.
bool applySiteCertFiles(const std::string &siteId, const std::string &certFile, const std::string &keyFile,
                        std::string &err);
void handleTerminalWs(Conn &conn, const Request &req);

} // namespace panel