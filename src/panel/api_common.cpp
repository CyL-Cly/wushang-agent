#include "api.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <map>
#include <thread>

namespace fs = std::filesystem;

namespace panel {

namespace {
std::string g_panelRoot = "/www/server/panel";

void matchPattern(const std::string &pattern, const std::string &path, bool &matched,
                  std::map<std::string, std::string> &params) {
  auto ps = util::split(pattern, '/');
  auto xs = util::split(path, '/');
  if (ps.size() != xs.size()) {
    matched = false;
    return;
  }
  for (size_t i = 0; i < ps.size(); ++i) {
    if (!ps[i].empty() && ps[i][0] == ':') {
      params[ps[i].substr(1)] = xs[i];
    } else if (ps[i] != xs[i]) {
      matched = false;
      return;
    }
  }
  matched = true;
}
} // namespace

void Router::add(const std::string &method, const std::string &pattern, HttpServer::Handler handler, bool auth) {
  routes_.push_back(Route{method, pattern, std::move(handler), auth});
}

bool Router::dispatch(Request &req, Response &resp, bool &matched) {
  bool pathMatched = false;
  matched = false;
  for (auto &r : routes_) {
    std::map<std::string, std::string> params;
    bool m = false;
    matchPattern(r.pattern, req.path, m, params);
    if (!m) continue;
    pathMatched = true;
    if (r.method != "*" && r.method != req.method) continue;
    req.params = params;
    matched = true;
    if (r.auth && guard_ && !guard_(req, resp)) return true;
    resp = r.handler(req);
    return true;
  }
  if (pathMatched) {
    matched = true;
    resp = Response::error("method not allowed", 405);
    return true;
  }
  return false;
}

Router &router() {
  static Router r;
  return r;
}

std::atomic_bool &rebindRequested() {
  static std::atomic_bool flag{false};
  return flag;
}
std::atomic_bool &restartRequested() {
  static std::atomic_bool flag{false};
  return flag;
}
std::atomic_bool &maintenanceMode() {
  static std::atomic_bool flag{false};
  return flag;
}

void setPanelRoot(const std::string &dir) { g_panelRoot = dir; }
std::string panelRoot() { return g_panelRoot; }
std::string dataDir() { return g_panelRoot + "/data"; }
std::string logsDir() { return g_panelRoot + "/logs"; }
std::string certsDir() { return g_panelRoot + "/certs"; }
std::string trashDir() { return g_panelRoot + "/trash"; }
std::string backupDir() { return g_panelRoot + "/backup"; }
std::string composeDir() { return g_panelRoot + "/compose"; }

} // namespace panel