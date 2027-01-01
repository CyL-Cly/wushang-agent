#include "agent.hpp"
#include "api.hpp"
#include "auth.hpp"
#include "dns/automation.hpp"
#include "dns/sync.hpp"
#include "ssl/issue.hpp"
#include "tasks/tasks.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <filesystem>
#include <map>
#include <mutex>
#include <thread>
#ifdef __GLIBC__
#include <malloc.h>
#endif

namespace fs = std::filesystem;

namespace panel {

namespace {
std::string g_panelRoot = "/www/server/panel";
std::mutex g_mainWakeMu;
std::function<void()> g_mainWakeFn;

bool matchPreparsed(const std::vector<std::string> &pathSegs, const auto &routeSegs,
                    std::map<std::string, std::string> &params) {
  if (pathSegs.size() != routeSegs.size()) return false;
  for (size_t i = 0; i < routeSegs.size(); ++i) {
    if (routeSegs[i].isParam) {
      params[routeSegs[i].text] = pathSegs[i];
    } else if (routeSegs[i].text != pathSegs[i]) {
      return false;
    }
  }
  return true;
}
} // namespace

void Router::add(const std::string &method, const std::string &pattern, HttpServer::Handler handler, bool auth) {
  Route route;
  route.method = method;
  route.pattern = pattern;
  route.handler = std::move(handler);
  route.auth = auth;
  bool hasParam = false;
  for (auto &seg : util::split(pattern, '/')) {
    if (!seg.empty() && seg[0] == ':') {
      hasParam = true;
      route.segments.push_back(Segment{true, seg.substr(1)});
    } else {
      route.segments.push_back(Segment{false, std::move(seg)});
    }
  }
  if (!hasParam) {
    staticRoutes_[pattern].push_back(std::move(route));
  } else {
    dynamicRoutes_.push_back(std::move(route));
  }
}

bool Router::dispatch(Request &req, Response &resp, bool &matched) {
  bool pathMatched = false;
  matched = false;
  auto sit = staticRoutes_.find(req.path);
  if (sit != staticRoutes_.end()) {
    pathMatched = true;
    for (auto &r : sit->second) {
      if (r.method != "*" && r.method != req.method) continue;
      req.params.clear();
      matched = true;
      if (r.auth && guard_ && !guard_(req, resp)) return true;
      resp = r.handler(req);
      return true;
    }
  }
  if (!dynamicRoutes_.empty()) {
    auto pathSegs = util::split(req.path, '/');
    for (auto &r : dynamicRoutes_) {
      std::map<std::string, std::string> params;
      if (!matchPreparsed(pathSegs, r.segments, params)) continue;
      pathMatched = true;
      if (r.method != "*" && r.method != req.method) continue;
      req.params = std::move(params);
      matched = true;
      if (r.auth && guard_ && !guard_(req, resp)) return true;
      resp = r.handler(req);
      return true;
    }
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
void setMainWakeFn(std::function<void()> fn) {
  std::lock_guard lk(g_mainWakeMu);
  g_mainWakeFn = std::move(fn);
}
void notifyMainLoop() {
  std::function<void()> fn;
  {
    std::lock_guard lk(g_mainWakeMu);
    fn = g_mainWakeFn;
  }
  if (fn) fn();
}
void requestRebind() {
  rebindRequested().store(true);
  notifyMainLoop();
}
void requestRestart() {
  restartRequested().store(true);
  notifyMainLoop();
}
std::atomic_bool &maintenanceMode() {
  static std::atomic_bool flag{false};
  return flag;
}

namespace {
std::mutex g_schedMu;
std::condition_variable g_schedCv;
bool g_schedStarted = false;
bool g_schedStop = false;
bool g_schedWake = false;
std::thread g_schedThread;
} // namespace

void startDnsSchedulers() {
  std::lock_guard lk(g_schedMu);
  if (g_schedStarted) return;
  g_schedStarted = true;
  g_schedStop = false;
  g_schedWake = false;
  ssl::cleanupStaleIssueScripts();
  dns::setAutomationNotifyHook([] {
    {
      std::lock_guard guard(g_schedMu);
      g_schedWake = true;
    }
    g_schedCv.notify_all();
  });
  g_schedThread = std::thread([] {
    int64_t startNow = util::nowSec();
    int64_t lastSslScan = 0;
    int64_t nextSslCheck = startNow;
    int64_t nextSync = startNow + 60;
    int64_t nextMaint = startNow + 600;
    int64_t nextAuto = startNow + 15;
    while (!agent::stopping.load()) {
      int64_t now = util::nowSec();
      if (now >= nextSslCheck) {
        ssl::runRenewalPass(lastSslScan);
        nextSslCheck = util::nowSec() + 300;
      }
      if (agent::stopping.load()) break;
      if (now >= nextSync) {
        dns::runSyncPass();
        nextSync = util::nowSec() + 6 * 3600;
      }
      if (agent::stopping.load()) break;
      if (nextAuto >= 0 && now >= nextAuto) {
        try {
          dns::runDueDdns(now);
          dns::runDueFailover(now);
        } catch (...) {
        }
        int64_t autoDue = dns::nextAutomationDueSec(util::nowSec());
        nextAuto = autoDue < 0 ? -1 : std::max<int64_t>(util::nowSec() + 1, autoDue);
      }
      if (now >= nextMaint) {
        nextMaint = util::nowSec() + 600;
        try {
          auth::pruneExpiredSessions();
          pruneFinishedTasks();
        } catch (...) {
        }
#ifdef __GLIBC__
        malloc_trim(0);
#endif
      }
      int64_t wakeAt = std::min({nextSslCheck, nextSync, nextMaint});
      if (nextAuto >= 0) wakeAt = std::min(wakeAt, nextAuto);
      int64_t waitSec = std::max<int64_t>(1, wakeAt - util::nowSec());
      std::unique_lock lock(g_schedMu);
      g_schedWake = false;
      g_schedCv.wait_for(lock, std::chrono::seconds(waitSec),
                         [] { return g_schedStop || g_schedWake || agent::stopping.load(); });
      if (g_schedStop || agent::stopping.load()) break;
      if (g_schedWake) {
        nextAuto = 0;
      }
    }
  });
}

void stopDnsSchedulers() {
  dns::setAutomationNotifyHook({});
  {
    std::lock_guard lk(g_schedMu);
    if (!g_schedStarted) return;
    g_schedStop = true;
  }
  g_schedCv.notify_all();
  if (g_schedThread.joinable()) g_schedThread.join();
  std::lock_guard lk(g_schedMu);
  g_schedStarted = false;
  g_schedStop = false;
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
