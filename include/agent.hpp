#pragma once
#include "wushang.pb.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>
#include <memory>
#include <stdexcept>
using namespace std::chrono_literals;
namespace agent {
using namespace ws2;
using std::string;
using Clock = std::chrono::steady_clock;
using Rows = std::map<string, Row>;
struct Config {
  string host, ca, credential, token = "device.token";
  bool operator==(const Config &) const = default;
  int port = 443;
  bool management = false;
#ifdef WUSHANG_ACCESS_IP
  string accessDir;
  std::set<string> accessPaths;
#endif
  std::set<string> interfaces, disks, privateTargets;
};
// Each connection and its platform samplers run on one dedicated thread.
inline thread_local Config config;
inline std::atomic_bool stopping = false;
inline const std::set<string> topics{"processes", "performance", "services", "connections", "startup"};
inline auto &labels(Row &r) { return *r.mutable_labels(); }
inline auto &metrics(Row &r) { return *r.mutable_metrics(); }
inline Row &add(Rows &rows, const string &key, const string &name) {
  auto &r = rows[key];
  r.set_key(key);
  labels(r)["name"] = name;
  return r;
}
inline bool restartPidUnchanged(const Row &before, const Row &after) {
  auto oldPid = before.metrics().find("pid"), newPid = after.metrics().find("pid");
  return oldPid != before.metrics().end() && newPid != after.metrics().end() &&
         oldPid->second == newPid->second;
}
inline bool signedDigits(const string &s) {
  size_t first = !s.empty() && (s[0] == '-' || s[0] == '+') ? 1 : 0;
  return first < s.size() && s.find_first_not_of("0123456789", first) == string::npos;
}
inline void grantServiceActions(Row &r, bool startup, bool canStart = true, bool canStop = true) {
  if (!config.management)
    return;
  const auto &status = r.labels().at("status");
  if (startup) {
    if (status == "enabled")
      r.add_allowed(DISABLE);
    else if (status == "disabled")
      r.add_allowed(ENABLE);
  } else if ((status == "running" || status == "paused") && canStop) {
    r.add_allowed(STOP);
    if (canStart)
      r.add_allowed(RESTART);
  } else if ((status == "stopped" || status == "failed") && canStart) {
    r.add_allowed(START);
  }
}
inline uint64_t epoch() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}
struct Sample {
  Host host;
  State state;
  Rows performance;
};
bool normalizeIp(string &ip, bool &isLocal);
Sample systemSample(bool detailed);
Rows processes();
Rows connections();
Rows services(bool startup);
string terminate(const Row &);
string control(const Row &, Action);
ProbeResult probe(Probe);
ProbeResult probe(Probe, const Config &);
struct ProbeBudget {
  static constexpr unsigned limit = 4;
  std::atomic_uint active = 0;
  bool acquire() {
    auto n = active.load();
    while (n < limit)
      if (active.compare_exchange_weak(n, n + 1))
        return true;
    return false;
  }
  void release() { active.fetch_sub(1); }
};
struct ProbeTask {
  std::mutex mu;
  std::optional<ProbeResult> result;
  std::optional<ProbeResult> take() {
    std::lock_guard lock(mu);
    return std::move(result);
  }
};
using ProbeHandle = std::shared_ptr<ProbeTask>;
template <class F> ProbeHandle detachProbe(const std::shared_ptr<ProbeBudget> &budget, F &&fn) {
  if (!budget->acquire())
    return {};
  auto task = std::make_shared<ProbeTask>();
  try {
    std::thread([task, budget, fn = std::forward<F>(fn)]() mutable {
      struct Done {
        const std::shared_ptr<ProbeBudget> &budget;
        ~Done() { budget->release(); }
      } done{budget};
      ProbeResult result;
      try {
        result = fn();
      } catch (...) {
      }
      std::lock_guard lock(task->mu);
      task->result = std::move(result);
    }).detach();
  } catch (...) {
    budget->release();
    throw;
  }
  return task;
}
bool allowAddress(const void *, int);
size_t activeDashboardSubscriptions();
void setDashboardSubscriptionHook(std::function<void()> fn);
using Send = std::function<void(const Frame &)>;
class Collector {
  std::map<string, Rows> cache;
  std::map<string, Clock::time_point> due;
  std::map<string, uint64_t> revisions;
  std::set<string> wanted;
  std::deque<string> seen;
  std::chrono::seconds interval{3};
  int gpus = -1;
  bool subscribedActive = false;
  Clock::time_point base{}, info{};
  void publish(const string &, Rows, const Send &, string error = {});
  void setSubscribedActive(bool next);

public:
  Collector() = default;
  ~Collector();
  Collector(const Collector &) = delete;
  Collector &operator=(const Collector &) = delete;
  Collector(Collector &&other) noexcept;
  Collector &operator=(Collector &&other) noexcept;
  void subscribe(const Subscription &);
  void tick(const Send &);
  Clock::time_point idleDeadline() const { return wanted.empty() ? base : Clock::time_point{}; }
  bool acceptRequest(const ManagementAction &, const string &);
  bool authorize(const ManagementAction &, const string &);
  string manage(const ManagementAction &, const string &);
};
void run(const std::vector<Config> &servers);
string pair(const string &);
} // namespace agent
