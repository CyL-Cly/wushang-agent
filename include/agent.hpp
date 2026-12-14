#pragma once
#include "wushang.pb.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <functional>
#include <map>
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
  string host, ca, credential;
  int port = 443;
  bool management = false;
  std::set<string> processes, services, interfaces, disks, privateTargets;
};
inline Config config;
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
inline uint64_t epoch() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}
struct Sample {
  Host host;
  State state;
  Rows performance;
};
Sample systemSample(bool detailed);
Rows processes();
Rows connections();
Rows services(bool startup);
string terminate(const Row &);
string control(const Row &, Action);
ProbeResult probe(Probe);
bool allowAddress(const void *, int);
using Send = std::function<void(const Frame &)>;
class Collector {
  std::map<string, Rows> cache;
  std::map<string, Clock::time_point> due;
  std::map<string, uint64_t> revisions;
  std::set<string> wanted;
  std::deque<string> seen;
  std::chrono::seconds interval{3};
  int gpus = -1;
  Clock::time_point base{}, info{};
  void publish(const string &, Rows, const Send &, string error = {});

public:
  void subscribe(const Subscription &);
  void tick(const Send &);
  string manage(const ManagementAction &, const string &);
};
void run();
string pair(const string &);
} // namespace agent
