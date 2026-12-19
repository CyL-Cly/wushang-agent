#pragma once
#include "agent.hpp"
#include <condition_variable>

// Read-only LAN inventory for OpenWrt routers (openwrt-dashboard-v1).
// Everything here lives in memory: the router never gets a database, a spool
// file or any other write for this feature.
namespace agent::openwrt {
// libubus shares process-wide message buffers; every caller must serialize.
std::mutex &ubusMutex();

// Accepts aa-bb-cc-dd-ee-ff, AA:BB:CC:DD:EE:FF, aabb.ccdd.eeff and the bare
// form, and returns lowercase colon notation. Empty when the input is not a MAC.
string normalizeMac(const string &);

// Bounded transition log used for backfill. Retention and capacity both apply:
// the oldest entries are dropped first, so a dashboard that reconnects later
// than the window simply learns that the missing time is unknown.
class EventQueue {
public:
  static constexpr size_t capacity = 8192;
  static constexpr int64_t retention = 3600;

  // Assigns the next sequence number and returns it.
  uint64_t push(OpenWrtEvent event);
  void prune(int64_t now);
  // Events with seq > after, oldest first, at most limit entries.
  void after(uint64_t after, size_t limit, std::vector<OpenWrtEvent> &out) const;
  uint64_t head() const { return head_; }
  // Oldest retained event time, 0 when the queue is empty.
  int64_t oldest() const { return events_.empty() ? 0 : events_.front().at(); }
  int64_t floor(int64_t now) const { return std::max(evicted_, now - retention); }
  bool empty() const { return events_.empty(); }

private:
  std::deque<OpenWrtEvent> events_;
  uint64_t head_ = 0;
  int64_t evicted_ = 0;
};

// One remembered device. Identity is the normalized MAC, so a device keeps a
// single history across bands, ports and IP changes.
struct Profile {
  string mac, name, ip, kind, radio, band, ssid, port, connection;
  std::vector<string> ipv6;
  bool online = false;
  int64_t onlineSince = 0, lastSeen = 0, firstSeen = 0;
  std::optional<int> signal, noise;
  std::optional<uint64_t> linkRate, rxRate, txRate, rxTotal, txTotal;
  std::optional<uint32_t> retries, quality;
};

class Tracker {
public:
  // Merges one sampling round and records transitions. An incomplete round
  // (collection failed) changes nothing and emits nothing: unknown data must
  // never look like "every device went offline".
  void observe(const OpenWrtNetwork &net, bool complete, int64_t at, EventQueue &queue);
  // Rewrites the client list with the merged profiles, including devices that
  // are currently offline, and fills the online/offline counters.
  void fill(OpenWrtNetwork &net) const;
  size_t size() const { return devices_.size(); }

private:
  std::map<string, Profile> devices_;
};

// Platform sampling. Returns false and sets error when the round could not be
// collected; the caller then reports the data as unknown.
bool sample(OpenWrtNetwork &net, string &error);

// PPP links may report "unknown" even while the session has carrier.
bool linkIsUp(const string &operstate, bool pointToPoint, bool adminUp, bool carrier);

struct Channel {
  bool enabled = false;
  // Confirmation progress of this dashboard only.
  uint64_t acked = 0;
  std::optional<Frame> pending;
  Clock::time_point sent{};
  std::optional<Frame> take();
  void resume(bool active);
  void ack(const OpenWrtAck &msg);
};

// Registers a dashboard. Several dashboards share one collection run; each
// keeps its own send and confirmation progress.
std::shared_ptr<Channel> connect(bool enabled);

// Collection loop: one sample every five seconds while any dashboard wants it.
void run(std::stop_token stop);
} // namespace agent::openwrt
