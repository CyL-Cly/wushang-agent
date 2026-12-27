#pragma once
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace agent {

// Linux netlink / UAPI wire constants mirrored here so the pure parser, state
// tracker and policy tests compile unchanged on Windows and other non-Linux hosts.
// Values are asserted against <linux/*.h> in netlink_watch.cpp on Linux builds.
namespace netlink_uapi {
inline constexpr uint16_t kNlmsgNoop = 1;
inline constexpr uint16_t kNlmsgError = 2;
inline constexpr uint16_t kNlmsgDone = 3;
inline constexpr uint16_t kNlmsgOverrun = 4;

inline constexpr uint16_t kRtmNewLink = 16;
inline constexpr uint16_t kRtmDellink = 17;
inline constexpr uint16_t kRtmNewAddr = 20;
inline constexpr uint16_t kRtmDelAddr = 21;
inline constexpr uint16_t kRtmNewRoute = 24;
inline constexpr uint16_t kRtmDelRoute = 25;

inline constexpr uint32_t kIffUp = 0x1;
inline constexpr uint32_t kIffLoopback = 0x8;
inline constexpr uint32_t kIffRunning = 0x40;
inline constexpr uint32_t kIffLowerUp = 0x10000;

// Linux UAPI address family numbers used on the netlink wire (not Winsock AF_INET6).
inline constexpr int kAfInet = 2;
inline constexpr int kAfInet6 = 10;

inline constexpr uint16_t kIfaAddress = 1;
inline constexpr uint16_t kIfaLocal = 2;
inline constexpr uint16_t kIfaLabel = 3;
inline constexpr uint16_t kIfaFlags = 8;

inline constexpr unsigned kIfaFDadFailed = 0x08;
inline constexpr unsigned kIfaFTentative = 0x40;

inline constexpr uint16_t kIfLaIfname = 3;
inline constexpr uint16_t kRtaOif = 4;
inline constexpr uint16_t kRtaTable = 15;

inline constexpr uint8_t kRtTableUnspec = 0;
inline constexpr uint8_t kRtTableMain = 254;
inline constexpr uint8_t kRtScopeHost = 254;
inline constexpr uint8_t kRtnUnicast = 1;
} // namespace netlink_uapi

enum class NetlinkEventKind {
  Link,
  Address,
  DefaultRoute,
};

struct NetlinkEvent {
  NetlinkEventKind kind = NetlinkEventKind::Link;
  int ifindex = 0;
  std::string ifname;
  unsigned flags = 0; // IFF_* for Link, IFA_F* for Address
  int family = 0;     // netlink_uapi::kAfInet / kAfInet6 for Address and DefaultRoute
  bool added = true;  // RTM_NEW* vs RTM_DEL*
  bool loopback = false;
  uint8_t address[16]{};
  uint8_t prefixLen = 0;
  uint8_t scope = 0;
};

struct NetlinkParseResult {
  std::vector<NetlinkEvent> events;
  bool overrun = false; // NLMSG_OVERRUN, ENOBUFS error, or truncated/malformed input
};

// Parses a stream of Linux rtnetlink messages (one recvmsg datagram). Never reads
// past `len`; truncated tails set overrun so the caller refreshes state instead of
// dying. When `truncated` is true (MSG_TRUNC or errno == ENOBUFS with no payload),
// overrun is set even if `buf` is null or empty.
NetlinkParseResult parseNetlinkMessages(const char *buf, size_t len, bool truncated = false);

enum NetChangeMask : uint32_t {
  kChangeLinkUp = 1u << 0,
  kChangeLinkDown = 1u << 1,
  kChangeAddrAdded = 1u << 2,
  kChangeAddrRemoved = 1u << 3,
  kChangeDefaultRouteAdded = 1u << 4,
  kChangeDefaultRouteRemoved = 1u << 5,
  kChangeOverflow = 1u << 6,
};

struct NetChange {
  uint32_t mask = 0;
  std::set<int> linkUpIfindex;
  std::set<int> linkDownIfindex;
  std::set<int> addrAddedIfindex;
  std::set<int> addrRemovedIfindex;

  bool any() const noexcept { return mask != 0; }
  bool has(uint32_t bit) const noexcept { return (mask & bit) != 0; }
  void merge(const NetChange &other);
};

// Edge-triggered interface / address state tracker. Repeated metadata-only
// RTM_NEWLINK updates, link-local/loopback churn, duplicate RTM_NEWADDR and
// tentative IPv6 DAD notifications never produce signals on their own.
class LinkStateTracker {
public:
  static bool isRunningFlags(unsigned flags);
  static bool isUsableAddress(int family, const uint8_t *addr, size_t len, unsigned scope = 0);

  // Baseline population (startup or post-ENOBUFS resync) emits no changes.
  void reset();
  void seedLink(int ifindex, unsigned flags, const std::string &ifname = {});
  void seedAddress(int ifindex, int family, const uint8_t *addr, size_t len, unsigned scope = 0);

  NetChange consume(const NetlinkEvent &ev);
  NetChange consume(const NetlinkParseResult &result);

private:
  struct IfState {
    bool running = false;
    bool loopback = false;
    std::string name;
  };
  struct AddrKey {
    int ifindex = 0;
    int family = 0;
    std::array<uint8_t, 16> bytes{};
    bool operator<(const AddrKey &other) const noexcept;
  };

  std::map<int, IfState> links_;
  std::set<int> loopbackIfindex_;
  std::set<AddrKey> usableAddrs_;
};

// Sliding debounce window. A burst of flaps merges into one NetChange published
// once the interface topology has been quiet for `window` milliseconds.
class DebounceWindow {
public:
  using TimePoint = std::chrono::steady_clock::time_point;
  explicit DebounceWindow(std::chrono::milliseconds window = std::chrono::milliseconds(700));

  void push(const NetChange &change, TimePoint now);
  bool pending() const noexcept { return pending_; }
  TimePoint deadline() const noexcept { return deadline_; }
  bool ready(TimePoint now) const noexcept { return pending_ && now >= deadline_; }
  NetChange take();

private:
  std::chrono::milliseconds window_;
  bool pending_ = false;
  TimePoint deadline_{};
  NetChange accumulated_;
};

// Pure reconnect / context recovery policy for serve().
enum class LinkPhase {
  Backoff,     // Disconnected, sleeping between connect attempts.
  Negotiating, // Inside lws_service with an un-welcomed session (s.session.empty()).
  Connected,   // Inside lws_service with a welcomed session (!s.session.empty()).
};

struct NetReaction {
  bool wake = false;            // Wake cv / lws_cancel_service immediately.
  bool resetBackoff = false;    // Reset backoff delay to 1s.
  bool recreateContext = false; // Build a fresh lws_context before reconnecting.
  bool probeNow = false;        // Send an immediate heartbeat probe on active session.
  bool closeSession = false;    // Close active session (its own interface lost link/IP).
};

NetReaction decideNetworkReaction(LinkPhase phase, const NetChange &change, int activeIfindex);

struct ContextPolicyInput {
  bool connectReturnedNull = false;    // lws_client_connect_via_info returned nullptr.
  unsigned consecutiveFailures = 0;    // Consecutive failed attempts on current context.
  bool contextBroken = false;          // lws_service returned < 0.
  bool networkRecreate = false;        // WAN / link-up / active interface event requested it.
  unsigned failureThreshold = 3;       // Recreate after N consecutive failed attempts (0 disables).
};

bool shouldRecreateContext(const ContextPolicyInput &in);

// Deterministic throttling gate: logs the first `burst` events, then every
// `every`-th event or once `interval` has elapsed since the last logged event.
class ThrottleGate {
public:
  ThrottleGate(unsigned burst = 3, unsigned every = 10,
               std::chrono::milliseconds interval = std::chrono::minutes(10));
  bool allow(std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());
  uint64_t total() const noexcept { return total_; }

private:
  unsigned burst_;
  unsigned every_;
  std::chrono::milliseconds interval_;
  uint64_t total_ = 0;
  bool hasLogged_ = false;
  std::chrono::steady_clock::time_point lastLog_{};
};

// Cross-platform network event watcher.
// On Linux/OpenWrt it binds a non-blocking AF_NETLINK NETLINK_ROUTE socket to
// RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE and
// publishes debounced NetChange batches to epoch()/changesSince(), invoking
// onWake (outside internal locks) so serve() can wake cv and lws_cancel_service.
// On other platforms it is a no-op stub with identical semantics (start() false,
// epoch() 0, changesSince() empty). Netlink socket failure is non-fatal: start()
// logs once and returns false so normal backoff reconnect keeps working.
class NetworkEventWatcher {
public:
  using WakeCallback = std::function<void()>;
  explicit NetworkEventWatcher(WakeCallback onWake = {},
                               std::chrono::milliseconds debounce = std::chrono::milliseconds(700));
  ~NetworkEventWatcher();
  NetworkEventWatcher(const NetworkEventWatcher &) = delete;
  NetworkEventWatcher &operator=(const NetworkEventWatcher &) = delete;

  bool start();
  void stop() noexcept;
  bool running() const noexcept;

  uint64_t epoch() const noexcept;
  // Merges all published changes newer than lastEpoch and advances lastEpoch to
  // the current epoch. If entries were evicted from the bounded history before
  // this reader observed them, kChangeOverflow is set so callers refresh safely.
  NetChange changesSince(uint64_t &lastEpoch) const;

private:
  void publish(const NetChange &change);
#if defined(__linux__)
  void threadMain(std::stop_token stop);
#endif

  WakeCallback onWake_;
  std::chrono::milliseconds debounceWindow_;
  mutable std::mutex lifecycleMu_;
  mutable std::mutex mu_;
  std::atomic<uint64_t> epoch_{0};
  std::atomic_bool running_{false};
  std::deque<std::pair<uint64_t, NetChange>> history_;
  std::jthread thread_;
  int fd_ = -1;
  int wakeFd_ = -1;
};

} // namespace agent
