#include "netlink_watch.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <tuple>

#if defined(__linux__)
#include <sys/socket.h>
#include <net/if.h>
#include <linux/if.h>
#include <ifaddrs.h>
#include <sys/eventfd.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <poll.h>
#include <unistd.h>
#endif

namespace agent {

#if defined(__linux__)
static_assert(netlink_uapi::kNlmsgNoop == NLMSG_NOOP);
static_assert(netlink_uapi::kNlmsgError == NLMSG_ERROR);
static_assert(netlink_uapi::kNlmsgDone == NLMSG_DONE);
static_assert(netlink_uapi::kNlmsgOverrun == NLMSG_OVERRUN);
static_assert(netlink_uapi::kRtmNewLink == RTM_NEWLINK);
static_assert(netlink_uapi::kRtmDellink == RTM_DELLINK);
static_assert(netlink_uapi::kRtmNewAddr == RTM_NEWADDR);
static_assert(netlink_uapi::kRtmDelAddr == RTM_DELADDR);
static_assert(netlink_uapi::kRtmNewRoute == RTM_NEWROUTE);
static_assert(netlink_uapi::kRtmDelRoute == RTM_DELROUTE);
static_assert(netlink_uapi::kIffUp == IFF_UP);
static_assert(netlink_uapi::kIffLoopback == IFF_LOOPBACK);
static_assert(netlink_uapi::kIffRunning == IFF_RUNNING);
static_assert(netlink_uapi::kIffLowerUp == IFF_LOWER_UP);
static_assert(netlink_uapi::kAfInet == AF_INET);
static_assert(netlink_uapi::kAfInet6 == AF_INET6);
static_assert(netlink_uapi::kIfaAddress == IFA_ADDRESS);
static_assert(netlink_uapi::kIfaLocal == IFA_LOCAL);
static_assert(netlink_uapi::kIfaLabel == IFA_LABEL);
static_assert(netlink_uapi::kIfaFlags == IFA_FLAGS);
static_assert(netlink_uapi::kIfaFDadFailed == IFA_F_DADFAILED);
static_assert(netlink_uapi::kIfaFTentative == IFA_F_TENTATIVE);
static_assert(netlink_uapi::kIfLaIfname == IFLA_IFNAME);
static_assert(netlink_uapi::kRtaOif == RTA_OIF);
static_assert(netlink_uapi::kRtaTable == RTA_TABLE);
static_assert(netlink_uapi::kRtTableUnspec == RT_TABLE_UNSPEC);
static_assert(netlink_uapi::kRtTableMain == RT_TABLE_MAIN);
static_assert(netlink_uapi::kRtScopeHost == RT_SCOPE_HOST);
static_assert(netlink_uapi::kRtnUnicast == RTN_UNICAST);
static_assert(ENOBUFS == 105);
static_assert(EOVERFLOW == 75);
#endif

namespace {

using namespace netlink_uapi;

// Wire layouts from Linux UAPI (nlmsghdr, ifinfomsg, ifaddrmsg, rtmsg, rtattr).
// Fields are read with memcpy so unaligned network buffers never cause UB.
struct NlHdr {
  uint32_t len;
  uint16_t type;
  uint16_t flags;
  uint32_t seq;
  uint32_t pid;
};
struct IfInfo {
  uint8_t family;
  uint8_t pad;
  uint16_t type;
  int32_t index;
  uint32_t flags;
  uint32_t change;
};
struct IfAddr {
  uint8_t family;
  uint8_t prefixLen;
  uint8_t flags;
  uint8_t scope;
  uint32_t index;
};
struct RtMsg {
  uint8_t family;
  uint8_t dstLen;
  uint8_t srcLen;
  uint8_t tos;
  uint8_t table;
  uint8_t protocol;
  uint8_t scope;
  uint8_t type;
  uint32_t flags;
};
struct AttrHdr {
  uint16_t len;
  uint16_t type;
};

static_assert(sizeof(NlHdr) == 16);
static_assert(sizeof(IfInfo) == 16);
static_assert(sizeof(IfAddr) == 8);
static_assert(sizeof(RtMsg) == 12);
static_assert(sizeof(AttrHdr) == 4);

#if defined(__linux__)
static_assert(sizeof(NlHdr) == sizeof(nlmsghdr));
static_assert(sizeof(IfInfo) == sizeof(ifinfomsg));
static_assert(sizeof(IfAddr) == sizeof(ifaddrmsg));
static_assert(sizeof(RtMsg) == sizeof(rtmsg));
static_assert(sizeof(AttrHdr) == sizeof(rtattr));
#endif

constexpr size_t align4(size_t n) noexcept { return (n + 3u) & ~size_t(3u); }
constexpr uint16_t attrTypeMask = 0x3fff; // strip NLA_F_NESTED / NLA_F_NET_BYTEORDER

template <class F> void forEachAttr(const char *base, size_t len, F &&fn) {
  size_t off = 0;
  while (off + sizeof(AttrHdr) <= len) {
    AttrHdr h{};
    std::memcpy(&h, base + off, sizeof(h));
    if (h.len < sizeof(AttrHdr) || size_t(h.len) > len - off)
      break; // malformed attribute length: never read out of bounds
    const size_t payloadLen = h.len - sizeof(AttrHdr);
    fn(uint16_t(h.type & attrTypeMask), base + off + sizeof(AttrHdr), payloadLen);
    const size_t step = align4(h.len);
    if (step > len - off)
      break;
    off += step;
  }
}

void copyNulTerminated(std::string &out, const char *p, size_t n) {
  size_t len = 0;
  while (len < n && p[len] != '\0')
    ++len;
  out.assign(p, len);
}

bool isLoopbackLabel(const std::string &label) { return label == "lo" || label.rfind("lo:", 0) == 0; }

NetChange makeOverflowChange() {
  NetChange c;
  c.mask = kChangeOverflow;
  return c;
}

#if defined(__linux__)
void seedFromSystem(LinkStateTracker &tracker) {
  ifaddrs *list = nullptr;
  if (getifaddrs(&list) != 0 || !list)
    return;
  // Two passes so loopback IFF_LOOPBACK flags are recorded before addresses.
  for (const ifaddrs *it = list; it; it = it->ifa_next) {
    if (!it->ifa_name)
      continue;
    const unsigned idx = if_nametoindex(it->ifa_name);
    if (idx)
      tracker.seedLink(static_cast<int>(idx), static_cast<unsigned>(it->ifa_flags), it->ifa_name);
  }
  for (const ifaddrs *it = list; it; it = it->ifa_next) {
    if (!it->ifa_name || !it->ifa_addr)
      continue;
    const unsigned idx = if_nametoindex(it->ifa_name);
    if (!idx)
      continue;
    const int fam = it->ifa_addr->sa_family;
    if (fam == AF_INET) {
      const auto *sin = reinterpret_cast<const sockaddr_in *>(it->ifa_addr);
      tracker.seedAddress(static_cast<int>(idx), kAfInet,
                          reinterpret_cast<const uint8_t *>(&sin->sin_addr), sizeof(in_addr));
    } else if (fam == AF_INET6) {
      const auto *sin6 = reinterpret_cast<const sockaddr_in6 *>(it->ifa_addr);
      tracker.seedAddress(static_cast<int>(idx), kAfInet6,
                          reinterpret_cast<const uint8_t *>(&sin6->sin6_addr), sizeof(in6_addr));
    }
  }
  freeifaddrs(list);
}

void closeFd(int &fd) {
  if (fd >= 0) {
    close(fd);
    fd = -1;
  }
}
#endif

} // namespace

NetlinkParseResult parseNetlinkMessages(const char *buf, size_t len, bool truncated) {
  NetlinkParseResult result;
  result.overrun = truncated;
  if (!buf || len == 0)
    return result;

  size_t offset = 0;
  while (offset < len) {
    if (len - offset < sizeof(NlHdr)) {
      result.overrun = true; // trailing partial header
      break;
    }
    NlHdr h{};
    std::memcpy(&h, buf + offset, sizeof(h));
    if (h.len < sizeof(NlHdr)) {
      result.overrun = true; // zero/tiny length would loop forever
      break;
    }
    if (size_t(h.len) > len - offset) {
      result.overrun = true; // message extends past end of datagram
      break;
    }

    const char *msg = buf + offset;
    const size_t msgLen = h.len;

    if (h.type == kNlmsgOverrun) {
      result.overrun = true;
    } else if (h.type == kNlmsgError) {
      if (msgLen >= sizeof(NlHdr) + sizeof(int32_t)) {
        int32_t err = 0;
        std::memcpy(&err, msg + sizeof(NlHdr), sizeof(err));
        // Linux ENOBUFS (-105) and EOVERFLOW (-75) mean netlink dropped messages.
        if (err == -105 || err == -75)
          result.overrun = true;
      }
    } else if (h.type == kRtmNewLink || h.type == kRtmDellink) {
      if (msgLen >= sizeof(NlHdr) + sizeof(IfInfo)) {
        IfInfo ii{};
        std::memcpy(&ii, msg + sizeof(NlHdr), sizeof(ii));
        NetlinkEvent ev;
        ev.kind = NetlinkEventKind::Link;
        ev.ifindex = static_cast<int>(ii.index);
        ev.flags = ii.flags;
        ev.added = (h.type == kRtmNewLink);
        ev.loopback = (ii.flags & kIffLoopback) != 0;
        forEachAttr(msg + sizeof(NlHdr) + sizeof(IfInfo),
                    msgLen - sizeof(NlHdr) - sizeof(IfInfo),
                    [&](uint16_t type, const char *p, size_t n) {
                      if (type == kIfLaIfname)
                        copyNulTerminated(ev.ifname, p, n);
                    });
        if (isLoopbackLabel(ev.ifname))
          ev.loopback = true;
        if (ev.ifindex > 0)
          result.events.push_back(std::move(ev));
      }
    } else if (h.type == kRtmNewAddr || h.type == kRtmDelAddr) {
      if (msgLen >= sizeof(NlHdr) + sizeof(IfAddr)) {
        IfAddr ia{};
        std::memcpy(&ia, msg + sizeof(NlHdr), sizeof(ia));
        if (ia.family == kAfInet || ia.family == kAfInet6) {
          NetlinkEvent ev;
          ev.kind = NetlinkEventKind::Address;
          ev.family = ia.family;
          ev.prefixLen = ia.prefixLen;
          ev.flags = ia.flags;
          ev.scope = ia.scope;
          ev.ifindex = static_cast<int>(ia.index);
          ev.added = (h.type == kRtmNewAddr);

          const char *localBytes = nullptr, *addrBytes = nullptr;
          size_t localLen = 0, addrLen = 0;
          forEachAttr(msg + sizeof(NlHdr) + sizeof(IfAddr),
                      msgLen - sizeof(NlHdr) - sizeof(IfAddr),
                      [&](uint16_t type, const char *p, size_t n) {
                        if (type == kIfaLocal && n >= 4) {
                          localBytes = p;
                          localLen = n;
                        } else if (type == kIfaAddress && n >= 4) {
                          addrBytes = p;
                          addrLen = n;
                        } else if (type == kIfaLabel) {
                          copyNulTerminated(ev.ifname, p, n);
                        } else if (type == kIfaFlags && n >= 4) {
                          uint32_t ext = 0;
                          std::memcpy(&ext, p, sizeof(ext));
                          ev.flags = ext;
                        }
                      });
          // For point-to-point links IFA_LOCAL is our address; IFA_ADDRESS is the peer.
          const char *chosen = localBytes ? localBytes : addrBytes;
          const size_t chosenLen = localBytes ? localLen : addrLen;
          const size_t want = ev.family == kAfInet ? 4u : 16u;
          if (chosen && chosenLen >= want) {
            std::memcpy(ev.address, chosen, want);
            if (isLoopbackLabel(ev.ifname))
              ev.loopback = true;
            if (ev.ifindex > 0)
              result.events.push_back(std::move(ev));
          }
        }
      }
    } else if (h.type == kRtmNewRoute || h.type == kRtmDelRoute) {
      if (msgLen >= sizeof(NlHdr) + sizeof(RtMsg)) {
        RtMsg rm{};
        std::memcpy(&rm, msg + sizeof(NlHdr), sizeof(rm));
        // Only main-table unicast default routes signal WAN gateway presence;
        // connected /24 subnet routes and policy tables stay ignored.
        uint32_t table = rm.table;
        int ifindex = 0;
        forEachAttr(msg + sizeof(NlHdr) + sizeof(RtMsg),
                    msgLen - sizeof(NlHdr) - sizeof(RtMsg),
                    [&](uint16_t type, const char *p, size_t n) {
                      if (type == kRtaTable && n >= 4) {
                        uint32_t t = 0;
                        std::memcpy(&t, p, sizeof(t));
                        table = t;
                      } else if (type == kRtaOif && n >= 4) {
                        uint32_t idx = 0;
                        std::memcpy(&idx, p, sizeof(idx));
                        ifindex = static_cast<int>(idx);
                      }
                    });
        if (rm.dstLen == 0 && table == kRtTableMain && rm.type == kRtnUnicast &&
            (rm.family == kAfInet || rm.family == kAfInet6)) {
          NetlinkEvent ev;
          ev.kind = NetlinkEventKind::DefaultRoute;
          ev.family = rm.family;
          ev.prefixLen = rm.dstLen;
          ev.scope = rm.scope;
          ev.ifindex = ifindex;
          ev.added = (h.type == kRtmNewRoute);
          result.events.push_back(std::move(ev));
        }
      }
    }
    // kNlmsgNoop / kNlmsgDone and unrelated rtnetlink types are ignored.

    size_t step = align4(msgLen);
    if (step > len - offset)
      step = len - offset;
    offset += step;
  }
  return result;
}

bool LinkStateTracker::AddrKey::operator<(const AddrKey &other) const noexcept {
  return std::tie(ifindex, family, bytes) < std::tie(other.ifindex, other.family, other.bytes);
}

void NetChange::merge(const NetChange &other) {
  mask |= other.mask;
  linkUpIfindex.insert(other.linkUpIfindex.begin(), other.linkUpIfindex.end());
  linkDownIfindex.insert(other.linkDownIfindex.begin(), other.linkDownIfindex.end());
  addrAddedIfindex.insert(other.addrAddedIfindex.begin(), other.addrAddedIfindex.end());
  addrRemovedIfindex.insert(other.addrRemovedIfindex.begin(), other.addrRemovedIfindex.end());
}

bool LinkStateTracker::isRunningFlags(unsigned flags) {
  if (!(flags & kIffUp))
    return false;
  return (flags & (kIffRunning | kIffLowerUp)) != 0;
}

bool LinkStateTracker::isUsableAddress(int family, const uint8_t *addr, size_t len, unsigned scope) {
  if (!addr || scope == kRtScopeHost)
    return false;
  if (family == kAfInet) {
    if (len < 4)
      return false;
    if (addr[0] == 0 || addr[0] == 127 || addr[0] >= 224)
      return false; // unspecified/0.x, loopback 127/8, multicast 224/4 & reserved/broadcast
    if (addr[0] == 169 && addr[1] == 254)
      return false; // link-local 169.254.0.0/16
    return true;
  }
  if (family == kAfInet6) {
    if (len < 16)
      return false;
    bool allZero = true;
    for (size_t i = 0; i < 15; ++i)
      allZero = allZero && addr[i] == 0;
    if (allZero && (addr[15] == 0 || addr[15] == 1))
      return false; // :: unspecified or ::1 loopback
    if (addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80)
      return false; // link-local fe80::/10 (and deprecated site-local fec0::/10)
    if (addr[0] == 0xff)
      return false; // multicast ff00::/8
    return true;
  }
  return false;
}

void LinkStateTracker::reset() {
  links_.clear();
  loopbackIfindex_.clear();
  usableAddrs_.clear();
}

void LinkStateTracker::seedLink(int ifindex, unsigned flags, const std::string &ifname) {
  if (ifindex <= 0)
    return;
  bool loop = (flags & kIffLoopback) != 0 || isLoopbackLabel(ifname);
  if (loopbackIfindex_.count(ifindex))
    loop = true;
  IfState st;
  st.running = isRunningFlags(flags);
  st.loopback = loop;
  st.name = ifname;
  links_[ifindex] = st;
  if (loop)
    loopbackIfindex_.insert(ifindex);
}

void LinkStateTracker::seedAddress(int ifindex, int family, const uint8_t *addr, size_t len, unsigned scope) {
  if (ifindex <= 0 || loopbackIfindex_.count(ifindex))
    return;
  const auto it = links_.find(ifindex);
  if (it != links_.end() && it->second.loopback)
    return;
  if (!isUsableAddress(family, addr, len, scope))
    return;
  AddrKey key;
  key.ifindex = ifindex;
  key.family = family;
  std::memcpy(key.bytes.data(), addr, family == kAfInet ? 4 : 16);
  usableAddrs_.insert(key);
}

NetChange LinkStateTracker::consume(const NetlinkEvent &ev) {
  NetChange out;
  if (ev.kind == NetlinkEventKind::Link) {
    if (ev.ifindex <= 0)
      return out;
    bool loop = ev.loopback || (ev.flags & kIffLoopback) || isLoopbackLabel(ev.ifname) ||
                loopbackIfindex_.count(ev.ifindex) != 0;
    const auto prev = links_.find(ev.ifindex);
    if (prev != links_.end() && prev->second.loopback)
      loop = true;
    const bool wasRunning = prev != links_.end() && prev->second.running;
    const bool running = ev.added && isRunningFlags(ev.flags); // RTM_DELLINK removes link

    IfState st;
    st.running = running;
    st.loopback = loop;
    st.name = !ev.ifname.empty() ? ev.ifname : (prev != links_.end() ? prev->second.name : std::string{});
    links_[ev.ifindex] = st;
    if (loop) {
      loopbackIfindex_.insert(ev.ifindex);
      return out;
    }
    if (!wasRunning && running) {
      out.mask |= kChangeLinkUp;
      out.linkUpIfindex.insert(ev.ifindex);
    } else if (wasRunning && !running) {
      out.mask |= kChangeLinkDown;
      out.linkDownIfindex.insert(ev.ifindex);
    }
    return out;
  }

  if (ev.kind == NetlinkEventKind::Address) {
    if (ev.ifindex <= 0 || (ev.family != kAfInet && ev.family != kAfInet6))
      return out;
    const auto it = links_.find(ev.ifindex);
    if (ev.loopback || loopbackIfindex_.count(ev.ifindex) ||
        (it != links_.end() && it->second.loopback))
      return out;

    AddrKey key;
    key.ifindex = ev.ifindex;
    key.family = ev.family;
    std::memcpy(key.bytes.data(), ev.address, ev.family == kAfInet ? 4 : 16);

    if (!ev.added) {
      if (usableAddrs_.erase(key)) {
        out.mask |= kChangeAddrRemoved;
        out.addrRemovedIfindex.insert(ev.ifindex);
      }
      return out;
    }
    if (ev.flags & kIfaFDadFailed) {
      if (usableAddrs_.erase(key)) {
        out.mask |= kChangeAddrRemoved;
        out.addrRemovedIfindex.insert(ev.ifindex);
      }
      return out;
    }
    if (ev.flags & kIfaFTentative)
      return out; // DAD still in progress; completion sends another NEWADDR without TENTATIVE
    if (!isUsableAddress(ev.family, ev.address, sizeof(ev.address), ev.scope))
      return out;
    if (usableAddrs_.insert(key).second) {
      out.mask |= kChangeAddrAdded;
      out.addrAddedIfindex.insert(ev.ifindex);
    }
    return out;
  }

  if (ev.kind == NetlinkEventKind::DefaultRoute) {
    if (ev.prefixLen != 0)
      return out;
    out.mask |= ev.added ? kChangeDefaultRouteAdded : kChangeDefaultRouteRemoved;
    return out;
  }
  return out;
}

NetChange LinkStateTracker::consume(const NetlinkParseResult &result) {
  NetChange out;
  for (const auto &ev : result.events)
    out.merge(consume(ev));
  if (result.overrun)
    out.mask |= kChangeOverflow;
  return out;
}

DebounceWindow::DebounceWindow(std::chrono::milliseconds window) : window_(window) {}

void DebounceWindow::push(const NetChange &change, TimePoint now) {
  if (!change.any())
    return;
  accumulated_.merge(change);
  pending_ = true;
  deadline_ = now + window_;
}

NetChange DebounceWindow::take() {
  NetChange out = std::move(accumulated_);
  accumulated_ = NetChange{};
  pending_ = false;
  deadline_ = TimePoint{};
  return out;
}

NetReaction decideNetworkReaction(LinkPhase phase, const NetChange &change, int activeIfindex) {
  NetReaction r;
  if (!change.any())
    return r;
  if (phase == LinkPhase::Backoff || phase == LinkPhase::Negotiating) {
    r.wake = true;
    r.resetBackoff = true;
    r.recreateContext = true;
    return r;
  }
  // Connected: never drop a healthy session because an unrelated LAN port
  // (lan2/lan3) flapped. Only the interface carrying our socket (or global
  // routing uncertainty) is allowed to act on the session.
  if (activeIfindex > 0 &&
      (change.linkDownIfindex.count(activeIfindex) || change.addrRemovedIfindex.count(activeIfindex))) {
    r.wake = true;
    r.resetBackoff = true;
    r.recreateContext = true;
    r.closeSession = true;
    return r;
  }
  if (activeIfindex > 0 && change.linkUpIfindex.count(activeIfindex)) {
    r.wake = true;
    r.probeNow = true;
    return r;
  }
  if (change.has(kChangeDefaultRouteAdded | kChangeDefaultRouteRemoved | kChangeOverflow)) {
    r.wake = true;
    r.probeNow = true;
    return r;
  }
  if (activeIfindex <= 0 && change.has(kChangeLinkUp | kChangeAddrAdded)) {
    // Unknown local interface: probe (never blindly close) on topology changes.
    r.wake = true;
    r.probeNow = true;
  }
  return r;
}

bool shouldRecreateContext(const ContextPolicyInput &in) {
  if (in.connectReturnedNull || in.contextBroken || in.networkRecreate)
    return true;
  return in.failureThreshold > 0 && in.consecutiveFailures >= in.failureThreshold;
}

ThrottleGate::ThrottleGate(unsigned burst, unsigned every, std::chrono::milliseconds interval)
    : burst_(burst), every_(every), interval_(interval) {}

bool ThrottleGate::allow(std::chrono::steady_clock::time_point now) {
  ++total_;
  const bool dueBurst = total_ <= burst_;
  const bool dueCount = every_ > 0 && total_ % every_ == 0;
  const bool dueTime = hasLogged_ && now >= lastLog_ && now - lastLog_ >= interval_;
  if (dueBurst || dueCount || dueTime) {
    lastLog_ = now;
    hasLogged_ = true;
    return true;
  }
  return false;
}

namespace {
constexpr size_t historyCapacity = 128;
} // namespace

NetworkEventWatcher::NetworkEventWatcher(WakeCallback onWake, std::chrono::milliseconds debounce)
    : onWake_(std::move(onWake)), debounceWindow_(debounce) {}

NetworkEventWatcher::~NetworkEventWatcher() { stop(); }

void NetworkEventWatcher::publish(const NetChange &change) {
  if (!change.any())
    return;
  {
    std::lock_guard lock(mu_);
    const uint64_t next = epoch_.load(std::memory_order_relaxed) + 1;
    epoch_.store(next, std::memory_order_release);
    history_.emplace_back(next, change);
    while (history_.size() > historyCapacity)
      history_.pop_front();
  }
  if (onWake_)
    onWake_();
}

uint64_t NetworkEventWatcher::epoch() const noexcept { return epoch_.load(std::memory_order_acquire); }

bool NetworkEventWatcher::running() const noexcept { return running_.load(std::memory_order_acquire); }

NetChange NetworkEventWatcher::changesSince(uint64_t &lastEpoch) const {
  std::lock_guard lock(mu_);
  NetChange out;
  const uint64_t current = epoch_.load(std::memory_order_relaxed);
  if (lastEpoch < current) {
    if (!history_.empty() && lastEpoch + 1 < history_.front().first)
      out.mask |= kChangeOverflow; // caller fell behind bounded history
    for (const auto &entry : history_)
      if (entry.first > lastEpoch)
        out.merge(entry.second);
    lastEpoch = current;
  }
  return out;
}

#if !defined(__linux__)

bool NetworkEventWatcher::start() { return false; }

void NetworkEventWatcher::stop() noexcept {
  std::lock_guard lock(lifecycleMu_);
  running_.store(false, std::memory_order_release);
}

#else

namespace {
struct RunningReset {
  std::atomic_bool &flag;
  ~RunningReset() { flag.store(false, std::memory_order_release); }
};
} // namespace

bool NetworkEventWatcher::start() {
  std::lock_guard lock(lifecycleMu_);
  if (thread_.joinable()) {
    thread_.request_stop();
    if (wakeFd_ >= 0) {
      const uint64_t one = 1;
      const ssize_t ignored = write(wakeFd_, &one, sizeof(one));
      (void)ignored;
    }
    thread_.join();
  }
  closeFd(fd_);
  closeFd(wakeFd_);

  const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) {
    std::cerr << "Network watch unavailable (netlink socket failed, errno " << errno
              << "); using backoff reconnect\n";
    return false;
  }
  int rcvbuf = 512 * 1024;
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

  sockaddr_nl addr{};
  addr.nl_family = AF_NETLINK;
  addr.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE;
  addr.nl_pid = 0; // kernel assigns a unique port id
  if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
    const int err = errno;
    close(fd);
    std::cerr << "Network watch unavailable (netlink bind failed, errno " << err
              << "); using backoff reconnect\n";
    return false;
  }

  const int wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (wake < 0) {
    close(fd);
    std::cerr << "Network watch unavailable (eventfd failed); using backoff reconnect\n";
    return false;
  }
  fd_ = fd;
  wakeFd_ = wake;
  running_.store(true, std::memory_order_release); // before spawn so thread exit always wins
  try {
    thread_ = std::jthread([this](std::stop_token stop) {
      try {
        threadMain(stop);
      } catch (const std::exception &e) {
        // Never let an exception escape the watcher thread into std::terminate.
        std::cerr << "Network watch thread stopped on exception (" << e.what()
                  << "); falling back to backoff reconnect\n";
      } catch (...) {
        std::cerr << "Network watch thread stopped on unknown exception; using backoff reconnect\n";
      }
    });
  } catch (const std::exception &e) {
    running_.store(false, std::memory_order_release);
    closeFd(fd_);
    closeFd(wakeFd_);
    std::cerr << "Network watch thread failed to start (" << e.what() << "); using backoff reconnect\n";
    return false;
  }
  return true;
}

void NetworkEventWatcher::stop() noexcept {
  std::lock_guard lock(lifecycleMu_);
  if (thread_.joinable()) {
    thread_.request_stop();
    if (wakeFd_ >= 0) {
      const uint64_t one = 1;
      const ssize_t ignored = write(wakeFd_, &one, sizeof(one));
      (void)ignored;
    }
    thread_.join();
  }
  running_.store(false, std::memory_order_release);
  closeFd(fd_);
  closeFd(wakeFd_);
}

void NetworkEventWatcher::threadMain(std::stop_token stop) {
  RunningReset reset{running_};
  LinkStateTracker tracker;
  seedFromSystem(tracker);
  DebounceWindow debounce(debounceWindow_);
  std::vector<char> buf(65536); // heap allocated to stay well inside musl thread stacks
  ThrottleGate overflowLog(3, 10, std::chrono::minutes(10));
  const int nlFd = fd_;
  const int wakeFd = wakeFd_;

  bool socketBroken = false;
  while (!stop.stop_requested() && !socketBroken) {
    int timeoutMs = -1;
    if (debounce.pending()) {
      const auto now = std::chrono::steady_clock::now();
      auto rem = std::chrono::ceil<std::chrono::milliseconds>(debounce.deadline() - now).count();
      if (rem < 0)
        rem = 0;
      timeoutMs = static_cast<int>(std::min<int64_t>(rem, 1000));
    }

    pollfd pfds[2]{};
    pfds[0].fd = nlFd;
    pfds[0].events = POLLIN;
    pfds[1].fd = wakeFd;
    pfds[1].events = POLLIN;

    const int pr = poll(pfds, 2, timeoutMs);
    if (pr < 0) {
      if (errno == EINTR)
        continue;
      std::cerr << "Network watch poll failed (errno " << errno
                << "); falling back to backoff reconnect\n";
      break;
    }

    if (pfds[1].revents & (POLLIN | POLLERR | POLLHUP)) {
      uint64_t v = 0;
      while (read(wakeFd, &v, sizeof(v)) > 0) {
      }
      if (stop.stop_requested())
        break;
    }

    if (pfds[0].revents & (POLLIN | POLLERR | POLLHUP)) {
      // Cap per-wakeup drain count so wakeFd stop handling is never starved.
      for (int rounds = 0; rounds < 128 && !stop.stop_requested(); ++rounds) {
        iovec iov{buf.data(), buf.size()};
        sockaddr_nl src{};
        msghdr msg{};
        msg.msg_name = &src;
        msg.msg_namelen = sizeof(src);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        const ssize_t n = recvmsg(nlFd, &msg, MSG_DONTWAIT);
        if (n < 0) {
          if (errno == EINTR)
            continue;
          if (errno == EAGAIN || errno == EWOULDBLOCK)
            break;
          if (errno == ENOBUFS) {
            if (overflowLog.allow())
              std::cerr << "Network watch ENOBUFS overrun; refreshing interface state\n";
            tracker.reset();
            seedFromSystem(tracker);
            debounce.push(makeOverflowChange(), std::chrono::steady_clock::now());
            continue;
          }
          std::cerr << "Network watch recvmsg failed (errno " << errno
                    << "); falling back to backoff reconnect\n";
          socketBroken = true; // do not spin on a permanently broken netlink socket
          break;
        }
        if (n == 0)
          break;
        const bool trunc = (msg.msg_flags & MSG_TRUNC) != 0;
        const auto parsed =
            parseNetlinkMessages(buf.data(), static_cast<size_t>(n), trunc);
        if (parsed.overrun) {
          if (overflowLog.allow())
            std::cerr << "Network watch netlink truncation/overrun; refreshing interface state\n";
          tracker.reset();
          seedFromSystem(tracker);
        }
        const NetChange ch = tracker.consume(parsed);
        if (ch.any())
          debounce.push(ch, std::chrono::steady_clock::now());
      }
    }

    const auto now = std::chrono::steady_clock::now();
    if (debounce.ready(now))
      publish(debounce.take());
  }
}

#endif

} // namespace agent
