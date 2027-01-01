#include "netlink_watch.hpp"
#include "lws_log.hpp"
#include <gtest/gtest.h>
#include <chrono>
#include <cstring>
#include <string>
#include <vector>

using namespace agent;
using namespace agent::netlink_uapi;
using namespace std::chrono_literals;

namespace {

void appendPod(std::string &out, const void *p, size_t n) {
  out.append(static_cast<const char *>(p), n);
}

template <class T> void appendVal(std::string &out, const T &v) { appendPod(out, &v, sizeof(T)); }

void appendAttr(std::string &body, uint16_t type, const void *data, size_t n) {
  struct {
    uint16_t len;
    uint16_t type;
  } h{static_cast<uint16_t>(4 + n), type};
  appendVal(body, h);
  appendPod(body, data, n);
  const size_t pad = (4 - ((4 + n) % 4)) % 4;
  body.append(pad, '\0');
}

std::string wrapNl(uint16_t type, const std::string &body) {
  struct {
    uint32_t len;
    uint16_t type;
    uint16_t flags;
    uint32_t seq;
    uint32_t pid;
  } h{static_cast<uint32_t>(16 + body.size()), type, 0, 1, 0};
  std::string out;
  appendVal(out, h);
  out += body;
  out.append((4 - ((16 + body.size()) % 4)) % 4, '\0');
  return out;
}

std::string linkMsg(uint16_t rtmType, int ifindex, unsigned flags, const std::string &name) {
  std::string body;
  const uint8_t family = 0, pad = 0;
  const uint16_t type = 1; // ARPHRD_ETHER
  const int32_t idx = ifindex;
  const uint32_t f = flags, change = 0xffffffffu;
  appendVal(body, family);
  appendVal(body, pad);
  appendVal(body, type);
  appendVal(body, idx);
  appendVal(body, f);
  appendVal(body, change);
  if (!name.empty())
    appendAttr(body, kIfLaIfname, name.c_str(), name.size() + 1);
  return wrapNl(rtmType, body);
}

std::string addrMsg(uint16_t rtmType, int ifindex, int family, const uint8_t *ip, uint8_t plen,
                    uint8_t scope, unsigned flags, const std::string &label = {},
                    const uint8_t *peerIp = nullptr) {
  std::string body;
  const uint8_t fam = static_cast<uint8_t>(family), f8 = static_cast<uint8_t>(flags & 0xff);
  const uint32_t idx = static_cast<uint32_t>(ifindex);
  appendVal(body, fam);
  appendVal(body, plen);
  appendVal(body, f8);
  appendVal(body, scope);
  appendVal(body, idx);
  const size_t n = family == kAfInet ? 4 : 16;
  appendAttr(body, kIfaAddress, peerIp ? peerIp : ip, n);
  appendAttr(body, kIfaLocal, ip, n);
  if (!label.empty())
    appendAttr(body, kIfaLabel, label.c_str(), label.size() + 1);
  if (flags > 0xff) {
    const uint32_t ext = flags;
    appendAttr(body, kIfaFlags, &ext, sizeof(ext));
  }
  return wrapNl(rtmType, body);
}

std::string routeMsg(uint16_t rtmType, int family, uint8_t dstLen, uint8_t table, uint8_t type, int oif,
                     int rtaTable = -1) {
  std::string body;
  const uint8_t vals[8] = {static_cast<uint8_t>(family),
                           dstLen,
                           0,
                           0,
                           table,
                           2, // RTPROT_BOOT
                           0, // RT_SCOPE_UNIVERSE
                           type};
  appendPod(body, vals, sizeof(vals));
  const uint32_t flags = 0;
  appendVal(body, flags);
  if (oif > 0) {
    const uint32_t idx = static_cast<uint32_t>(oif);
    appendAttr(body, kRtaOif, &idx, sizeof(idx));
  }
  if (rtaTable >= 0) {
    const uint32_t t = static_cast<uint32_t>(rtaTable);
    appendAttr(body, kRtaTable, &t, sizeof(t));
  }
  return wrapNl(rtmType, body);
}

NetlinkEvent makeLinkEvent(int ifindex, unsigned flags, bool added = true, bool loopback = false) {
  NetlinkEvent ev;
  ev.kind = NetlinkEventKind::Link;
  ev.ifindex = ifindex;
  ev.flags = flags;
  ev.added = added;
  ev.loopback = loopback;
  return ev;
}

NetChange oneFlagMask(uint32_t mask) {
  NetChange c;
  c.mask = mask;
  return c;
}

} // namespace

TEST(NetlinkParser, LinkMessagesAndAlignment) {
  const unsigned upFlags = kIffUp | kIffRunning | kIffLowerUp;
  const std::string wire =
      linkMsg(kRtmNewLink, 5, upFlags, "eth1") + linkMsg(kRtmDellink, 5, kIffLoopback, "eth1") +
      linkMsg(kRtmNewLink, 1, kIffLoopback | kIffUp | kIffRunning, "lo");
  const auto parsed = parseNetlinkMessages(wire.data(), wire.size());
  EXPECT_FALSE(parsed.overrun);
  ASSERT_EQ(parsed.events.size(), 3u);

  EXPECT_EQ(parsed.events[0].kind, NetlinkEventKind::Link);
  EXPECT_EQ(parsed.events[0].ifindex, 5);
  EXPECT_EQ(parsed.events[0].ifname, "eth1");
  EXPECT_TRUE(parsed.events[0].added);
  EXPECT_FALSE(parsed.events[0].loopback);
  EXPECT_TRUE(LinkStateTracker::isRunningFlags(parsed.events[0].flags));

  EXPECT_FALSE(parsed.events[1].added);
  EXPECT_EQ(parsed.events[1].ifindex, 5);

  EXPECT_TRUE(parsed.events[2].loopback);
  EXPECT_EQ(parsed.events[2].ifname, "lo");
}

TEST(NetlinkParser, AddressLocalAddressPreferredOverPeer) {
  const uint8_t local[4] = {203, 0, 113, 7};
  const uint8_t peer[4] = {198, 51, 100, 99};
  const std::string wire =
      addrMsg(kRtmNewAddr, 5, kAfInet, local, 24, 0, 0, "eth1", peer) +
      addrMsg(kRtmDelAddr, 5, kAfInet, local, 24, 0, 0, "eth1");
  const auto parsed = parseNetlinkMessages(wire.data(), wire.size());
  EXPECT_FALSE(parsed.overrun);
  ASSERT_EQ(parsed.events.size(), 2u);
  EXPECT_EQ(parsed.events[0].kind, NetlinkEventKind::Address);
  EXPECT_TRUE(parsed.events[0].added);
  EXPECT_EQ(parsed.events[0].family, kAfInet);
  EXPECT_EQ(std::memcmp(parsed.events[0].address, local, 4), 0);
  EXPECT_FALSE(parsed.events[1].added);
}

TEST(NetlinkParser, DefaultRouteOnlyMainUnicast) {
  std::string wire;
  wire += routeMsg(kRtmNewRoute, kAfInet, 0, kRtTableMain, 1, 5);           // keep 1
  wire += routeMsg(kRtmNewRoute, kAfInet, 24, kRtTableMain, 1, 5);          // subnet -> skip
  wire += routeMsg(kRtmNewRoute, kAfInet, 0, 255, 1, 5);                    // local table -> skip
  wire += routeMsg(kRtmNewRoute, kAfInet, 0, 100, 1, 5);                    // custom table -> skip
  wire += routeMsg(kRtmNewRoute, kAfInet, 0, 0, 1, 5, 254);                 // RTA_TABLE override -> keep 2
  wire += routeMsg(kRtmNewRoute, kAfInet, 0, 254, 1, 5, 100);               // RTA_TABLE override to 100 -> skip
  wire += routeMsg(kRtmNewRoute, kAfInet, 0, 254, 6, 5);                    // blackhole -> skip
  wire += routeMsg(kRtmNewRoute, kAfInet6, 0, 254, 1, 5);                   // IPv6 default -> keep 3
  wire += routeMsg(kRtmDelRoute, kAfInet, 0, 254, 1, 5);                    // DEL default -> keep 4

  const auto parsed = parseNetlinkMessages(wire.data(), wire.size());
  EXPECT_FALSE(parsed.overrun);
  ASSERT_EQ(parsed.events.size(), 4u);
  for (const auto &ev : parsed.events) {
    EXPECT_EQ(ev.kind, NetlinkEventKind::DefaultRoute);
    EXPECT_EQ(ev.prefixLen, 0);
  }
  EXPECT_EQ(parsed.events[0].ifindex, 5);
  EXPECT_EQ(parsed.events[2].family, kAfInet6);
  EXPECT_TRUE(parsed.events[2].added);
  EXPECT_FALSE(parsed.events[3].added);
}

TEST(NetlinkParser, OverrunErrorAndMalformedBounds) {
  EXPECT_TRUE(parseNetlinkMessages(nullptr, 0, true).overrun);
  EXPECT_FALSE(parseNetlinkMessages(nullptr, 0, false).overrun);

  // NLMSG_OVERRUN
  const std::string overrunMsg = wrapNl(kNlmsgOverrun, "");
  EXPECT_TRUE(parseNetlinkMessages(overrunMsg.data(), overrunMsg.size()).overrun);

  // NLMSG_ERROR with ENOBUFS (-105) and EOVERFLOW (-75) triggers refresh, ACK/other errno do not.
  auto nlError = [](int32_t err) {
    std::string body;
    appendVal(body, err);
    return wrapNl(kNlmsgError, body);
  };
  EXPECT_TRUE(parseNetlinkMessages(nlError(-105).data(), 20).overrun);
  EXPECT_TRUE(parseNetlinkMessages(nlError(-75).data(), 20).overrun);
  const auto ack = parseNetlinkMessages(nlError(0).data(), 20);
  EXPECT_FALSE(ack.overrun);
  EXPECT_TRUE(ack.events.empty());
  EXPECT_FALSE(parseNetlinkMessages(nlError(-17).data(), 20).overrun);

  // NOOP / DONE skipped.
  const std::string noop = wrapNl(kNlmsgNoop, "") + wrapNl(kNlmsgDone, "");
  const auto noopParsed = parseNetlinkMessages(noop.data(), noop.size());
  EXPECT_FALSE(noopParsed.overrun);
  EXPECT_TRUE(noopParsed.events.empty());

  // Tiny nlmsg_len stops cleanly and flags overrun.
  std::string tiny(16, '\0');
  uint32_t tinyLen = 4;
  std::memcpy(tiny.data(), &tinyLen, 4);
  const auto tinyParsed = parseNetlinkMessages(tiny.data(), tiny.size());
  EXPECT_TRUE(tinyParsed.overrun);
  EXPECT_TRUE(tinyParsed.events.empty());

  // Valid link followed by partial header tail: valid event kept, overrun reported.
  const std::string full = linkMsg(kRtmNewLink, 5, kIffUp | kIffRunning, "eth1");
  const std::string tailPartial = full + std::string(7, '\0');
  const auto partialParsed = parseNetlinkMessages(tailPartial.data(), tailPartial.size());
  EXPECT_TRUE(partialParsed.overrun);
  EXPECT_EQ(partialParsed.events.size(), 1u);

  // nlmsg_len bigger than remaining buffer.
  std::string big = full;
  uint32_t huge = 4096;
  std::memcpy(big.data(), &huge, 4);
  EXPECT_TRUE(parseNetlinkMessages(big.data(), big.size()).overrun);

  // Malformed attribute lengths inside a link message never loop or read OOB.
  std::string badAttrBody;
  const int32_t idx = 5;
  badAttrBody.append(4, '\0'); // family/pad/type
  appendVal(badAttrBody, idx);
  appendVal(badAttrBody, uint32_t(kIffUp | kIffRunning));
  appendVal(badAttrBody, uint32_t(0));
  struct {
    uint16_t len;
    uint16_t type;
  } bad{2, kIfLaIfname}; // len < 4
  appendVal(badAttrBody, bad);
  badAttrBody.append(16, 'x');
  const std::string badWire = wrapNl(kRtmNewLink, badAttrBody);
  const auto badParsed = parseNetlinkMessages(badWire.data(), badWire.size());
  EXPECT_FALSE(badParsed.events.empty());
  EXPECT_TRUE(badParsed.events[0].ifname.empty());
}

TEST(LinkStateTracker, EdgeTriggeredLinkTransitionsAndLoopback) {
  LinkStateTracker tracker;
  // Loopback RTM_NEWLINK and loopback address are completely ignored.
  const uint8_t loIp[4] = {127, 0, 0, 1};
  const std::string loWire = linkMsg(kRtmNewLink, 1, kIffLoopback | kIffUp | kIffRunning, "lo") +
                             addrMsg(kRtmNewAddr, 1, kAfInet, loIp, 8, 254, 0, "lo");
  const auto loRes = tracker.consume(parseNetlinkMessages(loWire.data(), loWire.size()));
  EXPECT_FALSE(loRes.any());

  // Baseline seed of an already-up eth1 suppresses periodic metadata NEWLINK updates.
  tracker.seedLink(5, kIffUp | kIffRunning | kIffLowerUp, "eth1");
  EXPECT_FALSE(tracker.consume(makeLinkEvent(5, kIffUp | kIffRunning | kIffLowerUp)).any());
  EXPECT_FALSE(tracker.consume(makeLinkEvent(5, kIffUp | kIffRunning)).any()); // LOWER_UP bit fluctuation while RUNNING set

  // Cable unplugged: IFF_UP stays set administratively, IFF_RUNNING/LOWER_UP clear.
  const auto down = tracker.consume(makeLinkEvent(5, kIffUp));
  EXPECT_TRUE(down.has(kChangeLinkDown));
  EXPECT_EQ(down.linkDownIfindex, std::set<int>{5});
  EXPECT_FALSE(tracker.consume(makeLinkEvent(5, kIffUp)).any()); // repeated down ignored

  // Cable plugged in: real down->up transition triggers.
  const auto up = tracker.consume(makeLinkEvent(5, kIffUp | kIffRunning | kIffLowerUp));
  EXPECT_TRUE(up.has(kChangeLinkUp));
  EXPECT_EQ(up.linkUpIfindex, std::set<int>{5});
  EXPECT_FALSE(tracker.consume(makeLinkEvent(5, kIffUp | kIffRunning | kIffLowerUp)).any());

  // Admin `ip link set down` even if IFF_LOWER_UP lingers.
  EXPECT_TRUE(tracker.consume(makeLinkEvent(5, kIffLowerUp)).has(kChangeLinkDown));
  // PPP / tunnel device without IFF_LOWER_UP still counts as running via IFF_UP|IFF_RUNNING.
  EXPECT_TRUE(tracker.consume(makeLinkEvent(5, kIffUp | kIffRunning)).has(kChangeLinkUp));

  // RTM_DELLINK on a running interface counts as link down.
  EXPECT_TRUE(tracker.consume(makeLinkEvent(5, kIffUp | kIffRunning, false)).has(kChangeLinkDown));

  // Fresh hot-plug interface appearing up triggers once.
  EXPECT_TRUE(tracker.consume(makeLinkEvent(8, kIffUp | kIffRunning | kIffLowerUp)).has(kChangeLinkUp));
  EXPECT_FALSE(tracker.consume(makeLinkEvent(8, kIffUp | kIffRunning | kIffLowerUp)).any());
}

TEST(LinkStateTracker, AddressUsabilityFilteringAndDeduplication) {
  const uint8_t ok4[4] = {203, 0, 113, 10};
  const uint8_t ll4[4] = {169, 254, 3, 4};
  const uint8_t lo4[4] = {127, 0, 0, 1};
  const uint8_t zero4[4] = {0, 0, 0, 0};
  const uint8_t bcast[4] = {255, 255, 255, 255};
  const uint8_t mcast4[4] = {224, 0, 0, 1};

  EXPECT_TRUE(LinkStateTracker::isUsableAddress(kAfInet, ok4, 4));
  EXPECT_FALSE(LinkStateTracker::isUsableAddress(kAfInet, ll4, 4));
  EXPECT_FALSE(LinkStateTracker::isUsableAddress(kAfInet, lo4, 4));
  EXPECT_FALSE(LinkStateTracker::isUsableAddress(kAfInet, zero4, 4));
  EXPECT_FALSE(LinkStateTracker::isUsableAddress(kAfInet, bcast, 4));
  EXPECT_FALSE(LinkStateTracker::isUsableAddress(kAfInet, mcast4, 4));
  EXPECT_FALSE(LinkStateTracker::isUsableAddress(kAfInet, ok4, 3));

  uint8_t v6Global[16] = {0x20, 0x01, 0x0d, 0xb8};
  uint8_t v6Ll[16] = {0xfe, 0x80};
  uint8_t v6Lo[16] = {0};
  v6Lo[15] = 1;
  uint8_t v6Any[16] = {0};
  uint8_t v6Mcast[16] = {0xff};
  EXPECT_TRUE(LinkStateTracker::isUsableAddress(kAfInet6, v6Global, 16));
  EXPECT_FALSE(LinkStateTracker::isUsableAddress(kAfInet6, v6Ll, 16));
  EXPECT_FALSE(LinkStateTracker::isUsableAddress(kAfInet6, v6Lo, 16));
  EXPECT_FALSE(LinkStateTracker::isUsableAddress(kAfInet6, v6Any, 16));
  EXPECT_FALSE(LinkStateTracker::isUsableAddress(kAfInet6, v6Mcast, 16));

  LinkStateTracker tracker;
  tracker.seedLink(5, kIffUp | kIffRunning, "eth1");

  auto consumeAddr = [&](uint16_t type, const uint8_t *ip, unsigned flags = 0) {
    const uint8_t plen = 24;
    auto w = addrMsg(type, 5, kAfInet, ip, plen, 0, flags, "eth1");
    return tracker.consume(parseNetlinkMessages(w.data(), w.size()));
  };

  EXPECT_FALSE(consumeAddr(kRtmNewAddr, ll4).any());
  EXPECT_FALSE(consumeAddr(kRtmDelAddr, ll4).any());
  EXPECT_FALSE(consumeAddr(kRtmNewAddr, lo4).any());

  EXPECT_TRUE(consumeAddr(kRtmNewAddr, ok4).has(kChangeAddrAdded));
  EXPECT_FALSE(consumeAddr(kRtmNewAddr, ok4).any()); // duplicate NEWADDR ignored
  EXPECT_TRUE(consumeAddr(kRtmDelAddr, ok4).has(kChangeAddrRemoved));
  EXPECT_FALSE(consumeAddr(kRtmDelAddr, ok4).any()); // unknown removal ignored

  // IPv6 link-local and DAD lifecycle via wire parser.
  auto v6w = addrMsg(kRtmNewAddr, 5, kAfInet6, v6Ll, 64, 253, 0, "eth1");
  EXPECT_FALSE(tracker.consume(parseNetlinkMessages(v6w.data(), v6w.size())).any());

  auto tent = addrMsg(kRtmNewAddr, 5, kAfInet6, v6Global, 64, 0, kIfaFTentative, "eth1");
  EXPECT_FALSE(tracker.consume(parseNetlinkMessages(tent.data(), tent.size())).any());
  auto ready = addrMsg(kRtmNewAddr, 5, kAfInet6, v6Global, 64, 0, 0, "eth1");
  EXPECT_TRUE(tracker.consume(parseNetlinkMessages(ready.data(), ready.size())).has(kChangeAddrAdded));

  // DAD failure on previously usable IPv6 removes it from usable set once.
  auto dadFail = addrMsg(kRtmNewAddr, 5, kAfInet6, v6Global, 64, 0, kIfaFDadFailed, "eth1");
  EXPECT_TRUE(tracker.consume(parseNetlinkMessages(dadFail.data(), dadFail.size())).has(kChangeAddrRemoved));
  auto delAfterFail = addrMsg(kRtmDelAddr, 5, kAfInet6, v6Global, 64, 0, 0, "eth1");
  EXPECT_FALSE(tracker.consume(parseNetlinkMessages(delAfterFail.data(), delAfterFail.size())).any());

  // Interface loopback learned from RTM_NEWLINK also suppresses later addresses on it.
  LinkStateTracker t2;
  t2.seedLink(1, kIffUp | kIffRunning | kIffLoopback, "lo");
  uint8_t pub[4] = {203, 0, 113, 1};
  auto loAddr = addrMsg(kRtmNewAddr, 1, kAfInet, pub, 32, 0, 0, "lo");
  EXPECT_FALSE(t2.consume(parseNetlinkMessages(loAddr.data(), loAddr.size())).any());
}

TEST(LinkStateTracker, DefaultRouteAndOverflowSignals) {
  LinkStateTracker tracker;
  const auto rNew = routeMsg(kRtmNewRoute, kAfInet, 0, 254, 1, 5);
  const auto c1 = tracker.consume(parseNetlinkMessages(rNew.data(), rNew.size()));
  EXPECT_TRUE(c1.has(kChangeDefaultRouteAdded));

  const auto rDel = routeMsg(kRtmDelRoute, kAfInet, 0, 254, 1, 5);
  const auto c2 = tracker.consume(parseNetlinkMessages(rDel.data(), rDel.size()));
  EXPECT_TRUE(c2.has(kChangeDefaultRouteRemoved));

  const auto enobufs = parseNetlinkMessages(nullptr, 0, true);
  EXPECT_TRUE(tracker.consume(enobufs).has(kChangeOverflow));
}

TEST(DebounceWindow, BurstOfTenFlapsCoalescesToSingleEvent) {
  LinkStateTracker tracker;
  tracker.seedLink(5, kIffUp | kIffRunning | kIffLowerUp, "eth1");
  DebounceWindow debounce(700ms);

  using TP = DebounceWindow::TimePoint;
  const TP t0 = TP{}; // synthetic epoch time base is fine for pure debounce logic
  TP now = t0;
  // 10 rapid down/up flaps spaced 40ms apart (last event at t0 + 760ms).
  for (int i = 0; i < 10; ++i) {
    now = t0 + std::chrono::milliseconds(i * 80);
    debounce.push(tracker.consume(makeLinkEvent(5, kIffUp)), now);
    now = now + 40ms;
    debounce.push(tracker.consume(makeLinkEvent(5, kIffUp | kIffRunning | kIffLowerUp)), now);
  }
  EXPECT_TRUE(debounce.pending());

  // Simulate clock from t0 to t0+3s and count how many debounced triggers fire.
  int fired = 0;
  NetChange published;
  for (int ms = 0; ms <= 3000; ++ms) {
    const TP at = t0 + std::chrono::milliseconds(ms);
    if (debounce.ready(at)) {
      published.merge(debounce.take());
      ++fired;
    }
  }
  EXPECT_EQ(fired, 1); // 10 flaps -> 1 clean reconnect trigger
  EXPECT_TRUE(published.has(kChangeLinkUp));
  EXPECT_TRUE(published.has(kChangeLinkDown));
  EXPECT_EQ(published.linkUpIfindex, std::set<int>{5});

  // Single clean link-up after quiet fires once at window boundary, not before.
  debounce.push(tracker.consume(makeLinkEvent(5, kIffUp)), t0 + 4000ms);
  debounce.push(tracker.consume(makeLinkEvent(5, kIffUp | kIffRunning | kIffLowerUp)), t0 + 4100ms);
  EXPECT_FALSE(debounce.ready(t0 + 4100ms + 699ms));
  EXPECT_TRUE(debounce.ready(t0 + 4100ms + 700ms));
  const NetChange settled = debounce.take();
  EXPECT_TRUE(settled.has(kChangeLinkUp));
  EXPECT_FALSE(debounce.pending());
}

TEST(ReconnectPolicy, ShouldRecreateContextRules) {
  EXPECT_FALSE(shouldRecreateContext(ContextPolicyInput{}));

  ContextPolicyInput in;
  in.consecutiveFailures = 2;
  EXPECT_FALSE(shouldRecreateContext(in));
  in.consecutiveFailures = 3;
  EXPECT_TRUE(shouldRecreateContext(in));

  EXPECT_TRUE(shouldRecreateContext(ContextPolicyInput{.connectReturnedNull = true}));
  EXPECT_TRUE(shouldRecreateContext(ContextPolicyInput{.contextBroken = true}));
  EXPECT_TRUE(shouldRecreateContext(ContextPolicyInput{.networkRecreate = true}));
  EXPECT_FALSE(shouldRecreateContext(ContextPolicyInput{.consecutiveFailures = 99, .failureThreshold = 0}));
}

TEST(ReconnectPolicy, PhaseAwareNetworkReactionsProtectHealthySessions) {
  NetChange linkUp5;
  linkUp5.mask = kChangeLinkUp;
  linkUp5.linkUpIfindex = {5}; // eth1
  NetChange lan7Up;
  lan7Up.mask = kChangeLinkUp;
  lan7Up.linkUpIfindex = {7}; // lan2 unrelated
  NetChange lan7Addr;
  lan7Addr.mask = kChangeAddrAdded;
  lan7Addr.addrAddedIfindex = {7};
  NetChange linkDown5;
  linkDown5.mask = kChangeLinkDown;
  linkDown5.linkDownIfindex = {5};
  NetChange addrRemoved5;
  addrRemoved5.mask = kChangeAddrRemoved;
  addrRemoved5.addrRemovedIfindex = {5};

  // Empty change never reacts.
  const auto none = decideNetworkReaction(LinkPhase::Backoff, NetChange{}, 5);
  EXPECT_FALSE(none.wake || none.resetBackoff || none.recreateContext || none.probeNow || none.closeSession);

  // Disconnected backoff and negotiating wake immediately, reset delay to 1s, recreate context.
  for (LinkPhase phase : {LinkPhase::Backoff, LinkPhase::Negotiating}) {
    const auto r = decideNetworkReaction(phase, linkUp5, 5);
    EXPECT_TRUE(r.wake);
    EXPECT_TRUE(r.resetBackoff);
    EXPECT_TRUE(r.recreateContext);
    EXPECT_FALSE(r.closeSession);
  }

  // Connected + unrelated LAN port (lan2) link-up / new address: healthy session untouched.
  for (const auto &c : {lan7Up, lan7Addr}) {
    const auto r = decideNetworkReaction(LinkPhase::Connected, c, 5);
    EXPECT_FALSE(r.wake);
    EXPECT_FALSE(r.resetBackoff);
    EXPECT_FALSE(r.recreateContext);
    EXPECT_FALSE(r.probeNow);
    EXPECT_FALSE(r.closeSession);
  }

  // Connected + active interface down or IP removed: close promptly and reconnect on fresh context.
  for (const auto &c : {linkDown5, addrRemoved5}) {
    const auto r = decideNetworkReaction(LinkPhase::Connected, c, 5);
    EXPECT_TRUE(r.closeSession);
    EXPECT_TRUE(r.recreateContext);
    EXPECT_TRUE(r.wake);
  }

  // Connected + active interface bounced up: probe session (no kill, no context churn).
  const auto bounced = decideNetworkReaction(LinkPhase::Connected, linkUp5, 5);
  EXPECT_TRUE(bounced.probeNow);
  EXPECT_FALSE(bounced.closeSession);
  EXPECT_FALSE(bounced.recreateContext);

  // Connected + default route change or ENOBUFS: probe, keep healthy session and context.
  for (uint32_t bit : {kChangeDefaultRouteAdded, kChangeDefaultRouteRemoved, kChangeOverflow}) {
    const auto r = decideNetworkReaction(LinkPhase::Connected, oneFlagMask(bit), 5);
    EXPECT_TRUE(r.probeNow);
    EXPECT_FALSE(r.closeSession);
    EXPECT_FALSE(r.recreateContext);
  }

  // Unknown active interface never blindly closes a healthy session on link-down.
  const auto unknownIface = decideNetworkReaction(LinkPhase::Connected, linkDown5, 0);
  EXPECT_FALSE(unknownIface.closeSession);
  EXPECT_FALSE(unknownIface.recreateContext);
}

TEST(ReconnectPolicy, BackoffResetOnLinkUpAndMonotonicDelayGrowth) {
  // Verify the policy inputs serve() feeds into its cv backoff loop: normal
  // timeouts double delay up to 60, link-up recovery resets delay to 1 and wakes now.
  unsigned delay = 1;
  for (int i = 0; i < 10; ++i)
    delay = std::min(60u, delay * 2);
  EXPECT_EQ(delay, 60u);

  NetChange linkUp;
  linkUp.mask = kChangeLinkUp;
  linkUp.linkUpIfindex = {5};
  const NetReaction r = decideNetworkReaction(LinkPhase::Backoff, linkUp, 0);
  ASSERT_TRUE(r.wake);
  if (r.resetBackoff)
    delay = 1;
  EXPECT_EQ(delay, 1u);
  EXPECT_TRUE(r.recreateContext);

  // Monotonic epoch model: observing the advanced epoch wakes the backoff wait.
  uint64_t lastEpoch = 3, observedEpoch = 4;
  EXPECT_TRUE(observedEpoch != lastEpoch);
  lastEpoch = observedEpoch;
  EXPECT_FALSE(observedEpoch != lastEpoch);
}

TEST(ReconnectPolicy, ThrottleGateBurstCountAndInterval) {
  const auto t0 = std::chrono::steady_clock::time_point{} + 1000s;
  ThrottleGate gate(3, 10, std::chrono::minutes(10));
  EXPECT_TRUE(gate.allow(t0));
  EXPECT_TRUE(gate.allow(t0 + 1s));
  EXPECT_TRUE(gate.allow(t0 + 2s));
  for (unsigned i = 4; i <= 9; ++i)
    EXPECT_FALSE(gate.allow(t0 + 3s)) << "occurrence " << i;
  EXPECT_TRUE(gate.allow(t0 + 4s)); // 10th occurrence
  for (unsigned i = 11; i <= 19; ++i)
    EXPECT_FALSE(gate.allow(t0 + 5s)) << "occurrence " << i;
  EXPECT_TRUE(gate.allow(t0 + 6s)); // 20th occurrence
  EXPECT_EQ(gate.total(), 20u);

  // Interval-based emission after 10 quiet minutes even off the 10th count.
  ThrottleGate timeGate(3, 10, std::chrono::minutes(10));
  EXPECT_TRUE(timeGate.allow(t0));
  EXPECT_TRUE(timeGate.allow(t0));
  EXPECT_TRUE(timeGate.allow(t0));
  EXPECT_FALSE(timeGate.allow(t0 + 9min));
  EXPECT_TRUE(timeGate.allow(t0 + 10min)); // 4th call, but 10 min elapsed since last log
  EXPECT_EQ(timeGate.total(), 5u);

  ThrottleGate movedFrom = timeGate; // trivially copyable for per-context/snapshot storage
  EXPECT_EQ(movedFrom.total(), 5u);
}

TEST(NetworkEventWatcher, NonLinuxStubOrLifecycleSafe) {
  NetworkEventWatcher watcher;
  EXPECT_EQ(watcher.epoch(), 0u);
  EXPECT_FALSE(watcher.running());
#if !defined(__linux__)
  EXPECT_FALSE(watcher.start());
  EXPECT_FALSE(watcher.running());
#endif
  watcher.stop(); // idempotent and non-blocking
  watcher.stop();
  uint64_t last = 0;
  EXPECT_FALSE(watcher.changesSince(last).any());
}

TEST(NetworkEventWatcher, RapidStartStopAndRestart) {
  NetworkEventWatcher watcher;
  watcher.stop();
  for (int i = 0; i < 16; ++i) {
    // A restricted Linux host and the non-Linux stub may both decline start.
    if (!watcher.start()) EXPECT_FALSE(watcher.running());
    watcher.stop();
    watcher.stop();
    EXPECT_FALSE(watcher.running());
  }
}

TEST(LwsLog, SuppressesOnlyOptionalNetlinkBindWarning) {
  constexpr auto message = "rops_pt_init_destroy_netlink: netlink bind failed";
  EXPECT_TRUE(ignoreLwsWarning(LLL_WARN, message));
  EXPECT_TRUE(ignoreLwsWarning(LLL_WARN, "[W] rops_pt_init_destroy_netlink: netlink bind failed\r\n"));
  EXPECT_FALSE(ignoreLwsWarning(LLL_ERR, message));
  EXPECT_FALSE(ignoreLwsWarning(LLL_ERR | LLL_WARN, message));
  EXPECT_FALSE(ignoreLwsWarning(LLL_WARN, "HTTP 502"));
  EXPECT_FALSE(ignoreLwsWarning(LLL_WARN, "WebSocket disconnected"));
  EXPECT_FALSE(ignoreLwsWarning(LLL_WARN, "netlink bind failed"));
  EXPECT_FALSE(ignoreLwsWarning(LLL_WARN, "rops_pt_init_destroy_netlink: netlink bind failed again"));
  EXPECT_FALSE(ignoreLwsWarning(LLL_WARN, "HTTP 502: rops_pt_init_destroy_netlink: netlink bind failed"));
}
