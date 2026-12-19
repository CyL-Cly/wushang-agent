#include "openwrt.hpp"
#include <gtest/gtest.h>
#include <tuple>
using namespace agent;
using namespace agent::openwrt;

namespace {
OpenWrtNetwork round(std::initializer_list<std::tuple<string, bool, string, string>> clients) {
  OpenWrtNetwork net;
  for (const auto &[mac, online, band, ip] : clients) {
    auto *client = net.add_clients();
    client->set_mac(mac);
    client->set_online(online);
    client->set_band(band);
    client->set_ip(ip);
    client->set_kind(band.empty() ? "wired" : "wifi");
  }
  return net;
}
} // namespace

TEST(OpenWrt, PointToPointLinkWithUnknownOperstateNeedsAdminUpAndCarrier) {
  EXPECT_TRUE(linkIsUp("up", false, false, false));
  EXPECT_TRUE(linkIsUp("unknown", true, true, true));
  EXPECT_FALSE(linkIsUp("unknown", true, true, false));
  EXPECT_FALSE(linkIsUp("unknown", true, false, true));
  EXPECT_FALSE(linkIsUp("unknown", false, true, true));
  EXPECT_FALSE(linkIsUp("down", true, true, true));
  EXPECT_FALSE(linkIsUp("lowerlayerdown", true, true, true));
  EXPECT_FALSE(linkIsUp("", true, true, true));
}

TEST(OpenWrt, NormalizesMacSpellings) {
  EXPECT_EQ(normalizeMac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff");
  EXPECT_EQ(normalizeMac("aa:bb:cc:dd:ee:ff"), "aa:bb:cc:dd:ee:ff");
  EXPECT_EQ(normalizeMac("aabb.ccdd.eeff"), "aa:bb:cc:dd:ee:ff");
  EXPECT_EQ(normalizeMac("AABBCCDDEEFF"), "aa:bb:cc:dd:ee:ff");
  for (auto invalid : {"", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00", "zz:bb:cc:dd:ee:ff", "not a mac"})
    EXPECT_TRUE(normalizeMac(invalid).empty()) << invalid;
}

TEST(OpenWrt, QueueKeepsOrderAndPrunes) {
  EventQueue queue;
  for (int i = 1; i <= 5; ++i) {
    OpenWrtEvent event;
    event.set_at(1000 + i);
    event.set_mac("aa:bb:cc:dd:ee:ff");
    EXPECT_EQ(queue.push(event), uint64_t(i));
  }
  std::vector<OpenWrtEvent> events;
  queue.after(2, 10, events);
  ASSERT_EQ(events.size(), 3u);
  EXPECT_EQ(events.front().seq(), 3u);
  EXPECT_EQ(events.back().seq(), 5u);
  queue.prune(1000 + 5 + EventQueue::retention + 1);
  EXPECT_TRUE(queue.empty());
  EXPECT_EQ(queue.oldest(), 0);
  // Events older than the retention window are gone, never rewritten.
  events.clear();
  queue.after(0, 10, events);
  EXPECT_TRUE(events.empty());
}

TEST(OpenWrt, QueueEnforcesCapacity) {
  EventQueue queue;
  for (size_t i = 0; i < EventQueue::capacity + 10; ++i) {
    OpenWrtEvent event;
    event.set_at(int64_t(1000 + i));
    queue.push(event);
  }
  std::vector<OpenWrtEvent> events;
  queue.after(0, EventQueue::capacity + 100, events);
  EXPECT_EQ(events.size(), EventQueue::capacity);
  EXPECT_EQ(events.front().seq(), 11u);
  EXPECT_EQ(queue.head(), uint64_t(EventQueue::capacity + 10));
}

TEST(OpenWrt, TracksTransitionsAndIdentity) {
  Tracker tracker;
  EventQueue queue;
  tracker.observe(round({{"AA:BB:CC:DD:EE:FF", true, "5g", "192.168.1.10"}}), true, 100, queue);
  std::vector<OpenWrtEvent> events;
  queue.after(0, 10, events);
  ASSERT_EQ(events.size(), 1u);
  EXPECT_TRUE(events[0].online());
  EXPECT_EQ(events[0].mac(), "aa:bb:cc:dd:ee:ff");

  // Roaming to another band with a new IP keeps one history and emits nothing.
  tracker.observe(round({{"aa:bb:cc:dd:ee:ff", true, "2g", "192.168.1.55"}}), true, 105, queue);
  events.clear();
  queue.after(queue.head(), 10, events);
  EXPECT_TRUE(events.empty());

  OpenWrtNetwork net = round({{"aa:bb:cc:dd:ee:ff", true, "2g", "192.168.1.55"}});
  tracker.fill(net);
  ASSERT_EQ(net.clients_size(), 1);
  EXPECT_EQ(net.clients(0).online_since(), 100);
  EXPECT_EQ(net.clients(0).first_seen(), 100);
  EXPECT_EQ(net.clients(0).last_seen(), 105);
  EXPECT_EQ(net.online_clients(), 1u);

  // A complete round without the device proves it went offline.
  tracker.observe(round({}), true, 110, queue);
  events.clear();
  queue.after(queue.head() - 1, 10, events);
  ASSERT_EQ(events.size(), 1u);
  EXPECT_FALSE(events[0].online());
  net = round({});
  tracker.fill(net);
  ASSERT_EQ(net.clients_size(), 1);
  EXPECT_FALSE(net.clients(0).online());
  EXPECT_EQ(net.clients(0).online_since(), 0);
  EXPECT_EQ(net.clients(0).last_seen(), 105);
  EXPECT_EQ(net.offline_clients(), 1u);
}

TEST(OpenWrt, IncompleteRoundChangesNothing) {
  Tracker tracker;
  EventQueue queue;
  tracker.observe(round({{"aa:bb:cc:dd:ee:ff", true, "5g", "192.168.1.10"}}), true, 100, queue);
  auto head = queue.head();
  // A failed collection must not look like "every device went offline".
  tracker.observe(round({}), false, 105, queue);
  EXPECT_EQ(queue.head(), head);
  OpenWrtNetwork net = round({});
  tracker.fill(net);
  ASSERT_EQ(net.clients_size(), 1);
  EXPECT_TRUE(net.clients(0).online());
  EXPECT_EQ(net.clients(0).last_seen(), 100);
}

TEST(OpenWrt, UnknownAndInvalidMacsAreIgnored) {
  Tracker tracker;
  EventQueue queue;
  tracker.observe(
      round({{"not-a-mac", true, "5g", "192.168.1.10"}, {"aa:bb:cc:dd:ee:01", true, "5g", "192.168.1.11"}}),
      true, 100, queue);
  EXPECT_EQ(tracker.size(), 1u);
  EXPECT_EQ(queue.head(), 1u);
}

TEST(OpenWrt, WindowSurvivesReconnectAndExpiresWithoutTransitions) {
  EventQueue events;
  Tracker devices;
  auto active = round({{"aa:bb:cc:dd:ee:ff", true, "5g", "192.168.1.12"}});
  devices.observe(active, true, 100, events);
  Channel c;
  // A dropped transport leaves the paired dashboard enabled.
  c.enabled = true;
  c.acked = 1;
  c.pending.emplace();
  c.resume(true);
  EXPECT_FALSE(c.pending);
  EXPECT_EQ(c.acked, 1u);
  devices.observe(round({}), true, 150, events);
  std::vector<OpenWrtEvent> replay;
  events.after(c.acked, 500, replay);
  ASSERT_EQ(replay.size(), 1u);
  EXPECT_FALSE(replay.front().online());
  devices.observe(round({}), true, 3800, events);
  events.prune(3800);
  EXPECT_TRUE(events.empty());
  EXPECT_EQ(events.floor(3800), 200);
  EXPECT_EQ(devices.size(), 0u);
  // An explicit disable can restart the collector with a new sequence.
  c.resume(false);
  c.resume(true);
  EXPECT_EQ(c.acked, 0u);
}
