#include "openwrt.hpp"
#include "wol.hpp"
#include <gtest/gtest.h>

using namespace agent;
using namespace agent::openwrt;

TEST(Wake, UnicastMagicFrame) {
  for (const auto &s : {"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:23:45:67:89:ab",
                        "02:00:11:22:33:gg", "02:00:11:22:33:44!", "02:00:11:22:33-44"})
    EXPECT_FALSE(wakeMac(s));
  auto mac = wakeMac("02:00:11:22:33:fe");
  ASSERT_TRUE(mac);
  Mac expected = {2, 0, 17, 34, 51, 254};
  EXPECT_EQ(*mac, expected);
  auto packet = magicPacket(*mac);
  ASSERT_EQ(packet.size(), 102u);
  for (unsigned i = 0; i < packet.size(); ++i)
    EXPECT_EQ(packet[i], i < 6 ? 255 : expected[i % 6]);
}

TEST(Wake, MatchesOnlyFreshArpReplyForExpectedPair) {
  Mac target{2, 3, 4, 5, 6, 7}, local{2, 1, 1, 1, 1, 1};
  IPv4 ip{192, 168, 1, 24}, source{192, 168, 1, 1};
  unsigned char reply[] = {0,   1,   8, 0,  6, 4, 0, 2, 2, 3, 4,   5,   6, 7,
                           192, 168, 1, 24, 2, 1, 1, 1, 1, 1, 192, 168, 1, 1};
  EXPECT_TRUE(matchesArp(reply, 28, target, ip, local, source));
  EXPECT_FALSE(matchesArp(reply, 27, target, ip, local, source));
  for (auto index : {7, 10, 17, 20, 27}) {
    reply[index] ^= 1;
    EXPECT_FALSE(matchesArp(reply, 28, target, ip, local, source));
    reply[index] ^= 1;
  }
}

TEST(Wake, ReadOnlySessionAndReplayChecks) {
  Collector c;
  auto previous = config.management;
  config.management = false;
  ManagementAction a;
  a.set_id("1208b155-7b58-4e02-a72b-b08e3bf097cc");
  a.set_session("s");
  a.set_action(WAKE_ON_LAN);
  EXPECT_FALSE(c.acceptRequest(a, "other"));
  EXPECT_TRUE(c.acceptRequest(a, "s"));
  EXPECT_FALSE(c.acceptRequest(a, "s"));
  a.set_id("2208b155-7b58-4e02-a72b-b08e3bf097cc");
  a.set_action(START);
  EXPECT_EQ(c.manage(a, "s"), "denied");
  config.management = previous;
}

TEST(Wake, UnchangedSnapshotAcknowledgedWithoutDroppingEvents) {
  Channel c;
  OpenWrtAck ack;
  ack.set_boot("router");
  for (auto seq : {0u, 0u, 1u, 1u}) {
    auto *r = c.pending.emplace().mutable_openwrt_report();
    r->set_boot("router");
    r->set_seq(seq);
    if (seq > c.acked)
      r->add_events()->set_seq(seq);
    ASSERT_TRUE(c.take());
    if (seq > c.acked) {
      c.ack(ack);
      EXPECT_TRUE(c.pending);
    }
    ack.set_seq(seq);
    c.ack(ack);
    EXPECT_FALSE(c.pending);
    EXPECT_EQ(c.acked, seq);
  }
}
