#include "agent.hpp"
#include <gtest/gtest.h>
using namespace agent;
TEST(Manager, RejectsArbitraryTargets) {
  Collector c;
  ManagementAction a;
  a.set_id(string(36, '1'));
  a.set_action(TERMINATE);
  a.set_key("1");
  a.set_session("s");
  EXPECT_EQ(c.manage(a, "s"), "denied");
  config.management = true;
  EXPECT_EQ(c.manage(a, "x"), "denied");
  EXPECT_EQ(c.manage(a, "s"), "missing");
  EXPECT_EQ(c.manage(a, "s"), "denied");
  config.management = false;
}
TEST(Monitor, Host) {
  auto a = systemSample(true);
  EXPECT_GT(a.host.mem_total(), 0);
  EXPECT_GT(a.state.process_count(), 0);
  EXPECT_FALSE(processes().empty());
}
TEST(Protocol, Golden) {
  Frame f;
  f.mutable_hello()->set_version(2);
  EXPECT_EQ(f.SerializeAsString(), string("\x0a\x02\x08\x02", 4));
}
TEST(Probe, NoFile) {
  Probe q;
  q.set_type(1);
  q.set_target("file:///etc/passwd");
  EXPECT_FALSE(probe(q).successful());
}
TEST(Manager, SubscriptionReleasesPrivateData) {
  Collector collector;
  Subscription sub;
  sub.add_topics("processes");
  sub.set_seconds(1);
  collector.subscribe(sub);
  size_t count = 0;
  auto collect = [&](const Frame &f) {
    if (f.has_snapshot())
      count += f.snapshot().rows_size();
  };
  collector.tick(collect);
  EXPECT_GT(count, 0);
  count = 0;
  collector.subscribe({});
  collector.tick(collect);
  EXPECT_EQ(count, 0);
}
TEST(Manager, ReadOnlyNeverGrantsActions) {
  config.management = false;
  for (auto &[key, r] : processes())
    EXPECT_EQ(r.allowed_size(), 0);
}
TEST(Probe, RejectsLocalTargets) {
  Probe p;
  p.set_type(1);
  p.set_target("http://127.0.0.1:1");
  EXPECT_FALSE(probe(p).successful());
  p.set_target("https://user:secret@example.com");
  EXPECT_FALSE(probe(p).successful());
}
