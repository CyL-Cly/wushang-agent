#include "agent.hpp"
#include "setup.hpp"
#ifndef _WIN32
#include "service_policy.hpp"
#endif
#include <gtest/gtest.h>
using namespace agent;
TEST(Setup, ParsesServerAddresses) {
  auto address = setup::parseAddress("https://panel.example.com:8443");
  EXPECT_EQ(address.host, "panel.example.com");
  EXPECT_EQ(address.port, 8443);
  address = setup::parseAddress(" panel.example.com ");
  EXPECT_EQ(address.host, "panel.example.com");
  EXPECT_EQ(address.port, 443);
  address = setup::parseAddress("https://[::1]:9443/");
  EXPECT_EQ(address.host, "::1");
  EXPECT_EQ(address.port, 9443);
}
TEST(Setup, RejectsInvalidServerAddresses) {
  for (auto invalid : {"", "http://panel.example.com", "https://user@example.com",
                       "https://example.com/dashboard", "https://example.com:0",
                       "https://example.com:65536", "https://example.com:port", "https://::1",
                       "https://[::1", "https://[::1]extra", "https://example.com:999999999999999999999"})
    EXPECT_THROW(setup::parseAddress(invalid), std::runtime_error) << invalid;
}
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
TEST(Monitor, IdleDeadlineTracksSubscriptions) {
  Collector collector;
  EXPECT_EQ(collector.idleDeadline(), Clock::time_point{});
  int states = 0, snapshots = 0;
  auto receive = [&](const Frame &f) {
    states += f.has_state();
    snapshots += f.has_snapshot();
  };
  auto start = Clock::now();
  collector.tick(receive);
  EXPECT_GT(collector.idleDeadline(), start);
  EXPECT_EQ(states, 1);
  EXPECT_EQ(snapshots, 0);
  Subscription sub;
  sub.add_topics("performance");
  sub.set_seconds(1);
  collector.subscribe(sub);
  EXPECT_EQ(collector.idleDeadline(), Clock::time_point{});
  collector.tick(receive);
  EXPECT_EQ(collector.idleDeadline(), Clock::time_point{});
  EXPECT_GT(snapshots, 0);
  collector.subscribe({});
  EXPECT_EQ(collector.idleDeadline(), Clock::time_point{});
  collector.tick(receive);
  EXPECT_GT(collector.idleDeadline(), start);
  EXPECT_EQ(states, 3);
}
#ifdef _WIN32
TEST(Monitor, SummarySkipsDetailRowsAndKeepsState) {
  auto summary = systemSample(false);
  EXPECT_GT(summary.state.process_count(), 0);
  EXPECT_GT(summary.state.mem_used(), 0);
  EXPECT_GT(summary.host.mem_total(), 0);
  for (const auto &[key, row] : summary.performance)
    EXPECT_TRUE(key.starts_with("disk:") || key.starts_with("gpu:")) << key;
  auto details = systemSample(true);
  ASSERT_TRUE(details.performance.contains("cpu"));
  ASSERT_TRUE(details.performance.contains("memory"));
  EXPECT_EQ(details.performance.at("memory").metrics().at("memory"), details.state.mem_used());
  for (const auto &[key, row] : details.performance) {
    if (!key.starts_with("net:"))
      continue;
    EXPECT_EQ(row.key(), key);
    EXPECT_TRUE(row.metrics().contains("in"));
    EXPECT_TRUE(row.metrics().contains("out"));
    EXPECT_EQ(row.metrics().contains("rx"), row.metrics().contains("tx"));
  }
}
#endif
TEST(Protocol, Golden) {
  Frame f;
  f.mutable_hello()->set_version(3);
  EXPECT_EQ(f.SerializeAsString(), string("\x0a\x02\x08\x03", 4));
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
TEST(Manager, RestartPidCheckAllowsOneshot) {
  Row before, after;
  EXPECT_FALSE(restartPidUnchanged(before, after));
  metrics(before)["pid"] = 100;
  EXPECT_FALSE(restartPidUnchanged(before, after));
  metrics(after)["pid"] = 101;
  EXPECT_FALSE(restartPidUnchanged(before, after));
  metrics(after)["pid"] = 100;
  EXPECT_TRUE(restartPidUnchanged(before, after));
  Row oneshot;
  EXPECT_FALSE(restartPidUnchanged(oneshot, oneshot));
}
TEST(Monitor, SignedTemperatureText) {
  for (auto valid : {"0", "85000", "-40000", "+2500"})
    EXPECT_TRUE(signedDigits(valid));
  for (auto invalid : {"", "-", "+", " 1", "1 ", "--1", "12x"})
    EXPECT_FALSE(signedDigits(invalid));
}
#ifndef _WIN32
TEST(Manager, ServiceNamesDoNotNeedIndividualAuthorization) {
  config.management = false;
  EXPECT_FALSE(safeService("worker.service"));
  config.management = true;
  EXPECT_TRUE(safeService("worker.service"));
  EXPECT_TRUE(safeService("language-server@1.service"));
  EXPECT_TRUE(safeService("worker"));
  EXPECT_FALSE(safeService("../worker"));
  EXPECT_FALSE(safeService("wushang-agent.service"));
  config.management = false;
}
#endif
TEST(Manager, RemoteControlGrantsServiceActionsByState) {
  auto actions = [](string status, bool startup = false, bool canStart = true, bool canStop = true) {
    Row row;
    labels(row)["status"] = status;
    grantServiceActions(row, startup, canStart, canStop);
    return std::vector<int>(row.allowed().begin(), row.allowed().end());
  };
  config.management = false;
  EXPECT_TRUE(actions("running").empty());
  EXPECT_TRUE(actions("disabled", true).empty());
  config.management = true;
  EXPECT_EQ(actions("running"), (std::vector<int>{STOP, RESTART}));
  EXPECT_EQ(actions("stopped"), std::vector<int>{START});
  EXPECT_EQ(actions("failed"), std::vector<int>{START});
  EXPECT_EQ(actions("enabled", true), std::vector<int>{DISABLE});
  EXPECT_EQ(actions("disabled", true, false), std::vector<int>{ENABLE});
  EXPECT_TRUE(actions("stopped", false, false).empty());
  EXPECT_EQ(actions("running", false, false), std::vector<int>{STOP});
  EXPECT_TRUE(actions("running", false, true, false).empty());
  EXPECT_TRUE(actions("pending").empty());
  config.management = false;
}
#ifndef OPENWRT
TEST(Transport, StopDuringStartupCanRepeatWithoutServers) {
  // A signal can arrive before the first service loop. An empty server list
  // and a pending stop keep this path offline and bypass configuration reload.
  const bool previous = stopping.exchange(true);
  for (int i = 0; i < 4; ++i) {
    EXPECT_NO_THROW(agent::run({}));
    EXPECT_TRUE(stopping.load());
  }
  stopping.store(previous);
}
#endif

TEST(Transport, DetachedProbeDestructionDoesNotWait) {
  auto budget = std::make_shared<ProbeBudget>();
  std::atomic_bool release = false, finished = false;
  auto pending = detachProbe(budget, [&] {
    while (!release)
      std::this_thread::yield();
    finished = true;
    return ProbeResult{};
  });
  ASSERT_TRUE(pending);
  std::jthread watchdog([&](std::stop_token token) {
    for (int i = 0; i < 200 && !token.stop_requested(); ++i)
      std::this_thread::sleep_for(1ms);
    release = true;
  });
  auto start = Clock::now();
  {
    auto last = std::move(pending);
    (void)last;
  }
  auto elapsed = Clock::now() - start;
  release = true;
  watchdog.request_stop();
  for (int i = 0; i < 1000 && !finished; ++i)
    std::this_thread::sleep_for(1ms);
  EXPECT_TRUE(finished);
  EXPECT_LT(std::chrono::duration<double>(elapsed).count(), .1);
}
TEST(Transport, ProbeBudgetRejectsExcessWithoutAHandle) {
  auto budget = std::make_shared<ProbeBudget>();
  std::atomic_bool release = false;
  std::vector<ProbeHandle> tasks;
  for (unsigned i = 0; i < ProbeBudget::limit; ++i) {
    auto task = detachProbe(budget, [&] {
      while (!release)
        std::this_thread::yield();
      return ProbeResult{};
    });
    ASSERT_TRUE(task);
    tasks.push_back(std::move(task));
  }
  EXPECT_FALSE(detachProbe(budget, [] { return ProbeResult{}; }));
  release = true;
  for (int i = 0; i < 1000 && budget->active.load(); ++i)
    std::this_thread::sleep_for(1ms);
  EXPECT_EQ(budget->active.load(), 0);
}
