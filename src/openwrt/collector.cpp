#include "openwrt.hpp"
#include "wol.hpp"
#include <random>

namespace agent::openwrt {
namespace {
constexpr auto sampleInterval = 5s;
constexpr auto resendInterval = 10s;
constexpr size_t eventsPerReport = 500;

struct Shared {
  std::mutex mutex;
  std::condition_variable changed;
  Tracker tracker;
  EventQueue queue;
  OpenWrtNetwork latest;
  bool have = false;
  bool sampling = false;
  string error;
  string boot;
  int64_t coverageFrom = 0, lastGood = 0;
  Clock::time_point nextSample{};
  std::vector<std::weak_ptr<Channel>> channels;
};

Shared &shared() {
  static Shared state;
  return state;
}

string newBoot() {
  std::random_device device;
  std::mt19937_64 gen(device());
  static const char digits[] = "0123456789abcdef";
  string out;
  for (int i = 0; i < 32; ++i)
    out += digits[gen() & 15];
  return out;
}
} // namespace

std::mutex &ubusMutex() {
  static std::mutex mutex;
  return mutex;
}

std::shared_ptr<Channel> connect(bool enabled) {
  auto &s = shared();
  auto channel = std::make_shared<Channel>();
  channel->enabled = enabled;
  std::lock_guard lock(s.mutex);
  if (s.boot.empty())
    s.boot = newBoot();
  s.channels.push_back(channel);
  s.changed.notify_all();
  return channel;
}

void Channel::resume(bool active) {
  auto &s = shared();
  std::lock_guard lock(s.mutex);
  if (!enabled)
    acked = 0;
  enabled = active;
  pending.reset();
  sent = {};
  s.changed.notify_all();
}

std::optional<Frame> Channel::take() {
  auto &s = shared();
  std::lock_guard lock(s.mutex);
  if (!pending || (sent != Clock::time_point{} && Clock::now() - sent < resendInterval))
    return {};
  sent = Clock::now();
  return pending;
}

void Channel::ack(const OpenWrtAck &msg) {
  auto &s = shared();
  std::lock_guard lock(s.mutex);
  // Only this dashboard's cursor moves, and never past what was actually sent.
  if (!pending || sent == Clock::time_point{} || msg.boot() != pending->openwrt_report().boot())
    return;
  const auto &events = pending->openwrt_report().events();
  // A snapshot can contain no transitions (including the initial seq=0).
  // Never let a delayed snapshot ACK discard a newer event batch.
  const auto expected = events.empty() ? acked : events.Get(events.size() - 1).seq();
  if (msg.seq() < expected || msg.seq() > pending->openwrt_report().seq())
    return;
  acked = msg.seq();
  pending.reset();
  sent = {};
  s.changed.notify_all();
}

string latestIPv4(const string &mac) {
  auto &s = shared();
  std::lock_guard lock(s.mutex);
  for (const auto &client : s.latest.clients())
    if (client.mac() == mac && client.online())
      return client.ip();
  return {};
}

void run(std::stop_token stop) {
  auto &s = shared();
  std::unique_lock lock(s.mutex);
  if (s.boot.empty())
    s.boot = newBoot();
  while (!stop.stop_requested() && !stopping) {
    std::erase_if(s.channels, [](const auto &weak) { return weak.expired(); });
    bool wanted = std::ranges::any_of(s.channels, [](const auto &weak) {
      auto channel = weak.lock();
      return channel && channel->enabled;
    });
    if (!wanted) {
      // Nobody is listening: stop sampling and drop the coverage claim, so the
      // time until the next run is reported as unknown instead of invented.
      if (s.sampling) {
        s.queue = {};
        s.tracker = {};
        s.latest.Clear();
        s.have = false;
        s.boot = newBoot();
        s.lastGood = 0;
      }
      s.sampling = false;
      s.coverageFrom = 0;
      s.changed.wait_for(lock, 250ms);
      continue;
    }
    if (!s.sampling) {
      s.sampling = true;
      s.coverageFrom = static_cast<int64_t>(epoch());
      s.nextSample = {};
    }
    if (Clock::now() < s.nextSample) {
      s.changed.wait_for(lock, 250ms);
      continue;
    }
    lock.unlock();
    OpenWrtNetwork net;
    string error;
    bool ok = sample(net, error);
    int64_t now = static_cast<int64_t>(epoch());
    lock.lock();
    if (ok) {
      if (s.lastGood && (!s.error.empty() || now - s.lastGood > 15)) {
        OpenWrtEvent gap;
        gap.set_gap_from(std::max(s.lastGood, now - EventQueue::retention));
        gap.set_at(now);
        s.queue.push(std::move(gap));
      }
      s.lastGood = now;
      s.tracker.observe(net, true, now, s.queue);
      s.tracker.fill(net);
      s.latest = std::move(net);
      s.have = true;
      s.error.clear();
    } else {
      // Keep the last known picture but flag it: a failed round is unknown
      // data, never evidence that every device went offline.
      s.error = error;
      if (!s.have)
        s.latest = OpenWrtNetwork{};
    }
    s.queue.prune(now);
    s.nextSample = Clock::now() + sampleInterval;
    for (const auto &weak : s.channels) {
      auto channel = weak.lock();
      if (!channel || !channel->enabled)
        continue;
      if (channel->pending) {
        const auto &old = channel->pending->openwrt_report();
        if (old.at() >= s.queue.floor(now) &&
            (!old.events_size() || old.events(0).at() >= s.queue.floor(now)))
          continue;
        channel->pending.reset();
      }
      Frame frame;
      auto *report = frame.mutable_openwrt_report();
      report->set_boot(s.boot);
      report->set_seq(s.queue.head());
      report->set_at(now);
      report->set_coverage_from(std::max(s.coverageFrom, s.queue.floor(now)));
      report->set_queue_from(s.queue.oldest());
      report->set_complete(ok && s.have);
      report->set_error(s.error);
      if (s.have)
        *report->mutable_network() = s.latest;
      std::vector<OpenWrtEvent> events;
      s.queue.after(channel->acked, eventsPerReport, events);
      for (auto &event : events) {
        if (event.gap_from())
          event.set_gap_from(std::max(event.gap_from(), report->coverage_from()));
        *report->add_events() = std::move(event);
      }
      channel->pending = std::move(frame);
      channel->sent = {};
    }
  }
}
} // namespace agent::openwrt
