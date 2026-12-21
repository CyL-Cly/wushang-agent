#include "agent.hpp"
namespace agent {
namespace {
std::atomic<size_t> g_activeSubs{0};
std::mutex g_subHookMu;
std::function<void()> g_subHook;
} // namespace

size_t activeDashboardSubscriptions() { return g_activeSubs.load(); }

void setDashboardSubscriptionHook(std::function<void()> fn) {
  std::lock_guard lock(g_subHookMu);
  g_subHook = std::move(fn);
}

void Collector::setSubscribedActive(bool next) {
  if (next == subscribedActive) return;
  subscribedActive = next;
  if (next)
    g_activeSubs.fetch_add(1);
  else
    g_activeSubs.fetch_sub(1);
  std::function<void()> hook;
  {
    std::lock_guard lock(g_subHookMu);
    hook = g_subHook;
  }
  if (hook) hook();
}

Collector::~Collector() { setSubscribedActive(false); }

Collector::Collector(Collector &&other) noexcept
    : cache(std::move(other.cache)), due(std::move(other.due)), revisions(std::move(other.revisions)),
      wanted(std::move(other.wanted)), seen(std::move(other.seen)), interval(other.interval), gpus(other.gpus),
      subscribedActive(other.subscribedActive), base(other.base), info(other.info) {
  other.subscribedActive = false;
}

Collector &Collector::operator=(Collector &&other) noexcept {
  if (this != &other) {
    setSubscribedActive(false);
    cache = std::move(other.cache);
    due = std::move(other.due);
    revisions = std::move(other.revisions);
    wanted = std::move(other.wanted);
    seen = std::move(other.seen);
    interval = other.interval;
    gpus = other.gpus;
    subscribedActive = other.subscribedActive;
    base = other.base;
    info = other.info;
    other.subscribedActive = false;
  }
  return *this;
}

template <class M> bool equalMap(const M &a, const M &b) {
  if (a.size() != b.size())
    return false;
  for (auto &[k, v] : a) {
    auto i = b.find(k);
    if (i == b.end() || i->second != v)
      return false;
  }
  return true;
}

void Collector::subscribe(const Subscription &q) {
  wanted.clear();
  due.clear();
  cache.clear();
  base = {};
  for (auto &t : q.topics())
    if (topics.contains(t))
      wanted.insert(t);
  interval = std::chrono::seconds(std::clamp(q.seconds(), 1u, 10u));
  setSubscribedActive(!wanted.empty());
}
void Collector::publish(const string &topic, Rows rows, const Send &send, string error) {
  bool delta = cache.contains(topic) && error.empty();
  auto &old = cache[topic];
  Frame f;
  auto *p = f.mutable_snapshot();
  p->set_topic(topic);
  p->set_revision(++revisions[topic]);
  p->set_delta(delta);
  p->set_unavailable(error);
  auto flush = [&] {
    if (p->rows_size() + p->removed_size() >= 256) {
      p->set_more(true);
      send(f);
      p->clear_rows();
      p->clear_removed();
      p->set_more(false);
    }
  };
  for (auto &[k, r] : rows) {
    auto it = old.find(k);
    bool same = delta && it != old.end() && equalMap(it->second.labels(), r.labels());
    if (same && equalMap(it->second.metrics(), r.metrics()) &&
        std::ranges::equal(it->second.allowed(), r.allowed()))
      continue;
    auto *v = p->add_rows();
    if (same) {
      v->set_key(r.key());
      *v->mutable_metrics() = r.metrics();
      *v->mutable_allowed() = r.allowed();
    } else {
      *v = r;
      v->mutable_labels()->erase("identity");
    }
    flush();
  }
  if (delta)
    for (auto &[k, r] : old)
      if (!rows.contains(k)) {
        p->add_removed(k);
        flush();
      }
  send(f);
  old = std::move(rows);
}
void Collector::tick(const Send &send) {
  auto now = Clock::now();
#ifdef OPENWRT
  auto idle = 5s;
  auto minPeriod = 2s;
#else
  auto idle = 3s;
  auto minPeriod = 1s;
#endif
  if (now >= base) {
    base = now + (wanted.empty() ? idle : std::min(idle, std::max(minPeriod, interval)));
    if (wanted.contains("performance")) {
      base =
          std::min(base, due["performance"] > now ? due["performance"] : now + std::max(minPeriod, interval));
    }
    auto a = systemSample(wanted.contains("performance"));
    for (const auto &[k, row] : a.performance) {
      if (!k.starts_with("disk:"))
        continue;
      auto &m = row.metrics();
      if (m.find("read") != m.end())
        a.state.set_disk_read(a.state.disk_read() + m.at("read"));
      if (m.find("write") != m.end())
        a.state.set_disk_write(a.state.disk_write() + m.at("write"));
    }
    Frame f;
    if (now >= info || a.host.gpu_size() != gpus) {
      gpus = a.host.gpu_size();
      *f.mutable_host() = std::move(a.host);
      send(f);
      info = now + 10min;
    }
    *f.mutable_state() = std::move(a.state);
    send(f);
    if (wanted.contains("performance") && now >= due["performance"]) {
      due["performance"] = now + std::max(minPeriod, interval);
      publish("performance", std::move(a.performance), send);
    }
  }
  for (auto &t : wanted) {
    if (t == "performance" || now < due[t])
      continue;
    due[t] = now + std::max(interval, t == "services" ? 3s : t == "connections" ? 2s : minPeriod);
    if (t == "startup")
      due[t] = Clock::time_point::max();
    try {
      Rows rows = t == "processes"     ? processes()
                  : t == "connections" ? connections()
                                       : services(t == "startup");
      publish(t, std::move(rows), send);
    } catch (const std::exception &) {
      publish(t, {}, send, "unavailable");
    }
  }
}
bool Collector::authorize(const ManagementAction &a, const string &session) {
  return config.management && acceptRequest(a, session);
}
bool Collector::acceptRequest(const ManagementAction &a, const string &session) {
  if (session.empty() || a.session() != session || a.id().size() != 36)
    return false;
  if (std::ranges::find(seen, a.id()) != seen.end())
    return false;
  seen.push_back(a.id());
  if (seen.size() > 256)
    seen.pop_front();
  return true;
}
string Collector::manage(const ManagementAction &a, const string &session) {
  if (!authorize(a, session))
    return "denied";
  string topic = a.action() == TERMINATE                           ? "processes"
                 : (a.action() == ENABLE || a.action() == DISABLE) ? "startup"
                                                                   : "services";
  if (!wanted.contains(topic) || !cache[topic].contains(a.key()))
    return "missing";
  auto &r = cache[topic].at(a.key());
  if (std::ranges::find(r.allowed(), int(a.action())) == r.allowed().end())
    return "protected";
  due[topic] = {};
  due["startup"] = {};
  due["services"] = {};
  try {
    return a.action() == TERMINATE ? terminate(r) : control(r, a.action());
  } catch (...) {
    return "failed";
  }
}
} // namespace agent
