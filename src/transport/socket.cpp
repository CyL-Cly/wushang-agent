#include "setup.hpp"
#include "agent_security.hpp"
#include "update.hpp"
#include "codec.hpp"
#if defined(_WIN32) && defined(_M_X64)
#include "qwenwork.hpp"
#endif
#ifdef WUSHANG_ACCESS_IP
#include "access_ip.hpp"
#endif
#include "ssh.hpp"
#include "openwrt.hpp"
#include "wol.hpp"
#include "netlink_watch.hpp"
#include "lws_log.hpp"
#include <condition_variable>
#include <cstring>
#include <iostream>
#include <mutex>
#if defined(__linux__)
#include <sys/socket.h>
#include <netinet/in.h>
#include <net/if.h>
#include <ifaddrs.h>
#endif
namespace agent {
#ifdef OPENWRT
// A paired dashboard's cursor survives WebSocket reconnects. Its worker owns
// this reference, so removing the pairing releases it automatically.
static thread_local std::shared_ptr<openwrt::Channel> pairedLan;
#endif
namespace {
struct SessionSignals {
  std::atomic_bool probeNow{false};
};
struct ConnectionLogState {
  ThrottleGate nullConnectLog{3, 10, std::chrono::minutes(10)};
  ThrottleGate connErrorLog{3, 10, std::chrono::minutes(10)};
  ThrottleGate serviceErrorLog{3, 10, std::chrono::minutes(10)};
  unsigned attempts = 0;
  unsigned failedAttempts = 0;
};
} // namespace
struct Connection {
  explicit Connection(std::shared_ptr<ProbeBudget> budget) : probeBudget(std::move(budget)) {}
  Collector collector;
#ifdef OPENWRT
  std::vector<std::unique_ptr<openwrt::WakeJob>> wakes;
#endif
#ifdef WUSHANG_ACCESS_IP
  std::shared_ptr<accessip::Channel> access;
#endif
  std::unique_ptr<ssh::Channel> logins;
  std::shared_ptr<openwrt::Channel> lan;
  std::shared_ptr<void> online;
  std::shared_ptr<ProbeBudget> probeBudget;
  std::deque<string> queue;
  size_t queued = 0;
  std::deque<ProbeHandle> probes;
  std::future<UpdateCheckResult> updateResult;
#if defined(_WIN32) && defined(_M_X64)
  std::future<ManagementResult> installResult;
#endif
  string session, buffer;
  bool closed = false, sleeping = false;
  // Both peers must advertise a capability before it is used; until the panel
  // echoes them back the session keeps the legacy timers and raw frames.
  bool compress = false, idleHeartbeat = false;
  std::chrono::seconds heartbeatInterval{8s}, readTimeout{25s};
  lws *active = nullptr;
  int ifindex = 0;
  SessionSignals *signals = nullptr;
  ConnectionLogState *logs = nullptr;
  Clock::time_point ping{}, received = Clock::now();
  void enqueue(const Frame &f) {
    auto size = f.ByteSizeLong();
    if (closed || queue.size() >= 256 || size > (2 << 20) || queued + size > (12 << 20)) {
      closed = true;
      return;
    }
    queue.push_back(encodeFrame(f, compress));
    queued += queue.back().size();
  }
  void schedule(lws *w) {
    auto deadline = std::min({collector.idleDeadline(), ping, received + readTimeout});
    auto delay = std::chrono::ceil<std::chrono::microseconds>(deadline - Clock::now());
    sleeping = delay > 100ms && !logins && !lan && probes.empty() && !updateResult.valid();
#if defined(_WIN32) && defined(_M_X64)
    sleeping = sleeping && !installResult.valid();
#endif
#ifdef WUSHANG_ACCESS_IP
    sleeping = sleeping && !access;
#endif
#ifdef OPENWRT
    sleeping = sleeping && wakes.empty();
#endif
    lws_set_timer_usecs(w, sleeping ? delay.count() : 100000);
  }
  void tick(lws *w) {
    if (Clock::now() - received > readTimeout) {
      closed = true;
      return;
    }
    if (session.empty())
      return;
#if defined(_WIN32) && defined(_M_X64)
    if (installResult.valid() && installResult.wait_for(0s) == std::future_status::ready) {
      Frame f;
      *f.mutable_result() = installResult.get();
      enqueue(f);
    }
#endif
#ifdef OPENWRT
    std::erase_if(wakes, [&](const auto &job) {
      auto status = job->take();
      if (status.empty())
        return false;
      Frame f;
      f.mutable_result()->set_id(job->id);
      f.mutable_result()->set_status(status);
      enqueue(f);
      return status != "sent";
    });
#endif
    if (updateResult.valid() && updateResult.wait_for(0s) == std::future_status::ready) {
      Frame f;
      *f.mutable_update_check_result() = updateResult.get();
      enqueue(f);
    }
    if (Clock::now() >= ping) {
      Frame f;
      // The panel echoes the frame without reading the value, so a constant
      // keeps the keepalive at two bytes.
      f.set_heartbeat(1);
      enqueue(f);
      ping = Clock::now() + heartbeatInterval;
    }
    if (queue.empty())
      collector.tick([&](const Frame &f) { enqueue(f); });
    if (logins && queue.empty()) {
      if (auto frame = logins->take())
        enqueue(*frame);
    }
#ifdef WUSHANG_ACCESS_IP
    if (access && queue.empty()) {
      if (auto frame = access->take())
        enqueue(*frame);
    }
#endif
    if (lan && queue.empty()) {
      if (auto frame = lan->take())
        enqueue(*frame);
    }
    while (!probes.empty()) {
      auto result = probes.front()->take();
      if (!result)
        break;
      Frame f;
      *f.mutable_report() = std::move(*result);
      probes.pop_front();
      enqueue(f);
    }
    if (!queue.empty())
      lws_callback_on_writable(w);
  }
  int receive(const Frame &f) {
    received = Clock::now();
    // Any valid downlink frame proves the link is alive, so a busy session
    // never pays for a redundant keepalive. Invalid frames disconnect anyway.
    ping = received + heartbeatInterval;
    if (session.empty()) {
      if (!f.has_welcome() || f.welcome().version() != security::protocol || f.welcome().session().size() != 32 ||
          f.welcome().session().find_first_not_of("0123456789abcdef") != string::npos ||
          f.welcome().capabilities_size() > 2)
        return -1;
      session = f.welcome().session();
      for (const auto &capability : f.welcome().capabilities()) {
        if (capability == "frame-zlib-v1")
          compress = true;
        else if (capability == "idle-heartbeat-v1")
          idleHeartbeat = true;
      }
      if (idleHeartbeat) {
        heartbeatInterval = 20s;
        readTimeout = 60s;
      }
      online = setup::markConnected(config.token);
      return 0;
    }
    if (f.has_subscription())
      collector.subscribe(f.subscription());
    else if (f.has_action()) {
      Frame out;
      auto *r = out.mutable_result();
      r->set_id(f.action().id());
      if (f.action().action() == WAKE_ON_LAN) {
#ifdef OPENWRT
        const auto &a = f.action();
        if (!collector.acceptRequest(a, session) || !openwrt::wakeMac(a.key()))
          r->set_status("denied");
        else if (wakes.size() >= 8)
          r->set_status("busy");
        else if (auto job = openwrt::wake(a.id(), a.key(), a.wol_ipv4())) {
          wakes.push_back(std::move(job));
          return 0;
        } else
          r->set_status("busy");
#else
        r->set_status("unsupported");
#endif
      } else if (f.action().action() == INSTALL_QWENWORK) {
        if (!f.action().key().empty() || !collector.authorize(f.action(), session))
          r->set_status("denied");
        else {
#if defined(_WIN32) && defined(_M_X64)
          if (!installResult.valid()) {
            installResult = qwenwork::request(r->id(), online);
            if (installResult.valid())
              return 0;
          }
          r->set_status("busy");
#else
          r->set_status("unsupported");
#endif
        }
      } else
        r->set_status(collector.manage(f.action(), session));
      enqueue(out);
    } else if (f.has_update_check()) {
      const auto &id = f.update_check().id();
      if (id.size() != 32)
        return -1;
      auto job = updateResult.valid() ? std::future<UpdateCheckResult>{} : update::request(id);
      if (job.valid()) {
        updateResult = std::move(job);
      } else {
        Frame out;
        out.mutable_update_check_result()->set_id(id);
        out.mutable_update_check_result()->set_status("busy");
        enqueue(out);
      }
    } else if (f.has_probe()) {
      if (probes.size() < ProbeBudget::limit) {
        auto task = detachProbe(probeBudget, [q = f.probe(), cfg = config] { return probe(q, cfg); });
        if (task)
          probes.push_back(std::move(task));
      }
      // Excess requests expire at the panel without a synthetic health failure.
    } else if (f.has_ssh_settings()) {
      logins.reset();
      if (f.ssh_settings().since() > 0 && !f.ssh_settings().revision().empty() &&
          f.ssh_settings().revision().size() <= 64)
        logins = std::make_unique<ssh::Channel>(f.ssh_settings());
#ifdef WUSHANG_ACCESS_IP
    } else if (f.has_access_settings()) {
      update::setChinaNetwork(f.access_settings().china());
      access = accessip::connect(config, f.access_settings());
    } else if (f.has_access_ack()) {
      if (access)
        access->ack(f.access_ack());
#else
    } else if (f.has_access_settings() || f.has_access_ack()) {
      // Ignore stale settings from older dashboards without dropping the session.
      return 0;
#endif
    } else if (f.has_openwrt_settings()) {
#ifdef OPENWRT
      if (!pairedLan)
        pairedLan = openwrt::connect(f.openwrt_settings().enabled());
      else
        pairedLan->resume(f.openwrt_settings().enabled());
      lan = f.openwrt_settings().enabled() ? pairedLan : nullptr;
#else
      lan.reset();
#endif
    } else if (f.has_openwrt_ack()) {
      if (lan)
        lan->ack(f.openwrt_ack());
    } else if (!f.has_heartbeat())
      return -1;
    return 0;
  }
};
static int callback(lws *w, lws_callback_reasons reason, void *, void *in, size_t len) {
  if (!w)
    return 0;
  auto *ctx = lws_get_context(w);
  if (!ctx)
    return 0;
  auto *s = static_cast<Connection *>(lws_context_user(ctx));
  if (!s)
    return 0;
  try {
    switch (reason) {
    case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER: {
      auto **p = static_cast<unsigned char **>(in);
      auto auth = "Device " + config.credential;
      auto release = security::releaseHeaderValue();
      auto *end = *p + len;
      if (lws_add_http_header_by_name(w, (const unsigned char *)"authorization:",
                                     (const unsigned char *)auth.data(), int(auth.size()), p, end))
        return -1;
      return lws_add_http_header_by_name(w, (const unsigned char *)"x-wushang-agent-release:",
                                         (const unsigned char *)release.data(), int(release.size()), p, end) ? -1 : 0;
    }
    case LWS_CALLBACK_CLIENT_ESTABLISHED: {
      Frame f;
      auto *h = f.mutable_hello();
      h->set_version(security::protocol);
      h->set_management(config.management);
#ifdef _WIN32
      h->set_platform("windows");
#if defined(_M_X64)
      h->add_capabilities("install-qwenwork-v1");
#endif
#elif defined(OPENWRT)
      h->set_platform("openwrt");
      h->add_capabilities("openwrt-dashboard-v1");
      h->add_capabilities("openwrt-wol-v1");
#else
      h->set_platform("linux");
#endif
      for (auto &t : topics)
        h->add_capabilities(t);
#ifdef WUSHANG_ACCESS_IP
      h->add_capabilities("access-ips-v1");
#endif
      h->add_capabilities("ssh-logins-v1");
      h->add_capabilities("update-check-v1");
      h->add_capabilities("frame-zlib-v1");
      h->add_capabilities("idle-heartbeat-v1");
      s->enqueue(f);
      lws_callback_on_writable(w);
      s->schedule(w);
      break;
    }
    case LWS_CALLBACK_TIMER:
      if (s->signals && s->signals->probeNow.exchange(false, std::memory_order_relaxed) &&
          !s->session.empty())
        s->ping = Clock::now();
      s->tick(w);
      if (s->closed)
        return -1;
      s->schedule(w);
      break;
    case LWS_CALLBACK_EVENT_WAIT_CANCELLED:
      // Serialized inside lws_service on the socket thread; only our own active
      // wsi carries session timers, never vhost or stale wsi pointers.
      if (s->active == w && s->signals &&
          s->signals->probeNow.exchange(false, std::memory_order_relaxed) && !s->session.empty()) {
        s->ping = Clock::now();
        s->sleeping = false;
        s->tick(w);
        if (s->closed)
          return -1;
        s->schedule(w);
      }
      break;
    case LWS_CALLBACK_CLIENT_RECEIVE: {
      if (!lws_frame_is_binary(w) || s->buffer.size() + len > 65536)
        return -1;
      s->buffer.append(static_cast<char *>(in), len);
      if (lws_is_final_fragment(w) && !lws_remaining_packet_payload(w)) {
        Frame f;
        if (!decodeFrame(s->buffer, f, inflateLimit, s->compress))
          return -1;
        s->buffer.clear();
        // A subscription or request must not wait for the next routine sample.
        if (s->sleeping && !f.has_heartbeat()) {
          s->sleeping = false;
          lws_set_timer_usecs(w, 1);
        }
        return s->receive(f);
      }
      break;
    }
    case LWS_CALLBACK_CLIENT_WRITEABLE:
      if (!s->queue.empty()) {
        auto &b = s->queue.front();
        std::vector<unsigned char> buf(LWS_PRE + b.size());
        memcpy(buf.data() + LWS_PRE, b.data(), b.size());
        if (lws_write(w, buf.data() + LWS_PRE, b.size(), LWS_WRITE_BINARY) != int(b.size()))
          return -1;
        s->queued -= b.size();
        s->queue.pop_front();
        if (!s->queue.empty())
          lws_callback_on_writable(w);
      }
      break;
    case LWS_CALLBACK_WSI_DESTROY:
      // A failed handshake can destroy the socket before CLIENT_CLOSED.
      // Never let a late callback from a prior attempt end a new session.
      if (s->active == w) {
        s->active = nullptr;
        s->closed = true;
      }
      break;
    case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
      if (lws_http_client_http_response(w) == 426) {
        std::cerr << "Dashboard requires a security update; Agent is blocked until upgraded.\n";
        // The paired TLS endpoint can request a check, never a URL, package
        // or command. The updater verifies the pinned release key and refuses
        // rollback; its device-wide cooldown also covers this path.
        (void)update::request("security-update-required");
      } else if (s->logs && s->logs->connErrorLog.allow(Clock::now())) {
        auto status = lws_http_client_http_response(w);
        std::cerr << config.host << ":" << config.port << " WebSocket connection error";
        if (status)
          std::cerr << " (HTTP " << status << ")";
        std::cerr << " [failures=" << s->logs->connErrorLog.total() << "]\n";
      }
      [[fallthrough]];
    case LWS_CALLBACK_CLIENT_CLOSED:
      if (s->active == w)
        s->closed = true;
      break;
    default:
      break;
    }
  } catch (...) {
    s->closed = true;
    return -1;
  }
  return 0;
}
namespace {
std::mutex contexts;
void closeContext(lws_context *ctx) {
  std::lock_guard lock(contexts);
  lws_context_destroy(ctx);
}

// Coordinates wakeups for all lws_service loops owned by serve() threads without
// touching Connection state from foreign threads. ctx entries are removed under
// the same mutex before lws_context_destroy so lws_cancel_service never races a
// context teardown.
class NetWakeHub {
public:
  void addContext(lws_context *ctx) {
    if (!ctx)
      return;
    std::lock_guard lock(mu_);
    ctxs_.insert(ctx);
  }
  void removeContext(lws_context *ctx) {
    std::lock_guard lock(mu_);
    ctxs_.erase(ctx);
  }
  void wakeAll() {
    std::lock_guard lock(mu_);
    cv_.notify_all();
    for (auto *ctx : ctxs_)
      lws_cancel_service(ctx);
  }
  template <class Rep, class Period, class Pred>
  bool waitFor(std::chrono::duration<Rep, Period> duration, Pred pred) {
    std::unique_lock lock(mu_);
    return cv_.wait_for(lock, duration, std::move(pred));
  }

private:
  std::mutex mu_;
  std::condition_variable cv_;
  std::set<lws_context *> ctxs_;
};

#if defined(__linux__)
int socketIfindex(lws *w) {
  if (!w)
    return 0;
  const int fd = static_cast<int>(lws_get_socket_fd(w));
  if (fd < 0)
    return 0;
  sockaddr_storage ss{};
  socklen_t sl = sizeof(ss);
  if (getsockname(fd, reinterpret_cast<sockaddr *>(&ss), &sl) != 0)
    return 0;
  ifaddrs *list = nullptr;
  if (getifaddrs(&list) != 0 || !list)
    return 0;
  int found = 0;
  for (const ifaddrs *it = list; it && !found; it = it->ifa_next) {
    if (!it->ifa_addr || !it->ifa_name || it->ifa_addr->sa_family != ss.ss_family)
      continue;
    if (ss.ss_family == AF_INET) {
      const auto *a = reinterpret_cast<const sockaddr_in *>(&ss);
      const auto *b = reinterpret_cast<const sockaddr_in *>(it->ifa_addr);
      if (a->sin_addr.s_addr == b->sin_addr.s_addr)
        found = static_cast<int>(if_nametoindex(it->ifa_name));
    } else if (ss.ss_family == AF_INET6) {
      const auto *a = reinterpret_cast<const sockaddr_in6 *>(&ss);
      const auto *b = reinterpret_cast<const sockaddr_in6 *>(it->ifa_addr);
      if (memcmp(&a->sin6_addr, &b->sin6_addr, sizeof(in6_addr)) == 0)
        found = static_cast<int>(if_nametoindex(it->ifa_name));
    }
  }
  freeifaddrs(list);
  return found;
}
#else
int socketIfindex(lws *) { return 0; }
#endif

void serve(std::stop_token stop, const std::shared_ptr<ProbeBudget> &probeBudget, NetWakeHub &hub,
           NetworkEventWatcher &watcher) {
  auto done = [&] { return stopping || stop.stop_requested(); };
  unsigned delay = 1;
  // Destroying the last libwebsockets context may call OPENSSL_cleanup().
  // Keep TLS alive across reconnects, but never carry a session or its queued results over.
  Connection s{probeBudget};
  ConnectionLogState logs;
  SessionSignals sessionSignals;
  s.logs = &logs;
  s.signals = &sessionSignals;
  uint64_t lastEpoch = watcher.epoch();
  lws_protocols protocols[] = {{security::subprotocol, callback, 0, 65536}, {}};
  ThrottleGate contextCreateLog(3, 10, std::chrono::minutes(10));
  std::unique_ptr<lws_context, decltype(&closeContext)> context(nullptr, closeContext);
  auto destroyContext = [&] {
    if (context) {
      hub.removeContext(context.get());
      context.reset();
    }
  };
  struct ContextCleanup {
    decltype(context) &ctx;
    NetWakeHub &hub;
    ~ContextCleanup() {
      if (ctx) {
        hub.removeContext(ctx.get());
        ctx.reset();
      }
    }
  } cleanup{context, hub};

  auto resetSession = [&] {
    s = Connection{probeBudget};
    s.logs = &logs;
    s.signals = &sessionSignals;
    sessionSignals.probeNow.store(false, std::memory_order_relaxed);
  };

  bool wantFreshContext = true;
  while (!done()) {
    if (!context || wantFreshContext) {
      destroyContext();
      wantFreshContext = false;
      resetSession();
      lws_context_creation_info info{};
      info.port = CONTEXT_PORT_NO_LISTEN;
      info.protocols = protocols;
      info.user = &s;
      info.options = LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
      // 8 fd slots leaves too little headroom once internal cancel/DNS fds share the
      // pool on OpenWrt musl; 32 keeps slot exhaustion from starving new connects.
      info.fd_limit_per_thread = 32;
      info.connect_timeout_secs = 10;
      if (!config.ca.empty())
        info.client_ssl_ca_filepath = config.ca.c_str();
      {
        std::lock_guard guard(contexts);
        context.reset(lws_create_context(&info));
      }
      if (!context) {
        if (contextCreateLog.allow(Clock::now()))
          std::cerr << config.host << ": failed to create lws_context (retrying with backoff)\n";
        const unsigned waitSec = delay;
        hub.waitFor(std::chrono::seconds(waitSec), [&] { return done(); });
        delay = std::min(60u, delay * 2);
        wantFreshContext = true;
        continue;
      }
      hub.addContext(context.get());
      logs.failedAttempts = 0; // fresh context gets a fresh failure budget
      watcher.changesSince(lastEpoch); // already fresh; drop backlog from before creation
    }

    auto *ctx = context.get();
    s.received = Clock::now();
    lws_client_connect_info cc{};
    cc.context = ctx;
    cc.pwsi = &s.active;
    cc.address = config.host.c_str();
    cc.port = config.port;
    cc.path = "/api/v2/agent/connect";
    cc.host = cc.address;
    cc.protocol = protocols[0].name;
    cc.alpn = "http/1.1";
    cc.ssl_connection = LCCSCF_USE_SSL | LCCSCF_HTTP_NO_FOLLOW_REDIRECT;
    ++logs.attempts;
    bool connectReturnedNull = false;
    bool serviceBroken = false;
    bool networkRecreate = false;

    if (!lws_client_connect_via_info(&cc)) {
      connectReturnedNull = true;
      if (logs.nullConnectLog.allow(Clock::now())) {
        std::cerr << config.host << ":" << config.port
                  << " connect failed: lws_client_connect_via_info returned null (attempt "
                  << logs.attempts << ", null #" << logs.nullConnectLog.total()
                  << "), recreating lws_context\n";
      }
    } else {
      while (!done() && !s.closed) {
        // The timeout argument of lws_service is ignored. Schedule an
        // explicit wake-up while a connection is still being negotiated.
        lws_sorted_usec_list_t wake{};
        if (s.session.empty())
          lws_sul_schedule(ctx, 0, &wake, [](lws_sorted_usec_list_t *) {}, 1000000);
        const auto result = lws_service(ctx, 0);
        lws_sul_cancel(&wake);
        if (done() || s.closed)
          break;
        if (result < 0) {
          if (logs.serviceErrorLog.allow(Clock::now()))
            std::cerr << config.host << ": socket service failed (" << result
                      << "), recreating lws_context\n";
          serviceBroken = true;
          s.closed = true;
          break;
        }

        if (!s.session.empty() && s.ifindex == 0 && s.active)
          s.ifindex = socketIfindex(s.active);
        bool probeNow = sessionSignals.probeNow.exchange(false, std::memory_order_relaxed);
        if (watcher.epoch() != lastEpoch) {
          const NetChange change = watcher.changesSince(lastEpoch);
          const LinkPhase phase = s.session.empty() ? LinkPhase::Negotiating : LinkPhase::Connected;
          const NetReaction reaction = decideNetworkReaction(phase, change, s.ifindex);
          if (reaction.closeSession || reaction.recreateContext) {
            networkRecreate = true;
            s.closed = true; // close or abandon session on serve thread; fresh ctx next
            break;
          }
          probeNow = probeNow || reaction.probeNow;
        }
        if (probeNow && !s.session.empty() && s.active) {
          s.ping = Clock::now();
          s.sleeping = false;
          lws_set_timer_usecs(s.active, 1);
        }
      }
    }
    if (done())
      break;

    if (!s.session.empty()) {
      delay = 1;
      logs.failedAttempts = 0;
    } else {
      ++logs.failedAttempts;
      if (networkRecreate)
        delay = 1;
    }
    ContextPolicyInput policy;
    policy.connectReturnedNull = connectReturnedNull;
    policy.consecutiveFailures = logs.failedAttempts;
    policy.contextBroken = serviceBroken;
    policy.networkRecreate = networkRecreate;
    wantFreshContext = shouldRecreateContext(policy);
    if (wantFreshContext)
      destroyContext();
    resetSession();

    // Interruptible backoff: link-down only refreshes the next context and lets
    // backoff run quietly; cable plug-in / new IP / default route skips remaining
    // backoff and reconnects immediately on a brand-new lws_context.
    bool immediateReconnect = false;
    const auto deadline = Clock::now() + std::chrono::seconds(delay);
    while (!done()) {
      const auto now = Clock::now();
      if (now >= deadline)
        break;
      hub.waitFor(std::chrono::ceil<std::chrono::milliseconds>(deadline - now),
                  [&] { return done() || watcher.epoch() != lastEpoch; });
      if (done())
        break;
      if (watcher.epoch() == lastEpoch)
        continue;
      const NetChange change = watcher.changesSince(lastEpoch);
      if (!change.any())
        continue;
      wantFreshContext = true;
      if (change.has(kChangeLinkUp | kChangeAddrAdded | kChangeDefaultRouteAdded | kChangeOverflow)) {
        delay = 1;
        immediateReconnect = true;
        break;
      }
    }
    if (done())
      break;
    if (!immediateReconnect)
      delay = std::min(60u, delay * 2);
  }
  destroyContext();
}
void worker(std::stop_token stop, Config server, std::shared_ptr<ProbeBudget> budget, NetWakeHub &hub,
            NetworkEventWatcher &watcher) {
  config = std::move(server);
  // Keep the callback registered during the exception backoff too.
  std::stop_callback wakeOnStop(stop, [&hub] { hub.wakeAll(); });
  while (!stop.stop_requested() && !stopping) {
    try {
      serve(stop, budget, hub, watcher);
    } catch (const std::exception &e) {
      std::cerr << config.host << ": " << e.what() << "\n";
      hub.waitFor(5s, [&] { return stop.stop_requested() || stopping; });
    }
  }
}
} // namespace
void run(const std::vector<Config> &servers) {
  // Retain one TLS context per process. Destroying the last one on a
  // reload can shut OpenSSL down underneath a detached curl probe.
  static std::once_flag init;
  std::call_once(init, [] {
    lws_set_log_level(LLL_ERR | LLL_WARN, [](int level, const char *line) {
      if (line && !ignoreLwsWarning(level, line)) lwsl_emit_stderr(level, line);
    });
    static lws_protocols protocols[] = {{security::subprotocol, callback, 0, 65536}, {}};
    lws_context_creation_info info{};
    info.port = CONTEXT_PORT_NO_LISTEN;
    info.protocols = protocols;
    info.options = LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
    info.fd_limit_per_thread = 32;
    if (!lws_create_context(&info))
      throw std::runtime_error("TLS initialization failed");
  });
  auto budget = std::make_shared<ProbeBudget>();
  // Declared before workers so exception unwinding joins workers before destroying hub/watcher.
  NetWakeHub hub;
  NetworkEventWatcher watcher([&hub] { hub.wakeAll(); }, 700ms);
  watcher.start();
#ifdef WUSHANG_ACCESS_IP
  std::jthread accessWorker(accessip::run);
#endif
#ifdef OPENWRT
  // One collection run is shared by every dashboard that enables the feature.
  std::jthread openwrtWorker(openwrt::run);
#endif
  std::map<string, std::pair<Config, std::jthread>> workers;
  auto apply = [&](const std::vector<Config> &next) {
#ifdef WUSHANG_ACCESS_IP
    accessip::configure(next);
#endif
    std::erase_if(workers,
                  [&](const auto &item) { return std::ranges::find(next, item.second.first) == next.end(); });
    for (const auto &server : next) {
      if (server.credential.size() == 64 && !workers.contains(server.token))
        workers.try_emplace(
            server.token, server,
            std::jthread([server, budget, &hub, &watcher](std::stop_token st) {
              worker(st, server, budget, hub, watcher);
            }));
    }
  };
  apply(servers);
  auto current = servers;
  bool warned = false;
  while (!stopping) {
    for (int i = 0; i < 4 && !stopping; ++i)
      std::this_thread::sleep_for(250ms);
    if (stopping)
      break;
    try {
      auto next = setup::readServers();
      if (next != current) {
        apply(next);
        current = std::move(next);
      }
      warned = false;
    } catch (const std::exception &) {
      if (!warned)
        std::cerr << "Cannot reload agent configuration\n";
      warned = true;
    }
  }
  // Wake all service loops and the idle access worker before waiting on any
  // one of them. Each socket thread unregisters and destroys its own context.
  for (auto &entry : workers)
    entry.second.second.request_stop();
#ifdef WUSHANG_ACCESS_IP
  accessWorker.request_stop();
#endif
#ifdef OPENWRT
  openwrtWorker.request_stop();
#endif
  workers.clear();
#ifdef WUSHANG_ACCESS_IP
  accessWorker.join();
#endif
#ifdef OPENWRT
  openwrtWorker.join();
#endif
  watcher.stop();
}
} // namespace agent
