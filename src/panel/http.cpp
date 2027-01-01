#include "http.hpp"
#include "core/pqcrypto.hpp"
#include "core/tls_policy.hpp"
#include "util.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdexcept>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace panel {

Json Request::json() const {
  if (body.empty()) return Json::object();
  return Json::parse(body);
}

Response Response::json(const Json &j, int status) {
  Response r;
  r.status = status;
  r.content_type = "application/json; charset=utf-8";
  r.body = j.dump();
  return r;
}
Response Response::ok(const Json &data) {
  Json j = Json::object();
  j["ok"] = true;
  j["data"] = data;
  return json(j);
}
Response Response::error(const std::string &msg, int status) {
  Json j = Json::object();
  j["ok"] = false;
  j["error"] = msg;
  return json(j, status);
}
Response Response::text(const std::string &s, const std::string &type, int status) {
  Response r;
  r.status = status;
  r.content_type = type;
  r.body = s;
  return r;
}
Response Response::file(const std::string &path, const std::string &downloadName) {
  Response r;
  r.file_path = path;
  r.file_name = downloadName;
  return r;
}

bool Conn::serverStopping() const noexcept {
  return owner_ && !owner_->running_.load();
}

Conn::~Conn() {
  if (ssl) {
    SSL_free(ssl);
    ssl = nullptr;
  }
  if (fd >= 0) {
    // Unregister before close so shutdown cannot target a recycled fd.
    if (owner_) {
      std::lock_guard lock(owner_->workerMu_);
      owner_->clientFds_.erase(fd);
    }
    ::close(fd);
    fd = -1;
  }
}

void Conn::compactBuf() {
  if (bufOff == 0) return;
  if (bufOff >= buf.size()) {
    buf.clear();
    bufOff = 0;
    if (buf.capacity() > 8192) buf.shrink_to_fit();
  } else if (bufOff >= 4096) {
    buf.erase(0, bufOff);
    bufOff = 0;
  }
}

int Conn::readRaw(char *outBuf, size_t len) {
  if (ssl) {
    int n = SSL_read(ssl, outBuf, int(len));
    if (n > 0) return n;
    int e = SSL_get_error(ssl, n);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return -2;
    if (e == SSL_ERROR_ZERO_RETURN) return 0;
    if (e == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return -2;
    return 0;
  }
  ssize_t n = ::recv(fd, outBuf, len, 0);
  if (n > 0) return int(n);
  if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return -2;
  return 0;
}

bool Conn::writeAll(const char *data, size_t len) {
  size_t off = 0;
  int stalls = 0;
  auto waitWritable = [&] {
    pollfd p{fd, POLLOUT, 0};
    ::poll(&p, 1, 20);
  };
  while (off < len) {
    ssize_t n;
    if (ssl) {
      int w = SSL_write(ssl, data + off, int(std::min<size_t>(len - off, 1u << 20)));
      if (w > 0) {
        n = w;
      } else {
        int e = SSL_get_error(ssl, w);
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
          if (++stalls > 300) return false;
          waitWritable();
          continue;
        }
        return false;
      }
    } else {
      n = ::send(fd, data + off, len - off, MSG_NOSIGNAL);
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        if (++stalls > 300) return false;
        waitWritable();
        continue;
      }
      if (n <= 0) return false;
    }
    stalls = 0;
    off += size_t(n);
  }
  return true;
}

bool Conn::readExact(char *outBuf, size_t len) {
  size_t off = 0;
  int stalls = 0;
  while (off < len) {
    int n = readRaw(outBuf + off, len - off);
    if (n > 0) {
      off += size_t(n);
      stalls = 0;
    } else if (n == -2) {
      if (++stalls > 120) return false;
    } else {
      return false;
    }
  }
  return true;
}

void Conn::shutdownConn() {
  if (ssl) SSL_shutdown(ssl);
  if (fd >= 0) ::shutdown(fd, SHUT_RDWR);
}

static const char *statusText(int code) {
  switch (code) {
  case 200: return "OK";
  case 201: return "Created";
  case 204: return "No Content";
  case 206: return "Partial Content";
  case 301: return "Moved Permanently";
  case 302: return "Found";
  case 304: return "Not Modified";
  case 400: return "Bad Request";
  case 401: return "Unauthorized";
  case 403: return "Forbidden";
  case 404: return "Not Found";
  case 405: return "Method Not Allowed";
  case 409: return "Conflict";
  case 413: return "Payload Too Large";
  case 429: return "Too Many Requests";
  case 500: return "Internal Server Error";
  case 502: return "Bad Gateway";
  case 503: return "Service Unavailable";
  default: return "OK";
  }
}

namespace {
constexpr int kHandshakeTimeoutSec = 10;
constexpr int64_t kIdleKeepAliveMs = 45000;
constexpr size_t kWorkerStackBytes = 1024u * 1024u; // 1 MiB instead of 8 MiB glibc default
// Absolute read limits. The per-read idle counter alone allows a client that
// sends one byte every few seconds to hold a worker for as long as it likes.
constexpr int64_t kHeadDeadlineMs = 15000;        // complete request head
constexpr int64_t kBodyDeadlineMs = 120000;       // complete body of a normal API request
constexpr int64_t kStreamBodyDeadlineMs = 1800000; // complete body of a streamed upload (30 min)
constexpr int64_t kRateWindowMs = 10000;           // transfer-rate window
constexpr size_t kMinBytesPerWindow = 10u * 1024u; // ~1 KiB/s average minimum
constexpr int64_t kQueueDeadlineMs = 10000;        // max time a conn may wait in readyQueue_

bool acceptTls(Conn *conn, const std::atomic_bool &running) {
  if (!conn->ssl) return false;
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(kHandshakeTimeoutSec);
  while (running.load()) {
    int sr = SSL_accept(conn->ssl);
    if (sr == 1) return true;
    int e = SSL_get_error(conn->ssl, sr);
    if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return false;
    if (std::chrono::steady_clock::now() >= deadline) return false;
  }
  return false;
}

struct ParsedHead {
  std::string method, target, version;
  std::map<std::string, std::string> headers;
  // A request that repeats a framing header has two possible body boundaries;
  // the panel must refuse it instead of silently picking the last value.
  bool ambiguousFraming = false;
};

bool isTokenChar(unsigned char c) {
  if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) return true;
  switch (c) {
    case '!': case '#': case '$': case '%': case '&': case '\'': case '*': case '+':
    case '-': case '.': case '^': case '_': case '`': case '|': case '~':
      return true;
    default:
      return false;
  }
}

bool headerHasToken(const std::string &value, const std::string &token) {
  for (auto &part : util::split(value, ','))
    if (util::lower(util::trim(part)) == token) return true;
  return false;
}

bool parseHead(const std::string &head, ParsedHead &out) {
  // Every line break in the head must be CRLF. Accepting bare LF (or leaving a
  // bare CR inside a line) makes our boundaries disagree with strict proxies.
  for (size_t i = 0; i < head.size(); ++i) {
    if (head[i] == '\r' && (i + 1 >= head.size() || head[i + 1] != '\n')) return false;
    if (head[i] == '\n' && (i == 0 || head[i - 1] != '\r')) return false;
  }
  std::vector<std::string> lines;
  size_t start = 0;
  while (true) {
    size_t p = head.find("\r\n", start);
    if (p == std::string::npos) {
      lines.push_back(head.substr(start));
      break;
    }
    lines.push_back(head.substr(start, p - start));
    start = p + 2;
  }
  if (lines.empty()) return false;
  // Request-line = method SP request-target SP HTTP-version, single SP only.
  const std::string &reqLine = lines[0];
  size_t sp1 = reqLine.find(' ');
  if (sp1 == std::string::npos || sp1 == 0) return false;
  size_t sp2 = reqLine.find(' ', sp1 + 1);
  if (sp2 == std::string::npos || sp2 == sp1 + 1 || sp2 + 1 >= reqLine.size()) return false;
  if (reqLine.find(' ', sp2 + 1) != std::string::npos) return false;
  out.method = reqLine.substr(0, sp1);
  out.target = reqLine.substr(sp1 + 1, sp2 - sp1 - 1);
  out.version = reqLine.substr(sp2 + 1);
  for (unsigned char ch : out.method)
    if (!isTokenChar(ch)) return false;
  for (unsigned char ch : out.target)
    if (ch <= 0x20 || ch == 0x7f) return false;

  for (size_t i = 1; i < lines.size(); ++i) {
    const std::string &line = lines[i];
    if (line.empty()) return false;
    auto c = line.find(':');
    if (c == std::string::npos || c == 0) return false;
    // Reject leading whitespace (obs-fold) and whitespace before the colon.
    for (size_t j = 0; j < c; ++j)
      if (!isTokenChar((unsigned char)line[j])) return false;
    std::string k = util::lower(line.substr(0, c));
    std::string rawValue = line.substr(c + 1);
    for (unsigned char ch : rawValue)
      if ((ch < 0x20 && ch != '\t') || ch == 0x7f) return false;
    std::string v = util::trim(rawValue);
    if (k == "content-length" || k == "transfer-encoding") {
      if (out.headers.count(k)) out.ambiguousFraming = true;
    }
    out.headers[std::move(k)] = std::move(v);
  }
  return true;
}

// Absolute read budget for one phase of a request.
//
// A per-read idle limit alone lets a client that dribbles one byte every few
// seconds hold a worker forever, so every phase also has a wall-clock deadline
// and a minimum average transfer rate.
struct ReadBudget {
  int64_t deadlineMs = 0;
  int64_t windowStartMs = 0;
  int64_t windowMs = 10000;
  size_t windowBytes = 0;
  size_t minBytesPerWindow = 0;
  bool exceeded = false;

  void start(int64_t nowMs, int64_t deadlineMs, int64_t windowMs = 10000, size_t minBytesPerWindow = 0) {
    this->deadlineMs = nowMs + deadlineMs;
    this->windowStartMs = nowMs;
    this->windowMs = windowMs;
    this->windowBytes = 0;
    this->minBytesPerWindow = minBytesPerWindow;
    this->exceeded = false;
  }
  bool onBytes(size_t n, int64_t nowMs) {
    if (nowMs >= deadlineMs) {
      exceeded = true;
      return false;
    }
    windowBytes += n;
    if (nowMs - windowStartMs >= windowMs) {
      if (windowBytes < minBytesPerWindow) {
        exceeded = true;
        return false;
      }
      windowStartMs = nowMs;
      windowBytes = 0;
    }
    return true;
  }
  bool onIdle(int64_t nowMs) {
    if (nowMs >= deadlineMs) {
      exceeded = true;
      return false;
    }
    return true;
  }
};

bool readMore(Conn *c, int &idle, ReadBudget &budget, int maxIdle = 30) {
  char tmp[8192];
  int n = c->readRaw(tmp, sizeof tmp);
  int64_t nowMs = util::nowMs();
  if (n > 0) {
    if (!budget.onBytes(size_t(n), nowMs)) return false;
    c->buf.append(tmp, size_t(n));
    idle = 0;
    return true;
  }
  if (n == -2) {
    if (!budget.onIdle(nowMs)) return false;
    return ++idle <= maxIdle;
  }
  return false;
}

bool readExactBounded(Conn *c, char *outBuf, size_t len, ReadBudget &budget) {
  size_t off = 0;
  int stalls = 0;
  while (off < len) {
    int n = c->readRaw(outBuf + off, len - off);
    int64_t nowMs = util::nowMs();
    if (n > 0) {
      if (!budget.onBytes(size_t(n), nowMs)) return false;
      off += size_t(n);
      stalls = 0;
    } else if (n == -2) {
      if (!budget.onIdle(nowMs)) return false;
      if (++stalls > 120) return false;
    } else {
      return false;
    }
  }
  return true;
}

bool writeFdAll(int fd, const char *data, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = ::write(fd, data + off, len - off);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    off += size_t(n);
  }
  return true;
}

} // namespace

bool HttpServer::spawnWorker(std::function<void()> fn) {
  std::lock_guard lock(workerMu_);
  if (!running_.load()) return false;
  // Reap completed small-stack workers during normal operation as well.
  workers_.remove_if([](const Worker &worker) {
    if (!worker.done.load()) return false;
    pthread_join(worker.id, nullptr);
    return true;
  });
  auto &worker = workers_.emplace_back();
  worker.fn = std::move(fn);
  auto entry = [](void *arg) -> void * {
    auto &worker = *static_cast<Worker *>(arg);
    worker.fn();
    worker.fn = {};
    worker.done.store(true);
    return nullptr;
  };
  pthread_attr_t attr;
  if (pthread_attr_init(&attr) != 0) {
    workers_.pop_back();
    return false;
  }
  pthread_attr_setstacksize(&attr, kWorkerStackBytes);
  int rc = pthread_create(&worker.id, &attr, entry, &worker);
  pthread_attr_destroy(&attr);
  if (rc != 0) workers_.pop_back();
  return rc == 0;
}

bool HttpServer::start(const std::string &bindAddr, int port, const std::string &certFile,
                       const std::string &keyFile, std::string &err) {
  struct addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;
  struct addrinfo *res = nullptr;
  std::string portStr = std::to_string(port);
  const char *node = bindAddr.empty() || bindAddr == "*" || bindAddr == "0.0.0.0" ? nullptr : bindAddr.c_str();
  if (bindAddr == "0.0.0.0") hints.ai_family = AF_INET;
  // "::" is the dual-stack wildcard: IPv6 socket with IPV6_V6ONLY off below, so
  // IPv4 clients keep reaching the panel on the same port.
  else if (bindAddr == "::") hints.ai_family = AF_INET6;
  int rc = getaddrinfo(node, portStr.c_str(), &hints, &res);
  if (rc != 0) {
    err = std::string("getaddrinfo: ") + gai_strerror(rc);
    return false;
  }
  int fd = -1;
  for (auto *ai = res; ai; ai = ai->ai_next) {
    fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
    if (fd < 0) continue;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (ai->ai_family == AF_INET6) {
      int zero = 0;
      setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
    }
    if (::bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && ::listen(fd, 256) == 0) break;
    err = strerror(errno);
    ::close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd < 0) {
    if (err.empty()) err = "bind failed";
    return false;
  }
  const char *effectiveMode = "plaintext";
  if (!certFile.empty() && !keyFile.empty()) {
    const auto requestedMode = pq::webMode();
    sslCtx_ = SSL_CTX_new(TLS_server_method());
    if (!sslCtx_) {
      err = "SSL_CTX_new failed";
      ::close(fd);
      return false;
    }
    SSL_CTX_set_mode(sslCtx_, SSL_MODE_RELEASE_BUFFERS);
    SSL_CTX_set_options(sslCtx_, SSL_OP_NO_COMPRESSION);
    SSL_CTX_sess_set_cache_size(sslCtx_, 128);
    // Failure to configure a strict policy must not leave OpenSSL's default
    // (potentially classical) groups active.
    auto groups = pq::tlsGroups(requestedMode);
    if (!pq::configureTlsPolicy(sslCtx_, requestedMode, groups)) {
      err = "Unable to enforce requested TLS key exchange policy";
      SSL_CTX_free(sslCtx_);
      sslCtx_ = nullptr;
      ::close(fd);
      return false;
    }
    effectiveMode = groups.empty() ? "legacy" : pq::modeName(requestedMode);
    if (SSL_CTX_use_certificate_chain_file(sslCtx_, certFile.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(sslCtx_, keyFile.c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(sslCtx_) != 1) {
      err = "cannot load TLS certificate or key";
      SSL_CTX_free(sslCtx_);
      sslCtx_ = nullptr;
      ::close(fd);
      return false;
    }
  }
  wakeFd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (wakeFd_ < 0) {
    err = "eventfd failed";
    if (sslCtx_) {
      SSL_CTX_free(sslCtx_);
      sslCtx_ = nullptr;
    }
    ::close(fd);
    return false;
  }
  listenFd_ = fd;
  running_ = true;
  acceptThread_ = std::thread(&HttpServer::acceptLoop, this);
  pq::setPanelListenerMode(effectiveMode);
  return true;
}

void HttpServer::wakeLoop() {
  if (wakeFd_ >= 0) {
    uint64_t one = 1;
    (void)!::write(wakeFd_, &one, sizeof one);
  }
}

void HttpServer::requestStop() {
  {
    // Pair the predicate change with the idle workers' wait, so a notification
    // cannot land between checking running_ and entering the 30s wait.
    std::lock_guard lock(poolMu_);
    if (!running_.exchange(false)) return;
  }
  wakeLoop();
  // Interrupt accept/read/poll, but leave close and SSL_free to the owners.
  if (listenFd_ >= 0) ::shutdown(listenFd_, SHUT_RDWR);
  poolCv_.notify_all();
  std::lock_guard lock(workerMu_);
  for (int fd : clientFds_) ::shutdown(fd, SHUT_RDWR);
}

void HttpServer::stop() {
  requestStop();
  if (listenFd_ < 0 && wakeFd_ < 0) return;
  pq::setPanelListenerMode("inactive");
  if (acceptThread_.joinable()) acceptThread_.join();
  std::list<Worker> workers;
  {
    std::lock_guard lock(workerMu_);
    workers.swap(workers_);
  }
  for (auto &worker : workers) pthread_join(worker.id, nullptr);
  {
    std::lock_guard lk(poolMu_);
    while (!readyQueue_.empty()) {
      Conn *c = readyQueue_.front();
      readyQueue_.pop_front();
      if (openConns_ > 0) --openConns_;
      delete c;
    }
  }
  if (listenFd_ >= 0) {
    ::close(listenFd_);
    listenFd_ = -1;
  }
  if (wakeFd_ >= 0) {
    ::close(wakeFd_);
    wakeFd_ = -1;
  }
  if (sslCtx_) {
    SSL_CTX_free(sslCtx_);
    sslCtx_ = nullptr;
  }
}

void HttpServer::enqueueConn(Conn *conn) {
  bool needSpawn = false;
  {
    std::lock_guard lk(poolMu_);
    conn->idleDeadlineMs = util::nowMs() + kQueueDeadlineMs;
    readyQueue_.push_back(conn);
    // Spawn based on backlog vs idle workers rather than idleWorkers_ == 0:
    // a worker woken by notify_one only decrements idleWorkers_ after it
    // reacquires poolMu_, so back-to-back enqueues could otherwise coalesce
    // into a single wake-up and leave queued connections without a worker.
    if (readyQueue_.size() > idleWorkers_ && activeWorkers_ < maxWorkers_) {
      ++activeWorkers_;
      needSpawn = true;
    }
  }
  if (needSpawn && !spawnWorker([this] { workerLoop(); })) {
    std::lock_guard lk(poolMu_);
    if (activeWorkers_ > 0) --activeWorkers_;
  }
  poolCv_.notify_one();
}

void HttpServer::parkConn(Conn *conn) {
  conn->compactBuf();
  conn->idleDeadlineMs = util::nowMs() + kIdleKeepAliveMs;
  {
    std::lock_guard lk(poolMu_);
    if (!running_.load()) {
      if (openConns_ > 0) --openConns_;
      delete conn;
      return;
    }
    parkedQueue_.push_back(conn);
  }
  wakeLoop();
}

void HttpServer::releaseConn() {
  std::lock_guard lk(poolMu_);
  if (openConns_ > 0) --openConns_;
}

void HttpServer::acceptLoop() {
  std::vector<Conn *> parked;
  std::vector<struct pollfd> fds;
  while (running_.load()) {
    // Move newly parked connections into the multiplexer thread's local list.
    {
      std::lock_guard lk(poolMu_);
      if (!parkedQueue_.empty()) {
        parked.insert(parked.end(), parkedQueue_.begin(), parkedQueue_.end());
        parkedQueue_.clear();
      }
    }
    int64_t nowMs = util::nowMs();
    int timeoutMs = -1;
    // Close expired keep-alive connections directly on the multiplexer thread (zero worker wakeups).
    for (size_t i = 0; i < parked.size();) {
      if (parked[i]->idleDeadlineMs <= nowMs) {
        Conn *dead = parked[i];
        parked[i] = parked.back();
        parked.pop_back();
        releaseConn();
        delete dead;
      } else {
        int64_t rem = parked[i]->idleDeadlineMs - nowMs;
        if (timeoutMs < 0 || rem < timeoutMs) timeoutMs = int(std::min<int64_t>(rem, 60000));
        ++i;
      }
    }
    fds.clear();
    fds.reserve(2 + parked.size());
    fds.push_back(pollfd{listenFd_, POLLIN, 0});
    fds.push_back(pollfd{wakeFd_, POLLIN, 0});
    for (Conn *c : parked) fds.push_back(pollfd{c->fd, POLLIN, 0});

    int r = ::poll(fds.data(), nfds_t(fds.size()), timeoutMs);
    if (!running_.load()) break;
    if (r < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (r == 0) continue;

    // Drain wakeup eventfd
    if (fds[1].revents & POLLIN) {
      uint64_t val = 0;
      while (::read(wakeFd_, &val, sizeof val) > 0) {}
    }

    // Resume readable parked keep-alive connections
    for (size_t i = 0; i < parked.size();) {
      short rev = fds[2 + i].revents;
      if (rev & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
        Conn *c = parked[i];
        parked[i] = parked.back();
        parked.pop_back();
        if (rev & (POLLERR | POLLNVAL)) {
          releaseConn();
          delete c;
        } else {
          enqueueConn(c);
        }
        // Keep `i` since we swapped from the back; also shift revents check via a separate index list?
        // Actually swap fds[2 + i] too so indices stay aligned!
        fds[2 + i] = fds[2 + parked.size()];
      } else {
        ++i;
      }
    }

    // Accept new connections
    if (fds[0].revents & POLLIN) {
      sockaddr_storage ss{};
      socklen_t slen = sizeof ss;
      int cfd = ::accept4(listenFd_, reinterpret_cast<sockaddr *>(&ss), &slen, SOCK_CLOEXEC);
      if (cfd >= 0) {
        bool allowed = false;
        {
          std::lock_guard lk(poolMu_);
          if (openConns_ < maxConnections_) {
            ++openConns_;
            allowed = true;
          }
        }
        if (!allowed) {
          ::close(cfd);
          continue;
        }
        int one = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        struct timeval tv{1, 0};
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        auto *conn = new Conn();
        conn->fd = cfd;
        conn->owner_ = this;
        {
          std::lock_guard lock(workerMu_);
          clientFds_.insert(cfd);
          if (!running_.load()) ::shutdown(cfd, SHUT_RDWR);
        }
        char ip[INET6_ADDRSTRLEN] = {0};
        if (ss.ss_family == AF_INET) {
          inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in *>(&ss)->sin_addr, ip, sizeof ip);
        } else if (ss.ss_family == AF_INET6) {
          auto *v6 = reinterpret_cast<sockaddr_in6 *>(&ss)->sin6_addr.s6_addr;
          if (IN6_IS_ADDR_V4MAPPED(v6)) inet_ntop(AF_INET, v6 + 12, ip, sizeof ip);
          else inet_ntop(AF_INET6, v6, ip, sizeof ip);
        }
        conn->remote_ip = ip;
        if (sslCtx_) {
          conn->ssl = SSL_new(sslCtx_);
          if (!conn->ssl) {
            releaseConn();
            delete conn;
            continue;
          }
          SSL_set_fd(conn->ssl, cfd);
        } else {
          conn->tlsReady = true;
        }
        enqueueConn(conn);
      }
    }
  }
  // Shutdown: close any parked connections
  for (Conn *c : parked) {
    releaseConn();
    delete c;
  }
  std::lock_guard lk(poolMu_);
  for (Conn *c : parkedQueue_) {
    if (openConns_ > 0) --openConns_;
    delete c;
  }
  parkedQueue_.clear();
}

void HttpServer::workerLoop() {
  while (true) {
    Conn *conn = nullptr;
    {
      std::unique_lock lk(poolMu_);
      if (readyQueue_.empty()) {
        if (!running_.load()) {
          --activeWorkers_;
          poolCv_.notify_all();
          return;
        }
        ++idleWorkers_;
        bool woke = poolCv_.wait_for(lk, std::chrono::seconds(30),
                                     [&] { return !running_.load() || !readyQueue_.empty(); });
        --idleWorkers_;
        if (!woke || (readyQueue_.empty() && !running_.load())) {
          --activeWorkers_;
          poolCv_.notify_all();
          return;
        }
      }
      if (readyQueue_.empty()) continue;
      conn = readyQueue_.front();
      readyQueue_.pop_front();
    }
    if (conn->idleDeadlineMs != 0 && util::nowMs() > conn->idleDeadlineMs) {
      // A connection that waited too long in the queue (e.g. a slow-drip
      // backlog) must not pin a worker with a fresh head-read budget.
      releaseConn();
      delete conn;
      continue;
    }
    try {
      handleConn(conn);
    } catch (...) {
      releaseConn();
      delete conn;
    }
  }
}

void HttpServer::handleConn(Conn *c) {
  if (!c->tlsReady) {
    if (c->ssl && !acceptTls(c, running_)) {
      releaseConn();
      delete c;
      return;
    }
    c->tlsReady = true;
  }

  while (running_.load() && c->requests < 200) {
    int idle = 0;
    size_t headEnd = std::string::npos;
    // The whole head must arrive within a fixed time and at a minimum rate: a
    // client that keeps trickling bytes can no longer pin a worker indefinitely.
    ReadBudget headBudget;
    headBudget.start(util::nowMs(), kHeadDeadlineMs, kRateWindowMs, kMinBytesPerWindow);
    auto dropConnection = [&](const char *statusLine) {
      if (statusLine)
        c->writeAll(std::string("HTTP/1.1 ") + statusLine + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
      releaseConn();
      delete c;
    };
    while (true) {
      headEnd = c->buf.find("\r\n\r\n", c->bufOff);
      if (headEnd != std::string::npos) break;
      if (c->bufferedBytes() > 65536) {
        dropConnection("431 Request Header Fields Too Large");
        return;
      }
      if (!readMore(c, idle, headBudget)) {
        dropConnection(headBudget.exceeded ? "408 Request Timeout" : nullptr);
        return;
      }
    }
    std::string head = c->buf.substr(c->bufOff, headEnd - c->bufOff);
    c->bufOff = headEnd + 4;
    c->compactBuf();

    ParsedHead ph;
    if (!parseHead(head, ph) || ph.ambiguousFraming || (ph.version != "HTTP/1.1" && ph.version != "HTTP/1.0")) {
      dropConnection("400 Bad Request");
      return;
    }
    ++c->requests;

    Request req;
    req.method = std::move(ph.method);
    req.tls = c->ssl != nullptr;
    req.headers = std::move(ph.headers);
    req.remote_ip = c->remote_ip;
    req.target = std::move(ph.target);
    auto qpos = req.target.find('?');
    if (qpos == std::string::npos) {
      req.path = util::urlDecode(req.target, false);
    } else {
      req.path = util::urlDecode(req.target.substr(0, qpos), false);
      req.query = req.target.substr(qpos + 1);
    }
    req.q = util::parseQuery(req.query);
    const std::string &connHeader = req.header("connection");
    bool keepAlive = ph.version == "HTTP/1.1" && !headerHasToken(connHeader, "close");
    if (headerHasToken(connHeader, "keep-alive") && !headerHasToken(connHeader, "close")) keepAlive = true;

    std::string te = util::lower(req.header("transfer-encoding"));
    size_t contentLength = 0;
    bool hasLength = req.hasHeader("content-length");
    if (hasLength) {
      // Content-Length = 1*DIGIT: no sign, no commas, and present-but-empty is
      // invalid rather than "no Content-Length".
      const std::string &cl = req.header("content-length");
      if (cl.empty() || cl.size() > 19 || cl.find_first_not_of("0123456789") != std::string::npos) {
        c->writeAll(std::string("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        break;
      }
      try {
        contentLength = std::stoull(cl);
      } catch (...) {
        c->writeAll(std::string("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        break;
      }
    }
    // Refuse every framing a proxy could read differently: an unknown or empty
    // transfer coding, or Content-Length together with Transfer-Encoding.
    if (req.hasHeader("transfer-encoding")) {
      if (hasLength) {
        c->writeAll(std::string("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        break;
      }
      if (te.empty()) {
        c->writeAll(std::string("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        break;
      }
      if (te != "chunked") {
        c->writeAll(std::string("HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        break;
      }
    }

    bool streamToDisk = false;
    std::string streamTmpDir;
    Response preReject;
    preReject.status = 0;
    if (streamCheck_) {
      streamToDisk = streamCheck_(req, preReject, streamTmpDir);
      if (preReject.status != 0) {
        std::string out = "HTTP/1.1 " + std::to_string(preReject.status) + " " + statusText(preReject.status) +
                          "\r\nContent-Type: " + preReject.content_type +
                          "\r\nContent-Length: " + std::to_string(preReject.body.size()) +
                          "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n";
        c->writeAll(out);
        if (!preReject.body.empty()) c->writeAll(preReject.body);
        break;
      }
    }

    // Streamed uploads use their own quota so a handful of large transfers can
    // never take every worker and starve ordinary requests or health checks.
    struct StreamSlotGuard {
      std::atomic_size_t *counter;
      bool held = false;
      ~StreamSlotGuard() {
        if (held) counter->fetch_sub(1, std::memory_order_relaxed);
      }
    } streamSlot{&activeStreams_};
    if (streamToDisk) {
      size_t cur = activeStreams_.load(std::memory_order_relaxed);
      while (true) {
        if (cur >= maxStreams_) break;
        if (activeStreams_.compare_exchange_weak(cur, cur + 1, std::memory_order_relaxed)) {
          streamSlot.held = true;
          break;
        }
      }
      if (!streamSlot.held) {
        c->writeAll(std::string("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        break;
      }
    }

    const size_t bodyLimit = streamToDisk ? maxStreamBody_ : maxBody_;
    if (hasLength && contentLength > bodyLimit) {
      c->writeAll(std::string("HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
      break;
    }
    if (util::lower(req.header("expect")) == "100-continue" && (hasLength || te == "chunked")) {
      if (!c->writeAll(std::string("HTTP/1.1 100 Continue\r\n\r\n"))) break;
    }

    struct TempFileGuard {
      std::string *path;
      ~TempFileGuard() {
        if (path && !path->empty()) ::unlink(path->c_str());
      }
    } tempGuard{&req.body_file};

    int outFd = -1;
    size_t streamedBytes = 0;
    auto openTempFile = [&]() -> bool {
      util::mkdirp(streamTmpDir);
      req.body_file = streamTmpDir + "/upload-" + util::randomHex(8) + ".part";
      outFd = ::open(req.body_file.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
      return outFd >= 0;
    };
    auto appendBody = [&](const char *data, size_t len) -> bool {
      if (streamToDisk) {
        if (outFd < 0 && !openTempFile()) return false;
        if (!writeFdAll(outFd, data, len)) return false;
        streamedBytes += len;
      } else {
        req.body.append(data, len);
      }
      return true;
    };

    ReadBudget bodyBudget;
    bodyBudget.start(util::nowMs(), streamToDisk ? kStreamBodyDeadlineMs : kBodyDeadlineMs, kRateWindowMs,
                     kMinBytesPerWindow);

    if (te == "chunked") {
      bool badChunk = false;
      bool tooLarge = false;
      while (true) {
        size_t lineEnd;
        while ((lineEnd = c->buf.find("\r\n", c->bufOff)) == std::string::npos) {
          if (c->bufferedBytes() > 8192) {
            badChunk = true;
            break;
          }
          if (!readMore(c, idle, bodyBudget)) {
            if (outFd >= 0) ::close(outFd);
            dropConnection(bodyBudget.exceeded ? "408 Request Timeout" : nullptr);
            return;
          }
        }
        if (badChunk) break;
        std::string rawSizeLine = c->buf.substr(c->bufOff, lineEnd - c->bufOff);
        // No bare CR/LF (also not hidden inside a chunk extension) or controls.
        for (unsigned char ch : rawSizeLine)
          if (ch < 0x20 || ch == 0x7f) badChunk = true;
        if (badChunk) break;
        std::string sizeLine = util::trim(rawSizeLine);
        c->bufOff = lineEnd + 2;
        c->compactBuf();
        auto semi = sizeLine.find(';');
        if (semi != std::string::npos) sizeLine = util::trim(sizeLine.substr(0, semi));
        size_t chunk = 0;
        bool validSize = !sizeLine.empty() && sizeLine.size() <= 15;
        for (char ch : sizeLine)
          if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')))
            validSize = false;
        if (validSize) {
          try {
            chunk = std::stoul(sizeLine, nullptr, 16);
          } catch (...) {
            validSize = false;
          }
        }
        if (!validSize) {
          badChunk = true;
          break;
        }
        if (chunk == 0) {
          while (true) {
            size_t pos = c->buf.find("\r\n", c->bufOff);
            if (pos == std::string::npos) {
              if (c->bufferedBytes() > 65536) {
                badChunk = true;
                break;
              }
              if (!readMore(c, idle, bodyBudget)) {
                if (outFd >= 0) ::close(outFd);
                dropConnection(bodyBudget.exceeded ? "408 Request Timeout" : nullptr);
                return;
              }
              continue;
            }
            std::string tline = c->buf.substr(c->bufOff, pos - c->bufOff);
            bool blank = tline.empty();
            c->bufOff = pos + 2;
            c->compactBuf();
            if (blank) break;
            auto colon = tline.find(':');
            bool okLine = (colon != std::string::npos && colon > 0);
            if (okLine) {
              for (size_t j = 0; j < colon && okLine; ++j)
                if (!isTokenChar((unsigned char)tline[j])) okLine = false;
              for (unsigned char ch : tline)
                if ((ch < 0x20 && ch != '\t') || ch == 0x7f) okLine = false;
              // Framing/routing fields are never permitted in trailers.
              std::string tk = util::lower(tline.substr(0, colon));
              if (tk == "content-length" || tk == "transfer-encoding" || tk == "host") okLine = false;
            }
            if (!okLine) {
              badChunk = true;
              break;
            }
          }
          break;
        }
        size_t curSize = streamToDisk ? streamedBytes : req.body.size();
        if (curSize + chunk > bodyLimit) {
          tooLarge = true;
          break;
        }
        // Consume the chunk in segments instead of waiting for the whole chunk
        // plus its terminator: a single large chunk must not be buffered in
        // memory before it reaches the disk.
        size_t remaining = chunk;
        while (remaining > 0) {
          size_t avail = c->bufferedBytes();
          if (avail == 0) {
            if (!readMore(c, idle, bodyBudget)) {
              if (outFd >= 0) ::close(outFd);
              dropConnection(bodyBudget.exceeded ? "408 Request Timeout" : nullptr);
              return;
            }
            continue;
          }
          size_t take = std::min(avail, remaining);
          if (!appendBody(c->buf.data() + c->bufOff, take)) {
            if (outFd >= 0) ::close(outFd);
            c->writeAll(std::string("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
            releaseConn();
            delete c;
            return;
          }
          c->bufOff += take;
          c->compactBuf();
          remaining -= take;
        }
        // The chunk must be followed by exactly CRLF; skipping two bytes blindly
        // lets a proxy and the panel disagree about where the next chunk starts.
        while (c->bufferedBytes() < 2) {
          if (!readMore(c, idle, bodyBudget)) {
            if (outFd >= 0) ::close(outFd);
            dropConnection(bodyBudget.exceeded ? "408 Request Timeout" : nullptr);
            return;
          }
        }
        if (c->buf[c->bufOff] != '\r' || c->buf[c->bufOff + 1] != '\n') {
          badChunk = true;
          break;
        }
        c->bufOff += 2;
        c->compactBuf();
      }
      if (outFd >= 0) {
        ::close(outFd);
        outFd = -1;
      }
      if (tooLarge) {
        c->writeAll(std::string("HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        break;
      }
      if (badChunk) {
        c->writeAll(std::string("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        break;
      }
    } else if (hasLength && contentLength > 0) {
      size_t take = std::min(c->bufferedBytes(), contentLength);
      if (streamToDisk) {
        if (!openTempFile()) {
          c->writeAll(std::string("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
          break;
        }
        if (take > 0) {
          if (!writeFdAll(outFd, c->buf.data() + c->bufOff, take)) {
            ::close(outFd);
            c->writeAll(std::string("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
            break;
          }
          c->bufOff += take;
          c->compactBuf();
        }
        size_t remaining = contentLength - take;
        char sbuf[32768];
        bool ok = true;
        while (remaining > 0) {
          size_t want = std::min(remaining, sizeof sbuf);
          if (!readExactBounded(c, sbuf, want, bodyBudget) || !writeFdAll(outFd, sbuf, want)) {
            ok = false;
            break;
          }
          remaining -= want;
        }
        ::close(outFd);
        outFd = -1;
        if (!ok) {
          dropConnection(bodyBudget.exceeded ? "408 Request Timeout" : nullptr);
          return;
        }
      } else {
        req.body.assign(c->buf.data() + c->bufOff, take);
        c->bufOff += take;
        c->compactBuf();
        size_t remaining = contentLength - take;
        if (remaining > 0) {
          size_t old = req.body.size();
          req.body.resize(old + remaining);
          if (!readExactBounded(c, req.body.data() + old, remaining, bodyBudget)) {
            dropConnection(bodyBudget.exceeded ? "408 Request Timeout" : nullptr);
            return;
          }
        }
      }
    }

    // WebSocket upgrade: hand off to a dedicated small-stack thread so long-lived
    // terminal sessions never block the bounded HTTP worker pool.
    if (util::lower(req.header("upgrade")) == "websocket") {
      if (wsHandler_) {
        if (!spawnWorker([this, c, req = std::move(req)] {
              std::unique_ptr<Conn> owner(c);
              try {
                wsHandler_(*owner, req);
              } catch (...) {
              }
            })) {
          delete c;
        }
        releaseConn();
        return;
      }
      break;
    }

    Response resp;
    try {
      if (handler_) resp = handler_(req);
      else resp = Response::error("no handler", 500);
    } catch (const std::exception &e) {
      resp = Response::error(std::string("internal error: ") + e.what(), 500);
    }
    if (resp.close) keepAlive = false;

    if (c->ssl) resp.headers["Strict-Transport-Security"] = "max-age=31536000";
    std::string headOut;
    if (!resp.file_path.empty()) {
      struct stat st{};
      if (::stat(resp.file_path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        resp = Response::error("file not found", 404);
      } else {
        headOut = "HTTP/1.1 " + std::to_string(resp.status) + " " + statusText(resp.status) + "\r\n";
        headOut += "Content-Type: " + util::mimeType(resp.file_path) + "\r\n";
        headOut += "Content-Length: " + std::to_string(st.st_size) + "\r\n";
        if (!resp.file_name.empty()) {
          std::string encoded;
          for (unsigned char ch : resp.file_name) {
            if (ch >= 0x20 && ch < 0x7f && ch != '"' && ch != '\\' && ch != ';') encoded.push_back(char(ch));
            else {
              char b[4];
              snprintf(b, sizeof b, "%%%02X", ch);
              encoded += b;
            }
          }
          headOut += "Content-Disposition: attachment; filename=\"" + encoded + "\"; filename*=UTF-8''" +
                     util::urlEncode(resp.file_name) + "\r\n";
        }
        headOut += "X-Content-Type-Options: nosniff\r\n";
        for (auto &[k, v] : resp.headers) headOut += k + ": " + v + "\r\n";
        headOut += "Date: " + util::httpDate() + "\r\n";
        headOut += std::string("Connection: ") + (keepAlive ? "keep-alive" : "close") + "\r\n\r\n";
        if (!c->writeAll(headOut)) break;
        if (req.method != "HEAD") {
          int fd = ::open(resp.file_path.c_str(), O_RDONLY | O_CLOEXEC);
          if (fd < 0) break;
          char fbuf[32768];
          ssize_t n;
          bool ok = true;
          while ((n = ::read(fd, fbuf, sizeof fbuf)) > 0) {
            if (!c->writeAll(fbuf, size_t(n))) {
              ok = false;
              break;
            }
          }
          ::close(fd);
          if (!ok) break;
        }
        if (!keepAlive) break;
        if (c->bufferedBytes() == 0 && !(c->ssl && SSL_pending(c->ssl) > 0)) {
          parkConn(c);
          return;
        }
        continue;
      }
    }

    const char *bodyPtr = resp.static_data ? resp.static_data : resp.body.data();
    const size_t bodyLen = resp.static_data ? resp.static_size : resp.body.size();
    headOut.reserve(256);
    headOut = "HTTP/1.1 " + std::to_string(resp.status) + " " + statusText(resp.status) + "\r\n";
    headOut += "Content-Type: " + resp.content_type + "\r\n";
    headOut += "Content-Length: " + std::to_string(bodyLen) + "\r\n";
    if (resp.headers.find("Cache-Control") == resp.headers.end())
      headOut += "Cache-Control: no-store\r\n";
    if (resp.headers.find("X-Content-Type-Options") == resp.headers.end())
      headOut += "X-Content-Type-Options: nosniff\r\n";
    for (auto &[k, v] : resp.headers) headOut += k + ": " + v + "\r\n";
    headOut += "Date: " + util::httpDate() + "\r\n";
    headOut += std::string("Connection: ") + (keepAlive ? "keep-alive" : "close") + "\r\n\r\n";
    if (!c->writeAll(headOut)) break;
    if (req.method != "HEAD" && bodyLen > 0) {
      if (!c->writeAll(bodyPtr, bodyLen)) break;
    }
    if (!keepAlive) break;
    if (c->bufferedBytes() == 0 && !(c->ssl && SSL_pending(c->ssl) > 0)) {
      parkConn(c);
      return;
    }
  }
  releaseConn();
  delete c;
}

bool wsHandshake(Conn &c, const std::string &key) {
  std::string accept = util::base64(util::sha1Raw(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"));
  std::string resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Accept: " +
                     accept + "\r\n\r\n";
  return c.writeAll(resp);
}

bool wsSend(Conn &c, const std::string &payload, int opcode) {
  std::string frame;
  frame.push_back(char(0x80 | (opcode & 0x0f)));
  size_t len = payload.size();
  if (len < 126) {
    frame.push_back(char(len));
  } else if (len <= 0xffff) {
    frame.push_back(126);
    frame.push_back(char((len >> 8) & 0xff));
    frame.push_back(char(len & 0xff));
  } else {
    frame.push_back(127);
    for (int i = 7; i >= 0; --i) frame.push_back(char((uint64_t(len) >> (i * 8)) & 0xff));
  }
  frame += payload;
  return c.writeAll(frame);
}

int wsRecv(Conn &c, std::string &payload) {
  payload.clear();
  int firstOpcode = -1;
  while (true) {
    unsigned char hdr[2];
    size_t got = 0;
    int stalls = 0;
    while (got < 2) {
      int n = c.readRaw(reinterpret_cast<char *>(hdr) + got, 2 - got);
      if (n > 0) {
        got += size_t(n);
        stalls = 0;
      } else if (n == -2) {
        if (++stalls > 1200) return -1;
      } else {
        return -1;
      }
    }
    bool fin = hdr[0] & 0x80;
    int opcode = hdr[0] & 0x0f;
    bool masked = hdr[1] & 0x80;
    uint64_t len = hdr[1] & 0x7f;
    unsigned char ext[8];
    size_t extLen = len == 126 ? 2 : len == 127 ? 8 : 0;
    size_t eoff = 0;
    int extStalls = 0;
    while (eoff < extLen) {
      int n = c.readRaw(reinterpret_cast<char *>(ext) + eoff, extLen - eoff);
      if (n > 0) { eoff += size_t(n); extStalls = 0; }
      else if (n == -2) { if (++extStalls > 1200) return -1; }
      else return -1;
    }
    if (len == 126) len = (uint64_t(ext[0]) << 8) | ext[1];
    else if (len == 127) {
      len = 0;
      for (int i = 0; i < 8; ++i) len = (len << 8) | ext[i];
    }
    if (len > (16u << 20)) return -1;
    unsigned char mask[4] = {0, 0, 0, 0};
    if (masked) {
      size_t moff = 0;
      int maskStalls = 0;
      while (moff < 4) {
        int n = c.readRaw(reinterpret_cast<char *>(mask) + moff, 4 - moff);
        if (n > 0) { moff += size_t(n); maskStalls = 0; }
        else if (n == -2) { if (++maskStalls > 1200) return -1; }
        else return -1;
      }
    }
    std::string data(size_t(len), '\0');
    size_t off = 0;
    int payloadStalls = 0;
    while (off < len) {
      int n = c.readRaw(data.data() + off, size_t(len - off));
      if (n > 0) { off += size_t(n); payloadStalls = 0; }
      else if (n == -2) { if (++payloadStalls > 1200) return -1; }
      else return -1;
    }
    if (masked)
      for (size_t i = 0; i < data.size(); ++i) data[i] = char(data[i] ^ mask[i & 3]);
    if (opcode == 9 || opcode == 10) {
      payload = data;
      return opcode;
    }
    if (opcode == 8) return 8;
    if (opcode != 0) firstOpcode = opcode;
    payload += data;
    if (fin) return firstOpcode < 0 ? 1 : firstOpcode;
  }
}

} // namespace panel
