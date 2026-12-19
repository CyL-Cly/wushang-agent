#include "http.hpp"
#include "util.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdexcept>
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

Conn::~Conn() {
  if (ssl) {
    SSL_free(ssl);
    ssl = nullptr;
  }
  if (fd >= 0) {
    ::close(fd);
    fd = -1;
  }
}

int Conn::readRaw(char *buf, size_t len) {
  if (ssl) {
    int n = SSL_read(ssl, buf, int(len));
    if (n > 0) return n;
    int e = SSL_get_error(ssl, n);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return -2;
    if (e == SSL_ERROR_ZERO_RETURN) return 0;
    if (e == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return -2;
    return 0;
  }
  ssize_t n = ::recv(fd, buf, len, 0);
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

bool Conn::readExact(char *buf, size_t len) {
  size_t off = 0;
  int stalls = 0;
  while (off < len) {
    int n = readRaw(buf + off, len - off);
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
  if (!certFile.empty() && !keyFile.empty()) {
    sslCtx_ = SSL_CTX_new(TLS_server_method());
    if (!sslCtx_) {
      err = "SSL_CTX_new failed";
      ::close(fd);
      return false;
    }
    SSL_CTX_set_min_proto_version(sslCtx_, TLS1_2_VERSION);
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
  listenFd_ = fd;
  running_ = true;
  acceptThread_ = std::thread(&HttpServer::acceptLoop, this);
  return true;
}

void HttpServer::stop() {
  running_ = false;
  if (listenFd_ >= 0) {
    ::shutdown(listenFd_, SHUT_RDWR);
    ::close(listenFd_);
    listenFd_ = -1;
  }
  if (acceptThread_.joinable()) acceptThread_.join();
  if (sslCtx_) {
    SSL_CTX_free(sslCtx_);
    sslCtx_ = nullptr;
  }
}

namespace {
// A client that opens a connection and then stays silent (or sends half a
// ClientHello) must not be able to hold a worker for long, so the whole
// handshake is bounded by one wall-clock deadline instead of a retry count.
constexpr int kHandshakeTimeoutSec = 10;

bool acceptTls(Conn *conn, const std::atomic_bool &running) {
  if (!conn->ssl) return false;
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(kHandshakeTimeoutSec);
  while (running.load()) {
    int sr = SSL_accept(conn->ssl);
    if (sr == 1) return true;
    int e = SSL_get_error(conn->ssl, sr);
    // Only the socket timeouts (1 s each) make the handshake wait; everything
    // else is a real failure and ends the connection immediately.
    if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return false;
    if (std::chrono::steady_clock::now() >= deadline) return false;
  }
  return false;
}
} // namespace

void HttpServer::acceptLoop() {
  while (running_) {
    struct pollfd p{listenFd_, POLLIN, 0};
    int r = poll(&p, 1, 300);
    if (r <= 0) continue;
    sockaddr_storage ss{};
    socklen_t slen = sizeof ss;
    int cfd = ::accept4(listenFd_, reinterpret_cast<sockaddr *>(&ss), &slen, SOCK_CLOEXEC);
    if (cfd < 0) continue;
    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    struct timeval tv{1, 0};
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    auto *conn = new Conn();
    conn->fd = cfd;
    char ip[INET6_ADDRSTRLEN] = {0};
    if (ss.ss_family == AF_INET) {
      inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in *>(&ss)->sin_addr, ip, sizeof ip);
    } else if (ss.ss_family == AF_INET6) {
      auto *v6 = reinterpret_cast<sockaddr_in6 *>(&ss)->sin6_addr.s6_addr;
      if (IN6_IS_ADDR_V4MAPPED(v6)) inet_ntop(AF_INET, v6 + 12, ip, sizeof ip);
      else inet_ntop(AF_INET6, v6, ip, sizeof ip);
    }
    conn->remote_ip = ip;
    // The SSL object is created here so the context stays referenced before the
    // connection thread starts; only the blocking handshake is moved off the
    // accept thread.
    if (sslCtx_) {
      conn->ssl = SSL_new(sslCtx_);
      if (!conn->ssl) {
        delete conn;
        continue;
      }
      SSL_set_fd(conn->ssl, cfd);
    }
    Handler h = handler_;
    WsHandler wh = wsHandler_;
    try {
      // The handshake runs on the connection's own thread: a slow or silent
      // client can then never stall accept() for the whole panel.
      std::thread([this, conn, h = std::move(h), wh = std::move(wh)]() {
        if (conn->ssl && !acceptTls(conn, running_)) {
          delete conn;
          return;
        }
        serveConn(conn, h, wh);
      }).detach();
    } catch (...) {
      delete conn;
    }
  }
}

namespace {
struct ParsedHead {
  std::string method, target, version;
  std::map<std::string, std::string> headers;
};

bool parseHead(const std::string &head, ParsedHead &out) {
  auto lines = util::splitLines(head);
  if (lines.empty()) return false;
  auto parts = util::split(lines[0], ' ');
  if (parts.size() < 3) return false;
  out.method = parts[0];
  out.target = parts[1];
  out.version = parts[2];
  for (size_t i = 1; i < lines.size(); ++i) {
    auto c = lines[i].find(':');
    if (c == std::string::npos) continue;
    std::string k = util::lower(util::trim(lines[i].substr(0, c)));
    std::string v = util::trim(lines[i].substr(c + 1));
    out.headers[k] = v;
  }
  return true;
}

bool readMore(Conn *c, std::string &buf, int &idle, int maxIdle = 60) {
  char tmp[16384];
  int n = c->readRaw(tmp, sizeof tmp);
  if (n > 0) {
    buf.append(tmp, size_t(n));
    idle = 0;
    return true;
  }
  if (n == -2) {
    return ++idle <= maxIdle;
  }
  return false;
}
} // namespace

void HttpServer::serveConn(Conn *c, Handler handler, WsHandler wsHandler) {
  (void)this;
  std::string buf;
  int idle = 0;
  try {
    for (int requests = 0; requests < 200; ++requests) {
      std::string remoteIp = c->remote_ip;
      size_t headEnd;
      while ((headEnd = buf.find("\r\n\r\n")) == std::string::npos) {
        if (buf.size() > 65536) {
          delete c;
          return;
        }
        if (!readMore(c, buf, idle)) {
          delete c;
          return;
        }
      }
      std::string head = buf.substr(0, headEnd);
      buf.erase(0, headEnd + 4);
      ParsedHead ph;
      if (!parseHead(head, ph)) break;
      Request req;
      req.method = ph.method;
      req.headers = ph.headers;
      req.remote_ip = remoteIp;
      req.target = ph.target;
      auto qpos = ph.target.find('?');
      if (qpos == std::string::npos) {
        // '+' is a literal character in a path, only a space in the query string.
        req.path = util::urlDecode(ph.target, false);
      } else {
        req.path = util::urlDecode(ph.target.substr(0, qpos), false);
        req.query = ph.target.substr(qpos + 1);
      }
      req.q = util::parseQuery(req.query);
      bool keepAlive = ph.version == "HTTP/1.1" && util::lower(req.header("connection")) != "close";
      if (util::lower(req.header("connection")) == "keep-alive" && ph.version != "HTTP/1.1") keepAlive = true;

      // Body
      std::string te = util::lower(req.header("transfer-encoding"));
      size_t contentLength = 0;
      bool hasLength = false;
      if (!req.header("content-length").empty()) {
        try {
          size_t used = 0;
          std::string cl = util::trim(req.header("content-length"));
          contentLength = std::stoull(cl, &used);
          if (used != cl.size()) throw std::invalid_argument("trailing characters");
        } catch (...) {
          std::string out = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
          c->writeAll(out);
          break;
        }
        hasLength = true;
      }
      if (hasLength && contentLength > maxBody_) {
        std::string out = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        c->writeAll(out);
        break;
      }
      if (util::lower(req.header("expect")) == "100-continue" && (hasLength || te == "chunked")) {
        if (!c->writeAll(std::string("HTTP/1.1 100 Continue\r\n\r\n"))) break;
      }
      if (te == "chunked") {
        bool badChunk = false;
        while (true) {
          size_t lineEnd;
          while ((lineEnd = buf.find("\r\n")) == std::string::npos) {
            if (buf.size() > 8192) {
              badChunk = true;
              break;
            }
            if (!readMore(c, buf, idle)) {
              delete c;
              return;
            }
          }
          if (badChunk) break;
          std::string sizeLine = util::trim(buf.substr(0, lineEnd));
          buf.erase(0, lineEnd + 2);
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
            // Consume the (optional) trailer section up to its terminating blank line.
            while (true) {
              size_t pos = buf.find("\r\n");
              if (pos == std::string::npos) {
                if (buf.size() > 65536) {
                  badChunk = true;
                  break;
                }
                if (!readMore(c, buf, idle)) {
                  delete c;
                  return;
                }
                continue;
              }
              bool blank = (pos == 0);
              buf.erase(0, pos + 2);
              if (blank) break;
            }
            break;
          }
          if (req.body.size() + chunk > maxBody_) {
            std::string out = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            c->writeAll(out);
            delete c;
            return;
          }
          while (buf.size() < chunk + 2) {
            if (!readMore(c, buf, idle)) {
              delete c;
              return;
            }
          }
          req.body.append(buf.data(), chunk);
          buf.erase(0, chunk + 2);
        }
        if (badChunk) {
          std::string out = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
          c->writeAll(out);
          break;
        }
      } else if (hasLength && contentLength > 0) {
        size_t take = std::min(buf.size(), contentLength);
        req.body = buf.substr(0, take);
        buf.erase(0, take);
        size_t remaining = contentLength - take;
        if (remaining > 0) {
          size_t old = req.body.size();
          req.body.resize(old + remaining);
          if (!c->readExact(req.body.data() + old, remaining)) {
            delete c;
            return;
          }
        }
      }

      // WebSocket upgrade
      if (util::lower(req.header("upgrade")) == "websocket") {
        if (wsHandler) {
          try {
            wsHandler(*c, req);
          } catch (...) {
          }
        }
        break;
      }

      Response resp;
      try {
        if (handler) resp = handler(req);
        else resp = Response::error("no handler", 500);
      } catch (const std::exception &e) {
        resp = Response::error(std::string("internal error: ") + e.what(), 500);
      }
      if (resp.close) keepAlive = false;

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
            headOut += "Content-Disposition: attachment; filename=\"" + encoded + "\"; filename*=UTF-8''" + util::urlEncode(resp.file_name) + "\r\n";
          }
          headOut += std::string("X-Content-Type-Options: nosniff\r\n");
          for (auto &[k, v] : resp.headers) headOut += k + ": " + v + "\r\n";
          headOut += std::string("Date: ") + util::httpDate() + "\r\n";
          headOut += std::string("Connection: ") + (keepAlive ? "keep-alive" : "close") + "\r\n\r\n";
          if (!c->writeAll(headOut)) break;
          if (req.method != "HEAD") {
            int fd = ::open(resp.file_path.c_str(), O_RDONLY);
            if (fd < 0) break; // headers already promised a body; close instead of desyncing keep-alive
            char fbuf[65536];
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
          continue;
        }
      }
      if (resp.file_path.empty()) {
        headOut = "HTTP/1.1 " + std::to_string(resp.status) + " " + statusText(resp.status) + "\r\n";
      }
      headOut += "Content-Type: " + resp.content_type + "\r\n";
      headOut += "Content-Length: " + std::to_string(resp.body.size()) + "\r\n";
      headOut += "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n";
      for (auto &[k, v] : resp.headers) headOut += k + ": " + v + "\r\n";
      headOut += std::string("Date: ") + util::httpDate() + "\r\n";
      headOut += std::string("Connection: ") + (keepAlive ? "keep-alive" : "close") + "\r\n\r\n";
      if (!c->writeAll(headOut)) break;
      if (req.method != "HEAD" && !resp.body.empty()) {
        if (!c->writeAll(resp.body)) break;
      }
      if (!keepAlive) break;
    }
  } catch (...) {
  }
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
      payload = data; // ping payload is echoed back by the caller as pong
      return opcode;
    }
    if (opcode == 8) return 8;
    if (opcode != 0) firstOpcode = opcode;
    payload += data;
    if (fin) return firstOpcode < 0 ? 1 : firstOpcode;
  }
}

} // namespace panel