#pragma once
#include "json.hpp"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <mutex>
#include <openssl/ssl.h>
#include <pthread.h>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace panel {

struct Request {
  std::string method, target, path, query, remote_ip, body;
  bool tls = false;
  std::string body_file; // populated for streamed uploads; cleaned up by HttpServer if still present
  std::map<std::string, std::string> headers, params, q;
  std::string user, role, session_token;
  bool hasHeader(const std::string &name) const { return headers.count(name) > 0; }
  std::string header(const std::string &name, const std::string &def = "") const {
    auto it = headers.find(name);
    return it == headers.end() ? def : it->second;
  }
  Json json() const;
  std::string param(const std::string &k, const std::string &def = "") const {
    auto it = params.find(k);
    return it == params.end() ? def : it->second;
  }
  std::string queryParam(const std::string &k, const std::string &def = "") const {
    auto it = q.find(k);
    return it == q.end() ? def : it->second;
  }
};

struct Response {
  int status = 200;
  std::string content_type = "application/json; charset=utf-8";
  std::string body;
  const char *static_data = nullptr;
  size_t static_size = 0;
  std::map<std::string, std::string> headers;
  std::string file_path;
  std::string file_name;
  bool close = false;
  static Response json(const Json &j, int status = 200);
  static Response ok(const Json &data = Json::object());
  static Response error(const std::string &msg, int status = 400);
  static Response text(const std::string &s, const std::string &type = "text/plain; charset=utf-8", int status = 200);
  static Response file(const std::string &path, const std::string &downloadName = "");
};

class HttpServer;

class Conn {
public:
  int fd = -1;
  SSL *ssl = nullptr;
  std::string remote_ip;
  std::string buf;
  size_t bufOff = 0;
  int requests = 0;
  bool tlsReady = false;
  int64_t idleDeadlineMs = 0;
  bool serverStopping() const noexcept;
  ~Conn();
  // >0 bytes, 0 EOF/error, -2 timeout (retry).
  int readRaw(char *buf, size_t len);
  bool writeAll(const char *data, size_t len);
  bool writeAll(const std::string &s) { return writeAll(s.data(), s.size()); }
  bool readExact(char *buf, size_t len);
  void shutdownConn();
  void compactBuf();
  size_t bufferedBytes() const { return bufOff < buf.size() ? buf.size() - bufOff : 0; }

private:
  friend class HttpServer;
  HttpServer *owner_ = nullptr;
};

class HttpServer {
public:
  using Handler = std::function<Response(Request &)>;
  using WsHandler = std::function<void(Conn &, const Request &)>;
  // Returns true when this request should be streamed to a temp file under `tmpDir`.
  // If `rejectResp.status != 0`, the server sends `rejectResp` immediately without reading the body.
  using StreamCheck = std::function<bool(Request &, Response &rejectResp, std::string &tmpDir)>;

  ~HttpServer() { stop(); }
  bool start(const std::string &bindAddr, int port, const std::string &certFile, const std::string &keyFile,
             std::string &err);
  void requestStop();
  void stop();
  void setHandler(Handler h) { handler_ = std::move(h); }
  void setWsHandler(WsHandler h) { wsHandler_ = std::move(h); }
  void setStreamCheck(StreamCheck c) { streamCheck_ = std::move(c); }
  bool tls() const { return sslCtx_ != nullptr; }

private:
  friend class Conn;
  void acceptLoop();
  void wakeLoop();
  void enqueueConn(Conn *conn);
  void parkConn(Conn *conn);
  void workerLoop();
  void handleConn(Conn *conn);
  void releaseConn();
  bool spawnWorker(std::function<void()> fn);

  int listenFd_ = -1;
  int wakeFd_ = -1;
  std::atomic_bool running_{false};
  std::thread acceptThread_;
  SSL_CTX *sslCtx_ = nullptr;
  Handler handler_;
  WsHandler wsHandler_;
  StreamCheck streamCheck_;
  size_t maxBody_ = 16u << 20;        // 16 MiB for normal API requests
  size_t maxStreamBody_ = 512u << 20; // 512 MiB for streamed file uploads
  size_t maxConnections_ = 128;
  size_t maxWorkers_ = 8;
  // Streamed uploads get their own small quota so a few large transfers can
  // never occupy every worker and starve logins, monitoring or health checks.
  size_t maxStreams_ = 2;
  std::atomic_size_t activeStreams_{0};

  std::mutex poolMu_;
  std::condition_variable poolCv_;
  std::deque<Conn *> readyQueue_;
  std::vector<Conn *> parkedQueue_;
  size_t activeWorkers_ = 0;
  size_t idleWorkers_ = 0;
  size_t openConns_ = 0;
  struct Worker {
    pthread_t id{};
    std::function<void()> fn;
    std::atomic_bool done{false};
  };
  std::mutex workerMu_;
  std::list<Worker> workers_;
  std::set<int> clientFds_;
};

bool wsHandshake(Conn &c, const std::string &key);
bool wsSend(Conn &c, const std::string &payload, int opcode = 1);
// Returns opcode (1 text, 2 binary, 8 close, 9 ping, 10 pong), -1 on EOF/error, -2 on timeout.
int wsRecv(Conn &c, std::string &payload);

} // namespace panel
