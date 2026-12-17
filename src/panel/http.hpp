#pragma once
#include "json.hpp"
#include <atomic>
#include <functional>
#include <map>
#include <mutex>
#include <openssl/ssl.h>
#include <string>
#include <thread>
#include <vector>

namespace panel {

struct Request {
  std::string method, target, path, query, remote_ip, body;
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

class Conn {
public:
  int fd = -1;
  SSL *ssl = nullptr;
  std::string remote_ip;
  ~Conn();
  // >0 bytes, 0 EOF/error, -2 timeout (retry).
  int readRaw(char *buf, size_t len);
  bool writeAll(const char *data, size_t len);
  bool writeAll(const std::string &s) { return writeAll(s.data(), s.size()); }
  bool readExact(char *buf, size_t len);
  void shutdownConn();
};

class HttpServer {
public:
  using Handler = std::function<Response(Request &)>;
  using WsHandler = std::function<void(Conn &, const Request &)>;
  ~HttpServer() { stop(); }
  bool start(const std::string &bindAddr, int port, const std::string &certFile, const std::string &keyFile,
             std::string &err);
  void stop();
  void setHandler(Handler h) { handler_ = std::move(h); }
  void setWsHandler(WsHandler h) { wsHandler_ = std::move(h); }
  bool tls() const { return sslCtx_ != nullptr; }

private:
  void acceptLoop();
  void serveConn(Conn *conn, Handler handler, WsHandler wsHandler);
  int listenFd_ = -1;
  std::atomic_bool running_{false};
  std::thread acceptThread_;
  SSL_CTX *sslCtx_ = nullptr;
  Handler handler_;
  WsHandler wsHandler_;
  size_t maxBody_ = 512u << 20;
};

bool wsHandshake(Conn &c, const std::string &key);
bool wsSend(Conn &c, const std::string &payload, int opcode = 1);
// Returns opcode (1 text, 2 binary, 8 close, 9 ping, 10 pong), -1 on EOF/error, -2 on timeout.
int wsRecv(Conn &c, std::string &payload);

} // namespace panel