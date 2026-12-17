#include "api.hpp"
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

namespace panel {
namespace {

std::string cookieOf(const Request &req) {
  auto raw = req.header("cookie");
  for (auto &part : util::split(raw, ';')) {
    auto eq = part.find('=');
    if (eq == std::string::npos) continue;
    if (util::trim(part.substr(0, eq)) == "ws_panel") return util::trim(part.substr(eq + 1));
  }
  return "";
}

bool authorizeWs(const Request &req) {
  std::string token = cookieOf(req);
  if (token.empty()) token = req.header("authorization");
  if (token.empty()) return false;
  auto rows = db().query("SELECT s.expires FROM sessions s WHERE s.token=?", {token});
  return !rows.empty() && rows[0].getInt("expires") > util::nowSec();
}

} // namespace

void handleTerminalWs(Conn &conn, const Request &req) {
  std::string key = req.header("sec-websocket-key");
  if (key.empty()) return;
  if (!authorizeWs(req)) {
    conn.writeAll("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    return;
  }
  unsigned short cols = 120, rows = 32;
  try {
    int c = std::stoi(req.queryParam("cols", "120"));
    int r = std::stoi(req.queryParam("rows", "32"));
    if (c >= 20 && c <= 500) cols = (unsigned short)c;
    if (r >= 5 && r <= 200) rows = (unsigned short)r;
  } catch (...) {
  }
  if (!wsHandshake(conn, key)) return;

  struct winsize ws{};
  ws.ws_row = rows;
  ws.ws_col = cols;
  int master = -1;
  pid_t pid = forkpty(&master, nullptr, nullptr, &ws);
  if (pid < 0) {
    wsSend(conn, "{\"t\":\"e\",\"d\":\"无法创建终端会话\"}");
    wsSend(conn, "", 8);
    return;
  }
  if (pid == 0) {
    setenv("TERM", "xterm-256color", 1);
    setenv("COLORTERM", "truecolor", 1);
    setenv("LANG", "C.UTF-8", 1);
    const char *shell = getenv("SHELL");
    if (!shell || !*shell) shell = "/bin/bash";
    execl(shell, shell, "-l", nullptr);
    execl("/bin/bash", "bash", "-l", nullptr);
    _exit(127);
  }
  int flags = fcntl(master, F_GETFL, 0);
  fcntl(master, F_SETFL, flags | O_NONBLOCK);
  int clientFlags = fcntl(conn.fd, F_GETFL, 0);
  fcntl(conn.fd, F_SETFL, clientFlags | O_NONBLOCK);

  auto sendOutput = [&](const char *data, size_t len) {
    Json j = Json::object();
    j["t"] = "o";
    j["d"] = util::base64(std::string(data, len));
    wsSend(conn, j.dump(), 1);
  };

  bool alive = true;
  while (alive) {
    struct pollfd fds[2];
    fds[0].fd = master;
    fds[0].events = POLLIN;
    fds[1].fd = conn.fd;
    fds[1].events = POLLIN;
    bool sslPending = conn.ssl && SSL_pending(conn.ssl) > 0;
    int pr = poll(fds, sslPending ? 1 : 2, 100);
    if (pr > 0 && (fds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
      char buf[8192];
      ssize_t n = ::read(master, buf, sizeof buf);
      if (n > 0) {
        sendOutput(buf, size_t(n));
      } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
        break;
      }
    }
    if ((pr > 0 && fds[1].fd >= 0 && (fds[1].revents & POLLIN)) || (pr > 0 && sslPending)) {
      std::string payload;
      int op = wsRecv(conn, payload);
      if (op == -1) break;
      if (op == -2) continue;
      if (op == 8) {
        wsSend(conn, "", 8);
        break;
      }
      if (op == 9) {
        wsSend(conn, payload, 10);
        continue;
      }
      if (op == 1) {
        Json msg = Json::parseOr(payload, Json::object());
        std::string t = msg.at("t").str();
        if (t == "i") {
          std::string d = msg.at("d").str();
          size_t off = 0;
          while (off < d.size()) {
            ssize_t n = ::write(master, d.data() + off, d.size() - off);
            if (n > 0) off += size_t(n);
            else if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
              struct pollfd pw{master, POLLOUT, 0};
              poll(&pw, 1, 200);
            } else {
              alive = false;
              break;
            }
          }
        } else if (t == "r") {
          struct winsize nw{};
          nw.ws_col = (unsigned short)std::clamp<int>(int(msg.at("c").asInt(120)), 20, 500);
          nw.ws_row = (unsigned short)std::clamp<int>(int(msg.at("r").asInt(32)), 5, 200);
          ioctl(master, TIOCSWINSZ, &nw);
          kill(pid, SIGWINCH);
        }
      }
    }
    int status = 0;
    pid_t w = waitpid(pid, &status, WNOHANG);
    if (w == pid) {
      // drain remaining pty output
      char buf[8192];
      ssize_t n;
      while ((n = ::read(master, buf, sizeof buf)) > 0) sendOutput(buf, size_t(n));
      break;
    }
  }
  ::close(master);
  kill(pid, SIGHUP);
  ::kill(pid, SIGKILL);
  waitpid(pid, nullptr, WNOHANG);
  wsSend(conn, "{\"t\":\"x\"}");
  wsSend(conn, "", 8);
}

void registerTerminalRoutes() {
  // WebSocket terminal is dispatched directly from the HTTP server upgrade hook.
}

} // namespace panel