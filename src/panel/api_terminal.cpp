#include "api.hpp"
#include "audit.hpp"
#include "auth.hpp"
#include <algorithm>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

namespace panel {

void handleTerminalWs(Conn &conn, const Request &req) {
  std::string key = req.header("sec-websocket-key");
  if (key.empty()) return;
  // The caller already validated the secure entry and the admin session; this is
  // a second, explicit check so the terminal can never be reached by another path.
  if (req.role != "admin" || req.user.empty()) {
    conn.writeAll("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    return;
  }
  auditLog("terminal.open", req.user, "ok", "ip=" + req.remote_ip, &req);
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

  int childPidFd = -1;
#if defined(SYS_pidfd_open)
  childPidFd = int(::syscall(SYS_pidfd_open, pid, 0));
#endif

  // The terminal keeps the privileges it was opened with, so it registers the
  // session that authorized it: revoking that session wakes this loop through
  // the eventfd, and the loop re-checks the session in the database on its own
  // so expiry, revocation and demotion all end the stream within seconds.
  auto live = auth::registerLiveSession(req.session_token, req.user);
  struct LiveSessionGuard {
    std::shared_ptr<auth::LiveSession> live;
    ~LiveSessionGuard() { auth::unregisterLiveSession(live); }
  } liveGuard{live};
  const int64_t revalidateEveryMs = 5000;
  int64_t lastRevalidateMs = util::nowMs();

  bool alive = true;
  while (alive) {
    struct pollfd fds[4];
    nfds_t nfds = 0;
    fds[nfds].fd = master;
    fds[nfds].events = POLLIN;
    int masterIdx = int(nfds++);
    bool sslPending = conn.ssl && SSL_pending(conn.ssl) > 0;
    int clientIdx = -1;
    if (!sslPending) {
      fds[nfds].fd = conn.fd;
      fds[nfds].events = POLLIN;
      clientIdx = int(nfds++);
    }
    int pidIdx = -1;
    if (childPidFd >= 0) {
      fds[nfds].fd = childPidFd;
      fds[nfds].events = POLLIN;
      pidIdx = int(nfds++);
    }
    int wakeIdx = -1;
    if (live && live->wakeFd >= 0) {
      fds[nfds].fd = live->wakeFd;
      fds[nfds].events = POLLIN;
      wakeIdx = int(nfds++);
    }
    // Bound the wait so the session is re-checked even on a quiet terminal.
    int timeoutMs = 1000;
    if (sslPending) timeoutMs = 0;
    int pr = poll(fds, nfds, timeoutMs);
    if (wakeIdx >= 0 && pr > 0 && (fds[wakeIdx].revents & POLLIN)) break; // session revoked
    if (live && live->revoked && live->revoked->load()) break;
    int64_t nowMs = util::nowMs();
    if (nowMs - lastRevalidateMs >= revalidateEveryMs) {
      lastRevalidateMs = nowMs;
      std::string role;
      if (!auth::revalidateSession(req.session_token, req.user, role) || role != "admin") break;
      // An open terminal is an active session: keep it from idling out.
      auth::touchSession(req.session_token);
    }
    if (pr > 0 && (fds[masterIdx].revents & (POLLIN | POLLHUP | POLLERR))) {
      char buf[8192];
      ssize_t n = ::read(master, buf, sizeof buf);
      if (n > 0) {
        sendOutput(buf, size_t(n));
      } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
        break;
      }
    }
    if ((clientIdx >= 0 && pr > 0 && (fds[clientIdx].revents & POLLIN)) || sslPending) {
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
    if (childPidFd < 0 || (pidIdx >= 0 && pr > 0 && (fds[pidIdx].revents & (POLLIN | POLLHUP | POLLERR)))) {
      int status = 0;
      pid_t w = waitpid(pid, &status, WNOHANG);
      if (w == pid) {
        char buf[8192];
        ssize_t n;
        while ((n = ::read(master, buf, sizeof buf)) > 0) sendOutput(buf, size_t(n));
        break;
      }
    }
  }
  if (childPidFd >= 0) ::close(childPidFd);
  ::close(master);
  kill(pid, SIGHUP);
  ::kill(pid, SIGKILL);
  // Reap the child synchronously: with WNOHANG a freshly SIGKILLed child may
  // not have exited yet and would stay behind as a zombie.
  while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {
  }
  auditLog("terminal.close", req.user, "ok", "ip=" + req.remote_ip, &req);
  wsSend(conn, "{\"t\":\"x\"}");
  wsSend(conn, "", 8);
}

void registerTerminalRoutes() {
  // WebSocket terminal is dispatched directly from the HTTP server upgrade hook.
}

} // namespace panel