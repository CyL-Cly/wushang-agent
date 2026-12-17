#include "agent.hpp"
#include "api.hpp"
#include "monitor.hpp"
#include "panel.hpp"
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;

namespace panel::web {
extern const unsigned char kIndexHtml[];
extern const unsigned long kIndexHtmlSize;
extern const unsigned char kAppJs[];
extern const unsigned long kAppJsSize;
extern const unsigned char kStyleCss[];
extern const unsigned long kStyleCssSize;
} // namespace panel::web

namespace panel {
namespace {

std::vector<std::string> g_argv;
std::string g_root;

std::string randomPassword() {
  static const char *alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  std::string raw = util::randomBytesString(16);
  std::string out;
  for (unsigned char c : raw) out.push_back(alphabet[c % 69]);
  return out;
}

void ensureAdmin() {
  auto cnt = db().query("SELECT COUNT(*) AS c FROM users");
  if (!cnt.empty() && cnt[0].getInt("c") > 0) return;
  std::string pw = randomPassword();
  static const char *digits = "0123456789abcdef";
  std::string salt = util::randomHex(16);
  std::string dk = util::pbkdf2(pw, salt, 120000, 32);
  std::string hex;
  for (unsigned char c : dk) {
    hex += digits[c >> 4];
    hex += digits[c & 15];
  }
  db().insert("INSERT INTO users(name,password,role,created) VALUES(?,?,?,?)",
              {"admin", "pbkdf2$120000$" + salt + "$" + hex, "admin", std::to_string(util::nowSec())});
  std::string info = "Wushang 服务器面板已初始化\n用户名：admin\n初始密码：" + pw +
                     "\n请登录后在「账号管理」中修改密码，并删除本文件。\n";
  util::writeFileAtomic(dataDir() + "/initial-password.txt", info, 0600);
  std::cout << info << std::flush;
}

Response serveStatic(const Request &req) {
  const unsigned char *data = nullptr;
  unsigned long size = 0;
  std::string type;
  if (req.path == "/" || req.path == "/index.html") {
    data = web::kIndexHtml;
    size = web::kIndexHtmlSize;
    type = "text/html; charset=utf-8";
  } else if (req.path == "/app.js") {
    data = web::kAppJs;
    size = web::kAppJsSize;
    type = "application/javascript; charset=utf-8";
  } else if (req.path == "/style.css") {
    data = web::kStyleCss;
    size = web::kStyleCssSize;
    type = "text/css; charset=utf-8";
  } else if (req.path == "/favicon.ico") {
    Response r;
    r.status = 204;
    r.content_type = "image/x-icon";
    return r;
  } else {
    return Response::error("not found", 404);
  }
  Response r;
  r.status = 200;
  r.content_type = type;
  r.body.assign(reinterpret_cast<const char *>(data), size_t(size));
  r.headers["X-Frame-Options"] = "DENY";
  r.headers["Referrer-Policy"] = "no-referrer";
  return r;
}

std::string cookieOf(const Request &req) {
  auto raw = req.header("cookie");
  for (auto &part : util::split(raw, ';')) {
    auto eq = part.find('=');
    if (eq == std::string::npos) continue;
    if (util::trim(part.substr(0, eq)) == "ws_panel") return util::trim(part.substr(eq + 1));
  }
  return "";
}

bool authGuard(Request &req, Response &resp) {
  std::string token = cookieOf(req);
  if (token.empty()) {
    auto a = req.header("authorization");
    if (util::startsWith(a, "Bearer ")) token = a.substr(7);
  }
  if (token.empty()) {
    resp = Response::error("未登录或会话已过期", 401);
    return false;
  }
  auto rows = db().query("SELECT s.user, s.expires, u.role FROM sessions s JOIN users u ON u.name=s.user WHERE s.token=?",
                         {token});
  if (rows.empty() || rows[0].getInt("expires") < util::nowSec()) {
    if (!rows.empty()) db().insert("DELETE FROM sessions WHERE token=?", {token});
    resp = Response::error("未登录或会话已过期", 401);
    return false;
  }
  if (req.method != "GET" && req.method != "HEAD") {
    if (util::lower(req.header("x-wushang")) != "1") {
      resp = Response::error("缺少防跨站请求头", 403);
      return false;
    }
    if (rows[0].get("role") == "readonly" && req.path != "/api/auth/password") {
      resp = Response::error("只读账号无法执行此操作", 403);
      return false;
    }
  }
  req.user = rows[0].get("user");
  req.session_token = token;
  return true;
}

Response dispatchHttp(Request &req) {
  if (!util::startsWith(req.path, "/api/")) return serveStatic(req);
  Response resp;
  bool matched = false;
  router().dispatch(req, resp, matched);
  if (!matched) return Response::error("接口不存在", 404);
  return resp;
}

std::string trimLogFile(const std::string &path, size_t maxBytes) {
  std::error_code ec;
  auto sz = fs::file_size(path, ec);
  if (ec || sz < maxBytes) return "";
  std::string tmp = path + ".old";
  fs::rename(path + ".1", tmp, ec);
  fs::rename(path, path + ".1", ec);
  fs::rename(tmp, path + ".2", ec);
  return "";
}

} // namespace

int run(int argc, char **argv) {
  umask(0022);
  g_argv.clear();
  g_argv.push_back("/proc/self/exe");
  g_argv.push_back("panel");
  std::string root = geteuid() == 0 ? "/www/server/panel" : "./wushang-panel-data";
  int portOverride = 0;
  std::string bindOverride;
  for (int i = 0; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--data-dir" && i + 1 < argc) root = argv[++i];
    else if (a == "--port" && i + 1 < argc) portOverride = std::atoi(argv[++i]);
    else if (a == "--bind" && i + 1 < argc) bindOverride = argv[++i];
    else if (a == "--reset-password") {
      std::string pw = i + 1 < argc ? argv[++i] : "";
      if (pw.size() < 6) {
        std::cerr << "用法：wushang-agent panel --reset-password <至少6位新密码> [--data-dir DIR]\n";
        return 2;
      }
      setPanelRoot(root);
      std::string err;
      if (!db().open(dataDir() + "/panel.db", err)) {
        std::cerr << "无法打开面板数据库：" << err << "\n";
        return 1;
      }
      initSchema();
      std::string salt = util::randomHex(16);
      std::string dk = util::pbkdf2(pw, salt, 120000, 32);
      static const char *digits = "0123456789abcdef";
      std::string hex;
      for (unsigned char c : dk) {
        hex += digits[c >> 4];
        hex += digits[c & 15];
      }
      db().insert("UPDATE users SET password=? WHERE name='admin'", {"pbkdf2$120000$" + salt + "$" + hex});
      db().exec("DELETE FROM sessions");
      std::cout << "admin 密码已重置\n";
      return 0;
    } else {
      g_argv.push_back(a);
    }
  }
  g_root = root;
  setPanelRoot(root);
  for (auto &d : {root, dataDir(), logsDir(), certsDir(), trashDir(), backupDir(), composeDir()}) util::mkdirp(d);
  std::string err;
  if (!db().open(dataDir() + "/panel.db", err)) {
    std::cerr << "无法打开面板数据库：" << err << "\n";
    return 1;
  }
  db().exec("PRAGMA journal_mode=WAL;");
  initSchema();
  ensureAdmin();
  if (getSetting("installed_at").empty()) setSetting("installed_at", std::to_string(util::nowSec()));
  startMonitorThread();

  registerCoreRoutes();
  registerSiteRoutes();
  registerFileRoutes();
  registerSoftwareRoutes();
  registerDockerRoutes();
  registerSecurityRoutes();
  registerTerminalRoutes();
  registerDnsRoutes();
  router().setGuard(authGuard);

  HttpServer server;
  server.setHandler(dispatchHttp);
  server.setWsHandler([](Conn &conn, const Request &req) {
    if (req.path == "/ws/terminal") handleTerminalWs(conn, req);
  });

  auto startServer = [&]() -> bool {
    std::string bind = bindOverride.empty() ? getSetting("panel_bind", "0.0.0.0") : bindOverride;
    int port = portOverride ? portOverride : std::atoi(getSetting("panel_port", "8888").c_str());
    if (port < 1 || port > 65535) port = 8888;
    std::string cert = dataDir() + "/panel-cert.pem", key = dataDir() + "/panel-key.pem";
    bool tls = false;
    if (fs::exists(cert) && fs::exists(key) && fs::file_size(cert) > 0 && fs::file_size(key) > 0) tls = true;
    std::string serr;
    if (!server.start(bind, port, tls ? cert : "", tls ? key : "", serr)) {
      std::cerr << "面板监听失败 " << bind << ":" << port << " - " << serr << "\n";
      return false;
    }
    std::cout << "Wushang 服务器面板已启动: " << (tls ? "https" : "http") << "://" << bind << ":" << port
              << "  数据目录: " << root << "\n"
              << std::flush;
    return true;
  };
  if (!startServer()) return 1;

  while (!agent::stopping) {
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    if (restartRequested().exchange(false)) {
      server.stop();
      std::vector<char *> args;
      for (auto &s : g_argv) args.push_back(const_cast<char *>(s.c_str()));
      args.push_back(nullptr);
      execv("/proc/self/exe", args.data());
      std::cerr << "重启面板失败，请手动重启服务\n";
      return 1;
    }
    if (rebindRequested().exchange(false)) {
      server.stop();
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
      if (!startServer()) {
        // retry a few times
        for (int i = 0; i < 10 && !agent::stopping; ++i) {
          std::this_thread::sleep_for(std::chrono::milliseconds(500));
          if (startServer()) break;
        }
      }
    }
  }
  server.stop();
  return 0;
}

} // namespace panel