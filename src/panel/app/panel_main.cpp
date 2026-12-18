#include "agent.hpp"
#include "api.hpp"
#include "audit.hpp"
#include "auth.hpp"
#include "bootstrap.hpp"
#include "cli.hpp"
#include "monitor.hpp"
#include "panel.hpp"
#include "selfcert.hpp"
#include "setup.hpp"
#include "store.hpp"
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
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

constexpr const char *kUsage =
    "用法：\n"
    "  wushang-agent                     启动面板（默认）\n"
    "  wushang-agent --port 8888         指定监听端口\n"
    "  wushang-agent --bind 0.0.0.0      指定监听地址\n"
    "  wushang-agent --data-dir DIR      指定数据目录\n"
    "  wushang-agent health              检查面板 HTTP 服务\n"
    "  wushang-agent info                查看面板地址和账号\n"
    "  wushang-agent reset-password      交互式重置管理员密码\n"
    "  wushang-agent reset-entry         重新生成安全入口\n"
    "  wushang-agent reset-network       恢复网络访问配置\n"
    "  wushang-agent doctor              检查安装环境及运行状态\n"
    "  wushang-agent setup               原有监控配置菜单\n"
    "  wushang-agent version             查看版本\n"
    "  wushang-agent check-update        检查更新\n"
    "  wushang-agent run CONFIG          仅以监控 Agent 模式运行\n";

// Deliberately featureless: a scanner that guesses the wrong entry learns nothing
// about what is listening.
Response genericNotFound() {
  Response r;
  r.status = 404;
  r.content_type = "text/html";
  r.body = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
           "</body>\r\n</html>\r\n";
  return r;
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
    return genericNotFound();
  }
  Response r;
  r.status = 200;
  r.content_type = type;
  r.body.assign(reinterpret_cast<const char *>(data), size_t(size));
  r.headers["X-Frame-Options"] = "DENY";
  r.headers["Referrer-Policy"] = "no-referrer";
  r.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'";
  return r;
}

Response dispatchHttp(Request &req) {
  Response netResp;
  if (!auth::networkGuard(req, netResp)) return netResp;
  std::string stripped;
  if (!auth::matchEntry(req.path, stripped)) return genericNotFound();
  if (stripped == "/" && !req.path.empty() && req.path.back() != '/') {
    Response r;
    r.status = 302;
    r.headers["Location"] = req.path + "/";
    r.headers["Cache-Control"] = "no-store";
    r.headers["Referrer-Policy"] = "no-referrer";
    return r;
  }
  req.path = stripped;
  try {
    if (!util::startsWith(req.path, "/api/")) return serveStatic(req);
    Response resp;
    bool matched = false;
    router().dispatch(req, resp, matched);
    if (!matched) return genericNotFound();
    return resp;
  } catch (const ApiError &e) {
    return Response::error(e.what(), e.status);
  } catch (const std::exception &e) {
    return Response::error(std::string("内部错误：") + e.what(), 500);
  }
}

void rejectWs(Conn &conn, int status, const char *text) {
  std::string out = "HTTP/1.1 " + std::to_string(status) + " " + text + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
  conn.writeAll(out);
}

void handleWs(Conn &conn, const Request &req) {
  Request r = req;
  Response denied;
  std::string stripped;
  if (!auth::networkGuard(r, denied) || !auth::matchEntry(req.path, stripped)) {
    rejectWs(conn, 404, "Not Found");
    return;
  }
  const std::string origin = util::lower(r.header("origin"));
  const std::string host = util::lower(r.header("host"));
  if (!origin.empty() && (host.empty() || (origin != "https://" + host &&
      !(getSetting("panel_https", "1") == "0" && origin == "http://" + host)))) {
    rejectWs(conn, 403, "Forbidden");
    return;
  }
  r.path = stripped;
  auto s = auth::sessionFromRequest(r);
  if (!s.ok) {
    rejectWs(conn, 401, "Unauthorized");
    return;
  }
  if (s.role != "admin") {
    rejectWs(conn, 403, "Forbidden");
    return;
  }
  r.user = s.user;
  r.role = s.role;
  r.session_token = s.token;
  if (stripped == "/ws/terminal") {
    handleTerminalWs(conn, r);
    return;
  }
  rejectWs(conn, 404, "Not Found");
}

// Monitoring agent compatibility: keep the legacy uplink alive when this host was
// already paired with a monitoring server.
void startLegacyMonitorAgent() {
  std::string cfg = "/etc/wushang/config.toml";
  std::error_code ec;
  if (!fs::exists(cfg, ec)) return;
  try {
    auto servers = agent::setup::configure(cfg);
    if (servers.empty()) return;
    for (const auto &s : servers)
      if (s.credential.size() != 64) return; // not paired yet
    std::thread([servers]() { agent::run(servers); }).detach();
  } catch (const std::exception &e) {
    std::cerr << "监控 Agent 未启动：" << e.what() << "\n";
  }
}

struct Options {
  std::string root, bind;
  int port = 0;
  std::string command;
  bool help = false;
};

Options parseOptions(int argc, char **argv) {
  Options o;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--data-dir" && i + 1 < argc) o.root = argv[++i];
    else if (a == "--port" && i + 1 < argc) o.port = std::atoi(argv[++i]);
    else if (a == "--bind" && i + 1 < argc) o.bind = argv[++i];
    else if (a == "--help" || a == "-h") o.help = true;
    else if (!a.empty() && a[0] != '-' && o.command.empty()) o.command = a;
  }
  return o;
}

} // namespace

int runPanel(int argc, char **argv) {
  Options opt = parseOptions(argc, argv);
  if (opt.help) {
    std::cout << kUsage;
    return 0;
  }
  if (!opt.command.empty()) {
    static const char *commands[] = {"info", "health", "reset-password", "reset-entry", "reset-network", "doctor"};
    bool known = false;
    for (auto *c : commands)
      if (opt.command == c) known = true;
    if (!known) {
      std::cerr << "未知命令：" << opt.command << "\n\n" << kUsage;
      return 2;
    }
    return runCli(opt.command, opt.root);
  }

  umask(0077);
  g_argv.clear();
  g_argv.push_back("/proc/self/exe");
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if ((a == "--port" || a == "--bind" || a == "--data-dir") && i + 1 < argc) {
      g_argv.push_back(a);
      g_argv.push_back(argv[++i]);
    } else {
      g_argv.push_back(a);
    }
  }

  std::string root = opt.root.empty() ? defaultRoot() : opt.root;
  std::string err;
  if (!openPanelStorage(root, err)) {
    std::cerr << "面板启动失败：" << err << "\n";
    return 1;
  }
  PanelInfo info = preparePanel(opt.bind, opt.port);
  if (std::getenv("WUSHANG_SYSTEM_SERVICE") == nullptr) printPanelInfo(info);
  if (!info.initialPassword.empty())
    util::writeFileAtomic(dataDir() + "/initial-password.txt",
                          "用户名：admin\n初始密码：" + info.initialPassword + "\n登录后请立即修改密码并删除本文件。\n",
                          0600);
  if (!ensurePanelTls(err)) {
    std::cerr << "面板证书准备失败：" << err << "\n";
    return 1;
  }

  // Website directories and generated assets must be readable by the web worker.
  umask(0022);
  startMonitorThread();
  startLegacyMonitorAgent();

  registerCoreRoutes();
  auth::registerAuthRoutes();
  registerSiteRoutes();
  registerFileRoutes();
  registerSoftwareRoutes();
  registerDockerRoutes();
  registerSecurityRoutes();
  registerTerminalRoutes();
  registerDnsRoutes();
  router().setGuard(auth::guard);

  HttpServer server;
  server.setHandler(dispatchHttp);
  server.setWsHandler(handleWs);

  auto startServer = [&]() -> bool {
    std::string bind = opt.bind.empty() ? getSetting("panel_bind", "0.0.0.0") : opt.bind;
    int port = opt.port ? opt.port : std::atoi(getSetting("panel_port", "8888").c_str());
    if (port < 1 || port > 65535) port = 8888;
    bool tls = getSetting("panel_https", "1") != "0";
    std::string cert = panelCertFile(), key = panelKeyFile();
    if (tls && (!util::exists(cert) || !util::exists(key))) {
      std::cerr << "HTTPS 证书或私钥缺失，拒绝降级为明文监听\n";
      return false;
    }
    std::string serr;
    if (!server.start(bind, port, tls ? cert : "", tls ? key : "", serr)) {
      // Retry on the dual-stack wildcard when IPv6 was requested but unavailable.
      if (bind == "::") {
        if (server.start("0.0.0.0", port, tls ? cert : "", tls ? key : "", serr)) {
          std::cerr << "IPv6 不可用，已回退到 0.0.0.0\n";
          return true;
        }
      }
      std::cerr << "面板监听失败 " << bind << ":" << port << " - " << serr << "\n";
      return false;
    }
    if (std::getenv("WUSHANG_SYSTEM_SERVICE") == nullptr)
      std::cout << "面板已启动：" << panelUrl(bind, port, tls) << "\n" << std::flush;
    else
      std::cout << "面板已启动\n" << std::flush;
    return true;
  };
  if (!startServer()) return 1;

  // Only now, with the panel actually listening: re-queue resumable work, mark
  // everything else that was in flight as interrupted, release certificates
  // whose issuance was cut short and start the background schedulers. A
  // process that fails to bind must not spawn work it will abandon.
  recoverTasks();
  resetInterruptedCerts();
  startDnsSchedulers();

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
