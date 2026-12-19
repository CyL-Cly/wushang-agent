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
#include "web_assets.hpp"
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <zlib.h>

namespace fs = std::filesystem;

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

bool gzipCompress(const std::string &in, std::string &out) {
  z_stream zs{};
  if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) return false;
  zs.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(in.data()));
  zs.avail_in = uInt(in.size());
  out.resize(in.size() / 2 + 256);
  int rc = Z_OK;
  while (rc == Z_OK) {
    if (zs.total_out >= out.size()) out.resize(out.size() * 2);
    zs.next_out = reinterpret_cast<Bytef *>(&out[zs.total_out]);
    zs.avail_out = uInt(out.size() - zs.total_out);
    rc = deflate(&zs, Z_FINISH);
  }
  size_t total = size_t(zs.total_out);
  deflateEnd(&zs);
  if (rc != Z_STREAM_END) return false;
  out.resize(total);
  return true;
}

std::mutex g_gzMu;
std::unordered_map<const unsigned char *, std::string> g_gzCache;

// Returns the gzip-compressed body of an embedded text asset (cached after the
// first request), or nullptr when compression is not worthwhile.
const std::string *gzippedAsset(const panel::web::WebAsset &asset, const std::string &raw) {
  std::lock_guard<std::mutex> lock(g_gzMu);
  auto it = g_gzCache.find(asset.data);
  if (it != g_gzCache.end()) return &it->second;
  std::string packed;
  if (!gzipCompress(raw, packed) || packed.size() >= raw.size()) return nullptr;
  auto ins = g_gzCache.emplace(asset.data, std::move(packed));
  return &ins.first->second;
}

constexpr const char *kStaticCsp =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "font-src 'self' data:; connect-src 'self' ws: wss:; worker-src 'self' blob:; object-src 'none'; "
    "base-uri 'self'; frame-ancestors 'none'";

Response serveStatic(const Request &req) {
  std::string path = req.path == "/" ? "/index.html" : req.path;
  if (path.find("..") != std::string::npos || path.find('\\') != std::string::npos || path.find('%') != std::string::npos)
    return genericNotFound();
  const panel::web::WebAsset *asset = nullptr;
  for (int i = 0; i < panel::web::kAssetCount; i++) {
    if (path == panel::web::kAssets[i].path) {
      asset = &panel::web::kAssets[i];
      break;
    }
  }
  if (!asset) {
    if (path == "/favicon.ico") {
      Response r;
      r.status = 204;
      r.content_type = "image/x-icon";
      r.headers["Cache-Control"] = "public, max-age=86400";
      return r;
    }
    return genericNotFound();
  }
  Response r;
  r.status = 200;
  r.content_type = asset->content_type;
  r.body.assign(reinterpret_cast<const char *>(asset->data), size_t(asset->size));
  // Vite 产物文件名带内容哈希：/assets/* 可长期强缓存，入口页每次协商以便升级后立即生效。
  r.headers["Cache-Control"] = util::startsWith(path, "/assets/") ? "public, max-age=31536000, immutable" : "no-cache";
  r.headers["X-Content-Type-Options"] = "nosniff";
  r.headers["X-Frame-Options"] = "DENY";
  r.headers["Referrer-Policy"] = "no-referrer";
  r.headers["Content-Security-Policy"] = kStaticCsp;
  r.headers["Vary"] = "Accept-Encoding";
  std::string ae = util::lower(req.header("accept-encoding"));
  if (asset->compressible && asset->size > 512 && ae.find("gzip") != std::string::npos) {
    if (const std::string *gz = gzippedAsset(*asset, r.body)) {
      r.body = *gz;
      r.headers["Content-Encoding"] = "gzip";
    }
  }
  return r;
}

Response dispatchHttp(Request &req) {
  // Checked before anything reads a setting: while a backup is being restored
  // the database connection is closed and must not be touched.
  if (maintenanceMode().load()) return Response::error("面板正在恢复备份，请稍后重试", 503);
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
  if (maintenanceMode().load()) {
    rejectWs(conn, 503, "Service Unavailable");
    return;
  }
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
  registerWebServerRoutes();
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
