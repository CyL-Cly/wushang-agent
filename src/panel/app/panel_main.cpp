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
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <poll.h>
#include <string_view>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <zlib.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif

namespace fs = std::filesystem;

namespace panel {
namespace {

std::vector<std::string> g_argv;
std::atomic<int> g_mainWakeFd{-1};

void wakeMainFd() noexcept {
  int fd = g_mainWakeFd.load(std::memory_order_relaxed);
  if (fd >= 0) {
    uint64_t one = 1;
    (void)!::write(fd, &one, sizeof one);
  }
}

constexpr const char *kUsage =
    "用法：\n"
    "  wushang-agent                     启动面板（默认）\n"
    "  wushang-agent --port PORT       指定监听端口（首次启动默认随机端口）\n"
    "  wushang-agent --bind ADDR         指定监听地址（显式指定后不再自动启用 IPv6）\n"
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

// Rare fallback: only called when an asset was pre-compressed at build time AND
// the client does not send Accept-Encoding: gzip. Result is never cached on heap.
bool gzipDecompress(const unsigned char *in, size_t inLen, size_t expectedOut, std::string &out) {
  z_stream zs{};
  if (inflateInit2(&zs, 15 + 16) != Z_OK) return false;
  zs.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(in));
  zs.avail_in = uInt(inLen);
  out.resize(expectedOut > 0 ? expectedOut : inLen * 3 + 256);
  int rc = Z_OK;
  while (rc == Z_OK) {
    if (zs.total_out >= out.size()) out.resize(out.size() * 2 + 256);
    zs.next_out = reinterpret_cast<Bytef *>(&out[zs.total_out]);
    zs.avail_out = uInt(out.size() - zs.total_out);
    rc = inflate(&zs, Z_NO_FLUSH);
  }
  size_t total = size_t(zs.total_out);
  inflateEnd(&zs);
  if (rc != Z_STREAM_END) {
    out.clear();
    return false;
  }
  out.resize(total);
  return true;
}

const panel::web::WebAsset *findAsset(const std::string &path) {
  static std::once_flag once;
  static std::unordered_map<std::string_view, const panel::web::WebAsset *> index;
  std::call_once(once, [] {
    index.reserve(size_t(panel::web::kAssetCount) * 2);
    for (int i = 0; i < panel::web::kAssetCount; ++i) {
      index.emplace(std::string_view(panel::web::kAssets[i].path), &panel::web::kAssets[i]);
    }
  });
  auto it = index.find(std::string_view(path));
  return it == index.end() ? nullptr : it->second;
}

constexpr const char *kStaticCsp =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "font-src 'self' data:; connect-src 'self' ws: wss:; worker-src 'self' blob:; object-src 'none'; "
    "base-uri 'self'; frame-ancestors 'none'";

Response serveStatic(const Request &req) {
  std::string path = req.path == "/" ? "/index.html" : req.path;
  if (path.find("..") != std::string::npos || path.find('\\') != std::string::npos || path.find('%') != std::string::npos)
    return genericNotFound();
  const panel::web::WebAsset *asset = findAsset(path);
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
  // Vite 产物文件名带内容哈希：/assets/* 可长期强缓存，入口页每次协商以便升级后立即生效。
  r.headers["Cache-Control"] = util::startsWith(path, "/assets/") ? "public, max-age=31536000, immutable" : "no-cache";
  r.headers["X-Content-Type-Options"] = "nosniff";
  r.headers["X-Frame-Options"] = "DENY";
  r.headers["Referrer-Policy"] = "no-referrer";
  r.headers["Content-Security-Policy"] = kStaticCsp;
  r.headers["Vary"] = "Accept-Encoding";
  if (asset->precompressed) {
    std::string ae = util::lower(req.header("accept-encoding"));
    if (ae.find("gzip") != std::string::npos) {
      r.static_data = reinterpret_cast<const char *>(asset->data);
      r.static_size = size_t(asset->size);
      r.headers["Content-Encoding"] = "gzip";
    } else if (!gzipDecompress(asset->data, size_t(asset->size), size_t(asset->raw_size), r.body)) {
      return Response::error("静态资源解压失败", 500);
    }
  } else {
    r.static_data = reinterpret_cast<const char *>(asset->data);
    r.static_size = size_t(asset->size);
  }
  return r;
}

bool checkUploadStream(Request &req, Response &rejectResp, std::string &tmpDir) {
  if (req.method != "POST") return false;
  std::string stripped;
  if (!auth::matchEntry(req.path, stripped) || stripped != "/api/files/upload") return false;
  if (maintenanceMode().load()) {
    rejectResp = Response::error("面板正在恢复备份，请稍后重试", 503);
    return false;
  }
  Response netResp;
  if (!auth::networkGuard(req, netResp)) {
    rejectResp = std::move(netResp);
    return false;
  }
  if (util::lower(req.header("x-wushang")) != "1") {
    rejectResp = Response::error("缺少防跨站请求头", 403);
    return false;
  }
  auto s = auth::sessionFromRequest(req);
  if (!s.ok) {
    rejectResp = Response::error("未登录或会话已过期", 401);
    return false;
  }
  if (s.role != "admin") {
    rejectResp = Response::error("只读账号无权访问该资源", 403);
    return false;
  }
  tmpDir = dataDir() + "/upload-tmp";
  return true;
}

Response dispatchHttp(Request &req) {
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

// Owns the optional legacy monitoring agent thread. agent::run() joins its own
// worker jthreads on return, so joining thread_ before process exit guarantees
// no legacy lws/sqlite threads touch static destructors after runPanel returns.
class LegacyMonitor {
public:
  void start() {
    const std::string cfg = "/etc/wushang/config.toml";
    std::error_code ec;
    if (!fs::exists(cfg, ec) || thread_.joinable()) return;
    try {
      auto servers = agent::setup::configure(cfg);
      if (servers.empty()) return;
      for (const auto &s : servers)
        if (s.credential.size() != 64) return;
      thread_ = std::thread([servers = std::move(servers)]() mutable {
        try {
          agent::run(servers);
        } catch (const std::exception &e) {
          std::cerr << "监控 Agent 异常退出：" << e.what() << "\n";
        } catch (...) {
          std::cerr << "监控 Agent 异常退出\n";
        }
      });
    } catch (const std::exception &e) {
      std::cerr << "监控 Agent 未启动：" << e.what() << "\n";
    }
  }

  void stop() noexcept {
    if (!thread_.joinable()) return;
    agent::stopping.store(true);
    thread_.join();
  }

  ~LegacyMonitor() { stop(); }

private:
  std::thread thread_;
};

void cleanupStaleUploads() {
  std::error_code ec;
  std::string dir = dataDir() + "/upload-tmp";
  if (!fs::is_directory(dir, ec)) return;
  for (auto &e : fs::directory_iterator(dir, ec)) {
    fs::remove(e.path(), ec);
  }
}

// Unified, idempotent teardown for every runPanel exit path (bind failure,
// signal stop, exec failure and exception unwinding via destructor).
struct PanelRuntimeGuard {
  HttpServer &server;
  LegacyMonitor &legacy;
  int &wakeFd;
  bool stopped = false;

  void stop() noexcept {
    if (stopped) return;
    stopped = true;
    agent::stopping.store(true);
    server.requestStop();
    legacy.stop();
    stopDnsSchedulers();
    stopTaskThreads();
    stopMonitorThread();
    server.stop();
    db().close();
    setMainWakeFn({});
    g_mainWakeFd.store(-1, std::memory_order_relaxed);
    if (wakeFd >= 0) {
      ::close(wakeFd);
      wakeFd = -1;
    }
  }

  ~PanelRuntimeGuard() { stop(); }
};

struct Options {
  std::string root, bind;
  int port = 0;
  std::string command;
  std::string error;
  bool help = false;
};

Options parseOptions(int argc, char **argv) {
  Options o;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--data-dir" || a == "--port" || a == "--bind") {
      if (i + 1 < argc) {
        if (a == "--data-dir") o.root = argv[++i];
        else if (a == "--port") o.port = std::atoi(argv[++i]);
        else o.bind = argv[++i];
      } else if (o.error.empty()) {
        o.error = "Option requires an argument: " + a;
      }
    } else if (a == "--help" || a == "-h") {
      o.help = true;
    } else if (!a.empty() && a[0] == '-') {
      if (o.error.empty()) o.error = "Unknown option: " + a;
    } else if (o.command.empty()) {
      o.command = a;
    }
  }
  return o;
}

} // namespace

int runPanel(int argc, char **argv) {
#ifdef __GLIBC__
  mallopt(M_ARENA_MAX, 2);
  mallopt(M_TRIM_THRESHOLD, 128 * 1024);
  mallopt(M_MMAP_THRESHOLD, 128 * 1024);
#endif

  Options opt = parseOptions(argc, argv);
  if (!opt.error.empty()) {
    std::cerr << opt.error << "\n";
    return 2;
  }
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
  cleanupStaleUploads();
  cleanupStaleUpgradeArchives();
  PanelInfo info = preparePanel(opt.bind, opt.port);
  if (std::getenv("WUSHANG_SYSTEM_SERVICE") == nullptr) printPanelInfo(info);
  if (!info.initialPassword.empty())
    util::writeFileAtomic(dataDir() + "/initial-password.txt",
                          "用户名：" + info.username + "\n初始密码：" + info.initialPassword + "\n登录后请立即修改密码并删除本文件。\n",
                          0600);
  if (!ensurePanelTls(err)) {
    std::cerr << "面板证书准备失败：" << err << "\n";
    return 1;
  }

  int wakeFd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  HttpServer server;
  LegacyMonitor legacyMonitor;
  PanelRuntimeGuard guard{server, legacyMonitor, wakeFd};
  g_mainWakeFd.store(wakeFd, std::memory_order_relaxed);
  setMainWakeFn([] { wakeMainFd(); });
  server.setHandler(dispatchHttp);
  server.setWsHandler(handleWs);
  server.setStreamCheck(checkUploadStream);

  // Website directories and generated assets must be readable by the web worker.
  umask(0022);
  startMonitorThread();
  legacyMonitor.start();

  registerCoreRoutes();
  auth::registerAuthRoutes();
  registerSiteRoutes();
  registerFileRoutes();
  registerSoftwareRoutes();
  registerWebServerRoutes();
  registerFrpsRoutes();
  registerDockerRoutes();
  registerSecurityRoutes();
  registerTerminalRoutes();
  registerDnsRoutes();
  router().setGuard(auth::guard);

  auto startServer = [&]() -> bool {
    // 默认监听所有地址；开启 IPv6（默认）时使用双栈 "::"，同时服务 IPv4 与 IPv6。
    std::string bind = effectivePanelBind(opt.bind);
    int port = (opt.port >= 1 && opt.port <= 65535) ? opt.port : ensurePanelPort(bind);
    bool tls = getSetting("panel_https", "1") != "0";
    if (!tls) {
      if (bind != "::1" && bind != "127.0.0.1") bind = "127.0.0.1";
      std::cerr << "警告：明文 HTTP 仅监听本机回环地址，请使用 HTTPS 访问面板\n";
    }
    std::string cert = panelCertFile(), key = panelKeyFile();
    if (tls && (!util::exists(cert) || !util::exists(key))) {
      std::cerr << "HTTPS 证书或私钥缺失，拒绝降级为明文监听\n";
      return false;
    }
    std::string serr;
    if (!server.start(bind, port, tls ? cert : "", tls ? key : "", serr)) {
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
  if (!startServer()) {
    guard.stop();
    return 1;
  }

  recoverTasks();
  resetInterruptedCerts();
  startDnsSchedulers();

  while (!agent::stopping.load()) {
    if (wakeFd >= 0) {
      struct pollfd p{wakeFd, POLLIN, 0};
      ::poll(&p, 1, 2000);
      uint64_t val = 0;
      while (::read(wakeFd, &val, sizeof val) > 0) {}
    } else {
      std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    if (agent::stopping.load()) break;
    // Once update.sh exits (success or rollback) it releases the update lock;
    // clean the snapshot promptly without touching an active rollback.
    cleanupStaleUpgradeArchives();
    if (restartRequested().exchange(false)) {
      guard.stop();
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
        for (int i = 0; i < 10 && !agent::stopping.load(); ++i) {
          std::this_thread::sleep_for(std::chrono::milliseconds(500));
          if (startServer()) break;
        }
      }
    }
  }
  guard.stop();
  return 0;
}

} // namespace panel
