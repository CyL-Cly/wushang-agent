#include "api.hpp"
#include "core/audit.hpp"
#include "frps/client.hpp"
#include "frps/links.hpp"
#include "frps/manager.hpp"
#include "monitor.hpp"
#include "sites/model.hpp"
#include "sites/proxy.hpp"
#include "sites/render.hpp"
#include "sites/settings.hpp"
#include "sites/web.hpp"
#include "tasks/tasks.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <chrono>
#include <cstdint>
#include <exception>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <utility>

namespace panel {
namespace {

using frps::FrpsPaths;

// Serialize task submission, service actions and the entire save/restart/rollback sequence.
// Readers hold a shared lock until their loopback requests have finished.
std::shared_mutex frpsOpMutex;
constexpr auto kAdminFp = "frps_running_admin_fp";
constexpr auto kInitialPending = "frps_initial_config_pending";
constexpr auto kTaskBusy = "frps 已有安装、更新或卸载任务正在执行，请稍后重试";

bool frpsTaskActive() {
  for (const auto &task : listTasks()) {
    TaskState state;
    if (task.at("lock_key").str() == "software:frps" && taskStateFromName(task.at("state").str(), state) &&
        taskStateActive(state))
      return true;
  }
  return false;
}

std::unique_lock<std::shared_mutex> beginFrpsOperation() {
  std::unique_lock lock(frpsOpMutex);
  check(!frpsTaskActive(), kTaskBusy, 409);
  return lock;
}

std::string adminFingerprint(const frps::FrpsConfig &cfg) {
  if (!cfg.webServerConfigured)
    return "disabled";
  return cfg.webServerAddr + ":" + std::to_string(cfg.webServerPort) + ":" + cfg.webServerUser + ":" +
         util::sha256Hex(cfg.webServerPass);
}

std::string &runningAdminFp() {
  static std::string fp = getSetting(kAdminFp);
  return fp;
}

void recordRunningAdmin(const std::string &fp) {
  runningAdminFp() = fp;
  setSetting(kAdminFp, fp);
}

std::string savedAdminFp(const FrpsPaths &paths) {
  frps::FrpsConfig cfg;
  std::string raw, err;
  // Fail closed if a configuration applied outside the editor cannot be parsed.
  return frps::readConfig(paths, cfg, raw, err) ? adminFingerprint(cfg) : "unknown";
}

Json requestBody(const Request &req) {
  Json body;
  try {
    body = req.json();
  } catch (const std::runtime_error &) {
    fail("请求体不是有效的 JSON");
  }
  check(body.isObject(), "请提供 JSON 对象");
  return body;
}

std::string textField(const Json &body, const char *key, const std::string &fallback = "") {
  if (!body.contains(key))
    return fallback;
  const auto &value = body.at(key);
  check(value.isString(), std::string(key) + " 必须是字符串");
  return util::trim(value.asString());
}

bool flag(const Json &body, const char *key, bool fallback = false) {
  if (!body.contains(key))
    return fallback;
  check(body.at(key).isBool(), std::string(key) + " 必须是布尔值");
  return body.at(key).asBool();
}

int numberField(const Json &body, const char *key, int fallback, int min, int max) {
  if (!body.contains(key))
    return fallback;
  const auto &value = body.at(key);
  check(value.isInt() && value.asInt() >= min && value.asInt() <= max,
        std::string(key) + " 必须是 " + std::to_string(min) + " 至 " + std::to_string(max) + " 的整数");
  return static_cast<int>(value.asInt());
}

int64_t positiveId(const Json &body, const char *key) {
  const auto &value = body.at(key);
  check(value.isInt() && value.asInt() > 0, std::string(key) + " 无效");
  return value.asInt();
}

void applyPorts(frps::FrpsConfig &cfg, const Json &fields) {
  cfg.bindPort = numberField(fields, "bind_port", cfg.bindPort, 1, 65535);
  cfg.vhostHTTPPort = numberField(fields, "vhost_http_port", cfg.vhostHTTPPort, 0, 65535);
  cfg.vhostHTTPSPort = numberField(fields, "vhost_https_port", cfg.vhostHTTPSPort, 0, 65535);
  cfg.kcpBindPort = numberField(fields, "kcp_bind_port", cfg.kcpBindPort, 0, 65535);
  cfg.quicBindPort = numberField(fields, "quic_bind_port", cfg.quicBindPort, 0, 65535);
  cfg.webServerPort = numberField(fields, fields.contains("web_server_port") ? "web_server_port" : "web_port",
                                  cfg.webServerPort, cfg.webServerConfigured ? 1 : 0, 65535);
  cfg.subDomainHost = textField(fields, "sub_domain_host", cfg.subDomainHost);
}

bool internalPort(int port) { return util::validPort(port) && port != 80 && port != 443; }

Json detectWebGatewayInfo(const Json &config = Json::object()) {
  const auto ws = sites::detectWebServer();
  const auto sockets = util::execArgs({"ss", "-H", "-tlnp"}, 5);
  const auto ports = frps::parseListeningPorts(sockets.out, {"nginx", "openresty"});
  const auto owns = [&](int port) { return std::find(ports.begin(), ports.end(), port) != ports.end(); };
  const int http = static_cast<int>(config.at("vhost_http_port").asInt());
  const int https = static_cast<int>(config.at("vhost_https_port").asInt());
  Json data = Json::object();
  data["installed"] = ws.installed;
  data["id"] = ws.id;
  data["display"] = ws.display;
  data["version"] = ws.version;
  data["running"] = !ports.empty() || sites::webPid(ws) > 0;
  data["owns_http_80"] = owns(80);
  data["owns_https_443"] = owns(443);
  data["suggested_http_port"] = internalPort(http) ? http : 36007;
  data["suggested_https_port"] = internalPort(https) ? https : 36443;
  return data;
}

constexpr auto kGatewayPortConflict =
    "80/443 端口已由 OpenResty/Nginx 托管，请将 FRPS 内部 HTTP/HTTPS 端口设为非 80/443 端口（如 36007 / "
    "36443），再由 OpenResty/Nginx 反向代理";

void checkGatewayPorts(const frps::FrpsConfig &cfg) {
  if (cfg.vhostHTTPPort == 80 || cfg.vhostHTTPPort == 443 || cfg.vhostHTTPSPort == 443 ||
      cfg.vhostHTTPSPort == 80)
    check(!detectWebGatewayInfo().at("running").asBool(), kGatewayPortConflict, 400);
}

void validateConfigInput(const frps::FrpsConfig &cfg) {
  std::string err;
  checkGatewayPorts(cfg);
  if (!frps::validateConfig(cfg, err))
    fail("frps 配置无效：" + err);
}

Json withConfigAliases(Json data) {
  data["web_server_addr"] = data.at("web_addr");
  data["web_server_port"] = data.at("web_port");
  data["web_server_user"] = data.at("web_user");
  data["client_secret_masked"] = data.at("secret_masked");
  return data;
}

bool adminReady(const FrpsPaths &paths, Json &data, frps::FrpsConfig &cfg, bool installed, bool running) {
  data["admin_reachable"] = false;
  data["pending_restart"] = false;
  if (!installed) {
    data["admin_error"] = "尚未安装 frps";
  } else if (!running) {
    data["admin_error"] = "frps 服务未运行";
  } else if (frpsTaskActive()) {
    data["admin_error"] = kTaskBusy;
  } else {
    std::string raw, err;
    if (!frps::readConfig(paths, cfg, raw, err)) {
      data["admin_error"] = "无法读取 frps 配置：" + err;
    } else if (!cfg.webServerConfigured) {
      data["admin_error"] = frps::kAdminDisabled;
    } else if (!runningAdminFp().empty() && runningAdminFp() != adminFingerprint(cfg)) {
      data["pending_restart"] = true;
      data["admin_error"] = "管理端口或凭据配置已修改，请重启 FRPS 后查看实时连接与流量";
    } else {
      return true;
    }
  }
  return false;
}

// Status and proxy discovery remain useful when the local admin service is offline.
bool loadAdmin(const FrpsPaths &paths, Json &data, frps::FrpsConfig &cfg, bool installed, bool running,
               const std::string &filter = "") {
  data["server_info"] = nullptr;
  if (!adminReady(paths, data, cfg, installed, running))
    return false;
  std::string err;
  try {
    Json proxies;
    if (frps::fetchServerInfo(cfg, data["server_info"], err) &&
        (filter.empty() || frps::fetchProxies(cfg, filter, proxies, err))) {
      if (!filter.empty())
        data["proxies"] = std::move(proxies);
      data["admin_reachable"] = true;
      data["admin_error"] = "";
      return true;
    }
  } catch (const std::exception &) {
    // Never forward a transport or parser exception containing response data.
  }
  data["admin_error"] = "无法连接 frps 管理接口" + (err.empty() ? std::string() : "：" + err);
  return false;
}

Response frpsStatus(Request &) {
  std::shared_lock lock(frpsOpMutex);
  const auto paths = frps::resolveFrpsPaths();
  auto data = frps::statusJson(paths);
  data["arch"] = currentHostArch();
  data["web_server"] = detectWebGatewayInfo(data.at("config"));
  frps::ensureLinksSchema();
  const auto counts = db().query("SELECT COUNT(*) AS n FROM frps_links l JOIN sites s ON s.id=l.site_id");
  data["links_count"] = counts.front().getInt("n");

  // statusJson already populated config and ports from the same read using
  // configToPublicJson and configuredPorts. Only a running admin needs a private read.
  if (data.contains("config"))
    data["config_summary"] = withConfigAliases(data.at("config"));
  frps::FrpsConfig cfg;
  loadAdmin(paths, data, cfg, data.at("installed").asBool(), data.at("running").asBool());
  return Response::ok(data);
}

Json releaseList() {
  using Clock = std::chrono::steady_clock;
  static std::mutex mutex;
  static Clock::time_point expires;
  static Json cached;
  std::lock_guard<std::mutex> lock(mutex);
  if (Clock::now() < expires)
    return cached;
  Json releases;
  std::string err;
  if (!frps::fetchLatestReleases(releases, err))
    fail("无法从 GitHub 获取 frp 版本，请检查网络或手动指定版本：" + err, 502);
  check(releases.size() > 0, "上游未返回可用的 frp 版本，请手动指定版本", 502);
  cached = std::move(releases);
  expires = Clock::now() + std::chrono::seconds(60);
  return cached;
}

Response frpsReleases(Request &) {
  auto releases = releaseList();
  Json data = Json::object();
  data["latest"] = releases.arr().front().at("tag");
  data["current_arch"] = currentHostArch();
  data["releases"] = std::move(releases);
  return Response::ok(data);
}

bool prepareInstall(const FrpsPaths &paths, const frps::FrpsConfig &initial) {
  std::string err;
  // A reinstall after a non-purging uninstall must keep the original configuration.
  if (util::exists(paths.confFile)) {
    if (util::exists(paths.binLink) || getSetting(kInitialPending) != "1")
      return frps::ensureInitialConfig(paths, err);
    frps::FrpsConfig retry;
    std::string redacted;
    if (!frps::readConfig(paths, retry, redacted, err))
      return false;
    applyPorts(retry, frps::configToPublicJson(initial));
    return frps::writeConfig(paths, retry, err);
  }
  if (!paths.managed || initial.clientSecret.empty() || initial.webServerPass.empty())
    return false;
  if (!frps::writeConfig(paths, initial, err))
    return false;
  setSetting(kInitialPending, "1");
  return true;
}

Response softwareTask(Request &req, const FrpsPaths &paths, const std::string &name, const std::string &kind,
                      const std::string &script, int timeout, std::optional<frps::FrpsConfig> initial = {}) {
  check(!script.empty(), "无法生成 frps 操作脚本，请检查版本、系统架构和镜像地址");
  TaskOptions opt;
  opt.lockKey = "software:frps";
  opt.user = req.user;
  auto task = startTask(
      name, kind,
      [kind, script, timeout, initial, paths](Task &t) {
        const bool uninstall = kind == "frps.uninstall";
        std::string applied;
        bool ready;
        {
          std::unique_lock lock(frpsOpMutex);
          ready = !initial || prepareInstall(paths, *initial);
          if (ready && !uninstall)
            applied = savedAdminFp(paths);
        }
        if (!ready)
          t.append("无法初始化 frps 配置，请检查配置目录权限和配置文件");
        // Release the operation lock during downloads so conflicting writes can return 409.
        const int code = ready ? taskRun(t, script, timeout) : 1;
        if (code == 0) {
          std::unique_lock lock(frpsOpMutex);
          if (uninstall || !paths.unitName.empty())
            recordRunningAdmin(applied); // empty after uninstall
          else
            t.append("未发现 systemd 服务，已替换 FRPS 文件，请手动重启运行中的进程");
          setSetting(kInitialPending, "");
        }
        invalidateSoftwareCache();
        auditLogSystem(kind, "frps", code == 0 ? "ok" : "failed", "task=" + t.id);
        return code;
      },
      opt);
  check(task != nullptr, kTaskBusy, 409);
  auditLog(kind, "frps", "queued", "task=" + task->id, &req);
  Json data = Json::object();
  data["task"] = taskToJson(*task);
  return Response::ok(data);
}

Response installOrUpdate(Request &req, bool update) {
  const auto body = requestBody(req);
  std::optional<frps::FrpsConfig> initial;
  if (!update) {
    initial = frps::defaultConfig(true);
    applyPorts(*initial, body);
    validateConfigInput(*initial);
  }
  const auto arch = frps::mapFrpArch(currentHostArch());
  check(!arch.empty(), "frps 目前仅支持 amd64 和 arm64 架构");
  const auto mirror = textField(body, "mirror");
  auto version = textField(body, "version");
  if (version.empty())
    version = releaseList().arr().front().at("tag").str();
  check(frps::validFrpVersion(version), "frp 版本号无效，请使用 vX.Y.Z 或 X.Y.Z 格式");
  version = frps::normalizeFrpVersion(version);
  check(!frps::frpDownloadUrl(version, arch, mirror).empty(),
        "镜像必须为 HTTPS 地址，不能包含路径、参数或凭据");
  auto operation = beginFrpsOperation();
  const auto paths = frps::resolveFrpsPaths();
  if (update)
    check(util::exists(paths.binLink), "尚未安装 frps，请先安装");
  if (!update && util::exists(paths.confFile) &&
      (util::exists(paths.binLink) || getSetting(kInitialPending) != "1")) {
    frps::FrpsConfig existing;
    std::string raw, err;
    if (frps::readConfig(paths, existing, raw, err))
      checkGatewayPorts(existing);
  }
  const auto script = frps::buildInstallScript(version, arch, mirror, paths);
  return softwareTask(req, paths, (update ? "更新 frps " : "安装 frps ") + version,
                      update ? "frps.update" : "frps.install", script, 600, initial);
}

Response frpsInstall(Request &req) { return installOrUpdate(req, false); }
Response frpsUpdate(Request &req) { return installOrUpdate(req, true); }

Response frpsUninstall(Request &req) {
  const bool purge = flag(requestBody(req), "purge_config");
  auto operation = beginFrpsOperation();
  const auto paths = frps::resolveFrpsPaths();
  return softwareTask(req, paths, "卸载 frps", "frps.uninstall", frps::buildUninstallScript(purge, paths),
                      180);
}

Response frpsAction(Request &req) {
  const auto action = requestBody(req).at("action").str();
  check(action == "start" || action == "stop" || action == "restart" || action == "enable" ||
            action == "disable" || action == "verify",
        "不支持的 frps 服务操作");
  auto operation = beginFrpsOperation();
  const auto paths = frps::resolveFrpsPaths();
  // systemctl start is a no-op on an active service. Never bless pending edits in that case.
  const bool starts = action == "restart" || action == "start";
  std::string fp;
  if (starts)
    fp = action == "start" && frps::isServiceActive(paths) && !runningAdminFp().empty() ? runningAdminFp()
                                                                                        : savedAdminFp(paths);
  std::string out, err;
  const bool ok = frps::controlService(action, out, err, paths);
  if (ok && (starts || action == "stop"))
    recordRunningAdmin(fp);
  auditLog("frps." + action, "frps", ok ? "ok" : "failed", "", &req);
  if (!ok)
    fail("frps 服务操作失败：" + (err.empty() ? out : err));
  return Response::ok();
}

Json configuration(const FrpsPaths &paths) {
  const bool exists = util::exists(paths.confFile);
  auto cfg = frps::defaultConfig(false);
  std::string raw, err;
  if (exists) {
    if (!frps::readConfig(paths, cfg, raw, err))
      fail("无法读取 frps 配置：" + err);
  } else {
    raw = frps::renderConfigToml(cfg);
  }
  Json data = Json::object();
  data["exists"] = exists;
  data["config"] = withConfigAliases(frps::configToPublicJson(cfg));
  data["raw_toml"] = std::move(raw);
  return data;
}

Response frpsConfigGet(Request &) {
  std::shared_lock lock(frpsOpMutex);
  const auto paths = frps::resolveFrpsPaths();
  return Response::ok(configuration(paths));
}

util::FileBackup beforeEdit(const FrpsPaths &paths, bool running, frps::FrpsConfig *form = nullptr) {
  util::FileBackup previous;
  previous.existed = util::exists(paths.confFile);
  previous.mode = 0600;
  std::string err;
  if (previous.existed && !frps::readConfigSnapshot(paths, previous.content, err, form))
    fail("无法备份 frps 配置：" + err);
  // Upgrades from versions without an applied fingerprint need a baseline before the first save.
  if (running && runningAdminFp().empty())
    recordRunningAdmin(savedAdminFp(paths));
  return previous;
}

void saveForm(const FrpsPaths &paths, const Json &fields, const util::FileBackup &previous,
              frps::FrpsConfig cfg) {
  check(fields.isObject(), "请提供 frps 配置");
  if (!previous.existed) {
    cfg = frps::defaultConfig(true);
    check(!cfg.clientSecret.empty() && !cfg.webServerPass.empty(), "无法初始化 frps 密钥");
  }
  // Only copy editable fields. The public form contains masked display values.
  applyPorts(cfg, fields);
  cfg.webServerAddr = textField(fields, fields.contains("web_server_addr") ? "web_server_addr" : "web_addr",
                                frps::isLoopbackHost(cfg.webServerAddr) ? cfg.webServerAddr : "127.0.0.1");
  cfg.webServerUser = textField(fields, fields.contains("web_server_user") ? "web_server_user" : "web_user",
                                cfg.webServerUser);
  check(!cfg.webServerUser.empty(), "管理用户名不能为空");
  cfg.logLevel = textField(fields, "log_level", cfg.logLevel);
  cfg.logMaxDays = numberField(fields, "log_max_days", cfg.logMaxDays, 1, 365);
  cfg.enablePrometheus = flag(fields, "enable_prometheus", cfg.enablePrometheus);
  validateConfigInput(cfg);
  std::string err;
  const bool saved = previous.existed
                         ? frps::writeRawConfig(paths, frps::patchConfigToml(previous.content, cfg), err)
                         : frps::writeConfig(paths, cfg, err);
  if (!saved)
    fail("无法保存 frps 配置：" + err);
}

bool restoreEdit(Request &req, const FrpsPaths &paths, const util::FileBackup &previous, bool restart) {
  bool restored = util::restoreFile(paths.confFile, previous, 0600);
  auditLog("frps.config.rollback", "frps", restored ? "ok" : "failed", "", &req);
  if (restored && restart && previous.existed) {
    std::string out, err;
    const bool recovered = frps::controlService("restart", out, err, paths);
    recordRunningAdmin(recovered ? savedAdminFp(paths) : "unknown");
    auditLog("frps.restart.rollback", "frps", recovered ? "ok" : "failed", "", &req);
  }
  return restored;
}

bool restartEdit(Request &req, const FrpsPaths &paths, const util::FileBackup &previous, Json &failure) {
  const auto fp = savedAdminFp(paths);
  std::string out, err;
  const bool ok = frps::controlService("restart", out, err, paths);
  if (ok)
    recordRunningAdmin(fp);
  auditLog("frps.restart", "frps", ok ? "ok" : "failed", "", &req);
  if (ok)
    return true;
  const bool restored = restoreEdit(req, paths, previous, true);
  failure["ok"] = false;
  failure["saved"] = !restored;
  failure["rolled_back"] = restored;
  failure["restarted"] = false;
  failure["restart_error"] = err;
  failure["error"] = restored ? "FRPS 重启失败，已恢复原配置，请检查服务状态"
                              : "FRPS 重启失败，原配置回滚失败，新配置仍已保存，请手动检查";
  return false;
}

Response finishEdit(Request &req, const FrpsPaths &paths, bool restart, const util::FileBackup &previous,
                    Json data) {
  Json failure = Json::object();
  const bool manual = restart && paths.unitName.empty();
  if (restart && !manual && !restartEdit(req, paths, previous, failure))
    return Response::json(failure, 500);
  data["saved"] = true;
  data["rolled_back"] = false;
  data["restarted"] = restart && !manual;
  data["restart_error"] = manual ? "未发现 systemd 服务，请手动重启 FRPS" : "";
  return Response::ok(data);
}

bool loopbackPortFree(int port) {
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return false;
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(static_cast<uint16_t>(port));
  const bool free = ::bind(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) == 0;
  ::close(fd);
  return free;
}

Response enableAdminApi(Request &req) {
  const auto body = requestBody(req);
  const int port = numberField(body, "port", 7500, 1, 65535);
  const auto user = textField(body, "user", "admin");
  const bool restart = flag(body, "restart", true);
  check(!user.empty() && user.find(':') == std::string::npos, "管理用户名不能为空或包含冒号");
  auto operation = beginFrpsOperation();
  const auto paths = frps::resolveFrpsPaths();
  const bool running = frps::isServiceActive(paths);
  frps::FrpsConfig cfg;
  const auto previous = beforeEdit(paths, running, &cfg);
  check(previous.existed, "未找到 FRPS 配置文件");
  const bool samePort = cfg.webServerConfigured && port == cfg.webServerPort;
  cfg.webServerConfigured = true;
  cfg.webServerAddr = "127.0.0.1";
  cfg.webServerPort = port;
  cfg.webServerUser = user;
  check(port != cfg.bindPort && port != cfg.vhostHTTPPort && port != cfg.vhostHTTPSPort,
        "管理端口与 FRPS 的其他 TCP 端口冲突");
  check(samePort || loopbackPortFree(port), "本地管理端口已被占用或无法绑定，请更换端口");
  std::string err;
  if (!frps::validateConfig(cfg, err) ||
      !frps::writeConfigPatch(paths, previous.content, cfg, frps::ConfigPatch::Admin, err))
    fail("无法开启 FRPS 管理 API：" + err);
  auditLog("frps.admin.enable", "frps", "ok", "", &req);
  Json data = Json::object();
  data["web_port"] = port;
  data["web_user"] = user;
  data["config"] = configuration(paths).at("config");
  return finishEdit(req, paths, restart && running, previous, std::move(data));
}

Response frpsConfigSet(Request &req) {
  const auto body = requestBody(req);
  const auto mode = body.at("mode").str();
  const bool restart = flag(body, "restart");
  auto operation = beginFrpsOperation();
  const auto paths = frps::resolveFrpsPaths();
  const bool running = frps::isServiceActive(paths);
  frps::FrpsConfig cfg;
  const auto previous = beforeEdit(paths, running, mode == "form" ? &cfg : nullptr);
  // Both manager write paths verify the staged file before publishing it.
  if (mode == "form") {
    saveForm(paths, body.at("config"), previous, std::move(cfg));
  } else if (mode == "raw") {
    const auto &raw = body.at("raw_toml");
    check(raw.isString() && !raw.asString().empty(), "请提供 frps TOML 配置");
    std::string err;
    checkGatewayPorts(frps::parseConfigToml(raw.asString()));
    if (!frps::writeRawConfig(paths, raw.asString(), err))
      fail("无法保存 frps 配置：" + err);
  } else {
    fail("配置模式必须是 form 或 raw");
  }
  auditLog("frps.config", "frps", "ok", mode, &req);
  return finishEdit(req, paths, restart && running, previous, configuration(paths));
}

Response frpsRotateSecret(Request &req) {
  const bool restart = flag(requestBody(req), "restart");
  auto operation = beginFrpsOperation();
  const auto paths = frps::resolveFrpsPaths();
  const bool running = frps::isServiceActive(paths);
  const auto previous = beforeEdit(paths, running);
  std::string masked, err;
  const bool ok = frps::rotateClientSecret(paths, masked, err);
  auditLog("frps.rotate-secret", "frps", ok ? "ok" : "failed", "", &req);
  if (!ok)
    fail("无法轮换 frps 客户端密钥：" + err);
  Json data = Json::object();
  data["secret_masked"] = masked;
  return finishEdit(req, paths, restart && running, previous, std::move(data));
}

Response frpsRevealSecret(Request &req) {
  std::shared_lock lock(frpsOpMutex);
  const auto paths = frps::resolveFrpsPaths();
  frps::FrpsConfig cfg;
  std::string raw, err;
  const bool ok = frps::readConfig(paths, cfg, raw, err) && !cfg.clientSecret.empty();
  auditLog("frps.reveal-secret", "frps", ok ? "ok" : "failed", "", &req);
  check(ok, "未找到可用的 frps 客户端密钥");
  Json data = Json::object();
  data["client_secret"] = cfg.clientSecret;
  auto response = Response::ok(data);
  response.headers["Cache-Control"] = "no-store";
  return response;
}

Response frpsTraffic(Request &req) {
  const auto routeName = req.param("name");
  const auto name = routeName.empty() ? req.queryParam("name") : routeName;
  check(frps::validProxyName(name), "frps 代理名称无效");
  std::shared_lock lock(frpsOpMutex);
  const auto paths = frps::resolveFrpsPaths();
  const bool installed = util::exists(paths.binLink);
  const bool running = installed && frps::isServiceActive(paths);
  Json data = Json::object();
  frps::FrpsConfig cfg;
  if (!adminReady(paths, data, cfg, installed, running)) {
    if (!running)
      return Response::error(data.at("admin_error").str(), 400);
    return Response::ok(data);
  }
  std::string err;
  if (!frps::fetchTraffic(cfg, name, data, err))
    fail("无法读取 frps 流量：" + err, 502);
  return Response::ok(data);
}

Json siteSummary(const sites::Site &s) {
  Json data = Json::object();
  data["id"] = s.id;
  data["name"] = s.name;
  data["type"] = s.type;
  data["domains"] = s.domains;
  data["proxy_target"] = frps::sanitizeDisplayTarget(s.proxyTarget);
  data["enabled"] = s.enabled != 0;
  return data;
}

Response frpsSites(Request &) {
  Json data = Json::object();
  data["sites"] = Json::array();
  for (const auto &s : sites::listSites())
    data["sites"].push(siteSummary(s));
  return Response::ok(data);
}

// Fetch just the public site columns in one query. Keep dangling links visible
// for cleanup without treating their deleted sites as active proxy bindings.
Json joinedLinks() {
  Json links = Json::array();
  const auto rows = db().query(
      "SELECT l.*,s.id AS existing_id,s.name AS site_name,s.type AS site_type,s.domains,s.proxy_target,"
      "s.enabled AS site_enabled FROM frps_links l LEFT JOIN sites s ON s.id=l.site_id "
      "ORDER BY l.updated_at DESC,l.id DESC");
  for (const auto &row : rows) {
    Json link = Json::object();
    for (const auto *key : {"id", "site_id", "remote_port", "created_at", "updated_at"})
      link[key] = row.getInt(key);
    for (const auto *key : {"proxy_name", "proxy_type", "domain_hint", "remark", "site_name", "site_type"})
      link[key] = row.get(key);
    link["target_url"] = frps::sanitizeDisplayTarget(row.get("target_url"));
    link["proxy_target"] = frps::sanitizeDisplayTarget(row.get("proxy_target"));
    link["site_exists"] = row.getInt("existing_id") > 0;
    link["site_enabled"] = row.getInt("site_enabled") != 0;
    link["domains"] = Json::parseOr(row.get("domains"), Json::array());
    link["site_domains"] = link.at("domains");
    links.push(std::move(link));
  }
  return links;
}

Response frpsLinks(Request &) {
  frps::ensureLinksSchema();
  Json data = Json::object();
  data["links"] = joinedLinks();
  return Response::ok(data);
}

Response frpsProxies(Request &req) {
  std::shared_lock lock(frpsOpMutex);
  const auto paths = frps::resolveFrpsPaths();
  auto type = req.queryParam("type", "all");
  if (type.empty())
    type = "all";
  check(type == "all" || frps::validProxyType(type), "frps 代理类型无效");
  frps::ensureLinksSchema();
  Json data = Json::object();
  data["proxies"] = Json::array();
  const bool installed = util::exists(paths.binLink);
  const bool running = installed && frps::isServiceActive(paths);
  frps::FrpsConfig cfg;
  if (!loadAdmin(paths, data, cfg, installed, running, type))
    return Response::ok(data);

  std::map<std::pair<std::string, std::string>, Json> byProxy;
  auto links = joinedLinks();
  for (auto &link : links.arr()) {
    if (link.at("site_exists").asBool())
      byProxy[{link.at("proxy_name").str(), link.at("proxy_type").str()}].push(std::move(link));
  }
  for (auto &row : data["proxies"].arr()) {
    const auto proxyType = row.at("type").str();
    const auto port = row.at("remote_port").asInt();
    row["suggested_target"] =
        frps::suggestProxyTarget(proxyType, port > 0 && port <= 65535 ? int(port) : 0, cfg);
    row["suggested_domain"] = frps::suggestProxyDomain(row, cfg);
    const auto match = byProxy.find({row.at("name").str(), proxyType});
    row["linked_sites"] = match == byProxy.end() ? Json::array() : match->second;
  }
  return Response::ok(data);
}

frps::FrpsLink parseLink(const Json &body) {
  frps::FrpsLink link;
  link.proxyName = body.at("proxy_name").str();
  link.proxyType = body.at("proxy_type").str();
  check(frps::validProxyName(link.proxyName), "frps 代理名称无效");
  check(frps::validProxyType(link.proxyType), "frps 代理类型无效");
  link.remotePort = numberField(body, "remote_port", 0, 0, 65535);
  link.targetUrl = textField(body, "target_url");
  link.domainHint = textField(body, "domain_hint");
  link.remark = textField(body, "remark");
  return link;
}

Response frpsDeleteLink(Request &req) {
  const auto id = positiveId(requestBody(req), "id");
  std::lock_guard lock(sites::siteEditLock());
  frps::ensureLinksSchema();
  const bool deleted = frps::deleteLink(id);
  auditLog("frps.link.delete", "link:" + std::to_string(id), deleted ? "ok" : "missing", "", &req);
  Json data = Json::object();
  data["ok"] = true;
  data["deleted"] = deleted;
  return Response::ok(data);
}

void checkSiteConflicts(const sites::Site &s) {
  check(db().query("SELECT id FROM sites WHERE name=?", {s.name}).empty(), "站点名称已存在", 409);
  // A generated server block shares all listeners, so match hosts irrespective of port.
  std::set<std::string> hosts;
  for (const auto &domain : s.domains.arr()) {
    std::string host, port;
    sites::splitDomain(domain.str(), host, port);
    host = util::lower(host);
    if (!hosts.insert(host).second)
      continue;
    const auto rows = db().query("SELECT s.name FROM site_domains d JOIN sites s ON s.id=d.site_id "
                                 "WHERE d.site_id<>? AND d.host=? COLLATE NOCASE LIMIT 1",
                                 {std::to_string(s.id), host});
    if (!rows.empty())
      fail("域名 " + host + " 已被站点 " + rows.front().get("name") + " 绑定", 409);
  }
}

sites::Site newProxySite(const Json &body, const frps::FrpsLink &link) {
  sites::Site s;
  s.enabled = 1;
  s.created = util::nowSec();
  s.settings = sites::defaultSettings();
  s.domains = sites::parseDomains(body);
  auto name = textField(body, "site_name");
  if (name.empty()) {
    std::string port;
    sites::splitDomain(s.domains.arr().front().str(), name, port);
    if (util::startsWith(name, "*."))
      name.erase(0, 2);
  }
  s.name = util::sanitizeName(name);
  check(!s.name.empty() && (s.name != "item" || util::lower(name) == "item"), "站点名称无效");
  s.remark = link.remark;
  s.forceHttps = flag(body, "force_https") ? 1 : 0;
  s.proxyOpts["websocket"] = flag(body, "websocket", true);
  s.proxyOpts["send_host"] = flag(body, "send_host", true) ? "$http_host" : "$proxy_host";
  s.proxyOpts = sites::normalizeProxyOpts(s.proxyOpts);
  return s;
}

std::string proxySslName(const sites::Site &s, const std::string &hint) {
  auto hostname = [](const std::string &domain) -> std::string {
    if (domain.empty())
      return "";
    std::string host, port;
    try {
      sites::splitDomain(sites::normalizeDomain(domain), host, port);
    } catch (const ApiError &) {
      return "";
    }
    return sites::validProxySslName(host) ? host : "";
  };
  auto name = hostname(hint);
  for (const auto &domain : s.domains.arr()) {
    if (!name.empty())
      break;
    name = hostname(domain.str());
  }
  return name;
}

void setProxyTarget(sites::Site &s, const frps::FrpsLink &link) {
  const auto &url = link.targetUrl;
  check(!s.customConfig, "站点使用自定义配置，请先切换为自动生成配置再同步代理目标");
  // The site model and renderer use "proxy" for a reverse proxy. The renderer
  // supplies location / itself; fold a redundant legacy root into its options.
  if (s.proxyRules.size() == 1) {
    auto &rule = s.proxyRules.front();
    const bool followsTarget = !s.proxyTarget.empty() && rule.target == s.proxyTarget;
    if (rule.enabled && rule.matchType == "prefix" && rule.path == "/" &&
        (followsTarget || rule.target == "/")) {
      for (const auto &opt : rule.opts.obj())
        s.proxyOpts[opt.first] = opt.second;
      s.proxyRules.clear();
    } else if (followsTarget) {
      rule.target = url;
    }
  }
  s.rewrite = sites::legacyRewriteFromRules(s.proxyRules);
  s.type = "proxy";
  s.proxyTarget = url;
  s.proxyOpts.erase("ssl_name");
  if (link.proxyType == "https" && util::startsWith(url, "https://")) {
    // A wildcard FRPS gateway must route by the concrete request host, never by a literal '*'.
    if (util::startsWith(link.proxyName, "vhost-https:") && util::startsWith(link.domainHint, "*."))
      return;
    auto name = proxySslName(s, link.domainHint);
    if (!name.empty())
      s.proxyOpts["ssl_name"] = name;
  }
}

frps::FrpsLink applyAndLink(sites::Site &s, frps::FrpsLink link, const std::string &user) {
  const auto ws = sites::detectWebServer();
  check(ws.installed, "请先在软件管理中安装 OpenResty 或 Nginx，再创建或同步反向代理站点");
  const bool create = s.id == 0;
  const auto previous = s;
  setProxyTarget(s, link);
  db().transaction([&] {
    if (create) {
      checkSiteConflicts(s);
      sites::insertSite(s);
    } else {
      sites::updateSite(s);
    }
  });
  // Keep the database lock out of nginx validation/reload. applySite restores
  // the file on failure; compensate the model and its child tables here.
  bool applied = false;
  link.siteId = s.id;
  try {
    sites::applySite(s, ws, true);
    applied = true;
    link = frps::upsertLink(link);
  } catch (...) {
    db().transaction([&] {
      if (create)
        sites::deleteSite(s.id);
      else
        sites::updateSite(previous);
    });
    if (applied) {
      // A failed link write after a successful reload must also undo the live site.
      if (create)
        s.enabled = 0;
      sites::applySite(create ? s : previous, ws, true);
    }
    throw;
  }
  invalidateSiteCountsCache();
  // Once the live site and link are committed, a history error cannot undo the gateway.
  try {
    sites::recordSiteHistory(ws, s, create ? "frps-create" : "frps-sync", user);
  } catch (const std::exception &) {
    auditLogSystem("frps.site.history", "site:" + std::to_string(s.id), "failed", "");
  }
  return link;
}

Response saveLink(Request &req, bool create) {
  const auto body = requestBody(req);
  auto link = parseLink(body);
  const bool sync = create || flag(body, "sync_target");
  std::lock_guard lock(sites::siteEditLock());
  auto s = create ? newProxySite(body, link) : sites::loadSite(std::to_string(positiveId(body, "site_id")));
  check(create || s.type == "proxy", "仅支持关联反向代理站点", 400);
  frps::ensureLinksSchema();
  link.siteId = s.id;
  if (!sync && link.targetUrl.empty())
    link.targetUrl = s.proxyTarget;
  check(frps::validTargetUrl(link.targetUrl), "请提供有效的 HTTP 或 HTTPS 代理目标地址");
  link = sync ? applyAndLink(s, link, req.user) : frps::upsertLink(link);
  auditLog(create ? "frps.reverse-proxy.create" : "frps.link", "site:" + std::to_string(s.id), "ok",
           sync ? "sync" : "link", &req);
  Json data = Json::object();
  data["link"] = frps::linkToJson(link);
  data["site"] = siteSummary(s);
  return Response::ok(data);
}

Response setupGateway(Request &req) {
  auto body = requestBody(req);
  const auto mode = textField(body, "mode", "http");
  check(mode == "http" || mode == "https" || mode == "both", "网关模式必须是 http、https 或 both");
  const bool upstreamTls = mode == "https";
  const bool configure = flag(body, "configure_frps_ports");
  const bool restart = flag(body, "restart_frps", true);
  if (!body.contains("domains"))
    body["domains"] = textField(body, "domain");
  const auto &domains = body.at("domains");
  check(domains.isString() || domains.isArray(), "请提供站点域名");
  if (domains.isArray())
    for (const auto &domain : domains.arr())
      check(domain.isString() && !util::trim(domain.asString()).empty(), "站点域名不能为空");
  body["send_host"] = true;
  body["force_https"] = false; // The public certificate is attached separately by the site editor.
  frps::FrpsLink link;
  link.remark = textField(body, "remark");
  auto site = newProxySite(body, link);
  for (const auto &domain : site.domains.arr()) {
    std::string host, port;
    sites::splitDomain(domain.str(), host, port);
    check(port.empty() || port == "443", "网关域名仅支持标准 HTTP/HTTPS 端口");
    if (upstreamTls)
      check(sites::validProxySslName(util::startsWith(host, "*.") ? host.substr(2) : host),
            "HTTPS 代理需要有效的 TLS 域名");
    if (link.domainHint.empty())
      link.domainHint = host;
  }

  auto operation = beginFrpsOperation();
  const auto paths = frps::resolveFrpsPaths();
  check(util::exists(paths.binLink) && util::exists(paths.confFile), "未找到 FRPS 或其配置文件");
  std::lock_guard siteLock(sites::siteEditLock());
  const auto ws = sites::detectWebServer();
  check(ws.installed && (ws.id == "openresty" || ws.id == "nginx"), "请先安装 OpenResty 或 Nginx");
  checkSiteConflicts(site);
  frps::ensureLinksSchema();

  const bool running = frps::isServiceActive(paths);
  frps::FrpsConfig cfg;
  const auto previous = beforeEdit(paths, running, &cfg);
  check(previous.existed, "未找到 FRPS 配置文件");
  bool updated = false;
  auto choose = [&](const char *key, int &current, int suggested) {
    const int fallback = configure && !internalPort(current) ? suggested : current;
    const int requested = numberField(body, key, fallback, 1, 65535);
    check(requested != 80 && requested != 443, kGatewayPortConflict, 400);
    check(internalPort(requested), "请先配置 FRPS 的内部虚拟主机端口，或允许网关自动配置");
    if (current != requested) {
      check(configure, "目标端口与 FRPS 配置不一致，请开启自动配置端口");
      check(loopbackPortFree(requested), "FRPS 内部端口已被占用或无法绑定，请更换端口");
      current = requested;
      updated = true;
    }
  };
  // Both public listeners use HTTP upstream after OpenResty/Nginx terminates TLS.
  if (!upstreamTls)
    choose("vhost_http_port", cfg.vhostHTTPPort, 36007);
  if (upstreamTls || (mode == "both" && configure && body.contains("vhost_https_port")))
    choose("vhost_https_port", cfg.vhostHTTPSPort, 36443);
  link.proxyType = upstreamTls ? "https" : "http";
  link.remotePort = upstreamTls ? cfg.vhostHTTPSPort : cfg.vhostHTTPPort;
  link.proxyName = "vhost-" + link.proxyType + ":" + std::to_string(link.remotePort);
  link.targetUrl = frps::suggestProxyTarget(link.proxyType, link.remotePort, cfg);
  check(frps::validTargetUrl(link.targetUrl), "FRPS 内部代理地址无效");

  const bool manual = updated && restart && running && paths.unitName.empty();
  const bool restarting = updated && restart && running && !manual;
  if (updated) {
    validateConfigInput(cfg);
    std::string err;
    if (!frps::writeConfigPatch(paths, previous.content, cfg, frps::ConfigPatch::Gateway, err))
      fail("无法配置 FRPS 虚拟主机端口：" + err);
    Json failure = Json::object();
    if (restarting && !restartEdit(req, paths, previous, failure)) {
      failure["frps_updated"] = failure.at("saved");
      failure["frps_restarted"] = false;
      return Response::json(failure, 500);
    }
  }

  try {
    link = applyAndLink(site, link, req.user);
  } catch (...) {
    if (updated && !restoreEdit(req, paths, previous, restarting))
      fail("站点创建失败，FRPS 配置回滚失败，请检查备份与服务状态", 500);
    throw;
  }
  auditLog("frps.gateway.setup", "site:" + std::to_string(site.id), "ok", mode, &req);
  Json data = Json::object();
  data["site"] = siteSummary(site);
  data["link"] = frps::linkToJson(link);
  data["target_url"] = link.targetUrl;
  data["frps_updated"] = updated;
  data["frps_restarted"] = restarting;
  data["restart_error"] = manual ? "未发现 systemd 服务，请手动重启 FRPS" : "";
  return Response::ok(data);
}

Response frpsLink(Request &req) { return saveLink(req, false); }
Response frpsCreateProxy(Request &req) { return saveLink(req, true); }

} // namespace

void registerFrpsRoutes() {
  auto &r = router();
  r.add("GET", "/api/frps/status", frpsStatus);
  r.add("POST", "/api/frps/admin/enable", enableAdminApi);
  r.add("POST", "/api/frps/gateway/setup", setupGateway);
  r.add("GET", "/api/frps/releases", frpsReleases);
  r.add("POST", "/api/frps/install", frpsInstall);
  r.add("POST", "/api/frps/update", frpsUpdate);
  r.add("POST", "/api/frps/uninstall", frpsUninstall);
  r.add("POST", "/api/frps/action", frpsAction);
  r.add("GET", "/api/frps/config", frpsConfigGet);
  r.add("POST", "/api/frps/config", frpsConfigSet);
  r.add("POST", "/api/frps/config/rotate-secret", frpsRotateSecret);
  r.add("POST", "/api/frps/config/reveal-secret", frpsRevealSecret);
  r.add("GET", "/api/frps/proxies", frpsProxies);
  r.add("GET", "/api/frps/traffic", frpsTraffic);
  r.add("GET", "/api/frps/traffic/:name", frpsTraffic);
  r.add("GET", "/api/frps/links", frpsLinks);
  r.add("POST", "/api/frps/links", frpsLink);
  r.add("POST", "/api/frps/links/delete", frpsDeleteLink);
  r.add("POST", "/api/frps/reverse-proxy/create", frpsCreateProxy);
  r.add("GET", "/api/frps/sites", frpsSites);
}

} // namespace panel
