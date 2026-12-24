#include "api.hpp"
#include "audit.hpp"
#include "auth.hpp"
#include "core/pqcrypto.hpp"
#include "sites/web.hpp"
#include "store_confirmation.hpp"
#include "store_signature.hpp"
#include "webserver/manager.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <chrono>
#include <curl/curl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <regex>
#include <set>
#include <sstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <unordered_map>

namespace fs = std::filesystem;

namespace panel {
namespace {

bool dpkgInstalled(const std::string &pkg) { return util::execArgs({"dpkg", "-s", pkg}, 10).code == 0; }

std::string dpkgVersion(const std::string &pkg) {
  auto r = util::execArgs({"dpkg-query", "-W", "-f=${Version}", pkg}, 10);
  return r.code == 0 ? util::trim(r.out) : "";
}

bool pathExecutable(const std::string &path) { return access(path.c_str(), X_OK) == 0; }

bool systemdActive(const std::string &unit) {
  auto r = util::execArgs({"systemctl", "is-active", unit}, 5);
  return util::trim(r.out) == "active";
}

struct SoftwareCache {
  std::mutex mu;
  Json data;
  int64_t atMs = 0;
};

SoftwareCache &softwareCache() {
  static SoftwareCache c;
  return c;
}

std::unordered_map<std::string, bool> systemdActiveBatch(const std::vector<std::string> &units) {
  std::unordered_map<std::string, bool> out;
  if (units.empty()) return out;
  std::vector<std::string> args = {"systemctl", "is-active"};
  for (const auto &u : units) args.push_back(u);
  auto r = util::execArgs(args, 5);
  auto lines = util::splitLines(r.out);
  for (size_t i = 0; i < units.size() && i < lines.size(); ++i) {
    out[units[i]] = (util::trim(lines[i]) == "active");
  }
  return out;
}

struct DpkgPkgInfo {
  bool installed = false;
  std::string version;
};

std::unordered_map<std::string, DpkgPkgInfo> dpkgQueryBatch(const std::vector<std::string> &pkgs) {
  std::unordered_map<std::string, DpkgPkgInfo> out;
  if (pkgs.empty()) return out;
  std::vector<std::string> args = {"dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\t${Version}\n"};
  for (const auto &p : pkgs) args.push_back(p);
  auto r = util::execArgs(args, 10);
  // dpkg-query exits non-zero when any requested package is not installed, but still emits rows for the rest.
  for (const auto &line : util::splitLines(r.out)) {
    auto parts = util::split(line, '\t', true);
    if (parts.size() < 2) continue;
    const std::string status = parts[1];
    const bool inst = status.size() >= 2 && status[0] == 'i' && status[1] == 'i';
    DpkgPkgInfo info;
    info.installed = inst;
    if (inst && parts.size() >= 3) info.version = util::trim(parts[2]);
    out[util::trim(parts[0])] = std::move(info);
  }
  return out;
}

std::string detectActiveNodeVersion(std::string *binPathOut = nullptr) {
  if (binPathOut) binPathOut->clear();
  for (const char *candidate : {"/usr/local/bin/node", "/usr/bin/node", "node"}) {
    if (candidate[0] == '/' && !pathExecutable(candidate)) continue;
    auto nv = util::execArgs({candidate, "-v"}, 5);
    if (nv.code != 0) continue;
    std::string ver = parseNodeVersion(nv.out);
    if (!ver.empty()) {
      if (binPathOut) *binPathOut = candidate;
      return ver;
    }
  }
  return "";
}

std::string nodeArchToken() {
  std::string arch = currentHostArch();
  if (arch == "arm64") return "arm64";
  if (arch == "armv7") return "armv7l";
  return "x64";
}

bool linkManagedNodeBinaries(const std::string &version, std::string *errOut = nullptr) {
  std::string base = "/www/server/nodejs/v" + version;
  if (!util::exists(base + "/bin/node")) {
    if (errOut) *errOut = "该 Node.js 版本未安装";
    return false;
  }
  for (const char *bin : {"node", "npm", "npx"}) {
    std::string target = base + "/bin/" + bin;
    std::string link = std::string("/usr/local/bin/") + bin;
    if (!util::exists(target)) continue;
    // create_symlink fails when the link already exists; build the new link
    // under a temporary name and rename it over the old one atomically.
    std::string tmp = link + ".wushang-new";
    std::error_code ec;
    fs::remove(tmp, ec);
    fs::create_symlink(target, tmp, ec);
    if (ec) {
      if (errOut) *errOut = "创建软链接失败：" + ec.message();
      return false;
    }
    fs::rename(tmp, link, ec);
    if (ec) {
      fs::remove(tmp, ec);
      if (errOut) *errOut = "更新软链接失败：" + ec.message();
      return false;
    }
  }
  return true;
}

std::string stripLeadingV(std::string v) {
  v = util::trim(v);
  if (v.size() > 1 && (v[0] == 'v' || v[0] == 'V')) v = v.substr(1);
  return v;
}

Json webServerStatusJson(const std::string &id) {
  auto ws = sites::makeWebServer(id);
  Json j = Json::object();
  j["id"] = id;
  j["name"] = ws.display;
  j["installed"] = ws.installed;
  j["path"] = ws.prefix;
  j["bin"] = ws.bin;
  j["conf"] = ws.confPath;
  j["version"] = ws.version;
  j["version_raw"] = ws.rawVersion;
  j["running"] = ws.installed && sites::webPid(ws) > 0;
  j["unit"] = ws.unit;
  j["managed"] = ws.managed;
  j["system_package"] = ws.systemPackage;
  return j;
}

// ------------------------- install scripts -------------------------

std::string buildAddonCmd(const std::vector<std::string> &addons, std::string &addLine) {
  return webserver::buildAddonCmd(addons, addLine);
}

std::string buildFlags(const std::vector<std::string> &modules) { return webserver::buildFlags(modules); }

std::string validateVersion(const std::string &v) {
  check(webserver::validVersion(v), "版本号无效");
  return v;
}

std::vector<std::string> defaultModules() { return webserver::defaultModules(); }

// Fixed compile configuration used when the caller does not pick modules.
std::vector<std::string> fixedModules() { return webserver::fixedModules(); }

std::vector<std::string> fixedAddons(const std::string &id) { return webserver::fixedAddons(id); }

// Release list published by the upstream project (openresty.org / nginx.org), newest first.
std::vector<std::string> upstreamVersions(const std::string &id, std::string &err) {
  return webserver::upstreamVersions(id, err);
}

Response softwareVersions(Request &req) {
  std::string type = util::lower(util::trim(req.queryParam("type", "openresty")));
  check(type == "openresty" || type == "nginx", "type 只能是 openresty 或 nginx");
  Json data = Json::object();
  data["type"] = type;
  data["source"] = type == "openresty" ? "https://openresty.org/download/" : "https://nginx.org/download/";
  std::string err;
  auto versions = upstreamVersions(type, err);
  data["error"] = err;
  Json arr = Json::array();
  for (auto &v : versions) arr.push(v);
  data["versions"] = arr;
  data["latest"] = versions.empty() ? "" : versions.front();
  data["installed"] = webServerStatusJson(type).at("version").str();
  return Response::ok(data);
}

// Web server installation lives in api_webserver.cpp (versioned installs).

struct Tool {
  const char *pkg, *name, *desc;
};
constexpr Tool toolList[] = {
    {"git", "Git", "版本控制工具"},
    {"curl", "cURL", "HTTP 命令行工具"},
    {"wget", "Wget", "文件下载工具"},
    {"zip", "Zip", "ZIP 压缩（文件管理压缩功能依赖）"},
    {"unzip", "Unzip", "ZIP 解压（文件管理解压功能依赖）"},
    {"xz-utils", "XZ Utils", "tar.xz 解压（Node.js 安装依赖）"},
    {"htop", "htop", "交互式进程查看器"},
    {"net-tools", "net-tools", "netstat 等网络工具"},
    {"ufw", "UFW", "防火墙前端工具"},
    {"fail2ban", "Fail2ban", "SSH / 服务防暴力破解"},
};

void checkTool(const std::string &pkg) {
  for (const auto &tool : toolList)
    if (pkg == tool.pkg) return;
  fail("软件不在工具目录中", 403);
}

bool managedService(const std::string &unit) {
  if (unit.empty() || unit.front() == '-') return false;
  auto name = util::lower(unit);
  for (const auto *excluded : {"php", "mysql", "mariadb", "postgres", "mssql", "sqlserver", "percona", "ftp"})
    if (name.find(excluded) != std::string::npos) return false;
  return true;
}

Response softwareList(Request &req) {
  (void)req;
  const int64_t nowMs = util::nowMs();
  {
    auto &c = softwareCache();
    std::lock_guard lk(c.mu);
    if (!c.data.isNull() && nowMs - c.atMs >= 0 && nowMs - c.atMs < 8000) {
      return Response::ok(c.data);
    }
  }
  Json out = Json::object();
  out["openresty"] = webServerStatusJson("openresty");
  out["nginx"] = webServerStatusJson("nginx");
  std::string wsSetting = getSetting("webserver", "auto");
  if (wsSetting == "auto") {
    if (out["openresty"]["running"].asBool()) wsSetting = "openresty";
    else if (out["nginx"]["running"].asBool()) wsSetting = "nginx";
    else if (out["openresty"]["installed"].asBool()) wsSetting = "openresty";
    else if (out["nginx"]["installed"].asBool()) wsSetting = "nginx";
  }
  out["webserver"] = wsSetting;

  auto managedNodes = scanManagedNodeVersions();
  std::string currentNode = currentManagedNodeVersion();
  std::string activeNodeBin;
  std::string activeNodeVer = detectActiveNodeVersion(&activeNodeBin);
  Json nodes = Json::array();
  for (const auto &m : managedNodes) {
    Json n = Json::object();
    n["version"] = m.version;
    n["path"] = m.path;
    n["current"] = (!currentNode.empty() && m.version == currentNode);
    nodes.push(n);
  }
  Json nodeInfo = Json::object();
  nodeInfo["installed"] = !managedNodes.empty() || !activeNodeVer.empty();
  nodeInfo["versions"] = nodes;
  nodeInfo["version"] = !activeNodeVer.empty() ? activeNodeVer : (!managedNodes.empty() ? "v" + managedNodes[0].version : "");
  nodeInfo["current"] = currentNode;
  nodeInfo["bin"] = activeNodeBin;
  nodeInfo["managed"] = !managedNodes.empty();
  nodeInfo["system_package"] = managedNodes.empty() && !activeNodeVer.empty();
  out["nodejs"] = nodeInfo;

  auto svcActive = systemdActiveBatch({"redis-server", "redis", "docker"});

  Json redis = Json::object();
  std::string redisBin;
  for (const char *c : {"/usr/bin/redis-server", "/usr/local/bin/redis-server", "/usr/sbin/redis-server",
                        "/www/server/redis/src/redis-server"}) {
    if (pathExecutable(c)) {
      redisBin = c;
      break;
    }
  }
  redis["installed"] = !redisBin.empty();
  redis["running"] = svcActive["redis-server"] || svcActive["redis"];
  redis["version"] = !redisBin.empty()
                         ? webserver::parseRedisVersion(util::execArgs({redisBin, "--version"}, 5).out)
                         : "";
  out["redis"] = redis;

  Json docker = Json::object();
  std::string dockerBin;
  for (const char *c : {"/usr/bin/docker", "/usr/local/bin/docker"}) {
    if (pathExecutable(c)) {
      dockerBin = c;
      break;
    }
  }
  docker["installed"] = !dockerBin.empty();
  docker["running"] = svcActive["docker"];
  docker["version"] = !dockerBin.empty()
                          ? webserver::parseDockerVersion(util::execArgs({dockerBin, "--version"}, 5).out)
                          : "";
  out["docker"] = docker;

  std::vector<std::string> toolPkgs;
  toolPkgs.reserve(sizeof(toolList) / sizeof(toolList[0]));
  for (auto &t : toolList) toolPkgs.emplace_back(t.pkg);
  auto pkgInfos = dpkgQueryBatch(toolPkgs);

  Json tools = Json::array();
  for (auto &t : toolList) {
    auto it = pkgInfos.find(t.pkg);
    const bool inst = it != pkgInfos.end() && it->second.installed;
    Json j = Json::object();
    j["id"] = t.pkg;
    j["name"] = t.name;
    j["description"] = t.desc;
    j["installed"] = inst;
    j["version"] = inst ? it->second.version : "";
    tools.push(j);
  }
  out["tools"] = tools;
  {
    auto &c = softwareCache();
    std::lock_guard lk(c.mu);
    c.data = out;
    c.atMs = util::nowMs();
  }
  return Response::ok(out);
}

Response softwareInstall(Request &req) {
  auto body = req.json();
  std::string id = body.at("id").str();
  std::vector<std::string> modules;
  if (body.contains("modules") && body.at("modules").isArray()) {
    for (auto &m : body.at("modules").arr()) modules.push_back(m.str());
  }
  std::vector<std::string> addons;
  if (body.contains("addons") && body.at("addons").isArray()) {
    for (auto &a : body.at("addons").arr()) addons.push_back(a.str());
  }
  std::vector<std::string> customModules;
  if (body.contains("custom_modules") && body.at("custom_modules").isArray()) {
    for (auto &m : body.at("custom_modules").arr()) customModules.push_back(m.str());
  }
  std::shared_ptr<Task> task;
  // One installation per software id at a time; the lock survives restarts
  // because active rows are also checked in the database.
  TaskOptions opt;
  opt.lockKey = "software:" + id;
  opt.user = req.user;

  if (id == "openresty" || id == "nginx") {
    // Versioned install: the requested version (or the newest upstream release)
    // is compiled into a staging prefix and activated by api_webserver.cpp.
    std::string version = body.contains("version") ? util::trim(body.at("version").str()) : "";
    task = startWebServerInstall(id, version, modules, addons, customModules, req.user);
  } else if (id == "nodejs") {
    std::string rawVer = body.contains("version") ? stripLeadingV(body.at("version").str()) : "";
    if (rawVer.empty()) rawVer = "22.12.0";
    std::string version = validateVersion(rawVer);
    std::string arch = nodeArchToken();
    std::string cmd;
    cmd += "set -e\nexport DEBIAN_FRONTEND=noninteractive\n";
    cmd += "dpkg -s xz-utils >/dev/null 2>&1 || (apt-get update -qq && apt-get install -y -qq xz-utils)\n";
    cmd += "mkdir -p /www/server/src /www/server/nodejs\ncd /www/server/src\n";
    cmd += "f=node-v" + version + "-linux-" + arch + ".tar.xz\n";
    cmd += "if [ ! -f $f ]; then rm -f $f.part; (curl -fL --retry 3 --connect-timeout 20 -o $f.part https://nodejs.org/dist/v" + version +
           "/$f || curl -fL --retry 3 --connect-timeout 20 -o $f.part https://npmmirror.com/mirrors/node/v" + version + "/$f) && mv -f $f.part $f; fi\n";
    cmd += "rm -f $f.part\n";
    cmd += "rm -rf /www/server/nodejs/v" + version + " && mkdir -p /www/server/nodejs/v" + version + "\n";
    cmd += "tar -xJf $f -C /www/server/nodejs/v" + version + " --strip-components=1\n";
    cmd += "ln -sfn /www/server/nodejs/v" + version + "/bin/node /usr/local/bin/node\n";
    cmd += "ln -sfn /www/server/nodejs/v" + version + "/bin/npm /usr/local/bin/npm\n";
    cmd += "ln -sfn /www/server/nodejs/v" + version + "/bin/npx /usr/local/bin/npx\n";
    cmd += "/usr/local/bin/node -v\n";
    task = startTask("安装 Node.js v" + version, "install", [cmd](Task &t) { return taskRun(t, cmd); }, opt);
  } else if (id == "redis") {
    std::string cmd = "exec 9>/var/lock/wushang-apt.lock; flock 9; export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 update -qq && apt-get -o DPkg::Lock::Timeout=300 install -y -qq redis-server && systemctl enable --now redis-server && redis-server --version";
    task = startTask("安装 Redis（apt）", "install", [cmd](Task &t) { return taskRun(t, cmd); }, opt);
  } else if (id == "docker") {
    std::string cmd = "exec 9>/var/lock/wushang-apt.lock; flock 9; export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 update -qq && apt-get -o DPkg::Lock::Timeout=300 install -y -qq docker.io docker-compose-v2 && systemctl enable --now docker && docker --version";
    task = startTask("安装 Docker（apt）", "install", [cmd](Task &t) { return taskRun(t, cmd); }, opt);
  } else if (id == "tool") {
    std::string pkg = body.at("package").str();
    checkTool(pkg);
    std::string cmd = "exec 9>/var/lock/wushang-apt.lock; flock 9; export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 update -qq && apt-get -o DPkg::Lock::Timeout=300 install -y -qq " + pkg;
    task = startTask("安装工具 " + pkg, "install", [cmd](Task &t) { return taskRun(t, cmd); }, opt);
  } else {
    fail("未知的软件：" + id);
  }
  check(task != nullptr, "该软件已有安装任务正在执行，请等待其完成");
  invalidateSoftwareCache();
  return Response::ok(taskToJson(*task));
}

Response softwareAction(Request &req) {
  auto body = req.json();
  std::string id = body.at("id").str();
  std::string action = body.at("action").str();
  check(action == "start" || action == "stop" || action == "restart" || action == "reload", "未知操作");
  if (id == "openresty" || id == "nginx") {
    auto ws = sites::makeWebServer(id);
    check(ws.installed, "尚未安装 " + ws.display);
    std::string out;
    bool ok = sites::controlWebServer(ws, action, out);
    invalidateSoftwareCache();
    Json j = Json::object();
    j["output"] = out;
    j["ok"] = ok;
    return Response::ok(j);
  }
  std::string unit;
  if (id == "redis") unit = "redis-server";
  else if (id == "docker") unit = "docker";
  else fail("未知服务");
  if (id == "docker" && (action == "start" || action == "restart")) {
    // docker.service 通过 socket 激活启动（-H fd:// 依赖 docker.socket 提供监听 fd）。
    // 卸载/重装或 daemon-reload 后 docker.socket 可能停留在"单元配置已变化、无监听 fd"
    // 的失效状态，此时直接 systemctl start docker 会报 no sockets found via socket
    // activation。启动前清理失败计数并重建 socket 监听。
    util::execArgs({"systemctl", "reset-failed", "docker.socket", "docker.service"}, 15);
    if (action == "restart" || !systemdActive("docker")) {
      util::execArgs({"systemctl", "restart", "docker.socket"}, 20);
    }
  }
  auto r = util::execArgs({"systemctl", action, unit}, 30);
  invalidateSoftwareCache();
  Json j = Json::object();
  j["output"] = r.out;
  j["ok"] = r.code == 0;
  return Response::ok(j);
}

Response softwareUninstall(Request &req) {
  auto body = req.json();
  std::string id = body.at("id").str();
  if (id == "openresty" || id == "nginx") {
    auto ws = sites::makeWebServer(id);
    check(ws.installed, "该 Web 服务器尚未安装");
    check(!ws.systemPackage && (ws.prefix == "/www/server/openresty" || ws.prefix == "/www/server/nginx"),
          "该 " + ws.display + " 为系统包或外部路径安装，请使用系统包管理器卸载");
    std::string stopOut;
    sites::controlWebServer(ws, "stop", stopOut);
    if (webserver::isNativeSystemdUnit(ws.unit)) {
      util::execArgs({"systemctl", "disable", "--now", ws.unit}, 20);
      ::unlink(("/etc/systemd/system/" + ws.unit + ".service").c_str());
      util::execArgs({"systemctl", "daemon-reload"}, 20);
    }
    util::execArgs({"rm", "-rf", ws.prefix}, 60);
    if (getSetting("webserver", "auto") == id) setSetting("webserver", "auto");
  } else if (id == "redis") {
    util::execArgs({"systemctl", "disable", "--now", "redis-server"}, 20);
    util::exec("export DEBIAN_FRONTEND=noninteractive; apt-get remove -y -qq redis-server", 120);
  } else if (id == "docker") {
    // 必须一并停用 docker.socket/containerd：只停 docker.service 时 socket 单元仍然
    // 激活，apt 删除单元文件后它会变成无监听 fd 的失效状态，重装后启动 docker 失败。
    util::execArgs({"systemctl", "disable", "--now", "docker.socket", "docker.service", "containerd"}, 30);
    util::exec("export DEBIAN_FRONTEND=noninteractive; apt-get remove -y -qq docker.io", 180);
    util::execArgs({"systemctl", "reset-failed", "docker.socket", "docker.service"}, 20);
  } else if (id == "nodejs") {
    std::string rawVer = body.contains("version") ? stripLeadingV(body.at("version").str()) : "";
    std::string version;
    if (rawVer.empty()) {
      auto managed = scanManagedNodeVersions();
      check(!managed.empty(), "未找到面板管理的 Node.js 版本（若为系统安装请使用系统包管理器卸载）");
      check(managed.size() == 1, "已安装多个 Node.js 版本，请指定要卸载的版本号");
      version = managed[0].version;
    } else {
      version = validateVersion(rawVer);
      std::error_code ec;
      check(fs::is_directory("/www/server/nodejs/v" + version, ec), "该 Node.js 版本未安装", 404);
    }
    std::string removedDir = "/www/server/nodejs/v" + version;
    std::string removedPrefix = removedDir + "/";
    util::execArgs({"rm", "-rf", removedDir}, 30);
    auto remaining = scanManagedNodeVersions();
    const std::string managedPrefix = "/www/server/nodejs/v";
    for (const char *bin : {"node", "npm", "npx"}) {
      std::string link = std::string("/usr/local/bin/") + bin;
      std::error_code ec;
      auto target = fs::read_symlink(link, ec);
      if (ec) continue;
      std::string targetStr = target.string();
      bool pointedToRemoved = util::startsWith(targetStr, removedPrefix);
      bool brokenManaged = util::startsWith(targetStr, managedPrefix) && !util::exists(targetStr);
      if (!pointedToRemoved && !brokenManaged) continue;
      if (!remaining.empty()) {
        std::string nextTarget = remaining[0].path + "/bin/" + bin;
        if (util::exists(nextTarget)) {
          std::string tmp = link + ".wushang-new";
          fs::remove(tmp, ec);
          fs::create_symlink(nextTarget, tmp, ec);
          if (!ec) {
            fs::rename(tmp, link, ec);
            if (ec) fs::remove(tmp, ec);
          }
          continue;
        }
      }
      ::unlink(link.c_str());
    }
  } else if (id == "tool") {
    std::string pkg = body.at("package").str();
    checkTool(pkg);
    util::exec("export DEBIAN_FRONTEND=noninteractive; apt-get remove -y -qq " + pkg, 180);
  } else {
    fail("未知软件");
  }
  invalidateSoftwareCache();
  Json j = Json::object();
  j["removed"] = true;
  return Response::ok(j);
}

Response softwareSetWebServer(Request &req) {
  auto body = req.json();
  std::string id = body.at("id").str();
  check(id == "auto" || id == "openresty" || id == "nginx", "无效的 Web 服务器");
  if (id != "auto") {
    check(webServerStatusJson(id)["installed"].asBool(), "该 Web 服务器尚未安装");
  }
  setSetting("webserver", id);
  if (id != "auto") applyWebServerSwitch(id);
  invalidateSoftwareCache();
  Json j = Json::object();
  j["webserver"] = id;
  return Response::ok(j);
}

Response tasksList(Request &req) {
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  Json arr = Json::array();
  for (auto &x : listTasks()) arr.push(x);
  return Response::ok(arr);
}

Response taskDetail(Request &req) {
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  Json j = taskDetailJson(req.param("id"));
  check(j.isObject(), "任务不存在", 404);
  return Response::ok(j);
}

Response taskCancel(Request &req) {
  cancelTask(req.param("id"));
  return Response::ok();
}

Response taskRetry(Request &req) {
  try {
    retryTask(req.param("id"));
  } catch (const std::exception &e) {
    fail(e.what(), 409);
  }
  return Response::ok();
}

Response taskPause(Request &req) {
  try {
    pauseTask(req.param("id"));
  } catch (const std::exception &e) {
    fail(e.what(), 409);
  }
  return Response::ok();
}

Response taskResume(Request &req) {
  try {
    resumeTask(req.param("id"));
  } catch (const std::exception &e) {
    fail(e.what(), 409);
  }
  return Response::ok();
}

// ------------------------- node -------------------------

size_t curlWrite(char *ptr, size_t size, size_t nmemb, void *userdata) {
  auto *s = static_cast<std::string *>(userdata);
  s->append(ptr, size * nmemb);
  return size * nmemb;
}

std::string httpGet(const std::string &url, int timeoutSec = 15, long *status = nullptr) {
  std::string out;
  CURL *c = curl_easy_init();
  if (!c) return out;
  curl_easy_setopt(c, CURLOPT_URL, url.c_str());
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, curlWrite);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &out);
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 10L);
  curl_easy_setopt(c, CURLOPT_TIMEOUT, long(timeoutSec));
  curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
  CURLcode rc = curl_easy_perform(c);
  if (status) curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, status);
  curl_easy_cleanup(c);
  if (rc != CURLE_OK) out.clear();
  return out;
}

Json nodeRemoteVersions() {
  static std::mutex mu;
  static Json cached;
  static int64_t cachedAt = 0;
  std::lock_guard lock(mu);
  if (!cached.isNull() && util::nowSec() - cachedAt < 3600) return cached;
  Json arr = Json::array();
  long status = 0;
  std::string body = httpGet("https://nodejs.org/dist/index.json", 15, &status);
  if (status == 200 && !body.empty()) {
    try {
      auto all = Json::parse(body);
      for (auto &item : all.arr()) {
        if (arr.size() >= 15) break;
        std::string v = item.at("version").str();
        if (v.size() > 1 && v[0] == 'v') v = v.substr(1);
        Json o = Json::object();
        o["version"] = v;
        o["lts"] = item.at("lts").isString() ? item.at("lts").str() : "";
        arr.push(o);
      }
    } catch (...) {
      arr = Json::array();
    }
  }
  if (arr.size() == 0) {
    for (auto &v : {"22.12.0", "20.18.1", "18.20.4"}) {
      Json o = Json::object();
      o["version"] = v;
      o["lts"] = "";
      arr.push(o);
    }
  }
  cached = arr;
  cachedAt = util::nowSec();
  return cached;
}

Response nodeVersions(Request &req) {
  (void)req;
  Json data = Json::object();
  data["remote"] = nodeRemoteVersions();
  std::string current = currentManagedNodeVersion();
  data["current"] = current;
  Json installed = Json::array();
  for (const auto &m : scanManagedNodeVersions()) {
    Json j = Json::object();
    j["version"] = m.version;
    j["path"] = m.path;
    j["current"] = (!current.empty() && m.version == current);
    installed.push(j);
  }
  data["installed"] = installed;
  return Response::ok(data);
}

Response nodeSetDefault(Request &req) {
  auto body = req.json();
  std::string version = validateVersion(stripLeadingV(body.at("version").str()));
  std::string err;
  if (!linkManagedNodeBinaries(version, &err)) {
    fail(err, err.find("未安装") != std::string::npos ? 404 : 400);
  }
  auto r = util::execArgs({"node", "-v"}, 5);
  invalidateSoftwareCache();
  Json j = Json::object();
  j["version"] = util::trim(r.out);
  return Response::ok(j);
}

// ------------------------- node projects -------------------------

void validateNodeProjectFields(const std::string &path, const std::string &command, int port,
                               const std::string &nodeVersion) {
  check(!path.empty() && path[0] == '/', "项目目录必须是绝对路径");
  check(util::isDir(path), "项目目录不存在");
  check(!command.empty(), "请填写启动命令");
  checkNoNewline(command, "启动命令不能包含换行符");
  check(util::validPort(port, true), "端口需在 1 到 65535 之间");
  if (!nodeVersion.empty()) validateVersion(nodeVersion);
}

std::string nodeUnitName(const std::string &name) { return "wushang-node-" + name; }

void writeNodeUnit(const std::string &name, const std::string &path, const std::string &command,
                   const std::string &nodeVersion, const std::string &env, int port) {
  std::string nodeBin = nodeVersion.empty() ? "/usr/local/bin" : "/www/server/nodejs/v" + nodeVersion + "/bin";
  std::string execCmd = util::replaceAll(command, "%", "%%");
  std::string u = "[Unit]\nDescription=Node project " + name + " (Wushang Panel)\nAfter=network-online.target\n\n";
  u += "[Service]\nType=simple\nWorkingDirectory=" + path + "\nExecStart=/bin/sh -c " + util::shellQuote("exec " + execCmd) + "\n";
  u += "Restart=always\nRestartSec=3\nEnvironment=PATH=" + nodeBin +
       ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n";
  if (!nodeVersion.empty()) u += "Environment=NODE_VERSION=" + nodeVersion + "\n";
  if (port > 0) u += "Environment=PORT=" + std::to_string(port) + "\n";
  for (auto &line : util::splitLines(env)) {
    auto t = util::trim(line);
    if (t.empty()) continue;
    u += "Environment=" + util::shellQuote(t) + "\n";
  }
  u += "\n[Install]\nWantedBy=multi-user.target\n";
  util::writeFileAtomic("/etc/systemd/system/" + nodeUnitName(name) + ".service", u, 0644);
  util::execArgs({"systemctl", "daemon-reload"}, 20);
}

Json nodeProjectJson(const Db::Row &r) {
  Json j = Json::object();
  j["id"] = r.getInt("id");
  j["name"] = r.get("name");
  j["path"] = r.get("path");
  j["command"] = r.get("command");
  j["env"] = r.get("env");
  j["node_version"] = r.get("node_version");
  j["port"] = r.getInt("port");
  j["remark"] = r.get("remark");
  j["created"] = r.getInt("created");
  j["unit"] = nodeUnitName(r.get("name"));
  j["running"] = systemdActive(nodeUnitName(r.get("name")));
  return j;
}

Response nodeProjectsList(Request &req) {
  (void)req;
  Json arr = Json::array();
  for (auto &r : db().query("SELECT * FROM node_projects ORDER BY id DESC")) arr.push(nodeProjectJson(r));
  return Response::ok(arr);
}

Response nodeProjectsCreate(Request &req) {
  auto body = req.json();
  std::string name = requireResourceName(body.at("name").str(), 32);
  std::string path = util::trim(body.at("path").str());
  std::string command = util::trim(body.at("command").str("npm start"));
  std::string nodeVersion = util::trim(body.at("node_version").str());
  std::string env = body.at("env").str();
  int port = int(body.at("port").asInt(0));
  std::string remark = body.at("remark").str();
  validateNodeProjectFields(path, command, port, nodeVersion);
  if (!db().query("SELECT id FROM node_projects WHERE name=?", {name}).empty()) fail("项目名称已存在");
  db().insert("INSERT INTO node_projects(name,path,command,env,node_version,port,remark,created) VALUES(?,?,?,?,?,?,?,?)",
              {name, path, command, env, nodeVersion, std::to_string(port), remark, std::to_string(util::nowSec())});
  writeNodeUnit(name, path, command, nodeVersion, env, port);
  std::string unit = nodeUnitName(name);
  auto r = util::execArgs({"systemctl", "enable", "--now", unit}, 30);
  Json data = Json::object();
  data["output"] = r.out;
  return Response::ok(data);
}

Response nodeProjectsAction(Request &req) {
  int64_t id = 0;
  try {
    id = std::stoll(req.param("id"));
  } catch (...) {
    fail("无效的项目");
  }
  auto rows = db().query("SELECT * FROM node_projects WHERE id=?", {std::to_string(id)});
  if (rows.empty()) fail("项目不存在", 404);
  auto body = req.json();
  std::string action = body.at("action").str();
  std::string unit = nodeUnitName(rows[0].get("name"));
  Json data = Json::object();
  if (action == "logs") {
    auto r = util::execArgs({"journalctl", "-u", unit + ".service", "-n", "150", "--no-pager"}, 10);
    data["output"] = r.out;
    return Response::ok(data);
  }
  if (action == "delete") {
    util::execArgs({"systemctl", "disable", "--now", unit}, 20);
    ::unlink(("/etc/systemd/system/" + unit + ".service").c_str());
    util::execArgs({"systemctl", "daemon-reload"}, 20);
    db().insert("DELETE FROM node_projects WHERE id=?", {std::to_string(id)});
    data["deleted"] = true;
    return Response::ok(data);
  }
  if (action == "update") {
    std::string path = body.contains("path") ? util::trim(body.at("path").str()) : rows[0].get("path");
    std::string command = body.contains("command") ? util::trim(body.at("command").str()) : rows[0].get("command");
    std::string nodeVersion = body.contains("node_version") ? util::trim(body.at("node_version").str()) : rows[0].get("node_version");
    std::string env = body.contains("env") ? body.at("env").str() : rows[0].get("env");
    int port = body.contains("port") ? int(body.at("port").asInt(0)) : int(rows[0].getInt("port"));
    std::string remark = body.contains("remark") ? body.at("remark").str() : rows[0].get("remark");
    validateNodeProjectFields(path, command, port, nodeVersion);
    db().insert("UPDATE node_projects SET path=?,command=?,env=?,node_version=?,port=?,remark=? WHERE id=?",
                {path, command, env, nodeVersion, std::to_string(port), remark, std::to_string(id)});
    writeNodeUnit(rows[0].get("name"), path, command, nodeVersion, env, port);
    auto r = util::execArgs({"systemctl", "restart", unit}, 30);
    data["output"] = r.out;
    return Response::ok(data);
  }
  if (action != "start" && action != "stop" && action != "restart") fail("未知操作");
  auto r = util::execArgs({"systemctl", action, unit}, 30);
  data["output"] = r.out;
  data["running"] = systemdActive(unit);
  return Response::ok(data);
}

// ------------------------- systemd services -------------------------

bool validServiceUnitName(const std::string &unit) {
  return unit.size() > 8 && util::endsWith(unit, ".service") &&
         unit.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._-") ==
             std::string::npos;
}

Response servicesList(Request &req) {
  (void)req;
  auto r = util::execArgs({"systemctl", "list-units", "--type=service", "--all", "--no-pager", "--plain", "--no-legend"}, 15);
  std::map<std::string, std::string> enabledStates;
  auto ef = util::execArgs({"systemctl", "list-unit-files", "--type=service", "--no-pager", "--plain", "--no-legend"}, 15);
  for (auto &line : util::splitLines(ef.out)) {
    std::istringstream ss(line);
    std::string unit, state;
    if (ss >> unit >> state) enabledStates[unit] = state;
  }
  Json arr = Json::array();
  for (auto &line : util::splitLines(r.out)) {
    std::istringstream ss(line);
    std::string unit, load, active, sub;
    if (!(ss >> unit >> load >> active >> sub)) continue;
    std::string desc;
    if (!util::endsWith(unit, ".service")) {
      // systemd prints a leading "●" (or "*") marker for failed units; retry after it.
      size_t pos = 0;
      while (pos < line.size() && !(isalnum((unsigned char)line[pos]) || line[pos] == '_' || line[pos] == '@')) ++pos;
      if (pos == 0 || pos >= line.size()) continue;
      std::istringstream ss2(line.substr(pos));
      if (!(ss2 >> unit >> load >> active >> sub)) continue;
      if (!util::endsWith(unit, ".service")) continue;
      std::getline(ss2, desc);
    } else {
      std::getline(ss, desc);
    }
    if (!managedService(unit)) continue;
    Json j = Json::object();
    j["unit"] = unit;
    j["load"] = load;
    j["active"] = active;
    j["sub"] = sub;
    j["description"] = util::trim(desc);
    j["enabled"] = enabledStates.count(unit) ? enabledStates[unit] : "";
    arr.push(j);
  }
  return Response::ok(arr);
}

Response servicesAction(Request &req) {
  auto body = req.json();
  std::string unit = body.at("unit").str();
  std::string action = body.at("action").str();
  check(managedService(unit), "该服务不在面板管理范围内", 403);
  check(validServiceUnitName(unit), "无效的服务名");
  check(action == "start" || action == "stop" || action == "restart" || action == "reload" || action == "enable" ||
            action == "disable",
        "未知操作");
  auto r = util::execArgs({"systemctl", action, unit}, 40);
  Json j = Json::object();
  j["output"] = r.out;
  j["ok"] = r.code == 0;
  return Response::ok(j);
}

Response servicesLogs(Request &req) {
  std::string unit = req.queryParam("unit");
  check(managedService(unit), "该服务不在面板管理范围内", 403);
  check(validServiceUnitName(unit), "无效的服务名");
  auto r = util::execArgs({"journalctl", "-u", unit, "-n", "200", "--no-pager"}, 15);
  Json j = Json::object();
  j["output"] = r.out;
  return Response::ok(j);
}

// ------------------------- remote app store -------------------------

constexpr size_t kMaxStoreCatalogBytes = 2u * 1024 * 1024;
constexpr size_t kMaxStoreScriptBytes = 256u * 1024;
constexpr int64_t kStoreCacheTtlSec = 300;

// Filter the actual sockaddr libcurl is about to connect to. A separate
// DNS preflight would be vulnerable to a different answer on the second lookup.
curl_socket_t storeSocket(void *, curlsocktype purpose, struct curl_sockaddr *addr) {
  if (purpose != CURLSOCKTYPE_IPCXN) return CURL_SOCKET_BAD;
  if (addr->family == AF_INET) {
    auto ip = ntohl(reinterpret_cast<const sockaddr_in *>(&addr->addr)->sin_addr.s_addr);
    auto a = ip >> 24, b = (ip >> 16) & 255, c = (ip >> 8) & 255;
    if (!a || a == 10 || a == 127 || a >= 224 || (a == 100 && b >= 64 && b <= 127) ||
        (a == 169 && b == 254) || (a == 172 && b >= 16 && b <= 31) ||
        (a == 192 && (b == 0 || b == 168 || (b == 88 && c == 99))) ||
        (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) ||
        (a == 203 && b == 0 && c == 113) || ip == 0xa83f8110) return CURL_SOCKET_BAD;
  } else if (addr->family == AF_INET6) {
    const auto *p = reinterpret_cast<const sockaddr_in6 *>(&addr->addr)->sin6_addr.s6_addr;
    // Global unicast only, excluding special-purpose and transition prefixes.
    if ((p[0] & 0xe0) != 0x20 || (p[0] == 0x20 && (p[1] == 2 ||
        (p[1] == 1 && (p[2] < 2 || (p[2] == 0x0d && p[3] == 0xb8)))))) return CURL_SOCKET_BAD;
  } else return CURL_SOCKET_BAD;
  return ::socket(addr->family, addr->socktype | SOCK_CLOEXEC, addr->protocol);
}

// The catalog carries two signatures over the same bytes: the classical
// Ed25519 one and the post-quantum ML-DSA-65 one.
struct StoreHeaders {
  std::string classical;
  std::string pq;
};

size_t storeHeader(char *ptr, size_t size, size_t n, void *out) {
  size_t len = size * n;
  auto *headers = static_cast<StoreHeaders *>(out);
  // The post-quantum header extends the classical prefix, so it is matched first.
  const std::string pqPrefix = "x-wushang-signature-pq:";
  const std::string prefix = "x-wushang-signature:";
  if (len >= pqPrefix.size() && util::lower(std::string(ptr, pqPrefix.size())) == pqPrefix)
    headers->pq = util::trim(std::string(ptr + pqPrefix.size(), len - pqPrefix.size()));
  else if (len >= prefix.size() && util::lower(std::string(ptr, prefix.size())) == prefix)
    headers->classical = util::trim(std::string(ptr + prefix.size(), len - prefix.size()));
  return len;
}

std::string storePublicKey(const std::string &url) {
  if (url == kDefaultAppStoreUrl) return kOfficialStorePublicKey;
  constexpr auto path = "/etc/wushang/app-store.pub";
  std::error_code ec;
  if (!fs::exists(path, ec) && !ec) return {};
  auto key = util::trim(util::readSmall(path, 256));
  // An unreadable or malformed configured key must never disable verification.
  return key.empty() ? "invalid" : key;
}

// ML-DSA-65 public key of the source, hex encoded (1952 bytes -> 3904 chars).
std::string storePublicKeyPq(const std::string &url) {
  if (url == kDefaultAppStoreUrl) return kOfficialStorePublicKeyPq;
  constexpr auto path = "/etc/wushang/app-store.pub.pq";
  std::error_code ec;
  if (!fs::exists(path, ec) && !ec) return {};
  auto key = util::trim(util::readSmall(path, 8192));
  return key.empty() ? "invalid" : key;
}

bool storeRequiresPq() { return pq::storeMode() == pq::Mode::PqOnly; }

StoreCatalog storeCache(const Db::Row &row) {
  auto url = row.get("url");
  if (!validStoreSourceUrl(url)) return {};
  return cachedStoreCatalog(row.get("cached_json"), storePublicKey(url), storePublicKeyPq(url), storeRequiresPq());
}

struct CurlLimitedBuf {
  std::string data;
  size_t limit = kMaxStoreCatalogBytes;
  bool overflow = false;
};

size_t curlWriteLimited(char *ptr, size_t size, size_t nmemb, void *userdata) {
  auto *buf = static_cast<CurlLimitedBuf *>(userdata);
  size_t bytes = size * nmemb;
  if (bytes > buf->limit || buf->data.size() + bytes > buf->limit) {
    buf->overflow = true;
    return 0;
  }
  buf->data.append(ptr, bytes);
  return bytes;
}

std::string httpGetLimited(const std::string &url, int timeoutSec, size_t maxBytes, long *status,
                           std::string *errOut, StoreHeaders &headers) {
  CurlLimitedBuf buf;
  buf.limit = maxBytes;
  CURL *c = curl_easy_init();
  if (!c) {
    if (errOut) *errOut = "无法初始化 HTTP 客户端";
    return "";
  }
  char errBuf[CURL_ERROR_SIZE] = {};
  curl_easy_setopt(c, CURLOPT_URL, url.c_str());
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, curlWriteLimited);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &buf);
  curl_easy_setopt(c, CURLOPT_ERRORBUFFER, errBuf);
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 10L);
  curl_easy_setopt(c, CURLOPT_TIMEOUT, long(timeoutSec));
  curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
  if (curl_easy_setopt(c, CURLOPT_PROXY, "") != CURLE_OK ||
      curl_easy_setopt(c, CURLOPT_OPENSOCKETFUNCTION, storeSocket) != CURLE_OK ||
      curl_easy_setopt(c, CURLOPT_HEADERFUNCTION, storeHeader) != CURLE_OK ||
      curl_easy_setopt(c, CURLOPT_HEADERDATA, &headers) != CURLE_OK) {
    curl_easy_cleanup(c);
    return {};
  }
  curl_easy_setopt(c, CURLOPT_USERAGENT, "wushang-agent-appstore/1.0");
  CURLcode rc = curl_easy_perform(c);
  long code = 0;
  curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
  if (status) *status = code;
  curl_easy_cleanup(c);
  if (buf.overflow) {
    if (errOut) *errOut = "响应内容超出大小限制";
    return "";
  }
  if (rc != CURLE_OK) {
    if (errOut) *errOut = errBuf[0] ? std::string(errBuf) : curl_easy_strerror(rc);
    return "";
  }
  if (code < 200 || code >= 300) {
    if (errOut) *errOut = "HTTP 状态码 " + std::to_string(code);
    return "";
  }
  return buf.data;
}

bool validStoreArchToken(const std::string &tok) {
  if (tok.empty() || tok.size() > 32) return false;
  for (unsigned char c : tok) {
    if (!(std::isalnum(c) || c == '_' || c == '+' || c == '-')) return false;
  }
  return true;
}

bool isArchSupported(const Json &archArr, const std::string &hostArch) {
  if (!archArr.isArray() || archArr.arr().empty() || hostArch.empty()) return true;
  for (const auto &item : archArr.arr()) {
    std::string a = util::lower(util::trim(item.str()));
    if (a.empty() || a == "all" || a == "any" || a == hostArch) return true;
    if (a == "x86_64" && hostArch == "amd64") return true;
    if (a == "aarch64" && hostArch == "arm64") return true;
  }
  return false;
}

StoreCatalog syncStoreSourceRow(const Db::Row &row, std::string &errOut) {
  std::string id = row.get("id");
  std::string url = row.get("url");
  int64_t now = util::nowSec();
  // Every outcome stamps last_sync: a source that keeps failing must not be
  // retried on every single list request, which would block the whole page on
  // the HTTP timeout until the cache TTL expires.
  auto markFailed = [&](const std::string &err) {
    errOut = err;
    db().insert("UPDATE app_store_sources SET last_error=?, last_sync=? WHERE id=? AND url=?", {errOut, std::to_string(now), id, url});
    return storeCache(row);
  };
  if (!validStoreSourceUrl(url)) return markFailed("应用商店源地址无效");
  long status = 0;
  auto key = storePublicKey(url);
  if (!key.empty() && decodeStoreHex(key, 32).empty()) return markFailed("商店公钥无效，请检查 /etc/wushang/app-store.pub");
  auto pqKey = storePublicKeyPq(url);
  if (!pqKey.empty() && decodeStoreHex(pqKey, pq::kMlDsa65PublicKeyBytes).empty())
    return markFailed("商店后量子公钥无效，请检查 /etc/wushang/app-store.pub.pq");
  std::string fetchErr;
  StoreHeaders headers;
  std::string body = httpGetLimited(url, 15, kMaxStoreCatalogBytes, &status, &fetchErr, headers);
  if (body.empty()) return markFailed(fetchErr.empty() ? "获取应用商店源失败" : fetchErr);
  Json apps;
  std::string storeName;
  std::string parseErr;
  auto catalog = checkStoreCatalog(std::move(body), headers.classical, headers.pq, key, pqKey, storeRequiresPq(),
                                   parseErr);
  if (catalog.body.empty()) return markFailed(parseErr);
  if (!parseAppStoreCatalog(catalog.body, apps, storeName, parseErr))
    return markFailed(parseErr.empty() ? "应用商店 JSON 格式无效" : parseErr);
  errOut.clear();
  auto signature = headers.classical;
  if (decodeStoreHex(signature, 64).empty()) signature = "unverified";
  auto pqSignature = headers.pq;
  if (decodeStoreHex(pqSignature, pq::kMlDsa65SignatureBytes).empty()) pqSignature = "none";
  db().insert("UPDATE app_store_sources SET cached_json=?, last_sync=?, last_error='' WHERE id=? AND url=?",
              {signature + "\n" + pqSignature + "\n" + catalog.body, std::to_string(now), id, url});
  return catalog;
}

// True when a source is due for a refresh: never synced, or the cache TTL has
// expired. A failed attempt counts as an attempt, so an unreachable source is
// retried on the TTL instead of on every request.
bool storeSourceDue(const Db::Row &row, int64_t now, bool refresh) {
  if (refresh || row.get("last_error") == "请先配置可信公钥 /etc/wushang/app-store.pub") return true;
  int64_t lastSync = row.getInt("last_sync");
  return lastSync <= 0 || now - lastSync >= kStoreCacheTtlSec;
}

Json sourceRowToJson(const Db::Row &r) {
  Json j = Json::object();
  j["id"] = r.getInt("id");
  j["name"] = r.get("name");
  j["url"] = r.get("url");
  j["enabled"] = r.getInt("enabled") == 1;
  j["builtin"] = r.getInt("builtin") == 1;
  j["last_sync"] = r.getInt("last_sync");
  j["last_error"] = r.get("last_error");
  j["created"] = r.getInt("created");
  return j;
}

struct ResolvedStoreApp {
  bool trusted = false;
  int64_t sourceId = 0;
  std::string id;
  std::string name;
  std::string version;
  std::string installType;
  std::string installCommand;
  std::string sourceUrl, installHash, uninstallHash;
  std::string uninstallCommand;
  std::string checkPath;
  std::string serviceName;
  Json arch = Json::array();
};

bool resolveStoreApp(const std::string &appId, int64_t sourceIdFilter, bool refresh, ResolvedStoreApp &out,
                     std::string &errOut) {
  std::vector<Db::Row> sources = sourceIdFilter > 0
                                     ? db().query("SELECT * FROM app_store_sources WHERE id=?", {std::to_string(sourceIdFilter)})
                                     : db().query("SELECT * FROM app_store_sources WHERE enabled=1 ORDER BY builtin DESC, id ASC");
  int64_t now = util::nowSec();
  for (const auto &s : sources) {
    if (!s.getInt("enabled")) continue;
    StoreCatalog catalog;
    if (storeSourceDue(s, now, refresh)) {
      std::string syncErr;
      catalog = syncStoreSourceRow(s, syncErr);
      if (!syncErr.empty()) {
        errOut = syncErr;
        continue;
      }
    } else if (s.get("last_error").empty()) {
      catalog = storeCache(s);
    }
    if (catalog.body.empty() || (!sourceIdFilter && !catalog.trusted)) continue;
    Json apps;
    std::string storeName, parseErr;
    if (!parseAppStoreCatalog(catalog.body, apps, storeName, parseErr)) continue;
    for (const auto &a : apps.arr()) {
      if (a.at("id").str() != appId) continue;
      out.trusted = catalog.trusted;
      out.sourceId = s.getInt("id");
      out.id = a.at("id").str();
      out.name = a.at("name").str();
      out.version = a.at("version").str();
      out.installType = a.at("install_type").str("script");
      out.installCommand = a.at("install_command").str();
      out.sourceUrl = s.get("url");
      out.installHash = a.at("install_sha256").str();
      out.uninstallHash = a.at("uninstall_sha256").str();
      out.uninstallCommand = a.at("uninstall_command").str();
      out.checkPath = a.at("check_path").str();
      out.serviceName = a.at("service_name").str();
      out.arch = a.at("arch");
      return true;
    }
  }
  if (errOut.empty()) errOut = "在已启用的应用商店源中未找到软件：" + appId;
  return false;
}

struct TempScriptGuard {
  std::string path;
  ~TempScriptGuard() {
    if (!path.empty()) ::unlink(path.c_str());
  }
};

std::string normalizeScriptBody(std::string script) {
  script = util::replaceAll(script, "\r\n", "\n");
  script = util::replaceAll(script, "\r", "\n");
  if (!util::startsWith(script, "#!")) {
    script = "#!/usr/bin/env bash\nset -euo pipefail\n" + script;
  }
  if (!script.empty() && script.back() != '\n') script.push_back('\n');
  return script;
}

int runTempStoreScript(Task &t, const std::string &script, const std::string &label) {
  std::string path = dataDir() + "/store-" + util::randomHex(12) + ".sh";
  TempScriptGuard guard{path};
  std::string err;
  if (!util::writeFileAtomic(path, normalizeScriptBody(script), 0700, &err)) {
    t.append("写入临时脚本失败：" + err);
    return 1;
  }
  t.append("开始执行" + label + "脚本...");
  std::string cmd = "bash " + util::shellEscapeArg(path);
  return taskRun(t, cmd);
}

Response softwareStoreList(Request &req) {
  bool refresh = req.queryParam("refresh") == "1" || req.queryParam("refresh") == "true";
  int64_t now = util::nowSec();
  std::string hostArch = currentHostArch();

  std::map<std::string, Db::Row> installedMap;
  for (const auto &r : db().query("SELECT * FROM app_store_installed")) {
    installedMap[r.get("app_id")] = r;
  }

  Json sourcesOut = Json::array();
  Json appsOut = Json::array();
  std::set<std::string> seenAppIds;

  auto rows = db().query("SELECT * FROM app_store_sources ORDER BY builtin DESC, id ASC");
  for (const auto &r : rows) {
    bool enabled = r.getInt("enabled") == 1;
    StoreCatalog cached;
    int64_t lastSync = r.getInt("last_sync");
    std::string lastErr = r.get("last_error");
    if (enabled && storeSourceDue(r, now, refresh)) {
      cached = syncStoreSourceRow(r, lastErr);
      auto updated = db().query("SELECT last_sync, last_error FROM app_store_sources WHERE id=?", {r.get("id")});
      if (!updated.empty()) {
        lastSync = updated[0].getInt("last_sync");
        lastErr = updated[0].get("last_error");
      }
    } else if (enabled) {
      cached = storeCache(r);
    }
    Json sj = sourceRowToJson(r);
    sj["trusted"] = cached.trusted;
    sj["last_sync"] = lastSync;
    sj["last_error"] = lastErr;
    sourcesOut.push(sj);

    if (!enabled || cached.body.empty()) continue;
    Json parsedApps;
    std::string storeName, parseErr;
    if (!parseAppStoreCatalog(cached.body, parsedApps, storeName, parseErr)) continue;

    for (auto &a : parsedApps.arr()) {
      std::string appId = a.at("id").str();
      std::string dedupKey = r.get("id") + ":" + appId;
      if (seenAppIds.count(dedupKey)) continue;
      seenAppIds.insert(dedupKey);

      Json item = a;
      item["source_id"] = r.getInt("id");
      item["source_name"] = r.get("name");
      item["source_url"] = r.get("url");
      item["trusted"] = cached.trusted;
      // Bind review to the bytes displayed, not a digest chosen by an unverified publisher.
      if (!cached.trusted) {
        item["install_sha256"] = util::sha256Hex(a.at("install_command").str());
        item["uninstall_sha256"] = util::sha256Hex(a.at("uninstall_command").str());
      }
      item["arch_supported"] = isArchSupported(a.at("arch"), hostArch);

      // Unverified metadata must not probe host paths or select a systemd unit.
      std::string checkPath = cached.trusted ? a.at("check_path").str() : "";
      std::string serviceName = cached.trusted ? a.at("service_name").str() : "";
      bool hasDbRecord = installedMap.count(appId) > 0 && installedMap[appId].getInt("source_id") == r.getInt("id");
      std::string installedVer;
      if (hasDbRecord) {
        const auto &ir = installedMap[appId];
        installedVer = ir.get("version");
        if (checkPath.empty()) checkPath = ir.get("check_path");
        if (serviceName.empty()) serviceName = ir.get("service_name");
      }
      bool pathOk = !checkPath.empty() && pathExecutable(checkPath);
      bool installed = hasDbRecord || pathOk;
      bool running = !serviceName.empty() && systemdActive(serviceName);
      bool updateAvail = installed && !installedVer.empty() && installedVer != a.at("version").str();

      item["installed"] = installed;
      item["installed_version"] = installedVer;
      item["update_available"] = updateAvail;
      item["running"] = running;
      item["check_path"] = checkPath;
      item["service_name"] = serviceName;
      appsOut.push(item);
    }
  }

  Json out = Json::object();
  out["host_arch"] = hostArch;
  out["default_source_url"] = kDefaultAppStoreUrl;
  out["sources"] = sourcesOut;
  out["apps"] = appsOut;
  return Response::ok(out);
}

Response softwareStoreSync(Request &req) {
  int64_t sourceId = 0;
  if (!req.body.empty()) {
    try {
      auto body = req.json();
      if (body.contains("source_id")) sourceId = body.at("source_id").asInt(0);
    } catch (...) {
      fail("参数格式错误");
    }
  }
  auto rows = sourceId > 0 ? db().query("SELECT * FROM app_store_sources WHERE id=?", {std::to_string(sourceId)})
                           : db().query("SELECT * FROM app_store_sources WHERE enabled=1 ORDER BY builtin DESC, id ASC");
  if (sourceId > 0) check(!rows.empty(), "应用商店源不存在", 404);
  Json results = Json::array();
  for (const auto &r : rows) {
    std::string err;
    syncStoreSourceRow(r, err);
    Json item = Json::object();
    item["id"] = r.getInt("id");
    item["name"] = r.get("name");
    item["ok"] = err.empty();
    item["error"] = err;
    results.push(item);
  }
  return Response::ok(results);
}

Response softwareStoreSourcesList(Request &req) {
  (void)req;
  Json arr = Json::array();
  for (const auto &r : db().query("SELECT * FROM app_store_sources ORDER BY builtin DESC, id ASC")) {
    arr.push(sourceRowToJson(r));
  }
  return Response::ok(arr);
}

Response softwareStoreSourcesAdd(Request &req) {
  auto body = req.json();
  std::string name = util::trim(body.at("name").str());
  std::string url = util::trim(body.at("url").str());
  bool enabled = body.contains("enabled") ? body.at("enabled").asBool(true) : true;
  check(!name.empty() && name.size() <= 128, "请填写商店源名称（1-128 字节）");
  checkNoNewline(name, "商店源名称不能包含换行符");
  check(validStoreSourceUrl(url), "商店源地址必须是有效的公网 HTTPS 域名地址");
  check(db().query("SELECT id FROM app_store_sources WHERE url=?", {url}).empty(), "该商店源地址已存在");
  int64_t now = util::nowSec();
  int64_t id = db().insert("INSERT INTO app_store_sources(name,url,enabled,builtin,created) VALUES(?,?,?,0,?)",
                           {name, url, enabled ? "1" : "0", std::to_string(now)});
  auto rows = db().query("SELECT * FROM app_store_sources WHERE id=?", {std::to_string(id)});
  if (enabled && !rows.empty()) {
    std::string syncErr;
    syncStoreSourceRow(rows[0], syncErr);
    rows = db().query("SELECT * FROM app_store_sources WHERE id=?", {std::to_string(id)});
  }
  auditLog("software.store.source.add", name, "ok", url, &req);
  return Response::ok(rows.empty() ? Json::object() : sourceRowToJson(rows[0]));
}

Response softwareStoreSourcesUpdate(Request &req) {
  int64_t id = 0;
  try {
    id = std::stoll(req.param("id"));
  } catch (...) {
    fail("无效的商店源 ID");
  }
  auto rows = db().query("SELECT * FROM app_store_sources WHERE id=?", {std::to_string(id)});
  check(!rows.empty(), "应用商店源不存在", 404);
  auto body = req.json();
  std::string name = body.contains("name") ? util::trim(body.at("name").str()) : rows[0].get("name");
  std::string url = body.contains("url") ? util::trim(body.at("url").str()) : rows[0].get("url");
  bool enabled = body.contains("enabled") ? body.at("enabled").asBool() : (rows[0].getInt("enabled") == 1);
  check(!name.empty() && name.size() <= 128, "请填写商店源名称（1-128 字节）");
  checkNoNewline(name, "商店源名称不能包含换行符");
  check(validStoreSourceUrl(url), "商店源地址必须是有效的公网 HTTPS 域名地址");
  auto dup = db().query("SELECT id FROM app_store_sources WHERE url=? AND id<>?", {url, std::to_string(id)});
  check(dup.empty(), "该商店源地址已被其他源使用");
  bool urlChanged = url != rows[0].get("url");
  if (urlChanged) {
    db().insert("UPDATE app_store_sources SET name=?,url=?,enabled=?,cached_json='',last_sync=0,last_error='' WHERE id=?",
                {name, url, enabled ? "1" : "0", std::to_string(id)});
  } else {
    db().insert("UPDATE app_store_sources SET name=?,enabled=? WHERE id=?",
                {name, enabled ? "1" : "0", std::to_string(id)});
  }
  auto updated = db().query("SELECT * FROM app_store_sources WHERE id=?", {std::to_string(id)});
  if (urlChanged && enabled && !updated.empty()) {
    std::string syncErr;
    syncStoreSourceRow(updated[0], syncErr);
    updated = db().query("SELECT * FROM app_store_sources WHERE id=?", {std::to_string(id)});
  }
  auditLog("software.store.source.update", name, "ok", url, &req);
  return Response::ok(updated.empty() ? Json::object() : sourceRowToJson(updated[0]));
}

Response softwareStoreSourcesDelete(Request &req) {
  int64_t id = 0;
  try {
    id = std::stoll(req.param("id"));
  } catch (...) {
    fail("无效的商店源 ID");
  }
  auto rows = db().query("SELECT * FROM app_store_sources WHERE id=?", {std::to_string(id)});
  check(!rows.empty(), "应用商店源不存在", 404);
  check(rows[0].getInt("builtin") != 1, "默认内置商店源不允许删除，可选择停用");
  db().insert("DELETE FROM app_store_sources WHERE id=?", {std::to_string(id)});
  auditLog("software.store.source.delete", rows[0].get("name"), "ok", rows[0].get("url"), &req);
  Json j = Json::object();
  j["deleted"] = true;
  return Response::ok(j);
}

void logStoreResult(const std::string &action, const ResolvedStoreApp &app, const Task &task,
                    const std::string &hash, int rc) {
  // Group the public digest so credential redaction does not remove it.
  auto fingerprint = hash.substr(0, 16) + ":" + hash.substr(16, 16) + ":" + hash.substr(32, 16) + ":" + hash.substr(48);
  Request actor;
  actor.user = task.user;
  auditLog("software.store." + action + ".result", app.id, rc == 0 ? "ok" : "error",
           "sha256=" + fingerprint + " " + app.sourceUrl, &actor);
}

// Version 2 supplies complete inline scripts. No execution path downloads
// a second URL or trusts the uninstall command stored by older versions.
std::string approvedScript(const Json &body, const std::string &script, const std::string &hash) {
  check(!script.empty() && script.size() <= kMaxStoreScriptBytes && script.find('\0') == std::string::npos,
        "商店脚本缺失或无效");
  check(normalizeScriptBody(script) == script && util::sha256Hex(script) == hash, "脚本摘要校验失败");
  check(body.at("sha256").str() == hash, "脚本已变化，请刷新并重新确认", 409);
  return script;
}

StoreConfirmations storeConfirmations;

Response softwareStoreReview(Request &req) {
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  auto body = req.json();
  StoreConfirmations::Review review{auth::tokenHash(req.session_token), body.at("action").str(), body.at("id").str(),
                                    body.at("source_url").str(), body.at("sha256").str(), body.at("source_id").asInt()};
  check(review.action == "install" || review.action == "uninstall", "未知商店操作");
  check(validStoreAppId(review.appId) && review.sourceId > 0 && validStoreSourceUrl(review.sourceUrl) &&
            !decodeStoreHex(review.sha256, 32).empty(), "商店来源或脚本摘要无效");
  auto token = util::randomHex(24);
  check(storeConfirmations.issue(token, review), "待确认的商店操作过多，请稍后重试", 429);
  Json out = Json::object();
  out["token"] = token;
  return Response::ok(out);
}

void confirmStoreRisk(const Request &req, const Json &body, const ResolvedStoreApp &app, const std::string &action,
                      StoreConfirmations::Clock::time_point submitted) {
  if (app.trusted) return;
  StoreConfirmations::Review review{auth::tokenHash(req.session_token), action, app.id, app.sourceUrl,
                                    body.at("sha256").str(), app.sourceId};
  check(storeConfirmations.consume(body.at("risk_token").str(), review, submitted),
        "商店源未经验证，请重新核对来源和脚本，等待 5 秒后确认风险", 409);
  auditLog("software.store." + action + ".risk", app.id, "confirmed", app.sourceUrl, &req);
}

Response softwareStoreInstall(Request &req) {
  auto submitted = StoreConfirmations::Clock::now();
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  auto body = req.json();
  std::string appId = util::trim(body.at("id").str());
  int64_t sourceId = body.contains("source_id") ? body.at("source_id").asInt(0) : 0;
  check(validStoreAppId(appId), "软件标识无效");
  check(sourceId > 0, "请选择商店源");

  ResolvedStoreApp app;
  std::string err;
  if (!resolveStoreApp(appId, sourceId, true, app, err)) fail(err, 404);
  std::string hostArch = currentHostArch();
  check(isArchSupported(app.arch, hostArch), "当前系统架构（" + hostArch + "）不在该软件支持范围内");

  std::string script = approvedScript(body, app.installCommand, app.installHash);
  confirmStoreRisk(req, body, app, "install", submitted);

  TaskOptions opt;
  opt.lockKey = "store:" + app.id;
  opt.user = req.user;
  auto task = startTask("安装 " + app.name + " v" + app.version, "install",
                        [app, script](Task &t) {
                          int rc = runTempStoreScript(t, script, "安装");
                          logStoreResult("install", app, t, app.installHash, rc);
                          if (rc == 0) {
                            int64_t now = util::nowSec();
                            db().insert(
                                "INSERT INTO app_store_installed(app_id,source_id,name,version,service_name,check_path,"
                                "uninstall_command,installed_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?) "
                                "ON CONFLICT(app_id) DO UPDATE SET source_id=excluded.source_id,"
                                "name=excluded.name,version=excluded.version,service_name=excluded.service_name,"
                                "check_path=excluded.check_path,uninstall_command=excluded.uninstall_command,"
                                "updated_at=excluded.updated_at",
                                {app.id, std::to_string(app.sourceId), app.name, app.version, app.serviceName,
                                 app.checkPath, app.uninstallCommand, std::to_string(now), std::to_string(now)});
                          }
                          return rc;
                        },
                        opt);
  check(task != nullptr, "该软件已有安装任务正在执行，请等待其完成");
  auditLog("software.store.install", app.id, "queued", app.sourceUrl, &req);
  return Response::ok(taskToJson(*task));
}

Response softwareStoreUninstall(Request &req) {
  auto submitted = StoreConfirmations::Clock::now();
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  auto body = req.json();
  std::string appId = util::trim(body.at("id").str());
  check(validStoreAppId(appId), "软件标识无效");

  auto sourceId = body.at("source_id").asInt();
  check(sourceId > 0, "请选择商店源");
  auto installed = db().query("SELECT source_id FROM app_store_installed WHERE app_id=?", {appId});
  check(installed.empty() || installed.front().getInt("source_id") == sourceId, "卸载来源与安装来源不一致");
  ResolvedStoreApp app;
  std::string err;
  if (!resolveStoreApp(appId, sourceId, true, app, err)) fail(err, 404);
  auto appName = app.name;
  auto uninstallCmd = approvedScript(body, app.uninstallCommand, app.uninstallHash);
  confirmStoreRisk(req, body, app, "uninstall", submitted);

  TaskOptions opt;
  opt.lockKey = "store:" + appId;
  opt.user = req.user;
  auto task = startTask("卸载 " + appName, "uninstall",
                        [appId, app, uninstallCmd](Task &t) {
                          int rc = runTempStoreScript(t, uninstallCmd, "卸载");
                          logStoreResult("uninstall", app, t, app.uninstallHash, rc);
                          if (rc == 0) {
                            db().insert("DELETE FROM app_store_installed WHERE app_id=?", {appId});
                          }
                          return rc;
                        },
                        opt);
  check(task != nullptr, "该软件已有任务正在执行，请等待其完成");
  auditLog("software.store.uninstall", appId, "queued", app.sourceUrl, &req);
  return Response::ok(taskToJson(*task));
}

Response softwareStoreAction(Request &req) {
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  auto body = req.json();
  std::string appId = util::trim(body.at("id").str());
  std::string action = util::trim(body.at("action").str());
  check(validStoreAppId(appId), "软件标识无效");
  check(action == "start" || action == "stop" || action == "restart" || action == "reload", "未知操作");

  std::string serviceName;
  auto installedRows = db().query("SELECT service_name FROM app_store_installed WHERE app_id=?", {appId});
  if (!installedRows.empty()) serviceName = installedRows[0].get("service_name");
  if (serviceName.empty()) {
    ResolvedStoreApp app;
    std::string err;
    if (resolveStoreApp(appId, 0, false, app, err)) serviceName = app.serviceName;
  }
  check(!serviceName.empty() && validStoreServiceName(serviceName), "该软件未配置可管理的 systemd 服务");
  auto r = util::execArgs({"systemctl", action, serviceName}, 30);
  auditLog("software.store.action", appId, r.code == 0 ? "ok" : "error", action + " " + serviceName, &req);
  Json j = Json::object();
  j["output"] = r.out;
  j["ok"] = r.code == 0;
  return Response::ok(j);
}

} // namespace

std::string parseNodeVersion(const std::string &raw) {
  std::string s = util::trim(raw);
  if (s.empty()) return "";
  auto eol = s.find('\n');
  if (eol != std::string::npos) s = util::trim(s.substr(0, eol));
  if (s.size() > 1 && (s[0] == 'v' || s[0] == 'V')) s = s.substr(1);
  if (!webserver::validVersion(s)) return "";
  return "v" + s;
}

std::vector<ManagedNodeVersion> scanManagedNodeVersions(const std::string &rootDir) {
  std::vector<ManagedNodeVersion> out;
  std::error_code ec;
  if (!fs::is_directory(rootDir, ec)) return out;
  for (const auto &e : fs::directory_iterator(rootDir, ec)) {
    if (!e.is_directory(ec)) continue;
    std::string name = e.path().filename().string();
    if (!util::startsWith(name, "v") || name.size() < 2) continue;
    std::string ver = name.substr(1);
    if (!webserver::validVersion(ver)) continue;
    std::string binPath = (e.path() / "bin" / "node").string();
    if (!pathExecutable(binPath)) continue;
    out.push_back({ver, e.path().string()});
  }
  std::sort(out.begin(), out.end(), [](const ManagedNodeVersion &a, const ManagedNodeVersion &b) {
    return webserver::compareVersions(a.version, b.version) > 0;
  });
  return out;
}

std::string currentManagedNodeVersion(const std::string &symlinkPath, const std::string &rootDir) {
  std::error_code ec;
  auto target = fs::read_symlink(symlinkPath, ec);
  if (ec) return "";
  std::string s = target.string();
  std::string prefix = rootDir;
  if (!prefix.empty() && prefix.back() != '/') prefix.push_back('/');
  prefix += "v";
  auto p = s.find(prefix);
  if (p == std::string::npos) return "";
  std::string rest = s.substr(p + prefix.size());
  auto slash = rest.find('/');
  std::string ver = slash == std::string::npos ? rest : rest.substr(0, slash);
  if (!webserver::validVersion(ver)) return "";
  if (!pathExecutable(s)) return "";
  return ver;
}

bool validStoreSourceUrl(const std::string &url) {
  if (url.empty() || url.size() > 512) return false;
  if (!util::startsWith(url, "https://")) return false;
  for (unsigned char c : url)
    if (c <= 0x20 || c >= 0x7f || c == '\\' || c == '#') return false;
  const std::string host = url.substr(8, url.find_first_of("/?", 8) - 8);
  static const std::regex domain(R"(^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}(:[0-9]{1,5})?$)");
  return std::regex_match(host, domain);
}

bool validStoreAppId(const std::string &id) {
  if (id.empty() || id.size() > 64) return false;
  if (!std::isalnum(static_cast<unsigned char>(id[0]))) return false;
  for (unsigned char c : id) {
    if (!(std::isalnum(c) || c == '.' || c == '_' || c == '-')) return false;
  }
  return true;
}

bool validStoreCheckPath(const std::string &path) {
  if (path.empty()) return true;
  if (path.size() > 256 || path[0] != '/') return false;
  if (path.find("..") != std::string::npos) return false;
  for (unsigned char c : path) {
    if (!(std::isalnum(c) || c == '/' || c == '.' || c == '_' || c == '@' || c == '+' || c == '-')) return false;
  }
  return true;
}

bool validStoreServiceName(const std::string &unit) {
  if (unit.empty()) return true;
  if (unit.size() > 128 || unit[0] == '-') return false;
  for (unsigned char c : unit) {
    if (!(std::isalnum(c) || c == '@' || c == '.' || c == '_' || c == '-')) return false;
  }
  return true;
}

std::string currentHostArch() {
  struct utsname uts {};
  if (::uname(&uts) != 0) return "";
  std::string m = util::lower(uts.machine);
  if (m == "x86_64" || m == "amd64") return "amd64";
  if (m == "aarch64" || m == "arm64") return "arm64";
  if (util::startsWith(m, "armv7")) return "armv7";
  return m;
}

bool parseAppStoreCatalog(const std::string &body, Json &appsOut, std::string &storeNameOut, std::string &err) {
  appsOut = Json::array();
  storeNameOut.clear();
  Json root;
  try {
    root = Json::parse(body);
  } catch (const std::exception &e) {
    err = std::string("JSON 解析失败：") + e.what();
    return false;
  }
  const Json *arr = nullptr;
  if (root.isObject() && root.contains("apps") && root.at("apps").isArray()) {
    arr = &root.at("apps");
    storeNameOut = root.at("name").str();
  } else if (root.isArray()) {
    arr = &root;
  } else {
    err = "应用商店 JSON 必须是包含 apps 数组的对象或数组";
    return false;
  }

  for (const auto &raw : arr->arr()) {
    if (!raw.isObject()) continue;
    std::string id = util::trim(raw.at("id").str());
    std::string name = util::trim(raw.at("name").str());
    std::string version = util::trim(raw.at("version").str());
    std::string installCmd = raw.at("install_command").str();
    std::string scriptUrl = util::trim(raw.at("install_script_url").str());
    if (!validStoreAppId(id) || name.empty() || version.empty()) continue;
    if (installCmd.empty() && !validStoreSourceUrl(scriptUrl)) continue;

    std::string checkPath = util::trim(raw.at("check_path").str());
    if (!validStoreCheckPath(checkPath)) checkPath.clear();
    std::string serviceName = util::trim(raw.at("service_name").str());
    if (!validStoreServiceName(serviceName)) serviceName.clear();
    std::string homepage = util::trim(raw.at("homepage").str());
    if (!homepage.empty() && !validStoreSourceUrl(homepage)) homepage.clear();
    std::string installType = util::lower(util::trim(raw.at("install_type").str("script")));
    if (installType != "command" && installType != "script") installType = "script";

    Json arch = Json::array();
    if (raw.at("arch").isArray()) {
      for (const auto &a : raw.at("arch").arr()) {
        std::string tok = util::lower(util::trim(a.str()));
        if (validStoreArchToken(tok)) arch.push(tok);
      }
    } else if (raw.at("arch").isString()) {
      for (const auto &part : util::split(raw.at("arch").str(), ',')) {
        std::string tok = util::lower(util::trim(part));
        if (validStoreArchToken(tok)) arch.push(tok);
      }
    }

    Json item = Json::object();
    item["id"] = id;
    item["name"] = name;
    item["version"] = version;
    item["category"] = raw.at("category").str("通用");
    item["description"] = raw.at("description").str();
    item["homepage"] = homepage;
    item["arch"] = arch;
    item["install_type"] = installType;
    item["install_command"] = installCmd;
    item["install_sha256"] = raw.at("install_sha256").str();
    item["uninstall_sha256"] = raw.at("uninstall_sha256").str();
    item["install_script_url"] = validStoreSourceUrl(scriptUrl) ? scriptUrl : "";
    item["uninstall_command"] = raw.at("uninstall_command").str();
    item["check_path"] = checkPath;
    item["service_name"] = serviceName;
    item["updated_at"] = raw.at("updated_at").str();
    appsOut.push(item);
  }
  err.clear();
  return true;
}

void invalidateSoftwareCache() {
  auto &c = softwareCache();
  std::lock_guard lk(c.mu);
  c.data = Json();
  c.atMs = 0;
}

void registerSoftwareRoutes() {
  auto &r = router();
  r.add("GET", "/api/software", softwareList);
  r.add("GET", "/api/software/versions", softwareVersions);
  r.add("POST", "/api/software/install", softwareInstall);
  r.add("POST", "/api/software/action", softwareAction);
  r.add("POST", "/api/software/uninstall", softwareUninstall);
  r.add("POST", "/api/software/webserver", softwareSetWebServer);
  r.add("GET", "/api/software/store", softwareStoreList);
  r.add("POST", "/api/software/store/sync", softwareStoreSync);
  r.add("GET", "/api/software/store/sources", softwareStoreSourcesList);
  r.add("POST", "/api/software/store/sources", softwareStoreSourcesAdd);
  r.add("POST", "/api/software/store/sources/:id", softwareStoreSourcesUpdate);
  r.add("DELETE", "/api/software/store/sources/:id", softwareStoreSourcesDelete);
  r.add("POST", "/api/software/store/review", softwareStoreReview);
  r.add("POST", "/api/software/store/install", softwareStoreInstall);
  r.add("POST", "/api/software/store/uninstall", softwareStoreUninstall);
  r.add("POST", "/api/software/store/action", softwareStoreAction);
  r.add("GET", "/api/tasks", tasksList);
  r.add("GET", "/api/tasks/:id", taskDetail);
  r.add("POST", "/api/tasks/:id/cancel", taskCancel);
  r.add("POST", "/api/tasks/:id/retry", taskRetry);
  r.add("POST", "/api/tasks/:id/pause", taskPause);
  r.add("POST", "/api/tasks/:id/resume", taskResume);
  r.add("GET", "/api/node/versions", nodeVersions);
  r.add("POST", "/api/node/default", nodeSetDefault);
  r.add("GET", "/api/node/projects", nodeProjectsList);
  r.add("POST", "/api/node/projects", nodeProjectsCreate);
  r.add("POST", "/api/node/projects/:id/action", nodeProjectsAction);
  r.add("GET", "/api/services", servicesList);
  r.add("POST", "/api/services/action", servicesAction);
  r.add("GET", "/api/services/logs", servicesLogs);
}

} // namespace panel