#include "api.hpp"
#include "audit.hpp"
#include "webserver/manager.hpp"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <curl/curl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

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

std::string nginxVersionOf(const std::string &bin) {
  if (!pathExecutable(bin)) return "";
  auto r = util::execArgs({bin, "-v"}, 5);
  std::string out = util::trim(r.out);
  auto p = out.find(':');
  return p == std::string::npos ? out : util::trim(out.substr(p + 1));
}

Json webServerStatusJson(const std::string &id) {
  std::string prefix = "/www/server/" + id;
  std::string bin = id == "openresty" ? prefix + "/nginx/sbin/nginx" : prefix + "/sbin/nginx";
  std::string conf = id == "openresty" ? prefix + "/nginx/conf/nginx.conf" : prefix + "/conf/nginx.conf";
  std::string pidFile = (id == "openresty" ? prefix + "/nginx/logs/nginx.pid" : prefix + "/logs/nginx.pid");
  Json j = Json::object();
  j["id"] = id;
  j["name"] = id == "openresty" ? "OpenResty" : "Nginx";
  j["installed"] = pathExecutable(bin);
  j["path"] = prefix;
  j["bin"] = bin;
  j["conf"] = conf;
  j["version"] = nginxVersionOf(bin);
  std::string pid = util::trim(util::readSmall(pidFile, 32));
  bool running = false;
  if (!pid.empty()) running = util::isDir("/proc/" + pid);
  j["running"] = running;
  j["unit"] = id == "openresty" ? "openresty" : "wushang-nginx";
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

  Json nodes = Json::array();
  std::error_code ec;
  if (fs::is_directory("/www/server/nodejs", ec)) {
    for (auto &e : fs::directory_iterator("/www/server/nodejs", ec)) {
      auto name = e.path().filename().string();
      if (util::startsWith(name, "v")) {
        Json n = Json::object();
        n["version"] = name.substr(1);
        n["path"] = e.path().string();
        nodes.push(n);
      }
    }
  }
  Json nodeInfo = Json::object();
  nodeInfo["installed"] = !nodes.arr().empty();
  nodeInfo["versions"] = nodes;
  auto nv = util::execArgs({"node", "-v"}, 5);
  nodeInfo["version"] = nv.code == 0 ? util::trim(nv.out) : "";
  out["nodejs"] = nodeInfo;

  Json redis = Json::object();
  redis["installed"] = pathExecutable("/usr/bin/redis-server") || pathExecutable("/usr/local/bin/redis-server");
  redis["running"] = systemdActive("redis-server");
  redis["version"] = redis["installed"].asBool() ? util::trim(util::execArgs({"redis-server", "--version"}, 5).out) : "";
  out["redis"] = redis;

  Json docker = Json::object();
  docker["installed"] = pathExecutable("/usr/bin/docker") || pathExecutable("/usr/local/bin/docker");
  docker["running"] = systemdActive("docker");
  docker["version"] = docker["installed"].asBool() ? util::trim(util::execArgs({"docker", "--version"}, 5).out) : "";
  out["docker"] = docker;

  Json tools = Json::array();
  for (auto &t : toolList) {
    Json j = Json::object();
    j["id"] = t.pkg;
    j["name"] = t.name;
    j["description"] = t.desc;
    j["installed"] = dpkgInstalled(t.pkg);
    j["version"] = j["installed"].asBool() ? dpkgVersion(t.pkg) : "";
    tools.push(j);
  }
  out["tools"] = tools;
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
    std::string version = validateVersion(body.at("version").str("22.12.0"));
    std::string cmd;
    cmd += "set -e\nexport DEBIAN_FRONTEND=noninteractive\n";
    cmd += "dpkg -s xz-utils >/dev/null 2>&1 || (apt-get update -qq && apt-get install -y -qq xz-utils)\n";
    cmd += "mkdir -p /www/server/src /www/server/nodejs\ncd /www/server/src\n";
    cmd += "f=node-v" + version + "-linux-x64.tar.xz\n";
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
  return Response::ok(taskToJson(*task));
}

Response softwareAction(Request &req) {
  auto body = req.json();
  std::string id = body.at("id").str();
  std::string action = body.at("action").str();
  check(action == "start" || action == "stop" || action == "restart" || action == "reload", "未知操作");
  std::string unit;
  if (id == "openresty") unit = "openresty";
  else if (id == "nginx") unit = "wushang-nginx";
  else if (id == "redis") unit = "redis-server";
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
  Json j = Json::object();
  j["output"] = r.out;
  j["ok"] = r.code == 0;
  return Response::ok(j);
}

Response softwareUninstall(Request &req) {
  auto body = req.json();
  std::string id = body.at("id").str();
  if (id == "openresty" || id == "nginx") {
    std::string unit = id == "openresty" ? "openresty" : "wushang-nginx";
    std::string prefix = "/www/server/" + id;
    util::execArgs({"systemctl", "disable", "--now", unit}, 20);
    ::unlink(("/etc/systemd/system/" + unit + ".service").c_str());
    util::execArgs({"systemctl", "daemon-reload"}, 20);
    util::execArgs({"rm", "-rf", prefix}, 60);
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
    std::string version = validateVersion(body.at("version").str());
    util::execArgs({"rm", "-rf", "/www/server/nodejs/v" + version}, 30);
    std::error_code ec;
    if (fs::is_directory("/www/server/nodejs", ec) && fs::is_empty("/www/server/nodejs", ec)) {
      ::unlink("/usr/local/bin/node");
      ::unlink("/usr/local/bin/npm");
      ::unlink("/usr/local/bin/npx");
    }
  } else if (id == "tool") {
    std::string pkg = body.at("package").str();
    checkTool(pkg);
    util::exec("export DEBIAN_FRONTEND=noninteractive; apt-get remove -y -qq " + pkg, 180);
  } else {
    fail("未知软件");
  }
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
  Json j = Json::object();
  j["webserver"] = id;
  return Response::ok(j);
}

Response tasksList(Request &req) {
  (void)req;
  Json arr = Json::array();
  for (auto &x : listTasks()) arr.push(x);
  return Response::ok(arr);
}

Response taskDetail(Request &req) {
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
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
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
  std::string current;
  std::error_code ec;
  auto target = fs::read_symlink("/usr/local/bin/node", ec);
  if (!ec) {
    auto s = target.string();
    auto p = s.find("/www/server/nodejs/v");
    if (p != std::string::npos) {
      current = s.substr(p + 20);
      auto slash = current.find('/');
      if (slash != std::string::npos) current = current.substr(0, slash);
    }
  }
  data["current"] = current;
  Json installed = Json::array();
  if (fs::is_directory("/www/server/nodejs", ec)) {
    for (auto &e : fs::directory_iterator("/www/server/nodejs", ec)) {
      auto n = e.path().filename().string();
      if (util::startsWith(n, "v")) {
        Json j = Json::object();
        j["version"] = n.substr(1);
        j["current"] = n.substr(1) == current;
        installed.push(j);
      }
    }
  }
  data["installed"] = installed;
  return Response::ok(data);
}

Response nodeSetDefault(Request &req) {
  auto body = req.json();
  std::string version = validateVersion(body.at("version").str());
  std::string base = "/www/server/nodejs/v" + version;
  check(util::exists(base + "/bin/node"), "该 Node.js 版本未安装", 404);
  for (auto &bin : {"node", "npm", "npx"}) {
    std::string target = base + "/bin/" + bin;
    std::string link = std::string("/usr/local/bin/") + bin;
    if (!util::exists(target)) continue;
    // create_symlink fails when the link already exists; build the new link
    // under a temporary name and rename it over the old one atomically.
    std::string tmp = link + ".wushang-new";
    std::error_code ec;
    fs::remove(tmp, ec);
    fs::create_symlink(target, tmp, ec);
    if (ec) fail("创建软链接失败：" + ec.message());
    fs::rename(tmp, link, ec);
    if (ec) {
      fs::remove(tmp, ec);
      fail("更新软链接失败：" + ec.message());
    }
  }
  auto r = util::execArgs({"node", "-v"}, 5);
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

std::string httpGetLimited(const std::string &url, int timeoutSec, size_t maxBytes, long *status = nullptr,
                           std::string *errOut = nullptr) {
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
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(c, CURLOPT_MAXREDIRS, 5L);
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

std::string syncStoreSourceRow(const Db::Row &row, std::string &errOut) {
  std::string id = row.get("id");
  std::string url = row.get("url");
  int64_t now = util::nowSec();
  // Every outcome stamps last_sync: a source that keeps failing must not be
  // retried on every single list request, which would block the whole page on
  // the HTTP timeout until the cache TTL expires.
  auto markFailed = [&](const std::string &err) {
    errOut = err;
    db().insert("UPDATE app_store_sources SET last_error=?, last_sync=? WHERE id=?", {errOut, std::to_string(now), id});
    return row.get("cached_json");
  };
  if (!validStoreSourceUrl(url)) return markFailed("应用商店源地址无效");
  long status = 0;
  std::string fetchErr;
  std::string body = httpGetLimited(url, 15, kMaxStoreCatalogBytes, &status, &fetchErr);
  if (body.empty()) return markFailed(fetchErr.empty() ? "获取应用商店源失败" : fetchErr);
  Json apps;
  std::string storeName;
  std::string parseErr;
  if (!parseAppStoreCatalog(body, apps, storeName, parseErr))
    return markFailed(parseErr.empty() ? "应用商店 JSON 格式无效" : parseErr);
  errOut.clear();
  db().insert("UPDATE app_store_sources SET cached_json=?, last_sync=?, last_error='' WHERE id=?",
              {body, std::to_string(now), id});
  return body;
}

// True when a source is due for a refresh: never synced, or the cache TTL has
// expired. A failed attempt counts as an attempt, so an unreachable source is
// retried on the TTL instead of on every request.
bool storeSourceDue(const Db::Row &row, int64_t now, bool refresh) {
  if (refresh) return true;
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
  int64_t sourceId = 0;
  std::string sourceName;
  std::string id;
  std::string name;
  std::string version;
  std::string installType;
  std::string installCommand;
  std::string installScriptUrl;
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
    std::string body = s.get("cached_json");
    if (storeSourceDue(s, now, refresh)) {
      std::string syncErr;
      body = syncStoreSourceRow(s, syncErr);
    }
    if (body.empty()) continue;
    Json apps;
    std::string storeName, parseErr;
    if (!parseAppStoreCatalog(body, apps, storeName, parseErr)) continue;
    for (const auto &a : apps.arr()) {
      if (a.at("id").str() != appId) continue;
      out.sourceId = s.getInt("id");
      out.sourceName = s.get("name");
      out.id = a.at("id").str();
      out.name = a.at("name").str();
      out.version = a.at("version").str();
      out.installType = a.at("install_type").str("script");
      out.installCommand = a.at("install_command").str();
      out.installScriptUrl = a.at("install_script_url").str();
      out.uninstallCommand = a.at("uninstall_command").str();
      out.checkPath = a.at("check_path").str();
      out.serviceName = a.at("service_name").str();
      out.arch = a.at("arch");
      return true;
    }
  }
  errOut = "在已启用的应用商店源中未找到软件：" + appId;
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
  std::string path = "/tmp/wushang-store-" + util::randomHex(12) + ".sh";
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
    std::string cached = r.get("cached_json");
    int64_t lastSync = r.getInt("last_sync");
    std::string lastErr = r.get("last_error");
    if (enabled && storeSourceDue(r, now, refresh)) {
      cached = syncStoreSourceRow(r, lastErr);
      auto updated = db().query("SELECT last_sync, last_error FROM app_store_sources WHERE id=?", {r.get("id")});
      if (!updated.empty()) {
        lastSync = updated[0].getInt("last_sync");
        lastErr = updated[0].get("last_error");
      }
    }
    Json sj = sourceRowToJson(r);
    sj["last_sync"] = lastSync;
    sj["last_error"] = lastErr;
    sourcesOut.push(sj);

    if (!enabled || cached.empty()) continue;
    Json parsedApps;
    std::string storeName, parseErr;
    if (!parseAppStoreCatalog(cached, parsedApps, storeName, parseErr)) continue;

    for (auto &a : parsedApps.arr()) {
      std::string appId = a.at("id").str();
      std::string dedupKey = r.get("id") + ":" + appId;
      if (seenAppIds.count(dedupKey)) continue;
      seenAppIds.insert(dedupKey);

      Json item = a;
      item["source_id"] = r.getInt("id");
      item["source_name"] = r.get("name");
      item["arch_supported"] = isArchSupported(a.at("arch"), hostArch);

      std::string checkPath = a.at("check_path").str();
      std::string serviceName = a.at("service_name").str();
      bool hasDbRecord = installedMap.count(appId) > 0;
      std::string installedVer;
      if (hasDbRecord) {
        const auto &ir = installedMap[appId];
        installedVer = ir.get("version");
        if (checkPath.empty()) checkPath = ir.get("check_path");
        if (serviceName.empty()) serviceName = ir.get("service_name");
        if (item.at("uninstall_command").str().empty() && !ir.get("uninstall_command").empty()) {
          item["uninstall_command"] = ir.get("uninstall_command");
        }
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
  check(validStoreSourceUrl(url), "商店源地址必须是有效的 http:// 或 https:// URL");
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
  check(validStoreSourceUrl(url), "商店源地址必须是有效的 http:// 或 https:// URL");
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

Response softwareStoreInstall(Request &req) {
  auto body = req.json();
  std::string appId = util::trim(body.at("id").str());
  int64_t sourceId = body.contains("source_id") ? body.at("source_id").asInt(0) : 0;
  check(validStoreAppId(appId), "软件标识无效");

  ResolvedStoreApp app;
  std::string err;
  if (!resolveStoreApp(appId, sourceId, false, app, err)) fail(err, 404);
  std::string hostArch = currentHostArch();
  check(isArchSupported(app.arch, hostArch), "当前系统架构（" + hostArch + "）不在该软件支持范围内");

  std::string script = app.installCommand;
  if (script.empty() && !app.installScriptUrl.empty()) {
    check(validStoreSourceUrl(app.installScriptUrl), "安装脚本 URL 无效");
    long status = 0;
    std::string fetchErr;
    script = httpGetLimited(app.installScriptUrl, 20, kMaxStoreScriptBytes, &status, &fetchErr);
    check(!script.empty(), "获取远程安装脚本失败：" + fetchErr);
  }
  check(!script.empty(), "该软件未提供安装脚本或命令");
  check(script.size() <= kMaxStoreScriptBytes, "安装脚本过大");

  TaskOptions opt;
  opt.lockKey = "store:" + app.id;
  opt.user = req.user;
  auto task = startTask("安装 " + app.name + " v" + app.version, "install",
                        [app, script](Task &t) {
                          int rc = runTempStoreScript(t, script, "安装");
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
  auditLog("software.store.install", app.id, "ok", "v" + app.version, &req);
  return Response::ok(taskToJson(*task));
}

Response softwareStoreUninstall(Request &req) {
  auto body = req.json();
  std::string appId = util::trim(body.at("id").str());
  check(validStoreAppId(appId), "软件标识无效");

  std::string appName = appId;
  std::string uninstallCmd;
  auto installedRows = db().query("SELECT * FROM app_store_installed WHERE app_id=?", {appId});
  if (!installedRows.empty()) {
    appName = installedRows[0].get("name", appId);
    uninstallCmd = installedRows[0].get("uninstall_command");
  }
  if (uninstallCmd.empty()) {
    ResolvedStoreApp app;
    std::string err;
    if (resolveStoreApp(appId, 0, false, app, err)) {
      appName = app.name;
      uninstallCmd = app.uninstallCommand;
    }
  }
  check(!uninstallCmd.empty(), "该软件未提供卸载脚本或命令");
  check(uninstallCmd.size() <= kMaxStoreScriptBytes, "卸载脚本过大");

  TaskOptions opt;
  opt.lockKey = "store:" + appId;
  opt.user = req.user;
  auto task = startTask("卸载 " + appName, "uninstall",
                        [appId, uninstallCmd](Task &t) {
                          int rc = runTempStoreScript(t, uninstallCmd, "卸载");
                          if (rc == 0) {
                            db().insert("DELETE FROM app_store_installed WHERE app_id=?", {appId});
                          }
                          return rc;
                        },
                        opt);
  check(task != nullptr, "该软件已有任务正在执行，请等待其完成");
  auditLog("software.store.uninstall", appId, "ok", "", &req);
  return Response::ok(taskToJson(*task));
}

Response softwareStoreAction(Request &req) {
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

bool validStoreSourceUrl(const std::string &url) {
  if (url.empty() || url.size() > 512) return false;
  if (!(util::startsWith(url, "https://") || util::startsWith(url, "http://"))) return false;
  for (unsigned char c : url) {
    if (c <= 0x20 || c == 0x7f) return false;
  }
  size_t schemeEnd = url.find("://") + 3;
  size_t hostEnd = url.find_first_of("/?#", schemeEnd);
  std::string host = hostEnd == std::string::npos ? url.substr(schemeEnd) : url.substr(schemeEnd, hostEnd - schemeEnd);
  return !host.empty();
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