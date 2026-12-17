#include "api.hpp"
#include <algorithm>
#include <chrono>
#include <curl/curl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <sys/stat.h>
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
  struct Addon {
    const char *id, *dir, *url;
  };
  const Addon table[] = {
      {"echo", "echo-nginx-module-0.63", "https://github.com/openresty/echo-nginx-module/archive/refs/tags/v0.63.tar.gz"},
      {"headers-more", "headers-more-nginx-module-0.37", "https://github.com/openresty/headers-more-nginx-module/archive/refs/tags/v0.37.tar.gz"},
      {"set-misc", "set-misc-nginx-module-0.33", "https://github.com/openresty/set-misc-nginx-module/archive/refs/tags/v0.33.tar.gz"},
  };
  std::string s;
  if (std::find(addons.begin(), addons.end(), "set-misc") != addons.end()) {
    // set-misc requires ngx_devel_kit, which must be listed before it
    s += "if [ ! -d ngx_devel_kit-0.3.3 ]; then curl -fL --retry 3 --connect-timeout 20 -o ngx_devel_kit-0.3.3.tar.gz "
         "https://github.com/vision5/ngx_devel_kit/archive/refs/tags/v0.3.3.tar.gz && tar xzf ngx_devel_kit-0.3.3.tar.gz; fi\n";
    addLine += " --add-module=/www/server/src/ngx_devel_kit-0.3.3";
  }
  for (const auto &a : table) {
    bool want = std::find(addons.begin(), addons.end(), a.id) != addons.end();
    if (!want) continue;
    s += "if [ ! -d " + std::string(a.dir) + " ]; then curl -fL --retry 3 --connect-timeout 20 -o " + a.dir +
         ".tar.gz " + a.url + " && tar xzf " + a.dir + ".tar.gz; fi\n";
    addLine += " --add-module=/www/server/src/" + std::string(a.dir);
  }
  return s;
}

std::string buildFlags(const std::vector<std::string> &modules) {
  auto on = [&](const std::string &m) { return std::find(modules.begin(), modules.end(), m) != modules.end(); };
  std::string flags = "--with-threads --with-file-aio";
  if (on("http_ssl")) flags += " --with-http_ssl_module";
  if (on("http_v2")) flags += " --with-http_v2_module";
  if (on("stream")) flags += " --with-stream --with-stream_ssl_module";
  if (on("realip")) flags += " --with-http_realip_module";
  if (on("gzip_static")) flags += " --with-http_gzip_static_module";
  if (on("stub_status")) flags += " --with-http_stub_status_module";
  if (on("sub")) flags += " --with-http_sub_module";
  if (on("secure_link")) flags += " --with-http_secure_link_module";
  if (on("mp4")) flags += " --with-http_mp4_module --with-http_flv_module";
  if (on("dav")) flags += " --with-http_dav_module";
  if (on("addition")) flags += " --with-http_addition_module";
  if (on("gunzip")) flags += " --with-http_gunzip_module";
  if (on("auth_request")) flags += " --with-http_auth_request_module";
  if (on("random_index")) flags += " --with-http_random_index_module";
  if (on("slice")) flags += " --with-http_slice_module";
  flags += " --with-compat";
  return flags;
}

std::string validateVersion(const std::string &v) {
  check(!v.empty() && v.size() < 24 && v.find_first_not_of("0123456789.") == std::string::npos, "版本号无效");
  check(v.find("..") == std::string::npos && v.front() != '.' && v.back() != '.', "版本号无效");
  return v;
}

std::vector<std::string> defaultModules() {
  return {"http_ssl", "http_v2", "realip", "gzip_static", "stub_status", "sub"};
}

// Fixed compile configuration: the panel no longer accepts version numbers or build parameters from the UI.
std::vector<std::string> fixedModules() {
  auto m = defaultModules();
  m.push_back("stream");
  return m;
}

std::vector<std::string> fixedAddons(const std::string &id) {
  // OpenResty already bundles echo / headers-more / set-misc; plain Nginx needs them compiled in.
  if (id == "nginx") return {"echo", "headers-more", "set-misc"};
  return {};
}

// Release list published by the upstream project (openresty.org / nginx.org), newest first.
std::vector<std::string> upstreamVersions(const std::string &id, std::string &err) {
  bool isOr = id == "openresty";
  std::string url = isOr ? "https://openresty.org/download/" : "https://nginx.org/download/";
  auto r = util::execArgs({"curl", "-fsSL", "--max-time", "30", "--connect-timeout", "15", url}, 45);
  if (r.code != 0 || util::trim(r.out).empty()) {
    err = "无法从上游获取版本列表（" + url + "）：" + util::trim(r.out).substr(0, 300);
    return {};
  }
  std::regex re(isOr ? R"(openresty-([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\.tar\.gz)"
                     : R"(nginx-([0-9]+\.[0-9]+\.[0-9]+)\.tar\.gz)");
  std::set<std::string> uniq;
  for (auto it = std::sregex_iterator(r.out.begin(), r.out.end(), re); it != std::sregex_iterator(); ++it)
    uniq.insert((*it)[1].str());
  if (uniq.empty()) {
    err = "上游页面未解析到版本号：" + url;
    return {};
  }
  std::vector<std::string> out(uniq.begin(), uniq.end());
  std::sort(out.begin(), out.end(), [](const std::string &a, const std::string &b) {
    auto pa = util::split(a, '.'), pb = util::split(b, '.');
    for (size_t i = 0; i < 4; ++i) {
      int x = i < pa.size() ? std::atoi(pa[i].c_str()) : 0;
      int y = i < pb.size() ? std::atoi(pb[i].c_str()) : 0;
      if (x != y) return x > y;
    }
    return false;
  });
  if (out.size() > 30) out.resize(30);
  return out;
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

std::string buildWebScript(const std::string &id, const std::string &version, const std::vector<std::string> &modules,
                           const std::vector<std::string> &addons) {
  bool isOr = id == "openresty";
  std::string tarball = isOr ? "openresty-" + version + ".tar.gz" : "nginx-" + version + ".tar.gz";
  std::string url = isOr ? "https://openresty.org/download/" + tarball : "https://nginx.org/download/" + tarball;
  std::string srcdir = isOr ? "openresty-" + version : "nginx-" + version;
  std::string prefix = "/www/server/" + id;
  std::string addCmd;
  std::string addLine;
  // The addon commands are emitted before configure; placeholder replaced below.
  // OpenResty already bundles echo / headers-more / set-misc modules; adding them again causes duplicate symbols.
  if (!isOr) addCmd = buildAddonCmd(addons, addLine);
  std::string flags = buildFlags(modules);
  std::string ccopt = "-O2";
  std::string script;
  script += "set -e\nexport DEBIAN_FRONTEND=noninteractive\n";
  script += "need=\"\"\nfor p in build-essential libssl-dev zlib1g-dev libpcre3-dev libpcre2-dev perl curl wget unzip; do dpkg -s $p >/dev/null 2>&1 || need=\"$need $p\"; done\n";
  script += "[ -z \"$need\" ] || (exec 9>/var/lock/wushang-apt.lock; flock 9; apt-get -o DPkg::Lock::Timeout=300 update -qq && apt-get -o DPkg::Lock::Timeout=300 install -y -qq $need)\n";
  script += "mkdir -p /www/server/src " + prefix + "\ncd /www/server/src\n";
  script += "if [ ! -f " + tarball + " ]; then curl -fL --retry 3 --connect-timeout 20 -o " + tarball + " " + url + "; fi\n";
  script += "rm -rf " + srcdir + " && tar xzf " + tarball + "\n";
  script += addCmd;
  script += "cd " + srcdir + "\n";
  script += "./configure --prefix=" + prefix + " --with-cc-opt='" + ccopt + "'";
  if (isOr) script += " --with-ld-opt='-Wl,-rpath," + prefix + "/luajit/lib'";
  script += " " + flags + addLine + "\n";
  script += "make -j$(nproc)\nmake install\n";
  if (isOr) {
    script += prefix + "/nginx/sbin/nginx -v\n";
  } else {
    script += prefix + "/sbin/nginx -v\n";
  }
  return script;
}

void writeWebServiceUnit(const std::string &id) {
  bool isOr = id == "openresty";
  std::string unit = isOr ? "openresty" : "wushang-nginx";
  std::string prefix = "/www/server/" + id;
  std::string bin = isOr ? prefix + "/nginx/sbin/nginx" : prefix + "/sbin/nginx";
  std::string conf = isOr ? prefix + "/nginx/conf/nginx.conf" : prefix + "/conf/nginx.conf";
  std::string pid = isOr ? prefix + "/nginx/logs/nginx.pid" : prefix + "/logs/nginx.pid";
  std::string u = "[Unit]\nDescription=" + std::string(isOr ? "OpenResty" : "Nginx") +
                  " web server (managed by Wushang Panel)\nAfter=network-online.target\nWants=network-online.target\n\n"
                  "[Service]\nType=forking\nPIDFile=" +
                  pid + "\nExecStartPre=" + bin + " -t -c " + conf + "\nExecStart=" + bin + " -c " + conf +
                  "\nExecReload=" + bin + " -s reload -c " + conf + "\nExecStop=" + bin + " -s quit -c " + conf +
                  "\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n";
  util::writeFileAtomic("/etc/systemd/system/" + unit + ".service", u, 0644);
  util::execArgs({"systemctl", "daemon-reload"}, 20);
}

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
  if (modules.empty()) modules = defaultModules();
  std::vector<std::string> addons;
  if (body.contains("addons") && body.at("addons").isArray()) {
    for (auto &a : body.at("addons").arr()) addons.push_back(a.str());
  }
  std::shared_ptr<Task> task;
  // One installation per software id at a time; the lock survives restarts
  // because active rows are also checked in the database.
  TaskOptions opt;
  opt.lockKey = "software:" + id;
  opt.user = req.user;

  if (id == "openresty" || id == "nginx") {
    // 版本号由上游（openresty.org / nginx.org）决定，不接受手工版本号与编译参数。
    std::string err;
    auto versions = upstreamVersions(id, err);
    check(!versions.empty(), err.empty() ? "无法从上游获取版本列表" : err);
    std::string version = validateVersion(versions.front());
    if (id == "openresty") setSetting("openresty_version", version);
    else setSetting("nginx_version", version);
    modules = fixedModules();
    addons = fixedAddons(id);
    std::string script = buildWebScript(id, version, modules, addons);
    std::string display = id == "openresty" ? "OpenResty" : "Nginx";
    task = startTask("编译安装 " + display + " " + version, "compile", [id, script, version, modules, addons](Task &t) {
      int rc = taskRun(t, script);
      if (rc != 0) return rc;
      t.append("[面板] 写入配置与服务单元...");
      afterWebServerInstalled(id);
      writeWebServiceUnit(id);
      std::string unit = id == "openresty" ? "openresty" : "wushang-nginx";
      util::execArgs({"systemctl", "enable", unit}, 20);
      auto st = util::execArgs({"systemctl", "restart", unit}, 30);
      t.append(st.out);
      if (st.code != 0) t.append("[面板] 服务启动失败（常见原因：80 端口被占用），可在软件管理中手动启动。");
      return 0;
    }, opt);
  } else if (id == "nodejs") {
    std::string version = validateVersion(body.at("version").str("22.12.0"));
    std::string cmd;
    cmd += "set -e\nexport DEBIAN_FRONTEND=noninteractive\n";
    cmd += "dpkg -s xz-utils >/dev/null 2>&1 || (apt-get update -qq && apt-get install -y -qq xz-utils)\n";
    cmd += "mkdir -p /www/server/src /www/server/nodejs\ncd /www/server/src\n";
    cmd += "f=node-v" + version + "-linux-x64.tar.xz\n";
    cmd += "if [ ! -f $f ]; then curl -fL --retry 3 --connect-timeout 20 -o $f https://nodejs.org/dist/v" + version +
           "/$f || curl -fL --retry 3 --connect-timeout 20 -o $f https://npmmirror.com/mirrors/node/v" + version + "/$f; fi\n";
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
    util::execArgs({"systemctl", "disable", "--now", "docker"}, 20);
    util::exec("export DEBIAN_FRONTEND=noninteractive; apt-get remove -y -qq docker.io", 180);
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
    std::error_code ec;
    if (util::exists(target)) fs::create_symlink(target, std::string("/usr/local/bin/") + bin, ec);
  }
  auto r = util::execArgs({"node", "-v"}, 5);
  Json j = Json::object();
  j["version"] = util::trim(r.out);
  return Response::ok(j);
}

// ------------------------- node projects -------------------------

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
  std::string name = util::sanitizeName(util::trim(body.at("name").str()), 32);
  std::string path = util::trim(body.at("path").str());
  std::string command = util::trim(body.at("command").str("npm start"));
  std::string nodeVersion = util::trim(body.at("node_version").str());
  std::string env = body.at("env").str();
  int port = int(body.at("port").asInt(0));
  std::string remark = body.at("remark").str();
  check(!path.empty() && path[0] == '/', "项目目录必须是绝对路径");
  check(util::isDir(path), "项目目录不存在");
  check(!command.empty(), "请填写启动命令");
  if (!nodeVersion.empty()) validateVersion(nodeVersion);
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
    check(util::isDir(path), "项目目录不存在");
    check(!command.empty(), "请填写启动命令");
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
    if (!util::endsWith(unit, ".service") || !managedService(unit)) continue;
    std::string desc;
    std::getline(ss, desc);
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
  check(unit.size() > 8 && util::endsWith(unit, ".service") &&
            unit.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._-") == std::string::npos,
        "无效的服务名");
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
  check(unit.size() > 8 && util::endsWith(unit, ".service") &&
            unit.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._-") == std::string::npos,
        "无效的服务名");
  auto r = util::execArgs({"journalctl", "-u", unit, "-n", "200", "--no-pager"}, 15);
  Json j = Json::object();
  j["output"] = r.out;
  return Response::ok(j);
}

} // namespace

void registerSoftwareRoutes() {
  auto &r = router();
  r.add("GET", "/api/software", softwareList);
  r.add("GET", "/api/software/versions", softwareVersions);
  r.add("POST", "/api/software/install", softwareInstall);
  r.add("POST", "/api/software/action", softwareAction);
  r.add("POST", "/api/software/uninstall", softwareUninstall);
  r.add("POST", "/api/software/webserver", softwareSetWebServer);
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