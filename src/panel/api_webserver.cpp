#include "api.hpp"
#include "core/audit.hpp"
#include "webserver/manager.hpp"
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;

namespace panel {
namespace {

using namespace webserver;

// ------------------------- small helpers -------------------------

bool installed(const std::string &id) { return access(binOf(id).c_str(), X_OK) == 0; }

std::string bannerVersion(const std::string &id) {
  if (!installed(id)) return "";
  auto r = util::execArgs({binOf(id), "-v"}, 5);
  return parseVersionBanner(r.out);
}

std::string readMarker(const std::string &id, const char *name) {
  return util::trim(util::readSmall(metaDirOf(id) + "/" + name, 64));
}

void writeMarker(const std::string &id, const char *name, const std::string &value) {
  util::mkdirp(metaDirOf(id));
  util::writeFileAtomic(metaDirOf(id) + "/" + name, value, 0644);
}

std::string detectId() {
  std::string prefer = getSetting("webserver", "auto");
  if (validId(prefer)) return prefer;
  if (installed("openresty")) return "openresty";
  if (installed("nginx")) return "nginx";
  return "openresty";
}

std::string resolveId(Request &req) {
  std::string id = util::trim(req.queryParam("id"));
  if (id.empty()) {
    auto body = req.method == "GET" ? Json::object() : req.json();
    if (body.isObject() && body.contains("id")) id = util::trim(body.at("id").str());
  }
  if (id.empty()) return detectId();
  check(validId(id), "id 只能是 openresty 或 nginx");
  return id;
}

std::vector<std::string> storedVersions(const std::string &id) {
  std::vector<std::string> out;
  std::error_code ec;
  auto dir = versionStoreOf(id);
  if (!fs::is_directory(dir, ec)) return out;
  for (const auto &e : fs::directory_iterator(dir, ec))
    if (e.is_directory(ec)) out.push_back(e.path().filename().string());
  std::sort(out.begin(), out.end(), [](const std::string &a, const std::string &b) { return compareVersions(a, b) > 0; });
  return out;
}

bool copyTree(const std::string &src, const std::string &dst, std::string &err) {
  std::error_code ec;
  if (!fs::exists(src, ec)) return true; // nothing to copy
  fs::create_directories(fs::path(dst).parent_path(), ec);
  fs::copy(src, dst,
            fs::copy_options::recursive | fs::copy_options::overwrite_existing | fs::copy_options::copy_symlinks,
            ec);
  if (ec) {
    err = "复制 " + src + " 失败：" + ec.message();
    return false;
  }
  return true;
}

// Stores the currently active version specific paths so the version can be
// switched back to later. Existing snapshots are never overwritten.
bool snapshotActive(const std::string &id, const std::string &version, std::string &err) {
  if (version.empty()) return true;
  auto dir = versionDirOf(id, version);
  std::error_code ec;
  if (fs::is_directory(dir, ec)) return true;
  if (!util::mkdirp(dir)) {
    err = "无法创建版本目录 " + dir;
    return false;
  }
  for (const auto &rel : versionedPaths(id))
    if (!copyTree(prefixOf(id) + "/" + rel, dir + "/" + rel, err)) return false;
  return true;
}

bool replaceActive(const std::string &id, const std::string &sourceRoot, std::string &err) {
  for (const auto &rel : versionedPaths(id)) {
    std::error_code ec;
    fs::remove_all(prefixOf(id) + "/" + rel, ec);
    if (!copyTree(sourceRoot + "/" + rel, prefixOf(id) + "/" + rel, err)) return false;
  }
  return true;
}

bool testConfig(const std::string &id, std::string &out) {
  auto r = util::execArgs({binOf(id), "-t", "-c", confFileOf(id)}, 20);
  out = r.out;
  return r.code == 0;
}

// systemd is only usable when it actually runs as init (containers usually do
// not); without it the binary is started directly.
bool systemdReady() { return util::isDir("/run/systemd/system"); }

void writeUnit(const std::string &id) {
  if (!systemdReady()) return;
  std::string unit = unitOf(id);
  if (util::exists("/etc/systemd/system/" + unit + ".service")) return;
  util::writeFileAtomic("/etc/systemd/system/" + unit + ".service", serviceUnitContent(id), 0644);
  util::execArgs({"systemctl", "daemon-reload"}, 20);
}

bool restartService(const std::string &id, std::string &out) {
  std::string unit = unitOf(id);
  if (systemdReady() && util::exists("/etc/systemd/system/" + unit + ".service")) {
    auto r = util::execArgs({"systemctl", "restart", unit}, 40);
    out = r.out;
    return r.code == 0;
  }
  // No usable unit (yet): fall back to the binary itself.
  auto pid = util::trim(util::readSmall(pidFileOf(id), 32));
  auto alive = [&] { return !pid.empty() && util::isDir("/proc/" + pid); };
  if (alive()) util::execArgs({binOf(id), "-s", "quit", "-c", confFileOf(id)}, 15);
  for (int i = 0; i < 30 && alive(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  auto r = util::execArgs({binOf(id), "-c", confFileOf(id)}, 20);
  out = r.out;
  return r.code == 0;
}

int64_t masterPid(const std::string &id) {
  std::string pid = util::trim(util::readSmall(pidFileOf(id), 32));
  if (!pid.empty() && util::isDir("/proc/" + pid)) {
    try {
      return std::stoll(pid);
    } catch (...) {
    }
  }
  auto r = util::execArgs({"pgrep", "-o", "-f", binOf(id)}, 5);
  if (r.code == 0) {
    auto lines = util::splitLines(r.out);
    if (!lines.empty()) {
      try {
        int64_t p = std::stoll(util::trim(lines[0]));
        if (p > 0 && util::isDir("/proc/" + std::to_string(p))) return p;
      } catch (...) {
      }
    }
  }
  return 0;
}

// Brings `sourceRoot` (a staging prefix or a stored version) into service.
// On any failure the previously active version is put back.
bool activate(const std::string &id, const std::string &version, const std::string &sourceRoot, bool fromStaging,
              std::string &err) {
  std::string previous = readMarker(id, "current");
  if (previous.empty()) previous = bannerVersion(id);
  if (!snapshotActive(id, previous, err)) return false;

  if (fromStaging) {
    // Configuration, html and logs are shared between versions; only a fresh
    // installation needs them copied from the staging tree.
    std::string confRel = id == "openresty" ? "nginx/conf" : "conf";
    std::string logsRel = id == "openresty" ? "nginx/logs" : "logs";
    std::string htmlRel = id == "openresty" ? "nginx/html" : "html";
    if (!util::exists(confFileOf(id))) {
      for (const auto &rel : {confRel, logsRel, htmlRel}) {
        std::error_code ec;
        if (fs::exists(sourceRoot + "/" + rel, ec)) copyTree(sourceRoot + "/" + rel, prefixOf(id) + "/" + rel, err);
      }
    } else if (!util::exists(confDirOf(id) + "/mime.types") &&
               util::exists(sourceRoot + "/" + confRel + "/mime.types")) {
      std::error_code ec;
      fs::copy_file(sourceRoot + "/" + confRel + "/mime.types", confDirOf(id) + "/mime.types",
                    fs::copy_options::overwrite_existing, ec);
    }
  }

  if (!replaceActive(id, sourceRoot, err)) {
    std::string ignore;
    if (!previous.empty()) replaceActive(id, versionDirOf(id, previous), ignore);
    return false;
  }

  try {
    afterWebServerInstalled(id);
  } catch (const std::exception &e) {
    err = std::string("写入面板配置失败：") + e.what();
    std::string ignore;
    if (!previous.empty()) replaceActive(id, versionDirOf(id, previous), ignore);
    return false;
  }
  writeUnit(id);

  std::string out;
  if (!testConfig(id, out)) {
    err = "配置测试失败，已恢复原版本：\n" + out;
    std::string ignore;
    if (!previous.empty()) replaceActive(id, versionDirOf(id, previous), ignore);
    return false;
  }
  std::string restartOut;
  if (!restartService(id, restartOut)) {
    err = "服务启动失败，已恢复原版本：\n" + restartOut;
    std::string ignore;
    if (!previous.empty()) replaceActive(id, versionDirOf(id, previous), ignore);
    restartService(id, ignore);
    return false;
  }

  if (!previous.empty() && previous != version) writeMarker(id, "previous", previous);
  writeMarker(id, "current", version);
  return true;
}

std::string sitesDirOf(const std::string &id) {
  return prefixOf(id) + (id == "openresty" ? "/nginx" : "") + "/conf/wushang/sites";
}

std::string siteNameOf(const std::string &siteId) {
  auto rows = db().query("SELECT name FROM sites WHERE id=?", {siteId});
  check(!rows.empty(), "站点不存在", 404);
  return rows[0].get("name");
}

// ------------------------- routes -------------------------

Response webVersions(Request &req) {
  std::string id = resolveId(req);
  Json j = Json::object();
  j["id"] = id;
  j["display"] = displayName(id);
  j["installed"] = installed(id);
  std::string current = readMarker(id, "current");
  std::string banner = bannerVersion(id);
  if (current.empty()) current = banner;
  j["current"] = current;
  j["previous"] = readMarker(id, "previous");
  Json stored = Json::array();
  for (const auto &v : storedVersions(id)) {
    Json e = Json::object();
    e["version"] = v;
    e["current"] = v == current;
    stored.push(e);
  }
  j["stored"] = stored;
  std::string err;
  auto up = upstreamVersions(id, err);
  Json arr = Json::array();
  for (const auto &v : up) arr.push(v);
  j["upstream"] = arr;
  j["latest"] = up.empty() ? "" : up.front();
  j["error"] = err;
  return Response::ok(j);
}

Response webStatus(Request &req) {
  std::string id = resolveId(req);
  Json j = Json::object();
  j["id"] = id;
  j["display"] = displayName(id);
  j["installed"] = installed(id);
  j["bin"] = binOf(id);
  j["config_path"] = confFileOf(id);
  j["unit"] = unitOf(id);
  j["version"] = bannerVersion(id);
  j["current"] = readMarker(id, "current");
  j["previous"] = readMarker(id, "previous");
  int64_t pid = masterPid(id);
  j["pid"] = pid;
  j["running"] = pid > 0;
  auto en = util::execArgs({"systemctl", "is-enabled", unitOf(id)}, 5);
  j["autostart"] = util::trim(en.out);
  if (installed(id)) {
    auto v = util::execArgs({binOf(id), "-V"}, 10);
    auto args = parseConfigureArgs(v.out);
    Json arr = Json::array();
    for (const auto &a : args) arr.push(a);
    j["compile_args"] = arr;
    Json mods = Json::array();
    for (const auto &m : modulesFromArgs(args)) mods.push(m);
    j["modules"] = mods;
  }
  auto ss = util::execArgs({"ss", "-tan"}, 5);
  int total = 0, established = 0;
  for (const auto &line : util::splitLines(ss.out)) {
    if (line.find("State") != std::string::npos) continue;
    if (util::trim(line).empty()) continue;
    ++total;
    if (line.find("ESTAB") != std::string::npos) ++established;
  }
  j["connections"] = total;
  j["connections_established"] = established;
  return Response::ok(j);
}

Response webModules(Request &req) {
  (void)req;
  Json arr = Json::array();
  for (const auto &m : moduleCatalog()) {
    Json j = Json::object();
    j["id"] = m.id;
    j["name"] = m.name;
    j["flag"] = m.flag;
    j["desc"] = m.desc;
    arr.push(j);
  }
  Json addons = Json::array();
  for (const auto &a : addonCatalog()) {
    Json j = Json::object();
    j["id"] = a.id;
    j["name"] = a.name;
    j["desc"] = a.desc;
    Json servers = Json::array();
    if (a.nginx) servers.push("nginx");
    if (a.openresty) servers.push("openresty");
    j["servers"] = servers;
    addons.push(j);
  }
  Json j = Json::object();
  j["modules"] = arr;
  j["addons"] = addons;
  Json defs = Json::array();
  for (const auto &m : fixedModules()) defs.push(m);
  j["defaults"] = defs;
  Json addonDefaults = Json::object();
  for (const char *sid : {"openresty", "nginx"}) {
    Json list = Json::array();
    for (const auto &a : fixedAddons(sid)) list.push(a);
    addonDefaults[sid] = list;
  }
  j["addon_defaults"] = addonDefaults;
  return Response::ok(j);
}

Response webInstall(Request &req) {
  auto body = req.json();
  std::string id = body.at("id").str();
  check(validId(id), "id 只能是 openresty 或 nginx");
  std::string version = util::trim(body.at("version").str(""));
  std::vector<std::string> modules, addons, customModules;
  if (body.contains("modules") && body.at("modules").isArray())
    for (const auto &m : body.at("modules").arr()) modules.push_back(m.str());
  if (body.contains("addons") && body.at("addons").isArray())
    for (const auto &a : body.at("addons").arr()) addons.push_back(a.str());
  if (body.contains("custom_modules") && body.at("custom_modules").isArray())
    for (const auto &m : body.at("custom_modules").arr()) customModules.push_back(m.str());
  auto task = startWebServerInstall(id, version, modules, addons, customModules, req.user);
  check(task != nullptr, "该软件已有安装任务正在执行，请等待其完成");
  auditLog("webserver.install", id, "ok", version, &req);
  return Response::ok(taskToJson(*task));
}

Response webSwitch(Request &req) {
  auto body = req.json();
  std::string id = body.at("id").str();
  check(validId(id), "id 只能是 openresty 或 nginx");
  std::string version = util::trim(body.at("version").str());
  check(validVersion(version), "版本号无效");
  check(installed(id), "尚未安装该 Web 服务器");
  std::error_code ec;
  check(fs::is_directory(versionDirOf(id, version), ec), "该版本未安装：" + version);
  std::string err;
  if (!activate(id, version, versionDirOf(id, version), false, err)) fail(err);
  auditLog("webserver.switch", id, "ok", version, &req);
  Json j = Json::object();
  j["current"] = version;
  j["previous"] = readMarker(id, "previous");
  return Response::ok(j);
}

Response webRollback(Request &req) {
  auto body = req.json();
  std::string id = body.at("id").str();
  check(validId(id), "id 只能是 openresty 或 nginx");
  std::string previous = readMarker(id, "previous");
  check(!previous.empty(), "没有可回滚的版本");
  std::error_code ec;
  check(fs::is_directory(versionDirOf(id, previous), ec), "回滚目标版本缺失：" + previous);
  std::string err;
  if (!activate(id, previous, versionDirOf(id, previous), false, err)) fail(err);
  auditLog("webserver.rollback", id, "ok", previous, &req);
  Json j = Json::object();
  j["current"] = previous;
  return Response::ok(j);
}

Response webVersionRemove(Request &req) {
  auto body = req.json();
  std::string id = body.at("id").str();
  check(validId(id), "id 只能是 openresty 或 nginx");
  std::string version = util::trim(body.at("version").str());
  check(validVersion(version), "版本号无效");
  std::string current = readMarker(id, "current");
  if (current.empty()) current = bannerVersion(id);
  check(version != current, "不能删除当前正在使用的版本");
  std::error_code ec;
  check(fs::is_directory(versionDirOf(id, version), ec), "该版本未安装：" + version);
  fs::remove_all(versionDirOf(id, version), ec);
  check(!ec, "删除失败：" + ec.message());
  if (readMarker(id, "previous") == version) writeMarker(id, "previous", "");
  auditLog("webserver.version.remove", id, "ok", version, &req);
  Json j = Json::object();
  j["removed"] = version;
  return Response::ok(j);
}

Response webAutostart(Request &req) {
  auto body = req.json();
  std::string id = body.at("id").str();
  check(validId(id), "id 只能是 openresty 或 nginx");
  bool enable = body.at("enable").asBool(true);
  check(systemdReady(), "当前环境未使用 systemd，无法设置开机自启");
  check(util::exists("/etc/systemd/system/" + unitOf(id) + ".service"), "服务单元不存在，请先安装");
  auto r = util::execArgs({"systemctl", enable ? "enable" : "disable", unitOf(id)}, 20);
  check(r.code == 0, "操作失败：" + r.out);
  auditLog("webserver.autostart", id, "ok", enable ? "enable" : "disable", &req);
  Json j = Json::object();
  j["output"] = r.out;
  return Response::ok(j);
}

Response webConfigTest(Request &req) {
  auto body = req.json();
  std::string id = resolveId(req);
  check(installed(id), "尚未安装该 Web 服务器");
  std::string out;
  if (body.isObject() && body.contains("content") && !body.at("content").str().empty()) {
    std::string tmp = confDirOf(id) + "/.wushang-test.conf";
    if (!util::writeFileAtomic(tmp, body.at("content").str(), 0644)) fail("无法写入临时配置");
    auto r = util::execArgs({binOf(id), "-t", "-c", tmp}, 20);
    ::unlink(tmp.c_str());
    out = r.out;
    Json j = Json::object();
    j["ok"] = r.code == 0;
    j["output"] = out;
    return Response::ok(j);
  }
  bool ok = testConfig(id, out);
  Json j = Json::object();
  j["ok"] = ok;
  j["output"] = out;
  return Response::ok(j);
}

Response webConfigHistory(Request &req) {
  std::string id = resolveId(req);
  Json arr = Json::array();
  for (const auto &h : listHistory("main", id)) {
    Json e = Json::object();
    e["ts"] = h.ts;
    e["size"] = h.size;
    e["note"] = h.note;
    arr.push(e);
  }
  Json j = Json::object();
  j["id"] = id;
  j["items"] = arr;
  return Response::ok(j);
}

Response webConfigRevision(Request &req) {
  std::string id = resolveId(req);
  int64_t ts = 0;
  try {
    ts = std::stoll(req.queryParam("ts", "0"));
  } catch (...) {
  }
  std::string content;
  check(readHistory("main", id, ts, content), "历史版本不存在", 404);
  Json j = Json::object();
  j["ts"] = ts;
  j["content"] = content;
  return Response::ok(j);
}

// Accepts both numeric and string timestamps from JSON bodies.
int64_t bodyTs(const Json &body) {
  if (!body.isObject() || !body.contains("ts")) return 0;
  const Json &v = body.at("ts");
  if (v.isNumber()) return v.asInt();
  try {
    return std::stoll(v.str("0"));
  } catch (...) {
    return 0;
  }
}

Response webConfigRestore(Request &req) {
  auto body = req.json();
  std::string id = body.at("id").str();
  check(validId(id), "id 只能是 openresty 或 nginx");
  check(installed(id), "尚未安装该 Web 服务器");
  int64_t ts = bodyTs(body);
  std::string content;
  check(readHistory("main", id, ts, content), "历史版本不存在", 404);
  std::string previous;
  util::readFile(confFileOf(id), previous, 4 << 20);
  util::writeFileAtomic(confFileOf(id), content, 0644);
  std::string out;
  if (!testConfig(id, out)) {
    util::writeFileAtomic(confFileOf(id), previous, 0644);
    fail("配置测试失败，已恢复原配置：\n" + out);
  }
  std::string reloadOut;
  if (!restartService(id, reloadOut)) {
    util::writeFileAtomic(confFileOf(id), previous, 0644);
    std::string ignore;
    restartService(id, ignore);
    fail("配置重载失败，已恢复原配置：\n" + reloadOut);
  }
  recordHistory("main", id, content, "restore");
  auditLog("webserver.config.restore", id, "ok", std::to_string(ts), &req);
  Json j = Json::object();
  j["output"] = out + reloadOut;
  return Response::ok(j);
}

Response siteConfigHistory(Request &req) {
  std::string name = siteNameOf(req.param("id"));
  Json arr = Json::array();
  for (const auto &h : listHistory("site", name)) {
    Json e = Json::object();
    e["ts"] = h.ts;
    e["size"] = h.size;
    e["note"] = h.note;
    arr.push(e);
  }
  Json j = Json::object();
  j["site"] = name;
  j["items"] = arr;
  return Response::ok(j);
}

Response siteConfigRevision(Request &req) {
  std::string name = siteNameOf(req.param("id"));
  int64_t ts = 0;
  try {
    ts = std::stoll(req.queryParam("ts", "0"));
  } catch (...) {
  }
  std::string content;
  check(readHistory("site", name, ts, content), "历史版本不存在", 404);
  Json j = Json::object();
  j["ts"] = ts;
  j["content"] = content;
  return Response::ok(j);
}

Response siteConfigRestore(Request &req) {
  auto body = req.json();
  std::string name = siteNameOf(req.param("id"));
  std::string id = detectId();
  check(installed(id), "尚未安装 Web 服务器");
  int64_t ts = bodyTs(body);
  std::string content;
  check(readHistory("site", name, ts, content), "历史版本不存在", 404);
  std::string file = sitesDirOf(id) + "/" + name + ".conf";
  std::string previous;
  bool had = util::readFile(file, previous, 4 << 20);
  util::writeFileAtomic(file, content, 0644);
  std::string out;
  if (!testConfig(id, out)) {
    if (had) util::writeFileAtomic(file, previous, 0644);
    else ::unlink(file.c_str());
    fail("配置测试失败，已恢复原配置：\n" + out);
  }
  std::string reloadOut;
  if (!restartService(id, reloadOut)) {
    if (had) util::writeFileAtomic(file, previous, 0644);
    else ::unlink(file.c_str());
    std::string ignore;
    restartService(id, ignore);
    fail("配置重载失败，已恢复原配置：\n" + reloadOut);
  }
  recordHistory("site", name, content, "restore");
  auditLog("site.config.restore", name, "ok", std::to_string(ts), &req);
  Json j = Json::object();
  j["output"] = out + reloadOut;
  return Response::ok(j);
}

} // namespace

std::shared_ptr<Task> startWebServerInstall(const std::string &id, const std::string &versionIn,
                                            const std::vector<std::string> &modulesIn,
                                            const std::vector<std::string> &addonsIn,
                                            const std::vector<std::string> &customModulesIn, const std::string &user) {
  check(validId(id), "id 只能是 openresty 或 nginx");
  std::string version = util::trim(versionIn);
  if (version.empty()) {
    std::string err;
    auto versions = upstreamVersions(id, err);
    check(!versions.empty(), err.empty() ? "无法从上游获取版本列表" : err);
    version = versions.front();
  }
  check(validVersion(version), "版本号无效");
  auto modules = sanitizeModules(modulesIn);
  auto addons = sanitizeAddons(id, addonsIn);
  std::vector<std::string> customModules;
  std::string customErr;
  check(normalizeCustomModules(customModulesIn, customModules, customErr), customErr);
  std::string staging = stagingPrefixOf(id, version);
  std::string stagedRoot = stagingRootOf(id, version);
  std::string script = buildStagingScript(id, version, modules, addons, staging, customModules);

  TaskOptions opt;
  opt.lockKey = "software:" + id;
  opt.user = user;
  std::string display = displayName(id);
  return startTask("编译安装 " + display + " " + version, "compile", [id, script, version, staging, stagedRoot, display](Task &t) {
    int rc = taskRun(t, script);
    if (rc != 0) return rc;
    t.append("[面板] 切换到新版本并校验配置...");
    std::string err;
    if (!activate(id, version, stagedRoot, true, err)) {
      t.append("[面板] 激活失败：" + err);
      return 1;
    }
    std::error_code ec;
    fs::remove_all(staging, ec);
    t.append("[面板] " + display + " " + version + " 已启用");
    return 0;
  }, opt);
}

void registerWebServerRoutes() {
  auto &r = router();
  r.add("GET", "/api/webserver/versions", webVersions);
  r.add("GET", "/api/webserver/status", webStatus);
  r.add("GET", "/api/webserver/modules", webModules);
  r.add("POST", "/api/webserver/install", webInstall);
  r.add("POST", "/api/webserver/switch", webSwitch);
  r.add("POST", "/api/webserver/rollback", webRollback);
  r.add("POST", "/api/webserver/version/remove", webVersionRemove);
  r.add("POST", "/api/webserver/autostart", webAutostart);
  r.add("POST", "/api/webserver/config/test", webConfigTest);
  r.add("GET", "/api/webserver/config/history", webConfigHistory);
  r.add("GET", "/api/webserver/config/revision", webConfigRevision);
  r.add("POST", "/api/webserver/config/restore", webConfigRestore);
  r.add("GET", "/api/sites/:id/config/history", siteConfigHistory);
  r.add("GET", "/api/sites/:id/config/revision", siteConfigRevision);
  r.add("POST", "/api/sites/:id/config/restore", siteConfigRestore);
}

} // namespace panel
