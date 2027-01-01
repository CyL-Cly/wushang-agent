#include "api.hpp"
#include "audit.hpp"
#include "auth.hpp"
#include "bootstrap.hpp"
#include "crypto.hpp"
#include "monitor.hpp"
#include "ssl/cert.hpp"
#include "update.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <curl/curl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;

namespace panel {
namespace {

// Password hashing lives in core/crypto so every caller uses Argon2id.
std::string hashPassword(const std::string &pw) { return crypto::hashPassword(pw); }

} // namespace

namespace {

Response listUsers(Request &req) {
  (void)req;
  Json arr = Json::array();
  for (auto &r : db().query("SELECT id,name,role,created,disabled,last_login FROM users ORDER BY id")) {
    Json u = Json::object();
    u["id"] = r.getInt("id");
    u["name"] = r.get("name");
    u["role"] = r.get("role");
    u["created"] = r.getInt("created");
    u["disabled"] = r.getInt("disabled") == 1;
    u["last_login"] = r.getInt("last_login");
    arr.push(u);
  }
  return Response::ok(arr);
}

Response createUser(Request &req) {
  auto body = req.json();
  std::string name = util::trim(body.at("username").str());
  std::string pw = body.at("password").str();
  std::string role = body.at("role").str("admin");
  if (name.size() < 2 || name.size() > 32) fail("用户名长度需为 2-32 个字符");
  for (char c : name)
    if (!(isalnum((unsigned char)c) || c == '_' || c == '-' || c == '.')) fail("用户名只能包含字母、数字、_ - .");
  std::string reason;
  if (!auth::checkPasswordPolicy(pw, reason)) fail(reason);
  if (!db().query("SELECT id FROM users WHERE name=?", {name}).empty()) fail("用户名已存在");
  db().insert("INSERT INTO users(name,password,role,created,password_changed) VALUES(?,?,?,?,?)",
              {name, hashPassword(pw), role == "readonly" ? "readonly" : "admin", std::to_string(util::nowSec()),
               std::to_string(util::nowSec())});
  auditLog("user.create", name, "ok", "role=" + role, &req);
  return Response::ok();
}

Response deleteUser(Request &req) {
  int64_t id = 0;
  try {
    id = std::stoll(req.param("id"));
  } catch (...) {
    fail("无效的用户");
  }
  auto rows = db().query("SELECT name,role,disabled FROM users WHERE id=?", {std::to_string(id)});
  if (rows.empty()) fail("用户不存在", 404);
  if (rows[0].get("name") == req.user) fail("不能删除当前登录的账号");
  if (rows[0].get("role") == "admin" && rows[0].getInt("disabled") == 0) {
    // Disabled administrators cannot log in, so they do not satisfy the minimum.
    auto admins = db().query("SELECT COUNT(*) AS c FROM users WHERE role='admin' AND disabled=0 AND id<>?",
                             {std::to_string(id)});
    if (admins.empty() || admins[0].getInt("c") < 1) fail("至少保留一个可用的管理员账号");
  }
  db().insert("DELETE FROM auth_sessions WHERE user=?", {rows[0].get("name")});
  db().insert("DELETE FROM users WHERE id=?", {std::to_string(id)});
  auth::invalidateSessionCache();
  auth::closeUserLiveSessions(rows[0].get("name"));
  auditLog("user.delete", rows[0].get("name"), "ok", "", &req);
  return Response::ok();
}

Response updateUser(Request &req) {
  auto body = req.json();
  std::string id = req.param("id");
  auto rows = db().query("SELECT name,role FROM users WHERE id=?", {id});
  if (rows.empty()) fail("用户不存在", 404);
  if (body.contains("disabled")) {
    bool disabled = body.at("disabled").asBool();
    if (rows[0].get("name") == req.user && disabled) fail("不能禁用当前登录的账号");
    db().insert("UPDATE users SET disabled=? WHERE id=?", {disabled ? "1" : "0", id});
    if (disabled) db().insert("DELETE FROM auth_sessions WHERE user=?", {rows[0].get("name")});
    auth::invalidateSessionCache();
    // An open terminal must not survive a disabled account.
    auth::closeUserLiveSessions(rows[0].get("name"));
    auditLog("user.update", rows[0].get("name"), "ok", disabled ? "禁用账号" : "启用账号", &req);
  }
  if (body.contains("role")) {
    std::string role = body.at("role").str("admin") == "readonly" ? "readonly" : "admin";
    if (rows[0].get("role") == "admin" && role != "admin") {
      auto admins = db().query("SELECT COUNT(*) AS c FROM users WHERE role='admin' AND disabled=0");
      if (!admins.empty() && admins[0].getInt("c") <= 1) fail("至少保留一个管理员账号");
    }
    db().insert("UPDATE users SET role=? WHERE id=?", {role, id});
    auth::invalidateSessionCache();
    // A demotion ends the privileged streams this account already opened.
    auth::closeUserLiveSessions(rows[0].get("name"));
    auditLog("user.update", rows[0].get("name"), "ok", "role=" + role, &req);
  }
  return Response::ok();
}

Response resetUserPassword(Request &req) {
  auto body = req.json();
  std::string pw = body.at("password").str();
  std::string reason;
  if (!auth::checkPasswordPolicy(pw, reason)) fail(reason);
  auto rows = db().query("SELECT name FROM users WHERE id=?", {req.param("id")});
  if (rows.empty()) fail("用户不存在", 404);
  db().insert("UPDATE users SET password=?,must_change=0,password_changed=? WHERE id=?",
              {hashPassword(pw), std::to_string(util::nowSec()), req.param("id")});
  db().insert("DELETE FROM auth_sessions WHERE user=?", {rows[0].get("name")});
  auth::invalidateSessionCache();
  auth::closeUserLiveSessions(rows[0].get("name"));
  auditLog("user.password", rows[0].get("name"), "ok", "管理员重置密码", &req);
  return Response::ok();
}

Response settingsGet(Request &req) {
  (void)req;
  // allSettings() already blanks every sensitive key; expose *_set flags instead.
  Json s = allSettings();
  for (const auto &r : db().query("SELECT key,value FROM settings")) {
    const std::string key = r.get("key");
    if (isSensitiveSetting(key)) s[key + "_set"] = !r.get("value").empty();
  }
  return Response::ok(s);
}

Response settingsSet(Request &req) {
  auto body = req.json();
  check(body.isObject(), "参数格式错误");
  const std::set<std::string> allowed = {
      "panel_name",       "panel_port",       "panel_bind",          "panel_tls_cert",  "panel_tls_key",
      "panel_https",      "panel_ipv6",       "panel_cert_file",     "panel_key_file",  "panel_domain",
      "panel_allowed_ips", "panel_trusted_proxies", "session_timeout", "session_idle",   "password_min_len",
      "password_complexity", "login_max_fail", "login_window",       "login_ban_sec",   "webserver",
      "mail_smtp",        "mail_port",        "mail_user",           "mail_pass",       "mail_to",
      "mail_tls",         "dns_probe_verify_tls"};
  bool rebind = false;
  std::string bind = getSetting("panel_bind", "0.0.0.0");
  auto setting = [&](const std::string &key, const std::string &fallback) {
    if (!body.contains(key)) return fallback;
    const auto &v = body.at(key);
    return v.isString() ? v.asString() : v.dump();
  };
  auto nextBind = setting("panel_bind", bind);
  check(setting("panel_https", getSetting("panel_https", "1")) != "0" ||
        nextBind == "127.0.0.1" || nextBind == "::1", "关闭 HTTPS 前请将监听地址设为 127.0.0.1 或 ::1");
  std::string port = getSetting("panel_port");
  for (auto &[k, v] : body.obj()) {
    if (!allowed.count(k)) continue;
    std::string val = v.isString() ? v.asString() : v.dump();
    if (k == "mail_pass" && val.empty()) continue;
    if (k == "panel_port") {
      int p = 0;
      try {
        p = std::stoi(val);
      } catch (...) {
        fail("端口无效");
      }
      if (p < 1 || p > 65535) fail("端口范围 1-65535");
      val = std::to_string(p);
    }
    if (k == "session_timeout") {
      int t = 0;
      try {
        t = std::stoi(val);
      } catch (...) {
        fail("会话超时无效");
      }
      if (t < 300) fail("会话超时至少 300 秒");
    }
    if (k == "panel_name" && util::trim(val).empty()) fail("面板名称不能为空");
    if (k == "dns_probe_verify_tls") {
      // HTTPS DNS failover probes verify certificates by default ("1"); "0" is
      // the explicit opt-out for self-signed / connectivity-only endpoints.
      std::string lv = util::lower(util::trim(val));
      check(lv == "0" || lv == "1" || lv == "true" || lv == "false",
            "dns_probe_verify_tls 只能是 true 或 false");
      val = (lv == "0" || lv == "false") ? "0" : "1";
    }
    setSetting(k, val);
    if (k == "panel_port") port = val;
    if (k == "panel_bind") bind = val;
    if (k == "panel_port" || k == "panel_bind" || k == "panel_tls_cert" || k == "panel_tls_key" ||
        k == "panel_https" || k == "panel_cert_file" || k == "panel_key_file" || k == "panel_ipv6")
      rebind = true;
  }
  if (rebind) {
    std::string cert = getSetting("panel_tls_cert"), key = getSetting("panel_tls_key");
    if (!cert.empty() && !key.empty()) {
      if (!util::writeFileAtomic(dataDir() + "/panel-cert.pem", cert, 0600) ||
          !util::writeFileAtomic(dataDir() + "/panel-key.pem", key, 0600))
        fail("无法写入证书文件");
      // Inline PEM material wins over the file based selection.
      setSetting("panel_cert_file", "");
      setSetting("panel_key_file", "");
    }
    requestRebind();
  }
  Json data = Json::object();
  data["rebind"] = rebind;
  int portNum = configuredPanelPort();
  try {
    if (!port.empty()) portNum = std::stoi(port);
  } catch (...) {
  }
  data["url"] = panelUrl(effectivePanelBind(), portNum, getSetting("panel_https", "1") != "0", false);
  auditLog("settings.update", "panel", "ok", "", &req);
  return Response::ok(data);
}

Response overviewHandler(Request &req) {
  Json overview = overviewJson();
  if (req.queryParam("diagnostics") == "1" && auth::isAdmin(req)) {
    // Keep file probes and counts off the regular overview polling path.
    Json diagnostics = Json::object();
    const auto file = dataDir() + "/panel.db";
    std::error_code ec;
    const auto bytes = fs::file_size(file, ec);
    if (!ec) diagnostics["db_bytes"] = static_cast<int64_t>(bytes);
    const auto wal = fs::file_size(file + "-wal", ec);
    if (!ec) diagnostics["wal_bytes"] = static_cast<int64_t>(wal);
    else if (ec == std::errc::no_such_file_or_directory) diagnostics["wal_bytes"] = 0;

    std::ifstream statm("/proc/self/statm");
    int64_t pages, resident;
    const long pageSize = sysconf(_SC_PAGESIZE);
    if (pageSize > 0 && (statm >> pages >> resident) && resident >= 0)
      diagnostics["rss_bytes"] = resident * pageSize;

    // Match ssl::nextRetry by domain and environment. Count each certificate once.
    const auto counts = db().query(
        "SELECT (SELECT COUNT(*) FROM monitor) AS monitor_rows, COUNT(*) AS cert_cooldown_count "
        "FROM dns_certs c WHERE EXISTS (SELECT 1 FROM acme_orders o WHERE o.domain=c.domain "
        "AND o.staging=c.staging AND o.status='failed' AND o.next_retry>?)",
        {std::to_string(util::nowSec())});
    if (!counts.empty()) {
      diagnostics["monitor_rows"] = counts[0].getInt("monitor_rows");
      diagnostics["cert_cooldown_count"] = counts[0].getInt("cert_cooldown_count");
    }
    overview["diagnostics"] = diagnostics;
  }
  return Response::ok(overview);
}

Response historyHandler(Request &req) {
  int minutes = 60;
  try {
    minutes = std::stoi(req.queryParam("minutes", "60"));
  } catch (...) {
  }
  int maxPoints = 360;
  if (req.queryParam("raw") == "1") {
    maxPoints = 0;
  } else {
    const std::string mp = req.queryParam("max_points");
    if (!mp.empty()) {
      try {
        maxPoints = std::clamp(std::stoi(mp), 60, 2000);
      } catch (...) {
      }
    }
  }
  return Response::ok(historyJson(minutes, maxPoints));
}

Response monitorPresenceHandler(Request &req) {
  if (req.header("x-wushang") != "1") fail("缺少安全请求头", 403);
  auto sess = auth::sessionFromRequest(req);
  if (!sess.ok) fail("未登录或会话已过期", 401);
  // Deliberately do NOT call auth::touchSession(): visibility beacons must not
  // keep an otherwise idle session alive forever.
  auto body = req.json();
  std::string tabId = util::trim(body.at("tab_id").str());
  if (tabId.empty() || tabId.size() > 64) fail("tab_id 无效");
  for (unsigned char c : tabId) {
    if (!(std::isalnum(c) || c == '-' || c == '_' || c == '.')) fail("tab_id 无效");
  }
  bool visible = body.at("visible").asBool(false);
  updatePanelPresence(tabId, visible);
  Json data = Json::object();
  data["ok"] = true;
  return Response::ok(data);
}

Response processesHandler(Request &req) {
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  std::string q = req.queryParam("q");
  std::string sortKey = req.queryParam("sort", "cpu");
  size_t limit = 100;
  try {
    limit = std::clamp<size_t>(std::stoull(req.queryParam("limit", "100")), 1, 500);
  } catch (...) {
  }
  size_t total = 0;
  Json arr = processListQueryJson(q, sortKey, limit, &total);
  Json data = Json::object();
  data["total"] = int64_t(total);
  data["items"] = arr;
  return Response::ok(data);
}

Response killHandler(Request &req) {
  auto body = req.json();
  int pid = int(body.at("pid").asInt());
  int sig = body.at("signal").isNumber() ? int(body.at("signal").asInt()) : SIGTERM;
  return Response::ok(killProcessJson(pid, sig));
}

Response networkHandler(Request &req) {
  (void)req;
  return Response::ok(netDetailJson());
}

// ------------------------- backup -------------------------

Response backupCreate(Request &req) {
  (void)req;
  util::mkdirp(backupDir());
  std::string ts = util::formatTime(util::nowSec(), "%Y%m%d-%H%M%S");
  std::string name = "panel-backup-" + ts + ".tar.gz";
  std::string tmp = dataDir() + "/backup-tmp-" + util::randomHex(4);
  util::mkdirp(tmp);
  try {
    db().exec("VACUUM INTO '" + util::replaceAll(tmp, "'", "''") + "/panel.db'");
  } catch (...) {
    util::execArgs({"cp", dataDir() + "/panel.db", tmp + "/panel.db"}, 30);
  }
  auto r = util::execArgs({"tar", "czf", backupDir() + "/" + name, "-C", tmp, "panel.db"}, 120);
  util::execArgs({"rm", "-rf", tmp}, 30);
  check(r.code == 0, "备份失败：" + r.out);
  struct stat st{};
  int64_t size = stat((backupDir() + "/" + name).c_str(), &st) == 0 ? st.st_size : 0;
  db().insert("INSERT INTO backups(name,path,size,created) VALUES(?,?,?,?)",
              {name, backupDir() + "/" + name, std::to_string(size), std::to_string(util::nowSec())});
  Json j = Json::object();
  j["name"] = name;
  j["size"] = size;
  return Response::ok(j);
}

Response backupList(Request &req) {
  (void)req;
  util::mkdirp(backupDir());
  Json arr = Json::array();
  std::error_code ec;
  for (auto &e : fs::directory_iterator(backupDir(), ec)) {
    if (!e.is_regular_file()) continue;
    auto name = e.path().filename().string();
    if (!util::endsWith(name, ".tar.gz")) continue;
    Json j = Json::object();
    j["name"] = name;
    j["size"] = int64_t(e.file_size());
    j["mtime"] = 0;
    struct stat bst{};
    if (::stat(e.path().c_str(), &bst) == 0) j["mtime"] = int64_t(bst.st_mtime);
    arr.push(j);
  }
  return Response::ok(arr);
}

Response backupDownload(Request &req) {
  std::string name = req.queryParam("name");
  check(!name.empty() && name.find('/') == std::string::npos && name.find("..") == std::string::npos, "无效的备份文件名");
  return Response::file(backupDir() + "/" + name, name);
}

Response backupDelete(Request &req) {
  auto body = req.json();
  std::string name = body.at("name").str();
  check(!name.empty() && name.find('/') == std::string::npos && name.find("..") == std::string::npos, "无效的备份文件名");
  ::unlink((backupDir() + "/" + name).c_str());
  db().insert("DELETE FROM backups WHERE name=?", {name});
  return Response::ok();
}

Response backupRestore(Request &req) {
  auto body = req.json();
  std::string name = body.at("name").str();
  check(!name.empty() && name.find('/') == std::string::npos && name.find("..") == std::string::npos, "无效的备份文件名");
  std::string src = backupDir() + "/" + name;
  check(util::exists(src), "备份文件不存在");
  std::string tmp = dataDir() + "/restore-tmp-" + util::randomHex(4);
  util::mkdirp(tmp);
  auto r = util::execArgs({"tar", "xzf", src, "-C", tmp}, 120);
  if (r.code != 0 || !util::exists(tmp + "/panel.db")) {
    util::execArgs({"rm", "-rf", tmp}, 30);
    fail("备份文件无法解压或内容无效");
  }
  // Stage the restored database beside the live one so the final swap is an
  // atomic rename: an in-place cp keeps the old inode and lets every handle
  // that is still open on it write into the freshly restored file.
  std::string staged = dataDir() + "/panel.db.restore-" + util::randomHex(4);
  auto c = util::execArgs({"cp", tmp + "/panel.db", staged}, 30);
  util::execArgs({"rm", "-rf", tmp}, 30);
  check(c.code == 0 && util::exists(staged), "恢复失败：" + c.out);

  // Nothing may touch the database from here on: refuse new requests and drop
  // the connection (which checkpoints and removes the WAL) before the file is
  // replaced, otherwise request threads and the DDNS / certificate schedulers
  // keep writing through the old handle and corrupt what was just restored.
  maintenanceMode() = true;
  db().close();
  ::unlink((dataDir() + "/panel.db-wal").c_str());
  ::unlink((dataDir() + "/panel.db-shm").c_str());
  std::error_code ec;
  fs::rename(staged, dataDir() + "/panel.db", ec);
  if (ec) {
    ::unlink(staged.c_str());
    // The live file is untouched, so the panel can keep serving on it.
    std::string reopenErr;
    if (!db().open(dataDir() + "/panel.db", reopenErr)) {
      // Nothing usable is left: restart into a clean process instead of serving
      // requests against a closed connection.
      requestRestart();
      fail("恢复失败：" + ec.message() + "；数据库重开失败：" + reopenErr);
    }
    maintenanceMode() = false;
    fail("恢复失败：" + ec.message());
  }
  requestRestart();
  Json j = Json::object();
  j["restart"] = true;
  return Response::ok(j);
}

// ------------------------- logs -------------------------

std::vector<std::string> logRoots() {
  return {"/var/log/", "/www/wwwlogs/", "/www/server/openresty/nginx/logs/", "/www/server/nginx/logs/", logsDir() + "/",
          "/www/server/redis/", "/www/server/panel/logs/"};
}

bool allowedLog(const std::string &path, std::string &real) {
  if (path.empty() || path.find("..") != std::string::npos) return false;
  real = util::realPath(path);
  for (auto &root : logRoots())
    if (util::startsWith(real, root)) return true;
  if (real == "/var/log/syslog" || real == "/var/log/auth.log" || real == "/var/log/kern.log" ||
      real == "/var/log/dpkg.log" || real == "/var/log/dmesg")
    return true;
  return false;
}

Response logsList(Request &req) {
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  Json groups = Json::array();
  struct Group {
    std::string name;
    std::vector<std::string> dirs;
    std::vector<std::string> globs;
  };
  std::vector<Group> cfg = {
      {"系统日志", {"/var/log"}, {"syslog", "auth.log", "kern.log", "dmesg", "dpkg.log", "alternatives.log", "btmp", "wtmp", "lastlog", "boot.log", "cron.log"}},
      {"Web 日志", {std::string(kWebLogs)}, {".log"}},
      {"OpenResty / Nginx", {"/www/server/openresty/nginx/logs", "/www/server/nginx/logs", "/var/log/nginx"}, {".log"}},
      {"面板日志", {logsDir()}, {".log"}},
  };
  for (auto &g : cfg) {
    Json files = Json::array();
    for (auto &dir : g.dirs) {
      std::error_code ec;
      if (!fs::is_directory(dir, ec)) continue;
      for (auto &e : fs::directory_iterator(dir, ec)) {
        if (!e.is_regular_file()) continue;
        auto name = e.path().filename().string();
        bool ok = false;
        for (auto &pat : g.globs) {
          if (pat.rfind(".", 0) == 0 ? util::endsWith(name, pat) : name == pat) ok = true;
        }
        if (!ok) continue;
        Json f = Json::object();
        f["path"] = e.path().string();
        f["name"] = name;
        f["size"] = int64_t(e.file_size());
        struct stat fst{};
        f["mtime"] = ::stat(e.path().c_str(), &fst) == 0 ? int64_t(fst.st_mtime) : 0;
        files.push(f);
      }
    }
    if (files.size() == 0) continue;
    Json gj = Json::object();
    gj["name"] = g.name;
    gj["files"] = files;
    groups.push(gj);
  }
  return Response::ok(groups);
}

Response logsTail(Request &req) {
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  std::string path = req.queryParam("path");
  std::string real;
  check(allowedLog(path, real), "不允许访问该日志文件");
  check(fs::is_regular_file(real), "日志文件不存在");
  size_t lines = 200;
  try {
    lines = std::clamp<size_t>(std::stoull(req.queryParam("lines", "200")), 1, 5000);
  } catch (...) {
  }
  auto items = util::tailLines(real, 512 * 1024, lines);
  std::string grep = req.queryParam("grep");
  Json arr = Json::array();
  for (auto &l : items) {
    if (!grep.empty() && l.find(grep) == std::string::npos) continue;
    arr.push(l);
  }
  struct stat st{};
  stat(real.c_str(), &st);
  Json data = Json::object();
  data["path"] = real;
  data["size"] = int64_t(st.st_size);
  data["lines"] = arr;
  return Response::ok(data);
}

Response logsClear(Request &req) {
  auto body = req.json();
  std::string real;
  check(allowedLog(body.at("path").str(), real), "不允许访问该日志文件");
  check(fs::is_regular_file(real), "日志文件不存在");
  std::ofstream out(real, std::ios::trunc);
  check(out.good(), "无法清空日志（权限不足或文件被占用）");
  return Response::ok();
}

Response logsDmesg(Request &req) {
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  auto r = util::execArgs({"dmesg"}, 10);
  Json arr = Json::array();
  auto lines = util::splitLines(util::trim(r.out));
  size_t start = lines.size() > 300 ? lines.size() - 300 : 0;
  for (size_t i = start; i < lines.size(); ++i) arr.push(lines[i]);
  Json data = Json::object();
  data["lines"] = arr;
  data["error"] = r.code == 0 ? "" : r.out;
  return Response::ok(data);
}

// ------------------------- domains -------------------------

Response domainsList(Request &req) {
  (void)req;
  Json arr = Json::array();
  for (auto &r : db().query("SELECT id,name,domains,ssl,ssl_mode FROM sites ORDER BY id")) {
    Json doms = Json::parseOr(r.get("domains"), Json::array());
    for (auto &d : doms.arr()) {
      Json o = Json::object();
      o["domain"] = d.str();
      o["site_id"] = r.getInt("id");
      o["site"] = r.get("name");
      o["ssl"] = r.getInt("ssl") == 1;
      if (o["ssl"].asBool()) {
        std::string cert = certsDir() + "/" + r.get("name") + "/fullchain.pem";
        auto ci = ssl::readCertInfo(cert);
        if (ci.valid) {
          if (ci.notAfter > 0) {
            struct tm tmv {};
            time_t t = static_cast<time_t>(ci.notAfter);
            gmtime_r(&t, &tmv);
            char buf[64];
            if (strftime(buf, sizeof(buf), "%b %e %H:%M:%S %Y GMT", &tmv) > 0) {
              o["not_after"] = std::string(buf);
            }
            o["days_left"] = (ci.notAfter - util::nowSec()) / 86400;
          }
          if (!ci.subject.empty()) o["subject"] = ci.subject;
        }
      }
      arr.push(o);
    }
  }
  return Response::ok(arr);
}

Response domainsResolve(Request &req) {
  auto body = req.json();
  std::string domain = util::trim(body.at("domain").str());
  check(!domain.empty() && domain.size() <= 253, "域名无效");
  for (char c : domain)
    if (!(isalnum((unsigned char)c) || c == '.' || c == '-' || c == ':')) fail("域名格式无效");
  auto r = util::execArgs({"getent", "ahosts", domain}, 10);
  Json arr = Json::array();
  std::set<std::string> seen;
  for (auto &line : util::splitLines(r.out)) {
    auto parts = util::split(line, ' ');
    if (parts.size() >= 3 && (parts[1] == "STREAM" || parts[1] == "DGRAM" || parts[1] == "RAW")) {
      std::string ip = parts[0];
      if (seen.insert(ip).second) arr.push(ip);
    }
  }
  Json data = Json::object();
  data["domain"] = domain;
  data["addresses"] = arr;
  data["raw"] = r.out;
  return Response::ok(data);
}

Response hostsGet(Request &req) {
  (void)req;
  Json data = Json::object();
  data["content"] = util::readSmall("/etc/hosts");
  return Response::ok(data);
}

Response hostsSet(Request &req) {
  auto body = req.json();
  std::string content = body.at("content").str();
  std::string err;
  bool wrote = util::writeFileAtomic("/etc/hosts", content, 0644, &err);
  check(wrote, "写入失败：" + err);
  return Response::ok();
}

// ------------------------- mail notifications -------------------------

struct MailCurl {
  std::string payload;
  size_t offset = 0;
  std::string response;
  static size_t read(char *buf, size_t size, size_t nmemb, void *userp) {
    auto *self = static_cast<MailCurl *>(userp);
    size_t want = size * nmemb;
    size_t avail = self->payload.size() - self->offset;
    size_t n = std::min(want, avail);
    if (n) memcpy(buf, self->payload.data() + self->offset, n);
    self->offset += n;
    return n;
  }
};

bool sendMail(const std::string &to, const std::string &subject, const std::string &text, std::string &err) {
  std::string smtp = getSetting("mail_smtp"), user = getSetting("mail_user"), pass = getSetting("mail_pass");
  std::string from = getSetting("mail_from", user);
  std::string port = getSetting("mail_port", "465");
  std::string tls = getSetting("mail_tls", "ssl");
  if (smtp.empty() || user.empty()) {
    err = "请先配置 SMTP 服务器与账号";
    return false;
  }
  // Addresses are placed in the SMTP envelope and headers verbatim; CR/LF would
  // let a caller inject extra header or command lines into the session.
  auto cleanAddress = [](const std::string &v) {
    return !v.empty() && v.find_first_of("\r\n<>") == std::string::npos && v.size() <= 320;
  };
  if (!cleanAddress(to) || !cleanAddress(from)) {
    err = "邮件地址格式无效";
    return false;
  }
  if (smtp.find_first_of(" \t\r\n/?#@") != std::string::npos ||
      port.empty() || port.find_first_not_of("0123456789") != std::string::npos) {
    err = "SMTP 服务器或端口无效";
    return false;
  }
  std::string url = ((tls == "ssl" || tls == "1") ? "smtps://" : "smtp://") + smtp + ":" + port;
  MailCurl m;
  m.payload = "From: " + from + "\r\nTo: " + to + "\r\nSubject: =?UTF-8?B?" + util::base64(subject) +
              "?=\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" +
              text + "\r\n";
  CURL *curl = curl_easy_init();
  if (!curl) {
    err = "curl init failed";
    return false;
  }
  struct curl_slist *rcpts = nullptr;
  rcpts = curl_slist_append(rcpts, ("<" + to + ">").c_str());
  curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
  if (tls == "starttls") curl_easy_setopt(curl, CURLOPT_USE_SSL, (long)CURLUSESSL_ALL);
  curl_easy_setopt(curl, CURLOPT_USERNAME, user.c_str());
  curl_easy_setopt(curl, CURLOPT_PASSWORD, pass.c_str());
  curl_easy_setopt(curl, CURLOPT_MAIL_FROM, ("<" + from + ">").c_str());
  curl_easy_setopt(curl, CURLOPT_MAIL_RCPT, rcpts);
  curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);
  curl_easy_setopt(curl, CURLOPT_READFUNCTION, &MailCurl::read);
  curl_easy_setopt(curl, CURLOPT_READDATA, &m);
  curl_easy_setopt(curl, CURLOPT_INFILESIZE_LARGE, (curl_off_t)m.payload.size());
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 15L);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
  if (tls == "starttls" || tls == "none") {
    curl_easy_setopt(curl, CURLOPT_USE_SSL, tls == "starttls" ? (long)CURLUSESSL_ALL : (long)CURLUSESSL_NONE);
  }
  CURLcode rc = curl_easy_perform(curl);
  if (rc != CURLE_OK) err = curl_easy_strerror(rc);
  curl_slist_free_all(rcpts);
  curl_easy_cleanup(curl);
  return rc == CURLE_OK;
}

Response mailGet(Request &req) {
  (void)req;
  Json j = Json::object();
  j["smtp"] = getSetting("mail_smtp");
  j["port"] = getSetting("mail_port", "465");
  j["user"] = getSetting("mail_user");
  j["to"] = getSetting("mail_to");
  j["tls"] = (getSetting("mail_tls", "ssl") == "1") ? "ssl" : getSetting("mail_tls", "ssl");
  j["pass_set"] = !getSetting("mail_pass").empty();
  return Response::ok(j);
}

Response mailSet(Request &req) {
  auto body = req.json();
  if (body.contains("smtp")) setSetting("mail_smtp", util::trim(body.at("smtp").str()));
  if (body.contains("port")) setSetting("mail_port", util::trim(body.at("port").asString()));
  if (body.contains("user")) setSetting("mail_user", util::trim(body.at("user").str()));
  if (body.contains("to")) setSetting("mail_to", util::trim(body.at("to").str()));
  if (body.contains("tls")) setSetting("mail_tls", body.at("tls").str("ssl"));
  if (body.contains("pass") && !body.at("pass").str().empty()) setSetting("mail_pass", body.at("pass").str());
  Json j = Json::object();
  j["saved"] = true;
  return Response::ok(j);
}

Response mailTest(Request &req) {
  auto body = req.json();
  std::string to = util::trim(body.at("to").str());
  if (to.empty()) to = getSetting("mail_to");
  if (to.empty()) fail("请填写收件人");
  std::string err;
  if (!sendMail(to, "Wushang 面板测试邮件", "这是一封来自 Wushang 服务器面板的测试邮件。\n发送时间：" + util::formatLocal(util::nowSec()), err))
    fail("发送失败：" + err);
  Json j = Json::object();
  j["sent"] = true;
  return Response::ok(j);
}

// ------------------------- panel self-update -------------------------

bool canSelfUpgrade(std::string &reason) {
  reason.clear();
  if (geteuid() != 0) {
    reason = "当前面板未以 root 身份运行，无法自动替换程序";
    return false;
  }
  std::error_code ec;
  const fs::path exe = fs::canonical("/proc/self/exe", ec);
  if (ec || exe != "/usr/local/bin/wushang-agent") {
    reason = "当前并非标准安装路径（/usr/local/bin/wushang-agent），请手动更新";
    return false;
  }
  ec.clear();
  if (!fs::is_regular_file("/etc/wushang/update.sh", ec) || ec) {
    reason = "缺少更新脚本 /etc/wushang/update.sh，请重新安装或手动更新";
    return false;
  }
  std::string unit;
  if (!util::readFile("/etc/systemd/system/wushang-agent.service", unit, 65536) ||
      !isStandardPanelServiceUnit(unit)) {
    reason = "未检测到标准 systemd 面板服务配置，请手动更新";
    return false;
  }
  if (panelRoot() != "/var/lib/wushang/panel") {
    reason = "当前数据目录非标准路径（/var/lib/wushang/panel），请手动更新";
    return false;
  }
  if (util::execArgs({"sh", "-c", "command -v systemd-run >/dev/null 2>&1"}, 5).code != 0) {
    reason = "系统缺少 systemd-run 命令，请手动更新";
    return false;
  }
  if (util::execArgs({"systemctl", "is-active", "--quiet", "wushang-agent.service"}, 5).code != 0) {
    reason = "wushang-agent.service 未处于运行状态，请手动更新";
    return false;
  }
  return true;
}

Response panelUpdateCheck(Request &req) {
  (void)req;
  agent::update::Release release;
  try {
    release = agent::update::latest(15);
  } catch (const std::exception &e) {
    fail(std::string("检查更新失败：") + e.what(), 502);
  }
  bool hasUpdate = false;
  try {
    hasUpdate = agent::update::newer(release.version, WUSHANG_VERSION);
  } catch (const std::exception &e) {
    fail(std::string("检查更新失败：") + e.what(), 502);
  }
  std::string upgradeHint;
  const bool canUpgrade = canSelfUpgrade(upgradeHint);
  Json data = Json::object();
  data["current"] = std::string(WUSHANG_VERSION);
  data["latest"] = release.version;
  data["has_update"] = hasUpdate;
  data["size"] = int64_t(release.size);
  data["sha256"] = release.sha;
  data["release_url"] = agent::update::releaseUrl(release.version);
  data["can_upgrade"] = canUpgrade;
  data["upgrade_hint"] = upgradeHint;
  data["checked_at"] = util::nowSec();
  return Response::ok(data);
}

Response panelUpdateApply(Request &req) {
  check(auth::isAdmin(req), "仅管理员可执行面板更新", 403);
  std::string hint;
  check(canSelfUpgrade(hint), hint);

  static std::atomic_bool g_panelUpdating{false};
  if (g_panelUpdating.exchange(true)) {
    fail("面板更新正在进行中，请稍候", 409);
  }
  struct UpdatingGuard {
    std::atomic_bool &flag;
    bool active = true;
    ~UpdatingGuard() {
      if (active) flag.store(false);
    }
  } guard{g_panelUpdating};

  agent::update::Release release;
  try {
    release = agent::update::latest(20);
  } catch (const std::exception &e) {
    fail(std::string("获取最新版本失败：") + e.what(), 502);
  }
  bool hasUpdate = false;
  try {
    hasUpdate = agent::update::newer(release.version, WUSHANG_VERSION);
  } catch (const std::exception &e) {
    fail(std::string("解析版本失败：") + e.what(), 502);
  }
  if (!hasUpdate) {
    Json data = Json::object();
    data["started"] = false;
    data["up_to_date"] = true;
    data["current"] = std::string(WUSHANG_VERSION);
    data["latest"] = release.version;
    return Response::ok(data);
  }

  std::error_code ec;
  const auto needBytes = release.size + 1048576u;
  auto dataSpace = fs::space(dataDir(), ec);
  if (ec || dataSpace.available < needBytes) fail("数据目录可用磁盘空间不足");
  ec.clear();
  auto binSpace = fs::space("/usr/local/bin", ec);
  if (ec || binSpace.available < needBytes) fail("程序目录 /usr/local/bin 可用磁盘空间不足");

  // Clean up any stale staged binaries left over from interrupted attempts.
  ec.clear();
  for (auto &entry : fs::directory_iterator(dataDir(), ec)) {
    std::error_code fec;
    if (!entry.is_regular_file(fec) || fec) continue;
    const auto name = entry.path().filename().string();
    if (util::startsWith(name, "wushang-agent.upgrade-")) {
      ::unlink(entry.path().c_str());
    }
  }

  const std::string staged = dataDir() + "/wushang-agent.upgrade-" + util::randomHex(4);
  try {
    agent::update::downloadToFile(release, staged, 180);
  } catch (const std::exception &e) {
    ::unlink(staged.c_str());
    fail(std::string("下载更新包失败：") + e.what(), 502);
  }
  if (::chmod(staged.c_str(), 0755) != 0) {
    ::unlink(staged.c_str());
    fail("设置更新文件权限失败");
  }

  auto verRes = util::execArgs({staged, "version"}, 10);
  if (verRes.code != 0 || util::trim(verRes.out) != release.version) {
    ::unlink(staged.c_str());
    fail("更新包版本自检失败");
  }
  auto helpRes = util::execArgs({staged, "--help"}, 10);
  if (helpRes.code != 0 || helpRes.out.find("wushang-agent health") == std::string::npos) {
    ::unlink(staged.c_str());
    fail("更新包不包含面板功能，已取消更新");
  }

  auditLog("panel.update", release.version, "ok", "from " + std::string(WUSHANG_VERSION), &req);

  auto runRes = util::execArgs(
      {"systemd-run", "--no-block", "--unit=wushang-panel-upgrade-" + util::randomHex(4),
       "--description=Wushang Panel Upgrade", "/bin/sh", "-c",
       "sleep 1; /bin/sh /etc/wushang/update.sh panel-upgrade \"$1\"; rc=$?; rm -f \"$1\"; exit $rc",
       "_", staged},
      15);
  if (runRes.code != 0) {
    ::unlink(staged.c_str());
    fail("启动更新服务失败：" + util::trim(runRes.out));
  }

  guard.active = false;
  std::thread([]() {
    std::this_thread::sleep_for(std::chrono::seconds(90));
    g_panelUpdating.store(false);
  }).detach();

  Json data = Json::object();
  data["started"] = true;
  data["up_to_date"] = false;
  data["current"] = std::string(WUSHANG_VERSION);
  data["target"] = release.version;
  return Response::ok(data);
}

} // namespace

bool isStandardPanelServiceUnit(const std::string &unitContent) {
  for (auto line : util::splitLines(unitContent)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line == "ExecStart=/usr/local/bin/wushang-agent") return true;
  }
  return false;
}

void registerCoreRoutes() {
  auto &r = router();
  r.add("GET", "/api/users", listUsers);
  r.add("POST", "/api/users", createUser);
  r.add("POST", "/api/users/:id", updateUser);
  r.add("DELETE", "/api/users/:id", deleteUser);
  r.add("POST", "/api/users/:id/password", resetUserPassword);
  r.add("GET", "/api/settings", settingsGet);
  r.add("POST", "/api/settings", settingsSet);
  r.add("GET", "/api/overview", overviewHandler);
  r.add("GET", "/api/monitor/history", historyHandler);
  r.add("POST", "/api/monitor/presence", monitorPresenceHandler, false);
  r.add("GET", "/api/monitor/processes", processesHandler);
  r.add("POST", "/api/monitor/kill", killHandler);
  r.add("GET", "/api/monitor/network", networkHandler);
  r.add("POST", "/api/backup", backupCreate);
  r.add("GET", "/api/backup", backupList);
  r.add("GET", "/api/backup/download", backupDownload);
  r.add("POST", "/api/backup/delete", backupDelete);
  r.add("POST", "/api/backup/restore", backupRestore);
  r.add("GET", "/api/logs", logsList);
  r.add("GET", "/api/logs/tail", logsTail);
  r.add("POST", "/api/logs/clear", logsClear);
  r.add("GET", "/api/logs/dmesg", logsDmesg);
  r.add("GET", "/api/domains", domainsList);
  r.add("POST", "/api/domains/resolve", domainsResolve);
  r.add("GET", "/api/domains/hosts", hostsGet);
  r.add("POST", "/api/domains/hosts", hostsSet);
  r.add("GET", "/api/mail", mailGet);
  r.add("POST", "/api/mail", mailSet);
  r.add("POST", "/api/mail/test", mailTest);
  r.add("GET", "/api/panel/update", panelUpdateCheck);
  r.add("POST", "/api/panel/update/apply", panelUpdateApply);
}

} // namespace panel