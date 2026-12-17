#include "api.hpp"
#include "monitor.hpp"
#include <algorithm>
#include <csignal>
#include <cstring>
#include <curl/curl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace panel {
namespace {

std::string toHex(const std::string &raw) {
  static const char *d = "0123456789abcdef";
  std::string out;
  for (unsigned char c : raw) {
    out += d[c >> 4];
    out += d[c & 15];
  }
  return out;
}

std::string hashPassword(const std::string &pw) {
  std::string salt = util::randomHex(16);
  const int iterations = 120000;
  std::string dk = util::pbkdf2(pw, salt, iterations, 32);
  return "pbkdf2$" + std::to_string(iterations) + "$" + salt + "$" + toHex(dk);
}

bool verifyPassword(const std::string &pw, const std::string &stored) {
  auto parts = util::split(stored, '$');
  if (parts.size() != 4 || parts[0] != "pbkdf2") return false;
  int iterations = 0;
  try {
    iterations = std::stoi(parts[1]);
  } catch (...) {
    return false;
  }
  std::string dk = util::pbkdf2(pw, parts[2], iterations, 32);
  return util::constantTimeEq(toHex(dk), parts[3]);
}

std::string cookieValue(const Request &req, const std::string &name) {
  auto raw = req.header("cookie");
  for (auto &part : util::split(raw, ';')) {
    auto eq = part.find('=');
    if (eq == std::string::npos) continue;
    if (util::trim(part.substr(0, eq)) == name) return util::trim(part.substr(eq + 1));
  }
  return "";
}

std::string bearerToken(const Request &req) {
  auto a = req.header("authorization");
  if (util::startsWith(a, "Bearer ")) return a.substr(7);
  return "";
}

struct SessionInfo {
  bool ok = false;
  std::string user, role, token;
};

SessionInfo validateSession(const std::string &token) {
  SessionInfo info;
  if (token.empty()) return info;
  auto rows = db().query("SELECT s.user, s.expires, u.role FROM sessions s JOIN users u ON u.name=s.user WHERE s.token=?",
                         {token});
  if (rows.empty()) return info;
  if (rows[0].getInt("expires") < util::nowSec()) {
    db().insert("DELETE FROM sessions WHERE token=?", {token});
    return info;
  }
  info.ok = true;
  info.user = rows[0].get("user");
  info.role = rows[0].get("role", "admin");
  info.token = token;
  return info;
}

SessionInfo sessionFromRequest(const Request &req) {
  auto t = cookieValue(req, "ws_panel");
  if (t.empty()) t = bearerToken(req);
  return validateSession(t);
}

std::string createSession(const std::string &user) {
  std::string token = util::randomHex(32);
  int64_t timeout = 86400;
  try {
    timeout = std::stoll(getSetting("session_timeout", "86400"));
  } catch (...) {
  }
  if (timeout < 300) timeout = 300;
  db().insert("INSERT OR REPLACE INTO sessions(token,user,expires) VALUES(?,?,?)",
              {token, user, std::to_string(util::nowSec() + timeout)});
  return token;
}

std::string sessionCookie(const std::string &token, int64_t maxAge) {
  return "ws_panel=" + token + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" + std::to_string(maxAge);
}

Response loginHandler(Request &req) {
  static std::mutex mu;
  static std::map<std::string, std::pair<int, int64_t>> failures;
  auto body = req.json();
  std::string username = util::trim(body.at("username").str());
  std::string password = body.at("password").str();
  if (username.empty() || password.empty()) fail("请输入用户名和密码");
  {
    std::lock_guard lock(mu);
    auto &f = failures[req.remote_ip];
    if (f.first >= 5 && util::nowSec() < f.second) fail("登录失败次数过多，请稍后再试", 429);
    if (f.first > 0 && util::nowSec() >= f.second) f = {0, 0};
  }
  auto rows = db().query("SELECT id,name,password,role FROM users WHERE name=?", {username});
  if (rows.empty() || !verifyPassword(password, rows[0].get("password"))) {
    std::lock_guard lock(mu);
    auto &f = failures[req.remote_ip];
    f.first++;
    if (f.first >= 5) f.second = util::nowSec() + 300;
    fail("用户名或密码错误", 401);
  }
  {
    std::lock_guard lock(mu);
    failures.erase(req.remote_ip);
  }
  int64_t timeout = 86400;
  try {
    timeout = std::stoll(getSetting("session_timeout", "86400"));
  } catch (...) {
  }
  std::string token = createSession(username);
  Json data = Json::object();
  data["token"] = token;
  Json user = Json::object();
  user["name"] = username;
  user["role"] = rows[0].get("role", "admin");
  data["user"] = user;
  Response r = Response::ok(data);
  r.headers["Set-Cookie"] = sessionCookie(token, timeout > 0 ? timeout : 86400);
  return r;
}

Response logoutHandler(Request &req) {
  auto token = cookieValue(req, "ws_panel");
  if (!token.empty()) db().insert("DELETE FROM sessions WHERE token=?", {token});
  Response r = Response::ok();
  r.headers["Set-Cookie"] = "ws_panel=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0";
  return r;
}

Response authStatusHandler(Request &req) {
  auto s = sessionFromRequest(req);
  Json data = Json::object();
  data["logged_in"] = s.ok;
  data["panel_name"] = getSetting("panel_name", "Wushang 服务器面板");
  if (s.ok) {
    Json user = Json::object();
    user["name"] = s.user;
    user["role"] = s.role;
    data["user"] = user;
  }
  return Response::ok(data);
}

Response changePasswordHandler(Request &req) {
  auto body = req.json();
  std::string oldPw = body.at("old").str();
  std::string newPw = body.at("new").str();
  if (newPw.size() < 6) fail("新密码至少 6 位");
  auto rows = db().query("SELECT password FROM users WHERE name=?", {req.user});
  if (rows.empty() || !verifyPassword(oldPw, rows[0].get("password"))) fail("原密码错误");
  db().insert("UPDATE users SET password=? WHERE name=?", {hashPassword(newPw), req.user});
  db().insert("DELETE FROM sessions WHERE user=? AND token<>?", {req.user, req.session_token});
  return Response::ok();
}

Response listUsers(Request &req) {
  (void)req;
  Json arr = Json::array();
  for (auto &r : db().query("SELECT id,name,role,created FROM users ORDER BY id")) {
    Json u = Json::object();
    u["id"] = r.getInt("id");
    u["name"] = r.get("name");
    u["role"] = r.get("role");
    u["created"] = r.getInt("created");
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
  if (pw.size() < 6) fail("密码至少 6 位");
  if (!db().query("SELECT id FROM users WHERE name=?", {name}).empty()) fail("用户名已存在");
  db().insert("INSERT INTO users(name,password,role,created) VALUES(?,?,?,?)",
              {name, hashPassword(pw), role == "readonly" ? "readonly" : "admin", std::to_string(util::nowSec())});
  return Response::ok();
}

Response deleteUser(Request &req) {
  int64_t id = 0;
  try {
    id = std::stoll(req.param("id"));
  } catch (...) {
    fail("无效的用户");
  }
  auto rows = db().query("SELECT name FROM users WHERE id=?", {std::to_string(id)});
  if (rows.empty()) fail("用户不存在", 404);
  if (rows[0].get("name") == req.user) fail("不能删除当前登录的账号");
  auto cnt = db().query("SELECT COUNT(*) AS c FROM users");
  if (!cnt.empty() && cnt[0].getInt("c") <= 1) fail("至少保留一个管理员账号");
  db().insert("DELETE FROM sessions WHERE user=?", {rows[0].get("name")});
  db().insert("DELETE FROM users WHERE id=?", {std::to_string(id)});
  return Response::ok();
}

Response resetUserPassword(Request &req) {
  auto body = req.json();
  std::string pw = body.at("password").str();
  if (pw.size() < 6) fail("密码至少 6 位");
  db().insert("UPDATE users SET password=? WHERE id=?", {hashPassword(pw), req.param("id")});
  db().insert("DELETE FROM sessions WHERE user=(SELECT name FROM users WHERE id=?)", {req.param("id")});
  return Response::ok();
}

Response settingsGet(Request &req) {
  (void)req;
  Json s = allSettings();
  bool hasPass = !s.at("mail_pass").str().empty();
  s["mail_pass"] = "";
  s["mail_pass_set"] = hasPass;
  return Response::ok(s);
}

Response settingsSet(Request &req) {
  auto body = req.json();
  check(body.isObject(), "参数格式错误");
  const std::set<std::string> allowed = {"panel_name",  "panel_port", "panel_bind", "panel_tls_cert", "panel_tls_key",
                                         "session_timeout", "webserver", "mail_smtp", "mail_port", "mail_user",
                                         "mail_pass",  "mail_to",    "mail_tls"};
  bool rebind = false;
  std::string bind = getSetting("panel_bind", "0.0.0.0");
  std::string port = getSetting("panel_port", "8888");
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
    setSetting(k, val);
    if (k == "panel_port") port = val;
    if (k == "panel_bind") bind = val;
    if (k == "panel_port" || k == "panel_bind" || k == "panel_tls_cert" || k == "panel_tls_key") rebind = true;
  }
  if (rebind) {
    std::string cert = getSetting("panel_tls_cert"), key = getSetting("panel_tls_key");
    if (!cert.empty() && !key.empty()) {
      if (!util::writeFileAtomic(dataDir() + "/panel-cert.pem", cert, 0600) ||
          !util::writeFileAtomic(dataDir() + "/panel-key.pem", key, 0600))
        fail("无法写入证书文件");
    }
    rebindRequested() = true;
  }
  Json data = Json::object();
  data["rebind"] = rebind;
  data["url"] = "http://" + (bind == "0.0.0.0" ? std::string("<服务器IP>") : bind) + ":" + port;
  return Response::ok(data);
}

Response overviewHandler(Request &req) {
  (void)req;
  return Response::ok(overviewJson());
}

Response historyHandler(Request &req) {
  int minutes = 60;
  try {
    minutes = std::stoi(req.queryParam("minutes", "60"));
  } catch (...) {
  }
  return Response::ok(historyJson(minutes));
}

Response processesHandler(Request &req) {
  Json all = processListJson();
  std::string q = util::lower(req.queryParam("q"));
  std::string sortKey = req.queryParam("sort", "cpu");
  size_t limit = 100;
  try {
    limit = std::clamp<size_t>(std::stoull(req.queryParam("limit", "100")), 1, 500);
  } catch (...) {
  }
  Json arr = Json::array();
  for (auto &p : all.arr()) {
    if (!q.empty()) {
      std::string hay = util::lower(p.at("name").str() + " " + p.at("cmd").str() + " " + p.at("user").str() + " " +
                                    std::to_string(p.at("pid").asInt()));
      if (hay.find(q) == std::string::npos) continue;
    }
    arr.push(p);
  }
  auto &items = arr.arr();
  std::sort(items.begin(), items.end(), [&](const Json &a, const Json &b) {
    if (sortKey == "pid") return a.at("pid").asInt() < b.at("pid").asInt();
    if (sortKey == "mem") return a.at("mem").asDouble() > b.at("mem").asDouble();
    if (sortKey == "name") return a.at("name").str() < b.at("name").str();
    return a.at("cpu").asDouble() > b.at("cpu").asDouble();
  });
  if (items.size() > limit) items.resize(limit);
  Json data = Json::object();
  data["total"] = all.size();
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
    j["mtime"] = int64_t(fs::last_write_time(e.path(), ec).time_since_epoch().count());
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
  ::unlink((dataDir() + "/panel.db-wal").c_str());
  ::unlink((dataDir() + "/panel.db-shm").c_str());
  auto c = util::execArgs({"cp", tmp + "/panel.db", dataDir() + "/panel.db"}, 30);
  util::execArgs({"rm", "-rf", tmp}, 30);
  check(c.code == 0, "恢复失败：" + c.out);
  restartRequested() = true;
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
  (void)req;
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
        auto ft = fs::last_write_time(e.path(), ec);
        f["mtime"] = int64_t(std::chrono::duration_cast<std::chrono::seconds>(ft.time_since_epoch()).count());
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

std::vector<std::string> tailLines(const std::string &path, size_t want, size_t maxBytes = 512 * 1024) {
  std::ifstream in(path, std::ios::binary);
  std::vector<std::string> lines;
  if (!in) return lines;
  in.seekg(0, std::ios::end);
  std::streamoff size = in.tellg();
  std::streamoff start = size > std::streamoff(maxBytes) ? size - std::streamoff(maxBytes) : 0;
  in.seekg(start);
  std::string content(size_t(size - start), '\0');
  in.read(content.data(), std::streamsize(content.size()));
  content.resize(size_t(in.gcount()));
  lines = util::splitLines(content);
  if (lines.size() > want) lines.erase(lines.begin(), lines.end() - want);
  return lines;
}

Response logsTail(Request &req) {
  std::string path = req.queryParam("path");
  std::string real;
  check(allowedLog(path, real), "不允许访问该日志文件");
  check(fs::is_regular_file(real), "日志文件不存在");
  size_t lines = 200;
  try {
    lines = std::clamp<size_t>(std::stoull(req.queryParam("lines", "200")), 1, 5000);
  } catch (...) {
  }
  auto items = tailLines(real, lines);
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
  auto r = util::execArgs({"dmesg"}, 10);
  Json arr = Json::array();
  auto lines = util::splitLines(r.out);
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
        auto cr = util::execArgs({"openssl", "x509", "-in", cert, "-noout", "-enddate", "-subject"}, 10);
        if (cr.code == 0) {
          for (auto &line : util::splitLines(cr.out)) {
            if (util::startsWith(line, "notAfter=")) {
              o["not_after"] = line.substr(9);
              std::string epoch = util::trim(util::exec("date -d " + util::shellQuote(line.substr(9)) + " +%s", 5).out);
              try {
                if (!epoch.empty()) o["days_left"] = (std::stoll(epoch) - util::nowSec()) / 86400;
              } catch (...) {
              }
            } else if (util::startsWith(line, "subject=")) {
              o["subject"] = line.substr(8);
            }
          }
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

} // namespace

void registerCoreRoutes() {
  auto &r = router();
  r.add("POST", "/api/auth/login", loginHandler, false);
  r.add("POST", "/api/auth/logout", logoutHandler, false);
  r.add("GET", "/api/auth/status", authStatusHandler, false);
  r.add("POST", "/api/auth/password", changePasswordHandler);
  r.add("GET", "/api/users", listUsers);
  r.add("POST", "/api/users", createUser);
  r.add("DELETE", "/api/users/:id", deleteUser);
  r.add("POST", "/api/users/:id/password", resetUserPassword);
  r.add("GET", "/api/settings", settingsGet);
  r.add("POST", "/api/settings", settingsSet);
  r.add("GET", "/api/overview", overviewHandler);
  r.add("GET", "/api/monitor/history", historyHandler);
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
}

} // namespace panel