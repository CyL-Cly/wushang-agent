#include "api.hpp"
#include "audit.hpp"
#include "auth.hpp"
#include "bootstrap.hpp"
#include "core/pqcrypto.hpp"
#include "core/ssh_policy_transaction.hpp"
#include "sites/model.hpp"
#include "sites/render.hpp"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <unistd.h>
#include <sys/stat.h>

namespace fs = std::filesystem;

namespace panel {
namespace {

bool hasUfw() { return access("/usr/sbin/ufw", X_OK) == 0 || access("/usr/bin/ufw", X_OK) == 0; }

struct SecurityOverviewCache {
  std::mutex mu;
  Json data;
  int64_t atMs = 0;
};

SecurityOverviewCache &securityOverviewCache() {
  static SecurityOverviewCache c;
  return c;
}

void invalidateSecurityOverviewCache() {
  auto &c = securityOverviewCache();
  std::lock_guard lk(c.mu);
  c.data = Json();
  c.atMs = 0;
}

bool firewallActiveFast() {
  if (!hasUfw()) return false;
  auto r = util::execEnv({"ufw", "status"}, {{"LC_ALL", "C"}}, 10);
  return r.out.find("Status: active") != std::string::npos;
}

util::ExecResult run(const std::vector<std::string> &args, const std::map<std::string, std::string> &env = {},
                     int timeout = 30) {
  return util::execEnv(args, env, timeout);
}

std::vector<std::string> splitByGaps(const std::string &s) {
  std::vector<std::string> out;
  std::string cur;
  int gap = 0;
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == ' ' || s[i] == '\t') {
      ++gap;
      continue;
    }
    if (gap >= 2 && !cur.empty()) {
      out.push_back(cur);
      cur.clear();
    } else if (gap == 1 && !cur.empty()) {
      cur += ' ';
    }
    gap = 0;
    cur += s[i];
  }
  if (!cur.empty()) out.push_back(cur);
  for (auto &x : out) x = util::trim(x);
  return out;
}

Json firewallStatus() {
  Json data = Json::object();
  data["backend"] = "ufw";
  data["installed"] = hasUfw();
  if (!hasUfw()) {
    data["active"] = false;
    data["hint"] = "未安装 ufw，可在「软件管理 → 系统工具」中安装";
    return data;
  }
  auto r = run({"ufw", "status", "numbered"}, {{"LC_ALL", "C"}}, 15);
  bool active = r.out.find("Status: active") != std::string::npos;
  data["active"] = active;
  data["raw"] = r.out;
  Json rules = Json::array();
  for (auto &line : util::splitLines(r.out)) {
    auto t = util::trim(line);
    if (t.size() < 4 || t[0] != '[') continue;
    auto close = t.find(']');
    if (close == std::string::npos) continue;
    int num = 0;
    try {
      num = std::stoi(util::trim(t.substr(1, close - 1)));
    } catch (...) {
      continue;
    }
    auto parts = splitByGaps(util::trim(t.substr(close + 1)));
    if (parts.size() < 3) continue;
    Json rule = Json::object();
    rule["num"] = num;
    rule["to"] = parts[0];
    rule["action"] = parts[1];
    rule["from"] = parts[2];
    rule["v6"] = parts[0].find("(v6)") != std::string::npos;
    rules.push(rule);
  }
  data["rules"] = rules;
  auto def = run({"ufw", "status", "verbose"}, {{"LC_ALL", "C"}}, 15);
  std::string defIn = "";
  for (auto &line : util::splitLines(def.out)) {
    if (util::startsWith(line, "Default:")) defIn = util::trim(line.substr(8));
  }
  data["default"] = defIn;
  return data;
}

void validatePortSpec(const std::string &port) {
  check(!port.empty() && port.size() <= 32, "端口不能为空");
  for (char c : port)
    if (!(isdigit((unsigned char)c) || c == ':' || c == '-' || isalpha((unsigned char)c))) fail("端口格式无效");
  if (isdigit((unsigned char)port[0])) {
    auto first = util::split(util::split(port, ':')[0], '-')[0];
    int p = 0;
    try {
      p = std::stoi(first);
    } catch (...) {
      fail("端口格式无效");
    }
    check(p >= 1 && p <= 65535, "端口范围 1-65535");
  }
}

Response fwGet(Request &req) {
  (void)req;
  return Response::ok(firewallStatus());
}

Response fwRuleAdd(Request &req) {
  check(hasUfw(), "未安装 ufw");
  auto body = req.json();
  std::string action = body.at("action").str("allow");
  check(action == "allow" || action == "deny" || action == "limit" || action == "reject", "规则动作无效");
  std::string port = util::trim(body.at("port").str());
  std::string proto = body.at("proto").str("any");
  std::string from = util::trim(body.at("from").str());
  check(proto == "tcp" || proto == "udp" || proto == "any", "协议无效");
  check(from.empty() || from.find_first_not_of("0123456789abcdefABCDEF:./") == std::string::npos, "来源 IP 无效");
  std::vector<std::string> args = {"ufw", action};
  if (!from.empty()) {
    args.push_back("from");
    args.push_back(from);
    if (!port.empty()) {
      validatePortSpec(port);
      args.push_back("to");
      args.push_back("any");
      args.push_back("port");
      args.push_back(port);
    }
    if (proto != "any") {
      args.push_back("proto");
      args.push_back(proto);
    }
  } else {
    check(!port.empty(), "请填写端口");
    validatePortSpec(port);
    args.push_back(proto == "any" ? port : port + "/" + proto);
  }
  auto r = run(args, {{"LC_ALL", "C"}}, 30);
  check(r.code == 0, "ufw 执行失败：" + util::trim(r.out));
  invalidateSecurityOverviewCache();
  Json data = firewallStatus();
  data["output"] = util::trim(r.out);
  return Response::ok(data);
}

Response fwRuleDelete(Request &req) {
  check(hasUfw(), "未安装 ufw");
  auto body = req.json();
  std::string num = body.at("num").isNumber() ? std::to_string(body.at("num").asInt()) : util::trim(body.at("num").str());
  check(!num.empty(), "规则编号无效");
  for (char c : num)
    if (!isdigit((unsigned char)c)) fail("规则编号无效");
  auto r = run({"ufw", "--force", "delete", num}, {{"LC_ALL", "C"}}, 30);
  check(r.code == 0, "ufw 执行失败：" + util::trim(r.out));
  invalidateSecurityOverviewCache();
  Json data = firewallStatus();
  data["output"] = util::trim(r.out);
  return Response::ok(data);
}

Response fwToggle(Request &req) {
  check(hasUfw(), "未安装 ufw");
  auto body = req.json();
  bool enable = body.at("enable").asBool();
  auto r = run({"ufw", "--force", enable ? "enable" : "disable"}, {{"LC_ALL", "C"}}, 30);
  check(r.code == 0, "ufw 执行失败：" + util::trim(r.out));
  invalidateSecurityOverviewCache();
  Json data = firewallStatus();
  data["output"] = util::trim(r.out);
  return Response::ok(data);
}

Response fwDefault(Request &req) {
  check(hasUfw(), "未安装 ufw");
  auto body = req.json();
  std::string policy = body.at("policy").str();
  check(policy == "allow" || policy == "deny" || policy == "reject", "默认策略无效");
  auto r = run({"ufw", "default", policy, "incoming"}, {{"LC_ALL", "C"}}, 15);
  check(r.code == 0, "ufw 执行失败：" + util::trim(r.out));
  invalidateSecurityOverviewCache();
  return Response::ok(firewallStatus());
}

// ------------------------- SSH -------------------------

struct SshConfig {
  std::string port = "22", permitRootLogin = "", passwordAuth = "", pubkeyAuth = "", maxAuthTries = "";
  std::vector<std::pair<std::string, std::string>> effective;
};

SshConfig sshEffective() {
  SshConfig s;
  auto r = run({"sshd", "-T"}, {}, 10);
  if (r.code == 0) {
    for (auto &line : util::splitLines(r.out)) {
      auto sp = line.find(' ');
      if (sp == std::string::npos) continue;
      std::string k = util::lower(line.substr(0, sp));
      std::string v = util::trim(line.substr(sp + 1));
      s.effective.emplace_back(k, v);
      if (k == "port") s.port = v;
      else if (k == "permitrootlogin") s.permitRootLogin = v;
      else if (k == "passwordauthentication") s.passwordAuth = v;
      else if (k == "pubkeyauthentication") s.pubkeyAuth = v;
      else if (k == "maxauthtries") s.maxAuthTries = v;
    }
  } else {
    // fall back to config file parse
    std::ifstream in("/etc/ssh/sshd_config");
    std::string line;
    while (std::getline(in, line)) {
      auto t = util::trim(line);
      if (t.empty() || t[0] == '#') continue;
      std::istringstream ss(t);
      std::string k, v;
      if (!(ss >> k >> v)) continue;
      k = util::lower(k);
      if (k == "port") s.port = v;
      else if (k == "permitrootlogin") s.permitRootLogin = v;
      else if (k == "passwordauthentication") s.passwordAuth = v;
      else if (k == "pubkeyauthentication") s.pubkeyAuth = v;
      else if (k == "maxauthtries") s.maxAuthTries = v;
    }
  }
  return s;
}

Response sshGet(Request &req) {
  (void)req;
  auto s = sshEffective();
  Json j = Json::object();
  j["port"] = s.port;
  j["permit_root_login"] = s.permitRootLogin;
  j["password_auth"] = s.passwordAuth;
  j["pubkey_auth"] = s.pubkeyAuth;
  j["max_auth_tries"] = s.maxAuthTries;
  j["config_path"] = "/etc/ssh/sshd_config";
  Json eff = Json::object();
  for (auto &[k, v] : s.effective) eff[k] = v;
  j["effective"] = eff;
  return Response::ok(j);
}

void setSshOption(std::string &content, const std::string &key, const std::string &value) {
  std::istringstream in(content);
  std::vector<std::string> lines;
  std::string line;
  bool replaced = false;
  size_t firstMatch = std::string::npos;
  auto lk = util::lower(key);
  while (std::getline(in, line)) {
    auto t = util::trim(line);
    std::string first;
    if (!t.empty() && t[0] != '#') {
      std::istringstream ss(t);
      ss >> first;
      if (first.size() >= 5 && util::lower(first.substr(0, 5)) == "match" && firstMatch == std::string::npos)
        firstMatch = lines.size();
      if (util::lower(first) == lk) {
        if (!replaced) {
          lines.push_back(key + " " + value);
          replaced = true;
        }
        continue;
      }
    }
    lines.push_back(line);
  }
  if (!replaced) {
    // Global options must stay before the first Match block: sshd treats
    // everything after a Match line as conditional and rejects some options.
    if (firstMatch != std::string::npos) lines.insert(lines.begin() + long(firstMatch), key + " " + value);
    else lines.push_back(key + " " + value);
  }
  std::string out;
  for (auto &l : lines) {
    out += l;
    out += '\n';
  }
  content = std::move(out);
}

// Serialize configuration changes and verify sshd's effective configuration.
std::mutex sshPolicyMu;
// The previous marker could be written even when reload failed. Do not
// trust it after upgrading; revalidate/reload once and record the new marker.
constexpr const char *kVerifiedSshPolicy = "pq_ssh_applied_v2";

std::string effectiveSshKex() {
  auto result = run({"sshd", "-T", "-f", "/etc/ssh/sshd_config"}, {{"LC_ALL", "C"}}, 10);
  if (result.code != 0) return {};
  for (const auto &line : util::splitLines(result.out)) {
    const std::string prefix = "kexalgorithms ";
    if (line.rfind(prefix, 0) == 0) return util::trim(line.substr(prefix.size()));
  }
  return {};
}

util::ExecResult reloadSshd() {
  // Use an actually running service; a successful reload command on its own
  // is not evidence that the daemon is still active.
  for (const auto *unit : {"ssh.service", "sshd.service"}) {
    if (run({"systemctl", "is-active", "--quiet", unit}, {}, 5).code != 0) continue;
    auto result = run({"systemctl", "reload", unit}, {}, 15);
    if (result.code == 0 && run({"systemctl", "is-active", "--quiet", unit}, {}, 5).code != 0) {
      result.code = -1;
      result.out += " SSH service is not active after reload";
    }
    return result;
  }
  return util::ExecResult{-1, "No active SSH service", false};
}

util::ExecResult writeSshdConfig(const std::string &content, const std::string &previous,
                                const std::string &expectedKex = {}) {
  const std::string path = "/etc/ssh/sshd_config";
  struct stat st{};
  check(::lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode), "SSH configuration is not a regular file");
  const int mode = st.st_mode & 0777;
  std::string err, current;
  check(util::readFileFull(path, current, 1 << 20, &err) && current == previous,
        "SSH configuration changed or cannot be fully read");
  check(util::writeFileAtomic(path + ".wushang.bak", previous, 0600, &err),
        "Cannot persist SSH configuration backup: " + err);
  const auto previousKex = effectiveSshKex();
  std::string rollbackError;
  util::ExecResult test{}, result{};
  auto applied = pq::applySshPolicyTransaction(
      [&] { return util::writeFileAtomic(path, content, mode, &err); },
      [&] { test = run({"sshd", "-t", "-f", path}, {}, 10); return test.code == 0; },
      [&] { return expectedKex.empty() || effectiveSshKex() == expectedKex; },
      [&] { result = reloadSshd(); return result.code == 0; },
      [&](bool reload) {
        bool restored = util::writeFileAtomic(path, previous, mode, &rollbackError);
        std::string restoredContent;
        restored = restored && util::readFileFull(path, restoredContent, 1 << 20, &rollbackError) &&
                   restoredContent == previous;
        if (restored) restored = run({"sshd", "-t", "-f", path}, {}, 10).code == 0;
        if (restored && !previousKex.empty()) restored = effectiveSshKex() == previousKex;
        if (restored && reload) restored = reloadSshd().code == 0;
        return restored;
      });
  if (applied.stage != pq::SshApplyStage::Applied) {
    std::string reason;
    switch (applied.stage) {
      case pq::SshApplyStage::Write: reason = "Cannot write SSH configuration: " + err; break;
      case pq::SshApplyStage::Validate: reason = "sshd validation failed: " + util::trim(test.out); break;
      case pq::SshApplyStage::EffectiveBeforeReload: reason = "sshd effective KexAlgorithms does not match requested policy"; break;
      case pq::SshApplyStage::Reload: reason = "sshd reload failed: " + util::trim(result.out); break;
      case pq::SshApplyStage::EffectiveAfterReload: reason = "sshd effective KexAlgorithms changed after reload"; break;
      default: break;
    }
    invalidateSecurityOverviewCache();
    if (!applied.restored) {
      setSetting(kVerifiedSshPolicy, "");
      fail(reason + "; SSH rollback failed: " + rollbackError + "; backup: " + path + ".wushang.bak", 500);
    }
    fail(reason + "; previous SSH configuration restored", 500);
  }

  invalidateSecurityOverviewCache();
  return result;
}

Response sshSet(Request &req) {
  std::lock_guard lock(sshPolicyMu);
  auto body = req.json();
  std::string path = "/etc/ssh/sshd_config";
  std::string content;
  check(util::readFileFull(path, content, 1 << 20), "无法读取 SSH 配置");
  std::string previous = content;
  if (body.contains("port")) {
    std::string p = body.at("port").isNumber() ? std::to_string(body.at("port").asInt()) : util::trim(body.at("port").str());
    int port = 0;
    try {
      port = std::stoi(p);
    } catch (...) {
      fail("SSH 端口无效");
    }
    check(port >= 1 && port <= 65535, "SSH 端口范围 1-65535");
    content = util::replaceAll(content, "\nPort ", "\n#Port ");
    auto lines = util::splitLines(content);
    for (auto &l : lines)
      if (util::trim(l).rfind("Port ", 0) == 0) l = "#" + l;
    content = util::join(lines, "\n");
    if (!util::endsWith(content, "\n")) content += "\n";
    setSshOption(content, "Port", std::to_string(port));
  }
  if (body.contains("permit_root_login")) {
    std::string v = body.at("permit_root_login").str();
    check(v == "yes" || v == "no" || v == "prohibit-password", "Root 登录策略无效");
    setSshOption(content, "PermitRootLogin", v);
  }
  if (body.contains("password_auth")) {
    setSshOption(content, "PasswordAuthentication", body.at("password_auth").asBool() ? "yes" : "no");
  }
  if (body.contains("max_auth_tries")) {
    int n = int(body.at("max_auth_tries").asInt(6));
    check(n >= 1 && n <= 10, "最大尝试次数范围 1-10");
    setSshOption(content, "MaxAuthTries", std::to_string(n));
  }
  auto r = writeSshdConfig(content, previous);
  Json data = Json::object();
  data["output"] = util::trim(r.out);
  data["reloaded"] = r.code == 0;
  return Response::ok(data);
}

Response sshLogins(Request &req) {
  (void)req;
  auto last = run({"last", "-n", "30", "-i"}, {}, 10);
  auto failed = util::exec("journalctl -u ssh -n 500 --no-pager 2>/dev/null | grep -iE 'Failed password|Invalid user' | tail -n 30", 10);
  if (util::trim(failed.out).empty()) {
    auto f2 = util::exec("grep -E 'Failed password|Invalid user' /var/log/auth.log 2>/dev/null | tail -n 30", 10);
    failed.out = f2.out;
  }
  Json data = Json::object();
  Json logins = Json::array();
  for (auto &l : util::splitLines(last.out)) logins.push(l);
  Json fails = Json::array();
  for (auto &l : util::splitLines(failed.out)) fails.push(l);
  data["logins"] = logins;
  data["failed"] = fails;
  return Response::ok(data);
}

// ------------------------- security scan -------------------------

Response securityScan(Request &req) {
  (void)req;
  Json items = Json::array();
  auto add = [&](const std::string &id, const std::string &title, const std::string &level, const std::string &detail,
                 const std::string &advice) {
    Json o = Json::object();
    o["id"] = id;
    o["title"] = title;
    o["level"] = level;
    o["detail"] = detail;
    o["advice"] = advice;
    items.push(o);
  };
  auto fw = firewallStatus();
  if (!fw.at("installed").asBool())
    add("firewall", "防火墙未安装", "medium", "未检测到 ufw", "在软件管理中安装 ufw 并开启防火墙");
  else if (!fw.at("active").asBool())
    add("firewall", "防火墙未开启", "medium", "ufw 当前处于关闭状态", "在「安全 → 防火墙」中开启防火墙并放行 SSH 端口");
  else
    add("firewall", "防火墙已开启", "ok", "ufw 运行中", "");

  auto ssh = sshEffective();
  if (ssh.permitRootLogin == "yes")
    add("ssh_root", "SSH 允许 root 密码登录", "high", "PermitRootLogin yes", "建议改为 prohibit-password 并配置密钥登录");
  else
    add("ssh_root", "SSH root 登录已受限", "ok", "PermitRootLogin " + ssh.permitRootLogin, "");
  if (ssh.passwordAuth == "yes")
    add("ssh_password", "SSH 允许密码登录", "medium", "PasswordAuthentication yes", "建议改用公钥登录并关闭密码认证");
  else
    add("ssh_password", "SSH 密码登录已关闭", "ok", "PasswordAuthentication no", "");
  if (ssh.port == "22")
    add("ssh_port", "SSH 使用默认端口 22", "low", "Port 22", "可修改为高位端口减少扫描");
  else
    add("ssh_port", "SSH 使用非默认端口", "ok", "Port " + ssh.port, "");

  {
    auto ss = run({"ss", "-lntup"}, {}, 10);
    std::vector<std::string> open;
    for (auto &line : util::splitLines(ss.out)) {
      if (line.find("0.0.0.0:*") != std::string::npos || line.find("[::]:*") != std::string::npos ||
          line.find("*:*") != std::string::npos)
        open.push_back(util::trim(line));
    }
    Json ports = Json::array();
    for (auto &l : open) {
      auto parts = util::split(l, ' ');
      if (parts.size() >= 5) {
        Json p = Json::object();
        p["proto"] = parts[0];
        p["local"] = parts[4];
        ports.push(p);
      }
    }
    add("ports", "监听 0.0.0.0 的端口", "low", "共 " + std::to_string(open.size()) + " 个", "确认这些端口均为业务所需，其余可在防火墙中禁止");
    items.arr().back()["ports"] = ports;
  }
  {
    std::ifstream in("/etc/passwd");
    std::string line;
    std::vector<std::string> uid0;
    while (std::getline(in, line)) {
      auto parts = util::split(line, ':', true);
      if (parts.size() >= 3 && parts[2] == "0" && parts[0] != "root") uid0.push_back(parts[0]);
    }
    if (!uid0.empty()) add("uid0", "存在额外的 UID 0 账号", "high", util::join(uid0, ", "), "检查并删除可疑的超级用户账号");
    else add("uid0", "超级用户账号正常", "ok", "仅 root 拥有 UID 0", "");
  }
  {
    auto fb = run({"systemctl", "is-active", "fail2ban"}, {}, 5);
    if (util::trim(fb.out) == "active") add("fail2ban", "Fail2ban 运行中", "ok", "可防御 SSH 暴力破解", "");
    else add("fail2ban", "Fail2ban 未运行", "low", "未启用暴力破解防护", "在软件管理中安装 fail2ban 并启用");
  }
  {
    std::string port = getSetting("panel_port");
    std::string bind = effectivePanelBind();
    if ((bind == "0.0.0.0" || bind == "::") && port == "8888")
      add("panel", "面板使用常见默认端口 8888 并监听所有地址", "low", bind + ":" + port, "建议在「设置」中修改面板端口或配置 HTTPS 证书");
    else
      add("panel", "面板监听配置", "ok", bind + ":" + port, "");
  }
  if (util::exists("/var/run/reboot-required"))
    add("reboot", "系统需要重启以完成更新", "low", "/var/run/reboot-required 存在", "在合适的时间重启服务器");

  Json data = Json::object();
  data["time"] = util::nowSec();
  data["items"] = items;
  int high = 0, medium = 0;
  for (auto &i : items.arr()) {
    if (i.at("level").str() == "high") high++;
    else if (i.at("level").str() == "medium") medium++;
  }
  data["high"] = high;
  data["medium"] = medium;
  return Response::ok(data);
}

Response securityOverview(Request &req) {
  (void)req;
  const int64_t nowMs = util::nowMs();
  {
    auto &c = securityOverviewCache();
    std::lock_guard lk(c.mu);
    if (!c.data.isNull() && nowMs - c.atMs >= 0 && nowMs - c.atMs < 8000) {
      return Response::ok(c.data);
    }
  }
  const bool installed = hasUfw();
  auto ssh = sshEffective();
  Json data = Json::object();
  data["firewall_installed"] = installed;
  data["firewall_active"] = installed ? firewallActiveFast() : false;
  data["ssh_port"] = ssh.port;
  data["ssh_permit_root_login"] = ssh.permitRootLogin;
  data["ssh_password_auth"] = ssh.passwordAuth;
  auto fb = run({"systemctl", "is-active", "fail2ban"}, {}, 5);
  data["fail2ban_active"] = util::trim(fb.out) == "active";
  {
    auto &c = securityOverviewCache();
    std::lock_guard lk(c.mu);
    c.data = data;
    c.atMs = util::nowMs();
  }
  return Response::ok(data);
}

// ------------------------- fail2ban -------------------------

Response fail2banGet(Request &req) {
  (void)req;
  Json data = Json::object();
  bool installed = access("/usr/bin/fail2ban-client", X_OK) == 0 || access("/usr/sbin/fail2ban-client", X_OK) == 0;
  if (!installed) {
    auto r = util::exec("command -v fail2ban-client", 5);
    installed = r.code == 0 && !util::trim(r.out).empty();
  }
  data["installed"] = installed;
  if (!installed) {
    data["active"] = false;
    return Response::ok(data);
  }
  auto st = run({"systemctl", "is-active", "fail2ban"}, {}, 5);
  data["active"] = util::trim(st.out) == "active";
  Json jails = Json::array();
  if (data["active"].asBool()) {
    auto list = run({"fail2ban-client", "status"}, {}, 10);
    std::vector<std::string> names;
    for (auto &line : util::splitLines(list.out)) {
      auto p = line.find("Jail list:");
      if (p != std::string::npos) {
        for (auto &n : util::split(util::trim(line.substr(p + 10)), ',')) names.push_back(util::trim(n));
      }
    }
    for (auto &n : names) {
      if (n.empty()) continue;
      auto jr = run({"fail2ban-client", "status", n}, {}, 10);
      Json j = Json::object();
      j["name"] = n;
      for (auto &line : util::splitLines(jr.out)) {
        auto c = line.find(':');
        if (c == std::string::npos) continue;
        auto t = util::trim(line);
        while (!t.empty() && !std::isalpha((unsigned char)t[0])) t.erase(t.begin());
        auto c2 = t.find(':');
        if (c2 == std::string::npos) continue;
        if (t.rfind("Currently failed", 0) == 0)
          j["currently_failed"] = util::trim(t.substr(c2 + 1));
        else if (t.rfind("Total failed", 0) == 0) j["total_failed"] = util::trim(t.substr(c2 + 1));
        else if (t.rfind("Currently banned", 0) == 0) j["currently_banned"] = util::trim(t.substr(c2 + 1));
        else if (t.rfind("Total banned", 0) == 0) j["total_banned"] = util::trim(t.substr(c2 + 1));
        else if (t.rfind("Banned IP list", 0) == 0) j["banned_ips"] = util::trim(t.substr(c2 + 1));
      }
      jails.push(j);
    }
  }
  data["jails"] = jails;
  return Response::ok(data);
}

Response fail2banAction(Request &req) {
  auto body = req.json();
  std::string jail = body.at("jail").str();
  std::string ip = util::trim(body.at("ip").str());
  std::string action = body.at("action").str();
  check(action == "ban" || action == "unban", "操作需为 ban 或 unban");
  check(!jail.empty() && jail.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == std::string::npos,
        "无效的 jail");
  check(!ip.empty() && ip.find_first_not_of("0123456789abcdefABCDEF:./") == std::string::npos, "无效的 IP");
  std::string sub = action == "unban" ? "unbanip" : "banip";
  auto r = run({"fail2ban-client", "set", jail, sub, ip}, {}, 15);
  check(r.code == 0, "fail2ban 执行失败：" + util::trim(r.out));
  invalidateSecurityOverviewCache();
  Json j = Json::object();
  j["output"] = util::trim(r.out);
  return Response::ok(j);
}

// ------------------------- post-quantum policy -------------------------

// SSH is not a browser-facing endpoint, so the post-quantum key exchange is the
// default and is put in place on the first start after the upgrade. The write
// goes through the same validate-and-rollback path as an explicit change, and a
// failure never blocks the panel from starting.
void applySshPolicyAtStartup() {
  std::lock_guard lock(sshPolicyMu);
  try {
    std::string why;
    auto value = pq::sshKexValue(pq::sshMode(), &why);
    if (value.empty()) return; // no post-quantum algorithm available: leave sshd alone
    if (getSetting(kVerifiedSshPolicy) == value && effectiveSshKex() == value) return;
    const std::string path = "/etc/ssh/sshd_config";
    std::string content;
    if (!util::readFileFull(path, content, 1 << 20)) return;
    auto previous = content;
    setSshOption(content, "KexAlgorithms", value);
    writeSshdConfig(content, previous, value);
    setSetting(kVerifiedSshPolicy, value);
    auditLogSystem("security.crypto", "ssh", "ok", "KexAlgorithms=" + value);
  } catch (const std::exception &e) {
    auditLogSystem("security.crypto", "ssh", "failed", e.what());
  }
}

Json cryptoState() {
  Json j = Json::object();
  j["openssl_version"] = pq::opensslVersion();
  Json caps = Json::object();
  caps["tls_hybrid_group"] = pq::opensslHybridGroup();
  caps["ml_dsa"] = pq::opensslMlDsa();
  std::string why;
  auto pqKex = pq::sshKexValue(pq::Mode::PqOnly, &why);
  caps["ssh_pq_kex"] = !pqKex.empty();
  caps["ssh_pq_kex_reason"] = pqKex.empty() ? why : std::string();
  j["capabilities"] = caps;
  auto ws = sites::detectWebServer();
  Json web = Json::object();
  web["installed"] = ws.installed;
  web["pq_groups"] = ws.installed && sites::detectWebCaps(ws).pqGroups;
  j["web_server"] = web;
  j["web"] = pq::modeName(pq::webMode());
  j["ssh"] = pq::modeName(pq::sshMode());
  j["store"] = pq::modeName(pq::storeMode());
  Json defaults = Json::object();
  defaults["web"] = "hybrid";
  defaults["ssh"] = "pq";
  defaults["store"] = "pq";
  j["defaults"] = defaults;
  const auto requestedKex = pq::sshKexValue(pq::sshMode());
  j["ssh_kex"] = requestedKex;
  const auto effective = effectiveSshKex();
  j["ssh_effective_kex"] = effective;
  j["ssh_policy_applied"] = !effective.empty() && effective == requestedKex &&
                            getSetting(kVerifiedSshPolicy) == effective &&
                            (run({"systemctl", "is-active", "--quiet", "ssh.service"}, {}, 5).code == 0 ||
                             run({"systemctl", "is-active", "--quiet", "sshd.service"}, {}, 5).code == 0);
  const std::string listener = pq::panelListenerMode();
  j["panel_listener_effective"] = listener;
  j["panel_listener_policy_applied"] = listener == pq::modeName(pq::webMode());
  return j;
}

Response cryptoGet(Request &req) {
  std::lock_guard lock(sshPolicyMu);
  (void)req;
  return Response::ok(cryptoState());
}

Response cryptoSet(Request &req) {
  std::lock_guard lock(sshPolicyMu);
  check(auth::isAdmin(req), "仅管理员可修改加密策略", 403);
  auto body = req.json();
  auto web = pq::webMode();
  auto ssh = pq::sshMode();
  auto store = pq::storeMode();
  bool wantWeb = body.contains("web"), wantSsh = body.contains("ssh"), wantStore = body.contains("store");
  if (wantWeb) check(pq::parseMode(body.at("web").str(), web), "web 加密模式无效");
  if (wantSsh) check(pq::parseMode(body.at("ssh").str(), ssh), "ssh 加密模式无效");
  if (wantStore) {
    pq::Mode m = pq::Mode::PqOnly;
    check(pq::parseMode(body.at("store").str(), m), "应用商店加密模式无效");
    store = m == pq::Mode::Legacy ? pq::Mode::Legacy : pq::Mode::PqOnly;
  }
  // PQ-only -> hybrid also enables classical-only connections.
  bool downgrade = (wantWeb && pq::isDowngrade(pq::webMode(), web)) ||
                   (wantSsh && pq::isDowngrade(pq::sshMode(), ssh)) ||
                   (wantStore && pq::isDowngrade(pq::storeMode(), store));
  if (downgrade) {
    std::string err;
    std::string password = body.contains("password") ? body.at("password").str() : std::string();
    check(!password.empty(), "降级加密策略需要验证面板密码", 403);
    check(pq::verifyPanelPassword(req.user, password, req.remote_ip, err), err, 403);
  }

  // Reject unsupported strict policy before persisting or rebinding.
  if (wantWeb && web == pq::Mode::PqOnly) {
    check(pq::opensslHybridGroup(), "Linked OpenSSL cannot enforce PQ-only TLS");
    auto ws = sites::detectWebServer();
    check(!ws.installed || sites::detectWebCaps(ws).pqGroups,
          "Installed web server cannot enforce PQ-only TLS");
  }
  Json applied = Json::object();
  bool webPartial = false;

  if (wantWeb && web != pq::webMode()) {
    pq::setWebMode(web);
    requestRebind(); // the panel listener rebuilds its TLS context with the new groups
    int rendered = 0;
    Json failures = Json::array();
    auto ws = sites::detectWebServer();
    if (ws.installed) {
      for (const auto &s : sites::listSites()) {
        if (!s.enabled || s.customConfig) continue; // custom configurations stay operator owned
        try {
          sites::applySite(s, ws, true);
          ++rendered;
        } catch (const std::exception &e) {
          failures.push(s.name + "：" + e.what());
        }
      }
    }
    applied["web_sites_rendered"] = rendered;
    applied["web_site_failures"] = failures;
    webPartial = !failures.arr().empty();
    applied["panel_listener_pending"] = std::string(pq::panelListenerMode()) != pq::modeName(web);
  }

  if (wantSsh) {
    std::string why;
    auto value = pq::sshKexValue(ssh, &why);
    check(!value.empty(), why.empty() ? "当前 OpenSSH 不支持后量子密钥交换" : why);
    if (ssh != pq::sshMode() || getSetting(kVerifiedSshPolicy) != value || effectiveSshKex() != value) {
      const std::string path = "/etc/ssh/sshd_config";
      std::string content;
      check(util::readFileFull(path, content, 1 << 20), "无法读取 SSH 配置");
      auto previous = content;
      setSshOption(content, "KexAlgorithms", value);
      auto r = writeSshdConfig(content, previous, value);
      pq::setSshMode(ssh);
      setSetting(kVerifiedSshPolicy, value);
      applied["ssh_kex"] = value;
      applied["ssh_reloaded"] = r.code == 0;
    }
  }

  if (wantStore && store != pq::storeMode()) {
    pq::setStoreMode(store);
    // Cached catalogs were verified under the old policy and must be re-checked.
    invalidateSoftwareCache();
    applied["store"] = pq::modeName(store);
  }

  auditLog("security.crypto", "policy", webPartial ? "partial" : "ok",
           std::string("web=") + pq::modeName(pq::webMode()) + " ssh=" + pq::modeName(pq::sshMode()) +
               " store=" + pq::modeName(pq::storeMode()),
           &req);
  auto data = cryptoState();
  data["applied"] = applied;
  return Response::ok(data);
}

} // namespace

void registerSecurityRoutes() {
  auto &r = router();
  r.add("GET", "/api/security/overview", securityOverview);
  r.add("GET", "/api/security/firewall", fwGet);
  r.add("POST", "/api/security/firewall/rule", fwRuleAdd);
  r.add("POST", "/api/security/firewall/delete", fwRuleDelete);
  r.add("POST", "/api/security/firewall/toggle", fwToggle);
  r.add("POST", "/api/security/firewall/default", fwDefault);
  r.add("GET", "/api/security/ssh", sshGet);
  r.add("POST", "/api/security/ssh", sshSet);
  r.add("GET", "/api/security/ssh-logins", sshLogins);
  r.add("POST", "/api/security/scan", securityScan);
  r.add("GET", "/api/security/fail2ban", fail2banGet);
  r.add("POST", "/api/security/fail2ban/action", fail2banAction);
  r.add("GET", "/api/security/crypto", cryptoGet);
  r.add("POST", "/api/security/crypto", cryptoSet);
  applySshPolicyAtStartup();
}

} // namespace panel