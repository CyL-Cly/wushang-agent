#include "bootstrap.hpp"
#include "cli.hpp"
#include "api.hpp"
#include "audit.hpp"
#include "auth.hpp"
#include "crypto.hpp"
#include "migrations.hpp"
#include "store.hpp"
#include "util.hpp"
#include <filesystem>
#include <curl/curl.h>
#include <arpa/inet.h>
#include <iostream>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace panel {

namespace {

bool readLine(const char *prompt, std::string &out) {
  std::cout << prompt << std::flush;
  if (!std::getline(std::cin, out)) return false;
  out = util::trim(out);
  return true;
}

size_t readHealth(char *data, size_t size, size_t count, void *arg) {
  auto &response = *static_cast<std::string *>(arg);
  if (size * count > 65536 - response.size()) return 0;
  response.append(data, size * count);
  return size * count;
}

// Only connect directly to the configured local listener. Never pass the
// secret entry to an external curl process, a proxy or a redirect target.
int cmdHealth() {
  const auto entry = auth::entry();
  if (!auth::isValidEntry(entry)) return 1;
  std::string host = effectivePanelBind();
  if (host.empty() || host == "0.0.0.0" || host == "::" ||
      (getSetting("panel_https", "1") == "0" && host != "::1")) host = "127.0.0.1";
  in6_addr ip6{};
  in_addr ip4{};
  if (inet_pton(AF_INET6, host.c_str(), &ip6) == 1) host = "[" + host + "]";
  else if (inet_pton(AF_INET, host.c_str(), &ip4) != 1) return 1;
  const int portNum = configuredPanelPort();
  if (portNum <= 0) return 1;
  const std::string port = std::to_string(portNum);
  const bool https = getSetting("panel_https", "1") != "0";
  const auto url = (https ? "https://" : "http://") + host + ":" + port + "/" + entry + "/api/auth/status";
  CURL *c = curl_easy_init();
  if (!c) return 1;
  std::string response;
  auto domain = getSetting("panel_domain");
  struct curl_slist *headers = nullptr;
  if (!domain.empty() && domain.find_first_of("\r\n") == std::string::npos)
    headers = curl_slist_append(nullptr, ("Host: " + domain).c_str());
  curl_easy_setopt(c, CURLOPT_HTTPHEADER, headers);
  curl_easy_setopt(c, CURLOPT_URL, url.c_str());
  curl_easy_setopt(c, CURLOPT_PROXY, "");
  curl_easy_setopt(c, CURLOPT_TIMEOUT, 3L);
  curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 0L);
  curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0L);
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, readHealth);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &response);
  auto rc = curl_easy_perform(c);
  long status = 0;
  curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
  curl_easy_cleanup(c);
  curl_slist_free_all(headers);
  if (rc != CURLE_OK || status != 200) return 1;
  auto j = Json::parseOr(response, Json::object());
  return j.at("ok").asBool() && j.at("data").contains("logged_in") ? 0 : 1;
}

int cmdInfo(const std::string &root) {
  const bool https = getSetting("panel_https", "1") != "0";
  (void)root;
  const int port = configuredPanelPort();
  const std::string bind = effectivePanelBind();
  if (port > 0) std::cout << "面板地址：" << panelUrl(bind, port, https) << "\n";
  else std::cout << "面板地址：未配置端口\n";
  if (bind.empty() || bind == "0.0.0.0" || bind == "::") {
    const std::string ip = publicIp(false); // already resolved by panelUrl above
    if (ip.empty())
      std::cout << "提示：未能探测公网 IP，请将 <服务器IP> 替换为服务器公网地址\n";
    else
      std::cout << "公网 IP：" << ip << "\n";
  }
  std::cout << "安全入口：" << auth::entry() << "\n";
  std::string primary = auth::primaryAdminUsername();
  if (!primary.empty()) std::cout << "用户名：" << primary << "\n";
  std::cout << "数据目录：" << panelRoot() << "\n";
  std::cout << "主密钥：" << crypto::masterKeyPath() << "\n";
  auto users = db().query("SELECT name,role FROM users ORDER BY id");
  std::cout << "账号：";
  for (size_t i = 0; i < users.size(); ++i) std::cout << (i ? ", " : "") << users[i].get("name") << "("
                                                      << users[i].get("role") << ")";
  std::cout << "\n";
  return 0;
}

int cmdResetPassword(const std::string &root) {
  (void)root;
  std::string target = auth::primaryAdminUsername();
  if (target.empty()) {
    std::cerr << "未找到可重置的管理员账号\n";
    return 1;
  }
  std::cout << "正在重置管理员账号：" << target << "\n";
  std::string pw, again;
  if (!readLine("请输入新密码：", pw) || !readLine("请再次输入新密码：", again)) {
    std::cerr << "读取密码失败\n";
    return 1;
  }
  if (pw != again) {
    std::cerr << "两次输入的密码不一致\n";
    return 1;
  }
  std::string reason;
  if (!auth::checkPasswordPolicy(pw, reason)) {
    std::cerr << reason << "\n";
    return 1;
  }
  db().insert("UPDATE users SET password=?,must_change=0,password_changed=? WHERE name=?",
              {crypto::hashPassword(pw), std::to_string(util::nowSec()), target});
  std::remove((dataDir() + "/initial-password.txt").c_str());
  auth::destroyAllSessions();
  auditLogSystem("user.password", target, "ok", "命令行重置密码");
  std::cout << target << " 密码已重置，所有会话已失效\n";
  return 0;
}

int cmdResetEntry(const std::string &root) {
  (void)root;
  std::string entry = auth::resetEntry();
  auth::destroyAllSessions();
  const int port = configuredPanelPort();
  std::cout << "新的安全入口：" << entry << "\n";
  if (port > 0)
    std::cout << "面板地址：" << panelUrl(effectivePanelBind(), port, getSetting("panel_https", "1") != "0")
              << "\n";
  std::cout << "旧地址已失效，所有会话已失效\n";
  return 0;
}

int cmdResetNetwork(const std::string &root) {
  (void)root;
  setSetting("panel_https", "1");
  setSetting("panel_bind", "0.0.0.0");
  setSetting("panel_ipv6", "1");
  const std::string bind = effectivePanelBind();
  const int port = ensurePanelPort(bind);
  for (const char *k : {"panel_domain", "panel_allowed_ips", "panel_trusted_proxies", "panel_ip_whitelist"})
    setSetting(k, "");
  auditLogSystem("panel.network.reset", "panel", "ok", "恢复默认网络访问配置");
  std::cout << "已恢复默认监听 " << bind << ":" << port
            << (bind == "::" ? "（双栈，IPv4 与 IPv6 均可访问）" : "") << "，并清除域名、授权 IP 与可信代理限制\n";
  std::cout << "如面板由 systemd 托管，请执行：systemctl restart wushang-agent\n";
  return 0;
}

int cmdDoctor(const std::string &root) {
  int failures = 0;
  auto check = [&](bool ok, const std::string &label, const std::string &detail = "") {
    std::cout << (ok ? "[通过] " : "[失败] ") << label;
    if (!detail.empty()) std::cout << "：" << detail;
    std::cout << "\n";
    if (!ok) ++failures;
  };

  std::cout << "== 系统 ==\n";
  auto os = util::execArgs({"uname", "-sr"}, 10);
  check(os.code == 0, "内核", util::trim(os.out));
  check(geteuid() == 0, "运行身份", geteuid() == 0 ? "root" : "非 root，部分功能不可用");

  std::cout << "== 存储 ==\n";
  std::error_code ec;
  check(fs::is_directory(panelRoot(), ec), "数据目录", panelRoot());
  std::string probe = dataDir() + "/.doctor-" + util::randomHex(4);
  std::string werr;
  bool writable = util::writeFileAtomic(probe, "x", 0600, &werr) && ::unlink(probe.c_str()) == 0;
  check(writable, "数据目录可写", werr);
  struct stat st{};
  if (::stat(crypto::masterKeyPath().c_str(), &st) == 0) {
    check((st.st_mode & 0077) == 0, "主密钥权限", crypto::masterKeyPath());
  } else {
    check(false, "主密钥文件", crypto::masterKeyPath());
  }
  check(crypto::masterKeyReady(), "主密钥可加载");
  try {
    auto rows = db().query("PRAGMA integrity_check");
    check(!rows.empty() && rows[0].get("integrity_check") == "ok", "数据库完整性");
    check(schemaVersion() >= 1, "数据库迁移版本", "v" + std::to_string(schemaVersion()));
  } catch (const std::exception &e) {
    check(false, "数据库", e.what());
  }

  std::cout << "== 面板 ==\n";
  check(auth::isValidEntry(auth::entry()), "安全入口", auth::entry());
  std::string terr;
  check(ensurePanelTls(terr), "HTTPS 证书", terr);
  const int port = configuredPanelPort();
  check(port > 0 && port < 65536, "监听端口", port > 0 ? std::to_string(port) : "未配置");
  if (port > 0 && port < 65536 && !util::exec("command -v ss", 5).out.empty()) {
    auto listeners = util::exec("ss -ltnp 2>/dev/null | grep ':" + std::to_string(port) + " '", 10);
    std::string who = util::trim(listeners.out);
    if (who.empty()) {
      check(true, "监听端口空闲", std::to_string(port));
    } else if (who.find("wushang-agent") != std::string::npos) {
      check(true, "监听端口已由本面板占用", std::to_string(port));
    } else {
      check(false, "监听端口被其他进程占用", who.substr(0, 160));
    }
  } else {
    std::cout << "[跳过] 端口占用检查（未安装 ss）\n";
  }

  std::cout << "== 依赖 ==\n";
  struct Dep {
    const char *bin;
    bool required;
  };
  const Dep deps[] = {{"openssl", true}, {"curl", true},   {"tar", true},      {"systemctl", false},
                      {"nginx", false},   {"docker", false}, {"redis-cli", false}, {"ss", false}};
  for (const auto &d : deps) {
    auto r = util::exec(std::string("command -v ") + d.bin, 5);
    bool present = r.code == 0 && !util::trim(r.out).empty();
    if (d.required) check(present, std::string("可执行文件 ") + d.bin);
    else std::cout << (present ? "[可选] " : "[缺失] ") << d.bin << "\n";
  }
  std::string acme = util::readSmall("/root/.acme.sh/acme.sh", 16);
  std::cout << (acme.empty() ? "[缺失] " : "[可选] ") << "acme.sh（证书自动化）\n";

  (void)root;
  std::cout << (failures == 0 ? "诊断通过\n" : "存在 " + std::to_string(failures) + " 项失败\n");
  return failures == 0 ? 0 : 1;
}

} // namespace

int runCli(const std::string &command, const std::string &rootOverride) {
  std::string root = rootOverride.empty() ? defaultRoot() : rootOverride;
  if ((command == "health" || command == "info") && !fs::is_regular_file(root + "/data/panel.db")) return 1;
  std::string err;
  if (!openPanelStorage(root, err)) {
    std::cerr << "无法打开面板数据：" << err << "\n";
    return 1;
  }
  // Lock-guarded: during an active update.sh this is a no-op, so rollback keeps
  // its snapshot; outside updates it clears leftovers from earlier runs.
  cleanupStaleUpgradeArchives();
  if (command == "health") return cmdHealth();
  if (command == "info") return cmdInfo(root);
  if (command == "reset-password") return cmdResetPassword(root);
  if (command == "reset-entry") return cmdResetEntry(root);
  if (command == "reset-network") return cmdResetNetwork(root);
  if (command == "doctor") return cmdDoctor(root);
  std::cerr << "未知命令：" << command << "\n";
  return 2;
}

} // namespace panel
