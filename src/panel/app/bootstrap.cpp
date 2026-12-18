#include "bootstrap.hpp"
#include "api.hpp"
#include "auth.hpp"
#include "crypto.hpp"
#include "selfcert.hpp"
#include "store.hpp"
#include "util.hpp"
#include <filesystem>
#include <iostream>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace panel {

std::string defaultRoot() { return geteuid() == 0 ? "/var/lib/wushang/panel" : "./wushang-panel-data"; }

std::string masterKeyPathFor(const std::string &root) {
  // A root install keeps the key outside the data directory so an ordinary data
  // backup can never be used to decrypt stored credentials.
  if (geteuid() == 0 && root == defaultRoot()) return "/etc/wushang/master.key";
  return root + "/master.key";
}

bool openPanelStorage(const std::string &root, std::string &err) {
  setPanelRoot(root);
  for (auto &d : {root, dataDir(), logsDir(), certsDir(), trashDir(), backupDir(), composeDir()})
    if (!util::mkdirp(d)) {
      err = "无法创建目录 " + d;
      return false;
    }
  crypto::setMasterKeyPath(masterKeyPathFor(root));
  if (!crypto::ensureMasterKey(err)) return false;
  if (!db().open(dataDir() + "/panel.db", err)) return false;
  db().exec("PRAGMA journal_mode=WAL;");
  try {
    initSchema();
  } catch (const std::exception &e) {
    err = std::string("初始化数据库失败：") + e.what();
    return false;
  }
  return true;
}

std::string panelCertFile() {
  std::string f = getSetting("panel_cert_file");
  if (!f.empty() && util::exists(f)) return f;
  return dataDir() + "/panel-cert.pem";
}

std::string panelKeyFile() {
  std::string f = getSetting("panel_key_file");
  if (!f.empty() && util::exists(f)) return f;
  return dataDir() + "/panel-key.pem";
}

bool ensurePanelTls(std::string &err) {
  if (getSetting("panel_https", "1") == "0") return true;
  std::string cert = panelCertFile(), key = panelKeyFile();
  auto usable = [&](const std::string &c, const std::string &k) {
    std::error_code ec;
    return fs::exists(c, ec) && fs::exists(k, ec) && fs::file_size(c, ec) > 0 && fs::file_size(k, ec) > 0;
  };
  if (usable(cert, key)) return true;
  if (!selfcert::generate(cert, key, selfcert::localSans(), 3650, err)) return false;
  return true;
}

std::string panelUrl(const std::string &bind, int port, bool https) {
  std::string host = bind.empty() || bind == "0.0.0.0" || bind == "::" ? std::string("<服务器IP>") : bind;
  if (host.find(':') != std::string::npos) host = "[" + host + "]";
  std::string base = std::string(https ? "https" : "http") + "://" + host + ":" + std::to_string(port);
  std::string prefix = auth::entryPrefix();
  return prefix.empty() ? base + "/" : base + prefix + "/";
}

PanelInfo preparePanel(const std::string &bindOverride, int portOverride) {
  PanelInfo info;
  info.root = panelRoot();
  info.username = "admin";
  info.initialPassword = auth::ensureAdmin();
  if (getSetting("installed_at").empty()) setSetting("installed_at", std::to_string(util::nowSec()));
  info.entry = auth::ensureEntry();
  info.https = getSetting("panel_https", "1") != "0";
  int port = 8888;
  try {
    port = std::stoi(getSetting("panel_port", "8888"));
  } catch (...) {
  }
  if (portOverride > 0) port = portOverride;
  std::string bind = bindOverride.empty() ? getSetting("panel_bind", "0.0.0.0") : bindOverride;
  info.url = panelUrl(bind, port, info.https);
  return info;
}

void printPanelInfo(const PanelInfo &info) {
  std::cout << "Wushang 服务器面板\n";
  std::cout << "  数据目录：" << info.root << "\n";
  std::cout << "  访问地址：" << info.url << "\n";
  std::cout << "  用户名：" << info.username << "\n";
  if (!info.initialPassword.empty())
    std::cout << "  初始密码：" << info.initialPassword << "\n"
              << "  请立即登录并修改密码，该密码不会再次显示。\n";
  std::cout << std::flush;
}

} // namespace panel
