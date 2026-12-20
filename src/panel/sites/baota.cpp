#include "sites/baota.hpp"
#include "sites/settings.hpp"
#include "webserver/manager.hpp"
#include <algorithm>
#include <filesystem>
#include <memory>
#include <mutex>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace panel::sites {
namespace {

bool regularFile(const std::string &path) {
  struct stat st {};
  return ::lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

// Only expose the upstream origin. Credentials, paths and query parameters
// in proxy_pass can contain secrets.
std::string proxyOrigin(const std::string &url) {
  if (!util::startsWith(url, "http://") && !util::startsWith(url, "https://")) return {};
  auto start = url.find("://") + 3;
  auto authority = url.substr(start, url.find_first_of("/?#", start) - start);
  auto at = authority.rfind('@');
  if (at != std::string::npos) authority.erase(0, at + 1);
  return authority.empty() ? "" : url.substr(0, start) + authority;
}

void readVhost(Site &site, const std::string &config) {
  std::istringstream lines(config);
  std::string line;
  while (std::getline(lines, line)) {
    auto comment = line.find('#');
    if (comment != std::string::npos) line.resize(comment);
    std::istringstream directive(line);
    std::string key, value;
    if (!(directive >> key >> value)) continue;
    if (value.back() == ';') value.pop_back();
    if (value.size() >= 2 && (value.front() == '"' || value.front() == '\'') && value.front() == value.back())
      value = value.substr(1, value.size() - 2);
    if (key == "ssl_certificate" && !value.empty()) site.ssl = 1;
    if (key == "proxy_pass" && site.proxyTarget.empty()) {
      site.type = "proxy";
      site.proxyTarget = proxyOrigin(value);
    }
    if (key == "include" && util::startsWith(value, "enable-php-") && value != "enable-php-00.conf" &&
        site.type == "static")
      site.type = "php";
  }
}

} // namespace

std::vector<Site> baotaSites(const std::set<std::string> &managedNames, const std::string &panelDir) {
  // Use the panel's inventory so default servers, monitoring snippets and
  // orphaned vhosts cannot show up as user sites. Do not change journal mode.
  auto path = panelDir + "/data/default.db";
  if (!regularFile(path)) return {};
  sqlite3 *handle = nullptr;
  int rc = sqlite3_open_v2(path.c_str(), &handle, SQLITE_OPEN_READONLY, nullptr);
  std::unique_ptr<sqlite3, decltype(&sqlite3_close)> conn(handle, sqlite3_close);
  if (rc != SQLITE_OK) return {};
  sqlite3_busy_timeout(handle, 100);
  constexpr auto sql =
      "SELECT s.id,s.name,s.path,s.status,s.project_type,d.name,d.port FROM sites s "
      "LEFT JOIN domain d ON d.pid=s.id WHERE s.id>0 ORDER BY s.id DESC,d.name=s.name DESC,d.rowid";
  sqlite3_stmt *stmt = nullptr;
  if (sqlite3_prepare_v2(handle, sql, -1, &stmt, nullptr) != SQLITE_OK) return {};
  std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> query(stmt, sqlite3_finalize);
  auto column = [&](int i) {
    auto p = sqlite3_column_text(stmt, i);
    return p ? std::string(reinterpret_cast<const char *>(p)) : std::string();
  };
  std::vector<Site> result;
  std::set<std::string> domains;
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    auto name = column(1);
    if (name.empty() || name.find('/') != std::string::npos || managedNames.count(util::lower(name))) continue;
    // Reserve negative ids for display. All managed routes still use loadSite()
    // against the local database exclusively.
    auto id = -sqlite3_column_int64(stmt, 0);
    if (result.empty() || result.back().id != id) {
      auto &s = result.emplace_back();
      s.id = id;
      s.name = name;
      s.root = column(2);
      s.enabled = column(3) == "1";
      s.type = util::lower(column(4)) == "proxy" ? "proxy" : "static";
      domains.clear();
    }
    auto host = column(5);
    auto port = sqlite3_column_int(stmt, 6);
    if (port != 80 && util::validPort(port)) host += ":" + std::to_string(port);
    try {
      auto domain = normalizeDomain(host);
      if (domains.insert(domain).second) result.back().domains.push(domain);
    } catch (const std::exception &) {
      // Ignore malformed bindings without losing the rest of the inventory.
    }
  }
  if (rc != SQLITE_DONE) return {};
  return result;
}

Json baotaSiteJson(Site site, const std::string &panelDir) {
  auto path = panelDir + "/vhost/nginx/" + site.name + ".conf";
  std::string config;
  bool found = regularFile(path) && util::readFile(path, config, 1 << 20);
  if (found) readVhost(site, config);
  Json j = siteJson(site);
  j["source"] = "baota";
  j["config_exists"] = found;
  j["access_log"] = "";
  j["error_log"] = "";
  return j;
}

namespace {
namespace fs = std::filesystem;

std::string readComplete(const std::string &path) {
  std::string content;
  struct stat st {};
  check(::lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode) && st.st_size <= (2 << 20) &&
            util::readFile(path, content, 2 << 20) && content.size() == size_t(st.st_size),
        "无法完整读取文件：" + path);
  return content;
}

void save(const std::string &path, const std::string &content, int mode = 0600) {
  check(util::writeFileAtomic(path, content, mode), "写入失败：" + path);
}

// Keep a per-site recovery script, never a copy of unrelated panel credentials.
std::string backupRows(const std::string &table, const std::string &key, const std::string &id) {
  std::string columns, values;
  for (auto &c : db().query("PRAGMA external_db.table_info(" + table + ")")) {
    auto name = c.get("name");
    check(name.find('"') == std::string::npos, "宝塔表结构不兼容");
    std::string field = "\"" + name + "\"";
    if (!columns.empty()) {
      columns += ",";
      values += "||','||";
    }
    columns += field;
    values += "quote(" + field + ")";
  }
  std::string sql;
  for (auto &r : db().query("SELECT " + values + " AS vals FROM external_db." + table + " WHERE " + key + "=?", {id}))
    sql += "INSERT INTO " + table + "(" + columns + ") VALUES(" + r.get("vals") + ");\n";
  return sql;
}

// Snapshot site-specific includes in the custom vhost. Shared runtime modules
// (e.g. PHP-FPM and global WAF dictionaries) stay in the existing web server.
std::string migrateConfig(Site &site, const std::string &source, const std::string &base) {
  const auto nginx = base + "/vhost/nginx/";
  const auto extensions = nginx + "extension/" + site.name;
  const auto cert = base + "/vhost/cert/" + site.name + "/";
  std::istringstream lines(source);
  std::string line, out;
  bool hasCert = false, hasKey = false;
  auto append = [&](const std::string &file) {
    auto text = readComplete(file);
    check(text.find("PRIVATE KEY-----") == std::string::npos, "站点片段包含内联私钥");
    out += "# " + fs::path(file).filename().string() + "\n" + text + "\n";
    check(out.size() <= (2 << 20), "站点配置过大");
  };
  while (std::getline(lines, line)) {
    auto code = util::trim(line.substr(0, line.find('#')));
    std::istringstream tokens(code);
    std::string key, path, rest;
    tokens >> key >> path;
    if (!path.empty() && path.back() == ';') path.pop_back();
    if (key == "ssl_certificate" || key == "ssl_certificate_key") {
      bool priv = key == "ssl_certificate_key";
      check(path == cert + (priv ? "privkey.pem" : "fullchain.pem") && !(tokens >> rest),
            "证书路径不是宝塔标准路径，请先核对证书");
      (priv ? hasKey : hasCert) = true;
      line.replace(line.find(path), path.size(), priv ? keyPath(site.name) : certPath(site.name));
    } else if (key == "include" && util::startsWith(path, base + "/vhost/")) {
      check(!(tokens >> rest), "不支持同一行的多个 include 指令");
      if (path == extensions + "/*.conf") {
        std::vector<std::string> files;
        if (fs::is_directory(extensions)) {
          for (auto &file : fs::directory_iterator(extensions))
            if (file.path().extension() == ".conf" && file.path().filename().string().front() != '.')
              files.push_back(file.path().string());
        }
        std::sort(files.begin(), files.end());
        for (auto &file : files) append(file);
      } else {
        check(path == nginx + "well-known/" + site.name + ".conf" ||
                  path == base + "/vhost/rewrite/" + site.name + ".conf" ||
                  (fs::path(path).parent_path() == nginx + "snippets" && fs::path(path).extension() == ".inc"),
              "存在不支持的宝塔引用：" + path);
        append(path);
      }
      continue;
    }
    out += line + "\n";
  }
  check(hasCert == hasKey && out.size() <= (2 << 20) && out.find("PRIVATE KEY-----") == std::string::npos,
        "站点配置过大、证书不完整或包含内联私钥");
  readVhost(site, out);
  check(bool(site.ssl) == hasCert, "不支持片段中的独立证书");
  site.sslMode = hasCert ? "manual" : "";
  site.forceHttps = out.find("rewrite ^(/.*)$ https://$host$1 permanent;") != std::string::npos;
  return out;
}

std::string enableManagedSites(const WebServer &ws, const std::string &main, const std::string &base) {
  std::istringstream lines(main);
  std::string line;
  bool baota = false, managed = false;
  size_t offset = 0, after = 0;
  while (std::getline(lines, line)) {
    offset += line.size() + 1;
    std::istringstream tokens(line.substr(0, line.find('#')));
    std::string directive, path;
    if (!(tokens >> directive >> path) || directive != "include") continue;
    if (path == base + "/vhost/nginx/*.conf;") {
      baota = true;
      after = offset;
    }
    if (path == ws.sitesDir + "/*.conf;") managed = true;
  }
  check(baota, "当前 Web 服务器未加载宝塔站点目录");
  if (managed) return main;
  for (auto &file : fs::directory_iterator(ws.sitesDir))
    check(file.path().extension() != ".conf", "有未加载的面板站点，请先核对主配置");
  std::string snippet = "    include " + ws.sitesDir + "/*.conf;\n";
  if (ws.isOpenResty && main.find("lua_shared_dict wushang_waf ") == std::string::npos)
    snippet = "    lua_shared_dict wushang_waf 10m;\n" + snippet;
  return std::string(main).insert(std::min(after, main.size()), snippet);
}
} // namespace

Json takeOverBaota(int64_t id, const std::string &name, const WebServer &ws, const std::string &user,
                   const std::string &panelDir) {
  static std::mutex mutex;
  std::lock_guard guard(mutex);
  check(id < 0 && id != INT64_MIN && !name.empty() && util::sanitizeName(name, 240) == name, "无效的宝塔站点");
  auto master = webPid(ws);
  check(ws.installed && master > 0, "请先启动管理宝塔站点的 Web 服务器");
  auto rows = baotaSites({}, panelDir);
  auto it = std::find_if(rows.begin(), rows.end(), [&](const Site &s) { return s.id == id && s.name == name; });
  check(it != rows.end(), "宝塔站点已变更，请刷新后重试", 409);
  Site site = *it;
  check(site.enabled, "请先在宝塔中启用站点，以便迁移原始配置");
  check(site.domains.size() > 0, "没有可迁移的域名");
  const auto sid = std::to_string(-id);
  const auto src = panelDir + "/vhost/nginx/" + name + ".conf";
  const auto dst = siteFile(ws, name);
  const auto certDir = certsDir() + "/" + name;
  const auto original = readComplete(src);
  check(!original.empty() && original.find("server_name") != std::string::npos, "宝塔站点配置为空或无效");
  site.customConfig = 1;
  site.customConf = migrateConfig(site, original, panelDir);
  site.created = util::nowSec();
  site.settings = defaultSettings();
  site.remark = "从宝塔接管";
  check(util::mkdirp(ws.sitesDir), "无法创建站点配置目录");
  auto main = readComplete(ws.confPath);
  auto next = enableManagedSites(ws, main, panelDir);
  struct stat st {};
  check(::stat(ws.confPath.c_str(), &st) == 0, "无法读取主配置权限");
  int mode = st.st_mode & 0777;
  auto backup = backupDir() + "/baota-" + name.substr(0, 180) + "-" + util::randomHex(6);
  bool moved = false, written = false, changed = false, certCreated = false, reloading = false;
  try {
    db().attachedTransaction(panelDir + "/data/default.db", [&] {
      check(db().query("SELECT 1 FROM sites WHERE name=? COLLATE NOCASE", {name}).empty() &&
                !fs::exists(fs::symlink_status(dst)) && !fs::exists(fs::symlink_status(certDir)),
            "面板已存在同名站点、配置或证书", 409);
      check(db().query("SELECT 1 FROM external_db.sites WHERE id=? AND name=? AND path=? AND status=1",
                       {sid, name, site.root}).size() == 1, "宝塔站点已变更，请刷新", 409);
      check(db().query("SELECT 1 FROM external_db.sqlite_master WHERE type='trigger' AND tbl_name IN ('sites','domain')").empty(),
            "宝塔库存在自定义触发器，已取消接管");
      for (auto &col : db().query("PRAGMA external_db.table_info(sites)")) {
        if (col.get("name") == "parent_id")
          check(db().query("SELECT 1 FROM external_db.sites WHERE parent_id=? OR (id=? AND coalesce(parent_id,0)>0)",
                           {sid, sid}).empty(), "站点存在父子项目关联，请先在宝塔中处理");
      }
      auto bindings = db().query("SELECT name,port FROM external_db.domain WHERE pid=?", {sid});
      check(bindings.size() == site.domains.size(), "域名存在重复或无效项，请先在宝塔核对");
      std::set<std::string> expected;
      for (auto &d : site.domains.arr()) expected.insert(d.str());
      for (auto &d : bindings) {
        auto port = d.getInt("port");
        auto host = util::lower(d.get("name"));
        check(expected.erase(host + (port == 80 || port == 0 ? "" : ":" + std::to_string(port))) == 1,
              "宝塔域名已变更，请刷新");
        check(db().query("SELECT 1 FROM site_domains WHERE host=? COLLATE NOCASE", {host}).empty(),
              "域名已由面板管理：" + host, 409);
      }
      check(::mkdir(backup.c_str(), 0700) == 0, "无法创建接管备份目录");
      save(backup + "/nginx.conf", main);
      save(backup + "/site.conf", original);
      save(backup + "/restore.sql", "BEGIN;\n" + backupRows("sites", "id", sid) +
                                       backupRows("domain", "pid", sid) + "COMMIT;\n");
      if (site.ssl) {
        auto from = panelDir + "/vhost/cert/" + name + "/";
        check(::mkdir(certDir.c_str(), 0700) == 0, "无法创建证书目录");
        certCreated = true;
        save(certPath(name), readComplete(from + "fullchain.pem"), 0644);
        save(keyPath(name), readComplete(from + "privkey.pem"));
      }
      insertSite(site);
      recordSiteVersion(site, site.customConf, "takeover", user);
      db().insert("DELETE FROM external_db.domain WHERE pid=?", {sid});
      db().insert("DELETE FROM external_db.sites WHERE id=? AND name=?", {sid, name});
      check(db().changes() == 1, "宝塔站点记录已变化");
      check(readComplete(src) == original && readComplete(ws.confPath) == main, "配置已被其他操作修改，请重试");
      if (main != next) {
        save(ws.confPath, next, mode);
        changed = true;
      }
      save(dst, site.customConf);
      written = true;
      check(::unlink(src.c_str()) == 0, "无法移除宝塔站点配置");
      moved = true;
      std::string out;
      if (!testWebOk(ws, out)) fail("接管后配置测试失败：" + out);
      for (auto &binding : bindings) {
        const auto host = binding.get("name");
        check(out.find("conflicting server name \"" + host + "\"") == std::string::npos,
              "Nginx 存在重复域名：" + host);
      }
      check(webPid(ws) == master, "Web 服务器进程已变更，请刷新后重试");
      reloading = true;
      reloadWeb(ws, false);
      check(webPid(ws) == master, "重载后未检测到原 Web 服务器进程");
    });
  } catch (...) {
    bool restored = true;
    if (moved) restored &= util::writeFileAtomic(src, original, 0600);
    if (written) restored &= ::unlink(dst.c_str()) == 0;
    if (changed) restored &= util::writeFileAtomic(ws.confPath, main, mode);
    if (certCreated) {
      ::unlink(certPath(name).c_str());
      ::unlink(keyPath(name).c_str());
      restored &= ::rmdir(certDir.c_str()) == 0;
    }
    if (reloading && restored && webPid(ws) == master) {
      try { reloadWeb(ws, false); } catch (...) { restored = false; }
    }
    check(restored, "接管失败，自动还原不完整，请检查备份：" + backup, 500);
    throw;
  }
  webserver::recordHistory("site", name, site.customConf, "takeover");
  Json result = siteJson(site);
  result["backup"] = backup;
  return result;
}

} // namespace panel::sites
