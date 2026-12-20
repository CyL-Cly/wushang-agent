#include "sites/baota.hpp"
#include <memory>
#include <sstream>
#include <sys/stat.h>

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

} // namespace panel::sites
