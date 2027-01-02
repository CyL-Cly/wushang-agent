#pragma once
// Site model: database row <-> Site struct, child tables (site_domains,
// proxy_rules, site_versions), validation of API input and JSON serialisation.
#include "api.hpp"
#include "sites/proxy.hpp"
#include "sites/web.hpp"
#include <mutex>
#include <vector>

namespace panel::sites {

// Hold across loading the model, publishing changes and reloading the web server.
std::mutex &siteEditLock();

inline bool validProxySslName(const std::string &host) {
  if (host.empty() || host.size() > 253 ||
      host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") !=
          std::string::npos ||
      host.find_first_not_of("0123456789.") == std::string::npos)
    return false;
  for (const auto &label : util::split(host, '.', true))
    if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-')
      return false;
  return true;
}

struct SiteDomain {
  std::string host;
  int port = 0; // 0 = web server default for the scheme
  bool primary = false;
};

struct Site {
  int64_t id = 0;
  std::string name, type, root, proxyTarget, sslMode, rewriteRules, remark, customConf;
  Json domains = Json::array();   // legacy ["host:port", ...] view kept in sync with site_domains
  Json proxyOpts = Json::object();
  Json rewrite = Json::array();   // legacy [{from,to}] view kept in sync with proxy_rules
  Json settings = Json::object(); // normalised site settings (sites/settings)
  int ssl = 0, forceHttps = 0, waf = 0, enabled = 1, customConfig = 0, defaultSite = 0;
  int64_t expiresAt = 0, created = 0;
  std::vector<ProxyRule> proxyRules;
};

std::string normalizeDomain(const std::string &in);
void splitDomain(const std::string &d, std::string &host, std::string &port);
// Normalises body["domains"] (array or newline/comma separated string).
Json parseDomains(const Json &body);
Json domainsJson(const std::vector<SiteDomain> &rows);

Site siteFromRow(const Db::Row &r);
std::vector<Site> listSites();
Site loadSite(const std::string &id);
Json siteJson(const Site &s);
// Applies the editable fields present in `body` onto `s` (validates values).
void fillFromBody(Site &s, const Json &body);
int64_t insertSite(Site &s);
void updateSite(const Site &s);
void deleteSite(int64_t siteId);
void syncSiteDomains(const Site &s);
Json siteSnapshot(const Site &s);

// Persists the configuration currently on disk as a file history entry and a
// site_versions snapshot.
void recordSiteVersion(const Site &s, const std::string &conf, const std::string &action,
                       const std::string &user);
void recordSiteHistory(const WebServer &ws, const Site &s, const std::string &note,
                       const std::string &user = "");
Json listSiteVersions(int64_t siteId);
bool readSiteVersion(int64_t siteId, int64_t vid, std::string &snapshot, Json *meta = nullptr);

// Migration v12 helper: fills site_domains / proxy_rules / site_versions from
// the legacy columns of sites. Idempotent; returns the number of sites scanned.
int backfillSiteModel();

} // namespace panel::sites
