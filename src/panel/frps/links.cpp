#include "frps/links.hpp"
#include "frps/client.hpp"
#include "store.hpp"
#include "util.hpp"
#include <stdexcept>

namespace panel::frps {
namespace {

FrpsLink fromRow(const Db::Row &row) {
  FrpsLink link;
  link.id = row.getInt("id");
  link.proxyName = row.get("proxy_name");
  link.proxyType = row.get("proxy_type");
  link.siteId = row.getInt("site_id");
  link.targetUrl = row.get("target_url");
  link.remotePort = static_cast<int>(row.getInt("remote_port"));
  link.domainHint = row.get("domain_hint");
  link.remark = row.get("remark");
  link.createdAt = row.getInt("created_at");
  link.updatedAt = row.getInt("updated_at");
  return link;
}

std::vector<FrpsLink> selectLinks(const std::string &where, const std::vector<std::string> &params) {
  std::vector<FrpsLink> result;
  for (const auto &row : db().query("SELECT * FROM frps_links" + where + " ORDER BY id", params))
    result.push_back(fromRow(row));
  return result;
}

int eraseLinks(const std::string &sql, const std::string &value) {
  return db().transaction([&] {
    db().query(sql, {value});
    return db().changes();
  });
}

} // namespace

void ensureLinksSchema() {
  db().exec("CREATE TABLE IF NOT EXISTS frps_links ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "proxy_name TEXT NOT NULL, proxy_type TEXT NOT NULL, site_id INTEGER NOT NULL,"
            "target_url TEXT NOT NULL, remote_port INTEGER NOT NULL DEFAULT 0,"
            "domain_hint TEXT NOT NULL DEFAULT '', remark TEXT NOT NULL DEFAULT '',"
            "created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,"
            "UNIQUE(proxy_name, site_id))");
  db().exec("CREATE INDEX IF NOT EXISTS idx_frps_links_proxy ON frps_links(proxy_name)");
  db().exec("CREATE INDEX IF NOT EXISTS idx_frps_links_site ON frps_links(site_id)");
}

std::string suggestProxyTarget(const std::string &proxyType, int remotePort, const FrpsConfig &cfg,
                               const std::string &scheme) {
  int port;
  std::string protocol = "http";
  if (proxyType == "tcp") {
    if (!scheme.empty() && scheme != "http" && scheme != "https")
      return "";
    if (!scheme.empty())
      protocol = scheme;
    port = remotePort;
  } else if (proxyType == "http") {
    port = cfg.vhostHTTPPort;
  } else if (proxyType == "https") {
    port = cfg.vhostHTTPSPort;
    protocol = "https";
  } else {
    return "";
  }
  if (!util::validPort(port))
    return "";
  return protocol + "://127.0.0.1:" + std::to_string(port);
}

std::string suggestProxyDomain(const Json &proxyRow, const FrpsConfig &cfg) {
  const auto &domains = proxyRow.at("custom_domains").arr();
  if (!domains.empty() && !domains.front().asString().empty())
    return domains.front().str();
  const auto &sub = proxyRow.at("subdomain").asString();
  if (sub.empty() || cfg.subDomainHost.empty())
    return "";
  return sub + "." + cfg.subDomainHost;
}

bool validTargetUrl(const std::string &url) { return detail::validHttpUrl(url); }

std::string sanitizeDisplayTarget(const std::string &url) {
  auto display = url.substr(0, url.find_first_of("?#"));
  const auto scheme = display.find("://");
  const auto start = scheme == std::string::npos ? 0 : scheme + 3;
  const auto end = display.find('/', start);
  const auto at = display.rfind('@', end);
  if (at != std::string::npos && at >= start)
    display.erase(start, at + 1 - start);
  return display;
}

Json linkToJson(const FrpsLink &l) {
  Json out = Json::object();
  out["id"] = l.id;
  out["proxy_name"] = l.proxyName;
  out["proxy_type"] = l.proxyType;
  out["site_id"] = l.siteId;
  out["target_url"] = sanitizeDisplayTarget(l.targetUrl);
  out["remote_port"] = l.remotePort;
  out["domain_hint"] = l.domainHint;
  out["remark"] = l.remark;
  out["created_at"] = l.createdAt;
  out["updated_at"] = l.updatedAt;
  return out;
}

std::vector<FrpsLink> listLinks() { return selectLinks("", {}); }

std::vector<FrpsLink> listLinksForProxy(const std::string &proxyName) {
  return selectLinks(" WHERE proxy_name = ?", {proxyName});
}

std::vector<FrpsLink> listLinksForSite(int64_t siteId) {
  return selectLinks(" WHERE site_id = ?", {std::to_string(siteId)});
}

FrpsLink upsertLink(const FrpsLink &in) {
  if (in.siteId <= 0 || !validProxyType(in.proxyType) || !validProxyName(in.proxyName) ||
      !validTargetUrl(in.targetUrl) || !util::validPort(in.remotePort, true))
    throw std::invalid_argument("Invalid frps site link");
  return db().transaction([&] {
    const auto now = std::to_string(util::nowSec());
    const auto site = std::to_string(in.siteId);
    db().query(
        "INSERT INTO frps_links (proxy_name,proxy_type,site_id,target_url,remote_port,domain_hint,remark,"
        "created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(proxy_name,site_id) DO UPDATE SET proxy_type=excluded.proxy_type,"
        "target_url=excluded.target_url,remote_port=excluded.remote_port,domain_hint=excluded.domain_hint,"
        "remark=excluded.remark,updated_at=excluded.updated_at",
        {in.proxyName, in.proxyType, site, in.targetUrl, std::to_string(in.remotePort), in.domainHint,
         in.remark, now, now});
    auto rows = db().query("SELECT * FROM frps_links WHERE proxy_name=? AND site_id=?", {in.proxyName, site});
    if (rows.empty())
      throw std::runtime_error("frps site link was not saved");
    return fromRow(rows.front());
  });
}

bool deleteLink(int64_t id) {
  return eraseLinks("DELETE FROM frps_links WHERE id=?", std::to_string(id)) > 0;
}

int deleteLinksForSite(int64_t siteId) {
  return eraseLinks("DELETE FROM frps_links WHERE site_id=?", std::to_string(siteId));
}

int deleteLinksForProxy(const std::string &proxyName) {
  return eraseLinks("DELETE FROM frps_links WHERE proxy_name=?", proxyName);
}

} // namespace panel::frps
