#include "sites/model.hpp"
#include "sites/settings.hpp"
#include "webserver/manager.hpp"
#include <set>

namespace panel::sites {

std::string normalizeDomain(const std::string &in) {
  std::string d = util::lower(util::trim(in));
  if (d.find("://") != std::string::npos) fail("域名格式无效：" + in);
  std::string host = d;
  std::string port;
  auto colon = d.rfind(':');
  if (colon != std::string::npos && d.find(':') == colon) {
    host = d.substr(0, colon);
    port = d.substr(colon + 1);
    if (port.empty() || port.size() > 5 || port.find_first_not_of("0123456789") != std::string::npos)
      fail("域名端口无效：" + in);
    // At most 5 digits, so stoi cannot overflow or stop early.
    int p = std::stoi(port);
    if (!util::validPort(p)) fail("域名端口无效：" + in);
    port = p == 80 ? "" : std::to_string(p);
  }
  if (host.empty() || host.size() > 253) fail("域名格式无效：" + in);
  for (char c : host)
    if (!(isalnum((unsigned char)c) || c == '.' || c == '-' || c == '*' || c == '_')) fail("域名格式无效：" + in);
  if (host.front() == '.' || host.find("..") != std::string::npos) fail("域名格式无效：" + in);
  if (host.back() == '.') host.pop_back();
  for (const auto &label : util::split(host, '.'))
    check(!label.empty() && label.size() <= 63 && label.front() != '-' && label.back() != '-', "域名格式无效：" + in);
  auto star = host.find('*');
  if (star != std::string::npos &&
      !(star == 0 && host.size() > 2 && host[1] == '.' && host.find('*', star + 1) == std::string::npos))
    fail("通配符只能出现在开头：*." + in);
  return port.empty() ? host : host + ":" + port;
}

void splitDomain(const std::string &d, std::string &host, std::string &port) {
  auto colon = d.rfind(':');
  if (colon != std::string::npos && d.find(':') == colon) {
    host = d.substr(0, colon);
    port = d.substr(colon + 1);
  } else {
    host = d;
    port.clear();
  }
}

Json parseDomains(const Json &body) {
  Json arr = Json::array();
  std::set<std::string> seen;
  const Json &d = body.at("domains");
  auto add = [&](const std::string &raw) {
    std::string v = util::trim(raw);
    if (v.empty()) return;
    std::string norm = normalizeDomain(v);
    if (seen.insert(norm).second) arr.push(norm);
  };
  if (d.isArray()) {
    for (auto &x : d.arr()) add(x.str());
  } else if (d.isString()) {
    for (auto &line : util::split(d.asString(), '\n')) {
      for (auto &part : util::split(line, ',')) add(part);
    }
  }
  check(arr.size() > 0, "至少填写一个域名");
  return arr;
}

Json domainsJson(const std::vector<SiteDomain> &rows) {
  Json arr = Json::array();
  for (const auto &d : rows) arr.push(d.port > 0 ? d.host + ":" + std::to_string(d.port) : d.host);
  return arr;
}

Site siteFromRow(const Db::Row &r) {
  Site s;
  s.id = r.getInt("id");
  s.name = r.get("name");
  s.type = r.get("type", "static");
  s.domains = Json::parseOr(r.get("domains"), Json::array());
  s.root = r.get("root");
  s.proxyTarget = r.get("proxy_target");
  s.proxyOpts = Json::parseOr(r.get("proxy_opts"), Json::object());
  s.rewrite = Json::parseOr(r.get("rewrite"), Json::array());
  s.ssl = int(r.getInt("ssl"));
  s.sslMode = r.get("ssl_mode");
  s.forceHttps = int(r.getInt("force_https"));
  s.rewriteRules = r.get("rewrite_rules");
  s.waf = int(r.getInt("waf"));
  s.remark = r.get("remark");
  s.enabled = int(r.getInt("enabled"));
  s.customConfig = int(r.getInt("custom_config"));
  s.customConf = r.get("custom_conf");
  s.created = r.getInt("created");
  s.settings = normalizeSettings(Json::parseOr(r.get("settings"), Json::object()), false);
  s.defaultSite = int(r.getInt("default_site"));
  s.expiresAt = r.getInt("expires_at");

  // The child table is authoritative once populated; rows written directly to
  // `sites` (older data, tests) fall back to the legacy JSON column.
  auto drows = db().query("SELECT host,port FROM site_domains WHERE site_id=? ORDER BY is_primary DESC, id",
                          {std::to_string(s.id)});
  if (!drows.empty()) {
    Json arr = Json::array();
    for (auto &d : drows) {
      std::string h = d.get("host");
      int p = int(d.getInt("port"));
      if (h.empty()) continue;
      arr.push(p > 0 ? h + ":" + std::to_string(p) : h);
    }
    if (arr.size() > 0) s.domains = arr;
  }
  s.proxyRules = loadProxyRules(s.id);
  if (s.proxyRules.empty() && s.rewrite.isArray() && s.rewrite.size() > 0) {
    try {
      s.proxyRules = legacyRewriteToRules(s.rewrite);
    } catch (...) {
      s.proxyRules.clear();
    }
  }
  return s;
}

std::vector<Site> listSites() {
  std::vector<Site> out;
  for (auto &r : db().query("SELECT * FROM sites ORDER BY id DESC")) out.push_back(siteFromRow(r));
  return out;
}

Site loadSite(const std::string &id) {
  auto rows = db().query("SELECT * FROM sites WHERE id=?", {id});
  if (rows.empty()) fail("站点不存在", 404);
  return siteFromRow(rows[0]);
}

Json siteJson(const Site &s) {
  Json j = Json::object();
  j["id"] = s.id;
  j["name"] = s.name;
  j["type"] = s.type;
  j["domains"] = s.domains;
  std::vector<SiteDomain> detail;
  for (auto &d : s.domains.arr()) {
    std::string host, port;
    splitDomain(d.str(), host, port);
    SiteDomain sd;
    sd.host = host;
    sd.port = 0;
    if (!port.empty()) {
      try {
        sd.port = std::stoi(port);
      } catch (...) {
        sd.port = 0;
      }
    }
    detail.push_back(sd);
  }
  Json dj = Json::array();
  for (size_t i = 0; i < detail.size(); ++i) {
    Json o = Json::object();
    o["host"] = detail[i].host;
    o["port"] = detail[i].port;
    o["primary"] = i == 0;
    dj.push(o);
  }
  j["domain_details"] = dj;
  j["root"] = s.root;
  j["proxy_target"] = s.proxyTarget;
  j["proxy_opts"] = s.proxyOpts;
  j["proxy_rules"] = proxyRulesJson(s.proxyRules);
  j["rewrite"] = s.rewrite;
  j["ssl"] = s.ssl == 1;
  j["ssl_mode"] = s.sslMode;
  j["force_https"] = s.forceHttps == 1;
  j["rewrite_rules"] = s.rewriteRules;
  j["waf"] = s.waf == 1;
  j["remark"] = s.remark;
  j["enabled"] = s.enabled == 1;
  j["custom_config"] = s.customConfig == 1;
  j["default_site"] = s.defaultSite == 1;
  j["expires_at"] = s.expiresAt;
  j["expired"] = s.expiresAt > 0 && s.expiresAt <= util::nowSec();
  // Basic Auth hashes never leave the panel; snapshots keep the raw document.
  j["settings"] = publicSettings(s.settings);
  j["created"] = s.created;
  std::string log = std::string(kWebLogs) + "/" + s.name + ".log";
  j["access_log"] = log;
  j["error_log"] = std::string(kWebLogs) + "/" + s.name + ".error.log";
  return j;
}

namespace {

void checkBoolField(const Json &v, const char *name) {
  check(v.isBool() || (v.isNumber() && (v.asInt() == 0 || v.asInt() == 1)), std::string(name) + "必须是布尔值");
}

} // namespace

void fillFromBody(Site &s, const Json &body) {
  if (body.contains("type")) {
    std::string t = body.at("type").str();
    check(t == "static" || t == "proxy", "站点类型只能是 static 或 proxy");
    s.type = t;
  }
  if (body.contains("domains")) s.domains = parseDomains(body);
  if (body.contains("root")) s.root = util::trim(body.at("root").str());
  if (body.contains("proxy_target")) s.proxyTarget = util::trim(body.at("proxy_target").str());
  if (body.contains("remark")) s.remark = body.at("remark").str();
  if (body.contains("rewrite_rules")) s.rewriteRules = body.at("rewrite_rules").str();
  if (body.contains("force_https")) {
    checkBoolField(body.at("force_https"), "强制 HTTPS 开关");
    s.forceHttps = body.at("force_https").asBool() ? 1 : 0;
  }
  if (body.contains("waf")) {
    checkBoolField(body.at("waf"), "WAF 开关");
    s.waf = body.at("waf").asBool() ? 1 : 0;
  }
  if (body.contains("default_site")) {
    checkBoolField(body.at("default_site"), "默认站点开关");
    s.defaultSite = body.at("default_site").asBool() ? 1 : 0;
  }
  if (body.contains("expires_at")) {
    const Json &v = body.at("expires_at");
    int64_t t = 0;
    if (v.isNull()) {
      t = 0;
    } else if (v.isNumber()) {
      t = v.asInt();
    } else if (v.isString()) {
      std::string str = util::trim(v.str());
      if (!str.empty()) {
        try {
          size_t used = 0;
          t = std::stoll(str, &used);
          check(used == str.size(), "到期时间格式无效");
        } catch (const ApiError &) {
          throw;
        } catch (...) {
          fail("到期时间格式无效");
        }
      }
    } else {
      fail("到期时间格式无效");
    }
    check(t >= 0 && t <= 4102444800LL, "到期时间无效");
    s.expiresAt = t;
  }
  if (body.contains("proxy_opts") && body.at("proxy_opts").isObject()) {
    for (auto &[k, v] : body.at("proxy_opts").obj()) {
      if (k == "send_host" || k == "websocket" || k == "timeout" || k == "buffering" || k == "headers") s.proxyOpts[k] = v;
    }
    s.proxyOpts = normalizeProxyOpts(s.proxyOpts);
  }
  if (body.contains("settings")) {
    s.settings = mergeSettings(s.settings, body.at("settings"));
  }
  // Legacy rewrite is applied first; an explicit proxy_rules list overrides it.
  if (body.contains("rewrite")) {
    Json rw = Json::array();
    if (body.at("rewrite").isArray()) {
      for (auto &item : body.at("rewrite").arr()) {
        std::string from = util::trim(item.at("from").str()), to = util::trim(item.at("to").str());
        if (from.empty() && to.empty()) continue;
        if (from.empty() || to.empty()) fail("URL 重写需要同时填写源路径和目标路径");
        Json o = Json::object();
        o["from"] = from;
        o["to"] = to;
        rw.push(o);
      }
    }
    s.rewrite = rw;
    s.proxyRules = legacyRewriteToRules(s.rewrite);
  }
  if (body.contains("proxy_rules")) {
    s.proxyRules = parseProxyRules(body.at("proxy_rules"));
    s.rewrite = legacyRewriteFromRules(s.proxyRules);
  }
  if (s.type == "proxy") {
    check(!s.proxyTarget.empty(), "反向代理需要填写目标地址");
  } else if (s.root.empty()) {
    s.root = std::string(kWebRoot) + "/" + s.name;
  }
  check(s.root.empty() || s.root[0] == '/', "站点目录必须是绝对路径");
  // The root is emitted verbatim into `root <path>;` in the web server config.
  for (char c : s.root) {
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ';' || c == '{' || c == '}' || c == '"' ||
        c == '\'' || c == '\\' || (unsigned char)c < 0x20)
      fail("站点目录包含非法字符");
  }
}

int64_t insertSite(Site &s) {
  int64_t id = db().insert(
      "INSERT INTO sites(name,type,domains,root,proxy_target,proxy_opts,rewrite,remark,enabled,created,force_https,"
      "rewrite_rules,waf,custom_config,custom_conf,ssl,ssl_mode,settings,default_site,expires_at) "
      "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      {s.name, s.type, s.domains.dump(), s.root, s.proxyTarget, s.proxyOpts.dump(), s.rewrite.dump(), s.remark,
       std::to_string(s.enabled), std::to_string(s.created), std::to_string(s.forceHttps), s.rewriteRules,
       std::to_string(s.waf), std::to_string(s.customConfig), s.customConf, std::to_string(s.ssl), s.sslMode,
       s.settings.dump(), std::to_string(s.defaultSite), std::to_string(s.expiresAt)});
  s.id = id;
  if (s.defaultSite) db().insert("UPDATE sites SET default_site=0 WHERE id<>?", {std::to_string(id)});
  syncSiteDomains(s);
  saveProxyRules(id, s.proxyRules);
  return id;
}

void updateSite(const Site &s) {
  std::string sid = std::to_string(s.id);
  db().insert("UPDATE sites SET name=?,type=?,domains=?,root=?,proxy_target=?,proxy_opts=?,rewrite=?,remark=?,"
              "force_https=?,rewrite_rules=?,waf=?,settings=?,default_site=?,expires_at=?,custom_config=?,"
              "custom_conf=? WHERE id=?",
              {s.name, s.type, s.domains.dump(), s.root, s.proxyTarget, s.proxyOpts.dump(), s.rewrite.dump(), s.remark,
               std::to_string(s.forceHttps), s.rewriteRules, std::to_string(s.waf), s.settings.dump(),
               std::to_string(s.defaultSite), std::to_string(s.expiresAt), std::to_string(s.customConfig), s.customConf,
               sid});
  if (s.defaultSite) db().insert("UPDATE sites SET default_site=0 WHERE id<>?", {sid});
  syncSiteDomains(s);
  saveProxyRules(s.id, s.proxyRules);
}

void deleteSite(int64_t siteId) {
  std::string sid = std::to_string(siteId);
  db().insert("DELETE FROM sites WHERE id=?", {sid});
  db().insert("DELETE FROM site_domains WHERE site_id=?", {sid});
  db().insert("DELETE FROM proxy_rules WHERE site_id=?", {sid});
  db().insert("DELETE FROM site_versions WHERE site_id=?", {sid});
  db().insert("DELETE FROM certificate_bindings WHERE target_type='site' AND target_id=?", {sid});
}

void syncSiteDomains(const Site &s) {
  std::string sid = std::to_string(s.id);
  db().insert("DELETE FROM site_domains WHERE site_id=?", {sid});
  std::set<std::string> seen;
  int idx = 0;
  int64_t now = util::nowSec();
  for (auto &d : s.domains.arr()) {
    std::string host, port;
    splitDomain(d.str(), host, port);
    if (host.empty()) continue;
    int p = 0;
    if (!port.empty()) {
      try {
        p = std::stoi(port);
      } catch (...) {
        p = 0;
      }
    }
    if (!seen.insert(host + ":" + std::to_string(p)).second) continue;
    db().insert("INSERT INTO site_domains(site_id,host,port,is_primary,created) VALUES(?,?,?,?,?)",
                {sid, host, std::to_string(p), idx == 0 ? "1" : "0", std::to_string(now)});
    ++idx;
  }
}

Json siteSnapshot(const Site &s) {
  Json j = Json::object();
  j["type"] = s.type;
  j["domains"] = s.domains;
  j["root"] = s.root;
  j["proxy_target"] = s.proxyTarget;
  j["proxy_opts"] = s.proxyOpts;
  j["rewrite"] = s.rewrite;
  j["settings"] = s.settings;
  j["default_site"] = s.defaultSite == 1;
  j["expires_at"] = s.expiresAt;
  j["force_https"] = s.forceHttps == 1;
  j["rewrite_rules"] = s.rewriteRules;
  j["waf"] = s.waf == 1;
  j["remark"] = s.remark;
  j["custom_config"] = s.customConfig == 1;
  j["custom_conf"] = s.customConf;
  j["proxy_rules"] = proxyRulesJson(s.proxyRules);
  return j;
}

void recordSiteVersion(const Site &s, const std::string &conf, const std::string &action,
                       const std::string &user) {
  if (s.id <= 0) return;
  int64_t now = util::nowSec();
  std::string sid = std::to_string(s.id);
  db().insert("INSERT INTO site_versions(site_id,ts,action,snapshot,conf,user,created) VALUES(?,?,?,?,?,?,?)",
              {sid, std::to_string(now), action, siteSnapshot(s).dump(), conf, user, std::to_string(now)});
  // Keep the newest 50 snapshots per site.
  db().insert("DELETE FROM site_versions WHERE site_id=? AND id NOT IN "
              "(SELECT id FROM site_versions WHERE site_id=? ORDER BY id DESC LIMIT 50)",
              {sid, sid});
}

void recordSiteHistory(const WebServer &ws, const Site &s, const std::string &note, const std::string &user) {
  std::string saved;
  if (util::readFile(siteFile(ws, s.name), saved, 2 << 20)) {
    webserver::recordHistory("site", s.name, saved, note);
    recordSiteVersion(s, saved, note, user);
  }
}

Json listSiteVersions(int64_t siteId) {
  Json arr = Json::array();
  for (auto &row : db().query("SELECT id,ts,action,user,created,length(CAST(conf AS BLOB)) AS size FROM site_versions "
                              "WHERE site_id=? ORDER BY id DESC LIMIT 50",
                              {std::to_string(siteId)})) {
    Json o = Json::object();
    o["id"] = row.getInt("id");
    o["ts"] = row.getInt("ts");
    o["action"] = row.get("action");
    o["user"] = row.get("user");
    o["created"] = row.getInt("created");
    o["size"] = row.getInt("size");
    arr.push(o);
  }
  return arr;
}

bool readSiteVersion(int64_t siteId, int64_t vid, std::string &snapshot, Json *meta) {
  auto rows = db().query("SELECT * FROM site_versions WHERE id=? AND site_id=?",
                         {std::to_string(vid), std::to_string(siteId)});
  if (rows.empty()) return false;
  auto &r = rows[0];
  snapshot = r.get("snapshot");
  if (meta) {
    Json m = Json::object();
    m["id"] = r.getInt("id");
    m["ts"] = r.getInt("ts");
    m["action"] = r.get("action");
    m["conf"] = r.get("conf");
    m["user"] = r.get("user");
    m["created"] = r.getInt("created");
    *meta = m;
  }
  return true;
}

int backfillSiteModel() {
  int processed = 0;
  auto rows = db().query("SELECT * FROM sites ORDER BY id");
  for (auto &r : rows) {
    int64_t siteId = r.getInt("id");
    std::string sid = std::to_string(siteId);
    int64_t created = r.getInt("created");
    Json domains = Json::parseOr(r.get("domains"), Json::array());
    auto existingDomains = db().query("SELECT id FROM site_domains WHERE site_id=? LIMIT 1", {sid});
    if (existingDomains.empty()) {
      std::set<std::string> seen;
      int idx = 0;
      for (auto &d : domains.arr()) {
        std::string raw = util::trim(d.str());
        if (raw.empty()) continue;
        try {
          raw = normalizeDomain(raw);
        } catch (...) {
        }
        std::string host, port;
        splitDomain(raw, host, port);
        if (host.empty()) continue;
        int p = 0;
        if (!port.empty()) {
          try {
            p = std::stoi(port);
          } catch (...) {
            p = 0;
          }
        }
        if (!seen.insert(host + ":" + std::to_string(p)).second) continue;
        db().insert("INSERT INTO site_domains(site_id,host,port,is_primary,created) VALUES(?,?,?,?,?)",
                    {sid, host, std::to_string(p), idx == 0 ? "1" : "0", std::to_string(created)});
        ++idx;
      }
    }
    Json rewrite = Json::parseOr(r.get("rewrite"), Json::array());
    auto existingRules = db().query("SELECT id FROM proxy_rules WHERE site_id=? LIMIT 1", {sid});
    if (existingRules.empty()) {
      int idx = 0;
      for (auto &item : rewrite.arr()) {
        std::string from = util::trim(item.at("from").str());
        std::string to = util::trim(item.at("to").str());
        if (from.empty() || to.empty()) continue;
        db().insert("INSERT INTO proxy_rules(site_id,path,match_type,target,opts,enabled,sort,created,updated) "
                    "VALUES(?,?,?,?,?,?,?,?,?)",
                    {sid, from, "prefix", to, "{}", "1", std::to_string(idx++), std::to_string(created),
                     std::to_string(created)});
      }
    }
    auto existingVersions = db().query("SELECT id FROM site_versions WHERE site_id=? LIMIT 1", {sid});
    if (existingVersions.empty()) {
      Site s = siteFromRow(r);
      recordSiteVersion(s, "", "migrate", "");
    }
    processed++;
  }
  return processed;
}

} // namespace panel::sites