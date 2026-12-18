#pragma once
// Reverse proxy rules: one row per path -> upstream mapping (proxy_rules).
// Legacy `rewrite` entries ({from,to}) are a prefix rule whose target is a
// path relative to the site's proxy_target; they are kept in sync on save.
#include "api.hpp"
#include <vector>

namespace panel::sites {

struct ProxyRule {
  int64_t id = 0;
  std::string path = "/";
  std::string matchType = "prefix"; // prefix | exact | regex
  std::string target = "/";         // absolute http(s) URL or path relative to proxy_target
  Json opts = Json::object();       // websocket / send_host / timeout / buffering / headers
  bool enabled = true;
  int sort = 0;
};

Json normalizeProxyOpts(const Json &in);
std::vector<ProxyRule> parseProxyRules(const Json &arr);
Json proxyRulesJson(const std::vector<ProxyRule> &rules);
// Legacy `rewrite` array derived from rules that can be expressed as {from,to}.
Json legacyRewriteFromRules(const std::vector<ProxyRule> &rules);
std::vector<ProxyRule> legacyRewriteToRules(const Json &rewrite);
std::vector<ProxyRule> loadProxyRules(int64_t siteId);
void saveProxyRules(int64_t siteId, const std::vector<ProxyRule> &rules);

} // namespace panel::sites