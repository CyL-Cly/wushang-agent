#pragma once
#include "frps/manager.hpp"
#include <cstdint>

namespace panel::frps {

struct FrpsLink {
  int64_t id = 0;
  std::string proxyName;
  std::string proxyType;
  int64_t siteId = 0;
  std::string targetUrl;
  int remotePort = 0;
  std::string domainHint;
  std::string remark;
  int64_t createdAt = 0;
  int64_t updatedAt = 0;
};

void ensureLinksSchema();
std::string suggestProxyTarget(const std::string &proxyType, int remotePort, const FrpsConfig &cfg,
                               const std::string &scheme = "");
std::string suggestProxyDomain(const Json &proxyRow, const FrpsConfig &cfg);
bool validTargetUrl(const std::string &url);
std::string sanitizeDisplayTarget(const std::string &url);
Json linkToJson(const FrpsLink &l);
std::vector<FrpsLink> listLinks();
std::vector<FrpsLink> listLinksForProxy(const std::string &proxyName);
std::vector<FrpsLink> listLinksForSite(int64_t siteId);
FrpsLink upsertLink(const FrpsLink &in);
bool deleteLink(int64_t id);
int deleteLinksForSite(int64_t siteId);
int deleteLinksForProxy(const std::string &proxyName);

} // namespace panel::frps
