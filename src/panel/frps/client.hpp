#pragma once
#include "frps/manager.hpp"

namespace panel::frps {

bool isLoopbackHost(const std::string &host);
std::string buildAdminUrl(const FrpsConfig &cfg, const std::string &path);
bool validProxyType(const std::string &type);
bool validProxyName(const std::string &name);
Json normalizeServerInfo(const Json &raw);
Json normalizeProxyList(const std::string &type, const Json &raw);
Json normalizeTraffic(const std::string &name, const Json &raw);
bool fetchServerInfo(const FrpsConfig &cfg, Json &out, std::string &err);
bool fetchProxies(const FrpsConfig &cfg, const std::string &typeFilter, Json &out, std::string &err);
bool fetchTraffic(const FrpsConfig &cfg, const std::string &proxyName, Json &out, std::string &err);

} // namespace panel::frps
