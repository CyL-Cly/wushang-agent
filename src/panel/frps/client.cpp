#include "frps/client.hpp"
#include "util.hpp"
#include <curl/curl.h>
#include "frps/protocol_fields.hpp"
#include <algorithm>
#include <array>
#include <memory>
#include <string_view>

namespace panel::frps {
namespace {

constexpr std::array<std::string_view, 8> kTypes = {"tcp",  "udp",  "http", "https",
                                                    "stcp", "sudp", "xtcp", "tcpmux"};
constexpr size_t kMaxBody = 2u << 20;

bool safeNameChar(unsigned char c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
         std::string_view("._:@/-").find(c) != std::string_view::npos;
}

size_t receive(char *data, size_t size, size_t n, void *user) {
  auto &body = *static_cast<std::string *>(user);
  if (size == 0 || n > (kMaxBody - body.size()) / size)
    return 0;
  body.append(data, size * n);
  return size * n;
}

bool request(const FrpsConfig &cfg, const std::string &path, Json &raw, std::string &err,
             bool optional = false, const std::string &name = "") {
  err.clear();
  // Use a literal loopback IP even if the host resolver overrides localhost.
  FrpsConfig local;
  local.webServerAddr = cfg.webServerAddr == "localhost" ? "127.0.0.1" : cfg.webServerAddr;
  local.webServerPort = cfg.webServerPort;
  auto url = buildAdminUrl(local, path);
  if (url.empty() || (!name.empty() && !validProxyName(name))) {
    err = "Invalid frps loopback endpoint";
    return false;
  }
  if (!name.empty())
    url += util::urlEncode(name);

  std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
  CURL *curl = handle.get();
  if (!curl) {
    err = "Could not initialize frps client";
    return false;
  }
  std::string body;
  curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http");
  curl_easy_setopt(curl, CURLOPT_PROXY, "");
  curl_easy_setopt(curl, CURLOPT_NOPROXY, "*");
  curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 3L);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, receive);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);
  applyLoopbackBasicCredential(curl, cfg.webServerUser, cfg.webServerPass);
  if (curl_easy_perform(curl) != CURLE_OK) {
    err = "frps admin request failed or exceeded the response limit";
    return false;
  }
  long code = 0;
  curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
  if (optional && (code == 404 || (code / 100 == 2 && util::trim(body).empty()))) {
    raw = Json::object();
    return true;
  }
  if (code / 100 != 2) {
    err = "frps admin returned HTTP " + std::to_string(code);
    return false;
  }
  raw = Json::parseOr(body, Json());
  if (!raw.isObject() && !(optional && raw.isArray())) {
    err = "Invalid frps admin response";
    return false;
  }
  return true;
}

Json strings(const Json &values) {
  Json result = Json::array();
  for (const auto &v : values.arr())
    if (v.isString())
      result.push(v);
  return result;
}

Json samples(const Json &values) {
  Json result = Json::array();
  for (const auto &v : values.arr())
    result.push(v.asInt());
  return result;
}

const Json &first(const Json &object, const char *camel, const char *snake) {
  return object.contains(camel) ? object.at(camel) : object.at(snake);
}

} // namespace

bool isLoopbackHost(const std::string &host) {
  return host == "127.0.0.1" || host == "::1" || host == "localhost";
}

std::string buildAdminUrl(const FrpsConfig &cfg, const std::string &path) {
  if (!isLoopbackHost(cfg.webServerAddr) || !util::validPort(cfg.webServerPort) ||
      path.compare(0, 5, "/api/") != 0 || path.find("..") != std::string::npos ||
      !std::all_of(path.begin(), path.end(), safeNameChar))
    return "";
  const auto host = cfg.webServerAddr == "::1" ? "[::1]" : cfg.webServerAddr;
  return "http://" + host + ":" + std::to_string(cfg.webServerPort) + path;
}

bool validProxyType(const std::string &type) {
  return std::find(kTypes.begin(), kTypes.end(), type) != kTypes.end();
}

bool validProxyName(const std::string &name) {
  return !name.empty() && name.size() <= 128 && name.find("..") == std::string::npos &&
         std::all_of(name.begin(), name.end(), safeNameChar);
}

Json normalizeServerInfo(const Json &raw) {
  Json out = Json::object();
  out["version"] = raw.at("version").str();
  const auto host = raw.at("subdomainHost").str(raw.at("subDomainHost").str());
  out["subDomainHost"] = host;
  out["sub_domain_host"] = host;
  for (const auto *field : {"bindPort", "vhostHTTPPort", "vhostHTTPSPort", "kcpBindPort", "quicBindPort",
                            "totalTrafficIn", "totalTrafficOut", "curConns", "clientCounts"})
    out[field] = raw.at(field).asInt();
  for (const auto *field : {"maxPoolCount", "heartbeatTimeout"})
    if (raw.at(field).isNumber())
      out[field] = raw.at(field).asInt();
  Json counts = Json::object();
  for (const auto &entry : raw.at("proxyTypeCount").obj())
    counts[entry.first] = entry.second.asInt();
  out["proxyTypeCount"] = std::move(counts);
  return out;
}

Json normalizeProxyList(const std::string &type, const Json &raw) {
  Json rows = Json::array();
  const Json &list = raw.isArray() ? raw : raw.at("proxies");
  for (const auto &p : list.arr()) {
    if (!p.isObject())
      continue;
    const auto &conf = p.at("conf");
    Json row = Json::object();
    row["name"] = p.at("name").str(conf.at("name").str());
    row["type"] = type.empty() ? p.at("type").str(conf.at("type").str()) : type;
    row["status"] = p.at("status").str();
    row["client_version"] = p.at("clientVersion").str(p.at("client_version").str());
    row["cur_conns"] = first(p, "curConns", "cur_conns").asInt();
    row["today_traffic_in"] = first(p, "todayTrafficIn", "today_traffic_in").asInt();
    row["today_traffic_out"] = first(p, "todayTrafficOut", "today_traffic_out").asInt();
    row["last_start_time"] = first(p, "lastStartTime", "last_start_time").str();
    row["last_close_time"] = first(p, "lastCloseTime", "last_close_time").str();
    row["remote_port"] =
        first(conf, "remotePort", "remote_port").asInt(first(p, "remotePort", "remote_port").asInt());
    const auto &domains = first(conf, "customDomains", "custom_domains");
    row["custom_domains"] =
        strings(domains.isArray() ? domains : first(p, "customDomains", "custom_domains"));
    row["subdomain"] = first(conf, "subdomain", "subDomain").str(p.at("subdomain").str());
    auto addr = first(conf, "localAddr", "local_addr").str(first(p, "localAddr", "local_addr").str());
    const auto host = first(conf, "localIP", "local_ip").str();
    const auto port = first(conf, "localPort", "local_port").asInt();
    if (addr.empty() && !host.empty() && port > 0 && port <= 65535)
      addr = (host.find(':') == std::string::npos ? host : "[" + host + "]") + ":" + std::to_string(port);
    row["local_addr"] = addr;

    // A proxy can carry private plugin settings. Publish only routing metadata.
    Json safe = Json::object();
    for (const auto *field :
         {"name", "type", "remotePort", "remote_port", "subdomain", "subDomain", "localIP", "local_ip",
          "localPort", "local_port", "localAddr", "local_addr", "multiplexer"})
      if (conf.at(field).isString() || conf.at(field).isNumber())
        safe[field] = conf.at(field);
    for (const auto *field : {"customDomains", "custom_domains", "locations"})
      if (conf.at(field).isArray())
        safe[field] = strings(conf.at(field));
    row["conf"] = std::move(safe);
    rows.push(std::move(row));
  }
  return rows;
}

Json normalizeTraffic(const std::string &name, const Json &raw) {
  Json out = Json::object();
  out["name"] = name;
  out["traffic_in"] = samples(first(raw, "trafficIn", "traffic_in"));
  out["traffic_out"] = samples(first(raw, "trafficOut", "traffic_out"));
  return out;
}

bool fetchServerInfo(const FrpsConfig &cfg, Json &out, std::string &err) {
  Json raw;
  if (!request(cfg, "/api/serverinfo", raw, err))
    return false;
  out = normalizeServerInfo(raw);
  return true;
}

bool fetchProxies(const FrpsConfig &cfg, const std::string &typeFilter, Json &out, std::string &err) {
  const bool all = typeFilter.empty() || typeFilter == "all";
  if (!all && !validProxyType(typeFilter)) {
    err = "Invalid frps proxy type";
    return false;
  }
  Json rows = Json::array();
  for (auto type : kTypes) {
    if (!all && type != typeFilter)
      continue;
    Json raw;
    if (!request(cfg, "/api/proxy/" + std::string(type), raw, err, true))
      return false;
    auto batch = normalizeProxyList(std::string(type), raw);
    for (auto &row : batch.arr())
      rows.push(std::move(row));
  }
  out = std::move(rows);
  return true;
}

bool fetchTraffic(const FrpsConfig &cfg, const std::string &proxyName, Json &out, std::string &err) {
  if (!validProxyName(proxyName)) {
    err = "Invalid frps proxy name";
    return false;
  }
  Json raw;
  if (!request(cfg, "/api/traffic/", raw, err, false, proxyName))
    return false;
  out = normalizeTraffic(proxyName, raw);
  return true;
}

} // namespace panel::frps
