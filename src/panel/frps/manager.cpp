#include "frps/manager.hpp"
#include "frps/client.hpp"
#include "util.hpp"
#include <curl/curl.h>
#include "frps/protocol_fields.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace panel::frps {
namespace {

constexpr size_t kConfigLimit = 1u << 20;
constexpr const char *kKeep = "__KEEP__";
std::mutex configMutex;

bool fail(std::string &err, const char *message) {
  err = message;
  return false;
}

bool digit(char c) { return c >= '0' && c <= '9'; }

bool alnum(char c) { return digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

bool control(unsigned char c) { return c < 32 || c == 127; }

bool parseNumber(std::string_view text, int &value) {
  if (text.empty() || !digit(text.front()))
    return false;
  auto end = text.data() + text.size();
  auto result = std::from_chars(text.data(), end, value);
  return result.ec == std::errc{} && result.ptr == end;
}

bool dnsName(std::string_view host) {
  if (host.empty() || host.size() > 253 || host.back() == '.')
    return false;
  while (!host.empty()) {
    auto dot = host.find('.');
    auto label = host.substr(0, dot);
    if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-')
      return false;
    for (char c : label)
      if (!alnum(c) && c != '-')
        return false;
    if (dot == std::string_view::npos)
      break;
    host.remove_prefix(dot + 1);
  }
  return true;
}

std::string downloadBase(const std::string &version, std::string base) {
  const auto tag = normalizeFrpVersion(version);
  if (tag.empty())
    return "";
  if (base.empty())
    base = "https://github.com/fatedier/frp/releases/download";
  if (!util::startsWith(base, "https://") || !detail::validHttpUrl(base))
    return "";
  while (base.back() == '/')
    base.pop_back();
  return base + "/" + tag + "/";
}

size_t releaseBody(char *data, size_t size, size_t n, void *context) {
  auto &body = *static_cast<std::string *>(context);
  if (!size || n > ((4u << 20) - body.size()) / size)
    return 0;
  body.append(data, size * n);
  return size * n;
}

} // namespace

bool detail::validHttpUrl(const std::string &url) {
  const size_t start = util::startsWith(url, "https://") ? 8 : util::startsWith(url, "http://") ? 7 : 0;
  if (!start || url.size() > 4096 || url.find('\0') != std::string::npos)
    return false;
  const auto slash = url.find('/', start);
  auto authority = url.substr(start, slash - start);
  if (authority.empty())
    return false;
  size_t end;
  if (authority.front() == '[') {
    auto close = authority.find(']');
    in6_addr address{};
    if (close == std::string::npos ||
        inet_pton(AF_INET6, authority.substr(1, close - 1).c_str(), &address) != 1)
      return false;
    end = close + 1;
  } else {
    auto host = authority.substr(0, authority.find(':'));
    if (!dnsName(host))
      return false;
    if (host.find_first_not_of("0123456789.") == std::string::npos) {
      in_addr address{};
      if (inet_pton(AF_INET, host.c_str(), &address) != 1)
        return false;
    }
    end = host.size();
  }
  if (end < authority.size()) {
    int port = 0;
    if (authority[end] != ':' || !parseNumber(authority.substr(end + 1), port) || !util::validPort(port))
      return false;
  }
  if (slash != std::string::npos) {
    for (auto c : std::string_view(url).substr(slash))
      if (!alnum(c) && std::string_view("/-._~:").find(c) == std::string_view::npos)
        return false;
    if (url.find("/../", slash) != std::string::npos || util::endsWith(url, "/.."))
      return false;
  }
  return true;
}

std::string mapFrpArch(const std::string &machine) {
  if (machine == "x86_64" || machine == "amd64")
    return "amd64";
  if (machine == "aarch64" || machine == "arm64")
    return "arm64";
  return "";
}

bool validFrpVersion(const std::string &ver) {
  size_t pos = !ver.empty() && ver.front() == 'v' ? 1 : 0;
  for (int i = 0; i < 3; ++i) {
    if (i && (pos == ver.size() || ver[pos++] != '.'))
      return false;
    const size_t start = pos;
    while (pos < ver.size() && digit(ver[pos]))
      ++pos;
    if (start == pos)
      return false;
  }
  return pos == ver.size();
}

std::string normalizeFrpVersion(const std::string &ver) {
  if (!validFrpVersion(ver))
    return "";
  return ver.front() == 'v' ? ver : "v" + ver;
}

std::string frpAssetName(const std::string &version, const std::string &arch) {
  const auto tag = normalizeFrpVersion(version);
  const auto platform = mapFrpArch(arch);
  if (tag.empty() || platform.empty())
    return "";
  return "frp_" + tag.substr(1) + "_linux_" + platform + ".tar.gz";
}

std::string frpDownloadUrl(const std::string &version, const std::string &arch,
                           const std::string &mirrorBase) {
  auto base = downloadBase(version, mirrorBase);
  auto asset = frpAssetName(version, arch);
  return base.empty() || asset.empty() ? "" : base + asset;
}

std::string frpChecksumsUrl(const std::string &version, const std::string &mirrorBase) {
  auto base = downloadBase(version, mirrorBase);
  return base.empty() ? "" : base + "frp_sha256_checksums.txt";
}

std::string parseSha256ForAsset(const std::string &checksumsText, const std::string &assetName) {
  if (assetName.empty())
    return "";
  std::istringstream stream(checksumsText);
  std::string line, result;
  while (std::getline(stream, line)) {
    std::istringstream fields(line);
    std::string digest, name, extra;
    if (!(fields >> digest >> name) || (fields >> extra))
      continue;
    if (name.front() == '*')
      name.erase(0, 1);
    if (name != assetName)
      continue;
    if (!result.empty() || digest.size() != 64 ||
        digest.find_first_not_of("0123456789ABCDEFabcdef") != std::string::npos)
      return "";
    result = util::lower(digest);
  }
  return result;
}

bool parseFrpReleasesJson(const std::string &body, Json &out, std::string &err) {
  err.clear();
  out = Json::array();
  auto releases = Json::parseOr(body, Json());
  if (releases.isObject())
    releases = Json::array({releases});
  if (!releases.isArray())
    return fail(err, "Invalid frp release response");
  Json fallback = Json::array();
  for (const auto &r : releases.arr()) {
    const auto tag = normalizeFrpVersion(r.at("tag_name").str());
    if (tag.empty())
      continue;
    Json item = Json::object();
    item["tag"] = tag;
    item["version"] = tag.substr(1);
    item["published_at"] = r.at("published_at").str();
    item["name"] = r.at("name").str(tag);
    for (const char *arch : {"amd64", "arm64"}) {
      auto expected = frpAssetName(tag, arch);
      const auto &assets = r.at("assets").arr();
      item[std::string("has_") + arch] = std::any_of(assets.begin(), assets.end(), [&](const Json &asset) {
        return asset.at("name").asString() == expected;
      });
    }
    auto &list = r.at("draft").asBool() || r.at("prerelease").asBool() ? fallback : out;
    list.push(std::move(item));
  }
  if (!out.size())
    out = std::move(fallback);
  if (!out.size() && releases.size())
    return fail(err, "No valid frp release tags");
  std::stable_sort(out.arr().begin(), out.arr().end(), [](const Json &a, const Json &b) {
    return a.at("published_at").asString() > b.at("published_at").asString();
  });
  return true;
}

bool fetchLatestReleases(Json &out, std::string &err, const std::string &apiUrl) {
  if (!util::startsWith(apiUrl, "https://") || !detail::validHttpUrl(apiUrl.substr(0, apiUrl.find('?'))) ||
      std::any_of(apiUrl.begin(), apiUrl.end(), [](unsigned char c) { return c <= 32 || c == 127; }))
    return fail(err, "Invalid frp release URL");
  std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
  auto *curl = handle.get();
  if (!curl)
    return fail(err, "Could not initialize release client");
  std::string body;
  curl_easy_setopt(curl, CURLOPT_URL, apiUrl.c_str());
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
  curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
  curl_easy_setopt(curl, CURLOPT_USERAGENT, "wushang-panel");
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 3L);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 8L);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, releaseBody);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);
  if (curl_easy_perform(curl) != CURLE_OK)
    return fail(err, "frp release request failed");
  long code = 0;
  curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
  if (code != 200)
    return fail(err, "frp release request returned a non-success status");
  return parseFrpReleasesJson(body, out, err);
}

FrpsConfig defaultConfig(bool withSecrets) {
  FrpsConfig cfg;
  if (withSecrets) {
    cfg.clientSecret = generateSecret(20);
    cfg.webServerPass = generateSecret(20);
  }
  return cfg;
}

bool validateConfig(const FrpsConfig &cfg, std::string &err) {
  err.clear();
  if (!util::validPort(cfg.bindPort) || !util::validPort(cfg.webServerPort))
    return fail(err, "Both the bind and web ports are required");
  std::set<int> used;
  for (int port : {cfg.bindPort, cfg.webServerPort, cfg.vhostHTTPPort, cfg.vhostHTTPSPort, cfg.kcpBindPort,
                   cfg.quicBindPort}) {
    if (!util::validPort(port, true))
      return fail(err, "Invalid frps port");
    if (port && !used.insert(port).second)
      return fail(err, "Duplicate frps port");
  }
  if (!isLoopbackHost(cfg.webServerAddr))
    return fail(err, "The frps admin server must use loopback");
  if (!cfg.subDomainHost.empty() && !dnsName(cfg.subDomainHost))
    return fail(err, "Invalid frps subdomain host");
  if (cfg.logLevel != "trace" && cfg.logLevel != "debug" && cfg.logLevel != "info" &&
      cfg.logLevel != "warn" && cfg.logLevel != "error")
    return fail(err, "Invalid frps log level");
  if (cfg.logMaxDays < 1 || cfg.logMaxDays > 365)
    return fail(err, "Invalid frps log retention");
  for (const auto *s : {&cfg.subDomainHost, &cfg.webServerAddr, &cfg.webServerUser, &cfg.webServerPass,
                        &cfg.clientSecret, &cfg.logTo, &cfg.logLevel})
    if (std::any_of(s->begin(), s->end(), control))
      return fail(err, "Control character in frps configuration");
  return true;
}

std::vector<std::string> configuredPorts(const FrpsConfig &cfg) {
  std::vector<std::string> out;
  for (int port : {cfg.bindPort, cfg.vhostHTTPPort, cfg.vhostHTTPSPort, cfg.kcpBindPort, cfg.quicBindPort,
                   cfg.webServerPort})
    if (util::validPort(port))
      out.push_back(std::to_string(port));
  return out;
}

std::string renderConfigToml(const FrpsConfig &cfg) {
  std::string out;
  auto add = [&](const std::string &field, const std::string &value) { out += field + " = " + value + "\n"; };
  add("bindPort", std::to_string(cfg.bindPort));
  add("vhostHTTPPort", std::to_string(cfg.vhostHTTPPort));
  add("vhostHTTPSPort", std::to_string(cfg.vhostHTTPSPort));
  add("kcpBindPort", std::to_string(cfg.kcpBindPort));
  add("quicBindPort", std::to_string(cfg.quicBindPort));
  add("subDomainHost", tomlQuote(cfg.subDomainHost));
  add("enablePrometheus", cfg.enablePrometheus ? "true" : "false");
  out += "\n";
  add("webServer.addr", tomlQuote(cfg.webServerAddr));
  add("webServer.port", std::to_string(cfg.webServerPort));
  add("webServer.user", tomlQuote(cfg.webServerUser));
  add("webServer.password", tomlQuote(cfg.webServerPass));
  out += "\n";
  add("log.to", tomlQuote(cfg.logTo));
  add("log.level", tomlQuote(cfg.logLevel));
  add("log.maxDays", std::to_string(cfg.logMaxDays));
  out += "\n";
  appendClientVerifyToml(out, cfg.clientSecret);
  return out;
}

namespace {

// Preserve byte offsets so a raw edit or rotation changes only the managed values.
struct Span {
  size_t pos = std::string::npos;
  size_t length = 0;
  bool present() const { return pos != std::string::npos; }
};

struct Document {
  FrpsConfig cfg;
  Span client;
  Span web;
};

bool stringValue(const std::string &value, std::string &out) {
  if (value.size() < 2)
    return false;
  if (value.front() == '\'' && value.find('\'', 1) == value.size() - 1) {
    out = value.substr(1, value.size() - 2);
    return true;
  }
  if (value.front() != '"')
    return false;
  auto parsed = Json::parseOr(value, Json());
  if (!parsed.isString())
    return false;
  out = parsed.str();
  return true;
}

bool barePath(const std::string &text, std::string &path) {
  path.clear();
  for (const auto &part : util::split(text, '.', true)) {
    auto name = util::trim(part);
    if (!name.empty() && (name.front() == '"' || name.front() == '\'')) {
      std::string decoded;
      if (!stringValue(name, decoded))
        return false;
      name = std::move(decoded);
    }
    if (name.empty())
      return false;
    for (char c : name)
      if (!alnum(c) && c != '_' && c != '-')
        return false;
    if (!path.empty())
      path += ".";
    path += name;
  }
  return !path.empty();
}

bool stripComment(std::string &line) {
  char quote = 0;
  for (size_t i = 0; i < line.size(); ++i) {
    const char c = line[i];
    if (quote == '"' && c == '\\') {
      ++i;
    } else if (quote && quote == c) {
      quote = 0;
    } else if (!quote && (c == '"' || c == '\'')) {
      if (line.compare(i, 3, std::string(3, c)) == 0)
        return false;
      quote = c;
    } else if (!quote && c == '#') {
      line.resize(i);
      break;
    }
  }
  return !quote;
}

bool parseDocument(const std::string &text, Document &doc) {
  if (text.size() > kConfigLimit || text.find('\0') != std::string::npos)
    return false;
  auto &cfg = doc.cfg;
  cfg.clientSecret = extractClientVerifySecret(text);
  std::set<std::string> seen;
  std::string section;
  bool inVerifyTable = false;
  size_t next = 0;
  while (next < text.size()) {
    const auto start = next;
    auto eol = text.find('\n', start);
    next = eol == std::string::npos ? text.size() : eol + 1;
    auto line = text.substr(start, eol - start);
    if (!line.empty() && line.back() == '\r')
      line.pop_back();
    if (line.find('\r') != std::string::npos || !stripComment(line))
      return false;
    const auto trimmed = util::trim(line);
    if (trimmed.empty())
      continue;
    if (trimmed.front() == '[') {
      const bool array = util::startsWith(trimmed, "[[");
      const size_t edge = array ? 2 : 1;
      if (trimmed.size() <= edge * 2 || !util::endsWith(trimmed, array ? "]]" : "]") ||
          !barePath(trimmed.substr(edge, trimmed.size() - edge * 2), section))
        return false;
      inVerifyTable = isClientVerifyTable(section);
      if (array && (inVerifyTable || section == "webServer" || section == "log"))
        return false;
      continue;
    }

    const auto eq = line.find('=');
    std::string field;
    if (eq == std::string::npos || !barePath(line.substr(0, eq), field))
      return false;
    if (!section.empty())
      field = section + "." + field;
    const auto begin = line.find_first_not_of(" \t", eq + 1);
    if (begin == std::string::npos)
      return false;
    const auto value = util::trim(line.substr(begin));
    const Span span{start + begin, value.size()};
    // Inline tables for managed sections could bypass per-field validation and redaction.
    if (field == "webServer" || field == "log" || isClientVerifyTable(field))
      return false;
    const auto canonical = field + " = " + value;
    // Let the protocol helper distinguish the private assignment from its table siblings,
    // including when the actual value is empty or a literal TOML string.
    if ((isClientVerifyLine(canonical) || inVerifyTable || isClientVerifyLine(trimmed)) &&
        !extractClientVerifySecret(field + " = " + tomlQuote("probe") + "\n").empty()) {
      if (doc.client.present() || !stringValue(value, cfg.clientSecret))
        return false;
      doc.client = span;
      continue;
    }
    int *number = nullptr;
    std::string *str = nullptr;
    if (field == "bindPort")
      number = &cfg.bindPort;
    else if (field == "vhostHTTPPort")
      number = &cfg.vhostHTTPPort;
    else if (field == "vhostHTTPSPort")
      number = &cfg.vhostHTTPSPort;
    else if (field == "kcpBindPort")
      number = &cfg.kcpBindPort;
    else if (field == "quicBindPort")
      number = &cfg.quicBindPort;
    else if (field == "subDomainHost")
      str = &cfg.subDomainHost;
    else if (field == "webServer.addr")
      str = &cfg.webServerAddr;
    else if (field == "webServer.port")
      number = &cfg.webServerPort;
    else if (field == "webServer.user")
      str = &cfg.webServerUser;
    else if (field == "webServer.password") {
      str = &cfg.webServerPass;
      doc.web = span;
    } else if (field == "log.to")
      str = &cfg.logTo;
    else if (field == "log.level")
      str = &cfg.logLevel;
    else if (field == "log.maxDays")
      number = &cfg.logMaxDays;
    else if (field == "enablePrometheus") {
      if (value != "true" && value != "false")
        return false;
      cfg.enablePrometheus = value == "true";
    } else {
      continue; // Keep unrelated frps settings verbatim for the binary to verify.
    }
    if (!seen.insert(field).second || (number && !parseNumber(value, *number)) ||
        (str && !stringValue(value, *str)))
      return false;
  }
  // Never hand a raw editor a value we recognized but cannot safely replace.
  return cfg.clientSecret.empty() || doc.client.present();
}

std::string replaceValues(std::string text, const Document &doc, const std::string *client,
                          const std::string *web) {
  auto replace = [&](Span span, const std::string *value) {
    if (value && span.present())
      text.replace(span.pos, span.length, tomlQuote(*value));
  };
  if (doc.web.pos > doc.client.pos)
    replace(doc.web, web);
  replace(doc.client, client);
  if (doc.web.pos <= doc.client.pos)
    replace(doc.web, web);
  return text;
}

std::string masked(const std::string &s) {
  if (s.empty())
    return "";
  auto display = maskSecret(s);
  return display == s ? "****" : display;
}

} // namespace

FrpsConfig parseConfigToml(const std::string &tomlText) {
  Document doc;
  if (!parseDocument(tomlText, doc))
    doc.cfg.bindPort = -1;
  return doc.cfg;
}

std::string mergeRedactedToml(const std::string &incomingToml, const std::string &existingToml) {
  Document incoming, old;
  if (!parseDocument(incomingToml, incoming))
    return "";
  const bool client = incoming.cfg.clientSecret == kKeep;
  const bool web = incoming.cfg.webServerPass == kKeep;
  if (!client && !web)
    return incomingToml;
  if (!parseDocument(existingToml, old) || (client && !old.client.present()) || (web && !old.web.present()))
    return "";
  return replaceValues(incomingToml, incoming, client ? &old.cfg.clientSecret : nullptr,
                       web ? &old.cfg.webServerPass : nullptr);
}

Json configToPublicJson(const FrpsConfig &cfg) {
  Json out = Json::object();
  out["bind_port"] = cfg.bindPort;
  out["vhost_http_port"] = cfg.vhostHTTPPort;
  out["vhost_https_port"] = cfg.vhostHTTPSPort;
  out["kcp_bind_port"] = cfg.kcpBindPort;
  out["quic_bind_port"] = cfg.quicBindPort;
  out["sub_domain_host"] = cfg.subDomainHost;
  out["web_addr"] = cfg.webServerAddr;
  out["web_port"] = cfg.webServerPort;
  out["web_user"] = cfg.webServerUser;
  out["has_web_pass"] = !cfg.webServerPass.empty();
  out["has_secret"] = !cfg.clientSecret.empty();
  out["secret_masked"] = masked(cfg.clientSecret);
  out["log_to"] = cfg.logTo;
  out["log_level"] = cfg.logLevel;
  out["log_max_days"] = cfg.logMaxDays;
  out["enable_prometheus"] = cfg.enablePrometheus;
  return out;
}

namespace {

bool safePath(const std::string &path) {
  if (path.empty() || path.front() != '/' || path.back() == '/' || path.find('/', 1) == std::string::npos ||
      std::any_of(path.begin(), path.end(), control))
    return false;
  for (const auto &part : util::split(path.substr(1), '/', true))
    if (part.empty() || part == "." || part == "..")
      return false;
  return true;
}

bool validUnitName(const std::string &name) {
  if (name.empty() || !alnum(name.front()) || !util::endsWith(name, ".service"))
    return false;
  for (char c : name)
    if (!alnum(c) && c != '.' && c != '-' && c != '_')
      return false;
  return true;
}

bool validLayout(const FrpsPaths &p) {
  for (auto *path :
       {&p.rootDir, &p.versionsDir, &p.binLink, &p.confDir, &p.confFile, &p.logDir, &p.logFile, &p.unitFile})
    if (!safePath(*path))
      return false;
  for (auto *path : {&p.confDir, &p.confFile, &p.logDir, &p.logFile})
    if (util::startsWith(*path + "/", p.rootDir + "/"))
      return false;
  return validUnitName(p.unitName);
}

std::string unitArg(const std::string &path) {
  if (path.find_first_of(" \t\"'\\%$") == std::string::npos)
    return path;
  std::string out = "\"";
  for (char c : path) {
    if (c == '\\' || c == '"')
      out += '\\';
    if (c == '%' || c == '$')
      out += c;
    out += c;
  }
  return out + "\"";
}

std::string shellVar(const std::string &name, const std::string &value) {
  return name + "=" + util::shellQuote(value) + "\n";
}

} // namespace

std::string renderSystemdUnit(const FrpsPaths &paths) {
  if (!validLayout(paths))
    return "";
  auto bin = unitArg(paths.binLink);
  auto config = unitArg(paths.confFile);
  return "[Unit]\n"
         "Description=Wushang FRP Server\n"
         "After=network-online.target\n"
         "Wants=network-online.target\n\n"
         "[Service]\n"
         "Type=simple\n"
         "ExecStartPre=" +
         bin + " verify -c " + config +
         "\n"
         "ExecStart=" +
         bin + " -c " + config +
         "\n"
         "Restart=on-failure\n"
         "RestartSec=5\n"
         "LimitNOFILE=1048576\n"
         "UMask=0077\n"
         "NoNewPrivileges=true\n"
         "PrivateTmp=true\n"
         "ProtectSystem=full\n"
         "ProtectHome=true\n"
         "StandardOutput=null\n"
         "StandardError=null\n\n"
         "[Install]\n"
         "WantedBy=multi-user.target\n";
}

std::string buildInstallScript(const std::string &version, const std::string &arch,
                               const std::string &mirrorBase, const FrpsPaths &paths) {
  const auto download = frpDownloadUrl(version, arch, mirrorBase);
  const auto checksums = frpChecksumsUrl(version, mirrorBase);
  const auto unit = renderSystemdUnit(paths);
  if (download.empty() || checksums.empty() || unit.empty())
    return "";
  std::string script = "#!/bin/sh\nset -eu\numask 077\n";
  script += shellVar("root", paths.rootDir);
  script += shellVar("versions", paths.versionsDir);
  script += shellVar("version", normalizeFrpVersion(version));
  script += shellVar("bin", paths.binLink);
  script += shellVar("conf", paths.confFile);
  script += shellVar("unit", paths.unitFile);
  script += shellVar("service", paths.unitName);
  script += shellVar("asset", frpAssetName(version, arch));
  script += shellVar("download", download);
  script += shellVar("checksums", checksums);
  script += R"SH(
# The panel initializes the config privately before launching this job.
[ -f "$conf" ] && [ ! -L "$conf" ] || { echo 'Missing or unsafe frps config' >&2; exit 1; }
install -d -m 0755 -- "$root" "$versions"
exec 9>"$root/.install.lock"
flock -n 9
target="$versions/$version/frps"
[ ! -L "$versions/$version" ] && [ ! -L "$target" ] && [ ! -L "$unit" ] || exit 1
[ ! -e "$bin" ] || [ -L "$bin" ] || exit 1
previous=''
if [ -L "$bin" ]; then previous=$(readlink -- "$bin"); fi
was_active=0
was_enabled=0
if systemctl is-active --quiet "$service"; then was_active=1; fi
if systemctl is-enabled --quiet "$service"; then was_enabled=1; fi
work=$(mktemp -d "$versions/.install.XXXXXXXX")
prepared=0
unit_changed=0
rollback() {
  # A reinstall may replace the file underneath the previous symlink.
  if [ -f "$work/old-frps" ]; then
    mv -Tf -- "$work/old-frps" "$target"
  else
    rm -f -- "$target"
  fi
  rm -f -- "$bin.tmp"
  if [ -n "$previous" ]; then
    ln -s -- "$previous" "$bin.tmp" && mv -Tf -- "$bin.tmp" "$bin"
  else
    rm -f -- "$bin"
  fi
  if [ "$unit_changed" = 1 ]; then
    if [ "$was_active" = 0 ]; then systemctl stop "$service"; fi
    if [ "$was_enabled" = 0 ]; then systemctl disable "$service"; fi
    if [ -f "$work/old-unit" ]; then
      cp -p -- "$work/old-unit" "$unit.tmp" && mv -Tf -- "$unit.tmp" "$unit"
    else
      rm -f -- "$unit"
    fi
    systemctl daemon-reload
    if [ "$was_active" = 1 ]; then systemctl restart "$service"; fi
  fi
}
cleanup() {
  rc=$?
  trap - EXIT HUP INT TERM
  set +e
  if [ "$rc" -ne 0 ] && [ "$prepared" = 1 ]; then
    rollback
    echo 'frps upgrade failed; rollback attempted' >&2
  fi
  rm -rf -- "$work"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 180 -o "$work/archive" "$download"
curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 30 -o "$work/sums" "$checksums"
expected=$(awk -v asset="$asset" '
  { sub(/\r$/, "") }
  NF == 2 && ($2 == asset || $2 == "*" asset) {
    if (length($1) != 64 || $1 ~ /[^0-9a-fA-F]/) exit 1
    count++; print tolower($1)
  }
  END { if (count != 1) exit 1 }
' "$work/sums")
(cd "$work" && printf '%s  archive\n' "$expected" | sha256sum -c - >/dev/null)
python3 - "$work/archive" "$work/frps" <<'FRPS_EXTRACT'
import os, shutil, sys, tarfile

with tarfile.open(sys.argv[1], "r:gz") as archive:
    binary = None
    for member in archive:
        name = member.name
        if not name or name.startswith("/") or "\\" in name or ".." in name.split("/"):
            raise SystemExit("Unsafe frp archive path")
        if member.isdir():
            continue
        if not member.isfile():
            raise SystemExit("Unsafe frp archive member")
        if name == "frps" or name.endswith("/frps"):
            if binary is not None or not 0 < member.size <= 256 * 1024 * 1024:
                raise SystemExit("Invalid frps binary")
            binary = member
    if binary is None:
        raise SystemExit("Missing frps binary")
    with archive.extractfile(binary) as src, open(sys.argv[2], "xb") as dst:
        shutil.copyfileobj(src, dst)
    os.chmod(sys.argv[2], 0o755)
FRPS_EXTRACT
cat >"$work/service" <<'FRPS_UNIT'
)SH";
  script += unit;
  script += R"SH(FRPS_UNIT
install -d -m 0755 -- "$versions/$version"
if [ -f "$target" ]; then ln -- "$target" "$work/old-frps"; fi
if [ -f "$unit" ]; then cp -p -- "$unit" "$work/old-unit"; fi
prepared=1
mv -Tf -- "$work/frps" "$target"
rm -f -- "$bin.tmp"
ln -s -- "$target" "$bin.tmp"
mv -Tf -- "$bin.tmp" "$bin"
"$bin" verify -c "$conf" >/dev/null 2>&1
rm -f -- "$unit.tmp"
install -m 0644 -- "$work/service" "$unit.tmp"
unit_changed=1
mv -Tf -- "$unit.tmp" "$unit"
systemctl daemon-reload
systemctl enable "$service"
systemctl restart "$service"
systemctl is-active --quiet "$service"
)SH";
  return script;
}

std::string buildUninstallScript(bool purgeConfig, const FrpsPaths &paths) {
  if (!validLayout(paths))
    return "";
  std::string script = "#!/bin/sh\nset -eu\n";
  script += shellVar("service", paths.unitName);
  script += shellVar("unit", paths.unitFile);
  script += shellVar("root", paths.rootDir);
  script += R"SH(if [ -d "$root" ]; then
  exec 9>"$root/.install.lock"
  flock -n 9
fi
if [ -f "$unit" ]; then
  systemctl stop "$service"
  systemctl disable "$service"
fi
rm -f -- "$unit"
systemctl daemon-reload
rm -rf -- "$root"
)SH";
  if (purgeConfig)
    script += "rm -rf -- " + util::shellQuote(paths.confDir) + " " + util::shellQuote(paths.logDir) + "\n";
  return script;
}

namespace {

bool prepareDirectories(const FrpsPaths &paths, std::string &err) {
  auto prepare = [](const std::string &path, int mode) {
    struct stat st{};
    return safePath(path) && (util::isDir(path) || util::mkdirp(path)) && ::lstat(path.c_str(), &st) == 0 &&
           S_ISDIR(st.st_mode) && ::chmod(path.c_str(), mode) == 0;
  };
  if (!safePath(paths.confFile) || !prepare(paths.confDir, 0700) || !prepare(paths.logDir, 0755))
    return fail(err, "Could not prepare frps directories");
  return true;
}

struct Snapshot {
  bool exists = false;
  std::string text;
};

bool loadFile(const FrpsPaths &paths, Snapshot &file, bool allowMissing, std::string &err) {
  err.clear();
  struct stat st{};
  if (::lstat(paths.confFile.c_str(), &st) != 0) {
    if (allowMissing && errno == ENOENT)
      return true;
    return fail(err, "Cannot access frps configuration");
  }
  if (!S_ISREG(st.st_mode) || !util::readFileFull(paths.confFile, file.text, kConfigLimit))
    return fail(err, "Cannot read complete frps configuration");
  file.exists = true;
  return true;
}

bool verifyFile(const FrpsPaths &paths, const std::string &file) {
  return util::execArgs({paths.binLink, "verify", "-c", file}, 15).code == 0;
}

// Called under configMutex with the same snapshot used to resolve placeholders.
bool storeConfig(const FrpsPaths &paths, const Snapshot &old, const std::string &text, std::string &err) {
  Document candidate;
  if (util::trim(text).empty() || !parseDocument(text, candidate) || candidate.cfg.clientSecret == kKeep ||
      candidate.cfg.webServerPass == kKeep)
    return fail(err, "Invalid frps TOML or unresolved placeholder");
  if (!validateConfig(candidate.cfg, err) || !prepareDirectories(paths, err))
    return false;
  if (old.exists) {
    Document previous;
    if (!parseDocument(old.text, previous))
      return fail(err, "Cannot safely update existing frps TOML");
    if ((!previous.cfg.clientSecret.empty() && candidate.cfg.clientSecret.empty()) ||
        (!previous.cfg.webServerPass.empty() && candidate.cfg.webServerPass.empty()))
      return fail(err, "Use the keep placeholder or provide a replacement");
    if (!util::writeFileAtomic(paths.confFile + ".bak", old.text, 0600))
      return fail(err, "Could not back up frps configuration");
  }

  const auto tmp = paths.confFile + "." + util::randomHex(12) + ".toml";
  if (!util::writeFileAtomic(tmp, text, 0600))
    return fail(err, "Could not stage frps configuration");
  if (util::exists(paths.binLink) && !verifyFile(paths, tmp)) {
    ::unlink(tmp.c_str());
    return fail(err, "frps configuration verification failed");
  }
  // link() publishes a new file without overwriting a concurrently created config.
  int result = old.exists ? ::rename(tmp.c_str(), paths.confFile.c_str())
                          : ::link(tmp.c_str(), paths.confFile.c_str());
  if (!old.exists || result != 0)
    ::unlink(tmp.c_str());
  if (result != 0)
    return fail(err, "Could not publish frps configuration");
  return true;
}

bool serviceState(const FrpsPaths &paths, const std::string &query) {
  return validUnitName(paths.unitName) &&
         util::execArgs({"systemctl", query, "--quiet", paths.unitName}, 5).code == 0;
}

} // namespace

bool ensureInitialConfig(const FrpsPaths &paths, std::string &err) {
  std::lock_guard<std::mutex> lock(configMutex);
  Snapshot old;
  if (!loadFile(paths, old, true, err))
    return false;
  if (old.exists) {
    if (!prepareDirectories(paths, err))
      return false;
    if (::chmod(paths.confFile.c_str(), 0600) != 0)
      return fail(err, "Cannot secure frps configuration");
    return true;
  }
  auto cfg = defaultConfig(true);
  if (cfg.clientSecret.empty() || cfg.webServerPass.empty())
    return fail(err, "Cannot initialize frps credentials");
  cfg.logTo = paths.logFile;
  return storeConfig(paths, old, renderConfigToml(cfg), err);
}

bool readConfig(const FrpsPaths &paths, FrpsConfig &out, std::string &rawRedacted, std::string &err) {
  std::lock_guard<std::mutex> lock(configMutex);
  rawRedacted.clear();
  Snapshot file;
  if (!loadFile(paths, file, false, err))
    return false;
  Document doc;
  if (!parseDocument(file.text, doc))
    return fail(err, "Unsupported or invalid frps TOML");
  auto redacted = redactClientVerifyToml(file.text);
  Document filtered;
  if (!parseDocument(redacted, filtered) || filtered.client.present() != doc.client.present() ||
      filtered.web.present() != doc.web.present())
    return fail(err, "Cannot safely redact frps TOML");
  const std::string keep = kKeep;
  rawRedacted = replaceValues(std::move(redacted), filtered, &keep, &keep);
  out = std::move(doc.cfg);
  return true;
}

bool writeConfig(const FrpsPaths &paths, const FrpsConfig &cfg, std::string &err) {
  std::lock_guard<std::mutex> lock(configMutex);
  if (!validateConfig(cfg, err))
    return false;
  Snapshot old;
  if (!loadFile(paths, old, true, err))
    return false;
  auto next = cfg;
  if (old.exists) {
    Document previous;
    if (!parseDocument(old.text, previous))
      return fail(err, "Cannot safely update existing frps TOML");
    if (next.clientSecret.empty() || next.clientSecret == kKeep)
      next.clientSecret = previous.cfg.clientSecret;
    if (next.webServerPass.empty() || next.webServerPass == kKeep)
      next.webServerPass = previous.cfg.webServerPass;
  }
  return storeConfig(paths, old, renderConfigToml(next), err);
}

bool writeRawConfig(const FrpsPaths &paths, const std::string &incomingToml, std::string &err) {
  std::lock_guard<std::mutex> lock(configMutex);
  Snapshot old;
  if (!loadFile(paths, old, true, err))
    return false;
  return storeConfig(paths, old, mergeRedactedToml(incomingToml, old.text), err);
}

bool rotateClientSecret(const FrpsPaths &paths, std::string &maskedOut, std::string &err) {
  std::lock_guard<std::mutex> lock(configMutex);
  maskedOut.clear();
  Snapshot file;
  if (!loadFile(paths, file, false, err))
    return false;
  Document doc;
  if (!parseDocument(file.text, doc))
    return fail(err, "Cannot safely rotate invalid frps TOML");
  const auto replacement = generateSecret(20);
  if (replacement.empty())
    return fail(err, "Could not generate frps credential");
  std::string updated;
  if (doc.client.present()) {
    updated = replaceValues(file.text, doc, &replacement, nullptr);
  } else {
    appendClientVerifyToml(updated, replacement);
    updated += "\n" + file.text;
  }
  if (!storeConfig(paths, file, updated, err))
    return false;
  maskedOut = masked(replacement);
  return true;
}

std::string detectVersion(const FrpsPaths &paths) {
  if (!util::exists(paths.binLink))
    return "";
  auto result = util::execArgs({paths.binLink, "--version"}, 5);
  if (result.code != 0)
    return "";
  std::istringstream stream(result.out);
  std::string word;
  while (stream >> word)
    if (validFrpVersion(word))
      return normalizeFrpVersion(word);
  return "";
}

bool isServiceActive(const FrpsPaths &paths) { return serviceState(paths, "is-active"); }

bool isServiceEnabled(const FrpsPaths &paths) { return serviceState(paths, "is-enabled"); }

Json statusJson(const FrpsPaths &paths) {
  Json out = Json::object();
  out["installed"] = util::exists(paths.binLink);
  out["version"] = detectVersion(paths);
  out["active"] = isServiceActive(paths);
  out["enabled"] = isServiceEnabled(paths);
  out["service"] = paths.unitName;
  out["config_exists"] = util::exists(paths.confFile);
  out["config_file"] = paths.confFile;
  out["log_file"] = paths.logFile;
  out["ports"] = Json::array();
  FrpsConfig cfg;
  std::string ignored, err;
  if (readConfig(paths, cfg, ignored, err)) {
    out["config"] = configToPublicJson(cfg);
    for (const auto &port : configuredPorts(cfg))
      out["ports"].push(port);
  }
  return out;
}

bool controlService(const std::string &action, std::string &out, std::string &err, const FrpsPaths &paths) {
  out.clear();
  err.clear();
  if (action == "verify") {
    if (!util::exists(paths.binLink) || !verifyFile(paths, paths.confFile))
      return fail(err, "frps configuration verification failed");
  } else {
    if (!validUnitName(paths.unitName) || (action != "start" && action != "stop" && action != "restart" &&
                                           action != "enable" && action != "disable"))
      return fail(err, "Invalid frps service action");
    if (util::execArgs({"systemctl", action, paths.unitName}, 30).code != 0)
      return fail(err, "frps service action failed");
  }
  // Verification diagnostics may quote the input file. Only return fixed status text.
  out = "ok";
  return true;
}

} // namespace panel::frps
