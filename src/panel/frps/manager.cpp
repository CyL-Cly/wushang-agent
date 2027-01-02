#include "frps/manager.hpp"
#include "frps/client.hpp"
#include "store.hpp"
#include "util.hpp"
#include <curl/curl.h>
#include "frps/protocol_fields.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string_view>
#include <thread>
#include <chrono>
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
    return "https://github.com/fatedier/frp/releases/download/" + tag + "/";
  if (!util::startsWith(base, "https://") || !detail::validHttpUrl(base))
    return "";
  if (base.back() == '/')
    base.pop_back();
  if (base.find_first_of("/?#@", 8) != std::string::npos)
    return "";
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
  // Keep accepting the old argument, but never delegate verification to the archive mirror.
  if (!mirrorBase.empty() && downloadBase(version, mirrorBase).empty())
    return "";
  auto base = downloadBase(version, "");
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
    cfg.webServerConfigured = true;
    cfg.clientSecret = generateSecret(20);
    cfg.webServerPass = generateSecret(20);
  }
  return cfg;
}

bool validateConfig(const FrpsConfig &cfg, std::string &err) {
  err.clear();
  if (!util::validPort(cfg.bindPort) || !util::validPort(cfg.webServerPort, !cfg.webServerConfigured))
    return fail(err, "Invalid bind or admin port");
  auto checkPorts = [&](std::initializer_list<int> ports) {
    std::set<int> used;
    for (int port : ports) {
      if (!util::validPort(port, true))
        return fail(err, "Invalid frps port");
      if (port && !used.insert(port).second)
        return fail(err, "Duplicate frps port");
    }
    return true;
  };
  if (!checkPorts({cfg.bindPort, cfg.webServerConfigured ? cfg.webServerPort : 0, cfg.vhostHTTPPort,
                   cfg.vhostHTTPSPort}) ||
      !checkPorts({cfg.kcpBindPort, cfg.quicBindPort}))
    return false;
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
                   cfg.webServerConfigured ? cfg.webServerPort : 0})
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
  if (cfg.webServerConfigured) {
    out += "\n";
    add("webServer.addr", tomlQuote(cfg.webServerAddr));
    add("webServer.port", std::to_string(cfg.webServerPort));
    add("webServer.user", tomlQuote(cfg.webServerUser));
    add("webServer.password", tomlQuote(cfg.webServerPass));
  }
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

struct Assignment {
  Span key, value;
  bool local = false;
};

struct Secret {
  Span value;
  bool keep;
};

struct Document {
  FrpsConfig cfg;
  Span client;
  std::map<std::string, Secret> secrets;
  std::map<std::string, Assignment> fields;
  std::map<std::string, Span> tables;
  size_t rootEnd = 0;
  std::vector<Span> duplicates;
};

bool managedTable(const std::string &name) {
  return name == "webserver" || name == "metricsserver" || name == "prometheus" || name == "log" ||
         name == "dashboard" || name == "metrics" || name == "server" || isClientVerifyTable(name);
}

// Apply edits against the original offsets. Insertions precede replacements at the same offset.
struct Edit {
  Span span;
  std::string text;
};

std::string applyEdits(const std::string &source, std::vector<Edit> edits) {
  std::stable_sort(edits.begin(), edits.end(), [](const Edit &a, const Edit &b) {
    return a.span.pos == b.span.pos ? a.span.length < b.span.length : a.span.pos < b.span.pos;
  });
  std::string out;
  size_t pos = 0;
  for (const auto &edit : edits) {
    out.append(source, pos, edit.span.pos - pos);
    out += edit.text;
    pos = edit.span.pos + edit.span.length;
  }
  out.append(source, pos);
  return out;
}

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

bool stripComment(std::string &line, int &brackets) {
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
    } else if (!quote && (c == '[' || c == ']')) {
      brackets += c == '[' ? 1 : -1;
      if (brackets < 0)
        return false;
    }
  }
  return !quote;
}

bool parseDocument(const std::string &text, Document &doc, bool forPatch = false) {
  if (text.size() > kConfigLimit || text.find('\0') != std::string::npos)
    return false;
  auto &cfg = doc.cfg;
  cfg.clientSecret = extractClientVerifySecret(text);
  doc.rootEnd = text.size();
  std::string section;
  bool inVerifyTable = false;
  int brackets = 0;
  size_t next = 0;
  while (next < text.size()) {
    const auto start = next;
    auto eol = text.find('\n', start);
    next = eol == std::string::npos ? text.size() : eol + 1;
    auto line = text.substr(start, eol - start);
    if (!line.empty() && line.back() == '\r')
      line.pop_back();
    const bool continuation = brackets > 0;
    if (std::any_of(line.begin(), line.end(), [](char c) { return c != '\t' && control(c); }) ||
        !stripComment(line, brackets))
      return false;
    const auto trimmed = util::trim(line);
    if (trimmed.empty() || continuation)
      continue;
    if (trimmed.front() == '[') {
      const bool array = util::startsWith(trimmed, "[[");
      const size_t edge = array ? 2 : 1;
      if (trimmed.size() <= edge * 2 || !util::endsWith(trimmed, array ? "]]" : "]") ||
          !barePath(trimmed.substr(edge, trimmed.size() - edge * 2), section))
        return false;
      if (brackets != 0)
        return false;
      doc.rootEnd = std::min(doc.rootEnd, start);
      section = util::lower(section);
      inVerifyTable = isClientVerifyTable(section);
      if (managedTable(section)) {
        if (array || doc.tables.count(section))
          return false;
        doc.tables[section] = {start, next - start};
      }
      continue;
    }

    const auto eq = line.find('=');
    std::string field;
    if (eq == std::string::npos || !barePath(line.substr(0, eq), field))
      return false;
    if (!section.empty())
      field = section + "." + field;
    field = util::lower(field);
    const auto begin = line.find_first_not_of(" \t", eq + 1);
    if (begin == std::string::npos)
      return false;
    const auto value = util::trim(line.substr(begin));
    const Span span{start + begin, value.size()};
    // Inline tables for managed sections could bypass per-field validation and redaction.
    const bool managed = managedTable(field.substr(0, field.find('.')));
    if (value.empty() || managedTable(field) || (managed && (value.front() == '{' || value.front() == '[')))
      return false;
    if (brackets && (field != "allowports" || value.front() != '['))
      return false;
    const auto canonical = field + " = " + value;
    // Let the protocol helper distinguish the private assignment from its table siblings,
    // including when the actual value is empty or a literal TOML string.
    const bool client = (isClientVerifyLine(canonical) || inVerifyTable || isClientVerifyLine(trimmed)) &&
                        !extractClientVerifySecret(field + " = " + tomlQuote("probe") + "\n").empty();
    const bool password = field == "password" || util::endsWith(field, ".password");
    int *number = nullptr;
    std::string *str = nullptr;
    std::string extra;
    if (client)
      str = &cfg.clientSecret;
    else if (field == "bindport")
      number = &cfg.bindPort;
    else if (field == "vhosthttpport")
      number = &cfg.vhostHTTPPort;
    else if (field == "vhosthttpsport")
      number = &cfg.vhostHTTPSPort;
    else if (field == "kcpbindport")
      number = &cfg.kcpBindPort;
    else if (field == "quicbindport")
      number = &cfg.quicBindPort;
    else if (field == "subdomainhost")
      str = &cfg.subDomainHost;
    else if (field == "webserver.addr")
      str = &cfg.webServerAddr;
    else if (field == "webserver.port")
      number = &cfg.webServerPort;
    else if (field == "webserver.user")
      str = &cfg.webServerUser;
    else if (field == "webserver.password")
      str = &cfg.webServerPass;
    else if (password)
      str = &extra;
    else if (field == "log.to")
      str = &cfg.logTo;
    else if (field == "log.level")
      str = &cfg.logLevel;
    else if (field == "log.maxdays")
      number = &cfg.logMaxDays;
    else if (field == "enableprometheus") {
      if (value != "true" && value != "false")
        return false;
    } else if (!managed) {
      continue; // Keep unrelated frps settings verbatim for the binary to verify.
    }
    const size_t key = line.find_first_not_of(" \t");
    const Assignment assignment{
        {start + key, line.find_last_not_of(" \t", eq - 1) + 1 - key}, span, !section.empty()};
    if (!doc.fields.emplace(field, assignment).second) {
      // A form can repair duplicate public fields, but must never guess between secrets.
      if (!forPatch || client || password || (!number && !str && field != "enableprometheus"))
        return false;
      doc.duplicates.push_back({start + key, begin + value.size() - key});
      continue;
    }
    if ((number && !parseNumber(value, *number)) || (str && !stringValue(value, *str)))
      return false;
    if (field == "webserver.port")
      cfg.webServerConfigured = cfg.webServerPort > 0;
    if (field == "enableprometheus")
      cfg.enablePrometheus = value == "true";
    if (client)
      doc.client = span;
    if (client || password)
      doc.secrets[field] = {span, *str == kKeep};
  }
  // Never hand a raw editor a value we recognized but cannot safely replace.
  return brackets == 0 && (cfg.clientSecret.empty() || doc.client.present());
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
  std::vector<Edit> edits;
  for (const auto &[field, secret] : incoming.secrets) {
    if (!secret.keep)
      continue;
    if (edits.empty() && !parseDocument(existingToml, old))
      return "";
    const auto found = old.secrets.find(field);
    if (found == old.secrets.end() || found->second.keep)
      return "";
    const auto span = found->second.value;
    edits.push_back({secret.value, existingToml.substr(span.pos, span.length)});
  }
  return applyEdits(incomingToml, std::move(edits));
}

std::string patchConfigToml(const std::string &existingToml, const FrpsConfig &cfg, ConfigPatch patch) {
  Document old, desired;
  if (!parseDocument(existingToml, old, patch == ConfigPatch::Form))
    return "";
  auto next = cfg;
  if (!isLoopbackHost(next.webServerAddr))
    next.webServerAddr = "127.0.0.1";
  if (next.clientSecret.empty() || next.clientSecret == kKeep)
    next.clientSecret = old.cfg.clientSecret;
  if (next.webServerPass.empty() || next.webServerPass == kKeep)
    next.webServerPass = old.cfg.webServerPass;
  if (next.webServerConfigured && next.webServerPass.empty() && patch != ConfigPatch::Gateway) {
    next.webServerPass = generateSecret(20);
    if (next.webServerPass.empty())
      return "";
  }
  const auto rendered = renderConfigToml(next);
  if (!parseDocument(rendered, desired))
    return "";

  std::vector<Edit> edits;
  for (const auto &span : old.duplicates)
    edits.push_back({span, ""});
  for (const auto &[group, header] : old.tables) {
    if (!(group == "webserver" && next.webServerConfigured && patch != ConfigPatch::Gateway) &&
        !(group == "log" && patch == ConfigPatch::Form))
      continue;
    const auto open = existingToml.find('[', header.pos);
    const auto close = existingToml.find(']', open);
    edits.push_back({{open + 1, close - open - 1}, group == "webserver" ? "webServer" : "log"});
  }
  // Dotted root assignments must precede the first table. Where a table already
  // exists, insert local keys just after its header to avoid redefining it.
  std::map<size_t, std::string> missing;
  const std::string newline = existingToml.find("\r\n") == std::string::npos ? "\n" : "\r\n";
  for (const auto &[field, item] : desired.fields) {
    const auto dot = field.find('.');
    const auto group = field.substr(0, dot);
    if (patch == ConfigPatch::Admin && group != "webserver")
      continue;
    if (patch == ConfigPatch::Gateway &&
        !(field == "vhosthttpport" && next.vhostHTTPPort != old.cfg.vhostHTTPPort) &&
        !(field == "vhosthttpsport" && next.vhostHTTPSPort != old.cfg.vhostHTTPSPort))
      continue;
    const auto table = old.tables.find(group);
    const auto found = old.fields.find(field);
    const bool local = table != old.tables.end();
    auto key = rendered.substr(item.key.pos, item.key.length);
    if (item.local && !local)
      key = group + "." + key;
    if (!item.local && local)
      key = key.substr(key.find('.') + 1);
    const auto value = rendered.substr(item.value.pos, item.value.length);
    if (found != old.fields.end() && found->second.local == local) {
      // An existing protocol method or sibling is owned by the user's configuration.
      if (isClientVerifyTable(group) && item.value.pos != desired.client.pos)
        continue;
      const auto &original = found->second;
      edits.push_back({original.key, key});
      edits.push_back({original.value, value});
    } else {
      // A dotted alias followed by a differently cased table must become one TOML table.
      if (found != old.fields.end()) {
        const auto &original = found->second;
        edits.push_back(
            {{original.key.pos, original.value.pos + original.value.length - original.key.pos}, ""});
      }
      const size_t pos = local ? table->second.pos + table->second.length : old.rootEnd;
      missing[pos] += key + " = " + value + newline;
    }
  }
  for (auto &[pos, block] : missing) {
    if (pos && existingToml[pos - 1] != '\n')
      block.insert(0, newline);
    edits.push_back({{pos, 0}, std::move(block)});
  }
  return applyEdits(existingToml, std::move(edits));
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
  out["web_server_configured"] = cfg.webServerConfigured;
  out["web_server_enabled"] = cfg.webServerConfigured && cfg.webServerPort > 0;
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
    if (!alnum(c) && c != '.' && c != '-' && c != '_' && c != '@')
      return false;
  return true;
}

bool validLayout(const FrpsPaths &p) {
  if (!p.managed)
    return safePath(p.binLink) && std::filesystem::path(p.binLink).filename() == "frps" &&
           safePath(p.confFile) && p.binLink != p.confFile && p.binLink + ".bak" != p.confFile &&
           (p.unitName.empty() || validUnitName(p.unitName)) &&
           (p.unitFile.empty() || (safePath(p.unitFile) && p.unitFile != p.confFile));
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

namespace {
namespace fs = std::filesystem;

// Parse arguments without interpreting shell expansions or executing unit contents.
bool splitExec(const std::string &line, std::vector<std::string> &args) {
  char quote = 0;
  bool escape = false, started = false;
  std::string arg;
  for (unsigned char c : line) {
    if (control(c))
      return false;
    if (escape) {
      arg += c;
      escape = false;
    } else if (c == '\\' && quote != '\'') {
      escape = true;
    } else if (quote) {
      if (c == quote)
        quote = 0;
      else
        arg += c;
    } else if (c == '"' || c == '\'') {
      quote = c;
    } else if (c == ' ') {
      if (started)
        args.push_back(std::move(arg));
      arg.clear();
      started = false;
      continue;
    } else {
      arg += c;
    }
    started = true;
  }
  if (quote || escape)
    return false;
  if (started)
    args.push_back(std::move(arg));
  return !args.empty();
}

bool parseFrpsArgs(const std::vector<std::string> &args, const std::string &dir, std::string &binOut,
                   std::string &confOut) {
  if (args.empty() || std::any_of(dir.begin(), dir.end(), control))
    return false;
  for (const auto &arg : args)
    if (std::any_of(arg.begin(), arg.end(), control))
      return false;
  fs::path bin(args.front());
  if (bin.filename() != "frps")
    return false;
  if (bin.is_relative())
    bin = fs::path(dir) / bin;
  bin = bin.lexically_normal();
  if (!safePath(bin.string()))
    return false;
  std::string conf;
  for (size_t i = 1; i < args.size(); ++i) {
    const auto &arg = args[i];
    if (arg == "-c" || arg == "--config") {
      if (!conf.empty() || ++i == args.size())
        return false;
      conf = args[i];
    } else if (util::startsWith(arg, "--config=") || util::startsWith(arg, "-c=")) {
      if (!conf.empty())
        return false;
      conf = arg.substr(arg.find('=') + 1);
    } else {
      if (arg == "verify" || arg == "--version" || arg == "-v")
        return false;
      continue;
    }
    if (conf.empty() || conf.front() == '-' || conf.find_first_of("$%") != std::string::npos)
      return false;
    const auto base = dir.empty() ? bin.parent_path() : fs::path(dir);
    conf = (base / conf).lexically_normal().string();
    if (!safePath(conf) || conf == bin.string())
      return false;
  }
  binOut = bin.string();
  confOut = conf;
  return true;
}

std::string unitValue(const std::string &s) {
  auto value = util::trim(s);
  if (!value.empty() && (value.front() == '"' || value.front() == '\'')) {
    std::vector<std::string> args;
    if (!splitExec(value, args) || args.size() != 1)
      return "";
    return args.front();
  }
  return value;
}

} // namespace

bool parseExecStartFrps(const std::string &execStart, const std::string &workDir, std::string &binOut,
                        std::string &confOut) {
  if (std::any_of(execStart.begin(), execStart.end(), control))
    return false;
  auto line = util::trim(execStart);
  // systemctl show formats ExecStart as a structure. path= remains authoritative with @argv0.
  std::string executable;
  if (!line.empty() && line.front() == '{') {
    const auto argv = line.find("argv[]=");
    const auto path = line.find("path=");
    if (argv == std::string::npos || path == std::string::npos || path >= argv)
      return false;
    executable = unitValue(line.substr(path + 5, line.find(';', path) - path - 5));
    const auto end = line.find(" ;", argv);
    if (end == std::string::npos || fs::path(executable).filename() != "frps")
      return false;
    line = line.substr(argv + 7, end - argv - 7);
  }
  line.erase(0, line.find_first_not_of("-@+!"));
  std::vector<std::string> args;
  if (!splitExec(line, args))
    return false;
  if (!executable.empty())
    args.front() = executable;
  return parseFrpsArgs(args, workDir, binOut, confOut);
}

bool parseSystemdUnitFrps(const std::string &unitText, std::string &binOut, std::string &confOut) {
  std::string dir, command, section, pending;
  for (const auto &raw : util::splitLines(unitText)) {
    auto line = util::trim(raw);
    if (line.empty() || line.front() == '#' || line.front() == ';')
      continue;
    line = pending + line;
    pending.clear();
    if (line.back() == '\\') {
      pending = line.substr(0, line.size() - 1) + " ";
      continue;
    }
    if (line.front() == '[') {
      section = line;
      continue;
    }
    const auto eq = line.find('=');
    if ((!section.empty() && section != "[Service]") || eq == std::string::npos)
      continue;
    auto name = util::trim(line.substr(0, eq)), value = util::trim(line.substr(eq + 1));
    if (name == "WorkingDirectory") {
      if (!value.empty() && value.front() == '-')
        value.erase(0, 1);
      dir = unitValue(value);
    } else if (name == "ExecStart") {
      command = value;
    }
  }
  return pending.empty() && parseExecStartFrps(command, dir, binOut, confOut);
}

namespace {
bool executableFile(const std::string &bin) {
  struct stat st{};
  return safePath(bin) && fs::path(bin).filename() == "frps" && ::stat(bin.c_str(), &st) == 0 &&
         S_ISREG(st.st_mode) && ::access(bin.c_str(), X_OK) == 0;
}

std::string configFor(const std::string &bin) {
  const auto sibling = (fs::path(bin).parent_path() / "frps.toml").string();
  for (const auto &path : {sibling, std::string("/etc/frps/frps.toml"), std::string("/etc/frp/frps.toml")})
    if (util::exists(path))
      return path;
  return sibling;
}

FrpsPaths externalPaths(const std::string &bin, const std::string &conf, const std::string &source,
                        const std::string &name = "", const std::string &unit = "") {
  FrpsPaths p;
  p.managed = false;
  p.discoverySource = source;
  p.binLink = bin;
  p.rootDir = fs::path(bin).parent_path().string();
  p.confFile = conf.empty() ? configFor(bin) : conf;
  p.confDir = fs::path(p.confFile).parent_path().string();
  p.unitName = name;
  p.unitFile = unit;
  return p;
}

std::string fragmentPath(const std::string &show) {
  for (const auto &line : util::splitLines(show))
    if (util::startsWith(line, "FragmentPath="))
      return unitValue(line.substr(13));
  return "";
}

std::string showUnit(const std::string &unit) {
  return util::execArgs(
             {"systemctl", "show", unit, "-p", "ExecStart", "-p", "WorkingDirectory", "-p", "FragmentPath"},
             4)
      .out;
}

std::string procLink(const fs::path &path) {
  std::error_code ec;
  return fs::read_symlink(path, ec).string();
}

// A process name is not authority to run arbitrary code as the panel user. For
// non-root daemons, only accept root-controlled files and their parent directories.
bool trustedProcPath(fs::path path) {
  while (!path.empty()) {
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0 || st.st_uid != 0 || S_ISLNK(st.st_mode) ||
        (st.st_mode & (S_IWGRP | S_IWOTH)))
      return false;
    if (path == path.root_path())
      return true;
    path = path.parent_path();
  }
  return false;
}

int findProcess(const std::string &selected, FrpsPaths *discovered = nullptr) {
  std::error_code ec;
  fs::directory_iterator it("/proc", ec), end;
  for (; !ec && it != end; it.increment(ec)) {
    const auto dir = it->path();
    int pid = 0;
    if (!parseNumber(dir.filename().string(), pid) || pid <= 0)
      continue;
    const auto exe = procLink(dir / "exe");
    if (exe.empty())
      continue;
    if (!selected.empty()) {
      std::error_code matchError;
      if (!fs::equivalent(exe, selected, matchError))
        continue;
      if (!discovered)
        return pid;
    }
    struct stat st{};
    if (!discovered || ::stat(dir.c_str(), &st) != 0)
      continue;
    const auto cmdline = util::readSmall((dir / "cmdline").string(), 65536);
    if (cmdline.empty() || cmdline.back() != '\0')
      continue;
    auto args = util::split(cmdline, '\0', true);
    if (args.empty())
      continue;
    const auto cwd = procLink(dir / "cwd");
    if (fs::path(exe).filename() == "frps") {
      args.front() = exe;
    } else {
      const auto argv0 = (fs::path(cwd) / args.front()).lexically_normal();
      std::error_code matchError;
      if (argv0.filename() != "frps" || !fs::equivalent(argv0, exe, matchError))
        continue;
      args.front() = argv0.string();
    }
    std::string bin, conf;
    if (parseFrpsArgs(args, cwd, bin, conf) && executableFile(bin)) {
      auto candidate =
          externalPaths(selected.empty() ? bin : selected, conf, selected.empty() ? "proc" : "path");
      if (st.st_uid != 0 && (!trustedProcPath(bin) || !trustedProcPath(candidate.confFile) ||
                             fs::path(candidate.confFile).extension() != ".toml"))
        continue;
      *discovered = std::move(candidate);
      return pid;
    }
  }
  return 0;
}

} // namespace

FrpsPaths resolveFrpsPaths() {
  FrpsPaths paths;
  const auto binOverride = getSetting("frps_bin_path");
  const auto confOverride = getSetting("frps_conf_path");
  const auto unitOverride = getSetting("frps_unit_name");
  std::string bin, conf;
  if (!binOverride.empty() || !confOverride.empty() || !unitOverride.empty()) {
    const auto name = validUnitName(unitOverride) ? unitOverride : std::string();
    const auto show = name.empty() ? std::string() : showUnit(name);
    parseSystemdUnitFrps(show, bin, conf);
    if (!binOverride.empty())
      bin = binOverride;
    if (bin.empty())
      bin = paths.binLink;
    if (!confOverride.empty())
      conf = confOverride;
    if (executableFile(bin) && (conf.empty() || safePath(conf))) {
      auto unit = fragmentPath(show);
      if (unit.empty() && !name.empty())
        unit = "/etc/systemd/system/" + name;
      return externalPaths(bin, conf, "override", name, unit);
    }
  }

  if (util::exists(paths.binLink) || util::exists(paths.unitFile)) {
    paths.discoverySource = "managed";
    return paths;
  }

  std::vector<std::string> units;
  const auto listing =
      util::execArgs({"systemctl", "list-units", "--type=service", "--all", "--plain", "--no-legend"}, 5);
  std::vector<std::string> inactive;
  for (const auto &line : util::splitLines(listing.out)) {
    std::istringstream row(line);
    std::string name, load, active;
    if (row >> name >> load >> active && validUnitName(name) &&
        util::lower(name).find("frp") != std::string::npos)
      (active == "active" ? units : inactive).push_back(name);
  }
  units.insert(units.end(), {"frps.service", paths.unitName});
  units.insert(units.end(), inactive.begin(), inactive.end());
  std::set<std::string> checked;
  for (const auto &name : units) {
    if (!checked.insert(name).second)
      continue;
    const auto show = showUnit(name);
    const auto file = fragmentPath(show);
    std::string text;
    if ((parseSystemdUnitFrps(show, bin, conf) ||
         (safePath(file) && util::readFileFull(file, text, kConfigLimit) &&
          parseSystemdUnitFrps(text, bin, conf))) &&
        executableFile(bin))
      return externalPaths(bin, conf, "systemd", name, file);
  }
  for (const auto *file : {"/etc/systemd/system/frps.service", "/lib/systemd/system/frps.service",
                           "/usr/lib/systemd/system/frps.service"}) {
    std::string text;
    if (util::readFileFull(file, text, kConfigLimit) && parseSystemdUnitFrps(text, bin, conf) &&
        executableFile(bin))
      return externalPaths(bin, conf, "systemd", "frps.service", file);
  }
  for (const auto *path :
       {"/usr/local/frp/frps", "/usr/local/bin/frps", "/usr/bin/frps", "/opt/frp/frps", "/opt/frps/frps"})
    if (executableFile(path)) {
      // An explicitly supplied -c wins over a stale sibling file.
      auto known = externalPaths(path, "", "path");
      findProcess(path, &known);
      return known;
    }
  findProcess("", &paths);
  return paths;
}

std::vector<int> parseListeningPorts(const std::string &ss, const std::vector<std::string> &names, int pid) {
  std::set<int> ports;
  for (const auto &line : util::splitLines(ss)) {
    const bool owner = pid > 0 ? line.find("pid=" + std::to_string(pid) + ",") != std::string::npos
                               : std::any_of(names.begin(), names.end(), [&](const auto &name) {
                                   return line.find("(\"" + name + "\",pid=") != std::string::npos;
                                 });
    if (!owner)
      continue;
    std::istringstream row(line);
    std::string state, rx, tx, local;
    row >> state;
    // ss omits the protocol column for a TCP-only query.
    if (state == "tcp" || state == "udp")
      row >> state;
    if ((state != "LISTEN" && state != "UNCONN") || !(row >> rx >> tx >> local))
      continue;
    const auto colon = local.rfind(':');
    int port = 0;
    if (colon != std::string::npos && parseNumber(local.substr(colon + 1), port) && util::validPort(port))
      ports.insert(port);
  }
  return {ports.begin(), ports.end()};
}

std::string renderSystemdUnit(const FrpsPaths &paths) {
  if (!paths.managed || !validLayout(paths))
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
  const auto checksums = frpChecksumsUrl(version);
  const auto unit = renderSystemdUnit(paths);
  if (download.empty() || checksums.empty() || !validLayout(paths) || (paths.managed && unit.empty()))
    return "";
  std::string script = "#!/bin/sh\nset -eu\numask 077\n";
  if (paths.managed) {
    script += shellVar("root", paths.rootDir);
    script += shellVar("versions", paths.versionsDir);
    script += shellVar("version", normalizeFrpVersion(version));
  }
  script += shellVar("bin", paths.binLink);
  script += shellVar("conf", paths.confFile);
  script += shellVar("unit", paths.unitFile);
  script += shellVar("service", paths.unitName);
  script += shellVar("asset", frpAssetName(version, arch));
  script += shellVar("download", download);
  script += shellVar("fallback_download", "https://gh-proxy.com/" + frpDownloadUrl(version, arch));
  script += shellVar("checksums", checksums);
  script += shellVar("release_api",
                     "https://api.github.com/repos/fatedier/frp/releases/tags/" + normalizeFrpVersion(version));
  script += R"SH(
# The panel initializes the config privately before launching this job.
[ -f "$conf" ] && [ ! -L "$conf" ] || { echo 'Missing or unsafe frps config' >&2; exit 1; }
)SH";
  if (paths.managed) {
    script += R"SH(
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
  # Retain the original hard link until the old service is back up.
  if [ -f "$work/old-frps" ]; then
    ln -- "$work/old-frps" "$work/restore-frps" || return 1
    mv -Tf -- "$work/restore-frps" "$target" || return 1
  fi
  rm -f -- "$bin.tmp" || return 1
  if [ -n "$previous" ]; then
    ln -s -- "$previous" "$bin.tmp" || return 1
    mv -Tf -- "$bin.tmp" "$bin" || return 1
  else
    rm -f -- "$bin" || return 1
  fi
  if [ "$unit_changed" = 1 ]; then
    if [ "$was_active" = 0 ]; then systemctl stop "$service" || return 1; fi
    if [ "$was_enabled" = 0 ]; then systemctl disable "$service" || return 1; fi
    if [ -f "$work/old-unit" ]; then
      cp -p -- "$work/old-unit" "$unit.tmp" || return 1
      mv -Tf -- "$unit.tmp" "$unit" || return 1
    else
      rm -f -- "$unit" || return 1
    fi
    systemctl daemon-reload || return 1
    if [ "$was_active" = 1 ]; then
      systemctl restart "$service" || return 1
      sleep 2
      systemctl is-active --quiet "$service" || return 1
    fi
  fi
  if [ ! -f "$work/old-frps" ]; then rm -f -- "$target" || return 1; fi
}
cleanup() {
  rc=$?
  trap - EXIT HUP INT TERM
  set +e
  if [ "$rc" -ne 0 ] && [ "$prepared" = 1 ]; then
    if ! rollback; then
      echo "WARNING: frps rollback failed; backups retained in $work" >&2
      exit "$rc"
    fi
    echo 'frps upgrade failed; rollback completed' >&2
  fi
  rm -rf -- "$work"
  exit "$rc"
}
)SH";
  } else {
    script += R"SH(
[ -f "$bin" ] && [ -x "$bin" ] || exit 1
exec 9<"$bin"
flock -n 9
work=$(mktemp -d)
backup="$bin.bak"
stage=''
prepared=0
restarting=0
was_active=0
rollback() {
  # Copy, never move, the backup: even a failed recovery leaves it intact.
  cp -aT --remove-destination -- "$backup" "$stage" || return 1
  mv -Tf -- "$stage" "$bin" || return 1
  if [ "$restarting" = 1 ]; then
    if [ "$was_active" = 1 ]; then
      systemctl restart "$service" || return 1
      sleep 2
      systemctl is-active --quiet "$service" || return 1
    else
      systemctl stop "$service" || return 1
    fi
  fi
}
cleanup() {
  rc=$?
  trap - EXIT HUP INT TERM
  set +e
  if [ "$rc" -ne 0 ] && [ "$prepared" = 1 ]; then
    if ! rollback; then
      echo 'WARNING: frps rollback failed; .bak retained' >&2
    fi
  fi
  if [ -n "$stage" ]; then rm -f -- "$stage"; fi
  rm -rf -- "$work"
  exit "$rc"
}
)SH";
  }
  script += R"SH(
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
echo 'Fetching official frp SHA-256 digest from GitHub...'
expected=''
if curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 3 --max-filesize 2097152 \
  -H 'User-Agent: wushang-panel' --retry 1 --connect-timeout 6 --max-time 15 \
  -o "$work/release.json" "$release_api"; then
  expected=$(python3 - "$work/release.json" "$asset" <<'FRPS_DIGEST' || true
import json, re, sys
data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
asset = sys.argv[2]
for item in data.get("assets", []):
    if item.get("name") == asset:
        digest = str(item.get("digest") or "")
        if digest.lower().startswith("sha256:"):
            hx = digest[7:].strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", hx):
                print(hx)
                break
FRPS_DIGEST
)
fi
if [ -z "$expected" ]; then
  if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-filesize 1048576 \
    --retry 1 --connect-timeout 6 --max-time 20 -o "$work/sums" "$checksums"; then
    echo 'Cannot fetch official frp checksums from GitHub; installation aborted' >&2
    exit 1
  fi
  expected=$(awk -v asset="$asset" '
    { sub(/\r$/, "") }
    NF == 2 && ($2 == asset || $2 == "*" asset) {
      if (length($1) != 64 || $1 ~ /[^0-9a-fA-F]/) exit 1
      count++; print tolower($1)
    }
    END { if (count != 1) exit 1 }
  ' "$work/sums")
fi
if [ -z "$expected" ]; then
  echo 'Cannot fetch official frp checksums from GitHub; installation aborted' >&2
  exit 1
fi
echo 'Downloading frp archive...'
if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-filesize 268435456 \
  --connect-timeout 5 --speed-limit 65536 --speed-time 5 --max-time 20 -o "$work/archive" "$download"; then
  if [ "$fallback_download" = "$download" ]; then
    echo 'Failed to download frp archive; installation aborted' >&2
    exit 1
  fi
  echo 'Direct download timed out or stalled; trying gh-proxy fallback (official SHA-256 still required)...'
  rm -f -- "$work/archive"
  curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-filesize 268435456 \
    --retry 2 --retry-all-errors --connect-timeout 10 --max-time 120 -o "$work/archive" "$fallback_download"
fi
echo 'Verifying SHA-256 against official GitHub digest...'
(cd "$work" && printf '%s  archive\n' "$expected" | sha256sum -c - >/dev/null)
echo 'SHA-256 verified; extracting frps binary...'
python3 - "$work/archive" "$work/frps" <<'FRPS_EXTRACT'
import os, shutil, sys, tarfile

with tarfile.open(sys.argv[1], "r:gz") as archive:
    binary = None
    total = 0
    for count, member in enumerate(archive, 1):
        total += member.size
        if count > 256 or member.size < 0 or total > 512 * 1024 * 1024:
            raise SystemExit("frp archive exceeds extraction limits")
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
)SH";
  if (!paths.managed) {
    script += R"SH(
stage=$(mktemp "$bin.tmp.XXXXXXXX")
cp -aT --remove-destination -- "$bin" "$stage"
mv -Tf -- "$stage" "$backup"
stage=$(mktemp "$bin.tmp.XXXXXXXX")
install -m 0755 -- "$work/frps" "$stage"
prepared=1
mv -Tf -- "$stage" "$bin"
"$bin" verify -c "$conf" >/dev/null 2>&1
if [ -n "$service" ] && { [ -f "$unit" ] || [ "$(systemctl show -p LoadState --value "$service")" = loaded ]; }; then
  if systemctl is-active --quiet "$service"; then was_active=1; fi
  restarting=1
  systemctl restart "$service"
  sleep 2
  systemctl is-active --quiet "$service"
fi
)SH";
    return script;
  }
  script += "cat >\"$work/service\" <<'FRPS_UNIT'\n";
  script += unit;
  script += R"SH(FRPS_UNIT
install -d -m 0755 -- "$versions/$version"
if [ -n "$previous" ]; then ln -s -- "$previous" "$work/old-link"; fi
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
sleep 2
systemctl is-active --quiet "$service"
)SH";
  return script;
}

std::string buildUninstallScript(bool purgeConfig, const FrpsPaths &paths) {
  if (!validLayout(paths))
    return "";
  std::string script = "#!/bin/sh\nset -eu\n";
  if (!paths.managed) {
    if (!paths.unitName.empty()) {
      script += shellVar("service", paths.unitName);
      script += "systemctl stop \"$service\"\nsystemctl disable \"$service\"\n";
      if (paths.unitName.find("frp") != std::string::npos &&
          paths.unitFile == "/etc/systemd/system/" + paths.unitName)
        script += "rm -f -- " + util::shellQuote(paths.unitFile) + "\nsystemctl daemon-reload\n";
    }
    script += "rm -f -- " + util::shellQuote(paths.binLink) + "\n";
    if (purgeConfig)
      script += "rm -f -- " + util::shellQuote(paths.confFile) + "\n";
    return script;
  }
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
  if (!paths.managed) {
    if (!safePath(paths.confFile) || !util::isDir(paths.confDir))
      return fail(err, "External frps configuration directory is unavailable");
    return true; // Never chmod a shared directory such as /etc or /usr/local/bin.
  }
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
  if (util::trim(text).empty() || !parseDocument(text, candidate) ||
      std::any_of(candidate.secrets.begin(), candidate.secrets.end(),
                  [](const auto &entry) { return entry.second.keep; }))
    return fail(err, "Invalid frps TOML or unresolved placeholder");
  if (!validateConfig(candidate.cfg, err) || !prepareDirectories(paths, err))
    return false;
  if (old.exists) {
    Document previous;
    if (!parseDocument(old.text, previous, true))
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
    if (!paths.managed)
      return true;
    if (::chmod(paths.confFile.c_str(), 0600) != 0)
      return fail(err, "Cannot secure frps configuration");
    return true;
  }
  if (!paths.managed)
    return fail(err, "External frps configuration is missing");
  auto cfg = defaultConfig(true);
  if (cfg.clientSecret.empty() || cfg.webServerPass.empty())
    return fail(err, "Cannot initialize frps credentials");
  cfg.logTo = paths.logFile;
  return storeConfig(paths, old, renderConfigToml(cfg), err);
}

bool readConfigSnapshot(const FrpsPaths &paths, std::string &text, std::string &err, FrpsConfig *form) {
  std::lock_guard<std::mutex> lock(configMutex);
  Snapshot file;
  if (!loadFile(paths, file, false, err))
    return false;
  if (form) {
    Document doc;
    if (!parseDocument(file.text, doc, true))
      return fail(err, "Cannot safely update existing frps TOML");
    *form = std::move(doc.cfg);
  }
  text = std::move(file.text);
  return true;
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
  std::vector<Edit> edits;
  for (const auto &entry : doc.secrets)
    edits.push_back({entry.second.value, tomlQuote(kKeep)});
  auto redacted = applyEdits(file.text, std::move(edits));
  Document filtered;
  if (!parseDocument(redacted, filtered) || filtered.secrets.size() != doc.secrets.size())
    return fail(err, "Cannot safely redact frps TOML");
  for (const auto &[key, secret] : filtered.secrets)
    if (!secret.keep || !doc.secrets.count(key))
      return fail(err, "Cannot safely redact frps TOML");
  rawRedacted = std::move(redacted);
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
  return storeConfig(paths, old, old.exists ? patchConfigToml(old.text, cfg) : renderConfigToml(cfg), err);
}

bool writeConfigPatch(const FrpsPaths &paths, const std::string &expected, const FrpsConfig &cfg,
                      ConfigPatch patch, std::string &err) {
  std::lock_guard<std::mutex> lock(configMutex);
  Snapshot old;
  if (!loadFile(paths, old, false, err))
    return false;
  if (old.text != expected)
    return fail(err, "FRPS 配置已被修改，请刷新后重试");
  if (!executableFile(paths.binLink))
    return fail(err, "未找到可执行的 FRPS，无法校验配置");
  return storeConfig(paths, old, patchConfigToml(old.text, cfg, patch), err);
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
    updated = applyEdits(file.text, {{doc.client, tomlQuote(replacement)}});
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
  for (const char *flag : {"-v", "--version"}) {
    auto result = util::execArgs({paths.binLink, flag}, 5);
    if (result.code != 0)
      continue;
    std::istringstream stream(result.out);
    std::string word;
    while (stream >> word)
      if (validFrpVersion(word))
        return normalizeFrpVersion(word);
  }
  return "";
}

bool isServiceActive(const FrpsPaths &paths) {
  return paths.unitName.empty() ? findProcess(paths.binLink) > 0 : serviceState(paths, "is-active");
}

bool isServiceEnabled(const FrpsPaths &paths) { return serviceState(paths, "is-enabled"); }

Json statusJson(const FrpsPaths &paths) {
  Json out = Json::object();
  const bool installed = util::exists(paths.binLink);
  int pid = 0;
  if (installed && paths.unitName.empty())
    pid = findProcess(paths.binLink);
  const bool running = pid > 0 || serviceState(paths, "is-active");
  out["installed"] = installed;
  out["version"] = detectVersion(paths);
  out["active"] = running;
  out["running"] = running;
  out["managed"] = paths.managed;
  out["discovery_source"] = paths.discoverySource;
  out["bin_path"] = paths.binLink;
  out["conf_path"] = paths.confFile;
  out["unit_name"] = paths.unitName;
  out["web_server_enabled"] = false;
  out["listening_ports"] = Json::array();
  if (running) {
    if (!pid) {
      auto main = util::execArgs({"systemctl", "show", paths.unitName, "-p", "MainPID", "--value"}, 4);
      if (!parseNumber(util::trim(main.out), pid))
        pid = 0;
    }
    auto sockets = util::execArgs({"ss", "-H", "-tulnp"}, 5);
    for (int port : parseListeningPorts(sockets.out, {"frps"}, pid))
      out["listening_ports"].push(port);
  }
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
    out["web_server_enabled"] = cfg.webServerConfigured;
    if (installed && running && !cfg.webServerConfigured) {
      out["admin_reachable"] = false;
      out["admin_error"] = kAdminDisabled;
    }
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
    if (paths.unitName.empty())
      return fail(err, "未发现可控制的 FRPS systemd 服务");
    if (!validUnitName(paths.unitName) || (action != "start" && action != "stop" && action != "restart" &&
                                           action != "enable" && action != "disable"))
      return fail(err, "Invalid frps service action");
    if (util::execArgs({"systemctl", action, paths.unitName}, 30).code != 0)
      return fail(err, "frps service action failed");
    if (action == "restart") {
      std::this_thread::sleep_for(std::chrono::seconds(2));
      if (!isServiceActive(paths))
        return fail(err, "frps did not stay active after restart");
    }
  }
  // Verification diagnostics may quote the input file. Only return fixed status text.
  out = "ok";
  return true;
}

} // namespace panel::frps
