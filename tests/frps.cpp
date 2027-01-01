#include "frps/client.hpp"
#include "frps/links.hpp"
#include "frps/manager.hpp"
#include "store.hpp"
#include "util.hpp"
#include <curl/curl.h>
#include "frps/protocol_fields.hpp"
#include <gtest/gtest.h>
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <sstream>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

using namespace panel;
using namespace panel::frps;

namespace {

TEST(FrpsReleases, ArchitectureAndVersionsAreStrict) {
  EXPECT_EQ(mapFrpArch("x86_64"), "amd64");
  EXPECT_EQ(mapFrpArch("amd64"), "amd64");
  EXPECT_EQ(mapFrpArch("aarch64"), "arm64");
  EXPECT_EQ(mapFrpArch("arm64"), "arm64");
  EXPECT_TRUE(mapFrpArch("armv7").empty());
  EXPECT_TRUE(validFrpVersion("1.2.3"));
  EXPECT_TRUE(validFrpVersion("v0.73.0"));
  EXPECT_EQ(normalizeFrpVersion("0.73.0"), "v0.73.0");
  EXPECT_EQ(normalizeFrpVersion("v0.73.0"), "v0.73.0");
  for (auto bad : {"", "v", "V1.2.3", "-1.2.3", "0.73", "v0..3", "v1.2.3.4", "0.73.0-rc1", " v0.73.0",
                   "v0.73.0\n", "0.73.0;id", "1x2x3", "../0.73.0"}) {
    EXPECT_FALSE(validFrpVersion(bad));
    EXPECT_TRUE(normalizeFrpVersion(bad).empty());
  }
  EXPECT_FALSE(validFrpVersion(std::string("1.2.3\0x", 7)));
}

TEST(FrpsReleases, DownloadUrls) {
  EXPECT_EQ(frpAssetName("v0.73.0", "amd64"), "frp_0.73.0_linux_amd64.tar.gz");
  EXPECT_EQ(frpAssetName("0.73.0", "arm64"), "frp_0.73.0_linux_arm64.tar.gz");
  EXPECT_TRUE(frpAssetName("latest", "amd64").empty());
  EXPECT_TRUE(frpAssetName("0.73.0", "other").empty());
  EXPECT_EQ(frpDownloadUrl("0.73.0", "arm64"),
            "https://github.com/fatedier/frp/releases/download/v0.73.0/frp_0.73.0_linux_arm64.tar.gz");
  EXPECT_EQ(frpChecksumsUrl("v0.73.0", "https://mirror.example/frp/"),
            "https://mirror.example/frp/v0.73.0/frp_sha256_checksums.txt");
  EXPECT_EQ(frpDownloadUrl("1.2.3", "amd64", "https://mirror.example:8443/dir"),
            "https://mirror.example:8443/dir/v1.2.3/frp_1.2.3_linux_amd64.tar.gz");
  for (auto bad : {"http://mirror", "file:///tmp", "https://", "https:///empty", "https://a b/",
                   "https://a/\n", "https://a/$()", "https://a/'", "https://a:65536", "https://a/b#c",
                   "https://a@b", "https://a/\x7f"}) {
    EXPECT_TRUE(frpDownloadUrl("1.2.3", "amd64", bad).empty());
    EXPECT_TRUE(frpChecksumsUrl("1.2.3", bad).empty());
  }
}

TEST(FrpsReleases, ExactChecksumSelection) {
  std::string asset = frpAssetName("1.2.3", "amd64");
  std::string hex(64, 'B');
  EXPECT_EQ(parseSha256ForAsset(hex + "  other\n" + hex + " *" + asset + "\r\n", asset),
            std::string(64, 'b'));
  EXPECT_EQ(parseSha256ForAsset(hex + "\t" + asset, asset), std::string(64, 'b'));
  for (const auto &bad : {hex.substr(1), hex + "0", std::string(64, 'g')})
    EXPECT_TRUE(parseSha256ForAsset(bad + "  " + asset, asset).empty());
  EXPECT_TRUE(parseSha256ForAsset(hex + "  " + asset + ".sig", asset).empty());
  EXPECT_TRUE(parseSha256ForAsset(hex + "  " + asset + " more", asset).empty());
  auto line = hex + "  " + asset + "\n";
  EXPECT_TRUE(parseSha256ForAsset(line + line, asset).empty());
}

TEST(FrpsReleases, StableReleasesFirstAndAssetFlags) {
  Json out;
  std::string err;
  ASSERT_TRUE(parseFrpReleasesJson(R"([
    {"tag_name":"v0.70.0","published_at":"2025-01-01","assets":[{"name":"frp_0.70.0_linux_arm64.tar.gz"}]},
    {"tag_name":"v0.75.0","draft":true},{"tag_name":"v0.74.0","prerelease":true},
    {"tag_name":"v0.73.0","published_at":"2026-01-01","name":"Stable","assets":[
      {"name":"frp_0.73.0_linux_amd64.tar.gz"},{"name":"frp_0.73.0_linux_arm64.tar.gz.sig"}]},
    {"tag_name":"bad"}
  ])",
                                   out, err));
  ASSERT_EQ(out.size(), 2u);
  const auto &first = out.arr().front();
  EXPECT_EQ(first.at("tag").str(), "v0.73.0");
  EXPECT_EQ(first.at("version").str(), "0.73.0");
  EXPECT_EQ(first.at("name").str(), "Stable");
  EXPECT_EQ(first.at("published_at").str(), "2026-01-01");
  EXPECT_TRUE(first.at("has_amd64").asBool());
  EXPECT_FALSE(first.at("has_arm64").asBool());
  EXPECT_TRUE(out.arr().back().at("has_arm64").asBool());
}

TEST(FrpsReleases, FallbackSingleAndErrors) {
  Json out;
  std::string err;
  ASSERT_TRUE(parseFrpReleasesJson(R"({"tag_name":"v2.0.0","prerelease":true})", out, err));
  ASSERT_EQ(out.size(), 1u);
  EXPECT_EQ(out.arr().front().at("tag").str(), "v2.0.0");
  ASSERT_TRUE(parseFrpReleasesJson(R"([{"tag_name":"v3.0.0"},{"tag_name":"v2.1.0"}])", out, err));
  ASSERT_EQ(out.size(), 2u);
  EXPECT_EQ(out.arr().front().at("tag").str(), "v3.0.0");
  EXPECT_FALSE(parseFrpReleasesJson("{not json", out, err));
  EXPECT_FALSE(err.empty());
  EXPECT_FALSE(parseFrpReleasesJson("{}", out, err));
  EXPECT_FALSE(fetchLatestReleases(out, err, "file:///invalid"));
}

TEST(FrpsConfig, DefaultsAndGeneratedValues) {
  auto plain = defaultConfig();
  std::string err;
  EXPECT_TRUE(validateConfig(plain, err));
  EXPECT_TRUE(plain.clientSecret.empty());
  EXPECT_TRUE(plain.webServerPass.empty());
  EXPECT_EQ(plain.bindPort, 7000);
  EXPECT_EQ(plain.webServerPort, 7500);
  EXPECT_EQ(plain.webServerAddr, "127.0.0.1");
  EXPECT_EQ(configuredPorts(plain), (std::vector<std::string>{"7000", "7500"}));
  auto a = defaultConfig(true);
  auto b = defaultConfig(true);
  EXPECT_FALSE(a.clientSecret.empty());
  EXPECT_FALSE(a.webServerPass.empty());
  EXPECT_TRUE(a.clientSecret != b.clientSecret && a.webServerPass != b.webServerPass);
  EXPECT_TRUE(a.clientSecret != a.webServerPass);
}

TEST(FrpsConfig, PortBoundariesAndConflicts) {
  auto cfg = defaultConfig();
  std::string err;
  cfg.bindPort = 1;
  cfg.webServerPort = 65535;
  cfg.vhostHTTPPort = 80;
  cfg.vhostHTTPSPort = 443;
  cfg.kcpBindPort = 7100;
  cfg.quicBindPort = 7200;
  EXPECT_TRUE(validateConfig(cfg, err));
  EXPECT_EQ(configuredPorts(cfg).size(), 6u);
  cfg.quicBindPort = cfg.kcpBindPort;
  EXPECT_FALSE(validateConfig(cfg, err));
  cfg.quicBindPort = 0;
  cfg.vhostHTTPSPort = cfg.webServerPort;
  EXPECT_FALSE(validateConfig(cfg, err));
  cfg.vhostHTTPSPort = 65536;
  EXPECT_FALSE(validateConfig(cfg, err));
  cfg.vhostHTTPSPort = -1;
  EXPECT_FALSE(validateConfig(cfg, err));
  cfg = defaultConfig();
  cfg.bindPort = 0;
  EXPECT_FALSE(validateConfig(cfg, err));
  cfg.bindPort = 7000;
  cfg.webServerPort = 0;
  EXPECT_FALSE(validateConfig(cfg, err));
}

TEST(FrpsConfig, ValidationProtectsAdminAndStrings) {
  auto cfg = defaultConfig();
  std::string err;
  cfg.webServerAddr = "0.0.0.0";
  EXPECT_FALSE(validateConfig(cfg, err));
  cfg.webServerAddr = "::1";
  cfg.subDomainHost = "frp.dev-example.org";
  for (auto level : {"trace", "debug", "info", "warn", "error"}) {
    cfg.logLevel = level;
    EXPECT_TRUE(validateConfig(cfg, err));
  }
  cfg.logLevel = "notice";
  EXPECT_FALSE(validateConfig(cfg, err));
  cfg.logLevel = "info";
  for (int days : {0, 366}) {
    cfg.logMaxDays = days;
    EXPECT_FALSE(validateConfig(cfg, err));
  }
  cfg.logMaxDays = 365;
  for (auto domain : {"*", ".bad", "a..b", "bad-", "a/b", "x:2", "x y", "x\nz", "https://a"}) {
    cfg.subDomainHost = domain;
    EXPECT_FALSE(validateConfig(cfg, err));
  }
  cfg.subDomainHost.clear();
  for (auto *s : {&cfg.webServerUser, &cfg.webServerPass, &cfg.clientSecret, &cfg.logTo}) {
    s->push_back('\0');
    EXPECT_FALSE(validateConfig(cfg, err));
    s->pop_back();
    s->push_back('\n');
    EXPECT_FALSE(validateConfig(cfg, err));
    s->pop_back();
  }
  EXPECT_TRUE(validateConfig(cfg, err));
}

TEST(FrpsConfig, RenderParseRoundTrip) {
  auto cfg = defaultConfig(true);
  cfg.bindPort = 7010;
  cfg.vhostHTTPPort = 8080;
  cfg.vhostHTTPSPort = 8443;
  cfg.kcpBindPort = 7200;
  cfg.quicBindPort = 7300;
  cfg.webServerAddr = "::1";
  cfg.webServerPort = 7501;
  cfg.webServerUser = "ops #\"team\"\\user";
  cfg.webServerPass += " #\"\\";
  cfg.subDomainHost = "frp.example.org";
  cfg.logTo = "/tmp/log #1";
  cfg.logMaxDays = 15;
  cfg.logLevel = "debug";
  cfg.enablePrometheus = true;
  auto text = renderConfigToml(cfg);
  auto parsed = parseConfigToml(text);
  EXPECT_TRUE(configToPublicJson(parsed).dump() == configToPublicJson(cfg).dump());
  EXPECT_TRUE(parsed.webServerPass == cfg.webServerPass);
  EXPECT_TRUE(parsed.clientSecret == cfg.clientSecret);
  EXPECT_TRUE(extractClientVerifySecret(text) == cfg.clientSecret);
}

TEST(FrpsConfig, TablesCommentsAndQuotes) {
  std::string text = "bindPort = 7111 # outer\n";
  auto cfg = defaultConfig(true);
  appendClientVerifyToml(text, cfg.clientSecret);
  text += R"(
[webServer] # admin
addr = "::1"
port = 7511 # dashboard
user = 'ops # team'
password = "quoted \"#\" path\\foo" # trailing
[log]
to = "/tmp/log#1"
level = 'warn'
maxDays = 31
)";
  auto parsed = parseConfigToml(text);
  EXPECT_EQ(parsed.bindPort, 7111);
  EXPECT_EQ(parsed.webServerPort, 7511);
  EXPECT_EQ(parsed.webServerAddr, "::1");
  EXPECT_EQ(parsed.webServerUser, "ops # team");
  EXPECT_TRUE(parsed.webServerPass == "quoted \"#\" path\\foo");
  EXPECT_TRUE(parsed.clientSecret == cfg.clientSecret);
  EXPECT_EQ(parsed.logTo, "/tmp/log#1");
  EXPECT_EQ(parsed.logLevel, "warn");
  EXPECT_EQ(parsed.logMaxDays, 31);
}

TEST(FrpsConfig, InvalidManagedValuesFailClosed) {
  std::string err;
  for (auto text : {"bindPort = 123abc", "bindPort = 7000\nbindPort = 7011", "webServer.port = 999999999999",
                    "webServer.addr = \"0.0.0.0\"", "webServer = {addr = '0.0.0.0'}", "log.level = \"info",
                    "enablePrometheus = 1", "log.maxDays = 2.0", "webServer.user = \"bad\\nname\""})
    EXPECT_FALSE(validateConfig(parseConfigToml(text), err));
}

TEST(FrpsConfig, RestoreOnlyManagedPlaceholders) {
  auto cfg = defaultConfig(true);
  cfg.webServerPass += "#\"\\";
  auto existing = renderConfigToml(cfg);
  auto modified = cfg;
  modified.webServerUser = "__KEEP__";
  modified.webServerPass = modified.clientSecret = "__KEEP__";
  auto incoming = renderConfigToml(modified) + "# unchanged\n";
  auto merged = mergeRedactedToml(incoming, existing);
  auto parsed = parseConfigToml(merged);
  EXPECT_TRUE(parsed.clientSecret == cfg.clientSecret);
  EXPECT_TRUE(parsed.webServerPass == cfg.webServerPass);
  EXPECT_EQ(parsed.webServerUser, "__KEEP__");
  EXPECT_TRUE(util::endsWith(merged, "# unchanged\n"));
  std::string table;
  appendClientVerifyToml(table, "__KEEP__");
  table += "\n[webServer]\n password = '__KEEP__'  # keep this comment\n";
  auto restored = mergeRedactedToml(table, existing);
  EXPECT_TRUE(parseConfigToml(restored).webServerPass == cfg.webServerPass);
  EXPECT_TRUE(parseConfigToml(restored).clientSecret == cfg.clientSecret);
  EXPECT_TRUE(util::endsWith(restored, "  # keep this comment\n"));
  EXPECT_TRUE(mergeRedactedToml(table, "").empty());
  auto replacement = renderConfigToml(defaultConfig(true));
  EXPECT_TRUE(mergeRedactedToml(replacement, existing) == replacement);
}

// Build a table-form fixture from the protocol helper without depending on private field names.
std::string verificationTable(const std::string &value) {
  std::string fixture;
  appendClientVerifyToml(fixture, value);
  std::istringstream input(fixture);
  std::string line, table;
  while (std::getline(input, line)) {
    line = util::trim(line);
    if (!line.empty() && line.front() == '[' && line.back() == ']')
      table = line.substr(1, line.size() - 2);
    if (line.find(tomlQuote(value)) == std::string::npos)
      continue;
    const auto field = util::trim(line.substr(0, line.find('=')));
    const auto dot = field.rfind('.');
    if (dot != std::string::npos)
      table = field.substr(0, dot);
    if (!isClientVerifyTable(table))
      break;
    auto name = dot == std::string::npos ? field : field.substr(dot + 1);
    return "[" + table + "]\n  " + name + " = " + tomlQuote(value) + "  # retained\n";
  }
  return "";
}

TEST(FrpsConfig, VerificationTableRoundTrip) {
  auto cfg = defaultConfig(true);
  auto original = verificationTable(cfg.clientSecret);
  auto incoming = verificationTable("__KEEP__");
  ASSERT_FALSE(original.empty());
  ASSERT_FALSE(incoming.empty());
  EXPECT_TRUE(parseConfigToml(original).clientSecret == cfg.clientSecret);
  auto merged = mergeRedactedToml(incoming, original);
  EXPECT_TRUE(merged == original);
  EXPECT_TRUE(parseConfigToml(merged).clientSecret == cfg.clientSecret);
}

TEST(FrpsConfig, PublicJsonNeverIncludesPrivateValues) {
  auto cfg = defaultConfig(true);
  auto view = configToPublicJson(cfg);
  EXPECT_TRUE(view.at("has_web_pass").asBool());
  EXPECT_TRUE(view.at("has_secret").asBool());
  EXPECT_EQ(view.at("web_user").str(), "admin");
  EXPECT_FALSE(view.at("secret_masked").str().empty());
  EXPECT_TRUE(view.dump().find(cfg.clientSecret) == std::string::npos);
  EXPECT_TRUE(view.dump().find(cfg.webServerPass) == std::string::npos);
  EXPECT_FALSE(configToPublicJson(defaultConfig()).at("has_secret").asBool());
}

TEST(FrpsScripts, UnitAndServiceRules) {
  auto unit = renderSystemdUnit();
  for (const auto *line :
       {"ExecStart=/www/server/frps/frps -c /etc/frps/frps.toml",
        "ExecStartPre=/www/server/frps/frps verify -c /etc/frps/frps.toml", "Restart=on-failure",
        "RestartSec=5", "LimitNOFILE=1048576", "UMask=0077", "NoNewPrivileges=true"})
    EXPECT_NE(unit.find(line), std::string::npos);
  FrpsPaths paths;
  paths.binLink = "/tmp/frps dir/frps";
  EXPECT_NE(renderSystemdUnit(paths).find("ExecStart=\"/tmp/frps dir/frps\""), std::string::npos);
  paths.binLink += "\nOther=bad";
  EXPECT_TRUE(renderSystemdUnit(paths).empty());
  std::string out, err;
  EXPECT_FALSE(controlService("start;id", out, err));
  EXPECT_TRUE(out.empty());
}

TEST(FrpsScripts, InstallChecksBeforeSwitchAndRestoresOnFailure) {
  auto script = buildInstallScript("v0.73.0", "amd64", "");
  ASSERT_FALSE(script.empty());
  auto verifyHash = script.find("sha256sum -c");
  auto extract = script.find("tarfile.open");
  auto move = script.find("mv -Tf -- \"$bin.tmp\" \"$bin\"", extract);
  auto verify = script.find("\"$bin\" verify -c \"$conf\"");
  auto restart = script.find("systemctl restart", verify);
  ASSERT_NE(restart, std::string::npos);
  EXPECT_LT(verifyHash, extract);
  EXPECT_LT(extract, move);
  EXPECT_LT(move, verify);
  EXPECT_LT(verify, restart);
  for (auto part :
       {"curl -fsSL", "frp_sha256_checksums.txt", "name.startswith(\"/\")", "\"..\" in name.split",
        "member.isfile()", "archive.extractfile(binary)", "0o755", "trap cleanup EXIT", "rollback",
        "old-frps", "ln -s -- \"$previous\"", "systemctl enable", "systemctl daemon-reload"})
    EXPECT_NE(script.find(part), std::string::npos);
  EXPECT_EQ(script.find("extractall"), std::string::npos);
  EXPECT_EQ(script.find("cat \"$conf\""), std::string::npos);
  EXPECT_EQ(script.find(">\"$conf\""), std::string::npos);
  EXPECT_TRUE(buildInstallScript("1.2.3;id", "amd64", "").empty());
  EXPECT_TRUE(buildInstallScript("1.2.3", "amd64 && id", "").empty());
  EXPECT_TRUE(buildInstallScript("1.2.3", "amd64", "https://mirror/$(id)").empty());
  FrpsPaths paths;
  paths.rootDir = "/tmp/frps '$(id)'";
  auto quoted = buildInstallScript("0.73.0", "arm64", "", paths);
  EXPECT_NE(quoted.find("root=" + util::shellQuote(paths.rootDir) + "\n"), std::string::npos);
  paths.unitName = "frps.service;id";
  EXPECT_TRUE(buildInstallScript("1.2.3", "amd64", "", paths).empty());
}

TEST(FrpsScripts, PurgeIsExplicit) {
  const auto keep = buildUninstallScript(false);
  const auto purge = buildUninstallScript(true);
  for (auto part : {"systemctl stop", "systemctl disable", "systemctl daemon-reload", "/www/server/frps",
                    "rm -f -- \"$unit\"", "rm -rf -- \"$root\""})
    EXPECT_NE(keep.find(part), std::string::npos);
  for (auto dir : {"/etc/frps", "/var/log/frps"}) {
    EXPECT_EQ(keep.find(dir), std::string::npos);
    EXPECT_NE(purge.find(dir), std::string::npos);
  }
  FrpsPaths paths;
  paths.confDir = "/";
  EXPECT_TRUE(buildUninstallScript(true, paths).empty());
  paths.confDir = "/tmp/../etc";
  EXPECT_TRUE(buildUninstallScript(true, paths).empty());
}

TEST(FrpsClient, LoopbackAndPathGuards) {
  auto cfg = defaultConfig();
  EXPECT_TRUE(isLoopbackHost("127.0.0.1"));
  EXPECT_TRUE(isLoopbackHost("::1"));
  EXPECT_TRUE(isLoopbackHost("localhost"));
  EXPECT_EQ(buildAdminUrl(cfg, "/api/serverinfo"), "http://127.0.0.1:7500/api/serverinfo");
  cfg.webServerAddr = "::1";
  EXPECT_EQ(buildAdminUrl(cfg, "/api/proxy/tcp"), "http://[::1]:7500/api/proxy/tcp");
  for (auto bad : {"", "api/serverinfo", "//api/test", "/api", "/other", "/api/../../x", "/api/a#b",
                   "/api/a?b", "/api/%2e%2e/x", "/api/a b", "/api/a\tb", "/api/a\nb", "/api/a\\b"})
    EXPECT_TRUE(buildAdminUrl(cfg, bad).empty());
  cfg.webServerPort = 0;
  EXPECT_TRUE(buildAdminUrl(cfg, "/api/test").empty());
  cfg.webServerPort = 7500;
  for (auto host :
       {"", "127.0.0.2", "0.0.0.0", "::", "127.0.0.1@other", "localhost.", "host", " 127.0.0.1"}) {
    EXPECT_FALSE(isLoopbackHost(host));
    cfg.webServerAddr = host;
    EXPECT_TRUE(buildAdminUrl(cfg, "/api/test").empty());
    Json out;
    std::string err;
    EXPECT_FALSE(fetchServerInfo(cfg, out, err));
    EXPECT_FALSE(fetchTraffic(cfg, "demo", out, err));
    EXPECT_FALSE(fetchProxies(cfg, "all", out, err));
  }
}

TEST(FrpsClient, ProxyNamesAndTypes) {
  for (auto type : {"tcp", "udp", "http", "https", "stcp", "sudp", "xtcp", "tcpmux"})
    EXPECT_TRUE(validProxyType(type));
  for (auto type : {"TCP", "", "all", "invalid", "tcp/test"})
    EXPECT_FALSE(validProxyType(type));
  EXPECT_TRUE(validProxyName("org/user:proxy_1@web.test-0"));
  EXPECT_TRUE(validProxyName(std::string(128, 'a')));
  EXPECT_FALSE(validProxyName(std::string(129, 'a')));
  for (auto name : {"", "two words", "bad..name", "p?x", "a#b", "%2e", "a\\b", "a\nb"})
    EXPECT_FALSE(validProxyName(name));
  Json out;
  std::string err;
  EXPECT_FALSE(fetchTraffic(defaultConfig(), "", out, err));
  EXPECT_FALSE(fetchProxies(defaultConfig(), "bad", out, err));
}

TEST(FrpsClient, ServerMetricsKeepWideCounters) {
  auto data = Json::parse(R"({"version":"0.73.0","bindPort":7001,"vhostHTTPPort":80,"vhostHTTPSPort":443,
    "subDomainHost":"example.org","totalTrafficIn":4294967297,"totalTrafficOut":88,"curConns":4,
    "clientCounts":5,"proxyTypeCount":{"tcp":12},"unrelated":true})");
  auto info = normalizeServerInfo(data);
  EXPECT_EQ(info.at("version").str(), "0.73.0");
  EXPECT_EQ(info.at("totalTrafficIn").asInt(), 4294967297LL);
  EXPECT_EQ(info.at("proxyTypeCount").at("tcp").asInt(), 12);
  EXPECT_EQ(info.at("clientCounts").asInt(), 5);
  EXPECT_FALSE(info.contains("unrelated"));
  auto empty = normalizeServerInfo(Json());
  EXPECT_TRUE(empty.at("proxyTypeCount").isObject());
  EXPECT_TRUE(empty.at("totalTrafficOut").isInt());
  EXPECT_TRUE(empty.at("version").isString());
}

TEST(FrpsClient, ProxyListFlattensRoutingMetadata) {
  auto data = Json::parse(R"({"proxies":[{"name":"demo","status":"online","clientVersion":"0.73.0",
    "curConns":7,"todayTrafficIn":4294967298,"todayTrafficOut":54,"lastStartTime":"then","lastCloseTime":"now",
    "conf":{"remotePort":13001,"localIP":"127.0.0.1","localPort":1234,"customDomains":["app.example.org"],
            "subdomain":"dev","plugin":{"private":true}}},{"name":"gone","conf":null},null]})");
  auto rows = normalizeProxyList("tcp", data);
  ASSERT_EQ(rows.size(), 2u);
  const auto &row = rows.arr().front();
  EXPECT_EQ(row.at("name").str(), "demo");
  EXPECT_EQ(row.at("type").str(), "tcp");
  EXPECT_EQ(row.at("status").str(), "online");
  EXPECT_EQ(row.at("client_version").str(), "0.73.0");
  EXPECT_EQ(row.at("today_traffic_in").asInt(), 4294967298LL);
  EXPECT_EQ(row.at("today_traffic_out").asInt(), 54);
  EXPECT_EQ(row.at("cur_conns").asInt(), 7);
  EXPECT_EQ(row.at("last_start_time").str(), "then");
  EXPECT_EQ(row.at("last_close_time").str(), "now");
  EXPECT_EQ(row.at("remote_port").asInt(), 13001);
  EXPECT_EQ(row.at("subdomain").str(), "dev");
  EXPECT_EQ(row.at("local_addr").str(), "127.0.0.1:1234");
  EXPECT_EQ(row.at("custom_domains").size(), 1u);
  EXPECT_EQ(row.at("conf").at("remotePort").asInt(), 13001);
  EXPECT_FALSE(row.at("conf").contains("plugin"));
  EXPECT_TRUE(rows.arr().back().at("custom_domains").isArray());
  EXPECT_EQ(rows.arr().back().at("remote_port").asInt(), 0);
  EXPECT_EQ(normalizeProxyList("tcp", Json()).size(), 0u);
}

TEST(FrpsClient, TrafficArrays) {
  auto raw = Json::parse(R"({"trafficIn":[1,4294967299],"trafficOut":[4,3]})");
  auto traffic = normalizeTraffic("demo", raw);
  EXPECT_EQ(traffic.at("name").str(), "demo");
  EXPECT_EQ(traffic.at("traffic_in").dump(), "[1,4294967299]");
  EXPECT_EQ(traffic.at("traffic_out").dump(), "[4,3]");
  auto missing = normalizeTraffic("demo", Json());
  EXPECT_TRUE(missing.at("traffic_in").isArray());
  EXPECT_TRUE(missing.at("traffic_out").isArray());
  EXPECT_EQ(missing.at("traffic_in").size(), 0u);
}

TEST(FrpsClient, AlternativeProxyMetadataAndMissingFields) {
  auto raw = Json::parse(R"([{"name":"demo","client_version":"1","remote_port":8123,
    "conf":{"local_ip":"::1","local_port":80,"custom_domains":["site.example.org",false]}}])");
  auto rows = normalizeProxyList("http", raw);
  ASSERT_EQ(rows.size(), 1u);
  const auto &row = rows.arr().front();
  EXPECT_EQ(row.at("client_version").str(), "1");
  EXPECT_EQ(row.at("local_addr").str(), "[::1]:80");
  EXPECT_EQ(row.at("remote_port").asInt(), 8123);
  EXPECT_EQ(row.at("custom_domains").size(), 1u);
  EXPECT_EQ(row.at("cur_conns").asInt(), 0);
  EXPECT_TRUE(row.at("last_close_time").isString());
}

TEST(FrpsLinks, SuggestTargetsAndDomains) {
  auto cfg = defaultConfig();
  EXPECT_EQ(suggestProxyTarget("tcp", 8080, cfg), "http://127.0.0.1:8080");
  EXPECT_EQ(suggestProxyTarget("tcp", 8443, cfg, "https"), "https://127.0.0.1:8443");
  EXPECT_TRUE(suggestProxyTarget("tcp", 0, cfg).empty());
  EXPECT_TRUE(suggestProxyTarget("tcp", 65536, cfg).empty());
  EXPECT_TRUE(suggestProxyTarget("tcp", 80, cfg, "file").empty());
  EXPECT_TRUE(suggestProxyTarget("udp", 8080, cfg).empty());
  EXPECT_TRUE(suggestProxyTarget("http", 8080, cfg).empty());
  EXPECT_TRUE(suggestProxyTarget("https", 8080, cfg).empty());
  cfg.vhostHTTPPort = 18080;
  cfg.vhostHTTPSPort = 18443;
  EXPECT_EQ(suggestProxyTarget("http", 8080, cfg), "http://127.0.0.1:18080");
  EXPECT_EQ(suggestProxyTarget("https", 0, cfg), "https://127.0.0.1:18443");
  Json row = Json::object();
  row["subdomain"] = "app";
  EXPECT_TRUE(suggestProxyDomain(row, cfg).empty());
  cfg.subDomainHost = "frp.example.org";
  EXPECT_EQ(suggestProxyDomain(row, cfg), "app.frp.example.org");
  row["custom_domains"] = Json::array({"first.example.org", "second.example.org"});
  EXPECT_EQ(suggestProxyDomain(row, cfg), "first.example.org");
}

TEST(FrpsLinks, ValidateTargetUrls) {
  for (auto url : {"https://example.org", "http://localhost:80/", "https://[::1]:443",
                   "http://127.0.0.1:65535", "http://a-1.example.org:8080/path"})
    EXPECT_TRUE(validTargetUrl(url));
  for (auto url : {"",
                   "ftp://a:80",
                   "http://",
                   "https:///x",
                   "http://a..b",
                   "http://a:-1",
                   "http://a:0",
                   "http://a:65536",
                   "http://a:80x",
                   "http://a:",
                   "http://a:1:2",
                   "http://999.0.0.1",
                   "http://[not-ip]",
                   "http://[::1]suffix",
                   "http://user@host",
                   "http://a b",
                   "http://a/\nb",
                   "https://a/\t",
                   "http://a/../b",
                   "http://a/;bad",
                   "http://a/#frag"})
    EXPECT_FALSE(validTargetUrl(url));
  EXPECT_FALSE(validTargetUrl(std::string("http://a\0b", 10)));
}

class TempRoot {
public:
  TempRoot() {
    auto base = std::filesystem::temp_directory_path() / ("wushang-frps-test-" + util::randomHex(12));
    if (!std::filesystem::create_directory(base))
      throw std::runtime_error("Could not create frps test directory");
    path = base.generic_string();
  }
  ~TempRoot() {
    std::error_code ignored;
    std::filesystem::remove_all(path, ignored);
  }
  TempRoot(const TempRoot &) = delete;
  TempRoot &operator=(const TempRoot &) = delete;

  FrpsPaths layout() const {
    FrpsPaths p;
    p.rootDir = path + "/install";
    p.versionsDir = p.rootDir + "/versions";
    p.binLink = p.rootDir + "/frps";
    p.confDir = path + "/config";
    p.confFile = p.confDir + "/frps.toml";
    p.logDir = path + "/log";
    p.logFile = p.logDir + "/frps.log";
    p.unitFile = path + "/wushang-frps.service";
    return p;
  }
  std::string path;
};

int permissions(const std::string &path) {
  struct stat st{};
  return ::stat(path.c_str(), &st) == 0 ? st.st_mode & 0777 : -1;
}

TEST(FrpsFiles, PrivateInitialConfigAndIdempotence) {
  TempRoot temp;
  auto paths = temp.layout();
  std::string err, text;
  ASSERT_TRUE(ensureInitialConfig(paths, err));
  EXPECT_EQ(permissions(paths.confDir), 0700);
  EXPECT_EQ(permissions(paths.logDir), 0755);
  EXPECT_EQ(permissions(paths.confFile), 0600);
  FrpsConfig initial;
  ASSERT_TRUE(readConfig(paths, initial, text, err));
  EXPECT_EQ(initial.logTo, paths.logFile);
  ASSERT_FALSE(initial.webServerPass.empty());
  ASSERT_FALSE(initial.clientSecret.empty());
  EXPECT_TRUE(text.find(initial.webServerPass) == std::string::npos);
  EXPECT_TRUE(text.find(initial.clientSecret) == std::string::npos);
  EXPECT_TRUE(parseConfigToml(text).webServerPass == "__KEEP__");
  EXPECT_TRUE(parseConfigToml(text).clientSecret == "__KEEP__");
  ASSERT_TRUE(ensureInitialConfig(paths, err));
  FrpsConfig again;
  ASSERT_TRUE(readConfig(paths, again, text, err));
  EXPECT_TRUE(again.clientSecret == initial.clientSecret);
  EXPECT_TRUE(again.webServerPass == initial.webServerPass);
}

TEST(FrpsFiles, RawEditsAndRotationPreserveUnrelatedOptions) {
  TempRoot temp;
  auto paths = temp.layout();
  std::string err, redacted;
  auto before = defaultConfig(true);
  ASSERT_TRUE(writeConfig(paths, before, err));
  FrpsConfig current;
  ASSERT_TRUE(readConfig(paths, current, redacted, err));
  std::string extra = "maxPortsPerClient = 9 # custom option\n";
  ASSERT_TRUE(writeRawConfig(paths, extra + redacted, err));
  ASSERT_TRUE(readConfig(paths, current, redacted, err));
  EXPECT_TRUE(current.clientSecret == before.clientSecret);
  EXPECT_TRUE(current.webServerPass == before.webServerPass);
  std::string display;
  ASSERT_TRUE(rotateClientSecret(paths, display, err));
  ASSERT_TRUE(readConfig(paths, current, redacted, err));
  EXPECT_TRUE(util::startsWith(redacted, extra));
  EXPECT_FALSE(display.empty());
  EXPECT_TRUE(display != current.clientSecret);
  EXPECT_TRUE(current.clientSecret != before.clientSecret);
  EXPECT_TRUE(current.webServerPass == before.webServerPass);
  EXPECT_TRUE(redacted.find(current.clientSecret) == std::string::npos);
  EXPECT_FALSE(writeRawConfig(paths, "bindPort = 7100\n", err));
  EXPECT_FALSE(writeRawConfig(paths, "webServer.addr = \"0.0.0.0\"\n", err));
  EXPECT_EQ(permissions(paths.confFile), 0600);
}

TEST(FrpsFiles, VerifyFailureKeepsOriginalAndPrivateBackup) {
  TempRoot temp;
  auto paths = temp.layout();
  auto cfg = defaultConfig(true);
  std::string err, text;
  ASSERT_TRUE(writeConfig(paths, cfg, err));
  paths.binLink = "/bin/false";
  auto next = defaultConfig();
  next.bindPort = 7012;
  EXPECT_FALSE(writeConfig(paths, next, err));
  EXPECT_FALSE(err.empty());
  EXPECT_TRUE(err.find(cfg.clientSecret) == std::string::npos);
  EXPECT_EQ(permissions(paths.confFile + ".bak"), 0600);
  FrpsConfig after;
  ASSERT_TRUE(readConfig(paths, after, text, err));
  EXPECT_EQ(after.bindPort, cfg.bindPort);
  EXPECT_TRUE(after.clientSecret == cfg.clientSecret);
  EXPECT_TRUE(after.webServerPass == cfg.webServerPass);
  paths.binLink = "/bin/true";
  ASSERT_TRUE(writeConfig(paths, next, err));
  ASSERT_TRUE(readConfig(paths, after, text, err));
  EXPECT_EQ(after.bindPort, next.bindPort);
  EXPECT_TRUE(after.clientSecret == cfg.clientSecret);
  EXPECT_TRUE(after.webServerPass == cfg.webServerPass);
}

TEST(FrpsFiles, TableEditsPreserveBothPrivateValues) {
  TempRoot temp;
  auto paths = temp.layout();
  auto cfg = defaultConfig(true);
  std::string err, view;
  std::string text = "[webServer]\n  password = " + tomlQuote(cfg.webServerPass) + " # keep\n";
  text += verificationTable(cfg.clientSecret);
  ASSERT_TRUE(writeRawConfig(paths, text, err));
  FrpsConfig current;
  ASSERT_TRUE(readConfig(paths, current, view, err));
  EXPECT_TRUE(view.find(cfg.clientSecret) == std::string::npos);
  EXPECT_TRUE(view.find(cfg.webServerPass) == std::string::npos);
  EXPECT_TRUE(view.find("# keep") != std::string::npos);
  ASSERT_TRUE(writeRawConfig(paths, "bindPort = 7011\n" + view, err));
  ASSERT_TRUE(readConfig(paths, current, view, err));
  EXPECT_EQ(current.bindPort, 7011);
  EXPECT_TRUE(current.webServerPass == cfg.webServerPass);
  EXPECT_TRUE(current.clientSecret == cfg.clientSecret);
}

void exerciseLinks() {
  TempRoot temp;
  std::string err;
  db().close();
  ASSERT_TRUE(db().open(temp.path + "/panel.db", err));
  ensureLinksSchema();
  ensureLinksSchema();
  EXPECT_TRUE(listLinks().empty());
  auto indexes = db().query("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='frps_links' "
                            "AND name LIKE 'idx_frps_links_%'");
  EXPECT_EQ(indexes.size(), 2u);
  FrpsLink input;
  input.proxyName = "demo/site";
  input.proxyType = "tcp";
  input.siteId = 4294967301LL;
  input.targetUrl = "http://127.0.0.1:8721";
  input.remotePort = 8721;
  input.domainHint = "demo.example.org";
  input.remark = "owner's site";
  const auto added = upsertLink(input);
  EXPECT_GT(added.id, 0);
  EXPECT_GT(added.createdAt, 0);
  EXPECT_EQ(added.createdAt, added.updatedAt);
  EXPECT_EQ(added.remark, input.remark);
  auto view = linkToJson(added);
  EXPECT_EQ(view.at("site_id").asInt(), input.siteId);
  EXPECT_EQ(view.at("proxy_name").str(), input.proxyName);
  EXPECT_EQ(view.at("remote_port").asInt(), input.remotePort);
  input.remark = "edited";
  input.targetUrl = "https://localhost:8721";
  auto edited = upsertLink(input);
  EXPECT_EQ(edited.id, added.id);
  EXPECT_EQ(edited.createdAt, added.createdAt);
  EXPECT_EQ(edited.targetUrl, input.targetUrl);
  EXPECT_EQ(edited.remark, input.remark);
  EXPECT_EQ(listLinks().size(), 1u);
  auto other = input;
  other.proxyName = "second";
  upsertLink(other);
  other.siteId = 2;
  auto last = upsertLink(other);
  EXPECT_EQ(listLinks().size(), 3u);
  EXPECT_EQ(listLinksForSite(input.siteId).size(), 2u);
  EXPECT_EQ(listLinksForProxy(other.proxyName).size(), 2u);
  EXPECT_TRUE(listLinksForProxy("' OR 1=1 --").empty());
  EXPECT_TRUE(deleteLink(last.id));
  EXPECT_FALSE(deleteLink(last.id));
  EXPECT_EQ(deleteLinksForProxy("second"), 1);
  EXPECT_EQ(deleteLinksForSite(input.siteId), 1);
  EXPECT_EQ(deleteLinksForSite(input.siteId), 0);
  EXPECT_TRUE(listLinks().empty());
  input.targetUrl = "file:///tmp";
  EXPECT_THROW(upsertLink(input), std::invalid_argument);
  db().close();
}

TEST(FrpsLinks, SQLiteRoundTrip) {
  // The rest of the panel tests share db(). Keep their connection in the parent.
  ASSERT_EXIT(
      {
        exerciseLinks();
        std::_Exit(::testing::Test::HasFailure() ? 1 : 0);
      },
      ::testing::ExitedWithCode(0), "");
}

} // namespace
