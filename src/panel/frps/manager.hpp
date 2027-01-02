#pragma once
#include "json.hpp"
#include <string>
#include <vector>

namespace panel::frps {

inline constexpr auto kAdminDisabled = "已检测到运行中的 FRPS，但尚未开启本地管理 "
                                       "API（webServer）。可点击“一键开启管理 API”启用实时连接与流量监控。";

namespace detail {
bool validHttpUrl(const std::string &url);
}

struct FrpsPaths {
  std::string rootDir = "/www/server/frps";
  std::string versionsDir = "/www/server/frps/versions";
  std::string binLink = "/www/server/frps/frps";
  std::string confDir = "/etc/frps";
  std::string confFile = "/etc/frps/frps.toml";
  std::string logDir = "/var/log/frps";
  std::string logFile = "/var/log/frps/frps.log";
  std::string unitFile = "/etc/systemd/system/wushang-frps.service";
  std::string unitName = "wushang-frps.service";
  bool managed = true;
  std::string discoverySource = "default";
};

bool parseExecStartFrps(const std::string &execStart, const std::string &workDir, std::string &binOut,
                        std::string &confOut);
bool parseSystemdUnitFrps(const std::string &unitText, std::string &binOut, std::string &confOut);
FrpsPaths resolveFrpsPaths();
std::vector<int> parseListeningPorts(const std::string &ss, const std::vector<std::string> &names,
                                     int pid = 0);

struct FrpsConfig {
  int bindPort = 7000;
  int vhostHTTPPort = 0;
  int vhostHTTPSPort = 0;
  int kcpBindPort = 0;
  int quicBindPort = 0;
  std::string subDomainHost;
  std::string webServerAddr = "127.0.0.1";
  int webServerPort = 7500;
  bool webServerConfigured = false;
  std::string webServerUser = "admin";
  std::string webServerPass;
  std::string clientSecret;
  std::string logTo = "/var/log/frps/frps.log";
  std::string logLevel = "info";
  int logMaxDays = 7;
  bool enablePrometheus = false;
};

std::string mapFrpArch(const std::string &machine);
bool validFrpVersion(const std::string &ver);
std::string normalizeFrpVersion(const std::string &ver);
std::string frpAssetName(const std::string &version, const std::string &arch);
std::string frpDownloadUrl(const std::string &version, const std::string &arch,
                           const std::string &mirrorBase = "");
std::string frpChecksumsUrl(const std::string &version, const std::string &mirrorBase = "");
std::string parseSha256ForAsset(const std::string &checksumsText, const std::string &assetName);
bool parseFrpReleasesJson(const std::string &body, Json &out, std::string &err);

FrpsConfig defaultConfig(bool withSecrets = false);
bool validateConfig(const FrpsConfig &cfg, std::string &err);
std::string renderConfigToml(const FrpsConfig &cfg);
enum class ConfigPatch { Form, Admin, Gateway };
std::string patchConfigToml(const std::string &existingToml, const FrpsConfig &cfg,
                            ConfigPatch patch = ConfigPatch::Form);
FrpsConfig parseConfigToml(const std::string &tomlText);
std::string mergeRedactedToml(const std::string &incomingToml, const std::string &existingToml);
Json configToPublicJson(const FrpsConfig &cfg);
std::vector<std::string> configuredPorts(const FrpsConfig &cfg);

std::string renderSystemdUnit(const FrpsPaths &paths = FrpsPaths());
// Call ensureInitialConfig before running the script. Invalid inputs produce an empty script.
std::string buildInstallScript(const std::string &version, const std::string &arch,
                               const std::string &mirrorBase, const FrpsPaths &paths = FrpsPaths());
std::string buildUninstallScript(bool purgeConfig, const FrpsPaths &paths = FrpsPaths());

std::string detectVersion(const FrpsPaths &paths = resolveFrpsPaths());
bool isServiceActive(const FrpsPaths &paths = resolveFrpsPaths());
bool isServiceEnabled(const FrpsPaths &paths = resolveFrpsPaths());
Json statusJson(const FrpsPaths &paths = resolveFrpsPaths());
bool ensureInitialConfig(const FrpsPaths &paths, std::string &err);
bool readConfig(const FrpsPaths &paths, FrpsConfig &out, std::string &rawRedacted, std::string &err);
// Private snapshot for a serialized edit/rollback. Never return this text to an API client.
bool readConfigSnapshot(const FrpsPaths &paths, std::string &text, std::string &err,
                        FrpsConfig *form = nullptr);
bool writeConfig(const FrpsPaths &paths, const FrpsConfig &cfg, std::string &err);
bool writeConfigPatch(const FrpsPaths &paths, const std::string &expected, const FrpsConfig &cfg,
                      ConfigPatch patch, std::string &err);
bool writeRawConfig(const FrpsPaths &paths, const std::string &incomingToml, std::string &err);
bool rotateClientSecret(const FrpsPaths &paths, std::string &maskedOut, std::string &err);
bool controlService(const std::string &action, std::string &out, std::string &err,
                    const FrpsPaths &paths = resolveFrpsPaths());
bool fetchLatestReleases(
    Json &out, std::string &err,
    const std::string &apiUrl = "https://api.github.com/repos/fatedier/frp/releases?per_page=12");

} // namespace panel::frps
