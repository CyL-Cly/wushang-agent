#pragma once
// Web server (OpenResty / Nginx) management helpers.
//
// Everything in here is deliberately free of side effects on the installed
// tree so it can be unit tested: path layout, module catalogue, version
// validation, `nginx -V` parsing and the configuration history store.
#include <cstdint>
#include <string>
#include <vector>

namespace panel::webserver {

struct ModuleInfo {
  const char *id;
  const char *name;
  const char *flag;
  const char *desc;
};

// Third-party addons that are downloaded and compiled in. `nginx` / `openresty`
// record which server accepts them: OpenResty bundles echo / headers-more /
// set-misc, so those are Nginx-only. `match` identifies the module in
// --add-module paths (used to report the enabled addons of an installed build).
struct AddonInfo {
  const char *id;
  const char *name;
  const char *desc;
  bool nginx;
  bool openresty;
  const char *match;
};

// Compile-time modules the panel knows how to enable.
const std::vector<ModuleInfo> &moduleCatalog();
const std::vector<AddonInfo> &addonCatalog();
bool knownModule(const std::string &id);
bool knownAddon(const std::string &id);
// True when the addon exists and can be compiled into the given server.
bool addonAvailable(const std::string &serverId, const std::string &addonId);

std::vector<std::string> defaultModules();
// Fixed configuration used when the caller does not pick modules explicitly.
std::vector<std::string> fixedModules(const std::string &id = "nginx");
std::vector<std::string> fixedAddons(const std::string &id);
// Keeps known ids only, removes duplicates, falls back to the defaults when
// nothing valid is left.
std::vector<std::string> sanitizeModules(const std::vector<std::string> &in, const std::string &id = "nginx");
std::vector<std::string> sanitizeAddons(const std::string &id, const std::vector<std::string> &in);

// Custom modules ("添加模块"): either a source directory that already exists on
// the server (absolute path) or an archive URL (.tar.gz / .tgz / .zip) fetched
// and unpacked during the build.
bool validCustomModule(const std::string &spec);
// Trims, strips a leading "--add-module=", validates and de-duplicates. Returns
// false and fills err for the first invalid entry.
bool normalizeCustomModules(const std::vector<std::string> &in, std::vector<std::string> &out, std::string &err);

bool validVersion(const std::string &v);
// Numeric segment comparison; returns <0, 0 or >0.
int compareVersions(const std::string &a, const std::string &b);

// ------------------------- layout -------------------------

bool validId(const std::string &id); // openresty | nginx
std::string displayName(const std::string &id);
std::string prefixOf(const std::string &id);      // /www/server/<id>
std::string binOf(const std::string &id);         // stable binary path
std::string confDirOf(const std::string &id);     // directory holding nginx.conf
std::string confFileOf(const std::string &id);    // nginx.conf
std::string logDirOf(const std::string &id);
std::string pidFileOf(const std::string &id);
std::string unitOf(const std::string &id);        // systemd unit name
std::string metaDirOf(const std::string &id);     // <prefix>/.wushang
std::string versionStoreOf(const std::string &id);
std::string versionDirOf(const std::string &id, const std::string &version);
std::string stagingPrefixOf(const std::string &id, const std::string &version);
// The tree inside the staging prefix that mirrors the active prefix. The build
// configures with the stable prefix and installs through DESTDIR, so the
// compiled-in paths stay valid once the staging tree is removed.
std::string stagingRootOf(const std::string &id, const std::string &version);
// Paths (relative to the prefix) that belong to one version and are swapped
// when the active version changes. Configuration and logs are shared.
std::vector<std::string> versionedPaths(const std::string &id);

// ------------------------- parsing -------------------------

// "nginx version: openresty/1.27.1.2" -> "1.27.1.2"
std::string parseVersionBanner(const std::string &out);
// Returns "openresty", "nginx", or "" from the first line of `nginx -v`.
std::string detectFlavorFromBanner(const std::string &banner);
// Runs `<bin> -v` if executable and returns its flavor ("openresty" | "nginx" | "").
std::string detectFlavorOfBin(const std::string &bin);
// Extracts an active absolute `pid /path/to/nginx.pid;` directive from nginx.conf.
std::string parsePidDirective(const std::string &confContent);
// "Docker version 29.1.3, build ..." -> "29.1.3"
std::string parseDockerVersion(const std::string &out);
// "Redis server v=7.0.15 sha=..." -> "7.0.15"
std::string parseRedisVersion(const std::string &out);
// True only for native systemd units (ignores SysV /etc/init.d generated units).
bool isNativeSystemdUnit(const std::string &unit);

struct DetectedWebServer {
  std::string id;            // openresty | nginx
  std::string display;       // OpenResty | Nginx
  bool installed = false;
  bool isOpenResty = false;
  bool managed = true;       // true for /www/server/* layouts managed by the panel
  bool systemPackage = false;
  std::string prefix;
  std::string bin;
  std::string confDir;
  std::string confPath;
  std::string logDir;
  std::string pidFile;
  std::string sitesDir;
  std::string wafDir;
  std::string unit;
  std::string rawVersion;    // e.g. "openresty/1.31.1.1"
  std::string version;       // e.g. "1.31.1.1"
};
// Detects the actual installed layout for "openresty" or "nginx" (including
// Baota's OpenResty under /www/server/nginx and distro packages), falling back
// to the canonical Wushang layout when uninstalled.
DetectedWebServer resolveWebServer(const std::string &id);
// Extracts the `configure arguments:` tokens from `nginx -V` output.
std::vector<std::string> parseConfigureArgs(const std::string &vOut);
// Catalogue ids that the given configure arguments enable.
std::vector<std::string> modulesFromArgs(const std::vector<std::string> &args);

// ------------------------- install script -------------------------

// Release list published upstream (openresty.org / nginx.org), newest first.
std::vector<std::string> upstreamVersions(const std::string &id, std::string &err);
std::string buildAddonCmd(const std::vector<std::string> &addons, std::string &addLine);
std::string buildCustomModuleCmd(const std::vector<std::string> &customModules, std::string &addLine);
std::string buildFlags(const std::vector<std::string> &modules);
// Compiles the requested version into `stagingPrefix` (never touches the
// active tree) and returns the shell script to run.
std::string buildStagingScript(const std::string &id, const std::string &version,
                               const std::vector<std::string> &modules,
                               const std::vector<std::string> &addons, const std::string &stagingPrefix,
                               const std::vector<std::string> &customModules = {});
std::string serviceUnitContent(const std::string &id);

// ------------------------- configuration history -------------------------

struct HistoryEntry {
  int64_t ts = 0;
  std::string file;
  size_t size = 0;
  std::string note;
};

std::string historyDir(const std::string &kind, const std::string &key);
// Stores one revision and prunes the directory to `keep` newest entries.
bool recordHistory(const std::string &kind, const std::string &key, const std::string &content,
                   const std::string &note, int keep = 20);
std::vector<HistoryEntry> listHistory(const std::string &kind, const std::string &key);
bool readHistory(const std::string &kind, const std::string &key, int64_t ts, std::string &content);
// Splits "<ts>__<note>.conf" into its parts; returns false when malformed.
bool parseHistoryName(const std::string &fileName, int64_t &ts, std::string &note);

} // namespace panel::webserver
