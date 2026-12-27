#pragma once
#include <string>

namespace panel {

// Data root used when the operator does not pass --data-dir.
std::string defaultRoot();
// Root-only master key location for the given data root.
std::string masterKeyPathFor(const std::string &root);

// Creates directories, the master key and the SQLite database, then applies
// migrations. Must run before any route or CLI command touches storage.
bool openPanelStorage(const std::string &root, std::string &err);

struct PanelInfo {
  std::string root, entry, url, username;
  std::string initialPassword; // non-empty only on a fresh install
  bool https = true;
};

// IPv6 access is on by default; "panel_ipv6=0" keeps the panel on IPv4 only.
bool panelIpv6Enabled();
// Address the HTTP server should actually listen on.
// A wildcard listener ("" / "*" / "0.0.0.0") becomes the dual-stack socket "::"
// when IPv6 is enabled, so both families reach the panel on the same port.
// A concrete address, or an explicit --bind override, is always used verbatim.
std::string effectivePanelBind(const std::string &bindOverride = "");

// Picks a free random TCP port in [10000, 32000] (excluding browser-unsafe 10080).
int pickRandomPanelPort(const std::string &bind = "0.0.0.0");
// Returns the persisted panel port (1..65535), or 0 when unset or invalid.
int configuredPanelPort();
// Returns the effective panel port, allocating and persisting a random one on first start.
int ensurePanelPort(const std::string &bind = "", int portOverride = 0);

// Creates the administrator, the secure entry and the TLS material when missing.
// `bind` and `port` override the stored settings when non-empty / non-zero.
PanelInfo preparePanel(const std::string &bind = "", int port = 0);

std::string panelCertFile();
std::string panelKeyFile();
// Ensures a usable certificate/key pair exists; generates a self-signed one.
bool ensurePanelTls(std::string &err);

// Removes leftover self-upgrade snapshot archives (upgrade.tgz and its .tmp)
// only when no update.sh process holds the update lock. While update.sh holds
// the lock its EXIT trap may still roll back panel.db from that snapshot, so the
// archive must never be unlinked until the lock is free.
bool cleanupStaleUpgradeArchives(
    const std::string &lockFile = "/var/run/wushang-update.flock",
    const std::string &lockDir = "/var/run/wushang-update.lock");

// Extracts an address from a https://lite.ipcheck.ing/ response body. The
// endpoint answers with a bare address or with `{"ip":"..."}` depending on the
// client, so both shapes are accepted; anything else yields an empty string.
std::string parsePublicIpBody(const std::string &body);

// Public IP of this host as seen from the internet (https://lite.ipcheck.ing/).
// Empty when detection has never succeeded. A detected address is reused for an
// hour and persisted in the panel settings, and a throttled endpoint (HTTP 429)
// is not queried again for an hour. `allowNetwork = false` never performs a
// request and only returns the stored value.
std::string publicIp(bool allowNetwork = true);

// `allowNetwork = false` keeps the call non-blocking for request handlers.
std::string panelUrl(const std::string &bind, int port, bool https, bool allowNetwork = true);
void printPanelInfo(const PanelInfo &info);

} // namespace panel
