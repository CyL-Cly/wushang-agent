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

// Creates the administrator, the secure entry and the TLS material when missing.
// `bind` and `port` override the stored settings when non-empty / non-zero.
PanelInfo preparePanel(const std::string &bind = "", int port = 0);

std::string panelCertFile();
std::string panelKeyFile();
// Ensures a usable certificate/key pair exists; generates a self-signed one.
bool ensurePanelTls(std::string &err);

std::string panelUrl(const std::string &bind, int port, bool https);
void printPanelInfo(const PanelInfo &info);

} // namespace panel
