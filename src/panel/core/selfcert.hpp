#pragma once
#include <string>
#include <vector>

namespace panel::selfcert {

// Generates a self-signed ECDSA P-256 certificate for the panel listener.
// `sans` entries are DNS names ("example.com") or IP literals ("1.2.3.4").
bool generate(const std::string &certPath, const std::string &keyPath, const std::vector<std::string> &sans,
              int days, std::string &err);

// Collects the host name and every non-loopback local address for SAN usage.
std::vector<std::string> localSans();

} // namespace panel::selfcert
