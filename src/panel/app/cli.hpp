#pragma once
#include <string>

namespace panel {

// Management commands that open the panel storage, act, and exit.
// Supported: info, reset-password, reset-entry, reset-network, doctor.
int runCli(const std::string &command, const std::string &rootOverride);

} // namespace panel
