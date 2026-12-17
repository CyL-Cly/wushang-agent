#pragma once
#include <string>

namespace panel {

struct Request;

// Appends one operator action. Sensitive values must be redacted by the caller;
// the helper additionally strips anything that looks like a key or token.
void auditLog(const std::string &action, const std::string &target, const std::string &result,
              const std::string &detail = "", const Request *req = nullptr);
void auditLogSystem(const std::string &action, const std::string &target, const std::string &result,
                   const std::string &detail = "");
// Removes credentials, tokens and key material from free-form text.
std::string redactSecrets(const std::string &text);

} // namespace panel
