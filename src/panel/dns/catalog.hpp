#pragma once
// DNS provider catalog: credential fields, acme.sh plugin and environment
// mapping. Shared by the DNS API and the certificate automation.
#include "json.hpp"
#include <map>
#include <string>
#include <vector>

namespace panel::dns {

struct Field {
  std::string key, label, hint;
  bool secret = false;
  bool required = true;
};

struct Provider {
  std::string type, name, plugin;
  bool canList = false;
  std::vector<Field> fields;
};

const std::vector<Provider> &providers();
const Provider *findProvider(const std::string &type);

std::string credOf(const Json &cred, const char *key);

// Environment variables handed to acme.sh for the provider's DNS plugin.
std::map<std::string, std::string> envFor(const Provider &p, const Json &cred);

// Plugin name for acme.sh; empty when the configuration is unusable.
std::string pluginFor(const Provider &p, const Json &cred);

} // namespace panel::dns
