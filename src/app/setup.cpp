#include "setup.hpp"
#if __has_include(<toml++/toml.hpp>)
#include <toml++/toml.hpp>
#else
#include <toml++/toml.h>
#endif
#include <cctype>
#include <fstream>
#include <iostream>
#include <istream>
#include <ostream>
#include <sstream>
#ifdef _WIN32
#include <windows.h>
#endif
namespace agent::setup {
namespace fs = std::filesystem;
namespace {
string trim(const string &value) {
  size_t first = 0, last = value.size();
  while (first < last && std::isspace(static_cast<unsigned char>(value[first])))
    ++first;
  while (last > first && std::isspace(static_cast<unsigned char>(value[last - 1])))
    --last;
  return value.substr(first, last - first);
}
bool validHost(const string &host) {
  return !host.empty() &&
         host.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:") ==
             string::npos;
}
int parsePort(const string &value) {
  if (value.empty() || value.find_first_not_of("0123456789") != string::npos)
    throw std::runtime_error("invalid server port");
  int port = 0;
  for (char c : value) {
    int digit = c - '0';
    if (port > (65535 - digit) / 10)
      throw std::runtime_error("invalid server port");
    port = port * 10 + digit;
  }
  if (port < 1)
    throw std::runtime_error("invalid server port");
  return port;
}
void load(const toml::table &values) {
  config = Config{};
  config.host = values["host"].value_or("");
  config.port = values["port"].value_or(443);
  config.ca = values["ca"].value_or("");
  config.management = values["management"].value_or(false);
  auto loadSet = [&](auto name, auto &out) {
    if (auto *array = values[name].as_array())
      for (auto &value : *array)
        if (auto item = value.template value<string>())
          out.insert(*item);
  };
  loadSet("processes", config.processes);
  loadSet("services", config.services);
  loadSet("interfaces", config.interfaces);
  loadSet("disks", config.disks);
  loadSet("private_targets", config.privateTargets);
}
string readFile(const fs::path &file) {
  std::ifstream input(file, std::ios::binary);
  return string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}
void writeAtomic(const fs::path &file, const string &content) {
  auto temporary = file;
  temporary += ".tmp";
  try {
    {
      std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
      output << content;
      output.close();
      if (!output)
        throw std::runtime_error("cannot write " + temporary.string());
    }
#ifdef _WIN32
    if (!MoveFileExW(temporary.c_str(), file.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
      throw std::runtime_error("cannot replace " + file.string());
#else
    std::error_code error;
    fs::rename(temporary, file, error);
    if (error)
      throw std::runtime_error("cannot replace " + file.string() + ": " + error.message());
#endif
  } catch (...) {
    std::error_code ignored;
    fs::remove(temporary, ignored);
    throw;
  }
}
string requestCredential(const string &code) {
  auto key = agent::pair(trim(code));
  if (key.size() != 64 || key.find_first_not_of("0123456789abcdef") != string::npos)
    throw std::runtime_error("pairing failed; check the HTTPS server address and pairing code");
  return key;
}
void addDefaults(toml::table &values) {
  if (!values.contains("management"))
    values.insert_or_assign("management", false);
  for (auto name : {"processes", "services", "interfaces", "disks", "private_targets"})
    if (!values.contains(name))
      values.insert_or_assign(name, toml::array{});
}
} // namespace
Address parseAddress(const string &input) {
  auto value = trim(input);
  if (value.size() >= 8) {
    auto scheme = value.substr(0, 8);
    for (auto &c : scheme)
      c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (scheme == "https://")
      value.erase(0, 8);
    else if (value.find("://") != string::npos)
      throw std::runtime_error("server address must use HTTPS");
  }
  if (!value.empty() && value.back() == '/')
    value.pop_back();
  if (value.empty() || value.find_first_of("/?#@") != string::npos)
    throw std::runtime_error("server address must be an HTTPS origin without a path");
  Address address;
  string port;
  if (value.front() == '[') {
    auto close = value.find(']');
    if (close == string::npos)
      throw std::runtime_error("invalid bracketed IPv6 address");
    address.host = value.substr(1, close - 1);
    auto suffix = value.substr(close + 1);
    if (!suffix.empty()) {
      if (suffix.front() != ':')
        throw std::runtime_error("invalid server address");
      port = suffix.substr(1);
    }
  } else {
    auto first = value.find(':'), last = value.rfind(':');
    if (first != last)
      throw std::runtime_error("IPv6 addresses must be enclosed in brackets");
    if (first == string::npos) {
      address.host = value;
    } else {
      address.host = value.substr(0, first);
      port = value.substr(first + 1);
    }
  }
  if (!validHost(address.host))
    throw std::runtime_error("invalid server host");
  address.port = port.empty() && value.back() != ':' ? 443 : parsePort(port);
  return address;
}
void configure(const fs::path &file) {
  auto absolute = fs::absolute(file);
  auto values = toml::parse_file(absolute.string());
  load(values);
  if (!validHost(config.host) || config.port < 1 || config.port > 65535)
    throw std::runtime_error("invalid address in configuration");
  fs::current_path(absolute.parent_path());
  std::ifstream(absolute.parent_path() / "device.token") >> config.credential;
}
void pairDevice(const string &code) {
  writeAtomic(fs::current_path() / "device.token", requestCredential(code));
  std::cout << "Paired\n";
}
int interactive(const fs::path &file, std::istream &input, std::ostream &output) {
  auto absolute = fs::absolute(file);
  auto token = absolute.parent_path() / "device.token";
  bool hadConfig = fs::exists(absolute);
  string previousConfig = hadConfig ? readFile(absolute) : string{};
  toml::table values = hadConfig ? toml::parse_file(absolute.string()) : toml::table{};
  load(values);
  output << "Wushang Agent setup\n";
  if (fs::exists(token))
    output << "The existing device credential will be replaced only after pairing succeeds.\n";
  output << "Server address (https://host[:port]): " << std::flush;
  string server;
  if (!std::getline(input, server))
    throw std::runtime_error("server address is required");
  auto address = parseAddress(server);
  output << "Pairing code: " << std::flush;
  string code;
  if (!std::getline(input, code) || trim(code).empty())
    throw std::runtime_error("pairing code is required");
  config.host = address.host;
  config.port = address.port;
  fs::current_path(absolute.parent_path());
  auto key = requestCredential(code);
  values.insert_or_assign("host", address.host);
  values.insert_or_assign("port", address.port);
  addDefaults(values);
  std::ostringstream serialized;
  serialized << values;
  bool configSaved = false;
  try {
    writeAtomic(absolute, serialized.str());
    configSaved = true;
    writeAtomic(token, key);
  } catch (...) {
    if (configSaved) {
      if (hadConfig)
        writeAtomic(absolute, previousConfig);
      else {
        std::error_code error;
        fs::remove(absolute, error);
        if (error)
          throw std::runtime_error("cannot save credential or remove the incomplete configuration");
      }
    }
    throw;
  }
  output << "Paired successfully.\nConfiguration: " << absolute.string()
         << "\nStart the agent with the 'run' command and this configuration file.\n";
  return 0;
}
} // namespace agent::setup
