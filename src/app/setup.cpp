#include "setup.hpp"
#if __has_include(<toml++/toml.hpp>)
#include <toml++/toml.hpp>
#else
#include <toml++/toml.h>
#endif
#include <cctype>
#include <random>
#include <fstream>
#include <future>
#include <iostream>
#include <istream>
#include <ostream>
#include <sstream>
#include <stop_token>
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
Config load(const toml::table &values) {
  Config config;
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
  loadSet("interfaces", config.interfaces);
  loadSet("disks", config.disks);
  loadSet("private_targets", config.privateTargets);
  return config;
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
void addDefaults(toml::table &values) {
  if (!values.contains("management"))
    values.insert_or_assign("management", false);
  for (auto name : {"interfaces", "disks", "private_targets"})
    if (!values.contains(name))
      values.insert_or_assign(name, toml::array{});
}
std::mutex readCacheLock;
struct FileStamp {
  bool exists = false;
  int64_t time = 0;
  uint64_t size = 0;
  bool operator==(const FileStamp &other) const {
    return exists == other.exists && (!exists || (time == other.time && size == other.size));
  }
};
FileStamp fileStamp(const fs::path &file) {
#ifdef _WIN32
  WIN32_FILE_ATTRIBUTE_DATA data{};
  if (!GetFileAttributesExW(file.c_str(), GetFileExInfoStandard, &data) ||
      (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
    return {};
  auto time = (uint64_t(data.ftLastWriteTime.dwHighDateTime) << 32) | data.ftLastWriteTime.dwLowDateTime;
  auto size = (uint64_t(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
  return {true, int64_t(time), size};
#else
  std::error_code error;
  if (!fs::is_regular_file(file, error) || error)
    return {};
  auto size = fs::file_size(file, error);
  if (error)
    return {};
  auto time = fs::last_write_time(file, error);
  if (error)
    return {};
  return {true, int64_t(time.time_since_epoch().count()), size};
#endif
}
struct ReadCache {
  fs::path path;
  bool valid = false;
  FileStamp config;
  std::map<string, FileStamp> tokens;
  std::vector<Config> servers;
} readCache;
bool readText(const fs::path &file, string &content) {
  std::ifstream input(file, std::ios::binary);
  if (!input)
    return false;
  std::ostringstream buffer;
  buffer << input.rdbuf();
  content = buffer.str();
  return true;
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
namespace {
fs::path configPath;
bool validToken(const string &name) {
  return name == "device.token" ||
         (name.size() == 29 && name.starts_with("device-") && name.ends_with(".token") &&
          name.substr(7, 16).find_first_not_of("0123456789abcdef") == string::npos);
}
string newToken() {
  std::random_device random;
  string name = "device-";
  for (int i = 0; i < 16; ++i)
    name += "0123456789abcdef"[random() % 16];
  name += ".token";
  if (fs::exists(name))
    throw std::runtime_error("credential filename conflict");
  return name;
}
string endpoint(const Config &cfg) {
  string name = cfg.host.find(':') == string::npos ? cfg.host : "[" + cfg.host + "]";
  return cfg.port == 443 ? name : name + ":" + std::to_string(cfg.port);
}
string normalized(const Config &cfg) {
  auto name = endpoint(cfg);
  for (auto &c : name)
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return name;
}
// Convert the old single-server document in memory. Persist it only on a successful edit.
void normalizeDocument(toml::table &doc, bool allowMissing) {
  if (doc.contains("servers")) {
    if (!doc["servers"].is_array() || doc.contains("host"))
      throw std::runtime_error("invalid servers array");
  } else {
    toml::array entries;
    if (doc.contains("host")) {
      doc.insert_or_assign("token", "device.token");
      toml::table global;
      if (doc.contains("auto_update")) {
        global.insert("auto_update", doc["auto_update"]);
        doc.erase("auto_update");
      }
      if (doc.contains("access")) {
        global.insert("access", doc["access"]);
        doc.erase("access");
      }
      entries.push_back(std::move(doc));
      doc = std::move(global);
    } else if (!allowMissing)
      throw std::runtime_error("no server address in configuration");
    doc.insert("servers", std::move(entries));
  }
}
toml::table document(bool allowMissing = false) {
  toml::table doc;
  if (!allowMissing || fs::exists(configPath)) {
    std::ifstream input(configPath);
    if (!input)
      throw std::runtime_error("cannot open configuration");
    doc = toml::parse(input);
  }
  normalizeDocument(doc, allowMissing);
  return doc;
}
std::vector<Config> decode(const toml::table &doc) {
  std::vector<Config> servers;
  std::set<string> names, tokens;
  for (auto &entry : *doc["servers"].as_array()) {
    if (!entry.is_table())
      throw std::runtime_error("invalid server entry");
    auto cfg = load(*entry.as_table());
#ifdef WUSHANG_ACCESS_IP
    cfg.accessDir = doc["access"]["data_dir"].value_or("");
    if (auto paths = doc["access"]["paths"].as_array())
      for (const auto &path : *paths)
        if (auto item = path.value<string>())
          cfg.accessPaths.insert(*item);
#endif
    cfg.token = (*entry.as_table())["token"].value_or("");
    if (!validHost(cfg.host) || cfg.port < 1 || cfg.port > 65535 || !validToken(cfg.token) ||
        !tokens.insert(cfg.token).second || !names.insert(normalized(cfg)).second)
      throw std::runtime_error("invalid or duplicate server address or token filename");
    std::ifstream(cfg.token) >> cfg.credential;
    servers.push_back(std::move(cfg));
  }
  return servers;
}
void selectFile(const fs::path &file) {
  configPath = fs::absolute(file);
  fs::current_path(configPath.parent_path());
}
// Another menu can change the numbered list while a prompt is open.
void ensureCurrent(const toml::table &doc) {
  if (document(true) != doc)
    throw std::runtime_error("服务器列表已变更，请重新选择");
}
void save(const toml::table &doc) {
  std::ostringstream serialized;
  serialized << doc << '\n';
  writeAtomic(configPath, serialized.str());
}
void removeToken(const string &name, std::ostream &out) {
  std::error_code error;
  fs::remove(name, error);
  if (error)
    out << "旧凭据未能移除，请手动清理 " << name << "\n";
}
bool prompt(std::istream &in, std::ostream &out, const string &label, string &value) {
  out << label << std::flush;
  if (!std::getline(in, value))
    return false;
  value = trim(value);
  return !value.empty();
}
void editServer(toml::table &doc, const std::vector<Config> &servers, size_t index, std::istream &in,
                std::ostream &out) {
  auto &entries = *doc["servers"].as_array();
  bool adding = index == entries.size();
  string address, code;
  if (!prompt(in, out, "服务器地址（HTTPS，回车取消）：", address))
    return;
  auto parsed = parseAddress(address);
  auto values = adding ? toml::table{} : *entries[index].as_table();
  // A new server never inherits another panel's management permissions.
  if (adding && doc["ca"].is_string())
    values.insert("ca", doc["ca"].value_or(""));
  values.insert_or_assign("host", parsed.host);
  values.insert_or_assign("port", parsed.port);
  addDefaults(values);
  config = load(values);
  for (size_t i = 0; i < servers.size(); ++i)
    if (i != index && normalized(servers[i]) == normalized(config))
      throw std::runtime_error("该服务器已存在");
  if (!adding && normalized(servers[index]) != normalized(config)) {
    values.insert_or_assign("management", false);
    values.insert_or_assign("private_targets", toml::array{});
  }
  if (!prompt(in, out, "一次性配对码（回车取消）：", code))
    return;
  ensureCurrent(doc);
  auto key = agent::pair(trim(code));
  ensureCurrent(doc);
  auto token = servers.empty() && !fs::exists("device.token") ? string("device.token") : newToken();
  values.insert_or_assign("token", token);
  if (adding)
    entries.push_back(std::move(values));
  else
    *entries[index].as_table() = std::move(values);
  // Publish the endpoint and its new credential reference together.
  writeAtomic(token, key);
  try {
    save(doc);
  } catch (...) {
    removeToken(token, out);
    throw;
  }
  if (!adding)
    removeToken(servers[index].token, out);
  out << "配对成功，已保存。\n";
}
} // namespace
std::vector<Config> readServers() {
  std::lock_guard lock(readCacheLock);
  auto configStamp = fileStamp(configPath);
  if (!configStamp.exists)
    throw std::runtime_error("cannot open configuration");
  if (readCache.valid && readCache.path == configPath && readCache.config == configStamp) {
    bool same = true;
    for (const auto &[name, stamp] : readCache.tokens) {
      if (!(fileStamp(name) == stamp)) {
        same = false;
        break;
      }
    }
    if (same)
      return readCache.servers;
  }
  string configText;
  if (!readText(configPath, configText))
    throw std::runtime_error("cannot open configuration");
  toml::table doc;
  {
    std::istringstream input(configText);
    doc = toml::parse(input);
  }
  normalizeDocument(doc, false);
  auto servers = decode(doc);
  readCache.path = configPath;
  readCache.valid = true;
  readCache.config = configStamp;
  readCache.tokens.clear();
  for (const auto &server : servers)
    readCache.tokens[server.token] = fileStamp(server.token);
  readCache.servers = servers;
  return servers;
}
fs::path activeConfig() { return configPath; }
bool autoUpdate(const fs::path &file) {
  std::ifstream in(file);
  if (!in) throw std::runtime_error("cannot read update policy");
  auto doc = toml::parse(in);
  return !doc.contains("auto_update") || doc["auto_update"].value_or(false);
}
std::vector<Config> configure(const fs::path &file) {
  selectFile(file);
  return readServers();
}
void pairDevice(const string &code) {
  writeAtomic(config.token, agent::pair(trim(code)));
  std::cout << "Paired\n";
}
static const char *controlMode(bool enabled) { return enabled ? "可控" : "只读"; }
static string serverList(const std::vector<Config> &servers, bool started) {
  std::ostringstream out;
  out << "\n当前服务器：" << (servers.empty() ? "暂无" : "") << "\n";
  for (size_t i = 0; i < servers.size(); ++i) {
    const auto &server = servers[i];
    out << i + 1 << "）" << endpoint(server) << " ";
    if (server.credential.size() != 64)
      out << "未配对";
    else if (connected(server.token))
      out << "已连接";
    else if (started)
      out << "连接中，失败后自动重试";
    else
      out << "未连接（输入 D 启动服务）";
    if (servers.size() > 1)
      out << "  " << controlMode(server.management);
    out << "\n";
  }
  return out.str();
}
int menu(const fs::path &file, std::istream &input, std::ostream &output) {
  selectFile(file);
  std::jthread local;
  bool started = false;
  while (!stopping) {
    auto doc = document(true);
    auto servers = decode(doc);
    auto display = serverList(servers, started);
    auto show = [&] {
      output << display
             << "\nA 增加服务器\nB 删除服务器\nC 修改服务器\nD 启动服务\nF 远程控制开关";
      if (servers.size() == 1)
        output << "（当前：" << controlMode(servers.front().management) << "）";
      else if (servers.size() > 1)
        output << "（按服务器编号切换）";
#ifdef OPENWRT
      output << "\n已配对的面板管理员可唤醒主 LAN 设备，此功能不受远程控制开关影响。";
#endif
      output << "\nU 卸载软件\n状态自动更新，回车刷新，Q 退出\n请选择： " << std::flush;
    };
    show();
    // Keep a single pending line read. A Welcome or disconnect can arrive
    // while the menu is idle. Never redraw over a pairing or confirmation prompt.
    string choice;
    auto line = std::async(std::launch::async, [&] { return bool(std::getline(input, choice)); });
    while (line.wait_for(500ms) == std::future_status::timeout) {
      auto next = serverList(servers, started);
      if (display != next) {
        display = std::move(next);
        show();
      }
    }
    if (!line.get())
      break;
    choice = trim(choice);
    if (choice.empty())
      continue;
    try {
      auto action = choice.size() == 1 ? std::toupper(static_cast<unsigned char>(choice[0])) : 0;
      if (action == 'Q')
        break;
      if (action == 'U') {
        string confirm;
        if (prompt(input, output, "确认卸载系统服务及已安装的程序？配置和凭据将保留。输入 YES 确认：",
                   confirm) &&
            confirm == "YES") {
          uninstallService(configPath);
          output << "卸载完成。请在各面板撤销不再使用的节点。\n";
          return 0;
        }
        continue;
      }
      if (action == 'A') {
        editServer(doc, servers, servers.size(), input, output);
        continue;
      }
      if (action != 'B' && action != 'C' && action != 'D' && action != 'F')
        throw std::runtime_error("请选择 A、B、C、D、F、U 或 Q");
      if (servers.empty())
        throw std::runtime_error("请先增加服务器");
      if (action == 'D') {
        ensureCurrent(doc);
        if (std::ranges::none_of(servers, [](const Config &cfg) { return cfg.credential.size() == 64; }))
          throw std::runtime_error("请先使用 C 完成配对");
        if (startService(configPath))
          output << "系统服务已启动，正在检查连接。\n";
        else if (local.joinable() ||
                 std::ranges::any_of(servers, [](const Config &s) { return connected(s.token); }))
          output << "Agent 已在运行。\n";
        else {
          local = std::jthread([servers](std::stop_token stop) {
            std::stop_callback onStop(stop, [] { stopping = true; });
            try {
              run(servers);
            } catch (const std::exception &e) {
              std::cerr << "启动失败：" << e.what() << "\n";
              stopping = true;
            }
          });
          output << "独立模式已启动，退出菜单将停止连接。\n";
        }
        started = true;
        continue;
      }
      size_t index = 0;
      if (action != 'F' || servers.size() > 1) {
        string number;
        if (!prompt(input, output, "服务器编号（回车取消）：", number))
          continue;
        while (index < servers.size() && std::to_string(index + 1) != number)
          ++index;
        if (index == servers.size())
          throw std::runtime_error("服务器编号无效");
      }
      if (action == 'F') {
        ensureCurrent(doc);
        const auto &server = servers[index];
        bool enabled = !server.management;
        doc["servers"][index].as_table()->insert_or_assign("management", enabled);
        save(doc);
        output << endpoint(server) << " 已切换为" << controlMode(enabled) << "。\n";
        if (enabled)
          output << "允许远程结束进程、启停和重启服务、管理服务自启动。\n";
      } else if (action == 'C') {
        editServer(doc, servers, index, input, output);
      } else {
        string confirm;
        if (prompt(input, output, "确认删除 " + endpoint(servers[index]) + " 及本地凭据？[y/N] ", confirm) &&
            (confirm == "y" || confirm == "Y")) {
          ensureCurrent(doc);
          auto &entries = *doc["servers"].as_array();
          entries.erase(entries.begin() + index);
          save(doc);
          removeToken(servers[index].token, output);
          output << "已删除，请在对应面板撤销节点。\n";
        }
      }
    } catch (const std::exception &e) {
      output << "操作失败：" << e.what() << "\n";
    }
  }
  return 0;
}
} // namespace agent::setup
