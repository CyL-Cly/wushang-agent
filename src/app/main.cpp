#include "agent.hpp"
#if __has_include(<toml++/toml.hpp>)
#include <toml++/toml.hpp>
#else
#include <toml++/toml.h>
#endif
#include <iostream>
#include <fstream>
#include <filesystem>
#include <csignal>
#include <curl/curl.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#endif
using namespace agent;
namespace fs = std::filesystem;
static void configure(const fs::path &file) {
  auto t = toml::parse_file(file.string());
  config.host = t["host"].value_or("");
  config.port = t["port"].value_or(443);
  config.ca = t["ca"].value_or("");
  config.management = t["management"].value_or(false);
  if (config.host.empty() ||
      config.host.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:") !=
          string::npos ||
      config.port < 1 || config.port > 65535)
    throw std::runtime_error("invalid address");
  auto load = [&](auto name, auto &out) {
    if (auto *a = t[name].as_array())
      for (auto &v : *a)
        if (auto s = v.template value<string>())
          out.insert(*s);
  };
  load("processes", config.processes);
  load("services", config.services);
  load("interfaces", config.interfaces);
  load("disks", config.disks);
  load("private_targets", config.privateTargets);
  fs::current_path(fs::absolute(file).parent_path());
  std::ifstream("device.token") >> config.credential;
}
#ifdef _WIN32
static SERVICE_STATUS_HANDLE handle;
void WINAPI handler(DWORD code) {
  if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN)
    stopping = true;
}
void WINAPI serviceMain(DWORD, LPWSTR *) {
  handle = RegisterServiceCtrlHandlerW(L"WushangAgent", handler);
  if (!handle)
    return;
  SERVICE_STATUS state{SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING,
                       SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN};
  SetServiceStatus(handle, &state);
  run();
  state.dwCurrentState = SERVICE_STOPPED;
  SetServiceStatus(handle, &state);
}
#endif
int main(int argc, char **argv) {
#ifndef _WIN32
  umask(0077);
  signal(SIGPIPE, SIG_IGN);
#endif
  std::signal(SIGINT, [](int) { stopping = true; });
  std::signal(SIGTERM, [](int) { stopping = true; });
  curl_global_init(CURL_GLOBAL_DEFAULT);
  try {
    string mode = argc > 1 ? argv[1] : "run";
    if (mode == "sample") {
      systemSample(false);
      auto p = processes();
      std::this_thread::sleep_for(1s);
      auto s = systemSample(true);
      auto rows = processes();
      auto conns = connections();
      std::cout << s.host.platform() << " cpu=" << s.state.cpu() << " memory=" << s.state.mem_used()
                << " devices=" << s.performance.size() << " processes=" << rows.size()
                << " sockets=" << conns.size() << "\n";
      return rows.empty();
    }
    configure(argc > 2 ? argv[2] : "config.toml");
    if (mode == "pair") {
      if (fs::exists("device.token"))
        throw std::runtime_error("device.token already exists");
      string code;
      std::cin >> code;
      auto key = pair(code);
      if (key.size() != 64)
        throw std::runtime_error("pairing failed");
      std::ofstream out("device.token", std::ios::binary);
      out << key;
      out.close();
      if (!out)
        throw std::runtime_error("cannot save credential");
      std::cout << "Paired\n";
      return 0;
    }
    if (config.credential.size() != 64)
      throw std::runtime_error("pair device first");
#ifdef _WIN32
    if (mode == "service") {
      SERVICE_TABLE_ENTRYW entries[] = {{const_cast<LPWSTR>(L"WushangAgent"), serviceMain}, {}};
      return StartServiceCtrlDispatcherW(entries) ? 0 : 1;
    }
#endif
    if (mode != "run")
      return 2;
    run();
  } catch (const std::exception &e) {
    std::cerr << "Agent startup failed: check local configuration, CA and pairing.\n";
    return 1;
  }
  curl_global_cleanup();
}
