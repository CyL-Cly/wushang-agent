#include "setup.hpp"
#include <iostream>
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
    string mode = argc > 1 ? argv[1] : "setup";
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
    fs::path file = argc > 2 ? fs::path(argv[2]) : fs::path("config.toml");
    if (mode == "setup") {
      if (argc <= 2)
        file = fs::absolute(argv[0]).parent_path() / "config.toml";
      return setup::interactive(file, std::cin, std::cout);
    }
    setup::configure(file);
    if (mode == "pair") {
      string code;
      if (!(std::cin >> code))
        throw std::runtime_error("pairing code is required");
      setup::pairDevice(code);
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
    std::cerr << "Agent startup failed: " << e.what() << "\n";
    return 1;
  }
  // Probe jobs can outlive run(); process teardown reclaims libcurl global state.
}
