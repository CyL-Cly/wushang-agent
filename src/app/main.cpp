#include "setup.hpp"
#include "update.hpp"
#if defined(WUSHANG_PANEL)
#include "panel.hpp"
#endif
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
static std::vector<Config> serviceServers;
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
  try {
    run(serviceServers);
  } catch (...) {
    state.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
    state.dwServiceSpecificExitCode = 1;
  }
  state.dwCurrentState = SERVICE_STOPPED;
  SetServiceStatus(handle, &state);
}
#endif
int main(int argc, char **argv) {
#ifdef _WIN32
  SetConsoleOutputCP(CP_UTF8);
#else
  umask(0077);
  signal(SIGPIPE, SIG_IGN);
#endif
  std::signal(SIGINT, [](int) {
    stopping = true;
#if defined(WUSHANG_PANEL)
    ::panel::notifyStopFromSignal();
#endif
  });
  std::signal(SIGTERM, [](int) {
    stopping = true;
#if defined(WUSHANG_PANEL)
    ::panel::notifyStopFromSignal();
#endif
  });
  curl_global_init(CURL_GLOBAL_DEFAULT);
  try {
    string mode = argc > 1 ? argv[1] : "";
    if (mode == "version") {
      std::cout << WUSHANG_VERSION << "\n";
      return 0;
    }
    if (mode == "check-update" || mode == "stage-update")
      return update::check(mode == "stage-update");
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
#if defined(WUSHANG_PANEL)
    if (mode == "panel") {
      std::cerr << "panel 子命令已移除：直接执行 wushang-agent 即可启动面板。\n";
      return 2;
    }
    // The server panel is the default program on Linux. Monitoring-only hosts
    // keep using `run`, `setup`, `pair` and `token-files`.
    if (mode != "run" && mode != "setup" && mode != "pair" && mode != "token-files")
      return ::panel::runPanel(argc, argv);
#endif
    if (mode.empty()) mode = "setup";
    fs::path file = argc > 2 ? fs::path(argv[2]) : fs::path("config.toml");
    if (mode == "setup") {
      if (argc <= 2)
        file = setup::defaultConfig();
      return setup::menu(file, std::cin, std::cout);
    }
    auto servers = setup::configure(file);
    if (mode == "token-files") {
      // Installers need the validated basenames only, never the keys.
      if (servers.empty())
        throw std::runtime_error("add a server before installation");
      for (const auto &server : servers)
        std::cout << server.token << "\n";
      return 0;
    }
    if (mode == "pair") {
      if (servers.size() != 1)
        throw std::runtime_error("use the menu to pair a specific server");
      config = servers.front();
      string code;
      if (!(std::cin >> code))
        throw std::runtime_error("pairing code is required");
      setup::pairDevice(code);
      return 0;
    }
    if (!servers.empty() &&
        std::ranges::none_of(servers, [](const auto &s) { return s.credential.size() == 64; }))
      throw std::runtime_error("pair device first");
#ifdef _WIN32
    if (mode == "service") {
      serviceServers = std::move(servers);
      SERVICE_TABLE_ENTRYW entries[] = {{const_cast<LPWSTR>(L"WushangAgent"), serviceMain}, {}};
      return StartServiceCtrlDispatcherW(entries) ? 0 : 1;
    }
#endif
    if (mode != "run")
      return 2;
    run(servers);
  } catch (const std::exception &e) {
    std::cerr << "Agent startup failed: " << e.what() << "\n";
    return 1;
  }
  // Probe jobs can outlive run(); process teardown reclaims libcurl global state.
}
