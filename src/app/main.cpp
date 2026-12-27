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
namespace {
constexpr const char *kUsage =
    "Usage:\n"
#if defined(WUSHANG_PANEL)
    "  wushang-agent                     Start the server panel (default)\n"
    "  wushang-agent --port PORT         Panel listen port\n"
    "  wushang-agent --bind ADDR         Panel listen address\n"
    "  wushang-agent --data-dir DIR      Panel data directory\n"
    "  wushang-agent health              Check panel HTTP service\n"
    "  wushang-agent info                Show panel URL and account\n"
    "  wushang-agent reset-password      Reset admin password interactively\n"
    "  wushang-agent reset-entry         Regenerate panel secure entry\n"
    "  wushang-agent reset-network       Restore panel network access settings\n"
    "  wushang-agent doctor              Check panel environment and status\n"
#else
    "  wushang-agent                     Monitoring setup menu (default)\n"
#endif
    "  wushang-agent run [CONFIG]        Run monitoring agent only\n"
    "  wushang-agent setup [CONFIG]      Monitoring configuration menu\n"
    "  wushang-agent pair [CONFIG]       Pair device with code from stdin\n"
    "  wushang-agent token-files [CONFIG]\n"
    "                                    Print configured token basenames\n"
    "  wushang-agent sample              Print one system sample\n"
    "  wushang-agent check-update        Check for a signed update\n"
    "  wushang-agent stage-update        Download a newer signed release\n"
    "  wushang-agent version             Print version (also --version, -v, -V)\n"
    "  wushang-agent help                Show this help (also --help, -h)\n";

#if defined(WUSHANG_PANEL)
// Returns empty string when argv may be passed to runPanel. Monitoring modes
// and their positional CONFIG paths are never inspected as panel flags.
string panelFlagError(int argc, char **argv, const string &mode) {
  if (mode == "run" || mode == "setup" || mode == "pair" || mode == "token-files" ||
      mode == "check-update" || mode == "stage-update" || mode == "sample" || mode == "panel")
    return {};
  for (int i = 1; i < argc; ++i) {
    const string a = argv[i];
    if (a == "--port" || a == "--bind" || a == "--data-dir") {
      if (i + 1 >= argc)
        return "Option requires an argument: " + a;
      ++i;
    } else if (a == "--help" || a == "-h") {
      continue;
    } else if (!a.empty() && a[0] == '-') {
      return "Unknown option: " + a;
    }
  }
  return {};
}
#endif
} // namespace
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
  string mode = argc > 1 ? argv[1] : "";
  if (mode == "version" || mode == "--version" || mode == "-v" || mode == "-V") {
    std::cout << WUSHANG_VERSION << "\n";
    return 0;
  }
  if (mode == "help" || mode == "--help" || mode == "-h") {
    std::cout << kUsage;
    return 0;
  }
#if defined(WUSHANG_PANEL)
  const string flagError = panelFlagError(argc, argv, mode);
  if (!flagError.empty()) {
    std::cerr << flagError << "\nRun 'wushang-agent --help' for usage.\n";
    return 2;
  }
#else
  if (!mode.empty() && mode[0] == '-') {
    std::cerr << "Unknown option: " << mode << "\nRun 'wushang-agent --help' for usage.\n";
    return 2;
  }
#endif
  curl_global_init(CURL_GLOBAL_DEFAULT);
  try {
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
