#include "setup.hpp"
#include <iostream>
#ifdef _WIN32
#include <windows.h>
#include <shlobj.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#include <cstdlib>
#endif

namespace agent::setup {
namespace fs = std::filesystem;
namespace {
// Hold a shared lock for the lifetime of a welcomed session. The OS
// releases it even on a crash. No heartbeat files or writes to flash.
std::shared_ptr<void> sessionLock(const string &name, bool query, bool &busy) {
#ifdef _WIN32
  HANDLE file = CreateFileW(fs::path(name).c_str(), GENERIC_READ | (query ? GENERIC_WRITE : 0),
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE)
    return {};
  std::shared_ptr<void> owner(file, CloseHandle);
  OVERLAPPED offset{};
  offset.Offset = 4096; // Beyond the credential, so ordinary reads are never blocked.
  DWORD flags = LOCKFILE_FAIL_IMMEDIATELY | (query ? LOCKFILE_EXCLUSIVE_LOCK : 0);
  if (!LockFileEx(file, flags, 0, 1, 0, &offset)) {
    busy = GetLastError() == ERROR_LOCK_VIOLATION;
    return {};
  }
#else
  int fd = open(name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return {};
  std::shared_ptr<void> owner(new int(fd), [](int *p) {
    close(*p);
    delete p;
  });
  if (flock(fd, (query ? LOCK_EX : LOCK_SH) | LOCK_NB) < 0) {
    busy = errno == EWOULDBLOCK;
    return {};
  }
#endif
  return owner;
}
#ifdef _WIN32
fs::path installedExe() {
  wchar_t path[MAX_PATH];
  if (FAILED(SHGetFolderPathW(nullptr, CSIDL_PROGRAM_FILES, nullptr, SHGFP_TYPE_CURRENT, path)))
    throw std::runtime_error("无法定位程序安装目录");
  return fs::path(path) / "WushangAgent" / "wushang-agent.exe";
}
using Service = std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, decltype(&CloseServiceHandle)>;
Service openService(DWORD access) {
  Service manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT), CloseServiceHandle);
  if (!manager)
    throw std::runtime_error("无法访问 Windows 服务管理器");
  Service service(
      OpenServiceW(manager.get(), L"WushangAgent", access | SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS),
      CloseServiceHandle);
  if (!service)
    throw std::runtime_error("请检查系统服务是否已安装，并以管理员身份运行");
  DWORD size = 0;
  QueryServiceConfigW(service.get(), nullptr, 0, &size);
  std::vector<BYTE> bytes(size);
  auto cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW *>(bytes.data());
  auto exe = installedExe();
  auto expected =
      L"\"" + exe.wstring() + L"\" service \"" + (exe.parent_path() / "config.toml").wstring() + L"\"";
  if (!size || !QueryServiceConfigW(service.get(), cfg, size, &size) ||
      _wcsicmp(expected.c_str(), cfg->lpBinaryPathName) != 0)
    throw std::runtime_error("服务安装路径与当前程序不匹配");
  return service;
}
void waitState(SC_HANDLE service, DWORD state) {
  SERVICE_STATUS status{};
  for (int i = 0; i < 200; ++i) {
    if (!QueryServiceStatus(service, &status))
      break;
    if (status.dwCurrentState == state)
      return;
    std::this_thread::sleep_for(100ms);
  }
  throw std::runtime_error("服务状态未在预期时间内更新");
}
fs::path installedConfig() { return installedExe().parent_path() / "config.toml"; }
void updateTask(bool remove) {
  wchar_t dir[MAX_PATH]{};
  auto length = GetSystemDirectoryW(dir, MAX_PATH);
  if (!length || length >= MAX_PATH)
    throw std::runtime_error("Cannot locate scheduler");
  auto scheduler = fs::path(dir) / "schtasks.exe";
  std::wstring cmd = remove ? L"schtasks.exe /Delete /TN WushangAgentUpdate /F"
                            : L"schtasks.exe /Run /TN WushangAgentUpdate";
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  if (!CreateProcessW(scheduler.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                      nullptr, &startup, &process))
    throw std::runtime_error("Cannot start scheduler");
  CloseHandle(process.hThread);
  DWORD code = 1;
  bool done = WaitForSingleObject(process.hProcess, remove ? 30000 : 4000) == WAIT_OBJECT_0;
  bool ok = done && (remove || (GetExitCodeProcess(process.hProcess, &code) && !code));
  CloseHandle(process.hProcess);
  if (!ok)
    throw std::runtime_error("Update scheduler request failed");
}
#else
fs::path installedConfig() { return "/etc/wushang/config.toml"; }
#ifdef OPENWRT
const fs::path installedBinary = "/usr/bin/wushang-agent";
const fs::path unit = "/etc/init.d/wushang-agent";
#else
const fs::path installedBinary = "/usr/local/bin/wushang-agent";
const fs::path unit = "/etc/systemd/system/wushang-agent.service";
#endif
void command(const char *cmd) {
  if (std::system(cmd) != 0)
    throw std::runtime_error("系统服务操作失败，请检查安装和权限");
}
#endif
bool installed(const fs::path &file) {
  std::error_code error;
  return fs::equivalent(file, installedConfig(), error);
}
} // namespace
std::shared_ptr<void> markConnected(const string &token) {
  bool busy = false;
  auto lock = sessionLock(token, false, busy);
  if (busy)
    lock = sessionLock(token, false, busy);
  return lock;
}
bool connected(const string &token) {
  bool busy = false;
  sessionLock(token, true, busy);
  return busy;
}
fs::path defaultConfig() {
#ifdef _WIN32
  std::wstring path(32768, L'\0');
  auto size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
  if (!size || size >= path.size())
    throw std::runtime_error("无法定位 Agent 程序");
  path.resize(size);
  return fs::path(path).parent_path() / "config.toml";
#else
  auto path = fs::canonical("/proc/self/exe");
  return path == installedBinary ? installedConfig() : path.parent_path() / "config.toml";
#endif
}
bool startUpdater(const fs::path &file) {
  if (!installed(file) || !installed(defaultConfig()))
    return false;
#ifdef _WIN32
  if (!fs::is_regular_file(installedExe().parent_path() / "update.ps1"))
    return false;
  auto service = openService(SERVICE_QUERY_STATUS);
  SERVICE_STATUS_PROCESS status{};
  DWORD size = 0;
  if (!QueryServiceStatusEx(service.get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE *>(&status),
                            sizeof(status), &size) || status.dwProcessId != GetCurrentProcessId())
    return false;
  updateTask(false);
#else
  if (geteuid() != 0 || !fs::is_regular_file("/etc/wushang/update.sh") ||
      fs::canonical("/proc/self/exe") != installedBinary)
    return false;
#ifdef OPENWRT
  command("/etc/init.d/wushang-agent running");
  if (fs::is_regular_file("/etc/init.d/wushang-update") &&
      std::system("grep -q 'reload_service' /etc/init.d/wushang-update && /etc/init.d/wushang-update running") == 0) {
    command("/etc/init.d/wushang-update reload");
  } else {
    command("/bin/sh -c 'echo $$ >/sys/fs/cgroup/cgroup.procs 2>/dev/null || true; "
            "exec /bin/sh /etc/wushang/update.sh' </dev/null >/dev/null 2>&1 &");
  }
#else
  command("/usr/bin/systemctl start --no-block wushang-update.service");
#endif
#endif
  return true;
}
bool startService(const fs::path &file) {
  if (!installed(file))
    return false;
#ifdef _WIN32
  auto service = openService(SERVICE_START);
  if (!StartServiceW(service.get(), 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
    throw std::runtime_error("系统服务启动失败");
  waitState(service.get(), SERVICE_RUNNING);
#elif defined(OPENWRT)
  command("/etc/init.d/wushang-agent running || /etc/init.d/wushang-agent start");
#else
  command("/usr/bin/systemctl start wushang-agent.service");
#endif
  return true;
}
void uninstallService(const fs::path &file) {
  if (!installed(file))
    throw std::runtime_error("当前为独立配置，请从安装目录运行 Agent 卸载系统服务");
#ifdef _WIN32
  auto service = openService(SERVICE_STOP | DELETE);
  if (fs::exists(installedExe().parent_path() / "update.ps1")) {
    updateTask(true);
    fs::remove(installedExe().parent_path() / "update.ps1");
    fs::remove(installedExe().parent_path() / "wushang-agent.previous.exe");
  }
  SERVICE_STATUS status{};
  if (!ControlService(service.get(), SERVICE_CONTROL_STOP, &status) &&
      GetLastError() != ERROR_SERVICE_NOT_ACTIVE)
    throw std::runtime_error("无法停止服务");
  waitState(service.get(), SERVICE_STOPPED);
  if (!DeleteService(service.get()))
    throw std::runtime_error("无法移除服务");
  auto exe = installedExe();
  if (!DeleteFileW(exe.c_str())) {
    // Never queue deletion of a future reinstall at the same path.
    auto retired = exe;
    retired += L".removed-" + std::to_wstring(GetCurrentProcessId());
    if (!MoveFileW(exe.c_str(), retired.c_str()) ||
        !MoveFileExW(retired.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT))
      throw std::runtime_error("服务已移除，请退出后手动删除已安装的程序");
    std::cout << "Windows 将在重启时移除正在使用的程序。\n";
  }
#else
  if (!fs::is_regular_file(unit) || geteuid() != 0)
    throw std::runtime_error("请检查系统服务是否已安装，并使用 root 运行");
#ifdef OPENWRT
  if (fs::exists("/etc/init.d/wushang-update")) {
    command("/etc/init.d/wushang-update stop && /etc/init.d/wushang-update disable");
    fs::remove("/etc/init.d/wushang-update");
  }
  command("/etc/init.d/wushang-agent stop && /etc/init.d/wushang-agent disable");
#else
  if (fs::exists("/etc/systemd/system/wushang-update.timer")) {
    command("/usr/bin/systemctl disable --now wushang-update.timer && /usr/bin/systemctl stop wushang-update.service");
    fs::remove("/etc/systemd/system/wushang-update.timer");
    fs::remove("/etc/systemd/system/wushang-update.service");
  }
  command("/usr/bin/systemctl disable --now wushang-agent.service");
#endif
  fs::remove("/etc/wushang/update.sh");
  fs::remove(installedBinary.string() + ".previous");
  fs::remove(unit);
  fs::remove(installedBinary);
#ifndef OPENWRT
  command("/usr/bin/systemctl daemon-reload");
#endif
#endif
}
} // namespace agent::setup
