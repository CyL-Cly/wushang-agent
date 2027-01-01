#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <arpa/inet.h>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#if defined(WUSHANG_PANEL)
#include "api.hpp"
#include "bootstrap.hpp"
#include "http.hpp"
#endif

#ifndef WUSHANG_AGENT_EXE
#define WUSHANG_AGENT_EXE ""
#endif

namespace {
namespace fs = std::filesystem;

struct TempDir {
  fs::path path;
  TempDir() {
    static std::atomic<int> seq{0};
    path = fs::temp_directory_path() /
           ("wushang-cli-test-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
            "-" + std::to_string(seq.fetch_add(1)));
    fs::create_directories(path);
  }
  ~TempDir() {
    std::error_code ec;
    fs::remove_all(path, ec);
  }
  TempDir(const TempDir &) = delete;
  TempDir &operator=(const TempDir &) = delete;
};

std::string readFile(const fs::path &p) {
  std::ifstream in(p, std::ios::binary);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

std::string trim(const std::string &s) {
  const auto begin = s.find_first_not_of(" \t\r\n");
  if (begin == std::string::npos) return {};
  return s.substr(begin, s.find_last_not_of(" \t\r\n") - begin + 1);
}

struct ProcResult {
  int exitCode = -1;
  bool signaled = false;
  bool timedOut = false;
  std::string out, err;
};

#ifdef _WIN32
std::wstring quoteArg(const std::wstring &s) {
  std::wstring out = L"\"";
  size_t slashes = 0;
  for (wchar_t c : s) {
    if (c == L'\\') {
      ++slashes;
      continue;
    }
    if (c == L'"')
      out.append(slashes * 2 + 1, L'\\');
    else
      out.append(slashes, L'\\');
    out.push_back(c);
    slashes = 0;
  }
  out.append(slashes * 2, L'\\');
  out.push_back(L'"');
  return out;
}
#endif

ProcResult runAgent(const std::vector<std::string> &args, const fs::path &cwd,
                    const std::map<std::string, std::string> &extraEnv = {}, int timeoutMs = 20000) {
  static std::atomic<int> seq{0};
  const int id = seq.fetch_add(1);
  const fs::path base = cwd.parent_path();
  const fs::path outPath = base / ("child-out-" + std::to_string(id) + ".txt");
  const fs::path errPath = base / ("child-err-" + std::to_string(id) + ".txt");
  fs::create_directories(cwd);

  const fs::path exe = WUSHANG_AGENT_EXE;
  ProcResult res;
  if (exe.empty()) {
    res.err = "WUSHANG_AGENT_EXE is not configured";
    return res;
  }

#ifdef _WIN32
  (void)extraEnv;
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;
  HANDLE outH = CreateFileW(outPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
  HANDLE errH = CreateFileW(errPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
  HANDLE inH = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
  if (outH == INVALID_HANDLE_VALUE || errH == INVALID_HANDLE_VALUE || inH == INVALID_HANDLE_VALUE) {
    if (outH != INVALID_HANDLE_VALUE) CloseHandle(outH);
    if (errH != INVALID_HANDLE_VALUE) CloseHandle(errH);
    if (inH != INVALID_HANDLE_VALUE) CloseHandle(inH);
    res.err = "failed to create capture files";
    return res;
  }
  std::wstring exeW = exe.wstring();
  std::wstring cmd = quoteArg(exeW);
  for (const auto &a : args) cmd += L" " + quoteArg(fs::path(a).wstring());
  std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
  cmdBuf.push_back(L'\0');
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdInput = inH;
  si.hStdOutput = outH;
  si.hStdError = errH;
  PROCESS_INFORMATION pi{};
  if (CreateProcessW(exeW.c_str(), cmdBuf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr,
                     cwd.wstring().c_str(), &si, &pi)) {
    CloseHandle(outH);
    CloseHandle(errH);
    CloseHandle(inH);
    const DWORD wr = WaitForSingleObject(pi.hProcess, static_cast<DWORD>(timeoutMs));
    if (wr == WAIT_TIMEOUT) {
      res.timedOut = true;
      TerminateProcess(pi.hProcess, 1);
      WaitForSingleObject(pi.hProcess, 5000);
    } else {
      DWORD code = 0;
      GetExitCodeProcess(pi.hProcess, &code);
      res.exitCode = static_cast<int>(code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
  } else {
    CloseHandle(outH);
    CloseHandle(errH);
    CloseHandle(inH);
    res.err = "CreateProcessW failed: " + std::to_string(GetLastError());
  }
#else
  const std::string exeStr = exe.string();
  std::vector<std::string> argStore = args;
  std::vector<char *> argv;
  argv.reserve(argStore.size() + 2);
  argv.push_back(const_cast<char *>(exeStr.c_str()));
  for (auto &a : argStore) argv.push_back(a.data());
  argv.push_back(nullptr);

  std::vector<std::string> envStrings;
  std::vector<char *> envp;
  if (!extraEnv.empty()) {
    for (char **e = environ; e && *e; ++e) {
      const std::string kv(*e);
      const std::string key = kv.substr(0, kv.find('='));
      if (!extraEnv.count(key)) envStrings.push_back(kv);
    }
    for (const auto &[k, v] : extraEnv) envStrings.push_back(k + "=" + v);
    envp.reserve(envStrings.size() + 1);
    for (auto &s : envStrings) envp.push_back(s.data());
    envp.push_back(nullptr);
  }

  pid_t pid = ::fork();
  if (pid < 0) {
    res.err = "fork failed";
    return res;
  }
  if (pid == 0) {
    int outFd = ::open(outPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (outFd >= 0) {
      ::dup2(outFd, STDOUT_FILENO);
      if (outFd != STDOUT_FILENO) ::close(outFd);
    }
    int errFd = ::open(errPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (errFd >= 0) {
      ::dup2(errFd, STDERR_FILENO);
      if (errFd != STDERR_FILENO) ::close(errFd);
    }
    (void)::chdir(cwd.c_str());
    if (!envp.empty())
      ::execve(exeStr.c_str(), argv.data(), envp.data());
    else
      ::execv(exeStr.c_str(), argv.data());
    ::_exit(127);
  }

  int status = 0;
  bool reaped = false;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
  while (!reaped) {
    const pid_t r = ::waitpid(pid, &status, WNOHANG);
    if (r == pid) {
      reaped = true;
      break;
    }
    if (r < 0 && errno != EINTR) break;
    if (std::chrono::steady_clock::now() >= deadline) {
      res.timedOut = true;
      ::kill(pid, SIGKILL);
      while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
      }
      reaped = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  if (reaped && !res.timedOut) {
    if (WIFEXITED(status))
      res.exitCode = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) {
      res.signaled = true;
      res.exitCode = 128 + WTERMSIG(status);
    }
  }
#endif

  res.out = readFile(outPath);
  res.err = readFile(errPath);
  std::error_code ec;
  fs::remove(outPath, ec);
  fs::remove(errPath, ec);
  return res;
}

bool dirIsEmpty(const fs::path &p) {
  std::error_code ec;
  return fs::is_empty(p, ec);
}

#ifndef _WIN32
struct SocketFd {
  int fd = -1;
  ~SocketFd() {
    if (fd >= 0) ::close(fd);
  }
};

int occupyLoopbackPort(SocketFd &holder, uint16_t &port) {
  holder.fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (holder.fd < 0) return -1;
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (::bind(holder.fd, reinterpret_cast<sockaddr *>(&addr), sizeof addr) != 0) return -1;
  if (::listen(holder.fd, 8) != 0) return -1;
  socklen_t len = sizeof addr;
  if (::getsockname(holder.fd, reinterpret_cast<sockaddr *>(&addr), &len) != 0) return -1;
  port = ntohs(addr.sin_port);
  return 0;
}
#endif

} // namespace

TEST(Cli, VersionAliasesExitZeroWithoutSideEffects) {
  for (const char *flag : {"version", "--version", "-v", "-V"}) {
    TempDir tmp;
    const fs::path cwd = tmp.path / "cwd";
    const auto res = runAgent({flag}, cwd);
    EXPECT_FALSE(res.timedOut) << flag;
    EXPECT_FALSE(res.signaled) << flag << " stderr=" << res.err;
    EXPECT_EQ(res.exitCode, 0) << flag << " stderr=" << res.err;
    EXPECT_EQ(trim(res.out), std::string(WUSHANG_VERSION)) << flag;
    EXPECT_TRUE(res.err.empty()) << flag << " stderr=" << res.err;
    EXPECT_TRUE(dirIsEmpty(cwd)) << flag << " must not create config or data files";
  }
}

TEST(Cli, HelpAliasesExitZeroWithPanelAndMonitoringUsage) {
  for (const char *flag : {"help", "--help", "-h"}) {
    TempDir tmp;
    const fs::path cwd = tmp.path / "cwd";
    const auto res = runAgent({flag}, cwd);
    EXPECT_FALSE(res.timedOut) << flag;
    EXPECT_FALSE(res.signaled) << flag << " stderr=" << res.err;
    EXPECT_EQ(res.exitCode, 0) << flag << " stderr=" << res.err;
    EXPECT_TRUE(res.err.empty()) << flag << " stderr=" << res.err;
    for (const char *mode : {"wushang-agent run", "wushang-agent setup", "wushang-agent pair",
                             "wushang-agent token-files", "wushang-agent sample",
                             "wushang-agent check-update", "wushang-agent stage-update",
                             "wushang-agent version", "wushang-agent help"}) {
      EXPECT_NE(res.out.find(mode), std::string::npos) << flag << " missing " << mode << " in:\n" << res.out;
    }
#if defined(WUSHANG_PANEL)
    // update.sh and panel self-update require this exact marker in --help.
    EXPECT_NE(res.out.find("wushang-agent health"), std::string::npos) << res.out;
    EXPECT_NE(res.out.find("--port"), std::string::npos) << res.out;
    EXPECT_NE(res.out.find("--data-dir"), std::string::npos) << res.out;
#endif
    EXPECT_TRUE(dirIsEmpty(cwd)) << flag << " must not touch files";
  }
}

TEST(Cli, UnknownDashFlagsExitTwoWithErrorAndNoStartup) {
  for (const char *flag : {"--nonexistent-flag", "--bogus", "-z"}) {
    TempDir tmp;
    const fs::path cwd = tmp.path / "cwd";
    const auto res = runAgent({flag}, cwd);
    EXPECT_FALSE(res.timedOut) << flag;
    EXPECT_FALSE(res.signaled) << flag << " must not crash, stderr=" << res.err;
    EXPECT_EQ(res.exitCode, 2) << flag << " stderr=" << res.err;
    EXPECT_NE(res.err.find(flag), std::string::npos) << flag << " stderr=" << res.err;
    EXPECT_TRUE(trim(res.out).empty()) << flag << " must not start panel/agent, stdout=" << res.out;
    EXPECT_TRUE(dirIsEmpty(cwd)) << flag << " must not write files";
  }
#if defined(WUSHANG_PANEL)
  {
    TempDir tmp;
    const fs::path cwd = tmp.path / "cwd";
    const auto res = runAgent({"--port", "1", "--nonexistent-flag", "--data-dir",
                               (tmp.path / "panel-data").string()},
                              cwd);
    EXPECT_FALSE(res.timedOut);
    EXPECT_FALSE(res.signaled);
    EXPECT_EQ(res.exitCode, 2) << "stderr=" << res.err;
    EXPECT_NE(res.err.find("--nonexistent-flag"), std::string::npos) << res.err;
    EXPECT_FALSE(fs::exists(tmp.path / "panel-data"));
    EXPECT_TRUE(dirIsEmpty(cwd));
  }
  {
    TempDir tmp;
    const fs::path cwd = tmp.path / "cwd";
    const auto res = runAgent({"--port"}, cwd);
    EXPECT_FALSE(res.timedOut);
    EXPECT_FALSE(res.signaled);
    EXPECT_EQ(res.exitCode, 2) << "missing --port value must exit 2, stderr=" << res.err;
    EXPECT_TRUE(dirIsEmpty(cwd));
  }
#endif
}

#if defined(WUSHANG_PANEL)
TEST(PanelUpgradeCleanup, PreservesSnapshotWhileUpdateLockHeldAndCleansAfterRelease) {
  TempDir tmp;
  const std::string savedRoot = panel::panelRoot();
  struct RootGuard {
    std::string root;
    ~RootGuard() { panel::setPanelRoot(root); }
  } rootGuard{savedRoot};
  panel::setPanelRoot(tmp.path.string());

  const std::string lockFile = (tmp.path / "wushang-update.flock").string();
  const std::string lockDirPath = (tmp.path / "wushang-update.lock").string();
  const fs::path dataPath(panel::dataDir());
  fs::create_directories(dataPath);
  const fs::path archive = dataPath / "upgrade.tgz";
  const fs::path tmpArchive = dataPath / "upgrade.tgz.tmp";
  const fs::path dbMarker = dataPath / "panel.db";
  std::ofstream(dbMarker, std::ios::binary) << "db-sentinel";

  // Nothing staged: helper is a no-op and must not create a lock file.
  EXPECT_FALSE(panel::cleanupStaleUpgradeArchives(lockFile, lockDirPath));
  EXPECT_FALSE(fs::exists(lockFile));

  // Idle lock: stale snapshot and .tmp are removed, database untouched.
  std::ofstream(archive, std::ios::binary) << "old-snapshot";
  std::ofstream(tmpArchive, std::ios::binary) << "partial-tmp";
  EXPECT_TRUE(panel::cleanupStaleUpgradeArchives(lockFile, lockDirPath));
  EXPECT_FALSE(fs::exists(archive));
  EXPECT_FALSE(fs::exists(tmpArchive));
  EXPECT_TRUE(fs::exists(dbMarker));
  EXPECT_EQ(readFile(dbMarker), "db-sentinel");

  // Active update holds flock (separate open file description): snapshot kept
  // so the update.sh EXIT trap can still roll back from it.
  std::ofstream(archive, std::ios::binary) << "rollback-snapshot";
  SocketFd lockHolder{::open(lockFile.c_str(), O_RDWR | O_CREAT, 0600)};
  ASSERT_GE(lockHolder.fd, 0);
  ASSERT_EQ(::flock(lockHolder.fd, LOCK_EX | LOCK_NB), 0);
  EXPECT_FALSE(panel::cleanupStaleUpgradeArchives(lockFile, lockDirPath));
  EXPECT_TRUE(fs::exists(archive));
  EXPECT_EQ(readFile(archive), "rollback-snapshot");
  ASSERT_EQ(::flock(lockHolder.fd, LOCK_UN), 0);
  ::close(lockHolder.fd);
  lockHolder.fd = -1;
  EXPECT_TRUE(panel::cleanupStaleUpgradeArchives(lockFile, lockDirPath));
  EXPECT_FALSE(fs::exists(archive));

  // mkdir fallback lock used on hosts without flock(1).
  std::ofstream(archive, std::ios::binary) << "mkdir-lock-snapshot";
  ASSERT_TRUE(fs::create_directory(lockDirPath));
  EXPECT_FALSE(panel::cleanupStaleUpgradeArchives(lockFile, lockDirPath));
  EXPECT_TRUE(fs::exists(archive));
  ASSERT_TRUE(fs::remove(lockDirPath));
  EXPECT_TRUE(panel::cleanupStaleUpgradeArchives(lockFile, lockDirPath));
  EXPECT_FALSE(fs::exists(archive));
  EXPECT_TRUE(fs::exists(dbMarker));
}

TEST(PanelTeardown, HttpServerBindFailureLeavesServerReusableAndStoppable) {
  SocketFd holder;
  uint16_t port = 0;
  ASSERT_EQ(occupyLoopbackPort(holder, port), 0);

  panel::HttpServer server;
  std::string err;
  EXPECT_FALSE(server.start("127.0.0.1", port, "", "", err));
  EXPECT_FALSE(err.empty());
  server.stop();

  err.clear();
  EXPECT_FALSE(server.start("127.0.0.1", port, "", "", err));
  EXPECT_FALSE(err.empty());
  server.stop();

  ::close(holder.fd);
  holder.fd = -1;

  err.clear();
  for (int i = 0; i < 16; ++i) {
    ASSERT_TRUE(server.start("127.0.0.1", 0, "", "", err)) << err;
    server.requestStop();
    server.requestStop();
    server.stop();
    server.stop();
  }
}

TEST(PanelTeardown, StopInterruptsIdleConnectionsBeforeRebind) {
  SocketFd holder;
  uint16_t port = 0;
  ASSERT_EQ(occupyLoopbackPort(holder, port), 0);
  ::close(holder.fd);
  holder.fd = -1;
  panel::HttpServer server;
  std::string err;
  for (int i = 0; i < 4; ++i) {
    ASSERT_TRUE(server.start("127.0.0.1", port, "", "", err)) << err;
    SocketFd client;
    client.fd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(client.fd, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    ASSERT_EQ(::connect(client.fd, reinterpret_cast<sockaddr *>(&addr), sizeof addr), 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    auto before = std::chrono::steady_clock::now();
    server.stop();
    EXPECT_LT(std::chrono::steady_clock::now() - before, std::chrono::seconds(3));
  }
}

TEST(PanelTeardown, BindFailureChildExitsOneWithoutSignalAcrossRepeatedRuns) {
  SocketFd holder;
  uint16_t port = 0;
  ASSERT_EQ(occupyLoopbackPort(holder, port), 0);

  for (int i = 0; i < 8; ++i) {
    TempDir tmp;
    const fs::path root = tmp.path / "panel";
    const fs::path cwd = tmp.path / "cwd";
    fs::create_directories(root / "data");
    // Stale archive from an already finished update must be cleaned on startup
    // even though this run subsequently fails to bind.
    std::ofstream(root / "data" / "upgrade.tgz", std::ios::binary) << "stale-archive";

    const auto res = runAgent({"--data-dir", root.string(), "--bind", "127.0.0.1", "--port",
                               std::to_string(port)},
                              cwd, {{"WUSHANG_SYSTEM_SERVICE", "1"}}, 30000);
    ASSERT_FALSE(res.timedOut) << "iteration " << i << " timed out";
    EXPECT_FALSE(res.signaled) << "iteration " << i << " crashed exitCode=" << res.exitCode
                              << " stderr=" << res.err;
    EXPECT_EQ(res.exitCode, 1) << "iteration " << i << " stdout=" << res.out << " stderr=" << res.err;
    EXPECT_NE(res.err.find("面板监听失败"), std::string::npos) << "stderr=" << res.err;
    EXPECT_FALSE(fs::exists(root / "data" / "upgrade.tgz"));
    EXPECT_TRUE(dirIsEmpty(cwd)) << "panel must use --data-dir, not cwd";
  }
}
#endif
