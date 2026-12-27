#include "util.hpp"
#include "json.hpp"
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <poll.h>
#include <signal.h>
#include <sstream>
#include <stdexcept>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;

namespace panel::util {

std::string trim(const std::string &s) {
  size_t a = 0, b = s.size();
  while (a < b && (unsigned char)s[a] <= ' ') ++a;
  while (b > a && (unsigned char)s[b - 1] <= ' ') --b;
  return s.substr(a, b - a);
}

std::vector<std::string> split(const std::string &s, char sep, bool keepEmpty) {
  std::vector<std::string> out;
  size_t start = 0;
  while (true) {
    size_t p = s.find(sep, start);
    std::string part = p == std::string::npos ? s.substr(start) : s.substr(start, p - start);
    if (keepEmpty || !part.empty()) out.push_back(std::move(part));
    if (p == std::string::npos) break;
    start = p + 1;
  }
  return out;
}

std::vector<std::string> splitLines(const std::string &s) {
  std::vector<std::string> out;
  std::istringstream in(s);
  std::string line;
  while (std::getline(in, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    out.push_back(std::move(line));
  }
  if (!s.empty() && s.back() == '\n') out.push_back("");
  return out;
}

std::string join(const std::vector<std::string> &v, const std::string &sep) {
  std::string out;
  for (size_t i = 0; i < v.size(); ++i) {
    if (i) out += sep;
    out += v[i];
  }
  return out;
}

bool startsWith(const std::string &s, const std::string &p) {
  return s.size() >= p.size() && s.compare(0, p.size(), p) == 0;
}
bool endsWith(const std::string &s, const std::string &p) {
  return s.size() >= p.size() && s.compare(s.size() - p.size(), p.size(), p) == 0;
}
bool contains(const std::string &s, const std::string &n) { return s.find(n) != std::string::npos; }
std::string lower(std::string s) {
  for (auto &c : s) c = (char)std::tolower((unsigned char)c);
  return s;
}
std::string upper(std::string s) {
  for (auto &c : s) c = (char)std::toupper((unsigned char)c);
  return s;
}
std::string replaceAll(std::string s, const std::string &from, const std::string &to) {
  if (from.empty()) return s;
  size_t p = 0;
  while ((p = s.find(from, p)) != std::string::npos) {
    s.replace(p, from.size(), to);
    p += to.size();
  }
  return s;
}
std::string shellQuote(const std::string &s) {
  std::string out = "'";
  for (char c : s) {
    if (c == '\'') out += "'\\''";
    else out += c;
  }
  out += "'";
  return out;
}
std::string jsonQuote(const std::string &s) { return Json(s).dump(); }

namespace {
struct ProcOptions {
  std::map<std::string, std::string> env;
  bool clearEnv = false;
};

int runProcess(const std::vector<std::string> &argv, const ProcOptions &opts,
               const std::function<void(const std::string &)> &onLine, std::string *collected,
               const std::function<void(pid_t)> &onStart, int timeoutSec, const std::atomic_bool *cancel,
               bool *timedOut) {
  int pfd[2];
  if (pipe(pfd) != 0) return -1;
  pid_t pid = fork();
  if (pid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    return -1;
  }
  if (pid == 0) {
    setpgid(0, 0);
    close(pfd[0]);
    dup2(pfd[1], 1);
    dup2(pfd[1], 2);
    close(pfd[1]);
    int devnull = open("/dev/null", O_RDONLY);
    if (devnull >= 0) {
      dup2(devnull, 0);
      close(devnull);
    }
    if (!opts.clearEnv) {
      for (const auto &[k, v] : opts.env) setenv(k.c_str(), v.c_str(), 1);
    }
    std::vector<char *> args;
    for (const auto &a : argv) args.push_back(const_cast<char *>(a.c_str()));
    args.push_back(nullptr);
    execvp(args[0], args.data());
    const char *msg = "exec failed: ";
    (void)!write(2, msg, strlen(msg));
    (void)!write(2, argv[0].c_str(), argv[0].size());
    (void)!write(2, "\n", 1);
    _exit(127);
  }
  close(pfd[1]);
  if (onStart) onStart(pid);
  int flags = fcntl(pfd[0], F_GETFL, 0);
  fcntl(pfd[0], F_SETFL, flags | O_NONBLOCK);
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSec > 0 ? timeoutSec : 100000);
  std::string pending;
  bool eof = false;
  bool killed = false;
  // A cancelled run only asks the process group to terminate; descendants that
  // ignore SIGTERM keep running, so the group is killed once the leader is gone
  // or the grace period elapsed.
  bool cancelRequested = false;
  auto cancelDeadline = std::chrono::steady_clock::time_point::max();
  auto killChild = [&] {
    if (killed) return;
    killed = true;
    if (timedOut) *timedOut = true;
    kill(-pid, SIGTERM);
    kill(pid, SIGTERM);
  };
  char buf[8192];
  auto consume = [&](ssize_t n) {
    pending.append(buf, size_t(n));
    if (collected && collected->size() < (8u << 20)) collected->append(buf, size_t(n));
    if (onLine) {
      size_t pos;
      while ((pos = pending.find('\n')) != std::string::npos) {
        std::string line = pending.substr(0, pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        pending.erase(0, pos + 1);
        onLine(line);
      }
    } else {
      pending.clear();
    }
  };
  while (!eof) {
    struct pollfd p{pfd[0], POLLIN, 0};
    int r = poll(&p, 1, 100);
    if (r > 0) {
      ssize_t n;
      while ((n = read(pfd[0], buf, sizeof buf)) > 0) consume(n);
      if (n == 0) eof = true;
    }
    if (!eof) {
      if (cancel && cancel->load()) {
        if (!killed) {
          killed = true;
          cancelRequested = true;
          cancelDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
          kill(-pid, SIGTERM);
          kill(pid, SIGKILL);
        }
      } else if (std::chrono::steady_clock::now() > deadline) {
        killChild();
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
      }
    }
    if (killed) {
      // Kill the rest of the group while the leader is still unreaped, so the
      // group id cannot have been recycled for an unrelated process.
      if (cancelRequested) {
        siginfo_t info{};
        bool leaderGone = waitid(P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT) == 0 && info.si_pid == pid;
        if (leaderGone || std::chrono::steady_clock::now() >= cancelDeadline) {
          kill(-pid, SIGKILL);
          cancelRequested = false;
        }
      }
      int status = 0;
      pid_t w = waitpid(pid, &status, WNOHANG);
      if (w == pid) {
        ssize_t n;
        while ((n = read(pfd[0], buf, sizeof buf)) > 0) consume(n);
        if (!pending.empty() && onLine) onLine(pending);
        close(pfd[0]);
        if (WIFEXITED(status)) return WEXITSTATUS(status);
        if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
        return -1;
      }
    }
  }
  if (!pending.empty() && onLine) onLine(pending);
  close(pfd[0]);
  int status = 0;
  // A child can close stdout and keep running; don't block forever waiting for
  // it - keep honouring the timeout until it exits.
  while (true) {
    pid_t w = waitpid(pid, &status, WNOHANG);
    if (w == pid) break;
    if (w < 0) {
      if (errno == EINTR) continue;
      status = 0;
      break;
    }
    if (cancel && cancel->load()) {
      kill(-pid, SIGKILL);
      kill(pid, SIGKILL);
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
      break;
    }
    if (std::chrono::steady_clock::now() > deadline) {
      if (timedOut) *timedOut = true;
      kill(-pid, SIGKILL);
      kill(pid, SIGKILL);
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
  return -1;
}
} // namespace

ExecResult exec(const std::string &cmd, int timeoutSec) {
  ExecResult r;
  bool to = false;
  r.code = runProcess({"/bin/sh", "-c", cmd}, {}, {}, &r.out, {}, timeoutSec, nullptr, &to);
  r.timedOut = to;
  return r;
}

ExecResult execArgs(const std::vector<std::string> &args, int timeoutSec) {
  ExecResult r;
  if (args.empty()) return r;
  bool to = false;
  r.code = runProcess(args, {}, {}, &r.out, {}, timeoutSec, nullptr, &to);
  r.timedOut = to;
  return r;
}

ExecResult execEnv(const std::vector<std::string> &args, const std::map<std::string, std::string> &env,
                   int timeoutSec) {
  ExecResult r;
  if (args.empty()) return r;
  ProcOptions o;
  o.env = env;
  bool to = false;
  r.code = runProcess(args, o, {}, &r.out, {}, timeoutSec, nullptr, &to);
  r.timedOut = to;
  return r;
}

int runStream(const std::string &cmd, const std::function<void(const std::string &)> &onLine,
              const std::function<void(pid_t)> &onStart, int timeoutSec, const std::atomic_bool *cancel) {
  bool to = false;
  return runProcess({"/bin/sh", "-c", cmd}, {}, onLine, nullptr, onStart, timeoutSec, cancel, &to);
}

std::string sha1Raw(const std::string &data) {
  unsigned char md[20];
  SHA1(reinterpret_cast<const unsigned char *>(data.data()), data.size(), md);
  return std::string(reinterpret_cast<char *>(md), sizeof md);
}

static std::string hexOf(const unsigned char *p, size_t n) {
  static const char *digits = "0123456789abcdef";
  std::string out;
  out.resize(n * 2);
  for (size_t i = 0; i < n; ++i) {
    out[i * 2] = digits[p[i] >> 4];
    out[i * 2 + 1] = digits[p[i] & 15];
  }
  return out;
}

std::string sha1Hex(const std::string &data) {
  unsigned char md[20];
  SHA1(reinterpret_cast<const unsigned char *>(data.data()), data.size(), md);
  return hexOf(md, sizeof md);
}

std::string sha256Hex(const std::string &data) {
  unsigned char md[32];
  SHA256(reinterpret_cast<const unsigned char *>(data.data()), data.size(), md);
  return hexOf(md, sizeof md);
}

std::string base64(const std::string &data) {
  if (data.empty()) return {};
  std::string out;
  out.resize(4 * ((data.size() + 2) / 3));
  int n = EVP_EncodeBlock(reinterpret_cast<unsigned char *>(out.data()),
                          reinterpret_cast<const unsigned char *>(data.data()), int(data.size()));
  out.resize(n > 0 ? size_t(n) : 0);
  return out;
}

std::string base64Decode(const std::string &data) {
  std::string clean;
  for (char c : data)
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' ||
        c == '=')
      clean += c;
  if (clean.empty()) return {};
  while (clean.size() % 4) clean += '=';
  std::string out(clean.size() / 4 * 3 + 3, '\0');
  int n = EVP_DecodeBlock(reinterpret_cast<unsigned char *>(out.data()),
                          reinterpret_cast<const unsigned char *>(clean.data()), int(clean.size()));
  if (n < 0) return {};
  size_t pad = 0;
  if (clean.size() >= 1 && clean[clean.size() - 1] == '=') ++pad;
  if (clean.size() >= 2 && clean[clean.size() - 2] == '=') ++pad;
  if (size_t(n) < pad) return {};
  out.resize(size_t(n) - pad);
  return out;
}

std::string pbkdf2(const std::string &password, const std::string &salt, int iterations, int len) {
  std::string out(size_t(len), '\0');
  if (PKCS5_PBKDF2_HMAC(password.data(), int(password.size()), reinterpret_cast<const unsigned char *>(salt.data()),
                        int(salt.size()), iterations, EVP_sha256(), len,
                        reinterpret_cast<unsigned char *>(out.data())) != 1)
    throw std::runtime_error("pbkdf2 failed");
  return out;
}

std::string randomBytesString(size_t n) {
  std::string out(n, '\0');
  if (n == 0) return out;
  // Never fall back to std::rand(): these values back passwords, session
  // tokens and nonces. A failing generator must surface as an error.
  if (RAND_bytes(reinterpret_cast<unsigned char *>(out.data()), int(n)) != 1)
    throw std::runtime_error("secure random generator unavailable");
  return out;
}
std::string randomHex(size_t bytes) { return hexOf(reinterpret_cast<const unsigned char *>(randomBytesString(bytes).data()), bytes); }

bool constantTimeEq(const std::string &a, const std::string &b) {
  if (a.size() != b.size()) return false;
  unsigned char r = 0;
  for (size_t i = 0; i < a.size(); ++i) r |= (unsigned char)(a[i] ^ b[i]);
  return r == 0;
}

int64_t nowSec() { return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }
int64_t nowMs() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

std::string formatTime(int64_t t, const char *fmt) {
  std::time_t tt = std::time_t(t);
  std::tm tm{};
  localtime_r(&tt, &tm);
  char buf[64];
  std::strftime(buf, sizeof buf, fmt, &tm);
  return buf;
}
std::string formatLocal(int64_t t) { return formatTime(t); }

std::string httpDate() {
  std::time_t tt = std::time(nullptr);
  std::tm tm{};
  gmtime_r(&tt, &tm);
  char buf[64];
  std::strftime(buf, sizeof buf, "%a, %d %b %Y %H:%M:%S GMT", &tm);
  return buf;
}

bool readFile(const std::string &path, std::string &out, size_t maxBytes, bool *truncated) {
  if (truncated) *truncated = false;
  std::ifstream f(path, std::ios::binary);
  if (!f) return false;
  f.seekg(0, std::ios::end);
  std::streamoff size = f.tellg();
  if (size < 0) return false;
  if (size > 0) {
    f.seekg(0, std::ios::beg);
    size_t take = size_t(std::min<int64_t>(size, int64_t(maxBytes)));
    out.resize(take);
    f.read(out.data(), std::streamsize(take));
    out.resize(size_t(f.gcount()));
    if (truncated && size_t(size) > out.size()) *truncated = true;
    return true;
  }
  // procfs/sysfs entries such as /proc/<pid>/cmdline report a size of 0, so the
  // seek-to-end length above would read nothing; stream those with read(2).
  f.close();
  int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  out.clear();
  char buf[8192];
  while (out.size() < maxBytes) {
    ssize_t n = ::read(fd, buf, std::min(sizeof buf, maxBytes - out.size()));
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      out.clear();
      return false;
    }
    if (n == 0) break;
    out.append(buf, size_t(n));
  }
  if (truncated) {
    char probe;
    ssize_t n = ::read(fd, &probe, 1);
    *truncated = n > 0;
  }
  ::close(fd);
  return true;
}

bool readFileFull(const std::string &path, std::string &out, size_t maxBytes, std::string *err) {
  out.clear();
  struct stat st{};
  if (::stat(path.c_str(), &st) != 0) {
    if (err) *err = std::strerror(errno);
    return false;
  }
  if (!S_ISREG(st.st_mode)) {
    if (err) *err = "不是普通文件";
    return false;
  }
  int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    if (err) *err = std::strerror(errno);
    return false;
  }
  std::string data;
  char buf[65536];
  while (true) {
    ssize_t n = ::read(fd, buf, sizeof buf);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (err) *err = std::strerror(errno);
      ::close(fd);
      return false;
    }
    if (n == 0) break;
    if (data.size() + size_t(n) > maxBytes) {
      if (err) *err = "文件超过备份大小上限";
      ::close(fd);
      return false;
    }
    data.append(buf, size_t(n));
  }
  ::close(fd);
  out.swap(data);
  return true;
}

bool writeFileAtomic(const std::string &path, const std::string &content, int mode, std::string *err) {
  std::string tmp;
  int fd = -1;
  for (int attempt = 0; attempt < 8; ++attempt) {
    tmp = path + ".tmp." + randomHex(4);
    fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode_t(mode));
    if (fd >= 0 || errno != EEXIST) break;
  }
  if (fd < 0) {
    if (err) *err = std::strerror(errno);
    return false;
  }
  size_t off = 0;
  while (off < content.size()) {
    ssize_t n = ::write(fd, content.data() + off, content.size() - off);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      if (err) *err = std::strerror(errno);
      ::close(fd);
      ::unlink(tmp.c_str());
      return false;
    }
    off += size_t(n);
  }
  // Apply permissions before fsync so file data AND mode are flushed together,
  // and use fchmod on the open fd rather than a path lookup. A silent fsync/close
  // failure must never be reported as success during a rollback.
  if (::fchmod(fd, mode_t(mode)) != 0) {
    if (err) *err = std::string("fchmod 失败：") + std::strerror(errno);
    ::close(fd);
    ::unlink(tmp.c_str());
    return false;
  }
  if (::fsync(fd) != 0) {
    if (err) *err = std::string("fsync 失败：") + std::strerror(errno);
    ::close(fd);
    ::unlink(tmp.c_str());
    return false;
  }
  if (::close(fd) != 0) {
    if (err) *err = std::string("close 失败：") + std::strerror(errno);
    ::unlink(tmp.c_str());
    return false;
  }
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    if (err) *err = std::strerror(errno);
    ::unlink(tmp.c_str());
    return false;
  }
  // Persist the directory entry so the rename survives a power loss.
  auto slash = path.find_last_of('/');
  std::string dir = slash == std::string::npos ? "." : (slash == 0 ? "/" : path.substr(0, slash));
  int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY);
  if (dfd < 0) {
    if (err) *err = std::string("无法打开目录以持久化：") + std::strerror(errno);
    return false;
  }
  bool dirSynced = ::fsync(dfd) == 0;
  int dirErr = errno;
  ::close(dfd);
  if (!dirSynced) {
    if (err) *err = std::string("目录 fsync 失败：") + std::strerror(dirErr);
    return false;
  }
  return true;
}

bool exists(const std::string &path) {
  struct stat st{};
  return ::stat(path.c_str(), &st) == 0;
}

FileBackup backupFile(const std::string &path, size_t maxBytes) {
  FileBackup backup;
  struct stat st{};
  if (::lstat(path.c_str(), &st) != 0) {
    if (errno == ENOENT) return backup; // the file legitimately does not exist
    backup.failed = true;
    backup.error = std::strerror(errno);
    return backup;
  }
  if (!S_ISREG(st.st_mode)) {
    backup.failed = true;
    backup.error = "不是普通文件";
    return backup;
  }
  std::string err;
  if (!readFileFull(path, backup.content, maxBytes, &err)) {
    // A partial or unreadable snapshot must never be rolled back as if it were
    // the original file, and must never be treated as "the file did not exist".
    backup.failed = true;
    backup.error = err;
    backup.content.clear();
    return backup;
  }
  backup.existed = true;
  backup.mode = int(st.st_mode & 07777);
  return backup;
}

bool restoreFile(const std::string &path, const FileBackup &backup, int mode, std::string *err) {
  (void)mode;
  if (backup.failed) {
    if (err) *err = backup.error.empty() ? std::string("备份不可用") : backup.error;
    return false;
  }
  if (backup.existed) {
    std::string writeErr;
    // backup.mode is always captured when backup.existed is true (0 included).
    if (!writeFileAtomic(path, backup.content, backup.mode, &writeErr)) {
      if (err) *err = writeErr;
      return false;
    }
    return true;
  }
  if (::unlink(path.c_str()) != 0 && errno != ENOENT) {
    if (err) *err = std::strerror(errno);
    return false;
  }
  return true;
}

std::vector<std::string> tailLines(const std::string &path, size_t maxBytes, size_t maxLines) {
  std::vector<std::string> lines;
  std::ifstream in(path, std::ios::binary);
  if (!in) return lines;
  in.seekg(0, std::ios::end);
  std::streamoff size = in.tellg();
  if (size <= 0) return lines;
  std::streamoff start = size > std::streamoff(maxBytes) ? size - std::streamoff(maxBytes) : 0;
  in.seekg(start);
  std::string content(size_t(size - start), '\0');
  in.read(content.data(), std::streamsize(content.size()));
  content.resize(size_t(in.gcount()));
  // Seeking into the middle of a file starts on a truncated line; discard it.
  if (start > 0) {
    auto nl = content.find('\n');
    if (nl == std::string::npos) return lines;
    content.erase(0, nl + 1);
  }
  lines = splitLines(content);
  // splitLines appends an empty trailing element for content ending in '\n';
  // that is a separator, not a real log line.
  while (!lines.empty() && lines.back().empty()) lines.pop_back();
  if (maxLines > 0 && lines.size() > maxLines) lines.erase(lines.begin(), lines.end() - std::ptrdiff_t(maxLines));
  return lines;
}
bool isDir(const std::string &path) {
  struct stat st{};
  return ::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}
bool mkdirp(const std::string &path) {
  std::error_code ec;
  fs::create_directories(path, ec);
  return isDir(path);
}
std::string readSmall(const std::string &path, size_t maxBytes) {
  std::string out;
  readFile(path, out, maxBytes);
  return out;
}
std::string realPath(const std::string &path) {
  std::error_code ec;
  auto p = fs::weakly_canonical(path, ec);
  return ec ? path : p.string();
}

std::string urlDecode(const std::string &s, bool plusAsSpace) {
  std::string out;
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size()) {
      auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
      };
      int h = hex(s[i + 1]), l = hex(s[i + 2]);
      if (h >= 0 && l >= 0) {
        out.push_back(char((h << 4) | l));
        i += 2;
        continue;
      }
    }
    if (s[i] == '+' && plusAsSpace) out.push_back(' ');
    else out.push_back(s[i]);
  }
  return out;
}

std::string urlEncode(const std::string &s) {
  static const char *hex = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : s) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
        c == '.' || c == '~') {
      out.push_back(char(c));
    } else {
      out.push_back('%');
      out.push_back(hex[c >> 4]);
      out.push_back(hex[c & 15]);
    }
  }
  return out;
}

std::map<std::string, std::string> parseQuery(const std::string &q) {
  std::map<std::string, std::string> out;
  for (const auto &pair : split(q, '&')) {
    auto eq = pair.find('=');
    if (eq == std::string::npos) out[urlDecode(pair)] = "";
    else out[urlDecode(pair.substr(0, eq))] = urlDecode(pair.substr(eq + 1));
  }
  return out;
}

std::string mimeType(const std::string &path) {
  auto p = path;
  auto dot = p.rfind('.');
  std::string ext = dot == std::string::npos ? "" : lower(p.substr(dot));
  if (ext == ".html" || ext == ".htm") return "text/html; charset=utf-8";
  if (ext == ".js" || ext == ".mjs") return "application/javascript; charset=utf-8";
  if (ext == ".css") return "text/css; charset=utf-8";
  if (ext == ".json") return "application/json; charset=utf-8";
  if (ext == ".svg") return "image/svg+xml";
  if (ext == ".png") return "image/png";
  if (ext == ".jpg" || ext == ".jpeg") return "image/jpeg";
  if (ext == ".gif") return "image/gif";
  if (ext == ".ico") return "image/x-icon";
  if (ext == ".txt" || ext == ".log" || ext == ".conf" || ext == ".md" || ext == ".sh" || ext == ".lua")
    return "text/plain; charset=utf-8";
  if (ext == ".pdf") return "application/pdf";
  if (ext == ".zip") return "application/zip";
  if (ext == ".gz" || ext == ".tgz") return "application/gzip";
  return "application/octet-stream";
}

std::string sanitizeName(const std::string &name, size_t maxLen) {
  std::string out;
  for (char c : name) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
        c == '-')
      out.push_back(c);
    else
      out.push_back('-');
  }
  while (!out.empty() && (out.front() == '.' || out.front() == '-')) out.erase(out.begin());
  if (out.size() > maxLen) out.resize(maxLen);
  if (out.empty() || out == "." || out == "..") out = "item";
  return out;
}

std::string shellEscapeArg(const std::string &s) { return shellQuote(s); }

bool hasNewline(const std::string &s) { return s.find('\n') != std::string::npos || s.find('\r') != std::string::npos; }

bool validPort(int port, bool allowZero) { return (allowZero && port == 0) || (port >= 1 && port <= 65535); }

std::string stripAnsi(const std::string &s) {
  std::string out;
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\x1b' && i + 1 < s.size() && s[i + 1] == '[') {
      i += 2;
      while (i < s.size() && !(s[i] >= '@' && s[i] <= '~')) ++i;
    } else {
      out.push_back(s[i]);
    }
  }
  return out;
}

} // namespace panel::util