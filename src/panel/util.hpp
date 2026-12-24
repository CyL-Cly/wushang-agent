#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <sys/types.h>
#include <vector>

namespace panel::util {

std::string trim(const std::string &s);
std::vector<std::string> split(const std::string &s, char sep, bool keepEmpty = false);
std::vector<std::string> splitLines(const std::string &s);
std::string join(const std::vector<std::string> &v, const std::string &sep);
bool startsWith(const std::string &s, const std::string &prefix);
bool endsWith(const std::string &s, const std::string &suffix);
bool contains(const std::string &s, const std::string &needle);
std::string lower(std::string s);
std::string upper(std::string s);
std::string replaceAll(std::string s, const std::string &from, const std::string &to);
std::string shellQuote(const std::string &s);
std::string jsonQuote(const std::string &s);

struct ExecResult {
  int code = -1;
  std::string out;
  bool timedOut = false;
};

ExecResult exec(const std::string &cmd, int timeoutSec = 60);
ExecResult execArgs(const std::vector<std::string> &args, int timeoutSec = 60);
ExecResult execEnv(const std::vector<std::string> &args, const std::map<std::string, std::string> &env,
                   int timeoutSec = 60);

// Runs `/bin/sh -c cmd`, calls onLine for each output line (without trailing newline). Returns exit code.
int runStream(const std::string &cmd, const std::function<void(const std::string &)> &onLine,
              const std::function<void(pid_t)> &onStart = {}, int timeoutSec = 0,
              const std::atomic_bool *cancel = nullptr);

std::string sha1Raw(const std::string &data);
std::string sha1Hex(const std::string &data);
std::string sha256Hex(const std::string &data);
std::string base64(const std::string &data);
std::string base64Decode(const std::string &data);
std::string pbkdf2(const std::string &password, const std::string &salt, int iterations, int len = 32);
std::string randomBytesString(size_t n);
std::string randomHex(size_t bytes);
bool constantTimeEq(const std::string &a, const std::string &b);

int64_t nowSec();
int64_t nowMs();
std::string formatTime(int64_t t, const char *fmt = "%Y-%m-%d %H:%M:%S");
std::string formatLocal(int64_t t);
std::string httpDate();

// Reads at most maxBytes of a file. The result may be a truncated prefix for
// callers that only need one (log tails, PID files); `truncated`, when given,
// reports whether bytes were dropped. Use readFileFull whenever a partial file
// must never be mistaken for a complete one.
bool readFile(const std::string &path, std::string &out, size_t maxBytes = 16u * 1024 * 1024,
              bool *truncated = nullptr);
// Reads a complete regular file. Returns false when it cannot be read or
// exceeds maxBytes; `out` is left empty so a truncated snapshot can never be
// used as if it were the whole file.
bool readFileFull(const std::string &path, std::string &out, size_t maxBytes, std::string *err = nullptr);
bool writeFileAtomic(const std::string &path, const std::string &content, int mode, std::string *err = nullptr);

// Snapshot of a file used to roll back a failed update.
struct FileBackup {
  bool existed = false; // the file existed and was captured completely
  bool failed = false;  // the file exists but could not be captured: not a usable snapshot
  std::string content;
  std::string error;
  int mode = 0; // permission bits of the captured file (0 = unknown)
};
FileBackup backupFile(const std::string &path, size_t maxBytes = 4u << 20);
// Restores the captured state and reports whether the original content is back.
// A snapshot that could not be captured restores nothing: an unusable backup
// must never delete or overwrite the live file.
bool restoreFile(const std::string &path, const FileBackup &backup, int mode, std::string *err = nullptr);

// Reads at most the last maxBytes of a text file, drops a truncated first line
// when seeking into the middle, strips a trailing blank separator line and
// returns at most maxLines lines (0 = all).
std::vector<std::string> tailLines(const std::string &path, size_t maxBytes, size_t maxLines = 0);

bool exists(const std::string &path);
bool isDir(const std::string &path);
bool mkdirp(const std::string &path);
std::string readSmall(const std::string &path, size_t maxBytes = 1 << 20);
std::string realPath(const std::string &path);

std::string urlDecode(const std::string &s, bool plusAsSpace = true);
std::string urlEncode(const std::string &s);
std::map<std::string, std::string> parseQuery(const std::string &q);
std::string mimeType(const std::string &path);
std::string sanitizeName(const std::string &name, size_t maxLen = 64);
bool hasNewline(const std::string &s);
bool validPort(int port, bool allowZero = false);
std::string shellEscapeArg(const std::string &s); // single-quoted for shell strings
std::string stripAnsi(const std::string &s);

} // namespace panel::util