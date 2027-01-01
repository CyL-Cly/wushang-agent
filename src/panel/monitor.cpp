#include "audit.hpp"
#include "monitor.hpp"
#include "agent.hpp"
#include "api.hpp"
#include "bootstrap.hpp"
#include "sites/baota.hpp"
#include "store.hpp"
#include <algorithm>
#include <array>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <ifaddrs.h>
#include <mutex>
#include <net/if.h>
#include <netinet/in.h>
#include <pwd.h>
#include <set>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <thread>
#include <tuple>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace panel {
namespace {

struct IfaceStat {
  std::string name;
  uint64_t rx = 0, tx = 0;
  double rxSpeed = 0, txSpeed = 0;
};

struct Snap {
  int64_t t = 0;
  double cpu = 0, memUsed = 0, memTotal = 0, memAvail = 0, memCached = 0, swapTotal = 0, swapUsed = 0;
  double load1 = 0, load5 = 0, load15 = 0;
  double netIn = 0, netOut = 0, ioRead = 0, ioWrite = 0;
  uint64_t rxTotal = 0, txTotal = 0, ioReadTotal = 0, ioWriteTotal = 0;
  uint64_t processes = 0;
  std::vector<IfaceStat> ifaces;
};

struct ChartPoint {
  int64_t t = 0;
  float cpu = 0, memPct = 0;
  double netIn = 0, netOut = 0;
};

struct MonitorRecord {
  int64_t t = 0;
  double cpu = 0, memUsed = 0, netIn = 0, netOut = 0, load1 = 0, ioRead = 0, ioWrite = 0;
};

constexpr size_t kChartCap = 60;
constexpr int64_t kTabLeaseSec = 25;
constexpr size_t kMaxTabs = 32;
constexpr int kActiveIntervalSec = 1;
constexpr int kIdleIntervalSec = 15;
constexpr size_t kFlushBatchSize = 4;
constexpr int64_t kWalCheckpointIntervalSec = 60;

std::mutex g_mu;
Snap g_last;
std::array<ChartPoint, kChartCap> g_chartRing{};
size_t g_chartHead = 0;
size_t g_chartCount = 0;
std::vector<MonitorRecord> g_writeBuf;
int64_t g_lastRecordAt = 0;
std::atomic<int64_t> g_lastMonitorWalCheckpoint{0};

// Presence & cadence control
std::mutex g_cadenceMu;
std::condition_variable g_cadenceCv;
std::unordered_map<std::string, int64_t> g_visibleTabs;
bool g_monitorStarted = false;
bool g_monitorStop = false;
bool g_prevActive = false;
std::thread g_monitorThread;

// Short-TTL caches for overviewJson()
std::mutex g_overviewCacheMu;
Json g_disksCache;
int64_t g_disksCacheAt = 0;
std::vector<std::string> g_localAddrsCache;
int64_t g_localAddrsCacheAt = 0;
bool g_baotaCountDirty = true;
bool g_baotaDbPresent = false;
time_t g_baotaMtime = 0;
off_t g_baotaSize = 0;
ino_t g_baotaIno = 0;
std::vector<std::pair<std::string, bool>> g_baotaCache; // (lowercase name, enabled)

// On-demand process list cache
struct ProcKey {
  uint64_t pid = 0;
  uint64_t born = 0;
  bool operator==(const ProcKey &o) const { return pid == o.pid && born == o.born; }
};
struct ProcKeyHash {
  size_t operator()(const ProcKey &k) const noexcept {
    return std::hash<uint64_t>{}(k.pid) ^ (std::hash<uint64_t>{}(k.born) * 0x9e3779b97f4a7c15ULL + 0x9e3779b9ULL);
  }
};
struct ProcMeta {
  std::string path;
  std::string user;
  std::string cmd;
  uid_t uid = uid_t(-1);
};
struct ProcEntry {
  int64_t pid = 0;
  int64_t ppid = 0;
  int64_t threads = 0;
  int64_t handles = 0;
  int64_t started = 0;
  double cpu = 0.0;
  double mem = 0.0;
  std::string name;
  std::string user;
  std::string status;
  std::string path;
  std::string cmd;
};

std::mutex g_procMu;
std::vector<ProcEntry> g_procListCache;
int64_t g_procListAt = 0;
std::chrono::steady_clock::time_point g_procCpuAt{};
std::unordered_map<ProcKey, uint64_t, ProcKeyHash> g_procCpuPrev;
std::unordered_map<ProcKey, ProcMeta, ProcKeyHash> g_procMetaCache;
std::unordered_map<uid_t, std::string> g_uidCache;
time_t g_passwdMtime = 0;
int64_t g_uidCheckAt = 0;

struct HostInfo {
  std::string hostname, os, kernel, arch, cpuModel;
  int cores = 1;
};
HostInfo g_host;
std::once_flag g_hostOnce;

// ------------------------- zero-alloc file helpers -------------------------

ssize_t readFileBuf(const char *path, char *buf, size_t cap) {
  if (cap < 2) return -1;
  int fd = ::open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  size_t total = 0;
  while (total + 1 < cap) {
    ssize_t n = ::read(fd, buf + total, cap - 1 - total);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      return -1;
    }
    if (n == 0) break;
    total += size_t(n);
  }
  ::close(fd);
  buf[total] = '\0';
  return ssize_t(total);
}

const char *rfindChar(const char *s, size_t n, char ch) {
  while (n > 0) {
    --n;
    if (s[n] == ch) return s + n;
  }
  return nullptr;
}

bool isDigits(const char *s) {
  if (!s || !*s) return false;
  for (const unsigned char *p = reinterpret_cast<const unsigned char *>(s); *p; ++p)
    if (*p < '0' || *p > '9') return false;
  return true;
}

int countDirEntries(const char *path) {
  DIR *d = ::opendir(path);
  if (!d) return 0;
  int count = 0;
  while (auto *ent = ::readdir(d)) {
    if (ent->d_name[0] != '.') ++count;
  }
  ::closedir(d);
  return count;
}

uint64_t countProcsFast() {
  DIR *d = ::opendir("/proc");
  if (!d) return 0;
  uint64_t count = 0;
  while (auto *ent = ::readdir(d)) {
    if (ent->d_name[0] >= '1' && ent->d_name[0] <= '9' && isDigits(ent->d_name)) ++count;
  }
  ::closedir(d);
  return count;
}

double readUptimeFast() {
  char buf[128];
  if (readFileBuf("/proc/uptime", buf, sizeof buf) <= 0) return 0.0;
  return std::strtod(buf, nullptr);
}

// ------------------------- host & system samplers -------------------------

HostInfo detectHost() {
  HostInfo h;
  char buf[256];
  if (gethostname(buf, sizeof buf) == 0) h.hostname = buf;
  struct utsname u{};
  if (uname(&u) == 0) {
    h.kernel = std::string(u.release) + " " + u.version;
    h.arch = u.machine;
  }
  {
    std::ifstream in("/etc/os-release");
    std::string line;
    while (std::getline(in, line)) {
      if (line.rfind("PRETTY_NAME=", 0) == 0) {
        h.os = line.substr(12);
        if (h.os.size() >= 2 && h.os.front() == '"' && h.os.back() == '"') h.os = h.os.substr(1, h.os.size() - 2);
      }
    }
  }
  {
    std::ifstream in("/proc/cpuinfo");
    std::string line;
    while (std::getline(in, line)) {
      if (line.rfind("model name", 0) == 0) {
        auto c = line.find(':');
        if (c != std::string::npos) h.cpuModel = util::trim(line.substr(c + 1));
        break;
      }
    }
  }
  h.cores = int(std::max(1u, std::thread::hardware_concurrency()));
  if (h.cpuModel.empty()) h.cpuModel = "CPU";
  return h;
}

void readMem(Snap &s) {
  char buf[4096];
  ssize_t n = readFileBuf("/proc/meminfo", buf, sizeof buf);
  if (n <= 0) return;
  uint64_t memTotal = 0, memFree = 0, memAvail = 0, buffers = 0, cached = 0, swapTotal = 0, swapFree = 0;
  bool hasAvail = false;
  const char *p = buf;
  const char *end = buf + n;
  while (p < end) {
    const char *nl = static_cast<const char *>(std::memchr(p, '\n', size_t(end - p)));
    const char *le = nl ? nl : end;
    const char *colon = static_cast<const char *>(std::memchr(p, ':', size_t(le - p)));
    if (colon) {
      size_t kl = size_t(colon - p);
      uint64_t v = std::strtoull(colon + 1, nullptr, 10) * 1024ULL;
      if (kl == 8 && std::memcmp(p, "MemTotal", 8) == 0) memTotal = v;
      else if (kl == 7 && std::memcmp(p, "MemFree", 7) == 0) memFree = v;
      else if (kl == 12 && std::memcmp(p, "MemAvailable", 12) == 0) {
        memAvail = v;
        hasAvail = true;
      } else if (kl == 7 && std::memcmp(p, "Buffers", 7) == 0) buffers = v;
      else if (kl == 6 && std::memcmp(p, "Cached", 6) == 0) cached = v;
      else if (kl == 9 && std::memcmp(p, "SwapTotal", 9) == 0) swapTotal = v;
      else if (kl == 8 && std::memcmp(p, "SwapFree", 8) == 0) swapFree = v;
    }
    p = nl ? nl + 1 : end;
  }
  s.memTotal = double(memTotal);
  double avail = double(hasAvail ? memAvail : (memFree + buffers + cached));
  s.memAvail = avail;
  s.memUsed = s.memTotal > avail ? s.memTotal - avail : 0.0;
  s.memCached = double(cached + buffers);
  s.swapTotal = double(swapTotal);
  s.swapUsed = double(swapTotal >= swapFree ? swapTotal - swapFree : 0);
}

std::vector<IfaceStat> readNet(uint64_t &rxTotal, uint64_t &txTotal) {
  std::vector<IfaceStat> out;
  rxTotal = txTotal = 0;
  char buf[8192];
  ssize_t n = readFileBuf("/proc/net/dev", buf, sizeof buf);
  if (n <= 0) return out;
  const char *p = buf;
  const char *end = buf + n;
  // skip 2 header lines
  for (int h = 0; h < 2 && p < end; ++h) {
    const char *nl = static_cast<const char *>(std::memchr(p, '\n', size_t(end - p)));
    p = nl ? nl + 1 : end;
  }
  while (p < end) {
    const char *nl = static_cast<const char *>(std::memchr(p, '\n', size_t(end - p)));
    const char *le = nl ? nl : end;
    const char *colon = static_cast<const char *>(std::memchr(p, ':', size_t(le - p)));
    if (colon) {
      const char *ns = p;
      while (ns < colon && (*ns == ' ' || *ns == '\t')) ++ns;
      const char *ne = colon;
      while (ne > ns && (ne[-1] == ' ' || ne[-1] == '\t')) --ne;
      size_t nlen = size_t(ne - ns);
      if (!(nlen == 2 && ns[0] == 'l' && ns[1] == 'o') && nlen > 0) {
        const char *cur = colon + 1;
        uint64_t vals[9] = {0};
        for (int i = 0; i < 9 && cur < le; ++i) {
          while (cur < le && (*cur == ' ' || *cur == '\t')) ++cur;
          char *nxt = nullptr;
          vals[i] = std::strtoull(cur, &nxt, 10);
          if (nxt == cur) break;
          cur = nxt;
        }
        IfaceStat st;
        st.name.assign(ns, nlen);
        st.rx = vals[0];
        st.tx = vals[8];
        rxTotal += st.rx;
        txTotal += st.tx;
        out.push_back(std::move(st));
      }
    }
    p = nl ? nl + 1 : end;
  }
  return out;
}

void diskSectors(uint64_t &readBytes, uint64_t &writeBytes) {
  readBytes = writeBytes = 0;
  char buf[8192];
  ssize_t n = readFileBuf("/proc/diskstats", buf, sizeof buf);
  if (n <= 0) return;
  const char *p = buf;
  const char *end = buf + n;
  while (p < end) {
    const char *nl = static_cast<const char *>(std::memchr(p, '\n', size_t(end - p)));
    const char *le = nl ? nl : end;
    const char *cur = p;
    auto skipWs = [&] {
      while (cur < le && (*cur == ' ' || *cur == '\t')) ++cur;
    };
    auto skipTok = [&] {
      while (cur < le && *cur != ' ' && *cur != '\t') ++cur;
    };
    // major, minor, name
    skipWs(); skipTok();
    skipWs(); skipTok();
    skipWs();
    const char *ns = cur;
    skipTok();
    size_t nlen = size_t(cur - ns);
    if (nlen > 0 && !(nlen >= 4 && std::memcmp(ns, "loop", 4) == 0) &&
        !(nlen >= 3 && std::memcmp(ns, "ram", 3) == 0) && nlen < 64) {
      char sysPath[96];
      std::memcpy(sysPath, "/sys/block/", 11);
      std::memcpy(sysPath + 11, ns, nlen);
      sysPath[11 + nlen] = '\0';
      struct stat st{};
      if (::stat(sysPath, &st) == 0 && S_ISDIR(st.st_mode)) {
        uint64_t v[7] = {0};
        for (int i = 0; i < 7 && cur < le; ++i) {
          skipWs();
          char *nxt = nullptr;
          v[i] = std::strtoull(cur, &nxt, 10);
          if (nxt == cur) break;
          cur = nxt;
        }
        readBytes += v[2] * 512ULL;  // sectors read (field 3)
        writeBytes += v[6] * 512ULL; // sectors written (field 7)
      }
    }
    p = nl ? nl + 1 : end;
  }
}

double cpuUsage() {
  static std::mutex mu;
  static uint64_t prevTotal = 0, prevIdle = 0;
  char buf[512];
  ssize_t n = readFileBuf("/proc/stat", buf, sizeof buf);
  if (n <= 0) return 0.0;
  const char *cur = buf;
  const char *nl = static_cast<const char *>(std::memchr(buf, '\n', size_t(n)));
  const char *end = nl ? nl : (buf + n);
  // Skip "cpu"
  while (cur < end && *cur != ' ' && *cur != '\t') ++cur;
  uint64_t total = 0, idle = 0;
  for (int i = 0; i < 8 && cur < end; ++i) {
    while (cur < end && (*cur == ' ' || *cur == '\t')) ++cur;
    char *nxt = nullptr;
    uint64_t v = std::strtoull(cur, &nxt, 10);
    if (nxt == cur) break;
    if (i == 3 || i == 4) idle += v;
    total += v;
    cur = nxt;
  }
  std::lock_guard lock(mu);
  double usage = 0.0;
  if (prevTotal && total > prevTotal) {
    double dt = double(total - prevTotal);
    double di = double(idle > prevIdle ? idle - prevIdle : 0);
    usage = std::clamp(100.0 * (dt - di) / dt, 0.0, 100.0);
  }
  prevTotal = total;
  prevIdle = idle;
  return usage;
}

void maybeCheckpointMonitorWal() {
  const auto elapsed = std::chrono::steady_clock::now().time_since_epoch();
  int64_t now = std::chrono::duration_cast<std::chrono::seconds>(elapsed).count();
  int64_t prev = g_lastMonitorWalCheckpoint.load(std::memory_order_relaxed);
  if (prev && now - prev < kWalCheckpointIntervalSec) return;
  if (!g_lastMonitorWalCheckpoint.compare_exchange_strong(prev, now, std::memory_order_relaxed)) return;
  // A busy handle can skip this pass. Let the next flush retry.
  if (!db().checkpointWal())
    g_lastMonitorWalCheckpoint.compare_exchange_strong(now, prev, std::memory_order_relaxed);
}

void flushMonitorBufferLocked(std::vector<MonitorRecord> &batch) {
  if (batch.empty()) return;
  bool committed = false;
  try {
    db().transaction([&] {
      for (const auto &rec : batch) {
        db().insert("INSERT OR REPLACE INTO monitor(t,cpu,mem,net_in,net_out,load,io_read,io_write) VALUES(?,?,?,?,?,?,?,?)",
                    {std::to_string(rec.t), std::to_string(rec.cpu), std::to_string(rec.memUsed),
                     std::to_string(rec.netIn), std::to_string(rec.netOut), std::to_string(rec.load1),
                     std::to_string(rec.ioRead), std::to_string(rec.ioWrite)});
      }
    });
    committed = true;
  } catch (...) {
  }
  batch.clear();
  if (committed) maybeCheckpointMonitorWal();
}

void sampleOnce() {
  Snap s;
  s.t = util::nowSec();
  s.cpu = std::clamp(cpuUsage(), 0.0, 100.0);
  readMem(s);
  {
    char buf[128];
    if (readFileBuf("/proc/loadavg", buf, sizeof buf) > 0) {
      char *p = buf;
      s.load1 = std::strtod(p, &p);
      s.load5 = std::strtod(p, &p);
      s.load15 = std::strtod(p, &p);
    }
  }
  uint64_t rx = 0, tx = 0, dr = 0, dw = 0;
  s.ifaces = readNet(rx, tx);
  diskSectors(dr, dw);
  s.rxTotal = rx;
  s.txTotal = tx;
  s.ioReadTotal = dr;
  s.ioWriteTotal = dw;
  s.processes = countProcsFast();

  std::vector<MonitorRecord> toFlush;
  {
    std::lock_guard lock(g_mu);
    if (g_last.t && s.t >= g_last.t) {
      double dt = double(std::max<int64_t>(1, s.t - g_last.t));
      s.netIn = rx >= g_last.rxTotal ? double(rx - g_last.rxTotal) / dt : 0;
      s.netOut = tx >= g_last.txTotal ? double(tx - g_last.txTotal) / dt : 0;
      s.ioRead = dr >= g_last.ioReadTotal ? double(dr - g_last.ioReadTotal) / dt : 0;
      s.ioWrite = dw >= g_last.ioWriteTotal ? double(dw - g_last.ioWriteTotal) / dt : 0;
      for (auto &it : s.ifaces) {
        for (const auto &old : g_last.ifaces) {
          if (old.name == it.name) {
            it.rxSpeed = it.rx >= old.rx ? double(it.rx - old.rx) / dt : 0;
            it.txSpeed = it.tx >= old.tx ? double(it.tx - old.tx) / dt : 0;
            break;
          }
        }
      }
    }
    g_last = s;
    ChartPoint cp;
    cp.t = s.t;
    cp.cpu = float(s.cpu);
    cp.memPct = float(s.memTotal > 0 ? s.memUsed * 100.0 / s.memTotal : 0.0);
    cp.netIn = s.netIn;
    cp.netOut = s.netOut;
    g_chartRing[g_chartHead] = cp;
    g_chartHead = (g_chartHead + 1) % kChartCap;
    if (g_chartCount < kChartCap) ++g_chartCount;

    if (g_lastRecordAt == 0 || s.t - g_lastRecordAt >= 15) {
      g_lastRecordAt = s.t;
      MonitorRecord mr;
      mr.t = s.t;
      mr.cpu = s.cpu;
      mr.memUsed = s.memUsed;
      mr.netIn = s.netIn;
      mr.netOut = s.netOut;
      mr.load1 = s.load1;
      mr.ioRead = s.ioRead;
      mr.ioWrite = s.ioWrite;
      g_writeBuf.push_back(mr);
      if (g_writeBuf.size() >= kFlushBatchSize) toFlush.swap(g_writeBuf);
    }
  }
  if (!toFlush.empty()) flushMonitorBufferLocked(toFlush);
}

// ------------------------- on-demand process collector -------------------------

std::string resolveUserLocked(uid_t uid, int64_t now) {
  if (now - g_uidCheckAt > 300 || g_uidCache.empty()) {
    g_uidCheckAt = now;
    struct stat st{};
    if (::stat("/etc/passwd", &st) == 0 && st.st_mtime != g_passwdMtime) {
      g_passwdMtime = st.st_mtime;
      g_uidCache.clear();
    } else if (g_uidCache.size() > 1024) {
      g_uidCache.clear();
    }
  }
  auto it = g_uidCache.find(uid);
  if (it != g_uidCache.end()) return it->second;
  struct passwd pwd{}, *res = nullptr;
  char buf[4096];
  std::string out;
  if (getpwuid_r(uid, &pwd, buf, sizeof buf, &res) == 0 && res && res->pw_name)
    out = res->pw_name;
  else
    out = std::to_string(uid);
  if (g_uidCache.size() < 1024) g_uidCache.emplace(uid, out);
  return out;
}

std::string readCmdlineFast(const char *pidStr) {
  char path[64];
  std::snprintf(path, sizeof path, "/proc/%s/cmdline", pidStr);
  char buf[4096];
  ssize_t n = readFileBuf(path, buf, sizeof buf);
  if (n <= 0) return {};
  for (ssize_t i = 0; i < n; ++i)
    if (buf[i] == '\0') buf[i] = ' ';
  return redactSecrets(util::trim(std::string(buf, size_t(n))));
}

void collectRawProcs(std::vector<ProcEntry> &out, std::unordered_map<ProcKey, uint64_t, ProcKeyHash> &nextCpu,
                     std::unordered_map<ProcKey, ProcMeta, ProcKeyHash> &nextMeta,
                     const std::unordered_map<ProcKey, uint64_t, ProcKeyHash> &prevCpu,
                     double elapsedSec, bool includeDetails, int64_t nowSec) {
  out.clear();
  nextCpu.clear();
  nextMeta.clear();
  DIR *dir = ::opendir("/proc");
  if (!dir) return;
  static const long hz = sysconf(_SC_CLK_TCK);
  static const long pageSize = sysconf(_SC_PAGESIZE);
  static const unsigned ncpu = std::max(1u, std::thread::hardware_concurrency());
  const double cpuScale = hz > 0 ? (100.0 / double(hz) / double(ncpu)) : 0.0;
  const int64_t bootSec = nowSec - int64_t(readUptimeFast());

  while (auto *ent = ::readdir(dir)) {
    const char *pidStr = ent->d_name;
    if (pidStr[0] < '1' || pidStr[0] > '9' || !isDigits(pidStr)) continue;
    char pathBuf[64];
    std::snprintf(pathBuf, sizeof pathBuf, "/proc/%s/stat", pidStr);
    char statBuf[1024];
    ssize_t n = readFileBuf(pathBuf, statBuf, sizeof statBuf);
    if (n <= 0) continue;
    const char *lp = static_cast<const char *>(std::memchr(statBuf, '(', size_t(n)));
    const char *rp = lp ? rfindChar(statBuf, size_t(n), ')') : nullptr;
    if (!lp || !rp || rp <= lp) continue;

    ProcEntry e;
    e.pid = int64_t(std::strtoull(pidStr, nullptr, 10));
    e.name.assign(lp + 1, size_t(rp - lp - 1));
    const char *cur = rp + 1;
    const char *end = statBuf + n;
    uint64_t utime = 0, stime = 0, born = 0;
    int idx = 0;
    while (idx <= 21) {
      while (cur < end && (*cur == ' ' || *cur == '\t')) ++cur;
      if (cur >= end) break;
      const char *ts = cur;
      while (cur < end && *cur != ' ' && *cur != '\t' && *cur != '\n') ++cur;
      const char *te = cur;
      if (idx == 0) e.status.assign(ts, size_t(te - ts));
      else if (idx == 1) e.ppid = int64_t(std::strtoull(ts, nullptr, 10));
      else if (idx == 11) utime = std::strtoull(ts, nullptr, 10);
      else if (idx == 12) stime = std::strtoull(ts, nullptr, 10);
      else if (idx == 17) e.threads = int64_t(std::strtoull(ts, nullptr, 10));
      else if (idx == 19) born = std::strtoull(ts, nullptr, 10);
      else if (idx == 21) e.mem = double(std::strtoull(ts, nullptr, 10) * uint64_t(pageSize > 0 ? pageSize : 4096));
      ++idx;
    }
    if (idx < 22) continue;
    uint64_t totalTicks = utime + stime;
    ProcKey key{uint64_t(e.pid), born};
    nextCpu.emplace(key, totalTicks);

    if (includeDetails) {
      e.started = hz > 0 ? bootSec + int64_t(born / uint64_t(hz)) : bootSec;
      auto pit = prevCpu.find(key);
      if (pit != prevCpu.end() && elapsedSec > 0.0 && totalTicks >= pit->second && cpuScale > 0.0) {
        e.cpu = std::min(100.0, double(totalTicks - pit->second) * cpuScale / elapsedSec);
      }
      ProcMeta meta;
      auto mit = g_procMetaCache.find(key);
      if (mit != g_procMetaCache.end()) meta = mit->second;
      if (meta.path.empty()) {
        std::snprintf(pathBuf, sizeof pathBuf, "/proc/%s/exe", pidStr);
        char linkBuf[4096];
        ssize_t ln = ::readlink(pathBuf, linkBuf, sizeof linkBuf);
        if (ln > 0 && size_t(ln) < sizeof linkBuf) meta.path.assign(linkBuf, size_t(ln));
      }
      if (meta.uid == uid_t(-1)) {
        std::snprintf(pathBuf, sizeof pathBuf, "/proc/%s", pidStr);
        struct stat st{};
        if (::stat(pathBuf, &st) == 0) meta.uid = st.st_uid;
      }
      if (meta.user.empty() && meta.uid != uid_t(-1)) meta.user = resolveUserLocked(meta.uid, nowSec);
      if (meta.cmd.empty()) meta.cmd = readCmdlineFast(pidStr);
      e.path = meta.path;
      e.user = meta.user;
      e.cmd = meta.cmd;
      if (!meta.path.empty() || !meta.user.empty() || !meta.cmd.empty() || meta.uid != uid_t(-1))
        nextMeta.emplace(key, std::move(meta));
      std::snprintf(pathBuf, sizeof pathBuf, "/proc/%s/fd", pidStr);
      e.handles = countDirEntries(pathBuf);
      out.push_back(std::move(e));
    }
  }
  ::closedir(dir);
}

std::vector<ProcEntry> getProcessesCached() {
  std::unique_lock lock(g_procMu);
  int64_t nowSec = util::nowSec();
  if (!g_procListCache.empty() && nowSec - g_procListAt < 2) {
    return g_procListCache;
  }
  auto nowMono = std::chrono::steady_clock::now();
  double elapsed = g_procCpuAt == std::chrono::steady_clock::time_point{}
                       ? -1.0
                       : std::chrono::duration<double>(nowMono - g_procCpuAt).count();
  std::vector<ProcEntry> entries;
  std::unordered_map<ProcKey, uint64_t, ProcKeyHash> nextCpu;
  std::unordered_map<ProcKey, ProcMeta, ProcKeyHash> nextMeta;

  if (elapsed < 0.0 || elapsed > 15.0) {
    // Cold start: grab a quick baseline so CPU% is accurate on the very first load.
    std::unordered_map<ProcKey, uint64_t, ProcKeyHash> baseCpu;
    std::unordered_map<ProcKey, ProcMeta, ProcKeyHash> unusedMeta;
    collectRawProcs(entries, baseCpu, unusedMeta, {}, 0.0, false, nowSec);
    auto t0 = std::chrono::steady_clock::now();
    lock.unlock();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    lock.lock();
    nowSec = util::nowSec();
    auto t1 = std::chrono::steady_clock::now();
    double dt = std::chrono::duration<double>(t1 - t0).count();
    collectRawProcs(entries, nextCpu, nextMeta, baseCpu, dt, true, nowSec);
    g_procCpuAt = t1;
  } else {
    collectRawProcs(entries, nextCpu, nextMeta, g_procCpuPrev, elapsed, true, nowSec);
    g_procCpuAt = nowMono;
  }
  g_procCpuPrev = std::move(nextCpu);
  g_procMetaCache = std::move(nextMeta);
  g_procListCache = entries;
  g_procListAt = nowSec;
  return entries;
}

Json procEntryToJson(const ProcEntry &e) {
  Json p = Json::object();
  p["pid"] = e.pid;
  p["ppid"] = e.ppid;
  p["name"] = e.name;
  p["user"] = e.user;
  p["status"] = e.status;
  p["path"] = e.path;
  p["cpu"] = e.cpu;
  p["mem"] = e.mem;
  p["threads"] = e.threads;
  p["handles"] = e.handles;
  p["started"] = e.started;
  p["cmd"] = e.cmd;
  return p;
}

// ------------------------- overview helpers -------------------------

bool isVirtualIface(const std::string &name) {
  static constexpr const char *kPrefixes[] = {
      "docker", "br-", "veth", "cni", "flannel", "cali", "kube", "virbr", "podman",
      "lxc",    "lxd", "tailscale", "wg", "tun", "tap", "utun", "zt", "dummy",
  };
  for (const char *prefix : kPrefixes) {
    if (name.rfind(prefix, 0) == 0) return true;
  }
  return false;
}

std::vector<std::string> localAddresses() {
  int64_t now = util::nowSec();
  {
    std::lock_guard lock(g_overviewCacheMu);
    if (g_localAddrsCacheAt != 0 && now - g_localAddrsCacheAt < 10) return g_localAddrsCache;
  }
  std::vector<NetAddrCandidate> candidates;
  struct ifaddrs *ifa = nullptr;
  if (getifaddrs(&ifa) != 0) return {};
  for (auto *p = ifa; p; p = p->ifa_next) {
    if (!p->ifa_addr) continue;
    NetAddrCandidate c;
    c.iface = p->ifa_name ? p->ifa_name : "";
    c.isLoopback = (p->ifa_flags & IFF_LOOPBACK) != 0;
    c.isUp = (p->ifa_flags & IFF_UP) != 0;
    char buf[INET6_ADDRSTRLEN] = {0};
    if (p->ifa_addr->sa_family == AF_INET) {
      c.isIpv6 = false;
      if (!inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in *>(p->ifa_addr)->sin_addr, buf, sizeof buf)) continue;
    } else if (p->ifa_addr->sa_family == AF_INET6) {
      c.isIpv6 = true;
      if (!inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6 *>(p->ifa_addr)->sin6_addr, buf, sizeof buf)) continue;
    } else {
      continue;
    }
    c.ip = buf;
    candidates.push_back(std::move(c));
  }
  freeifaddrs(ifa);
  auto sorted = filterAndSortLocalAddresses(candidates);
  {
    std::lock_guard lock(g_overviewCacheMu);
    g_localAddrsCache = sorted;
    g_localAddrsCacheAt = now;
  }
  return sorted;
}

Json disksJson() {
  int64_t now = util::nowSec();
  {
    std::lock_guard lock(g_overviewCacheMu);
    if (g_disksCacheAt != 0 && now - g_disksCacheAt < 5) return g_disksCache;
  }
  Json arr = Json::array();
  std::ifstream in("/proc/mounts");
  std::string dev, mount, fstype, rest;
  std::set<std::string> seen;
  while (in >> dev >> mount >> fstype) {
    std::getline(in, rest);
    if (dev.rfind("/dev/", 0) != 0 && mount != "/") continue;
    if (fstype == "squashfs" || fstype == "iso9660" || fstype == "tmpfs" || fstype == "devtmpfs") continue;
    if (!seen.insert(mount).second) continue;
    struct statvfs st{};
    if (statvfs(mount.c_str(), &st) != 0 || st.f_blocks == 0) continue;
    uint64_t total = uint64_t(st.f_blocks) * st.f_frsize;
    uint64_t avail = uint64_t(st.f_bavail) * st.f_frsize;
    uint64_t used = total - uint64_t(st.f_bfree) * st.f_frsize;
    Json d = Json::object();
    d["mount"] = mount;
    d["fs"] = fstype;
    d["device"] = dev;
    d["total"] = total;
    d["used"] = used;
    d["avail"] = avail;
    d["percent"] = total ? double(used) * 100.0 / double(total) : 0.0;
    arr.push(std::move(d));
  }
  {
    std::lock_guard lock(g_overviewCacheMu);
    g_disksCache = arr;
    g_disksCacheAt = now;
  }
  return arr;
}

Json siteCounts() {
  std::set<std::string> managedNames;
  int total = 0, enabled = 0;
  try {
    db().queryEach("SELECT name,enabled FROM sites", {}, [&](sqlite3_stmt *stmt) {
      const unsigned char *nm = sqlite3_column_text(stmt, 0);
      if (nm) managedNames.insert(util::lower(reinterpret_cast<const char *>(nm)));
      ++total;
      if (sqlite3_column_int(stmt, 1) == 1) ++enabled;
    });
  } catch (...) {
  }
  // Cache BaoTa inventory by default.db stat signature to avoid opening SQLite on every overview poll.
  static constexpr const char *kBaotaDb = "/www/server/panel/data/default.db";
  struct stat bst{};
  bool hasBaota = ::stat(kBaotaDb, &bst) == 0 && S_ISREG(bst.st_mode);
  std::vector<std::pair<std::string, bool>> baotaList;
  {
    std::lock_guard lock(g_overviewCacheMu);
    if (!hasBaota) {
      g_baotaDbPresent = false;
      g_baotaCache.clear();
      g_baotaCountDirty = false;
    } else if (g_baotaCountDirty || !g_baotaDbPresent || bst.st_mtime != g_baotaMtime ||
               bst.st_size != g_baotaSize || bst.st_ino != g_baotaIno) {
      g_baotaDbPresent = true;
      g_baotaMtime = bst.st_mtime;
      g_baotaSize = bst.st_size;
      g_baotaIno = bst.st_ino;
      g_baotaCountDirty = false;
      g_baotaCache.clear();
      for (const auto &site : sites::baotaSites({})) {
        g_baotaCache.emplace_back(util::lower(site.name), site.enabled);
      }
    }
    baotaList = g_baotaCache;
  }
  for (const auto &[bname, benabled] : baotaList) {
    if (managedNames.count(bname)) continue;
    ++total;
    if (benabled) ++enabled;
  }
  Json counts = Json::object();
  counts["sites"] = total;
  counts["sites_enabled"] = enabled;
  return counts;
}

bool validTabId(const std::string &id) {
  if (id.empty() || id.size() > 64) return false;
  for (unsigned char c : id) {
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
      return false;
  }
  return true;
}

bool hasVisiblePanelTabLocked(int64_t now) {
  for (auto it = g_visibleTabs.begin(); it != g_visibleTabs.end();) {
    if (it->second <= now) it = g_visibleTabs.erase(it);
    else ++it;
  }
  return !g_visibleTabs.empty();
}

bool isCadenceActiveLocked(int64_t now) {
  return hasVisiblePanelTabLocked(now) || agent::activeDashboardSubscriptions() > 0;
}

} // namespace

std::vector<std::string> filterAndSortLocalAddresses(const std::vector<NetAddrCandidate> &candidates) {
  struct RankedAddr {
    int ifaceRank = 0;
    int familyRank = 0;
    size_t index = 0;
    std::string ip;
  };
  std::vector<RankedAddr> ranked;
  ranked.reserve(candidates.size());
  for (size_t i = 0; i < candidates.size(); ++i) {
    const auto &c = candidates[i];
    if (c.ip.empty() || c.isLoopback || !c.isUp || c.iface == "lo") continue;
    if (!c.isIpv6) {
      struct in_addr in4{};
      if (inet_pton(AF_INET, c.ip.c_str(), &in4) != 1) continue;
      uint32_t addr = ntohl(in4.s_addr);
      if ((addr & 0xff000000u) == 0x7f000000u) continue;
      if ((addr & 0xff000000u) == 0x00000000u) continue;
      if ((addr & 0xffff0000u) == 0xa9fe0000u) continue;
    } else {
      struct in6_addr in6{};
      if (inet_pton(AF_INET6, c.ip.c_str(), &in6) != 1) continue;
      if (IN6_IS_ADDR_LOOPBACK(&in6) || IN6_IS_ADDR_LINKLOCAL(&in6) || IN6_IS_ADDR_UNSPECIFIED(&in6) ||
          IN6_IS_ADDR_MULTICAST(&in6)) {
        continue;
      }
    }
    ranked.push_back({isVirtualIface(c.iface) ? 1 : 0, c.isIpv6 ? 1 : 0, i, c.ip});
  }
  std::sort(ranked.begin(), ranked.end(), [](const RankedAddr &a, const RankedAddr &b) {
    return std::tie(a.ifaceRank, a.familyRank, a.index) < std::tie(b.ifaceRank, b.familyRank, b.index);
  });
  std::vector<std::string> out;
  std::set<std::string> seen;
  for (const auto &r : ranked) {
    if (seen.insert(r.ip).second) out.push_back(r.ip);
  }
  return out;
}

void updatePanelPresence(const std::string &tabId, bool visible) {
  if (!validTabId(tabId)) return;
  bool notify = false;
  {
    std::lock_guard lock(g_cadenceMu);
    int64_t now = util::nowSec();
    bool before = isCadenceActiveLocked(now);
    if (visible) {
      if (g_visibleTabs.size() >= kMaxTabs && g_visibleTabs.find(tabId) == g_visibleTabs.end()) {
        // Evict soonest-expiring tab to stay bounded.
        auto oldest = g_visibleTabs.begin();
        for (auto it = g_visibleTabs.begin(); it != g_visibleTabs.end(); ++it)
          if (it->second < oldest->second) oldest = it;
        g_visibleTabs.erase(oldest);
      }
      g_visibleTabs[tabId] = now + kTabLeaseSec;
    } else {
      g_visibleTabs.erase(tabId);
    }
    bool after = isCadenceActiveLocked(now);
    notify = (before != after);
  }
  if (notify) g_cadenceCv.notify_all();
}

void touchPanelTab(const std::string &tabId) {
  updatePanelPresence(tabId, true);
}

void notifyMonitorCadence() {
  { std::lock_guard lock(g_cadenceMu); }
  g_cadenceCv.notify_all();
}

bool monitorIsActiveCadence() {
  std::lock_guard lock(g_cadenceMu);
  return isCadenceActiveLocked(util::nowSec());
}

void invalidateSiteCountsCache() {
  std::lock_guard lock(g_overviewCacheMu);
  g_baotaCountDirty = true;
}

void flushMonitorBuffer() {
  std::vector<MonitorRecord> toFlush;
  {
    std::lock_guard lock(g_mu);
    toFlush.swap(g_writeBuf);
  }
  if (!toFlush.empty()) flushMonitorBufferLocked(toFlush);
}

int64_t pruneMonitorHistory(int64_t nowSec, int batchSize, int maxBatches) {
  if (batchSize <= 0 || maxBatches <= 0) return 0;
  batchSize = std::min(batchSize, 10000);
  const std::string cutoff = std::to_string(nowSec - kMonitorRetentionSec);
  const std::string limit = std::to_string(batchSize);
  int64_t removed = 0;
  for (int i = 0; i < maxBatches; ++i) {
    const int n = db().transaction([&] {
      // Find the first row to keep under the same write lock as the delete.
      // The rowid breaks ties if a legacy table has repeated timestamps.
      const auto next = db().query("SELECT t,rowid AS id FROM monitor WHERE t < ? ORDER BY t,rowid LIMIT 1 OFFSET ?",
                                   {cutoff, limit});
      if (next.empty()) {
        db().insert("DELETE FROM monitor WHERE t < ?", {cutoff});
      } else {
        db().insert("DELETE FROM monitor WHERE (t,rowid) < (?,?)", {next.front().get("t"), next.front().get("id")});
      }
      return db().changes();
    });
    if (n <= 0) break;
    removed += n;
    if (n < batchSize || i + 1 == maxBatches) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  return removed;
}

void startMonitorThread() {
  std::call_once(g_hostOnce, [] { g_host = detectHost(); });
  sampleOnce();
  {
    std::lock_guard lock(g_cadenceMu);
    if (g_monitorStarted) return;
    g_monitorStarted = true;
    g_monitorStop = false;
  }
  agent::setDashboardSubscriptionHook([] { notifyMonitorCadence(); });
  g_monitorThread = std::thread([] {
    int64_t lastPruneAt = util::nowSec();
    auto lastSample = std::chrono::steady_clock::now();
    while (true) {
      bool active = false;
      std::chrono::seconds interval{kIdleIntervalSec};
      {
        std::unique_lock lock(g_cadenceMu);
        int64_t nowSec = util::nowSec();
        active = isCadenceActiveLocked(nowSec);
        g_prevActive = active;
        interval = std::chrono::seconds(active ? kActiveIntervalSec : kIdleIntervalSec);
        auto nextDue = lastSample + interval;
        g_cadenceCv.wait_until(lock, nextDue, [&] {
          if (g_monitorStop || agent::stopping.load()) return true;
          bool curActive = isCadenceActiveLocked(util::nowSec());
          // Wake immediately when transitioning from low-power to active sampling.
          return curActive && !g_prevActive;
        });
        if (g_monitorStop || agent::stopping.load()) break;
        // If we woke up early because we became active, ensure at least 1s spacing from last sample.
        auto nowMono = std::chrono::steady_clock::now();
        if (!active && isCadenceActiveLocked(util::nowSec())) {
          auto minNext = lastSample + std::chrono::seconds(kActiveIntervalSec);
          if (nowMono < minNext) {
            g_cadenceCv.wait_until(lock, minNext, [&] { return g_monitorStop || agent::stopping.load(); });
            if (g_monitorStop || agent::stopping.load()) break;
          }
        }
      }
      try {
        sampleOnce();
        lastSample = std::chrono::steady_clock::now();
      } catch (...) {
      }
      int64_t nowSec = util::nowSec();
      if (nowSec - lastPruneAt >= 600) {
        lastPruneAt = nowSec;
        try {
          flushMonitorBuffer();
          pruneMonitorHistory(nowSec);
          maybeCheckpointMonitorWal();
        } catch (...) {
        }
      }
    }
    flushMonitorBuffer();
  });
}

void stopMonitorThread() {
  agent::setDashboardSubscriptionHook({});
  {
    std::lock_guard lock(g_cadenceMu);
    if (!g_monitorStarted) return;
    g_monitorStop = true;
  }
  g_cadenceCv.notify_all();
  if (g_monitorThread.joinable()) g_monitorThread.join();
  {
    std::lock_guard lock(g_cadenceMu);
    g_monitorStarted = false;
    g_monitorStop = false;
  }
  flushMonitorBuffer();
}

Json overviewJson() {
  std::call_once(g_hostOnce, [] { g_host = detectHost(); });
  Snap s;
  std::array<ChartPoint, kChartCap> points{};
  size_t count = 0;
  {
    std::lock_guard lock(g_mu);
    s = g_last;
    count = g_chartCount;
    size_t start = (g_chartHead + kChartCap - count) % kChartCap;
    for (size_t i = 0; i < count; ++i) points[i] = g_chartRing[(start + i) % kChartCap];
  }
  Json j = Json::object();
  j["time"] = util::nowSec();
  Json host = Json::object();
  host["hostname"] = g_host.hostname;
  host["os"] = g_host.os;
  host["kernel"] = g_host.kernel;
  host["arch"] = g_host.arch;
  host["cpu_model"] = g_host.cpuModel;
  host["cores"] = g_host.cores;
  double uptime = readUptimeFast();
  host["uptime"] = uptime;
  host["boot_time"] = util::nowSec() - int64_t(uptime);
  Json ips = Json::array();
  for (const auto &ip : localAddresses()) ips.push(ip);
  host["ips"] = std::move(ips);
  const std::string pub = publicIp(false);
  if (!pub.empty()) host["public_ip"] = pub;
  j["host"] = std::move(host);

  Json cpu = Json::object();
  cpu["usage"] = s.cpu;
  cpu["cores"] = g_host.cores;
  cpu["model"] = g_host.cpuModel;
  cpu["load"] = Json::array({s.load1, s.load5, s.load15});
  cpu["processes"] = s.processes;
  j["cpu"] = std::move(cpu);

  Json mem = Json::object();
  mem["total"] = s.memTotal;
  mem["used"] = s.memUsed;
  mem["available"] = s.memAvail;
  mem["cached"] = s.memCached;
  mem["percent"] = s.memTotal > 0 ? s.memUsed * 100.0 / s.memTotal : 0.0;
  mem["swap_total"] = s.swapTotal;
  mem["swap_used"] = s.swapUsed;
  j["mem"] = std::move(mem);

  j["disks"] = disksJson();

  Json net = Json::object();
  net["up"] = s.netOut;
  net["down"] = s.netIn;
  net["total_up"] = s.txTotal;
  net["total_down"] = s.rxTotal;
  Json ifs = Json::array();
  ifs.arr().reserve(s.ifaces.size());
  for (const auto &it : s.ifaces) {
    Json i = Json::object();
    i["name"] = it.name;
    i["rx"] = it.rx;
    i["tx"] = it.tx;
    i["rx_speed"] = it.rxSpeed;
    i["tx_speed"] = it.txSpeed;
    ifs.push(std::move(i));
  }
  net["interfaces"] = std::move(ifs);
  j["net"] = std::move(net);

  Json io = Json::object();
  io["read"] = s.ioRead;
  io["write"] = s.ioWrite;
  io["read_total"] = s.ioReadTotal;
  io["write_total"] = s.ioWriteTotal;
  j["io"] = std::move(io);

  j["counts"] = siteCounts();

  Json chart = Json::object();
  Json cc = Json::array(), mm = Json::array(), ni = Json::array(), no = Json::array(), tt = Json::array();
  cc.arr().reserve(count);
  mm.arr().reserve(count);
  ni.arr().reserve(count);
  no.arr().reserve(count);
  tt.arr().reserve(count);
  for (size_t i = 0; i < count; ++i) {
    cc.push(double(points[i].cpu));
    mm.push(double(points[i].memPct));
    ni.push(points[i].netIn);
    no.push(points[i].netOut);
    tt.push(points[i].t);
  }
  chart["cpu"] = std::move(cc);
  chart["mem"] = std::move(mm);
  chart["net_in"] = std::move(ni);
  chart["net_out"] = std::move(no);
  chart["t"] = std::move(tt);
  j["chart"] = std::move(chart);
  return j;
}

Json historyJson(int minutes, int maxPoints) {
  minutes = std::clamp(minutes, 1, 30 * 24 * 60);
  const int64_t nowSec = util::nowSec();
  flushMonitorBuffer();
  int64_t since = nowSec - int64_t(minutes) * 60;
  Json arr = Json::array();
  if (maxPoints > 0 && minutes > 90) {
    int64_t bucket = std::max<int64_t>(15, (int64_t(minutes) * 60) / maxPoints);
    db().queryEach(
        "SELECT (t/?1)*?1 AS bt, AVG(cpu), AVG(mem), AVG(net_in), AVG(net_out), AVG(load), AVG(io_read), AVG(io_write) "
        "FROM monitor WHERE t>=?2 AND t<=?3 GROUP BY bt ORDER BY bt",
        {std::to_string(bucket), std::to_string(since), std::to_string(nowSec)}, [&](sqlite3_stmt *stmt) {
          Json o = Json::object();
          o["t"] = sqlite3_column_int64(stmt, 0);
          o["cpu"] = sqlite3_column_double(stmt, 1);
          o["mem"] = sqlite3_column_double(stmt, 2);
          o["net_in"] = sqlite3_column_double(stmt, 3);
          o["net_out"] = sqlite3_column_double(stmt, 4);
          o["load"] = sqlite3_column_double(stmt, 5);
          o["io_read"] = sqlite3_column_double(stmt, 6);
          o["io_write"] = sqlite3_column_double(stmt, 7);
          arr.push(std::move(o));
        });
  } else {
    db().queryEach("SELECT t,cpu,mem,net_in,net_out,load,io_read,io_write FROM monitor WHERE t>=? AND t<=? ORDER BY t",
                   {std::to_string(since), std::to_string(nowSec)}, [&](sqlite3_stmt *stmt) {
                     Json o = Json::object();
                     o["t"] = sqlite3_column_int64(stmt, 0);
                     o["cpu"] = sqlite3_column_double(stmt, 1);
                     o["mem"] = sqlite3_column_double(stmt, 2);
                     o["net_in"] = sqlite3_column_double(stmt, 3);
                     o["net_out"] = sqlite3_column_double(stmt, 4);
                     o["load"] = sqlite3_column_double(stmt, 5);
                     o["io_read"] = sqlite3_column_double(stmt, 6);
                     o["io_write"] = sqlite3_column_double(stmt, 7);
                     arr.push(std::move(o));
                   });
  }
  return arr;
}

Json netDetailJson() {
  Snap s;
  {
    std::lock_guard lock(g_mu);
    s = g_last;
  }
  Json j = Json::object();
  j["up"] = s.netOut;
  j["down"] = s.netIn;
  j["total_up"] = s.txTotal;
  j["total_down"] = s.rxTotal;
  Json ifs = Json::array();
  ifs.arr().reserve(s.ifaces.size());
  for (const auto &it : s.ifaces) {
    Json i = Json::object();
    i["name"] = it.name;
    i["rx"] = it.rx;
    i["tx"] = it.tx;
    i["rx_speed"] = it.rxSpeed;
    i["tx_speed"] = it.txSpeed;
    ifs.push(std::move(i));
  }
  j["interfaces"] = std::move(ifs);
  return j;
}

Json processListJson() {
  auto all = getProcessesCached();
  Json arr = Json::array();
  arr.arr().reserve(all.size());
  for (const auto &e : all) arr.push(procEntryToJson(e));
  return arr;
}

Json processListQueryJson(const std::string &q, const std::string &sortKey, size_t limit, size_t *totalOut) {
  auto all = getProcessesCached();
  if (totalOut) *totalOut = all.size();
  std::string lq = util::lower(q);
  std::vector<const ProcEntry *> filtered;
  filtered.reserve(all.size());
  for (const auto &e : all) {
    if (!lq.empty()) {
      std::string pidText = std::to_string(e.pid);
      if (util::lower(e.name).find(lq) == std::string::npos &&
          util::lower(e.cmd).find(lq) == std::string::npos &&
          util::lower(e.user).find(lq) == std::string::npos &&
          pidText.find(lq) == std::string::npos) {
        continue;
      }
    }
    filtered.push_back(&e);
  }
  std::sort(filtered.begin(), filtered.end(), [&](const ProcEntry *a, const ProcEntry *b) {
    if (sortKey == "pid") return a->pid < b->pid;
    if (sortKey == "mem") return a->mem > b->mem;
    if (sortKey == "name") return a->name < b->name;
    return a->cpu > b->cpu;
  });
  if (filtered.size() > limit) filtered.resize(limit);
  Json arr = Json::array();
  arr.arr().reserve(filtered.size());
  for (const ProcEntry *e : filtered) arr.push(procEntryToJson(*e));
  return arr;
}

Json killProcessJson(int pid, int sig) {
  if (pid <= 1) fail("不允许结束该进程");
  if (pid == getpid()) fail("不允许结束面板进程");
  if (sig != SIGTERM && sig != SIGKILL) fail("不支持的信号");
  if (::kill(pid_t(pid), sig) != 0) fail(std::string("操作失败：") + strerror(errno));
  Json j = Json::object();
  j["pid"] = pid;
  j["signal"] = sig;
  return j;
}

} // namespace panel
