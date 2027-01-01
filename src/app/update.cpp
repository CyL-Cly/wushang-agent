#include "update.hpp"
#include "setup.hpp"
#include <cstdlib>
#ifdef _WIN32
#include <windows.h>
#endif
#include <charconv>
#include <curl/curl.h>
#include <fstream>
#include <iostream>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <sstream>
namespace agent::update {
namespace fs = std::filesystem;
namespace {
constexpr char publicKey[] = "-----BEGIN PUBLIC KEY-----\n"
                             "MCowBQYDK2VwAyEAq5BQEbUjGyZ+h2XFjAE969nTQhdW7aWZ/HoE9CnTZJg=\n"
                             "-----END PUBLIC KEY-----\n";
constexpr char base[] = "https://github.com/CyL-Cly/wushang-agent/releases/";
#if defined(_WIN32) && defined(_M_X64)
constexpr char platform[] = "windows-amd64";
#elif defined(OPENWRT) && defined(__aarch64__)
constexpr char platform[] = "openwrt-25.12-arm64";
#elif defined(__linux__) && defined(__x86_64__) && !defined(OPENWRT)
constexpr char platform[] = "linux-amd64";
#else
constexpr char platform[] = "";
#endif
std::array<unsigned, 3> parse(const string &s) {
  std::array<unsigned, 3> parts{};
  auto p = s.data(), end = p + s.size();
  for (size_t i = 0; i < 3; i++) {
    auto [next, err] = std::from_chars(p, end, parts[i]);
    if (err != std::errc{} || (next - p > 1 && *p == '0') ||
        (i == 2 ? next != end : next == end || *next != '.'))
      throw std::runtime_error("invalid update version");
    if (i < 2)
      p = next + 1;
  }
  return parts;
}
std::atomic_bool chinaNetwork{false};
bool useProxy() {
  if (const char *region = std::getenv("WUSHANG_UPDATE_REGION"); region && *region)
    return std::string_view(region) == "cn";
  if (chinaNetwork.load())
    return true;
#ifdef _WIN32
  DYNAMIC_TIME_ZONE_INFORMATION zone{};
  return GetDynamicTimeZoneInformation(&zone) != TIME_ZONE_ID_INVALID &&
         std::wstring_view(zone.TimeZoneKeyName) == L"China Standard Time";
#else
  const auto domestic = [](std::string_view zone) {
    return zone == "Asia/Shanghai" || zone == "Asia/Chongqing" || zone == "Asia/Harbin" ||
           zone == "Asia/Urumqi" || zone == "PRC" || zone == "CST-8";
  };
  if (const char *tz = std::getenv("TZ"); tz && *tz)
    return domestic(tz);
  string zone;
#ifdef OPENWRT
  // OpenWrt writes the POSIX timezone here even when /etc/localtime points to /tmp.
  if (std::ifstream("/etc/TZ") >> zone && domestic(zone))
    return true;
#endif
  if (std::ifstream("/etc/timezone") >> zone && domestic(zone))
    return true;
  std::error_code ec;
  const auto target = fs::read_symlink("/etc/localtime", ec).string();
  const auto pos = target.find("zoneinfo/");
  return pos != string::npos && domestic(target.substr(pos + 9));
#endif
}

template <typename Fetch>
auto fetchRelease(const string &path, Fetch fetch) {
  const auto urls = downloadUrls(path, useProxy());
  try {
    return fetch(urls[0]);
  } catch (const std::runtime_error &) {
    return fetch(urls[1]);
  }
}
struct Buffer {
  string bytes;
  size_t limit;
};
size_t receive(char *data, size_t a, size_t b, void *ctx) noexcept {
  auto &buf = *static_cast<Buffer *>(ctx);
  if (a != 1 || b > buf.limit - buf.bytes.size())
    return 0;
  try {
    buf.bytes.append(data, b);
    return b;
  } catch (...) {
    return 0;
  }
}
string get(const string &url, size_t limit, long timeout) {
  Buffer buffer{{}, limit};
  std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
  auto c = handle.get();
  if (!c)
    throw std::runtime_error("curl init failed");
  curl_easy_setopt(c, CURLOPT_URL, url.c_str());
  curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
  curl_easy_setopt(c, CURLOPT_REDIR_PROTOCOLS_STR, "https");
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(c, CURLOPT_MAXREDIRS, 4L);
  curl_easy_setopt(c, CURLOPT_SSL_OPTIONS, long(CURLSSLOPT_NATIVE_CA));
  curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 10L);
  curl_easy_setopt(c, CURLOPT_TIMEOUT, timeout);
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, receive);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &buffer);
  long status = 0;
  const auto rc = curl_easy_perform(c);
  if (rc != CURLE_OK || curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK || status != 200)
    throw std::runtime_error("GitHub download failed: " + string(curl_easy_strerror(rc)) + " HTTP " +
                             std::to_string(status));
  return std::move(buffer.bytes);
}
} // namespace
void setChinaNetwork(bool china) { chinaNetwork = china; }
std::array<string, 2> downloadUrls(const string &path, bool china) {
  const auto direct = base + path;
  const auto proxy = "https://gh-proxy.com/" + direct;
  return china ? std::array{proxy, direct} : std::array{direct, proxy};
}
bool newer(const string &candidate, const string &current) { return parse(candidate) > parse(current); }
Release verify(const string &envelope, const string &expected) {
  if (envelope.size() <= 64 || envelope.size() > 512)
    throw std::runtime_error("invalid update manifest");
  std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new_mem_buf(publicKey, -1), BIO_free);
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
      bio ? PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr) : nullptr, EVP_PKEY_free);
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  auto bytes = reinterpret_cast<const unsigned char *>(envelope.data());
  if (!ctx || !key || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1 ||
      EVP_DigestVerify(ctx.get(), bytes, 64, bytes + 64, envelope.size() - 64) != 1)
    throw std::runtime_error("invalid GitHub release signature");
  std::istringstream in(envelope.substr(64));
  string magic, target, extra;
  Release r;
  if (!(in >> magic >> target >> r.version >> r.size >> r.sha) || in >> extra || magic != "wushang-v1" ||
      expected.empty() || target != expected || !r.size || r.size > 64 * 1024 * 1024 || r.sha.size() != 64 ||
      r.sha.find_first_not_of("0123456789abcdef") != string::npos)
    throw std::runtime_error("invalid update metadata");
  parse(r.version);
  return r;
}
bool matches(const Release &r, const string &data) {
  if (data.size() != r.size)
    return false;
  unsigned char digest[SHA256_DIGEST_LENGTH];
  if (!SHA256(reinterpret_cast<const unsigned char *>(data.data()), data.size(), digest))
    return false;
  string hash;
  for (auto b : digest) {
    hash += "0123456789abcdef"[b >> 4];
    hash += "0123456789abcdef"[b & 15];
  }
  return hash == r.sha;
}
Release latest(long timeout) {
  if (!*platform)
    throw std::runtime_error("unsupported update platform");
  const auto path = string("latest/download/wushang-agent-") + platform + ".manifest";
  return fetchRelease(path, [&](const string &url) { return verify(get(url, 512, timeout), platform); });
}
static string releaseTag(const string &version) {
  if (!newer(version, "2.2.6"))
    return "v" + version;
  const string name = platform;
  return name.substr(0, name.find('-')) + "-v" + version;
}
static string binaryPath(const Release &release) {
  if (!*platform)
    throw std::runtime_error("unsupported update platform");
  return "download/" + releaseTag(release.version) + "/wushang-agent-" + platform + ".bin";
}
string download(const Release &release, long timeout) {
  return fetchRelease(binaryPath(release), [&](const string &url) {
    auto data = get(url, release.size, timeout);
    if (!matches(release, data))
      throw std::runtime_error("update checksum mismatch");
    return data;
  });
}
static void downloadFile(const string &url, const Release &release, const fs::path &dest, long timeout) {
  struct FileSink {
    std::ofstream out;
    EVP_MD_CTX *md = nullptr;
    size_t received = 0;
    size_t limit = 0;
    bool failed = false;
  } sink;
  sink.out.open(dest, std::ios::binary | std::ios::trunc);
  if (!sink.out)
    throw std::runtime_error("failed to open staging file");
  sink.md = EVP_MD_CTX_new();
  if (!sink.md || EVP_DigestInit_ex(sink.md, EVP_sha256(), nullptr) != 1) {
    if (sink.md) EVP_MD_CTX_free(sink.md);
    sink.out.close();
    std::error_code ec;
    fs::remove(dest, ec);
    throw std::runtime_error("failed to init sha256");
  }
  sink.limit = release.size;
  auto writeCb = [](char *data, size_t a, size_t b, void *ctx) -> size_t {
    auto *s = static_cast<FileSink *>(ctx);
    if (a == 0 || b == 0) return 0;
    if (b > (s->limit - s->received) / a) {
      s->failed = true;
      return 0;
    }
    const size_t n = a * b;
    try {
      s->out.write(data, std::streamsize(n));
      if (!s->out || EVP_DigestUpdate(s->md, data, n) != 1) {
        s->failed = true;
        return 0;
      }
      s->received += n;
      return n;
    } catch (...) {
      s->failed = true;
      return 0;
    }
  };
  std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
  auto cleanupFail = [&](const string &msg) {
    EVP_MD_CTX_free(sink.md);
    sink.out.close();
    std::error_code ec;
    fs::remove(dest, ec);
    throw std::runtime_error(msg);
  };
  if (!handle) cleanupFail("curl init failed");
  CURL *c = handle.get();
  curl_easy_setopt(c, CURLOPT_URL, url.c_str());
  curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
  curl_easy_setopt(c, CURLOPT_REDIR_PROTOCOLS_STR, "https");
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(c, CURLOPT_MAXREDIRS, 4L);
  curl_easy_setopt(c, CURLOPT_SSL_OPTIONS, long(CURLSSLOPT_NATIVE_CA));
  curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 10L);
  curl_easy_setopt(c, CURLOPT_TIMEOUT, timeout);
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, static_cast<size_t (*)(char *, size_t, size_t, void *)>(writeCb));
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &sink);
  long status = 0;
  const auto rc = curl_easy_perform(c);
  if (rc != CURLE_OK || curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK || status != 200 || sink.failed)
    cleanupFail("GitHub download failed: " + string(curl_easy_strerror(rc)) + " HTTP " + std::to_string(status));
  sink.out.close();
  if (!sink.out || sink.received != release.size)
    cleanupFail("update size mismatch");
  unsigned char digest[SHA256_DIGEST_LENGTH];
  unsigned int dlen = 0;
  if (EVP_DigestFinal_ex(sink.md, digest, &dlen) != 1 || dlen != SHA256_DIGEST_LENGTH)
    cleanupFail("update checksum failed");
  EVP_MD_CTX_free(sink.md);
  string hash;
  hash.reserve(64);
  for (auto b : digest) {
    hash += "0123456789abcdef"[b >> 4];
    hash += "0123456789abcdef"[b & 15];
  }
  if (hash != release.sha) {
    std::error_code ec;
    fs::remove(dest, ec);
    throw std::runtime_error("update checksum mismatch");
  }
}
void downloadToFile(const Release &release, const fs::path &dest, long timeout) {
  fetchRelease(binaryPath(release), [&](const string &url) { downloadFile(url, release, dest, timeout); });
}
string releaseUrl(const string &version) {
  return string(base) + "tag/" + releaseTag(version);
}
std::future<UpdateCheckResult> request(const string &id) {
  // One device-wide cooldown across reconnects and all paired panels.
  static std::mutex mutex;
  static Clock::time_point next{};
  std::lock_guard lock(mutex);
  if (Clock::now() < next)
    return {};
  std::packaged_task<UpdateCheckResult()> job([id, file = setup::activeConfig()] {
    UpdateCheckResult result;
    result.set_id(id);
    try {
      if (!setup::autoUpdate(file)) {
        result.set_status("disabled");
        return result;
      }
      auto release = latest(12);
      result.set_latest(release.version);
      if (!newer(release.version, WUSHANG_VERSION))
        result.set_status("current");
      else if (!setup::autoUpdate(file))
        result.set_status("disabled");
      else
        result.set_status(setup::startUpdater(file) ? "requested" : "manual");
    } catch (const std::exception &e) {
      std::cerr << "Agent update check failed: " << e.what() << '\n';
      result.set_status("failed");
    }
    return result;
  });
  auto result = job.get_future();
  std::thread(std::move(job)).detach();
  next = Clock::now() + 60s;
  return result;
}
int check(bool stage) {
  const auto cfg = setup::defaultConfig();
  if (stage && !setup::autoUpdate(cfg))
    return 0;
  auto release = latest(120);
  std::cout << "installed " << WUSHANG_VERSION << " latest " << release.version << std::endl;
  if (!stage || !newer(release.version, WUSHANG_VERSION))
    return 0;
#ifdef _WIN32
  auto dest = cfg.parent_path() / L"wushang-agent.next.exe";
#else
  auto dest = fs::canonical("/proc/self/exe").parent_path() / "wushang-agent.next";
#endif
  if (fs::space(dest.parent_path()).available < release.size + 1048576)
    throw std::runtime_error("insufficient free space");
  // Only the service installer invokes this in a protected program directory.
  if (fs::is_symlink(dest) || fs::exists(dest))
    throw std::runtime_error("staging path busy");
  downloadToFile(release, dest, 120);
  if (!setup::autoUpdate(cfg)) {
    std::error_code ec;
    fs::remove(dest, ec);
    return 0;
  }
  std::cout << release.version << std::endl;
  return 10;
}
} // namespace agent::update
