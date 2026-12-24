#include "agent.hpp"
#include "agent_security.hpp"
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/ip_icmp.h>
#include <unistd.h>
#endif
#include <curl/curl.h>
#include <ctime>
#include <cerrno>
#include <utility>
namespace agent {
using Easy = std::unique_ptr<CURL, decltype(&curl_easy_cleanup)>;
static size_t data(char *b, size_t n, size_t m, void *p) {
  if (p) {
    auto &r = *static_cast<string *>(p);
    if (r.size() + n * m > 128)
      return 0;
    r.append(b, n * m);
  }
  return n * m;
}
static void defaults(CURL *c, const Config &cfg) {
  curl_easy_setopt(c, CURLOPT_PROXY, "");
  curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, 7000L);
  curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "http,https");
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, data);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, nullptr);
  if (!cfg.ca.empty())
    curl_easy_setopt(c, CURLOPT_CAINFO, cfg.ca.c_str());
#ifdef _WIN32
  curl_easy_setopt(c, CURLOPT_SSL_OPTIONS, long(CURLSSLOPT_NATIVE_CA));
#endif
}
static string pairingHint(long status) {
  switch (status) {
  case 401:
    return "请使用 10 分钟内生成且未使用的新配对码，仍失败请检查面板日志";
  case 403:
    return "请检查面板 HTTPS 和反向代理的 X-Forwarded-Proto 设置";
  case 404:
  case 405:
    return "请检查面板地址及 /api/v2/agent/pair 的反向代理配置";
  case 426:
    return "Agent security update required; install a current signed release before pairing";
  case 429:
    return "请求过于频繁，请稍后重试";
  default:
    if (status >= 300 && status < 400)
      return "配对不跟随重定向，请使用面板最终的 HTTPS 地址";
    return "请检查面板地址、反向代理和面板日志";
  }
}
string pair(const string &code) {
  if (code.size() != 64 || code.find_first_not_of("0123456789abcdef") != string::npos)
    throw std::runtime_error("配对码格式无效，需要 64 位小写十六进制字符");
  Easy c(curl_easy_init(), curl_easy_cleanup);
  if (!c)
    throw std::runtime_error("配对失败，无法初始化 HTTPS 客户端");
  defaults(c.get(), config);
  auto url = "https://" + (config.host.find(':') != string::npos ? "[" + config.host + "]" : config.host) +
             ":" + std::to_string(config.port) + "/api/v2/agent/pair";
  string out;
  auto *h = curl_slist_append(nullptr, ("X-Pairing-Code: " + code).c_str());
  if (!h)
    throw std::runtime_error("配对失败，无法创建请求头");
  auto *headers = curl_slist_append(h, ("X-Wushang-Agent-Release: " + security::releaseHeaderValue()).c_str());
  if (!headers) {
    curl_slist_free_all(h);
    throw std::runtime_error("Failed to allocate Agent security header");
  }
  h = headers;
  curl_easy_setopt(c.get(), CURLOPT_HTTPHEADER, h);
  curl_easy_setopt(c.get(), CURLOPT_URL, url.c_str());
  curl_easy_setopt(c.get(), CURLOPT_POSTFIELDS, "");
  curl_easy_setopt(c.get(), CURLOPT_WRITEDATA, &out);
  auto e = curl_easy_perform(c.get());
  long status = 0;
  curl_easy_getinfo(c.get(), CURLINFO_RESPONSE_CODE, &status);
  curl_slist_free_all(h);
  // Never print request headers or response bodies. A large proxy error page
  // can trigger our write limit, but the HTTP status is still useful.
  const auto failure = "配对失败 " + url + " ";
  if (status && status != 201)
    throw std::runtime_error(failure + "HTTP " + std::to_string(status) + "，" + pairingHint(status));
  if (e != CURLE_OK && e != CURLE_WRITE_ERROR) {
    auto message = failure + "curl " + std::to_string(e) + " (" + curl_easy_strerror(e) + ")";
    if (e == CURLE_PEER_FAILED_VERIFICATION)
      message += "，请检查系统时间、面板域名和受信任的证书链";
    throw std::runtime_error(message);
  }
  if (status != 201 || e != CURLE_OK || out.size() != 64 ||
      out.find_first_not_of("0123456789abcdef") != string::npos)
    throw std::runtime_error(failure + "HTTP " + std::to_string(status) + "，面板返回的设备凭据格式无效");
  return out;
}
bool allowAddress(const void *raw, int family) {
  auto *p = static_cast<const unsigned char *>(raw);
  if (family == AF_INET6)
    return (p[0] & 0xe0) == 0x20 &&
           !(p[0] == 0x20 && p[1] == 1 && (p[2] < 2 || (p[2] == 0xd && p[3] == 0xb8))) &&
           !(p[0] == 0x20 && p[1] == 2);
  if (family != AF_INET)
    return false;
  return p[0] && p[0] != 10 && p[0] != 127 && p[0] < 224 && !(p[0] == 169 && p[1] == 254) &&
         !(p[0] == 100 && p[1] >= 64 && p[1] < 128) && !(p[0] == 172 && p[1] >= 16 && p[1] <= 31) &&
         !(p[0] == 192 && (p[1] == 168 || p[1] == 0 || p[1] == 88)) &&
         !(p[0] == 198 && (p[1] == 18 || p[1] == 19 || p[1] == 51)) &&
         !(p[0] == 203 && p[1] == 0 && p[2] == 113);
}
static curl_socket_t openSocket(void *, curlsocktype, struct curl_sockaddr *a) {
  if (a->family != AF_INET && a->family != AF_INET6)
    return CURL_SOCKET_BAD;
  auto *raw = a->family == AF_INET ? (void *)&reinterpret_cast<sockaddr_in *>(&a->addr)->sin_addr
                                   : (void *)&reinterpret_cast<sockaddr_in6 *>(&a->addr)->sin6_addr;
  if (!allowAddress(raw, a->family))
    return CURL_SOCKET_BAD;
  return socket(a->family, a->socktype, a->protocol);
}
static bool ping(const string &target, ProbeResult &result, const Config &cfg) {
  addrinfo hints{}, *list{};
  hints.ai_family = AF_INET;
  if (getaddrinfo(target.c_str(), nullptr, &hints, &list))
    return false;
  auto addr = *reinterpret_cast<sockaddr_in *>(list->ai_addr);
  freeaddrinfo(list);
  if (!allowAddress(&addr.sin_addr, AF_INET) && !cfg.privateTargets.contains(target))
    return false;
#ifdef _WIN32
  auto h = IcmpCreateFile();
  if (h == INVALID_HANDLE_VALUE)
    return false;
  char reply[sizeof(ICMP_ECHO_REPLY) + 64]{};
  auto ok = IcmpSendEcho(h, addr.sin_addr.s_addr, nullptr, 0, nullptr, reply, sizeof(reply), 3000);
  IcmpCloseHandle(h);
  return ok && reinterpret_cast<ICMP_ECHO_REPLY *>(reply)->Status == IP_SUCCESS;
#else
  int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
  if (fd < 0) {
    if (errno == EACCES || errno == EPERM)
      result.set_data("ICMP ping socket denied by local policy");
    return false;
  }
  timeval timeout{3, 0};
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) {
    close(fd);
    return false;
  }
  icmphdr h{};
  h.type = ICMP_ECHO;
  bool ok = connect(fd, (sockaddr *)&addr, sizeof(addr)) == 0 && send(fd, &h, sizeof(h), 0) > 0 &&
            recv(fd, &h, sizeof(h), 0) == sizeof(h) && h.type == ICMP_ECHOREPLY;
  close(fd);
  return ok;
#endif
}
ProbeResult probe(Probe q) { return probe(std::move(q), config); }
ProbeResult probe(Probe q, const Config &cfg) {
  ProbeResult r;
  r.set_id(q.id());
  r.set_type(q.type());
  auto start = Clock::now();
  auto url = q.target();
  if (url.size() > 2048 || url.find('\0') != string::npos || url.find('@') != string::npos)
    return r;
  if (q.type() == 2) {
    r.set_successful(ping(url, r, cfg));
    if (!r.successful() && r.data().empty())
      r.set_data("ICMP failed or unavailable");
  } else if (q.type() == 1 || q.type() == 3) {
    bool tcp = q.type() == 3;
    if (tcp) {
      if (url.find('/') != string::npos || url.find(':') == string::npos)
        return r;
      url = "http://" + url;
    } else if (!url.starts_with("https://") && !url.starts_with("http://"))
      return r;
    Easy c(curl_easy_init(), curl_easy_cleanup);
    if (!c)
      return r;
    defaults(c.get(), cfg);
    curl_easy_setopt(c.get(), CURLOPT_URL, url.c_str());
    if (!cfg.privateTargets.contains(q.target()))
      curl_easy_setopt(c.get(), CURLOPT_OPENSOCKETFUNCTION, openSocket);
    curl_easy_setopt(c.get(), CURLOPT_CONNECT_ONLY, long(tcp));
    curl_easy_setopt(c.get(), CURLOPT_MAXFILESIZE_LARGE, curl_off_t(8 << 20));
    curl_easy_setopt(c.get(), CURLOPT_CERTINFO, 1L);
    auto rc = curl_easy_perform(c.get());
    long status = 0;
    curl_easy_getinfo(c.get(), CURLINFO_RESPONSE_CODE, &status);
    r.set_successful(rc == CURLE_OK && (tcp || (status >= 200 && status < 400)));
    if (!r.successful())
      r.set_data(rc ? curl_easy_strerror(rc) : std::to_string(status));
    else if (!tcp) {
      curl_certinfo *ci = nullptr;
      curl_easy_getinfo(c.get(), CURLINFO_CERTINFO, &ci);
      string issuer, expiry;
      if (ci && ci->num_of_certs)
        for (auto *l = ci->certinfo[0]; l; l = l->next) {
          string v = l->data;
          if (v.starts_with("Issuer:"))
            issuer = v.substr(7, 300);
          if (v.starts_with("Expire date:")) {
            auto t = curl_getdate(v.c_str() + 12, nullptr);
            if (t > 0) {
              char buf[64];
              std::tm tm{};
#ifdef _WIN32
              gmtime_s(&tm, &t);
#else
              gmtime_r(&t, &tm);
#endif
              strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S +0000 UTC", &tm);
              expiry = buf;
            }
          }
        }
      if (!expiry.empty())
        r.set_data(issuer + "|" + expiry);
    }
  }
  r.set_delay(std::chrono::duration<float, std::milli>(Clock::now() - start).count());
  return r;
}
} // namespace agent
