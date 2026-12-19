#include "wol.hpp"
#include <algorithm>
#include <cstring>
#include <map>
#ifdef OPENWRT
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace agent::openwrt {
using namespace std::chrono_literals;
using std::string;
std::optional<Mac> wakeMac(const string &key) {
  if (key.size() != 17)
    return {};
  Mac mac{};
  const string hex = "0123456789abcdef";
  for (size_t i = 0; i < mac.size(); ++i) {
    auto a = hex.find(key[i * 3]), b = hex.find(key[i * 3 + 1]);
    if (a == string::npos || b == string::npos || (i && key[i * 3 - 1] != ':'))
      return {};
    mac[i] = static_cast<unsigned char>(16 * a + b);
  }
  if ((mac[0] & 1) || mac == Mac{})
    return {};
  return mac;
}
MagicPacket magicPacket(const Mac &mac) {
  MagicPacket data{};
  std::fill_n(data.begin(), 6, 0xff);
  for (size_t i = 6; i < data.size(); i += 6)
    std::copy(mac.begin(), mac.end(), data.begin() + i);
  return data;
}
bool matchesArp(const unsigned char *reply, size_t size, const Mac &mac, const IPv4 &ip, const Mac &local,
                const IPv4 &source) {
  constexpr unsigned char header[] = {0, 1, 8, 0, 6, 4, 0, 2};
  return size >= 28 && !memcmp(reply, header, 8) && !memcmp(reply + 8, mac.data(), 6) &&
         !memcmp(reply + 14, ip.data(), 4) && !memcmp(reply + 18, local.data(), 6) &&
         !memcmp(reply + 24, source.data(), 4);
}

#ifdef OPENWRT
namespace {
using Time = std::chrono::steady_clock;
struct Lan {
  int index = 0;
  Mac mac{};
  IPv4 source{}, target{};
};

Lan resolve(const string &name, const string &ip) {
  Lan lan;
  ifaddrs *list = nullptr;
  if (name.empty() || getifaddrs(&list))
    return lan;
  in_addr address{};
  bool valid = inet_pton(AF_INET, ip.c_str(), &address) == 1 && ntohl(address.s_addr) < 0xe0000000u;
  for (auto *it = list; it; it = it->ifa_next) {
    if (!it->ifa_addr || name != it->ifa_name || !(it->ifa_flags & IFF_UP) ||
        !(it->ifa_flags & IFF_BROADCAST))
      continue;
    if (it->ifa_addr->sa_family == AF_PACKET) {
      auto *link = reinterpret_cast<sockaddr_ll *>(it->ifa_addr);
      if (link->sll_halen == 6 && link->sll_hatype == 1) {
        lan.index = link->sll_ifindex;
        std::copy_n(link->sll_addr, 6, lan.mac.begin());
      }
    }
    if (valid && it->ifa_addr->sa_family == AF_INET && it->ifa_netmask) {
      auto src = reinterpret_cast<sockaddr_in *>(it->ifa_addr)->sin_addr.s_addr;
      auto mask = reinterpret_cast<sockaddr_in *>(it->ifa_netmask)->sin_addr.s_addr;
      auto dst = address.s_addr;
      if (src != dst && mask && (src & mask) == (dst & mask) && (dst & ~mask) &&
          (dst | mask) != 0xffffffffu) {
        memcpy(lan.source.data(), &src, 4);
        memcpy(lan.target.data(), &dst, 4);
      }
    }
  }
  freeifaddrs(list);
  return lan;
}
struct PacketSocket {
  int fd;
  sockaddr_ll addr{};
  PacketSocket(int index, unsigned short protocol)
      : fd(socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)) {
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = htons(protocol);
    addr.sll_ifindex = index;
    addr.sll_halen = 6;
    memset(addr.sll_addr, 255, 6);
  }
  ~PacketSocket() {
    if (fd >= 0)
      close(fd);
  }
  bool send(const unsigned char *data, size_t size) {
    return fd >= 0 && sendto(fd, data, size, 0, reinterpret_cast<sockaddr *>(&addr), sizeof addr) ==
                          static_cast<ssize_t>(size);
  }
};

bool verify(const Lan &lan, const Mac &mac) {
  if (!lan.index || lan.target == IPv4{})
    return false;
  PacketSocket sock(lan.index, 0x0806);
  if (sock.fd < 0 || bind(sock.fd, reinterpret_cast<sockaddr *>(&sock.addr), sizeof sock.addr))
    return false;
  unsigned char request[28] = {0, 1, 8, 0, 6, 4, 0, 1};
  memcpy(request + 8, lan.mac.data(), 6);
  memcpy(request + 14, lan.source.data(), 4);
  memcpy(request + 24, lan.target.data(), 4);
  if (!sock.send(request, sizeof request))
    return false;
  pollfd pfd{sock.fd, POLLIN, 0};
  auto end = Time::now() + 750ms;
  while (Time::now() < end) {
    if (poll(&pfd, 1, 100) < 0)
      break;
    if (!(pfd.revents & POLLIN))
      continue;
    unsigned char data[64];
    sockaddr_ll peer{};
    socklen_t len = sizeof peer;
    auto n = recvfrom(sock.fd, data, sizeof data, 0, reinterpret_cast<sockaddr *>(&peer), &len);
    if (n >= 28 && peer.sll_halen == 6 && !memcmp(peer.sll_addr, mac.data(), 6) &&
        matchesArp(data, static_cast<size_t>(n), mac, lan.target, lan.mac, lan.source))
      return true;
  }
  return false;
}

void perform(WakeJob &job, std::stop_token stop, const string &key, const Mac &mac, const string &hint) {
  const auto name = mainLanDevice();
  auto lan = resolve(name, hint);
  if (stop.stop_requested())
    return;
  if (!lan.index || mac == lan.mac)
    return job.report("lan_unavailable");
  auto data = magicPacket(mac);
  if (!PacketSocket(lan.index, 0x0842).send(data.data(), data.size()))
    return job.report("failed");
  job.report("sent");
  const auto start = Time::now();
  for (int round = 1; round <= 18; ++round) {
    while (Time::now() < start + round * 5s && !stop.stop_requested())
      std::this_thread::sleep_for(100ms);
    if (stop.stop_requested())
      return;
    if (round == 18)
      break;
    auto current = latestIPv4(key);
    auto check = resolve(name, current.empty() ? hint : current);
    if (check.index != lan.index || check.mac != lan.mac)
      return job.report("unknown");
    if (verify(check, mac))
      return job.report("verified");
  }
  job.report("unconfirmed");
}
} // namespace
void WakeJob::report(string status) {
  std::lock_guard guard(lock);
  results.push_back(std::move(status));
}
string WakeJob::take() {
  std::lock_guard guard(lock);
  if (results.empty())
    return {};
  auto result = std::move(results.front());
  results.pop_front();
  return result;
}
std::unique_ptr<WakeJob> wake(const string &id, const string &key, const string &ip) {
  static std::mutex lock;
  static std::map<string, Time::time_point> recent;
  auto mac = wakeMac(key);
  if (!mac || ip.size() > 15)
    return {};
  std::lock_guard guard(lock);
  auto now = Time::now();
  std::erase_if(recent, [now](const auto &item) { return now >= item.second + 10s; });
  if (recent.contains(key) || recent.size() >= 16)
    return {};
  recent[key] = now;
  auto job = std::make_unique<WakeJob>();
  job->id = id;
  job->worker = std::jthread([p = job.get(), key, mac = *mac, ip](std::stop_token stop) {
    try {
      perform(*p, stop, key, mac, ip);
    } catch (...) {
      p->report("failed");
    }
  });
  return job;
}
#endif
} // namespace agent::openwrt
