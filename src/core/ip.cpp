#include "agent.hpp"
#include <cstring>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace agent {
bool normalizeIp(string &ip, bool &isLocal) {
  unsigned char bytes[16]{};
  if (ip.empty() || ip.size() > 46 || ip.find('\0') != string::npos)
    return false;
  int family = AF_INET;
  if (inet_pton(AF_INET, ip.c_str(), bytes) != 1) {
    if (inet_pton(AF_INET6, ip.c_str(), bytes) != 1)
      return false;
    if (!memcmp(bytes, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12))
      memmove(bytes, bytes + 12, 4);
    else
      family = AF_INET6;
  }
  auto a = bytes[0], b = bytes[1], c = bytes[2];
  if (family == AF_INET)
    isLocal = a == 0 || a == 10 || a == 127 || a >= 224 || (a == 100 && b >= 64 && b <= 127) ||
              (a == 169 && b == 254) || (a == 172 && b >= 16 && b <= 31) ||
              (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99))) ||
              (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) || (a == 203 && b == 0 && c == 113);
  else
    isLocal = (a & 0xe0) != 0x20 || (a == 0x20 && b == 1 && c == 0x0d && bytes[3] == 0xb8);
  char buf[64];
  if (!inet_ntop(family, bytes, buf, sizeof(buf)))
    return false;
  ip = buf;
  return true;
}
} // namespace agent
