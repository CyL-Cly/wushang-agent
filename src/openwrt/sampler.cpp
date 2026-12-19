#include "openwrt.hpp"
#include "wol.hpp"

namespace agent::openwrt {
bool linkIsUp(const string &operstate, bool pointToPoint, bool adminUp, bool carrier) {
  return operstate == "up" || (operstate == "unknown" && pointToPoint && adminUp && carrier);
}
} // namespace agent::openwrt

#ifdef OPENWRT
extern "C" {
#include <libubus.h>
#include <libubox/blobmsg_json.h>
#include <json-c/json.h>
}
#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <fstream>
#include <ifaddrs.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <unistd.h>

namespace agent::openwrt {
namespace {
string readFile(const string &path) {
  // sysfs 属性（如 pppoe-wan/speed、duplex）在 read() 时会返回 EINVAL；
  // GNU libstdc++ 的 filebuf::underflow 会抛 std::__ios_failure 且不被 istreambuf_iterator 捕获，
  // 改用无异常的 stdio 读取，出错时按空值忽略。
  FILE *f = std::fopen(path.c_str(), "rb");
  if (!f)
    return {};
  string value;
  char buf[4096];
  while (size_t n = std::fread(buf, 1, sizeof(buf), f)) {
    value.append(buf, n);
    if (value.size() >= 65536)
      break;
  }
  bool failed = std::ferror(f) != 0;
  std::fclose(f);
  if (failed)
    return {};
  while (!value.empty() && (value.back() == '\n' || value.back() == '\r' || value.back() == ' '))
    value.pop_back();
  return value;
}
uint64_t readNumber(const string &path) {
  auto value = readFile(path);
  return value.empty() ? 0 : strtoull(value.c_str(), nullptr, 10);
}
template <class F> void forEachEntry(const string &dir, F &&fn) {
  DIR *handle = opendir(dir.c_str());
  if (!handle)
    return;
  while (auto *entry = readdir(handle)) {
    string name = entry->d_name;
    if (name != "." && name != "..")
      fn(name);
  }
  closedir(handle);
}
bool isUp(const string &name) {
  const auto base = "/sys/class/net/" + name + "/";
  const auto state = readFile(base + "operstate");
  // sysfs flags are hexadecimal. Only consult them for ambiguous link states.
  const auto flags = state == "unknown" ? std::strtoul(readFile(base + "flags").c_str(), nullptr, 0) : 0UL;
  return linkIsUp(state, flags & IFF_POINTOPOINT, flags & IFF_UP,
                  state == "unknown" && readFile(base + "carrier") == "1");
}
bool exists(const string &path) { return access(path.c_str(), F_OK) == 0; }

// Every sample is serialized, so the rate baselines need no extra locking.
struct Counter {
  uint64_t rx = 0, tx = 0;
  int64_t at = 0;
};
std::map<string, Counter> previousCounters;
void rates(const string &key, uint64_t rx, uint64_t tx, int64_t at, uint64_t &rxRate, uint64_t &txRate) {
  auto &previous = previousCounters[key];
  if (previous.at && at > previous.at) {
    auto span = uint64_t(at - previous.at);
    rxRate = rx >= previous.rx ? (rx - previous.rx) / span : 0;
    txRate = tx >= previous.tx ? (tx - previous.tx) / span : 0;
  }
  previous = Counter{rx, tx, at};
}

struct CpuTimes {
  uint64_t total = 0, idle = 0;
};
std::map<string, CpuTimes> previousCpu;

json_object *field(json_object *object, const char *key) {
  return object ? json_object_object_get(object, key) : nullptr;
}
string text(json_object *object, const char *key) {
  auto *value = field(object, key);
  return value ? json_object_get_string(value) : "";
}
int64_t integer(json_object *object, const char *key) {
  auto *value = field(object, key);
  return value ? json_object_get_int64(value) : 0;
}
bool present(json_object *object, const char *key) { return field(object, key) != nullptr; }

struct Ubus {
  ubus_context *ctx = nullptr;
  blob_buf msg{};
  json_object *reply = nullptr;
  Ubus() : ctx(ubus_connect(nullptr)) { blob_buf_init(&msg, 0); }
  ~Ubus() {
    if (ctx)
      ubus_free(ctx);
    blob_buf_free(&msg);
    if (reply)
      json_object_put(reply);
  }
  static void receive(ubus_request *req, int, blob_attr *attr) {
    auto *self = static_cast<Ubus *>(req->priv);
    if (!attr || self->reply)
      return;
    char *data = blobmsg_format_json(attr, true);
    if (data) {
      self->reply = json_tokener_parse(data);
      free(data);
    }
  }
  bool call(const char *object, const char *method) {
    uint32_t id;
    if (!ctx || ubus_lookup_id(ctx, object, &id) != 0)
      return false;
    if (reply) {
      json_object_put(reply);
      reply = nullptr;
    }
    return ubus_invoke(ctx, id, method, msg.head, receive, this, 2500) == 0;
  }
};

struct Neighbour {
  string mac, ip;
  int ifindex = 0;
  uint16_t state = 0;
};
bool dumpNeighbours(int family, std::vector<Neighbour> &out) {
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0)
    return false;
  timeval timeout{2, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
  struct {
    nlmsghdr header;
    ndmsg body;
  } request{};
  request.header.nlmsg_len = NLMSG_LENGTH(sizeof(ndmsg));
  request.header.nlmsg_type = RTM_GETNEIGH;
  request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  request.header.nlmsg_seq = 1;
  request.body.ndm_family = static_cast<unsigned char>(family);
  sockaddr_nl address{};
  address.nl_family = AF_NETLINK;
  if (sendto(fd, &request, request.header.nlmsg_len, 0, reinterpret_cast<sockaddr *>(&address),
             sizeof address) < 0) {
    close(fd);
    return false;
  }
  std::vector<char> buffer(65536);
  for (;;) {
    ssize_t received = recv(fd, buffer.data(), buffer.size(), 0);
    if (received <= 0)
      break;
    auto length = static_cast<unsigned int>(received);
    for (auto *header = reinterpret_cast<nlmsghdr *>(buffer.data()); NLMSG_OK(header, length);
         header = NLMSG_NEXT(header, length)) {
      if (header->nlmsg_flags & NLM_F_DUMP_INTR) {
        close(fd);
        return false;
      }
      if (header->nlmsg_type == NLMSG_DONE) {
        close(fd);
        return true;
      }
      if (header->nlmsg_type == NLMSG_ERROR) {
        close(fd);
        return false;
      }
      if (header->nlmsg_type != RTM_NEWNEIGH)
        continue;
      auto *message = static_cast<ndmsg *>(NLMSG_DATA(header));
      int attributes = static_cast<int>(header->nlmsg_len) - static_cast<int>(NLMSG_LENGTH(sizeof(ndmsg)));
      Neighbour entry;
      entry.ifindex = message->ndm_ifindex;
      entry.state = message->ndm_state;
      for (auto *attr = RTM_RTA(message); RTA_OK(attr, attributes); attr = RTA_NEXT(attr, attributes)) {
        if (attr->rta_type == NDA_LLADDR && RTA_PAYLOAD(attr) == 6) {
          auto *raw = static_cast<unsigned char *>(RTA_DATA(attr));
          char mac[18];
          snprintf(mac, sizeof mac, "%02x:%02x:%02x:%02x:%02x:%02x", raw[0], raw[1], raw[2], raw[3], raw[4],
                   raw[5]);
          entry.mac = normalizeMac(mac);
        } else if (attr->rta_type == NDA_DST && (family == AF_INET || family == AF_INET6)) {
          char address[INET6_ADDRSTRLEN]{};
          if (inet_ntop(family, RTA_DATA(attr), address, sizeof address))
            entry.ip = address;
        }
      }
      if (!entry.mac.empty())
        out.push_back(std::move(entry));
    }
  }
  close(fd);
  return false;
}

struct Observed {
  string mac, name, ip, kind, radio, band, ssid, port, connection;
  std::vector<string> ipv6;
  bool online = false;
  std::optional<int> signal, noise;
  std::optional<uint64_t> linkRate, rxTotal, txTotal;
  std::optional<uint32_t> retries;
};

string bandOf(json_object *info) {
  auto frequency = integer(info, "frequency");
  if (frequency > 5925)
    return "6g";
  if (frequency > 4000)
    return "5g";
  if (frequency > 0)
    return "2g";
  auto modes = text(info, "hwmodes");
  return modes.find('a') != string::npos ? "5g" : "2g";
}
string encryptionOf(json_object *info) {
  auto *encryption = field(info, "encryption");
  if (!encryption || !json_object_get_boolean(field(encryption, "enabled")))
    return "open";
  string out;
  auto *versions = field(encryption, "wpa");
  if (versions && json_object_is_type(versions, json_type_array)) {
    size_t count = json_object_array_length(versions);
    for (size_t i = 0; i < count; ++i) {
      auto version = json_object_get_int(json_object_array_get_idx(versions, i));
      string label = version == 1 ? "WPA" : version == 2 ? "WPA2" : version == 3 ? "WPA3" : "";
      if (!label.empty() && out.find(label) == string::npos)
        out += out.empty() ? label : "/" + label;
    }
  }
  auto auth = text(encryption, "auth");
  if (auth.find("sae") != string::npos)
    out += "-SAE";
  else if (auth.find("psk") != string::npos)
    out += "-PSK";
  else if (auth.find("eap") != string::npos)
    out += "-EAP";
  return out.empty() ? "encrypted" : out;
}
int widthOf(json_object *info) {
  for (const char *key : {"channel_width", "width", "ht_width"}) {
    auto *value = field(info, key);
    if (!value)
      continue;
    if (json_object_is_type(value, json_type_string)) {
      auto raw = string(json_object_get_string(value));
      auto digits = raw.substr(0, raw.find_first_not_of("0123456789"));
      if (!digits.empty())
        return std::atoi(digits.c_str());
    } else {
      auto number = static_cast<int>(json_object_get_int64(value));
      if (number > 0)
        return number;
    }
  }
  auto mode = text(info, "htmode");
  auto pos = mode.find_first_of("0123456789");
  return pos == string::npos ? 0 : std::atoi(mode.c_str() + pos);
}

void surveyRadio(OpenWrtRadio &radio, int64_t frequency, int64_t now) {
  Ubus survey;
  blobmsg_add_string(&survey.msg, "device", radio.name().c_str());
  if (!survey.call("iwinfo", "survey"))
    return;
  auto *rows = field(survey.reply, "results");
  if (!rows || !json_object_is_type(rows, json_type_array))
    return;
  for (size_t i = 0; i < json_object_array_length(rows); ++i) {
    auto *row = json_object_array_get_idx(rows, i);
    if (integer(row, "mhz") != frequency || !present(row, "busy_time"))
      continue;
    auto &base = previousCounters["survey:" + radio.name() + ":" + std::to_string(frequency)];
    uint64_t active = integer(row, "active_time"), busy = integer(row, "busy_time");
    if (base.at && active > base.rx && busy >= base.tx && busy - base.tx <= active - base.rx)
      radio.set_airtime(100.0 * (busy - base.tx) / (active - base.rx));
    base = {active, busy, now};
    break;
  }
}

void readSystem(OpenWrtNetwork &net) {
  auto *system = net.mutable_system();
  auto model = readFile("/tmp/sysinfo/model");
  if (model.empty())
    model = readFile("/proc/device-tree/model");
  system->set_model(model.empty() ? "OpenWrt Router" : model);
  system->set_hostname(readFile("/proc/sys/kernel/hostname"));
  utsname info{};
  if (uname(&info) == 0)
    system->set_kernel(info.release);
  {
    std::ifstream release("/etc/openwrt_release");
    string description;
    for (string line; std::getline(release, line);) {
      auto equals = line.find('=');
      if (equals == string::npos)
        continue;
      auto key = line.substr(0, equals);
      auto value = line.substr(equals + 1);
      if (value.size() >= 2 && value.front() == '\'' && value.back() == '\'')
        value = value.substr(1, value.size() - 2);
      if (key == "DISTRIB_RELEASE")
        system->set_firmware(value);
      else if (key == "DISTRIB_DESCRIPTION")
        description = value;
    }
    if (!description.empty())
      system->set_firmware(description);
  }
  auto uptime = readFile("/proc/uptime");
  if (!uptime.empty())
    system->set_uptime(strtoull(uptime.c_str(), nullptr, 10));
  auto load = readFile("/proc/loadavg");
  if (!load.empty()) {
    double one = 0, five = 0, fifteen = 0;
    if (sscanf(load.c_str(), "%lf %lf %lf", &one, &five, &fifteen) == 3) {
      system->set_load1(one);
      system->set_load5(five);
      system->set_load15(fifteen);
    }
  }
  // Per-core utilisation from the delta against the previous round.
  {
    std::ifstream stat("/proc/stat");
    double sum = 0;
    int cores = 0;
    for (string line; std::getline(stat, line);) {
      if (line.rfind("cpu", 0) != 0)
        continue;
      std::istringstream stream(line);
      string name;
      uint64_t values[10]{}, total = 0;
      stream >> name;
      for (auto &value : values)
        if (!(stream >> value))
          break;
      for (auto value : values)
        total += value;
      uint64_t idle = values[3] + values[4];
      auto &previous = previousCpu[name];
      double usage = 0;
      if (previous.total && total > previous.total)
        usage = 100. - 100. * double(idle - std::min(idle, previous.idle)) / double(total - previous.total);
      previous = CpuTimes{total, idle};
      if (name == "cpu") {
        system->set_cpu(usage);
        continue;
      }
      system->add_cpu_cores(usage);
      sum += usage;
      ++cores;
    }
    if (cores && system->cpu() == 0)
      system->set_cpu(sum / cores);
  }
  {
    std::ifstream memory("/proc/meminfo");
    uint64_t total = 0, free = 0, available = 0, buffers = 0, cached = 0;
    for (string line; std::getline(memory, line);) {
      auto colon = line.find(':');
      if (colon == string::npos)
        continue;
      auto key = line.substr(0, colon);
      auto value = strtoull(line.c_str() + colon + 1, nullptr, 10) * 1024;
      if (key == "MemTotal")
        total = value;
      else if (key == "MemFree")
        free = value;
      else if (key == "MemAvailable")
        available = value;
      else if (key == "Buffers")
        buffers = value;
      else if (key == "Cached")
        cached = value;
    }
    system->set_mem_total(total);
    system->set_mem_free(free);
    system->set_mem_cache(buffers + cached);
    system->set_mem_used(total > available ? total - available : total - free);
  }
  // One temperature is enough for the overview card; the panel shows the rest.
  {
    std::optional<double> best;
    forEachEntry("/sys/class/thermal", [&](const string &name) {
      if (!name.starts_with("thermal_zone"))
        return;
      auto raw = readFile("/sys/class/thermal/" + name + "/temp");
      if (raw.empty() || !signedDigits(raw))
        return;
      auto value = strtoll(raw.c_str(), nullptr, 10) / 1000.;
      if (value > 0 && value < 160 && (!best || value > *best))
        best = value;
    });
    if (!best) {
      forEachEntry("/sys/class/hwmon", [&](const string &device) {
        forEachEntry("/sys/class/hwmon/" + device, [&](const string &file) {
          if (!file.starts_with("temp") || !file.ends_with("_input"))
            return;
          auto raw = readFile("/sys/class/hwmon/" + device + "/" + file);
          if (raw.empty() || !signedDigits(raw))
            return;
          auto value = strtoll(raw.c_str(), nullptr, 10) / 1000.;
          if (value > 0 && value < 160 && (!best || value > *best))
            best = value;
        });
      });
    }
    if (best)
      system->set_temperature(*best);
  }
  {
    std::ifstream mounts("/proc/self/mounts");
    std::set<dev_t> seen;
    for (string line; std::getline(mounts, line);) {
      std::istringstream stream(line);
      string device, path, type;
      if (!(stream >> device >> path >> type))
        continue;
      if (path == "/rom" || (path == "/" && exists("/overlay/upper")) ||
          (!device.starts_with("/dev/") && path != "/" && path != "/overlay" && path != "/tmp"))
        continue;
      struct stat st{};
      struct statvfs fs{};
      if (stat(path.c_str(), &st) || seen.contains(st.st_dev) || statvfs(path.c_str(), &fs) || !fs.f_blocks)
        continue;
      seen.insert(st.st_dev);
      auto *mount = system->add_mounts();
      mount->set_mount(path);
      mount->set_device(device);
      mount->set_filesystem(type);
      mount->set_total(uint64_t(fs.f_blocks) * fs.f_frsize);
      mount->set_free(uint64_t(fs.f_bfree) * fs.f_frsize);
      mount->set_used(uint64_t(fs.f_blocks - fs.f_bfree) * fs.f_frsize);
    }
  }
}

struct Route {
  string device, gateway;
};
Route defaultRoute() {
  Route route;
  std::ifstream table("/proc/net/route");
  for (string line; std::getline(table, line);) {
    std::istringstream stream(line);
    string device, destination, gateway, flags, refs, use, metric, mask;
    if (!(stream >> device >> destination >> gateway >> flags >> refs >> use >> metric >> mask))
      continue;
    if (destination != "00000000" || mask != "00000000" || !(strtoul(flags.c_str(), nullptr, 16) & 1))
      continue;
    unsigned parts[4]{};
    if (sscanf(gateway.c_str(), "%2x%2x%2x%2x", &parts[3], &parts[2], &parts[1], &parts[0]) != 4)
      continue;
    char address[INET_ADDRSTRLEN]{};
    snprintf(address, sizeof address, "%u.%u.%u.%u", parts[0], parts[1], parts[2], parts[3]);
    route.device = device;
    if (gateway != "00000000")
      route.gateway = address;
    return route;
  }
  return route;
}

struct Address {
  std::vector<string> ipv4, ipv6;
};
std::map<string, Address> interfaceAddresses() {
  std::map<string, Address> out;
  ifaddrs *list = nullptr;
  if (getifaddrs(&list) != 0)
    return out;
  for (auto *it = list; it; it = it->ifa_next) {
    if (!it->ifa_addr)
      continue;
    int family = it->ifa_addr->sa_family;
    if (family != AF_INET && family != AF_INET6)
      continue;
    char buffer[INET6_ADDRSTRLEN]{};
    const void *raw =
        family == AF_INET
            ? static_cast<const void *>(&reinterpret_cast<sockaddr_in *>(it->ifa_addr)->sin_addr)
            : static_cast<const void *>(&reinterpret_cast<sockaddr_in6 *>(it->ifa_addr)->sin6_addr);
    if (!inet_ntop(family, raw, buffer, sizeof buffer))
      continue;
    (family == AF_INET ? out[it->ifa_name].ipv4 : out[it->ifa_name].ipv6).push_back(buffer);
  }
  freeifaddrs(list);
  return out;
}

struct Lease {
  string name, ip;
};
std::map<string, Lease> dhcpLeases() {
  std::map<string, Lease> names;
  for (const auto &path : {string("/tmp/dhcp.leases"), string("/tmp/leases")}) {
    std::ifstream leases(path);
    for (string line; std::getline(leases, line);) {
      std::istringstream stream(line);
      string expiry, mac, ip, hostname;
      if (!(stream >> expiry >> mac >> ip >> hostname))
        continue;
      auto key = normalizeMac(mac);
      auto expires = strtoull(expiry.c_str(), nullptr, 10);
      if (!key.empty() && (!expires || expires > epoch()))
        names[key] = {hostname == "*" ? "" : hostname, ip};
    }
  }
  return names;
}

string linkOf(const string &name) {
  auto base = "/sys/class/net/" + name + "/";
  auto speed = readFile(base + "speed");
  auto duplex = readFile(base + "duplex");
  if (speed.empty() || !signedDigits(speed) || speed == "-1")
    return {};
  string out = speed + " Mb/s";
  if (duplex == "full" || duplex == "half")
    out += duplex == "full" ? " 全双工" : " 半双工";
  return out;
}
} // namespace

string mainLanDevice() {
  std::lock_guard lock(ubusMutex());
  Ubus bus;
  if (!bus.call("network.interface.lan", "status") || !integer(bus.reply, "up"))
    return {};
  auto name = text(bus.reply, "l3_device");
  if (name.empty())
    name = text(bus.reply, "device");
  if (name.empty() || name == "lo" || name.starts_with("wan") || name.find('/') != string::npos ||
      !if_nametoindex(name.c_str()))
    return {};
  for (const auto *obj : {"network.interface.wan", "network.interface.wan6"})
    if (bus.call(obj, "status") &&
        (text(bus.reply, "l3_device") == name || text(bus.reply, "device") == name))
      return {};
  return name;
}

bool sample(OpenWrtNetwork &net, string &error) {
  if (!exists("/proc/stat") || !exists("/sys/class/net")) {
    error = "系统接口不可用";
    return false;
  }
  auto route = defaultRoute();
  auto addresses = interfaceAddresses();
  auto leases = dhcpLeases();
  std::set<string> ownMacs, wireless;
  std::map<string, string> bridgeOf; // port -> bridge
  forEachEntry("/sys/class/net", [&](const string &name) {
    if (exists("/sys/class/net/" + name + "/phy80211"))
      wireless.insert(name);
    auto mac = normalizeMac(readFile("/sys/class/net/" + name + "/address"));
    if (!mac.empty())
      ownMacs.insert(mac);
    forEachEntry("/sys/class/net/" + name + "/brif", [&](const string &port) { bridgeOf[port] = name; });
  });

  readSystem(net);

  // Neighbour table and bridge forwarding database decide wired presence. A
  // failed dump makes the whole round unknown rather than "everything offline".
  std::vector<Neighbour> neighbours, forwarding;
  if (!dumpNeighbours(AF_INET, neighbours) || !dumpNeighbours(AF_INET6, neighbours) ||
      !dumpNeighbours(AF_BRIDGE, forwarding)) {
    error = "邻居表或网桥转发表不可用";
    return false;
  }

  int64_t now = static_cast<int64_t>(epoch());
  std::map<string, Observed> devices;

  auto missingWifi = [&] {
    error = "无线关联表不可用";
    return false;
  };
  std::erase_if(previousCounters, [&](const auto &entry) { return entry.second.at < now - 3600; });
  // Wireless clients come from the actual association list.
  {
    std::lock_guard lock(ubusMutex());
    Ubus list;
    auto *names = list.call("iwinfo", "devices") ? field(list.reply, "devices") : nullptr;
    if (!wireless.empty() &&
        (!names || !json_object_is_type(names, json_type_array) || !json_object_array_length(names)))
      return missingWifi();
    if (names && json_object_is_type(names, json_type_array)) {
      size_t count = json_object_array_length(names);
      for (size_t i = 0; i < count; ++i) {
        auto name = string(json_object_get_string(json_object_array_get_idx(names, i)));
        if (name.empty())
          continue;
        Ubus info;
        blobmsg_add_string(&info.msg, "device", name.c_str());
        wireless.insert(name);
        if (!info.call("iwinfo", "info") || !info.reply) {
          if (isUp(name))
            return missingWifi();
          continue;
        }
        if (text(info.reply, "mode") != "Master")
          continue;
        auto *radio = net.add_radios();
        radio->set_name(name);
        radio->set_ssid(text(info.reply, "ssid"));
        radio->set_band(bandOf(info.reply));
        radio->set_encryption(encryptionOf(info.reply));
        radio->set_up(isUp(name));
        radio->set_channel(static_cast<int32_t>(integer(info.reply, "channel")));
        radio->set_width(widthOf(info.reply));
        radio->set_tx_power(static_cast<int32_t>(integer(info.reply, "txpower")));
        radio->set_standard(text(info.reply, "hwmode"));
        surveyRadio(*radio, integer(info.reply, "frequency"), now);
        if (present(info.reply, "noise"))
          radio->set_noise(static_cast<int32_t>(integer(info.reply, "noise")));
        auto base = "/sys/class/net/" + name + "/statistics/";
        uint64_t rx = readNumber(base + "rx_bytes"), tx = readNumber(base + "tx_bytes");
        uint64_t rxRate = 0, txRate = 0;
        rates("radio:" + name, rx, tx, now, rxRate, txRate);
        radio->set_rx_total(tx);
        radio->set_tx_total(rx);
        radio->set_rx_rate(txRate);
        radio->set_tx_rate(rxRate);

        if (!radio->up())
          continue;
        Ubus assoc;
        blobmsg_add_string(&assoc.msg, "device", name.c_str());
        if (!assoc.call("iwinfo", "assoclist") || !assoc.reply)
          return missingWifi();
        auto *results = field(assoc.reply, "results");
        if (!results || !json_object_is_type(results, json_type_array))
          return missingWifi();
        size_t clients = json_object_array_length(results);
        radio->set_clients(static_cast<uint32_t>(clients));
        for (size_t c = 0; c < clients; ++c) {
          auto *entry = json_object_array_get_idx(results, c);
          auto mac = normalizeMac(text(entry, "mac"));
          if (mac.empty() || ownMacs.contains(mac))
            continue;
          auto &device = devices[mac];
          device.mac = mac;
          device.kind = "wifi";
          device.online = true;
          device.radio = name;
          device.band = radio->band();
          device.ssid = radio->ssid();
          device.connection = radio->ssid() + " · " + radio->band();
          if (present(entry, "signal"))
            device.signal = static_cast<int>(integer(entry, "signal"));
          if (present(entry, "noise"))
            device.noise = static_cast<int>(integer(entry, "noise"));
          // iwinfo reports association rates in kbit/s.
          auto *rxInfo = field(entry, "rx");
          auto *txInfo = field(entry, "tx");
          auto rate = std::max(integer(rxInfo, "rate"), integer(txInfo, "rate"));
          if (rate > 0)
            device.linkRate = uint64_t(rate) * 1000;
          // rx/tx on the AP are the reverse of download/upload on the client.
          if (present(txInfo, "bytes") || present(entry, "tx_bytes"))
            device.rxTotal = present(txInfo, "bytes") ? integer(txInfo, "bytes") : integer(entry, "tx_bytes");
          if (present(rxInfo, "bytes") || present(entry, "rx_bytes"))
            device.txTotal = present(rxInfo, "bytes") ? integer(rxInfo, "bytes") : integer(entry, "rx_bytes");
          if (present(txInfo, "retries"))
            device.retries = integer(txInfo, "retries");
        }
      }
    }
  }

  // Wired presence: a dynamic forwarding entry on a port that is up, or an
  // active neighbour entry when the device is not behind a bridge port.
  std::map<string, string> portOf;
  std::map<string, bool> portUp;
  for (const auto &entry : forwarding) {
    if (ownMacs.contains(entry.mac) || entry.state == NUD_PERMANENT)
      continue;
    char name[IF_NAMESIZE]{};
    if (!if_indextoname(entry.ifindex, name))
      continue;
    if (!bridgeOf.contains(name) || bridgeOf.at(name) == route.device || wireless.contains(name) ||
        (entry.state & (NUD_NOARP | NUD_PERMANENT)) || (std::strtoul(entry.mac.c_str(), nullptr, 16) & 1))
      continue;
    portOf[entry.mac] = name;
    portUp[name] = isUp(name);
  }
  for (const auto &entry : neighbours) {
    if (ownMacs.contains(entry.mac) || entry.state == NUD_FAILED || entry.state == NUD_INCOMPLETE)
      continue;
    char iface[IF_NAMESIZE]{};
    if (!if_indextoname(entry.ifindex, iface) || route.device == iface || entry.ip == route.gateway)
      continue;
    auto port = portOf.find(entry.mac);
    bool active = devices.contains(entry.mac) ||
                  (port != portOf.end() ? portUp[port->second]
                                        : !wireless.contains(iface) &&
                                              !exists("/sys/class/net/" + string(iface) + "/bridge") &&
                                              (entry.state & (NUD_REACHABLE | NUD_DELAY | NUD_PROBE)) != 0);
    if (!active)
      continue;
    auto &device = devices[entry.mac];
    device.mac = entry.mac;
    if (device.kind != "wifi") {
      device.kind = "wired";
      device.online = true;
      if (port != portOf.end()) {
        device.port = port->second;
        device.connection = "有线 · " + port->second;
      } else {
        char name[IF_NAMESIZE]{};
        if (if_indextoname(entry.ifindex, name)) {
          device.port = name;
          device.connection = "有线 · " + string(name);
        }
      }
    }
    if (!entry.ip.empty()) {
      if (entry.ip.find(':') == string::npos) {
        // Prefer a current address over an old neighbour for the same MAC.
        if (device.ip.empty() || (entry.state & NUD_REACHABLE))
          device.ip = entry.ip;
      } else if (entry.ip != "::1") {
        device.ipv6.push_back(entry.ip);
      }
    }
  }

  for (const auto &[mac, port] : portOf) {
    if (!portUp[port] || devices.contains(mac))
      continue;
    auto &device = devices[mac];
    device.kind = "wired";
    device.online = true;
    device.port = port;
    device.connection = "有线 · " + port;
  }
  for (auto &[mac, device] : devices) {
    auto lease = leases.find(mac);
    if (lease != leases.end()) {
      device.name = lease->second.name;
      if (device.ip.empty())
        device.ip = lease->second.ip;
    }
    if (device.ip.empty()) {
      for (const auto &entry : neighbours)
        if (entry.mac == mac && !entry.ip.empty() && entry.ip.find(':') == string::npos)
          device.ip = entry.ip;
    }
    auto *client = net.add_clients();
    client->set_mac(mac);
    client->set_name(device.name);
    client->set_ip(device.ip);
    client->set_kind(device.kind);
    client->set_online(device.online);
    client->set_radio(device.radio);
    client->set_band(device.band);
    client->set_ssid(device.ssid);
    client->set_port(device.port);
    client->set_connection(device.connection);
    for (const auto &address : device.ipv6)
      client->add_ipv6(address);
    if (device.signal)
      client->set_signal(*device.signal);
    if (device.noise)
      client->set_noise(*device.noise);
    if (device.retries)
      client->set_retries(*device.retries);
    if (device.linkRate)
      client->set_link_rate(*device.linkRate);
    if (device.rxTotal && device.txTotal) {
      uint64_t rxRate = 0, txRate = 0;
      rates("client:" + mac, *device.rxTotal, *device.txTotal, now, rxRate, txRate);
      client->set_rx_total(*device.rxTotal);
      client->set_tx_total(*device.txTotal);
      client->set_rx_rate(rxRate);
      client->set_tx_rate(txRate);
    }
  }

  // Path nodes: WAN, gateway, LAN bridge and every wired port.
  const bool routeUp = !route.device.empty() && isUp(route.device);
  uint64_t totalRx = 0, totalTx = 0;
  forEachEntry("/sys/class/net", [&](const string &name) {
    if (name == "lo" || wireless.contains(name))
      return;
    auto base = "/sys/class/net/" + name + "/";
    bool bridge = exists(base + "bridge");
    bool member = bridgeOf.contains(name);
    bool wan = name == route.device || name.starts_with("wan") || name.starts_with("pppoe-wan");
    if (bridge && !member && !wan && name != "br-lan" && !name.starts_with("br-"))
      return;
    if (!bridge && !member && !wan && (!exists(base + "device") || !addresses.contains(name)))
      return;
    auto *node = net.add_interfaces();
    node->set_name(name);
    node->set_up(name == route.device ? routeUp : isUp(name));
    node->set_mac(normalizeMac(readFile(base + "address")));
    auto found = addresses.find(name);
    if (found != addresses.end()) {
      for (const auto &address : found->second.ipv4)
        node->add_ipv4(address);
      for (const auto &address : found->second.ipv6)
        node->add_ipv6(address);
    }
    auto rx = readNumber(base + "statistics/rx_bytes"), tx = readNumber(base + "statistics/tx_bytes");
    uint64_t rxRate = 0, txRate = 0;
    rates("net:" + name, rx, tx, now, rxRate, txRate);
    node->set_rx_total(rx);
    node->set_tx_total(tx);
    node->set_rx_rate(rxRate);
    node->set_tx_rate(txRate);
    node->set_link(linkOf(name));
    node->set_kind(wan ? "wan" : member ? "port" : bridge ? "lan" : "port");
    node->set_label(wan ? "互联网" : bridge ? "局域网" : name);
    if (wan) {
      totalRx += rxRate;
      totalTx += txRate;
      if (net.wan_ip().empty() && found != addresses.end() && !found->second.ipv4.empty())
        net.set_wan_ip(found->second.ipv4.front());
    }
    for (const auto &[mac, port] : portOf)
      if (port == name) {
        node->set_peer(mac);
        break;
      }
  });
  net.set_rx_rate(totalRx);
  net.set_tx_rate(totalTx);
  if (!route.gateway.empty()) {
    auto *gateway = net.add_interfaces();
    gateway->set_kind("gateway");
    gateway->set_name(route.gateway);
    gateway->set_label("网关");
    gateway->set_up(routeUp);
    for (const auto &entry : neighbours)
      if (entry.ip == route.gateway) {
        gateway->set_peer(entry.mac);
        gateway->set_mac(entry.mac);
        break;
      }
  }
  net.set_gateway(route.gateway);
  net.set_internet(routeUp && !net.wan_ip().empty());
  return true;
}
} // namespace agent::openwrt

#else
namespace agent::openwrt {
bool sample(OpenWrtNetwork &, string &error) {
  error = "当前平台不支持 OpenWrt 采集";
  return false;
}
} // namespace agent::openwrt
#endif
