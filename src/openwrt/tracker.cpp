#include "openwrt.hpp"

namespace agent::openwrt {
namespace {
int hexValue(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}
template <class T> void copyIfSet(std::optional<T> &target, bool present, T value) {
  if (present)
    target = std::move(value);
}
} // namespace

string normalizeMac(const string &input) {
  string digits;
  for (char c : input) {
    if (c == ':' || c == '-' || c == '.')
      continue;
    int v = hexValue(c);
    if (v < 0)
      return {};
    digits += "0123456789abcdef"[v];
  }
  if (digits.size() != 12)
    return {};
  string out;
  for (size_t i = 0; i < 12; i += 2) {
    if (i)
      out += ':';
    out += digits[i];
    out += digits[i + 1];
  }
  return out;
}

uint64_t EventQueue::push(OpenWrtEvent event) {
  event.set_seq(++head_);
  events_.push_back(std::move(event));
  if (events_.size() > capacity) {
    evicted_ = events_.front().at();
    events_.pop_front();
  }
  return head_;
}

void EventQueue::prune(int64_t now) {
  while (!events_.empty() && events_.front().at() + retention < now)
    events_.pop_front();
}

void EventQueue::after(uint64_t seq, size_t limit, std::vector<OpenWrtEvent> &out) const {
  for (const auto &event : events_) {
    if (event.seq() <= seq)
      continue;
    if (out.size() >= limit)
      break;
    out.push_back(event);
  }
}

void Tracker::observe(const OpenWrtNetwork &net, bool complete, int64_t at, EventQueue &queue) {
  if (!complete)
    return;
  std::set<string> seen;
  for (const auto &client : net.clients()) {
    auto mac = normalizeMac(client.mac());
    if (mac.empty())
      continue;
    seen.insert(mac);
    auto &profile = devices_[mac];
    bool wasOnline = profile.online;
    if (client.online()) {
      profile.signal.reset();
      profile.noise.reset();
      profile.retries.reset();
      profile.quality.reset();
      profile.rxRate.reset();
      profile.txRate.reset();
      profile.linkRate.reset();
      profile.port = client.port();
      profile.ssid = client.ssid();
      profile.band = client.band();
      profile.radio = client.radio();
    }
    if (!profile.firstSeen) {
      profile.mac = mac;
      profile.firstSeen = at;
    }
    // Absent fields must not erase what an earlier round already learned.
    if (!client.name().empty())
      profile.name = client.name();
    if (!client.ip().empty())
      profile.ip = client.ip();
    if (!client.kind().empty())
      profile.kind = client.kind();
    if (!client.radio().empty())
      profile.radio = client.radio();
    if (!client.band().empty())
      profile.band = client.band();
    if (!client.ssid().empty())
      profile.ssid = client.ssid();
    if (!client.port().empty())
      profile.port = client.port();
    if (!client.connection().empty())
      profile.connection = client.connection();
    if (client.ipv6_size())
      profile.ipv6.assign(client.ipv6().begin(), client.ipv6().end());
    if (client.has_signal())
      profile.signal = client.signal();
    if (client.has_noise())
      profile.noise = client.noise();
    copyIfSet(profile.linkRate, client.has_link_rate(), client.link_rate());
    copyIfSet(profile.rxRate, client.has_rx_rate(), client.rx_rate());
    copyIfSet(profile.txRate, client.has_tx_rate(), client.tx_rate());
    copyIfSet(profile.rxTotal, client.has_rx_total(), client.rx_total());
    copyIfSet(profile.txTotal, client.has_tx_total(), client.tx_total());
    copyIfSet(profile.retries, client.has_retries(), client.retries());
    copyIfSet(profile.quality, client.has_quality(), client.quality());

    if (client.online() != wasOnline) {
      profile.online = client.online();
      profile.onlineSince = client.online() ? at : 0;
      OpenWrtEvent event;
      event.set_at(at);
      event.set_mac(mac);
      event.set_online(client.online());
      event.set_kind(profile.kind);
      event.set_name(profile.name);
      event.set_ip(profile.ip);
      event.set_radio(profile.radio);
      event.set_band(profile.band);
      event.set_ssid(profile.ssid);
      event.set_port(profile.port);
      if (profile.signal)
        event.set_signal(*profile.signal);
      queue.push(std::move(event));
    }
    if (profile.online)
      profile.lastSeen = at;
  }
  // Long-term archives live on the Dashboard, not in the router's heap.
  std::erase_if(devices_, [&](const auto &item) {
    return !item.second.online && item.second.lastSeen + EventQueue::retention < at;
  });
  // A complete round proves absence: a device that vanished went offline.
  for (auto &[mac, profile] : devices_) {
    if (seen.contains(mac) || !profile.online)
      continue;
    profile.online = false;
    profile.onlineSince = 0;
    OpenWrtEvent event;
    event.set_at(at);
    event.set_mac(mac);
    event.set_online(false);
    event.set_kind(profile.kind);
    event.set_name(profile.name);
    event.set_ip(profile.ip);
    event.set_radio(profile.radio);
    event.set_band(profile.band);
    event.set_ssid(profile.ssid);
    event.set_port(profile.port);
    queue.push(std::move(event));
  }
}

void Tracker::fill(OpenWrtNetwork &net) const {
  net.clear_clients();
  uint32_t online = 0, offline = 0;
  for (const auto &[mac, profile] : devices_) {
    auto *client = net.add_clients();
    client->set_mac(mac);
    client->set_name(profile.name);
    client->set_ip(profile.ip);
    client->set_kind(profile.kind);
    client->set_online(profile.online);
    client->set_radio(profile.radio);
    client->set_band(profile.band);
    client->set_ssid(profile.ssid);
    client->set_port(profile.port);
    client->set_connection(profile.connection);
    for (const auto &address : profile.ipv6)
      client->add_ipv6(address);
    if (profile.signal)
      client->set_signal(*profile.signal);
    if (profile.noise)
      client->set_noise(*profile.noise);
    if (profile.linkRate)
      client->set_link_rate(*profile.linkRate);
    if (profile.rxRate)
      client->set_rx_rate(*profile.rxRate);
    if (profile.txRate)
      client->set_tx_rate(*profile.txRate);
    if (profile.rxTotal)
      client->set_rx_total(*profile.rxTotal);
    if (profile.txTotal)
      client->set_tx_total(*profile.txTotal);
    if (profile.retries)
      client->set_retries(*profile.retries);
    if (profile.quality)
      client->set_quality(*profile.quality);
    client->set_online_since(profile.online ? profile.onlineSince : 0);
    client->set_last_seen(profile.lastSeen);
    client->set_first_seen(profile.firstSeen);
    profile.online ? ++online : ++offline;
  }
  net.set_online_clients(online);
  net.set_offline_clients(offline);
}
} // namespace agent::openwrt
