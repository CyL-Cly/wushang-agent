#include "ssh.hpp"
#include "access_ip.hpp"
#include <charconv>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <utility>
#ifdef _WIN32
#include <windows.h>
#include <winevt.h>
#include <tinyxml2.h>
#elif defined(WUSHANG_SYSTEMD)
#include <systemd/sd-journal.h>
#endif

namespace agent::ssh {
std::optional<SSHLogin> parse(const string &message, int64_t at) {
  std::istringstream in(message);
  string first, method, user, ip, port, word;
  in >> first;
  if (first == "Accepted") {
    if (!(in >> method >> word) || word != "for" || !(in >> user >> word) || word != "from" ||
        !(in >> ip >> word) || word != "port" || !(in >> port))
      return {};
  } else if (first == "Password" || first == "Pubkey") {
    // Dropbear logs the remote address and port together, including IPv6.
    if (!(in >> word) || word != "auth" || !(in >> word) || word != "succeeded" || !(in >> word) ||
        word != "for" || !(in >> user) || user.size() < 3 || user.front() != '\'' || user.back() != '\'')
      return {};
    method = first == "Pubkey" ? "publickey" : "password";
    user = user.substr(1, user.size() - 2);
    while (in >> word && word != "from") {
    }
    if (!(in >> ip))
      return {};
    auto sep = ip.rfind(':');
    if (sep == string::npos)
      return {};
    port = ip.substr(sep + 1);
    ip.resize(sep);
    if (ip.starts_with('[') && ip.ends_with(']'))
      ip = ip.substr(1, ip.size() - 2);
  } else {
    return {};
  }
  bool local;
  unsigned n = 0;
  auto end = port.data() + port.size();
  auto r = std::from_chars(port.data(), end, n);
  auto valid = [](const string &s) {
    return !s.empty() && s.size() <= 128 &&
           std::ranges::all_of(s, [](unsigned char c) { return c > 32 && c < 127; });
  };
  if (r.ec != std::errc{} || r.ptr != end || !n || n > 65535 || !valid(user) || !valid(method) ||
      !accessip::normalize(ip, local))
    return {};
  SSHLogin login;
  login.set_at(at);
  login.set_user(user);
  login.set_method(method);
  login.set_ip(ip);
  login.set_port(n);
  return login;
}

namespace {
int64_t isoTime(std::istringstream &in) {
  std::tm t{};
  in >> std::get_time(&t, "%Y-%m-%dT%H:%M:%S");
  if (!in)
    return 0;
  if (in.peek() == '.') {
    in.get();
    while (in.peek() >= '0' && in.peek() <= '9')
      in.get();
  }
  int offset = 0;
  auto zone = in.get();
  if (zone == '+' || zone == '-') {
    int h, m;
    char colon;
    if (!(in >> h >> colon >> m) || colon != ':' || h < 0 || h > 23 || m < 0 || m > 59)
      return 0;
    offset = (zone == '+' ? 1 : -1) * (h * 3600 + m * 60);
  } else if (zone != 'Z')
    return 0;
#ifdef _WIN32
  return _mkgmtime(&t) - offset;
#else
  return timegm(&t) - offset;
#endif
}
} // namespace

std::optional<SSHLogin> syslog(const string &line, std::time_t now) {
  if (line.size() > 8192 ||
      (line.find("Accepted ") == string::npos && line.find("auth succeeded") == string::npos))
    return {};
  std::istringstream in(line);
  in.imbue(std::locale::classic());
  string host, tag;
  int64_t at = 0;
  bool openwrt = line.size() > 3 && line[3] == ' ' && line.size() > 7 && line[7] == ' ' && line[4] >= 'A';
  if (line.size() > 10 && line[4] == '-') {
    at = isoTime(in);
  } else {
    std::tm t{};
#ifdef _WIN32
    localtime_s(&t, &now);
#else
    localtime_r(&now, &t);
#endif
    in >> std::get_time(&t, openwrt ? "%a %b %d %H:%M:%S %Y" : "%b %d %H:%M:%S");
    t.tm_isdst = -1;
    at = std::mktime(&t);
    if (!openwrt && at > now + 300) {
      --t.tm_year;
      t.tm_isdst = -1;
      at = std::mktime(&t);
    }
  }
  if (!at || !(in >> host >> tag) || !tag.ends_with("]:"))
    return {};
  auto p = tag.find('[');
  if (p == string::npos || (tag.substr(0, p) != "sshd" && tag.substr(0, p) != "sshd-session" &&
                            tag.substr(0, p) != "sshd-auth" && tag.substr(0, p) != "dropbear"))
    return {};
  string msg;
  std::getline(in, msg);
  return parse(msg, at);
}

namespace {
struct Scan {
  int64_t since, now;
  SSHReport &report;
  std::stop_token stop;
  std::function<void()> flush;
  void add(std::optional<SSHLogin> entry) {
    if (!entry || entry->at() < since || entry->at() > now)
      return;
    if (report.rows_size() == 500)
      flush();
    *report.add_rows() = std::move(*entry);
  }
};
#ifdef _WIN32
using Event = std::unique_ptr<void, decltype(&EvtClose)>;
void scan(Scan &s) {
  auto filter = L"*[System[TimeCreated[timediff(@SystemTime) <= " +
                std::to_wstring((s.now - s.since + 2) * 1000) + L"]]]";
  Event query(EvtQuery(nullptr, L"OpenSSH/Operational", filter.c_str(),
                       EvtQueryChannelPath | EvtQueryReverseDirection),
              EvtClose);
  if (!query) {
    s.report.set_warning("无法读取 OpenSSH/Operational 事件日志");
    return;
  }
  DWORD count = 0, bytes = 0, props = 0;
  EVT_HANDLE raw;
  std::vector<wchar_t> buf(32768);
  while (!s.stop.stop_requested()) {
    if (!EvtNext(query.get(), 1, &raw, 500, 0, &count)) {
      if (GetLastError() != ERROR_NO_MORE_ITEMS)
        s.report.set_warning("读取 OpenSSH 事件失败");
      break;
    }
    Event event(raw, EvtClose);
    if (!EvtRender(nullptr, raw, EvtRenderEventXml, DWORD(buf.size() * sizeof(wchar_t)), buf.data(), &bytes,
                   &props))
      continue;
    int n = WideCharToMultiByte(CP_UTF8, 0, buf.data(), -1, nullptr, 0, nullptr, nullptr);
    if (n <= 0)
      continue;
    string xml(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, buf.data(), -1, xml.data(), n, nullptr, nullptr);
    tinyxml2::XMLDocument doc;
    if (doc.Parse(xml.c_str()) != tinyxml2::XML_SUCCESS)
      continue;
    tinyxml2::XMLHandle root(doc.RootElement());
    auto time = root.FirstChildElement("System").FirstChildElement("TimeCreated").ToElement();
    auto stamp = time ? time->Attribute("SystemTime") : nullptr;
    if (!stamp)
      continue;
    std::istringstream in(stamp);
    auto at = isoTime(in);
    for (auto d = root.FirstChildElement("EventData").FirstChildElement("Data").ToElement(); d;
         d = d->NextSiblingElement("Data")) {
      if (d->GetText() && d->Attribute("Name", "payload")) {
        string msg = d->GetText();
        for (string prefix : {"sshd: ", "sshd-session: ", "sshd-auth: "})
          if (msg.starts_with(prefix))
            msg.erase(0, prefix.size());
        s.add(parse(msg, at));
      }
    }
  }
}
#elif defined(OPENWRT)
void scan(Scan &s) {
  std::unique_ptr<FILE, decltype(&pclose)> log(popen("/sbin/logread", "r"), pclose);
  char line[8192];
  while (log && !s.stop.stop_requested() && fgets(line, sizeof line, log.get()))
    s.add(syslog(line, s.now));
  if (!log || pclose(log.release()) != 0)
    s.report.set_warning("无法读取 logread 日志");
}
#else
#ifdef WUSHANG_SYSTEMD
bool journal(Scan &s) {
  sd_journal *raw = nullptr;
  if (sd_journal_open(&raw, SD_JOURNAL_LOCAL_ONLY) < 0)
    return false;
  std::unique_ptr<sd_journal, decltype(&sd_journal_close)> log(raw, sd_journal_close);
  uint64_t usage = 0;
  if (sd_journal_get_usage(raw, &usage) < 0 || !usage)
    return false;
  if (sd_journal_add_match(raw, "_COMM=sshd", 0) < 0 || sd_journal_add_match(raw, "_COMM=sshd-auth", 0) < 0 ||
      sd_journal_add_match(raw, "_COMM=sshd-session", 0) < 0 ||
      sd_journal_add_match(raw, "_COMM=dropbear", 0) < 0 ||
      sd_journal_seek_realtime_usec(raw, s.since * 1000000) < 0)
    return false;
  while (!s.stop.stop_requested()) {
    int ret = sd_journal_next(raw);
    if (ret <= 0)
      return ret == 0;
    uint64_t us;
    const void *data;
    size_t len;
    if (sd_journal_get_realtime_usec(raw, &us) >= 0 &&
        sd_journal_get_data(raw, "MESSAGE", &data, &len) >= 0 && len > 8 && len <= 8192)
      s.add(parse(string(static_cast<const char *>(data) + 8, len - 8), us / 1000000));
  }
  return true;
}
#endif
void scan(Scan &s) {
#ifdef WUSHANG_SYSTEMD
  if (journal(s))
    return;
#endif
  for (auto name : {"/var/log/auth.log", "/var/log/secure"}) {
    std::ifstream file(name, std::ios::binary | std::ios::ate);
    if (!file)
      continue;
    constexpr std::streamoff limit = 4 << 20;
    std::streamoff size = file.tellg();
    file.seekg(std::max<std::streamoff>(0, size - limit));
    string line;
    if (size > limit)
      std::getline(file, line);
    // Don't test file.eof(): after reading a final line without a trailing
// newline getline() sets eofbit and the old loop dropped that valid line.
    while (!s.stop.stop_requested() && std::getline(file, line))
      s.add(syslog(line, s.now));
    return;
  }
  s.report.set_warning("无法读取 SSH 认证日志");
}
#endif
} // namespace

Channel::Channel(SSHSettings settings)
    : worker([this, settings](std::stop_token stop) {
        auto since = settings.since();
        auto last = Clock::time_point{};
        string warning;
        while (!stop.stop_requested()) {
          int64_t now = epoch();
          SSHReport report;
          // Only the last frame advances the dashboard cursor. A reconnect replays
          // an interrupted scan and the dashboard deduplicates committed rows.
          auto flush = [&] {
            std::unique_lock lock(mutex);
            if (!available.wait(lock, stop, [&] { return !pending; }))
              return;
            report.set_revision(settings.revision());
            pending.emplace().mutable_ssh_report()->Swap(&report);
          };
          Scan current{std::max<int64_t>(since, now - 86400), now, report, stop, flush};
          try {
            if (current.since <= now)
              scan(current);
            else
              report.set_warning("请检查 Agent 与面板时钟");
          } catch (...) {
            report.set_warning("SSH 日志解析失败");
          }
          if (report.warning().empty()) {
            report.set_scanned(now);
            since = std::max(since, now - 2);
          }
          if (report.rows_size() || last == Clock::time_point{} || warning != report.warning() ||
              Clock::now() - last >= 60s) {
            warning = report.warning();
            flush();
            last = Clock::now();
          }
          std::unique_lock lock(mutex);
          available.wait_for(lock, stop, 10s, [] { return false; });
        }
      }) {}
std::optional<Frame> Channel::take() {
  std::lock_guard lock(mutex);
  if (pending)
    available.notify_one();
  return std::exchange(pending, std::nullopt);
}
} // namespace agent::ssh
