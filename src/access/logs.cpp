#include "access_ip.hpp"
#include <tinyxml2.h>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <cstring>
#include <utility>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <sys/stat.h>
#endif
namespace agent::accessip {
bool normalize(string &ip, bool &isLocal) {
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
namespace {
string lower(string s) {
  for (auto &ch : s)
    if (ch >= 'A' && ch <= 'Z')
      ch += 32;
  return s;
}
bool match(const string &name, const string &pattern) {
  size_t n = 0, p = 0, star = string::npos, mark = 0;
  while (n < name.size()) {
    if (p < pattern.size() && (pattern[p] == '?' || name[n] == pattern[p])) {
      ++n;
      ++p;
    } else if (p < pattern.size() && pattern[p] == '*') {
      star = p++;
      mark = n;
    } else if (star != string::npos) {
      p = star + 1;
      n = ++mark;
    } else
      return false;
  }
  while (p < pattern.size() && pattern[p] == '*')
    ++p;
  return p == pattern.size();
}
bool safe(const fs::path &p) {
  if (!p.is_absolute() || utf8(p).starts_with("\\\\") || utf8(p).starts_with("//"))
    return false;
  std::error_code ec;
  return !fs::is_symlink(p, ec);
}
std::vector<string> words(const string &s) {
  std::istringstream in(s);
  std::vector<string> out;
  for (string part; in >> part;)
    out.push_back(part);
  return out;
}
struct Sources {
  std::map<fs::path, int> files;
  std::set<fs::path> seen;
  std::map<string, int> formats;
  bool warning = false;
  void add(const fs::path &p, int col = 0) {
    if (!safe(p))
      return;
    std::error_code ec;
    auto name = lower(utf8(p.filename()));
    if (name == "access.sqlite" || name.starts_with("access.sqlite-") || name.find("error") != string::npos ||
        name.ends_with(".gz") || name.ends_with(".zip") || name.ends_with(".xz") || name.ends_with(".bz2") ||
        name.ends_with(".zst") || name.ends_with(".7z"))
      return;
    if (fs::is_regular_file(p, ec)) {
      auto key = p.lexically_normal();
      if (col != 0 || !files.contains(key))
        files[key] = col;
    }
  }
  template <class F> void each(const fs::path &pattern, F fn) {
    auto dir = pattern.parent_path();
    if (!safe(dir))
      return;
    std::error_code ec;
    auto pat = lower(utf8(pattern.filename()));
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
      auto p = it->path();
      if (match(lower(utf8(p.filename())), pat) && safe(p))
        fn(p);
    }
    if (ec && ec != std::errc::no_such_file_or_directory)
      warning = true;
  }
  void logs(const fs::path &pattern, int col = 0) {
    each(pattern, [&](auto p) { add(p, col); });
  }
  void iis(const fs::path &base) {
    logs(base / "*.log", -1);
    each(base / "W3SVC*", [&](auto p) { logs(p / "*.log", -1); });
  }
  void iisConfig(const fs::path &p) {
    std::ifstream in(p, std::ios::binary);
    string xml((std::istreambuf_iterator<char>(in)), {});
    tinyxml2::XMLDocument doc;
    if (doc.Parse(xml.data(), xml.size()) != tinyxml2::XML_SUCCESS) {
      warning = true;
      return;
    }
    auto *sites = doc.FirstChildElement("configuration");
    if (sites)
      sites = sites->FirstChildElement("system.applicationHost");
    if (sites)
      sites = sites->FirstChildElement("sites");
    if (!sites)
      return;
    for (auto el = sites->FirstChildElement(); el; el = el->NextSiblingElement()) {
      auto log = el->FirstChildElement("logFile");
      if (!log || !log->Attribute("directory"))
        continue;
      fs::path dir = fs::u8path(log->Attribute("directory"));
#ifdef _WIN32
      wchar_t expanded[32768];
      auto n = ExpandEnvironmentStringsW(dir.c_str(), expanded, 32768);
      if (n && n <= 32768)
        dir = expanded;
#endif
      iis(dir);
    }
  }
  void configFile(const fs::path &p, fs::path root = {}, bool apache = false, int depth = 0) {
    std::error_code ec;
    if (!safe(p) || !fs::is_regular_file(p, ec) || depth > 24 || !seen.insert(p.lexically_normal()).second)
      return;
    if (fs::file_size(p, ec) > 8 * 1024 * 1024) {
      warning = true;
      return;
    }
    auto name = lower(utf8(p.filename()));
    if (name == "applicationhost.config") {
      iisConfig(p);
      return;
    }
    if (root.empty()) {
      root = p.parent_path();
      apache = name == "apache2.conf" || name == "httpd.conf" || name.ends_with(".vhost");
      if (apache && root.filename() == "conf")
        root = root.parent_path();
      formats.clear();
    }
    std::ifstream in(p);
    if (!in) {
      warning = true;
      return;
    }
    std::vector<string> args;
    auto handle = [&] {
      if (args.size() < 2)
        return;
      auto cmd = lower(args[0]);
      auto value = args[1];
      if (cmd == "log_format" || cmd == "logformat") {
        string layout = value;
        if (cmd == "log_format") {
          layout.clear();
          for (size_t i = 2; i < args.size(); ++i) {
            if (args[i].starts_with("escape="))
              continue;
            // Adjacent quoted arguments are separate pieces of the same layout;
            // keep a separating space so fields from different pieces don't merge.
            if (!layout.empty())
              layout += ' ';
            layout += args[i];
          }
        }
        auto fields = words(layout);
        auto key = cmd == "log_format" ? value : args.back();
        int col = -2;
        for (int i = 0; i < int(fields.size()); ++i)
          if (fields[i] == "$remote_addr" || fields[i] == "%a" || fields[i] == "%h") {
            col = i;
            break;
          }
        formats[key] = col;
        return;
      }
      if (cmd == "serverroot") {
        root = fs::u8path(value);
        return;
      }
      if (value.starts_with("${APACHE_LOG_DIR}"))
        value.replace(0, 17, "/var/log/apache2");
      if (value == "off" || value.starts_with("syslog:") || value.starts_with('|') ||
          value.find('$') != string::npos)
        return;
      auto dest = root / fs::u8path(value);
      if (cmd == "include" || cmd == "includeoptional") {
        each(dest, [&](auto path) { configFile(path, root, apache, depth + 1); });
      } else if (cmd == "access_log" || cmd == "customlog") {
        int col = 0;
        if (args.size() > 2 && formats.contains(args[2]))
          col = formats[args[2]];
        if (col == -2) {
          files.erase(dest.lexically_normal());
          warning = true;
          return;
        }
        add(dest, col);
        dest += ".*";
        logs(dest, col);
      }
    };
    string word;
    char quote = 0;
    bool comment = false;
    auto push = [&] {
      if (!word.empty())
        args.push_back(std::exchange(word, {}));
    };
    for (char ch; in.get(ch);) {
      if (comment && ch != '\n')
        continue;
      comment = false;
      if (quote) {
        if (ch == quote)
          quote = 0;
        else
          word += ch;
        continue;
      }
      if (ch == '#') {
        comment = true;
        continue;
      }
      if (ch == '\'' || ch == '"') {
        quote = ch;
        continue;
      }
      if (apache ? ch == '\n' : (ch == ';' || ch == '{' || ch == '}')) {
        push();
        handle();
        args.clear();
      } else if (std::isspace(static_cast<unsigned char>(ch)))
        push();
      else
        word += ch;
    }
    push();
    handle();
  }
  void discover(const std::set<string> &paths, bool defaults) {
    if (defaults) {
#ifdef _WIN32
      if (auto drive = _wgetenv(L"SystemDrive"))
        iis(fs::path(std::wstring(drive) + L"\\inetpub\\logs\\LogFiles"));
      if (auto win = _wgetenv(L"SystemRoot"))
        configFile(fs::path(win) / "System32/inetsrv/config/applicationHost.config");
      for (auto p : {"C:/nginx", "D:/nginx", "C:/Apache24", "D:/Apache24"}) {
        logs(fs::path(p) / "logs/access*");
        configFile(fs::path(p) / "conf/nginx.conf", p);
        configFile(fs::path(p) / "conf/httpd.conf", p, true);
      }
#else
      for (auto p : {"/var/log/nginx", "/var/log/apache2", "/var/log/httpd", "/usr/local/nginx/logs",
                     "/tmp/log/nginx"})
        logs(fs::path(p) / "*access*");
      logs("/www/wwwlogs/*.log*");
      for (auto p : {"/etc/nginx/nginx.conf", "/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf"})
        configFile(p);
      for (auto p : {"/usr/local/nginx", "/www/server/nginx"})
        configFile(fs::path(p) / "conf/nginx.conf", p);
      each("/www/server/panel/vhost/nginx/*.conf", [&](auto p) { configFile(p); });
      each("/www/server/panel/vhost/apache/*.conf",
           [&](auto p) { configFile(p, "/www/server/apache", true); });
#endif
    }
    for (auto &v : paths) {
      auto p = fs::u8path(v);
      if (!safe(p))
        continue;
      std::error_code ec;
      if (fs::is_directory(p, ec)) {
        logs(p / "*.log*");
        logs(p / "*access*");
      } else if (p.extension() == ".conf" || p.extension() == ".config")
        configFile(p);
      else
        logs(p);
    }
  }
};

string identity(const fs::path &path) {
#ifdef _WIN32
  auto h =
      CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (h == INVALID_HANDLE_VALUE)
    return {};
  BY_HANDLE_FILE_INFORMATION info{};
  auto ok = GetFileInformationByHandle(h, &info);
  CloseHandle(h);
  if (!ok || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
    return {};
  return std::to_string(info.dwVolumeSerialNumber) + ":" + std::to_string(info.nFileIndexHigh) + ":" +
         std::to_string(info.nFileIndexLow);
#else
  struct stat st{};
  if (lstat(path.c_str(), &st) || !S_ISREG(st.st_mode))
    return {};
  return std::to_string(st.st_dev) + ":" + std::to_string(st.st_ino);
#endif
}
string stamp(std::ifstream &f, Number pos) {
  if (!pos)
    return {};
  f.clear();
  auto size = std::min<Number>(pos, 128);
  string data(size, '\0');
  f.seekg(pos - size);
  f.read(data.data(), size);
  if (!f)
    return {};
  unsigned long long hash = 14695981039346656037ULL;
  for (unsigned char b : data)
    hash = (hash ^ b) * 1099511628211ULL;
  return std::to_string(hash);
}
Number timestamp(const string &line, const std::vector<string> &parts, int date, int time) {
  std::tm t{};
  int offset = 0;
  if (date >= 0 && time >= 0 && size_t(std::max(date, time)) < parts.size()) {
    std::istringstream in(parts[date] + " " + parts[time]);
    if (!(in >> std::get_time(&t, "%Y-%m-%d %H:%M:%S")))
      return 0;
  } else {
    auto b = line.find('[');
    if (b == string::npos)
      return 0;
    std::istringstream in(line.substr(b + 1, 28));
    in.imbue(std::locale::classic());
    int zone = 0;
    if (!(in >> std::get_time(&t, "%d/%b/%Y:%H:%M:%S") >> zone))
      return 0;
    offset = (zone / 100 * 60 + zone % 100) * 60;
  }
#ifdef _WIN32
  return _mkgmtime(&t) - offset;
#else
  return timegm(&t) - offset;
#endif
}
} // namespace
bool Store::scan(const std::set<string> &paths, const Cancel &cancel, bool defaults) {
  Sources src;
  src.discover(paths, defaults);
  auto seq = number("sequence");
  Query up(db, "INSERT INTO access_ips(ip,visits,region,first_seen,last_seen,seq) VALUES(?,1,?,?,?,?) ON "
               "CONFLICT(ip) DO UPDATE SET "
               "visits=visits+1,first_seen=min(first_seen,excluded.first_seen),last_seen=max(last_seen,"
               "excluded.last_seen),seq=excluded.seq");
  std::set<string> visited;
  for (auto &[path, initial] : src.files) {
    if (cancel())
      throw std::runtime_error("cancel");
    string id = identity(path);
    if (id.empty()) {
      src.warning = true;
      continue;
    }
    if (!visited.insert(id).second)
      continue;
    std::ifstream f(path, std::ios::binary);
    if (!f || identity(path) != id) {
      src.warning = true;
      continue;
    }
    f.seekg(0, std::ios::end);
    Number end = f.tellg(), pos = 0;
    int col = initial, date = -1, time = -1;
    Query cur(db, "SELECT pos,stamp,col,d,t FROM log_cursors WHERE id=?");
    if (cur.start(id) && cur.num() <= end && stamp(f, cur.num()) == cur.str(1)) {
      pos = cur.num();
      col = int(cur.num(2));
      date = int(cur.num(3));
      time = int(cur.num(4));
    } else if (path.extension() == ".1") {
      // copytruncate leaves the old inode on the active file.
      auto base = path;
      base.replace_extension();
      Query previous(db, "SELECT pos,stamp,col,d,t FROM log_history WHERE path=?");
      if (previous.start(utf8(base)) && previous.num() <= end &&
          stamp(f, previous.num()) == previous.str(1)) {
        pos = previous.num();
        col = int(previous.num(2));
        date = int(previous.num(3));
        time = int(previous.num(4));
      }
    }
    if (pos >= end) {
      if (pos > 0)
        Query(db, "INSERT OR IGNORE INTO log_cursors VALUES(?,?,?,?,?,?)")
            .start(id, pos, stamp(f, pos), col, date, time);
      continue;
    }
    f.clear();
    f.seekg(pos);
    string line;
    Number start = pos;
    for (char ch; pos < end && f.get(ch);) {
      if ((++pos & 65535) == 0 && cancel())
        throw std::runtime_error("cancel");
      if (ch != '\n') {
        if (line.size() < 65536)
          line += ch;
        continue;
      }
      start = pos;
      string current = std::exchange(line, {});
      if (current.empty() || current.size() >= 65536)
        continue;
      auto parts = words(current);
      if (current.starts_with("#Fields:")) {
        auto find = [&](const string &name) {
          auto it = std::find(parts.begin(), parts.end(), name);
          return it == parts.end() ? -1 : int(it - parts.begin()) - 1;
        };
        col = find("c-ip");
        date = find("date");
        time = find("time");
        continue;
      }
      if (current[0] == '#' || col < 0 || size_t(col) >= parts.size())
        continue;
      string ip = parts[col];
      bool local = false;
      if (!normalize(ip, local))
        continue;
      Number when = timestamp(current, parts, date, time);
      if (when <= 0)
        when = std::time(nullptr);
      up.start(ip, local ? string("内网 / 本机") : string(), when, when, ++seq);
    }
    if (pos != end || identity(path) != id)
      throw std::runtime_error("log changed");
    Query(db, "INSERT OR REPLACE INTO log_cursors VALUES(?,?,?,?,?,?)")
        .start(id, start, stamp(f, start), col, date, time);
  }
  for (auto &[path, col] : src.files) {
    auto id = identity(path);
    if (!id.empty())
      Query(db, "INSERT OR REPLACE INTO log_history SELECT ?,pos,stamp,col,d,t FROM log_cursors WHERE id=?")
          .start(utf8(path), id);
  }
  set("sequence", seq);
  return src.warning;
}
} // namespace agent::accessip
