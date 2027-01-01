#include "access_ip.hpp"
#include <tinyxml2.h>
#include <array>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <utility>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#endif
namespace agent::accessip {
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
struct Diagnostics {
  enum Reason { Open, Format, Config, Directory, Oversized };
  static constexpr std::array labels{"打开失败", "格式不匹配", "配置错误", "目录错误", "配置过大"};
  std::array<size_t, labels.size()> counts{};
  std::vector<std::pair<Reason, string>> examples;

  void add(Reason reason, const fs::path &path) {
    ++counts[reason];
    // Directory components can identify users. Only show short, simple filenames,
    // excluding control characters, path separators and embedded IPv4/IPv6 addresses.
    if (reason == Directory || examples.size() == 3)
      return;
    auto name = utf8(path.filename());
    if (name.empty() || name.size() > 32 || name.front() == '.' ||
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") !=
            string::npos ||
        std::count(name.begin(), name.end(), '.') >= 3)
      return;
    for (auto &example : examples)
      if (example.second == name)
        return;
    examples.emplace_back(reason, std::move(name));
  }

  string summary() const {
    // Leave room for the worker's lookup warning. Drop whole examples, never UTF-8 bytes.
    for (size_t limit = examples.size();; --limit) {
      string text;
      for (size_t i = 0; i < counts.size(); ++i) {
        if (!counts[i])
          continue;
        text += text.empty() ? "部分日志无法读取或格式不支持（" : "；";
        text += labels[i];
        text += " " + std::to_string(counts[i]);
        bool first = true;
        for (size_t j = 0; j < limit; ++j) {
          if (examples[j].first != i)
            continue;
          text += first ? "：" : "、";
          text += examples[j].second;
          first = false;
        }
      }
      if (!text.empty())
        text += "）";
      if (text.size() <= 240 || !limit)
        return text;
    }
  }
};
constexpr int unsupportedColumn = -2;
constexpr size_t maxLine = 65536;
// Cached alongside the cursor, not in the report. A single malformed line
// appended to a previously parseable file does not invalidate its format.
enum FormatState { Unchecked = -1, NoData, NoMatch, Matched };
struct Sources {
  std::map<fs::path, int> files;
  std::set<fs::path> seen;
  std::map<string, int> formats;
  std::set<fs::path> failedDirs;
  Diagnostics diagnostics;
  void add(const fs::path &p, int col = 0) {
    if (!safe(p))
      return;
    std::error_code ec;
    auto name = lower(utf8(p.filename()));
    if (name == "access.sqlite" || name.starts_with("access.sqlite-") || name.find("error") != string::npos ||
        name.ends_with(".gz") || name.ends_with(".zip") || name.ends_with(".xz") || name.ends_with(".bz2") ||
        name.ends_with(".zst") || name.ends_with(".7z"))
      return;
    if (fs::is_regular_file(p, ec) || (ec && ec != std::errc::no_such_file_or_directory)) {
      auto key = p.lexically_normal();
      if (col != 0 || !files.contains(key))
        files[key] = col;
    }
  }
  template <class F> void each(const fs::path &pattern, F fn, bool required = false) {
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
    if (ec && (required || ec != std::errc::no_such_file_or_directory) &&
        failedDirs.insert(dir.lexically_normal()).second)
      diagnostics.add(Diagnostics::Directory, dir);
  }
  void logs(const fs::path &pattern, int col = 0, bool required = false) {
    each(pattern, [&](auto p) { add(p, col); }, required);
  }
  void iis(const fs::path &base) {
    logs(base / "*.log", -1);
    each(base / "W3SVC*", [&](auto p) { logs(p / "*.log", -1); });
  }
  void iisConfig(const fs::path &p, size_t size) {
    std::ifstream in(p, std::ios::binary);
    tinyxml2::XMLDocument doc;
    string xml(size, '\0');
    if (!in.read(xml.data(), size) || doc.Parse(xml.data(), size) != tinyxml2::XML_SUCCESS) {
      diagnostics.add(Diagnostics::Config, p);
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
    if (!safe(p) || depth > 24 || !seen.insert(p.lexically_normal()).second)
      return;
    if (!fs::is_regular_file(p, ec)) {
      if (ec && ec != std::errc::no_such_file_or_directory)
        diagnostics.add(Diagnostics::Config, p);
      return;
    }
    auto size = fs::file_size(p, ec);
    if (ec || size > 8 * 1024 * 1024) {
      diagnostics.add(ec ? Diagnostics::Config : Diagnostics::Oversized, p);
      return;
    }
    auto name = lower(utf8(p.filename()));
    if (name == "applicationhost.config") {
      iisConfig(p, size);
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
      diagnostics.add(Diagnostics::Config, p);
      return;
    }
    std::vector<string> args;
    bool malformed = false;
    auto handle = [&] {
      if (args.empty())
        return;
      auto cmd = lower(args[0]);
      if (args.size() < 2) {
        if (cmd == "access_log" || cmd == "customlog" || cmd == "log_format" || cmd == "logformat")
          malformed = true;
        return;
      }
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
        int col = unsupportedColumn;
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
        if (col == unsupportedColumn) {
          if (safe(dest))
            files[dest.lexically_normal()] = col;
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
    if (!in.bad() && !quote) {
      push();
      handle();
    }
    if (in.bad() || quote || malformed)
      diagnostics.add(Diagnostics::Config, p);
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
        logs(p / "*.log*", 0, true);
        logs(p / "*access*", 0, true);
      } else if (p.extension() == ".conf" || p.extension() == ".config") {
        if (ec)
          diagnostics.add(Diagnostics::Config, p);
        else
          configFile(p);
      } else if (ec && utf8(p.filename()).find_first_of("*?") == string::npos)
        diagnostics.add(Diagnostics::Open, p);
      else
        logs(p, 0, true);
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
bool Store::scan(const std::set<string> &paths, const Cancel &cancel, bool defaults, string *warning) {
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
    if (initial == unsupportedColumn) {
      std::error_code ec;
      auto size = fs::file_size(path, ec);
      if (ec)
        src.diagnostics.add(Diagnostics::Open, path);
      else if (size)
        src.diagnostics.add(Diagnostics::Format, path);
      continue;
    }
    string id = identity(path);
    if (id.empty()) {
      src.diagnostics.add(Diagnostics::Open, path);
      continue;
    }
    if (!visited.insert(id).second)
      continue;
    std::ifstream f(path, std::ios::binary);
    f.seekg(0, std::ios::end);
    Number end = f.tellg(), pos = 0;
    if (!f || end < 0 || identity(path) != id) {
      src.diagnostics.add(Diagnostics::Open, path);
      continue;
    }
    int col = initial, date = -1, time = -1;
    int format = Unchecked;
    Query cur(db, "SELECT pos,stamp,col,d,t,coalesce(status,-1) FROM log_cursors "
                  "LEFT JOIN log_formats USING(id) WHERE id=?");
    if (cur.start(id) && cur.num() <= end && stamp(f, cur.num()) == cur.str(1)) {
      pos = cur.num();
      col = int(cur.num(2));
      date = int(cur.num(3));
      time = int(cur.num(4));
      format = int(cur.num(5));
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
    // Older cursors have no format verdict. Recheck small files once, without
    // counting historical visits again or rereading large active logs.
    const Number processed = pos;
    if (format == Unchecked && pos > 0 && pos <= Number(maxLine)) {
      pos = 0;
      col = initial;
      date = time = -1;
    }
    if (pos >= end) {
      if (format == NoMatch)
        src.diagnostics.add(Diagnostics::Format, path);
      if (pos > 0)
        Query(db, "INSERT OR IGNORE INTO log_cursors VALUES(?,?,?,?,?,?)")
            .start(id, pos, stamp(f, pos), col, date, time);
      continue;
    }
    f.clear();
    f.seekg(pos);
    string line;
    Number start = pos;
    const int previousFormat = format;
    if (format == Unchecked)
      format = NoData;
    for (char ch; pos < end && f.get(ch);) {
      if ((++pos & 65535) == 0 && cancel())
        throw std::runtime_error("cancel");
      if (ch != '\n') {
        if (line.size() < maxLine)
          line += ch;
        continue;
      }
      start = pos;
      string current = std::exchange(line, {});
      if (current.empty() || current.size() >= maxLine)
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
      if (parts.empty() || parts.front().front() == '#')
        continue;
      if (format == NoData)
        format = NoMatch;
      if (col < 0 || size_t(col) >= parts.size())
        continue;
      string ip = parts[col];
      bool local = false;
      if (!normalizeIp(ip, local))
        continue;
      format = Matched;
      if (start <= processed)
        continue;
      Number when = timestamp(current, parts, date, time);
      if (when <= 0)
        when = std::time(nullptr);
      up.start(ip, local ? string("内网 / 本机") : string(), when, when, ++seq);
    }
    if (pos != end || identity(path) != id)
      throw std::runtime_error("log changed");
    if (format == NoMatch)
      src.diagnostics.add(Diagnostics::Format, path);
    Query(db, "INSERT OR REPLACE INTO log_cursors VALUES(?,?,?,?,?,?)")
        .start(id, start, stamp(f, start), col, date, time);
    if (format != previousFormat)
      Query(db, "INSERT OR REPLACE INTO log_formats VALUES(?,?)").start(id, format);
  }
  for (auto &[path, col] : src.files) {
    if (col == unsupportedColumn)
      continue;
    auto id = identity(path);
    if (!id.empty())
      Query(db, "INSERT OR REPLACE INTO log_history SELECT ?,pos,stamp,col,d,t FROM log_cursors WHERE id=?")
          .start(utf8(path), id);
  }
  // Only retain format evidence for this scan's file identities. Never build
  // a diagnostic history of rotated paths or removed sources.
  Query cached(db, "SELECT id FROM log_formats");
  std::vector<string> stale;
  for (bool row = cached.start(); row; row = cached.next()) {
    auto id = cached.str();
    if (!visited.contains(id))
      stale.push_back(std::move(id));
  }
  if (!stale.empty()) {
    Query erase(db, "DELETE FROM log_formats WHERE id=?");
    for (auto &id : stale)
      erase.start(id);
  }
  set("sequence", seq);
  auto text = src.diagnostics.summary();
  if (warning)
    *warning = text;
  return !text.empty();
}
} // namespace agent::accessip
