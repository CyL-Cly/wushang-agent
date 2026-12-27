#include "access_ip.hpp"
#include "search.h"
#include <curl/curl.h>
#include <openssl/evp.h>
#include <sstream>
#include <fstream>
#include <array>
#include <string_view>
#ifdef _WIN32
#include <windows.h>
#endif
namespace agent::accessip {
namespace {
using std::string_view;

constexpr string_view kPrivateLabel = "内网 / 本机";
constexpr string_view kFailedLabel = "未知区域";

struct CnProvince {
  string_view canonical; // offline ip2region province token after "中国 "
  string_view alias1;    // longest alias
  string_view alias2;    // shorter alias
};

// All 34 province-level divisions (23 provinces incl. Taiwan, 5 autonomous regions,
// 4 municipalities, 2 SARs). Must stay identical to dashboard/pkg/geoip/region_normalize.go.
constexpr std::array<CnProvince, 34> kProvinces = {{
    {"北京市", "北京市", "北京"},
    {"天津市", "天津市", "天津"},
    {"河北省", "河北省", "河北"},
    {"山西省", "山西省", "山西"},
    {"内蒙古", "内蒙古自治区", "内蒙古"},
    {"辽宁省", "辽宁省", "辽宁"},
    {"吉林省", "吉林省", "吉林"},
    {"黑龙江省", "黑龙江省", "黑龙江"},
    {"上海市", "上海市", "上海"},
    {"江苏省", "江苏省", "江苏"},
    {"浙江省", "浙江省", "浙江"},
    {"安徽省", "安徽省", "安徽"},
    {"福建省", "福建省", "福建"},
    {"江西省", "江西省", "江西"},
    {"山东省", "山东省", "山东"},
    {"河南省", "河南省", "河南"},
    {"湖北省", "湖北省", "湖北"},
    {"湖南省", "湖南省", "湖南"},
    {"广东省", "广东省", "广东"},
    {"广西", "广西壮族自治区", "广西"},
    {"海南省", "海南省", "海南"},
    {"重庆市", "重庆市", "重庆"},
    {"四川省", "四川省", "四川"},
    {"贵州省", "贵州省", "贵州"},
    {"云南省", "云南省", "云南"},
    {"西藏", "西藏自治区", "西藏"},
    {"陕西省", "陕西省", "陕西"},
    {"甘肃省", "甘肃省", "甘肃"},
    {"青海省", "青海省", "青海"},
    {"宁夏", "宁夏回族自治区", "宁夏"},
    {"新疆", "新疆维吾尔自治区", "新疆"},
    {"台湾省", "台湾省", "台湾"},
    {"香港特别行政区", "香港特别行政区", "香港"},
    {"澳门特别行政区", "澳门特别行政区", "澳门"},
}};

const std::vector<std::pair<string_view, const CnProvince *>> &provinceAliasIndex() {
  static const auto index = []() {
    std::vector<std::pair<string_view, const CnProvince *>> v;
    v.reserve(kProvinces.size() * 2);
    for (const auto &p : kProvinces) {
      v.emplace_back(p.alias1, &p);
      v.emplace_back(p.alias2, &p);
    }
    std::sort(v.begin(), v.end(), [](const auto &a, const auto &b) {
      return a.first.size() > b.first.size();
    });
    return v;
  }();
  return index;
}

size_t regionSpaceLen(string_view s, size_t i) {
  auto b = static_cast<unsigned char>(s[i]);
  if (b < 0x20 || b == 0x7f || b == ' ')
    return 1;
  auto at = [&](size_t off) { return static_cast<unsigned char>(s[i + off]); };
  if (b == 0xc2 && i + 1 < s.size() && (at(1) == 0x85 || at(1) == 0xa0))
    return 2;
  if (i + 2 < s.size()) {
    if (b == 0xe1 && at(1) == 0x9a && at(2) == 0x80)
      return 3;
    if (b == 0xe2 && at(1) == 0x80 && ((at(2) >= 0x80 && at(2) <= 0x8b) || at(2) == 0xa8 || at(2) == 0xa9 || at(2) == 0xaf))
      return 3;
    if (b == 0xe2 && at(1) == 0x81 && at(2) == 0x9f)
      return 3;
    if (b == 0xe3 && at(1) == 0x80 && at(2) == 0x80)
      return 3;
    if (b == 0xef && at(1) == 0xbb && at(2) == 0xbf)
      return 3;
  }
  return 0;
}

string cleanRegionSpace(string_view raw) {
  bool clean = !raw.empty();
  for (size_t i = 0; clean && i < raw.size(); ++i) {
    auto b = static_cast<unsigned char>(raw[i]);
    if (b < 0x20 || b == 0x7f || b == 0x80 || b == 0xa0)
      clean = false;
    else if (b == ' ' && (i == 0 || i == raw.size() - 1 || raw[i - 1] == ' '))
      clean = false;
  }
  if (clean)
    return string(raw);

  string out;
  out.reserve(raw.size());
  size_t i = 0;
  bool pendingSpace = false;
  while (i < raw.size()) {
    size_t sl = regionSpaceLen(raw, i);
    if (sl > 0) {
      if (!out.empty())
        pendingSpace = true;
      i += sl;
      continue;
    }
    if (pendingSpace) {
      out += ' ';
      pendingSpace = false;
    }
    out += raw[i++];
  }
  return out;
}

string asciiLowerCopy(string_view s) {
  string out(s);
  for (auto &c : out) {
    if (c >= 'A' && c <= 'Z')
      c = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

bool matchesAny(string_view s, std::initializer_list<string_view> items) {
  for (auto item : items) {
    if (s == item)
      return true;
  }
  return false;
}

string_view trimChinaLeft(string_view s) {
  for (;;) {
    if (!s.empty() && (s.front() == ' ' || s.front() == '-' || s.front() == '|' || s.front() == '/' || s.front() == '_')) {
      s.remove_prefix(1);
      continue;
    }
    if (s.starts_with("·")) {
      s.remove_prefix(2);
      continue;
    }
    return s;
  }
}

std::vector<string_view> splitRegionTokens(string_view s, bool cnSeparators) {
  std::vector<string_view> tokens;
  size_t i = 0;
  auto isSep = [&](size_t pos, size_t &width) {
    width = regionSpaceLen(s, pos);
    if (width > 0)
      return true;
    if (cnSeparators && (s[pos] == '|' || s[pos] == '/' || s[pos] == '_')) {
      width = 1;
      return true;
    }
    return false;
  };
  while (i < s.size()) {
    size_t w = 0;
    if (isSep(i, w)) {
      i += w;
      continue;
    }
    size_t start = i;
    while (i < s.size() && !isSep(i, w))
      i += 1;
    tokens.push_back(s.substr(start, i - start));
  }
  return tokens;
}

string normalizeChinaPrefixRegion(string_view s) {
  string_view rest = trimChinaLeft(s.substr(6)); // skip UTF-8 "中国"
  if (rest.starts_with("大陆")) {
    string_view after = rest.substr(6);
    if (after.empty() || after.front() == ' ' || after.front() == '-' || after.front() == '|' ||
        after.front() == '/' || after.front() == '_' || after.starts_with("·"))
      rest = trimChinaLeft(after);
  }
  auto tokens = splitRegionTokens(rest, true);
  if (tokens.empty())
    return "中国";
  string out("中国");
  for (auto tok : tokens) {
    out += ' ';
    out.append(tok.data(), tok.size());
  }
  return out;
}

bool isProvinceAliasToken(string_view tok, const CnProvince &p) {
  return tok == p.canonical || tok == p.alias1 || tok == p.alias2;
}

std::pair<string_view, string_view> splitTrailingISPSuffix(string_view tok) {
  for (string_view suffix : {string_view("电信"), string_view("联通"), string_view("移动"), string_view("铁通"),
                             string_view("教育网")}) {
    if (tok.size() > suffix.size() && tok.substr(tok.size() - suffix.size()) == suffix)
      return {tok.substr(0, tok.size() - suffix.size()), suffix};
  }
  return {};
}

string formatBareChinaProvince(string_view rem, const CnProvince &p) {
  std::vector<string_view> out{p.canonical};
  auto appendToken = [&](string_view tok) {
    if (tok.empty())
      return;
    for (auto existing : out) {
      if (existing == tok)
        return;
    }
    out.push_back(tok);
  };

  auto fields = splitRegionTokens(rem, false);
  if (!fields.empty()) {
    size_t start = 0;
    // Non-space first byte: city/district is glued to province, e.g. 广东省阳江市 电信.
    if (rem.front() != ' ') {
      string_view f0 = fields[0];
      start = 1;
      if (!isProvinceAliasToken(f0, p)) {
        auto isp = splitTrailingISPSuffix(f0);
        if (!isp.first.empty() && !isp.second.empty()) {
          appendToken(isp.first);
          appendToken(isp.second);
        } else {
          appendToken(f0);
        }
      }
    }
    for (size_t i = start; i < fields.size(); ++i)
      appendToken(fields[i]);
  }
  string result("中国");
  for (auto tok : out) {
    result += ' ';
    result.append(tok.data(), tok.size());
  }
  return result;
}

string normalizeRegion(string_view raw) {
  string s = cleanRegionSpace(raw);
  string lower = asciiLowerCopy(s);
  string_view ls(lower);

  if (matchesAny(ls, {"", "0", "-", "--", "---", "na", "n/a", "null", "nil", "none", "unknown", "unknown ip",
                      "unknown location", "unknown ip address", "invalid", "invalid ip", "failed", "failure", "error",
                      "lookup failed", "query failed", "reserved", "保留", "保留地址", "未知", "未知区域", "未知地区",
                      "未知地址", "未知归属地", "未知地点", "ip有误或查询失败", "查询失败", "ip查询失败", "归属地查询失败",
                      "查询失败或无数据", "ip有误", "无效ip", "无效的ip", "地址查询失败"}) ||
      ls.find("查询失败") != string_view::npos || ls.find("ip有误") != string_view::npos ||
      ls.starts_with("unknown") || ls.starts_with("query failed") || ls.starts_with("lookup failed"))
    return string(kFailedLabel);

  if (matchesAny(ls, {"loopback", "localhost", "local", "private", "private ip", "private address", "private network",
                      "lan", "lan ip", "intranet", "internal"}) ||
      string_view(s).starts_with("内网") ||
      matchesAny(s, {"内网 / 本机", "内网/本机", "内网 - 本机", "内网-本机", "内网 本机", "本机", "本机地址", "本机 IP",
                     "本机IP", "本地", "本地地址", "本地回环", "回环", "回环地址", "局域网", "局域网地址", "本地局域网",
                     "私有地址", "私有IP"}))
    return string(kPrivateLabel);

  string_view sv(s);
  if (sv.starts_with("中国"))
    return normalizeChinaPrefixRegion(sv);
  if (sv.empty() || static_cast<unsigned char>(sv.front()) < 0x80)
    return s;
  for (const auto &entry : provinceAliasIndex()) {
    if (sv.starts_with(entry.first))
      return formatBareChinaProvince(sv.substr(entry.first.size()), *entry.second);
  }
  return s;
}
} // namespace

string decodeRegion(sqlite3 *db, const string &data) {
  Query q(db, "SELECT CASE WHEN json_valid(?) THEN CASE WHEN json_extract(?,'$.code') IN (1,'1') AND "
              "json_type(?,'$.ip_add')='text' THEN trim(json_extract(?,'$.ip_add')) END END");
  q.start(data, data, data, data);
  string raw = q.str();
  if (raw.empty() || raw.size() > 512)
    return "";
  return normalizeRegion(raw);
}
string prettyRegion(const string &raw) {
  std::istringstream in(raw);
  string s, result;
  std::set<string> used;
  for (int i = 0; i < 4 && std::getline(in, s, '|'); ++i) {
    if (!s.empty() && s != "0" && s != "-" && used.insert(s).second) {
      if (!result.empty())
        result += " ";
      result += s;
    }
  }
  return result.empty() ? result : normalizeRegion(result);
}
namespace {
struct Sink {
  std::ostream &out;
  size_t left;
  const Cancel &cancel;
};
size_t receive(char *p, size_t a, size_t b, void *ctx) {
  auto &s = *static_cast<Sink *>(ctx);
  if (a * b > s.left || !s.out.write(p, a * b))
    return 0;
  s.left -= a * b;
  return a * b;
}
int progress(void *ctx, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
  return static_cast<Sink *>(ctx)->cancel() ? 1 : 0;
}
bool fetch(const string &url, Sink sink, int seconds) {
  std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> h(curl_easy_init(), curl_easy_cleanup);
  auto c = h.get();
  if (!c)
    return false;
  curl_easy_setopt(c, CURLOPT_URL, url.c_str());
  curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
  curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(c, CURLOPT_TIMEOUT, long(seconds));
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 10L);
  curl_easy_setopt(c, CURLOPT_SSL_OPTIONS, long(CURLSSLOPT_NATIVE_CA));
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, receive);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &sink);
  curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, progress);
  curl_easy_setopt(c, CURLOPT_XFERINFODATA, &sink);
  curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L);
  long code = 0;
  return curl_easy_perform(c) == CURLE_OK &&
         curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code) == CURLE_OK && code == 200;
}
struct Database {
  int version;
  size_t bytes;
  string hash;
  bool valid(const fs::path &path) const {
    std::error_code ec;
    if (fs::is_symlink(path, ec) || fs::file_size(path, ec) != bytes)
      return false;
    std::ifstream f(path, std::ios::binary);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || !EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr))
      return false;
    std::array<char, 32768> buf;
    while (f) {
      f.read(buf.data(), buf.size());
      if (!EVP_DigestUpdate(ctx.get(), buf.data(), f.gcount()))
        return false;
    }
    unsigned char digest[32];
    if (!f.eof() || !EVP_DigestFinal_ex(ctx.get(), digest, nullptr))
      return false;
    string hex;
    for (auto b : digest) {
      hex += "0123456789abcdef"[b >> 4];
      hex += "0123456789abcdef"[b & 15];
    }
    if (hex != hash)
      return false;
    auto probe = std::make_unique<xdb::search_t>(utf8(path), version, xdb::policy_vector);
    return !probe->search(string(version == 4 ? "8.8.8.8" : "2001:4860:4860::8888")).empty();
  }
  fs::path prepare(const fs::path &dir, bool china, const Cancel &cancel, const Progress &notify,
                   const Download &download) const {
    string name = "ip2region_v" + std::to_string(version) + ".xdb";
    auto path = dir / name;
    if (valid(path))
      return path;
    if (download.space(dir) < bytes + 1048576)
      throw std::runtime_error("空间不足");
    notify("正在下载 IPv" + std::to_string(version));
    auto tmp = dir / (name + ".part");
    string direct = "https://raw.githubusercontent.com/lionsoul2014/ip2region/v3.18.0/data/" + name;
    for (bool mirror : {china, !china}) {
      if (cancel())
        break;
      if (fs::is_symlink(tmp))
        throw std::runtime_error("invalid file");
      std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
      auto url = mirror ? "https://gh-proxy.com/" + direct : direct;
      bool ok = out && (download.get ? download.get(url, out) : fetch(url, {out, bytes, cancel}, 180));
      out.close();
      if (ok && out && valid(tmp)) {
#ifdef _WIN32
        if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
          throw std::runtime_error("replace failed");
#else
        fs::rename(tmp, path);
#endif
        return path;
      }
      fs::remove(tmp);
    }
    throw std::runtime_error("下载或校验失败");
  }
};
} // namespace
void resolve(Store &store, const fs::path &dir, bool offline, bool china, const Cancel &cancel,
             const Progress &notify, const Download &download) {
  auto db = store.db;
  Query update(db, "UPDATE access_ips SET region=?,seq=? WHERE ip=?");
  Number seq = store.number("sequence");
  string failed;
  Query used(db, "SELECT count(*) FROM attempts");
  used.start();
  auto available = 1000 - used.num();
  used.next();
  auto earliest = store.number("last_request");
  Clock::time_point next{};
  for (auto spec :
       {Database{4, 11122036, "8e31bbdccb5bf21028af10592d4312ec975da0bffa108c0c5d862a12190f9ad3"},
        Database{6, 37277813, "939f6b46bd2b8bec3cf7c5ceb8ba782266ae9b1f35b5ba7916700dec0b7506ed"}}) {
    if (cancel())
      break;
    Query pending(
        db,
        "SELECT ip FROM access_ips WHERE region='' AND (instr(ip,':')>0)=? AND ip>? ORDER BY ip LIMIT 256");
    string last;
    std::unique_ptr<xdb::search_t> searcher;
    while (!cancel() && pending.start(spec.version == 6, last)) {
      std::vector<string> ips;
      do {
        ips.push_back(pending.str());
      } while (pending.next());
      last = ips.back();
      if (offline && !searcher) {
        try {
          auto file = spec.prepare(dir, china, cancel, notify, download);
          searcher = std::make_unique<xdb::search_t>(utf8(file), spec.version, xdb::policy_vector);
        } catch (const std::exception &error) {
          failed = string("IPv") + std::to_string(spec.version) + " 离线库" +
                   (string(error.what()) == "空间不足" ? "空间不足" : "下载或校验失败");
          break;
        }
      }
      if (offline)
        store.exec("BEGIN");
      for (auto &ip : ips) {
        if (cancel())
          break;
        string region;
        if (offline)
          region = prettyRegion(searcher->search(ip));
        else {
          if (available-- <= 0) {
            notify("本小时在线额度已用完");
            return;
          }
          auto millis = []() {
            return std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                .count();
          };
          while ((Clock::now() < next || (millis() < earliest + 1000 && millis() >= earliest)) && !cancel())
            std::this_thread::sleep_for(50ms);
          if (cancel())
            break;
          store.exec("BEGIN");
          Query(db, "INSERT INTO attempts VALUES(strftime('%s','now'))").start();
          store.set("last_request", millis());
          store.exec("COMMIT");
          next = Clock::now() + 1s;
          std::ostringstream out;
          if (fetch("https://v.api.aa1.cn/api/ipcha-baidu/?ip=" + ip, {out, 65536, cancel}, 10))
            region = decodeRegion(db, out.str());
        }
        if (region.empty())
          continue;
        if (!offline)
          store.exec("BEGIN");
        update.start(region, ++seq, ip);
        if (!offline) {
          store.set("sequence", seq);
          store.exec("COMMIT");
        }
      }
      if (offline) {
        store.set("sequence", seq);
        store.exec("COMMIT");
      }
    }
  }
  if (!cancel())
    notify(!offline ? "未使用" : !failed.empty() ? failed : "就绪");
}
} // namespace agent::accessip
