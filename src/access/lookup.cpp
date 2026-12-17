#include "access_ip.hpp"
#include "search.h"
#include <curl/curl.h>
#include <openssl/evp.h>
#include <sstream>
#include <fstream>
#include <array>
#ifdef _WIN32
#include <windows.h>
#endif
namespace agent::accessip {
string decodeRegion(sqlite3 *db, const string &data) {
  Query q(db, "SELECT CASE WHEN json_valid(?) THEN CASE WHEN json_extract(?,'$.code') IN (1,'1') AND "
              "json_type(?,'$.ip_add')='text' THEN trim(json_extract(?,'$.ip_add')) END END");
  q.start(data, data, data, data);
  return q.str().size() <= 512 ? q.str() : "";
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
  return result;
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
