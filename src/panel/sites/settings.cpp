#include "sites/settings.hpp"
#include <cctype>
#include <set>

namespace panel::sites {

namespace {

void checkBool(const Json &v, const char *name) {
  check(v.isBool() || (v.isNumber() && (v.asInt() == 0 || v.asInt() == 1)), std::string(name) + "必须是布尔值");
}

void checkIntRange(const Json &v, int lo, int hi, const char *name) {
  check(v.isNumber() && v.asInt() >= lo && v.asInt() <= hi,
        std::string(name) + "取值范围 " + std::to_string(lo) + "-" + std::to_string(hi));
}

// Rejects characters that would break out of a generated nginx directive.
void checkSafe(const std::string &s, const char *name, size_t maxLen) {
  check(!s.empty() && s.size() <= maxLen, std::string(name) + "长度无效");
  for (unsigned char c : s)
    if (c < 0x20 || c == 0x7f || c == ';' || c == '{' || c == '}' || c == '"' || c == '\\' || c == ' ')
      fail(std::string(name) + "包含非法字符");
}

void checkPath(const std::string &s, const char *name) {
  if (s.size() > 512) fail(std::string(name) + "过长");
  for (unsigned char c : s)
    if (c < 0x20 || c == 0x7f || c == ';' || c == '{' || c == '}' || c == '"' || c == '\\' || c == ' ' || c == '\t') fail(std::string(name) + "包含非法字符");
  check(!s.empty() && s[0] == '/', std::string(name) + "必须以 / 开头");
  check(s.find("..") == std::string::npos, std::string(name) + "不能包含 ..");
}

void checkUrlOrPath(const std::string &s, const char *name) {
  if (util::startsWith(s, "http://") || util::startsWith(s, "https://")) {
    check(s.size() <= 1024, std::string(name) + "过长");
    for (unsigned char c : s)
      if (c <= 0x20 || c == 0x7f || c == ';' || c == '{' || c == '}' || c == '"' || c == '\\') fail(std::string(name) + "包含非法字符");
    check(s.find("://") + 3 < s.size(), std::string(name) + "格式无效");
    return;
  }
  checkPath(s, name);
}

Json normalizeStringList(const Json &v, const char *name, size_t maxItems, bool lower) {
  check(v.isArray(), std::string(name) + "必须是数组");
  check(v.size() <= maxItems, std::string(name) + "数量过多");
  Json arr = Json::array();
  for (auto &x : v.arr()) {
    std::string item = util::trim(x.str());
    if (item.empty()) continue;
    checkSafe(item, name, 128);
    for (unsigned char c : item)
      if (!(isalnum(c) || c == '.' || c == '_' || c == '-' || c == ':' || c == '*' || c == '/')) fail(std::string(name) + "包含非法字符");
    if (lower) item = util::lower(item);
    arr.push(item);
  }
  return arr;
}

Json normalizePathList(const Json &v, const char *name) {
  check(v.isArray(), std::string(name) + "必须是数组");
  check(v.size() <= 100, std::string(name) + "数量过多");
  Json arr = Json::array();
  for (auto &x : v.arr()) {
    std::string p = util::trim(x.str());
    if (p.empty()) continue;
    checkPath(p, name);
    arr.push(p);
  }
  return arr;
}

Json normalizeKvList(const Json &v, const char *name, bool header) {
  check(v.isArray(), std::string(name) + "必须是数组");
  check(v.size() <= 100, std::string(name) + "数量过多");
  Json arr = Json::array();
  for (auto &item : v.arr()) {
    std::string k = util::trim(item.at("k").str()), val = util::trim(item.at("v").str());
    if (k.empty() && val.empty()) continue;
    check(!k.empty() && k.size() <= 64, std::string(name) + "名称无效");
    for (unsigned char c : k)
      if (!(isalnum(c) || c == '-' || c == '_' || c == '$')) fail(std::string(name) + "名称包含非法字符");
    check(val.size() <= 1024, std::string(name) + "值过长");
    for (unsigned char c : val)
      if (c < 0x20 || c == 0x7f || c == ';' || c == '{' || c == '}' || (!header && c == ' ')) fail(std::string(name) + "值包含非法字符");
    Json o = Json::object();
    o["k"] = k;
    o["v"] = val;
    arr.push(o);
  }
  return arr;
}

bool validExpires(const std::string &s) {
  if (s == "max") return true;
  if (s.empty() || s.size() > 8) return false;
  size_t digits = 0;
  while (digits < s.size() && isdigit((unsigned char)s[digits])) ++digits;
  if (digits == 0 || digits > 6) return false;
  if (digits == s.size()) return true; // plain seconds
  if (s.size() != digits + 1) return false;
  char u = s[digits];
  return u == 's' || u == 'm' || u == 'h' || u == 'd' || u == 'w';
}

bool validSpeed(const std::string &s) {
  if (s.empty() || s.size() > 10) return false;
  size_t digits = 0;
  while (digits < s.size() && isdigit((unsigned char)s[digits])) ++digits;
  if (digits == 0 || digits == s.size()) return false;
  std::string unit = util::lower(s.substr(digits));
  return unit == "k" || unit == "m" || unit == "g";
}

void checkRealm(const std::string &realm) {
  check(realm.size() <= 64, "Basic Auth 提示信息过长");
  for (unsigned char c : realm)
    if (c < 0x20 || c == 0x7f || c == '"' || c == '\'' || c == ';' || c == '{' || c == '}' || c == '\\' || c == '$')
      fail("Basic Auth 提示信息包含非法字符");
}

Json normalizeBasicAuthUsers(const Json &v) {
  check(v.isArray(), "Basic Auth 用户必须是数组");
  check(v.size() <= 50, "Basic Auth 用户数量过多");
  Json arr = Json::array();
  std::set<std::string> seen;
  for (auto &item : v.arr()) {
    check(item.isObject(), "Basic Auth 用户必须是对象");
    std::string user = util::trim(item.at("user").str());
    check(!user.empty() && user.size() <= 64, "Basic Auth 用户名无效");
    for (unsigned char c : user)
      if (!(isalnum(c) || c == '.' || c == '_' || c == '-' || c == '@')) fail("Basic Auth 用户名包含非法字符");
    check(seen.insert(user).second, "Basic Auth 用户名重复：" + user);
    // A plaintext password is hashed immediately and never stored; an existing
    // hash is accepted as is so htpasswd files can be imported.
    std::string hash;
    if (item.contains("password") && !item.at("password").isNull()) {
      std::string pw = item.at("password").str();
      check(!pw.empty() && pw.size() <= 128, "Basic Auth 密码长度无效");
      hash = hashBasicAuthPassword(pw);
    } else if (item.contains("hash")) {
      hash = util::trim(item.at("hash").str());
      check(validHtpasswdHash(hash), "Basic Auth 密码哈希格式无效");
    } else {
      fail("Basic Auth 用户 " + user + " 缺少密码");
    }
    Json o = Json::object();
    o["user"] = user;
    o["hash"] = hash;
    arr.push(o);
  }
  return arr;
}

// Keeps the stored hash of users that are sent back without a secret (the API
// never returns hashes, so a read-modify-write round trip must not wipe them).
Json mergeBasicAuth(const Json &base, const Json &patch) {
  // Start from the stored object so a patch that only touches e.g. `users`
  // keeps enabled/realm, and a patch that only toggles `enabled` keeps users.
  Json out = base.isObject() ? base : Json::object();
  if (patch.isObject()) {
    for (const auto &[k, v] : patch.obj()) {
      if (k == "users") continue;
      out[k] = v;
    }
  }
  const Json &baseUsers = base.isObject() ? base.at("users") : Json();
  if (!patch.contains("users")) {
    if (baseUsers.isArray()) out["users"] = baseUsers;
    return out;
  }
  const Json &incoming = patch.at("users");
  check(incoming.isArray(), "Basic Auth 用户必须是数组");
  Json arr = Json::array();
  for (auto &item : incoming.arr()) {
    Json o = item;
    bool hasSecret = (item.contains("password") && !item.at("password").isNull()) || item.contains("hash");
    if (!hasSecret) {
      std::string user = util::trim(item.at("user").str());
      std::string hash;
      if (baseUsers.isArray())
        for (auto &u : baseUsers.arr())
          if (u.at("user").str() == user) hash = u.at("hash").str();
      // No stored credential to keep: the password itself is required.
      if (hash.empty())
        fail(baseUsers.isArray() && baseUsers.size() > 0
                 ? "Basic Auth 用户 " + user + " 不存在，请填写密码"
                 : "Basic Auth 用户 " + user + " 缺少密码");
      o["hash"] = hash;
    }
    arr.push(o);
  }
  out["users"] = arr;
  return out;
}

} // namespace

std::string hashBasicAuthPassword(const std::string &password) {
  return "{SHA}" + util::base64(util::sha1Raw(password));
}

bool validHtpasswdHash(const std::string &hash) {
  if (hash.empty() || hash.size() > 128) return false;
  if (util::startsWith(hash, "{SHA}")) {
    std::string b = hash.substr(5);
    if (b.size() < 20 || b.size() > 64) return false;
    for (unsigned char c : b)
      if (!(isalnum(c) || c == '+' || c == '/' || c == '=')) return false;
    return true;
  }
  // Every other form is a bare crypt / Apache style hash: ':' separates user
  // and hash in the htpasswd file, quotes and braces would break out of the
  // generated nginx directive.
  for (unsigned char c : hash)
    if (c <= 0x20 || c == 0x7f || c == ':' || c == '"' || c == '\'' || c == ';' || c == '{' || c == '}' || c == '\\')
      return false;
  if (hash[0] == '$') { // $apr1$ / $1$ / $2y$ / $5$ / $6$
    for (unsigned char c : hash)
      if (!(isalnum(c) || c == '.' || c == '/' || c == '$')) return false;
    return hash.size() >= 12;
  }
  if (hash.size() != 13) return false; // classic crypt(3)
  for (unsigned char c : hash)
    if (!(isalnum(c) || c == '.' || c == '/')) return false;
  return true;
}

Json defaultSettings() {
  Json s = Json::object();
  s["index_files"] = Json::array({"index.html", "index.htm"});
  s["run_dir"] = "";
  s["dir_listing"] = false;
  s["deny_paths"] = Json::array();
  s["error_pages"] = Json::array();

  Json cache = Json::object();
  cache["enabled"] = false;
  cache["expires"] = "7d";
  s["static_cache"] = cache;

  Json gzip = Json::object();
  gzip["enabled"] = false;
  gzip["level"] = 5;
  gzip["min_length"] = 1024;
  s["gzip"] = gzip;

  Json brotli = Json::object();
  brotli["enabled"] = false;
  brotli["level"] = 5;
  s["brotli"] = brotli;

  s["redirects"] = Json::array();
  s["pseudo_static"] = Json::array();

  Json hotlink = Json::object();
  hotlink["enabled"] = false;
  hotlink["extensions"] = Json::array({"jpg", "jpeg", "png", "gif", "webp", "bmp", "ico"});
  hotlink["allow"] = Json::array();
  hotlink["allow_empty"] = true;
  s["hotlink"] = hotlink;

  Json ip = Json::object();
  ip["allow"] = Json::array();
  ip["deny"] = Json::array();
  s["ip_rules"] = ip;

  Json rate = Json::object();
  rate["enabled"] = false;
  rate["rate"] = 10;
  rate["burst"] = 20;
  s["rate_limit"] = rate;

  Json bw = Json::object();
  bw["enabled"] = false;
  bw["speed"] = "1m";
  s["bandwidth_limit"] = bw;

  s["response_headers"] = Json::array();
  s["http2"] = true;
  Json http3 = Json::object();
  http3["enabled"] = false;
  http3["port"] = 443;
  s["http3"] = http3;

  // Basic Auth: only htpasswd hashes are ever stored (see hashBasicAuthPassword).
  Json auth = Json::object();
  auth["enabled"] = false;
  auth["realm"] = "Restricted";
  auth["users"] = Json::array();
  s["basic_auth"] = auth;

  s["access_log"] = true;
  s["error_log"] = true;
  s["expire_action"] = "stop";
  return s;
}

Json normalizeSettings(const Json &in, bool strict) {
  Json out = defaultSettings();
  if (in.isNull()) return out;
  check(in.isObject(), "站点设置必须是对象");
  for (const auto &[k, v] : in.obj()) {
    if (k == "index_files") {
      check(v.isArray(), "默认首页必须是数组");
      check(v.size() <= 32 && v.size() > 0, "默认首页数量无效");
      Json arr = Json::array();
      for (auto &x : v.arr()) {
        std::string f = util::trim(x.str());
        check(!f.empty() && f.size() <= 128, "默认首页文件名无效");
        for (unsigned char c : f)
          if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) fail("默认首页文件名无效：" + f);
        arr.push(f);
      }
      out["index_files"] = arr;
    } else if (k == "run_dir") {
      check(v.isString() || v.isNull(), "运行目录必须是字符串");
      std::string d = util::trim(v.str());
      while (!d.empty() && d.front() == '/') d.erase(d.begin());
      while (!d.empty() && d.back() == '/') d.pop_back();
      if (!d.empty()) {
        check(d.find("..") == std::string::npos, "运行目录不能包含 ..");
        for (unsigned char c : d)
          if (!(isalnum(c) || c == '.' || c == '_' || c == '-' || c == '/')) fail("运行目录包含非法字符");
      }
      out["run_dir"] = d;
    } else if (k == "dir_listing") {
      checkBool(v, "目录浏览开关");
      out["dir_listing"] = v.asBool();
    } else if (k == "deny_paths") {
      out["deny_paths"] = normalizePathList(v, "禁止访问路径");
    } else if (k == "error_pages") {
      check(v.isArray(), "自定义错误页必须是数组");
      check(v.size() <= 50, "自定义错误页数量过多");
      Json arr = Json::array();
      for (auto &item : v.arr()) {
        int code = int(item.at("code").asInt(0));
        check(code >= 400 && code <= 599, "错误页状态码范围 400-599");
        std::string path = util::trim(item.at("path").str());
        checkPath(path, "错误页路径");
        Json o = Json::object();
        o["code"] = std::to_string(code);
        o["path"] = path;
        arr.push(o);
      }
      out["error_pages"] = arr;
    } else if (k == "static_cache") {
      check(v.isObject(), "静态缓存必须是对象");
      Json c = out["static_cache"];
      if (v.contains("enabled")) {
        checkBool(v.at("enabled"), "静态缓存开关");
        c["enabled"] = v.at("enabled").asBool();
      }
      if (v.contains("expires")) {
        std::string e = util::trim(v.at("expires").str());
        check(validExpires(e), "静态缓存过期时间格式无效（如 7d / 12h / max）");
        c["expires"] = e;
      }
      out["static_cache"] = c;
    } else if (k == "gzip") {
      check(v.isObject(), "Gzip 设置必须是对象");
      Json g = out["gzip"];
      if (v.contains("enabled")) {
        checkBool(v.at("enabled"), "Gzip 开关");
        g["enabled"] = v.at("enabled").asBool();
      }
      if (v.contains("level")) {
        checkIntRange(v.at("level"), 1, 9, "Gzip 压缩级别");
        g["level"] = v.at("level").asInt();
      }
      if (v.contains("min_length")) {
        checkIntRange(v.at("min_length"), 0, 10 * 1024 * 1024, "Gzip 最小长度");
        g["min_length"] = v.at("min_length").asInt();
      }
      out["gzip"] = g;
    } else if (k == "brotli") {
      check(v.isObject(), "Brotli 设置必须是对象");
      Json b = out["brotli"];
      if (v.contains("enabled")) {
        checkBool(v.at("enabled"), "Brotli 开关");
        b["enabled"] = v.at("enabled").asBool();
      }
      if (v.contains("level")) {
        checkIntRange(v.at("level"), 1, 11, "Brotli 压缩级别");
        b["level"] = v.at("level").asInt();
      }
      out["brotli"] = b;
    } else if (k == "redirects") {
      check(v.isArray(), "重定向规则必须是数组");
      check(v.size() <= 100, "重定向规则数量过多");
      Json arr = Json::array();
      for (auto &item : v.arr()) {
        std::string from = util::trim(item.at("from").str());
        std::string to = util::trim(item.at("to").str());
        if (from.empty() && to.empty()) continue;
        checkPath(from, "重定向源路径");
        checkUrlOrPath(to, "重定向目标");
        int code = int(item.at("code").asInt(301));
        check(code == 301 || code == 302 || code == 307 || code == 308, "重定向状态码只能是 301/302/307/308");
        Json o = Json::object();
        o["from"] = from;
        o["to"] = to;
        o["code"] = code;
        arr.push(o);
      }
      out["redirects"] = arr;
    } else if (k == "pseudo_static") {
      check(v.isArray(), "伪静态规则必须是数组");
      check(v.size() <= 100, "伪静态规则数量过多");
      Json arr = Json::array();
      for (auto &item : v.arr()) {
        std::string pat = util::trim(item.at("pattern").str());
        std::string rep = util::trim(item.at("replacement").str());
        if (pat.empty() && rep.empty()) continue;
        checkSafe(pat, "伪静态匹配模式", 512);
        checkSafe(rep, "伪静态替换目标", 512);
        Json o = Json::object();
        o["pattern"] = pat;
        o["replacement"] = rep;
        arr.push(o);
      }
      out["pseudo_static"] = arr;
    } else if (k == "hotlink") {
      check(v.isObject(), "防盗链设置必须是对象");
      Json h = out["hotlink"];
      if (v.contains("enabled")) {
        checkBool(v.at("enabled"), "防盗链开关");
        h["enabled"] = v.at("enabled").asBool();
      }
      if (v.contains("extensions")) h["extensions"] = normalizeStringList(v.at("extensions"), "防盗链扩展名", 32, true);
      if (v.contains("allow")) h["allow"] = normalizeStringList(v.at("allow"), "防盗链白名单", 100, true);
      if (v.contains("allow_empty")) {
        checkBool(v.at("allow_empty"), "允许空来源");
        h["allow_empty"] = v.at("allow_empty").asBool();
      }
      out["hotlink"] = h;
    } else if (k == "ip_rules") {
      check(v.isObject(), "IP 规则必须是对象");
      Json ip = out["ip_rules"];
      if (v.contains("allow")) ip["allow"] = normalizeStringList(v.at("allow"), "IP 白名单", 200, false);
      if (v.contains("deny")) ip["deny"] = normalizeStringList(v.at("deny"), "IP 黑名单", 200, false);
      out["ip_rules"] = ip;
    } else if (k == "rate_limit") {
      check(v.isObject(), "访问频率限制必须是对象");
      Json r = out["rate_limit"];
      if (v.contains("enabled")) {
        checkBool(v.at("enabled"), "频率限制开关");
        r["enabled"] = v.at("enabled").asBool();
      }
      if (v.contains("rate")) {
        checkIntRange(v.at("rate"), 1, 100000, "频率限制速率");
        r["rate"] = v.at("rate").asInt();
      }
      if (v.contains("burst")) {
        checkIntRange(v.at("burst"), 0, 1000000, "频率限制突发值");
        r["burst"] = v.at("burst").asInt();
      }
      out["rate_limit"] = r;
    } else if (k == "bandwidth_limit") {
      check(v.isObject(), "带宽限制必须是对象");
      Json b = out["bandwidth_limit"];
      if (v.contains("enabled")) {
        checkBool(v.at("enabled"), "带宽限制开关");
        b["enabled"] = v.at("enabled").asBool();
      }
      if (v.contains("speed")) {
        std::string sp = util::trim(v.at("speed").str());
        check(validSpeed(sp), "带宽速度格式无效（如 500k / 1m）");
        b["speed"] = sp;
      }
      out["bandwidth_limit"] = b;
    } else if (k == "response_headers") {
      out["response_headers"] = normalizeKvList(v, "响应头", true);
    } else if (k == "http2") {
      checkBool(v, "HTTP/2 开关");
      out["http2"] = v.asBool();
    } else if (k == "http3") {
      check(v.isObject(), "HTTP/3 设置必须是对象");
      Json h = out["http3"];
      if (v.contains("enabled")) {
        checkBool(v.at("enabled"), "HTTP/3 开关");
        h["enabled"] = v.at("enabled").asBool();
      }
      if (v.contains("port")) {
        checkIntRange(v.at("port"), 1, 65535, "HTTP/3 端口");
        h["port"] = v.at("port").asInt();
      }
      out["http3"] = h;
    } else if (k == "basic_auth") {
      check(v.isObject(), "Basic Auth 设置必须是对象");
      Json b = out["basic_auth"];
      if (v.contains("enabled")) {
        checkBool(v.at("enabled"), "Basic Auth 开关");
        b["enabled"] = v.at("enabled").asBool();
      }
      if (v.contains("realm")) {
        check(v.at("realm").isString() || v.at("realm").isNull(), "Basic Auth 提示信息必须是字符串");
        std::string realm = util::trim(v.at("realm").str());
        checkRealm(realm);
        b["realm"] = realm;
      }
      if (v.contains("users")) b["users"] = normalizeBasicAuthUsers(v.at("users"));
      out["basic_auth"] = b;
    } else if (k == "access_log") {
      checkBool(v, "访问日志开关");
      out["access_log"] = v.asBool();
    } else if (k == "error_log") {
      checkBool(v, "错误日志开关");
      out["error_log"] = v.asBool();
    } else if (k == "expire_action") {
      std::string a = v.str();
      check(a == "stop" || a == "none", "到期处理方式只能是 stop 或 none");
      out["expire_action"] = a;
    } else if (strict) {
      fail("未知的站点设置项：" + k);
    }
  }
  return out;
}

Json mergeSettings(const Json &base, const Json &patch) {
  check(patch.isObject(), "站点设置必须是对象");
  Json merged = base.isObject() ? base : defaultSettings();
  // Nested option objects are merged key by key: patching only `gzip.level`
  // must not silently reset `gzip.enabled` to its default.
  static const std::set<std::string> nested = {"static_cache", "gzip",    "brotli",  "hotlink",
                                              "ip_rules",     "rate_limit", "bandwidth_limit", "http3"};
  for (const auto &[k, v] : patch.obj()) {
    if (k == "basic_auth" && v.isObject())
      merged[k] = mergeBasicAuth(merged.at("basic_auth"), v);
    else if (nested.count(k) && v.isObject() && merged.at(k).isObject()) {
      Json m = merged.at(k);
      for (const auto &[nk, nv] : v.obj()) m[nk] = nv;
      merged[k] = m;
    } else
      merged[k] = v;
  }
  return normalizeSettings(merged, true);
}

Json publicSettings(const Json &settings) {
  Json out = settings;
  if (!out.isObject() || !out.contains("basic_auth")) return out;
  Json b = out.at("basic_auth");
  if (!b.isObject()) return out;
  Json users = Json::array();
  for (auto &u : b.at("users").arr()) {
    Json o = Json::object();
    o["user"] = u.at("user");
    o["set"] = !u.at("hash").str().empty();
    users.push(o);
  }
  b["users"] = users;
  out["basic_auth"] = b;
  return out;
}

} // namespace panel::sites