// DNS provider accounts, domain listing and wildcard + apex certificate automation (acme.sh DNS-01).
#include "api.hpp"
#include "core/audit.hpp"
#include "core/crypto.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <curl/curl.h>
#include <filesystem>
#include <map>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace panel {
namespace {

// ------------------------- crypto / encoding helpers -------------------------

std::string hmacRaw(const EVP_MD *md, const std::string &key, const std::string &data) {
  unsigned int len = 0;
  unsigned char out[EVP_MAX_MD_SIZE];
  HMAC(md, key.data(), int(key.size()), reinterpret_cast<const unsigned char *>(data.data()), data.size(), out, &len);
  return std::string(reinterpret_cast<char *>(out), len);
}

std::string hexOf(const std::string &s) {
  static const char *d = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() * 2);
  for (unsigned char c : s) {
    out.push_back(d[c >> 4]);
    out.push_back(d[c & 15]);
  }
  return out;
}

std::string utcStamp(const char *fmt) {
  time_t t = time(nullptr);
  struct tm tmv {};
  gmtime_r(&t, &tmv);
  char buf[64];
  strftime(buf, sizeof buf, fmt, &tmv);
  return buf;
}

// RFC3986 percent encoding (Aliyun signature style).
std::string pctEncode(const std::string &s) {
  std::string out;
  char buf[8];
  for (unsigned char c : s) {
    if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
      out.push_back(char(c));
    } else {
      snprintf(buf, sizeof buf, "%%%02X", c);
      out += buf;
    }
  }
  return out;
}

// ------------------------- http -------------------------

struct HttpResult {
  long code = 0;
  std::string body, error;
};

size_t curlSink(char *p, size_t s, size_t n, void *u) {
  auto *o = static_cast<std::string *>(u);
  o->append(p, s * n);
  return s * n;
}

HttpResult httpCall(const std::string &url, const std::vector<std::string> &headers, const std::string &post = "") {
  HttpResult r;
  CURL *c = curl_easy_init();
  if (!c) {
    r.error = "curl 初始化失败";
    return r;
  }
  struct curl_slist *hl = nullptr;
  for (auto &h : headers) hl = curl_slist_append(hl, h.c_str());
  curl_easy_setopt(c, CURLOPT_URL, url.c_str());
  if (hl) curl_easy_setopt(c, CURLOPT_HTTPHEADER, hl);
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, curlSink);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &r.body);
  curl_easy_setopt(c, CURLOPT_TIMEOUT, 30L);
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 15L);
  curl_easy_setopt(c, CURLOPT_USERAGENT, "wushang-panel/1.0");
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
  if (!post.empty()) curl_easy_setopt(c, CURLOPT_POSTFIELDS, post.c_str());
  CURLcode rc = curl_easy_perform(c);
  if (rc != CURLE_OK) r.error = curl_easy_strerror(rc);
  curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &r.code);
  if (hl) curl_slist_free_all(hl);
  curl_easy_cleanup(c);
  return r;
}

// ------------------------- provider catalog -------------------------

struct Field {
  std::string key, label, hint;
  bool secret = false;
  bool required = true;
};

struct Provider {
  std::string type, name, plugin;
  bool canList = false;
  std::vector<Field> fields;
};

const std::vector<Provider> &providers() {
  static const std::vector<Provider> v = {
      {"cloudflare", "Cloudflare", "dns_cf", true,
       {{"api_token", "API Token", "推荐：具备 Zone:DNS:Edit 权限的 API Token", true, false},
        {"email", "邮箱（Global API Key 方式）", "使用 API Token 时可留空", false, false},
        {"api_key", "Global API Key", "使用 API Token 时可留空", true, false}}},
      {"dnspod", "DNSPod（腾讯云）", "dns_dp", true,
       {{"login_token_id", "ID", "DNSPod 控制台「用户中心 - 安全设置 - API 令牌」中的 ID", false, true},
        {"login_token", "Token", "与 ID 配对的 Token", true, true}}},
      {"aliyun", "阿里云 DNS", "dns_ali", true,
       {{"access_key_id", "AccessKey ID", "需具备 AliyunDNSFullAccess 权限", false, true},
        {"access_key_secret", "AccessKey Secret", "", true, true}}},
      {"tencentcloud", "腾讯云 DNS（DNSPod API 3.0）", "dns_tencent", false,
       {{"secret_id", "SecretId", "腾讯云访问密钥", false, true},
        {"secret_key", "SecretKey", "", true, true}}},
      {"godaddy", "GoDaddy", "dns_gd", true,
       {{"api_key", "API Key", "GoDaddy 开发者中心创建的 Key", false, true},
        {"api_secret", "API Secret", "", true, true}}},
      {"huaweicloud", "华为云 DNS", "dns_huaweicloud", false,
       {{"username", "用户名", "华为云账号用户名", false, true},
        {"password", "密码", "", true, true},
        {"domain_name", "账号名（Domain Name）", "华为云账号名", false, true},
        {"region", "区域", "如 cn-north-4", false, true}}},
      {"generic", "其他 acme.sh DNS 插件", "", false,
       {{"plugin", "插件名", "如 dns_linode、dns_aws、dns_azure、dns_gcloud、dns_ovh 等", false, true},
        {"env", "环境变量", "每行一条 KEY=VALUE，插件所需凭据", true, true}}},
  };
  return v;
}

const Provider *findProvider(const std::string &type) {
  for (auto &p : providers())
    if (p.type == type) return &p;
  return nullptr;
}

std::string credOf(const Json &cred, const char *key) { return util::trim(cred.at(key).str()); }

// Accepts both numeric and string identifiers in request bodies.
std::string idOf(const Json &body, const char *key) {
  const Json &v = body.at(key);
  if (v.isNumber()) return std::to_string(v.asInt());
  return util::trim(v.str());
}

// Environment variables handed to acme.sh for the provider's DNS plugin.
std::map<std::string, std::string> envFor(const Provider &p, const Json &cred) {
  std::map<std::string, std::string> env;
  if (p.type == "cloudflare") {
    if (!credOf(cred, "api_token").empty()) {
      env["CF_Token"] = credOf(cred, "api_token");
    } else {
      env["CF_Key"] = credOf(cred, "api_key");
      env["CF_Email"] = credOf(cred, "email");
    }
  } else if (p.type == "dnspod") {
    env["DP_Id"] = credOf(cred, "login_token_id");
    env["DP_Key"] = credOf(cred, "login_token");
  } else if (p.type == "aliyun") {
    env["Ali_Key"] = credOf(cred, "access_key_id");
    env["Ali_Secret"] = credOf(cred, "access_key_secret");
  } else if (p.type == "tencentcloud") {
    env["Tencent_SecretId"] = credOf(cred, "secret_id");
    env["Tencent_SecretKey"] = credOf(cred, "secret_key");
  } else if (p.type == "godaddy") {
    env["GD_Key"] = credOf(cred, "api_key");
    env["GD_Secret"] = credOf(cred, "api_secret");
  } else if (p.type == "huaweicloud") {
    env["HUAWEICLOUD_Username"] = credOf(cred, "username");
    env["HUAWEICLOUD_Password"] = credOf(cred, "password");
    env["HUAWEICLOUD_DomainName"] = credOf(cred, "domain_name");
    env["HUAWEICLOUD_Region"] = credOf(cred, "region");
  } else if (p.type == "generic") {
    for (auto &line : util::splitLines(credOf(cred, "env"))) {
      std::string l = util::trim(line);
      if (l.empty() || l[0] == '#') continue;
      auto eq = l.find('=');
      if (eq == std::string::npos || eq == 0) continue;
      std::string k = util::trim(l.substr(0, eq));
      std::string v = util::trim(l.substr(eq + 1));
      if (v.size() >= 2 && ((v.front() == '"' && v.back() == '"') || (v.front() == '\'' && v.back() == '\'')))
        v = v.substr(1, v.size() - 2);
      bool okKey = !k.empty();
      for (char c : k)
        if (!(isalnum((unsigned char)c) || c == '_')) okKey = false;
      if (okKey) env[k] = v;
    }
  }
  return env;
}

std::string pluginFor(const Provider &p, const Json &cred) {
  if (p.type == "generic") {
    std::string pl = credOf(cred, "plugin");
    for (char c : pl)
      if (!(isalnum((unsigned char)c) || c == '_' || c == '-')) return "";
    return pl;
  }
  return p.plugin;
}

// ------------------------- provider domain listing -------------------------

std::vector<Json> providerDomains(const Provider &p, const Json &cred, std::string &err) {
  std::vector<Json> out;
  auto push = [&](const std::string &name, const std::string &status) {
    std::string d = util::lower(util::trim(name));
    if (d.empty()) return;
    Json o = Json::object();
    o["domain"] = d;
    o["status"] = status.empty() ? "active" : status;
    out.push_back(o);
  };
  if (!p.canList) {
    err = "该服务商暂不支持自动查询域名，请在申请证书时手动填写域名";
    return out;
  }

  if (p.type == "cloudflare") {
    std::vector<std::string> headers = {"Content-Type: application/json"};
    if (!credOf(cred, "api_token").empty()) {
      headers.push_back("Authorization: Bearer " + credOf(cred, "api_token"));
    } else if (!credOf(cred, "api_key").empty() && !credOf(cred, "email").empty()) {
      headers.push_back("X-Auth-Email: " + credOf(cred, "email"));
      headers.push_back("X-Auth-Key: " + credOf(cred, "api_key"));
    } else {
      err = "请填写 API Token，或同时填写邮箱与 Global API Key";
      return out;
    }
    auto r = httpCall("https://api.cloudflare.com/client/v4/zones?per_page=100&status=active", headers);
    if (!r.error.empty()) {
      err = "请求失败：" + r.error;
      return out;
    }
    Json j = Json::parseOr(r.body, Json::object());
    if (!j.at("success").asBool()) {
      std::string msg;
      for (auto &e : j.at("errors").arr()) {
        if (!msg.empty()) msg += "; ";
        msg += e.at("message").str();
      }
      err = msg.empty() ? ("Cloudflare 返回错误（HTTP " + std::to_string(r.code) + "）") : msg;
      return out;
    }
    for (auto &z : j.at("result").arr()) push(z.at("name").str(), z.at("status").str("active"));
    return out;
  }

  if (p.type == "dnspod") {
    if (credOf(cred, "login_token_id").empty() || credOf(cred, "login_token").empty()) {
      err = "请填写 DNSPod 的 ID 与 Token";
      return out;
    }
    std::string post = "login_token=" +
                       util::urlEncode(credOf(cred, "login_token_id") + "," + credOf(cred, "login_token")) +
                       "&format=json&lang=cn&offset=0&length=100";
    auto r = httpCall("https://dnsapi.cn/Domain.List", {"Content-Type: application/x-www-form-urlencoded"}, post);
    if (!r.error.empty()) {
      err = "请求失败：" + r.error;
      return out;
    }
    Json j = Json::parseOr(r.body, Json::object());
    if (j.at("status").at("code").str() != "1") {
      err = j.at("status").at("message").str("DNSPod 返回错误（HTTP " + std::to_string(r.code) + "）");
      return out;
    }
    for (auto &d : j.at("domains").arr()) push(d.at("name").str(), d.at("status").str());
    return out;
  }

  if (p.type == "aliyun") {
    std::string ak = credOf(cred, "access_key_id"), sk = credOf(cred, "access_key_secret");
    if (ak.empty() || sk.empty()) {
      err = "请填写 AccessKey ID 与 AccessKey Secret";
      return out;
    }
    std::map<std::string, std::string> params = {
        {"Action", "DescribeDomains"},        {"Version", "2015-01-09"},        {"AccessKeyId", ak},
        {"Format", "JSON"},                   {"SignatureMethod", "HMAC-SHA1"}, {"SignatureVersion", "1.0"},
        {"SignatureNonce", util::randomHex(16)}, {"Timestamp", utcStamp("%Y-%m-%dT%H:%M:%SZ")},
        {"PageSize", "100"},                  {"PageNumber", "1"}};
    std::string canonical;
    for (auto &[k, v] : params) {
      if (!canonical.empty()) canonical += "&";
      canonical += pctEncode(k) + "=" + pctEncode(v);
    }
    std::string toSign = "GET&" + pctEncode("/") + "&" + pctEncode(canonical);
    std::string sig = util::base64(hmacRaw(EVP_sha1(), sk + "&", toSign));
    std::string url = "https://alidns.aliyuncs.com/?" + canonical + "&Signature=" + pctEncode(sig);
    auto r = httpCall(url, {"Accept: application/json"});
    if (!r.error.empty()) {
      err = "请求失败：" + r.error;
      return out;
    }
    Json j = Json::parseOr(r.body, Json::object());
    if (j.contains("Code") && !j.at("Code").str().empty()) {
      err = j.at("Message").str(j.at("Code").str());
      return out;
    }
    for (auto &d : j.at("Domains").at("Domain").arr()) push(d.at("DomainName").str(), d.at("Status").str("ENABLE"));
    return out;
  }

  if (p.type == "godaddy") {
    std::string key = credOf(cred, "api_key"), secret = credOf(cred, "api_secret");
    if (key.empty() || secret.empty()) {
      err = "请填写 GoDaddy 的 API Key 与 API Secret";
      return out;
    }
    auto r = httpCall("https://api.godaddy.com/v1/domains?limit=500&statuses=ACTIVE",
                      {"Authorization: sso-key " + key + ":" + secret, "Accept: application/json"});
    if (!r.error.empty()) {
      err = "请求失败：" + r.error;
      return out;
    }
    Json j = Json::parseOr(r.body, Json());
    if (!j.isArray()) {
      err = "GoDaddy 返回错误（HTTP " + std::to_string(r.code) + "）：" + r.body.substr(0, 300);
      return out;
    }
    for (auto &d : j.arr()) push(d.at("domain").str(), d.at("status").str("ACTIVE"));
    return out;
  }

  err = "该服务商暂不支持自动查询域名";
  return out;
}

// ------------------------- accounts -------------------------

// Credentials are sealed with the panel master key (AES-256-GCM) and bound to
// the account id, so a copied row cannot be decrypted under another account.
std::string credAad(const std::string &id) { return "dns_account:" + id; }

// Reads the credentials of a row, transparently migrating legacy plaintext.
Json accountCred(const Db::Row &r) {
  std::string id = r.get("id");
  std::string enc = r.get("credentials_enc");
  std::string plain;
  if (!enc.empty() && crypto::unseal(enc, plain, credAad(id))) return Json::parseOr(plain, Json::object());
  std::string legacy = r.get("credentials");
  if (legacy.empty()) return Json::object();
  std::string blob;
  if (crypto::seal(legacy, blob, credAad(id))) {
    try {
      db().insert("UPDATE dns_accounts SET credentials_enc=?,credentials='' WHERE id=?", {blob, id});
    } catch (...) {
    }
  }
  return Json::parseOr(legacy, Json::object());
}

void storeCred(const std::string &id, const Json &cred) {
  std::string blob;
  if (!crypto::seal(cred.dump(), blob, credAad(id))) fail("凭据加密失败：主密钥不可用", 500);
  db().insert("UPDATE dns_accounts SET credentials_enc=?,credentials='' WHERE id=?", {blob, id});
}

Json accountJson(const Db::Row &r) {
  Json j = Json::object();
  j["id"] = r.getInt("id");
  j["name"] = r.get("name");
  j["type"] = r.get("type");
  j["remark"] = r.get("remark");
  j["created"] = r.getInt("created");
  j["status"] = r.get("status", "active");
  j["last_sync"] = r.getInt("last_sync");
  j["last_error"] = r.get("last_error");
  const Provider *p = findProvider(r.get("type"));
  j["provider_name"] = p ? p->name : r.get("type");
  j["can_list"] = p ? p->canList : false;
  Json cred = accountCred(r);
  Json masked = Json::object();
  for (auto &[k, v] : cred.obj()) {
    bool secret = false;
    if (p)
      for (auto &f : p->fields)
        if (f.key == k) secret = f.secret;
    masked[k] = (secret && !v.str().empty()) ? std::string("******") : v.str();
  }
  j["credentials"] = masked;
  return j;
}

Db::Row loadAccount(const std::string &id) {
  auto rows = db().query("SELECT * FROM dns_accounts WHERE id=?", {id});
  if (rows.empty()) fail("DNS 账号不存在", 404);
  return rows[0];
}

Response dnsProviders(Request &req) {
  (void)req;
  Json arr = Json::array();
  for (auto &p : providers()) {
    Json o = Json::object();
    o["type"] = p.type;
    o["name"] = p.name;
    o["plugin"] = p.plugin;
    o["can_list"] = p.canList;
    Json fields = Json::array();
    for (auto &f : p.fields) {
      Json j = Json::object();
      j["key"] = f.key;
      j["label"] = f.label;
      j["hint"] = f.hint;
      j["secret"] = f.secret;
      j["required"] = f.required;
      fields.push(j);
    }
    o["fields"] = fields;
    arr.push(o);
  }
  return Response::ok(arr);
}

Response dnsAccounts(Request &req) {
  (void)req;
  Json arr = Json::array();
  for (auto &r : db().query("SELECT * FROM dns_accounts ORDER BY id")) arr.push(accountJson(r));
  return Response::ok(arr);
}

Response dnsAccountAdd(Request &req) {
  auto body = req.json();
  std::string type = util::trim(body.at("type").str());
  const Provider *p = findProvider(type);
  check(p, "不支持的 DNS 服务商类型");
  std::string name = util::trim(body.at("name").str());
  if (name.empty()) name = p->name;
  Json cred = body.at("credentials");
  if (!cred.isObject()) cred = Json::object();
  Json clean = Json::object();
  for (auto &f : p->fields) {
    std::string v = util::trim(cred.at(f.key).str());
    if (f.required && v.empty()) fail("请填写 " + f.label);
    if (!v.empty()) clean[f.key] = v;
  }
  if (type == "cloudflare" && credOf(clean, "api_token").empty() &&
      (credOf(clean, "api_key").empty() || credOf(clean, "email").empty()))
    fail("请填写 API Token，或同时填写邮箱与 Global API Key");
  if (type == "generic") {
    check(!pluginFor(*p, clean).empty(), "插件名无效（仅允许字母、数字、下划线与连字符）");
    check(!envFor(*p, clean).empty(), "请至少填写一条环境变量（KEY=VALUE）");
  }
  std::string remark = util::trim(body.at("remark").str());
  int64_t id = db().insert("INSERT INTO dns_accounts(name,type,credentials,remark,created) VALUES(?,?,?,?,?)",
                           {name, type, "", remark, std::to_string(util::nowSec())});
  storeCred(std::to_string(id), clean);
  return Response::ok(accountJson(loadAccount(std::to_string(id))));
}

Response dnsAccountUpdate(Request &req) {
  std::string id = req.param("id");
  auto row = loadAccount(id);
  const Provider *p = findProvider(row.get("type"));
  check(p, "不支持的 DNS 服务商类型");
  auto body = req.json();
  Json current = accountCred(row);
  Json incoming = body.at("credentials");
  if (!incoming.isObject()) incoming = Json::object();
  Json merged = Json::object();
  for (auto &f : p->fields) {
    std::string v = util::trim(incoming.at(f.key).str());
    // The list endpoint masks secrets; keep the stored value when the mask comes back.
    if (v.empty() || v == "******") {
      std::string old = util::trim(current.at(f.key).str());
      if (!old.empty()) merged[f.key] = old;
      continue;
    }
    merged[f.key] = v;
  }
  for (auto &f : p->fields)
    if (f.required && merged.at(f.key).str().empty()) fail("请填写 " + f.label);
  std::string name = body.contains("name") ? util::trim(body.at("name").str()) : row.get("name");
  if (name.empty()) name = p->name;
  std::string remark = body.contains("remark") ? util::trim(body.at("remark").str()) : row.get("remark");
  db().insert("UPDATE dns_accounts SET name=?,remark=? WHERE id=?", {name, remark, id});
  storeCred(id, merged);
  auditLog("dns.account.update", "dns_account:" + id, "ok", "轮换凭据", &req);
  return Response::ok(accountJson(loadAccount(id)));
}

Response dnsAccountDel(Request &req) {
  std::string id = req.param("id");
  loadAccount(id);
  auto certs = db().query("SELECT COUNT(*) AS n FROM dns_certs WHERE account_id=?", {id});
  int64_t n = certs.empty() ? 0 : certs[0].getInt("n");
  bool force = req.queryParam("force") == "1";
  check(n == 0 || force, "该账号下仍有 " + std::to_string(n) + " 张证书，请先删除或迁移后再移除账号");
  db().insert("DELETE FROM dns_accounts WHERE id=?", {id});
  auditLog("dns.account.delete", "dns_account:" + id, "ok", "", &req);
  return Response::ok();
}

Response dnsAccountTest(Request &req) {
  auto body = req.json();
  std::string type;
  Json cred;
  std::string accId = idOf(body, "id");
  if (!accId.empty()) {
    auto row = loadAccount(accId);
    type = row.get("type");
    cred = accountCred(row);
  } else {
    type = util::trim(body.at("type").str());
    cred = body.at("credentials");
    if (!cred.isObject()) cred = Json::object();
  }
  const Provider *p = findProvider(type);
  check(p, "不支持的 DNS 服务商类型");
  Json data = Json::object();
  if (!p->canList) {
    data["ok"] = true;
    data["can_list"] = false;
    data["count"] = 0;
    data["message"] = "该服务商不支持自动查询域名，保存后可在申请证书时手动填写域名";
    return Response::ok(data);
  }
  std::string err;
  auto domains = providerDomains(*p, cred, err);
  if (!err.empty()) fail("连接失败：" + err);
  Json names = Json::array();
  for (auto &d : domains) names.push(d.at("domain").str());
  data["ok"] = true;
  data["can_list"] = true;
  data["count"] = static_cast<int64_t>(domains.size());
  data["domains"] = names;
  return Response::ok(data);
}

Response dnsDomains(Request &req) {
  std::string id = req.queryParam("account_id");
  check(!id.empty(), "缺少 account_id");
  auto row = loadAccount(id);
  const Provider *p = findProvider(row.get("type"));
  check(p, "不支持的 DNS 服务商类型");
  Json cred = accountCred(row);
  std::string err;
  auto domains = providerDomains(*p, cred, err);
  if (!err.empty()) fail(err);
  Json arr = Json::array();
  for (auto &d : domains) {
    Json o = d;
    auto cert = db().query("SELECT status,expires FROM dns_certs WHERE domain=?", {d.at("domain").str()});
    o["cert_status"] = cert.empty() ? "" : cert[0].get("status");
    o["cert_expires"] = cert.empty() ? 0 : cert[0].getInt("expires");
    arr.push(o);
  }
  Json data = Json::object();
  data["account"] = accountJson(row);
  data["domains"] = arr;
  return Response::ok(data);
}

// ------------------------- certificates -------------------------

std::string acmeHome() {
  const char *h = getenv("HOME");
  std::string home = (h && *h) ? h : "/root";
  return home + "/.acme.sh";
}
std::string acmeBin() { return acmeHome() + "/acme.sh"; }
std::string dnsCertDir(const std::string &domain) { return certsDir() + "/dns/" + domain; }
constexpr const char *kSslCron = "/etc/cron.d/wushang-panel-ssl";

std::string reloadCmd() {
  return "systemctl reload openresty >/dev/null 2>&1; systemctl reload wushang-nginx >/dev/null 2>&1; true";
}

std::string normalizeDomain(const std::string &in) {
  std::string d = util::lower(util::trim(in));
  while (!d.empty() && d.back() == '.') d.pop_back();
  if (util::startsWith(d, "*.")) d = d.substr(2);
  return d;
}

bool validDomain(const std::string &d) {
  if (d.empty() || d.size() > 253 || d.find('.') == std::string::npos) return false;
  if (d.front() == '.' || d.back() == '.' || d.front() == '-' || d.back() == '-') return false;
  if (d.find("..") != std::string::npos) return false;
  for (char c : d)
    if (!(isalnum((unsigned char)c) || c == '.' || c == '-')) return false;
  return true;
}

struct CertMeta {
  int64_t expires = 0;
  std::string notAfter, issuer, san;
};

CertMeta readCertMeta(const std::string &certFile) {
  CertMeta m;
  auto r = util::execArgs({"openssl", "x509", "-in", certFile, "-noout", "-enddate", "-issuer"}, 10);
  if (r.code == 0) {
    for (auto &line : util::splitLines(r.out)) {
      std::string l = util::trim(line);
      if (util::startsWith(l, "notAfter=")) {
        m.notAfter = l.substr(9);
        auto er = util::exec("date -d " + util::shellQuote(m.notAfter) + " +%s", 5);
        try {
          if (er.code == 0) m.expires = std::stoll(util::trim(er.out));
        } catch (...) {
        }
      } else if (util::startsWith(l, "issuer=")) {
        m.issuer = util::trim(l.substr(7));
      }
    }
  }
  auto s = util::execArgs({"openssl", "x509", "-in", certFile, "-noout", "-ext", "subjectAltName"}, 10);
  if (s.code == 0) {
    for (auto &line : util::splitLines(s.out)) {
      std::string l = util::trim(line);
      if (l.find("DNS:") != std::string::npos) m.san = l;
    }
  }
  return m;
}

std::string buildIssueScript(const Provider &p, const Json &cred, const std::string &domain,
                             const std::string &email, bool staging, const std::string &dir) {
  std::string emailArg = email.empty() ? "" : (" --email " + util::shellEscapeArg(email));
  std::string s;
  s += "set -e\n";
  s += "ACME_HOME=" + util::shellEscapeArg(acmeHome()) + "\n";
  s += "if [ ! -x \"$ACME_HOME/acme.sh\" ]; then\n";
  s += "  echo '安装 acme.sh ...'\n";
  s += "  mkdir -p /www/server/src/acme-src\n";
  s += "  for u in https://codeload.github.com/acmesh-official/acme.sh/tar.gz/refs/heads/master "
       "https://github.com/acmesh-official/acme.sh/archive/refs/heads/master.tar.gz "
       "https://gitee.com/neilpang/acme.sh/repository/archive/master.tar.gz; do\n";
  s += "    if curl -fsSL --max-time 120 --connect-timeout 20 -o /www/server/src/acme-master.tar.gz \"$u\"; then break; fi\n";
  s += "  done\n";
  s += "  rm -rf /www/server/src/acme-src && mkdir -p /www/server/src/acme-src\n";
  s += "  if [ -s /www/server/src/acme-master.tar.gz ]; then tar xzf /www/server/src/acme-master.tar.gz -C /www/server/src/acme-src || true; fi\n";
  s += "  D=$(find /www/server/src/acme-src -maxdepth 3 -name acme.sh -type f 2>/dev/null | head -1)\n";
  s += "  if [ -n \"$D\" ]; then (cd \"$(dirname \"$D\")\" && ./acme.sh --install --home \"$ACME_HOME\"" + emailArg +
       " --nocron) || true; fi\n";
  s += "  if [ ! -x \"$ACME_HOME/acme.sh\" ]; then curl -fsSL --max-time 60 https://get.acme.sh | sh -s -- --install --home \"$ACME_HOME\"" +
       emailArg + " || true; fi\n";
  s += "fi\n";
  s += "[ -x \"$ACME_HOME/acme.sh\" ] || { echo 'acme.sh 安装失败'; exit 1; }\n";
  s += "ACME=\"$ACME_HOME/acme.sh\"\n";
  s += "export LE_WORKING_DIR=\"$ACME_HOME\"\n";
  if (email.empty())
    s += "sed -i '/^ACCOUNT_EMAIL=/d' \"$ACME_HOME/account.conf\" 2>/dev/null || true\n";
  for (auto &[k, v] : envFor(p, cred)) s += "export " + k + "=" + util::shellEscapeArg(v) + "\n";
  std::string plugin = pluginFor(p, cred);
  s += "\"$ACME\" --issue --dns " + util::shellEscapeArg(plugin) + " -d " + util::shellEscapeArg(domain) +
       " -d " + util::shellEscapeArg("*." + domain) + " --keylength ec-256 --force";
  if (!email.empty()) s += " --accountemail " + util::shellEscapeArg(email);
  s += staging ? " --server letsencrypt_test" : " --server letsencrypt";
  s += " --home \"$ACME_HOME\"\n";
  s += "\"$ACME\" --install-cert -d " + util::shellEscapeArg(domain) + " --key-file " +
       util::shellEscapeArg(dir + "/privkey.pem") + " --fullchain-file " +
       util::shellEscapeArg(dir + "/fullchain.pem") + " --reloadcmd " + util::shellEscapeArg(reloadCmd()) +
       " --home \"$ACME_HOME\"\n";
  return s;
}

void applyToMatchingSites(const std::string &domain, const std::string &certFile, const std::string &keyFile,
                          Task &task) {
  for (auto &row : db().query("SELECT id,name,domains FROM sites ORDER BY id")) {
    Json doms = Json::parseOr(row.get("domains"), Json::array());
    bool match = false;
    for (auto &d : doms.arr()) {
      std::string h = util::lower(util::trim(d.str()));
      auto colon = h.find(':');
      if (colon != std::string::npos) h = h.substr(0, colon);
      if (h == domain || (h.size() > domain.size() && util::endsWith(h, "." + domain))) {
        match = true;
        break;
      }
    }
    if (!match) continue;
    std::string err;
    if (applySiteCertFiles(row.get("id"), certFile, keyFile, err))
      task.append("[面板] 已套用证书到站点 " + row.get("name"));
    else
      task.append("[面板] 套用证书到站点 " + row.get("name") + " 失败：" + err);
  }
}

int issueCertsTask(Task &task, const std::vector<std::string> &domains, const std::string &accountId,
                   const std::string &email, bool staging, bool applySites) {
  auto rows = db().query("SELECT * FROM dns_accounts WHERE id=?", {accountId});
  if (rows.empty()) {
    task.append("DNS 账号不存在");
    return 1;
  }
  std::string type = rows[0].get("type");
  const Provider *p = findProvider(type);
  if (!p) {
    task.append("未知的 DNS 服务商类型：" + type);
    return 1;
  }
  Json cred = accountCred(rows[0]);
  if (pluginFor(*p, cred).empty()) {
    task.append("DNS 插件配置无效");
    return 1;
  }
  int failed = 0;
  for (const auto &domain : domains) {
    if (task.cancel.load()) {
      task.append("任务已取消");
      return 1;
    }
    std::string dir = dnsCertDir(domain);
    util::mkdirp(dir);
    db().insert("INSERT INTO dns_certs(domain,account_id,provider,status,message,cert_path,key_path,issued,expires,"
                "auto_renew,created) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(domain) DO UPDATE SET "
                "account_id=excluded.account_id,provider=excluded.provider,status='issuing',message='',"
                "cert_path=excluded.cert_path,key_path=excluded.key_path",
                {domain, accountId, type, "issuing", "", dir + "/fullchain.pem", dir + "/privkey.pem", "0", "0", "1",
                 std::to_string(util::nowSec())});
    task.append("==== 申请证书：" + domain + " 与 *." + domain + "（" + p->name + "）====");
    std::string scriptPath = dataDir() + "/issue-" + domain + ".sh";
    std::string err;
    if (!util::writeFileAtomic(scriptPath, buildIssueScript(*p, cred, domain, email, staging, dir), 0700, &err)) {
      task.append("无法写入签发脚本：" + err);
      db().insert("UPDATE dns_certs SET status='failed',message=? WHERE domain=?", {"无法写入签发脚本", domain});
      failed++;
      continue;
    }
    int rc = taskRun(task, "bash " + util::shellEscapeArg(scriptPath), 900);
    ::unlink(scriptPath.c_str());
    if (rc != 0 || !util::exists(dir + "/fullchain.pem") || !util::exists(dir + "/privkey.pem")) {
      db().insert("UPDATE dns_certs SET status='failed',message=? WHERE domain=?",
                  {"签发失败（退出码 " + std::to_string(rc) + "），详见任务日志", domain});
      task.append("[面板] " + domain + " 签发失败");
      failed++;
      continue;
    }
    ::chmod((dir + "/privkey.pem").c_str(), 0600);
    auto meta = readCertMeta(dir + "/fullchain.pem");
    db().insert("UPDATE dns_certs SET status='issued',message='',issued=?,expires=? WHERE domain=?",
                {std::to_string(util::nowSec()), std::to_string(meta.expires), domain});
    task.append("[面板] " + domain + " 证书已签发，到期时间 " + meta.notAfter + "，SAN：" + meta.san);
    if (applySites) applyToMatchingSites(domain, dir + "/fullchain.pem", dir + "/privkey.pem", task);
  }
  return failed == 0 ? 0 : 1;
}

Response dnsCerts(Request &req) {
  (void)req;
  Json arr = Json::array();
  for (auto &r : db().query("SELECT * FROM dns_certs ORDER BY id DESC")) {
    Json o = Json::object();
    o["id"] = r.getInt("id");
    o["domain"] = r.get("domain");
    o["covers"] = r.get("domain") + " + *." + r.get("domain");
    o["account_id"] = r.getInt("account_id");
    auto ar = db().query("SELECT name FROM dns_accounts WHERE id=?", {r.get("account_id")});
    o["account_name"] = ar.empty() ? "" : ar[0].get("name");
    const Provider *p = findProvider(r.get("provider"));
    o["provider"] = r.get("provider");
    o["provider_name"] = p ? p->name : r.get("provider");
    o["status"] = r.get("status");
    o["message"] = r.get("message");
    o["cert_path"] = r.get("cert_path");
    o["key_path"] = r.get("key_path");
    o["issued"] = r.getInt("issued");
    o["auto_renew"] = r.getInt("auto_renew") == 1;
    int64_t exp = r.getInt("expires");
    if (util::exists(r.get("cert_path"))) {
      auto m = readCertMeta(r.get("cert_path"));
      if (m.expires > 0) exp = m.expires;
      o["not_after"] = m.notAfter;
      o["san"] = m.san;
      o["issuer"] = m.issuer;
    } else if (exp > 0) {
      o["not_after"] = util::formatLocal(exp);
    }
    o["expires"] = exp;
    if (exp > 0) o["days_left"] = (exp - util::nowSec()) / 86400;
    arr.push(o);
  }
  return Response::ok(arr);
}

std::vector<std::string> parseDomains(const Json &body) {
  std::vector<std::string> domains;
  std::set<std::string> seen;
  for (auto &d : body.at("domains").arr()) {
    std::string n = normalizeDomain(d.str());
    if (n.empty()) continue;
    check(validDomain(n), "域名无效：" + d.str());
    if (seen.insert(n).second) domains.push_back(n);
  }
  return domains;
}

// One issuance per domain at a time: an in-flight task or a certificate row
// still marked "issuing" blocks a duplicate submission.
bool certBusy(const std::vector<std::string> &domains, std::string &conflict) {
  for (auto &d : domains) {
    auto rows = db().query("SELECT domain FROM dns_certs WHERE domain=? AND status='issuing'", {d});
    if (!rows.empty()) {
      conflict = d;
      return true;
    }
  }
  for (auto &t : listTasks()) {
    if (t.at("kind").str() != "dns-ssl") continue;
    std::string state = t.at("state").str();
    if (state != "pending" && state != "running" && state != "retry_wait" && state != "paused") continue;
    std::string payload = t.at("payload").str();
    for (auto &d : domains)
      if (payload.find("\"" + d + "\"") != std::string::npos) {
        conflict = d;
        return true;
      }
  }
  return false;
}

std::string certPayload(const std::vector<std::string> &domains, const std::string &accountId,
                        const std::string &email, bool staging, bool applySites) {
  Json p = Json::object();
  Json arr = Json::array();
  for (auto &d : domains) arr.push(d);
  p["domains"] = arr;
  p["account_id"] = accountId;
  p["email"] = email;
  p["staging"] = staging;
  p["apply_sites"] = applySites;
  return p.dump();
}

std::shared_ptr<Task> startCertTask(const std::string &name, const std::vector<std::string> &domains,
                                    const std::string &accountId, const std::string &email, bool staging,
                                    bool applySites, const Request &req) {
  std::string conflict;
  check(!certBusy(domains, conflict), "域名 " + conflict + " 已有签发任务正在执行");
  std::vector<std::string> sorted = domains;
  std::sort(sorted.begin(), sorted.end());
  std::string key = "cert:";
  for (auto &d : sorted) key += d + ",";
  TaskOptions opt;
  opt.lockKey = key;
  opt.payload = certPayload(domains, accountId, email, staging, applySites);
  opt.resumable = true;
  opt.user = req.user;
  auto task = startTask(name, "dns-ssl",
                        [domains, accountId, email, staging, applySites](Task &t) {
                          return issueCertsTask(t, domains, accountId, email, staging, applySites);
                        },
                        opt);
  check(task != nullptr, "已有相同的签发任务正在执行");
  return task;
}

Response dnsCertsIssue(Request &req) {
  auto body = req.json();
  std::string accountId = idOf(body, "account_id");
  check(!accountId.empty(), "请选择 DNS 账号");
  loadAccount(accountId);
  auto domains = parseDomains(body);
  check(!domains.empty(), "请至少选择一个域名");
  std::string email = util::trim(body.at("email").str());
  if (!email.empty()) {
    auto at = email.find('@');
    check(at != std::string::npos && at > 0 && email.find('.', at) != std::string::npos && email.size() < 128,
          "邮箱格式无效");
    check(!util::contains(util::lower(email), "example.com"),
          "Let's Encrypt 不接受 example.com 邮箱，请填写真实邮箱或留空");
    setSetting("dns_acme_email", email);
  }
  bool staging = body.at("staging").asBool();
  bool applySites = body.contains("apply_sites") ? body.at("apply_sites").asBool() : true;
  auto task = startCertTask("申请泛域名证书 ×" + std::to_string(domains.size()), domains, accountId, email, staging,
                            applySites, req);
  return Response::ok(taskToJson(*task));
}

Response dnsCertsRenew(Request &req) {
  auto body = req.json();
  std::string id = idOf(body, "id");
  auto rows = db().query("SELECT * FROM dns_certs WHERE id=?", {id});
  check(!rows.empty(), "证书不存在", 404);
  std::string domain = rows[0].get("domain");
  std::string accountId = rows[0].get("account_id");
  bool staging = body.at("staging").asBool();
  bool applySites = body.contains("apply_sites") ? body.at("apply_sites").asBool() : true;
  std::string email = getSetting("dns_acme_email", "");
  auto task = startCertTask("续期证书 " + domain, {domain}, accountId, email, staging, applySites, req);
  return Response::ok(taskToJson(*task));
}

Response dnsCertsApply(Request &req) {
  auto body = req.json();
  std::string id = idOf(body, "id");
  std::string siteId = idOf(body, "site_id");
  check(!siteId.empty(), "请选择站点");
  auto rows = db().query("SELECT * FROM dns_certs WHERE id=?", {id});
  check(!rows.empty(), "证书不存在", 404);
  check(rows[0].get("status") == "issued", "证书尚未签发成功");
  check(util::exists(rows[0].get("cert_path")), "证书文件不存在：" + rows[0].get("cert_path"));
  std::string err;
  check(applySiteCertFiles(siteId, rows[0].get("cert_path"), rows[0].get("key_path"), err), "套用失败：" + err);
  return Response::ok();
}

Response dnsCertDel(Request &req) {
  std::string id = req.param("id");
  auto rows = db().query("SELECT * FROM dns_certs WHERE id=?", {id});
  check(!rows.empty(), "证书不存在", 404);
  std::string domain = rows[0].get("domain");
  if (util::exists(acmeBin()))
    util::exec(util::shellEscapeArg(acmeBin()) + " --remove -d " + util::shellEscapeArg(domain) + " --home " +
                   util::shellEscapeArg(acmeHome()),
               60);
  std::string dir = dnsCertDir(domain);
  std::string base = certsDir() + "/dns/";
  if (util::startsWith(dir, base) && dir.size() > base.size()) {
    std::error_code ec;
    fs::remove_all(dir, ec);
  }
  db().insert("DELETE FROM dns_certs WHERE id=?", {id});
  return Response::ok();
}

// ------------------------- auto renewal -------------------------

std::string sslCronContent() {
  return "# Managed by wushang-panel: acme.sh 自动续期（泛域名 + 主域名证书）\n"
         "0 3 * * * root " +
         acmeBin() + " --cron --home " + acmeHome() + " >> " + logsDir() + "/acme-cron.log 2>&1\n";
}

Response dnsRenewalGet(Request &req) {
  (void)req;
  Json d = Json::object();
  d["acme_installed"] = util::exists(acmeBin());
  d["acme_path"] = acmeBin();
  d["cron_file"] = kSslCron;
  d["cron_installed"] = util::exists(kSslCron);
  d["cron_content"] = util::readSmall(kSslCron);
  auto rows = db().query("SELECT COUNT(*) AS n FROM dns_certs WHERE auto_renew=1");
  d["auto_certs"] = rows.empty() ? 0 : rows[0].getInt("n");
  d["email"] = getSetting("dns_acme_email", "");
  return Response::ok(d);
}

Response dnsRenewalInstall(Request &req) {
  (void)req;
  std::string err;
  check(util::writeFileAtomic(kSslCron, sslCronContent(), 0644, &err), "写入 cron 失败：" + err);
  util::execArgs({"systemctl", "reload-or-restart", "cron"}, 20);
  return Response::ok();
}

} // namespace

// Lets the task system recover and retry certificate work after a restart.
void registerDnsTaskKinds() {
  registerTaskKind(
      "dns-ssl",
      [](Task &t, const std::string &payload) {
        Json p = Json::parseOr(payload, Json::object());
        std::vector<std::string> domains;
        for (auto &d : p.at("domains").arr()) domains.push_back(d.str());
        if (domains.empty()) {
          t.append("任务参数缺少域名");
          return 1;
        }
        return issueCertsTask(t, domains, p.at("account_id").str(), p.at("email").str(), p.at("staging").asBool(),
                              p.at("apply_sites").asBool());
      },
      true);
}

void registerDnsRoutes() {
  registerDnsTaskKinds();
  auto &r = router();
  r.add("GET", "/api/dns/providers", dnsProviders);
  r.add("GET", "/api/dns/accounts", dnsAccounts);
  r.add("POST", "/api/dns/accounts", dnsAccountAdd);
  r.add("POST", "/api/dns/accounts/test", dnsAccountTest);
  r.add("POST", "/api/dns/accounts/:id", dnsAccountUpdate);
  r.add("DELETE", "/api/dns/accounts/:id", dnsAccountDel);
  r.add("GET", "/api/dns/domains", dnsDomains);
  r.add("GET", "/api/dns/certs", dnsCerts);
  r.add("POST", "/api/dns/certs/issue", dnsCertsIssue);
  r.add("POST", "/api/dns/certs/renew", dnsCertsRenew);
  r.add("POST", "/api/dns/certs/apply", dnsCertsApply);
  r.add("DELETE", "/api/dns/certs/:id", dnsCertDel);
  r.add("GET", "/api/dns/renewal", dnsRenewalGet);
  r.add("POST", "/api/dns/renewal", dnsRenewalInstall);
}

} // namespace panel
