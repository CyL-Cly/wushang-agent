#include "provider.hpp"
#include "util.hpp"
#include <algorithm>
#include <curl/curl.h>
#include <map>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <set>
#include <sstream>

namespace panel::dns {

namespace {

// ------------------------- transport -------------------------

HttpFn g_http;

size_t sink(char *p, size_t s, size_t n, void *u) {
  static_cast<std::string *>(u)->append(p, s * n);
  return s * n;
}

HttpResponse curlHttp(const std::string &method, const std::string &url, const std::vector<std::string> &headers,
                      const std::string &body) {
  HttpResponse r;
  CURL *c = curl_easy_init();
  if (!c) {
    r.error = "curl 初始化失败";
    return r;
  }
  struct curl_slist *hl = nullptr;
  for (auto &h : headers) hl = curl_slist_append(hl, h.c_str());
  curl_easy_setopt(c, CURLOPT_URL, url.c_str());
  if (hl) curl_easy_setopt(c, CURLOPT_HTTPHEADER, hl);
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, sink);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &r.body);
  curl_easy_setopt(c, CURLOPT_TIMEOUT, 30L);
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 15L);
  curl_easy_setopt(c, CURLOPT_USERAGENT, "wushang-panel/1.0");
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(c, CURLOPT_MAXREDIRS, 3L);
  curl_easy_setopt(c, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
  curl_easy_setopt(c, CURLOPT_CUSTOMREQUEST, method.c_str());
  if (!body.empty()) curl_easy_setopt(c, CURLOPT_POSTFIELDS, body.c_str());
  CURLcode rc = curl_easy_perform(c);
  if (rc != CURLE_OK) r.error = curl_easy_strerror(rc);
  curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &r.code);
  if (hl) curl_slist_free_all(hl);
  curl_easy_cleanup(c);
  return r;
}

HttpResponse call(const std::string &method, const std::string &url, const std::vector<std::string> &headers,
                  const std::string &body = "") {
  HttpFn fn = g_http ? g_http : curlHttp;
  return fn(method, url, headers, body);
}

// ------------------------- small helpers -------------------------

std::string cred(const Json &c, const char *key) { return util::trim(c.at(key).str()); }

std::string lower(std::string s) {
  for (auto &ch : s) ch = char(tolower((unsigned char)ch));
  return s;
}

int64_t safeStoll(const std::string &s) {
  if (s.empty()) return 0;
  char *end = nullptr;
  return std::strtoll(s.c_str(), &end, 10);
}

std::string utcStamp(const char *fmt) {
  time_t t = time(nullptr);
  struct tm tmv {};
  gmtime_r(&t, &tmv);
  char buf[64];
  strftime(buf, sizeof buf, fmt, &tmv);
  return buf;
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

std::string hmacRaw(const EVP_MD *md, const std::string &key, const std::string &data) {
  unsigned int len = 0;
  unsigned char out[EVP_MAX_MD_SIZE];
  HMAC(md, key.data(), int(key.size()), reinterpret_cast<const unsigned char *>(data.data()), data.size(), out, &len);
  return std::string(reinterpret_cast<char *>(out), len);
}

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

Result transportError(const HttpResponse &r) {
  Result res;
  res.ok = false;
  res.code = int(r.code);
  res.error = "请求失败：" + r.error;
  return res;
}

// Maps common HTTP status codes to operator friendly messages.
Result httpError(const HttpResponse &r, const std::string &vendor) {
  Result res;
  res.ok = false;
  res.code = int(r.code);
  if (r.code == 401 || r.code == 403) {
    res.permission = true;
    res.error = vendor + " 拒绝访问（HTTP " + std::to_string(r.code) + "），请检查凭据与权限";
  } else if (r.code == 429) {
    res.rateLimited = true;
    res.error = vendor + " 请求过于频繁（HTTP 429），请稍后重试";
  } else {
    res.error = vendor + " 返回错误（HTTP " + std::to_string(r.code) + "）";
  }
  return res;
}

// Longest suffix match: the zone that hosts a given name.
const Zone *zoneFor(const std::vector<Zone> &zones, const std::string &name) {
  const Zone *best = nullptr;
  for (auto &z : zones) {
    bool match = name == z.domain;
    if (!match && name.size() > z.domain.size())
      match = name.compare(name.size() - z.domain.size() - 1, z.domain.size() + 1, "." + z.domain) == 0;
    if (match && (!best || z.domain.size() > best->domain.size())) best = &z;
  }
  return best;
}

// Wildcard certificates validate the base domain, so strip a leading "*." before
// normalising; normalizeDomain itself rejects '*' and would return "".
std::string challengeBase(const std::string &domain) {
  std::string d = util::trim(domain);
  if (d.rfind("*.", 0) == 0) d = d.substr(2);
  return normalizeDomain(d);
}

// "_acme-challenge" plus the sub domain part below the zone apex.
std::string challengeName(const Zone &zone, const std::string &domain) {
  // Wildcard certificates validate the base domain: _acme-challenge.example.com.
  std::string d = domain;
  if (d.rfind("*.", 0) == 0) d = d.substr(2);
  std::string sub = "_acme-challenge";
  if (!zone.domain.empty() && d.size() > zone.domain.size() + 1)
    sub += "." + d.substr(0, d.size() - zone.domain.size() - 1);
  return sub + "." + zone.domain;
}

// ------------------------- Cloudflare -------------------------

class Cloudflare : public DnsProvider {
public:
  explicit Cloudflare(Json c) : cred_(std::move(c)) {}
  std::string type() const override { return "cloudflare"; }
  std::string displayName() const override { return "Cloudflare"; }

  Result testCredentials() override {
    std::vector<Zone> zones;
    return listZones(zones, 1);
  }
  Result listZones(std::vector<Zone> &out) override { return listZones(out, 50); }
  std::vector<std::string> unsupportedRecordFields() const override { return {"line", "weight"}; }

  Result listRecords(const Zone &zone, std::vector<Record> &out) override {
    for (int page = 1; page <= 500; ++page) {
      auto r = call("GET", base + "/zones/" + zone.zoneId + "/dns_records?per_page=100&page=" + std::to_string(page),
                    headers());
      if (!r.error.empty()) return transportError(r);
      Json j = Json::parseOr(r.body, Json::object());
      if (!j.at("success").asBool()) return apiError(j, r);
      auto arr = j.at("result").arr();
      for (auto &x : arr) {
        Record rec;
        rec.zoneId = zone.zoneId;
        rec.id = x.at("id").str();
        rec.type = x.at("type").str();
        rec.name = lower(x.at("name").str());
        rec.value = x.at("content").str();
        rec.ttl = int(x.at("ttl").asInt());
        rec.priority = int(x.at("priority").asInt());
        if (rec.type == "SRV") {
          if (x.contains("data") && x.at("data").isObject()) {
            const Json &d = x.at("data");
            if (d.contains("priority")) rec.priority = int(d.at("priority").asInt());
            rec.value = std::to_string(d.at("weight").asInt()) + " " + std::to_string(d.at("port").asInt()) + " " +
                        d.at("target").str();
          } else {
            std::replace(rec.value.begin(), rec.value.end(), '\t', ' ');
          }
        } else if (rec.type == "CAA" && rec.value.empty() && x.contains("data") && x.at("data").isObject()) {
          const Json &d = x.at("data");
          rec.value = std::to_string(d.at("flags").asInt()) + " " + d.at("tag").str() + " \"" + d.at("value").str() +
                      "\"";
        }
        rec.proxied = x.contains("proxied") ? (x.at("proxied").asBool() ? 1 : 0) : -1;
        out.push_back(rec);
      }
      int totalPages = int(j.at("result_info").at("total_pages").asInt(1));
      if (arr.empty() || page >= totalPages) break;
    }
    return Result();
  }

  Result createRecord(const Record &rec) override { return write("POST", rec, ""); }
  Result updateRecord(const Record &rec) override { return write("PUT", rec, rec.id); }

  Result deleteRecord(const Zone &zone, const std::string &recordId) override {
    auto r = call("DELETE", base + "/zones/" + zone.zoneId + "/dns_records/" + recordId, headers());
    if (!r.error.empty()) return transportError(r);
    Json j = Json::parseOr(r.body, Json::object());
    if (!j.at("success").asBool()) return apiError(j, r);
    return Result();
  }

  Result addChallengeTxt(const std::string &domain, const std::string &value) override {
    std::vector<Zone> zones;
    auto res = listZones(zones);
    if (!res.ok) return res;
    const Zone *z = zoneFor(zones, challengeBase(domain));
    if (!z) return missing(domain);
    Record rec;
    rec.zoneId = z->zoneId;
    rec.type = "TXT";
    rec.name = challengeName(*z, challengeBase(domain));
    rec.value = value;
    rec.ttl = 60;
    return createRecord(rec);
  }

  Result removeChallengeTxt(const std::string &domain, const std::string &value) override {
    std::vector<Zone> zones;
    auto res = listZones(zones);
    if (!res.ok) return res;
    const Zone *z = zoneFor(zones, challengeBase(domain));
    if (!z) return Result();
    std::vector<Record> records;
    res = listRecords(*z, records);
    if (!res.ok) return res;
    std::string want = challengeName(*z, challengeBase(domain));
    for (auto &rec : records) {
      // Only the value this order created is removed; other TXT records stay.
      if (rec.type != "TXT" || rec.name != want || rec.value != value) continue;
      auto d = deleteRecord(*z, rec.id);
      if (!d.ok) return d;
    }
    return Result();
  }

private:
  static inline const std::string base = "https://api.cloudflare.com/client/v4";
  Json cred_;

  Result missing(const std::string &domain) const {
    Result r;
    r.ok = false;
    r.error = "Cloudflare 账号中未找到托管域名 " + domain;
    return r;
  }

  std::vector<std::string> headers() const {
    std::vector<std::string> h = {"Accept: application/json"};
    if (!cred(cred_, "api_token").empty()) {
      h.push_back("Authorization: Bearer " + cred(cred_, "api_token"));
    } else {
      h.push_back("X-Auth-Email: " + cred(cred_, "email"));
      h.push_back("X-Auth-Key: " + cred(cred_, "api_key"));
    }
    return h;
  }

  std::vector<std::string> jsonHeaders() const {
    auto h = headers();
    h.push_back("Content-Type: application/json");
    return h;
  }

  Result write(const std::string &method, const Record &rec, const std::string &recordId) {
    Json body = Json::object();
    body["type"] = rec.type;
    body["name"] = rec.name;
    bool proxiable = (rec.type == "A" || rec.type == "AAAA" || rec.type == "CNAME");
    bool proxiedOn = proxiable && rec.proxied == 1;
    body["ttl"] = (proxiedOn || rec.ttl <= 0) ? 1 : rec.ttl;
    if (rec.type == "MX") {
      body["priority"] = rec.priority;
    } else if (rec.priority > 0) {
      body["priority"] = rec.priority;
    }
    if (proxiable && rec.proxied >= 0) body["proxied"] = (rec.proxied == 1);
    if (rec.type == "SRV") {
      auto parts = util::split(util::trim(rec.value), ' ');
      if (parts.size() == 3) {
        Json data = Json::object();
        data["priority"] = rec.priority;
        data["weight"] = safeStoll(parts[0]);
        data["port"] = safeStoll(parts[1]);
        data["target"] = parts[2];
        body["data"] = data;
      } else {
        body["content"] = rec.value;
      }
    } else if (rec.type == "CAA") {
      std::string trimmed = util::trim(rec.value);
      auto sp1 = trimmed.find(' ');
      auto sp2 = sp1 != std::string::npos ? trimmed.find(' ', sp1 + 1) : std::string::npos;
      if (sp1 != std::string::npos && sp2 != std::string::npos) {
        std::string flags = trimmed.substr(0, sp1);
        std::string tag = util::trim(trimmed.substr(sp1 + 1, sp2 - sp1 - 1));
        std::string val = util::trim(trimmed.substr(sp2 + 1));
        if (val.size() >= 2 && val.front() == '"' && val.back() == '"') val = val.substr(1, val.size() - 2);
        Json data = Json::object();
        data["flags"] = safeStoll(flags);
        data["tag"] = tag;
        data["value"] = val;
        body["data"] = data;
      } else {
        body["content"] = rec.value;
      }
    } else {
      body["content"] = rec.value;
    }
    std::string url = base + "/zones/" + rec.zoneId + "/dns_records";
    if (!recordId.empty()) url += "/" + recordId;
    auto r = call(method, url, jsonHeaders(), body.dump());
    if (!r.error.empty()) return transportError(r);
    Json j = Json::parseOr(r.body, Json::object());
    if (!j.at("success").asBool()) return apiError(j, r);
    return Result();
  }

  Result listZones(std::vector<Zone> &out, int perPage) {
    if (cred(cred_, "api_token").empty() && (cred(cred_, "api_key").empty() || cred(cred_, "email").empty())) {
      Result r;
      r.ok = false;
      r.error = "请填写 API Token，或同时填写邮箱与 Global API Key";
      return r;
    }
    for (int page = 1; page <= 500; ++page) {
      auto r = call("GET", std::string(base) + "/zones?per_page=" + std::to_string(perPage) + "&page=" +
                               std::to_string(page),
                    headers());
      if (!r.error.empty()) return transportError(r);
      Json j = Json::parseOr(r.body, Json::object());
      if (!j.at("success").asBool()) return apiError(j, r);
      auto arr = j.at("result").arr();
      for (auto &z : arr) {
        Zone zone;
        zone.domain = normalizeDomain(z.at("name").str());
        zone.zoneId = z.at("id").str();
        zone.status = z.at("status").str("active");
        for (auto &ns : z.at("name_servers").arr()) zone.nameServers.push_back(lower(ns.str()));
        if (!zone.domain.empty()) out.push_back(zone);
      }
      int totalPages = int(j.at("result_info").at("total_pages").asInt(1));
      if (arr.empty() || page >= totalPages) break;
    }
    return Result();
  }

  Result apiError(const Json &j, const HttpResponse &r) const {
    std::string msg;
    for (auto &e : j.at("errors").arr()) {
      if (!msg.empty()) msg += "; ";
      msg += e.at("message").str();
    }
    Result res = httpError(r, "Cloudflare");
    if (!msg.empty()) res.error = "Cloudflare：" + msg;
    return res;
  }
};

// ------------------------- Aliyun -------------------------

class Aliyun : public DnsProvider {
public:
  explicit Aliyun(Json c) : cred_(std::move(c)) {}
  std::string type() const override { return "aliyun"; }
  std::string displayName() const override { return "阿里云 DNS"; }

  Result testCredentials() override {
    std::vector<Zone> z;
    return describeDomains(z, 1);
  }
  Result listZones(std::vector<Zone> &out) override { return describeDomains(out, 100); }
  std::string recordZoneKey(const Zone &zone) const override { return zone.domain; }
  std::vector<std::string> unsupportedRecordFields() const override { return {"weight", "proxied"}; }

  Result listRecords(const Zone &zone, std::vector<Record> &out) override {
    for (int page = 1; page <= 500; ++page) {
      Json j;
      auto res = rpc("DescribeDomainRecords",
                     {{"DomainName", zone.domain}, {"PageNumber", std::to_string(page)}, {"PageSize", "100"}}, j);
      if (!res.ok) return res;
      auto arr = j.at("DomainRecords").at("Record").arr();
      for (auto &x : arr) {
        Record rec;
        rec.zoneId = zone.domain;
        rec.id = x.at("RecordId").str();
        rec.type = x.at("Type").str();
        rec.name = relativeTo(zone.domain, x.at("RR").str());
        rec.value = x.at("Value").str();
        rec.ttl = int(x.at("TTL").asInt());
        rec.priority = int(x.at("Priority").asInt());
        rec.line = x.at("Line").str();
        rec.weight = int(x.at("Weight").asInt());
        out.push_back(rec);
      }
      int64_t total = j.at("TotalCount").asInt();
      if (arr.empty() || int(arr.size()) < 100 || int64_t(out.size()) >= total) break;
    }
    return Result();
  }

  Result createRecord(const Record &rec) override {
    Json j;
    std::map<std::string, std::string> p = {{"DomainName", rec.zoneId}, {"RR", hostPart(rec.zoneId, rec.name)},
                                            {"Type", rec.type}, {"Value", rec.value}};
    if (rec.ttl > 0) p["TTL"] = std::to_string(rec.ttl);
    if (rec.priority > 0) p["Priority"] = std::to_string(rec.priority);
    if (!rec.line.empty()) p["Line"] = rec.line;
    return rpc("AddDomainRecord", p, j);
  }

  Result updateRecord(const Record &rec) override {
    Json j;
    std::map<std::string, std::string> p = {{"RecordId", rec.id}, {"RR", hostPart(rec.zoneId, rec.name)},
                                            {"Type", rec.type}, {"Value", rec.value}};
    if (rec.ttl > 0) p["TTL"] = std::to_string(rec.ttl);
    if (rec.priority > 0) p["Priority"] = std::to_string(rec.priority);
    if (!rec.line.empty()) p["Line"] = rec.line;
    return rpc("UpdateDomainRecord", p, j);
  }

  Result deleteRecord(const Zone &, const std::string &recordId) override {
    Json j;
    return rpc("DeleteDomainRecord", {{"RecordId", recordId}}, j);
  }

  Result addChallengeTxt(const std::string &domain, const std::string &value) override {
    std::vector<Zone> zones;
    auto res = listZones(zones);
    if (!res.ok) return res;
    const Zone *z = zoneFor(zones, challengeBase(domain));
    if (!z) return missing(domain);
    Record rec;
    rec.zoneId = z->domain;
    rec.type = "TXT";
    rec.name = challengeName(*z, challengeBase(domain));
    rec.value = value;
    rec.ttl = 600;
    return createRecord(rec);
  }

  Result removeChallengeTxt(const std::string &domain, const std::string &value) override {
    std::vector<Zone> zones;
    auto res = listZones(zones);
    if (!res.ok) return res;
    const Zone *z = zoneFor(zones, challengeBase(domain));
    if (!z) return Result();
    std::vector<Record> records;
    res = listRecords(*z, records);
    if (!res.ok) return res;
    std::string want = challengeName(*z, challengeBase(domain));
    for (auto &rec : records) {
      if (rec.type != "TXT" || rec.name != want || rec.value != value) continue;
      auto d = deleteRecord(*z, rec.id);
      if (!d.ok) return d;
    }
    return Result();
  }

private:
  Json cred_;

  Result missing(const std::string &domain) const {
    Result r;
    r.ok = false;
    r.error = "阿里云账号中未找到托管域名 " + domain;
    return r;
  }

  // "@" or a sub domain relative to the zone apex.
  static std::string hostPart(const std::string &zone, const std::string &name) {
    if (name == zone) return "@";
    if (name.size() > zone.size() && name.compare(name.size() - zone.size() - 1, zone.size() + 1, "." + zone) == 0)
      return name.substr(0, name.size() - zone.size() - 1);
    return name;
  }

  static std::string relativeTo(const std::string &zone, const std::string &rr) {
    if (rr == "@" || rr.empty()) return zone;
    return lower(rr) + "." + zone;
  }

  Result rpc(const std::string &action, const std::map<std::string, std::string> &params, Json &out) {
    std::string ak = cred(cred_, "access_key_id"), sk = cred(cred_, "access_key_secret");
    if (ak.empty() || sk.empty()) {
      Result r;
      r.ok = false;
      r.error = "请填写 AccessKey ID 与 AccessKey Secret";
      return r;
    }
    std::map<std::string, std::string> all = params;
    all["Action"] = action;
    all["Version"] = "2015-01-09";
    all["AccessKeyId"] = ak;
    all["Format"] = "JSON";
    all["SignatureMethod"] = "HMAC-SHA1";
    all["SignatureVersion"] = "1.0";
    all["SignatureNonce"] = util::randomHex(16);
    all["Timestamp"] = utcStamp("%Y-%m-%dT%H:%M:%SZ");
    std::string canonical;
    for (auto &[k, v] : all) {
      if (!canonical.empty()) canonical += "&";
      canonical += pctEncode(k) + "=" + pctEncode(v);
    }
    std::string toSign = "GET&" + pctEncode("/") + "&" + pctEncode(canonical);
    std::string sig = util::base64(hmacRaw(EVP_sha1(), sk + "&", toSign));
    std::string url = "https://alidns.aliyuncs.com/?" + canonical + "&Signature=" + pctEncode(sig);
    auto r = call("GET", url, {"Accept: application/json"});
    if (!r.error.empty()) return transportError(r);
    out = Json::parseOr(r.body, Json::object());
    if (out.contains("Code") && !out.at("Code").str().empty()) {
      Result res;
      res.ok = false;
      res.code = int(r.code);
      std::string code = out.at("Code").str();
      res.error = "阿里云：" + out.at("Message").str(code);
      if (code.find("Forbidden") != std::string::npos || code.find("Unauthorized") != std::string::npos ||
          code.find("SignatureDoesNotMatch") != std::string::npos)
        res.permission = true;
      if (code.find("Throttling") != std::string::npos) res.rateLimited = true;
      return res;
    }
    if (r.code >= 400) return httpError(r, "阿里云");
    return Result();
  }

  Result describeDomains(std::vector<Zone> &out, int pageSize) {
    for (int page = 1; page <= 500; ++page) {
      Json j;
      auto res = rpc("DescribeDomains", {{"PageNumber", std::to_string(page)}, {"PageSize", std::to_string(pageSize)}},
                     j);
      if (!res.ok) return res;
      auto arr = j.at("Domains").at("Domain").arr();
      for (auto &d : arr) {
        Zone z;
        z.domain = normalizeDomain(d.at("DomainName").str());
        z.zoneId = z.domain;
        z.status = d.at("Status").str("ENABLE");
        z.recordCount = d.at("RecordCount").asInt();
        for (auto &ns : d.at("DNServers").arr()) z.nameServers.push_back(lower(ns.str()));
        if (!z.domain.empty()) out.push_back(z);
      }
      int64_t total = j.at("TotalCount").asInt();
      if (arr.empty() || int(arr.size()) < pageSize || int64_t(out.size()) >= total) break;
    }
    return Result();
  }
};

// ------------------------- Tencent Cloud API 3.0 -------------------------

class TencentCloud : public DnsProvider {
public:
  explicit TencentCloud(Json c) : cred_(std::move(c)) {}
  std::string type() const override { return "tencentcloud"; }
  std::string displayName() const override { return "腾讯云 DNS"; }

  Result testCredentials() override {
    std::vector<Zone> z;
    return domainList(z, 1);
  }
  Result listZones(std::vector<Zone> &out) override { return domainList(out, 100); }
  std::string recordZoneKey(const Zone &zone) const override { return zone.domain; }
  std::vector<std::string> unsupportedRecordFields() const override { return {"weight", "proxied"}; }

  Result listRecords(const Zone &zone, std::vector<Record> &out) override {
    for (int offset = 0; offset < 50000; offset += 100) {
      Json payload = Json::object();
      payload["Domain"] = zone.domain;
      payload["Offset"] = offset;
      payload["Limit"] = 100;
      Json j;
      auto res = api("DescribeRecordList", payload, j);
      if (!res.ok) return res;
      auto arr = j.at("Response").at("RecordList").arr();
      for (auto &x : arr) {
        Record rec;
        rec.zoneId = zone.domain;
        rec.id = std::to_string(x.at("RecordId").asInt());
        rec.type = x.at("Type").str();
        std::string name = lower(x.at("Name").str());
        rec.name = (name == "@" || name.empty()) ? zone.domain : name + "." + zone.domain;
        rec.value = x.at("Value").str();
        rec.ttl = int(x.at("TTL").asInt());
        rec.priority = int(x.at("MX").asInt());
        rec.line = x.at("Line").str();
        rec.weight = int(x.at("Weight").asInt());
        out.push_back(rec);
      }
      if (arr.empty() || int(arr.size()) < 100) break;
    }
    return Result();
  }

  Result createRecord(const Record &rec) override {
    Json p = Json::object();
    p["Domain"] = rec.zoneId;
    p["SubDomain"] = subDomain(rec.zoneId, rec.name);
    p["RecordType"] = rec.type;
    p["RecordLine"] = rec.line.empty() ? "默认" : rec.line;
    p["Value"] = rec.value;
    if (rec.ttl > 0) p["TTL"] = rec.ttl;
    if (rec.priority > 0) p["MX"] = rec.priority;
    if (rec.weight > 0) p["Weight"] = rec.weight;
    Json j;
    return api("CreateRecord", p, j);
  }

  Result updateRecord(const Record &rec) override {
    Json p = Json::object();
    p["Domain"] = rec.zoneId;
    p["RecordId"] = safeStoll(rec.id);
    p["SubDomain"] = subDomain(rec.zoneId, rec.name);
    p["RecordType"] = rec.type;
    p["RecordLine"] = rec.line.empty() ? "默认" : rec.line;
    p["Value"] = rec.value;
    if (rec.ttl > 0) p["TTL"] = rec.ttl;
    if (rec.priority > 0) p["MX"] = rec.priority;
    if (rec.weight > 0) p["Weight"] = rec.weight;
    Json j;
    return api("ModifyRecord", p, j);
  }

  Result deleteRecord(const Zone &zone, const std::string &recordId) override {
    Json p = Json::object();
    p["Domain"] = zone.domain;
    p["RecordId"] = safeStoll(recordId);
    Json j;
    return api("DeleteRecord", p, j);
  }

  Result addChallengeTxt(const std::string &domain, const std::string &value) override {
    std::vector<Zone> zones;
    auto res = listZones(zones);
    if (!res.ok) return res;
    const Zone *z = zoneFor(zones, challengeBase(domain));
    if (!z) return missing(domain);
    Record rec;
    rec.zoneId = z->domain;
    rec.type = "TXT";
    rec.name = challengeName(*z, challengeBase(domain));
    rec.value = value;
    rec.ttl = 600;
    return createRecord(rec);
  }

  Result removeChallengeTxt(const std::string &domain, const std::string &value) override {
    std::vector<Zone> zones;
    auto res = listZones(zones);
    if (!res.ok) return res;
    const Zone *z = zoneFor(zones, challengeBase(domain));
    if (!z) return Result();
    std::vector<Record> records;
    res = listRecords(*z, records);
    if (!res.ok) return res;
    std::string want = challengeName(*z, challengeBase(domain));
    for (auto &rec : records) {
      if (rec.type != "TXT" || rec.name != want || rec.value != value) continue;
      auto d = deleteRecord(*z, rec.id);
      if (!d.ok) return d;
    }
    return Result();
  }

private:
  Json cred_;

  Result missing(const std::string &domain) const {
    Result r;
    r.ok = false;
    r.error = "腾讯云账号中未找到托管域名 " + domain;
    return r;
  }

  static std::string subDomain(const std::string &zone, const std::string &name) {
    if (name == zone) return "@";
    if (name.size() > zone.size() && name.compare(name.size() - zone.size() - 1, zone.size() + 1, "." + zone) == 0)
      return name.substr(0, name.size() - zone.size() - 1);
    return name;
  }

  Result api(const std::string &action, const Json &payload, Json &out) {
    std::string id = cred(cred_, "secret_id"), key = cred(cred_, "secret_key");
    if (id.empty() || key.empty()) {
      Result r;
      r.ok = false;
      r.error = "请填写 SecretId 与 SecretKey";
      return r;
    }
    static const std::string host = "dnspod.tencentcloudapi.com";
    static const std::string service = "dnspod";
    static const std::string version = "2021-03-23";
    std::string body = payload.dump();
    std::string timestamp = std::to_string(time(nullptr));
    std::string date = utcStamp("%Y-%m-%d");
    std::string canonicalHeaders = "content-type:application/json; charset=utf-8\nhost:" + host + "\nx-tc-action:" +
                                   lower(action) + "\n";
    std::string signedHeaders = "content-type;host;x-tc-action";
    std::string canonicalRequest = "POST\n/\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + sha256Hex(body);
    std::string credentialScope = date + "/" + service + "/tc3_request";
    std::string stringToSign =
        "TC3-HMAC-SHA256\n" + timestamp + "\n" + credentialScope + "\n" + sha256Hex(canonicalRequest);
    std::string kDate = hmacRaw(EVP_sha256(), "TC3" + key, date);
    std::string kService = hmacRaw(EVP_sha256(), kDate, service);
    std::string kSigning = hmacRaw(EVP_sha256(), kService, "tc3_request");
    std::string signature = hexOf(hmacRaw(EVP_sha256(), kSigning, stringToSign));
    std::string auth = "TC3-HMAC-SHA256 Credential=" + id + "/" + credentialScope + ", SignedHeaders=" + signedHeaders +
                       ", Signature=" + signature;
    std::vector<std::string> headers = {"Content-Type: application/json; charset=utf-8",
                                        "Host: " + host,
                                        "X-TC-Action: " + action,
                                        "X-TC-Version: " + version,
                                        "X-TC-Timestamp: " + timestamp,
                                        "Authorization: " + auth};
    auto r = call("POST", "https://" + host + "/", headers, body);
    if (!r.error.empty()) return transportError(r);
    out = Json::parseOr(r.body, Json::object());
    Json resp = out.at("Response");
    if (resp.contains("Error")) {
      Result res;
      res.ok = false;
      res.code = int(r.code);
      std::string code = resp.at("Error").at("Code").str();
      res.error = "腾讯云：" + resp.at("Error").at("Message").str(code);
      if (code.find("Unauthorized") != std::string::npos || code.find("AuthFailure") != std::string::npos ||
          code.find("Forbidden") != std::string::npos)
        res.permission = true;
      if (code.find("RequestLimitExceeded") != std::string::npos) res.rateLimited = true;
      return res;
    }
    if (r.code >= 400) return httpError(r, "腾讯云");
    return Result();
  }

  Result domainList(std::vector<Zone> &out, int limit) {
    for (int offset = 0; offset < 50000; offset += limit) {
      Json p = Json::object();
      p["Offset"] = offset;
      p["Limit"] = limit;
      Json j;
      auto res = api("DescribeDomainList", p, j);
      if (!res.ok) return res;
      Json resp = j.at("Response");
      auto arr = resp.at("DomainList").arr();
      for (auto &d : arr) {
        Zone z;
        z.domain = normalizeDomain(d.at("Name").str());
        z.zoneId = z.domain;
        z.status = d.at("Status").str("ENABLE");
        z.recordCount = d.at("RecordCount").asInt();
        for (auto &ns : d.at("NameServers").arr()) z.nameServers.push_back(lower(ns.str()));
        if (!z.domain.empty()) out.push_back(z);
      }
      int64_t total = resp.at("DomainCount").asInt();
      if (arr.empty() || int(arr.size()) < limit || int64_t(out.size()) >= total) break;
    }
    return Result();
  }
};

// ------------------------- Huawei Cloud -------------------------

class HuaweiCloud : public DnsProvider {
public:
  explicit HuaweiCloud(Json c) : cred_(std::move(c)) {}
  std::string type() const override { return "huaweicloud"; }
  std::string displayName() const override { return "华为云 DNS"; }

  Result testCredentials() override {
    std::vector<Zone> z;
    return zones(z, 1);
  }
  Result listZones(std::vector<Zone> &out) override { return zones(out, 500); }
  // Huawei keeps several values in one record set and has no line, weight,
  // priority or proxy switch: the priority is part of the MX / SRV value.
  std::vector<std::string> unsupportedRecordFields() const override {
    return {"line", "weight", "priority", "proxied"};
  }

  Result listRecords(const Zone &zone, std::vector<Record> &out) override {
    for (int offset = 0; offset < 100000; offset += 500) {
      std::string query = "limit=500&offset=" + std::to_string(offset);
      std::string path = "/v2/zones/" + zone.zoneId + "/recordsets";
      auto r = call("GET", "https://dns.myhuaweicloud.com" + path + "?" + query, sign("GET", path, query, ""));
      if (!r.error.empty()) return transportError(r);
      if (r.code >= 400) return apiError(r);
      Json j = Json::parseOr(r.body, Json::object());
      auto arr = j.at("recordsets").arr();
      for (auto &x : arr) {
        Record rec;
        rec.zoneId = zone.zoneId;
        rec.id = x.at("id").str();
        rec.type = x.at("type").str();
        rec.name = lower(x.at("name").str());
        if (!rec.name.empty() && rec.name.back() == '.') rec.name.pop_back();
        auto values = x.at("records").arr();
        for (auto &v : values) rec.values.push_back(v.str());
        rec.value = rec.values.empty() ? "" : rec.values[0];
        rec.ttl = int(x.at("ttl").asInt());
        out.push_back(rec);
      }
      if (arr.empty() || int(arr.size()) < 500) break;
    }
    return Result();
  }

  Result createRecord(const Record &rec) override { return write("POST", rec, ""); }
  Result updateRecord(const Record &rec) override { return write("PUT", rec, rec.id); }

  Result deleteRecord(const Zone &zone, const std::string &recordId) override {
    std::string path = "/v2/zones/" + zone.zoneId + "/recordsets/" + recordId;
    auto r = call("DELETE", "https://dns.myhuaweicloud.com" + path, sign("DELETE", path, "", ""));
    if (!r.error.empty()) return transportError(r);
    if (r.code >= 400) return apiError(r);
    return Result();
  }

  Result addChallengeTxt(const std::string &domain, const std::string &value) override {
    std::vector<Zone> zs;
    auto res = listZones(zs);
    if (!res.ok) return res;
    const Zone *z = zoneFor(zs, challengeBase(domain));
    if (!z) {
      Result r;
      r.ok = false;
      r.error = "华为云账号中未找到托管域名 " + domain;
      return r;
    }
    Record rec;
    rec.zoneId = z->zoneId;
    rec.type = "TXT";
    rec.name = challengeName(*z, challengeBase(domain));
    rec.value = value;
    rec.ttl = 300;
    return createRecord(rec);
  }

  Result removeChallengeTxt(const std::string &domain, const std::string &value) override {
    std::vector<Zone> zs;
    auto res = listZones(zs);
    if (!res.ok) return res;
    const Zone *z = zoneFor(zs, challengeBase(domain));
    if (!z) return Result();
    std::vector<Record> records;
    res = listRecords(*z, records);
    if (!res.ok) return res;
    std::string want = challengeName(*z, challengeBase(domain));
    for (auto &rec : records) {
      if (rec.type != "TXT" || rec.name != want || rec.value != value) continue;
      auto d = deleteRecord(*z, rec.id);
      if (!d.ok) return d;
    }
    return Result();
  }

private:
  Json cred_;

  Result write(const std::string &method, const Record &rec, const std::string &recordId) {
    Json body = Json::object();
    body["name"] = util::endsWith(rec.name, ".") ? rec.name : rec.name + ".";
    body["type"] = rec.type;
    body["ttl"] = rec.ttl > 0 ? rec.ttl : 300;
    Json vals = Json::array();
    // A record set keeps every value it already had unless the caller replaced
    // the whole set.
    if (!rec.values.empty()) {
      for (auto &v : rec.values) vals.push(v);
    } else {
      vals.push(rec.value);
    }
    body["records"] = vals;
    std::string path = "/v2/zones/" + rec.zoneId + "/recordsets";
    if (!recordId.empty()) path += "/" + recordId;
    auto r = call(method, "https://dns.myhuaweicloud.com" + path, sign(method, path, "", body.dump()), body.dump());
    if (!r.error.empty()) return transportError(r);
    if (r.code >= 400) return apiError(r);
    return Result();
  }

  std::vector<std::string> sign(const std::string &method, const std::string &path, const std::string &query,
                                const std::string &body) const {
    std::string ak = cred(cred_, "access_key"), sk = cred(cred_, "secret_key");
    if (ak.empty()) {
      ak = cred(cred_, "username");
      sk = cred(cred_, "password");
    }
    std::string date = utcStamp("%Y%m%dT%H%M%SZ");
    std::string canonicalQuery;
    if (!query.empty()) {
      std::vector<std::string> parts = util::split(query, '&');
      std::sort(parts.begin(), parts.end());
      for (size_t i = 0; i < parts.size(); ++i) {
        if (i) canonicalQuery += "&";
        canonicalQuery += parts[i];
      }
    }
    std::string canonicalHeaders = "host:dns.myhuaweicloud.com\nx-sdk-date:" + date + "\n";
    std::string signedHeaders = "host;x-sdk-date";
    std::string canonicalRequest =
        method + "\n" + path + "\n" + canonicalQuery + "\n" + canonicalHeaders + "\n" + signedHeaders + "\n" +
        sha256Hex(body);
    std::string stringToSign = "SDK-HMAC-SHA256\n" + date + "\n" + sha256Hex(canonicalRequest);
    std::string signature = hexOf(hmacRaw(EVP_sha256(), sk, stringToSign));
    return {"Host: dns.myhuaweicloud.com", "X-Sdk-Date: " + date, "Content-Type: application/json",
            "Authorization: SDK-HMAC-SHA256 Access=" + ak + ", SignedHeaders=" + signedHeaders +
                ", Signature=" + signature};
  }

  Result apiError(const HttpResponse &r) const {
    Result res = httpError(r, "华为云");
    std::string msg = Json::parseOr(r.body, Json::object()).at("message").str();
    if (!msg.empty()) res.error = "华为云：" + msg;
    return res;
  }

  Result zones(std::vector<Zone> &out, int limit) {
    std::string ak = cred(cred_, "access_key"), sk = cred(cred_, "secret_key");
    if (ak.empty()) {
      ak = cred(cred_, "username");
      sk = cred(cred_, "password");
    }
    if (ak.empty() || sk.empty()) {
      Result r;
      r.ok = false;
      r.error = "请填写华为云 AK/SK（或用户名与密码）";
      return r;
    }
    for (int offset = 0; offset < 100000; offset += limit) {
      std::string query = "limit=" + std::to_string(limit) + "&offset=" + std::to_string(offset) + "&type=public";
      auto r = call("GET", "https://dns.myhuaweicloud.com/v2/zones?" + query, sign("GET", "/v2/zones", query, ""));
      if (!r.error.empty()) return transportError(r);
      if (r.code >= 400) return apiError(r);
      Json j = Json::parseOr(r.body, Json::object());
      auto arr = j.at("zones").arr();
      for (auto &z : arr) {
        Zone zone;
        zone.domain = normalizeDomain(z.at("name").str());
        zone.zoneId = z.at("id").str();
        zone.status = z.at("status").str("ACTIVE");
        zone.recordCount = z.at("record_num").asInt();
        for (auto &ns : z.at("masters").arr()) zone.nameServers.push_back(lower(ns.str()));
        if (!zone.domain.empty()) out.push_back(zone);
      }
      if (arr.empty() || int(arr.size()) < limit) break;
    }
    return Result();
  }
};

// ------------------------- legacy DNSPod (dnsapi.cn) -------------------------

class DnsPodLegacy : public DnsProvider {
public:
  explicit DnsPodLegacy(Json c) : cred_(std::move(c)) {}
  std::string type() const override { return "dnspod"; }
  std::string displayName() const override { return "DNSPod（旧版接口）"; }

  Result testCredentials() override {
    std::vector<Zone> z;
    return list(z, 1);
  }
  Result listZones(std::vector<Zone> &out) override { return list(out, 100); }
  std::string recordZoneKey(const Zone &zone) const override { return zone.domain; }
  std::vector<std::string> unsupportedRecordFields() const override { return {"proxied"}; }

  Result listRecords(const Zone &zone, std::vector<Record> &out) override {
    for (int offset = 0; offset < 50000; offset += 3000) {
      Json j;
      std::string code;
      auto res = postForm("Record.List",
                          {{"domain", zone.domain}, {"offset", std::to_string(offset)}, {"length", "3000"}}, j, code);
      if (!res.ok) {
        // DNSPod returns status.code == "10" when the zone has no records.
        if (code == "10") return Result();
        return res;
      }
      auto arr = j.at("records").arr();
      for (auto &x : arr) {
        Record rec;
        rec.zoneId = zone.domain;
        const Json &idVal = x.at("id");
        rec.id = idVal.isString() ? idVal.str() : std::to_string(idVal.asInt());
        rec.type = x.at("type").str();
        std::string name = lower(x.at("name").str());
        rec.name = (name == "@" || name.empty()) ? zone.domain : name + "." + zone.domain;
        rec.value = x.at("value").str();
        rec.ttl = int(x.at("ttl").asInt());
        rec.priority = int(x.at("mx").asInt());
        rec.line = x.at("line").str();
        rec.weight = int(x.at("weight").asInt());
        out.push_back(rec);
      }
      if (arr.empty() || int(arr.size()) < 3000) break;
    }
    return Result();
  }

  Result createRecord(const Record &rec) override {
    Json j;
    std::string code;
    std::map<std::string, std::string> p = {{"domain", rec.zoneId},
                                            {"sub_domain", subDomain(rec.zoneId, rec.name)},
                                            {"record_type", rec.type},
                                            {"record_line", rec.line.empty() ? "默认" : rec.line},
                                            {"value", rec.value}};
    if (rec.ttl > 0) p["ttl"] = std::to_string(rec.ttl);
    if (rec.priority > 0) p["mx"] = std::to_string(rec.priority);
    if (rec.weight > 0) p["weight"] = std::to_string(rec.weight);
    return postForm("Record.Create", p, j, code);
  }

  Result updateRecord(const Record &rec) override {
    Json j;
    std::string code;
    std::map<std::string, std::string> p = {{"domain", rec.zoneId},
                                            {"record_id", rec.id},
                                            {"sub_domain", subDomain(rec.zoneId, rec.name)},
                                            {"record_type", rec.type},
                                            {"record_line", rec.line.empty() ? "默认" : rec.line},
                                            {"value", rec.value}};
    if (rec.ttl > 0) p["ttl"] = std::to_string(rec.ttl);
    if (rec.priority > 0) p["mx"] = std::to_string(rec.priority);
    if (rec.weight > 0) p["weight"] = std::to_string(rec.weight);
    return postForm("Record.Modify", p, j, code);
  }

  Result deleteRecord(const Zone &zone, const std::string &recordId) override {
    Json j;
    std::string code;
    return postForm("Record.Remove", {{"domain", zone.domain}, {"record_id", recordId}}, j, code);
  }

  Result addChallengeTxt(const std::string &domain, const std::string &value) override {
    std::vector<Zone> zones;
    auto res = listZones(zones);
    if (!res.ok) return res;
    const Zone *z = zoneFor(zones, challengeBase(domain));
    if (!z) {
      Result r;
      r.ok = false;
      r.error = "DNSPod 账号中未找到托管域名 " + domain;
      return r;
    }
    Record rec;
    rec.zoneId = z->domain;
    rec.type = "TXT";
    rec.name = challengeName(*z, challengeBase(domain));
    rec.value = value;
    rec.ttl = 600;
    return createRecord(rec);
  }

  Result removeChallengeTxt(const std::string &domain, const std::string &value) override {
    std::vector<Zone> zones;
    auto res = listZones(zones);
    if (!res.ok) return res;
    const Zone *z = zoneFor(zones, challengeBase(domain));
    if (!z) return Result();
    std::vector<Record> records;
    res = listRecords(*z, records);
    if (!res.ok) return res;
    std::string want = challengeName(*z, challengeBase(domain));
    for (auto &rec : records) {
      if (rec.type != "TXT" || rec.name != want || rec.value != value) continue;
      auto d = deleteRecord(*z, rec.id);
      if (!d.ok) return d;
    }
    return Result();
  }

private:
  Json cred_;

  static std::string subDomain(const std::string &zone, const std::string &name) {
    if (name == zone) return "@";
    if (name.size() > zone.size() && name.compare(name.size() - zone.size() - 1, zone.size() + 1, "." + zone) == 0)
      return name.substr(0, name.size() - zone.size() - 1);
    return name;
  }

  Result postForm(const std::string &endpoint, const std::map<std::string, std::string> &params, Json &out,
                  std::string &codeOut) {
    codeOut.clear();
    std::string id = cred(cred_, "login_token_id"), token = cred(cred_, "login_token");
    if (id.empty() || token.empty()) {
      Result r;
      r.ok = false;
      r.error = "请填写 DNSPod 的 ID 与 Token";
      return r;
    }
    std::string post = "login_token=" + util::urlEncode(id + "," + token) + "&format=json&lang=cn";
    for (auto &[k, v] : params) post += "&" + util::urlEncode(k) + "=" + util::urlEncode(v);
    auto r = call("POST", "https://dnsapi.cn/" + endpoint, {"Content-Type: application/x-www-form-urlencoded"}, post);
    if (!r.error.empty()) return transportError(r);
    out = Json::parseOr(r.body, Json::object());
    codeOut = out.at("status").at("code").str();
    if (codeOut != "1") {
      Result res;
      res.ok = false;
      res.code = int(r.code);
      res.error = "DNSPod：" + out.at("status").at("message").str();
      if (res.error.find("权限") != std::string::npos || res.error.find("登录") != std::string::npos)
        res.permission = true;
      return res;
    }
    return Result();
  }

  Result list(std::vector<Zone> &out, int length) {
    for (int offset = 0; offset < 50000; offset += length) {
      Json j;
      std::string code;
      auto res = postForm("Domain.List", {{"offset", std::to_string(offset)}, {"length", std::to_string(length)}}, j,
                          code);
      if (!res.ok) return res;
      auto arr = j.at("domains").arr();
      for (auto &d : arr) {
        Zone z;
        z.domain = normalizeDomain(d.at("name").str());
        z.zoneId = z.domain;
        z.status = d.at("status").str();
        if (!z.domain.empty()) out.push_back(z);
      }
      if (arr.empty() || int(arr.size()) < length) break;
    }
    return Result();
  }
};

// ------------------------- GoDaddy -------------------------

class GoDaddy : public DnsProvider {
public:
  explicit GoDaddy(Json c) : cred_(std::move(c)) {}
  std::string type() const override { return "godaddy"; }
  std::string displayName() const override { return "GoDaddy"; }

  Result testCredentials() override {
    std::vector<Zone> z;
    return list(z, 1);
  }
  Result listZones(std::vector<Zone> &out) override { return list(out, 500); }
  std::string recordZoneKey(const Zone &zone) const override { return zone.domain; }
  std::vector<std::string> unsupportedRecordFields() const override { return {"line", "weight", "proxied"}; }

  Result listRecords(const Zone &zone, std::vector<Record> &out) override {
    std::string key = cred(cred_, "api_key"), secret = cred(cred_, "api_secret");
    if (key.empty() || secret.empty()) {
      Result r;
      r.ok = false;
      r.error = "请填写 GoDaddy 的 API Key 与 API Secret";
      return r;
    }
    // Group records sharing (type, subName) into a single record set preserving insertion order.
    std::map<std::string, size_t> indexByKey;
    for (int offset = 0; offset < 100000; offset += 500) {
      std::string url = "https://api.godaddy.com/v1/domains/" + util::urlEncode(zone.domain) +
                        "/records?limit=500&offset=" + std::to_string(offset);
      auto r = call("GET", url, authHeaders(false));
      if (!r.error.empty()) return transportError(r);
      if (r.code >= 400) return httpError(r, "GoDaddy");
      Json j = Json::parseOr(r.body, Json());
      if (!j.isArray()) {
        Result res;
        res.ok = false;
        res.error = "GoDaddy 返回了无法解析的响应";
        return res;
      }
      auto arr = j.arr();
      for (auto &x : arr) {
        std::string type = x.at("type").str();
        std::string sub = lower(x.at("name").str());
        if (sub.empty()) sub = "@";
        std::string val = x.at("data").str();
        if (type == "SRV") {
          std::string svc = x.at("service").str();
          std::string proto = x.at("protocol").str();
          if (!svc.empty() && !proto.empty()) {
            sub = lower(svc + "." + proto + (sub == "@" ? "" : "." + sub));
          }
          val = std::to_string(x.at("weight").asInt()) + " " + std::to_string(x.at("port").asInt()) + " " + val;
        }
        std::string id = type + ":" + sub;
        auto it = indexByKey.find(id);
        if (it == indexByKey.end()) {
          Record rec;
          rec.zoneId = zone.domain;
          rec.id = id;
          rec.type = type;
          rec.name = (sub == "@") ? zone.domain : sub + "." + zone.domain;
          rec.ttl = int(x.at("ttl").asInt());
          rec.priority = int(x.at("priority").asInt());
          rec.value = val;
          rec.values.push_back(val);
          indexByKey[id] = out.size();
          out.push_back(std::move(rec));
        } else {
          out[it->second].values.push_back(val);
        }
      }
      if (arr.empty() || int(arr.size()) < 500) break;
    }
    return Result();
  }

  Result createRecord(const Record &rec) override {
    std::string key = cred(cred_, "api_key"), secret = cred(cred_, "api_secret");
    if (key.empty() || secret.empty()) {
      Result r;
      r.ok = false;
      r.error = "请填写 GoDaddy 的 API Key 与 API Secret";
      return r;
    }
    std::string sub = subDomain(rec.zoneId, rec.name);
    Json items = Json::array();
    items.push(toGoDaddyItem(rec, sub, rec.value));
    std::string url = "https://api.godaddy.com/v1/domains/" + util::urlEncode(rec.zoneId) + "/records";
    auto r = call("PATCH", url, authHeaders(true), items.dump());
    if (!r.error.empty()) return transportError(r);
    if (r.code >= 400) return httpError(r, "GoDaddy");
    return Result();
  }

  Result updateRecord(const Record &rec) override {
    std::string key = cred(cred_, "api_key"), secret = cred(cred_, "api_secret");
    if (key.empty() || secret.empty()) {
      Result r;
      r.ok = false;
      r.error = "请填写 GoDaddy 的 API Key 与 API Secret";
      return r;
    }
    std::string oldType, oldSub;
    parseRecordId(rec.id, oldType, oldSub);
    std::string newSub = subDomain(rec.zoneId, rec.name);
    Json items = Json::array();
    if (!rec.values.empty()) {
      for (auto &v : rec.values) items.push(toGoDaddyItem(rec, newSub, v));
    } else {
      items.push(toGoDaddyItem(rec, newSub, rec.value));
    }
    if (!oldType.empty() && !oldSub.empty() && (oldType != rec.type || oldSub != newSub)) {
      std::string patchUrl = "https://api.godaddy.com/v1/domains/" + util::urlEncode(rec.zoneId) + "/records";
      auto pr = call("PATCH", patchUrl, authHeaders(true), items.dump());
      if (!pr.error.empty()) return transportError(pr);
      if (pr.code >= 400) return httpError(pr, "GoDaddy");
      std::string delUrl = "https://api.godaddy.com/v1/domains/" + util::urlEncode(rec.zoneId) + "/records/" +
                           util::urlEncode(oldType) + "/" + util::urlEncode(oldSub);
      auto dr = call("DELETE", delUrl, authHeaders(false));
      if (!dr.error.empty()) return transportError(dr);
      if (dr.code >= 400) return httpError(dr, "GoDaddy");
      return Result();
    }
    std::string url = "https://api.godaddy.com/v1/domains/" + util::urlEncode(rec.zoneId) + "/records/" +
                      util::urlEncode(rec.type) + "/" + util::urlEncode(newSub);
    auto r = call("PUT", url, authHeaders(true), items.dump());
    if (!r.error.empty()) return transportError(r);
    if (r.code >= 400) return httpError(r, "GoDaddy");
    return Result();
  }

  Result deleteRecord(const Zone &zone, const std::string &recordId) override {
    std::string key = cred(cred_, "api_key"), secret = cred(cred_, "api_secret");
    if (key.empty() || secret.empty()) {
      Result r;
      r.ok = false;
      r.error = "请填写 GoDaddy 的 API Key 与 API Secret";
      return r;
    }
    std::string oldType, oldSub;
    parseRecordId(recordId, oldType, oldSub);
    if (oldType.empty() || oldSub.empty()) {
      Result r;
      r.ok = false;
      r.error = "GoDaddy 记录编号无效";
      return r;
    }
    std::string url = "https://api.godaddy.com/v1/domains/" + util::urlEncode(zone.domain) + "/records/" +
                      util::urlEncode(oldType) + "/" + util::urlEncode(oldSub);
    auto r = call("DELETE", url, authHeaders(false));
    if (!r.error.empty()) return transportError(r);
    if (r.code >= 400) return httpError(r, "GoDaddy");
    return Result();
  }

  Result addChallengeTxt(const std::string &domain, const std::string &value) override {
    std::vector<Zone> zones;
    auto res = listZones(zones);
    if (!res.ok) return res;
    const Zone *z = zoneFor(zones, challengeBase(domain));
    if (!z) {
      Result r;
      r.ok = false;
      r.error = "GoDaddy 账号中未找到托管域名 " + domain;
      return r;
    }
    Record rec;
    rec.zoneId = z->domain;
    rec.type = "TXT";
    rec.name = challengeName(*z, challengeBase(domain));
    rec.value = value;
    rec.ttl = 600;
    return createRecord(rec);
  }

  Result removeChallengeTxt(const std::string &domain, const std::string &value) override {
    std::vector<Zone> zones;
    auto res = listZones(zones);
    if (!res.ok) return res;
    const Zone *z = zoneFor(zones, challengeBase(domain));
    if (!z) return Result();
    std::vector<Record> records;
    res = listRecords(*z, records);
    if (!res.ok) return res;
    std::string want = challengeName(*z, challengeBase(domain));
    for (auto &rec : records) {
      if (rec.type != "TXT" || rec.name != want) continue;
      if (rec.values.size() > 1) {
        std::vector<std::string> remaining;
        bool removed = false;
        for (auto &v : rec.values) {
          if (!removed && v == value) {
            removed = true;
            continue;
          }
          remaining.push_back(v);
        }
        if (!removed) continue;
        if (!remaining.empty()) {
          Record upd = rec;
          upd.values = remaining;
          upd.value = remaining.front();
          auto u = updateRecord(upd);
          if (!u.ok) return u;
          continue;
        }
      } else if (rec.value != value) {
        continue;
      }
      auto d = deleteRecord(*z, rec.id);
      if (!d.ok) return d;
    }
    return Result();
  }

private:
  Json cred_;

  std::vector<std::string> authHeaders(bool json) const {
    std::string key = cred(cred_, "api_key"), secret = cred(cred_, "api_secret");
    std::vector<std::string> h = {"Authorization: sso-key " + key + ":" + secret, "Accept: application/json"};
    if (json) h.push_back("Content-Type: application/json");
    return h;
  }

  static std::string subDomain(const std::string &zone, const std::string &name) {
    if (name == zone) return "@";
    if (name.size() > zone.size() && name.compare(name.size() - zone.size() - 1, zone.size() + 1, "." + zone) == 0)
      return name.substr(0, name.size() - zone.size() - 1);
    return name;
  }

  static void parseRecordId(const std::string &id, std::string &typeOut, std::string &subOut) {
    auto pos = id.find(':');
    if (pos == std::string::npos) {
      typeOut.clear();
      subOut.clear();
      return;
    }
    typeOut = id.substr(0, pos);
    subOut = id.substr(pos + 1);
  }

  static Json toGoDaddyItem(const Record &rec, const std::string &subName, const std::string &val) {
    Json item = Json::object();
    item["type"] = rec.type;
    item["name"] = subName;
    item["data"] = val;
    item["ttl"] = rec.ttl > 0 ? rec.ttl : 600;
    if (rec.type == "MX") {
      item["priority"] = rec.priority;
    } else if (rec.type == "SRV") {
      auto parts = util::split(util::trim(val), ' ');
      if (parts.size() == 3) {
        item["priority"] = rec.priority;
        item["weight"] = safeStoll(parts[0]);
        item["port"] = safeStoll(parts[1]);
        item["data"] = parts[2];
      }
      auto nameParts = util::split(subName, '.');
      if (nameParts.size() >= 2 && !nameParts[0].empty() && nameParts[0][0] == '_' && !nameParts[1].empty() &&
          nameParts[1][0] == '_') {
        item["service"] = nameParts[0];
        item["protocol"] = nameParts[1];
        if (nameParts.size() > 2) {
          std::string rest;
          for (size_t i = 2; i < nameParts.size(); ++i) {
            if (!rest.empty()) rest += ".";
            rest += nameParts[i];
          }
          item["name"] = rest;
        } else {
          item["name"] = "@";
        }
      }
    }
    return item;
  }

  Result list(std::vector<Zone> &out, int limit) {
    std::string key = cred(cred_, "api_key"), secret = cred(cred_, "api_secret");
    if (key.empty() || secret.empty()) {
      Result r;
      r.ok = false;
      r.error = "请填写 GoDaddy 的 API Key 与 API Secret";
      return r;
    }
    for (int offset = 0; offset < 100000; offset += limit) {
      auto r = call("GET",
                    "https://api.godaddy.com/v1/domains?limit=" + std::to_string(limit) + "&offset=" +
                        std::to_string(offset) + "&statuses=ACTIVE",
                    authHeaders(false));
      if (!r.error.empty()) return transportError(r);
      if (r.code >= 400) return httpError(r, "GoDaddy");
      Json j = Json::parseOr(r.body, Json());
      if (!j.isArray()) {
        Result res;
        res.ok = false;
        res.error = "GoDaddy 返回了无法解析的响应";
        return res;
      }
      auto arr = j.arr();
      for (auto &d : arr) {
        Zone z;
        z.domain = normalizeDomain(d.at("domain").str());
        z.zoneId = z.domain;
        z.status = d.at("status").str("ACTIVE");
        if (!z.domain.empty()) out.push_back(z);
      }
      if (arr.empty() || int(arr.size()) < limit) break;
    }
    return Result();
  }
};

} // namespace

// ------------------------- public API -------------------------

void setHttp(HttpFn fn) { g_http = std::move(fn); }
HttpFn defaultHttp() { return curlHttp; }

Result DnsProvider::unsupported(const std::string &what) const {
  Result r;
  r.ok = false;
  r.error = displayName() + " 不支持" + what;
  return r;
}

Result DnsProvider::listRecords(const Zone &, std::vector<Record> &) { return unsupported("解析记录查询"); }
Result DnsProvider::createRecord(const Record &) { return unsupported("新增解析记录"); }
Result DnsProvider::updateRecord(const Record &) { return unsupported("修改解析记录"); }
Result DnsProvider::deleteRecord(const Zone &, const std::string &) { return unsupported("删除解析记录"); }
Result DnsProvider::addChallengeTxt(const std::string &, const std::string &) { return unsupported("DNS-01 验证记录"); }
Result DnsProvider::removeChallengeTxt(const std::string &, const std::string &) { return unsupported("DNS-01 验证记录"); }

std::unique_ptr<DnsProvider> makeProvider(const std::string &type, const Json &credentials) {
  if (!credentials.isObject()) return nullptr;
  if (type == "cloudflare") return std::make_unique<Cloudflare>(credentials);
  if (type == "aliyun") return std::make_unique<Aliyun>(credentials);
  if (type == "tencentcloud") return std::make_unique<TencentCloud>(credentials);
  if (type == "huaweicloud") return std::make_unique<HuaweiCloud>(credentials);
  if (type == "dnspod") return std::make_unique<DnsPodLegacy>(credentials);
  if (type == "godaddy") return std::make_unique<GoDaddy>(credentials);
  return nullptr;
}

std::string normalizeDomain(const std::string &raw) {
  std::string d = lower(util::trim(raw));
  while (!d.empty() && d.back() == '.') d.pop_back();
  if (d.empty() || d.size() > 253) return "";
  bool ascii = true;
  for (unsigned char c : d)
    if (c >= 0x80) {
      ascii = false;
      break;
    }
  if (!ascii) {
    // Internationalised names are stored and compared in their punycode form
    // so every provider and the certificate store agree on one spelling.
    auto r = util::execArgs({"idn2", d}, 5);
    d = lower(util::trim(r.out));
    if (r.code != 0 || d.empty() || d.size() > 253) return "";
  }
  for (char c : d)
    if (!(isalnum((unsigned char)c) || c == '.' || c == '-' || c == '_')) return "";
  if (d.front() == '.' || d.back() == '.') return "";
  return d;
}

bool validDomain(const std::string &domain) {
  if (domain.empty() || domain.size() > 253) return false;
  auto labels = util::split(domain, '.', true);
  if (labels.size() < 2) return false;
  for (auto &l : labels) {
    if (l.empty() || l.size() > 63) return false;
    if (l.front() == '-' || l.back() == '-') return false;
    for (char c : l)
      if (!(isalnum((unsigned char)c) || c == '-' || c == '_')) return false;
  }
  return true;
}

std::string hmacSha256Hex(const std::string &key, const std::string &data) {
  return hexOf(hmacRaw(EVP_sha256(), key, data));
}

std::string sha256Hex(const std::string &data) {
  unsigned char out[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
  EVP_DigestUpdate(ctx, data.data(), data.size());
  EVP_DigestFinal_ex(ctx, out, &len);
  EVP_MD_CTX_free(ctx);
  return hexOf(std::string(reinterpret_cast<char *>(out), len));
}

} // namespace panel::dns
