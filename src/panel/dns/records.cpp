#include "records.hpp"
#include "credentials.hpp"
#include "store.hpp"
#include "util.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <map>
#include <set>

namespace panel::dns {

namespace {

std::string lowerStr(std::string s) {
  for (auto &c : s) c = char(tolower((unsigned char)c));
  return s;
}

std::string upperStr(std::string s) {
  for (auto &c : s) c = char(toupper((unsigned char)c));
  return s;
}

bool validIpv4(const std::string &v) {
  in_addr addr{};
  return inet_pton(AF_INET, v.c_str(), &addr) == 1;
}

bool validIpv6(const std::string &v) {
  in6_addr addr{};
  return inet_pton(AF_INET6, v.c_str(), &addr) == 1;
}

bool validHost(const std::string &raw) {
  std::string v = lowerStr(util::trim(raw));
  while (!v.empty() && v.back() == '.') v.pop_back();
  if (v.empty() || v.size() > 253) return false;
  if (v.front() == '.' || v.find("..") != std::string::npos) return false;
  for (auto &label : util::split(v, '.')) {
    if (label.empty() || label.size() > 63) return false;
    if (label.front() == '-' || label.back() == '-') return false;
    for (char c : label)
      if (!(isalnum((unsigned char)c) || c == '-' || c == '_')) return false;
  }
  return true;
}

Zone providerZone(const ZoneRef &zone) {
  Zone z;
  z.domain = zone.domain;
  z.zoneId = zone.zoneId;
  return z;
}

std::unique_ptr<DnsProvider> providerFor(const ZoneRef &zone, std::string &err) {
  auto rows = db().query("SELECT * FROM dns_accounts WHERE id=?", {zone.accountId});
  if (rows.empty()) {
    err = "DNS 账号不存在";
    return nullptr;
  }
  auto provider = makeProvider(rows[0].get("type"), loadCredentials(rows[0]));
  if (!provider) {
    err = "不支持的 DNS 服务商类型：" + rows[0].get("type");
    return nullptr;
  }
  if (!provider->supportsRecords()) {
    err = provider->displayName() + " 不支持解析记录管理（仅用于证书签发）";
    return nullptr;
  }
  return provider;
}

void cacheRow(const ZoneRef &zone, const Record &rec) {
  Json vals = Json::array();
  if (!rec.values.empty()) {
    for (auto &v : rec.values) vals.push(v);
  } else {
    vals.push(rec.value);
  }
  db().insert("INSERT OR REPLACE INTO dns_records(zone_id,account_id,record_id,type,name,value,ttl,priority,line,"
              "weight,proxied,status,updated_at,values_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              {zone.id, zone.accountId, rec.id, upperStr(rec.type), lowerStr(rec.name), rec.value,
               std::to_string(rec.ttl), std::to_string(rec.priority), rec.line, std::to_string(rec.weight),
               std::to_string(rec.proxied), "active", std::to_string(util::nowSec()), vals.dump()});
}

Record rowToRecord(const Db::Row &r) {
  Record rec;
  rec.id = r.get("record_id");
  rec.zoneId = r.get("zone_id");
  rec.type = r.get("type");
  rec.name = r.get("name");
  rec.value = r.get("value");
  rec.ttl = int(r.getInt("ttl"));
  rec.priority = int(r.getInt("priority"));
  rec.line = r.get("line");
  rec.weight = int(r.getInt("weight"));
  rec.proxied = int(r.getInt("proxied", -1));
  std::string valuesJson = r.get("values_json");
  if (!valuesJson.empty()) {
    Json arr = Json::parseOr(valuesJson, Json::array());
    for (auto &v : arr.arr()) rec.values.push_back(v.str());
    if (rec.value.empty() && !rec.values.empty()) rec.value = rec.values.front();
  }
  return rec;
}

} // namespace

bool loadZone(const std::string &zoneRowId, ZoneRef &out, std::string &err) {
  auto rows = db().query("SELECT z.*, a.type AS account_type FROM dns_zones z "
                         "LEFT JOIN dns_accounts a ON a.id=z.account_id WHERE z.id=?",
                         {zoneRowId});
  if (rows.empty()) {
    err = "域名不存在";
    return false;
  }
  out.id = rows[0].get("id");
  out.accountId = rows[0].get("account_id");
  out.domain = lowerStr(rows[0].get("domain"));
  out.zoneId = rows[0].get("zone_id");
  out.provider = rows[0].get("account_type", rows[0].get("provider"));
  out.authoritative = rows[0].getInt("authoritative") == 1;
  out.lost = rows[0].getInt("lost") == 1;
  out.recordsSyncedAt = rows[0].getInt("records_synced_at");
  if (out.provider.empty()) {
    err = "域名未关联 DNS 账号";
    return false;
  }
  return true;
}

bool findZoneForHost(const std::string &fqdn, ZoneRef &out, std::string &err) {
  std::string host = lowerStr(util::trim(fqdn));
  while (!host.empty() && host.back() == '.') host.pop_back();
  if (host.empty()) {
    err = "缺少域名";
    return false;
  }
  std::string bestId, bestDomain;
  for (auto &r : db().query("SELECT id,domain FROM dns_zones WHERE lost=0 AND authoritative=1")) {
    std::string d = lowerStr(r.get("domain"));
    bool match = host == d || util::endsWith(host, "." + d);
    if (match && d.size() > bestDomain.size()) {
      bestDomain = d;
      bestId = r.get("id");
    }
  }
  if (bestId.empty()) {
    err = "域名 " + host + " 未托管在已同步的 DNS 账号中";
    return false;
  }
  return loadZone(bestId, out, err);
}

bool supportedRecordType(const std::string &type) {
  static const std::set<std::string> kTypes = {"A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"};
  return kTypes.count(upperStr(util::trim(type))) > 0;
}

std::string normalizeRecordName(const ZoneRef &zone, const std::string &raw, std::string &err) {
  std::string n = lowerStr(util::trim(raw));
  while (!n.empty() && n.back() == '.') n.pop_back();
  if (n.empty() || n == "@") return zone.domain;
  if (n == zone.domain || util::endsWith(n, "." + zone.domain)) return n;
  if (n.find('.') == std::string::npos) return n + "." + zone.domain;
  err = "记录名称 " + n + " 不属于域名 " + zone.domain;
  return "";
}

bool validateRecord(const ZoneRef &zone, const Record &rec, std::string &err) {
  std::string type = upperStr(util::trim(rec.type));
  if (!supportedRecordType(type)) {
    err = "不支持的记录类型：" + rec.type;
    return false;
  }
  if (rec.name.empty()) {
    err = "记录名称不能为空";
    return false;
  }
  std::string nameErr;
  std::string fqdn = normalizeRecordName(zone, rec.name, nameErr);
  if (fqdn.empty()) {
    err = nameErr;
    return false;
  }
  std::string value = util::trim(rec.value);
  if (value.empty()) {
    err = "记录值不能为空";
    return false;
  }
  if (value.size() > 4096) {
    err = "记录值过长";
    return false;
  }
  if (type == "A" && !validIpv4(value)) {
    err = "A 记录的值必须是 IPv4 地址";
    return false;
  }
  if (type == "AAAA" && !validIpv6(value)) {
    err = "AAAA 记录的值必须是 IPv6 地址";
    return false;
  }
  if ((type == "CNAME" || type == "NS") && !validHost(value)) {
    err = type + " 记录的值必须是域名";
    return false;
  }
  if (type == "MX") {
    // Providers without a priority field keep it inside the value.
    auto fields = unsupportedFields(zone);
    bool priorityInValue = std::find(fields.begin(), fields.end(), "priority") != fields.end();
    if (priorityInValue) {
      auto parts = util::split(value, ' ');
      if (parts.size() != 2 || parts[0].empty() || parts[0].size() > 5 ||
          parts[0].find_first_not_of("0123456789") != std::string::npos || std::stoi(parts[0]) > 65535 ||
          !validHost(parts[1])) {
        err = "MX 记录的值应写成“优先级 主机名”，例如 10 mail.example.com";
        return false;
      }
    } else if (!validHost(value)) {
      err = "MX 记录的值必须是域名";
      return false;
    }
  }
  if (type == "SRV") {
    auto parts = util::split(value, ' ');
    auto fields = unsupportedFields(zone);
    bool priorityInValue = std::find(fields.begin(), fields.end(), "priority") != fields.end();
    size_t want = priorityInValue ? 4 : 3;
    if (parts.size() != want) {
      err = priorityInValue ? "SRV 记录的值应写成“优先级 权重 端口 目标”"
                            : "SRV 记录的值应写成“权重 端口 目标”，优先级请填在优先级字段";
      return false;
    }
    for (size_t i = 0; i < want - 1; ++i)
      if (parts[i].find_first_not_of("0123456789") != std::string::npos) {
        err = "SRV 记录的优先级、权重与端口必须是数字";
        return false;
      }
    if (!validHost(parts[want - 1])) {
      err = "SRV 记录的目标必须是域名";
      return false;
    }
  }
  if (type == "CAA") {
    auto parts = util::split(value, ' ');
    if (parts.size() < 3 || parts[0].find_first_not_of("0123456789") != std::string::npos) {
      err = "CAA 记录的值应写成“标志 标签 值”，例如 0 issue \"letsencrypt.org\"";
      return false;
    }
  }
  bool isCloudflare = lowerStr(zone.provider) == "cloudflare";
  bool validTtl = rec.ttl == 0 || (isCloudflare && rec.ttl == 1) || (rec.ttl >= 60 && rec.ttl <= 86400);
  if (!validTtl) {
    err = isCloudflare ? "TTL 需为 0 或 1（自动）或 60 到 86400 之间的秒数"
                       : "TTL 需为 0（使用服务商默认）或 60 到 86400 之间的秒数";
    return false;
  }
  if (rec.priority < 0 || rec.priority > 65535) {
    err = "优先级需在 0 到 65535 之间";
    return false;
  }
  if (rec.weight < 0 || rec.weight > 65535) {
    err = "权重需在 0 到 65535 之间";
    return false;
  }
  return true;
}

std::vector<std::string> unsupportedFields(const ZoneRef &zone) {
  std::string err;
  auto provider = providerFor(zone, err);
  if (!provider) return {};
  return provider->unsupportedRecordFields();
}

bool supportsRecords(const ZoneRef &zone) {
  auto rows = db().query("SELECT * FROM dns_accounts WHERE id=?", {zone.accountId});
  if (rows.empty()) return false;
  auto provider = makeProvider(rows[0].get("type"), loadCredentials(rows[0]));
  return provider && provider->supportsRecords();
}

bool refreshRecords(const ZoneRef &zone, std::vector<Record> &out, std::string &err) {
  auto provider = providerFor(zone, err);
  if (!provider) return false;
  std::vector<Record> records;
  Result res = provider->listRecords(providerZone(zone), records);
  if (!res.ok) {
    err = res.error;
    return false;
  }
  size_t totalCount = 0;
  for (auto &rec : records) totalCount += std::max<size_t>(1, rec.values.size());
  // Replace the cached rows atomically so concurrent readers never observe a
  // half-refreshed zone. Hold the database lock across all statements.
  db().transaction([&] {
    db().insert("DELETE FROM dns_records WHERE zone_id=?", {zone.id});
    for (auto &rec : records) {
      rec.name = lowerStr(rec.name);
      while (!rec.name.empty() && rec.name.back() == '.') rec.name.pop_back();
      cacheRow(zone, rec);
    }
    db().insert("UPDATE dns_zones SET record_count=?, records_synced_at=? WHERE id=?",
                {std::to_string(totalCount), std::to_string(util::nowSec()), zone.id});
    return 0;
  });
  out = records;
  return true;
}

std::vector<Record> cachedRecords(const ZoneRef &zone) {
  std::vector<Record> out;
  for (auto &r : db().query("SELECT * FROM dns_records WHERE zone_id=? ORDER BY name,type,value", {zone.id}))
    out.push_back(rowToRecord(r));
  return out;
}

bool createRecord(const ZoneRef &zone, const Record &rec, const std::string &user, std::string &err) {
  if (!validateRecord(zone, rec, err)) return false;
  auto provider = providerFor(zone, err);
  if (!provider) return false;
  Record r = rec;
  r.type = upperStr(util::trim(rec.type));
  std::string nameErr;
  r.name = normalizeRecordName(zone, rec.name, nameErr);
  if (r.name.empty()) {
    err = nameErr;
    return false;
  }
  r.value = util::trim(rec.value);
  r.zoneId = provider->recordZoneKey(providerZone(zone));
  Result res = provider->createRecord(r);
  if (!res.ok) {
    err = res.error;
    return false;
  }
  recordHistory(zone, "create", Record(), r, user);
  return true;
}

bool updateRecord(const ZoneRef &zone, const Record &rec, const std::string &oldValue, const std::string &user,
                  std::string &err) {
  if (rec.id.empty()) {
    err = "缺少记录编号";
    return false;
  }
  if (!validateRecord(zone, rec, err)) return false;
  auto provider = providerFor(zone, err);
  if (!provider) return false;
  Record r = rec;
  r.type = upperStr(util::trim(rec.type));
  std::string nameErr;
  r.name = normalizeRecordName(zone, rec.name, nameErr);
  if (r.name.empty()) {
    err = nameErr;
    return false;
  }
  r.value = util::trim(rec.value);
  Zone pz = providerZone(zone);
  r.zoneId = provider->recordZoneKey(pz);
  // Keep the sibling values of a provider side record set.
  std::vector<Record> current;
  if (provider->listRecords(pz, current).ok) {
    for (auto &c : current) {
      if (c.id != rec.id) continue;
      std::string previous = oldValue.empty() ? c.value : oldValue;
      if (c.values.size() < 2) break;
      if (upperStr(c.type) != r.type || lowerStr(c.name) != r.name) {
        err = "该记录集包含多个值，不能直接修改名称或类型；请删除该值后新增记录";
        return false;
      }
      std::vector<std::string> merged;
      bool replaced = false;
      for (auto &v : c.values) {
        if (!replaced && v == previous) {
          merged.push_back(r.value);
          replaced = true;
        } else {
          merged.push_back(v);
        }
      }
      if (!replaced) {
        err = "该记录集包含多个值，未找到待修改的值，已取消以避免覆盖其他值";
        return false;
      }
      r.values = merged;
      break;
    }
  }
  Result res = provider->updateRecord(r);
  if (!res.ok) {
    err = res.error;
    return false;
  }
  Record before = rec;
  before.value = oldValue.empty() ? rec.value : oldValue;
  recordHistory(zone, "update", before, r, user);
  return true;
}

bool deleteRecord(const ZoneRef &zone, const std::string &recordId, const std::string &value,
                  const std::string &user, std::string &err) {
  if (recordId.empty()) {
    err = "缺少记录编号";
    return false;
  }
  auto provider = providerFor(zone, err);
  if (!provider) return false;
  Zone pz = providerZone(zone);
  std::vector<Record> current;
  Record target;
  bool found = false;
  if (provider->listRecords(pz, current).ok) {
    for (auto &c : current)
      if (c.id == recordId) {
        target = c;
        found = true;
        break;
      }
  }
  // A record set with several values only loses the value that was deleted.
  if (found && target.values.size() > 1 && !value.empty()) {
    std::vector<std::string> remaining;
    bool removed = false;
    for (auto &v : target.values) {
      if (!removed && v == value) {
        removed = true;
        continue;
      }
      remaining.push_back(v);
    }
    if (!removed) {
      err = "未在该记录集中找到待删除的值";
      return false;
    }
    if (!remaining.empty()) {
      Record r = target;
      r.values = remaining;
      r.value = remaining.front();
      r.zoneId = provider->recordZoneKey(pz);
      Result res = provider->updateRecord(r);
      if (!res.ok) {
        err = res.error;
        return false;
      }
      recordHistory(zone, "delete-value", target, r, user);
      return true;
    }
  }
  Result res = provider->deleteRecord(pz, recordId);
  if (!res.ok) {
    err = res.error;
    return false;
  }
  recordHistory(zone, "delete", found ? target : Record(), Record(), user);
  return true;
}

std::vector<Conflict> detectConflicts(const std::vector<Record> &existing, const Record &rec,
                                      const std::string &ignoreRecordId) {
  std::vector<Conflict> out;
  std::string type = upperStr(util::trim(rec.type));
  std::string name = lowerStr(util::trim(rec.name));
  std::string value = lowerStr(util::trim(rec.value));
  for (auto &e : existing) {
    if (!ignoreRecordId.empty() && e.id == ignoreRecordId) continue;
    if (lowerStr(e.name) != name) continue;
    std::string eType = upperStr(e.type);
    if ((type == "CNAME" && eType != "CNAME") || (eType == "CNAME" && type != "CNAME")) {
      Conflict c;
      c.kind = "cname";
      c.detail = name + " 已存在 " + eType + " 记录，CNAME 不能与其他记录共存";
      out.push_back(c);
      continue;
    }
    if (eType == type && lowerStr(e.value) == value && e.line == rec.line) {
      Conflict c;
      c.kind = "duplicate";
      c.detail = name + " 已存在相同的 " + type + " 记录";
      out.push_back(c);
    }
  }
  return out;
}

ResolveResult resolveCheck(const std::string &fqdn, const std::string &type) {
  ResolveResult out;
  std::string t = upperStr(util::trim(type));
  if (t.empty()) t = "A";
  std::string host = lowerStr(util::trim(fqdn));
  while (!host.empty() && host.back() == '.') host.pop_back();
  if (host.empty()) {
    out.error = "缺少域名";
    return out;
  }
  auto r = util::exec("dig +short " + util::shellEscapeArg(t) + " " + util::shellEscapeArg(host) + " 2>/dev/null", 10);
  if (r.code == 0) {
    for (auto &line : util::splitLines(r.out)) {
      std::string v = util::trim(line);
      if (!v.empty()) out.values.push_back(v);
    }
    if (!out.values.empty()) {
      out.ok = true;
      return out;
    }
  }
  auto r2 = util::exec("nslookup -type=" + util::shellEscapeArg(t) + " " + util::shellEscapeArg(host) + " 2>/dev/null", 10);
  if (r2.code == 0) {
    bool inAnswer = false;
    for (auto &line : util::splitLines(r2.out)) {
      std::string lt = util::lower(util::trim(line));
      if (lt.find("non-authoritative") != std::string::npos || lt.rfind("name:", 0) == 0) {
        inAnswer = true;
        continue;
      }
      auto pos = line.find(" = ");
      if (pos != std::string::npos) {
        std::string v = util::trim(line.substr(pos + 3));
        if (!v.empty()) out.values.push_back(v);
        continue;
      }
      // GNU/BIND nslookup prints "Address: 1.2.3.4" in the answer section.
      if (inAnswer && lt.rfind("address:", 0) == 0) {
        std::string v = util::trim(line.substr(8));
        if (!v.empty()) out.values.push_back(v);
      }
    }
    if (!out.values.empty()) {
      out.ok = true;
      return out;
    }
  }
  out.error = "未查询到解析结果（可能尚未生效，或本机缺少 dig / nslookup）";
  return out;
}

bool replaceAddress(const ZoneRef &zone, const std::string &oldIp, const std::string &newIp, bool dryRun,
                    ReplaceSummary &out, std::string &err) {
  std::string oldValue = util::trim(oldIp), newValue = util::trim(newIp);
  if (oldValue.empty() || newValue.empty()) {
    err = "请填写原地址与新地址";
    return false;
  }
  if (!validIpv4(newValue) && !validIpv6(newValue)) {
    err = "新地址必须是有效的 IP";
    return false;
  }
  std::vector<Record> records;
  if (!refreshRecords(zone, records, err)) return false;
  auto provider = providerFor(zone, err);
  if (!provider) return false;
  Zone pz = providerZone(zone);
  for (auto &rec : records) {
    std::string type = upperStr(rec.type);
    if (type != "A" && type != "AAAA") continue;
    bool hasMatch = false;
    if (!rec.values.empty()) {
      for (auto &v : rec.values)
        if (util::trim(v) == oldValue) hasMatch = true;
    } else {
      hasMatch = (rec.value == oldValue);
    }
    if (!hasMatch) continue;
    out.matched++;
    if (dryRun) continue;
    if ((type == "A" && !validIpv4(newValue)) || (type == "AAAA" && !validIpv6(newValue))) {
      out.errors.push_back(rec.name + "：" + type + " 记录不能替换为不同地址族的 IP");
      continue;
    }
    Record r = rec;
    // Keep sibling values of a multi-value record set; only swap the old IP.
    if (!r.values.empty()) {
      for (auto &v : r.values)
        if (util::trim(v) == oldValue) v = newValue;
      r.value = util::trim(r.values.front());
    } else {
      r.value = newValue;
    }
    r.zoneId = provider->recordZoneKey(pz);
    Result res = provider->updateRecord(r);
    if (!res.ok) {
      out.errors.push_back(rec.name + "：" + res.error);
      continue;
    }
    recordHistory(zone, "replace-ip", rec, r, "system");
    out.changed++;
  }
  return true;
}

Json createSiteRecords(const std::set<std::string> &hosts, const std::string &ip, const std::string &user) {
  Json result = Json::object();
  result["created"] = Json::array();
  result["existing"] = Json::array();
  result["errors"] = Json::array();
  result["count"] = 0;
  auto &errors = result["errors"];
  const auto address = util::trim(ip);
  in6_addr target{};
  const bool v6 = inet_pton(AF_INET6, address.c_str(), &target) == 1;
  if (address.find('\0') != std::string::npos || (!v6 && !validIpv4(address))) {
    errors.push("请提供有效的服务器 IP");
    return result;
  }
  const std::string type = v6 ? "AAAA" : "A";
  struct ZoneState {
    std::vector<Record> records;
    std::string error;
  };
  std::map<std::string, ZoneState> zones;
  for (const auto &host : hosts) {
    try {
      if (host.starts_with("*.")) {
        errors.push(host + "：请在 DNS 管理中单独设置泛域名解析");
        continue;
      }
      ZoneRef zone;
      std::string err;
      if (!findZoneForHost(host, zone, err)) {
        errors.push(err);
        continue;
      }
      auto [it, first] = zones.try_emplace(zone.id);
      auto &state = it->second;
      if (first) {
        state.error = "读取 DNS 记录失败";
        if (refreshRecords(zone, state.records, err)) state.error.clear();
        else if (!err.empty()) state.error = err;
      }
      if (!state.error.empty()) {
        errors.push(host + "：" + state.error);
        continue;
      }
      bool matched = false, conflict = false;
      for (const auto &record : state.records) {
        if (record.name != host) continue;
        if (record.type == "CNAME") conflict = true;
        if (record.type != type) continue;
        in6_addr current{};
        const bool same = v6 ? inet_pton(AF_INET6, record.value.c_str(), &current) == 1 &&
                                   std::memcmp(&target, &current, sizeof(target)) == 0
                             : record.value == address;
        if (same && record.values.size() <= 1) matched = true;
        else conflict = true;
      }
      if (conflict) {
        errors.push(host + "：已存在其他 " + type + " 地址或 CNAME，请在 DNS 管理中确认");
      } else if (matched) {
        result["existing"].push(host);
      } else {
        Record rec;
        rec.type = type;
        rec.name = host;
        rec.value = address;
        if (createRecord(zone, rec, user, err)) result["created"].push(host);
        else errors.push(host + "：" + err);
      }
    } catch (const std::exception &e) {
      // The website has already been created. Report DNS failures separately.
      errors.push(host + "：" + e.what());
    }
  }
  result["count"] = int(result.at("created").size());
  return result;
}

void recordHistory(const ZoneRef &zone, const std::string &action, const Record &before, const Record &after,
                   const std::string &user) {
  Json b = Json::object();
  b["type"] = before.type;
  b["name"] = before.name;
  b["value"] = before.value;
  b["ttl"] = before.ttl;
  b["priority"] = before.priority;
  b["line"] = before.line;
  b["weight"] = before.weight;
  b["proxied"] = before.proxied;
  Json a = Json::object();
  a["type"] = after.type;
  a["name"] = after.name;
  a["value"] = after.value;
  a["ttl"] = after.ttl;
  a["priority"] = after.priority;
  a["line"] = after.line;
  a["weight"] = after.weight;
  a["proxied"] = after.proxied;
  db().insert("INSERT INTO dns_record_history(zone_id,account_id,record_id,action,name,type,before,after,user,t) "
              "VALUES(?,?,?,?,?,?,?,?,?,?)",
              {zone.id, zone.accountId, after.id.empty() ? before.id : after.id, action, after.name.empty() ? before.name : after.name,
               after.type.empty() ? before.type : after.type, b.dump(), a.dump(), user,
               std::to_string(util::nowSec())});
}

} // namespace panel::dns
