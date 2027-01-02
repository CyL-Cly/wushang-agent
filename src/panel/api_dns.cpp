// DNS accounts, zone synchronisation and the certificate centre.
#include "api.hpp"
#include "api_dns_auto.hpp"
#include "auth/auth.hpp"
#include "core/audit.hpp"
#include "dns/automation.hpp"
#include "dns/catalog.hpp"
#include "dns/credentials.hpp"
#include "dns/provider.hpp"
#include "dns/records.hpp"
#include "dns/sync.hpp"
#include "ssl/cert.hpp"
#include "ssl/issue.hpp"
#include "sites/web.hpp"
#include <algorithm>
#include <filesystem>
#include <map>
#include <set>
#include <unistd.h>

namespace fs = std::filesystem;

namespace panel {
namespace {

using dns::Provider;

constexpr const char *kSslCron = "/etc/cron.d/wushang-panel-ssl";
constexpr const char *kSslTimer = "/etc/systemd/system/wushang-panel-ssl.timer";
constexpr const char *kSslService = "/etc/systemd/system/wushang-panel-ssl.service";

// Accepts both numeric and string identifiers in request bodies.
std::string idOf(const Json &body, const char *key) {
  const Json &v = body.at(key);
  if (v.isNumber()) return std::to_string(v.asInt());
  return util::trim(v.str());
}

// ------------------------- accounts -------------------------

Json accountCred(const Db::Row &r) { return dns::loadCredentials(r); }

void storeCred(const std::string &id, const Json &cred) {
  try {
    dns::storeCredentials(id, cred);
  } catch (const std::exception &e) {
    fail(e.what(), 500);
  }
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
  const Provider *p = dns::findProvider(r.get("type"));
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

// Background sync of one account; the task kind is registered in
// src/panel/dns/sync.cpp so a restart can resume it.
std::shared_ptr<Task> startSyncTask(const std::string &accountId, const std::string &user) {
  Json payload = Json::object();
  payload["account_id"] = accountId;
  TaskOptions opt;
  opt.lockKey = "dns-sync:" + accountId;
  opt.payload = payload.dump();
  opt.resumable = true;
  opt.user = user;
  return startTask(
      "同步域名（账号 " + accountId + "）", "dns-sync",
      [accountId, user](Task &t) {
        dns::SyncSummary summary;
        std::string err;
        t.append("同步账号 " + accountId + " 的托管域名…");
        if (!dns::syncAccount(accountId, summary, err)) {
          t.append("同步失败：" + err);
          return 1;
        }
        t.append(summary.message);
        // Only domains the operator explicitly enabled for auto-issue get a
        // certificate task; freshly synced domains stay untouched until they
        // are picked in the domain selection dialog.
        int created = ssl::planAutoIssue(accountId, user);
        if (created > 0) t.append("已创建 " + std::to_string(created) + " 个证书任务");
        return 0;
      },
      opt);
}

Response dnsProviders(Request &req) {
  (void)req;
  Json arr = Json::array();
  for (auto &p : dns::providers()) {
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
  const Provider *p = dns::findProvider(type);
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
  if (type == "cloudflare" && dns::credOf(clean, "api_token").empty() &&
      (dns::credOf(clean, "api_key").empty() || dns::credOf(clean, "email").empty()))
    fail("请填写 API Token，或同时填写邮箱与 Global API Key");
  if (type == "generic") {
    check(!dns::pluginFor(*p, clean).empty(), "插件名无效（仅允许字母、数字、下划线与连字符）");
    check(!dns::envFor(*p, clean).empty(), "请至少填写一条环境变量（KEY=VALUE）");
  }
  if (type == "huaweicloud") {
    bool ak = !dns::credOf(clean, "access_key").empty() && !dns::credOf(clean, "secret_key").empty();
    bool user = !dns::credOf(clean, "username").empty() && !dns::credOf(clean, "password").empty();
    check(ak || user, "请填写华为云 AK/SK（推荐），或用户名与密码");
  }
  std::string remark = util::trim(body.at("remark").str());
  int64_t id = db().insert("INSERT INTO dns_accounts(name,type,credentials,remark,created) VALUES(?,?,?,?,?)",
                           {name, type, "", remark, std::to_string(util::nowSec())});
  storeCred(std::to_string(id), clean);
  auditLog("dns.account.add", "dns_account:" + std::to_string(id), "ok", name, &req);
  // First sync right after the account is stored.
  auto syncTask = startSyncTask(std::to_string(id), req.user);
  Json out = accountJson(loadAccount(std::to_string(id)));
  if (syncTask) out["sync_task"] = taskToJson(*syncTask);
  return Response::ok(out);
}

Response dnsAccountUpdate(Request &req) {
  std::string id = req.param("id");
  auto row = loadAccount(id);
  const Provider *p = dns::findProvider(row.get("type"));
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
  // Rotated credentials may reach different zones: re-sync in the background.
  auto syncTask = startSyncTask(id, req.user);
  Json out = accountJson(loadAccount(id));
  if (syncTask) out["sync_task"] = taskToJson(*syncTask);
  return Response::ok(out);
}

Response dnsAccountSync(Request &req) {
  std::string id = req.param("id");
  loadAccount(id);
  auto task = startSyncTask(id, req.user);
  check(task != nullptr, "该账号的同步任务正在执行");
  return Response::ok(taskToJson(*task));
}

Response dnsAccountDel(Request &req) {
  std::string id = req.param("id");
  loadAccount(id);
  auto certs = db().query("SELECT COUNT(*) AS n FROM dns_certs WHERE account_id=?", {id});
  int64_t n = certs.empty() ? 0 : certs[0].getInt("n");
  bool force = req.queryParam("force") == "1";
  check(n == 0 || force, "该账号下仍有 " + std::to_string(n) + " 张证书，请先删除或迁移后再移除账号");
  db().transaction([&] {
    if (force) {
      db().insert("DELETE FROM certificate_bindings WHERE cert_id IN (SELECT id FROM dns_certs WHERE account_id=?)",
                  {id});
      db().insert("DELETE FROM certificate_versions WHERE cert_id IN (SELECT id FROM dns_certs WHERE account_id=?)",
                  {id});
      db().insert("DELETE FROM renewal_history WHERE cert_id IN (SELECT id FROM dns_certs WHERE account_id=?)", {id});
      db().insert("DELETE FROM dns_certs WHERE account_id=?", {id});
      db().insert("DELETE FROM acme_orders WHERE account_id=?", {id});
    }
    db().insert("DELETE FROM dns_records WHERE account_id=? OR zone_id IN (SELECT id FROM dns_zones WHERE account_id=?)",
                {id, id});
    db().insert("DELETE FROM dns_record_history WHERE account_id=? OR zone_id IN (SELECT id FROM dns_zones WHERE account_id=?)",
                {id, id});
    db().insert("DELETE FROM dns_zones WHERE account_id=?", {id});
    db().insert("DELETE FROM dns_accounts WHERE id=?", {id});
    return 0;
  });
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
  const Provider *p = dns::findProvider(type);
  check(p, "不支持的 DNS 服务商类型");
  Json data = Json::object();
  if (!p->canList) {
    data["ok"] = true;
    data["can_list"] = false;
    data["count"] = 0;
    data["message"] = "该服务商不支持自动查询域名，保存后可在申请证书时手动填写域名";
    return Response::ok(data);
  }
  auto provider = dns::makeProvider(type, cred);
  check(provider != nullptr, "该服务商暂不支持自动查询域名");
  std::vector<dns::Zone> zones;
  dns::Result res = provider->listZones(zones);
  if (!res.ok) fail("连接失败：" + res.error);
  Json names = Json::array();
  for (auto &z : zones) names.push(z.domain);
  data["ok"] = true;
  data["can_list"] = true;
  data["count"] = static_cast<int64_t>(zones.size());
  data["domains"] = names;
  return Response::ok(data);
}

Response dnsDomains(Request &req) {
  std::string id = req.queryParam("account_id");
  check(!id.empty(), "缺少 account_id");
  auto row = loadAccount(id);
  const Provider *p = dns::findProvider(row.get("type"));
  check(p, "不支持的 DNS 服务商类型");
  auto provider = dns::makeProvider(row.get("type"), accountCred(row));
  check(provider != nullptr, "该服务商暂不支持自动查询域名");
  std::vector<dns::Zone> zones;
  dns::Result res = provider->listZones(zones);
  if (!res.ok) fail(res.error);
  Json arr = Json::array();
  for (auto &z : zones) {
    Json o = Json::object();
    o["domain"] = z.domain;
    o["status"] = z.status;
    o["zone_id"] = z.zoneId;
    o["record_count"] = z.recordCount;
    auto cert = db().query("SELECT status,expires FROM dns_certs WHERE domain=?", {z.domain});
    o["cert_status"] = cert.empty() ? "" : cert[0].get("status");
    o["cert_expires"] = cert.empty() ? 0 : cert[0].getInt("expires");
    arr.push(o);
  }
  Json data = Json::object();
  data["account"] = accountJson(row);
  data["domains"] = arr;
  return Response::ok(data);
}

Response dnsZones(Request &req) {
  std::string accountId = req.queryParam("account_id");
  std::string sql = "SELECT z.*, a.name AS account_name FROM dns_zones z LEFT JOIN dns_accounts a ON a.id=z.account_id";
  std::vector<std::string> params;
  if (!accountId.empty()) {
    sql += " WHERE z.account_id=?";
    params.push_back(accountId);
  }
  sql += " ORDER BY z.domain, z.account_id";
  Json arr = Json::array();
  for (auto &r : db().query(sql, params)) {
    Json o = Json::object();
    o["id"] = r.getInt("id");
    o["account_id"] = r.getInt("account_id");
    o["account_name"] = r.get("account_name");
    o["domain"] = r.get("domain");
    o["zone_id"] = r.get("zone_id");
    o["provider"] = r.get("provider");
    o["status"] = r.get("status");
    o["authoritative"] = r.getInt("authoritative") == 1;
    o["auto_issue"] = r.getInt("auto_issue") == 1;
    o["lost"] = r.getInt("lost") == 1;
    o["synced_at"] = r.getInt("synced_at");
    o["records_synced_at"] = r.getInt("records_synced_at");
    o["record_count"] = r.getInt("record_count");
    std::string ptype = r.get("provider");
    o["supports_records"] = ptype != "generic" && dns::findProvider(ptype) != nullptr;
    Json ns = Json::array();
    for (auto &n : util::split(r.get("name_servers"), ','))
      if (!n.empty()) ns.push(n);
    o["name_servers"] = ns;
    auto cert = db().query("SELECT status,expires FROM dns_certs WHERE domain=?", {r.get("domain")});
    o["cert_status"] = cert.empty() ? "" : cert[0].get("status");
    o["cert_expires"] = cert.empty() ? 0 : cert[0].getInt("expires");
    arr.push(o);
  }
  return Response::ok(arr);
}

Response dnsZoneUpdate(Request &req) {
  std::string id = req.param("id");
  auto rows = db().query("SELECT * FROM dns_zones WHERE id=?", {id});
  check(!rows.empty(), "域名不存在", 404);
  auto body = req.json();
  int issueTasks = 0;
  std::vector<std::string> issueTaskIds;
  if (body.contains("auto_issue")) {
    bool enabled = body.at("auto_issue").asBool();
    db().insert("UPDATE dns_zones SET auto_issue=? WHERE id=?", {enabled ? "1" : "0", id});
    // Turning auto-issue on has to schedule certificates right away. The
    // renewal loop only revisits certificates that already exist, so without
    // this call nothing would ever happen for a freshly enabled domain.
    if (enabled && rows[0].getInt("lost") == 0 && rows[0].getInt("authoritative") == 1) {
      std::string accountId = rows[0].get("account_id");
      if (!accountId.empty()) issueTasks = ssl::planAutoIssue(accountId, req.user, &issueTaskIds);
    }
    std::string detail = std::string("自动签发 ") + (enabled ? "开启" : "关闭");
    if (issueTasks > 0) detail += "，创建 " + std::to_string(issueTasks) + " 个证书任务";
    auditLog("dns.zone.update", "dns_zone:" + id, "ok", detail, &req);
  }
  Json o = Json::object();
  o["ok"] = true;
  o["issue_tasks"] = issueTasks;
  Json ids = Json::array();
  for (const auto &tid : issueTaskIds) ids.push(tid);
  o["issue_task_ids"] = ids;
  return Response::ok(o);
}

// ------------------------- records -------------------------

Json recordJson(const dns::Record &r) {
  Json o = Json::object();
  o["record_id"] = r.id;
  o["type"] = r.type;
  o["name"] = r.name;
  o["value"] = r.value;
  o["ttl"] = r.ttl;
  o["priority"] = r.priority;
  o["line"] = r.line;
  o["weight"] = r.weight;
  o["proxied"] = r.proxied;
  Json vals = Json::array();
  for (auto &v : r.values) vals.push(v);
  o["values"] = vals;
  return o;
}

dns::Record recordFromJson(const Json &j) {
  dns::Record r;
  r.id = util::trim(j.at("record_id").str());
  r.type = util::upper(util::trim(j.at("type").str()));
  r.name = j.at("name").str();
  r.value = j.at("value").str();
  r.ttl = int(j.at("ttl").asInt());
  r.priority = int(j.at("priority").asInt());
  r.line = j.at("line").str();
  r.weight = int(j.at("weight").asInt());
  if (j.contains("proxied") && !j.at("proxied").isNull()) r.proxied = j.at("proxied").asBool() ? 1 : 0;
  return r;
}

Json zoneJson(const dns::ZoneRef &zone) {
  Json o = Json::object();
  o["id"] = zone.id;
  o["account_id"] = zone.accountId;
  o["domain"] = zone.domain;
  o["provider"] = zone.provider;
  o["authoritative"] = zone.authoritative;
  o["lost"] = zone.lost;
  o["supports_records"] = dns::supportsRecords(zone);
  o["records_synced_at"] = zone.recordsSyncedAt;
  Json unsupported = Json::array();
  for (auto &f : dns::unsupportedFields(zone)) unsupported.push(f);
  o["unsupported_fields"] = unsupported;
  return o;
}

dns::ZoneRef zoneOf(const Request &req, const Json &body) {
  std::string id = body.contains("zone_id") ? idOf(body, "zone_id") : req.queryParam("zone_id");
  check(!id.empty(), "缺少 zone_id");
  dns::ZoneRef zone;
  std::string err;
  bool loaded = dns::loadZone(id, zone, err);
  check(loaded, err, 404);
  return zone;
}

Json conflictsJson(const std::vector<dns::Conflict> &conflicts) {
  Json arr = Json::array();
  for (auto &c : conflicts) {
    Json o = Json::object();
    o["kind"] = c.kind;
    o["detail"] = c.detail;
    arr.push(o);
  }
  return arr;
}

bool matchesFilter(const dns::Record &r, const std::string &type, const std::string &line, const std::string &q) {
  if (!type.empty() && util::upper(r.type) != type) return false;
  if (!line.empty() && r.line != line) return false;
  if (!q.empty()) {
    bool match = util::lower(r.name).find(q) != std::string::npos ||
                 util::lower(r.value).find(q) != std::string::npos;
    if (!match) {
      for (auto &v : r.values) {
        if (util::lower(v).find(q) != std::string::npos) {
          match = true;
          break;
        }
      }
    }
    if (!match) return false;
  }
  return true;
}

Response dnsRecords(Request &req) {
  dns::ZoneRef zone = zoneOf(req, Json::object());
  std::vector<dns::Record> records;
  std::string err;
  if (req.queryParam("refresh") == "1") {
    bool ok = dns::refreshRecords(zone, records, err);
    check(ok, err);
    zone.recordsSyncedAt = util::nowSec();
  } else {
    records = dns::cachedRecords(zone);
    if (req.queryParam("cache_only") != "1" && records.empty() && zone.recordsSyncedAt == 0 &&
        dns::supportsRecords(zone)) {
      bool ok = dns::refreshRecords(zone, records, err);
      check(ok, err);
      zone.recordsSyncedAt = util::nowSec();
    }
  }
  std::string type = util::upper(util::trim(req.queryParam("type")));
  std::string line = req.queryParam("line");
  std::string q = util::lower(util::trim(req.queryParam("q")));
  Json arr = Json::array();
  for (auto &r : records)
    if (matchesFilter(r, type, line, q)) arr.push(recordJson(r));
  Json data = Json::object();
  data["zone"] = zoneJson(zone);
  data["records"] = arr;
  return Response::ok(data);
}

Response dnsRecordsSync(Request &req) {
  dns::ZoneRef zone = zoneOf(req, req.json());
  std::vector<dns::Record> records;
  std::string err;
  bool ok = dns::refreshRecords(zone, records, err);
  check(ok, err);
  Json arr = Json::array();
  for (auto &r : records) arr.push(recordJson(r));
  Json data = Json::object();
  data["zone"] = zoneJson(zone);
  data["records"] = arr;
  data["count"] = static_cast<int64_t>(records.size());
  auditLog("dns.record.sync", "dns_zone:" + zone.id, "ok", std::to_string(records.size()) + " 条记录", &req);
  return Response::ok(data);
}

Response dnsRecordAdd(Request &req) {
  auto body = req.json();
  dns::ZoneRef zone = zoneOf(req, body);
  dns::Record rec = recordFromJson(body);
  std::string err;
  bool valid = dns::validateRecord(zone, rec, err);
  if (!valid) fail(err);
  std::string nameErr;
  rec.name = dns::normalizeRecordName(zone, rec.name, nameErr);
  check(!rec.name.empty(), nameErr);
  auto conflicts = dns::detectConflicts(dns::cachedRecords(zone), rec, "");
  if (body.at("dry_run").asBool()) {
    Json data = Json::object();
    data["dry_run"] = true;
    data["record"] = recordJson(rec);
    data["conflicts"] = conflictsJson(conflicts);
    return Response::ok(data);
  }
  bool created = dns::createRecord(zone, rec, req.user, err);
  check(created, err);
  auditLog("dns.record.create", "dns_zone:" + zone.id, "ok", rec.type + " " + rec.name + " -> " + rec.value, &req);
  std::vector<dns::Record> records;
  dns::refreshRecords(zone, records, err);
  Json data = Json::object();
  data["record"] = recordJson(rec);
  data["conflicts"] = conflictsJson(conflicts);
  return Response::ok(data);
}

Response dnsRecordUpdate(Request &req) {
  auto body = req.json();
  dns::ZoneRef zone = zoneOf(req, body);
  dns::Record rec = recordFromJson(body);
  if (rec.id.empty()) rec.id = req.param("id");
  std::string err;
  bool valid = dns::validateRecord(zone, rec, err);
  if (!valid) fail(err);
  std::string nameErr;
  rec.name = dns::normalizeRecordName(zone, rec.name, nameErr);
  check(!rec.name.empty(), nameErr);
  auto conflicts = dns::detectConflicts(dns::cachedRecords(zone), rec, rec.id);
  if (body.at("dry_run").asBool()) {
    Json data = Json::object();
    data["dry_run"] = true;
    data["record"] = recordJson(rec);
    data["conflicts"] = conflictsJson(conflicts);
    return Response::ok(data);
  }
  bool updated = dns::updateRecord(zone, rec, body.at("old_value").str(), req.user, err);
  check(updated, err);
  auditLog("dns.record.update", "dns_zone:" + zone.id, "ok", rec.type + " " + rec.name + " -> " + rec.value, &req);
  std::vector<dns::Record> records;
  dns::refreshRecords(zone, records, err);
  Json data = Json::object();
  data["record"] = recordJson(rec);
  data["conflicts"] = conflictsJson(conflicts);
  return Response::ok(data);
}

Response dnsRecordDel(Request &req) {
  dns::ZoneRef zone = zoneOf(req, Json::object());
  std::string recordId = req.param("id");
  std::string value = req.queryParam("value");
  std::string err;
  bool deleted = dns::deleteRecord(zone, recordId, value, req.user, err);
  check(deleted, err);
  auditLog("dns.record.delete", "dns_zone:" + zone.id, "ok", "记录 " + recordId, &req);
  std::vector<dns::Record> records;
  dns::refreshRecords(zone, records, err);
  return Response::ok();
}

// Batch add / update / delete. Every item is reported separately so a partial
// failure stays visible.
Response dnsRecordsBatch(Request &req) {
  auto body = req.json();
  dns::ZoneRef zone = zoneOf(req, body);
  std::string op = util::lower(util::trim(body.at("op").str()));
  check(op == "add" || op == "update" || op == "delete", "op 需为 add、update 或 delete");
  bool dryRun = body.at("dry_run").asBool();
  Json results = Json::array();
  int ok = 0, failed = 0;
  std::string err;
  if (op == "delete") {
    Json ids = body.at("ids");
    for (auto &item : ids.arr()) {
      std::string recordId = item.isObject() ? item.at("record_id").str() : item.str();
      Json r = Json::object();
      r["record_id"] = recordId;
      if (dryRun) {
        r["ok"] = true;
        r["dry_run"] = true;
        ok++;
      } else {
        bool deleted = dns::deleteRecord(zone, recordId, item.isObject() ? item.at("value").str() : "", req.user, err);
        r["ok"] = deleted;
        if (!deleted) r["error"] = err;
        deleted ? ok++ : failed++;
      }
      results.push(r);
    }
  } else {
    Json items = body.at("records");
    for (auto &item : items.arr()) {
      dns::Record rec = recordFromJson(item);
      if (op == "update" && rec.id.empty()) rec.id = item.at("id").str();
      Json r = Json::object();
      r["name"] = rec.name;
      r["type"] = rec.type;
      std::string nameErr;
      std::string fqdn = dns::normalizeRecordName(zone, rec.name, nameErr);
      if (fqdn.empty()) {
        r["ok"] = false;
        r["error"] = nameErr;
        failed++;
        results.push(r);
        continue;
      }
      rec.name = fqdn;
      std::string verr;
      if (!dns::validateRecord(zone, rec, verr)) {
        r["ok"] = false;
        r["error"] = verr;
        failed++;
        results.push(r);
        continue;
      }
      auto conflicts = dns::detectConflicts(dns::cachedRecords(zone), rec, op == "update" ? rec.id : "");
      r["conflicts"] = conflictsJson(conflicts);
      if (dryRun) {
        r["ok"] = true;
        r["dry_run"] = true;
        ok++;
        results.push(r);
        continue;
      }
      bool done = op == "add" ? dns::createRecord(zone, rec, req.user, err)
                              : dns::updateRecord(zone, rec, item.at("old_value").str(), req.user, err);
      r["ok"] = done;
      if (!done) r["error"] = err;
      done ? ok++ : failed++;
      results.push(r);
    }
  }
  if (!dryRun) {
    std::vector<dns::Record> records;
    dns::refreshRecords(zone, records, err);
    auditLog("dns.record.batch", "dns_zone:" + zone.id, failed == 0 ? "ok" : "warn",
             op + " 成功 " + std::to_string(ok) + "，失败 " + std::to_string(failed), &req);
  }
  Json data = Json::object();
  data["results"] = results;
  data["ok"] = ok;
  data["failed"] = failed;
  data["dry_run"] = dryRun;
  return Response::ok(data);
}

Response dnsRecordsImport(Request &req) {
  auto body = req.json();
  dns::ZoneRef zone = zoneOf(req, body);
  Json items = body.at("records");
  check(items.isArray(), "records 需为数组");
  bool dryRun = body.at("dry_run").asBool();
  int created = 0, failed = 0;
  Json results = Json::array();
  std::string err;
  for (auto &item : items.arr()) {
    dns::Record rec = recordFromJson(item);
    Json r = Json::object();
    r["name"] = rec.name;
    r["type"] = rec.type;
    std::string nameErr;
    std::string fqdn = dns::normalizeRecordName(zone, rec.name, nameErr);
    if (fqdn.empty()) {
      r["ok"] = false;
      r["error"] = nameErr;
      failed++;
      results.push(r);
      continue;
    }
    rec.name = fqdn;
    std::string verr;
    if (!dns::validateRecord(zone, rec, verr)) {
      r["ok"] = false;
      r["error"] = verr;
      failed++;
      results.push(r);
      continue;
    }
    if (dryRun) {
      r["ok"] = true;
      r["dry_run"] = true;
      created++;
      results.push(r);
      continue;
    }
    bool done = dns::createRecord(zone, rec, req.user, err);
    r["ok"] = done;
    if (!done) r["error"] = err;
    done ? created++ : failed++;
    results.push(r);
  }
  if (!dryRun) {
    std::vector<dns::Record> records;
    dns::refreshRecords(zone, records, err);
    auditLog("dns.record.import", "dns_zone:" + zone.id, failed == 0 ? "ok" : "warn",
             "导入成功 " + std::to_string(created) + "，失败 " + std::to_string(failed), &req);
  }
  Json data = Json::object();
  data["results"] = results;
  data["ok"] = created;
  data["failed"] = failed;
  data["dry_run"] = dryRun;
  return Response::ok(data);
}

Response dnsRecordsExport(Request &req) {
  dns::ZoneRef zone = zoneOf(req, Json::object());
  std::vector<dns::Record> records;
  std::string err;
  if (req.queryParam("refresh") == "1") {
    bool ok = dns::refreshRecords(zone, records, err);
    check(ok, err);
  } else {
    records = dns::cachedRecords(zone);
  }
  Json arr = Json::array();
  for (auto &r : records) {
    if (r.values.size() > 1) {
      for (auto &v : r.values) {
        Json o = Json::object();
        o["type"] = r.type;
        o["name"] = r.name;
        o["value"] = v;
        o["ttl"] = r.ttl;
        o["priority"] = r.priority;
        o["line"] = r.line;
        o["weight"] = r.weight;
        if (r.proxied >= 0) o["proxied"] = r.proxied == 1;
        arr.push(o);
      }
    } else {
      Json o = Json::object();
      o["type"] = r.type;
      o["name"] = r.name;
      o["value"] = r.value;
      o["ttl"] = r.ttl;
      o["priority"] = r.priority;
      o["line"] = r.line;
      o["weight"] = r.weight;
      if (r.proxied >= 0) o["proxied"] = r.proxied == 1;
      arr.push(o);
    }
  }
  Json data = Json::object();
  data["domain"] = zone.domain;
  data["provider"] = zone.provider;
  data["exported_at"] = util::nowSec();
  data["records"] = arr;
  return Response::ok(data);
}

Response dnsRecordsHistory(Request &req) {
  dns::ZoneRef zone = zoneOf(req, Json::object());
  int64_t limit = 200;
  std::string limitParam = req.queryParam("limit");
  if (!limitParam.empty()) limit = std::max<int64_t>(1, std::min<int64_t>(1000, std::atoll(limitParam.c_str())));
  Json arr = Json::array();
  for (auto &r : db().query("SELECT * FROM dns_record_history WHERE zone_id=? ORDER BY id DESC LIMIT ?",
                            {zone.id, std::to_string(limit)})) {
    Json o = Json::object();
    o["id"] = r.getInt("id");
    o["action"] = r.get("action");
    o["record_id"] = r.get("record_id");
    o["name"] = r.get("name");
    o["type"] = r.get("type");
    o["before"] = Json::parseOr(r.get("before"), Json::object());
    o["after"] = Json::parseOr(r.get("after"), Json::object());
    o["user"] = r.get("user");
    o["t"] = r.getInt("t");
    arr.push(o);
  }
  return Response::ok(arr);
}

Response dnsRecordsCheck(Request &req) {
  auto body = req.json();
  std::string domain = util::trim(body.at("domain").str());
  std::string type = util::upper(util::trim(body.at("type").str("A")));
  check(!domain.empty(), "缺少 domain");
  auto res = dns::resolveCheck(domain, type);
  Json data = Json::object();
  data["domain"] = domain;
  data["type"] = type;
  data["ok"] = res.ok;
  Json values = Json::array();
  for (auto &v : res.values) values.push(v);
  data["values"] = values;
  if (!res.ok) data["error"] = res.error;
  return Response::ok(data);
}

Response dnsRecordsReplaceIp(Request &req) {
  auto body = req.json();
  dns::ZoneRef zone = zoneOf(req, body);
  std::string oldIp = util::trim(body.at("old_ip").str());
  std::string newIp = util::trim(body.at("new_ip").str());
  bool dryRun = body.at("dry_run").asBool();
  dns::ReplaceSummary summary;
  std::string err;
  bool ok = dns::replaceAddress(zone, oldIp, newIp, dryRun, summary, err);
  check(ok, err);
  if (!dryRun)
    auditLog("dns.record.replace-ip", "dns_zone:" + zone.id, summary.errors.empty() ? "ok" : "warn",
             oldIp + " -> " + newIp + "，变更 " + std::to_string(summary.changed), &req);
  Json data = Json::object();
  data["matched"] = summary.matched;
  data["changed"] = summary.changed;
  data["dry_run"] = dryRun;
  Json errors = Json::array();
  for (auto &e : summary.errors) errors.push(e);
  data["errors"] = errors;
  return Response::ok(data);
}

// ------------------------- certificates -------------------------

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

Json certJson(const Db::Row &r) {
  std::string domain = r.get("domain");
  Json o = Json::object();
  o["id"] = r.getInt("id");
  o["domain"] = domain;
  ssl::CertInfo info = ssl::readCertInfo(ssl::currentCertPath(domain));
  std::string sanText = r.get("san");
  if (info.valid && !info.sans.empty()) {
    sanText.clear();
    for (auto &x : info.sans) {
      if (!sanText.empty()) sanText += ", ";
      sanText += x;
    }
  }
  bool wildcard = sanText.find("*." + domain) != std::string::npos || domain.rfind("*.", 0) == 0;
  o["covers"] = wildcard ? domain + " + *." + domain : domain;
  o["account_id"] = r.getInt("account_id");
  auto ar = db().query("SELECT name,type FROM dns_accounts WHERE id=?", {r.get("account_id")});
  o["account_name"] = ar.empty() ? "" : ar[0].get("name");
  const Provider *p = ar.empty() ? nullptr : dns::findProvider(ar[0].get("type"));
  o["provider"] = ar.empty() ? r.get("provider") : ar[0].get("type");
  o["provider_name"] = p ? p->name : o["provider"].str();
  o["status"] = r.get("status");
  o["message"] = r.get("message");
  o["staging"] = r.getInt("staging") == 1;
  std::string caId = r.get("provider") == "manual" ? "" : ssl::normalizeCa(r.get("acme_ca"));
  o["acme_ca"] = caId;
  o["auto_renew"] = r.getInt("auto_renew") == 1;
  o["last_renew"] = r.getInt("last_renew");
  o["last_renew_result"] = r.get("last_renew_result");
  o["next_renew"] = r.getInt("next_renew");
  int64_t exp = r.getInt("expires");
  if (info.valid) {
    exp = info.notAfter;
    o["not_after"] = util::formatLocal(info.notAfter);
    o["not_before"] = util::formatLocal(info.notBefore);
    o["san"] = info.sans.empty() ? r.get("san") : [&] {
      std::string s;
      for (auto &x : info.sans) {
        if (!s.empty()) s += ", ";
        s += x;
      }
      return s;
    }();
    o["issuer"] = info.issuer;
    std::string caNameStr = ssl::caName(info.issuer);
    o["ca"] = caNameStr.empty() && !caId.empty() ? ssl::caDisplayName(caId) : caNameStr;
    o["fingerprint"] = info.fingerprint;
    o["algorithm"] = info.algorithm;
    o["version"] = ssl::activeVersion(domain);
  } else {
    o["san"] = r.get("san");
    o["issuer"] = r.get("issuer");
    std::string caNameStr = ssl::caName(r.get("issuer"));
    o["ca"] = caNameStr.empty() && !caId.empty() ? ssl::caDisplayName(caId) : caNameStr;
    o["fingerprint"] = r.get("fingerprint");
    o["algorithm"] = r.get("algorithm");
    if (exp > 0) o["not_after"] = util::formatLocal(exp);
  }
  o["expires"] = exp;
  if (exp > 0) o["days_left"] = (exp - util::nowSec()) / 86400;
  auto bound = db().query("SELECT COUNT(*) AS n FROM certificate_bindings WHERE domain=? AND status='deployed'",
                          {domain});
  o["deployed_sites"] = bound.empty() ? 0 : bound[0].getInt("n");
  return o;
}

Response dnsCerts(Request &req) {
  std::string status = util::trim(req.queryParam("status"));
  std::string keyword = util::lower(util::trim(req.queryParam("q")));
  Json arr = Json::array();
  for (auto &r : db().query("SELECT * FROM dns_certs ORDER BY id DESC")) {
    if (!status.empty() && r.get("status") != status) continue;
    if (!keyword.empty() && !util::contains(util::lower(r.get("domain")), keyword)) continue;
    arr.push(certJson(r));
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
    if (t.at("kind").str() != "ssl-issue" && t.at("kind").str() != "dns-ssl") continue;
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

std::shared_ptr<Task> startCertTask(const std::string &name, const ssl::IssueOptions &opt, const Request &req) {
  std::string conflict;
  check(!certBusy({opt.domain}, conflict), "域名 " + conflict + " 已有签发任务正在执行");
  auto error = ssl::issueOptionsError(opt);
  check(error.empty(), error);
  TaskOptions topt;
  topt.lockKey = "cert:" + opt.domain;
  topt.payload = ssl::issuePayload(opt).dump();
  topt.resumable = true;
  topt.user = req.user;
  topt.maxAttempts = 4;
  auto task = startTask(name, "ssl-issue", [opt](Task &t) { return ssl::issueDomain(t, opt); }, topt);
  check(task != nullptr, "域名 " + opt.domain + " 已有签发任务正在执行");
  return task;
}

std::string maskSecretId(const std::string &s) {
  if (s.empty()) return "";
  if (s.size() <= 8) return "****";
  return s.substr(0, 4) + "****" + s.substr(s.size() - 4);
}

bool validEabToken(const std::string &s) {
  if (s.size() < 8 || s.size() > 256) return false;
  for (unsigned char c : s)
    if (!(std::isalnum(c) || c == '_' || c == '-' || c == '=')) return false;
  return true;
}

bool validAcmeEmail(const std::string &email, std::string &err) {
  auto at = email.find('@');
  if (at == std::string::npos || at == 0 || email.find('.', at) == std::string::npos || email.size() >= 128 ||
      email.find_first_of(" \t\r\n") != std::string::npos) {
    err = "邮箱格式无效";
    return false;
  }
  if (util::contains(util::lower(email), "example.com")) {
    err = "请填写真实邮箱或留空使用 admin@域名";
    return false;
  }
  return true;
}

Json caStatusJson() {
  ssl::GoogleEabConfig eab = ssl::loadGoogleEab();
  bool gRegistered = ssl::googleAccountRegistered(false);
  bool gConfigured = eab.configured();
  Json cas = Json::array();
  auto pushCa = [&](const char *id, const char *name, bool supportsStaging, bool needsEab, bool ready, bool registered,
                    bool eabConfigured) {
    Json o = Json::object();
    o["id"] = id;
    o["name"] = name;
    o["supports_staging"] = supportsStaging;
    o["needs_eab"] = needsEab;
    o["ready"] = ready;
    o["registered"] = registered;
    o["eab_configured"] = eabConfigured;
    cas.push(o);
  };
  pushCa("letsencrypt", "Let's Encrypt", true, false, true, true, false);
  pushCa("zerossl", "ZeroSSL", false, false, true, false, false);
  pushCa("google", "Google Trust Services", false, true, gRegistered || gConfigured, gRegistered, gConfigured);

  Json d = Json::object();
  d["default_ca"] = ssl::defaultAcmeCa();
  d["email"] = getSetting("dns_acme_email", "");
  d["google_registered"] = gRegistered;
  d["google_eab_configured"] = gConfigured;
  d["google_eab_kid"] = maskSecretId(eab.kid);
  d["google_eab_hmac_set"] = !eab.hmacKey.empty();
  d["cas"] = cas;
  return d;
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
    std::string emailErr;
    if (!validAcmeEmail(email, emailErr)) fail(emailErr);
  }
  ssl::IssueOptions base;
  base.accountId = accountId;
  base.email = email.empty() ? getSetting("dns_acme_email", "") : email;
  base.ca = body.contains("ca") ? ssl::normalizeCa(body.at("ca").str()) : ssl::defaultAcmeCa();
  base.keyType = body.at("key_type").str("ec-384");
  check(ssl::isSupportedKeyType(base.keyType) || ssl::isPostQuantumKeyType(base.keyType), "不支持的密钥类型");
  base.staging = body.at("staging").asBool();
  auto error = ssl::issueOptionsError(base);
  check(error.empty(), error);
  if (base.ca == "google")
    check(ssl::googleAccountRegistered(false) || ssl::loadGoogleEab().configured(),
          "未配置 Google Trust Services EAB 凭据，请先在 CA 设置中配置");
  // --force is never implied; it only happens when the operator asks for it.
  base.force = body.contains("force") && body.at("force").asBool();
  base.applySites = body.contains("apply_sites") ? body.at("apply_sites").asBool() : true;
  Json tasks = Json::array();
  for (auto &domain : domains) {
    ssl::IssueOptions opt = base;
    opt.domain = domain;
    // A valid certificate is only re-issued when the operator forces it.
    ssl::CertInfo info = ssl::readCertInfo(ssl::currentCertPath(domain));
    bool covered = info.valid && ssl::certCoversHost(info, domain) && ssl::certHasWildcard(info, domain);
    if (covered && !base.force && !ssl::dueForRenewal(domain, info, util::nowSec())) {
      Json skip = Json::object();
      skip["domain"] = domain;
      skip["skipped"] = true;
      skip["reason"] = "已有有效证书，未重复申请";
      tasks.push(skip);
      continue;
    }
    opt.renewal = covered && !base.force;
    auto task = startCertTask("申请泛域名证书 " + domain, opt, req);
    tasks.push(taskToJson(*task));
  }
  Json data = Json::object();
  data["tasks"] = tasks;
  return Response::ok(data);
}

Response dnsCertsRenew(Request &req) {
  auto body = req.json();
  // One certificate or a batch: every certificate gets its own task.
  bool batch = body.contains("ids");
  std::vector<std::string> ids;
  if (batch) {
    for (auto &v : body.at("ids").arr()) ids.push_back(v.isNumber() ? std::to_string(v.asInt()) : util::trim(v.str()));
  } else {
    ids.push_back(idOf(body, "id"));
  }
  check(!ids.empty(), "请选择要续期的证书");
  std::string keyType = body.at("key_type").str("ec-384");
  check(ssl::isSupportedKeyType(keyType) || ssl::isPostQuantumKeyType(keyType), "不支持的密钥类型");
  bool hasCaOverride = body.contains("ca") && !util::trim(body.at("ca").str()).empty();
  std::string caOverride = hasCaOverride ? ssl::normalizeCa(body.at("ca").str()) : "";
  if (hasCaOverride) {
    check(ssl::isValidCa(caOverride), "不支持的 ACME 证书颁发机构");
    if (caOverride == "google")
      check(ssl::googleAccountRegistered(false) || ssl::loadGoogleEab().configured(),
            "未配置 Google Trust Services EAB 凭据，请先在 CA 设置中配置");
  }
  Json tasks = Json::array();
  for (auto &id : ids) {
    auto rows = db().query("SELECT * FROM dns_certs WHERE id=?", {id});
    if (rows.empty()) fail("证书不存在：" + id, 404);
    if (rows[0].get("provider") == "manual") fail("手动上传的证书无法自动续期：" + rows[0].get("domain"));
    std::string prevCa = ssl::normalizeCa(rows[0].get("acme_ca", "letsencrypt"));
    ssl::IssueOptions opt;
    opt.domain = rows[0].get("domain");
    opt.renewal = true;
    opt.accountId = rows[0].get("account_id");
    check(!opt.accountId.empty() && opt.accountId != "0", "证书 " + opt.domain + " 没有关联的 DNS 账号");
    opt.ca = hasCaOverride ? caOverride : prevCa;
    opt.email = getSetting("dns_acme_email", "");
    opt.keyType = keyType;
    opt.staging = body.contains("staging") ? body.at("staging").asBool() : rows[0].getInt("staging") == 1;
    auto err = ssl::issueOptionsError(opt);
    check(err.empty(), err);
    if (opt.ca == "google")
      check(ssl::googleAccountRegistered(false) || ssl::loadGoogleEab().configured(),
            "未配置 Google Trust Services EAB 凭据，请先在 CA 设置中配置");
    opt.force = body.contains("force") && body.at("force").asBool();
    opt.applySites = body.contains("apply_sites") ? body.at("apply_sites").asBool() : true;
    tasks.push(taskToJson(*startCertTask("续期证书 " + opt.domain, opt, req)));
  }
  // A single certificate keeps the original single-task response shape.
  if (!batch && tasks.arr().size() == 1) return Response::ok(tasks.arr()[0]);
  return Response::ok(tasks);
}

Response dnsCertsApply(Request &req) {
  auto body = req.json();
  if (body.contains("ids")) {
    // Batch deployment: every certificate is deployed to the sites it fully covers.
    Json results = Json::array();
    for (auto &v : body.at("ids").arr()) {
      std::string cid = v.isNumber() ? std::to_string(v.asInt()) : util::trim(v.str());
      auto rows = db().query("SELECT domain FROM dns_certs WHERE id=?", {cid});
      if (rows.empty()) fail("证书不存在：" + cid, 404);
      std::string domain = rows[0].get("domain");
      check(util::exists(ssl::currentCertPath(domain)), "证书文件不存在：" + domain);
      auto res = ssl::deployToSites(domain, nullptr);
      Json o = Json::object();
      o["domain"] = domain;
      o["matched"] = res.matched;
      o["deployed"] = res.deployed;
      o["skipped_locked"] = res.skippedLocked;
      o["error"] = res.error;
      results.push(o);
    }
    auditLog("ssl.deploy", "cert:batch", "ok", std::to_string(results.arr().size()) + " 张证书", &req);
    return Response::ok(results);
  }
  // The certificate centre passes :id in the URL. Only /api/dns/certs/apply needs the body fallback.
  std::string id = req.param("id", idOf(body, "id"));
  check(!id.empty(), "请选择要部署的证书");
  std::string siteId = idOf(body, "site_id");
  auto rows = db().query("SELECT * FROM dns_certs WHERE id=?", {id});
  check(!rows.empty(), "证书不存在", 404);
  std::string domain = rows[0].get("domain");
  std::string certFile = ssl::currentCertPath(domain), keyFile = ssl::currentKeyPath(domain);
  check(util::exists(certFile), "证书文件不存在：" + certFile);
  ssl::CertInfo info = ssl::readCertInfo(certFile);
  check(info.valid, "证书无法解析");
  if (siteId.empty()) {
    auto res = ssl::deployToSites(domain, nullptr);
    Json data = Json::object();
    data["matched"] = res.matched;
    data["deployed"] = res.deployed;
    data["skipped_locked"] = res.skippedLocked;
    data["error"] = res.error;
    return Response::ok(data);
  }
  // Manual deployment to one site still verifies that every bound domain is covered.
  auto site = db().query("SELECT id,name,domains,ssl_mode FROM sites WHERE id=?", {siteId});
  check(!site.empty(), "站点不存在", 404);
  std::vector<std::string> hosts;
  // The parsed JSON must outlive the loop: iterating over a member of a
  // temporary would leave the range dangling.
  Json siteDomains = Json::parseOr(site[0].get("domains"), Json::array());
  for (auto &d : siteDomains.arr()) {
    std::string h = util::lower(util::trim(d.str()));
    auto colon = h.rfind(':');
    if (colon != std::string::npos && h.find(':') == colon) h = h.substr(0, colon);
    if (!h.empty()) hosts.push_back(h);
  }
  check(ssl::certCoversAll(info, hosts), "证书未覆盖该站点的全部绑定域名");
  // The message must be built after the call: argument evaluation order is
  // unspecified, so reading `err` inside the same call can see it still empty.
  std::string err;
  std::string oldCert, oldKey, backupErr;
  bool hadCert = false;
  // The certificate paths are keyed by site *name* (certs/<name>/...), so the
  // backup has to go through the helpers that resolve the name from the id and
  // that also put the DB flag and the rendered configuration back.
  if (!backupSiteCert(siteId, oldCert, oldKey, hadCert, backupErr)) fail("备份站点证书失败：" + backupErr);
  std::string prevSslMode = site[0].get("ssl_mode");
  auto rollback = [&] {
    try {
      std::string restoreErr;
      restoreSiteCert(siteId, oldCert, oldKey, hadCert, restoreErr, hadCert ? &prevSslMode : nullptr);
    } catch (...) {
    }
    std::string ignored;
    reloadWebServer(ignored);
  };
  bool staged = stageSiteCertFiles(siteId, certFile, keyFile, err);
  if (!staged) {
    rollback();
    fail("套用失败：" + err);
  }
  std::string out;
  bool configOk = testWebServerConfig(out);
  if (!configOk) {
    // stageSiteCertFiles already replaced the site certificate files, flipped
    // the SSL flag and rewrote the site configuration; undo all three so the
    // running site keeps a matching pair and a valid configuration.
    rollback();
    fail("配置测试失败：" + out);
  }
  bool reloaded = reloadWebServer(err);
  if (!reloaded) {
    rollback();
    fail("重载失败：" + err);
  }
  db().insert("INSERT OR REPLACE INTO certificate_bindings(cert_id,target_type,target_id,domain,locked,"
              "deployed_version,deployed_at,fingerprint,status) VALUES(?,?,?,?,0,?,?,?,?)",
              {id, "site", siteId, domain, "0", std::to_string(util::nowSec()), info.fingerprint, "deployed"});
  db().insert("UPDATE sites SET cert_id=? WHERE id=?", {id, siteId});
  auditLog("ssl.deploy", "cert:" + domain, "ok", "site:" + siteId, &req);
  return Response::ok();
}

Response dnsCertVersions(Request &req) {
  std::string id = req.param("id");
  auto rows = db().query("SELECT domain FROM dns_certs WHERE id=?", {id});
  check(!rows.empty(), "证书不存在", 404);
  std::string domain = rows[0].get("domain");
  Json arr = Json::array();
  for (auto &v : ssl::listVersions(domain)) {
    Json o = Json::object();
    o["version"] = v;
    o["active"] = v == ssl::activeVersion(domain);
    auto rec = db().query("SELECT fingerprint,issued,expires,created FROM certificate_versions WHERE domain=? AND "
                          "version_name=?",
                          {domain, v});
    if (!rec.empty()) {
      o["fingerprint"] = rec[0].get("fingerprint");
      o["issued"] = rec[0].getInt("issued");
      o["expires"] = rec[0].getInt("expires");
      o["created"] = rec[0].getInt("created");
    }
    arr.push(o);
  }
  return Response::ok(arr);
}

Response dnsCertRollback(Request &req) {
  std::string id = req.param("id");
  auto rows = db().query("SELECT domain FROM dns_certs WHERE id=?", {id});
  check(!rows.empty(), "证书不存在", 404);
  std::string domain = rows[0].get("domain");
  auto body = req.json();
  std::string version = util::trim(body.at("version").str());
  check(!version.empty(), "请选择要回滚的版本");
  std::string err;
  bool switched = ssl::activateVersion(domain, version, err);
  check(switched, "回滚失败：" + err);
  ssl::CertInfo info = ssl::readCertInfo(ssl::currentCertPath(domain));
  if (info.valid)
    db().insert("UPDATE dns_certs SET expires=?,fingerprint=?,issuer=?,algorithm=? WHERE domain=?",
                {std::to_string(info.notAfter), info.fingerprint, info.issuer, info.algorithm, domain});
  ssl::deployToSites(domain, nullptr);
  auditLog("ssl.rollback", "cert:" + domain, "ok", version, &req);
  return Response::ok();
}

Response dnsCertUpdate(Request &req) {
  std::string id = req.param("id");
  auto rows = db().query("SELECT * FROM dns_certs WHERE id=?", {id});
  check(!rows.empty(), "证书不存在", 404);
  auto body = req.json();
  if (body.contains("auto_renew")) {
    db().insert("UPDATE dns_certs SET auto_renew=? WHERE id=?", {body.at("auto_renew").asBool() ? "1" : "0", id});
    auditLog("ssl.auto_renew", "cert:" + rows[0].get("domain"), "ok",
             body.at("auto_renew").asBool() ? "开启" : "关闭", &req);
  }
  return Response::ok(certJson(db().query("SELECT * FROM dns_certs WHERE id=?", {id})[0]));
}

Response dnsCertDel(Request &req) {
  std::string id = req.param("id");
  auto rows = db().query("SELECT * FROM dns_certs WHERE id=?", {id});
  check(!rows.empty(), "证书不存在", 404);
  std::string domain = rows[0].get("domain");
  bool staging = rows[0].getInt("staging") == 1;
  if (ssl::acmeInstalled(staging))
    util::exec(util::shellEscapeArg(ssl::acmeBin(staging)) + " --remove -d " + util::shellEscapeArg(domain) +
                   (util::startsWith(rows[0].get("algorithm"), "ec") ? " --ecc" : "") +
                   " --home " + util::shellEscapeArg(ssl::acmeHome(staging)) + " --config-home " +
                   util::shellEscapeArg(ssl::acmeConfigHome(staging, rows[0].get("acme_ca"))),
               60);
  std::string dir = ssl::domainDir(domain);
  std::string base = certsDir() + "/dns/";
  if (util::startsWith(dir, base) && dir.size() > base.size()) {
    std::error_code ec;
    fs::remove_all(dir, ec);
  }
  db().insert("DELETE FROM certificate_versions WHERE domain=?", {domain});
  db().insert("DELETE FROM certificate_bindings WHERE domain=?", {domain});
  db().insert("UPDATE sites SET cert_id=0 WHERE cert_id=?", {id});
  db().insert("DELETE FROM dns_certs WHERE id=?", {id});
  auditLog("ssl.delete", "cert:" + domain, "ok", "", &req);
  return Response::ok();
}

// ------------------------- manual certificates -------------------------

// Uploads an existing PEM certificate. The certificate must parse, match the
// private key and cover the domain; it is stored as a new version so the
// previous one can still be rolled back.
Response dnsCertUpload(Request &req) {
  auto body = req.json();
  std::string domain = normalizeDomain(body.at("domain").str());
  check(validDomain(domain), "域名格式无效");
  std::string certPem = body.at("cert").str();
  std::string keyPem = body.at("key").str();
  check(certPem.find("-----BEGIN CERTIFICATE-----") != std::string::npos, "证书内容无效，请上传 PEM 格式证书");
  check(keyPem.find("PRIVATE KEY-----") != std::string::npos, "私钥内容无效，请上传 PEM 格式私钥");
  bool overwrite = body.contains("overwrite") && body.at("overwrite").asBool();
  auto existing = db().query("SELECT account_id,provider FROM dns_certs WHERE domain=?", {domain});
  if (!existing.empty() && existing[0].get("provider") != "manual" && !overwrite)
    fail("该域名已由 ACME 自动管理，如需替换请确认覆盖");

  std::string tmp = certsDir() + "/dns/.upload-" + std::to_string(util::nowSec()) + "-" + std::to_string(::getpid()) +
                    "-" + util::randomHex(6);
  check(util::mkdirp(tmp), "无法创建临时目录");
  struct Cleanup {
    std::string dir;
    ~Cleanup() {
      std::error_code ec;
      fs::remove_all(dir, ec);
    }
  } cleanup{tmp};
  std::string err;
  bool wroteCert = util::writeFileAtomic(tmp + "/fullchain.pem", certPem, 0644, &err);
  check(wroteCert, "写入证书失败：" + err);
  bool wroteKey = util::writeFileAtomic(tmp + "/privkey.pem", keyPem, 0600, &err);
  check(wroteKey, "写入私钥失败：" + err);
  ssl::CertInfo info = ssl::readCertInfo(tmp + "/fullchain.pem");
  check(info.valid, "证书解析失败，请确认上传的是 PEM 格式证书");
  check(ssl::keyMatchesCert(tmp + "/fullchain.pem", tmp + "/privkey.pem"), "证书与私钥不匹配");
  check(ssl::certCoversHost(info, domain), "证书未覆盖域名 " + domain);
  check(info.notAfter > util::nowSec(), "证书已过期");
  std::string version;
  bool installed = ssl::installVersion(domain, tmp + "/fullchain.pem", tmp + "/privkey.pem", version, err);
  check(installed, "写入证书版本失败：" + err);

  int64_t now = util::nowSec();
  std::string san;
  for (auto &s : info.sans) {
    if (!san.empty()) san += ", ";
    san += s;
  }
  db().insert("INSERT INTO dns_certs(domain,account_id,provider,status,message,cert_path,key_path,issued,expires,"
              "auto_renew,created,staging) VALUES(?,0,'manual','issued','',?,?,?,?,0,?,0) ON CONFLICT(domain) DO UPDATE "
              "SET account_id=0,provider='manual',status='issued',message='',cert_path=excluded.cert_path,"
              "key_path=excluded.key_path,issued=excluded.issued,expires=excluded.expires,auto_renew=0,staging=0",
              {domain, ssl::currentCertPath(domain), ssl::currentKeyPath(domain), std::to_string(info.notBefore),
               std::to_string(info.notAfter), std::to_string(now)});
  auto idRow = db().query("SELECT id FROM dns_certs WHERE domain=?", {domain});
  std::string certId = idRow.empty() ? "0" : idRow[0].get("id");
  std::string digits = version.size() > 1 && version[0] == 'v' ? version.substr(1) : version;
  auto dash = digits.find('-');
  if (dash != std::string::npos) digits = digits.substr(0, dash);
  db().insert("INSERT OR REPLACE INTO certificate_versions(cert_id,version,cert_path,key_path,issued,expires,san,"
              "issuer,fingerprint,created,domain,version_name) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
              {certId, digits, ssl::currentCertPath(domain), ssl::currentKeyPath(domain),
               std::to_string(info.notBefore), std::to_string(info.notAfter), san, info.issuer, info.fingerprint,
               std::to_string(now), domain, version});
  // A manual certificate cannot be renewed by ACME, so it only gets expiry alerts.
  db().insert("UPDATE dns_certs SET san=?,issuer=?,fingerprint=?,algorithm=?,next_renew=0,last_alert=0 WHERE domain=?",
              {san, info.issuer, info.fingerprint, info.algorithm, domain});
  db().insert("INSERT INTO renewal_history(cert_id,t,result,message) VALUES(?,?,?,?)",
              {certId, std::to_string(now), "manual", "手动上传版本 " + version});
  auditLog("ssl.upload", "cert:" + domain, "ok", "版本 " + version, &req);

  Json data = Json::object();
  if (body.contains("deploy") && body.at("deploy").asBool()) {
    ssl::DeployResult res = ssl::deployToSites(domain, nullptr);
    data["matched"] = res.matched;
    data["deployed"] = res.deployed;
    data["skipped_locked"] = res.skippedLocked;
    data["error"] = res.error;
  }
  data["cert"] = certJson(db().query("SELECT * FROM dns_certs WHERE domain=?", {domain})[0]);
  return Response::ok(data);
}

// Binding a certificate to the panel itself is an explicit administrator
// choice; it is never done by automatic site matching.
Response dnsCertPanel(Request &req) {
  std::string id = req.param("id");
  auto rows = db().query("SELECT domain FROM dns_certs WHERE id=?", {id});
  check(!rows.empty(), "证书不存在", 404);
  std::string domain = rows[0].get("domain");
  std::string err;
  bool bound = ssl::deployToPanel(domain, err);
  check(bound, "绑定面板证书失败：" + err);
  auditLog("ssl.panel", "cert:" + domain, "ok", "面板证书已更新", &req);
  // The listener has to be rebound before it serves the new certificate.
  requestRebind();
  Json data = Json::object();
  data["domain"] = domain;
  data["rebound"] = true;
  return Response::ok(data);
}

// Downloading a certificate or its private key is an administrator action.
Response dnsCertDownload(Request &req) {
  check(auth::isAdmin(req), "仅管理员可下载证书与私钥", 403);
  std::string id = req.param("id");
  auto rows = db().query("SELECT domain FROM dns_certs WHERE id=?", {id});
  check(!rows.empty(), "证书不存在", 404);
  std::string domain = rows[0].get("domain");
  bool wantKey = req.queryParam("type") == "key";
  std::string path = ssl::domainDir(domain) + "/current/" + (wantKey ? "privkey.pem" : "fullchain.pem");
  check(util::exists(path), "证书文件不存在");
  auditLog("ssl.download", "cert:" + domain, "ok", wantKey ? "私钥" : "证书", &req);
  return Response::file(path, domain + (wantKey ? ".key.pem" : ".fullchain.pem"));
}

// ------------------------- renewal fallback -------------------------

std::string sslServiceContent() {
  return "[Unit]\nDescription=Wushang panel certificate renewal check\n\n[Service]\nType=oneshot\nExecStart=/bin/sh -c "
         "'touch " +
         dataDir() + "/renew.request'\n";
}

std::string sslTimerContent() {
  return "[Unit]\nDescription=Wushang panel certificate renewal timer\n\n[Timer]\nOnCalendar=*-*-* 03:30:00\n"
         "Persistent=true\n\n[Install]\nWantedBy=timers.target\n";
}

Response dnsRenewalGet(Request &req) {
  (void)req;
  Json d = caStatusJson();
  d["acme_installed"] = ssl::acmeInstalled(false);
  d["acme_path"] = ssl::acmeBin(false);
  d["acme_version"] = ssl::pinnedAcmeVersion();
  d["cron_file"] = kSslCron;
  d["cron_installed"] = util::exists(kSslCron);
  d["timer_file"] = kSslTimer;
  d["timer_installed"] = util::exists(kSslTimer);
  auto rows = db().query("SELECT COUNT(*) AS n FROM dns_certs WHERE auto_renew=1");
  d["auto_certs"] = rows.empty() ? 0 : rows[0].getInt("n");
  return Response::ok(d);
}

Response dnsCaGet(Request &req) {
  check(auth::isAdmin(req), "仅管理员可查看 CA 配置", 403);
  return Response::ok(caStatusJson());
}

Response dnsCaSave(Request &req) {
  check(auth::isAdmin(req), "仅管理员可修改 CA 配置", 403);
  auto body = req.json();
  std::string emailToUse = getSetting("dns_acme_email", "");
  bool hasEmail = body.contains("email");
  if (hasEmail) {
    std::string email = util::trim(body.at("email").str());
    if (!email.empty()) {
      std::string emailErr;
      if (!validAcmeEmail(email, emailErr)) fail(emailErr);
    }
    emailToUse = email;
  }
  const auto ca = body.contains("default_ca") ? ssl::normalizeCa(body.at("default_ca").str()) : ssl::defaultAcmeCa();
  check(ssl::isValidCa(ca), "不支持的 ACME 证书颁发机构");

  std::string rawKid = util::trim(body.at("google_eab_kid").str());
  std::string rawHmac = util::trim(body.at("google_eab_hmac").str());
  if (rawKid == "******") rawKid.clear();
  if (rawHmac == "******") rawHmac.clear();
  bool didRegister = false;
  if (!rawKid.empty() || !rawHmac.empty()) {
    check(!rawKid.empty() && !rawHmac.empty(), "请同时填写 EAB Key ID 和 EAB HMAC Key");
    check(validEabToken(rawKid), "EAB Key ID 格式无效");
    check(validEabToken(rawHmac), "EAB HMAC Key 格式无效");
    bool registerNow = body.contains("register_google") ? body.at("register_google").asBool() : true;
    std::string err;
    if (registerNow) {
      auto contact = emailToUse;
      auto domain = getSetting("panel_domain", "");
      if (contact.empty() && validDomain(domain)) contact = "admin@" + domain;
      if (!ssl::registerGoogleAccount({rawKid, rawHmac}, contact, err)) fail(err);
      didRegister = true;
    } else {
      check(!ssl::googleAccountRegistered(), "已有 Google 账号，更换凭据时请立即注册验证");
      if (!ssl::saveGoogleEab(rawKid, rawHmac, err)) fail(err, 500);
    }
  }
  if (body.contains("default_ca")) {
    if (ca == "google")
      check(ssl::googleAccountRegistered() || ssl::loadGoogleEab().configured(),
            "请先配置并验证 Google Trust Services EAB 凭据");
    setSetting("dns_acme_ca", ca);
  }
  if (hasEmail) setSetting("dns_acme_email", emailToUse);
  auditLog("ssl.ca.update", "acme", "ok",
           "默认 CA：" + ssl::caDisplayName(ssl::defaultAcmeCa()) + (didRegister ? "（已注册 Google 账号）" : ""),
           &req);
  return Response::ok(caStatusJson());
}

// The panel scheduler is authoritative; the systemd timer only asks it to run
// a check, so both paths share the same per-domain task locks.
Response dnsRenewalInstall(Request &req) {
  (void)req;
  std::string err;
  bool wroteService = util::writeFileAtomic(kSslService, sslServiceContent(), 0644, &err);
  check(wroteService, "写入服务单元失败：" + err);
  bool wroteTimer = util::writeFileAtomic(kSslTimer, sslTimerContent(), 0644, &err);
  check(wroteTimer, "写入定时器失败：" + err);
  util::execArgs({"systemctl", "daemon-reload"}, 30);
  auto r = util::execArgs({"systemctl", "enable", "--now", "wushang-panel-ssl.timer"}, 30);
  check(r.code == 0, "启用定时器失败：" + r.out);
  return Response::ok();
}

} // namespace

// Lets the task system recover and retry certificate work after a restart.
void registerDnsTaskKinds() {
  ssl::registerSslTaskKind();
  // Legacy kind kept so tasks created before the certificate centre still resume.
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
        int failed = 0;
        for (auto &domain : domains) {
          ssl::IssueOptions opt = ssl::issueFromPayload(p);
          opt.domain = domain;
          if (ssl::issueDomain(t, opt) != 0) failed++;
        }
        return failed == 0 ? 0 : 1;
      },
      true);
}

// After task recovery: a certificate row still marked "issuing" without an
// active task belongs to a run that was interrupted, and must not stay stuck.
void resetInterruptedCerts() {
  for (auto &r : db().query("SELECT domain FROM dns_certs WHERE status='issuing'")) {
    std::string domain = r.get("domain");
    bool active = false;
    for (auto &t : listTasks()) {
      if (t.at("kind").str() != "ssl-issue" && t.at("kind").str() != "dns-ssl") continue;
      std::string state = t.at("state").str();
      if (state != "pending" && state != "running" && state != "retry_wait" && state != "paused") continue;
      if (t.at("payload").str().find("\"" + domain + "\"") != std::string::npos) {
        active = true;
        break;
      }
    }
    if (active) continue;
    db().transaction([&] {
      db().insert("UPDATE dns_certs SET status='failed',message='签发任务被中断，可重新发起' WHERE domain=? AND status='issuing'",
                  {domain});
      if (db().changes() > 0) ssl::orders::update(0, domain, "interrupted", "任务被中断", util::nowSec());
    });
  }
}

// Background schedulers start only once the panel is actually listening, so a
// process that fails to bind never leaves half-finished work behind.
// Implementation lives in api_common.cpp as a single unified event-driven thread.

void registerDnsRoutes() {
  registerDnsTaskKinds();
  dns::registerSyncTaskKind();
  auto &r = router();
  r.add("GET", "/api/dns/providers", dnsProviders);
  r.add("GET", "/api/dns/accounts", dnsAccounts);
  r.add("POST", "/api/dns/accounts", dnsAccountAdd);
  r.add("POST", "/api/dns/accounts/test", dnsAccountTest);
  r.add("POST", "/api/dns/accounts/:id", dnsAccountUpdate);
  r.add("POST", "/api/dns/accounts/:id/sync", dnsAccountSync);
  r.add("DELETE", "/api/dns/accounts/:id", dnsAccountDel);
  r.add("GET", "/api/dns/domains", dnsDomains);
  r.add("GET", "/api/dns/zones", dnsZones);
  r.add("POST", "/api/dns/zones/:id", dnsZoneUpdate);
  // DNS records (static paths must be registered before the :id routes).
  r.add("GET", "/api/dns/records", dnsRecords);
  r.add("POST", "/api/dns/records", dnsRecordAdd);
  r.add("POST", "/api/dns/records/sync", dnsRecordsSync);
  r.add("POST", "/api/dns/records/batch", dnsRecordsBatch);
  r.add("POST", "/api/dns/records/import", dnsRecordsImport);
  r.add("GET", "/api/dns/records/export", dnsRecordsExport);
  r.add("GET", "/api/dns/records/history", dnsRecordsHistory);
  r.add("POST", "/api/dns/records/check", dnsRecordsCheck);
  r.add("POST", "/api/dns/records/replace-ip", dnsRecordsReplaceIp);
  r.add("POST", "/api/dns/records/:id", dnsRecordUpdate);
  r.add("DELETE", "/api/dns/records/:id", dnsRecordDel);
  r.add("GET", "/api/dns/certs", dnsCerts);
  r.add("POST", "/api/dns/certs/issue", dnsCertsIssue);
  r.add("POST", "/api/dns/certs/renew", dnsCertsRenew);
  r.add("POST", "/api/dns/certs/apply", dnsCertsApply);
  r.add("DELETE", "/api/dns/certs/:id", dnsCertDel);
  r.add("GET", "/api/dns/renewal", dnsRenewalGet);
  r.add("POST", "/api/dns/renewal", dnsRenewalInstall);
  r.add("GET", "/api/dns/ca", dnsCaGet);
  r.add("POST", "/api/dns/ca", dnsCaSave);
  // Certificate centre aliases.
  r.add("GET", "/api/certificates", dnsCerts);
  r.add("GET", "/api/certificates/ca", dnsCaGet);
  r.add("POST", "/api/certificates/ca", dnsCaSave);
  r.add("POST", "/api/certificates/issue", dnsCertsIssue);
  r.add("POST", "/api/certificates/renew", dnsCertsRenew);
  r.add("POST", "/api/certificates/upload", dnsCertUpload);
  r.add("POST", "/api/certificates/:id", dnsCertUpdate);
  r.add("POST", "/api/certificates/:id/deploy", dnsCertsApply);
  r.add("GET", "/api/certificates/:id/versions", dnsCertVersions);
  r.add("POST", "/api/certificates/:id/rollback", dnsCertRollback);
  r.add("GET", "/api/certificates/:id/download", dnsCertDownload);
  r.add("POST", "/api/certificates/:id/panel", dnsCertPanel);
  registerDnsAutomationRoutes();
}

} // namespace panel
