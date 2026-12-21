// DNS automation APIs: DDNS rules, health checks and failover policies.
#include "api_dns_auto.hpp"
#include "api.hpp"
#include "core/audit.hpp"
#include "dns/automation.hpp"
#include "dns/records.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <set>

namespace panel {
namespace {

std::string jid(const Json &body, const char *key) {
  const Json &v = body.at(key);
  if (v.isNumber()) return std::to_string(v.asInt());
  return util::trim(v.str());
}

int64_t toI64(const std::string &s) {
  try {
    return std::stoll(s);
  } catch (...) {
    return 0;
  }
}

bool validV4(const std::string &v) {
  in_addr a{};
  return inet_pton(AF_INET, v.c_str(), &a) == 1;
}

bool validV6(const std::string &v) {
  in6_addr a{};
  return inet_pton(AF_INET6, v.c_str(), &a) == 1;
}

bool validForFamily(const std::string &ip, const std::string &type) {
  return type == "AAAA" ? validV6(ip) : validV4(ip);
}

std::string cachedRecordId(int64_t zoneId, const std::string &name, const std::string &type) {
  dns::ZoneRef zone;
  std::string err;
  if (!dns::loadZone(std::to_string(zoneId), zone, err)) return "";
  for (auto &r : dns::cachedRecords(zone)) {
    if (util::upper(r.type) == type && util::lower(r.name) == util::lower(name)) return r.id;
  }
  return "";
}

int intField(const Json &b, const char *key, int def) { return int(b.at(key).asInt(def)); }

std::string strField(const Json &b, const char *key, const std::string &def = "") {
  return util::trim(b.at(key).str(def.c_str()));
}

Json ddnsJson(const Db::Row &r) {
  Json o = Json::object();
  o["id"] = r.getInt("id");
  o["zone_id"] = r.getInt("zone_id");
  o["account_id"] = r.getInt("account_id");
  o["domain"] = r.get("domain");
  o["record_id"] = r.get("record_id");
  o["name"] = r.get("name");
  o["type"] = r.get("type");
  o["source"] = r.get("source");
  o["iface"] = r.get("iface");
  o["interval"] = r.getInt("interval");
  o["enabled"] = r.getInt("enabled") == 1;
  o["last_ip"] = r.get("last_ip");
  o["last_run"] = r.getInt("last_run");
  o["last_change"] = r.getInt("last_change");
  o["last_result"] = r.get("last_result");
  o["last_ok"] = r.getInt("last_ok") == 1;
  o["created"] = r.getInt("created");
  o["updated"] = r.getInt("updated");
  return o;
}

Json failoverJson(const Db::Row &r) {
  Json o = Json::object();
  o["id"] = r.getInt("id");
  o["zone_id"] = r.getInt("zone_id");
  o["account_id"] = r.getInt("account_id");
  o["domain"] = r.get("domain");
  o["record_id"] = r.get("record_id");
  o["name"] = r.get("name");
  o["type"] = r.get("type");
  o["primary_ip"] = r.get("primary_ip");
  Json backups = Json::parseOr(r.get("backups"), Json::array());
  o["backups"] = backups;
  o["proto"] = r.get("proto");
  o["port"] = r.getInt("port");
  o["path"] = r.get("path");
  o["check_host"] = r.get("check_host");
  o["expect_status"] = r.get("expect_status");
  o["expect_body"] = r.get("expect_body");
  o["interval"] = r.getInt("interval");
  o["timeout"] = r.getInt("timeout");
  o["fail_threshold"] = r.getInt("fail_threshold");
  o["recover_threshold"] = r.getInt("recover_threshold");
  o["cooldown"] = r.getInt("cooldown");
  o["auto_failback"] = r.getInt("auto_failback") == 1;
  o["mode"] = r.get("mode");
  o["enabled"] = r.getInt("enabled") == 1;
  o["active_ip"] = r.get("active_ip");
  o["state"] = r.get("state");
  o["fail_count"] = r.getInt("fail_count");
  o["ok_count"] = r.getInt("ok_count");
  o["last_check"] = r.getInt("last_check");
  o["last_latency"] = r.getInt("last_latency");
  o["last_error"] = r.get("last_error");
  o["last_switch"] = r.getInt("last_switch");
  o["created"] = r.getInt("created");
  o["updated"] = r.getInt("updated");
  return o;
}

Db::Row ddnsRow(int64_t id) {
  auto rows = db().query("SELECT d.*, COALESCE(z.domain,'') AS domain FROM ddns_rules d "
                         "LEFT JOIN dns_zones z ON z.id=d.zone_id WHERE d.id=?",
                         {std::to_string(id)});
  check(!rows.empty(), "DDNS 规则不存在", 404);
  return rows[0];
}

Db::Row failoverRow(int64_t id) {
  auto rows = db().query("SELECT d.*, COALESCE(z.domain,'') AS domain FROM failover_rules d "
                         "LEFT JOIN dns_zones z ON z.id=d.zone_id WHERE d.id=?",
                         {std::to_string(id)});
  check(!rows.empty(), "故障切换策略不存在", 404);
  return rows[0];
}

// ------------------------- DDNS -------------------------

Response ddnsList(Request &req) {
  Json arr = Json::array();
  std::string zoneId = util::trim(req.queryParam("zone_id"));
  std::string sql = "SELECT d.*, COALESCE(z.domain,'') AS domain FROM ddns_rules d "
                    "LEFT JOIN dns_zones z ON z.id=d.zone_id";
  std::vector<std::string> params;
  if (!zoneId.empty()) {
    sql += " WHERE d.zone_id=?";
    params.push_back(zoneId);
  }
  sql += " ORDER BY d.id DESC";
  for (auto &r : db().query(sql, params)) arr.push(ddnsJson(r));
  Json data = Json::object();
  data["rules"] = arr;
  data["note"] = "单机模式限制：面板所在服务器完全离线时无法执行地址检测与 DDNS 更新。";
  return Response::ok(data);
}

void validateDdnsFields(const dns::ZoneRef &zone, Json &body, std::string &name, std::string &type,
                        std::string &source, std::string &iface, int &interval, bool creating) {
  type = util::upper(strField(body, "type", "A"));
  check(type == "A" || type == "AAAA", "DDNS 仅支持 A 与 AAAA 记录");
  std::string rawName = strField(body, "name");
  std::string nameErr;
  name = dns::normalizeRecordName(zone, rawName, nameErr);
  check(!name.empty(), nameErr.empty() ? "记录名称无效" : nameErr);
  source = util::lower(strField(body, "source", creating ? (type == "AAAA" ? "public6" : "public4") : ""));
  if (creating || !source.empty()) {
    check(source == "public4" || source == "public6" || source == "interface",
          "地址来源需为 public4、public6 或 interface");
    check(!(source == "public4" && type != "A"), "IPv4 检测源只能用于 A 记录");
    check(!(source == "public6" && type != "AAAA"), "IPv6 检测源只能用于 AAAA 记录");
  }
  iface = strField(body, "iface");
  interval = intField(body, "interval", 300);
  check(interval >= 30 && interval <= 86400, "检测周期需在 30 到 86400 秒之间");
}

Response ddnsCreate(Request &req) {
  auto body = req.json();
  std::string zoneRowId = jid(body, "zone_id");
  check(!zoneRowId.empty(), "缺少 zone_id");
  dns::ZoneRef zone;
  std::string err;
  check(dns::loadZone(zoneRowId, zone, err), err, 404);
  int64_t zoneId = toI64(zoneRowId);

  std::string name, type, source, iface;
  int interval = 300;
  validateDdnsFields(zone, body, name, type, source, iface, interval, true);
  check(dns::checkRecordControlConflict(zoneId, name, type, false, 0, err), err);
  check(db().query("SELECT id FROM ddns_rules WHERE zone_id=? AND lower(name)=lower(?) AND upper(type)=upper(?)",
                   {zoneRowId, name, type})
            .empty(),
        "该记录已存在 DDNS 规则");
  std::string recordId = strField(body, "record_id");
  if (recordId.empty()) recordId = cachedRecordId(zoneId, name, type);
  bool enabled = body.contains("enabled") ? body.at("enabled").asBool() : true;
  int64_t now = util::nowSec();
  int64_t id = db().insert("INSERT INTO ddns_rules(zone_id,account_id,record_id,name,type,source,iface,interval,enabled,"
                           "created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           {zoneRowId, zone.accountId, recordId, name, type, source, iface, std::to_string(interval),
                            enabled ? "1" : "0", std::to_string(now), std::to_string(now)});
  auditLog("dns.ddns.create", "ddns_rule:" + std::to_string(id), "ok", type + " " + name + " " + source, &req);
  dns::notifyAutomationScheduler();
  return Response::ok(ddnsJson(ddnsRow(id)));
}

Response ddnsUpdate(Request &req) {
  int64_t id = toI64(req.param("id"));
  Db::Row row = ddnsRow(id);
  auto body = req.json();
  dns::ZoneRef zone;
  std::string err;
  check(dns::loadZone(row.get("zone_id"), zone, err), err, 404);
  Json merged = Json::object();
  merged["type"] = row.get("type");
  merged["name"] = row.get("name");
  merged["source"] = row.get("source");
  merged["iface"] = row.get("iface");
  merged["interval"] = row.getInt("interval", 300);
  for (const char *k : {"type", "name", "source", "iface", "interval"})
    if (body.contains(k)) merged[k] = body.at(k);
  std::string name, type, source, iface;
  int interval = 300;
  validateDdnsFields(zone, merged, name, type, source, iface, interval, true);
  check(name == row.get("name") && type == row.get("type"), "不能修改记录名称或类型，请删除后重新创建");
  bool enabled = body.contains("enabled") ? body.at("enabled").asBool() : row.getInt("enabled") == 1;
  db().insert("UPDATE ddns_rules SET source=?,iface=?,interval=?,enabled=?,updated=? WHERE id=?",
              {source, iface, std::to_string(interval), enabled ? "1" : "0", std::to_string(util::nowSec()),
               std::to_string(id)});
  auditLog("dns.ddns.update", "ddns_rule:" + std::to_string(id), "ok",
           source + " 每 " + std::to_string(interval) + " 秒", &req);
  dns::notifyAutomationScheduler();
  return Response::ok(ddnsJson(ddnsRow(id)));
}

Response ddnsDelete(Request &req) {
  int64_t id = toI64(req.param("id"));
  ddnsRow(id);
  db().insert("DELETE FROM ddns_rules WHERE id=?", {std::to_string(id)});
  db().insert("DELETE FROM ddns_history WHERE rule_id=?", {std::to_string(id)});
  auditLog("dns.ddns.delete", "ddns_rule:" + std::to_string(id), "ok", "", &req);
  dns::notifyAutomationScheduler();
  return Response::ok();
}

Response ddnsRun(Request &req) {
  int64_t id = toI64(req.param("id"));
  ddnsRow(id);
  dns::DdnsResult r = dns::runDdnsRule(id);
  auditLog("dns.ddns.run", "ddns_rule:" + std::to_string(id), r.ok ? "ok" : "failed", r.message, &req);
  Json o = Json::object();
  o["ok"] = r.ok;
  o["changed"] = r.changed;
  o["skipped"] = r.skipped;
  o["verified"] = r.verified;
  o["ip"] = r.ip;
  o["message"] = r.message;
  o["rule"] = ddnsJson(ddnsRow(id));
  return Response::ok(o);
}

Json historyRows(const std::string &table, const std::string &ruleId, int limit) {
  Json arr = Json::array();
  for (auto &r : db().query("SELECT * FROM " + table + " WHERE rule_id=? ORDER BY id DESC LIMIT ?",
                            {ruleId, std::to_string(limit)})) {
    Json o = Json::object();
    for (auto &kv : r.cols) {
      if (kv.first == "id" || kv.first == "rule_id" || kv.first == "t" || kv.first == "ok" || kv.first == "verified" ||
          kv.first == "latency_ms" || kv.first == "status_code")
        o[kv.first] = r.getInt(kv.first);
      else
        o[kv.first] = r.get(kv.first);
    }
    arr.push(o);
  }
  return arr;
}

int limitParam(const Request &req, int def = 100) {
  std::string l = req.queryParam("limit");
  if (l.empty()) return def;
  return std::max(1, std::min(1000, int(toI64(l))));
}

Response ddnsHistory(Request &req) {
  int64_t id = toI64(req.param("id"));
  ddnsRow(id);
  Json data = Json::object();
  data["history"] = historyRows("ddns_history", std::to_string(id), limitParam(req));
  return Response::ok(data);
}

// ------------------------- failover -------------------------

Response failoverList(Request &req) {
  Json arr = Json::array();
  std::string zoneId = util::trim(req.queryParam("zone_id"));
  std::string sql = "SELECT d.*, COALESCE(z.domain,'') AS domain FROM failover_rules d "
                    "LEFT JOIN dns_zones z ON z.id=d.zone_id";
  std::vector<std::string> params;
  if (!zoneId.empty()) {
    sql += " WHERE d.zone_id=?";
    params.push_back(zoneId);
  }
  sql += " ORDER BY d.id DESC";
  for (auto &r : db().query(sql, params)) arr.push(failoverJson(r));
  Json data = Json::object();
  data["rules"] = arr;
  data["note"] = "单机模式限制：面板所在服务器完全离线时无法继续执行健康检查与故障切换。";
  return Response::ok(data);
}

struct FailoverInput {
  std::string name, type, primaryIp, proto = "http", path = "/", checkHost, expectStatus, expectBody, mode = "auto";
  std::vector<std::string> backups;
  int port = 80, interval = 60, timeout = 5, failThreshold = 3, recoverThreshold = 5, cooldown = 600;
  bool autoFailback = true, enabled = true;
};

std::vector<std::string> parseBackups(const Json &v) {
  std::vector<std::string> out;
  if (v.isArray()) {
    for (auto &x : v.arr()) {
      std::string s = util::trim(x.str());
      if (!s.empty()) out.push_back(s);
    }
  } else {
    std::string s = v.str();
    for (char &c : s)
      if (c == ',' || c == ';' || c == '\n' || c == ' ' || c == '\t') c = ',';
    for (auto &p : util::split(s, ','))
      if (!util::trim(p).empty()) out.push_back(util::trim(p));
  }
  return out;
}

void validateFailoverInput(const dns::ZoneRef &zone, const Json &body, bool creating, FailoverInput &in,
                           const Db::Row *existing) {
  in.type = util::upper(body.contains("type") ? strField(body, "type") : (existing ? existing->get("type") : "A"));
  check(in.type == "A" || in.type == "AAAA", "故障切换仅支持 A 与 AAAA 记录");
  std::string rawName = body.contains("name") ? strField(body, "name") : (existing ? existing->get("name") : "");
  std::string nameErr;
  in.name = dns::normalizeRecordName(zone, rawName, nameErr);
  check(!in.name.empty(), nameErr.empty() ? "记录名称无效" : nameErr);
  in.primaryIp = util::trim(body.contains("primary_ip")
                                ? body.at("primary_ip").str()
                                : (existing ? existing->get("primary_ip") : ""));
  check(validForFamily(in.primaryIp, in.type),
        in.type == "AAAA" ? "主服务器 IP 需为有效的 IPv6 地址" : "主服务器 IP 需为有效的 IPv4 地址");

  std::vector<std::string> rawBackups;
  if (body.contains("backups")) {
    rawBackups = parseBackups(body.at("backups"));
  } else if (existing) {
    Json jb = Json::parseOr(existing->get("backups"), Json::array());
    rawBackups = parseBackups(jb);
  }
  in.backups.clear();
  std::set<std::string> seen = {in.primaryIp};
  for (auto &b : rawBackups) {
    check(validForFamily(b, in.type),
          in.type == "AAAA" ? "备用 IP 需为有效的 IPv6 地址：" + b : "备用 IP 需为有效的 IPv4 地址：" + b);
    if (seen.insert(b).second) in.backups.push_back(b);
  }
  check(!in.backups.empty(), "至少需要一个与主服务器不同的备用 IP");

  in.proto = util::lower(body.contains("proto") ? strField(body, "proto") : (existing ? existing->get("proto") : "http"));
  check(in.proto == "http" || in.proto == "https" || in.proto == "tcp", "检查协议需为 http、https 或 tcp");
  int defaultPort = in.proto == "https" ? 443 : 80;
  in.port = intField(body, "port", existing ? int(existing->getInt("port", defaultPort)) : defaultPort);
  if (!body.contains("port") && existing && existing->get("proto") != in.proto) in.port = defaultPort;
  check(in.port >= 1 && in.port <= 65535, "端口需在 1 到 65535 之间");
  in.path = body.contains("path") ? strField(body, "path", "/") : (existing ? existing->get("path") : "/");
  if (in.path.empty()) in.path = "/";
  check(in.path.size() <= 512 && in.path[0] == '/', "检查路径需以 / 开头且不超过 512 个字符");
  for (unsigned char c : in.path)
    check(c > 0x20 && c != 0x7f && c != '\\', "检查路径包含非法字符");
  in.checkHost = body.contains("check_host") ? strField(body, "check_host") : (existing ? existing->get("check_host") : "");
  check(in.checkHost.size() <= 255, "Host 头格式无效");
  for (unsigned char c : in.checkHost)
    check(isalnum(c) || c == '.' || c == '-' || c == '_' || c == ':' || c == '[' || c == ']',
          "Host 头格式无效");
  in.expectStatus = body.contains("expect_status") ? strField(body, "expect_status")
                                                   : (existing ? existing->get("expect_status") : "");
  for (char c : in.expectStatus)
    check(isdigit((unsigned char)c) || c == '-' || c == ',' || c == ' ', "期望状态码格式无效，例如 200、200-299 或 200,204");
  in.expectBody = body.contains("expect_body") ? body.at("expect_body").str() : (existing ? existing->get("expect_body") : "");
  check(in.expectBody.size() <= 512, "响应内容匹配文本不能超过 512 个字符");

  in.interval = intField(body, "interval", existing ? int(existing->getInt("interval", 60)) : 60);
  check(in.interval >= 10 && in.interval <= 86400, "检查周期需在 10 到 86400 秒之间");
  in.timeout = intField(body, "timeout", existing ? int(existing->getInt("timeout", 5)) : 5);
  check(in.timeout >= 1 && in.timeout <= 60, "请求超时需在 1 到 60 秒之间");
  in.failThreshold = intField(body, "fail_threshold", existing ? int(existing->getInt("fail_threshold", 3)) : 3);
  check(in.failThreshold >= 1 && in.failThreshold <= 100, "连续失败次数需在 1 到 100 之间");
  in.recoverThreshold = intField(body, "recover_threshold", existing ? int(existing->getInt("recover_threshold", 5)) : 5);
  check(in.recoverThreshold >= 1 && in.recoverThreshold <= 100, "连续恢复次数需在 1 到 100 之间");
  in.cooldown = intField(body, "cooldown", existing ? int(existing->getInt("cooldown", 600)) : 600);
  check(in.cooldown >= 0 && in.cooldown <= 86400, "切换冷却时间需在 0 到 86400 秒之间");
  in.autoFailback = body.contains("auto_failback") ? body.at("auto_failback").asBool()
                                                   : (existing ? existing->getInt("auto_failback", 1) == 1 : true);
  in.mode = util::lower(body.contains("mode") ? strField(body, "mode") : (existing ? existing->get("mode") : "auto"));
  check(in.mode == "auto" || in.mode == "manual", "模式需为 auto 或 manual");
  in.enabled = body.contains("enabled") ? body.at("enabled").asBool() : (existing ? existing->getInt("enabled", 1) == 1 : true);
  (void)creating;
}

Json backupsJson(const std::vector<std::string> &backups) {
  Json arr = Json::array();
  for (auto &b : backups) arr.push(b);
  return arr;
}

Response failoverCreate(Request &req) {
  auto body = req.json();
  std::string zoneRowId = jid(body, "zone_id");
  check(!zoneRowId.empty(), "缺少 zone_id");
  dns::ZoneRef zone;
  std::string err;
  check(dns::loadZone(zoneRowId, zone, err), err, 404);
  int64_t zoneId = toI64(zoneRowId);
  FailoverInput in;
  validateFailoverInput(zone, body, true, in, nullptr);
  check(dns::checkRecordControlConflict(zoneId, in.name, in.type, true, 0, err), err);
  check(db().query("SELECT id FROM failover_rules WHERE zone_id=? AND lower(name)=lower(?) AND upper(type)=upper(?)",
                   {zoneRowId, in.name, in.type})
            .empty(),
        "该记录已存在故障切换策略");
  std::string recordId = strField(body, "record_id");
  if (recordId.empty()) recordId = cachedRecordId(zoneId, in.name, in.type);
  int64_t now = util::nowSec();
  int64_t id = db().insert(
      "INSERT INTO failover_rules(zone_id,account_id,record_id,name,type,primary_ip,backups,proto,port,path,check_host,"
      "expect_status,expect_body,interval,timeout,fail_threshold,recover_threshold,cooldown,auto_failback,mode,enabled,"
      "active_ip,state,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      {zoneRowId, zone.accountId, recordId, in.name, in.type, in.primaryIp, backupsJson(in.backups).dump(), in.proto,
       std::to_string(in.port), in.path, in.checkHost, in.expectStatus, in.expectBody, std::to_string(in.interval),
       std::to_string(in.timeout), std::to_string(in.failThreshold), std::to_string(in.recoverThreshold),
       std::to_string(in.cooldown), in.autoFailback ? "1" : "0", in.mode, in.enabled ? "1" : "0", in.primaryIp,
       "unknown", std::to_string(now), std::to_string(now)});
  auditLog("dns.failover.create", "failover_rule:" + std::to_string(id), "ok",
           in.type + " " + in.name + " 主 " + in.primaryIp + " 备 " + std::to_string(in.backups.size()) + " 个", &req);
  dns::notifyAutomationScheduler();
  return Response::ok(failoverJson(failoverRow(id)));
}

Response failoverUpdate(Request &req) {
  int64_t id = toI64(req.param("id"));
  Db::Row row = failoverRow(id);
  auto body = req.json();
  dns::ZoneRef zone;
  std::string err;
  check(dns::loadZone(row.get("zone_id"), zone, err), err, 404);
  FailoverInput in;
  validateFailoverInput(zone, body, false, in, &row);
  check(in.name == row.get("name") && in.type == row.get("type"), "不能修改记录名称或类型，请删除后重新创建");
  std::string active = row.get("active_ip");
  bool activeValid = active == in.primaryIp;
  for (auto &b : in.backups)
    if (b == active) activeValid = true;
  if (!activeValid) active = in.primaryIp;
  db().insert("UPDATE failover_rules SET primary_ip=?,backups=?,proto=?,port=?,path=?,check_host=?,expect_status=?,"
              "expect_body=?,interval=?,timeout=?,fail_threshold=?,recover_threshold=?,cooldown=?,auto_failback=?,"
              "mode=?,enabled=?,active_ip=?,updated=? WHERE id=?",
              {in.primaryIp, backupsJson(in.backups).dump(), in.proto, std::to_string(in.port), in.path, in.checkHost,
               in.expectStatus, in.expectBody, std::to_string(in.interval), std::to_string(in.timeout),
               std::to_string(in.failThreshold), std::to_string(in.recoverThreshold), std::to_string(in.cooldown),
               in.autoFailback ? "1" : "0", in.mode, in.enabled ? "1" : "0", active,
               std::to_string(util::nowSec()), std::to_string(id)});
  auditLog("dns.failover.update", "failover_rule:" + std::to_string(id), "ok", "", &req);
  dns::notifyAutomationScheduler();
  return Response::ok(failoverJson(failoverRow(id)));
}

Response failoverDelete(Request &req) {
  int64_t id = toI64(req.param("id"));
  failoverRow(id);
  db().insert("DELETE FROM failover_rules WHERE id=?", {std::to_string(id)});
  db().insert("DELETE FROM failover_history WHERE rule_id=?", {std::to_string(id)});
  db().insert("DELETE FROM health_checks WHERE rule_id=?", {std::to_string(id)});
  auditLog("dns.failover.delete", "failover_rule:" + std::to_string(id), "ok", "", &req);
  dns::notifyAutomationScheduler();
  return Response::ok();
}

Response failoverSwitch(Request &req) {
  int64_t id = toI64(req.param("id"));
  Db::Row row = failoverRow(id);
  auto body = req.json();
  std::string ip = strField(body, "ip");
  check(!ip.empty(), "缺少目标 IP");
  std::string err;
  bool switched = dns::manualSwitchFailover(id, ip, req.user, err);
  check(switched, err);
  auditLog("dns.failover.switch", "failover_rule:" + std::to_string(id), "ok", "切换至 " + ip, &req);
  Json o = Json::object();
  o["ok"] = true;
  o["rule"] = failoverJson(failoverRow(id));
  return Response::ok(o);
}

Response failoverCheck(Request &req) {
  int64_t id = toI64(req.param("id"));
  failoverRow(id);
  dns::FailoverOutcome r = dns::evaluateFailoverRule(id, 0);
  auditLog("dns.failover.check", "failover_rule:" + std::to_string(id), r.ok ? "ok" : "failed", r.message, &req);
  Json o = Json::object();
  o["ok"] = r.ok;
  o["switched"] = r.switched;
  o["event"] = r.event;
  o["message"] = r.message;
  o["status_code"] = r.statusCode;
  o["latency_ms"] = r.latencyMs;
  o["rule"] = failoverJson(failoverRow(id));
  return Response::ok(o);
}

Response failoverHistory(Request &req) {
  int64_t id = toI64(req.param("id"));
  failoverRow(id);
  Json data = Json::object();
  data["history"] = historyRows("failover_history", std::to_string(id), limitParam(req));
  data["checks"] = historyRows("health_checks", std::to_string(id), limitParam(req, 50));
  return Response::ok(data);
}

Response healthList(Request &req) {
  std::string ruleId = util::trim(req.queryParam("rule_id"));
  std::string sql = "SELECT * FROM health_checks";
  std::vector<std::string> params;
  if (!ruleId.empty()) {
    sql += " WHERE rule_id=?";
    params.push_back(ruleId);
  }
  sql += " ORDER BY id DESC LIMIT ?";
  params.push_back(std::to_string(limitParam(req)));
  Json arr = Json::array();
  for (auto &r : db().query(sql, params)) {
    Json o = Json::object();
    o["id"] = r.getInt("id");
    o["rule_id"] = r.getInt("rule_id");
    o["t"] = r.getInt("t");
    o["target_ip"] = r.get("target_ip");
    o["ok"] = r.getInt("ok") == 1;
    o["latency_ms"] = r.getInt("latency_ms");
    o["status_code"] = r.getInt("status_code");
    o["error"] = r.get("error");
    arr.push(o);
  }
  Json data = Json::object();
  data["checks"] = arr;
  return Response::ok(data);
}

} // namespace

void registerDnsAutomationRoutes() {
  auto &r = router();
  r.add("GET", "/api/dns/ddns", ddnsList);
  r.add("POST", "/api/dns/ddns", ddnsCreate);
  r.add("POST", "/api/dns/ddns/:id", ddnsUpdate);
  r.add("POST", "/api/dns/ddns/:id/run", ddnsRun);
  r.add("GET", "/api/dns/ddns/:id/history", ddnsHistory);
  r.add("DELETE", "/api/dns/ddns/:id", ddnsDelete);
  r.add("GET", "/api/dns/health", healthList);
  r.add("GET", "/api/dns/failover", failoverList);
  r.add("POST", "/api/dns/failover", failoverCreate);
  r.add("POST", "/api/dns/failover/:id", failoverUpdate);
  r.add("POST", "/api/dns/failover/:id/switch", failoverSwitch);
  r.add("POST", "/api/dns/failover/:id/check", failoverCheck);
  r.add("GET", "/api/dns/failover/:id/history", failoverHistory);
  r.add("DELETE", "/api/dns/failover/:id", failoverDelete);
}

} // namespace panel