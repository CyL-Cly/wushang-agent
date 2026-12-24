#include "sync.hpp"
#include "credentials.hpp"
#include "store.hpp"
#include "tasks/tasks.hpp"
#include "util.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <map>
#include <set>
#include <thread>

namespace panel::dns {

namespace {

std::atomic_bool g_schedulerStarted{false};

std::string lowerStr(std::string s) {
  for (auto &c : s) c = char(tolower((unsigned char)c));
  return s;
}

std::string joinNs(const std::vector<std::string> &ns) {
  std::string out;
  for (auto &n : ns) {
    if (!out.empty()) out += ",";
    out += n;
  }
  return out;
}

std::vector<std::string> splitNs(const std::string &s) {
  std::vector<std::string> out;
  for (auto &part : util::split(s, ',')) {
    std::string v = lowerStr(util::trim(part));
    while (!v.empty() && v.back() == '.') v.pop_back();
    if (!v.empty()) out.push_back(v);
  }
  return out;
}

// Authoritative NS records of a domain, best effort. An empty result means the
// lookup was not possible (no dig/nslookup, or the domain does not resolve).
std::vector<std::string> lookupNs(const std::string &domain) {
  std::vector<std::string> out;
  auto r = util::exec("dig +short NS " + util::shellEscapeArg(domain) + " 2>/dev/null", 10);
  if (r.code == 0) {
    for (auto &line : util::splitLines(r.out)) {
      std::string v = lowerStr(util::trim(line));
      while (!v.empty() && v.back() == '.') v.pop_back();
      if (!v.empty() && v.find(' ') == std::string::npos) out.push_back(v);
    }
    if (!out.empty()) return out;
  }
  auto r2 = util::exec("nslookup -type=NS " + util::shellEscapeArg(domain) + " 2>/dev/null", 10);
  if (r2.code == 0) {
    for (auto &line : util::splitLines(r2.out)) {
      auto pos = line.find("nameserver = ");
      if (pos == std::string::npos) continue;
      std::string v = lowerStr(util::trim(line.substr(pos + 14)));
      while (!v.empty() && v.back() == '.') v.pop_back();
      if (!v.empty()) out.push_back(v);
    }
  }
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}

bool nsOverlap(const std::vector<std::string> &a, const std::vector<std::string> &b) {
  for (auto &x : a)
    if (std::find(b.begin(), b.end(), x) != b.end()) return true;
  return false;
}

} // namespace

bool syncAccount(const std::string &accountId, SyncSummary &summary, std::string &error) {
  auto rows = db().query("SELECT * FROM dns_accounts WHERE id=?", {accountId});
  if (rows.empty()) {
    error = "DNS 账号不存在";
    return false;
  }
  std::string type = rows[0].get("type");
  Json cred = loadCredentials(rows[0]);
  auto provider = makeProvider(type, cred);
  if (!provider) {
    error = "不支持的 DNS 服务商类型：" + type;
    db().insert("UPDATE dns_accounts SET status='error',last_error=? WHERE id=?", {error, accountId});
    return false;
  }
  std::vector<Zone> zones;
  Result res = provider->listZones(zones);
  int64_t now = util::nowSec();
  if (!res.ok) {
    error = res.error;
    db().insert("UPDATE dns_accounts SET status='error',last_error=? WHERE id=?", {error, accountId});
    return false;
  }

  std::set<std::string> seen;
  for (auto &z : zones) {
    if (!validDomain(z.domain)) continue;
    seen.insert(z.domain);
    auto existing = db().query("SELECT id,lost FROM dns_zones WHERE account_id=? AND domain=?", {accountId, z.domain});
    std::string status = z.status.empty() ? "active" : lowerStr(z.status);
    if (existing.empty()) {
      // Newly discovered domains never get a certificate on their own: the
      // operator picks the domains to issue for after the account is saved.
      // auto_issue stays off until it is enabled explicitly per domain.
      db().insert("INSERT INTO dns_zones(account_id,domain,zone_id,provider,status,authoritative,auto_issue,lost,"
                  "synced_at,created,name_servers,record_count) VALUES(?,?,?,?,?,0,0,0,?,?,?,?)",
                  {accountId, z.domain, z.zoneId, type, status, std::to_string(now), std::to_string(now),
                   joinNs(z.nameServers), std::to_string(z.recordCount)});
      summary.added++;
    } else {
      db().insert("UPDATE dns_zones SET zone_id=?,provider=?,status=?,lost=0,synced_at=?,name_servers=?,"
                  "record_count=? WHERE id=?",
                  {z.zoneId, type, status, std::to_string(now), joinNs(z.nameServers),
                   std::to_string(z.recordCount), existing[0].get("id")});
      summary.updated++;
    }
  }
  // Domains that disappeared are marked lost; certificates and site configs stay.
  for (auto &r : db().query("SELECT id,domain,lost FROM dns_zones WHERE account_id=? AND lost=0", {accountId})) {
    if (seen.count(r.get("domain"))) continue;
    db().insert("UPDATE dns_zones SET lost=1,status='lost',synced_at=? WHERE id=?",
                {std::to_string(now), r.get("id")});
    summary.lost++;
  }
  db().insert("UPDATE dns_accounts SET status='active',last_sync=?,last_error='' WHERE id=?",
              {std::to_string(now), accountId});
  summary.conflicts = resolveOwnershipConflicts();
  summary.message = "新增 " + std::to_string(summary.added) + "，更新 " + std::to_string(summary.updated) + "，失联 " +
                    std::to_string(summary.lost) + "，冲突 " + std::to_string(summary.conflicts);
  return true;
}

int resolveOwnershipConflicts() {
  int conflicts = 0;
  auto dup = db().query("SELECT domain, COUNT(*) AS n FROM dns_zones WHERE lost=0 GROUP BY domain HAVING n > 1");
  for (auto &d : dup) {
    std::string domain = d.get("domain");
    auto rows = db().query("SELECT id,account_id,name_servers FROM dns_zones WHERE domain=? AND lost=0", {domain});
    std::vector<std::string> actual = lookupNs(domain);
    std::vector<int64_t> owners;
    if (!actual.empty()) {
      for (auto &r : rows)
        if (nsOverlap(splitNs(r.get("name_servers")), actual)) owners.push_back(r.getInt("id"));
    }
    for (auto &r : rows) {
      int64_t id = r.getInt("id");
      if (owners.size() == 1 && owners[0] == id) {
        db().insert("UPDATE dns_zones SET authoritative=1,status='active' WHERE id=?", {std::to_string(id)});
      } else if (owners.size() == 1) {
        db().insert("UPDATE dns_zones SET authoritative=0,status='duplicate' WHERE id=?", {std::to_string(id)});
      } else {
        // Ambiguous (or no NS information): refuse to guess.
        db().insert("UPDATE dns_zones SET authoritative=0,status='conflict' WHERE id=?", {std::to_string(id)});
        conflicts++;
      }
    }
  }
  // Domains hosted by a single account are authoritative by definition.
  db().exec("UPDATE dns_zones SET authoritative=1,status='active' WHERE lost=0 AND domain NOT IN "
            "(SELECT domain FROM dns_zones WHERE lost=0 GROUP BY domain HAVING COUNT(*) > 1)");
  return conflicts;
}

void registerSyncTaskKind() {
  registerTaskKind(
      "dns-sync",
      [](Task &task, const std::string &payload) {
        Json p = Json::parseOr(payload, Json::object());
        std::string accountId = p.at("account_id").str();
        if (accountId.empty()) {
          task.append("任务参数缺少 account_id");
          return 1;
        }
        SyncSummary summary;
        std::string err;
        task.append("同步账号 " + accountId + " 的托管域名…");
        if (!syncAccount(accountId, summary, err)) {
          task.append("同步失败：" + err);
          return 1;
        }
        task.append(summary.message);
        return 0;
      },
      true);
}

void runSyncPass() {
  try {
    for (auto &r : db().query("SELECT id FROM dns_accounts ORDER BY id")) {
      SyncSummary summary;
      std::string err;
      syncAccount(r.get("id"), summary, err);
    }
  } catch (...) {
  }
}

void startSyncScheduler() {
  if (g_schedulerStarted.exchange(true)) return;
  std::thread([]() {
    // First pass shortly after start, then every six hours.
    std::this_thread::sleep_for(std::chrono::seconds(60));
    while (true) {
      runSyncPass();
      std::this_thread::sleep_for(std::chrono::hours(6));
    }
  }).detach();
}

} // namespace panel::dns
