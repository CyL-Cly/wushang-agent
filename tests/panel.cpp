// Panel unit tests: crypto primitives, secret redaction and entry validation.
#include "audit.hpp"
#include "api.hpp"
#include "auth.hpp"
#include "crypto.hpp"
#include "dns/credentials.hpp"
#include "dns/provider.hpp"
#include "dns/sync.hpp"
#include "migrations.hpp"
#include "ssl/cert.hpp"
#include "ssl/issue.hpp"
#include "store.hpp"
#include "tasks/tasks.hpp"
#include "util.hpp"
#include <gtest/gtest.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <set>
#include <thread>
#include <unistd.h>

using namespace panel;

namespace {

std::string tempKeyPath() {
  static int seq = 0;
  return "/tmp/wushang-test-master-" + std::to_string(::getpid()) + "-" + std::to_string(seq++) + ".key";
}

void useTempKey() { crypto::setMasterKeyPath(tempKeyPath()); }

// Settings and migrations are backed by SQLite; give the suite a throwaway
// database so policy and schema behaviour can be exercised.
void ensureDb() {
  static bool ready = [] {
    std::string path = "/tmp/wushang-test-panel-" + std::to_string(::getpid()) + ".db";
    ::unlink(path.c_str());
    std::string err;
    if (!db().open(path, err)) return false;
    initSchema();
    return true;
  }();
  ASSERT_TRUE(ready);
}

} // namespace

TEST(PanelCrypto, RandomHelpersProduceExpectedShapes) {
  EXPECT_EQ(crypto::randomHex(16).size(), 32u);
  EXPECT_EQ(crypto::randomBytes(24).size(), 24u);
  auto a = crypto::randomBase64Url(32);
  auto b = crypto::randomBase64Url(32);
  EXPECT_EQ(a.size(), b.size());
  EXPECT_NE(a, b);
  EXPECT_EQ(a.find('+'), std::string::npos);
  EXPECT_EQ(a.find('/'), std::string::npos);
}

TEST(PanelCrypto, AlphabetSamplingStaysInCharset) {
  const std::string alphabet = "abcdefghijkmnpqrstuvwxyz23456789";
  std::string s = crypto::randomFromAlphabet(64, alphabet);
  EXPECT_EQ(s.size(), 64u);
  for (char c : s) EXPECT_NE(alphabet.find(c), std::string::npos);
}

TEST(PanelCrypto, GeneratedPasswordSatisfiesPolicy) {
  ensureDb();
  for (int i = 0; i < 20; ++i) {
    std::string pw = auth::generatePassword(24);
    EXPECT_EQ(pw.size(), 24u);
    std::string reason;
    EXPECT_TRUE(auth::checkPasswordPolicy(pw, reason)) << reason;
  }
}

TEST(PanelCrypto, SealAndUnsealRoundTrip) {
  useTempKey();
  std::string err;
  ASSERT_TRUE(crypto::ensureMasterKey(err)) << err;
  std::string secret = "{\"api_token\":\"super-secret-value\"}";
  std::string blob;
  ASSERT_TRUE(crypto::seal(secret, blob, "dns-account:1"));
  EXPECT_TRUE(crypto::isSealed(blob));
  EXPECT_EQ(blob.find("super-secret-value"), std::string::npos);
  std::string out;
  ASSERT_TRUE(crypto::unseal(blob, out, "dns-account:1"));
  EXPECT_EQ(out, secret);
  // A different associated data must not authenticate.
  EXPECT_FALSE(crypto::unseal(blob, out, "dns-account:2"));
  EXPECT_FALSE(crypto::unseal(blob, out));
}

TEST(PanelCrypto, UnsealRejectsTamperedCiphertext) {
  useTempKey();
  std::string err;
  ASSERT_TRUE(crypto::ensureMasterKey(err)) << err;
  std::string blob;
  ASSERT_TRUE(crypto::seal("payload", blob));
  std::string tampered = blob;
  tampered[tampered.size() - 2] = tampered[tampered.size() - 2] == 'A' ? 'B' : 'A';
  std::string out;
  EXPECT_FALSE(crypto::unseal(tampered, out));
}

TEST(PanelCrypto, Argon2idHashVerifiesAndRejects) {
  std::string hash = crypto::hashPassword("Correct-Horse-Battery-9");
  EXPECT_EQ(hash.rfind("$argon2id$"), 0u);
  EXPECT_TRUE(crypto::verifyPassword("Correct-Horse-Battery-9", hash));
  EXPECT_FALSE(crypto::verifyPassword("wrong", hash));
  EXPECT_FALSE(crypto::needsRehash(hash));
}

TEST(PanelCrypto, LegacyPbkdf2StillVerifiesAndIsUpgraded) {
  std::string salt = "0123456789abcdef";
  std::string dk = util::pbkdf2("legacy-pass", salt, 120000, 32);
  static const char *digits = "0123456789abcdef";
  std::string hex;
  for (unsigned char c : dk) {
    hex += digits[c >> 4];
    hex += digits[c & 15];
  }
  std::string stored = "pbkdf2$120000$" + salt + "$" + hex;
  EXPECT_TRUE(crypto::verifyPassword("legacy-pass", stored));
  EXPECT_FALSE(crypto::verifyPassword("other", stored));
  EXPECT_TRUE(crypto::needsRehash(stored));
}

TEST(PanelCrypto, RecoveryPackageRoundTrip) {
  useTempKey();
  std::string err;
  ASSERT_TRUE(crypto::ensureMasterKey(err)) << err;
  std::string pkg;
  ASSERT_TRUE(crypto::exportRecoveryPackage("a-long-enough-passphrase", pkg, err)) << err;
  EXPECT_EQ(pkg.find("WUSHANG-MASTER-RECOVERY-V1"), 0u);

  // Wipe the key, then restore it from the package.
  std::string path = crypto::masterKeyPath();
  ::unlink(path.c_str());
  crypto::setMasterKeyPath(path);
  EXPECT_FALSE(crypto::masterKeyReady());
  EXPECT_FALSE(crypto::importRecoveryPackage(pkg, "wrong-passphrase-value", err));
  ASSERT_TRUE(crypto::importRecoveryPackage(pkg, "a-long-enough-passphrase", err)) << err;
  EXPECT_TRUE(crypto::masterKeyReady());
}

TEST(PanelAudit, RedactsCredentialsAndKeyMaterial) {
  std::string text = "login_token=abcdef123456 api_key: zzz999 private: -----BEGIN RSA PRIVATE KEY-----\nabc\n"
                     "-----END RSA PRIVATE KEY----- digest 0123456789abcdef0123456789abcdef";
  std::string out = redactSecrets(text);
  EXPECT_EQ(out.find("abcdef123456"), std::string::npos);
  EXPECT_EQ(out.find("zzz999"), std::string::npos);
  EXPECT_EQ(out.find("BEGIN RSA PRIVATE KEY"), std::string::npos);
  EXPECT_EQ(out.find("0123456789abcdef0123456789abcdef"), std::string::npos);
}

TEST(PanelAuth, EntryValidation) {
  EXPECT_TRUE(auth::isValidEntry("a7f93b61d88e42cf812e749d76ca1429"));
  EXPECT_TRUE(auth::isValidEntry("Abc-123_Abc-123_Abc"));
  EXPECT_FALSE(auth::isValidEntry("short"));
  EXPECT_FALSE(auth::isValidEntry("has space in it here"));
  EXPECT_FALSE(auth::isValidEntry("has/slash/in/it/here/xx"));
  EXPECT_FALSE(auth::isValidEntry(std::string(65, 'a')));
}

TEST(PanelAuth, PasswordPolicy) {
  ensureDb();
  std::string reason;
  EXPECT_FALSE(auth::checkPasswordPolicy("short", reason));
  EXPECT_FALSE(auth::checkPasswordPolicy("alllowercaseonly", reason));
  EXPECT_TRUE(auth::checkPasswordPolicy("Mixed-Case-123", reason)) << reason;
}

TEST(PanelStore, SensitiveSettingsAreNeverReturned) {
  ensureDb();
  setSetting("mail_pass", "hunter2");
  setSetting("panel_tls_key", "-----BEGIN PRIVATE KEY-----");
  setSetting("panel_name", "面板");
  Json all = allSettings();
  EXPECT_EQ(all.at("mail_pass").str(), "");
  EXPECT_EQ(all.at("panel_tls_key").str(), "");
  EXPECT_EQ(all.at("panel_name").str(), "面板");
  EXPECT_TRUE(isSensitiveSetting("s3_secret_key"));
  EXPECT_TRUE(isSensitiveSetting("webhook_token"));
  EXPECT_FALSE(isSensitiveSetting("panel_port"));
}

TEST(PanelStore, MigrationsReachLatestVersion) {
  ensureDb();
  EXPECT_GE(schemaVersion(), 7);
  EXPECT_TRUE(tableExists("auth_sessions"));
  EXPECT_TRUE(tableExists("audit_logs"));
  EXPECT_TRUE(tableExists("dns_zones"));
  EXPECT_TRUE(tableExists("certificates"));
  EXPECT_TRUE(tableExists("task_runs"));
  EXPECT_TRUE(tableExists("task_logs"));
  EXPECT_TRUE(columnExists("users", "must_change"));
  EXPECT_TRUE(columnExists("dns_accounts", "credentials_enc"));
  EXPECT_TRUE(columnExists("tasks", "lock_key"));
  EXPECT_TRUE(columnExists("tasks", "state"));
}

namespace {

// Waits until the task reaches a terminal state (or the deadline passes).
bool waitTerminal(const std::shared_ptr<Task> &t, int seconds = 10) {
  for (int i = 0; i < seconds * 20; ++i) {
    TaskState s;
    {
      std::lock_guard lock(t->mu);
      s = t->state;
    }
    if (!taskStateActive(s)) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  return false;
}

} // namespace

TEST(PanelTasks, PersistsLifecycleAndRejectsDuplicateLock) {
  ensureDb();
  std::atomic_bool ran{false};
  TaskOptions opt;
  opt.lockKey = "test:lock";
  opt.payload = "{\"k\":1}";
  opt.user = "admin";
  auto t = startTask(
      "单元测试任务", "unit-test",
      [&](Task &task) {
        task.append("secret_token=abcdef1234567890");
        ran = true;
        return 0;
      },
      opt);
  ASSERT_TRUE(t != nullptr);
  // A second submission with the same lock key must be refused.
  EXPECT_EQ(startTask("重复任务", "unit-test", [](Task &) { return 0; }, opt), nullptr);
  ASSERT_TRUE(waitTerminal(t));
  Json j = taskToJson(*t);
  EXPECT_EQ(j.at("state").str(), "success");
  EXPECT_EQ(j.at("state_label").str(), "已完成");
  EXPECT_EQ(j.at("status").asInt(), 1);
  EXPECT_EQ(j.at("progress").asInt(), 100);
  EXPECT_TRUE(ran.load());
  // The row is persisted the moment the task finishes, with a run and log rows.
  auto rows = db().query("SELECT state,status,progress,lock_key,user FROM tasks WHERE id=?", {t->id});
  ASSERT_EQ(rows.size(), 1u);
  EXPECT_EQ(rows[0].get("state"), "success");
  EXPECT_EQ(rows[0].get("lock_key"), "test:lock");
  EXPECT_EQ(rows[0].get("user"), "admin");
  auto runs = db().query("SELECT status FROM task_runs WHERE task_id=?", {t->id});
  ASSERT_EQ(runs.size(), 1u);
  EXPECT_EQ(runs[0].get("status"), "success");
  auto logs = db().query("SELECT line FROM task_logs WHERE task_id=?", {t->id});
  EXPECT_FALSE(logs.empty());
  // Task logs must be redacted.
  Json detail = taskDetailJson(t->id);
  EXPECT_EQ(detail.at("log").str().find("abcdef1234567890"), std::string::npos);
}

TEST(PanelTasks, KindConcurrencyLimitKeepsQueuedTasksPending) {
  ensureDb();
  setKindConcurrencyLimit("unit-limited", 2);
  std::atomic<int> running{0};
  std::atomic<int> peak{0};
  std::vector<std::shared_ptr<Task>> tasks;
  for (int i = 0; i < 5; ++i) {
    TaskOptions opt;
    opt.lockKey = "test:limited:" + std::to_string(i);
    auto t = startTask(
        "限流任务 " + std::to_string(i), "unit-limited",
        [&](Task &) {
          int now = ++running;
          int seen = peak.load();
          while (now > seen && !peak.compare_exchange_weak(seen, now)) {
          }
          std::this_thread::sleep_for(std::chrono::milliseconds(150));
          --running;
          return 0;
        },
        opt);
    ASSERT_TRUE(t != nullptr);
    tasks.push_back(t);
  }
  // A task waiting for a slot must still be reported as pending.
  int pending = 0;
  for (auto &t : tasks)
    if (taskToJson(*t).at("state").str() == "pending") ++pending;
  EXPECT_GE(pending, 1);
  for (auto &t : tasks) ASSERT_TRUE(waitTerminal(t));
  EXPECT_EQ(peak.load(), 2);
  setKindConcurrencyLimit("unit-limited", 0);
}

TEST(PanelTasks, FailureIsRecordedAndLockIsReleased) {
  ensureDb();
  TaskOptions opt;
  opt.lockKey = "test:fail";
  auto t = startTask("失败任务", "unit-test", [](Task &) { return 3; }, opt);
  ASSERT_TRUE(t != nullptr);
  ASSERT_TRUE(waitTerminal(t));
  Json j = taskToJson(*t);
  EXPECT_EQ(j.at("state").str(), "failed");
  EXPECT_EQ(j.at("status").asInt(), 2);
  // The lock is released once the task is terminal.
  auto again = startTask("重试任务", "unit-test", [](Task &) { return 0; }, opt);
  EXPECT_TRUE(again != nullptr);
  if (again) waitTerminal(again);
}

TEST(PanelTasks, RecoveryMarksUnknownKindsInterrupted) {
  ensureDb();
  db().insert("INSERT OR REPLACE INTO tasks(id,name,kind,status,state,log,created,finished,resumable) "
              "VALUES(?,?,?,?,?,?,?,?,?)",
              {"recover-1", "中断任务", "not-registered", "0", "running", "", std::to_string(util::nowSec()), "0",
               "1"});
  recoverTasks();
  auto rows = db().query("SELECT state,status FROM tasks WHERE id=?", {"recover-1"});
  ASSERT_EQ(rows.size(), 1u);
  EXPECT_EQ(rows[0].get("state"), "interrupted");
  EXPECT_EQ(rows[0].get("status"), "2");
}

TEST(PanelTasks, RecoveryRequeuesRegisteredResumableKind) {
  ensureDb();
  std::atomic<int> runs{0};
  registerTaskKind(
      "unit-resumable",
      [&](Task &task, const std::string &payload) {
        task.append("payload=" + payload);
        runs.fetch_add(1);
        return 0;
      },
      true);
  db().insert("INSERT OR REPLACE INTO tasks(id,name,kind,status,state,log,created,finished,resumable,payload) "
              "VALUES(?,?,?,?,?,?,?,?,?,?)",
              {"recover-2", "恢复任务", "unit-resumable", "0", "running", "", std::to_string(util::nowSec()), "0",
               "1", "{\"hello\":1}"});
  recoverTasks();
  auto t = findTask("recover-2");
  ASSERT_TRUE(t != nullptr);
  ASSERT_TRUE(waitTerminal(t));
  EXPECT_EQ(runs.load(), 1);
  EXPECT_EQ(taskToJson(*t).at("state").str(), "success");
}

TEST(PanelTasks, RetryRejectsUnregisteredKind) {
  ensureDb();
  db().insert("INSERT OR REPLACE INTO tasks(id,name,kind,status,state,log,created,finished) "
              "VALUES(?,?,?,?,?,?,?,?)",
              {"retry-1", "旧任务", "not-registered", "2", "failed", "", std::to_string(util::nowSec()),
               std::to_string(util::nowSec())});
  EXPECT_THROW(retryTask("retry-1"), std::runtime_error);
}

// ------------------------- DNS provider layer -------------------------

namespace {

struct StubHttp {
  std::vector<std::string> methods, urls, bodies;
  std::vector<std::string> headers;
  std::function<dns::HttpResponse(const std::string &, const std::string &, const std::vector<std::string> &,
                                  const std::string &)>
      handler;

  dns::HttpResponse operator()(const std::string &method, const std::string &url,
                               const std::vector<std::string> &hdrs, const std::string &body) {
    methods.push_back(method);
    urls.push_back(url);
    bodies.push_back(body);
    for (auto &h : hdrs) headers.push_back(h);
    return handler(method, url, hdrs, body);
  }

  bool hasHeader(const std::string &needle) const {
    for (auto &h : headers)
      if (h.find(needle) != std::string::npos) return true;
    return false;
  }

  void install() {
    dns::setHttp([this](const std::string &m, const std::string &u, const std::vector<std::string> &h,
                        const std::string &b) { return (*this)(m, u, h, b); });
  }
  ~StubHttp() { dns::setHttp(nullptr); }
};

int queryInt(const std::string &url, const std::string &key, int def) {
  for (const std::string &prefix : {"?" + key + "=", "&" + key + "="}) {
    auto pos = url.find(prefix);
    if (pos == std::string::npos) continue;
    try {
      return std::stoi(url.substr(pos + prefix.size()));
    } catch (...) {
      return def;
    }
  }
  return def;
}

dns::HttpResponse jsonResponse(const Json &j, long code = 200) {
  dns::HttpResponse r;
  r.code = code;
  r.body = j.dump();
  return r;
}

} // namespace

TEST(PanelDns, DomainNormalisationAndValidation) {
  EXPECT_EQ(dns::normalizeDomain("  Example.COM. "), "example.com");
  EXPECT_EQ(dns::normalizeDomain("a.b.example.com"), "a.b.example.com");
  EXPECT_EQ(dns::normalizeDomain("bad domain"), "");
  EXPECT_EQ(dns::normalizeDomain(""), "");
  EXPECT_TRUE(dns::validDomain("example.com"));
  EXPECT_TRUE(dns::validDomain("a.b.example.co.uk"));
  EXPECT_FALSE(dns::validDomain("example"));
  EXPECT_FALSE(dns::validDomain("-bad.com"));
  EXPECT_FALSE(dns::validDomain("bad..com"));
}

TEST(PanelDns, SignatureHelpersMatchKnownVectors) {
  EXPECT_EQ(dns::sha256Hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  // RFC 4231 test case 1.
  EXPECT_EQ(dns::hmacSha256Hex(std::string(20, '\x0b'), "Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
}

TEST(PanelDns, CloudflareListsEveryPage) {
  StubHttp stub;
  stub.handler = [](const std::string &, const std::string &url, const std::vector<std::string> &,
                    const std::string &) {
    int page = queryInt(url, "page", 1);
    Json j = Json::object();
    j["success"] = true;
    Json arr = Json::array();
    for (int i = 0; i < 50; ++i) {
      Json z = Json::object();
      z["id"] = "zone" + std::to_string(page) + "-" + std::to_string(i);
      z["name"] = "p" + std::to_string(page) + "n" + std::to_string(i) + ".example.com";
      z["status"] = "active";
      Json ns = Json::array();
      ns.push("ns1.cloudflare.com");
      z["name_servers"] = ns;
      arr.push(z);
    }
    j["result"] = arr;
    Json info = Json::object();
    info["page"] = page;
    info["total_pages"] = 3;
    j["result_info"] = info;
    return jsonResponse(j);
  };
  stub.install();
  Json cred = Json::object();
  cred["api_token"] = "tok";
  auto provider = dns::makeProvider("cloudflare", cred);
  ASSERT_TRUE(provider != nullptr);
  std::vector<dns::Zone> zones;
  auto res = provider->listZones(zones);
  EXPECT_TRUE(res.ok) << res.error;
  EXPECT_EQ(zones.size(), 150u);
  EXPECT_EQ(stub.urls.size(), 3u);
  EXPECT_TRUE(stub.hasHeader("Authorization: Bearer tok"));
  ASSERT_FALSE(zones.empty());
  EXPECT_EQ(zones[0].nameServers.size(), 1u);
  EXPECT_EQ(zones[0].zoneId, "zone1-0");
}

TEST(PanelDns, CloudflareReportsPermissionErrors) {
  StubHttp stub;
  stub.handler = [](const std::string &, const std::string &, const std::vector<std::string> &, const std::string &) {
    dns::HttpResponse r;
    r.code = 403;
    r.body = "{\"success\":false,\"errors\":[{\"message\":\"Unauthorized\"}]}";
    return r;
  };
  stub.install();
  Json cred = Json::object();
  cred["api_token"] = "bad";
  auto provider = dns::makeProvider("cloudflare", cred);
  ASSERT_TRUE(provider != nullptr);
  std::vector<dns::Zone> zones;
  auto res = provider->listZones(zones);
  EXPECT_FALSE(res.ok);
  EXPECT_TRUE(res.permission);
  EXPECT_NE(res.error.find("Unauthorized"), std::string::npos);
}

TEST(PanelDns, AliyunSignsAndPaginates) {
  StubHttp stub;
  stub.handler = [](const std::string &, const std::string &url, const std::vector<std::string> &,
                    const std::string &) {
    int page = queryInt(url, "PageNumber", 1);
    Json j = Json::object();
    Json arr = Json::array();
    int start = (page - 1) * 100;
    int count = std::min(100, 250 - start);
    for (int i = 0; i < count; ++i) {
      Json d = Json::object();
      d["DomainName"] = "ali" + std::to_string(start + i) + ".com";
      d["Status"] = "ENABLE";
      d["RecordCount"] = 5;
      arr.push(d);
    }
    Json domains = Json::object();
    domains["Domain"] = arr;
    j["Domains"] = domains;
    j["TotalCount"] = 250;
    j["PageSize"] = 100;
    j["PageNumber"] = page;
    return jsonResponse(j);
  };
  stub.install();
  Json cred = Json::object();
  cred["access_key_id"] = "AK";
  cred["access_key_secret"] = "SK";
  auto provider = dns::makeProvider("aliyun", cred);
  ASSERT_TRUE(provider != nullptr);
  std::vector<dns::Zone> zones;
  auto res = provider->listZones(zones);
  EXPECT_TRUE(res.ok) << res.error;
  EXPECT_EQ(zones.size(), 250u);
  EXPECT_EQ(stub.urls.size(), 3u);
  EXPECT_NE(stub.urls[0].find("Signature="), std::string::npos);
  EXPECT_NE(stub.urls[0].find("Action=DescribeDomains"), std::string::npos);
}

TEST(PanelDns, TencentCloudUsesApi3SignatureAndPaginates) {
  StubHttp stub;
  stub.handler = [](const std::string &, const std::string &, const std::vector<std::string> &,
                    const std::string &body) {
    Json req = Json::parseOr(body, Json::object());
    int offset = int(req.at("Offset").asInt());
    Json resp = Json::object();
    Json list = Json::array();
    int count = std::min(100, 250 - offset);
    for (int i = 0; i < count; ++i) {
      Json d = Json::object();
      d["Name"] = "tc" + std::to_string(offset + i) + ".com";
      d["Status"] = "ENABLE";
      d["RecordCount"] = 3;
      list.push(d);
    }
    resp["DomainList"] = list;
    resp["DomainCount"] = 250;
    Json j = Json::object();
    j["Response"] = resp;
    return jsonResponse(j);
  };
  stub.install();
  Json cred = Json::object();
  cred["secret_id"] = "AKID";
  cred["secret_key"] = "SKEY";
  auto provider = dns::makeProvider("tencentcloud", cred);
  ASSERT_TRUE(provider != nullptr);
  std::vector<dns::Zone> zones;
  auto res = provider->listZones(zones);
  EXPECT_TRUE(res.ok) << res.error;
  EXPECT_EQ(zones.size(), 250u);
  EXPECT_EQ(stub.urls.size(), 3u);
  EXPECT_EQ(stub.methods[0], "POST");
  EXPECT_TRUE(stub.hasHeader("Authorization: TC3-HMAC-SHA256 Credential=AKID/"));
  EXPECT_TRUE(stub.hasHeader("X-TC-Action: DescribeDomainList"));
}

TEST(PanelDns, HuaweiCloudSignsAndPaginates) {
  StubHttp stub;
  stub.handler = [](const std::string &, const std::string &url, const std::vector<std::string> &,
                    const std::string &) {
    int offset = queryInt(url, "offset", 0);
    Json j = Json::object();
    Json arr = Json::array();
    int count = offset == 0 ? 500 : 3;
    for (int i = 0; i < count; ++i) {
      Json z = Json::object();
      z["id"] = "hw" + std::to_string(offset + i);
      z["name"] = "hw" + std::to_string(offset + i) + ".com.";
      z["status"] = "ACTIVE";
      z["record_num"] = 2;
      arr.push(z);
    }
    j["zones"] = arr;
    return jsonResponse(j);
  };
  stub.install();
  Json cred = Json::object();
  cred["access_key"] = "AK";
  cred["secret_key"] = "SK";
  auto provider = dns::makeProvider("huaweicloud", cred);
  ASSERT_TRUE(provider != nullptr);
  std::vector<dns::Zone> zones;
  auto res = provider->listZones(zones);
  EXPECT_TRUE(res.ok) << res.error;
  EXPECT_EQ(zones.size(), 503u);
  EXPECT_EQ(stub.urls.size(), 2u);
  EXPECT_TRUE(stub.hasHeader("Authorization: SDK-HMAC-SHA256 Access=AK"));
  EXPECT_EQ(zones[0].domain, "hw0.com");
}

TEST(PanelDns, ChallengeTxtOnlyTouchesItsOwnValue) {
  StubHttp stub;
  stub.handler = [](const std::string &method, const std::string &url, const std::vector<std::string> &,
                    const std::string &) {
    if (url.find("/dns_records") == std::string::npos) {
      Json j = Json::object();
      j["success"] = true;
      Json arr = Json::array();
      Json z = Json::object();
      z["id"] = "zone1";
      z["name"] = "example.com";
      z["status"] = "active";
      arr.push(z);
      j["result"] = arr;
      Json info = Json::object();
      info["total_pages"] = 1;
      j["result_info"] = info;
      return jsonResponse(j);
    }
    if (method == "GET") {
      Json j = Json::object();
      j["success"] = true;
      Json arr = Json::array();
      for (const char *pair : {"mine|txt-mine", "other|txt-other"}) {
        std::string s(pair);
        Json r = Json::object();
        r["id"] = "rec-" + s.substr(0, s.find('|'));
        r["type"] = "TXT";
        r["name"] = "_acme-challenge.example.com";
        r["content"] = s.substr(s.find('|') + 1);
        r["ttl"] = 60;
        arr.push(r);
      }
      j["result"] = arr;
      Json info = Json::object();
      info["total_pages"] = 1;
      j["result_info"] = info;
      return jsonResponse(j);
    }
    Json j = Json::object();
    j["success"] = true;
    j["result"] = Json::object();
    return jsonResponse(j);
  };
  stub.install();
  Json cred = Json::object();
  cred["api_token"] = "tok";
  auto provider = dns::makeProvider("cloudflare", cred);
  ASSERT_TRUE(provider != nullptr);
  EXPECT_TRUE(provider->addChallengeTxt("example.com", "txt-mine").ok);
  ASSERT_FALSE(stub.bodies.empty());
  EXPECT_NE(stub.bodies.back().find("_acme-challenge.example.com"), std::string::npos);
  EXPECT_TRUE(provider->removeChallengeTxt("example.com", "txt-mine").ok);
  // Exactly one DELETE, for our own record id.
  int deletes = 0;
  for (size_t i = 0; i < stub.methods.size(); ++i)
    if (stub.methods[i] == "DELETE") {
      deletes++;
      EXPECT_NE(stub.urls[i].find("rec-mine"), std::string::npos);
    }
  EXPECT_EQ(deletes, 1);
}

TEST(PanelDns, SyncStoresZonesAndMarksLostDomains) {
  ensureDb();
  useTempKey();
  std::string keyErr;
  ASSERT_TRUE(crypto::ensureMasterKey(keyErr)) << keyErr;
  db().insert("DELETE FROM dns_zones");
  db().insert("DELETE FROM dns_accounts");
  int64_t id = db().insert("INSERT INTO dns_accounts(name,type,credentials,remark,created) VALUES(?,?,?,?,?)",
                           {"测试账号", "cloudflare", "", "", std::to_string(util::nowSec())});
  Json cred = Json::object();
  cred["api_token"] = "tok";
  dns::storeCredentials(std::to_string(id), cred);
  // A zone that the provider no longer returns must be flagged, not deleted.
  db().insert("INSERT INTO dns_zones(account_id,domain,zone_id,provider,status,authoritative,auto_issue,lost,"
              "synced_at,created) VALUES(?,?,?,?,?,0,1,0,0,0)",
              {std::to_string(id), "gone.example.com", "old", "cloudflare", "active"});

  StubHttp stub;
  stub.handler = [](const std::string &, const std::string &, const std::vector<std::string> &, const std::string &) {
    Json j = Json::object();
    j["success"] = true;
    Json arr = Json::array();
    for (const char *name : {"example.com", "example.net"}) {
      Json z = Json::object();
      z["id"] = std::string("zone-") + name;
      z["name"] = name;
      z["status"] = "active";
      Json ns = Json::array();
      ns.push("ns1.cloudflare.com");
      z["name_servers"] = ns;
      arr.push(z);
    }
    j["result"] = arr;
    Json info = Json::object();
    info["total_pages"] = 1;
    j["result_info"] = info;
    return jsonResponse(j);
  };
  stub.install();

  dns::SyncSummary summary;
  std::string err;
  ASSERT_TRUE(dns::syncAccount(std::to_string(id), summary, err)) << err;
  EXPECT_EQ(summary.added, 2);
  EXPECT_EQ(summary.lost, 1);
  auto rows = db().query("SELECT domain,lost,authoritative,name_servers FROM dns_zones WHERE account_id=? "
                         "ORDER BY domain",
                         {std::to_string(id)});
  ASSERT_EQ(rows.size(), 3u);
  EXPECT_EQ(rows[0].get("domain"), "example.com");
  EXPECT_EQ(rows[0].getInt("lost"), 0);
  EXPECT_EQ(rows[0].getInt("authoritative"), 1);
  EXPECT_EQ(rows[0].get("name_servers"), "ns1.cloudflare.com");
  EXPECT_EQ(rows[1].get("domain"), "example.net");
  EXPECT_EQ(rows[2].get("domain"), "gone.example.com");
  EXPECT_EQ(rows[2].getInt("lost"), 1);
  // Re-running the sync is idempotent.
  dns::SyncSummary again;
  ASSERT_TRUE(dns::syncAccount(std::to_string(id), again, err)) << err;
  EXPECT_EQ(again.added, 0);
  EXPECT_EQ(again.updated, 2);
  EXPECT_EQ(again.lost, 0);
}

// ------------------------- SSL certificate centre -------------------------

namespace {

// Builds a throwaway self-signed certificate with the given SAN list.
bool makeCert(const std::string &dir, const std::vector<std::string> &sans, int days, std::string &cert,
              std::string &key) {
  if (!util::mkdirp(dir)) return false;
  std::string conf = dir + "/openssl.cnf";
  std::string text = "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=" + sans.front() +
                     "\n[v3]\nsubjectAltName=";
  for (size_t i = 0; i < sans.size(); ++i) {
    if (i) text += ",";
    text += "DNS:" + sans[i];
  }
  text += "\n";
  std::string err;
  if (!util::writeFileAtomic(conf, text, 0644, &err)) return false;
  cert = dir + "/fullchain.pem";
  key = dir + "/privkey.pem";
  std::string cmd = "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout " + key +
                    " -out " + cert + " -days " + std::to_string(days) + " -config " + conf + " >/dev/null 2>&1";
  return std::system(cmd.c_str()) == 0 && util::exists(cert) && util::exists(key);
}

std::string sslTestRoot() {
  static std::string root = "/tmp/wushang-test-ssl-" + std::to_string(::getpid());
  return root;
}

} // namespace

TEST(PanelSsl, WildcardCoversExactlyOneLabel) {
  ssl::CertInfo info;
  info.valid = true;
  info.sans = {"example.com", "*.example.com"};
  EXPECT_TRUE(ssl::certCoversHost(info, "example.com"));
  EXPECT_TRUE(ssl::certCoversHost(info, "www.example.com"));
  EXPECT_TRUE(ssl::certCoversHost(info, "WWW.Example.COM"));
  EXPECT_TRUE(ssl::certCoversHost(info, "www.example.com."));
  EXPECT_TRUE(ssl::certCoversHost(info, "www.example.com:8443"));
  // A wildcard never covers the apex, a deeper name or a lookalike domain.
  EXPECT_FALSE(ssl::sanMatchesHost("*.example.com", "example.com"));
  EXPECT_FALSE(ssl::certCoversHost(info, "a.b.example.com"));
  EXPECT_FALSE(ssl::certCoversHost(info, "another.com"));
  EXPECT_FALSE(ssl::certCoversHost(info, "example.com.evil.com"));
  EXPECT_FALSE(ssl::certCoversHost(info, "notexample.com"));
  EXPECT_TRUE(ssl::certCoversAll(info, {"example.com", "www.example.com", "api.example.com"}));
  // A site that also serves an uncovered domain must not be auto-deployed.
  EXPECT_FALSE(ssl::certCoversAll(info, {"example.com", "another.com"}));
  EXPECT_FALSE(ssl::certCoversAll(info, {}));
  ssl::CertInfo empty;
  EXPECT_FALSE(ssl::certCoversHost(empty, "example.com"));
}

TEST(PanelSsl, RenewalWindowIsTheLastThirdOfTheLifetime) {
  ssl::CertInfo info;
  info.valid = true;
  info.notBefore = 1000000;
  info.notAfter = info.notBefore + 90 * 86400;
  EXPECT_FALSE(ssl::needsRenewal(info, info.notBefore + 10 * 86400));
  EXPECT_TRUE(ssl::needsRenewal(info, info.notAfter - 30 * 86400));
  EXPECT_TRUE(ssl::needsRenewal(info, info.notAfter));
  ssl::CertInfo broken;
  EXPECT_TRUE(ssl::needsRenewal(broken, 0));
  broken.valid = true;
  broken.notBefore = broken.notAfter = 5;
  EXPECT_TRUE(ssl::needsRenewal(broken, 5));
}

TEST(PanelSsl, ReadsCertificateMetadataAndVerifiesKeyMatch) {
  std::string dir = sslTestRoot() + "/meta";
  std::string cert, key;
  ASSERT_TRUE(makeCert(dir, {"example.com", "*.example.com"}, 90, cert, key));
  ssl::CertInfo info = ssl::readCertInfo(cert);
  ASSERT_TRUE(info.valid);
  ASSERT_EQ(info.sans.size(), 2u);
  EXPECT_TRUE(ssl::certCoversHost(info, "example.com"));
  EXPECT_TRUE(ssl::certCoversHost(info, "www.example.com"));
  EXPECT_FALSE(ssl::certCoversHost(info, "a.b.example.com"));
  EXPECT_EQ(info.fingerprint.size(), 32u * 3 - 1); // SHA-256, colon separated
  EXPECT_EQ(info.algorithm.rfind("ec:", 0), 0u);
  EXPECT_GT(info.notAfter, info.notBefore);
  EXPECT_FALSE(ssl::needsRenewal(info, util::nowSec()));
  EXPECT_TRUE(ssl::keyMatchesCert(cert, key));

  // A key from a different certificate must never be accepted.
  std::string cert2, key2;
  ASSERT_TRUE(makeCert(sslTestRoot() + "/other", {"other.com"}, 90, cert2, key2));
  EXPECT_FALSE(ssl::keyMatchesCert(cert, key2));
  EXPECT_FALSE(ssl::readCertInfo(sslTestRoot() + "/missing.pem").valid);
}

TEST(PanelSsl, DeploymentMatchesOnlyFullyCoveredSites) {
  ensureDb();
  setPanelRoot(sslTestRoot());
  const std::string domain = "deploy-test.example.com";
  std::string cert, key;
  ASSERT_TRUE(makeCert(sslTestRoot() + "/deploy", {domain, "*." + domain}, 90, cert, key));
  std::string version, err;
  ASSERT_TRUE(ssl::installVersion(domain, cert, key, version, err)) << err;

  db().insert("DELETE FROM sites");
  auto addSite = [&](const std::string &name, const std::string &domains, int locked) {
    db().insert("INSERT INTO sites(name,type,domains,root,enabled,cert_locked,created) VALUES(?,?,?,?,1,?,0)",
                {name, "static", domains, "/tmp/" + name, std::to_string(locked)});
  };
  addSite("covered", "[\"" + domain + "\",\"www." + domain + "\"]", 0);
  addSite("mixed", "[\"" + domain + "\",\"another.com\"]", 0);
  addSite("deep", "[\"a.b." + domain + "\"]", 0);
  addSite("locked", "[\"" + domain + "\"]", 1);

  // Matching happens before anything is written to a site, so the result is
  // deterministic even when no web server is installed.
  ssl::DeployResult res = ssl::deployToSites(domain, nullptr);
  EXPECT_EQ(res.matched, 2);      // covered + locked
  EXPECT_EQ(res.skippedLocked, 1);
  EXPECT_EQ(res.deployed, 0);
}

TEST(PanelSsl, ExpiryAlertsFireOncePerThreshold) {
  EXPECT_EQ(ssl::dueAlertThreshold(30, 0), 0);
  EXPECT_EQ(ssl::dueAlertThreshold(14, 0), 14);
  EXPECT_EQ(ssl::dueAlertThreshold(10, 0), 14);
  EXPECT_EQ(ssl::dueAlertThreshold(10, 14), 0); // already alerted for this window
  EXPECT_EQ(ssl::dueAlertThreshold(6, 14), 7);  // tighter window reached
  EXPECT_EQ(ssl::dueAlertThreshold(6, 7), 0);
  EXPECT_EQ(ssl::dueAlertThreshold(2, 7), 3);
  EXPECT_EQ(ssl::dueAlertThreshold(0, 3), 1);
  EXPECT_EQ(ssl::dueAlertThreshold(-5, 1), 0);
}

TEST(PanelSsl, PanelCertificateBindingIsExplicitAndRenewable) {
  ensureDb();
  setPanelRoot(sslTestRoot());
  const std::string domain = "panel-cert.example.com";
  std::string cert, key;
  ASSERT_TRUE(makeCert(sslTestRoot() + "/panel", {domain, "*." + domain}, 90, cert, key));
  std::string version, err;
  ASSERT_TRUE(ssl::installVersion(domain, cert, key, version, err)) << err;

  // A panel bound to a domain it does not cover must refuse the certificate.
  setSetting("panel_domain", "panel.example.org");
  EXPECT_FALSE(ssl::deployToPanel(domain, err));
  setSetting("panel_domain", "");
  ASSERT_TRUE(ssl::deployToPanel(domain, err)) << err;
  EXPECT_TRUE(util::exists(sslTestRoot() + "/data/panel-cert.pem"));
  EXPECT_TRUE(util::exists(sslTestRoot() + "/data/panel-key.pem"));
  EXPECT_EQ(getSetting("panel_cert_file"), sslTestRoot() + "/data/panel-cert.pem");
  auto bound = db().query("SELECT target_type,target_id,status FROM certificate_bindings WHERE domain=?", {domain});
  ASSERT_EQ(bound.size(), 1u);
  EXPECT_EQ(bound[0].get("target_type"), "panel");

  // A later deployment to sites also refreshes the panel certificate.
  std::string cert2, key2;
  ASSERT_TRUE(makeCert(sslTestRoot() + "/panel2", {domain, "*." + domain}, 120, cert2, key2));
  ASSERT_TRUE(ssl::installVersion(domain, cert2, key2, version, err)) << err;
  ssl::deployToSites(domain, nullptr);
  EXPECT_EQ(ssl::readCertInfo(sslTestRoot() + "/data/panel-cert.pem").fingerprint,
            ssl::readCertInfo(ssl::currentCertPath(domain)).fingerprint);
  // Still exactly one panel binding.
  EXPECT_EQ(db().query("SELECT id FROM certificate_bindings WHERE target_type='panel'").size(), 1u);
}

TEST(PanelSsl, VersionedStoreInstallsActivatesAndPrunes) {
  setPanelRoot(sslTestRoot());
  const std::string domain = "unit-test.example.com";
  std::string cert, key, cert2, key2;
  ASSERT_TRUE(makeCert(sslTestRoot() + "/src1", {"unit-test.example.com", "*.unit-test.example.com"}, 90, cert, key));
  ASSERT_TRUE(makeCert(sslTestRoot() + "/src2", {"unit-test.example.com", "*.unit-test.example.com"}, 90, cert2, key2));

  std::string v1, v2, err;
  ASSERT_TRUE(ssl::installVersion(domain, cert, key, v1, err)) << err;
  EXPECT_EQ(ssl::activeVersion(domain), v1);
  EXPECT_TRUE(util::exists(ssl::currentCertPath(domain)));
  EXPECT_TRUE(util::exists(ssl::currentKeyPath(domain)));
  ASSERT_TRUE(ssl::installVersion(domain, cert2, key2, v2, err)) << err;
  EXPECT_NE(v1, v2);
  EXPECT_EQ(ssl::activeVersion(domain), v2);
  EXPECT_EQ(ssl::listVersions(domain).size(), 2u);

  // Rolling back is an atomic symlink switch to an existing version.
  ASSERT_TRUE(ssl::activateVersion(domain, v1, err)) << err;
  EXPECT_EQ(ssl::activeVersion(domain), v1);
  EXPECT_FALSE(ssl::activateVersion(domain, "v-does-not-exist", err));

  // Pruning keeps the newest entries and never removes the active version.
  for (int i = 0; i < 3; ++i) {
    std::string v;
    ASSERT_TRUE(ssl::installVersion(domain, cert, key, v, err)) << err;
  }
  EXPECT_EQ(ssl::listVersions(domain).size(), 5u);
  ASSERT_TRUE(ssl::activateVersion(domain, v1, err)) << err; // oldest version stays active
  ssl::pruneVersions(domain, 2);
  EXPECT_EQ(ssl::activeVersion(domain), v1);
  EXPECT_TRUE(util::isDir(ssl::domainDir(domain) + "/" + v1));
  EXPECT_LE(ssl::listVersions(domain).size(), 3u);
  EXPECT_TRUE(ssl::readCertInfo(ssl::currentCertPath(domain)).valid);
}


