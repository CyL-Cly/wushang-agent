// Panel unit tests: crypto primitives, secret redaction and entry validation.
#include "agent.hpp"
#include "audit.hpp"
#include "api.hpp"
#include "auth.hpp"
#include "bootstrap.hpp"
#include "crypto.hpp"
#include "dns/automation.hpp"
#include "dns/catalog.hpp"
#include "dns/credentials.hpp"
#include "dns/provider.hpp"
#include "dns/records.hpp"
#include "dns/sync.hpp"
#include "migrations.hpp"
#include "monitor.hpp"
#include "sites/baota.hpp"
#include "sites/model.hpp"
#include "sites/proxy.hpp"
#include "sites/render.hpp"
#include "sites/settings.hpp"
#include "sites/web.hpp"
#include "ssl/cert.hpp"
#include "ssl/issue.hpp"
#include "store.hpp"
#include "store_signature.hpp"
#include "tasks/tasks.hpp"
#include "util.hpp"
#include "webserver/manager.hpp"
#include <gtest/gtest.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <limits>
#include <set>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <zlib.h>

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
  // 篡改 base64 中段的符号：末尾符号只承载填充位，改动后可能解码出完全相同的
  // 字节，导致该用例偶发失败，因此固定在中间位置翻转。
  for (size_t pos : {blob.size() / 2, blob.size() / 2 + 3}) {
    std::string tampered = blob;
    tampered[pos] = tampered[pos] == 'A' ? 'B' : 'A';
    std::string out;
    EXPECT_FALSE(crypto::unseal(tampered, out)) << "pos=" << pos;
  }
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
  EXPECT_EQ(schemaVersion(), migrations().back().version);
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

TEST(PanelTasks, ShutdownJoinsRunningPausedAndRetryingTasks) {
  ensureDb();
  std::atomic_bool running{false}, exited{false}, ranQueued{false};
  struct StopGuard {
    ~StopGuard() {
      agent::stopping.store(true);
      stopTaskThreads();
      agent::stopping.store(false);
      setKindConcurrencyLimit("unit-shutdown", 0);
    }
  } guard;
  setKindConcurrencyLimit("unit-shutdown", 1);
  auto active = startTask("active", "unit-shutdown", [&](Task &t) {
    running = true;
    for (int i = 0; i < 5000 && !t.cancel.load(); ++i)
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    exited = true;
    return 1;
  });
  ASSERT_TRUE(active);
  for (int i = 0; i < 1000 && !running; ++i)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  ASSERT_TRUE(running);
  auto queued = startTask("queued", "unit-shutdown", [&](Task &) { ranQueued = true; return 0; });
  ASSERT_TRUE(queued);
  pauseTask(queued->id);
  TaskOptions opt;
  opt.maxAttempts = 2;
  auto retry = startTask("retry", "unit-shutdown-retry", [](Task &) { return 1; }, opt);
  ASSERT_TRUE(retry);
  auto state = [](const auto &task) {
    std::lock_guard lock(task->mu);
    return task->state;
  };
  for (int i = 0; i < 1000 && state(retry) != TaskState::RetryWait; ++i)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  ASSERT_EQ(state(retry), TaskState::RetryWait);
  agent::stopping.store(true);
  stopTaskThreads();
  stopTaskThreads();
  EXPECT_TRUE(exited);
  EXPECT_FALSE(ranQueued);
  EXPECT_EQ(state(queued), TaskState::Paused);
  EXPECT_EQ(state(retry), TaskState::RetryWait);
  EXPECT_FALSE(startTask("late", "unit-shutdown", [](Task &) { return 0; }));
  for (auto &task : {active, queued, retry}) {
    auto rows = db().query("SELECT state FROM tasks WHERE id=?", {task->id});
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows.front().get("state"), taskStateName(state(task)));
    db().insert("DELETE FROM task_logs WHERE task_id=?", {task->id});
    db().insert("DELETE FROM task_runs WHERE task_id=?", {task->id});
    db().insert("DELETE FROM tasks WHERE id=?", {task->id});
    task->setState(TaskState::Interrupted);
  }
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

TEST(PanelDns, DnsPodLegacyRecordCrud) {
  std::string lastUrl, lastBody;
  bool emptyList = true;
  StubHttp stub;
  stub.handler = [&](const std::string &, const std::string &url, const std::vector<std::string> &,
                     const std::string &body) {
    lastUrl = url;
    lastBody = body;
    Json j = Json::object();
    Json st = Json::object();
    st["code"] = "1";
    st["message"] = "ok";
    if (url.find("/Record.List") != std::string::npos) {
      if (emptyList) {
        st["code"] = "10";
        st["message"] = "记录列表为空";
      } else {
        Json arr = Json::array();
        Json r = Json::object();
        r["id"] = "101";
        r["type"] = "A";
        r["name"] = "www";
        r["value"] = "1.2.3.4";
        r["ttl"] = 600;
        r["mx"] = 0;
        r["line"] = "默认";
        r["weight"] = 0;
        arr.push(r);
        j["records"] = arr;
      }
    } else if (url.find("/Domain.List") != std::string::npos) {
      Json arr = Json::array();
      Json d = Json::object();
      d["name"] = "example.com";
      d["status"] = "enable";
      arr.push(d);
      j["domains"] = arr;
    }
    j["status"] = st;
    return jsonResponse(j);
  };
  stub.install();

  Json cred = Json::object();
  cred["login_token_id"] = "123";
  cred["login_token"] = "secret";
  auto provider = dns::makeProvider("dnspod", cred);
  ASSERT_TRUE(provider != nullptr);
  EXPECT_TRUE(provider->supportsRecords());

  dns::Zone z;
  z.domain = "example.com";
  z.zoneId = "example.com";
  std::vector<dns::Record> recs;
  EXPECT_TRUE(provider->listRecords(z, recs).ok);
  EXPECT_TRUE(recs.empty());

  emptyList = false;
  EXPECT_TRUE(provider->listRecords(z, recs).ok);
  ASSERT_EQ(recs.size(), 1u);
  EXPECT_EQ(recs[0].name, "www.example.com");

  dns::Record rec = recs[0];
  rec.zoneId = "example.com";
  rec.value = "5.6.7.8";
  EXPECT_TRUE(provider->createRecord(rec).ok);
  EXPECT_NE(lastUrl.find("/Record.Create"), std::string::npos);
  EXPECT_TRUE(provider->updateRecord(rec).ok);
  EXPECT_NE(lastUrl.find("/Record.Modify"), std::string::npos);
  EXPECT_TRUE(provider->deleteRecord(z, "101").ok);
  EXPECT_NE(lastUrl.find("/Record.Remove"), std::string::npos);
}

TEST(PanelDns, GoDaddyRecordCrudAndMultiValue) {
  std::vector<std::pair<std::string, std::string>> calls;
  StubHttp stub;
  stub.handler = [&](const std::string &method, const std::string &url, const std::vector<std::string> &,
                     const std::string &) {
    calls.emplace_back(method, url);
    if (method == "GET" && url.find("/records") != std::string::npos) {
      Json arr = Json::array();
      for (const char *ip : {"1.1.1.1", "2.2.2.2"}) {
        Json r = Json::object();
        r["type"] = "A";
        r["name"] = "www";
        r["data"] = ip;
        r["ttl"] = 600;
        arr.push(r);
      }
      return jsonResponse(arr);
    }
    dns::HttpResponse resp;
    resp.code = 200;
    resp.body = "{}";
    return resp;
  };
  stub.install();

  Json cred = Json::object();
  cred["api_key"] = "gdkey";
  cred["api_secret"] = "gdsec";
  auto provider = dns::makeProvider("godaddy", cred);
  ASSERT_TRUE(provider != nullptr);
  EXPECT_TRUE(provider->supportsRecords());

  dns::Zone z;
  z.domain = "example.com";
  z.zoneId = "example.com";
  std::vector<dns::Record> recs;
  ASSERT_TRUE(provider->listRecords(z, recs).ok);
  ASSERT_EQ(recs.size(), 1u);
  EXPECT_EQ(recs[0].id, "A:www");
  ASSERT_EQ(recs[0].values.size(), 2u);

  dns::Record rec = recs[0];
  rec.zoneId = "example.com";
  ASSERT_TRUE(provider->createRecord(rec).ok);
  EXPECT_EQ(calls.back().first, "PATCH");
  ASSERT_TRUE(provider->updateRecord(rec).ok);
  EXPECT_EQ(calls.back().first, "PUT");

  // Renaming triggers PATCH new + DELETE old.
  dns::Record renamed = rec;
  renamed.name = "api.example.com";
  ASSERT_TRUE(provider->updateRecord(renamed).ok);
  ASSERT_GE(calls.size(), 2u);
  EXPECT_EQ(calls[calls.size() - 2].first, "PATCH");
  EXPECT_EQ(calls.back().first, "DELETE");
  EXPECT_NE(calls.back().second.find("/records/A/www"), std::string::npos);

  ASSERT_TRUE(provider->deleteRecord(z, "A:api").ok);
  EXPECT_EQ(calls.back().first, "DELETE");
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
  auto rows = db().query("SELECT domain,lost,authoritative,auto_issue,name_servers FROM dns_zones WHERE account_id=? "
                         "ORDER BY domain",
                         {std::to_string(id)});
  ASSERT_EQ(rows.size(), 3u);
  EXPECT_EQ(rows[0].get("domain"), "example.com");
  EXPECT_EQ(rows[0].getInt("lost"), 0);
  EXPECT_EQ(rows[0].getInt("authoritative"), 1);
  // Newly synced domains must not request certificates on their own.
  EXPECT_EQ(rows[0].getInt("auto_issue"), 0);
  EXPECT_EQ(rows[0].get("name_servers"), "ns1.cloudflare.com");
  EXPECT_EQ(rows[1].get("domain"), "example.net");
  EXPECT_EQ(rows[1].getInt("auto_issue"), 0);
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

void expectAcmeOrder(int64_t id, const std::string &status, const std::string &error, int attempts, int64_t updated,
                     int64_t nextRetry = 0) {
  auto rows = db().query("SELECT status,last_error,attempts,updated,next_retry FROM acme_orders WHERE id=?",
                         {std::to_string(id)});
  ASSERT_EQ(rows.size(), 1u);
  EXPECT_EQ(rows[0].get("status"), status);
  EXPECT_EQ(rows[0].get("last_error"), error);
  EXPECT_EQ(rows[0].getInt("attempts"), attempts);
  EXPECT_EQ(rows[0].getInt("updated"), updated);
  EXPECT_EQ(rows[0].getInt("next_retry"), nextRetry);
}

} // namespace

TEST(PanelSsl, ZeroSslContactAndTaskRecovery) {
  ssl::IssueOptions opt;
  opt.ca = "zerossl";
  opt.accountId = "42";
  opt.domain = "first.example.org";
  EXPECT_EQ(opt.contactEmail(), "admin@first.example.org");
  opt.domain = "second.example.org";
  auto restored = ssl::issueFromPayload(ssl::issuePayload(opt));
  EXPECT_EQ(restored.email, "admin@second.example.org");
  EXPECT_EQ(restored.ca, "zerossl");
  EXPECT_FALSE(restored.force);
  EXPECT_FALSE(restored.renewal);
  opt.renewal = true;
  EXPECT_TRUE(ssl::issueFromPayload(ssl::issuePayload(opt)).renewal);
  EXPECT_TRUE(ssl::issueOptionsError(restored).empty());
  restored.staging = true;
  EXPECT_FALSE(ssl::issueOptionsError(restored).empty());
  opt.email = "ops@example.org";
  EXPECT_EQ(ssl::issuePayload(opt).at("email").str(), opt.email);
  EXPECT_EQ(ssl::issueFromPayload(Json::object()).ca, "letsencrypt");
}

TEST(PanelSsl, AcmeOrdersPreserveErrorsAttemptsAndTimestampsAcrossRuns) {
  ensureDb();
  ssl::IssueOptions opt;
  opt.domain = "history.example.test";
  opt.accountId = "42";
  opt.renewal = true;
  const auto first = ssl::orders::create(opt, 100);
  ASSERT_GT(first, 0);
  ssl::orders::update(first, opt.domain, "issuing", "", 101);
  ssl::orders::update(first, opt.domain, "failed", "DNS timeout", 102);

  const auto second = ssl::orders::create(opt, 200);
  ASSERT_GT(second, first);
  ssl::orders::update(second, opt.domain, "issuing", "", 201);
  ssl::orders::update(second, opt.domain, "failed", "authorization expired", 202);

  const auto third = ssl::orders::create(opt, 300);
  ASSERT_GT(third, second);
  expectAcmeOrder(third, "pending", "", 0, 300);
  ssl::orders::update(third, opt.domain, "issuing", "", 301);
  // A rate limit switches CA within this run, without creating a fourth order.
  ssl::orders::update(third, opt.domain, "issuing", "", 302);
  expectAcmeOrder(third, "issuing", "", 2, 302);
  ssl::orders::update(third, opt.domain, "success", "", 303);

  expectAcmeOrder(first, "failed", "DNS timeout", 1, 102);
  expectAcmeOrder(second, "failed", "authorization expired", 1, 202);
  expectAcmeOrder(third, "success", "", 2, 303);
  auto rows = db().query("SELECT kind,created FROM acme_orders WHERE domain=? AND id>=? ORDER BY id",
                         {opt.domain, std::to_string(first)});
  ASSERT_EQ(rows.size(), 3u);
  EXPECT_EQ(rows[0].get("kind"), "renew");
  EXPECT_EQ(rows[2].getInt("created"), 300);
}

TEST(PanelSsl, AcmeOrderFallbackOnlyClosesLatestActiveOrder) {
  ensureDb();
  ssl::IssueOptions opt;
  opt.domain = "fallback.example.test";
  opt.accountId = "42";
  const auto older = ssl::orders::create(opt, 100);
  const auto latest = ssl::orders::create(opt, 200);
  ssl::orders::update(latest, opt.domain, "issuing", "", 201);
  // An explicit id wins even when another order was created more recently.
  ssl::orders::update(older, opt.domain, "issuing", "", 202);
  const auto done = ssl::orders::create(opt, 300);
  ssl::orders::update(done, opt.domain, "issuing", "", 301);
  ssl::orders::update(done, opt.domain, "success", "", 302);
  ssl::IssueOptions other = opt;
  other.domain = "other.example.test";
  const auto foreign = ssl::orders::create(other, 400);

  // Stale and mismatched ids must never be redirected to an active order.
  ssl::orders::update(done, opt.domain, "failed", "late failure", 500);
  ssl::orders::update(foreign, opt.domain, "failed", "wrong domain", 501);
  ssl::orders::update(0, opt.domain, "failed", "timeout", 502);
  expectAcmeOrder(older, "issuing", "", 1, 202);
  expectAcmeOrder(latest, "failed", "timeout", 1, 502);

  ssl::orders::update(0, opt.domain, "interrupted", "restart", 503);
  ssl::orders::update(0, opt.domain, "success", "", 504);
  expectAcmeOrder(older, "interrupted", "restart", 1, 503);
  expectAcmeOrder(latest, "failed", "timeout", 1, 502);
  expectAcmeOrder(done, "success", "", 1, 302);
  expectAcmeOrder(foreign, "pending", "", 0, 400);
  ssl::orders::update(0, other.domain, "failed", "cancelled before start", 505);
  expectAcmeOrder(foreign, "failed", "cancelled before start", 0, 505);
}

TEST(PanelSsl, DetectsAcmeLimitsWithoutMatchingDnsErrors) {
  EXPECT_TRUE(ssl::isAcmeRateLimit("urn:ietf:params:acme:error:rateLimited"));
  EXPECT_TRUE(ssl::isAcmeRateLimit("too many certificates (5) already issued for this exact set of identifiers"));
  EXPECT_FALSE(ssl::isAcmeRateLimit("DNS provider returned HTTP 429"));
  EXPECT_FALSE(ssl::isAcmeRateLimit("urn:ietf:params:acme:error:unauthorized"));
}

TEST(PanelSsl, AcmeRetryAfterRequiresValidUtc) {
  EXPECT_EQ(ssl::parseAcmeRetryAfter("retry after 2026-12-21 16:00:12 UTC: see https://example.test/"), 1797868812);
  EXPECT_EQ(ssl::parseAcmeRetryAfter("Retry after 2026-12-21T16:00:12Z"), 1797868812);
  EXPECT_EQ(ssl::parseAcmeRetryAfter("2024-02-29T23:59:59Z"), 1709251199);
  EXPECT_EQ(ssl::parseAcmeRetryAfter("retry after 2100-03-01 00:00:00 UTC"), 4107542400LL);
  for (auto stamp : {"", "2026-12-21", "2026-12-21 16:00:12", "2026-12-21 16:00:12 PST",
                     "2026-12-21T16:00:12+01:00", "2026-12-21T16:00:12Zextra", "2026-12-21 16:00:12 UTC+8",
                     "2026-00-01T00:00:00Z", "2026-13-01T00:00:00Z", "2026-02-29T00:00:00Z",
                     "2100-02-29T00:00:00Z", "2026-04-31T00:00:00Z", "2026-12-21T24:00:00Z",
                     "2026-12-21T23:60:00Z", "2026-12-21T23:59:60Z", "2026-12-21T23:59:0xZ"}) {
    EXPECT_EQ(ssl::parseAcmeRetryAfter(std::string("retry after ") + stamp), 0) << stamp;
  }
  EXPECT_EQ(ssl::parseAcmeRetryAfter("[2026-12-21T16:00:12Z] another event"), 0);
}

TEST(PanelSsl, AcmeSummaryKeepsTheCauseWithoutCopyingProviderOutput) {
  const std::string detail = R"("detail": "too many certificates (5) already issued for this exact set of identifiers )"
                             R"(in the last 168h0m0s, retry after 2026-12-21 16:00:12 UTC: see https://example.test/")";
  auto summary = ssl::summarizeAcmeFailure(
      {R"("type": "urn:ietf:params:acme:error:rateLimited")", detail, "Error creating new order."}, 1);
  EXPECT_NE(summary.find("限流"), std::string::npos);
  EXPECT_NE(summary.find("2026-12-21 16:00:12 UTC"), std::string::npos);
  EXPECT_NE(summary.find("too many certificates"), std::string::npos);
  EXPECT_EQ(summary.find("https://"), std::string::npos);
  EXPECT_NE(ssl::summarizeAcmeFailure({"retry after 2026-12-21T16:00:12Z", "urn:ietf:params:acme:error:rateLimited"}, 1)
                .find("2026-12-21 16:00:12 UTC"), std::string::npos);
  EXPECT_NE(ssl::summarizeAcmeFailure({"urn:ietf:params:acme:error:rateLimited"}, 1).find("限流"), std::string::npos);
  EXPECT_EQ(ssl::summarizeAcmeFailure({"[acme.sh] Error creating domain key."}, 1), "Error creating domain key.");
  EXPECT_EQ(ssl::summarizeAcmeFailure({"Error creating new order."}, 1), "Error creating new order.");
  EXPECT_EQ(ssl::summarizeAcmeFailure({"DNS timeout", "retry after 2026-12-21T16:00:12Z"}, 1), "DNS timeout");
  EXPECT_EQ(ssl::summarizeAcmeFailure({}, 7), "签发失败（退出码 7），详见任务日志");
  std::vector<std::string> lines = {"urn:ietf:params:acme:error:unauthorized", "DNS problem: NXDOMAIN looking up TXT "
                                    "provider-noise-marker-12345 " + std::string(5000, 'x')};
  lines.resize(1000, "normal progress");
  summary = ssl::summarizeAcmeFailure(lines, 1);
  EXPECT_NE(summary.find("unauthorized"), std::string::npos);
  EXPECT_NE(summary.find("NXDOMAIN"), std::string::npos);
  EXPECT_EQ(summary.find("provider-noise-marker"), std::string::npos);
  EXPECT_LE(summary.size(), 240u);
}

TEST(PanelSsl, AcmeCooldownIsPerDomainAndEnvironmentAndSurvivesLaterOrders) {
  ensureDb();
  ssl::IssueOptions opt;
  opt.domain = "cooldown.example.test";
  opt.accountId = "42";
  const auto first = ssl::orders::create(opt, 100);
  ssl::orders::update(first, opt.domain, "issuing", "", 101);
  ssl::orders::update(first, opt.domain, "failed", "limited", 102, 900);
  const auto second = ssl::orders::create(opt, 200);
  ssl::orders::update(0, opt.domain, "failed", "later", 201, 500);
  ssl::orders::update(first, opt.domain, "success", "", 202);
  expectAcmeOrder(first, "failed", "limited", 1, 102, 900);
  expectAcmeOrder(second, "failed", "later", 0, 201, 500);
  EXPECT_EQ(ssl::orders::nextRetry(opt.domain, false, 300), 900);
  EXPECT_EQ(ssl::orders::nextRetry(opt.domain, false, 899), 900);
  EXPECT_EQ(ssl::orders::nextRetry(opt.domain, false, 900), 0);
  EXPECT_EQ(ssl::orders::nextRetry(opt.domain, true, 300), 0);
  EXPECT_EQ(ssl::orders::nextRetry("different.example.test", false, 300), 0);
}

TEST(PanelSsl, CoolingOrderStopsQueuedTaskBeforeIssuanceAndBackoff) {
  ensureDb();
  ssl::IssueOptions opt;
  opt.domain = "retry-skip.example.test";
  opt.accountId = "43";
  opt.renewal = true;
  const auto now = util::nowSec();
  const auto id = ssl::orders::create(opt, now);
  ssl::orders::update(id, opt.domain, "failed", "limited", now, now + 3600);
  TaskOptions options;
  options.maxAttempts = 4;
  auto task = startTask("cooldown", "ssl-issue", [opt](Task &t) { return ssl::issueDomain(t, opt); }, options);
  ASSERT_NE(task, nullptr);
  ASSERT_TRUE(waitTerminal(task, 2));
  auto result = taskToJson(*task);
  EXPECT_EQ(result.at("state").str(), "failed");
  EXPECT_EQ(result.at("attempts").asInt(), 1);
  EXPECT_EQ(result.at("max_attempts").asInt(), 4);
  EXPECT_EQ(result.at("retry_at").asInt(), 0);
  EXPECT_NE(taskDetailJson(task->id).at("log").str().find("限流"), std::string::npos);
  expectAcmeOrder(id, "failed", "limited", 0, now, now + 3600);
  EXPECT_TRUE(db().query("SELECT id FROM acme_orders WHERE domain=? AND id>?", {opt.domain, std::to_string(id)}).empty());
}

TEST(PanelSsl, AcmeKeyChangeBacksUpOnlyUnissuedState) {
  ensureDb();
  const auto *cf = dns::findProvider("cloudflare");
  ASSERT_NE(cf, nullptr);
  ssl::IssueOptions opt;
  opt.domain = "key-change.example.org";
  opt.ca = "google";
  opt.keyType = "ec-256";
  char tmp[] = "/tmp/wushang-acme-XXXXXX";
  ASSERT_NE(::mkdtemp(tmp), nullptr);
  std::string home = tmp;
  // Exercise the generated bash, including the lock and the install after a
  // cached result, without contacting a CA or using the machine's ACME home.
  std::string stub = "#!/bin/sh\n"
                     "case \"$1\" in\n"
                     "  --version) echo v" + ssl::pinnedAcmeVersion() + ";;\n"
                     "  --issue) echo \"$@\"; exit 2;;\n"
                     "  --install-cert) echo \"$@\";;\n"
                     "  *) exit 1;;\n"
                     "esac\n";
  ASSERT_TRUE(util::writeFileAtomic(home + "/acme.sh", stub, 0700));
  auto run = [&] {
    auto script = ssl::buildIssueScriptForTest(*cf, Json::object(), opt, home + "/out");
    script = util::replaceAll(script, ssl::acmeHome(false), home);
    // Even if the stub cannot run, keep bootstrap writes local and fail offline.
    script = util::replaceAll(script, kServerDir, home);
    return util::execArgs({"bash", "-c", "curl() { return 1; }\n" + script});
  };
  std::string dir = home + "/google/" + opt.domain + "_ecc";
  std::string base = dir + "/" + opt.domain;
  ASSERT_TRUE(util::mkdirp(dir));
  ASSERT_TRUE(util::writeFileAtomic(base + ".key", "old key", 0600));
  ASSERT_TRUE(util::writeFileAtomic(base + ".conf", "Le_Keylength='ec-256'\n", 0600));
  ASSERT_TRUE(util::writeFileAtomic(base + ".csr", "old csr", 0600));
  auto same = run();
  ASSERT_EQ(same.code, 0) << same.out;
  EXPECT_EQ(util::readSmall(base + ".key"), "old key");

  opt.keyType = "ec-384";
  auto retry = run();
  ASSERT_EQ(retry.code, 0) << retry.out;
  EXPECT_NE(retry.out.find("--keylength ec-384"), std::string::npos);
  EXPECT_NE(retry.out.find("--extended-key-usage serverAuth"), std::string::npos);
  EXPECT_EQ(retry.out.find("--force"), std::string::npos);
  EXPECT_NE(retry.out.find("--install-cert --ecc"), std::string::npos);
  EXPECT_FALSE(util::exists(dir));
  int backups = 0;
  for (auto &entry : std::filesystem::directory_iterator(home + "/google")) {
    if (!util::startsWith(entry.path().filename().string(), ".key-backup-")) continue;
    ++backups;
    auto saved = entry.path().string() + "/" + opt.domain + "_ecc/" + opt.domain;
    EXPECT_EQ(util::readSmall(saved + ".key"), "old key");
    EXPECT_EQ(util::readSmall(saved + ".csr"), "old csr");
  }
  EXPECT_EQ(backups, 1);

  ASSERT_TRUE(util::mkdirp(dir));
  ASSERT_TRUE(util::writeFileAtomic(base + ".key", "issued key", 0600));
  ASSERT_TRUE(util::writeFileAtomic(base + ".conf", "Le_Keylength='ec-256'\n", 0600));
  ASSERT_TRUE(util::writeFileAtomic(dir + "/fullchain.cer", "issued cert", 0644));
  auto renew = run();
  ASSERT_EQ(renew.code, 0) << renew.out;
  EXPECT_NE(renew.out.find("--keylength ec-256"), std::string::npos);
  EXPECT_EQ(renew.out.find("--force"), std::string::npos);
  EXPECT_EQ(util::readSmall(base + ".key"), "issued key");
  opt.force = true;
  auto forced = run();
  ASSERT_EQ(forced.code, 0) << forced.out;
  EXPECT_NE(forced.out.find("--keylength ec-384"), std::string::npos);
  EXPECT_NE(forced.out.find("--force"), std::string::npos);

  opt.force = false;
  opt.keyType = "rsa3072";
  auto rsa = run();
  ASSERT_EQ(rsa.code, 0) << rsa.out;
  EXPECT_NE(rsa.out.find("--keylength 3072"), std::string::npos);
  EXPECT_EQ(rsa.out.find("--ecc"), std::string::npos);
  std::filesystem::remove_all(home);
}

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
  // The expectations below describe a host without a web server. On a machine
  // that already runs OpenResty/Nginx the deployment would touch real sites.
  if (::access("/www/server/openresty/nginx/sbin/nginx", X_OK) == 0 ||
      ::access("/www/server/nginx/sbin/nginx", X_OK) == 0) {
    GTEST_SKIP() << "web server installed on this host";
  }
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

TEST(PanelSsl, DeploymentUsesRouteIdAndPreservesLegacyAndBatchRequests) {
  ensureDb();
  setPanelRoot(sslTestRoot());
  registerDnsRoutes();
  const std::string domain = "deploy-route.example.com";
  std::string cert, key, version, err;
  ASSERT_TRUE(makeCert(sslTestRoot() + "/deploy-route", {domain}, 90, cert, key));
  ASSERT_TRUE(ssl::installVersion(domain, cert, key, version, err)) << err;
  auto id = std::to_string(db().insert("INSERT INTO dns_certs(domain,status) VALUES(?,'issued')", {domain}));
  auto path = "/api/certificates/" + id + "/deploy";
  auto post = [](const std::string &url, const std::string &body) {
    Request req;
    req.method = "POST";
    req.path = url;
    req.body = body;
    req.user = "test-admin";
    Response resp;
    bool matched = false;
    EXPECT_TRUE(router().dispatch(req, resp, matched));
    EXPECT_TRUE(matched);
    EXPECT_EQ(resp.status, 200) << resp.body;
    return Json::parse(resp.body).at("data");
  };

  // No matching sites, so these requests never need a running web server.
  EXPECT_EQ(post(path, "{}").at("matched").asInt(-1), 0);
  EXPECT_EQ(post("/api/dns/certs/apply", "{\"id\":" + id + "}").at("matched").asInt(-1), 0);
  auto batch = post(path, "{\"ids\":[" + id + "]}");
  ASSERT_EQ(batch.size(), 1u);
  EXPECT_EQ(batch.arr()[0].at("domain").str(), domain);

  // The site drawer sends only site_id. Look up the certificate first, then enforce coverage.
  auto site = db().insert("INSERT INTO sites(name,domains) VALUES('route-other','[\"other.example.com\"]')");
  try {
    post(path, "{\"site_id\":" + std::to_string(site) + "}");
    FAIL() << "an unrelated site must not receive this certificate";
  } catch (const ApiError &e) {
    EXPECT_EQ(e.status, 400);
    EXPECT_STREQ(e.what(), "证书未覆盖该站点的全部绑定域名");
  }
  db().insert("DELETE FROM sites WHERE id=?", {std::to_string(site)});
  db().insert("DELETE FROM dns_certs WHERE id=?", {id});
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

TEST(PanelSsl, GoogleTrustServicesCaAndEabConfig) {
  ensureDb();
  useTempKey();
  std::string keyErr;
  ASSERT_TRUE(crypto::ensureMasterKey(keyErr)) << keyErr;

  EXPECT_EQ(ssl::normalizeCa(""), "letsencrypt");
  EXPECT_EQ(ssl::normalizeCa("GTS"), "google");
  EXPECT_EQ(ssl::normalizeCa(" ZeroSSL "), "zerossl");
  EXPECT_TRUE(ssl::isValidCa("letsencrypt"));
  EXPECT_TRUE(ssl::isValidCa("zerossl"));
  EXPECT_TRUE(ssl::isValidCa("google"));
  EXPECT_FALSE(ssl::isValidCa("invalid-ca"));
  EXPECT_EQ(ssl::caDisplayName("google"), "Google Trust Services");
  EXPECT_EQ(ssl::caDisplayName("zerossl"), "ZeroSSL");
  EXPECT_EQ(ssl::caDisplayName("letsencrypt"), "Let's Encrypt");

  EXPECT_EQ(ssl::acmeConfigHome(false, "zerossl"), ssl::acmeHome(false) + "/zerossl");
  EXPECT_EQ(ssl::acmeConfigHome(false, "google"), ssl::acmeHome(false) + "/google");
  EXPECT_EQ(ssl::acmeConfigHome(false, "letsencrypt"), ssl::acmeHome(false));

  ssl::IssueOptions opt;
  opt.domain = "example.org";
  opt.accountId = "1";
  opt.ca = "google";
  opt.staging = true;
  EXPECT_FALSE(ssl::issueOptionsError(opt).empty());
  opt.staging = false;
  EXPECT_TRUE(ssl::issueOptionsError(opt).empty());
  opt.ca = "zerossl";
  opt.staging = true;
  EXPECT_FALSE(ssl::issueOptionsError(opt).empty());
  opt.ca = "unknown";
  opt.staging = false;
  EXPECT_FALSE(ssl::issueOptionsError(opt).empty());

  EXPECT_TRUE(isSensitiveSetting("dns_acme_google_eab_hmac_enc"));
  EXPECT_TRUE(isSensitiveSetting("dns_acme_google_eab_hmac"));

  std::string saveErr;
  ASSERT_TRUE(ssl::saveGoogleEab("test-kid-12345678", "test-hmac-secret-value-123456", saveErr)) << saveErr;
  auto loaded = ssl::loadGoogleEab();
  EXPECT_TRUE(loaded.configured());
  EXPECT_EQ(loaded.kid, "test-kid-12345678");
  EXPECT_EQ(loaded.hmacKey, "test-hmac-secret-value-123456");
  EXPECT_EQ(allSettings().at("dns_acme_google_eab_hmac_enc").str(), "");

  const dns::Provider *cf = dns::findProvider("cloudflare");
  ASSERT_NE(cf, nullptr);
  Json cred = Json::object();
  cred["api_token"] = "cf-test-token";

  opt.ca = "letsencrypt";
  std::string leScript = ssl::buildIssueScriptForTest(*cf, cred, opt, "/tmp/out-le");
  EXPECT_NE(leScript.find("--server 'letsencrypt'"), std::string::npos);
  EXPECT_EQ(leScript.find("--eab-kid"), std::string::npos);

  opt.ca = "zerossl";
  std::string zsScript = ssl::buildIssueScriptForTest(*cf, cred, opt, "/tmp/out-zs");
  EXPECT_NE(zsScript.find("--server 'zerossl'"), std::string::npos);
  EXPECT_NE(zsScript.find("/zerossl"), std::string::npos);

  opt.ca = "google";
  std::string gtsScript = ssl::buildIssueScriptForTest(*cf, cred, opt, "/tmp/out-gts");
  EXPECT_NE(gtsScript.find("--server 'google'"), std::string::npos);
  EXPECT_NE(gtsScript.find("/google"), std::string::npos);
  EXPECT_EQ(gtsScript.find(loaded.hmacKey), std::string::npos);
  EXPECT_EQ(gtsScript.find("--register-account"), std::string::npos);
  auto reg = ssl::googleRegistrationScript(loaded, opt.contactEmail());
  EXPECT_NE(reg.find("--register-account --server google"), std::string::npos);
  EXPECT_NE(reg.find("--accountemail 'admin@example.org'"), std::string::npos);
  EXPECT_EQ(reg.find("--eab-hmac-key"), std::string::npos);
  EXPECT_NE(reg.find("CA_EAB_HMAC_KEY="), std::string::npos);
  EXPECT_TRUE(allSettings().at("dns_acme_google_eab_kid").str().empty());
  ssl::clearGoogleEab();
  EXPECT_FALSE(ssl::loadGoogleEab().configured());
  EXPECT_TRUE(columnExists("dns_certs", "acme_ca"));
}

// ------------------------- DNS records -------------------------

TEST(PanelDnsRecords, NamesValidationAndConflicts) {
  dns::ZoneRef zone;
  zone.domain = "example.com";
  zone.provider = "cloudflare";
  std::string err;
  EXPECT_EQ(dns::normalizeRecordName(zone, "@", err), "example.com");
  EXPECT_EQ(dns::normalizeRecordName(zone, "www", err), "www.example.com");
  EXPECT_EQ(dns::normalizeRecordName(zone, "API.Example.COM.", err), "api.example.com");
  EXPECT_EQ(dns::normalizeRecordName(zone, "www.other.com", err), "");
  EXPECT_FALSE(err.empty());

  dns::Record a;
  a.type = "A";
  a.name = "www";
  a.value = "1.2.3.4";
  EXPECT_TRUE(dns::validateRecord(zone, a, err)) << err;
  a.value = "999.1.1.1";
  EXPECT_FALSE(dns::validateRecord(zone, a, err));
  a.type = "AAAA";
  a.value = "2001:db8::1";
  EXPECT_TRUE(dns::validateRecord(zone, a, err)) << err;
  a.value = "1.2.3.4";
  EXPECT_FALSE(dns::validateRecord(zone, a, err));
  dns::Record mx;
  mx.type = "MX";
  mx.name = "@";
  mx.value = "mail.example.com";
  EXPECT_TRUE(dns::validateRecord(zone, mx, err)) << err;
  mx.value = "not a host";
  EXPECT_FALSE(dns::validateRecord(zone, mx, err));
  dns::Record txt;
  txt.type = "TXT";
  txt.name = "@";
  txt.value = "v=spf1 -all";
  txt.ttl = 5;
  EXPECT_FALSE(dns::validateRecord(zone, txt, err));
  txt.ttl = 300;
  EXPECT_TRUE(dns::validateRecord(zone, txt, err)) << err;
  // Cloudflare allows Auto TTL (1), rejects other values below 60.
  txt.ttl = 1;
  EXPECT_TRUE(dns::validateRecord(zone, txt, err)) << err;
  dns::ZoneRef aliZone = zone;
  aliZone.provider = "aliyun";
  EXPECT_FALSE(dns::validateRecord(aliZone, txt, err));

  std::vector<dns::Record> existing;
  dns::Record cname;
  cname.id = "r1";
  cname.type = "CNAME";
  cname.name = "www.example.com";
  cname.value = "target.example.com";
  existing.push_back(cname);
  a.name = "www.example.com";
  auto conflicts = dns::detectConflicts(existing, a, "");
  ASSERT_EQ(conflicts.size(), 1u);
  EXPECT_EQ(conflicts[0].kind, "cname");
  // The record being edited is ignored, and an identical record is a duplicate.
  dns::Record dup = cname;
  dup.id = "r2";
  auto dups = dns::detectConflicts(existing, dup, "");
  ASSERT_EQ(dups.size(), 1u);
  EXPECT_EQ(dups[0].kind, "duplicate");
  EXPECT_TRUE(dns::detectConflicts(existing, dup, "r1").empty());
}

TEST(PanelDnsRecords, CrudReplaceAndHistory) {
  ensureDb();
  useTempKey();
  std::string keyErr;
  ASSERT_TRUE(crypto::ensureMasterKey(keyErr)) << keyErr;
  db().exec("DELETE FROM dns_record_history");
  db().exec("DELETE FROM dns_records");
  db().exec("DELETE FROM dns_zones");
  db().exec("DELETE FROM dns_accounts");
  int64_t acc = db().insert("INSERT INTO dns_accounts(name,type,credentials,remark,created) VALUES(?,?,?,?,?)",
                            {"记录测试", "cloudflare", "", "", std::to_string(util::nowSec())});
  Json cred = Json::object();
  cred["api_token"] = "tok";
  dns::storeCredentials(std::to_string(acc), cred);
  int64_t zoneRow = db().insert(
      "INSERT INTO dns_zones(account_id,domain,zone_id,provider,status,authoritative,auto_issue,lost,synced_at,created) "
      "VALUES(?,?,?,?,?,1,1,0,0,0)",
      {std::to_string(acc), "example.com", "zone-1", "cloudflare", "active"});

  struct Rec {
    std::string id, type, name, content;
    int ttl = 300;
  };
  std::vector<Rec> store;
  int nextId = 1;
  StubHttp stub;
  stub.handler = [&](const std::string &method, const std::string &url, const std::vector<std::string> &,
                     const std::string &body) {
    Json j = Json::object();
    j["success"] = true;
    auto recJson = [](const Rec &r) {
      Json x = Json::object();
      x["id"] = r.id;
      x["type"] = r.type;
      x["name"] = r.name;
      x["content"] = r.content;
      x["ttl"] = r.ttl;
      x["priority"] = 0;
      x["proxied"] = false;
      return x;
    };
    if (url.find("/dns_records") != std::string::npos) {
      if (method == "GET") {
        Json arr = Json::array();
        for (auto &r : store) arr.push(recJson(r));
        j["result"] = arr;
        Json info = Json::object();
        info["total_pages"] = 1;
        j["result_info"] = info;
        return jsonResponse(j);
      }
      Json b = Json::parseOr(body, Json::object());
      if (method == "POST") {
        Rec r;
        r.id = "rec-" + std::to_string(nextId++);
        r.type = b.at("type").str();
        r.name = b.at("name").str();
        r.content = b.at("content").str();
        r.ttl = int(b.at("ttl").asInt());
        store.push_back(r);
      } else if (method == "PUT") {
        for (auto &r : store)
          if (url.find("/" + r.id) != std::string::npos) {
            r.type = b.at("type").str();
            r.name = b.at("name").str();
            r.content = b.at("content").str();
          }
      } else if (method == "DELETE") {
        for (auto it = store.begin(); it != store.end(); ++it)
          if (url.find("/" + it->id) != std::string::npos) {
            store.erase(it);
            break;
          }
      }
      j["result"] = Json::object();
      return jsonResponse(j);
    }
    dns::HttpResponse r;
    r.code = 500;
    r.body = "{}";
    return r;
  };
  stub.install();

  dns::ZoneRef zone;
  std::string err;
  ASSERT_TRUE(dns::loadZone(std::to_string(zoneRow), zone, err)) << err;
  EXPECT_EQ(zone.domain, "example.com");
  EXPECT_EQ(zone.provider, "cloudflare");

  dns::Record rec;
  rec.type = "A";
  rec.name = "www";
  rec.value = "1.2.3.4";
  rec.ttl = 300;
  ASSERT_TRUE(dns::createRecord(zone, rec, "admin", err)) << err;
  ASSERT_EQ(store.size(), 1u);
  EXPECT_EQ(store[0].name, "www.example.com");

  std::vector<dns::Record> live;
  ASSERT_TRUE(dns::refreshRecords(zone, live, err)) << err;
  ASSERT_EQ(live.size(), 1u);
  EXPECT_EQ(live[0].name, "www.example.com");
  EXPECT_EQ(dns::cachedRecords(zone).size(), 1u);
  EXPECT_GT(db().query("SELECT records_synced_at FROM dns_zones WHERE id=?", {std::to_string(zoneRow)})[0]
                .getInt("records_synced_at"),
            0);

  dns::Record upd = live[0];
  upd.value = "1.2.3.5";
  ASSERT_TRUE(dns::updateRecord(zone, upd, "1.2.3.4", "admin", err)) << err;
  EXPECT_EQ(store[0].content, "1.2.3.5");

  // Replacing an address previews first and only changes on the real run.
  dns::ReplaceSummary preview;
  ASSERT_TRUE(dns::replaceAddress(zone, "1.2.3.5", "5.6.7.8", true, preview, err)) << err;
  EXPECT_EQ(preview.matched, 1);
  EXPECT_EQ(preview.changed, 0);
  EXPECT_EQ(store[0].content, "1.2.3.5");
  dns::ReplaceSummary applied;
  ASSERT_TRUE(dns::replaceAddress(zone, "1.2.3.5", "5.6.7.8", false, applied, err)) << err;
  EXPECT_EQ(applied.changed, 1);
  EXPECT_EQ(store[0].content, "5.6.7.8");
  EXPECT_FALSE(dns::replaceAddress(zone, "1.2.3.5", "not-an-ip", false, applied, err));

  ASSERT_TRUE(dns::deleteRecord(zone, "rec-1", "", "admin", err)) << err;
  EXPECT_TRUE(store.empty());

  auto hist = db().query("SELECT action FROM dns_record_history WHERE zone_id=? ORDER BY id", {std::to_string(zoneRow)});
  ASSERT_EQ(hist.size(), 4u);
  EXPECT_EQ(hist[0].get("action"), "create");
  EXPECT_EQ(hist[1].get("action"), "update");
  EXPECT_EQ(hist[2].get("action"), "replace-ip");
  EXPECT_EQ(hist[3].get("action"), "delete");
}

// ------------------------- DNS automation (DDNS / failover) -------------------------

namespace {

// Cloudflare record store shared by the DDNS and failover tests.
struct CfRecord {
  std::string id, type, name, content;
  int ttl = 300;
};

struct CfRecordStub {
  StubHttp http;
  std::vector<CfRecord> store;
  int nextId = 1;
  int creates = 0, updates = 0, deletes = 0;

  CfRecordStub() {
    http.handler = [this](const std::string &method, const std::string &url, const std::vector<std::string> &,
                          const std::string &body) {
      Json j = Json::object();
      j["success"] = true;
      if (method == "GET") {
        Json arr = Json::array();
        for (auto &r : store) {
          Json x = Json::object();
          x["id"] = r.id;
          x["type"] = r.type;
          x["name"] = r.name;
          x["content"] = r.content;
          x["ttl"] = r.ttl;
          x["priority"] = 0;
          x["proxied"] = false;
          arr.push(x);
        }
        j["result"] = arr;
        Json info = Json::object();
        info["total_pages"] = 1;
        j["result_info"] = info;
        return jsonResponse(j);
      }
      Json b = Json::parseOr(body, Json::object());
      if (method == "POST") {
        CfRecord r;
        r.id = "rec-" + std::to_string(nextId++);
        r.type = b.at("type").str();
        r.name = b.at("name").str();
        r.content = b.at("content").str();
        r.ttl = 300;
        store.push_back(r);
        creates++;
      } else if (method == "PUT") {
        for (auto &r : store)
          if (url.find("/" + r.id) != std::string::npos) {
            r.type = b.at("type").str();
            r.name = b.at("name").str();
            r.content = b.at("content").str();
          }
        updates++;
      } else if (method == "DELETE") {
        for (auto it = store.begin(); it != store.end(); ++it)
          if (url.find("/" + it->id) != std::string::npos) {
            store.erase(it);
            break;
          }
        deletes++;
      }
      j["result"] = Json::object();
      return jsonResponse(j);
    };
    http.install();
  }
  ~CfRecordStub() {}
};

int64_t seedZone(const std::string &domain, const std::string &zoneKey) {
  db().exec("DELETE FROM dns_record_history");
  db().exec("DELETE FROM dns_records");
  db().exec("DELETE FROM dns_zones");
  db().exec("DELETE FROM dns_accounts");
  db().exec("DELETE FROM ddns_rules");
  db().exec("DELETE FROM ddns_history");
  db().exec("DELETE FROM failover_rules");
  db().exec("DELETE FROM failover_history");
  db().exec("DELETE FROM health_checks");
  int64_t acc = db().insert("INSERT INTO dns_accounts(name,type,credentials,remark,created) VALUES(?,?,?,?,?)",
                            {"自动化测试", "cloudflare", "", "", std::to_string(util::nowSec())});
  Json cred = Json::object();
  cred["api_token"] = "tok";
  dns::storeCredentials(std::to_string(acc), cred);
  return db().insert("INSERT INTO dns_zones(account_id,domain,zone_id,provider,status,authoritative,auto_issue,lost,"
                     "synced_at,created) VALUES(?,?,?,?,?,1,1,0,0,0)",
                     {std::to_string(acc), domain, zoneKey, "cloudflare", "active"});
}

struct FetcherGuard {
  ~FetcherGuard() { dns::setHttpFetcher(nullptr); }
};
struct ProbeGuard {
  ~ProbeGuard() { dns::setProbe(nullptr); }
};

} // namespace

TEST(PanelDnsAutomation, StatusMatching) {
  EXPECT_TRUE(dns::statusMatches("", 200));
  EXPECT_TRUE(dns::statusMatches("", 302));
  EXPECT_FALSE(dns::statusMatches("", 404));
  EXPECT_TRUE(dns::statusMatches("200", 200));
  EXPECT_FALSE(dns::statusMatches("200", 201));
  EXPECT_TRUE(dns::statusMatches("200-299", 204));
  EXPECT_FALSE(dns::statusMatches("200-299", 302));
  EXPECT_TRUE(dns::statusMatches("200, 204", 204));
  EXPECT_FALSE(dns::statusMatches("200, 204", 500));
}

TEST(PanelDnsAutomation, AddressDetection) {
  FetcherGuard guard;
  std::string current = "203.0.113.10";
  bool ipv6 = false;
  dns::setHttpFetcher([&](const std::string &url, bool useV6, int timeout, std::string &body, std::string &) {
    EXPECT_EQ(url, "https://lite.ipcheck.ing/ip");
    EXPECT_EQ(useV6, ipv6);
    EXPECT_EQ(timeout, 5);
    body = current + "\n";
    return true;
  });
  std::string err;
  EXPECT_EQ(dns::detectAddress("public4", "", "A", err), "203.0.113.10");
  ipv6 = true;
  EXPECT_EQ(dns::detectAddress("public6", "", "AAAA", err), "");
  current = "2001:db8::10";
  EXPECT_EQ(dns::detectAddress("public6", "", "AAAA", err), current);
  ipv6 = false;
  EXPECT_EQ(dns::detectAddress("public4", "", "A", err), "");
  // IPv4 source cannot feed an AAAA record and an invalid reply is rejected.
  EXPECT_EQ(dns::detectAddress("public4", "", "AAAA", err), "");
  EXPECT_FALSE(err.empty());
  current = "not-an-ip";
  EXPECT_EQ(dns::detectAddress("public4", "", "A", err), "");
  EXPECT_FALSE(err.empty());
  // Loopback interface lookup works without external services.
  EXPECT_EQ(dns::detectAddress("interface", "lo", "A", err), "127.0.0.1");
  EXPECT_EQ(dns::detectAddress("interface", "no-such-iface0", "A", err), "");
  EXPECT_EQ(dns::detectAddress("bogus", "", "A", err), "");
}

TEST(PanelDnsAutomation, SiteAddressPreview) {
  FetcherGuard guard;
  registerSiteRoutes();
  Request req;
  req.method = "POST";
  req.path = "/api/sites/dns-ip";
  req.body = R"({"source":"public6"})";
  Response response;
  bool matched = false;
  int calls = 0;
  dns::setHttpFetcher([&](const std::string &, bool ipv6, int, std::string &body, std::string &) {
    ++calls;
    EXPECT_TRUE(ipv6);
    body = "2001:db8::2\n";
    return true;
  });
  ASSERT_TRUE(router().dispatch(req, response, matched));
  ASSERT_TRUE(matched);
  EXPECT_EQ(Json::parse(response.body).at("data").at("ip").str(), "2001:db8::2");
  req.body = R"({"source":"interface"})";
  EXPECT_THROW(router().dispatch(req, response, matched), ApiError);
  EXPECT_EQ(calls, 1);
}

TEST(PanelSitesSelfTest, RejectsBadOrUnmanagedDomainBeforeSideEffects) {
  ensureDb();
  registerSiteRoutes();
  auto dispatch = [](const std::string &body) {
    Request req;
    req.method = "POST";
    req.path = "/api/sites/selftest";
    req.body = body;
    req.user = "test-admin";
    Response resp;
    bool matched = false;
    EXPECT_TRUE(router().dispatch(req, resp, matched));
    EXPECT_TRUE(matched);
    return resp;
  };

  // Malformed host names fail at the domain step, before any web server, DNS or
  // site resource is touched.
  auto resp = dispatch(R"({"domain":"bad domain/host","ip":"192.0.2.1","verify_public":false})");
  ASSERT_EQ(resp.status, 200) << resp.body;
  auto j = Json::parse(resp.body);
  ASSERT_TRUE(j.at("ok").asBool());
  auto data = j.at("data");
  EXPECT_FALSE(data.at("ok").asBool());
  ASSERT_EQ(data.at("steps").size(), 1u);
  EXPECT_EQ(data.at("steps").arr()[0].at("id").str(), "domain");
  EXPECT_FALSE(data.at("steps").arr()[0].at("ok").asBool());

  // A syntactically valid domain outside every managed zone is reported as such.
  resp = dispatch(R"({"domain":"selftest-unmanaged.invalid","ip":"192.0.2.1","verify_public":false})");
  ASSERT_EQ(resp.status, 200) << resp.body;
  j = Json::parse(resp.body);
  data = j.at("data");
  EXPECT_FALSE(data.at("ok").asBool());
  ASSERT_EQ(data.at("steps").size(), 1u);
  EXPECT_EQ(data.at("steps").arr()[0].at("id").str(), "domain");
  EXPECT_FALSE(data.at("steps").arr()[0].at("ok").asBool());
  EXPECT_NE(data.at("steps").arr()[0].at("detail").str().find("未托管"), std::string::npos);
}

TEST(PanelDnsAutomation, ZoneAutoIssueSkipsIneligibleZones) {
  ensureDb();
  registerDnsRoutes();
  int64_t zoneId = seedZone("example.com", "zone-auto");
  db().exec("DELETE FROM tasks WHERE kind='ssl-issue'");
  auto toggle = [](int64_t id, bool on) {
    Request req;
    req.method = "POST";
    req.path = "/api/dns/zones/" + std::to_string(id);
    req.body = std::string("{\"auto_issue\":") + (on ? "true" : "false") + "}";
    req.user = "test-admin";
    Response resp;
    bool matched = false;
    EXPECT_TRUE(router().dispatch(req, resp, matched));
    EXPECT_TRUE(matched);
    EXPECT_EQ(resp.status, 200);
    return Json::parse(resp.body).at("data");
  };
  // Disabling never schedules anything.
  auto data = toggle(zoneId, false);
  EXPECT_EQ(data.at("issue_tasks").asInt(), 0);
  EXPECT_EQ(db().query("SELECT auto_issue FROM dns_zones WHERE id=?", {std::to_string(zoneId)})[0].getInt("auto_issue"),
            0);
  // A zone that is not authoritative or has gone lost must not get a certificate task.
  db().insert("UPDATE dns_zones SET authoritative=0 WHERE id=?", {std::to_string(zoneId)});
  data = toggle(zoneId, true);
  EXPECT_EQ(data.at("issue_tasks").asInt(), 0);
  db().insert("UPDATE dns_zones SET authoritative=1,lost=1 WHERE id=?", {std::to_string(zoneId)});
  data = toggle(zoneId, true);
  EXPECT_EQ(data.at("issue_tasks").asInt(), 0);
  EXPECT_EQ(db().query("SELECT COUNT(*) AS n FROM tasks WHERE kind='ssl-issue'")[0].getInt("n"), 0);
}

TEST(PanelDnsAutomation, SiteRecordsPreserveExistingTargets) {
  ensureDb();
  useTempKey();
  std::string err;
  ASSERT_TRUE(crypto::ensureMasterKey(err)) << err;
  seedZone("example.com", "zone-site");
  CfRecordStub cf;
  cf.store = {{"old", "A", "old.example.com", "192.0.2.5"},
              {"alias", "CNAME", "alias.example.com", "example.com"},
              {"v6", "AAAA", "example.com", "2001:db8:0:0:0:0:0:2"}};
  const std::set<std::string> hosts = {"example.com", "www.example.com", "old.example.com", "alias.example.com",
                                       "*.example.com", "unmanaged.test"};
  auto result = dns::createSiteRecords(hosts, "192.0.2.1", "admin");
  EXPECT_EQ(result.at("count").asInt(), 2);
  EXPECT_EQ(result.at("errors").size(), 4u);
  EXPECT_EQ(cf.creates, 2);
  auto again = dns::createSiteRecords(hosts, "192.0.2.1", "admin");
  EXPECT_EQ(again.at("existing").size(), 2u);
  EXPECT_EQ(again.at("count").asInt(), 0);
  auto v6 = dns::createSiteRecords({"example.com", "www.example.com"}, "2001:db8::2", "admin");
  EXPECT_EQ(v6.at("existing").size(), 1u);
  EXPECT_EQ(v6.at("count").asInt(), 1);
  EXPECT_EQ(cf.store.back().type, "AAAA");
  EXPECT_EQ(cf.store.back().content, "2001:db8::2");
  EXPECT_EQ(dns::createSiteRecords(hosts, "", "admin").at("errors").size(), 1u);
  EXPECT_EQ(cf.creates, 3);
  EXPECT_EQ(cf.updates, 0);
  EXPECT_EQ(cf.deletes, 0);
}

TEST(PanelDnsAutomation, DdnsUpdatesOnlyWhenAddressChanges) {
  ensureDb();
  useTempKey();
  std::string keyErr;
  ASSERT_TRUE(crypto::ensureMasterKey(keyErr)) << keyErr;
  int64_t zoneId = seedZone("example.com", "zone-d");
  CfRecordStub cf;
  FetcherGuard guard;
  std::string current = "203.0.113.10";
  dns::setHttpFetcher([&](const std::string &, bool, int, std::string &body, std::string &) {
    body = current;
    return true;
  });
  auto accRows = db().query("SELECT account_id FROM dns_zones WHERE id=?", {std::to_string(zoneId)});
  ASSERT_FALSE(accRows.empty());
  int64_t ruleId = db().insert(
      "INSERT INTO ddns_rules(zone_id,account_id,record_id,name,type,source,iface,interval,enabled,created,updated) "
      "VALUES(?,?,?,?,?,?,?,?,1,0,0)",
      {std::to_string(zoneId), accRows[0].get("account_id"), "", "home.example.com", "A", "public4", "", "300"});

  auto first = dns::runDdnsRule(ruleId);
  EXPECT_TRUE(first.ok) << first.message;
  EXPECT_TRUE(first.changed);
  EXPECT_EQ(first.ip, "203.0.113.10");
  ASSERT_EQ(cf.store.size(), 1u);
  EXPECT_EQ(cf.store[0].name, "home.example.com");
  EXPECT_EQ(cf.store[0].content, "203.0.113.10");
  EXPECT_EQ(cf.creates, 1);

  // Same address again: no write is sent.
  auto second = dns::runDdnsRule(ruleId);
  EXPECT_TRUE(second.ok) << second.message;
  EXPECT_TRUE(second.skipped);
  EXPECT_FALSE(second.changed);
  EXPECT_EQ(cf.creates, 1);
  EXPECT_EQ(cf.updates, 0);

  // New address: the existing record is updated in place.
  current = "203.0.113.20";
  auto third = dns::runDdnsRule(ruleId);
  EXPECT_TRUE(third.ok) << third.message;
  EXPECT_TRUE(third.changed);
  EXPECT_EQ(cf.updates, 1);
  ASSERT_EQ(cf.store.size(), 1u);
  EXPECT_EQ(cf.store[0].content, "203.0.113.20");

  auto rule = db().query("SELECT last_ip,last_ok,record_id FROM ddns_rules WHERE id=?", {std::to_string(ruleId)});
  ASSERT_EQ(rule.size(), 1u);
  EXPECT_EQ(rule[0].get("last_ip"), "203.0.113.20");
  EXPECT_EQ(rule[0].getInt("last_ok"), 1);
  EXPECT_FALSE(rule[0].get("record_id").empty());
  auto hist = db().query("SELECT ok,old_ip,new_ip FROM ddns_history WHERE rule_id=? ORDER BY id", {std::to_string(ruleId)});
  ASSERT_EQ(hist.size(), 3u);
  EXPECT_EQ(hist[0].get("new_ip"), "203.0.113.10");
  EXPECT_EQ(hist[2].get("old_ip"), "203.0.113.10");
  EXPECT_EQ(hist[2].get("new_ip"), "203.0.113.20");
}

TEST(PanelDnsAutomation, FailoverSwitchesToBackupAndFailsBack) {
  ensureDb();
  useTempKey();
  std::string keyErr;
  ASSERT_TRUE(crypto::ensureMasterKey(keyErr)) << keyErr;
  int64_t zoneId = seedZone("example.com", "zone-f");
  CfRecordStub cf;
  dns::Record rec;
  rec.id = "rec-1";
  rec.type = "A";
  rec.name = "www.example.com";
  rec.value = "1.1.1.1";
  cf.store.push_back(CfRecord{"rec-1", "A", "www.example.com", "1.1.1.1", 300});
  cf.nextId = 2;

  ProbeGuard pguard;
  bool up = false;
  std::vector<std::string> probedIps, probedHosts, probedPaths;
  dns::setProbe([&](const std::string &, const std::string &ip, int, const std::string &host, const std::string &path,
                    const std::string &, const std::string &, int) {
    probedIps.push_back(ip);
    probedHosts.push_back(host);
    probedPaths.push_back(path);
    dns::HealthResult r;
    r.ok = up;
    if (!up) r.error = "连接被拒绝";
    else r.latencyMs = 12;
    return r;
  });
  auto accRows = db().query("SELECT account_id FROM dns_zones WHERE id=?", {std::to_string(zoneId)});
  ASSERT_FALSE(accRows.empty());
  int64_t ruleId = db().insert(
      "INSERT INTO failover_rules(zone_id,account_id,record_id,name,type,primary_ip,backups,proto,port,path,"
      "interval,timeout,fail_threshold,recover_threshold,cooldown,auto_failback,mode,enabled,active_ip,state,created,"
      "updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,0)",
      {std::to_string(zoneId), accRows[0].get("account_id"), "rec-1", "www.example.com", "A", "1.1.1.1",
       "[\"2.2.2.2\"]", "http", "80", "/health", "60", "5", "3", "2", "0", "1", "auto", "1", "1.1.1.1", "unknown"});

  int64_t now = 1000;
  auto o1 = dns::evaluateFailoverRule(ruleId, now);
  EXPECT_FALSE(o1.ok);
  EXPECT_FALSE(o1.switched);
  EXPECT_EQ(cf.updates, 0);
  auto o2 = dns::evaluateFailoverRule(ruleId, now);
  EXPECT_FALSE(o2.switched);
  auto o3 = dns::evaluateFailoverRule(ruleId, now);
  EXPECT_TRUE(o3.ok == false);
  EXPECT_TRUE(o3.switched);
  EXPECT_EQ(o3.event, "switch");
  ASSERT_FALSE(cf.store.empty());
  EXPECT_EQ(cf.store[0].content, "2.2.2.2");
  const std::string primaryHost = probedHosts.back();
  EXPECT_EQ(primaryHost, "www.example.com");
  EXPECT_EQ(probedIps.back(), "1.1.1.1");
  ASSERT_FALSE(probedPaths.empty());
  EXPECT_EQ(probedPaths.back(), "/health");
  auto rule = db().query("SELECT active_ip,state FROM failover_rules WHERE id=?", {std::to_string(ruleId)});
  EXPECT_EQ(rule[0].get("active_ip"), "2.2.2.2");
  EXPECT_EQ(rule[0].get("state"), "switched");

  // Primary recovers: needs two consecutive successes before failing back.
  up = true;
  auto r1 = dns::evaluateFailoverRule(ruleId, now + 10);
  EXPECT_TRUE(r1.ok);
  EXPECT_FALSE(r1.switched);
  EXPECT_EQ(cf.updates, 1);
  auto r2 = dns::evaluateFailoverRule(ruleId, now + 20);
  EXPECT_TRUE(r2.switched);
  EXPECT_EQ(r2.event, "failback");
  EXPECT_EQ(cf.store[0].content, "1.1.1.1");
  rule = db().query("SELECT active_ip,state FROM failover_rules WHERE id=?", {std::to_string(ruleId)});
  EXPECT_EQ(rule[0].get("active_ip"), "1.1.1.1");
  EXPECT_EQ(rule[0].get("state"), "healthy");

  auto hist = db().query("SELECT event FROM failover_history WHERE rule_id=? ORDER BY id", {std::to_string(ruleId)});
  ASSERT_EQ(hist.size(), 2u);
  EXPECT_EQ(hist[0].get("event"), "switch");
  EXPECT_EQ(hist[1].get("event"), "failback");
  EXPECT_GE(db().query("SELECT id FROM health_checks WHERE rule_id=?", {std::to_string(ruleId)}).size(), 5u);
}

TEST(PanelDnsAutomation, FailoverCooldownManualModeAndExclusion) {
  ensureDb();
  useTempKey();
  std::string keyErr;
  ASSERT_TRUE(crypto::ensureMasterKey(keyErr)) << keyErr;
  int64_t zoneId = seedZone("example.com", "zone-g");
  CfRecordStub cf;
  cf.store.push_back(CfRecord{"rec-1", "A", "www.example.com", "1.1.1.1", 300});
  cf.store.push_back(CfRecord{"rec-2", "A", "cooldown.example.com", "1.1.1.1", 300});
  cf.store.push_back(CfRecord{"rec-3", "A", "manual.example.com", "1.1.1.1", 300});
  cf.nextId = 4;
  ProbeGuard pguard;
  bool up = false;
  dns::setProbe([&](const std::string &, const std::string &, int, const std::string &, const std::string &,
                    const std::string &, const std::string &, int) {
    dns::HealthResult r;
    r.ok = up;
    r.error = up ? "" : "超时";
    return r;
  });
  auto accRows = db().query("SELECT account_id FROM dns_zones WHERE id=?", {std::to_string(zoneId)});
  ASSERT_FALSE(accRows.empty());
  auto addRule = [&](const std::string &name, const std::string &recId, const std::string &mode, int cooldown,
                     int recover) {
    return db().insert(
        "INSERT INTO failover_rules(zone_id,account_id,record_id,name,type,primary_ip,backups,proto,port,path,"
        "interval,timeout,fail_threshold,recover_threshold,cooldown,auto_failback,mode,enabled,active_ip,state,created,"
        "updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,0)",
        {std::to_string(zoneId), accRows[0].get("account_id"), recId, name, "A", "1.1.1.1", "[\"2.2.2.2\"]", "http",
         "80", "/", "60", "5", "3", std::to_string(recover), std::to_string(cooldown), "1", mode, "1", "1.1.1.1", "unknown"});
  };

  auto valueOf = [&](const std::string &recId) {
    for (auto &r : cf.store)
      if (r.id == recId) return r.content;
    return std::string();
  };

  // Cooldown blocks both a switch right after a switch and a quick failback.
  int64_t autoId = addRule("cooldown.example.com", "rec-2", "auto", 600, 1);
  auto sw = dns::evaluateFailoverRule(autoId, 5000);
  EXPECT_TRUE(sw.ok == false);
  sw = dns::evaluateFailoverRule(autoId, 5000);
  sw = dns::evaluateFailoverRule(autoId, 5000);
  EXPECT_TRUE(sw.switched);
  EXPECT_EQ(sw.event, "switch");
  up = true;
  auto early = dns::evaluateFailoverRule(autoId, 5100);
  EXPECT_FALSE(early.switched); // inside cooldown
  auto late = dns::evaluateFailoverRule(autoId, 5700);
  EXPECT_TRUE(late.switched);
  EXPECT_EQ(late.event, "failback");

  // Manual mode never switches by itself.
  up = false;
  int64_t manualId = addRule("manual.example.com", "rec-3", "manual", 0, 1);
  for (int i = 0; i < 4; ++i) {
    auto o = dns::evaluateFailoverRule(manualId, 6000 + i);
    EXPECT_FALSE(o.switched);
  }
  auto mrule = db().query("SELECT active_ip,mode,state FROM failover_rules WHERE id=?", {std::to_string(manualId)});
  EXPECT_EQ(mrule[0].get("active_ip"), "1.1.1.1");
  EXPECT_EQ(mrule[0].get("state"), "failing");

  std::string err;
  EXPECT_TRUE(dns::manualSwitchFailover(manualId, "2.2.2.2", "admin", err)) << err;
  EXPECT_EQ(valueOf("rec-3"), "2.2.2.2");
  mrule = db().query("SELECT active_ip,state FROM failover_rules WHERE id=?", {std::to_string(manualId)});
  EXPECT_EQ(mrule[0].get("active_ip"), "2.2.2.2");
  EXPECT_EQ(mrule[0].get("state"), "switched");
  EXPECT_FALSE(dns::manualSwitchFailover(manualId, "9.9.9.9", "admin", err));
  auto mh = db().query("SELECT event FROM failover_history WHERE rule_id=? ORDER BY id DESC LIMIT 1",
                       {std::to_string(manualId)});
  ASSERT_EQ(mh.size(), 1u);
  EXPECT_EQ(mh[0].get("event"), "manual");

  // A record controlled by failover cannot also get a DDNS rule, and vice versa.
  EXPECT_FALSE(dns::checkRecordControlConflict(zoneId, "manual.example.com", "A", false, 0, err));
  EXPECT_FALSE(err.empty());
  EXPECT_TRUE(dns::checkRecordControlConflict(zoneId, "manual.example.com", "A", true, 0, err));
  EXPECT_TRUE(dns::checkRecordControlConflict(zoneId, "other.example.com", "A", false, 0, err));
}

TEST(PanelDnsAutomation, RealProbeUsesHostHeaderAndMatchesResponse) {
  int srv = socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(srv, 0);
  int one = 1;
  setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  ASSERT_EQ(bind(srv, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)), 0);
  ASSERT_EQ(listen(srv, 8), 0);
  socklen_t alen = sizeof(addr);
  ASSERT_EQ(getsockname(srv, reinterpret_cast<sockaddr *>(&addr), &alen), 0);
  int port = ntohs(addr.sin_port);
  std::atomic_bool stop{false};
  std::string lastRequest;
  std::mutex mu;
  std::thread th([&]() {
    while (!stop) {
      pollfd pfd{srv, POLLIN, 0};
      if (poll(&pfd, 1, 50) <= 0) continue;
      int c = accept(srv, nullptr, nullptr);
      if (c < 0) continue;
      char buf[2048] = {0};
      ssize_t n = recv(c, buf, sizeof(buf) - 1, 0);
      if (n > 0) {
        std::lock_guard<std::mutex> lk(mu);
        lastRequest = std::string(buf, size_t(n));
      }
      const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nok-marker";
      send(c, resp, strlen(resp), 0);
      close(c);
    }
  });
  auto h = dns::probeTarget("http", "127.0.0.1", port, "check.example.com", "/health", "200", "ok-marker", 3);
  EXPECT_TRUE(h.ok) << h.error;
  EXPECT_EQ(h.statusCode, 200);
  {
    std::lock_guard<std::mutex> lk(mu);
    EXPECT_NE(lastRequest.find("Host: check.example.com"), std::string::npos) << lastRequest;
    EXPECT_NE(lastRequest.find("GET /health "), std::string::npos) << lastRequest;
  }
  auto badBody = dns::probeTarget("http", "127.0.0.1", port, "check.example.com", "/health", "200", "missing", 3);
  EXPECT_FALSE(badBody.ok);
  auto badStatus = dns::probeTarget("http", "127.0.0.1", port, "check.example.com", "/health", "500", "", 3);
  EXPECT_FALSE(badStatus.ok);
  auto tcp = dns::probeTarget("tcp", "127.0.0.1", port, "", "", "", "", 3);
  EXPECT_TRUE(tcp.ok) << tcp.error;
  stop = true;
  th.join();
  close(srv);
  auto closed = dns::probeTarget("tcp", "127.0.0.1", port, "", "", "", "", 1);
  EXPECT_FALSE(closed.ok);
  EXPECT_FALSE(closed.error.empty());
}



TEST(PanelWebServer, VersionsAndModules) {
  using namespace panel::webserver;
  EXPECT_TRUE(validVersion("1.27.1.2"));
  EXPECT_FALSE(validVersion("1.2..3"));
  EXPECT_FALSE(validVersion("1.2;rm -rf /"));
  EXPECT_FALSE(validVersion(""));
  EXPECT_LT(compareVersions("1.26.3", "1.27.1.2"), 0);
  EXPECT_GT(compareVersions("1.27.1.2", "1.27.1.1"), 0);
  EXPECT_EQ(compareVersions("1.26.3", "1.26.3"), 0);

  auto mods = sanitizeModules({"http_ssl", "bogus", "http_ssl", "stream"});
  EXPECT_EQ(mods.size(), 2u);
  EXPECT_TRUE(knownModule("http_ssl"));
  EXPECT_FALSE(knownModule("bogus"));
  EXPECT_EQ(sanitizeModules({"bogus"}), fixedModules());
  // OpenResty already bundles the addons and must never compile them again.
  EXPECT_TRUE(sanitizeAddons("openresty", {"echo"}).empty());
  auto addons = sanitizeAddons("nginx", {"echo", "nope"});
  EXPECT_EQ(addons.size(), 1u);
  EXPECT_EQ(addons[0], "echo");
  // Common third-party addons can be compiled into both servers.
  EXPECT_TRUE(addonAvailable("openresty", "brotli"));
  EXPECT_TRUE(addonAvailable("nginx", "brotli"));
  EXPECT_TRUE(addonAvailable("openresty", "vts"));
  EXPECT_TRUE(addonAvailable("openresty", "cache-purge"));
  EXPECT_FALSE(addonAvailable("openresty", "echo"));
  EXPECT_FALSE(addonAvailable("openresty", "bogus"));
  auto orAddons = sanitizeAddons("openresty", {"brotli", "vts", "echo", "brotli"});
  EXPECT_EQ(orAddons.size(), 2u);
  EXPECT_EQ(orAddons[0], "brotli");
  EXPECT_EQ(orAddons[1], "vts");
  EXPECT_TRUE(sanitizeAddons("openresty", {"bogus"}).empty());
  // Custom modules accept an absolute source directory or an archive URL.
  EXPECT_TRUE(validCustomModule("/root/nginx-http-concat"));
  EXPECT_FALSE(validCustomModule("relative/path"));
  EXPECT_FALSE(validCustomModule("/root/../etc"));
  EXPECT_FALSE(validCustomModule("/root/my module"));
  EXPECT_FALSE(validCustomModule("ftp://example.com/mod.tar.gz"));
  EXPECT_FALSE(validCustomModule("https://example.com/mod.tar"));
  EXPECT_TRUE(validCustomModule("https://example.com/mods/foo-1.0.tar.gz"));
  EXPECT_TRUE(validCustomModule("https://example.com/mods/foo.zip"));
  std::vector<std::string> custom;
  std::string customErr;
  EXPECT_TRUE(normalizeCustomModules({"--add-module=/opt/mod-a", " /opt/mod-a ", "https://example.com/foo.tgz"},
                                     custom, customErr));
  EXPECT_EQ(custom.size(), 2u);
  EXPECT_EQ(custom[0], "/opt/mod-a");
  EXPECT_EQ(custom[1], "https://example.com/foo.tgz");
  EXPECT_FALSE(normalizeCustomModules({"/opt/bad path"}, custom, customErr));
  EXPECT_FALSE(customErr.empty());
}

TEST(PanelWebServer, LayoutAndParsing) {
  using namespace panel::webserver;
  EXPECT_TRUE(validId("openresty"));
  EXPECT_FALSE(validId("apache"));
  EXPECT_EQ(binOf("openresty"), "/www/server/openresty/nginx/sbin/nginx");
  EXPECT_EQ(binOf("nginx"), "/www/server/nginx/sbin/nginx");
  EXPECT_EQ(confFileOf("nginx"), "/www/server/nginx/conf/nginx.conf");
  EXPECT_EQ(unitOf("openresty"), "openresty");
  EXPECT_EQ(versionDirOf("nginx", "1.26.3"), "/www/server/nginx/.wushang/versions/1.26.3");
  EXPECT_EQ(stagingPrefixOf("nginx", "1.26.3"), "/www/server/nginx.staging-1.26.3");
  auto paths = versionedPaths("openresty");
  EXPECT_NE(std::find(paths.begin(), paths.end(), "nginx/sbin"), paths.end());

  EXPECT_EQ(parseVersionBanner("nginx version: openresty/1.27.1.2"), "1.27.1.2");
  EXPECT_EQ(parseVersionBanner("nginx version: nginx/1.26.3"), "1.26.3");
  std::string v =
      "nginx version: nginx/1.26.3\nbuilt by gcc\nconfigure arguments: --prefix=/www/server/nginx "
      "--with-http_ssl_module --with-stream --with-compat\n";
  auto args = parseConfigureArgs(v);
  EXPECT_EQ(args.size(), 4u);
  // Quoted values must stay in a single token.
  auto quoted = parseConfigureArgs(
      "configure arguments: --prefix=/www/server/nginx --with-cc-opt='-O2 -g' --with-http_ssl_module\n");
  EXPECT_EQ(quoted.size(), 3u);
  EXPECT_EQ(quoted[1], "--with-cc-opt=-O2 -g");
  auto mods = modulesFromArgs(args);
  EXPECT_NE(std::find(mods.begin(), mods.end(), "http_ssl"), mods.end());
  EXPECT_NE(std::find(mods.begin(), mods.end(), "stream"), mods.end());
  EXPECT_EQ(std::find(mods.begin(), mods.end(), "dav"), mods.end());
  // Addons are recognised from --add-module paths.
  auto addonArgs = parseConfigureArgs(
      "configure arguments: --prefix=/www/server/openresty --with-http_ssl_module "
      "--add-module=/www/server/src/ngx_brotli-1.0.0rc --add-module=/www/server/src/echo-nginx-module-0.63\n");
  auto addonMods = modulesFromArgs(addonArgs);
  EXPECT_NE(std::find(addonMods.begin(), addonMods.end(), "http_ssl"), addonMods.end());
  EXPECT_NE(std::find(addonMods.begin(), addonMods.end(), "brotli"), addonMods.end());
  EXPECT_NE(std::find(addonMods.begin(), addonMods.end(), "echo"), addonMods.end());

  int64_t ts = 0;
  std::string note;
  EXPECT_TRUE(parseHistoryName("1700000000__save.conf", ts, note));
  EXPECT_EQ(ts, 1700000000);
  EXPECT_EQ(note, "save");
  EXPECT_FALSE(parseHistoryName("nope.conf", ts, note));
}

TEST(PanelWebServer, OpenRestyWafDefaults) {
  using namespace panel::webserver;
  const auto modules = sanitizeModules({}, "openresty");
  EXPECT_EQ(modules, fixedModules("openresty"));
  auto script = buildStagingScript("openresty", "1.31.1.1", modules, {}, "/tmp/stage");
  for (auto flag : {"--with-http_ssl_module", "--with-http_v2_module", "--with-http_v3_module",
                    "--with-stream_ssl_preread_module", "--with-http_realip_module", "--with-http_auth_request_module",
                    "--with-http_image_filter_module", "libgd-dev", "lua_shared_dict wushang_waf",
                    "access_by_lua_block", "log_by_lua_block", "auth_request /auth_check;",
                    "listen 443 ssl default_server;", "ssl_reject_handshake on;", "-c waf-test.conf"})
    EXPECT_NE(script.find(flag), std::string::npos) << flag;
  EXPECT_NE(script.find("/tmp/stage/www/server/openresty/nginx/conf/wushang/http/0.sni_reject.conf"),
            std::string::npos);
  EXPECT_EQ(script.find("cat > /www/server/openresty/"), std::string::npos);
  auto legacy = buildStagingScript("openresty", "1.17.8.2", modules, {}, "/tmp/stage");
  EXPECT_EQ(legacy.find("ssl_reject_handshake"), std::string::npos);
  EXPECT_EQ(legacy.find("--with-http_v3_module"), std::string::npos);
  auto minimal = buildStagingScript("openresty", "1.31.1.1", {"realip"}, {}, "/tmp/stage");
  EXPECT_EQ(minimal.find("ssl_reject_handshake"), std::string::npos);
  EXPECT_EQ(minimal.find("libgd-dev"), std::string::npos);
  EXPECT_EQ(minimal.find("auth_request /auth_check;"), std::string::npos);
  auto plain = buildStagingScript("nginx", "1.31.1", sanitizeModules({}, "nginx"), {}, "/tmp/stage");
  EXPECT_EQ(plain.find("ssl_reject_handshake"), std::string::npos);
  EXPECT_EQ(plain.find("--with-http_v3_module"), std::string::npos);
  EXPECT_EQ(plain.find("lua_shared_dict"), std::string::npos);
}

TEST(PanelWebServer, InstallScriptTargetsStaging) {
  using namespace panel::webserver;
  auto script = buildStagingScript("nginx", "1.26.3", fixedModules(), fixedAddons("nginx"),
                                   "/www/server/nginx.staging-1.26.3");
  // The binary keeps the stable prefix and is installed through DESTDIR so the
  // compiled-in paths stay valid after the staging tree is removed.
  EXPECT_NE(script.find("--prefix=/www/server/nginx "), std::string::npos);
  EXPECT_NE(script.find("make install DESTDIR=/www/server/nginx.staging-1.26.3"), std::string::npos);
  EXPECT_NE(script.find("--with-http_ssl_module"), std::string::npos);
  EXPECT_NE(script.find("nginx-1.26.3.tar.gz"), std::string::npos);
  // The active tree is never written by the build itself.
  EXPECT_EQ(script.find("make install\n"), std::string::npos);
  EXPECT_EQ(stagingRootOf("nginx", "1.26.3"), "/www/server/nginx.staging-1.26.3/www/server/nginx");

  auto openresty = buildStagingScript("openresty", "1.27.1.2", fixedModules(), {},
                                      "/www/server/openresty.staging-1.27.1.2");
  EXPECT_NE(openresty.find("-Wl,-rpath,/www/server/openresty/luajit/lib"), std::string::npos);
  // OpenResty must never compile the bundled addons again.
  EXPECT_EQ(openresty.find("--add-module"), std::string::npos);

  // Common addons compile into OpenResty (brotli needs Google's brotli sources);
  // addons bundled by OpenResty are ignored even when requested.
  auto orAddons = buildStagingScript("openresty", "1.27.1.2", fixedModules(), {"brotli", "echo"},
                                     "/www/server/openresty.staging-1.27.1.2");
  EXPECT_NE(orAddons.find("--add-module=/www/server/src/ngx_brotli-1.0.0rc"), std::string::npos);
  EXPECT_NE(orAddons.find("brotli-1.1.0.tar.gz"), std::string::npos);
  EXPECT_EQ(orAddons.find("echo-nginx-module"), std::string::npos);

  // Custom modules: a local source directory and an archive URL both become --add-module.
  auto custom = buildStagingScript("nginx", "1.26.3", fixedModules(), {}, "/www/server/nginx.staging-1.26.3",
                                   {"/opt/nginx-foo", "https://example.com/mods/foo-1.0.tar.gz"});
  EXPECT_NE(custom.find("--add-module=/opt/nginx-foo"), std::string::npos);
  EXPECT_NE(custom.find("--add-module=/www/server/src/cm-foo-1.0-"), std::string::npos);
  EXPECT_NE(custom.find("https://example.com/mods/foo-1.0.tar.gz"), std::string::npos);
  EXPECT_NE(custom.find(" extract '/www/server/src/cm-foo-1.0-"), std::string::npos);

  auto unit = serviceUnitContent("openresty");
  EXPECT_NE(unit.find("ExecStart=/www/server/openresty/nginx/sbin/nginx"), std::string::npos);
}

TEST(PanelWebServer, FlavorPidAndRuntimeVersionParsing) {
  using namespace panel::webserver;
  EXPECT_EQ(detectFlavorFromBanner("nginx version: openresty/1.31.1.1"), "openresty");
  EXPECT_EQ(detectFlavorFromBanner("nginx version: openresty/1.27.1.2\nbuilt by gcc"), "openresty");
  EXPECT_EQ(detectFlavorFromBanner("nginx version: nginx/1.26.3"), "nginx");
  EXPECT_EQ(detectFlavorFromBanner("nginx version: nginx/1.24.0 (Ubuntu)"), "nginx");
  EXPECT_EQ(detectFlavorFromBanner("nginx version: openresty/1.31.1.1\nconfigure arguments: --prefix=/www/server/nginx"),
            "openresty");
  EXPECT_EQ(detectFlavorFromBanner(""), "");
  EXPECT_EQ(detectFlavorFromBanner("unknown server/1.0"), "");

  EXPECT_EQ(parsePidDirective("user www;\npid /www/server/nginx/logs/nginx.pid;\n"),
            "/www/server/nginx/logs/nginx.pid");
  EXPECT_EQ(parsePidDirective("#pid /run/wrong.pid;\n  pid\t/run/nginx.pid; # active\n"), "/run/nginx.pid");
  EXPECT_EQ(parsePidDirective("#pid /run/only-comment.pid;\nworker_processes auto;\n"), "");
  EXPECT_EQ(parsePidDirective("pid relative.pid;\n"), "");

  EXPECT_EQ(parseDockerVersion("Docker version 29.1.3, build 29.1.3-0ubuntu4.1\n"), "29.1.3");
  EXPECT_EQ(parseDockerVersion("Docker version 27.5.1\n"), "27.5.1");
  EXPECT_EQ(parseRedisVersion("Redis server v=7.0.15 sha=00000000:0 malloc=jemalloc-5.2.1 bits=64 build=1234\n"),
            "7.0.15");
}

TEST(PanelSoftware, NodeVersionScanningIgnoresVhostAndInvalidEntries) {
  namespace fs = std::filesystem;
  std::string root = "/tmp/wushang-test-nodejs-" + std::to_string(::getpid());
  std::error_code ec;
  fs::remove_all(root, ec);
  ASSERT_TRUE(util::mkdirp(root + "/vhost"));
  ASSERT_TRUE(util::mkdirp(root + "/v20.18.0"));
  ASSERT_TRUE(util::mkdirp(root + "/v22.12.0/bin"));
  ASSERT_TRUE(util::mkdirp(root + "/v18.20.4/bin"));
  ASSERT_TRUE(util::mkdirp(root + "/vbad/bin"));
  ASSERT_TRUE(util::writeFileAtomic(root + "/v22.12.0/bin/node", "#!/bin/sh\necho v22.12.0\n", 0755));
  ASSERT_TRUE(util::writeFileAtomic(root + "/v18.20.4/bin/node", "#!/bin/sh\necho v18.20.4\n", 0755));
  ASSERT_TRUE(util::writeFileAtomic(root + "/vbad/bin/node", "#!/bin/sh\necho bad\n", 0755));
  ASSERT_TRUE(util::writeFileAtomic(root + "/v22.0.0", "not a dir", 0644));

  auto found = scanManagedNodeVersions(root);
  ASSERT_EQ(found.size(), 2u);
  EXPECT_EQ(found[0].version, "22.12.0");
  EXPECT_EQ(found[1].version, "18.20.4");

  std::string link = root + "/node-link";
  fs::create_symlink(root + "/v22.12.0/bin/node", link, ec);
  ASSERT_FALSE(ec);
  EXPECT_EQ(currentManagedNodeVersion(link, root), "22.12.0");

  fs::remove_all(root, ec);

  EXPECT_EQ(parseNodeVersion("v22.12.0\n"), "v22.12.0");
  EXPECT_EQ(parseNodeVersion("20.18.1"), "v20.18.1");
  EXPECT_EQ(parseNodeVersion("V18.20.4\nextra"), "v18.20.4");
  EXPECT_EQ(parseNodeVersion("not-a-version"), "");
  EXPECT_EQ(parseNodeVersion(""), "");
}

TEST(PanelSites, BaotaInventoryUsesBindingsAndNeverImportsSites) {
  ensureDb();
  auto root = tempKeyPath();
  auto path = root + "/data/default.db";
  auto dir = root + "/vhost/nginx/";
  std::filesystem::create_directories(root + "/data");
  std::filesystem::create_directories(dir);
  EXPECT_TRUE(sites::baotaSites({}, root).empty());
  EXPECT_FALSE(std::filesystem::exists(path));
  Db bt;
  std::string err;
  ASSERT_TRUE(bt.open(path, err)) << err;
  bt.exec("CREATE TABLE sites(id INTEGER PRIMARY KEY,name TEXT,path TEXT,status TEXT,project_type TEXT);"
          "CREATE TABLE domain(pid INTEGER,name TEXT,port INTEGER);"
          "INSERT INTO sites VALUES(1,'Managed.test','/one','1','PHP'),(2,'off.test','/two','0','PHP'),"
          "(3,'api.test','/three','1','proxy'),(4,'../outside','/bad','1','PHP');"
          "INSERT INTO domain VALUES(2,'off.test',80),(3,'other.test',8080),(3,'api.test',80),"
          "(3,'API.test',80),(3,'bad/host',80);");
  bt.close();
  ASSERT_TRUE(util::writeFileAtomic(dir + "api.test.conf",
                                    "  ssl_certificate /cert.pem;\n"
                                    "  proxy_pass https://user:secret@127.0.0.1:9000/private?key=abc;\n", 0600));
  ASSERT_TRUE(util::writeFileAtomic(dir + "off.test.conf",
                                    "# ssl_certificate /old.pem;\n# proxy_pass http://old;\ninclude enable-php-00.conf;\n", 0600));
  ASSERT_TRUE(util::writeFileAtomic(dir + "0.default.conf", "server_name _;\n", 0600));
  auto before = db().query("SELECT id FROM sites").size();
  auto rows = sites::baotaSites({"managed.test"}, root);
  ASSERT_EQ(rows.size(), 2u);
  auto api = sites::baotaSiteJson(rows[0], root);
  EXPECT_EQ(api.at("id").asInt(), -3);
  EXPECT_EQ(api.at("source").str(), "baota");
  EXPECT_EQ(api.at("type").str(), "proxy");
  EXPECT_EQ(api.at("proxy_target").str(), "https://127.0.0.1:9000");
  EXPECT_TRUE(api.at("enabled").asBool());
  EXPECT_TRUE(api.at("ssl").asBool());
  ASSERT_EQ(api.at("domains").size(), 2u);
  EXPECT_EQ(api.at("domains").arr()[0].str(), "api.test");
  EXPECT_EQ(api.at("domains").arr()[1].str(), "other.test:8080");
  auto off = sites::baotaSiteJson(rows[1], root);
  EXPECT_EQ(off.at("type").str(), "static");
  EXPECT_EQ(off.at("root").str(), "/two");
  EXPECT_FALSE(off.at("enabled").asBool());
  EXPECT_FALSE(off.at("ssl").asBool());
  EXPECT_THROW(sites::loadSite("-3"), ApiError);
  EXPECT_EQ(db().query("SELECT id FROM sites").size(), before);
  std::filesystem::remove(dir + "api.test.conf");
  EXPECT_FALSE(sites::baotaSiteJson(rows[0], root).at("config_exists").asBool());
  std::filesystem::remove_all(root);
}

// ------------------------- P7b: site model (src/panel/sites) -------------------------

TEST(PanelSites, BaotaTakeoverRollsBackAndMovesOnlyConfirmedSite) {
  ensureDb();
  namespace fs = std::filesystem;
  auto root = tempKeyPath();
  struct Cleanup {
    std::string path, before;
    ~Cleanup() {
      setPanelRoot(before);
      std::error_code ec;
      fs::remove_all(path, ec);
    }
  } cleanup{root, panelRoot()};
  setPanelRoot(root);
  auto bt = root + "/panel";
  auto nginx = bt + "/vhost/nginx";
  std::string name = "takeover.test";
  auto source = nginx + "/" + name + ".conf";
  auto ext = nginx + "/extension/" + name;
  for (auto &dir : {bt + "/data", ext, certsDir(), backupDir()}) fs::create_directories(dir);
  Db other;
  std::string err;
  ASSERT_TRUE(other.open(bt + "/data/default.db", err));
  other.exec("CREATE TABLE sites(id INTEGER PRIMARY KEY,name TEXT,path TEXT,status TEXT,project_type TEXT);"
             "CREATE TABLE domain(pid INTEGER,name TEXT,port INTEGER);"
             "INSERT INTO sites VALUES(11,'takeover.test','/www/example','1','proxy'),"
             "(12,'keep.test','/www/keep','1','PHP');"
             "INSERT INTO domain VALUES(11,'takeover.test',80),(12,'keep.test',80);");
  other.close();
  sites::WebServer ws;
  ws.installed = true;
  ws.sitesDir = root + "/wushang/sites";
  ws.confPath = root + "/nginx.conf";
  ws.pidFile = root + "/nginx.pid";
  ws.bin = root + "/unit";
  auto main = "http {\ninclude " + nginx + "/*.conf;\n}\n";
  auto conf = "server {\n server_name takeover.test;\n include " + ext + "/*.conf;\n}\n";
  ASSERT_TRUE(util::writeFileAtomic(source, conf, 0600));
  ASSERT_TRUE(util::writeFileAtomic(ext + "/proxy.conf", "proxy_pass http://127.0.0.1:3000;\n", 0600));
  ASSERT_TRUE(util::writeFileAtomic(ws.confPath, main, 0644));
  ASSERT_TRUE(util::writeFileAtomic(ws.pidFile, std::to_string(getpid()), 0600));
  ASSERT_TRUE(util::writeFileAtomic(ws.bin, "#!/bin/sh\nexit 1\n", 0700));
  EXPECT_THROW(sites::takeOverBaota(-11, "keep.test", ws, "tester", bt), ApiError);
  EXPECT_THROW(sites::takeOverBaota(-11, name, ws, "tester", bt), ApiError);
  EXPECT_EQ(util::readSmall(source), conf);
  EXPECT_EQ(util::readSmall(ws.confPath), main);
  EXPECT_FALSE(fs::exists(sites::siteFile(ws, name)));
  EXPECT_TRUE(db().query("SELECT id FROM sites WHERE name=?", {name}).empty());
  EXPECT_EQ(sites::baotaSites({}, bt).size(), 2u);
  ASSERT_TRUE(util::writeFileAtomic(ws.bin, "#!/bin/sh\nexit 0\n", 0700));
  auto result = sites::takeOverBaota(-11, name, ws, "tester", bt);
  auto id = result.at("id").asInt();
  ASSERT_GT(id, 0);
  auto managed = sites::loadSite(std::to_string(id));
  EXPECT_EQ(managed.customConfig, 1);
  EXPECT_EQ(managed.proxyTarget, "http://127.0.0.1:3000");
  EXPECT_EQ(util::readSmall(sites::siteFile(ws, name)), managed.customConf);
  EXPECT_FALSE(fs::exists(source));
  EXPECT_THROW(sites::takeOverBaota(-11, name, ws, "tester", bt), ApiError);
  sites::deleteSite(id);
  ASSERT_TRUE(other.open(bt + "/data/default.db", err));
  EXPECT_EQ(other.query("SELECT * FROM domain").size(), 1u);
  EXPECT_EQ(other.query("SELECT * FROM sites").size(), 1u);
  other.exec(util::readSmall(result.at("backup").str() + "/restore.sql"));
  EXPECT_EQ(other.query("SELECT * FROM domain").size(), 2u);
  EXPECT_EQ(other.query("SELECT * FROM sites").size(), 2u);
  other.close();
}

TEST(PanelSites, DomainNormalizationAndParsing) {
  using namespace panel::sites;
  EXPECT_EQ(normalizeDomain(" Example.COM "), "example.com");
  EXPECT_EQ(normalizeDomain("Example.com:80"), "example.com");
  EXPECT_EQ(normalizeDomain("example.com:8080"), "example.com:8080");
  EXPECT_EQ(normalizeDomain("*.Example.com"), "*.example.com");
  EXPECT_THROW(normalizeDomain("http://a.com"), ApiError);
  EXPECT_THROW(normalizeDomain("a b.com"), ApiError);
  EXPECT_THROW(normalizeDomain("a.com:99999"), ApiError);
  EXPECT_THROW(normalizeDomain("a..b.com"), ApiError);
  EXPECT_THROW(normalizeDomain("a*.com"), ApiError);

  Json body = Json::object();
  body["domains"] = "A.com\nb.com:8080, a.com";
  auto list = parseDomains(body);
  ASSERT_EQ(list.size(), 2u);
  EXPECT_EQ(list.arr()[0].str(), "a.com");
  EXPECT_EQ(list.arr()[1].str(), "b.com:8080");
  EXPECT_THROW(parseDomains(Json::object()), ApiError);
  std::string host, port;
  splitDomain("b.com:8080", host, port);
  EXPECT_EQ(host, "b.com");
  EXPECT_EQ(port, "8080");
}

TEST(PanelSites, DomainRoutesPersistChangesAndRejectConflictsWhileDisabled) {
  using namespace panel::sites;
  ensureDb();
  registerSiteRoutes();
  Site site;
  site.name = "binding-unit";
  site.type = "proxy";
  site.proxyTarget = "http://127.0.0.1:8080";
  site.enabled = 0;
  site.customConfig = 1;
  site.customConf = "server { listen 80; server_name unit.test; location / { proxy_pass http://127.0.0.1:8080; } }";
  site.domains = Json::array({"unit.test"});
  site.settings = defaultSettings();
  auto id = std::to_string(insertSite(site));
  Site other;
  other.name = "other-unit";
  other.enabled = 0;
  other.domains = Json::array({"taken.test:80"});
  insertSite(other);
  auto dispatch = [&](const std::string &suffix, const std::string &body) {
    Request req;
    req.method = "POST";
    req.path = "/api/sites/" + id + "/domains" + suffix;
    req.body = body;
    req.user = "test-admin";
    Response resp;
    bool matched = false;
    EXPECT_TRUE(router().dispatch(req, resp, matched));
    EXPECT_TRUE(matched);
    EXPECT_EQ(resp.status, 200);
  };
  EXPECT_THROW(dispatch("", R"({"domains":["valid.test","taken.test"]})"), ApiError);
  EXPECT_THROW(dispatch("", R"({"domains":["UNIT.test:80"]})"), ApiError);
  EXPECT_THROW(dispatch("", R"({"domain":"valid.test","port":-1})"), ApiError);
  EXPECT_THROW(dispatch("/delete", R"({"domain":"unit.test"})"), ApiError);
  EXPECT_EQ(loadSite(id).domains.size(), 1u);
  dispatch("", R"({"domains":["A.test","*.B.test:8081"]})");
  EXPECT_EQ(loadSite(id).domains.dump(), R"(["unit.test","a.test","*.b.test:8081"])");
  EXPECT_THROW(dispatch("/update", R"({"old_domain":"unit.test","new_domain":"a.test"})"), ApiError);
  EXPECT_THROW(dispatch("/delete", R"({"domain":"missing.test"})"), ApiError);
  dispatch("/update", R"({"old_domain":"unit.test","new_domain":"new.test"})");
  dispatch("/delete", R"({"domain":"new.test"})");
  auto saved = loadSite(id);
  EXPECT_EQ(saved.domains.dump(), R"(["a.test","*.b.test:8081"])");
  EXPECT_EQ(saved.enabled, 0);
  EXPECT_EQ(saved.name, site.name);
  EXPECT_NE(saved.customConf.find("server_name a.test *.b.test;"), std::string::npos);
  EXPECT_NE(saved.customConf.find("listen 8081;"), std::string::npos);
  EXPECT_NE(saved.customConf.find("proxy_pass http://127.0.0.1:8080;"), std::string::npos);
  EXPECT_EQ(db().query("SELECT domains FROM sites WHERE id=?", {id}).front().get("domains"), saved.domains.dump());
  EXPECT_EQ(db().query("SELECT host FROM site_domains WHERE site_id=? AND is_primary=1", {id}).front().get("host"),
            "a.test");
  deleteSite(site.id);
  deleteSite(other.id);
}

TEST(PanelSites, SettingsDefaultsValidationAndMerge) {
  using namespace panel::sites;
  auto def = defaultSettings();
  EXPECT_EQ(def.at("index_files").size(), 2u);
  EXPECT_FALSE(def.at("gzip").at("enabled").asBool());
  EXPECT_EQ(def.at("gzip").at("level").asInt(), 5);
  EXPECT_TRUE(def.at("http2").asBool());
  EXPECT_EQ(def.at("expire_action").str(), "stop");

  // Partial patches keep the defaults of untouched nested keys.
  auto merged = mergeSettings(def, Json::parse(R"({
    "gzip": {"enabled": true, "level": 7},
    "index_files": ["home.html", "index.html"],
    "http2": false,
    "static_cache": {"enabled": true, "expires": "12h"},
    "redirects": [{"from": "/old", "to": "/new", "code": 302}],
    "response_headers": [{"k": "X-Frame-Options", "v": "SAMEORIGIN"}],
    "rate_limit": {"enabled": true, "rate": 30},
    "bandwidth_limit": {"enabled": true, "speed": "2m"},
    "hotlink": {"enabled": true, "allow": ["example.com"]},
    "ip_rules": {"deny": ["1.2.3.4", "10.0.0.0/8"]},
    "expire_action": "none"
  })"));
  EXPECT_TRUE(merged.at("gzip").at("enabled").asBool());
  EXPECT_EQ(merged.at("gzip").at("level").asInt(), 7);
  EXPECT_EQ(merged.at("gzip").at("min_length").asInt(), 1024);
  EXPECT_FALSE(merged.at("http2").asBool());
  EXPECT_EQ(merged.at("static_cache").at("expires").str(), "12h");
  EXPECT_EQ(merged.at("redirects").arr()[0].at("code").asInt(), 302);
  EXPECT_EQ(merged.at("rate_limit").at("burst").asInt(), 20);
  EXPECT_EQ(merged.at("hotlink").at("allow").arr()[0].str(), "example.com");
  EXPECT_EQ(merged.at("ip_rules").at("deny").size(), 2u);
  EXPECT_EQ(merged.at("expire_action").str(), "none");

  // Invalid values are rejected with 400 (ApiError default status).
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"bogus":1})")), ApiError);
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"gzip":{"level":99}})")), ApiError);
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"index_files":["a b.html"]})")), ApiError);
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"run_dir":"../etc"})")), ApiError);
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"static_cache":{"expires":"forever"}})")), ApiError);
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"redirects":[{"from":"x","to":"/y"}]})")), ApiError);
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"response_headers":[{"k":"X-A","v":"bad;value"}]})")), ApiError);
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"bandwidth_limit":{"speed":"fast"}})")), ApiError);
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"error_pages":[{"code":200,"path":"/x"}]})")), ApiError);
  // Stored documents are normalised leniently so unknown legacy keys are ignored.
  auto lenient = normalizeSettings(Json::parse(R"({"future_key":true,"gzip":{"enabled":true}})"), false);
  EXPECT_FALSE(lenient.contains("future_key"));
  EXPECT_TRUE(lenient.at("gzip").at("enabled").asBool());

  // Nested patches merge into the stored object instead of replacing it, so
  // changing one key never resets its siblings to the defaults.
  auto enabled = mergeSettings(def, Json::parse(R"({"gzip":{"enabled":true,"level":7},"ip_rules":{"deny":["1.2.3.4"]}})"));
  auto patched = mergeSettings(enabled, Json::parse(R"({"gzip":{"level":8},"ip_rules":{"allow":["10.0.0.0/8"]}})"));
  EXPECT_TRUE(patched.at("gzip").at("enabled").asBool());
  EXPECT_EQ(patched.at("gzip").at("level").asInt(), 8);
  EXPECT_EQ(patched.at("ip_rules").at("deny").size(), 1u);
  EXPECT_EQ(patched.at("ip_rules").at("allow").size(), 1u);
}

TEST(PanelSites, ProxyRulesAndLegacyRewrite) {
  using namespace panel::sites;
  auto rules = parseProxyRules(Json::parse(R"([
    {"path": "/api", "target": "/api"},
    {"path": "/ws", "target": "/ws", "opts": {"websocket": true, "timeout": 120}},
    {"path": "/static", "match_type": "exact", "target": "http://127.0.0.1:8080/assets"},
    {"path": "^/img/.*", "match_type": "regex", "target": "/img", "enabled": false}
  ])"));
  ASSERT_EQ(rules.size(), 4u);
  EXPECT_EQ(rules[0].matchType, "prefix");
  EXPECT_EQ(rules[1].opts.at("websocket").asBool(), true);
  EXPECT_EQ(rules[1].opts.at("timeout").asInt(), 120);
  EXPECT_EQ(rules[2].matchType, "exact");
  EXPECT_EQ(rules[2].target, "http://127.0.0.1:8080/assets");
  EXPECT_FALSE(rules[3].enabled);

  // Only enabled prefix rules with a relative target and no options fit {from,to}.
  auto legacy = legacyRewriteFromRules(rules);
  ASSERT_EQ(legacy.size(), 1u);
  EXPECT_EQ(legacy.arr()[0].at("from").str(), "/api");
  EXPECT_EQ(legacy.arr()[0].at("to").str(), "/api");

  auto fromLegacy = legacyRewriteToRules(Json::parse(R"([{"from": "/old", "to": "/new"}])"));
  ASSERT_EQ(fromLegacy.size(), 1u);
  EXPECT_EQ(fromLegacy[0].path, "/old");
  EXPECT_EQ(fromLegacy[0].target, "/new");
  EXPECT_EQ(legacyRewriteFromRules(fromLegacy).size(), 1u);

  EXPECT_THROW(parseProxyRules(Json::parse(R"([{"path": "api", "target": "/x"}])")), ApiError);
  EXPECT_THROW(parseProxyRules(Json::parse(R"([{"path": "/api", "target": "/x;rm"}])")), ApiError);
  EXPECT_THROW(parseProxyRules(Json::parse(R"([{"path": "/api", "target": "ftp://x/y"}])")), ApiError);
  EXPECT_THROW(parseProxyRules(Json::parse(R"([{"path": "/api", "match_type": "glob", "target": "/x"}])")), ApiError);
  EXPECT_THROW(parseProxyRules(Json::parse(R"([{"path": "/api", "target": "/x", "opts": {"bogus": 1}}])")), ApiError);
  EXPECT_THROW(parseProxyRules(Json::parse(R"({"path": "/api"})")), ApiError);
}

TEST(PanelSites, MigrationBackfillsLegacyRows) {
  ensureDb();
  using namespace panel::sites;
  EXPECT_GE(schemaVersion(), 12);
  int64_t sid = db().insert(
      "INSERT INTO sites(name,type,domains,root,proxy_target,proxy_opts,rewrite,ssl,ssl_mode,force_https,"
      "rewrite_rules,waf,remark,enabled,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      {"legacy-backfill-" + std::to_string(util::nowMs()), "proxy",
       R"(["Old.Example.com","old.example.com:8080"])", "/www/wwwroot/legacy", "http://127.0.0.1:3000", "{}",
       R"([{"from":"/api","to":"/api"},{"from":"/static","to":"/static"}])", "0", "", "0", "", "0", "", "1",
       "1700000000"});
  std::string sidStr = std::to_string(sid);
  db().insert("DELETE FROM site_domains WHERE site_id=?", {sidStr});
  db().insert("DELETE FROM proxy_rules WHERE site_id=?", {sidStr});
  db().insert("DELETE FROM site_versions WHERE site_id=?", {sidStr});
  EXPECT_GE(backfillSiteModel(), 1);

  auto domains = db().query("SELECT * FROM site_domains WHERE site_id=? ORDER BY id", {sidStr});
  ASSERT_EQ(domains.size(), 2u);
  EXPECT_EQ(domains[0].get("host"), "old.example.com");
  EXPECT_EQ(domains[0].getInt("port"), 0);
  EXPECT_EQ(domains[0].getInt("is_primary"), 1);
  EXPECT_EQ(domains[1].get("host"), "old.example.com");
  EXPECT_EQ(domains[1].getInt("port"), 8080);
  EXPECT_EQ(domains[1].getInt("is_primary"), 0);

  auto rules = loadProxyRules(sid);
  ASSERT_EQ(rules.size(), 2u);
  EXPECT_EQ(rules[0].path, "/api");
  EXPECT_EQ(rules[0].target, "/api");
  EXPECT_EQ(rules[1].path, "/static");
  EXPECT_EQ(rules[1].sort, 1);

  auto s = loadSite(sidStr);
  EXPECT_EQ(s.type, "proxy");
  EXPECT_EQ(s.settings.at("index_files").size(), 2u);
  EXPECT_EQ(s.domains.size(), 2u);
  auto versions = listSiteVersions(sid);
  ASSERT_GE(versions.size(), 1u);
  EXPECT_EQ(versions.arr()[0].at("action").str(), "migrate");

  // Idempotent: a second run does not duplicate rows.
  backfillSiteModel();
  EXPECT_EQ(db().query("SELECT id FROM site_domains WHERE site_id=?", {sidStr}).size(), 2u);
  EXPECT_EQ(db().query("SELECT id FROM proxy_rules WHERE site_id=?", {sidStr}).size(), 2u);
  EXPECT_EQ(db().query("SELECT id FROM site_versions WHERE site_id=?", {sidStr}).size(), 1u);

  deleteSite(sid);
  EXPECT_TRUE(db().query("SELECT id FROM sites WHERE id=?", {sidStr}).empty());
  EXPECT_TRUE(db().query("SELECT id FROM site_domains WHERE site_id=?", {sidStr}).empty());
  EXPECT_TRUE(db().query("SELECT id FROM proxy_rules WHERE site_id=?", {sidStr}).empty());
  EXPECT_TRUE(db().query("SELECT id FROM site_versions WHERE site_id=?", {sidStr}).empty());
}

TEST(PanelSites, SiteLifecycleKeepsChildTablesInSync) {
  ensureDb();
  using namespace panel::sites;
  std::string suffix = std::to_string(util::nowMs());
  Site s;
  s.name = "unit-site-" + suffix;
  s.type = "static";
  s.enabled = 1;
  s.created = util::nowSec();
  s.settings = defaultSettings();
  fillFromBody(s, Json::parse(R"({"domains":["unit.example.com","unit.example.com:8443"],
    "root":"/www/wwwroot/unit-site","proxy_target":"http://127.0.0.1:3000"})"));
  ASSERT_GT(insertSite(s), 0);
  std::string sid = std::to_string(s.id);

  auto loaded = loadSite(sid);
  EXPECT_EQ(loaded.domains.size(), 2u);
  EXPECT_EQ(db().query("SELECT id FROM site_domains WHERE site_id=?", {sid}).size(), 2u);
  auto j = siteJson(loaded);
  EXPECT_TRUE(j.at("settings").at("gzip").isObject());
  EXPECT_FALSE(j.at("default_site").asBool());
  EXPECT_EQ(j.at("expires_at").asInt(), 0);
  EXPECT_EQ(j.at("domain_details").size(), 2u);

  // Settings + proxy rules + default + expiry through one update.
  fillFromBody(loaded, Json::parse(R"({"type":"proxy","settings":{"gzip":{"enabled":true}},
    "default_site":true,"expires_at":"1700000000",
    "proxy_rules":[{"path":"/api","target":"/api"},
                   {"path":"/ws","target":"/ws","opts":{"websocket":true}}]})"));
  updateSite(loaded);
  auto again = loadSite(sid);
  EXPECT_TRUE(again.settings.at("gzip").at("enabled").asBool());
  ASSERT_EQ(again.proxyRules.size(), 2u);
  EXPECT_EQ(again.rewrite.size(), 1u); // legacy mirror holds only the plain rule
  EXPECT_EQ(loadProxyRules(s.id).size(), 2u);
  EXPECT_EQ(again.defaultSite, 1);
  EXPECT_EQ(again.expiresAt, 1700000000LL);
  EXPECT_TRUE(siteJson(again).at("expired").asBool());

  // Only one default site at a time.
  Site other;
  other.name = "unit-other-" + suffix;
  other.type = "static";
  other.enabled = 1;
  other.created = util::nowSec();
  other.settings = defaultSettings();
  fillFromBody(other, Json::parse(R"({"domains":["other.example.com"],"root":"/www/wwwroot/unit-other","default_site":true})"));
  insertSite(other);
  EXPECT_EQ(loadSite(sid).defaultSite, 0);
  EXPECT_EQ(loadSite(std::to_string(other.id)).defaultSite, 1);

  // Snapshots: written, listed and readable.
  recordSiteVersion(again, "server { listen 80; }", "settings", "tester");
  auto versions = listSiteVersions(s.id);
  ASSERT_GE(versions.size(), 1u);
  int64_t vid = versions.arr()[0].at("id").asInt();
  std::string snapshot;
  Json meta;
  ASSERT_TRUE(readSiteVersion(s.id, vid, snapshot, &meta));
  EXPECT_EQ(meta.at("action").str(), "settings");
  Json snap = Json::parse(snapshot);
  EXPECT_EQ(snap.at("type").str(), "proxy");
  EXPECT_EQ(snap.at("proxy_rules").size(), 2u);
  EXPECT_TRUE(snap.at("settings").at("gzip").at("enabled").asBool());
  EXPECT_FALSE(readSiteVersion(other.id, vid, snapshot));

  // Restoring a snapshot through fillFromBody brings the model back.
  Site restored = again;
  restored.enabled = 1;
  fillFromBody(restored, Json::parse(R"({"settings":{"gzip":{"enabled":false}},"proxy_rules":[],"default_site":false})"));
  updateSite(restored);
  EXPECT_TRUE(loadSite(sid).proxyRules.empty());
  fillFromBody(restored, snap);
  updateSite(restored);
  auto back = loadSite(sid);
  EXPECT_EQ(back.proxyRules.size(), 2u);
  EXPECT_TRUE(back.settings.at("gzip").at("enabled").asBool());

  deleteSite(other.id);
  deleteSite(s.id);
  EXPECT_TRUE(db().query("SELECT id FROM sites WHERE id=?", {sid}).empty());
  EXPECT_TRUE(db().query("SELECT id FROM proxy_rules WHERE site_id=?", {sid}).empty());
}

TEST(PanelSites, RenderKeepsLegacyOutputAndSupportsNewRules) {
  using namespace panel::sites;
  auto nginx = makeWebServer("nginx");
  Site s;
  s.name = "render-unit";
  s.type = "proxy";
  s.domains = Json::parse(R"(["a.example.com","www.a.example.com:8080"])");
  s.proxyTarget = "http://127.0.0.1:3000/";
  s.proxyOpts = Json::parse(R"({"websocket":true,"send_host":"$http_host","timeout":120,"buffering":false})");
  s.rewrite = Json::parse(R"([{"from":"/api","to":"/api"},{"from":"/static","to":"/static"}])");
  s.proxyRules = legacyRewriteToRules(s.rewrite);
  s.settings = defaultSettings();
  s.enabled = 1;
  auto conf = renderConf(s, nginx);
  EXPECT_NE(conf.find("server_name a.example.com www.a.example.com;"), std::string::npos);
  EXPECT_NE(conf.find("listen 8080;"), std::string::npos);
  EXPECT_NE(conf.find("location ^~ /api {"), std::string::npos);
  EXPECT_NE(conf.find("proxy_pass http://127.0.0.1:3000/api;"), std::string::npos);
  EXPECT_NE(conf.find("location ^~ /static {"), std::string::npos);
  EXPECT_NE(conf.find("proxy_buffering off;"), std::string::npos);
  EXPECT_NE(conf.find("proxy_read_timeout 120s;"), std::string::npos);
  EXPECT_NE(conf.find("proxy_set_header Upgrade $http_upgrade;"), std::string::npos);
  EXPECT_EQ(conf.find("http2 on;"), std::string::npos);
  EXPECT_EQ(conf.find("access_by_lua_file"), std::string::npos);
  EXPECT_EQ(conf.find("root "), std::string::npos);
  // The legacy rewrite locations keep their original order before location /.
  EXPECT_LT(conf.find("location ^~ /api {"), conf.find("location ^~ /static {"));
  EXPECT_LT(conf.find("location ^~ /static {"), conf.find("\n    location / {\n"));

  Site st;
  st.name = "render-static";
  st.type = "static";
  st.root = "/www/wwwroot/render-static";
  st.domains = Json::parse(R"(["static.example.com"])");
  st.settings = mergeSettings(defaultSettings(), Json::parse(R"({"index_files":["home.html"],"http2":false})"));
  st.ssl = 1;
  st.forceHttps = 1;
  st.waf = 1;
  st.enabled = 1;
  auto c2 = renderConf(st, makeWebServer("openresty"));
  EXPECT_NE(c2.find("index home.html;"), std::string::npos);
  EXPECT_NE(c2.find("return 301 https://$host$request_uri;"), std::string::npos);
  EXPECT_EQ(c2.find("http2 on;"), std::string::npos);
  EXPECT_NE(c2.find("access_by_lua_file"), std::string::npos);
  EXPECT_NE(c2.find("ssl_certificate " + certPath("render-static") + ";"), std::string::npos);
  EXPECT_NE(c2.find("try_files $uri $uri/ =404;"), std::string::npos);

  // Exact/regex rules, absolute targets and per-rule option overrides.
  Site r = s;
  r.proxyRules = parseProxyRules(Json::parse(R"([
    {"path":"/exact","match_type":"exact","target":"http://10.0.0.5:9000/x","opts":{"buffering":true}},
    {"path":"^/re/(.*)$","match_type":"regex","target":"/internal/$1","opts":{"timeout":30,"buffering":true,"send_host":"backend.local"}}
  ])"));
  auto c3 = renderConf(r, nginx);
  EXPECT_NE(c3.find("location = /exact {"), std::string::npos);
  EXPECT_NE(c3.find("proxy_pass http://10.0.0.5:9000/x;"), std::string::npos);
  EXPECT_NE(c3.find("location ~ ^/re/(.*)$ {"), std::string::npos);
  EXPECT_NE(c3.find("proxy_pass http://127.0.0.1:3000/internal/$1;"), std::string::npos);
  EXPECT_NE(c3.find("proxy_read_timeout 30s;"), std::string::npos);
  EXPECT_NE(c3.find("proxy_set_header Host backend.local;"), std::string::npos);

  // A disabled rule is skipped and injection attempts are refused at render time.
  Site bad = s;
  ProxyRule off;
  off.path = "/off";
  off.target = "/off";
  off.enabled = false;
  bad.proxyRules = {off};
  EXPECT_EQ(renderConf(bad, nginx).find("location ^~ /off"), std::string::npos);
  ProxyRule evil;
  evil.path = "/x";
  evil.target = "/x;include /etc/passwd";
  bad.proxyRules = {evil};
  EXPECT_THROW(renderConf(bad, nginx), ApiError);
}

TEST(PanelSites, RenderDeduplicatesHostsAndPorts) {
  using namespace panel::sites;
  auto nginx = makeWebServer("nginx");
  Site s;
  s.name = "dedup-unit";
  s.type = "static";
  s.root = "/www/wwwroot/dedup-unit";
  s.domains = Json::parse(R"(["a.example.com","a.example.com:8080","b.example.com:8080"])");
  s.settings = defaultSettings();
  s.enabled = 1;
  auto conf = renderConf(s, nginx);
  EXPECT_NE(conf.find("server_name a.example.com b.example.com;"), std::string::npos);
  size_t first = conf.find("listen 8080;");
  ASSERT_NE(first, std::string::npos);
  EXPECT_EQ(conf.find("listen 8080;", first + 1), std::string::npos);
}

TEST(PanelSites, CustomDomainsPreserveOtherVhostsAndQuotedText) {
  using namespace panel::sites;
  std::string other = "server { listen 8080; server_name other.test; }\n";
  std::string rules = R"(location / { return 200 "server_name foo; # $host"; })";
  std::string conf = other + "server { listen 80; listen 8080; server_name 'A.test' alias.test; " + rules + " }";
  auto changed = syncCustomConfDomains(conf, Json::array({"a.test:8080"}), Json::array({"new.test:9090"}));
  EXPECT_TRUE(changed.starts_with(other));
  EXPECT_NE(changed.find("server { listen 80;"), std::string::npos);
  EXPECT_NE(changed.find("listen 9090;"), std::string::npos);
  EXPECT_NE(changed.find("server_name new.test alias.test;"), std::string::npos);
  EXPECT_NE(changed.find(rules), std::string::npos);
  EXPECT_EQ(changed.find("listen 8080;", other.size()), std::string::npos);
  EXPECT_THROW(syncCustomConfDomains(conf, Json::array({"missing.test"}), Json::array({"new.test"})), ApiError);
  EXPECT_THROW(syncCustomConfDomains(conf, Json::array({"a.test", "missing.test"}), Json::array({"new.test"})), ApiError);
}

TEST(PanelSites, SyncCustomConfDomainsHandlesBaotaAndMultiBlockConfigs) {
  using namespace panel::sites;
  const std::string baotaConf =
      "server {\n"
      "    listen 80;\n"
      "    listen 443 ssl http2;\n"
      "    # server_name old.test;\n"
      "    server_name_in_redirect off;\n"
      "    server_name example.test u.example.test;\n"
      "    root /www/wwwroot/example.test;\n"
      "}\n";
  auto addedHost = syncCustomConfDomains(
      baotaConf,
      Json::parse(R"(["example.test","u.example.test"])"),
      Json::parse(R"(["example.test","u.example.test","ucn.example.test"])"));
  EXPECT_NE(addedHost.find("# server_name old.test;"), std::string::npos);
  EXPECT_NE(addedHost.find("server_name_in_redirect off;"), std::string::npos);
  EXPECT_NE(addedHost.find("server_name example.test u.example.test ucn.example.test;"), std::string::npos);

  auto addedPort = syncCustomConfDomains(
      addedHost,
      Json::parse(R"(["example.test","u.example.test","ucn.example.test"])"),
      Json::parse(R"(["example.test","u.example.test","ucn.example.test","api.example.test:8080"])"));
  EXPECT_NE(addedPort.find("    listen 8080;\n    server_name example.test u.example.test ucn.example.test api.example.test;"),
            std::string::npos);

  auto modifiedPort = syncCustomConfDomains(
      addedPort,
      Json::parse(R"(["example.test","u.example.test","ucn.example.test","api.example.test:8080"])"),
      Json::parse(R"(["example.test","u.example.test","ucn.example.test","api2.example.test:9090"])"));
  EXPECT_EQ(modifiedPort.find("listen 8080;"), std::string::npos);
  EXPECT_NE(modifiedPort.find("listen 9090;"), std::string::npos);
  EXPECT_NE(modifiedPort.find("listen 80;"), std::string::npos);
  EXPECT_NE(modifiedPort.find("listen 443 ssl http2;"), std::string::npos);
  EXPECT_NE(modifiedPort.find("api2.example.test;"), std::string::npos);

  auto deletedPort = syncCustomConfDomains(
      modifiedPort,
      Json::parse(R"(["example.test","u.example.test","ucn.example.test","api2.example.test:9090"])"),
      Json::parse(R"(["example.test"])"));
  EXPECT_EQ(deletedPort.find("listen 9090;"), std::string::npos);
  EXPECT_NE(deletedPort.find("listen 80;"), std::string::npos);
  EXPECT_NE(deletedPort.find("listen 443 ssl http2;"), std::string::npos);
  EXPECT_NE(deletedPort.find("server_name example.test;"), std::string::npos);

  const std::string multiBlock =
      "server {\n"
      "    listen 80;\n"
      "    server_name\n"
      "        a.test\n"
      "        b.test;\n"
      "    return 301 https://$host$request_uri;\n"
      "}\n"
      "server {\n"
      "    listen 443 ssl;\n"
      "    server_name a.test b.test;\n"
      "    proxy_ssl_server_name on;\n"
      "}\n";
  auto syncedMulti = syncCustomConfDomains(
      multiBlock,
      Json::parse(R"(["a.test","b.test"])"),
      Json::parse(R"(["a.test","c.test"])"));
  EXPECT_NE(syncedMulti.find("proxy_ssl_server_name on;"), std::string::npos);
  size_t m1 = syncedMulti.find("server_name a.test c.test;");
  ASSERT_NE(m1, std::string::npos);
  EXPECT_NE(syncedMulti.find("server_name a.test c.test;", m1 + 1), std::string::npos);

  EXPECT_THROW(syncCustomConfDomains(
      "server { listen 80; # server_name none.test;\n }",
      Json::parse(R"(["none.test"])"),
      Json::parse(R"(["new.test"])")),
      ApiError);
}

// ------------------------- P7b step 2: site settings rendering -------------------------

namespace {

using namespace panel::sites;

// Every switch the renderer knows about, turned on in one document.
Json fullSettings() {
  return mergeSettings(defaultSettings(), Json::parse(R"({
    "index_files": ["home.html"],
    "run_dir": "public",
    "dir_listing": true,
    "deny_paths": ["/private", "/backup"],
    "error_pages": [{"code": 404, "path": "/404.html"}],
    "static_cache": {"enabled": true, "expires": "30d"},
    "gzip": {"enabled": true, "level": 6, "min_length": 2048},
    "brotli": {"enabled": true, "level": 4},
    "redirects": [{"from": "/old", "to": "/new", "code": 302},
                  {"from": "/away", "to": "https://example.org/", "code": 301}],
    "pseudo_static": [{"pattern": "^/article/(.*)$", "replacement": "/index.php?id=$1"}],
    "hotlink": {"enabled": true, "extensions": ["jpg", "png"], "allow": ["cdn.example.com"], "allow_empty": false},
    "ip_rules": {"allow": ["10.0.0.0/8"], "deny": ["1.2.3.4"]},
    "rate_limit": {"enabled": true, "rate": 25, "burst": 50},
    "bandwidth_limit": {"enabled": true, "speed": "512k"},
    "response_headers": [{"k": "X-Frame-Options", "v": "SAMEORIGIN"}],
    "http2": true,
    "http3": {"enabled": true, "port": 443},
    "basic_auth": {"enabled": true, "realm": "Members", "users": [{"user": "alice", "password": "s3cret"}]},
    "access_log": false,
    "error_log": false
  })"));
}

std::string renderRoot() {
  static std::string root = "/tmp/wushang-render-" + std::to_string(::getpid());
  util::mkdirp(root + "/public");
  util::writeFileAtomic(root + "/public/404.html", "not found\n", 0644);
  return root;
}

Site fullSite() {
  Site s;
  s.id = 42;
  s.name = "full-unit";
  s.type = "static";
  s.root = renderRoot();
  s.domains = Json::parse(R"(["full.example.com","full.example.com:8080"])");
  s.enabled = 1;
  s.defaultSite = 1;
  s.ssl = 1;
  s.forceHttps = 1;
  s.settings = fullSettings();
  return s;
}

} // namespace

TEST(PanelSites, BasicAuthStoresOnlyHashes) {
  using namespace panel::sites;
  // Well known htpasswd vector: {SHA} + base64(sha1("password")).
  EXPECT_EQ(hashBasicAuthPassword("password"), "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=");
  EXPECT_EQ(hashBasicAuthPassword("s3cret"), "{SHA}" + util::base64(util::sha1Raw("s3cret")));

  auto st = normalizeSettings(Json::parse(
      R"({"basic_auth":{"enabled":true,"realm":"Members Only","users":[{"user":"alice","password":"s3cret"}]}})"));
  EXPECT_TRUE(st.at("basic_auth").at("enabled").asBool());
  EXPECT_EQ(st.at("basic_auth").at("realm").str(), "Members Only");
  const Json &users = st.at("basic_auth").at("users");
  ASSERT_EQ(users.size(), 1u);
  EXPECT_EQ(users.arr()[0].at("user").str(), "alice");
  EXPECT_EQ(users.arr()[0].at("hash").str(), hashBasicAuthPassword("s3cret"));
  EXPECT_FALSE(users.arr()[0].contains("password"));
  // The plaintext password must not survive anywhere in the stored document.
  EXPECT_EQ(st.dump().find("s3cret"), std::string::npos);

  // API responses expose the user list without the credential.
  auto pub = publicSettings(st);
  EXPECT_FALSE(pub.at("basic_auth").at("users").arr()[0].contains("hash"));
  EXPECT_TRUE(pub.at("basic_auth").at("users").arr()[0].at("set").asBool());
  EXPECT_EQ(pub.dump().find("{SHA}"), std::string::npos);

  // A read-modify-write round trip (no secret sent back) keeps the stored hash.
  auto merged = mergeSettings(st, Json::parse(R"({"basic_auth":{"users":[{"user":"alice"}]}})"));
  EXPECT_EQ(merged.at("basic_auth").at("users").arr()[0].at("hash").str(), hashBasicAuthPassword("s3cret"));
  // An explicit password rotates the hash.
  auto rotated = mergeSettings(st, Json::parse(R"({"basic_auth":{"users":[{"user":"alice","password":"other"}]}})"));
  EXPECT_EQ(rotated.at("basic_auth").at("users").arr()[0].at("hash").str(), hashBasicAuthPassword("other"));
  // Removing the user from the list drops it.
  auto emptied = mergeSettings(st, Json::parse(R"({"basic_auth":{"users":[]}})"));
  EXPECT_EQ(emptied.at("basic_auth").at("users").size(), 0u);

  // Imported htpasswd hashes are accepted, everything else is refused.
  EXPECT_TRUE(validHtpasswdHash("{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="));
  EXPECT_TRUE(validHtpasswdHash("$apr1$SALT$abcdefghijklmnopqrstuv"));
  EXPECT_TRUE(validHtpasswdHash("abcdefghijklm"));
  EXPECT_FALSE(validHtpasswdHash("plaintext"));
  EXPECT_FALSE(validHtpasswdHash("{SHA}short"));
  EXPECT_FALSE(validHtpasswdHash("has:colon"));
  EXPECT_FALSE(validHtpasswdHash(""));
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"basic_auth":{"users":[{"user":"bob"}]}})")), ApiError);
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"basic_auth":{"users":[{"user":"bob","hash":"plain text"}]}})")),
               ApiError);
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"basic_auth":{"users":[{"user":"bob","hash":"{SHA}abc"}]}})")),
               ApiError);
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"basic_auth":{"users":[{"user":"a:b","password":"x"}]}})")),
               ApiError);
  EXPECT_THROW(
      normalizeSettings(Json::parse(R"({"basic_auth":{"users":[{"user":"a","password":"x"},{"user":"a","password":"y"}]}})")),
      ApiError);
  EXPECT_THROW(normalizeSettings(Json::parse(R"({"basic_auth":{"realm":"bad\"realm"}})")), ApiError);

  // The htpasswd file only ever contains user:hash lines.
  Site s;
  s.name = "auth-unit";
  s.settings = st;
  auto body = htpasswdContent(s);
  EXPECT_NE(body.find("alice:" + hashBasicAuthPassword("s3cret") + "\n"), std::string::npos);
  EXPECT_EQ(body.find("s3cret"), std::string::npos);
  EXPECT_TRUE(basicAuthEnabled(s));
  s.settings = defaultSettings();
  EXPECT_FALSE(basicAuthEnabled(s));
}

TEST(PanelSites, SniRejectOwnsOnlyTheDefaultTlsListener) {
  using namespace panel::sites;
  WebCaps caps;
  caps.sniRejectDefault = true;
  auto ws = makeWebServer("openresty");
  auto conf = renderConf(fullSite(), ws, caps);
  EXPECT_NE(conf.find("listen 80 default_server;"), std::string::npos);
  EXPECT_NE(conf.find("listen 443 ssl;"), std::string::npos);
  EXPECT_EQ(conf.find("listen 443 ssl default_server;"), std::string::npos);
}

TEST(PanelSites, RenderCoversEverySetting) {
  using namespace panel::sites;
  WebCaps caps;
  caps.brotli = true;
  caps.http3 = true;
  auto ws = makeWebServer("nginx");
  auto s = fullSite();
  auto conf = renderConf(s, ws, caps);

  // default site
  EXPECT_NE(conf.find("listen 80 default_server;"), std::string::npos);
  EXPECT_NE(conf.find("listen 8080 default_server;"), std::string::npos);
  EXPECT_NE(conf.find("listen 443 ssl default_server;"), std::string::npos);
  // run directory + default index files
  EXPECT_NE(conf.find("root " + renderRoot() + "/public;"), std::string::npos);
  EXPECT_NE(conf.find("index home.html;"), std::string::npos);
  // directory listing
  EXPECT_NE(conf.find("autoindex on;"), std::string::npos);
  // denied paths
  EXPECT_NE(conf.find("location ^~ /private {"), std::string::npos);
  EXPECT_NE(conf.find("location ^~ /backup {"), std::string::npos);
  // custom error page (the file exists under the document root)
  EXPECT_NE(conf.find("error_page 404 /404.html;"), std::string::npos);
  // static cache
  EXPECT_NE(conf.find("expires 30d;"), std::string::npos);
  // gzip / brotli
  EXPECT_NE(conf.find("gzip on;"), std::string::npos);
  EXPECT_NE(conf.find("gzip_comp_level 6;"), std::string::npos);
  EXPECT_NE(conf.find("gzip_min_length 2048;"), std::string::npos);
  EXPECT_NE(conf.find("brotli on;"), std::string::npos);
  EXPECT_NE(conf.find("brotli_comp_level 4;"), std::string::npos);
  // redirects
  EXPECT_NE(conf.find("location = /old {"), std::string::npos);
  EXPECT_NE(conf.find("return 302 /new;"), std::string::npos);
  EXPECT_NE(conf.find("return 301 https://example.org/;"), std::string::npos);
  // pseudo static
  EXPECT_NE(conf.find("rewrite ^/article/(.*)$ /index.php?id=$1 last;"), std::string::npos);
  // hotlink protection (allow_empty=false drops `none blocked`)
  EXPECT_NE(conf.find("valid_referers server_names cdn.example.com;"), std::string::npos);
  EXPECT_NE(conf.find("if ($invalid_referer) {"), std::string::npos);
  EXPECT_EQ(conf.find("valid_referers none blocked"), std::string::npos);
  // IP rules: allow list closes the site for everybody else
  EXPECT_NE(conf.find("allow 10.0.0.0/8;"), std::string::npos);
  EXPECT_NE(conf.find("deny 1.2.3.4;"), std::string::npos);
  EXPECT_NE(conf.find("deny all;"), std::string::npos);
  // rate limit (http level zone + server level rule)
  EXPECT_NE(conf.find("limit_req_zone $binary_remote_addr zone=wushang_s42_rate:10m rate=25r/s;"),
            std::string::npos);
  EXPECT_NE(conf.find("limit_req zone=wushang_s42_rate burst=50 nodelay;"), std::string::npos);
  // bandwidth limit
  EXPECT_NE(conf.find("limit_rate 512k;"), std::string::npos);
  // response headers
  EXPECT_NE(conf.find("add_header X-Frame-Options \"SAMEORIGIN\" always;"), std::string::npos);
  // http2 / http3
  EXPECT_NE(conf.find("http2 on;"), std::string::npos);
  EXPECT_NE(conf.find("listen 443 quic;"), std::string::npos);
  EXPECT_NE(conf.find("http3 on;"), std::string::npos);
  EXPECT_NE(conf.find("add_header Alt-Svc 'h3=\":443\"; ma=86400' always;"), std::string::npos);
  // basic auth points at the hashed password file
  EXPECT_NE(conf.find("auth_basic \"Members\";"), std::string::npos);
  EXPECT_NE(conf.find("auth_basic_user_file " + htpasswdFile(ws, "full-unit") + ";"), std::string::npos);
  // logs switched off
  EXPECT_NE(conf.find("access_log off;"), std::string::npos);
  EXPECT_NE(conf.find("error_log /dev/null crit;"), std::string::npos);
  // forced https redirect block is still there
  EXPECT_NE(conf.find("return 301 https://$host$request_uri;"), std::string::npos);

  // Hotlink and cache live in separate regex locations: nginx only evaluates
  // the first matching one, so the extensions are split into disjoint blocks and
  // hotlink-protected images keep their cache headers.
  auto hotBlock = conf.find("location ~* \\.(jpg|png)$");
  ASSERT_NE(hotBlock, std::string::npos);
  auto hotEnd = conf.find("    }\n", hotBlock);
  ASSERT_NE(hotEnd, std::string::npos);
  std::string hot = conf.substr(hotBlock, hotEnd - hotBlock);
  EXPECT_NE(hot.find("valid_referers"), std::string::npos);
  EXPECT_NE(hot.find("expires 30d;"), std::string::npos);
  auto cacheBlock = conf.find("location ~* \\.(js|css");
  ASSERT_NE(cacheBlock, std::string::npos);
  auto cacheEnd = conf.find("    }\n", cacheBlock);
  ASSERT_NE(cacheEnd, std::string::npos);
  std::string cached = conf.substr(cacheBlock, cacheEnd - cacheBlock);
  EXPECT_NE(cached.find("expires 30d;"), std::string::npos);
  EXPECT_EQ(cached.find("valid_referers"), std::string::npos);
  EXPECT_EQ(cached.find("jpg"), std::string::npos);
  EXPECT_EQ(cached.find("png"), std::string::npos);
  // A hotlink extension that is not cacheable gets a hotlink-only block, and a
  // partial nested patch must not reset the sibling keys.
  auto mixed = fullSite();
  mixed.settings = mergeSettings(mixed.settings, Json::parse(R"({"hotlink":{"extensions":["jpg","php"]}})"));
  EXPECT_TRUE(mixed.settings.at("hotlink").at("enabled").asBool());
  EXPECT_EQ(mixed.settings.at("hotlink").at("allow").size(), 1u);
  EXPECT_FALSE(mixed.settings.at("hotlink").at("allow_empty").asBool());
  auto c4 = renderConf(mixed, makeWebServer("nginx"), caps);
  auto phpBlock = c4.find("location ~* \\.(php)$");
  ASSERT_NE(phpBlock, std::string::npos);
  std::string php = c4.substr(phpBlock, c4.find("    }\n", phpBlock) - phpBlock);
  EXPECT_NE(php.find("valid_referers"), std::string::npos);
  EXPECT_EQ(php.find("expires"), std::string::npos);

  // An error page whose file is missing is reported instead of looping.
  auto missing = fullSite();
  missing.settings = mergeSettings(missing.settings, Json::parse(R"({"error_pages":[{"code":500,"path":"/nope.html"}]})"));
  auto c2 = renderConf(missing, ws, caps);
  EXPECT_NE(c2.find("# skipped: error_page 500"), std::string::npos);
  EXPECT_EQ(c2.find("error_page 500 /nope.html;"), std::string::npos);

  // Junk that slipped into a stored document never reaches the config file.
  auto junk = fullSite();
  junk.settings["deny_paths"] = Json::parse(R"(["/ok","/bad;include /etc/passwd"])");
  junk.settings["bandwidth_limit"]["speed"] = "fast;rm -rf /";
  auto c3 = renderConf(junk, ws, caps);
  EXPECT_EQ(c3.find("/bad"), std::string::npos);
  EXPECT_EQ(c3.find("limit_rate fast"), std::string::npos);
  EXPECT_NE(c3.find("# skipped: bandwidth_limit"), std::string::npos);
}

TEST(PanelSites, RenderSkipsUnsupportedDirectives) {
  using namespace panel::sites;
  WebCaps off;
  off.gzip = false;
  off.brotli = false;
  off.http2Directive = false;
  off.http3 = false;
  off.authBasic = false;
  off.access = false;
  off.referer = false;
  off.limitReq = false;
  auto s = fullSite();
  auto conf = renderConf(s, makeWebServer("nginx"), off);

  EXPECT_EQ(conf.find("gzip on;"), std::string::npos);
  EXPECT_NE(conf.find("# skipped: gzip"), std::string::npos);
  EXPECT_EQ(conf.find("brotli on;"), std::string::npos);
  EXPECT_NE(conf.find("# skipped: brotli"), std::string::npos);
  EXPECT_EQ(conf.find("auth_basic \""), std::string::npos);
  EXPECT_NE(conf.find("# skipped: basic_auth"), std::string::npos);
  EXPECT_EQ(conf.find("allow 10.0.0.0/8;"), std::string::npos);
  EXPECT_NE(conf.find("# skipped: ip_rules"), std::string::npos);
  EXPECT_EQ(conf.find("location ^~ /private"), std::string::npos);
  EXPECT_NE(conf.find("# skipped: deny_paths"), std::string::npos);
  EXPECT_EQ(conf.find("limit_req_zone"), std::string::npos);
  EXPECT_EQ(conf.find("limit_req zone="), std::string::npos);
  EXPECT_NE(conf.find("# skipped: rate_limit"), std::string::npos);
  EXPECT_EQ(conf.find("valid_referers"), std::string::npos);
  EXPECT_NE(conf.find("# skipped: hotlink"), std::string::npos);
  // Old nginx: the listen flag is used instead of the `http2 on;` directive.
  EXPECT_EQ(conf.find("http2 on;"), std::string::npos);
  EXPECT_NE(conf.find("listen 443 ssl http2 default_server;"), std::string::npos);
  EXPECT_EQ(conf.find("listen 443 quic;"), std::string::npos);
  EXPECT_NE(conf.find("# skipped: http3"), std::string::npos);

  // Default capabilities (plain build, no brotli / quic) keep the old output.
  WebCaps plain;
  auto legacy = fullSite();
  legacy.settings = mergeSettings(legacy.settings, Json::parse(R"({"brotli":{"enabled":false},"http3":{"enabled":false}})"));
  auto c2 = renderConf(legacy, makeWebServer("nginx"), plain);
  EXPECT_NE(c2.find("http2 on;"), std::string::npos);
  EXPECT_EQ(c2.find("listen 443 quic;"), std::string::npos);
  EXPECT_EQ(c2.find("# skipped:"), std::string::npos);
}

TEST(PanelSites, RenderStopsExpiredSites) {
  using namespace panel::sites;
  WebCaps caps;
  auto s = fullSite();
  s.ssl = 0;
  s.forceHttps = 0;
  s.defaultSite = 0;
  s.expiresAt = util::nowSec() - 60;
  auto stopped = renderConf(s, makeWebServer("nginx"), caps);
  EXPECT_NE(stopped.find("# site expired at"), std::string::npos);
  EXPECT_NE(stopped.find("return 503;"), std::string::npos);
  EXPECT_EQ(stopped.find("root "), std::string::npos);
  EXPECT_EQ(stopped.find("location /"), std::string::npos);
  EXPECT_EQ(stopped.find("auth_basic"), std::string::npos);

  // expire_action=none keeps serving the site.
  s.settings["expire_action"] = "none";
  auto kept = renderConf(s, makeWebServer("nginx"), caps);
  EXPECT_EQ(kept.find("return 503;"), std::string::npos);
  EXPECT_NE(kept.find("location /"), std::string::npos);

  // A future expiry is not expired yet.
  s.settings["expire_action"] = "stop";
  s.expiresAt = util::nowSec() + 3600;
  auto future = renderConf(s, makeWebServer("nginx"), caps);
  EXPECT_EQ(future.find("return 503;"), std::string::npos);
  EXPECT_NE(future.find("location /"), std::string::npos);
}

TEST(PanelSites, WebCapsFromConfigureOutput) {
  using namespace panel::sites;
  auto modern = capsFromOutput(
      "nginx version: openresty/1.27.1.2\n"
      "built by gcc 12.2.0\n"
      "configure arguments: --prefix=/www/server/openresty/nginx --with-http_ssl_module "
      "--add-module=/www/server/openresty/ngx_brotli --with-http_v3_module\n");
  EXPECT_TRUE(modern.gzip);
  EXPECT_TRUE(modern.brotli);
  EXPECT_TRUE(modern.http3);
  EXPECT_TRUE(modern.http2Directive);
  EXPECT_TRUE(modern.authBasic);
  EXPECT_TRUE(modern.access);
  EXPECT_TRUE(modern.referer);
  EXPECT_TRUE(modern.limitReq);

  auto stripped = capsFromOutput(
      "nginx version: nginx/1.24.0\n"
      "configure arguments: --prefix=/www/server/nginx --without-http_gzip_module "
      "--without-http_auth_basic_module --without-http_access_module --without-http_referer_module "
      "--without-http_limit_req_module\n");
  EXPECT_FALSE(stripped.gzip);
  EXPECT_FALSE(stripped.authBasic);
  EXPECT_FALSE(stripped.access);
  EXPECT_FALSE(stripped.referer);
  EXPECT_FALSE(stripped.limitReq);
  EXPECT_FALSE(stripped.brotli);
  EXPECT_FALSE(stripped.http3);
  EXPECT_FALSE(stripped.http2Directive); // 1.24 has no `http2 on;`

  // v3 compiled in but too old for the `http3 on;` directive.
  auto oldV3 = capsFromOutput("nginx version: nginx/1.25.0\nconfigure arguments: --with-http_v3_module\n");
  EXPECT_TRUE(oldV3.http3);
  EXPECT_FALSE(oldV3.http2Directive);
  auto empty = capsFromOutput("");
  EXPECT_TRUE(empty.gzip);
  EXPECT_FALSE(empty.brotli);
  EXPECT_FALSE(empty.http3);
  EXPECT_TRUE(empty.http2Directive);
}

TEST(PanelAppStore, DefaultSourceSeededByMigration) {
  ensureDb();
  auto rows = db().query("SELECT name, url, enabled, builtin FROM app_store_sources WHERE url=?",
                         {kDefaultAppStoreUrl});
  ASSERT_EQ(rows.size(), 1u);
  EXPECT_EQ(rows[0].getInt("enabled"), 1);
  EXPECT_EQ(rows[0].getInt("builtin"), 1);
  EXPECT_FALSE(rows[0].get("name").empty());
}

TEST(PanelAppStore, VerifySignedCatalogBytes) {
  const std::string body = R"({"schema_version":2,"apps":[]})";
  const std::string key = "8de93fb5b425724cd1be410f770ec883fba2dc6b88a818e89fce7905592eee52";
  const std::string signature =
      "eabcbe5261c47ac311ea9a901cb9df91a626825bd39ada18394cd83fee539207"
      "35aa27939a2dc24db02071f8250d9227a4ce5c0a03748d00b54a8c0e1720e608";
  EXPECT_TRUE(verifyCatalog(body, signature, key));
  EXPECT_FALSE(verifyCatalog(body + " ", signature, key));
  EXPECT_FALSE(verifyCatalog(body, "", key));
  EXPECT_FALSE(verifyCatalog(body, signature, std::string(64, '0')));
}

TEST(PanelAppStore, ValidatorsRejectUnsafeInputs) {
  EXPECT_TRUE(validStoreSourceUrl("https://wushang.dagongren.tech/app-store/apps.json"));
  EXPECT_FALSE(validStoreSourceUrl("http://127.0.0.1:5500/apps.json"));
  EXPECT_FALSE(validStoreSourceUrl("https://127.0.0.1/apps.json"));
  EXPECT_FALSE(validStoreSourceUrl("https://user@example.com/apps.json"));
  EXPECT_FALSE(validStoreSourceUrl("http://example.com/apps.json"));
  EXPECT_FALSE(validStoreSourceUrl(""));
  EXPECT_FALSE(validStoreSourceUrl("file:///etc/passwd"));
  EXPECT_FALSE(validStoreSourceUrl("ftp://example.com/apps.json"));
  EXPECT_FALSE(validStoreSourceUrl("https://example.com/apps.json\nrm -rf /"));
  EXPECT_FALSE(validStoreSourceUrl("https://"));

  EXPECT_TRUE(validStoreAppId("codexrm-server"));
  EXPECT_TRUE(validStoreAppId("codexrm_agent.1"));
  EXPECT_FALSE(validStoreAppId(""));
  EXPECT_FALSE(validStoreAppId("-bad"));
  EXPECT_FALSE(validStoreAppId("../evil"));
  EXPECT_FALSE(validStoreAppId("bad id"));

  EXPECT_TRUE(validStoreCheckPath(""));
  EXPECT_TRUE(validStoreCheckPath("/opt/codexrm/bin/codexrm-server"));
  EXPECT_FALSE(validStoreCheckPath("relative/bin"));
  EXPECT_FALSE(validStoreCheckPath("/opt/../etc/passwd"));
  EXPECT_FALSE(validStoreCheckPath("/opt/bin;id"));

  EXPECT_TRUE(validStoreServiceName(""));
  EXPECT_TRUE(validStoreServiceName("codexrm-agent"));
  EXPECT_TRUE(validStoreServiceName("codexrm.service"));
  EXPECT_FALSE(validStoreServiceName("-restart"));
  EXPECT_FALSE(validStoreServiceName("codexrm;id"));
}

TEST(PanelAppStore, ParseCatalogValidAndInvalid) {
  std::string err;
  std::string storeName;
  Json apps;

  const std::string wrapped = R"JSON({
    "schema_version": 1,
    "name": "Wushang Store",
    "apps": [
      {
        "id": "codexrm-server",
        "name": "CodexRM Server",
        "version": "1.7.0",
        "category": "CodexRM",
        "arch": ["amd64"],
        "install_command": "echo install-server",
        "install_script_url": "https://wushang.dagongren.tech/app-store/scripts/codexrm-server.sh",
        "check_path": "/opt/codexrm/bin/codexrm-server",
        "service_name": "codexrm"
      },
      {
        "id": "missing-version",
        "name": "No Ver",
        "install_command": "echo x"
      },
      {
        "id": "../bad",
        "name": "Bad Id",
        "version": "1.0",
        "install_command": "echo x"
      },
      {
        "id": "remote-only",
        "name": "Remote Only",
        "version": "2.0.0",
        "arch": "amd64,arm64",
        "install_script_url": "https://example.com/install.sh",
        "check_path": "/opt/../etc/shadow",
        "service_name": "bad;unit"
      }
    ]
  })JSON";

  ASSERT_TRUE(parseAppStoreCatalog(wrapped, apps, storeName, err)) << err;
  EXPECT_EQ(storeName, "Wushang Store");
  ASSERT_EQ(apps.arr().size(), 2u);
  EXPECT_EQ(apps.arr()[0].at("id").str(), "codexrm-server");
  EXPECT_EQ(apps.arr()[0].at("check_path").str(), "/opt/codexrm/bin/codexrm-server");
  EXPECT_EQ(apps.arr()[1].at("id").str(), "remote-only");
  EXPECT_EQ(apps.arr()[1].at("arch").arr().size(), 2u);
  EXPECT_TRUE(apps.arr()[1].at("check_path").str().empty());
  EXPECT_TRUE(apps.arr()[1].at("service_name").str().empty());

  const std::string bareArray = R"JSON([{"id":"tool1","name":"Tool 1","version":"0.1","install_command":"echo ok"}])JSON";
  ASSERT_TRUE(parseAppStoreCatalog(bareArray, apps, storeName, err)) << err;
  ASSERT_EQ(apps.arr().size(), 1u);
  EXPECT_EQ(apps.arr()[0].at("id").str(), "tool1");

  EXPECT_FALSE(parseAppStoreCatalog("{not-json", apps, storeName, err));
  EXPECT_FALSE(parseAppStoreCatalog("{\"foo\":\"bar\"}", apps, storeName, err));
}

TEST(PanelAppStore, StoreRoutesRejectUnsignedCacheAndManageSources) {
  ensureDb();
  static bool routesReady = [] {
    registerSoftwareRoutes();
    return true;
  }();
  ASSERT_TRUE(routesReady);

  auto dispatch = [](const std::string &method, const std::string &path, const std::string &body = "") {
    Request req;
    req.method = method;
    req.path = path;
    req.body = body;
    req.user = "test-admin";
    Response resp;
    bool matched = false;
    bool ok = router().dispatch(req, resp, matched);
    EXPECT_TRUE(matched) << method << " " << path;
    (void)ok;
    return resp;
  };

  // Seed cache on the default source so GET /api/software/store does not hit the network.
  const std::string cached =
      R"JSON({"schema_version":1,"name":"Test Store","apps":[{"id":"codexrm-agent","name":"CodexRM Agent","version":"1.7.0","install_command":"echo ok","arch":["amd64","arm64"]}]})JSON";
  db().insert("UPDATE app_store_sources SET cached_json=?, last_sync=?, last_error='' WHERE url=?",
              {cached, std::to_string(util::nowSec()), kDefaultAppStoreUrl});

  auto listResp = dispatch("GET", "/api/software/store");
  ASSERT_EQ(listResp.status, 200) << listResp.body;
  auto listJson = Json::parse(listResp.body);
  ASSERT_TRUE(listJson.at("ok").asBool());
  EXPECT_EQ(listJson.at("data").at("default_source_url").str(), kDefaultAppStoreUrl);
  EXPECT_TRUE(listJson.at("data").at("apps").arr().empty()) << "unsigned cache must not load";

  // Add a disabled custom source (avoids outbound network).
  auto addResp = dispatch("POST", "/api/software/store/sources",
                          R"({"name":"Custom Source","url":"https://example.com/custom.json","enabled":false})");
  ASSERT_EQ(addResp.status, 200) << addResp.body;
  auto addJson = Json::parse(addResp.body);
  ASSERT_TRUE(addJson.at("ok").asBool());
  int64_t customId = addJson.at("data").at("id").asInt(0);
  ASSERT_GT(customId, 0);

  // Builtin source cannot be deleted.
  auto builtinRows = db().query("SELECT id FROM app_store_sources WHERE url=?", {kDefaultAppStoreUrl});
  ASSERT_EQ(builtinRows.size(), 1u);
  EXPECT_THROW(dispatch("DELETE", "/api/software/store/sources/" + builtinRows[0].get("id")), ApiError);

  // Custom source can be deleted cleanly.
  auto delCustom = dispatch("DELETE", "/api/software/store/sources/" + std::to_string(customId));
  ASSERT_EQ(delCustom.status, 200) << delCustom.body;
}

TEST(PanelPublicIp, ParsesPlainAndJsonBodies) {
  EXPECT_EQ(parsePublicIpBody("42.193.175.155\n"), "42.193.175.155");
  EXPECT_EQ(parsePublicIpBody("  42.193.175.155  "), "42.193.175.155");
  EXPECT_EQ(parsePublicIpBody(R"({"ip":"42.193.175.155"})"), "42.193.175.155");
  EXPECT_EQ(parsePublicIpBody(R"({"ip": "2001:db8::1", "country": "CN"})"), "2001:db8::1");
  EXPECT_EQ(parsePublicIpBody(R"({"ip":"not-an-ip"})"), "");
  EXPECT_EQ(parsePublicIpBody("You are going to slow down for 1 hour."), "");
  EXPECT_EQ(parsePublicIpBody("<html><body>ip</body></html>"), "");
  EXPECT_EQ(parsePublicIpBody(""), "");
}

TEST(PanelBootstrap, RandomUsernameFormatAndUniqueness) {
  std::set<std::string> seen;
  for (int i = 0; i < 20; ++i) {
    std::string u = auth::generateUsername(8);
    EXPECT_EQ(u.size(), 8u);
    EXPECT_NE(u, "admin");
    EXPECT_GE(u[0], 'a');
    EXPECT_LE(u[0], 'z');
    for (char c : u) {
      bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
      EXPECT_TRUE(ok) << u;
    }
    seen.insert(u);
  }
  EXPECT_GT(seen.size(), 15u);
}

TEST(PanelBootstrap, EnsureAdminGeneratesRandomUsernameAndIsIdempotent) {
  ensureDb();
  auto savedUsers = db().query("SELECT id,name,password,role,created,must_change,password_changed,disabled,last_login FROM users");
  db().exec("DELETE FROM users");
  auto restore = [&] {
    db().exec("DELETE FROM users");
    for (const auto &r : savedUsers) {
      db().insert(
          "INSERT INTO users(id,name,password,role,created,must_change,password_changed,disabled,last_login) "
          "VALUES(?,?,?,?,?,?,?,?,?)",
          {r.get("id"), r.get("name"), r.get("password"), r.get("role"), r.get("created"), r.get("must_change"),
           r.get("password_changed"), r.get("disabled"), r.get("last_login")});
    }
  };
  try {
    std::string createdUser;
    std::string pw = auth::ensureAdmin(&createdUser);
    EXPECT_EQ(createdUser.size(), 8u);
    EXPECT_NE(createdUser, "admin");
    EXPECT_EQ(pw.size(), 24u);
    EXPECT_EQ(auth::primaryAdminUsername(), createdUser);

    std::string secondUser;
    std::string secondPw = auth::ensureAdmin(&secondUser);
    EXPECT_TRUE(secondPw.empty());
    EXPECT_EQ(secondUser, createdUser);

    auto rows = db().query("SELECT name,role,must_change FROM users WHERE name=?", {createdUser});
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].get("role"), "admin");
    EXPECT_EQ(rows[0].getInt("must_change"), 1);
  } catch (...) {
    restore();
    throw;
  }
  restore();
}

TEST(PanelBootstrap, RandomPortRangePersistenceAndOverride) {
  ensureDb();
  std::string savedPort = getSetting("panel_port");
  auto restore = [&] { setSetting("panel_port", savedPort); };
  try {
    std::set<int> ports;
    for (int i = 0; i < 16; ++i) {
      int p = pickRandomPanelPort("127.0.0.1");
      EXPECT_GE(p, 10000);
      EXPECT_LE(p, 32000);
      EXPECT_NE(p, 10080);
      EXPECT_NE(p, 8888);
      ports.insert(p);
    }
    EXPECT_GT(ports.size(), 10u);

    setSetting("panel_port", "");
    EXPECT_EQ(configuredPanelPort(), 0);

    int first = ensurePanelPort("127.0.0.1");
    EXPECT_GE(first, 10000);
    EXPECT_LE(first, 32000);
    EXPECT_EQ(configuredPanelPort(), first);
    EXPECT_EQ(ensurePanelPort("127.0.0.1"), first);

    // Passing --port override must not overwrite an already-persisted port.
    EXPECT_EQ(ensurePanelPort("127.0.0.1", 19123), 19123);
    EXPECT_EQ(configuredPanelPort(), first);

    // Passing --port override on fresh install persists the override.
    setSetting("panel_port", "");
    EXPECT_EQ(ensurePanelPort("127.0.0.1", 19124), 19124);
    EXPECT_EQ(configuredPanelPort(), 19124);
  } catch (...) {
    restore();
    throw;
  }
  restore();
}

TEST(PanelMonitor, FilterAndSortLocalAddressesSkipsLoopbackAndOrdersPrimaryFirst) {
  std::vector<NetAddrCandidate> candidates = {
      {"lo", "127.0.0.1", false, true, true},
      {"eth0", "127.0.0.1", false, false, true},
      {"eth0", "127.0.1.1", false, false, true},
      {"lo", "::1", true, true, true},
      {"eth0", "fe80::1", true, false, true},
      {"eth0", "169.254.1.2", false, false, true},
      {"eth0", "0.0.0.0", false, false, true},
      {"eth0", "::", true, false, true},
      {"eth1", "10.0.0.9", false, false, false},
      {"docker0", "172.17.0.1", false, false, true},
      {"br-123", "172.18.0.1", false, false, true},
      {"eth0", "2408:8207::1", true, false, true},
      {"eth0", "172.16.0.10", false, false, true},
      {"eth2", "172.16.0.10", false, false, true},
  };
  const std::vector<std::string> expected = {
      "172.16.0.10",
      "2408:8207::1",
      "172.17.0.1",
      "172.18.0.1",
  };
  EXPECT_EQ(filterAndSortLocalAddresses(candidates), expected);
}

TEST(PanelUpdate, StandardPanelServiceUnitDetection) {
  EXPECT_TRUE(isStandardPanelServiceUnit(
      "[Unit]\nDescription=Wushang\n\n[Service]\nExecStart=/usr/local/bin/wushang-agent\n"));
  EXPECT_TRUE(isStandardPanelServiceUnit(
      "[Service]\r\nExecStart=/usr/local/bin/wushang-agent\r\nRestart=on-failure\r\n"));
  EXPECT_FALSE(isStandardPanelServiceUnit(
      "[Service]\nExecStart=/usr/local/bin/wushang-agent run /etc/wushang/config.toml\n"));
  EXPECT_FALSE(isStandardPanelServiceUnit(
      "[Service]\nExecStart=/opt/wushang-agent\n"));
  EXPECT_FALSE(isStandardPanelServiceUnit(""));
}

// ------------------------- performance & memory optimizations -------------------------

TEST(PanelJson, VariantRoundTripAndMemoryFootprint) {
  static_assert(sizeof(Json) <= 48, "Json node must stay <= 48 bytes");
  Json root = Json::object();
  root["int"] = int64_t(42);
  root["neg"] = int64_t(-9876543210LL);
  root["dbl"] = 3.14159;
  root["bool"] = true;
  root["null"] = Json();
  root["esc"] = std::string("a\"b\\c\nd\te\x01f");
  Json arr = Json::array();
  arr.push(1);
  arr.push("two");
  Json nested = Json::object();
  nested["k"] = "v";
  arr.push(nested);
  root["arr"] = arr;

  // Deep copy independence
  Json copy = root;
  copy["arr"][2]["k"] = "changed";
  EXPECT_EQ(root.at("arr").arr()[2].at("k").str(), "v");
  EXPECT_EQ(copy.at("arr").arr()[2].at("k").str(), "changed");

  std::string dumped = root.dump();
  Json parsed = Json::parse(dumped);
  EXPECT_EQ(parsed.at("int").asInt(), 42);
  EXPECT_EQ(parsed.at("neg").asInt(), -9876543210LL);
  EXPECT_NEAR(parsed.at("dbl").asDouble(), 3.14159, 1e-5);
  EXPECT_TRUE(parsed.at("bool").asBool());
  EXPECT_TRUE(parsed.at("null").isNull());
  EXPECT_EQ(parsed.at("esc").str(), std::string("a\"b\\c\nd\te\x01f"));
  EXPECT_EQ(parsed.at("arr").size(), 3u);
  EXPECT_EQ(parsed.at("arr").arr()[2].at("k").str(), "v");
}

TEST(PanelStore, SettingsCacheInvalidatesOnUpdateAndReopen) {
  ensureDb();
  const std::string key = "perf_test_setting_key";
  setSetting(key, "alpha");
  EXPECT_EQ(getSetting(key), "alpha");
  // Raw SQL mutation must invalidate cache via maybeInvalidateBySql.
  db().insert("UPDATE settings SET value=? WHERE key=?", {"beta", key});
  EXPECT_EQ(getSetting(key), "beta");
  invalidateSettingsCache();
  EXPECT_EQ(getSetting(key), "beta");
  db().insert("DELETE FROM settings WHERE key=?", {key});
  EXPECT_EQ(getSetting(key, "missing"), "missing");
}

TEST(PanelAuth, DistributedFailuresBlockAccountWithoutGrowingLog) {
  ensureDb();
  auth::registerAuthRoutes();
  const std::string user = "login_audit_test";
  auto now = std::to_string(util::nowSec());
  db().insert("DELETE FROM login_events WHERE user=?", {user});
  for (int i = 1; i <= 5; ++i)
    db().insert("INSERT INTO login_events(t,ip,user,ok,reason) VALUES(?,?,?,0,'bad-credentials')",
                {now, "192.0.2." + std::to_string(i), user});
  Request req;
  req.method = "POST";
  req.remote_ip = "192.0.2.100";
  req.path = "/api/auth/login";
  req.body = R"({"username":"login_audit_test","password":"wrong"})";
  Response resp;
  bool matched = false;
  try {
    router().dispatch(req, resp, matched);
    ADD_FAILURE() << "Account ban not enforced";
  } catch (const ApiError &err) {
    EXPECT_EQ(err.status, 429);
  }
  EXPECT_EQ(db().query("SELECT id FROM login_events WHERE user=?", {user}).size(), 5u);
  db().insert("DELETE FROM login_events WHERE user=?", {user});
  req.method = "GET";
  req.path = "/api/auth/status";
  ASSERT_TRUE(router().dispatch(req, resp, matched));
  EXPECT_EQ(Json::parse(resp.body).at("data").dump(), R"({"logged_in":false})");
}

TEST(PanelAuth, ReadonlyUsesExactMonitoringRoutes) {
  for (const auto &path : {"/api/overview", "/api/monitor/history", "/api/monitor/network", "/api/auth/status"}) {
    EXPECT_TRUE(auth::readonlyAllowed("GET", path));
    EXPECT_FALSE(auth::readonlyAllowed("POST", path));
  }
  EXPECT_TRUE(auth::readonlyAllowed("POST", "/api/auth/password"));
  EXPECT_FALSE(auth::readonlyAllowed("DELETE", "/api/auth/password"));
  for (const auto &path : {"/api/sessions", "/api/logs", "/api/logs/tail", "/api/cron", "/api/tasks",
                           "/api/monitor/processes", "/api/docker/containers/abc/inspect", "/api/new-route",
                           "/api/overview/detail", "/api/files", "/api/users", "/api/settings"}) {
    EXPECT_FALSE(auth::readonlyAllowed("GET", path));
    EXPECT_FALSE(auth::readonlyAllowed("HEAD", path));
  }
}

TEST(PanelAudit, SensitiveArguments) {
  for (const auto &cmd : {"mysql -pMySecret", "redis --requirepass MySecret", "cmd --token MySecret",
                         "java -Ddb.password=MySecret", R"({"password":"MySecret"})"})
    EXPECT_EQ(redactSecrets(cmd).find("MySecret"), std::string::npos);
}

TEST(PanelAuth, SessionCacheInvalidatesOnRevokeAndDisable) {
  ensureDb();
  const std::string user = "perf_cache_user";
  db().insert("DELETE FROM auth_sessions WHERE user=?", {user});
  db().insert("DELETE FROM users WHERE name=?", {user});
  db().insert("INSERT INTO users(name,password,role,created,disabled) VALUES(?,?,?,?,0)",
              {user, "placeholder", "admin", std::to_string(util::nowSec())});

  Request req;
  req.remote_ip = "127.0.0.1";
  std::string tok1 = auth::createSession(user, req);
  req.headers["authorization"] = "Bearer " + tok1;
  EXPECT_TRUE(auth::sessionFromRequest(req).ok);
  // Warm cache hit
  EXPECT_TRUE(auth::sessionFromRequest(req).ok);

  // Disabling user must invalidate cached session.
  db().insert("UPDATE users SET disabled=1 WHERE name=?", {user});
  EXPECT_FALSE(auth::sessionFromRequest(req).ok);

  // Re-enable, create new session, revoke it via destroySession.
  db().insert("UPDATE users SET disabled=0 WHERE name=?", {user});
  std::string tok2 = auth::createSession(user, req);
  req.headers["authorization"] = "Bearer " + tok2;
  EXPECT_TRUE(auth::sessionFromRequest(req).ok);
  auth::destroySession(tok2);
  EXPECT_FALSE(auth::sessionFromRequest(req).ok);

  db().insert("DELETE FROM auth_sessions WHERE user=?", {user});
  db().insert("DELETE FROM users WHERE name=?", {user});
}

TEST(PanelTasks, EvictsFinishedTasksAndOmitsLogInList) {
  ensureDb();
  std::vector<std::string> ids;
  for (int i = 0; i < 15; ++i) {
    auto t = startTask("perf-evict-" + std::to_string(i), "perf_test", [](Task &task) {
      task.append("sample log line");
      return 0;
    });
    ASSERT_TRUE(t != nullptr);
    ids.push_back(t->id);
  }
  // Wait for all short tasks to reach terminal state and flush logs to SQLite.
  for (int attempt = 0; attempt < 200; ++attempt) {
    bool allDone = true;
    for (const auto &id : ids) {
      auto t = findTask(id);
      if (t) {
        std::lock_guard lk(t->mu);
        if (taskStateActive(t->state) || !t->pendingLog.empty() || t->log.find("任务完成") == std::string::npos) {
          allDone = false;
          break;
        }
      }
    }
    if (allDone) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  auto list = listTasks();
  bool sawAny = false;
  for (const auto &item : list) {
    if (util::startsWith(item.at("name").str(), "perf-evict-")) {
      sawAny = true;
      EXPECT_TRUE(item.at("log").str().empty());
    }
  }
  EXPECT_TRUE(sawAny);

  // Retain at most 10 newest finished tasks in memory.
  pruneFinishedTasks(util::nowSec());
  size_t remainingInMem = 0;
  for (const auto &id : ids) {
    if (findTask(id) != nullptr) ++remainingInMem;
  }
  EXPECT_LE(remainingInMem, 10u);

  // Evicting older than 300s drops all remaining finished tasks from memory
  // while keeping SQLite details readable.
  pruneFinishedTasks(util::nowSec() + 600);
  size_t afterAgeEvict = 0;
  for (const auto &id : ids) {
    if (findTask(id) != nullptr) ++afterAgeEvict;
  }
  EXPECT_EQ(afterAgeEvict, 0u);
  Json detail = taskDetailJson(ids.front());
  EXPECT_TRUE(detail.isObject());
  EXPECT_FALSE(detail.at("log").str().empty());

  db().insert("DELETE FROM task_logs WHERE task_id IN (SELECT id FROM tasks WHERE kind='perf_test')", {});
  db().insert("DELETE FROM tasks WHERE kind='perf_test'", {});
}

TEST(PanelMonitor, HistoryDownsamplingAndOnDemandProcesses) {
  ensureDb();
  const int64_t now = util::nowSec();
  db().exec("DELETE FROM monitor");
  db().transaction([&] {
    for (int i = 0; i < 600; ++i) {
      db().insert("INSERT INTO monitor(t,cpu,mem,net_in,net_out,load,io_read,io_write) VALUES(?,?,?,?,?,?,?,?)",
                  {std::to_string(now - i * 120), "12.5", "1000.0", "10.0", "20.0", "0.5", "1.0", "2.0"});
    }
  });
  Json downsampled = historyJson(1440, 120);
  EXPECT_GT(downsampled.size(), 0u);
  EXPECT_LE(downsampled.size(), 125u);
  Json raw = historyJson(1440, 0);
  EXPECT_GE(raw.size(), 600u);

  size_t total = 0;
  Json procs = processListQueryJson("", "pid", 5, &total);
  EXPECT_GE(total, 1u);
  EXPECT_LE(procs.size(), 5u);
  EXPECT_TRUE(procs.isArray());
}

namespace {

struct TwoDbFilesGuard {
  TwoDbFilesGuard(Db *aDb, Db *bDb, const std::string &p) : a(aDb), b(bDb), path(p) {}
  Db *a = nullptr;
  Db *b = nullptr;
  std::string path;
  ~TwoDbFilesGuard() {
    if (b) b->close();
    if (a) a->close();
    for (const char *suffix : {"", "-wal", "-shm"}) ::unlink((path + suffix).c_str());
  }
};

int64_t pragmaIntValue(Db &d, const std::string &name) {
  auto rows = d.query("PRAGMA " + name);
  if (rows.empty() || rows[0].cols.empty()) return -1;
  try {
    return std::stoll(rows[0].cols.begin()->second);
  } catch (...) {
    return -1;
  }
}

std::string pragmaTextValue(Db &d, const std::string &name) {
  auto rows = d.query("PRAGMA " + name);
  return rows.empty() || rows[0].cols.empty() ? "" : rows[0].cols.begin()->second;
}

} // namespace

TEST(PanelStore, MonitorTimeIndexMigrationIsIdempotent) {
  ensureDb();
  ASSERT_GE(schemaVersion(), 18);
  const auto columns = db().query("PRAGMA index_info(idx_monitor_t)");
  ASSERT_EQ(columns.size(), 1u);
  EXPECT_EQ(columns.front().get("name"), "t");

  runMigrations();
  const auto indexes = db().query("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='monitor' "
                                  "AND name='idx_monitor_t'");
  EXPECT_EQ(indexes.size(), 1u);
}

TEST(PanelMonitor, IndexUpgradeAndPruneWithDuplicateTimestamps) {
  ensureDb();
  const char *migration = nullptr;
  for (const auto &step : migrations())
    if (step.version == 18) migration = step.sql;
  ASSERT_NE(migration, nullptr);

  // Shadow the main table on this connection without changing its schema.
  db().exec("CREATE TEMP TABLE monitor(t INTEGER)");
  struct DropTempMonitor {
    ~DropTempMonitor() { EXPECT_NO_THROW(db().exec("DROP TABLE temp.monitor")); }
  } cleanup;
  db().exec("INSERT INTO temp.monitor VALUES(11),(9),(10),(9),(9),(8)");
  db().exec(migration);
  db().exec(migration);
  EXPECT_EQ(db().query("PRAGMA temp.index_info(idx_monitor_t)").size(), 1u);
  EXPECT_EQ(pruneMonitorHistory(kMonitorRetentionSec + 10, 2, 1), 2);
  const auto remaining = db().query("SELECT t FROM temp.monitor ORDER BY t");
  ASSERT_EQ(remaining.size(), 4u);
  EXPECT_EQ(remaining[0].getInt("t"), 9);
  EXPECT_EQ(remaining[1].getInt("t"), 9);
  EXPECT_EQ(remaining[2].getInt("t"), 10);
  EXPECT_EQ(remaining[3].getInt("t"), 11);
}

TEST(PanelDb, WalPragmasAndPassiveCheckpoint) {
  static int seq = 0;
  const std::string path =
      "/tmp/wushang-db-wal-test-" + std::to_string(::getpid()) + "-" + std::to_string(seq++) + ".db";
  Db localDb, secondDb;
  TwoDbFilesGuard guard(&localDb, &secondDb, path);

  sqlite3 *raw = nullptr;
  ASSERT_EQ(sqlite3_open(path.c_str(), &raw), SQLITE_OK);
  ASSERT_EQ(sqlite3_exec(raw,
                         "PRAGMA journal_mode=DELETE;"
                         "CREATE TABLE monitor(t INTEGER PRIMARY KEY,cpu REAL,mem REAL,net_in REAL,net_out REAL,"
                         "load REAL,io_read REAL,io_write REAL);",
                         nullptr, nullptr, nullptr),
            SQLITE_OK);
  ASSERT_EQ(sqlite3_close(raw), SQLITE_OK);

  std::string err;
  ASSERT_TRUE(localDb.open(path, err)) << err;
  EXPECT_EQ(pragmaTextValue(localDb, "journal_mode"), "wal");
  EXPECT_EQ(pragmaIntValue(localDb, "synchronous"), 1);
  EXPECT_GE(pragmaIntValue(localDb, "busy_timeout"), 10000);
  EXPECT_EQ(pragmaIntValue(localDb, "journal_size_limit"), 1048576);
  EXPECT_EQ(pragmaIntValue(localDb, "cache_size"), -4096);
  EXPECT_EQ(pragmaIntValue(localDb, "wal_autocheckpoint"), 200);

  bool insideTxnCheckpoint = true;
  localDb.transaction([&] { insideTxnCheckpoint = localDb.checkpointWal(); });
  EXPECT_FALSE(insideTxnCheckpoint);

  localDb.transaction([&] {
    for (int i = 0; i < 500; ++i) {
      localDb.insert("INSERT INTO monitor(t,cpu,mem,net_in,net_out,load,io_read,io_write) VALUES(?,?,1,1,1,1,1,1)",
                     {std::to_string(100000 + i), "10.5"});
    }
  });
  EXPECT_TRUE(localDb.checkpointWal());

  ASSERT_TRUE(secondDb.open(path, err)) << err;
  EXPECT_EQ(pragmaTextValue(secondDb, "journal_mode"), "wal");
  EXPECT_EQ(pragmaIntValue(secondDb, "synchronous"), 1);
  EXPECT_GE(pragmaIntValue(secondDb, "busy_timeout"), 10000);
  EXPECT_EQ(pragmaIntValue(secondDb, "journal_size_limit"), 1048576);

  secondDb.insert("INSERT INTO monitor(t,cpu,mem,net_in,net_out,load,io_read,io_write) VALUES(999999,1,1,1,1,1,1,1)");
  EXPECT_EQ(localDb.query("SELECT count(*) AS c FROM monitor WHERE t<=100499 OR t=999999")[0].getInt("c"), 501);

  localDb.close();
  EXPECT_FALSE(localDb.checkpointWal());
  secondDb.close();
}

TEST(PanelMonitor, RetentionBoundedBatchesAndHistoryBounds) {
  ensureDb();
  db().exec("DELETE FROM monitor");
  const int64_t now = util::nowSec();
  const int64_t cutoff = now - kMonitorRetentionSec;
  const std::string cutoffStr = std::to_string(cutoff);

  auto monitorCount = [](const std::string &where = std::string()) -> int64_t {
    const std::string sql = "SELECT count(*) AS c FROM monitor" + (where.empty() ? "" : " WHERE " + where);
    auto rows = db().query(sql);
    return rows.empty() ? -1 : rows[0].getInt("c");
  };

  db().insert("WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t WHERE n<4500) "
              "INSERT INTO monitor(t,cpu,mem,net_in,net_out,load,io_read,io_write) "
              "SELECT ?1-n,12.5,1000,1,2,0.5,1,2 FROM t",
              {cutoffStr});
  db().insert("INSERT INTO monitor(t,cpu,mem,net_in,net_out,load,io_read,io_write) VALUES(?1,12.5,1000,1,2,0.5,1,2)",
              {cutoffStr});
  db().insert("WITH RECURSIVE t(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM t WHERE n<359) "
              "INSERT INTO monitor(t,cpu,mem,net_in,net_out,load,io_read,io_write) "
              "SELECT ?1-n*30,12.5,1000,1,2,0.5,1,2 FROM t",
              {std::to_string(now)});
  db().insert("INSERT INTO monitor(t,cpu,mem,net_in,net_out,load,io_read,io_write) VALUES(?1,12.5,1000,1,2,0.5,1,2)",
              {std::to_string(now + 600)});

  ASSERT_EQ(monitorCount(), 4862);
  EXPECT_EQ(pruneMonitorHistory(now, 0, 10), 0);
  EXPECT_EQ(pruneMonitorHistory(now, 128, 0), 0);
  EXPECT_EQ(monitorCount(), 4862);

  auto expectRangeSearch = [](const std::string &sql, const std::vector<std::string> &params) {
    std::string plan;
    for (const auto &row : db().query("EXPLAIN QUERY PLAN " + sql, params))
      plan += row.get("detail") + "\n";
    EXPECT_NE(plan.find("SEARCH monitor"), std::string::npos) << plan;
    EXPECT_EQ(plan.find("SCAN monitor"), std::string::npos) << plan;
    EXPECT_EQ(plan.find("TEMP B-TREE"), std::string::npos) << plan;
  };
  expectRangeSearch("SELECT t,rowid AS id FROM monitor WHERE t < ? ORDER BY t,rowid LIMIT 1 OFFSET ?", {cutoffStr, "128"});
  expectRangeSearch("DELETE FROM monitor WHERE (t,rowid) < (?,?)", {cutoffStr, cutoffStr});
  expectRangeSearch("DELETE FROM monitor WHERE t < ?", {cutoffStr});

  expectRangeSearch("SELECT t,cpu,mem,net_in,net_out,load,io_read,io_write FROM monitor WHERE t>=? AND t<=? ORDER BY t",
                    {std::to_string(now - 1800), std::to_string(now)});

  EXPECT_EQ(pruneMonitorHistory(now, 512, 3), 1536);
  EXPECT_EQ(monitorCount("t < " + cutoffStr), 4500 - 1536);
  EXPECT_EQ(monitorCount(), 4862 - 1536);
  EXPECT_EQ(monitorCount("t = " + cutoffStr), 1) << "exact retention boundary must be kept";
  EXPECT_EQ(monitorCount("t > " + cutoffStr), 361);

  EXPECT_EQ(pruneMonitorHistory(now, 512, 64), 2964);
  EXPECT_EQ(monitorCount("t < " + cutoffStr), 0);
  EXPECT_EQ(monitorCount(), 362);
  EXPECT_EQ(monitorCount("t = " + cutoffStr), 1);
  EXPECT_EQ(monitorCount("t > " + cutoffStr), 361);
  EXPECT_EQ(pruneMonitorHistory(now), 0);

  const int64_t beforeRaw = util::nowSec();
  Json raw = historyJson(30, 0);
  const int64_t afterRaw = util::nowSec();
  ASSERT_GT(raw.size(), 0u);
  int64_t prevRawT = 0;
  for (size_t i = 0; i < raw.size(); ++i) {
    const int64_t t = raw[i].at("t").asInt();
    EXPECT_GE(t, beforeRaw - 30 * 60);
    EXPECT_LE(t, afterRaw);
    if (i > 0) EXPECT_GT(t, prevRawT);
    prevRawT = t;
  }

  const int64_t beforeDs = util::nowSec();
  Json ds = historyJson(30 * 24 * 60, 120);
  const int64_t afterDs = util::nowSec();
  EXPECT_GT(ds.size(), 0u);
  EXPECT_LE(ds.size(), 122u);
  int64_t prevDsT = 0;
  for (size_t i = 0; i < ds.size(); ++i) {
    const int64_t t = ds[i].at("t").asInt();
    EXPECT_LE(t, afterDs);
    if (i > 0) EXPECT_GT(t, prevDsT);
    prevDsT = t;
  }

  EXPECT_TRUE(historyJson(0, 10).isArray());
  Json huge = historyJson(std::numeric_limits<int>::max(), 50);
  EXPECT_TRUE(huge.isArray());
  EXPECT_LE(huge.size(), 52u);
  EXPECT_TRUE(historyJson(std::numeric_limits<int>::min(), 50).isArray());

  db().exec("DELETE FROM monitor");
}

TEST(PanelMonitor, RetentionPruneWithPinnedReaderAndConcurrentWriter) {
  ensureDb();
  db().exec("DELETE FROM monitor");
  std::string dbFile;
  for (const auto &r : db().query("PRAGMA database_list"))
    if (r.get("name") == "main") dbFile = r.get("file");
  ASSERT_FALSE(dbFile.empty());

  const int64_t now = util::nowSec();
  const int64_t cutoff = now - kMonitorRetentionSec;
  const std::string cutoffStr = std::to_string(cutoff);
  db().insert("WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t WHERE n<5000) "
              "INSERT INTO monitor(t,cpu,mem,net_in,net_out,load,io_read,io_write) "
              "SELECT ?1-n,12.5,1000,1,2,0.5,1,2 FROM t",
              {cutoffStr});
  db().insert("WITH RECURSIVE t(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM t WHERE n<499) "
              "INSERT INTO monitor(t,cpu,mem,net_in,net_out,load,io_read,io_write) "
              "SELECT ?1-1000-n,12.5,1000,1,2,0.5,1,2 FROM t",
              {std::to_string(now)});

  sqlite3 *reader = nullptr;
  struct RawHandleGuard {
    sqlite3 **slot;
    ~RawHandleGuard() {
      if (*slot) sqlite3_close(*slot);
    }
  } readerGuard{&reader};

  ASSERT_EQ(sqlite3_open_v2(dbFile.c_str(), &reader, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nullptr), SQLITE_OK);
  ASSERT_EQ(sqlite3_busy_timeout(reader, 0), SQLITE_OK); // zero busy timeout: prune must never lock readers out
  ASSERT_EQ(sqlite3_exec(reader, "BEGIN", nullptr, nullptr, nullptr), SQLITE_OK);

  auto readerCount = [&](long long &out) -> int {
    sqlite3_stmt *st = nullptr;
    if (sqlite3_prepare_v2(reader, "SELECT count(*) FROM monitor", -1, &st, nullptr) != SQLITE_OK) {
      if (st) sqlite3_finalize(st);
      return sqlite3_errcode(reader);
    }
    const int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) out = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return rc == SQLITE_ROW ? SQLITE_OK : rc;
  };

  long long snapshotBefore = 0;
  ASSERT_EQ(readerCount(snapshotBefore), SQLITE_OK);
  ASSERT_EQ(snapshotBefore, 5500);

  std::atomic<int> writerErrors{0};
  std::thread writerThread([&] {
    sqlite3 *w = nullptr;
    if (sqlite3_open_v2(dbFile.c_str(), &w, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
      if (w) sqlite3_close(w);
      ++writerErrors;
      return;
    }
    sqlite3_busy_timeout(w, 10000);
    sqlite3_exec(w, "PRAGMA synchronous=NORMAL;", nullptr, nullptr, nullptr);
    sqlite3_stmt *st = nullptr;
    if (sqlite3_prepare_v2(w,
                           "INSERT INTO monitor(t,cpu,mem,net_in,net_out,load,io_read,io_write) "
                           "VALUES(?1,10,20,30,40,1,50,60)",
                           -1, &st, nullptr) != SQLITE_OK) {
      ++writerErrors;
      if (st) sqlite3_finalize(st);
      sqlite3_close(w);
      return;
    }
    for (int i = 0; i < 300; ++i) {
      sqlite3_reset(st);
      sqlite3_bind_int64(st, 1, now - i);
      if (sqlite3_step(st) != SQLITE_DONE) ++writerErrors;
      if (i % 5 == 0) std::this_thread::sleep_for(std::chrono::microseconds(500));
    }
    sqlite3_finalize(st);
    if (sqlite3_close(w) != SQLITE_OK) ++writerErrors;
  });

  int64_t pruned = -1;
  std::string pruneError;
  try {
    pruned = pruneMonitorHistory(now, 128, 200);
  } catch (const std::exception &e) {
    pruneError = e.what();
  }
  writerThread.join();

  EXPECT_EQ(pruned, 5000) << pruneError;
  EXPECT_EQ(writerErrors.load(), 0);

  long long duringOldSnapshot = -1;
  EXPECT_EQ(readerCount(duringOldSnapshot), SQLITE_OK);
  EXPECT_EQ(duringOldSnapshot, 5500) << "pinned reader must keep its consistent pre-prune snapshot";

  ASSERT_EQ(sqlite3_exec(reader, "COMMIT", nullptr, nullptr, nullptr), SQLITE_OK);
  long long afterCommit = -1;
  EXPECT_EQ(readerCount(afterCommit), SQLITE_OK);
  EXPECT_EQ(afterCommit, 800) << "expected 500 seeded recent + 300 concurrent writer rows, 0 expired";
  EXPECT_EQ(pruneMonitorHistory(now), 0);
  EXPECT_TRUE(db().checkpointWal());

  EXPECT_EQ(sqlite3_close(reader), SQLITE_OK);
  reader = nullptr;
  db().exec("DELETE FROM monitor");
}

TEST(PanelMonitor, VisibilityAndDashboardSubscriptionCadence) {
  agent::setDashboardSubscriptionHook(notifyMonitorCadence);
  updatePanelPresence("tab-vis-1", false);
  EXPECT_EQ(agent::activeDashboardSubscriptions(), 0u);
  EXPECT_FALSE(monitorIsActiveCadence());

  updatePanelPresence("tab-vis-1", true);
  EXPECT_TRUE(monitorIsActiveCadence());
  updatePanelPresence("tab-vis-1", false);
  EXPECT_FALSE(monitorIsActiveCadence());

  {
    agent::Collector c;
    ws2::Subscription sub;
    sub.add_topics("processes");
    sub.set_seconds(3);
    c.subscribe(sub);
    EXPECT_GE(agent::activeDashboardSubscriptions(), 1u);
    EXPECT_TRUE(monitorIsActiveCadence());
  }
  EXPECT_EQ(agent::activeDashboardSubscriptions(), 0u);
  EXPECT_FALSE(monitorIsActiveCadence());
  agent::setDashboardSubscriptionHook({});
}

TEST(PanelRouter, StaticAndParamDispatchParity) {
  Router r;
  r.add("GET", "/api/t/static", [](Request &) { return Response::text("get-static"); }, false);
  r.add("POST", "/api/t/static", [](Request &) { return Response::text("post-static"); }, false);
  r.add("GET", "/api/t/:id/item", [](Request &req) { return Response::text("id=" + req.param("id")); }, false);
  r.add("DELETE", "/api/t/:id/sub/:sub",
        [](Request &req) { return Response::text(req.param("id") + ":" + req.param("sub")); }, false);

  Request req;
  Response resp;
  bool matched = false;

  req.method = "GET";
  req.path = "/api/t/static";
  ASSERT_TRUE(r.dispatch(req, resp, matched));
  EXPECT_TRUE(matched);
  EXPECT_EQ(resp.status, 200);
  EXPECT_EQ(resp.body, "get-static");

  req.method = "POST";
  req.path = "/api/t/static";
  ASSERT_TRUE(r.dispatch(req, resp, matched));
  EXPECT_EQ(resp.body, "post-static");

  req.method = "DELETE";
  req.path = "/api/t/static";
  ASSERT_TRUE(r.dispatch(req, resp, matched));
  EXPECT_TRUE(matched);
  EXPECT_EQ(resp.status, 405);

  req.method = "GET";
  req.path = "/api/t/abc123/item";
  ASSERT_TRUE(r.dispatch(req, resp, matched));
  EXPECT_EQ(resp.status, 200);
  EXPECT_EQ(resp.body, "id=abc123");

  req.method = "DELETE";
  req.path = "/api/t/42/sub/xyz";
  ASSERT_TRUE(r.dispatch(req, resp, matched));
  EXPECT_EQ(resp.status, 200);
  EXPECT_EQ(resp.body, "42:xyz");

  req.method = "GET";
  req.path = "/api/t/unknown/route/here";
  EXPECT_FALSE(r.dispatch(req, resp, matched));
  EXPECT_FALSE(matched);
}

TEST(PanelHttp, StreamingUploadWritesToDiskWithoutBuffering) {
  int probe = ::socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(probe, 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  ASSERT_EQ(::bind(probe, reinterpret_cast<sockaddr *>(&addr), sizeof addr), 0);
  socklen_t alen = sizeof addr;
  ASSERT_EQ(::getsockname(probe, reinterpret_cast<sockaddr *>(&addr), &alen), 0);
  const int port = ntohs(addr.sin_port);
  ::close(probe);

  const std::string tmpDir = "/tmp/wushang-test-upload-" + std::to_string(::getpid());
  std::filesystem::remove_all(tmpDir);

  std::string observedPath;
  bool observedEmptyBody = false;
  off_t observedSize = -1;

  HttpServer server;
  server.setStreamCheck([&](Request &req, Response &, std::string &dirOut) {
    if (req.method == "POST" && req.path == "/upload") {
      dirOut = tmpDir;
      return true;
    }
    return false;
  });
  server.setHandler([&](Request &req) {
    observedEmptyBody = req.body.empty();
    observedPath = req.body_file;
    struct stat st{};
    if (!req.body_file.empty() && ::stat(req.body_file.c_str(), &st) == 0) observedSize = st.st_size;
    return Response::ok();
  });
  std::string err;
  ASSERT_TRUE(server.start("127.0.0.1", port, "", "", err)) << err;

  const size_t payloadSize = 2u * 1024u * 1024u;
  int sock = ::socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(sock, 0);
  ASSERT_EQ(::connect(sock, reinterpret_cast<sockaddr *>(&addr), sizeof addr), 0);
  std::string hdr = "POST /upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: " +
                    std::to_string(payloadSize) + "\r\nConnection: close\r\n\r\n";
  ASSERT_EQ(::send(sock, hdr.data(), hdr.size(), 0), ssize_t(hdr.size()));
  std::string chunk(65536, 'Z');
  size_t sent = 0;
  while (sent < payloadSize) {
    size_t want = std::min(chunk.size(), payloadSize - sent);
    ssize_t n = ::send(sock, chunk.data(), want, 0);
    ASSERT_GT(n, 0);
    sent += size_t(n);
  }
  char respBuf[1024];
  ssize_t got = ::recv(sock, respBuf, sizeof respBuf - 1, 0);
  ::close(sock);
  ASSERT_GT(got, 0);
  respBuf[got] = '\0';
  EXPECT_NE(std::string(respBuf).find("200 OK"), std::string::npos);

  EXPECT_TRUE(observedEmptyBody);
  EXPECT_FALSE(observedPath.empty());
  EXPECT_EQ(observedSize, off_t(payloadSize));

  // Give TempFileGuard a brief moment to unlink after response write completes.
  for (int i = 0; i < 50 && std::filesystem::exists(observedPath); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_FALSE(std::filesystem::exists(observedPath));

  server.stop();
  std::filesystem::remove_all(tmpDir);
}

TEST(PanelWebAssets, PrecompressedGzipRoundTrip) {
  std::string sample;
  for (int i = 0; i < 200; ++i) sample += "wushang-panel-static-asset-payload-" + std::to_string(i) + "\n";

  z_stream dz{};
  ASSERT_EQ(deflateInit2(&dz, 9, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY), Z_OK);
  std::string gz(deflateBound(&dz, uLong(sample.size())), '\0');
  dz.next_in = reinterpret_cast<Bytef *>(sample.data());
  dz.avail_in = uInt(sample.size());
  dz.next_out = reinterpret_cast<Bytef *>(gz.data());
  dz.avail_out = uInt(gz.size());
  ASSERT_EQ(deflate(&dz, Z_FINISH), Z_STREAM_END);
  gz.resize(size_t(dz.total_out));
  deflateEnd(&dz);
  EXPECT_LT(gz.size(), sample.size());

  z_stream iz{};
  ASSERT_EQ(inflateInit2(&iz, 15 + 16), Z_OK);
  std::string out(sample.size(), '\0');
  iz.next_in = reinterpret_cast<Bytef *>(gz.data());
  iz.avail_in = uInt(gz.size());
  iz.next_out = reinterpret_cast<Bytef *>(out.data());
  iz.avail_out = uInt(out.size());
  ASSERT_EQ(inflate(&iz, Z_FINISH), Z_STREAM_END);
  out.resize(size_t(iz.total_out));
  inflateEnd(&iz);
  EXPECT_EQ(out, sample);
}
