// Panel unit tests: crypto primitives, secret redaction and entry validation.
#include "audit.hpp"
#include "auth.hpp"
#include "crypto.hpp"
#include "migrations.hpp"
#include "store.hpp"
#include "tasks/tasks.hpp"
#include "util.hpp"
#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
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

