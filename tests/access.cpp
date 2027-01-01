#include "access_ip.hpp"
#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
#include <fstream>
#include <mutex>
#include <random>
#include <stdexcept>
#include <thread>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#endif
using namespace agent::accessip;
using namespace agent;

TEST(AccessWorker, IdleStopAndImmediateRestart) {
  accessip::configure({});
  for (int i = 0; i < 16; ++i) {
    std::jthread worker(accessip::run);
    if (i % 2) std::this_thread::sleep_for(std::chrono::milliseconds(2));
    EXPECT_TRUE(worker.request_stop());
    EXPECT_FALSE(worker.request_stop());
    worker.join();
    EXPECT_FALSE(worker.joinable());
  }
}

class Access : public testing::Test {
protected:
  fs::path dir = fs::temp_directory_path() / ("wushang-ip-" + std::to_string(std::random_device{}()));
  Cancel never = []() { return false; };
  void SetUp() override { ASSERT_TRUE(fs::create_directory(dir)); }
  void TearDown() override { fs::remove_all(dir); }
};

TEST_F(Access, DiscoveryIncrementalRotationAndRestart) {
  auto log = dir / "web.txt";
  std::ofstream(dir / "nginx.conf")
      << "http { log_format site '$host $remote_addr - $request'; include *.inc; }";
  std::ofstream(dir / "site.inc") << "access_log web.txt site;";
  std::ofstream(log) << "site 8.8.8.8 - [17/Dec/2026:08:32:15 +0800] GET\nsite 8.8.8.8";
  std::ofstream(dir / "httpd.conf") << "CustomLog apache.txt combined\n";
  std::ofstream(dir / "apache.txt") << "::ffff:8.8.8.8 - [17/Dec/2026:08:32:16 +0800] GET\n";
  fs::create_directories(dir / "iis/W3SVC1");
  std::ofstream(dir / "applicationHost.config")
      << "<configuration><system.applicationHost><sites><site><logFile directory=\"" << utf8(dir / "iis")
      << "\"/></site></sites></system.applicationHost></configuration>";
  auto iis = dir / "iis/W3SVC1/u_ex261217.log";
  std::ofstream(iis)
      << "#Fields: date time s-ip c-ip cs-method\n2026-12-17 00:32:15 8.8.8.8 2001:4860::1 GET\n";
  std::ofstream(dir / "access.log.gz") << "4.4.4.4 bad\n";
  std::ofstream(dir / "error.log") << "4.4.4.4 bad\n";
  std::ofstream(dir / "bt.log") << "127.0.0.1 get\n";
  std::set<string> paths = {utf8(dir / "nginx.conf"), utf8(dir / "applicationHost.config"),
                            utf8(dir / "httpd.conf"), utf8(dir)};
  {
    Store db(dir);
    EXPECT_FALSE(db.scan(paths, never, false));
    auto result = db.batch(0);
    ASSERT_EQ(result.rows_size(), 3);
    Query q(db.db, "SELECT visits,first_seen FROM access_ips WHERE ip='8.8.8.8'");
    ASSERT_TRUE(q.start());
    EXPECT_EQ(q.num(), 2);
    EXPECT_EQ(q.num(1), 1797467535);
  }
  Store db(dir);
  auto cursor = db.number("sequence");
  db.scan(paths, never, false);
  EXPECT_EQ(db.batch(cursor).rows_size(), 0);
  std::ofstream(iis, std::ios::app) << "2026-12-17 00:32:16 8.8.8.8 2001:4860::1 GET\n";
  std::ofstream(log, std::ios::app) << " - POST\n";
  fs::rename(log, dir / "web.txt.1");
  std::ofstream(log) << "site 8.8.8.8 - POST\n";
  db.scan(paths, never, false);
  auto change = db.batch(cursor);
  ASSERT_EQ(change.rows_size(), 2);
  for (auto &row : change.rows())
    EXPECT_EQ(row.visits(), row.ip() == "8.8.8.8" ? 4 : 2);
  std::ofstream(log) << "site 10.0.0.1\n";
  db.scan(paths, never, false);
  auto result = db.batch(0);
  ASSERT_EQ(result.rows_size(), 4);
  EXPECT_EQ(result.rows(3).region(), "内网 / 本机");
  // Keep only the W3C field declaration from the original fixture.
  {
    std::ifstream input(iis, std::ios::binary);
    string firstLine;
    ASSERT_TRUE(std::getline(input, firstLine));
    input.close();
    fs::resize_file(iis, firstLine.size() + 1);
  }
  string warning;
  EXPECT_FALSE(db.scan({utf8(iis)}, never, false, &warning));
  EXPECT_TRUE(warning.empty());
}
TEST_F(Access, FormatWarningSurvivesRestartAndClearsOnRecovery) {
  auto bad = dir / "access.log";
  std::ofstream(bad) << "unrecognized-record 192.0.2.10\n";
  std::ofstream(dir / "empty.log");
  std::ofstream(dir / "good.log") << "192.0.2.1 - - [17/Dec/2026:08:32:15 +0800] \"GET / HTTP/1.1\" 200 12\n";
  std::set<string> paths{utf8(dir)};
  const string expected = "部分日志无法读取或格式不支持（格式不匹配 1：access.log）";
  string warning;
  {
    Store db(dir);
    EXPECT_TRUE(db.scan(paths, never, false, &warning));
    EXPECT_EQ(warning, expected);
    EXPECT_EQ(db.number("sequence"), 1);
    // Simulate pre-diagnostics cursors. Rechecking must not count old visits twice.
    db.exec("DELETE FROM log_formats");
    EXPECT_TRUE(db.scan(paths, never, false, &warning));
    EXPECT_EQ(warning, expected);
    EXPECT_EQ(db.number("sequence"), 1);
  }
  Store db(dir);
  EXPECT_TRUE(db.scan(paths, never, false, &warning));
  EXPECT_EQ(warning, expected);
  std::ofstream(bad, std::ios::app) << "192.0.2.2 - GET\nunrecognized-record\n";
  EXPECT_FALSE(db.scan(paths, never, false, &warning));
  EXPECT_TRUE(warning.empty());
  EXPECT_EQ(db.number("sequence"), 2);
  std::ofstream(bad, std::ios::app) << "isolated-malformed-row\n";
  EXPECT_FALSE(db.scan(paths, never, false, &warning));
  EXPECT_TRUE(warning.empty());
  std::ofstream(bad) << "new-unrecognized-file\n";
  EXPECT_TRUE(db.scan(paths, never, false, &warning));
  EXPECT_EQ(warning, expected);
  fs::resize_file(bad, 0);
  EXPECT_FALSE(db.scan(paths, never, false, &warning));
  EXPECT_TRUE(warning.empty());
}

TEST_F(Access, EmptyAndIncompleteLogsAreQuiet) {
  Store db(dir);
  std::ofstream(dir / "empty.log");
  std::ofstream(dir / "blank.log") << "  \n\t\n";
  std::ofstream(dir / "access.log") << "192.0.";
  string warning;
  EXPECT_FALSE(db.scan({utf8(dir)}, never, false, &warning));
  EXPECT_TRUE(warning.empty());
  std::ofstream(dir / "access.log", std::ios::app) << "2.3 GET\n";
  EXPECT_FALSE(db.scan({utf8(dir)}, never, false, &warning));
  EXPECT_TRUE(warning.empty());
  EXPECT_EQ(db.number("sequence"), 1);
}

TEST_F(Access, FormatWarningCountsFilesOnceAndCapsDistinctBasenames) {
  Store db(dir);
  std::set<string> paths{utf8(dir), utf8(dir / "*.log")};
  for (auto name : {"a", "b"}) {
    fs::create_directory(dir / name);
    std::ofstream(dir / name / "access.log") << "bad\nbad\n";
    paths.insert(utf8(dir / name));
  }
  for (int i = 100; i < 198; ++i)
    std::ofstream(dir / ("broken" + std::to_string(i) + ".log")) << "bad\n";
  string warning;
  EXPECT_TRUE(db.scan(paths, never, false, &warning));
  EXPECT_EQ(warning, "部分日志无法读取或格式不支持（格式不匹配 100：access.log、broken100.log、broken101.log）");
  EXPECT_LE(warning.size(), 240u);
  EXPECT_FALSE(db.scan({}, never, false, &warning));
  EXPECT_TRUE(warning.empty());
  Query cached(db.db, "SELECT count(*) FROM log_formats");
  ASSERT_TRUE(cached.start());
  EXPECT_EQ(cached.num(), 0);
}

TEST_F(Access, UnsafeBasenamesAreCountedButNeverShown) {
  Store db(dir);
  for (string name : {"site-192.0.2.45.log", "not simple.log", "very-long-filename-that-exceeds-the-limit.log"})
    std::ofstream(dir / name) << "bad\n";
  string warning;
  EXPECT_TRUE(db.scan({utf8(dir)}, never, false, &warning));
  EXPECT_EQ(warning, "部分日志无法读取或格式不支持（格式不匹配 3）");
}

TEST_F(Access, ConfigAndDirectoryWarningsAreDistinct) {
  Store db(dir);
  auto iis = dir / "applicationHost.config";
  auto large = dir / "big.conf";
  std::ofstream(iis) << "<configuration>";
  std::ofstream(large) << "x";
  fs::resize_file(large, 8 * 1024 * 1024 + 1);
  auto missing = dir / "missing";
  std::set<string> paths{utf8(iis), utf8(large), utf8(dir / "missing.conf"),
                         utf8(missing / "*.log"), utf8(missing / "*access*")};
  string warning;
  EXPECT_TRUE(db.scan(paths, never, false, &warning));
  EXPECT_EQ(warning, "部分日志无法读取或格式不支持（配置错误 2：applicationHost.config、missing.conf；"
                     "目录错误 1；配置过大 1：big.conf）");
}

TEST_F(Access, UnsupportedConfiguredLayoutIsCountedOnce) {
  Store db(dir);
  std::ofstream(dir / "nginx.conf")
      << "log_format short '$request'; access_log trap80.log short; access_log trap80.log short;";
  std::ofstream(dir / "trap80.log") << "192.0.2.3 GET\n";
  string warning;
  EXPECT_TRUE(db.scan({utf8(dir), utf8(dir / "nginx.conf")}, never, false, &warning));
  EXPECT_EQ(warning, "部分日志无法读取或格式不支持（格式不匹配 1：trap80.log）");
  EXPECT_EQ(db.number("sequence"), 0);
}

TEST_F(Access, MalformedConfigDoesNotExposeItsContents) {
  Store db(dir);
  auto config = dir / "nginx.conf";
  std::ofstream(config) << "access_log; access_log 'unfinished-location";
  string warning;
  EXPECT_TRUE(db.scan({utf8(config)}, never, false, &warning));
  EXPECT_EQ(warning, "部分日志无法读取或格式不支持（配置错误 1：nginx.conf）");
}

#ifdef _WIN32
TEST_F(Access, LockedLogReportsOpenFailure) {
  Store db(dir);
  auto log = dir / "locked.log";
  std::ofstream(log) << "192.0.2.3 GET\n";
  auto handle = CreateFileW(log.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
  ASSERT_NE(handle, INVALID_HANDLE_VALUE);
  string warning;
  EXPECT_TRUE(db.scan({utf8(dir)}, never, false, &warning));
  CloseHandle(handle);
  EXPECT_EQ(warning, "部分日志无法读取或格式不支持（打开失败 1：locked.log）");
  EXPECT_FALSE(db.scan({utf8(dir)}, never, false, &warning));
  EXPECT_TRUE(warning.empty());
}
#endif

TEST_F(Access, LimitsPersistentAndChunked) {
  {
    Store db(dir);
    EXPECT_FALSE(db.force(999));
    EXPECT_FALSE(db.force(1000));
    EXPECT_TRUE(db.force(1001));
    db.set("forced", 0);
    db.exec("INSERT INTO attempts VALUES(1)");
    EXPECT_FALSE(db.force(999));
    EXPECT_TRUE(db.force(1000));
    EXPECT_EQ(decodeRegion(db.db, R"({"code":1,"ip_add":" 美国 "})"), "美国");
    EXPECT_TRUE(decodeRegion(db.db, "not JSON").empty());
    EXPECT_TRUE(decodeRegion(db.db, R"({"code":0,"ip_add":"xx"})").empty());
    EXPECT_EQ(prettyRegion("中国|上海|上海|电信|CN"), "中国 上海 电信");
  }
  Store db(dir);
  EXPECT_TRUE(db.force(0));
  db.exec("WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t WHERE n<1001) INSERT INTO access_ips "
          "SELECT n,1,'',1,1,n FROM t");
  auto a = db.batch(0);
  auto b = db.batch(a.cursor());
  auto c = db.batch(b.cursor());
  EXPECT_EQ(a.rows_size(), 500);
  EXPECT_EQ(b.rows_size(), 500);
  EXPECT_EQ(c.rows_size(), 1);
  AccessSettings s;
  Config cfg;
  cfg.credential = string(64, 'a');
  accessip::configure({cfg});
  EXPECT_FALSE(connect(cfg, s));
  s.set_enabled(true);
  s.set_revision("new");
  auto chan = connect(cfg, s);
  Frame f;
  *f.mutable_access_report() = a;
  chan->pending = f;
  EXPECT_TRUE(chan->take());
  EXPECT_FALSE(chan->take());
  AccessAck ack;
  ack.set_revision("old");
  ack.set_cursor(a.cursor());
  chan->ack(ack);
  EXPECT_TRUE(chan->pending);
  ack.set_revision("new");
  chan->ack(ack);
  EXPECT_FALSE(chan->pending);
  EXPECT_EQ(chan->confirmed, 500);
}
TEST_F(Access, DisconnectedPanelRetainsOfflinePreferenceUntilDisabledOrUnpaired) {
  {
    Store db(dir);
    EXPECT_EQ(db.policy({{"a", std::nullopt}, {"b", std::nullopt}}), Disabled);
    EXPECT_EQ(db.policy({{"a", Online}, {"b", Offline}}), Offline);
  }
  Store db(dir);
  EXPECT_EQ(db.policy({{"a", std::nullopt}, {"b", std::nullopt}}), Offline);
  EXPECT_EQ(db.policy({{"a", Online}, {"b", std::nullopt}}), Offline);
  EXPECT_EQ(db.policy({{"a", Online}}), Online);
  EXPECT_EQ(db.policy({{"a", Online}, {"b", Disabled}}), Online);
  EXPECT_EQ(db.policy({{"a", Disabled}, {"b", std::nullopt}}), Disabled);
}
TEST_F(Access, OfflinePinnedDatabases) {
  if (!std::getenv("WUSHANG_XDB_TEST"))
    GTEST_SKIP() << "optional real XDB fixtures";
  for (auto file : {"ip2region_v4.xdb", "ip2region_v6.xdb"})
    fs::copy_file(fs::current_path() / file, dir / file);
  Store db(dir);
  db.exec("INSERT INTO access_ips VALUES('8.8.8.8',3,'',1,1,1),('2001:4860:4860::8888',1,'',1,1,2)");
  db.set("sequence", 2);
  string state;
  resolve(db, dir, true, false, never, [&](auto value) { state = value; });
  EXPECT_EQ(state, "就绪");
  auto result = db.batch(2);
  ASSERT_EQ(result.rows_size(), 2);
  for (auto &row : result.rows())
    EXPECT_FALSE(row.region().empty());
}
TEST_F(Access, CopyTruncateAndPrivateAddresses) {
  Store db(dir);
  auto path = dir / "site.log";
  std::ofstream(path) << "10.0.0.1 test\n";
  std::set<string> paths{utf8(dir / "site.log*")};
  db.scan(paths, never, false);
  std::ofstream(path, std::ios::app) << "10.0.0.1 tail\n";
  fs::copy_file(path, dir / "site.log.1");
  std::ofstream(path) << "192.168.0.1 test\n";
  db.scan(paths, never, false);
  db.scan(paths, never, false);
  Query q(db.db, "SELECT sum(visits) FROM access_ips WHERE region<>''");
  ASSERT_TRUE(q.start());
  EXPECT_EQ(q.num(), 3);
  for (string ip :
       {"::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1", "100.64.0.1", "169.254.1.1", "2001:db8::1"}) {
    bool local = false;
    EXPECT_TRUE(normalizeIp(ip, local));
    EXPECT_TRUE(local);
  }
}
TEST_F(Access, LiveLookup) {
  if (!std::getenv("WUSHANG_LIVE_IP"))
    GTEST_SKIP() << "opt-in upstream check";
  Store db(dir);
  db.exec("INSERT INTO access_ips VALUES('8.8.8.8',1,'',1,1,1)");
  db.set("sequence", 1);
  resolve(db, dir, false, false, never, [](auto) {});
  EXPECT_EQ(db.batch(1).rows_size(), 1);
  EXPECT_GT(db.number("last_request"), 0);
}
TEST_F(Access, OfflineDownloadFailureAndSpace) {
  Store db(dir);
  db.exec("INSERT INTO access_ips VALUES('8.8.8.8',19,'',1,1,1)");
  db.set("sequence", 1);
  db.force(1001);
  std::ofstream(dir / "ip2region_v4.xdb") << "damaged";
  string state;
  auto status = [&](auto message) { state = message; };
  std::vector<string> calls;
  Download fake;
  fake.get = [&](auto &url, auto &out) {
    calls.push_back(url);
    out << "bad";
    return calls.size() == 1;
  };
  for (bool china : {true, false}) {
    calls.clear();
    resolve(db, dir, true, china, never, status, fake);
    ASSERT_EQ(calls.size(), 2);
    EXPECT_EQ(calls.front().starts_with("https://gh-proxy.com/"), china);
    EXPECT_EQ(calls.back().starts_with("https://gh-proxy.com/"), !china);
    EXPECT_FALSE(fs::exists(dir / "ip2region_v4.xdb.part"));
    EXPECT_NE(state.find("失败"), string::npos);
  }
  fake.space = [](auto &) { return 0; };
  calls.clear();
  resolve(db, dir, true, true, never, status, fake);
  EXPECT_TRUE(calls.empty());
  EXPECT_NE(state.find("空间不足"), string::npos);
  EXPECT_EQ(db.number("last_request"), 0);
  EXPECT_EQ(db.batch(0).rows(0).visits(), 19);
  EXPECT_TRUE(db.batch(0).rows(0).region().empty());
}

namespace {

int execRc(sqlite3 *handle, const char *sql) {
  char *msg = nullptr;
  int rc = sqlite3_exec(handle, sql, nullptr, nullptr, &msg);
  if (msg) sqlite3_free(msg);
  return rc;
}

int64_t scalarInt64(sqlite3 *handle, const char *sql) {
  sqlite3_stmt *st = nullptr;
  if (sqlite3_prepare_v2(handle, sql, -1, &st, nullptr) != SQLITE_OK) {
    std::string err = sqlite3_errmsg(handle);
    if (st) sqlite3_finalize(st);
    throw std::runtime_error(err);
  }
  int rc = sqlite3_step(st);
  if (rc != SQLITE_ROW) {
    std::string err = sqlite3_errmsg(handle);
    sqlite3_finalize(st);
    throw std::runtime_error(err);
  }
  int64_t value = sqlite3_column_int64(st, 0);
  sqlite3_finalize(st);
  return value;
}

std::string scalarText(sqlite3 *handle, const char *sql) {
  sqlite3_stmt *st = nullptr;
  if (sqlite3_prepare_v2(handle, sql, -1, &st, nullptr) != SQLITE_OK) {
    std::string err = sqlite3_errmsg(handle);
    if (st) sqlite3_finalize(st);
    throw std::runtime_error(err);
  }
  int rc = sqlite3_step(st);
  if (rc != SQLITE_ROW) {
    std::string err = sqlite3_errmsg(handle);
    sqlite3_finalize(st);
    throw std::runtime_error(err);
  }
  const unsigned char *txt = sqlite3_column_text(st, 0);
  std::string value = txt ? reinterpret_cast<const char *>(txt) : "";
  sqlite3_finalize(st);
  return value;
}

std::string queryPlanText(sqlite3 *handle, const char *sql) {
  sqlite3_stmt *st = nullptr;
  const std::string explainSql = std::string("EXPLAIN QUERY PLAN ") + sql;
  if (sqlite3_prepare_v2(handle, explainSql.c_str(), -1, &st, nullptr) != SQLITE_OK)
    throw std::runtime_error(sqlite3_errmsg(handle));
  std::string out;
  int rc;
  while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
    const unsigned char *txt = sqlite3_column_text(st, 3);
    if (txt) out += reinterpret_cast<const char *>(txt);
    out += '\n';
  }
  sqlite3_finalize(st);
  if (rc != SQLITE_DONE) throw std::runtime_error("explain step failed");
  return out;
}

} // namespace

TEST_F(Access, WalPragmasAndIndexes) {
  const std::string path = utf8(dir / "access.sqlite");
  {
    sqlite3 *raw = nullptr;
    ASSERT_EQ(sqlite3_open(path.c_str(), &raw), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(raw,
                           "PRAGMA journal_mode=DELETE;"
                           "PRAGMA synchronous=FULL;"
                           "CREATE TABLE access_ips(ip TEXT PRIMARY KEY,visits INTEGER,region TEXT,first_seen "
                           "INTEGER,last_seen INTEGER,seq INTEGER);"
                           "CREATE INDEX changes ON access_ips(seq);"
                           "INSERT INTO access_ips VALUES('198.51.100.9',4,'中国 上海',10,20,1);",
                           nullptr, nullptr, nullptr),
              SQLITE_OK);
    ASSERT_EQ(scalarText(raw, "PRAGMA journal_mode"), "delete");
    ASSERT_EQ(sqlite3_close(raw), SQLITE_OK);
  }

  {
    Store db(dir);
    EXPECT_EQ(scalarText(db.db, "PRAGMA journal_mode"), "wal");
    EXPECT_EQ(scalarInt64(db.db, "PRAGMA synchronous"), 1);
    EXPECT_GE(scalarInt64(db.db, "PRAGMA busy_timeout"), 10000);
    EXPECT_EQ(scalarInt64(db.db, "PRAGMA journal_size_limit"), 33554432);
    EXPECT_EQ(scalarInt64(db.db, "PRAGMA cache_size"), -4096);
    EXPECT_EQ(scalarInt64(
                  db.db, "SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN ('changes','pending')"),
              2);

    const std::string seqPlan =
        queryPlanText(db.db, "SELECT ip,visits,region,first_seen,last_seen,seq FROM access_ips WHERE seq>0 ORDER BY seq "
                             "LIMIT 500");
    EXPECT_NE(seqPlan.find("changes"), std::string::npos) << seqPlan;
    const std::string pendingPlan = queryPlanText(
        db.db, R"(SELECT ip FROM access_ips WHERE region='' AND (instr(ip,':')>0)=0 AND ip>'' ORDER BY ip LIMIT 256)");
    EXPECT_NE(pendingPlan.find("pending"), std::string::npos) << pendingPlan;
    const std::string ipPlan =
        queryPlanText(db.db, "SELECT visits,last_seen FROM access_ips WHERE ip='198.51.100.9'");
    EXPECT_EQ(ipPlan.find("SCAN"), std::string::npos) << ipPlan;
    EXPECT_NE(ipPlan.find("INDEX"), std::string::npos) << ipPlan;

    Store second(dir);
    EXPECT_EQ(scalarText(second.db, "PRAGMA journal_mode"), "wal");
    EXPECT_EQ(scalarInt64(second.db, "PRAGMA synchronous"), 1);
    EXPECT_GE(scalarInt64(second.db, "PRAGMA busy_timeout"), 10000);
    EXPECT_EQ(scalarInt64(second.db, "PRAGMA journal_size_limit"), 33554432);

    sqlite3 *reader = nullptr;
    ASSERT_EQ(sqlite3_open_v2(path.c_str(), &reader, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nullptr),
              SQLITE_OK);
    EXPECT_EQ(scalarInt64(reader, "SELECT visits FROM access_ips WHERE ip='198.51.100.9'"), 4);
    EXPECT_EQ(sqlite3_close(reader), SQLITE_OK);
  }

  Store reopened(dir);
  EXPECT_EQ(scalarText(reopened.db, "PRAGMA journal_mode"), "wal");
  EXPECT_EQ(scalarInt64(reopened.db, "PRAGMA synchronous"), 1);
}

TEST_F(Access, WalReadersSurviveWriterAndPassiveCheckpoint) {
  const std::string path = utf8(dir / "access.sqlite");
  Store writer(dir);
  ASSERT_EQ(execRc(writer.db, "INSERT INTO access_ips VALUES('192.0.2.1',1,'',1,1,1),('192.0.2.2',1,'',1,1,2)"),
            SQLITE_OK);

  sqlite3 *reader = nullptr;
  ASSERT_EQ(sqlite3_open_v2(path.c_str(), &reader, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nullptr),
            SQLITE_OK);
  ASSERT_EQ(sqlite3_busy_timeout(reader, 0), SQLITE_OK); // zero busy timeout: any lock conflict fails immediately

  ASSERT_EQ(execRc(writer.db, "BEGIN IMMEDIATE"), SQLITE_OK);
  ASSERT_EQ(execRc(writer.db, "INSERT INTO access_ips VALUES('192.0.2.3',1,'',1,1,3)"), SQLITE_OK);
  const auto start = std::chrono::steady_clock::now();
  EXPECT_EQ(scalarInt64(reader, "SELECT count(*) FROM access_ips"), 2);
  EXPECT_LT(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count(),
            1000);
  EXPECT_EQ(execRc(writer.db, "COMMIT"), SQLITE_OK);

  ASSERT_EQ(execRc(reader, "BEGIN"), SQLITE_OK);
  EXPECT_EQ(scalarInt64(reader, "SELECT count(*) FROM access_ips"), 3);

  ASSERT_EQ(execRc(writer.db,
                   "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t WHERE n<50) "
                   "INSERT INTO access_ips SELECT printf('203.0.113.%d',n),1,'',1,1,n+100 FROM t"),
            SQLITE_OK);
  int logFrames = -1, ckptFrames = -1;
  const auto ckptStart = std::chrono::steady_clock::now();
  const int ckptRc = sqlite3_wal_checkpoint_v2(writer.db, nullptr, SQLITE_CHECKPOINT_PASSIVE, &logFrames, &ckptFrames);
  const auto ckptMs =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - ckptStart).count();
  EXPECT_EQ(ckptRc, SQLITE_OK);
  EXPECT_LT(ckptMs, 1000);
  EXPECT_GT(logFrames, 0);
  EXPECT_GE(ckptFrames, 0);
  EXPECT_LE(ckptFrames, logFrames);

  EXPECT_EQ(scalarInt64(reader, "SELECT count(*) FROM access_ips"), 3);
  EXPECT_EQ(execRc(reader, "COMMIT"), SQLITE_OK);
  EXPECT_EQ(scalarInt64(reader, "SELECT count(*) FROM access_ips"), 53);
  EXPECT_EQ(sqlite3_close(reader), SQLITE_OK);
}

TEST_F(Access, ConcurrentReadersWritersZeroBusy) {
  constexpr int kWriters = 2;
  constexpr int kReaders = 4;
  constexpr int kRounds = 100;
  constexpr int kIpsPerRound = 8;
  {
    Store seed(dir);
    EXPECT_EQ(scalarText(seed.db, "PRAGMA journal_mode"), "wal");
  }

  std::atomic<bool> go{false};
  std::atomic<int> writersDone{0};
  std::atomic<int> lockErrors{0}, otherErrors{0}, snapshotRegressions{0}, checkpointCount{0};
  std::atomic<int> committed0{0}, committed1{0};
  std::atomic<long long> readerQueries{0}, seqSource{1000000};
  std::mutex errMu;
  std::string firstError;

  auto recordMsg = [&](const char *ctx, const std::string &msg) {
    ++otherErrors;
    std::lock_guard<std::mutex> lk(errMu);
    if (firstError.empty()) firstError = std::string(ctx) + " exception: " + msg;
  };

  auto recordRc = [&](int rc, const char *ctx, sqlite3 *handle) {
    const int ext = handle ? sqlite3_extended_errcode(handle) : rc;
    const int primary = rc != SQLITE_OK ? (rc & 0xff) : (ext & 0xff);
    if (primary == SQLITE_BUSY || primary == SQLITE_LOCKED)
      ++lockErrors;
    else
      ++otherErrors;
    std::lock_guard<std::mutex> lk(errMu);
    if (firstError.empty()) {
      firstError = std::string(ctx) + " rc=" + std::to_string(rc) + " ext=" + std::to_string(ext) + " msg=" +
                   (handle ? sqlite3_errmsg(handle) : "");
    }
  };

  struct DoneGuard {
    explicit DoneGuard(std::atomic<int> &c) : counter(c) {}
    std::atomic<int> &counter;
    ~DoneGuard() { ++counter; }
  };

  auto writerMain = [&](int idx) {
    DoneGuard doneGuard(writersDone);
    try {
      Store store(dir);
      sqlite3_stmt *upStmt = nullptr, *stateStmt = nullptr;
      const int prep1 =
          sqlite3_prepare_v2(store.db,
                             "INSERT INTO access_ips(ip,visits,region,first_seen,last_seen,seq) VALUES(?1,1,'',1,?2,?3) "
                             "ON CONFLICT(ip) DO UPDATE SET visits=visits+1,last_seen=excluded.last_seen,seq=excluded.seq",
                             -1, &upStmt, nullptr);
      const int prep2 = sqlite3_prepare_v2(
          store.db, "INSERT OR REPLACE INTO access_state(k,v) VALUES(?1,?2)", -1, &stateStmt, nullptr);
      if (prep1 != SQLITE_OK || prep2 != SQLITE_OK) {
        recordRc(prep1 != SQLITE_OK ? prep1 : prep2, "writer.prepare", store.db);
        if (upStmt) sqlite3_finalize(upStmt);
        if (stateStmt) sqlite3_finalize(stateStmt);
        return;
      }
      std::atomic<int> &committed = idx == 0 ? committed0 : committed1;
      const std::string prefix = idx == 0 ? "192.0.2." : "203.0.113.";
      const std::string stateKey = "stress:" + std::to_string(idx);
      while (!go.load(std::memory_order_acquire)) std::this_thread::yield();

      for (int round = 0; round < kRounds; ++round) {
        const int brc = execRc(store.db, "BEGIN IMMEDIATE");
        if (brc != SQLITE_OK) {
          recordRc(brc, "begin", store.db);
          execRc(store.db, "ROLLBACK");
          continue;
        }
        bool ok = true;
        for (int r = 0; r < kIpsPerRound && ok; ++r) {
          const std::string ip = prefix + std::to_string(r);
          sqlite3_reset(upStmt);
          sqlite3_bind_text(upStmt, 1, ip.c_str(), -1, SQLITE_TRANSIENT);
          sqlite3_bind_int64(upStmt, 2, 1700000000 + round);
          sqlite3_bind_int64(upStmt, 3, seqSource.fetch_add(1));
          const int src = sqlite3_step(upStmt);
          if (src != SQLITE_DONE) {
            recordRc(src, "upsert", store.db);
            ok = false;
          }
        }
        if (ok) {
          sqlite3_reset(stateStmt);
          sqlite3_bind_text(stateStmt, 1, stateKey.c_str(), -1, SQLITE_TRANSIENT);
          const std::string value = std::to_string(round + 1);
          sqlite3_bind_text(stateStmt, 2, value.c_str(), -1, SQLITE_TRANSIENT);
          const int src = sqlite3_step(stateStmt);
          if (src != SQLITE_DONE) {
            recordRc(src, "state", store.db);
            ok = false;
          }
        }
        if (ok) {
          const int crc = execRc(store.db, "COMMIT");
          if (crc == SQLITE_OK) {
            ++committed;
          } else {
            recordRc(crc, "commit", store.db);
            ok = false;
          }
        }
        if (!ok) execRc(store.db, "ROLLBACK");
        if (round % 4 == 0) {
          try {
            store.set("writer_ping", round);
          } catch (...) {
            recordRc(SQLITE_ERROR, "store.set", store.db);
          }
        }
        if (round % 3 == 0) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        std::this_thread::yield();
      }
      sqlite3_finalize(upStmt);
      sqlite3_finalize(stateStmt);
    } catch (const std::exception &e) {
      recordMsg("writerMain", e.what());
    } catch (...) {
      recordMsg("writerMain", "unknown exception");
    }
  };

  auto readerMain = [&]() {
    try {
      sqlite3 *reader = nullptr;
      const std::string path = utf8(dir / "access.sqlite");
      int rc = sqlite3_open_v2(path.c_str(), &reader, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nullptr);
      if (rc != SQLITE_OK) {
        recordRc(rc, "reader.open", reader);
        if (reader) sqlite3_close(reader);
        return;
      }
      sqlite3_busy_timeout(reader, 2000);
      sqlite3_stmt *countStmt = nullptr, *rangeStmt = nullptr;
      int p1 = sqlite3_prepare_v2(reader, "SELECT count(*),COALESCE(max(seq),0) FROM access_ips", -1, &countStmt, nullptr);
      if (p1 != SQLITE_OK) {
        recordRc(p1, "reader.prepare.count", reader);
        if (countStmt) sqlite3_finalize(countStmt);
        if (rangeStmt) sqlite3_finalize(rangeStmt);
        sqlite3_close(reader);
        return;
      }
      int p2 = sqlite3_prepare_v2(reader, "SELECT seq FROM access_ips WHERE seq>? ORDER BY seq LIMIT 500", -1,
                                  &rangeStmt, nullptr);
      if (p2 != SQLITE_OK) {
        recordRc(p2, "reader.prepare.range", reader);
        if (countStmt) sqlite3_finalize(countStmt);
        if (rangeStmt) sqlite3_finalize(rangeStmt);
        sqlite3_close(reader);
        return;
      }
      long long lastCount = 0, lastMaxSeq = 0;
      int localReads = 0;
      while ((writersDone.load(std::memory_order_acquire) < kWriters || localReads < 40) && localReads < 50000) {
        int src = sqlite3_step(countStmt);
        if (src == SQLITE_ROW) {
          const long long count = sqlite3_column_int64(countStmt, 0);
          const long long maxSeq = sqlite3_column_int64(countStmt, 1);
          if (count < lastCount || maxSeq < lastMaxSeq) ++snapshotRegressions;
          lastCount = count;
          lastMaxSeq = maxSeq;
          ++localReads;
          ++readerQueries;
          sqlite3_reset(countStmt);
        } else {
          recordRc(src, "reader.count", reader);
          sqlite3_reset(countStmt);
          break;
        }
        sqlite3_reset(rangeStmt);
        sqlite3_bind_int64(rangeStmt, 1, lastMaxSeq > 50 ? lastMaxSeq - 50 : 0);
        long long prevSeq = 0;
        bool rangeOk = true;
        while ((src = sqlite3_step(rangeStmt)) == SQLITE_ROW) {
          const long long seq = sqlite3_column_int64(rangeStmt, 0);
          if (seq <= prevSeq) ++snapshotRegressions;
          prevSeq = seq;
        }
        if (src != SQLITE_DONE) {
          recordRc(src, "reader.range", reader);
          rangeOk = false;
        }
        sqlite3_reset(rangeStmt);
        if (!rangeOk) break;
        ++readerQueries;
        std::this_thread::yield();
      }
      sqlite3_finalize(countStmt);
      sqlite3_finalize(rangeStmt);
      if (sqlite3_close(reader) != SQLITE_OK) ++otherErrors;
    } catch (const std::exception &e) {
      recordMsg("readerMain", e.what());
    } catch (...) {
      recordMsg("readerMain", "unknown exception");
    }
  };

  sqlite3 *cp = nullptr;
  ASSERT_EQ(sqlite3_open_v2(utf8(dir / "access.sqlite").c_str(), &cp,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nullptr),
            SQLITE_OK);
  ASSERT_EQ(sqlite3_busy_timeout(cp, 0), SQLITE_OK);

  std::vector<std::thread> threads;
  threads.reserve(kWriters + kReaders);
  for (int i = 0; i < kWriters; ++i) threads.emplace_back(writerMain, i);
  for (int i = 0; i < kReaders; ++i) threads.emplace_back(readerMain);

  go.store(true, std::memory_order_release);
  while (writersDone.load(std::memory_order_acquire) < kWriters) {
    int logFrames = -1, ckptFrames = -1;
    const int rc = sqlite3_wal_checkpoint_v2(cp, nullptr, SQLITE_CHECKPOINT_PASSIVE, &logFrames, &ckptFrames);
    if (rc != SQLITE_OK)
      recordRc(rc, "passive.checkpoint", cp);
    else
      ++checkpointCount;
    std::this_thread::sleep_for(std::chrono::milliseconds(3));
  }
  for (auto &t : threads) t.join();
  EXPECT_EQ(sqlite3_close(cp), SQLITE_OK);

  EXPECT_EQ(lockErrors.load(), 0) << "SQLITE_BUSY/LOCKED sample: " << firstError;
  EXPECT_EQ(otherErrors.load(), 0) << "error sample: " << firstError;
  EXPECT_EQ(snapshotRegressions.load(), 0);
  EXPECT_EQ(committed0.load(), kRounds);
  EXPECT_EQ(committed1.load(), kRounds);
  EXPECT_GT(readerQueries.load(), 0);
  EXPECT_GT(checkpointCount.load(), 0);

  Store verify(dir);
  EXPECT_EQ(verify.number("stress:0"), kRounds);
  EXPECT_EQ(verify.number("stress:1"), kRounds);
  EXPECT_EQ(scalarInt64(verify.db, "SELECT COALESCE(sum(visits),0) FROM access_ips WHERE ip LIKE '192.0.2.%'"),
            kRounds * kIpsPerRound);
  EXPECT_EQ(scalarInt64(verify.db, "SELECT COALESCE(sum(visits),0) FROM access_ips WHERE ip LIKE '203.0.113.%'"),
            kRounds * kIpsPerRound);
  EXPECT_EQ(scalarText(verify.db, "PRAGMA journal_mode"), "wal");
}

TEST_F(Access, RegionNormalizationRealSZSamples) {
  Store db(dir);
  struct Sample {
    const char *raw;
    const char *want;
  };
  const std::vector<Sample> online = {
      // Canonical offline labels must be preserved unchanged.
      {"中国 广东省 阳江市 电信", "中国 广东省 阳江市 电信"},
      {"中国 香港特别行政区", "中国 香港特别行政区"},
      {"中国 移动", "中国 移动"},
      {"中国 阿里", "中国 阿里"},
      {"中国 宁夏 石嘴山市 电信", "中国 宁夏 石嘴山市 电信"},
      {"中国 广西 南宁市 移动", "中国 广西 南宁市 移动"},
      // Missing "中国 " prefix and missing space between province and city.
      {"广东省阳江市 电信", "中国 广东省 阳江市 电信"},     // 163,137 visits
      {"山东省济宁市 电信", "中国 山东省 济宁市 电信"},     // 173,214 visits
      {"广东省阳江市 联通", "中国 广东省 阳江市 联通"},     // 5,507 visits
      {"广东省阳江市 移动", "中国 广东省 阳江市 移动"},
      {"广东省广州市 电信", "中国 广东省 广州市 电信"},     // 152 visits
      {"浙江省杭州市 华数", "中国 浙江省 杭州市 华数"},     // 117 visits
      {"河南省开封市 移动", "中国 河南省 开封市 移动"},     // 100 visits
      {"广东省肇庆市 移动", "中国 广东省 肇庆市 移动"},     // 96 visits
      {"广东省深圳市 电信", "中国 广东省 深圳市 电信"},     // 63 visits
      {"广东省 移动", "中国 广东省 移动"},                 // 1,050 visits
      {"广东省 电信", "中国 广东省 电信"},
      {"香港特别行政区", "中国 香港特别行政区"},
      {"澳门特别行政区", "中国 澳门特别行政区"},
      {"北京市海淀区", "中国 北京市 海淀区"},
      // Autonomous region full names collapse to offline short tokens; duplicated city deduped.
      {"内蒙古自治区呼和浩特市 移动", "中国 内蒙古 呼和浩特市 移动"},
      {"广西壮族自治区南宁市 联通", "中国 广西 南宁市 联通"},
      {"上海市上海市 联通", "中国 上海市 联通"},
      {"北京市北京市 联通", "中国 北京市 联通"},
      {"重庆市重庆市 电信", "中国 重庆市 电信"},
      {"北京市石景山区 电信", "中国 北京市 石景山区 电信"},
      {"云南省楚雄彝族自治州 电信", "中国 云南省 楚雄彝族自治州 电信"},
      {"广东省阳江市电信", "中国 广东省 阳江市 电信"},
      // Short province forms followed by city/ISP.
      {"广东 深圳 电信", "中国 广东省 深圳 电信"},
      {"广东深圳 电信", "中国 广东省 深圳 电信"},
      {"内蒙古 赤峰 电信", "中国 内蒙古 赤峰 电信"},
      {"中国香港", "中国 香港"},
      {"中国移动", "中国 移动"},
      // Private / loopback / LAN variants.
      {"内网 / 本机", "内网 / 本机"},
      {"内网/本机", "内网 / 本机"},
      {"内网", "内网 / 本机"},
      {"内网IP", "内网 / 本机"},
      {"本机", "内网 / 本机"},
      {"localhost", "内网 / 本机"},
      {"LOCALHOST", "内网 / 本机"},
      {"loopback", "内网 / 本机"},
      {"Private", "内网 / 本机"},
      // Failure / unknown variants.
      {"ip有误或查询失败", "未知区域"}, // 107 rows, 13,707 visits
      {"0", "未知区域"},
      {"unknown", "未知区域"},
      {"Unknown", "未知区域"},
      {"未知区域", "未知区域"},
      {"查询失败", "未知区域"},
      // Foreign labels (ASCII and Chinese) must never be mangled or prefixed with 中国.
      {"United States Oregon The Dalles Google", "United States Oregon The Dalles Google"},
      {"Iran Tehran", "Iran Tehran"},
      {"Australia New South Wales Sydney Linode", "Australia New South Wales Sydney Linode"},
      {"Belgium Brussels-Capital Region Brussels Google", "Belgium Brussels-Capital Region Brussels Google"},
      {"United States", "United States"},
      {"美国", "美国"},
      {"日本", "日本"},
      {"新加坡", "新加坡"},
      {"德国马格德堡", "德国马格德堡"},
      {"美国弗吉尼亚阿什本", "美国弗吉尼亚阿什本"},
      {"法国上法兰西鲁贝", "法国上法兰西鲁贝"},
      {"日本东京", "日本东京"},
      {"美国纽约布法罗", "美国纽约布法罗"},
      {"Türkiye Istanbul", "Türkiye Istanbul"},
      // Whitespace collapses to single ASCII spaces.
      {"  广东省阳江市   电信  ", "中国 广东省 阳江市 电信"},
  };
  for (const auto &tc : online) {
    string payload = string("{\"code\":1,\"ip_add\":\"") + tc.raw + "\"}";
    EXPECT_EQ(decodeRegion(db.db, payload), tc.want) << "input: " << tc.raw;
    // Idempotency: already-normalized output is a fixed point.
    string again = string("{\"code\":1,\"ip_add\":\"") + tc.want + "\"}";
    EXPECT_EQ(decodeRegion(db.db, again), tc.want) << "idempotency: " << tc.want;
  }

  // Control characters via valid JSON escapes collapse to single ASCII spaces.
  EXPECT_EQ(decodeRegion(db.db, "{\"code\":1,\"ip_add\":\"\\t 中国  广东省   阳江市  电信 \\n\"}"),
            "中国 广东省 阳江市 电信");
  EXPECT_EQ(decodeRegion(db.db, "{\"code\":1,\"ip_add\":\"\\u3000广东省 移动\\r\\n\"}"), "中国 广东省 移动");

  // Empty / invalid / oversized API responses still return empty so pending semantics hold.
  EXPECT_TRUE(decodeRegion(db.db, R"({"code":1,"ip_add":""})").empty());
  EXPECT_TRUE(decodeRegion(db.db, R"({"code":0,"ip_add":"广东省阳江市 电信"})").empty());

  // Offline ip2region xdb labels stay consistent and merge with online labels.
  EXPECT_EQ(prettyRegion("中国|广东省|阳江市|电信"), "中国 广东省 阳江市 电信");
  EXPECT_EQ(prettyRegion("中国|0|广东省|阳江市|电信"), "中国 广东省 阳江市");
  EXPECT_EQ(prettyRegion("中国|广西|南宁市|移动"), "中国 广西 南宁市 移动");
  EXPECT_EQ(prettyRegion("United States|Oregon|The Dalles|Google"), "United States Oregon The Dalles Google");
}

TEST_F(Access, RegionNormalizationAll34ProvincesAndMerge) {
  Store db(dir);
  const std::vector<string> provinces = {
      "北京市", "天津市", "河北省", "山西省", "内蒙古自治区", "辽宁省", "吉林省", "黑龙江省", "上海市",
      "江苏省", "浙江省", "安徽省", "福建省", "江西省", "山东省", "河南省", "湖北省", "湖南省", "广东省",
      "广西壮族自治区", "海南省", "重庆市", "四川省", "贵州省", "云南省", "西藏自治区", "陕西省", "甘肃省",
      "青海省", "宁夏回族自治区", "新疆维吾尔自治区", "台湾省", "香港特别行政区", "澳门特别行政区",
  };
  ASSERT_EQ(provinces.size(), 34);
  for (const auto &prov : provinces) {
    string got = decodeRegion(db.db, "{\"code\":1,\"ip_add\":\"" + prov + " 某某市 电信\"}");
    EXPECT_EQ(got.substr(0, 6), "中国") << prov << " -> " << got;
    EXPECT_NE(got.find("中国 "), std::string::npos) << prov << " -> " << got;
    EXPECT_NE(got.find("某某市"), std::string::npos) << prov << " -> " << got;
  }

  // Real sz merge oracle: 575,283 + 163,137 visits must land in one canonical bucket.
  std::map<string, int64_t> buckets;
  const std::vector<std::pair<string, int64_t>> raw = {
      {"中国 广东省 阳江市 电信", 575283},
      {"广东省阳江市 电信", 163137},
  };
  for (const auto &item : raw) {
    string payload = "{\"code\":1,\"ip_add\":\"" + item.first + "\"}";
    buckets[decodeRegion(db.db, payload)] += item.second;
  }
  ASSERT_EQ(buckets.size(), 1u);
  EXPECT_EQ(buckets["中国 广东省 阳江市 电信"], 738420);
}
