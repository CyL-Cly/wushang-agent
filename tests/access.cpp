#include "access_ip.hpp"
#include <gtest/gtest.h>
#include <fstream>
#include <random>
using namespace agent::accessip;
using namespace agent;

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
}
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
