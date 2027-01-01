#include <utility>
#include "access_ip.hpp"
#include <ctime>
#include <condition_variable>
#include <openssl/sha.h>
namespace agent::accessip {
namespace {
void checkpointAccessWal(sqlite3 *handle) {
  if (!handle || sqlite3_get_autocommit(handle) == 0)
    return;
  sqlite3_wal_checkpoint_v2(handle, nullptr, SQLITE_CHECKPOINT_PASSIVE, nullptr, nullptr);
}
} // namespace

Store::Store(const fs::path &dir) {
  fs::create_directories(dir);
  auto path = dir / "access.sqlite";
  if (fs::is_symlink(path))
    throw std::runtime_error("invalid db");
  try {
    if (sqlite3_open_v2(utf8(path).c_str(), &db,
                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOFOLLOW |
                            SQLITE_OPEN_FULLMUTEX,
                        nullptr) != SQLITE_OK)
      throw std::runtime_error("db open");
    sqlite3_busy_timeout(db, 10000);
    {
      Query mode(db, "PRAGMA journal_mode=WAL;");
      if (!mode.start())
        throw std::runtime_error("db wal");
      string name = mode.str();
      for (char &ch : name)
        if (ch >= 'A' && ch <= 'Z')
          ch = char(ch - 'A' + 'a');
      if (name != "wal")
        throw std::runtime_error("db wal");
    }
    exec("PRAGMA synchronous=NORMAL;"
         "PRAGMA journal_size_limit=33554432;"
         "PRAGMA cache_size=-4096;"
         "PRAGMA temp_store=MEMORY;"
         "PRAGMA wal_autocheckpoint=200;"
         "PRAGMA mmap_size=0;"
         "CREATE TABLE IF NOT EXISTS access_ips(ip TEXT PRIMARY KEY,visits INTEGER,region TEXT,first_seen "
         "INTEGER,last_seen INTEGER,seq INTEGER);"
         "CREATE INDEX IF NOT EXISTS changes ON access_ips(seq);"
         "CREATE INDEX IF NOT EXISTS pending ON access_ips(ip) WHERE region='';"
         "CREATE TABLE IF NOT EXISTS log_cursors(id TEXT PRIMARY KEY,pos INTEGER,stamp TEXT,col INTEGER,d "
         "INTEGER,t INTEGER);"
         "CREATE TABLE IF NOT EXISTS log_formats(id TEXT PRIMARY KEY,status INTEGER) WITHOUT ROWID;"
         "CREATE TABLE IF NOT EXISTS log_history(path TEXT PRIMARY KEY,pos INTEGER,stamp TEXT,col INTEGER,d "
         "INTEGER,t INTEGER);"
         "CREATE TABLE IF NOT EXISTS access_state(k TEXT PRIMARY KEY,v TEXT);"
         "CREATE TABLE IF NOT EXISTS attempts(at INTEGER);");
    checkpointAccessWal(db);
  } catch (...) {
    sqlite3_close(db);
    throw;
  }
}
void Store::exec(const char *sql) {
  if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
    throw std::runtime_error(sqlite3_errmsg(db));
}
string Store::get(const string &key) {
  Query q(db, "SELECT v FROM access_state WHERE k=?");
  return q.start(key) ? q.str() : "";
}
Number Store::number(const string &key) {
  auto s = get(key);
  return s.empty() ? 0 : std::stoll(s);
}
void Store::set(const string &key, const string &value) {
  Query(db, "INSERT OR REPLACE INTO access_state VALUES(?,?)").start(key, value);
}
bool Store::force(Number pending) {
  Query q(db, "SELECT count(*) FROM attempts");
  q.start();
  if (pending + q.num() > 1000)
    set("forced", 1);
  return number("forced") != 0;
}
Policy Store::policy(const std::map<string, std::optional<Policy>> &prefs) {
  Policy result = Disabled;
  for (auto &[id, preference] : prefs) {
    auto key = "policy:" + id;
    auto stored = number(key);
    if (preference && *preference != stored)
      set(key, *preference);
    result = std::max(result, preference.value_or(static_cast<Policy>(stored)));
  }
  return result;
}
AccessReport Store::batch(Number cursor) {
  AccessReport r;
  Query q(
      db,
      "SELECT ip,visits,region,first_seen,last_seen,seq FROM access_ips WHERE seq>? ORDER BY seq LIMIT 500");
  if (q.start(cursor))
    do {
      auto row = r.add_rows();
      row->set_ip(q.str());
      row->set_visits(q.num(1));
      row->set_region(q.str(2));
      row->set_first_seen(q.num(3));
      row->set_last_seen(q.num(4));
      r.set_cursor(q.num(5));
    } while (q.next());
  return r;
}
namespace {
std::mutex registry;
std::condition_variable_any changed;
std::vector<std::weak_ptr<Channel>> clients;
std::atomic_uint generation{};
// Disconnecting a panel is not permission to send visitor IPs to a third party.
std::map<string, std::optional<Policy>> preferences;
Config local;
string panelId(const Config &cfg) {
  unsigned char hash[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char *>(cfg.credential.data()), cfg.credential.size(), hash);
  string key;
  for (auto b : hash) {
    key += "0123456789abcdef"[b >> 4];
    key += "0123456789abcdef"[b & 15];
  }
  return key;
}
fs::path directory(const Config &cfg) {
  if (!cfg.accessDir.empty())
    return fs::u8path(cfg.accessDir);
#ifdef _WIN32
  return fs::current_path() / "access-data";
#else
  return "/var/lib/wushang";
#endif
}
} // namespace
void configure(const std::vector<Config> &servers) {
  std::lock_guard lock(registry);
  std::map<string, std::optional<Policy>> next;
  for (auto &cfg : servers)
    if (cfg.credential.size() == 64) {
      auto id = panelId(cfg);
      next[id] = preferences.contains(id) ? preferences.at(id) : std::nullopt;
    }
  Config cfg = servers.empty() ? Config{} : servers.front();
  if (next != preferences || cfg != local) {
    preferences = std::move(next);
    local = std::move(cfg);
    generation++;
    changed.notify_one();
  }
}
std::shared_ptr<Channel> connect(const Config &cfg, const AccessSettings &s) {
  if (s.enabled() && (s.revision().empty() || s.revision().size() > 64 || s.reset_id().size() > 64))
    return {};
  auto id = panelId(cfg);
  std::lock_guard lock(registry);
  if (!preferences.contains(id))
    return {};
  preferences[id] = !s.enabled() ? Disabled : s.offline() ? Offline : Online;
  generation++;
  changed.notify_one();
  if (!s.enabled())
    return {};
  auto c = std::make_shared<Channel>();
  c->panel = id;
  c->settings = s;
  clients.push_back(c);
  return c;
}
std::optional<Frame> Channel::take() {
  std::lock_guard lock(mutex);
  if (!pending || (sent != Clock::time_point{} && Clock::now() - sent < 10s))
    return {};
  sent = Clock::now();
  auto result = pending;
  if (!pending->access_report().cursor())
    pending.reset();
  return result;
}
void Channel::ack(const AccessAck &msg) {
  std::lock_guard lock(mutex);
  if (pending && msg.revision() == settings.revision() && msg.cursor() > 0 &&
      msg.cursor() == pending->access_report().cursor()) {
    confirmed = msg.cursor();
    pending.reset();
    changed.notify_one();
  }
}
void run(std::stop_token stop) {
  std::unique_ptr<Store> db;
  fs::path dir;
  bool previous = false;
  unsigned seenGeneration = 0;
  Number due = 0;
  Clock::time_point lastWalCheckpoint = Clock::now();
  string warning;
  while (!stop.stop_requested() && !stopping) {
    std::unique_lock lock(registry);
    if (!db && clients.empty() && (preferences.empty() || generation == seenGeneration)) {
      auto idleGeneration = generation.load();
      changed.wait(lock, stop, [&] { return generation != idleGeneration || stopping; });
    } else {
      changed.wait_for(lock, 250ms);
    }
    if (stop.stop_requested() || stopping)
      break;
    std::erase_if(clients, [](auto &p) { return p.expired(); });
    auto list = clients;
    auto gen = generation.load();
    auto prefs = preferences;
    Config cfg = local;
    lock.unlock();
    if (prefs.empty() || (list.empty() && gen == seenGeneration && !db)) {
      db.reset();
      continue;
    }
    auto cancel = [&] {
      return stop.stop_requested() || stopping || gen != generation.load() ||
             std::ranges::any_of(list, [](auto &p) { return p.expired(); });
    };
    bool offline = false, china = false;
    auto status = [&](const string &state) {
      for (auto &weak : list)
        if (auto c = weak.lock()) {
          Frame f;
          auto r = f.mutable_access_report();
          r->set_revision(c->settings.revision());
          r->set_offline(offline);
          r->set_database(state);
          r->set_warning(warning);
          if (db) {
            r->set_forced(db->number("forced") != 0);
            r->set_processed(db->number("processed"));
          }
          std::lock_guard guard(c->mutex);
          if (!c->pending || !c->pending->access_report().cursor()) {
            c->pending = f;
            c->sent = {};
          }
        }
    };
    try {
      if (!db || dir != directory(cfg)) {
        dir = directory(cfg);
        db.reset();
        if (list.empty() && !fs::exists(dir / "access.sqlite")) {
          seenGeneration = gen;
          continue;
        }
        db = std::make_unique<Store>(dir);
        due = db->number("next");
        previous = db->number("mode") != 0;
        warning = db->get("warning");
      }
      bool refresh = false;
      bool joined = seenGeneration != gen;
      auto policy = db->policy(prefs);
      offline = policy == Offline;
      if (policy == Disabled) {
        seenGeneration = gen;
        db.reset();
        continue;
      }
      for (auto &weak : list)
        if (auto c = weak.lock()) {
          auto &s = c->settings;
          auto revisionKey = "revision:" + c->panel;
          if (db->get(revisionKey) != s.revision())
            refresh = true;
          offline |= s.offline();
          china |= s.china();
          auto key = "reset:" + c->panel;
          if (!s.reset_id().empty() && db->get(key) != s.reset_id()) {
            db->exec("BEGIN");
            db->set("forced", 0);
            db->set(key, s.reset_id());
            db->exec("COMMIT");
            refresh = true;
          }
        }
      offline |= db->number("forced") != 0;
      auto now = std::time(nullptr);
      if (refresh || now >= due || due > now + 3600 || offline != previous) {
        warning.clear();
        status("扫描日志");
        db->exec("BEGIN IMMEDIATE");
        db->scan(cfg.accessPaths, cancel, true, &warning);
        if (cancel()) {
          due = 0;
          throw std::runtime_error("cancel");
        }
        // Keep the quota anchored to the start of the hourly scan, including
        // additional scans caused by settings changes during the same hour.
        auto window = db->number("window");
        if (now >= window + 3600 || now < window) {
          db->exec("DELETE FROM attempts");
          db->set("window", now);
        }
        Query count(db->db, "SELECT count(*) FROM access_ips WHERE region=''");
        count.start();
        auto pending = count.num();
        count.next();
        if (!offline)
          offline = db->force(pending);
        db->set("mode", offline ? 1 : 0);
        db->set("next", 0);
        db->exec("COMMIT");
        status(offline ? "检查离线库" : "在线查询");
        resolve(*db, dir, offline, china, cancel, [&](const string &s) {
          db->set("database", s);
          status(s);
        });
        if (cancel())
          throw std::runtime_error("cancel");
        due = now + 3600;
        previous = offline;
        if (count.start() && count.num() > 0)
          warning += " 有未查到地区的 IP，将在下轮重试";
        count.next();
        db->exec("BEGIN");
        db->set("processed", std::time(nullptr));
        db->set("next", due);
        db->set("warning", warning);
        for (auto &weak : list)
          if (auto c = weak.lock())
            db->set("revision:" + c->panel, c->settings.revision());
        db->exec("COMMIT");
        status(db->get("database"));
      } else if (joined) {
        status(db->get("database"));
      }
      seenGeneration = gen;
      for (auto &weak : list)
        if (auto c = weak.lock()) {
          auto key = "ack:" + c->panel;
          Number confirmed = 0;
          {
            std::lock_guard guard(c->mutex);
            confirmed = std::exchange(c->confirmed, 0);
            if (c->pending)
              continue;
          }
          if (confirmed)
            db->set(key, confirmed);
          auto cursor = db->number(key);
          if (cursor >= db->number("sequence"))
            continue;
          Frame f;
          auto r = f.mutable_access_report();
          *r = db->batch(cursor);
          r->set_revision(c->settings.revision());
          r->set_processed(db->number("processed"));
          r->set_offline(offline);
          r->set_forced(db->number("forced") != 0);
          r->set_database(db->get("database"));
          r->set_warning(warning);
          std::lock_guard guard(c->mutex);
          c->pending = f;
          c->sent = {};
        }
      if (db && Clock::now() - lastWalCheckpoint >= 60s) {
        checkpointAccessWal(db->db);
        lastWalCheckpoint = Clock::now();
      }
    } catch (...) {
      db.reset();
      if (!cancel()) {
        warning = "统计写入失败，请检查数据目录权限、空间或日志轮转";
        status("处理失败");
        std::unique_lock wait(registry);
        changed.wait_for(wait, stop, 1s, [&] { return stopping || generation != gen; });
      }
    }
  }
}
} // namespace agent::accessip
