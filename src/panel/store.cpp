#include "store.hpp"
#include "migrations.hpp"
#include "util.hpp"
#include <shared_mutex>
#include <stdexcept>
#include <unordered_map>

namespace panel {

namespace {
std::shared_mutex g_settingsMu;
bool g_settingsLoaded = false;
uint64_t g_settingsGen = 0;
std::unordered_map<std::string, std::string> g_settingsCache;
std::mutex g_hooksMu;
std::function<void()> g_dbResetHook;
std::function<void()> g_authChangedHook;

void fireDbResetHook() {
  std::function<void()> h;
  {
    std::lock_guard lk(g_hooksMu);
    h = g_dbResetHook;
  }
  if (h) h();
}

void fireAuthChangedHook() {
  std::function<void()> h;
  {
    std::lock_guard lk(g_hooksMu);
    h = g_authChangedHook;
  }
  if (h) h();
}

void maybeInvalidateBySql(const std::string &sql) {
  if (sql.find("settings") != std::string::npos || sql.find("SETTINGS") != std::string::npos) {
    // Only invalidate on mutating SQL statements to avoid churning the cache on SELECTs.
    if (sql.find("INSERT") != std::string::npos || sql.find("UPDATE") != std::string::npos ||
        sql.find("DELETE") != std::string::npos || sql.find("REPLACE") != std::string::npos ||
        sql.find("DROP") != std::string::npos || sql.find("ALTER") != std::string::npos ||
        sql.find("insert") != std::string::npos || sql.find("update") != std::string::npos ||
        sql.find("delete") != std::string::npos || sql.find("replace") != std::string::npos) {
      invalidateSettingsCache();
    }
  }
  if (sql.find("auth_sessions") != std::string::npos || sql.find("users") != std::string::npos) {
    if (sql.find("DELETE") != std::string::npos || sql.find("UPDATE") != std::string::npos ||
        sql.find("DROP") != std::string::npos || sql.find("delete") != std::string::npos ||
        sql.find("update") != std::string::npos) {
      fireAuthChangedHook();
    }
  }
}
} // namespace

void invalidateSettingsCache() {
  std::unique_lock lk(g_settingsMu);
  g_settingsCache.clear();
  g_settingsLoaded = false;
  ++g_settingsGen;
}

void setDbResetHook(std::function<void()> hook) {
  std::lock_guard lk(g_hooksMu);
  g_dbResetHook = std::move(hook);
}

void setAuthTableChangedHook(std::function<void()> hook) {
  std::lock_guard lk(g_hooksMu);
  g_authChangedHook = std::move(hook);
}

bool Db::open(const std::string &path, std::string &err) {
  std::lock_guard lock(mu_);
  if (db_) close();
  int rc = sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                           nullptr);
  if (rc != SQLITE_OK) {
    err = db_ ? sqlite3_errmsg(db_) : "cannot open database";
    if (db_) {
      if (sqlite3_close(db_) != SQLITE_OK) sqlite3_close_v2(db_);
      db_ = nullptr;
    }
    return false;
  }
  try {
    sqlite3_busy_timeout(db_, 10000);
    std::string mode;
    for (const auto &row : query("PRAGMA journal_mode=WAL;")) mode = util::lower(row.get("journal_mode"));
    if (mode == "wal") exec("PRAGMA synchronous=NORMAL;");
    // Keep room for 200 typical 4 KiB pages. Reclaim larger WALs on reuse
    // after readers release their snapshots, without a blocking checkpoint.
    exec("PRAGMA cache_size=-4096; PRAGMA temp_store=MEMORY; PRAGMA wal_autocheckpoint=200; "
         "PRAGMA journal_size_limit=1048576; PRAGMA mmap_size=0;");
  } catch (const std::exception &e) {
    err = e.what();
    if (db_) {
      if (sqlite3_close(db_) != SQLITE_OK) sqlite3_close_v2(db_);
      db_ = nullptr;
    }
    return false;
  }
  invalidateSettingsCache();
  fireDbResetHook();
  return true;
}

void Db::attachedTransaction(const std::string &path, const std::function<void()> &fn) {
  std::lock_guard lock(mu_);
  query("ATTACH DATABASE ? AS external_db", {path});
  try {
    transaction(fn);
  } catch (...) {
    sqlite3_exec(db_, "DETACH DATABASE external_db", nullptr, nullptr, nullptr);
    throw;
  }
  // A cleanup error must never be mistaken for a failed COMMIT by the caller.
  sqlite3_exec(db_, "DETACH DATABASE external_db", nullptr, nullptr, nullptr);
}

void Db::close() {
  std::lock_guard lock(mu_);
  if (!db_) return;
  invalidateSettingsCache();
  fireDbResetHook();
  // Closing checkpoints the WAL and removes the -wal/-shm files; close_v2 only
  // defers the release if a statement somehow outlived its call site.
  if (sqlite3_close(db_) != SQLITE_OK) sqlite3_close_v2(db_);
  db_ = nullptr;
}

bool Db::checkpointWal() {
  std::unique_lock lock(mu_, std::try_to_lock);
  if (!lock || !db_ || sqlite3_get_autocommit(db_) == 0) return false;
  int logFrames = -1, checkpointed = -1;
  return sqlite3_wal_checkpoint_v2(db_, nullptr, SQLITE_CHECKPOINT_PASSIVE, &logFrames, &checkpointed) ==
         SQLITE_OK;
}

void Db::exec(const std::string &sql) {
  std::lock_guard lock(mu_);
  if (!db_) throw std::runtime_error("数据库连接已关闭");
  char *msg = nullptr;
  int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &msg);
  if (rc != SQLITE_OK) {
    std::string e = msg ? msg : "sqlite error";
    if (msg) sqlite3_free(msg);
    throw std::runtime_error(e);
  }
  maybeInvalidateBySql(sql);
}

void Db::queryEach(const std::string &sql, const std::vector<std::string> &params,
                   const std::function<void(sqlite3_stmt *)> &onRow) {
  std::lock_guard lock(mu_);
  if (!db_) throw std::runtime_error("数据库连接已关闭");
  sqlite3_stmt *stmt = nullptr;
  if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
    throw std::runtime_error(sqlite3_errmsg(db_));
  for (size_t i = 0; i < params.size(); ++i) {
    if (sqlite3_bind_text(stmt, int(i + 1), params[i].c_str(), int(params[i].size()), SQLITE_TRANSIENT) != SQLITE_OK) {
      std::string e = sqlite3_errmsg(db_);
      sqlite3_finalize(stmt);
      throw std::runtime_error(e);
    }
  }
  int rc;
  try {
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
      onRow(stmt);
    }
  } catch (...) {
    sqlite3_finalize(stmt);
    throw;
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) throw std::runtime_error(sqlite3_errmsg(db_));
}

std::vector<Db::Row> Db::query(const std::string &sql, const std::vector<std::string> &params) {
  std::lock_guard lock(mu_);
  if (!db_) throw std::runtime_error("数据库连接已关闭");
  std::vector<Row> rows;
  sqlite3_stmt *stmt = nullptr;
  if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
    throw std::runtime_error(sqlite3_errmsg(db_));
  for (size_t i = 0; i < params.size(); ++i) {
    if (sqlite3_bind_text(stmt, int(i + 1), params[i].c_str(), int(params[i].size()), SQLITE_TRANSIENT) != SQLITE_OK) {
      std::string e = sqlite3_errmsg(db_);
      sqlite3_finalize(stmt);
      throw std::runtime_error(e);
    }
  }
  int cols = sqlite3_column_count(stmt);
  int rc;
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    Row r;
    for (int c = 0; c < cols; ++c) {
      std::string name = sqlite3_column_name(stmt, c);
      if (sqlite3_column_type(stmt, c) == SQLITE_NULL) {
        r.nulls.insert(name);
        r.cols[name] = "";
      } else {
        const unsigned char *txt = sqlite3_column_text(stmt, c);
        r.cols[name] = txt ? std::string(reinterpret_cast<const char *>(txt), size_t(sqlite3_column_bytes(stmt, c))) : "";
      }
    }
    rows.push_back(std::move(r));
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) throw std::runtime_error(sqlite3_errmsg(db_));
  return rows;
}

int64_t Db::insert(const std::string &sql, const std::vector<std::string> &params) {
  std::lock_guard lock(mu_);
  if (!db_) throw std::runtime_error("数据库连接已关闭");
  sqlite3_stmt *stmt = nullptr;
  if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
    throw std::runtime_error(sqlite3_errmsg(db_));
  for (size_t i = 0; i < params.size(); ++i) {
    if (sqlite3_bind_text(stmt, int(i + 1), params[i].c_str(), int(params[i].size()), SQLITE_TRANSIENT) != SQLITE_OK) {
      std::string e = sqlite3_errmsg(db_);
      sqlite3_finalize(stmt);
      throw std::runtime_error(e);
    }
  }
  int rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE && rc != SQLITE_ROW) throw std::runtime_error(sqlite3_errmsg(db_));
  maybeInvalidateBySql(sql);
  return sqlite3_last_insert_rowid(db_);
}

int Db::changes() {
  std::lock_guard lock(mu_);
  return db_ ? sqlite3_changes(db_) : 0;
}
int64_t Db::lastInsertId() {
  std::lock_guard lock(mu_);
  return db_ ? sqlite3_last_insert_rowid(db_) : 0;
}

Db &db() {
  static Db instance;
  return instance;
}

void initSchema() {
  db().exec(R"SQL(
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'admin', created INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sites(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL,
  type TEXT NOT NULL DEFAULT 'static', domains TEXT NOT NULL DEFAULT '[]', root TEXT NOT NULL DEFAULT '',
  proxy_target TEXT NOT NULL DEFAULT '', proxy_opts TEXT NOT NULL DEFAULT '{}', rewrite TEXT NOT NULL DEFAULT '[]',
  ssl INTEGER NOT NULL DEFAULT 0, ssl_mode TEXT NOT NULL DEFAULT '', force_https INTEGER NOT NULL DEFAULT 0,
  rewrite_rules TEXT NOT NULL DEFAULT '',
  waf INTEGER NOT NULL DEFAULT 0, remark TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
  custom_config INTEGER NOT NULL DEFAULT 0, custom_conf TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL,
  log TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, finished INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS crontab(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, expr TEXT NOT NULL,
  command TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, remark TEXT NOT NULL DEFAULT '',
  last_run INTEGER NOT NULL DEFAULT 0, last_status TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS monitor(t INTEGER PRIMARY KEY, cpu REAL, mem REAL, net_in REAL, net_out REAL,
  load REAL, io_read REAL, io_write REAL);
CREATE TABLE IF NOT EXISTS waf_ips(id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, mode TEXT NOT NULL,
  remark TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS node_projects(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL,
  path TEXT NOT NULL, command TEXT NOT NULL, env TEXT NOT NULL DEFAULT '', node_version TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 0, remark TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS backups(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, path TEXT NOT NULL,
  size INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS dns_accounts(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, type TEXT NOT NULL,
  credentials TEXT NOT NULL DEFAULT '{}', remark TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS dns_certs(id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT UNIQUE NOT NULL,
  account_id INTEGER NOT NULL DEFAULT 0, provider TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
  message TEXT NOT NULL DEFAULT '', cert_path TEXT NOT NULL DEFAULT '', key_path TEXT NOT NULL DEFAULT '',
  issued INTEGER NOT NULL DEFAULT 0, expires INTEGER NOT NULL DEFAULT 0, auto_renew INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL DEFAULT 0);
)SQL");
  const std::pair<const char *, const char *> defaults[] = {
      {"panel_name", "Wushang 服务器面板"}, {"panel_port", ""},              {"panel_bind", "0.0.0.0"},
      {"panel_ipv6", "1"},
      {"panel_tls_cert", ""},               {"panel_tls_key", ""},           {"session_timeout", "86400"},
      {"webserver", "auto"},                {"waf_enabled", "0"},            {"waf_cc_enabled", "1"},
      {"waf_cc_rate", "120"},               {"waf_rules", "[]"},             {"waf_custom", "[]"},
      {"openresty_version", "1.27.1.2"},    {"nginx_version", "1.26.3"},     {"mail_smtp", ""},
      {"mail_port", "465"},                 {"mail_user", ""},               {"mail_pass", ""},
      {"mail_to", ""},                      {"mail_tls", "1"},               {"installed_at", ""},
      {"dns_acme_ca", "letsencrypt"},
  };
  for (auto &[k, v] : defaults) {
    db().insert("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", {k, v});
  }
  runMigrations();
}

std::string getSetting(const std::string &key, const std::string &def) {
  uint64_t gen = 0;
  {
    std::shared_lock rlk(g_settingsMu);
    if (g_settingsLoaded) {
      auto it = g_settingsCache.find(key);
      return it == g_settingsCache.end() ? def : it->second;
    }
    gen = g_settingsGen;
  }
  std::unordered_map<std::string, std::string> fresh;
  db().queryEach("SELECT key,value FROM settings", {}, [&](sqlite3_stmt *stmt) {
    const unsigned char *k = sqlite3_column_text(stmt, 0);
    const unsigned char *v = sqlite3_column_text(stmt, 1);
    if (!k) return;
    fresh.emplace(std::string(reinterpret_cast<const char *>(k), size_t(sqlite3_column_bytes(stmt, 0))),
                  v ? std::string(reinterpret_cast<const char *>(v), size_t(sqlite3_column_bytes(stmt, 1)))
                    : std::string());
  });
  {
    std::unique_lock wlk(g_settingsMu);
    if (g_settingsGen == gen) {
      g_settingsCache = std::move(fresh);
      g_settingsLoaded = true;
      auto it = g_settingsCache.find(key);
      return it == g_settingsCache.end() ? def : it->second;
    }
  }
  auto it = fresh.find(key);
  return it == fresh.end() ? def : it->second;
}

void setSetting(const std::string &key, const std::string &value) {
  db().insert("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              {key, value});
  std::unique_lock wlk(g_settingsMu);
  if (g_settingsLoaded) g_settingsCache[key] = value;
}

bool isSensitiveSetting(const std::string &key) {
  static const std::set<std::string> exact = {"mail_pass",
                                              "panel_tls_key",
                                              "backup_secret",
                                              "webhook_secret",
                                              "s3_secret_key",
                                              "oss_access_key_secret",
                                              "cos_secret_key",
                                              "obs_secret_access_key",
                                              "r2_secret_access_key",
                                              "dns_acme_google_eab_kid",
                                              "dns_acme_google_eab_hmac_enc",
                                              "dns_acme_google_eab_hmac"};
  if (exact.count(key)) return true;
  static const char *suffixes[] = {"_pass", "_password", "_secret", "_token", "_private_key", "_api_key", "_eab_hmac",
                                   "_hmac"};
  for (auto *s : suffixes)
    if (util::endsWith(key, s)) return true;
  return false;
}

Json allSettings() {
  Json out = Json::object();
  for (const auto &r : db().query("SELECT key,value FROM settings")) {
    const std::string key = r.get("key");
    // Never hand secrets to the browser; callers expose a *_set flag instead.
    out[key] = isSensitiveSetting(key) ? std::string("") : r.get("value");
  }
  return out;
}

} // namespace panel
