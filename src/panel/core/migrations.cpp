#include "migrations.hpp"
#include "sites/model.hpp"
#include "store.hpp"
#include "util.hpp"
#include <stdexcept>

namespace panel {

namespace {

const std::vector<Migration> kMigrations = {
    {1, "baseline", ""},

    {2, "auth-hardening",
     R"SQL(
CREATE TABLE IF NOT EXISTS auth_sessions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT UNIQUE NOT NULL,
  user TEXT NOT NULL,
  created INTEGER NOT NULL DEFAULT 0,
  last_seen INTEGER NOT NULL DEFAULT 0,
  expires INTEGER NOT NULL DEFAULT 0,
  ip TEXT NOT NULL DEFAULT '',
  ua TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user);
CREATE TABLE IF NOT EXISTS login_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  t INTEGER NOT NULL DEFAULT 0,
  ip TEXT NOT NULL DEFAULT '',
  user TEXT NOT NULL DEFAULT '',
  ok INTEGER NOT NULL DEFAULT 0,
  reason TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_login_events_ip ON login_events(ip, t);
CREATE INDEX IF NOT EXISTS idx_login_events_t ON login_events(t);
)SQL"},

    {3, "audit-log",
     R"SQL(
CREATE TABLE IF NOT EXISTS audit_logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  t INTEGER NOT NULL DEFAULT 0,
  user TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_audit_logs_t ON audit_logs(t);
)SQL"},

    {4, "dns-accounts-and-zones",
     R"SQL(
CREATE TABLE IF NOT EXISTS dns_zones(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL DEFAULT 0,
  domain TEXT NOT NULL,
  zone_id TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  authoritative INTEGER NOT NULL DEFAULT 0,
  auto_issue INTEGER NOT NULL DEFAULT 1,
  lost INTEGER NOT NULL DEFAULT 0,
  synced_at INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL DEFAULT 0,
  UNIQUE(account_id, domain));
CREATE INDEX IF NOT EXISTS idx_dns_zones_domain ON dns_zones(domain);
CREATE TABLE IF NOT EXISTS dns_records(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  zone_id INTEGER NOT NULL DEFAULT 0,
  account_id INTEGER NOT NULL DEFAULT 0,
  record_id TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  value TEXT NOT NULL DEFAULT '',
  ttl INTEGER NOT NULL DEFAULT 0,
  priority INTEGER NOT NULL DEFAULT 0,
  line TEXT NOT NULL DEFAULT '',
  weight INTEGER NOT NULL DEFAULT 0,
  proxied INTEGER NOT NULL DEFAULT -1,
  status TEXT NOT NULL DEFAULT 'active',
  updated_at INTEGER NOT NULL DEFAULT 0,
  UNIQUE(zone_id, record_id));
CREATE INDEX IF NOT EXISTS idx_dns_records_zone ON dns_records(zone_id);
)SQL"},

    {5, "ssl-automation",
     R"SQL(
CREATE TABLE IF NOT EXISTS certificates(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT UNIQUE NOT NULL,
  account_id INTEGER NOT NULL DEFAULT 0,
  provider TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  message TEXT NOT NULL DEFAULT '',
  auto_renew INTEGER NOT NULL DEFAULT 1,
  issued INTEGER NOT NULL DEFAULT 0,
  expires INTEGER NOT NULL DEFAULT 0,
  key_algorithm TEXT NOT NULL DEFAULT 'ec-256',
  staging INTEGER NOT NULL DEFAULT 0,
  next_renew INTEGER NOT NULL DEFAULT 0,
  last_run INTEGER NOT NULL DEFAULT 0,
  last_result TEXT NOT NULL DEFAULT '',
  current_version INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS certificate_versions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cert_id INTEGER NOT NULL DEFAULT 0,
  version INTEGER NOT NULL DEFAULT 0,
  cert_path TEXT NOT NULL DEFAULT '',
  key_path TEXT NOT NULL DEFAULT '',
  issued INTEGER NOT NULL DEFAULT 0,
  expires INTEGER NOT NULL DEFAULT 0,
  san TEXT NOT NULL DEFAULT '',
  issuer TEXT NOT NULL DEFAULT '',
  fingerprint TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL DEFAULT 0,
  UNIQUE(cert_id, version));
CREATE TABLE IF NOT EXISTS certificate_bindings(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cert_id INTEGER NOT NULL DEFAULT 0,
  target_type TEXT NOT NULL DEFAULT 'site',
  target_id TEXT NOT NULL DEFAULT '',
  domain TEXT NOT NULL DEFAULT '',
  locked INTEGER NOT NULL DEFAULT 0,
  deployed_version INTEGER NOT NULL DEFAULT 0,
  deployed_at INTEGER NOT NULL DEFAULT 0,
  fingerprint TEXT NOT NULL DEFAULT '',
  UNIQUE(cert_id, target_type, target_id));
CREATE TABLE IF NOT EXISTS acme_orders(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL,
  account_id INTEGER NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT 'issue',
  status TEXT NOT NULL DEFAULT 'pending',
  staging INTEGER NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  next_retry INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL DEFAULT 0,
  updated INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_acme_orders_domain ON acme_orders(domain, status);
CREATE TABLE IF NOT EXISTS renewal_history(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cert_id INTEGER NOT NULL DEFAULT 0,
  t INTEGER NOT NULL DEFAULT 0,
  result TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL DEFAULT '');
)SQL"},

    {6, "persistent-tasks",
     R"SQL(
CREATE TABLE IF NOT EXISTS task_runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL DEFAULT '',
  started INTEGER NOT NULL DEFAULT 0,
  finished INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT '',
  exit_code INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_task_runs_task ON task_runs(task_id);
CREATE TABLE IF NOT EXISTS task_logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL DEFAULT '',
  t INTEGER NOT NULL DEFAULT 0,
  line TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_task_logs_task ON task_logs(task_id, id);
)SQL"},

    {7, "task-state", ""},
    {8, "dns-zone-sync", ""},
    {9, "ssl-automation", ""},

    {10, "dns-record-history",
     R"SQL(
CREATE TABLE IF NOT EXISTS dns_record_history(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  zone_id INTEGER NOT NULL DEFAULT 0,
  account_id INTEGER NOT NULL DEFAULT 0,
  record_id TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL DEFAULT '',
  before TEXT NOT NULL DEFAULT '',
  after TEXT NOT NULL DEFAULT '',
  user TEXT NOT NULL DEFAULT '',
  t INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_dns_record_history_zone ON dns_record_history(zone_id, t);
)SQL"},

    {11, "dns-automation",
     R"SQL(
CREATE TABLE IF NOT EXISTS ddns_rules(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  zone_id INTEGER NOT NULL DEFAULT 0,
  account_id INTEGER NOT NULL DEFAULT 0,
  record_id TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL DEFAULT 'A',
  source TEXT NOT NULL DEFAULT 'public4',
  iface TEXT NOT NULL DEFAULT '',
  interval INTEGER NOT NULL DEFAULT 300,
  enabled INTEGER NOT NULL DEFAULT 1,
  last_ip TEXT NOT NULL DEFAULT '',
  last_run INTEGER NOT NULL DEFAULT 0,
  last_change INTEGER NOT NULL DEFAULT 0,
  last_result TEXT NOT NULL DEFAULT '',
  last_ok INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL DEFAULT 0,
  updated INTEGER NOT NULL DEFAULT 0,
  UNIQUE(zone_id, name, type));
CREATE INDEX IF NOT EXISTS idx_ddns_rules_zone ON ddns_rules(zone_id);
CREATE TABLE IF NOT EXISTS ddns_history(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id INTEGER NOT NULL DEFAULT 0,
  t INTEGER NOT NULL DEFAULT 0,
  old_ip TEXT NOT NULL DEFAULT '',
  new_ip TEXT NOT NULL DEFAULT '',
  ok INTEGER NOT NULL DEFAULT 0,
  verified INTEGER NOT NULL DEFAULT -1,
  message TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_ddns_history_rule ON ddns_history(rule_id, t);
CREATE TABLE IF NOT EXISTS failover_rules(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  zone_id INTEGER NOT NULL DEFAULT 0,
  account_id INTEGER NOT NULL DEFAULT 0,
  record_id TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL DEFAULT 'A',
  primary_ip TEXT NOT NULL DEFAULT '',
  backups TEXT NOT NULL DEFAULT '[]',
  proto TEXT NOT NULL DEFAULT 'http',
  port INTEGER NOT NULL DEFAULT 80,
  path TEXT NOT NULL DEFAULT '/',
  check_host TEXT NOT NULL DEFAULT '',
  expect_status TEXT NOT NULL DEFAULT '',
  expect_body TEXT NOT NULL DEFAULT '',
  interval INTEGER NOT NULL DEFAULT 60,
  timeout INTEGER NOT NULL DEFAULT 5,
  fail_threshold INTEGER NOT NULL DEFAULT 3,
  recover_threshold INTEGER NOT NULL DEFAULT 5,
  cooldown INTEGER NOT NULL DEFAULT 600,
  auto_failback INTEGER NOT NULL DEFAULT 1,
  mode TEXT NOT NULL DEFAULT 'auto',
  enabled INTEGER NOT NULL DEFAULT 1,
  active_ip TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'unknown',
  fail_count INTEGER NOT NULL DEFAULT 0,
  ok_count INTEGER NOT NULL DEFAULT 0,
  last_check INTEGER NOT NULL DEFAULT 0,
  last_latency INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  last_switch INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL DEFAULT 0,
  updated INTEGER NOT NULL DEFAULT 0,
  UNIQUE(zone_id, name, type));
CREATE INDEX IF NOT EXISTS idx_failover_rules_zone ON failover_rules(zone_id);
CREATE TABLE IF NOT EXISTS failover_history(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id INTEGER NOT NULL DEFAULT 0,
  t INTEGER NOT NULL DEFAULT 0,
  event TEXT NOT NULL DEFAULT '',
  from_ip TEXT NOT NULL DEFAULT '',
  to_ip TEXT NOT NULL DEFAULT '',
  ok INTEGER NOT NULL DEFAULT 0,
  message TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_failover_history_rule ON failover_history(rule_id, t);
CREATE TABLE IF NOT EXISTS health_checks(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id INTEGER NOT NULL DEFAULT 0,
  t INTEGER NOT NULL DEFAULT 0,
  target_ip TEXT NOT NULL DEFAULT '',
  ok INTEGER NOT NULL DEFAULT 0,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  status_code INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_health_checks_rule ON health_checks(rule_id, t);
)SQL"},

    {12, "site-model",
     R"SQL(
CREATE TABLE IF NOT EXISTS site_domains(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL DEFAULT 0,
  host TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 0,
  is_primary INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL DEFAULT 0,
  UNIQUE(site_id, host, port));
CREATE INDEX IF NOT EXISTS idx_site_domains_site ON site_domains(site_id);
CREATE INDEX IF NOT EXISTS idx_site_domains_host ON site_domains(host);
CREATE TABLE IF NOT EXISTS proxy_rules(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL DEFAULT 0,
  path TEXT NOT NULL DEFAULT '/',
  match_type TEXT NOT NULL DEFAULT 'prefix',
  target TEXT NOT NULL DEFAULT '/',
  opts TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 1,
  sort INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL DEFAULT 0,
  updated INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_proxy_rules_site ON proxy_rules(site_id, sort, id);
CREATE TABLE IF NOT EXISTS site_versions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL DEFAULT 0,
  ts INTEGER NOT NULL DEFAULT 0,
  action TEXT NOT NULL DEFAULT '',
  snapshot TEXT NOT NULL DEFAULT '',
  conf TEXT NOT NULL DEFAULT '',
  user TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_site_versions_site ON site_versions(site_id, id);
)SQL"},

    {13, "app-store-sources",
     R"SQL(
CREATE TABLE IF NOT EXISTS app_store_sources(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL DEFAULT '',
  url TEXT UNIQUE NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  builtin INTEGER NOT NULL DEFAULT 0,
  last_sync INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  cached_json TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS app_store_installed(
  app_id TEXT PRIMARY KEY,
  source_id INTEGER NOT NULL DEFAULT 0,
  name TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  service_name TEXT NOT NULL DEFAULT '',
  check_path TEXT NOT NULL DEFAULT '',
  uninstall_command TEXT NOT NULL DEFAULT '',
  installed_at INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0);
)SQL"},

    {14, "perf-indexes",
     R"SQL(
CREATE INDEX IF NOT EXISTS idx_tasks_created ON tasks(created DESC);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires ON auth_sessions(expires);
CREATE INDEX IF NOT EXISTS idx_dns_certs_status ON dns_certs(status);
)SQL"},
    {15, "certificate-acme-ca", ""},
    {16, "login-account-index", "CREATE INDEX IF NOT EXISTS idx_login_events_user ON login_events(user,ok,t)"},
    {17, "dns-records-enhancements", ""},
    {18, "monitor-time-index", "CREATE INDEX IF NOT EXISTS idx_monitor_t ON monitor(t)"},
};

std::string quoted(const std::string &s) { return "'" + util::replaceAll(s, "'", "''") + "'"; }

} // namespace

const std::vector<Migration> &migrations() { return kMigrations; }

bool tableExists(const std::string &table) {
  auto rows = db().query("SELECT name FROM sqlite_master WHERE type='table' AND name=?", {table});
  return !rows.empty();
}

bool columnExists(const std::string &table, const std::string &column) {
  if (!tableExists(table)) return false;
  for (auto &r : db().query("PRAGMA table_info(" + quoted(table) + ")"))
    if (r.get("name") == column) return true;
  return false;
}

void addColumnIfMissing(const std::string &table, const std::string &column, const std::string &definition) {
  if (columnExists(table, column)) return;
  db().exec("ALTER TABLE " + quoted(table) + " ADD COLUMN " + column + " " + definition);
}

int schemaVersion() {
  db().exec("CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL,"
            " applied_at INTEGER NOT NULL DEFAULT 0)");
  auto rows = db().query("SELECT COALESCE(MAX(version),0) AS v FROM schema_migrations");
  return rows.empty() ? 0 : int(rows[0].getInt("v"));
}

void runMigrations() {
  int current = schemaVersion();
  for (const auto &m : migrations()) {
    if (m.version <= current) continue;
    db().exec("BEGIN IMMEDIATE");
    try {
      // The v7 indexes reference the new state column.
      if (m.version == 7) addColumnIfMissing("tasks", "state", "TEXT NOT NULL DEFAULT ''");
      if (m.sql && *m.sql) db().exec(m.sql);
      // Column additions are kept out of the raw SQL above because SQLite has no
      // "ADD COLUMN IF NOT EXISTS"; they are applied idempotently here.
      if (m.version == 2) {
        addColumnIfMissing("users", "disabled", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("users", "last_login", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("users", "must_change", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("users", "password_changed", "INTEGER NOT NULL DEFAULT 0");
      } else if (m.version == 4) {
        addColumnIfMissing("dns_accounts", "credentials_enc", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("dns_accounts", "status", "TEXT NOT NULL DEFAULT 'active'");
        addColumnIfMissing("dns_accounts", "last_sync", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("dns_accounts", "last_error", "TEXT NOT NULL DEFAULT ''");
      } else if (m.version == 5) {
        addColumnIfMissing("dns_zones", "cert_id", "INTEGER NOT NULL DEFAULT 0");
      } else if (m.version == 6) {
        addColumnIfMissing("tasks", "progress", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("tasks", "parent", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("tasks", "attempts", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("tasks", "max_attempts", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("tasks", "retry_at", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("tasks", "lock_key", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("tasks", "started", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("tasks", "result", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("tasks", "payload", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("tasks", "resumable", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("tasks", "user", "TEXT NOT NULL DEFAULT ''");
      } else if (m.version == 7) {
        addColumnIfMissing("tasks", "state", "TEXT NOT NULL DEFAULT ''");
        // Legacy rows only carry the numeric status; derive the state name once.
        db().exec("UPDATE tasks SET state=CASE status WHEN '0' THEN 'running' WHEN '1' THEN 'success' "
                  "WHEN '2' THEN 'failed' WHEN '3' THEN 'cancelled' ELSE 'interrupted' END WHERE state=''");
        // Indexes can only be created once the column exists.
        db().exec("CREATE INDEX IF NOT EXISTS idx_tasks_state ON tasks(state)");
        db().exec("CREATE INDEX IF NOT EXISTS idx_tasks_lock ON tasks(lock_key, state)");
      } else if (m.version == 8) {
        // Zone sync keeps the authoritative NS set and record count per zone.
        addColumnIfMissing("dns_zones", "name_servers", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("dns_zones", "record_count", "INTEGER NOT NULL DEFAULT 0");
        db().exec("CREATE INDEX IF NOT EXISTS idx_dns_zones_account ON dns_zones(account_id, lost)");
      } else if (m.version == 9) {
        // Certificate centre metadata, version history and site bindings. The
        // tables themselves come from v5; only the columns the panel needs are
        // added here, and indexes are created after the columns exist.
        addColumnIfMissing("dns_certs", "san", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("dns_certs", "issuer", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("dns_certs", "fingerprint", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("dns_certs", "algorithm", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("dns_certs", "next_renew", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("dns_certs", "last_renew", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("dns_certs", "last_renew_result", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("dns_certs", "last_alert", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("dns_certs", "staging", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("sites", "cert_locked", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("sites", "cert_id", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("certificate_versions", "domain", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("certificate_versions", "version_name", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("certificate_bindings", "fingerprint", "TEXT NOT NULL DEFAULT ''");
        addColumnIfMissing("certificate_bindings", "status", "TEXT NOT NULL DEFAULT ''");
        db().exec("CREATE INDEX IF NOT EXISTS idx_cert_versions_domain ON certificate_versions(domain, version_name)");
        db().exec("CREATE INDEX IF NOT EXISTS idx_cert_bindings_domain ON certificate_bindings(domain, target_id)");
      } else if (m.version == 12) {
        // Site model split: structured settings + default/expiry columns, and
        // child tables backfilled from the legacy JSON columns.
        addColumnIfMissing("sites", "settings", "TEXT NOT NULL DEFAULT '{}'");
        addColumnIfMissing("sites", "default_site", "INTEGER NOT NULL DEFAULT 0");
        addColumnIfMissing("sites", "expires_at", "INTEGER NOT NULL DEFAULT 0");
        sites::backfillSiteModel();
      } else if (m.version == 13) {
        db().insert("INSERT OR IGNORE INTO app_store_sources(name,url,enabled,builtin,created) VALUES(?,?,1,1,?)",
                    {"Wushang 官方应用商店", "https://wushang.dagongren.tech/app-store/apps.json",
                     std::to_string(util::nowSec())});
      } else if (m.version == 15) {
        addColumnIfMissing("dns_certs", "acme_ca", "TEXT NOT NULL DEFAULT 'letsencrypt'");
      } else if (m.version == 17) {
        addColumnIfMissing("dns_records", "values_json", "TEXT NOT NULL DEFAULT '[]'");
        addColumnIfMissing("dns_zones", "records_synced_at", "INTEGER NOT NULL DEFAULT 0");
      }
      db().insert("INSERT INTO schema_migrations(version,name,applied_at) VALUES(?,?,?)",
                 {std::to_string(m.version), m.name, std::to_string(util::nowSec())});
      db().exec("COMMIT");
    } catch (...) {
      try {
        db().exec("ROLLBACK");
      } catch (...) {
      }
      throw;
    }
    current = m.version;
  }
}

} // namespace panel
