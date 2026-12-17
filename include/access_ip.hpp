#pragma once
#include "agent.hpp"
#include <filesystem>
#include <sqlite3.h>

namespace agent::accessip {
namespace fs = std::filesystem;
using Cancel = std::function<bool()>;
using Number = long long;
enum Policy { Disabled, Online, Offline };

inline string utf8(const fs::path &p) {
  auto text = p.u8string();
  return {text.begin(), text.end()};
}
struct Query {
  sqlite3_stmt *q = nullptr;
  Query(sqlite3 *db, const char *sql) {
    if (sqlite3_prepare_v2(db, sql, -1, &q, nullptr) != SQLITE_OK)
      throw std::runtime_error(sqlite3_errmsg(db));
  }
  ~Query() { sqlite3_finalize(q); }
  Query(const Query &) = delete;
  void bind(int i, const string &s) {
    check(sqlite3_bind_text(q, i, s.data(), int(s.size()), SQLITE_TRANSIENT));
  }
  void bind(int i, Number n) { check(sqlite3_bind_int64(q, i, n)); }
  void check(int rc) {
    if (rc != SQLITE_OK)
      throw std::runtime_error(sqlite3_errmsg(sqlite3_db_handle(q)));
  }
  template <class... T> bool start(const T &...values) {
    sqlite3_reset(q);
    int i = 0;
    (bind(++i, values), ...);
    return next();
  }
  bool next() {
    auto rc = sqlite3_step(q);
    if (rc == SQLITE_DONE)
      return false;
    if (rc != SQLITE_ROW)
      check(rc);
    return true;
  }
  string str(int i = 0) {
    auto p = sqlite3_column_text(q, i);
    return p ? reinterpret_cast<const char *>(p) : "";
  }
  Number num(int i = 0) { return sqlite3_column_int64(q, i); }
};
struct Store {
  sqlite3 *db = nullptr;
  explicit Store(const fs::path &dir);
  Store(const Store &) = delete;
  ~Store() { sqlite3_close(db); }
  void exec(const char *sql);
  string get(const string &key);
  Number number(const string &key);
  void set(const string &key, const string &v);
  void set(const string &key, Number n) { set(key, std::to_string(n)); }
  bool scan(const std::set<string> &paths, const Cancel &cancel, bool defaults = true);
  bool force(Number pending);
  Policy policy(const std::map<string, std::optional<Policy>> &);
  AccessReport batch(Number cursor);
};
struct Channel {
  AccessSettings settings;
  string panel;
  std::mutex mutex;
  std::optional<Frame> pending;
  Clock::time_point sent{};
  Number confirmed = 0;
  std::optional<Frame> take();
  void ack(const AccessAck &msg);
};
void configure(const std::vector<Config> &);
std::shared_ptr<Channel> connect(const Config &, const AccessSettings &);
void run(std::stop_token);
bool normalize(string &ip, bool &isLocal);
string decodeRegion(sqlite3 *, const string &);
string prettyRegion(const string &);
using Progress = std::function<void(const string &)>;
struct Download {
  std::function<uintmax_t(const fs::path &)> space = [](auto &p) { return fs::space(p).available; };
  std::function<bool(const string &, std::ostream &)> get;
};
void resolve(Store &, const fs::path &, bool offline, bool china, const Cancel &, const Progress &,
             const Download & = {});
} // namespace agent::accessip
