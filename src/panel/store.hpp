#pragma once
#include "json.hpp"
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <sqlite3.h>
#include <string>
#include <type_traits>
#include <vector>

namespace panel {

class Db {
public:
  struct Row {
    std::map<std::string, std::string> cols;
    std::set<std::string> nulls;
    std::string get(const std::string &k, const std::string &def = "") const {
      if (nulls.count(k)) return def;
      auto it = cols.find(k);
      return it == cols.end() ? def : it->second;
    }
    bool has(const std::string &k) const { return cols.count(k) > 0 && !nulls.count(k); }
    bool isNull(const std::string &k) const { return nulls.count(k) > 0 || !cols.count(k); }
    int64_t getInt(const std::string &k, int64_t def = 0) const {
      if (!has(k)) return def;
      try {
        return std::stoll(cols.at(k));
      } catch (...) {
        return def;
      }
    }
    double getDouble(const std::string &k, double def = 0) const {
      if (!has(k)) return def;
      try {
        return std::stod(cols.at(k));
      } catch (...) {
        return def;
      }
    }
  };

  bool open(const std::string &path, std::string &err);
  // Closes the connection and checkpoints the WAL. Used before the database
  // file is replaced on disk (backup restore) so no handle stays open on it.
  // Every later call throws instead of touching a dangling handle.
  void close();
  void exec(const std::string &sql);
  std::vector<Row> query(const std::string &sql, const std::vector<std::string> &params = {});
  void queryEach(const std::string &sql, const std::vector<std::string> &params,
                 const std::function<void(sqlite3_stmt *)> &onRow);
  int64_t insert(const std::string &sql, const std::vector<std::string> &params = {});
  int changes();
  int64_t lastInsertId();
  // Runs a non-blocking PASSIVE WAL checkpoint. Returns false if the connection
  // is busy, closed, or currently inside a transaction on this handle.
  bool checkpointWal();
  // Keep the connection private from ATTACH through DETACH, including rollback.
  void attachedTransaction(const std::string &path, const std::function<void()> &fn);

  // Runs fn while holding the database lock inside a single transaction, so a
  // multi-statement update cannot interleave with statements from other threads.
  template <typename F> auto transaction(F &&fn) {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    exec("BEGIN IMMEDIATE");
    try {
      using R = std::invoke_result_t<F>;
      if constexpr (std::is_void_v<R>) {
        fn();
        exec("COMMIT");
      } else {
        R result = fn();
        exec("COMMIT");
        return result;
      }
    } catch (...) {
      try {
        exec("ROLLBACK");
      } catch (...) {
      }
      throw;
    }
  }

private:
  sqlite3 *db_ = nullptr;
  std::recursive_mutex mu_;
};

Db &db();
void initSchema();
void invalidateSettingsCache();
void setDbResetHook(std::function<void()> hook);
void setAuthTableChangedHook(std::function<void()> hook);
std::string getSetting(const std::string &key, const std::string &def = "");
void setSetting(const std::string &key, const std::string &value);
bool isSensitiveSetting(const std::string &key);
Json allSettings();

} // namespace panel
