#pragma once
#include "json.hpp"
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <sqlite3.h>
#include <string>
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
  void exec(const std::string &sql);
  std::vector<Row> query(const std::string &sql, const std::vector<std::string> &params = {});
  int64_t insert(const std::string &sql, const std::vector<std::string> &params = {});
  int changes();
  int64_t lastInsertId();

private:
  sqlite3 *db_ = nullptr;
  std::recursive_mutex mu_;
};

Db &db();
void initSchema();
std::string getSetting(const std::string &key, const std::string &def = "");
void setSetting(const std::string &key, const std::string &value);
bool isSensitiveSetting(const std::string &key);
Json allSettings();

} // namespace panel