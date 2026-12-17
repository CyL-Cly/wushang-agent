#pragma once
#include <string>
#include <vector>

namespace panel {

struct Migration {
  int version;
  const char *name;
  const char *sql;
};

// Ordered, append-only list. Never edit a released migration; add a new one.
const std::vector<Migration> &migrations();
int schemaVersion();
// Applies every pending migration inside its own transaction.
void runMigrations();

// Helpers used by migrations and by defensive runtime checks.
bool tableExists(const std::string &table);
bool columnExists(const std::string &table, const std::string &column);
void addColumnIfMissing(const std::string &table, const std::string &column, const std::string &definition);

} // namespace panel
