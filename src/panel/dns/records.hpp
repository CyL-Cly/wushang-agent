#pragma once
// DNS record management on top of the unified provider layer.
//
// Records are always handled as fully qualified names inside one zone. The
// module keeps a local cache in `dns_records` (refreshed from the provider),
// converts between single records and provider side record sets, validates
// values before anything is written, records every change in
// `dns_record_history` and can check what a name actually resolves to.
#include "provider.hpp"
#include <set>
#include <string>
#include <vector>

namespace panel::dns {

// A zone row from `dns_zones` together with the account that owns it.
struct ZoneRef {
  std::string id;        // dns_zones.id
  std::string accountId; // dns_accounts.id
  std::string domain;    // normalised zone domain
  std::string zoneId;    // provider side identifier
  std::string provider;  // provider type of the owning account
  bool authoritative = true;
  bool lost = false;
  int64_t recordsSyncedAt = 0;
};

// Loads a zone row; returns false and fills `err` when it does not exist.
bool loadZone(const std::string &zoneRowId, ZoneRef &out, std::string &err);

// Finds the authoritative zone that hosts `fqdn` (longest suffix match).
bool findZoneForHost(const std::string &fqdn, ZoneRef &out, std::string &err);

// True for the record types the panel manages.
bool supportedRecordType(const std::string &type);

// Turns a user supplied name ("@", "www", "www.example.com") into the fully
// qualified name inside the zone. Returns "" and fills `err` when the name
// belongs to another zone.
std::string normalizeRecordName(const ZoneRef &zone, const std::string &raw, std::string &err);

// Validates a record for the given provider; `err` receives a Chinese message.
bool validateRecord(const ZoneRef &zone, const Record &rec, std::string &err);

// Fields the provider ignores, so the interface can disable them and say why.
std::vector<std::string> unsupportedFields(const ZoneRef &zone);

// True when the zone's owning provider supports record management.
bool supportsRecords(const ZoneRef &zone);

// Reads the live records from the provider and refreshes the local cache.
bool refreshRecords(const ZoneRef &zone, std::vector<Record> &out, std::string &err);
// Records from the local cache, without calling the provider.
std::vector<Record> cachedRecords(const ZoneRef &zone);

// Writes through to the provider. `oldValue` is the value being replaced and
// is used to keep the sibling values of a provider side record set intact.
bool createRecord(const ZoneRef &zone, const Record &rec, const std::string &user, std::string &err);
bool updateRecord(const ZoneRef &zone, const Record &rec, const std::string &oldValue, const std::string &user,
                  std::string &err);
bool deleteRecord(const ZoneRef &zone, const std::string &recordId, const std::string &value,
                  const std::string &user, std::string &err);

// Records that would clash with `rec`: a CNAME never shares a name with other
// records, and an identical record is a duplicate. `ignoreRecordId` skips the
// record that is being edited.
struct Conflict {
  std::string kind;   // "cname" or "duplicate"
  std::string detail; // Chinese explanation
};
std::vector<Conflict> detectConflicts(const std::vector<Record> &existing, const Record &rec,
                                      const std::string &ignoreRecordId);

// What a name currently resolves to (system resolver, best effort).
struct ResolveResult {
  bool ok = false;
  std::vector<std::string> values;
  std::string error;
};
ResolveResult resolveCheck(const std::string &fqdn, const std::string &type);

// Replaces one address with another in every A / AAAA record of a zone.
struct ReplaceSummary {
  int matched = 0;
  int changed = 0;
  std::vector<std::string> errors;
};
bool replaceAddress(const ZoneRef &zone, const std::string &oldIp, const std::string &newIp, bool dryRun,
                    ReplaceSummary &out, std::string &err);

// Create missing A / AAAA records without overwriting existing DNS targets.
Json createSiteRecords(const std::set<std::string> &hosts, const std::string &ip, const std::string &user);

// Writes one row into `dns_record_history`.
void recordHistory(const ZoneRef &zone, const std::string &action, const Record &before, const Record &after,
                   const std::string &user);

} // namespace panel::dns
