#pragma once
// DNS automation: dynamic DNS updates (DDNS), direct health checks and
// primary/backup failover.
//
// All three modules talk to the provider layer through `dns/records` so that
// every change is validated, cached and written to the record history.
// Health checks always probe the target IP directly with the correct Host
// header and TLS SNI, so the current DNS answer can never influence the result.
//
// Single node limitation: when the panel's own server is offline (power loss,
// network outage affecting the whole host), neither DDNS updates nor health
// checks and failover switches can run. The UI and docs state this explicitly.
#include "json.hpp"
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace panel::dns {

// ------------------------- address detection -------------------------

// `source`: public4 | public6 | interface. `family`: A | AAAA.
std::string detectAddress(const std::string &source, const std::string &iface, const std::string &family,
                          std::string &err);

// HTTP GET used for public address detection (injectable in tests).
using HttpFetcher = std::function<bool(const std::string &url, bool ipv6, int timeoutSec, std::string &body,
                                      std::string &err)>;
void setHttpFetcher(HttpFetcher f);

// ------------------------- DDNS -------------------------

struct DdnsResult {
  bool ok = false;
  bool changed = false;
  bool skipped = false;
  bool verified = false;
  std::string ip;
  std::string message;
};

// Runs one DDNS rule now: detects the address, updates the record when the
// address changed and verifies what the name resolves to afterwards.
DdnsResult runDdnsRule(int64_t ruleId);
// Evaluates all due rules. Returns the number of rules processed.
int runDueDdns(int64_t now = 0);

// ------------------------- health check -------------------------

struct HealthResult {
  bool ok = false;
  int statusCode = 0;
  int latencyMs = 0;
  std::string error;
};

// Probes `targetIp` directly. `host` is used for the Host header and TLS SNI.
HealthResult probeTarget(const std::string &proto, const std::string &targetIp, int port, const std::string &host,
                         const std::string &path, const std::string &expectStatus, const std::string &expectBody,
                         int timeoutSec);

using ProbeFn = std::function<HealthResult(const std::string &proto, const std::string &ip, int port,
                                           const std::string &host, const std::string &path,
                                           const std::string &expectStatus, const std::string &expectBody,
                                           int timeoutSec)>;
void setProbe(ProbeFn fn);

// Checks whether an HTTP status code matches the expectation string:
// empty = any 2xx/3xx, "200" = exact, "200-299" = range, "200,204" = list.
bool statusMatches(const std::string &expect, int code);

// ------------------------- failover -------------------------

struct FailoverOutcome {
  bool ok = false;        // the check succeeded
  bool switched = false;  // the record was changed
  std::string event;      // "", "switch", "failback", "switch-failed", "failback-failed"
  std::string message;
  int statusCode = 0;
  int latencyMs = 0;
};

// Evaluates one failover rule once. `now` = 0 uses the current time.
FailoverOutcome evaluateFailoverRule(int64_t ruleId, int64_t now = 0);
// Switch the record to `targetIp` (primary or one of the backups) by hand.
bool manualSwitchFailover(int64_t ruleId, const std::string &targetIp, const std::string &user, std::string &err);
// Evaluates all enabled rules whose interval elapsed.
int runDueFailover(int64_t now = 0);

// A record can only be controlled by one mechanism. Returns false and fills
// `err` when a rule of the opposite kind already controls the same record.
bool checkRecordControlConflict(int64_t zoneId, const std::string &name, const std::string &type, bool failover,
                                int64_t ignoreRuleId, std::string &err);

// Resolves the record row id (provider record id) for a zone/name/type from
// the local cache or the provider. Returns "" when the record does not exist.
std::string findRecordId(int64_t zoneId, const std::string &name, const std::string &type, std::string &err);

// Earliest unix second when a DDNS or failover rule is due, 0 when due now, or -1 when none are enabled.
int64_t nextAutomationDueSec(int64_t now = 0);
void notifyAutomationScheduler();
void setAutomationNotifyHook(std::function<void()> fn);
void startAutomationScheduler();

} // namespace panel::dns