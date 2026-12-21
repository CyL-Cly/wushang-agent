#pragma once
// Zone synchronisation for DNS accounts.
//
// A sync lists every publicly hosted zone of an account, stores it in
// `dns_zones`, marks domains that disappeared as lost (keeping certificates and
// site configuration untouched) and resolves ownership when the same domain is
// hosted by more than one account.
#include "provider.hpp"
#include <string>
#include <vector>

namespace panel::dns {

struct SyncSummary {
  int added = 0;
  int updated = 0;
  int lost = 0;
  int conflicts = 0;
  std::string message;
};

// Synchronises one account. Returns false and fills `error` on failure; the
// account row records last_sync / last_error either way.
bool syncAccount(const std::string &accountId, SyncSummary &summary, std::string &error);

// Re-evaluates ownership for every domain that appears in more than one account.
int resolveOwnershipConflicts();

// Starts the background loop that re-syncs every account every six hours.
void startSyncScheduler();

// Registers the "dns-sync" task kind so scheduled syncs survive a restart.
void registerSyncTaskKind();

// Runs a single DNS account sync pass across all configured accounts.
void runSyncPass();

} // namespace panel::dns
