#pragma once
// Certificate automation: acme.sh DNS-01 issuance, deployment to matching
// sites and renewal scheduling.
#include "cert.hpp"
#include "tasks/tasks.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace panel::dns {
struct Provider;
}

namespace panel::ssl {

struct IssueOptions {
  std::string domain;    // apex domain; the certificate covers domain + *.domain
  std::string accountId; // DNS account used for the DNS-01 challenge
  std::string email;
  std::string ca = "letsencrypt";
  // Classical key types only: no public CA issues post-quantum certificates yet.
  // P-384 / RSA 3072 are the defaults the CAs recommend.
  std::string keyType = "ec-384"; // ec-256 | ec-384 | rsa2048 | rsa3072 | rsa4096
  bool staging = false;
  bool force = false;     // explicit re-issuance; never set by the automatic paths
  bool applySites = true; // deploy to matching sites after a successful issuance
  bool renewal = false;

  std::string contactEmail() const { return email.empty() ? "admin@" + domain : email; }
};

// Key types the ACME client can request today.
bool isSupportedKeyType(const std::string &keyType);
// Reserved for post-quantum certificates (ML-DSA / Merkle Tree Certificates).
// The names are accepted by the API so the interface does not have to change
// when a CA starts issuing them; issuance itself is refused until then.
bool isPostQuantumKeyType(const std::string &keyType);
bool isEcKeyType(const std::string &keyType);

std::string normalizeCa(const std::string &ca);
bool isValidCa(const std::string &ca);
std::string caDisplayName(const std::string &ca);
std::string defaultAcmeCa();

struct GoogleEabConfig {
  std::string kid;
  std::string hmacKey;
  bool configured() const { return !kid.empty() && !hmacKey.empty(); }
};

GoogleEabConfig loadGoogleEab();
bool saveGoogleEab(const std::string &kid, const std::string &hmacKey, std::string &err);
void clearGoogleEab();
std::string googleCaDir(bool staging = false);
bool googleAccountRegistered(bool staging = false);
bool registerGoogleAccount(const GoogleEabConfig &provided, const std::string &email, std::string &err);
std::string googleRegistrationScript(const GoogleEabConfig &eab, const std::string &email);
std::string buildIssueScriptForTest(const dns::Provider &p, const Json &cred, const IssueOptions &opt,
                                    const std::string &outDir);

std::string issueOptionsError(const IssueOptions &opt);
bool isAcmeRateLimit(const std::string &line);
int64_t parseAcmeRetryAfter(const std::string &line);
std::string summarizeAcmeFailure(const std::vector<std::string> &lines, int exitCode);
Json issuePayload(const IssueOptions &opt);
IssueOptions issueFromPayload(const Json &payload);

// One order per task run. Only recovery may lack the original order id.
namespace orders {
int64_t create(const IssueOptions &opt, int64_t now);
void update(int64_t orderId, const std::string &domain, const std::string &status, const std::string &error, int64_t now,
            int64_t nextRetry = 0);
// The exact set of identifiers is shared across DNS accounts, but staging has separate limits.
int64_t nextRetry(const std::string &domain, bool staging, int64_t now);
} // namespace orders

// acme.sh locations. Staging and production use separate homes so a test
// certificate can never end up in the production store.
std::string acmeHome(bool staging);
std::string acmeBin(bool staging);
std::string acmeConfigHome(bool staging, const std::string &ca);
// Version the panel pins; installed acme.sh must match it.
std::string pinnedAcmeVersion();
bool acmeInstalled(bool staging);

// Renewal time acme.sh recorded for a certificate (the window recommended by
// the CA), or 0 when it is unknown.
int64_t acmeNextRenew(const std::string &domain, bool staging, const std::string &ca = "letsencrypt",
                      bool ecc = false);

// True when a certificate is due for renewal: the CA window when known,
// otherwise the last third of its lifetime.
bool dueForRenewal(const std::string &domain, const CertInfo &info, int64_t now);

// Issues one certificate for one domain. Returns 0 on success.
int issueDomain(Task &task, const IssueOptions &opt);

struct DeployResult {
  int matched = 0;
  int deployed = 0;
  int skippedLocked = 0;
  std::string error;
};

// Deploys the active certificate of a domain to every site whose bound domains
// are all covered by it. Locked sites are left untouched; a failing web server
// configuration test or reload restores the previous certificates.
DeployResult deployToSites(const std::string &domain, Task *task);

// Installs the active certificate of a domain as the panel's own HTTPS
// certificate. The panel certificate is chosen explicitly, never by automatic
// site matching.
bool deployToPanel(const std::string &domain, std::string &err);

// Expiry alert threshold (14 / 7 / 3 / 1 days) that should fire now, or 0 when
// no new alert is due. `lastAlert` is the threshold that already fired.
int dueAlertThreshold(int64_t daysLeft, int64_t lastAlert);

// Creates one task per domain that needs a certificate or a renewal. When
// `taskIds` is given, the ids of the created tasks are appended in order.
int planAutoIssue(const std::string &accountId, const std::string &user,
                  std::vector<std::string> *taskIds = nullptr);

// Daily renewal check plus expiry alerts (14 / 7 / 3 / 1 days).
void startRenewalScheduler();

// Registers the "ssl-issue" task kind so restarts can resume certificate work.
void registerSslTaskKind();

// Cleans up leftover issuance scripts from earlier crashes.
void cleanupStaleIssueScripts();

// Runs a single renewal & expiry-alert check pass (updates `lastScan` when a full scan runs).
void runRenewalPass(int64_t &lastScan);

} // namespace panel::ssl
