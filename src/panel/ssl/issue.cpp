#include "issue.hpp"
#include "api.hpp"
#include "core/audit.hpp"
#include "core/crypto.hpp"
#include "dns/catalog.hpp"
#include "dns/credentials.hpp"
#include "store.hpp"
#include "util.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string_view>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;

namespace panel::ssl {

namespace orders {

int64_t create(const IssueOptions &opt, int64_t now) {
  const auto stamp = std::to_string(now);
  return db().insert("INSERT INTO acme_orders(domain,account_id,kind,status,staging,attempts,last_error,next_retry,"
                     "created,updated) VALUES(?,?,?,'pending',?,0,'',0,?,?)",
                     {opt.domain, opt.accountId, opt.renewal ? "renew" : "issue", opt.staging ? "1" : "0", stamp, stamp});
}

void update(int64_t orderId, const std::string &domain, const std::string &status, const std::string &error, int64_t now,
            int64_t nextRetry) {
  // A task retry creates a new order. A CA retry within this run starts another attempt on the same order.
  const auto increment = status == "issuing" ? "1" : "0";
  if (orderId == 0) {
    // Select and update atomically. Never fall back from a stale, nonzero id.
    db().insert("UPDATE acme_orders SET status=?,last_error=?,attempts=attempts+?,updated=?,next_retry=? WHERE id=("
                "SELECT id FROM acme_orders WHERE domain=? AND status IN ('pending','issuing') ORDER BY id DESC LIMIT 1)",
                {status, error, increment, std::to_string(now), std::to_string(nextRetry), domain});
    return;
  }
  db().insert("UPDATE acme_orders SET status=?,last_error=?,attempts=attempts+?,updated=?,next_retry=? "
              "WHERE id=? AND domain=? AND status IN ('pending','issuing')",
              {status, error, increment, std::to_string(now), std::to_string(nextRetry), std::to_string(orderId), domain});
}

int64_t nextRetry(const std::string &domain, bool staging, int64_t now) {
  auto rows = db().query("SELECT MAX(next_retry) AS until_at FROM acme_orders "
                         "WHERE domain=? AND staging=? AND status='failed' AND next_retry>?",
                         {domain, staging ? "1" : "0", std::to_string(now)});
  return rows.empty() ? 0 : rows[0].getInt("until_at");
}

} // namespace orders

namespace {

constexpr int kMaxParallel = 2;

std::mutex g_slotMu;
std::condition_variable g_slotCv;
int g_running = 0;
std::atomic_bool g_schedulerStarted{false};

class Slot {
public:
  Slot() {
    std::unique_lock<std::mutex> lk(g_slotMu);
    g_slotCv.wait(lk, [] { return g_running < kMaxParallel; });
    ++g_running;
  }
  ~Slot() {
    {
      std::lock_guard<std::mutex> lk(g_slotMu);
      --g_running;
    }
    g_slotCv.notify_one();
  }
};

std::string lowerStr(std::string s) {
  for (auto &c : s) c = char(tolower((unsigned char)c));
  return s;
}

std::string hostOf(const std::string &binding) {
  std::string h = lowerStr(util::trim(binding));
  auto colon = h.rfind(':');
  if (colon != std::string::npos && h.find(':') == colon) h = h.substr(0, colon);
  while (!h.empty() && h.back() == '.') h.pop_back();
  return h;
}

std::vector<std::string> siteHosts(const std::string &domainsJson) {
  std::vector<std::string> out;
  // Keep the parsed value alive for the whole loop; a range over a member of a
  // temporary would dangle.
  Json domains = Json::parseOr(domainsJson, Json::array());
  for (auto &d : domains.arr()) {
    std::string h = hostOf(d.str());
    if (!h.empty()) out.push_back(h);
  }
  return out;
}

int64_t upsertCertRow(const IssueOptions &opt) {
  return db().transaction([&] {
    const auto now = util::nowSec();
    db().insert("INSERT INTO dns_certs(domain,account_id,provider,status,message,cert_path,key_path,issued,expires,"
                "auto_renew,created,staging,acme_ca) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(domain) DO UPDATE SET "
                "account_id=excluded.account_id,status=excluded.status,message=excluded.message,"
                "cert_path=excluded.cert_path,key_path=excluded.key_path",
                {opt.domain, opt.accountId, "", "issuing", "", currentCertPath(opt.domain), currentKeyPath(opt.domain),
                 "0", "0", "1", std::to_string(now), opt.staging ? "1" : "0", opt.ca});
    return orders::create(opt, now);
  });
}

int64_t certIdOf(const std::string &domain) {
  auto rows = db().query("SELECT id FROM dns_certs WHERE domain=?", {domain});
  return rows.empty() ? 0 : rows[0].getInt("id");
}

void recordRenewal(const std::string &domain, const std::string &result, const std::string &message) {
  db().insert("INSERT INTO renewal_history(cert_id,t,result,message) VALUES(?,?,?,?)",
              {std::to_string(certIdOf(domain)), std::to_string(util::nowSec()), result, message});
}

void failCertRow(int64_t orderId, const std::string &domain, const std::string &message, int64_t nextRetry = 0) {
  db().transaction([&] {
    const auto now = util::nowSec();
    db().insert("UPDATE dns_certs SET status='failed',message=?,last_renew=?,last_renew_result='failed' WHERE domain=?",
                {message, std::to_string(now), domain});
    orders::update(orderId, domain, "failed", message, now, nextRetry);
    recordRenewal(domain, "failed", message);
  });
}

std::string versionNumber(const std::string &version) {
  std::string digits = version.size() > 1 && version[0] == 'v' ? version.substr(1) : version;
  auto dash = digits.find('-');
  if (dash != std::string::npos) digits = digits.substr(0, dash);
  return digits;
}

// Expiry alerts are appended so the history of a certificate stays readable.
void appendAlert(const std::string &line) {
  util::mkdirp(logsDir());
  std::ofstream out(logsDir() + "/ssl-alerts.log", std::ios::app);
  if (out.good()) out << line << "\n";
}

void finishCertRow(int64_t orderId, const IssueOptions &opt, const CertInfo &info, const std::string &version) {
  const auto &domain = opt.domain;
  int64_t now = util::nowSec();
  int64_t lifetime = info.notAfter - info.notBefore;
  int64_t nextRenew = lifetime > 0 ? info.notAfter - lifetime / 3 : now + 86400;
  std::string san;
  for (auto &s : info.sans) {
    if (!san.empty()) san += ", ";
    san += s;
  }
  // The numeric version column is unique per certificate; the directory name is
  // kept next to it.
  std::string digits = versionNumber(version);
  db().transaction([&] {
    db().insert("UPDATE dns_certs SET status='issued',message='',acme_ca=?,staging=?,issued=?,expires=?,san=?,issuer=?,fingerprint=?,"
                "algorithm=?,next_renew=?,last_renew=?,last_renew_result='success',last_alert=0 WHERE domain=?",
                {opt.ca, opt.staging ? "1" : "0", std::to_string(now), std::to_string(info.notAfter), san, info.issuer,
                 info.fingerprint, info.algorithm, std::to_string(nextRenew), std::to_string(now), domain});
    db().insert("INSERT OR REPLACE INTO certificate_versions(cert_id,version,cert_path,key_path,issued,expires,san,"
                "issuer,fingerprint,created,domain,version_name) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                {std::to_string(certIdOf(domain)), digits, currentCertPath(domain), currentKeyPath(domain),
                 std::to_string(info.notBefore), std::to_string(info.notAfter), san, info.issuer, info.fingerprint,
                 std::to_string(now), domain, version});
    orders::update(orderId, domain, "success", "", now);
    recordRenewal(domain, "success", "版本 " + version);
  });
  pruneVersions(domain, 5);
}

std::string reloadCmd() {
  return "systemctl reload openresty >/dev/null 2>&1; systemctl reload wushang-nginx >/dev/null 2>&1; true";
}

std::string buildAcmeBootstrapScript(const std::string &home, const std::string &version, const std::string &email) {
  std::string emailArg = email.empty() ? "" : (" --email " + util::shellEscapeArg(email));
  std::string s;
  s += "set -e\n";
  s += "ACME_HOME=" + util::shellEscapeArg(home) + "\n";
  s += "PINNED=" + util::shellEscapeArg(version) + "\n";
  // Every task of an account shares one ACME_HOME. Concurrent runs used to race on
  // the acme.sh install (shared tarball and extraction directory) and on the ACME
  // account registration, which left half installed files behind and made the
  // version check and "Cannot find account id url" fail. Serialise the whole
  // script so at most one issuance touches ACME_HOME at a time.
  s += "mkdir -p \"$ACME_HOME\"\n";
  s += "if command -v flock >/dev/null 2>&1; then\n";
  s += "  exec 9>" + util::shellEscapeArg(home + "/.issue.lock") + "\n";
  s += "  flock 9\n";
  s += "fi\n";
  // Install the pinned release when missing or when the installed version differs.
  s += "if [ ! -x \"$ACME_HOME/acme.sh\" ] || ! \"$ACME_HOME/acme.sh\" --version 2>/dev/null | grep -q \"$PINNED\"; then\n";
  s += "  echo \"安装 acme.sh $PINNED ...\"\n";
  s += "  mkdir -p /www/server/src/acme-src\n";
  s += "  rm -f /www/server/src/acme-pinned.tar.gz\n";
  s += "  curl -fsSL --max-time 180 --connect-timeout 20 -o /www/server/src/acme-pinned.tar.gz "
       "\"https://codeload.github.com/acmesh-official/acme.sh/tar.gz/refs/tags/$PINNED\"\n";
  s += "  rm -rf /www/server/src/acme-src && mkdir -p /www/server/src/acme-src\n";
  s += "  tar xzf /www/server/src/acme-pinned.tar.gz -C /www/server/src/acme-src\n";
  s += "  D=$(find /www/server/src/acme-src -maxdepth 3 -name acme.sh -type f | head -1)\n";
  s += "  [ -n \"$D\" ] || { echo 'acme.sh 安装包无效'; exit 1; }\n";
  s += "  (cd \"$(dirname \"$D\")\" && ./acme.sh --install --home \"$ACME_HOME\"" + emailArg + " --nocron)\n";
  s += "fi\n";
  s += "[ -x \"$ACME_HOME/acme.sh\" ] || { echo 'acme.sh 安装失败'; exit 1; }\n";
  s += "\"$ACME_HOME/acme.sh\" --version 2>/dev/null | grep -q \"$PINNED\" || { echo \"acme.sh 版本与固定版本 $PINNED 不一致\"; exit 1; }\n";
  s += "ACME=\"$ACME_HOME/acme.sh\"\n";
  s += "export LE_WORKING_DIR=\"$ACME_HOME\"\n";
  return s;
}

// acme.sh shares a domain directory across all curves (and another across RSA
// sizes). Resolve conflicts under the bootstrap lock, before acme.sh writes it.
std::string prepareDomainKeyScript(const IssueOptions &opt) {
  bool ecc = isEcKeyType(opt.keyType);
  // The API calls RSA sizes rsa2048 etc. acme.sh expects a bare bit count.
  std::string length = util::startsWith(opt.keyType, "rsa") ? opt.keyType.substr(3) : opt.keyType;
  std::string s = "KEY_LENGTH=" + util::shellEscapeArg(length) + "\n";
  if (opt.force) return s;

  std::string home = acmeConfigHome(opt.staging, opt.ca);
  s += "CACHE_DIR=" + util::shellEscapeArg(home + "/" + opt.domain + (ecc ? "_ecc" : "")) + "\n";
  s += "CACHE_BASE=\"$CACHE_DIR\"/" + util::shellEscapeArg(opt.domain) + "\n";
  // Read only a known length from the matching family. Never source the file.
  s += ecc ? "KEY_PATTERN='ec-256|ec-384'\n" : "KEY_PATTERN='2048|3072|4096'\n";
  s += R"SH(if [ -s "$CACHE_BASE.key" ] && [ -f "$CACHE_BASE.conf" ]; then
  SAVED_LENGTH=$(sed -nE "s/^Le_Keylength=['\"]?($KEY_PATTERN)['\"]?$/\1/p" "$CACHE_BASE.conf")
  if [ -n "$SAVED_LENGTH" ] && [ "$SAVED_LENGTH" != "$KEY_LENGTH" ]; then
    if [ -s "$CACHE_BASE.cer" ] || [ -s "$CACHE_DIR/fullchain.cer" ]; then
      echo "[面板] 沿用已签发证书的密钥规格 $SAVED_LENGTH，切换到 $KEY_LENGTH 请使用强制重新签发"
      KEY_LENGTH=$SAVED_LENGTH
    else
      BACKUP=$(mktemp -d "$(dirname "$CACHE_DIR")/.key-backup-XXXXXXXX")
      mv -- "$CACHE_DIR" "$BACKUP/"
      echo "[面板] 已将未签发的 $SAVED_LENGTH 密钥缓存备份到 $BACKUP，本次使用 $KEY_LENGTH"
    fi
  fi
fi
)SH";
  return s;
}

std::string buildIssueScript(const dns::Provider &p, const Json &cred, const IssueOptions &opt,
                             const std::string &outDir) {
  std::string ca = normalizeCa(opt.ca);
  std::string home = acmeHome(opt.staging);
  std::string version = pinnedAcmeVersion();
  std::string s = buildAcmeBootstrapScript(home, version, opt.contactEmail());
  // acme.sh skips a domain with a cached certificate even if --server changes.
  // Keep account and domain state separate while sharing the pinned binary.
  if (ca == "zerossl" || ca == "google") {
    s += "export LE_CONFIG_HOME=" + util::shellEscapeArg(acmeConfigHome(false, ca)) + "\n";
    s += "mkdir -p -m 700 \"$LE_CONFIG_HOME\"\n";
  }
  for (auto &[k, v] : dns::envFor(p, cred)) s += "export " + k + "=" + util::shellEscapeArg(v) + "\n";
  std::string plugin = dns::pluginFor(p, cred);
  s += prepareDomainKeyScript(opt);
  // acme.sh exits with 2 when a valid certificate is already present and not
  // due for renewal (e.g. a retry after issuance succeeded but installing the
  // exported files failed). That is not an error: continue to --install-cert.
  s += "set +e\n";
  s += "\"$ACME\" --issue --dns " + util::shellEscapeArg(plugin) + " -d " + util::shellEscapeArg(opt.domain) +
       " -d " + util::shellEscapeArg("*." + opt.domain) + " --keylength \"$KEY_LENGTH\"";
  // GTS rejects CSRs containing clientAuth, which acme.sh 3.1.0 adds by default.
  if (ca == "google") s += " --extended-key-usage serverAuth";
  // --force is only used when the operator explicitly asks for a re-issuance.
  if (opt.force) s += " --force";
  s += " --accountemail " + util::shellEscapeArg(opt.contactEmail());
  s += " --server " + util::shellEscapeArg(opt.staging ? "letsencrypt_test" : ca);
  s += " --home \"$ACME_HOME\"\n";
  s += "ISSUE_RC=$?\n";
  s += "set -e\n";
  s += "[ \"$ISSUE_RC\" -eq 0 ] || [ \"$ISSUE_RC\" -eq 2 ] || exit \"$ISSUE_RC\"\n";
  s += "\"$ACME\" --install-cert ";
  if (isEcKeyType(opt.keyType)) s += "--ecc ";
  s += "-d " + util::shellEscapeArg(opt.domain) + " --key-file " +
       util::shellEscapeArg(outDir + "/privkey.pem") + " --fullchain-file " +
       util::shellEscapeArg(outDir + "/fullchain.pem") + " --reloadcmd " + util::shellEscapeArg(reloadCmd()) +
       " --home \"$ACME_HOME\"\n";
  return s;
}

// Fingerprint of the certificate a server actually serves for a host.
std::string servedFingerprint(const std::string &host, int port) {
  std::string cmd = "openssl s_client -connect " + util::shellEscapeArg(host + ":" + std::to_string(port)) +
                    " -servername " + util::shellEscapeArg(host) + " </dev/null 2>/dev/null | openssl x509 -noout "
                    "-fingerprint -sha256 2>/dev/null";
  auto r = util::exec(cmd, 15);
  std::string out = util::trim(r.out);
  auto eq = out.find('=');
  if (eq != std::string::npos) out = out.substr(eq + 1);
  return out;
}

} // namespace

std::string normalizeCa(const std::string &ca) {
  std::string s = lowerStr(util::trim(ca));
  if (s.empty()) return "letsencrypt";
  if (s == "gts") return "google";
  return s;
}

bool isValidCa(const std::string &ca) {
  std::string s = normalizeCa(ca);
  return s == "letsencrypt" || s == "zerossl" || s == "google";
}

std::string caDisplayName(const std::string &ca) {
  std::string s = normalizeCa(ca);
  if (s == "google") return "Google Trust Services";
  if (s == "zerossl") return "ZeroSSL";
  return "Let's Encrypt";
}

std::string defaultAcmeCa() {
  std::string ca = normalizeCa(getSetting("dns_acme_ca", "letsencrypt"));
  return isValidCa(ca) ? ca : "letsencrypt";
}

GoogleEabConfig loadGoogleEab() {
  GoogleEabConfig cfg;
  cfg.kid = util::trim(getSetting("dns_acme_google_eab_kid", ""));
  std::string enc = getSetting("dns_acme_google_eab_hmac_enc", "");
  if (!enc.empty()) {
    std::string plain;
    if (crypto::unseal(enc, plain, "acme:google_eab_hmac")) cfg.hmacKey = util::trim(plain);
  }
  return cfg;
}

bool saveGoogleEab(const std::string &kid, const std::string &hmacKey, std::string &err) {
  std::string blob;
  if (!crypto::seal(hmacKey, blob, "acme:google_eab_hmac")) {
    err = "凭据加密失败：主密钥不可用";
    return false;
  }
  setSetting("dns_acme_google_eab_kid", util::trim(kid));
  setSetting("dns_acme_google_eab_hmac_enc", blob);
  return true;
}

void clearGoogleEab() {
  setSetting("dns_acme_google_eab_kid", "");
  setSetting("dns_acme_google_eab_hmac_enc", "");
}

std::string googleCaDir(bool staging) {
  return acmeConfigHome(staging, "google") + "/ca/" +
         (staging ? "dv.acme-v02.test-api.pki.goog" : "dv.acme-v02.api.pki.goog") + "/directory";
}

bool googleAccountRegistered(bool staging) {
  std::string dir = googleCaDir(staging);
  if (!util::exists(dir + "/account.key")) return false;
  std::string text;
  if (!util::readFile(dir + "/ca.conf", text, 1u << 20)) return false;
  size_t pos = 0;
  while (pos < text.size()) {
    size_t end = text.find('\n', pos);
    std::string line = util::trim(text.substr(pos, end == std::string::npos ? std::string::npos : end - pos));
    if (util::startsWith(line, "ACCOUNT_URL=")) {
      std::string val = util::trim(line.substr(12));
      while (val.size() >= 2 && ((val.front() == '\'' && val.back() == '\'') || (val.front() == '"' && val.back() == '"')))
        val = util::trim(val.substr(1, val.size() - 2));
      return util::startsWith(val, staging ? "https://dv.acme-v02.test-api.pki.goog/"
                                           : "https://dv.acme-v02.api.pki.goog/");
    }
    if (end == std::string::npos) break;
    pos = end + 1;
  }
  return false;
}

// Bind a fresh account in a private directory. Never put EAB credentials on
// the command line or replace the active account before Google accepts it.
std::string googleRegistrationScript(const GoogleEabConfig &eab, const std::string &email) {
  std::string s = buildAcmeBootstrapScript(acmeHome(false), pinnedAcmeVersion(), "");
  s += "umask 077\n";
  s += "GTS_HOME=" + util::shellEscapeArg(acmeConfigHome(false, "google")) + "\n";
  s += "GTS_DIR=" + util::shellEscapeArg(googleCaDir(false)) + "\n";
  s += R"SH(mkdir -p "$GTS_HOME"
export LE_CONFIG_HOME
LE_CONFIG_HOME=$(mktemp -d "$GTS_HOME/.register-XXXXXXXX")
trap 'rm -rf -- "$LE_CONFIG_HOME"' EXIT
NEW_CA="$LE_CONFIG_HOME/ca/dv.acme-v02.api.pki.goog/directory"
mkdir -p "$NEW_CA" "$(dirname "$GTS_DIR")"
)SH";
  // acme.sh 3.1 reads these fields from ca.conf in _regAccount.
  s += "printf '%s\\n' " + util::shellEscapeArg("CA_EAB_KEY_ID='" + eab.kid + "'") + " " +
       util::shellEscapeArg("CA_EAB_HMAC_KEY='" + eab.hmacKey + "'") + " > \"$NEW_CA/ca.conf\"\n";
  s += "\"$ACME\" --register-account --server google --home \"$ACME_HOME\"";
  if (!email.empty()) s += " --accountemail " + util::shellEscapeArg(email);
  s += R"SH(
test -s "$NEW_CA/account.key"
grep -Eq "^ACCOUNT_URL=['\"]?https://dv\.acme-v02\.api\.pki\.goog/" "$NEW_CA/ca.conf"
sed -i '/^CA_EAB_HMAC_KEY=/d' "$NEW_CA/ca.conf"
if [ -d "$GTS_DIR" ]; then mv "$GTS_DIR" "$LE_CONFIG_HOME/old"; fi
if ! mv "$NEW_CA" "$GTS_DIR"; then
  if [ -d "$LE_CONFIG_HOME/old" ]; then mv "$LE_CONFIG_HOME/old" "$GTS_DIR" || trap - EXIT; fi
  exit 1
fi
)SH";
  return s;
}

bool registerGoogleAccount(const GoogleEabConfig &provided, const std::string &email, std::string &err) {
  static std::mutex registration;
  std::lock_guard<std::mutex> lock(registration);
  if (!provided.configured() && googleAccountRegistered()) return true;
  GoogleEabConfig eab = provided.configured() ? provided : loadGoogleEab();
  if (!eab.configured()) {
    err = "请先在 CA 设置中配置 Google Trust Services EAB 凭据";
    return false;
  }
  util::mkdirp(dataDir());
  std::string scriptPath = dataDir() + "/register-gts-" + util::randomHex(12) + ".sh";
  if (!util::writeFileAtomic(scriptPath, googleRegistrationScript(eab, email), 0700, &err)) return false;
  auto res = util::exec("bash " + util::shellEscapeArg(scriptPath), 360);
  ::unlink(scriptPath.c_str());
  if (res.code != 0 || !googleAccountRegistered()) {
    err = "Google Trust Services 注册失败，请检查网络、邮箱及 EAB 凭据是否有效（退出码 " +
          std::to_string(res.code) + "）";
    return false;
  }
  // A bound EAB secret cannot register another account. Retain only its ID.
  setSetting("dns_acme_google_eab_hmac_enc", "");
  setSetting("dns_acme_google_eab_kid", eab.kid);
  return true;
}

std::string buildIssueScriptForTest(const dns::Provider &p, const Json &cred, const IssueOptions &opt,
                                    const std::string &outDir) {
  return buildIssueScript(p, cred, opt, outDir);
}

std::string acmeHome(bool staging) {
  return std::string(kServerDir) + (staging ? "/wushang/acme-staging" : "/wushang/acme");
}
std::string acmeBin(bool staging) { return acmeHome(staging) + "/acme.sh"; }
std::string acmeConfigHome(bool staging, const std::string &ca) {
  std::string norm = normalizeCa(ca);
  if (norm == "zerossl") return acmeHome(staging) + "/zerossl";
  if (norm == "google") return acmeHome(staging) + "/google";
  return acmeHome(staging);
}
std::string pinnedAcmeVersion() { return getSetting("acme_version", "3.1.0"); }
bool acmeInstalled(bool staging) { return util::exists(acmeBin(staging)); }

// acme.sh records the renewal time the CA recommended for a certificate. When
// it is available it wins over the generic "last third of the lifetime" rule.
int64_t acmeNextRenew(const std::string &domain, bool staging, const std::string &ca, bool ecc) {
  std::string conf = acmeConfigHome(staging, ca) + "/" + domain + (ecc ? "_ecc/" : "/") + domain + ".conf";
  std::string text;
  if (!util::readFile(conf, text, 1u << 20)) return 0;
  auto pos = text.find("Le_NextRenewTime=");
  if (pos == std::string::npos) return 0;
  auto eq = text.find('=', pos);
  if (eq == std::string::npos) return 0;
  std::string value;
  for (size_t i = eq + 1; i < text.size(); ++i) {
    char c = text[i];
    if (c == '\'' || c == '"' || c == ' ') continue;
    if (!isdigit((unsigned char)c)) break;
    value.push_back(c);
  }
  if (value.empty()) return 0;
  try {
    return std::stoll(value);
  } catch (...) {
    return 0;
  }
}

bool dueForRenewal(const std::string &domain, const CertInfo &info, int64_t now) {
  // A missing, expired or unreadable current certificate must be replaced even if
  // acme.sh's cached schedule still says the next renewal is in the future.
  if (!info.valid) return true;
  auto rows = db().query("SELECT acme_ca,staging FROM dns_certs WHERE domain=?", {domain});
  if (rows.empty()) return needsRenewal(info, now);
  int64_t next = acmeNextRenew(domain, rows[0].getInt("staging") == 1, rows[0].get("acme_ca"),
                               util::startsWith(info.algorithm, "ec"));
  if (next > 0) return now >= next;
  return needsRenewal(info, now);
}

bool isSupportedKeyType(const std::string &keyType) {
  return keyType == "ec-256" || keyType == "ec-384" || keyType == "rsa2048" || keyType == "rsa3072" ||
         keyType == "rsa4096";
}

bool isPostQuantumKeyType(const std::string &keyType) {
  return keyType == "ml-dsa-44" || keyType == "ml-dsa-65" || keyType == "ml-dsa-87";
}

bool isEcKeyType(const std::string &keyType) { return util::startsWith(keyType, "ec-"); }

std::string issueOptionsError(const IssueOptions &opt) {
  std::string ca = normalizeCa(opt.ca);
  if (!isValidCa(ca)) return "不支持的 ACME 证书颁发机构";
  if (ca == "zerossl" && opt.staging) return "ZeroSSL 仅支持正式签发";
  if (ca == "google" && opt.staging) return "Google Trust Services 仅支持正式签发";
  if (isPostQuantumKeyType(opt.keyType))
    return "后量子证书（" + opt.keyType + "）尚未开放：公共 CA 还没有签发 ML-DSA / Merkle Tree 证书，"
           "ACME 客户端也不支持对应 profile；请先使用 ECDSA P-384 或 RSA 3072";
  if (!isSupportedKeyType(opt.keyType)) return "不支持的密钥类型";
  return {};
}

namespace {

constexpr std::string_view kAcmeError = "urn:ietf:params:acme:error:";
constexpr std::string_view kRetryAfter = "retry after ";

bool certificateLimit(std::string_view s) {
  return s.find("too many certificates already issued") != s.npos || s.find("too many certificates (") != s.npos;
}

// The CA uses either a space and an explicit UTC suffix or RFC3339 with Z.
// Validate before converting: sys_days alone would normalize e.g. February 30.
int64_t retryAfterUtc(std::string_view s) {
  using namespace std::chrono;
  auto pos = s.find(kRetryAfter);
  if (pos != s.npos) s.remove_prefix(pos + kRetryAfter.size());
  else if (s.size() != 20 && s.size() != 23) return 0;
  if (s.size() < 20 || s[4] != '-' || s[7] != '-' || s[13] != ':' || s[16] != ':') return 0;
  const bool iso = s[10] == 't' && s[19] == 'z';
  if (!iso && (s[10] != ' ' || s.substr(19, 4) != " utc")) return 0;
  const size_t end = iso ? 20 : 23;
  if (s.size() > end && std::string_view(" \t\r\n:;,\"')]}").find(s[end]) == s.npos) return 0;
  auto number = [&](size_t start, size_t count) {
    int value = 0;
    for (char c : s.substr(start, count)) {
      if (c < '0' || c > '9') return -1;
      value = value * 10 + (c - '0');
    }
    return value;
  };
  int y = number(0, 4), m = number(5, 2), d = number(8, 2);
  int h = number(11, 2), min = number(14, 2), sec = number(17, 2);
  year_month_day date{year{y}, month{unsigned(m)}, day{unsigned(d)}};
  if (y < 1970 || !date.ok() || h < 0 || h > 23 || min < 0 || min > 59 || sec < 0 || sec > 59) return 0;
  return duration_cast<seconds>(sys_days{date}.time_since_epoch()).count() + h * 3600 + min * 60 + sec;
}

std::string rateLimitMessage(int64_t until) {
  using namespace std::chrono;
  if (!until) return "ACME 限流，请稍后重试";
  const sys_seconds time{seconds{until}};
  const auto date = floor<days>(time);
  const year_month_day ymd{date};
  const hh_mm_ss clock{time - date};
  char stamp[32];
  std::snprintf(stamp, sizeof(stamp), "%04d-%02u-%02u %02d:%02d:%02d UTC", int(ymd.year()), unsigned(ymd.month()),
                unsigned(ymd.day()), int(clock.hours().count()), int(clock.minutes().count()), int(clock.seconds().count()));
  return std::string("ACME 限流，请在 ") + stamp + " 后重试";
}

// Keep only known diagnostics and validated timestamps. Never copy arbitrary
// provider output (credentials, challenge values, URLs) into certificate history.
struct AcmeFailure {
  bool limited = false, certificates = false;
  int64_t retryAfter = 0;
  std::string problem;
  const char *step = nullptr, *cause = nullptr;

  void observe(const std::string &line) {
    const auto s = lowerStr(line);
    auto has = [&](std::string_view text) { return s.find(text) != s.npos; };
    if (has(kRetryAfter)) retryAfter = std::max(retryAfter, retryAfterUtc(s));
    if (certificateLimit(s)) certificates = limited = true;
    const auto pos = s.find(kAcmeError);
    if (pos != s.npos) {
      auto type = std::string_view(s).substr(pos + kAcmeError.size());
      type = type.substr(0, type.find_first_not_of("abcdefghijklmnopqrstuvwxyz"));
      if (type == "ratelimited") limited = true;
      if (problem.empty()) problem = "ACME 请求失败";
      for (auto name : {"unauthorized", "dns", "caa", "connection", "malformed", "badNonce", "badCSR",
                        "badPublicKey", "invalidContact", "incorrectResponse", "orderNotReady", "rejectedIdentifier",
                        "unsupportedIdentifier", "serverInternal", "accountDoesNotExist", "externalAccountRequired"}) {
        if (type == lowerStr(name)) {
          problem = std::string(kAcmeError) + name;
          break;
        }
      }
    }
    if (has("error creating domain key")) step = "Error creating domain key.";
    else if (has("error creating new order")) step = "Error creating new order.";
    else if (has("error adding txt") || has("error add txt")) step = "Error adding DNS TXT record.";
    if (has("nxdomain")) cause = "DNS NXDOMAIN";
    else if (has("servfail")) cause = "DNS SERVFAIL";
    else if (has("timeout") || has("timed out")) cause = has("dns") ? "DNS timeout" : "Timeout";
    else if (has("caa") && (has("forbid") || has("error") || has("problem"))) cause = "CAA validation failed";
    else if (has("no such authorization")) cause = "No such authorization";
    else if (has("authorization expired")) cause = "Authorization expired";
    else if (has("unauthorized") || has("authorization failed")) cause = "Unauthorized";
    else if (has("dns problem") || has("dns error") || has("dns validation failed")) cause = "DNS validation failed";
  }

  std::string summary(int exitCode) const {
    if (limited) return rateLimitMessage(retryAfter) + (certificates ? "（too many certificates）" : "");
    std::string message = step ? step : "";
    if (!problem.empty()) message += (message.empty() ? "" : " ") + problem;
    if (cause) {
      if (!message.empty()) message += " - ";
      message += cause;
    }
    if (message.empty()) return "签发失败（退出码 " + std::to_string(exitCode) + "），详见任务日志";
    return message.substr(0, 240);
  }
};

} // namespace

bool isAcmeRateLimit(const std::string &line) {
  auto s = lowerStr(line);
  return s.find("urn:ietf:params:acme:error:ratelimited") != s.npos || certificateLimit(s);
}

int64_t parseAcmeRetryAfter(const std::string &line) { return retryAfterUtc(lowerStr(line)); }

std::string summarizeAcmeFailure(const std::vector<std::string> &lines, int exitCode) {
  AcmeFailure failure;
  for (const auto &line : lines) failure.observe(line);
  return failure.summary(exitCode);
}

Json issuePayload(const IssueOptions &opt) {
  Json p = Json::object();
  p["domain"] = opt.domain;
  p["account_id"] = opt.accountId;
  p["ca"] = opt.ca;
  p["email"] = opt.contactEmail();
  p["key_type"] = opt.keyType;
  p["staging"] = opt.staging;
  p["force"] = opt.force;
  p["apply_sites"] = opt.applySites;
  if (opt.renewal) p["renewal"] = true;
  return p;
}

IssueOptions issueFromPayload(const Json &p) {
  IssueOptions opt;
  opt.domain = p.at("domain").str();
  opt.accountId = p.at("account_id").str();
  opt.ca = normalizeCa(p.at("ca").str("letsencrypt"));
  opt.email = p.at("email").str();
  opt.keyType = p.at("key_type").str("ec-384");
  opt.staging = p.at("staging").asBool();
  opt.force = p.at("force").asBool();
  opt.applySites = p.at("apply_sites").asBool(true);
  opt.renewal = p.at("renewal").asBool();
  return opt;
}

int issueDomain(Task &task, const IssueOptions &requested) {
  IssueOptions opt = requested;
  opt.ca = normalizeCa(opt.ca);
  if (auto error = issueOptionsError(opt); !error.empty()) {
    task.append(error);
    return 1;
  }
  // Recheck queued, recovered and manually retried tasks before opening a new order.
  if (auto until = orders::nextRetry(opt.domain, opt.staging, util::nowSec())) {
    task.skipAutoRetry = true;
    task.append("[面板] " + opt.domain + " " + rateLimitMessage(until));
    return 1;
  }
  auto rows = db().query("SELECT * FROM dns_accounts WHERE id=?", {opt.accountId});
  if (rows.empty()) {
    task.append("DNS 账号不存在");
    return 1;
  }
  const dns::Provider *p = dns::findProvider(rows[0].get("type"));
  if (!p) {
    task.append("未知的 DNS 服务商类型：" + rows[0].get("type"));
    return 1;
  }
  Json cred = dns::loadCredentials(rows[0]);
  if (dns::pluginFor(*p, cred).empty()) {
    task.append("DNS 插件配置无效");
    return 1;
  }
  const int64_t orderId = upsertCertRow(opt);
  task.append("==== 申请证书：" + opt.domain + " 与 *." + opt.domain + "（" + p->name + "）====");
  Slot slot; // at most two certificate tasks run at the same time
  if (task.cancel.load()) {
    task.append("任务已取消");
    failCertRow(orderId, opt.domain, "任务已取消");
    return 1;
  }
  std::string outDir = dataDir() + "/acme-out/" + opt.domain + "-" + std::to_string(util::nowSec());
  std::string scriptPath = dataDir() + "/issue-" + opt.domain + ".sh";
  std::string err;
  if (opt.ca == "google" && !registerGoogleAccount({}, opt.contactEmail(), err)) {
    task.append(err);
    failCertRow(orderId, opt.domain, err);
    return 1;
  }
  util::mkdirp(outDir);
  int64_t nextRetry = 0;
  std::string attemptError;
  auto attempt = [&]() {
    task.append("[面板] ACME 签发服务：" + opt.ca + (opt.staging ? "（测试）" : ""));
    if (!util::writeFileAtomic(scriptPath, buildIssueScript(*p, cred, opt, outDir), 0700, &err)) {
      attemptError = "无法写入签发脚本：" + err;
      task.append(attemptError);
      return false;
    }
    struct Cleanup {
      const std::string &path;
      ~Cleanup() { ::unlink(path.c_str()); }
    } cleanup{scriptPath};
    orders::update(orderId, opt.domain, "issuing", "", util::nowSec());
    // Each CA gets a fresh collector, even when two attempts share an order.
    AcmeFailure failure;
    int rc = util::runStream("bash " + util::shellEscapeArg(scriptPath), [&](const std::string &line) {
      failure.observe(line);
      task.append(line);
    }, [&](pid_t pid) { task.pid->store(int(pid)); }, 1800, &task.cancel);
    task.pid->store(0);
    if (rc == 0 && util::exists(outDir + "/fullchain.pem") && util::exists(outDir + "/privkey.pem")) return true;
    if (failure.limited) {
      const auto now = util::nowSec();
      if (failure.retryAfter <= now) failure.retryAfter = now + 3600;
      // A failed fallback would restart the next task at the original CA.
      nextRetry = std::max(nextRetry, failure.retryAfter);
    }
    attemptError = failure.summary(rc);
    return false;
  };
  bool issued = attempt();
  if (!issued && nextRetry && !opt.staging && opt.ca == "letsencrypt" && !task.cancel && !task.pauseRequested) {
    task.append("[面板] Let's Encrypt " + attemptError + "，改用 ZeroSSL");
    opt.ca = "zerossl";
    issued = attempt();
  }
  auto failOrder = [&](const std::string &message) {
    if (nextRetry > util::nowSec()) task.skipAutoRetry = true;
    failCertRow(orderId, opt.domain, message, nextRetry);
  };
  std::error_code ec;
  if (!issued) {
    if (task.cancel.load()) attemptError = "任务已取消";
    failOrder(attemptError);
    task.append("[面板] " + opt.domain + " 签发失败：" + attemptError);
    fs::remove_all(outDir, ec);
    return 1;
  }
  // Verify chain, key match and coverage before the certificate becomes active.
  CertInfo info = readCertInfo(outDir + "/fullchain.pem");
  if (!info.valid) {
    failOrder("证书解析失败");
    task.append("[面板] 证书解析失败");
    fs::remove_all(outDir, ec);
    return 1;
  }
  if (!keyMatchesCert(outDir + "/fullchain.pem", outDir + "/privkey.pem")) {
    failOrder("证书与私钥不匹配");
    task.append("[面板] 证书与私钥不匹配");
    fs::remove_all(outDir, ec);
    return 1;
  }
  if (!certCoversHost(info, opt.domain) || !certHasWildcard(info, opt.domain)) {
    failOrder("证书未同时覆盖主域名与泛域名");
    task.append("[面板] 证书未同时覆盖主域名与泛域名");
    fs::remove_all(outDir, ec);
    return 1;
  }
  std::string version;
  if (!installVersion(opt.domain, outDir + "/fullchain.pem", outDir + "/privkey.pem", version, err)) {
    failOrder(err);
    task.append("[面板] 写入证书版本失败：" + err);
    fs::remove_all(outDir, ec);
    return 1;
  }
  fs::remove_all(outDir, ec);
  finishCertRow(orderId, opt, info, version);
  task.append("[面板] 证书已签发并切换到版本 " + version + "，到期时间 " + util::formatLocal(info.notAfter) +
              "，指纹 " + info.fingerprint);
  if (opt.applySites) {
    DeployResult res = deployToSites(opt.domain, &task);
    if (!res.error.empty()) task.append("[面板] 部署失败：" + res.error);
  }
  return 0;
}

namespace {

DeployResult deployToSitesOnly(const std::string &domain, Task *task) {
  DeployResult res;
  std::string certFile = currentCertPath(domain), keyFile = currentKeyPath(domain);
  CertInfo info = readCertInfo(certFile);
  if (!info.valid) {
    res.error = "证书不可用：" + certFile;
    return res;
  }
  struct Backup {
    std::string siteId, cert, key, sslMode;
    bool had = false;
  };
  std::vector<Backup> staged;
  // First pass: decide which sites qualify, so the reported counts stay
  // complete even when a later staging step fails.
  std::vector<std::pair<std::string, std::string>> candidates; // id, name
  for (auto &row : db().query("SELECT id,name,domains,cert_locked FROM sites ORDER BY id")) {
    auto hosts = siteHosts(row.get("domains"));
    if (hosts.empty()) continue;
    // Only sites whose every bound domain is covered are switched automatically.
    if (!certCoversAll(info, hosts)) continue;
    res.matched++;
    if (row.getInt("cert_locked") == 1) {
      res.skippedLocked++;
      if (task) task->append("[面板] 站点 " + row.get("name") + " 已锁定证书，跳过");
      continue;
    }
    candidates.emplace_back(row.get("id"), row.get("name"));
  }
  for (auto &c : candidates) {
    Backup b;
    b.siteId = c.first;
    std::string err;
    if (!backupSiteCert(b.siteId, b.cert, b.key, b.had, err)) {
      res.error = "读取站点证书失败：" + err;
      break;
    }
    // Staging flips ssl_mode to 'dns'; remember the site's own mode so a
    // rollback restores it instead of leaving the row on the deployed mode.
    auto prev = db().query("SELECT ssl_mode FROM sites WHERE id=?", {b.siteId});
    b.sslMode = prev.empty() ? std::string() : prev[0].get("ssl_mode");
    bool touched = false;
    if (!stageSiteCertFiles(b.siteId, certFile, keyFile, err, &touched)) {
      // A failure after the live certificate was already replaced still has to
      // be rolled back, so the site joins the staged list first.
      if (touched) staged.push_back(b);
      res.error = "站点 " + c.second + " 套用证书失败：" + err;
      break;
    }
    staged.push_back(b);
  }
  auto rollback = [&]() {
    for (auto it = staged.rbegin(); it != staged.rend(); ++it) {
      std::string err;
      restoreSiteCert(it->siteId, it->cert, it->key, it->had, err, it->had ? &it->sslMode : nullptr);
    }
  };
  if (!res.error.empty()) {
    rollback();
    return res;
  }
  if (staged.empty()) return res;
  std::string out;
  if (!testWebServerConfig(out)) {
    rollback();
    res.error = "Web 配置测试失败，已恢复旧证书：\n" + out;
    return res;
  }
  std::string err;
  if (!reloadWebServer(err)) {
    rollback();
    std::string ignored;
    reloadWebServer(ignored);
    res.error = "重载失败，已恢复旧证书：" + err;
    return res;
  }
  res.deployed = int(staged.size());
  int64_t now = util::nowSec();
  std::string certId = std::to_string(certIdOf(domain));
  std::string version = versionNumber(activeVersion(domain));
  for (auto &b : staged) {
    db().insert("INSERT OR REPLACE INTO certificate_bindings(cert_id,target_type,target_id,domain,locked,"
                "deployed_version,deployed_at,fingerprint,status) VALUES(?,?,?,?,0,?,?,?,?)",
                {certId, "site", b.siteId, domain, version, std::to_string(now), info.fingerprint, "deployed"});
    db().insert("UPDATE sites SET cert_id=? WHERE id=?", {certId, b.siteId});
  }
  // Best effort verification of what the server actually serves.
  for (auto &row : db().query("SELECT domains FROM sites WHERE cert_id=(SELECT id FROM dns_certs WHERE domain=?)",
                              {domain})) {
    auto hosts = siteHosts(row.get("domains"));
    if (hosts.empty()) continue;
    std::string served = servedFingerprint(hosts[0], 443);
    if (served.empty()) continue;
    if (lowerStr(served) != lowerStr(info.fingerprint)) {
      if (task) task->append("[面板] 警告：" + hosts[0] + " 实际提供的证书指纹与部署不一致");
      res.error = "实际提供的证书指纹与部署不一致";
    }
  }
  return res;
}

} // namespace

DeployResult deployToSites(const std::string &domain, Task *task) {
  DeployResult res = deployToSitesOnly(domain, task);
  // A certificate the administrator bound to the panel itself is refreshed
  // together with the sites, so a renewal also updates the panel listener.
  auto binding = db().query("SELECT id FROM certificate_bindings WHERE domain=? AND target_type='panel' LIMIT 1",
                            {domain});
  if (!binding.empty()) {
    std::string err;
    if (deployToPanel(domain, err)) {
      if (task) task->append("[面板] 面板证书已更新");
    } else {
      if (task) task->append("[面板] 更新面板证书失败：" + err);
      if (res.error.empty()) res.error = "更新面板证书失败：" + err;
    }
  }
  return res;
}

int dueAlertThreshold(int64_t daysLeft, int64_t lastAlert) {
  for (int threshold : {14, 7, 3, 1}) {
    if (daysLeft > threshold) continue;
    if (lastAlert != 0 && lastAlert <= threshold) continue;
    return threshold;
  }
  return 0;
}

bool deployToPanel(const std::string &domain, std::string &err) {
  std::string certFile = currentCertPath(domain), keyFile = currentKeyPath(domain);
  CertInfo info = readCertInfo(certFile);
  if (!info.valid) {
    err = "证书不可用：" + certFile;
    return false;
  }
  // When the panel is bound to a domain, the certificate has to cover it.
  std::string bindDomain = getSetting("panel_domain", "");
  if (!bindDomain.empty() && !certCoversHost(info, bindDomain)) {
    err = "证书未覆盖面板绑定域名 " + bindDomain;
    return false;
  }
  std::string cert, key;
  if (!util::readFile(certFile, cert, 4u << 20) || !util::readFile(keyFile, key, 4u << 20)) {
    err = "无法读取证书文件";
    return false;
  }
  std::string certPath = dataDir() + "/panel-cert.pem", keyPath = dataDir() + "/panel-key.pem";
  if (!util::mkdirp(dataDir())) {
    err = "无法创建面板数据目录";
    return false;
  }
  // Stage both files first so a failure never leaves a mismatched cert/key pair.
  std::string certTmp = certPath + ".tmp", keyTmp = keyPath + ".tmp";
  if (!util::writeFileAtomic(certTmp, cert, 0644, &err) || !util::writeFileAtomic(keyTmp, key, 0600, &err)) {
    std::error_code ec;
    fs::remove(certTmp, ec);
    fs::remove(keyTmp, ec);
    return false;
  }
  util::FileBackup oldCert = util::backupFile(certPath), oldKey = util::backupFile(keyPath);
  if (oldCert.failed || oldKey.failed) {
    std::error_code rmEc;
    fs::remove(certTmp, rmEc);
    fs::remove(keyTmp, rmEc);
    err = "无法备份现有面板证书：" + (oldCert.failed ? oldCert.error : oldKey.error);
    return false;
  }
  std::error_code ec;
  fs::rename(certTmp, certPath, ec);
  if (ec) {
    err = "写入面板证书失败：" + ec.message();
    fs::remove(certTmp, ec);
    fs::remove(keyTmp, ec);
    return false;
  }
  fs::rename(keyTmp, keyPath, ec);
  if (ec) {
    err = "写入面板私钥失败：" + ec.message();
    fs::remove(keyTmp, ec);
    // Roll the certificate back so the panel does not pair a new cert with the old key.
    std::string certErr, keyErr;
    bool certRestored = util::restoreFile(certPath, oldCert, 0644, &certErr);
    bool keyRestored = util::restoreFile(keyPath, oldKey, 0600, &keyErr);
    if (!certRestored || !keyRestored)
      err += "；回滚失败：" + (certRestored ? keyErr : certErr);
    return false;
  }
  setSetting("panel_cert_file", certPath);
  setSetting("panel_key_file", keyPath);
  // The listener loads its certificate once at start(), so the running server
  // has to be rebound before it serves the new pair - a renewal must not leave
  // the panel on the expiring certificate until the next restart.
  requestRebind();
  // The panel has exactly one certificate bound to it.
  db().insert("DELETE FROM certificate_bindings WHERE target_type='panel' AND target_id='panel'");
  db().insert("INSERT OR REPLACE INTO certificate_bindings(cert_id,target_type,target_id,domain,locked,"
              "deployed_version,deployed_at,fingerprint,status) VALUES(?,?,?,?,0,?,?,?,?)",
              {std::to_string(certIdOf(domain)), "panel", "panel", domain, versionNumber(activeVersion(domain)),
               std::to_string(util::nowSec()), info.fingerprint, "deployed"});
  return true;
}

int planAutoIssue(const std::string &accountId, const std::string &user, std::vector<std::string> *taskIds) {
  int created = 0;
  std::string fallbackCa = defaultAcmeCa();
  if (fallbackCa == "google" && !googleAccountRegistered(false) && !loadGoogleEab().configured())
    fallbackCa = "letsencrypt";
  std::string defaultEmail = getSetting("dns_acme_email", "");
  auto rows = db().query("SELECT z.domain,c.acme_ca,c.staging FROM dns_zones z LEFT JOIN dns_certs c ON c.domain=z.domain "
                         "WHERE z.account_id=? AND z.lost=0 AND z.authoritative=1 AND z.auto_issue=1 ORDER BY z.domain",
                         {accountId});
  for (auto &r : rows) {
    std::string domain = r.get("domain");
    const bool staging = r.getInt("staging") == 1;
    if (orders::nextRetry(domain, staging, util::nowSec())) continue;
    CertInfo info = readCertInfo(currentCertPath(domain));
    bool haveFull = info.valid && certCoversHost(info, domain) && certHasWildcard(info, domain);
    bool renew = haveFull && dueForRenewal(domain, info, util::nowSec());
    if (haveFull && !renew) continue;
    IssueOptions opt;
    opt.domain = domain;
    opt.accountId = accountId;
    opt.email = defaultEmail;
    std::string rowCa = util::trim(r.get("acme_ca"));
    opt.ca = rowCa.empty() ? fallbackCa : normalizeCa(rowCa);
    opt.staging = staging;
    opt.renewal = renew;
    TaskOptions topt;
    topt.lockKey = "cert:" + domain; // one issuance per domain at a time
    topt.payload = issuePayload(opt).dump();
    topt.resumable = true;
    topt.user = user;
    // The CA occasionally answers a freshly created order with a stale 404
    // ("No such authorization" / "Certificate not found"); a later attempt
    // with the same order usually succeeds, so retry automatically.
    topt.maxAttempts = 4;
    std::string name = (renew ? "续期证书 " : "申请证书 ") + domain;
    auto task = startTask(
        name, "ssl-issue", [opt](Task &t) { return issueDomain(t, opt); }, topt);
    if (task) {
      created++;
      if (taskIds) taskIds->push_back(task->id);
    }
  }
  return created;
}

void registerSslTaskKind() {
  // At most two certificate tasks run at the same time; the rest wait in the
  // pending state instead of being reported as running.
  setKindConcurrencyLimit("ssl-issue", kMaxParallel);
  setKindConcurrencyLimit("dns-ssl", kMaxParallel);
  registerTaskKind(
      "ssl-issue",
      [](Task &task, const std::string &payload) {
        Json p = Json::parseOr(payload, Json::object());
        IssueOptions opt = issueFromPayload(p);
        if (opt.domain.empty() || opt.accountId.empty()) {
          task.append("任务参数缺少域名或账号");
          return 1;
        }
        return issueDomain(task, opt);
      },
      true);
}

void cleanupStaleIssueScripts() {
  // Issuance scripts carry the DNS credentials of a run. A crash can leave one
  // behind, so nothing from an earlier process survives a restart.
  std::error_code ec;
  for (auto &e : fs::directory_iterator(dataDir(), ec)) {
    std::string name = e.path().filename().string();
    if ((util::startsWith(name, "issue-") || util::startsWith(name, "register-gts-")) && util::endsWith(name, ".sh"))
      fs::remove(e.path(), ec);
  }
}

void runRenewalPass(int64_t &lastScan) {
  try {
    // The systemd timer only drops a request file; both paths end up here
    // and share the per-domain task locks.
    std::string flag = dataDir() + "/renew.request";
    bool requested = util::exists(flag);
    int64_t now = util::nowSec();
    if (requested || now - lastScan >= 12 * 3600) {
      if (requested) ::unlink(flag.c_str());
      lastScan = now;
      for (auto &row : db().query("SELECT * FROM dns_certs")) {
        std::string domain = row.get("domain");
        CertInfo info = readCertInfo(currentCertPath(domain));
        int64_t expires = info.valid ? info.notAfter : row.getInt("expires");
        if (expires > 0) {
          int64_t days = (expires - now) / 86400;
          int threshold = dueAlertThreshold(days, row.getInt("last_alert"));
          if (threshold > 0) {
            db().insert("UPDATE dns_certs SET last_alert=? WHERE domain=?", {std::to_string(threshold), domain});
            std::string line = util::formatLocal(now) + " 证书 " + domain + " 将在 " + std::to_string(days) +
                               " 天后到期（阈值 " + std::to_string(threshold) + " 天）";
            appendAlert(line);
            auditLog("ssl.expiry.alert", "cert:" + domain, "warn", line, nullptr);
          }
        }
        if (row.getInt("auto_renew") != 1) continue;
        if (orders::nextRetry(domain, row.getInt("staging") == 1, now)) continue;
        if (!info.valid || !dueForRenewal(domain, info, now)) continue;
        std::string accountId = row.get("account_id");
        if (accountId.empty() || accountId == "0") continue;
        IssueOptions opt;
        opt.domain = domain;
        opt.accountId = accountId;
        opt.email = getSetting("dns_acme_email", "");
        opt.ca = normalizeCa(row.get("acme_ca", "letsencrypt"));
        opt.staging = row.getInt("staging") == 1;
        opt.renewal = true;
        TaskOptions topt;
        topt.lockKey = "cert:" + domain;
        topt.payload = issuePayload(opt).dump();
        topt.resumable = true;
        topt.user = "system";
        topt.maxAttempts = 4;
        startTask("续期证书 " + domain, "ssl-issue", [opt](Task &t) { return issueDomain(t, opt); }, topt);
      }
    }
  } catch (...) {
  }
}

void startRenewalScheduler() {
  if (g_schedulerStarted.exchange(true)) return;
  cleanupStaleIssueScripts();
  std::thread([]() {
    int64_t lastScan = 0;
    while (true) {
      runRenewalPass(lastScan);
      std::this_thread::sleep_for(std::chrono::minutes(5));
    }
  }).detach();
}

} // namespace panel::ssl
