#pragma once
#include <string>
#include <vector>

namespace panel::pq {

// ------------------------- policy -------------------------
// Web-facing TLS keeps classical algorithms available by default so existing
// browsers and clients keep working. Everything that is not a browser-facing
// TLS endpoint (SSH, the app store) defaults to post-quantum only. Falling back
// to classical-only on any surface is a deliberate downgrade and always requires
// the panel password.

enum class Mode { Hybrid, PqOnly, Legacy };

const char *modeName(Mode m);
bool parseMode(const std::string &s, Mode &out);
// True when the mode still permits algorithms a quantum computer can break.
bool allowsClassical(Mode m);
constexpr bool isDowngrade(Mode previous, Mode requested) {
  return (previous != requested && requested == Mode::Legacy) ||
         (previous == Mode::PqOnly && requested == Mode::Hybrid);
}
void setPanelListenerMode(const char *mode);
const char *panelListenerMode();

Mode webMode();   // default Hybrid
Mode sshMode();   // default PqOnly
Mode storeMode(); // default PqOnly (hybrid signature: Ed25519 + ML-DSA)
void setWebMode(Mode m);
void setSshMode(Mode m);
void setStoreMode(Mode m);

// ------------------------- capabilities -------------------------

// X25519MLKEM768 usable for TLS 1.3 key exchange (OpenSSL 3.5+ in practice).
bool opensslHybridGroup();
// ML-DSA-65 signature verification available in the linked OpenSSL.
bool opensslMlDsa();
std::string opensslVersion();
// Key exchange algorithms the local OpenSSH client supports (`ssh -Q kex`).
std::vector<std::string> sshKexSupported();

// ------------------------- derived configuration -------------------------

// OpenSSL group list for the panel listener and for nginx ssl_ecdh_curve.
// Empty when the requested mode cannot be satisfied by the linked OpenSSL.
std::string tlsGroups(Mode m);
// sshd KexAlgorithms value. Empty when no post-quantum algorithm is available;
// `why` then explains why the requested mode cannot be applied.
std::string sshKexValue(Mode m, std::string *why = nullptr);

// ------------------------- signatures -------------------------

// ML-DSA-65 public key / signature sizes (FIPS 204).
constexpr size_t kMlDsa65PublicKeyBytes = 1952;
constexpr size_t kMlDsa65SignatureBytes = 3309;

// Verifies a raw ML-DSA-65 signature over `msg`. Always false when the linked
// OpenSSL cannot verify ML-DSA, so a caller can never treat it as verified.
bool verifyMlDsa65(const std::string &publicKey, const std::string &signature, const std::string &msg);

// ------------------------- password gate -------------------------

// Verifies `password` against the stored hash of `user`. Failures are throttled
// per source address so this cannot be used to guess the panel password.
bool verifyPanelPassword(const std::string &user, const std::string &password, const std::string &ip,
                         std::string &err);

} // namespace panel::pq
