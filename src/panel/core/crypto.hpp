#pragma once
#include <cstdint>
#include <string>

namespace panel::crypto {

// ------------------------- randomness -------------------------
// All helpers draw from OpenSSL RAND. They throw std::runtime_error when the
// generator fails; there is deliberately no weak fallback.

std::string randomBytes(size_t n);
std::string randomHex(size_t bytes);
std::string randomBase64Url(size_t bytes);
// Uniform sampling without modulo bias (rejection sampling over the alphabet).
std::string randomFromAlphabet(size_t len, const std::string &alphabet);

// ------------------------- AES-256-GCM -------------------------
// Sealed blobs are self describing: "enc:v1:" + base64(nonce || ciphertext || tag).
extern const char *const kSealPrefix;

bool isSealed(const std::string &s);
// Encrypts with the panel master key. aad is authenticated but not encrypted.
bool seal(const std::string &plaintext, std::string &blob, const std::string &aad = "");
bool unseal(const std::string &blob, std::string &plaintext, const std::string &aad = "");

// ------------------------- master key -------------------------

void setMasterKeyPath(const std::string &path);
const std::string &masterKeyPath();
// Creates a 256-bit key with 0600 permissions when missing. Root-only by design.
bool ensureMasterKey(std::string &err);
bool masterKeyReady();
// Encrypts the master key with a passphrase derived key, for off-box disaster recovery.
bool exportRecoveryPackage(const std::string &passphrase, std::string &out, std::string &err);
bool importRecoveryPackage(const std::string &package, const std::string &passphrase, std::string &err);

// ------------------------- password hashing -------------------------
// New hashes use Argon2id. Legacy "pbkdf2$iter$salt$hex" values still verify and
// are transparently upgraded on the next successful login.

std::string hashPassword(const std::string &password);
bool verifyPassword(const std::string &password, const std::string &stored);
bool needsRehash(const std::string &stored);

} // namespace panel::crypto
