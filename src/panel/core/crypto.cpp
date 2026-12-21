#include "crypto.hpp"
#include "util.hpp"
#include <argon2.h>
#include <cstring>
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <mutex>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif

namespace panel::crypto {

const char *const kSealPrefix = "enc:v1:";

namespace {

std::string g_masterKeyPath = "/etc/wushang/master.key";
std::string g_masterKey;
bool g_masterKeyLoaded = false;
// The HTTP server handles requests on several threads; guard the lazily
// loaded master key (callers may already hold the lock, hence recursive).
std::recursive_mutex g_masterMu;

const size_t kNonceLen = 12;
const size_t kTagLen = 16;

// Argon2id parameters: 64 MiB, 3 passes, 1 lane, 32 byte tag, 16 byte salt.
constexpr uint32_t kArgonTime = 3;
constexpr uint32_t kArgonMemoryKiB = 65536;
constexpr uint32_t kArgonParallel = 1;
constexpr size_t kArgonSaltLen = 16;
constexpr size_t kArgonHashLen = 32;

std::string b64(const std::string &raw) { return util::base64(raw); }

bool masterKey(std::string &out) {
  std::lock_guard<std::recursive_mutex> lock(g_masterMu);
  if (g_masterKeyLoaded) {
    out = g_masterKey;
    return true;
  }
  std::string raw;
  if (!util::readFile(g_masterKeyPath, raw, 4096)) return false;
  while (!raw.empty() && (raw.back() == '\n' || raw.back() == '\r')) raw.pop_back();
  std::string decoded = util::base64Decode(raw);
  if (decoded.size() != 32) return false;
  g_masterKey = decoded;
  g_masterKeyLoaded = true;
  out = decoded;
  return true;
}

} // namespace

// ------------------------- randomness -------------------------

std::string randomBytes(size_t n) {
  std::string out(n, '\0');
  if (n == 0) return out;
  if (RAND_bytes(reinterpret_cast<unsigned char *>(out.data()), int(n)) != 1)
    throw std::runtime_error("secure random generator unavailable");
  return out;
}

std::string randomHex(size_t bytes) {
  static const char *digits = "0123456789abcdef";
  std::string raw = randomBytes(bytes);
  std::string out;
  out.reserve(raw.size() * 2);
  for (unsigned char c : raw) {
    out.push_back(digits[c >> 4]);
    out.push_back(digits[c & 15]);
  }
  return out;
}

std::string randomBase64Url(size_t bytes) {
  std::string s = util::base64(randomBytes(bytes));
  std::string out;
  for (char c : s) {
    if (c == '+') out.push_back('-');
    else if (c == '/') out.push_back('_');
    else if (c == '=') continue;
    else out.push_back(c);
  }
  return out;
}

std::string randomFromAlphabet(size_t len, const std::string &alphabet) {
  if (alphabet.size() < 2) throw std::runtime_error("alphabet too small");
  const uint32_t n = uint32_t(alphabet.size());
  // Largest multiple of n that fits in uint32; values above are rejected to keep
  // every symbol equally likely.
  const uint32_t limit = (0xffffffffu / n) * n;
  std::string out;
  out.reserve(len);
  while (out.size() < len) {
    std::string raw = randomBytes(64);
    for (size_t i = 0; i + 4 <= raw.size() && out.size() < len; i += 4) {
      auto b = [&](size_t k) { return static_cast<uint32_t>(static_cast<unsigned char>(raw[i + k])); };
      uint32_t v = b(0) | (b(1) << 8) | (b(2) << 16) | (b(3) << 24);
      if (v >= limit) continue;
      out.push_back(alphabet[v % n]);
    }
  }
  return out;
}

// ------------------------- AES-256-GCM -------------------------

bool isSealed(const std::string &s) { return s.rfind(kSealPrefix, 0) == 0; }

bool seal(const std::string &plaintext, std::string &blob, const std::string &aad) {
  std::string key;
  if (!masterKey(key)) return false;
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;
  bool ok = false;
  std::string nonce = randomBytes(kNonceLen);
  std::string out(plaintext.size() + 64, '\0');
  int len = 0, total = 0;
  do {
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, int(kNonceLen), nullptr) != 1) break;
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, reinterpret_cast<const unsigned char *>(key.data()),
                          reinterpret_cast<const unsigned char *>(nonce.data())) != 1)
      break;
    if (!aad.empty() &&
        EVP_EncryptUpdate(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(aad.data()), int(aad.size())) != 1)
      break;
    if (!plaintext.empty() &&
        EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char *>(out.data()), &len,
                          reinterpret_cast<const unsigned char *>(plaintext.data()), int(plaintext.size())) != 1)
      break;
    // OpenSSL sets len to the AAD length in the AAD-only call above; when the
    // plaintext is empty there is no second update to reset it.
    total = plaintext.empty() ? 0 : len;
    if (EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char *>(out.data()) + total, &len) != 1) break;
    total += len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, int(kTagLen),
                            reinterpret_cast<unsigned char *>(out.data()) + total) != 1)
      break;
    total += int(kTagLen);
    ok = true;
  } while (false);
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) return false;
  out.resize(size_t(total));
  blob = std::string(kSealPrefix) + b64(nonce + out);
  return true;
}

bool unseal(const std::string &blob, std::string &plaintext, const std::string &aad) {
  if (!isSealed(blob)) return false;
  std::string key;
  if (!masterKey(key)) return false;
  std::string raw = util::base64Decode(blob.substr(std::strlen(kSealPrefix)));
  if (raw.size() < kNonceLen + kTagLen) return false;
  const std::string nonce = raw.substr(0, kNonceLen);
  const size_t bodyLen = raw.size() - kNonceLen - kTagLen;
  const std::string body = raw.substr(kNonceLen, bodyLen);
  std::string tag = raw.substr(kNonceLen + bodyLen, kTagLen);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;
  bool ok = false;
  std::string out(bodyLen + 32, '\0');
  int len = 0, total = 0;
  do {
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, int(kNonceLen), nullptr) != 1) break;
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, reinterpret_cast<const unsigned char *>(key.data()),
                          reinterpret_cast<const unsigned char *>(nonce.data())) != 1)
      break;
    if (!aad.empty() &&
        EVP_DecryptUpdate(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(aad.data()), int(aad.size())) != 1)
      break;
    if (bodyLen > 0 &&
        EVP_DecryptUpdate(ctx, reinterpret_cast<unsigned char *>(out.data()), &len,
                          reinterpret_cast<const unsigned char *>(body.data()), int(bodyLen)) != 1)
      break;
    total = bodyLen > 0 ? len : 0;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, int(kTagLen),
                            reinterpret_cast<unsigned char *>(tag.data())) != 1)
      break;
    if (EVP_DecryptFinal_ex(ctx, reinterpret_cast<unsigned char *>(out.data()) + total, &len) != 1) break;
    total += len;
    ok = true;
  } while (false);
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) return false;
  out.resize(size_t(total));
  plaintext = out;
  return true;
}

// ------------------------- master key -------------------------

void setMasterKeyPath(const std::string &path) {
  std::lock_guard<std::recursive_mutex> lock(g_masterMu);
  g_masterKeyPath = path;
  g_masterKeyLoaded = false;
  g_masterKey.clear();
}

const std::string &masterKeyPath() { return g_masterKeyPath; }

bool masterKeyReady() {
  std::string k;
  return masterKey(k);
}

bool ensureMasterKey(std::string &err) {
  std::lock_guard<std::recursive_mutex> lock(g_masterMu);
  std::string existing;
  if (masterKey(existing)) return true;
  // If a key file already exists but cannot be decoded, refuse to overwrite it:
  // generating a fresh key would make every sealed credential permanently unreadable.
  struct stat keySt{};
  if (::stat(g_masterKeyPath.c_str(), &keySt) == 0) {
    err = "主密钥文件存在但无法读取或格式无效：" + g_masterKeyPath;
    return false;
  }
  size_t slashPos = g_masterKeyPath.find_last_of('/');
  std::string dir = slashPos == std::string::npos ? std::string() : g_masterKeyPath.substr(0, slashPos);
  if (!dir.empty() && !util::mkdirp(dir)) {
    err = "无法创建目录 " + dir;
    return false;
  }
  std::string key = randomBytes(32);
  if (!util::writeFileAtomic(g_masterKeyPath, b64(key) + "\n", 0600, &err)) return false;
  // Defend against a permissive umask leaving the key group/world readable.
  if (::chmod(g_masterKeyPath.c_str(), 0600) != 0) {
    err = "无法设置主密钥文件权限";
    return false;
  }
  struct stat st{};
  if (::stat(g_masterKeyPath.c_str(), &st) == 0 && (st.st_mode & 0077) != 0) {
    err = "主密钥文件权限不安全：" + g_masterKeyPath;
    return false;
  }
  g_masterKey = key;
  g_masterKeyLoaded = true;
  return true;
}

namespace {

bool deriveKey(const std::string &passphrase, const std::string &salt, std::string &key) {
  key = util::pbkdf2(passphrase, salt, 200000, 32);
  return key.size() == 32;
}

bool sealWith(const std::string &key, const std::string &plaintext, const std::string &aad, std::string &blob) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;
  bool ok = false;
  std::string nonce = randomBytes(kNonceLen);
  std::string out(plaintext.size() + 64, '\0');
  int len = 0, total = 0;
  do {
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, int(kNonceLen), nullptr) != 1) break;
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, reinterpret_cast<const unsigned char *>(key.data()),
                          reinterpret_cast<const unsigned char *>(nonce.data())) != 1)
      break;
    if (!aad.empty() &&
        EVP_EncryptUpdate(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(aad.data()), int(aad.size())) != 1)
      break;
    if (!plaintext.empty() &&
        EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char *>(out.data()), &len,
                          reinterpret_cast<const unsigned char *>(plaintext.data()), int(plaintext.size())) != 1)
      break;
    total = plaintext.empty() ? 0 : len;
    if (EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char *>(out.data()) + total, &len) != 1) break;
    total += len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, int(kTagLen),
                            reinterpret_cast<unsigned char *>(out.data()) + total) != 1)
      break;
    total += int(kTagLen);
    ok = true;
  } while (false);
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) return false;
  out.resize(size_t(total));
  blob = b64(nonce + out);
  return true;
}

bool unsealWith(const std::string &key, const std::string &blob, const std::string &aad, std::string &plaintext) {
  std::string raw = util::base64Decode(blob);
  if (raw.size() < kNonceLen + kTagLen) return false;
  const std::string nonce = raw.substr(0, kNonceLen);
  const size_t bodyLen = raw.size() - kNonceLen - kTagLen;
  const std::string body = raw.substr(kNonceLen, bodyLen);
  std::string tag = raw.substr(kNonceLen + bodyLen, kTagLen);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;
  bool ok = false;
  std::string out(bodyLen + 32, '\0');
  int len = 0, total = 0;
  do {
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, int(kNonceLen), nullptr) != 1) break;
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, reinterpret_cast<const unsigned char *>(key.data()),
                          reinterpret_cast<const unsigned char *>(nonce.data())) != 1)
      break;
    if (!aad.empty() &&
        EVP_DecryptUpdate(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(aad.data()), int(aad.size())) != 1)
      break;
    if (bodyLen > 0 &&
        EVP_DecryptUpdate(ctx, reinterpret_cast<unsigned char *>(out.data()), &len,
                          reinterpret_cast<const unsigned char *>(body.data()), int(bodyLen)) != 1)
      break;
    total = bodyLen > 0 ? len : 0;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, int(kTagLen),
                            reinterpret_cast<unsigned char *>(tag.data())) != 1)
      break;
    if (EVP_DecryptFinal_ex(ctx, reinterpret_cast<unsigned char *>(out.data()) + total, &len) != 1) break;
    total += len;
    ok = true;
  } while (false);
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) return false;
  out.resize(size_t(total));
  plaintext = out;
  return true;
}

} // namespace

bool exportRecoveryPackage(const std::string &passphrase, std::string &out, std::string &err) {
  if (passphrase.size() < 12) {
    err = "恢复口令至少 12 位";
    return false;
  }
  std::string key;
  if (!masterKey(key)) {
    err = "主密钥不可用";
    return false;
  }
  std::string salt = randomHex(16);
  std::string derived;
  if (!deriveKey(passphrase, salt, derived)) {
    err = "派生密钥失败";
    return false;
  }
  std::string body;
  if (!sealWith(derived, key, "wushang-master-recovery", body)) {
    err = "加密失败";
    return false;
  }
  out = "WUSHANG-MASTER-RECOVERY-V1\nsalt=" + salt + "\nbody=" + body + "\n";
  return true;
}

bool importRecoveryPackage(const std::string &package, const std::string &passphrase, std::string &err) {
  std::lock_guard<std::recursive_mutex> lock(g_masterMu);
  std::string salt, body;
  for (auto &line : util::splitLines(package)) {
    if (util::startsWith(line, "salt=")) salt = util::trim(line.substr(5));
    else if (util::startsWith(line, "body=")) body = util::trim(line.substr(5));
  }
  if (salt.empty() || body.empty()) {
    err = "恢复包格式无效";
    return false;
  }
  std::string derived;
  if (!deriveKey(passphrase, salt, derived)) {
    err = "派生密钥失败";
    return false;
  }
  std::string key;
  if (!unsealWith(derived, body, "wushang-master-recovery", key) || key.size() != 32) {
    err = "口令错误或恢复包损坏";
    return false;
  }
  std::string dir = g_masterKeyPath.substr(0, g_masterKeyPath.find_last_of('/'));
  if (!dir.empty() && !util::mkdirp(dir)) {
    err = "无法创建目录 " + dir;
    return false;
  }
  if (!util::writeFileAtomic(g_masterKeyPath, b64(key) + "\n", 0600, &err)) return false;
  if (::chmod(g_masterKeyPath.c_str(), 0600) != 0) {
    err = "无法设置主密钥文件权限";
    return false;
  }
  g_masterKey = key;
  g_masterKeyLoaded = true;
  return true;
}

// ------------------------- password hashing -------------------------

namespace {
// Serialize Argon2id (64 MiB working set) so concurrent login bursts cannot OOM small VPS hosts.
std::mutex g_argonMu;
void trimAfterArgon() {
#ifdef __GLIBC__
  malloc_trim(0);
#endif
}
} // namespace

std::string hashPassword(const std::string &password) {
  std::string salt = randomBytes(kArgonSaltLen);
  size_t encodedLen = argon2_encodedlen(kArgonTime, kArgonMemoryKiB, kArgonParallel, kArgonSaltLen, kArgonHashLen,
                                        Argon2_id);
  std::string encoded(encodedLen + 1, '\0');
  int rc = ARGON2_OK;
  {
    std::lock_guard<std::mutex> lock(g_argonMu);
    rc = argon2id_hash_encoded(kArgonTime, kArgonMemoryKiB, kArgonParallel, password.data(), password.size(),
                               salt.data(), salt.size(), kArgonHashLen, encoded.data(), encoded.size());
    trimAfterArgon();
  }
  if (rc != ARGON2_OK) throw std::runtime_error(std::string("argon2id failed: ") + argon2_error_message(rc));
  encoded.resize(std::strlen(encoded.c_str()));
  return encoded;
}

namespace {

bool verifyLegacyPbkdf2(const std::string &password, const std::string &stored) {
  auto parts = util::split(stored, '$');
  if (parts.size() != 4 || parts[0] != "pbkdf2") return false;
  int iterations = 0;
  try {
    iterations = std::stoi(parts[1]);
  } catch (...) {
    return false;
  }
  if (iterations < 1000 || iterations > 5000000) return false;
  std::string dk = util::pbkdf2(password, parts[2], iterations, 32);
  static const char *digits = "0123456789abcdef";
  std::string hex;
  for (unsigned char c : dk) {
    hex += digits[c >> 4];
    hex += digits[c & 15];
  }
  return util::constantTimeEq(hex, parts[3]);
}

} // namespace

bool verifyPassword(const std::string &password, const std::string &stored) {
  if (stored.empty() || password.empty()) return false;
  if (util::startsWith(stored, "$argon2id$")) {
    int rc = ARGON2_OK;
    {
      std::lock_guard<std::mutex> lock(g_argonMu);
      rc = argon2id_verify(stored.c_str(), password.data(), password.size());
      trimAfterArgon();
    }
    return rc == ARGON2_OK;
  }
  return verifyLegacyPbkdf2(password, stored);
}

bool needsRehash(const std::string &stored) { return !util::startsWith(stored, "$argon2id$"); }

} // namespace panel::crypto
