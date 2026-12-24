#include "pqcrypto.hpp"
#include <openssl/evp.h>
#include <openssl/opensslv.h>

namespace panel::pq {
namespace {

bool probeMlDsa() {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr);
  if (!ctx) return false;
  EVP_PKEY_CTX_free(ctx);
  return true;
#else
  return false;
#endif
}

} // namespace

bool opensslMlDsa() {
  static const bool supported = probeMlDsa();
  return supported;
}

bool verifyMlDsa65(const std::string &publicKey, const std::string &signature, const std::string &msg) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  if (publicKey.size() != kMlDsa65PublicKeyBytes || signature.size() != kMlDsa65SignatureBytes) return false;
  if (!opensslMlDsa()) return false;
  auto *key = EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-65", nullptr,
                                             reinterpret_cast<const unsigned char *>(publicKey.data()),
                                             publicKey.size());
  if (!key) return false;
  auto *ctx = EVP_MD_CTX_new();
  bool ok = ctx && EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, key) == 1 &&
            EVP_DigestVerify(ctx, reinterpret_cast<const unsigned char *>(signature.data()), signature.size(),
                             reinterpret_cast<const unsigned char *>(msg.data()), msg.size()) == 1;
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(key);
  return ok;
#else
  (void)publicKey;
  (void)signature;
  (void)msg;
  return false;
#endif
}

} // namespace panel::pq
