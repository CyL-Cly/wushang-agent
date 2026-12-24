#include "../src/panel/core/pqcrypto.hpp"
#include "../src/panel/core/store_confirmation.hpp"
#include "../src/panel/core/store_signature.hpp"
#include <gtest/gtest.h>
#include <openssl/evp.h>

using namespace panel;

namespace {

// Signs `msg` with a freshly generated ML-DSA-65 key. Only called when the
// linked OpenSSL supports the algorithm.
struct PqSignature {
  std::string publicKey, signature;
};

PqSignature signMlDsa65(const std::string &msg) {
  PqSignature out;
  auto *kctx = EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr);
  EXPECT_NE(kctx, nullptr);
  EXPECT_EQ(EVP_PKEY_keygen_init(kctx), 1);
  EVP_PKEY *key = nullptr;
  EXPECT_EQ(EVP_PKEY_keygen(kctx, &key), 1);
  EVP_PKEY_CTX_free(kctx);
  auto *mctx = EVP_MD_CTX_new();
  EXPECT_EQ(EVP_DigestSignInit(mctx, nullptr, nullptr, nullptr, key), 1);
  size_t sigLen = 0;
  EXPECT_EQ(EVP_DigestSign(mctx, nullptr, &sigLen, reinterpret_cast<const unsigned char *>(msg.data()), msg.size()), 1);
  out.signature.assign(sigLen, '\0');
  EXPECT_EQ(EVP_DigestSign(mctx, reinterpret_cast<unsigned char *>(out.signature.data()), &sigLen,
                           reinterpret_cast<const unsigned char *>(msg.data()), msg.size()),
            1);
  out.signature.resize(sigLen);
  size_t pubLen = 0;
  EXPECT_EQ(EVP_PKEY_get_raw_public_key(key, nullptr, &pubLen), 1);
  out.publicKey.assign(pubLen, '\0');
  EXPECT_EQ(EVP_PKEY_get_raw_public_key(key, reinterpret_cast<unsigned char *>(out.publicKey.data()), &pubLen), 1);
  out.publicKey.resize(pubLen);
  EVP_MD_CTX_free(mctx);
  EVP_PKEY_free(key);
  return out;
}

std::string hexOf(const std::string &raw) {
  static const char *digits = "0123456789abcdef";
  std::string out;
  for (unsigned char c : raw) {
    out.push_back(digits[c >> 4]);
    out.push_back(digits[c & 0xf]);
  }
  return out;
}

} // namespace

TEST(StoreTrust, OfficialPqKeyHasValidEncoding) {
  EXPECT_EQ(decodeStoreHex(kOfficialStorePublicKeyPq, pq::kMlDsa65PublicKeyBytes).size(),
            pq::kMlDsa65PublicKeyBytes);
}

TEST(StoreTrust, MissingKeyAllowsUnverifiedV2Only) {
  const std::string body = R"({"schema_version":2,"apps":[{"id":"demo"}]})";
  std::string error;
  auto catalog = checkStoreCatalog(body, "", "", "", "", false, error);
  EXPECT_TRUE(error.empty());
  EXPECT_FALSE(catalog.trusted);
  EXPECT_EQ(catalog.body, body);
  auto cache = cachedStoreCatalog("unverified\n" + body, "", "", false);
  EXPECT_EQ(cache.body, body);
  EXPECT_FALSE(cache.trusted);
  EXPECT_TRUE(cachedStoreCatalog(body, "", "", false).body.empty());
  EXPECT_TRUE(cachedStoreCatalog("unverified\n{\"schema_version\":1}", "", "", false).body.empty());
  EXPECT_TRUE(cachedStoreCatalog("unverified\n" + body, kOfficialStorePublicKey, "", false).body.empty());
  EXPECT_TRUE(checkStoreCatalog(body, "", "", kOfficialStorePublicKey, "", false, error).body.empty());
  EXPECT_FALSE(error.empty());
}

TEST(StoreTrust, RechecksSignatureOnKeyChange) {
  const std::string body = R"({"schema_version":2,"apps":[]})";
  const std::string key = "8de93fb5b425724cd1be410f770ec883fba2dc6b88a818e89fce7905592eee52";
  const std::string cache =
      "eabcbe5261c47ac311ea9a901cb9df91a626825bd39ada18394cd83fee539207"
      "35aa27939a2dc24db02071f8250d9227a4ce5c0a03748d00b54a8c0e1720e608\n" + body;
  EXPECT_TRUE(cachedStoreCatalog(cache, key, "", false).trusted);
  EXPECT_FALSE(cachedStoreCatalog(cache, "", "", false).trusted);
  EXPECT_EQ(cachedStoreCatalog(cache, "", "", false).body, body);
  EXPECT_TRUE(cachedStoreCatalog(cache + " ", key, "", false).body.empty());
  EXPECT_TRUE(cachedStoreCatalog(cache, "invalid", "", false).body.empty());
  EXPECT_TRUE(cachedStoreCatalog(cache, kOfficialStorePublicKey, "", false).body.empty());
}

TEST(StoreTrust, PostQuantumSignatureIsRequiredByDefault) {
  const std::string body = R"({"schema_version":2,"apps":[]})";
  std::string error;
  // No post-quantum key configured: a classical-only release is refused.
  EXPECT_TRUE(checkStoreCatalog(body, "", "", "", "", true, error).body.empty());
  EXPECT_FALSE(error.empty());
  // A malformed post-quantum key is never treated as "not configured".
  EXPECT_TRUE(checkStoreCatalog(body, "", "", "", "invalid", true, error).body.empty());
  EXPECT_FALSE(error.empty());
  // An absent post-quantum signature is refused as well.
  EXPECT_TRUE(checkStoreCatalog(body, "", "", "", std::string(pq::kMlDsa65PublicKeyBytes * 2, 'a'), true, error)
                  .body.empty());
  EXPECT_FALSE(error.empty());
}

TEST(StoreTrust, PostQuantumSignatureVerifiesAndBindsTheBody) {
  if (!pq::opensslMlDsa()) GTEST_SKIP() << "linked OpenSSL cannot verify ML-DSA";
  const std::string body = R"({"schema_version":2,"apps":[]})";
  auto signed_ = signMlDsa65(body);
  auto pubHex = hexOf(signed_.publicKey);
  auto sigHex = hexOf(signed_.signature);
  std::string error;
  auto catalog = checkStoreCatalog(body, "", sigHex, "", pubHex, true, error);
  EXPECT_TRUE(error.empty());
  EXPECT_TRUE(catalog.pq);
  EXPECT_EQ(catalog.body, body);

  // A body that differs by one byte must not verify.
  auto tampered = body;
  tampered.back() = ' ';
  EXPECT_TRUE(checkStoreCatalog(tampered, "", sigHex, "", pubHex, true, error).body.empty());
  EXPECT_FALSE(error.empty());

  // The framed cache keeps the post-quantum signature on its own line.
  auto cache = cachedStoreCatalog("unverified\n" + sigHex + "\n" + body, "", pubHex, true);
  EXPECT_EQ(cache.body, body);
  EXPECT_TRUE(cache.pq);
  // A cache written before the upgrade has no post-quantum line and is refused.
  EXPECT_TRUE(cachedStoreCatalog("unverified\n" + body, "", pubHex, true).body.empty());
  // Under the classical-only policy the same old cache stays usable.
  EXPECT_EQ(cachedStoreCatalog("unverified\n" + body, "", pubHex, false).body, body);
}

TEST(StoreTrust, ConfirmationIsDelayedBoundAndSingleUse) {
  using namespace std::chrono_literals;
  StoreConfirmations confirmations;
  StoreConfirmations::Review review{"session", "install", "demo", "https://example.org/apps.json", "hash", 7};
  auto start = StoreConfirmations::Clock::now();
  ASSERT_TRUE(confirmations.issue("token", review, start));
  EXPECT_FALSE(confirmations.consume("token", review, start + 4999ms));
  EXPECT_FALSE(confirmations.consume("", review, start + 5s));
  for (auto field : {&review.session, &review.action, &review.appId, &review.sourceUrl, &review.sha256}) {
    field->push_back('x');
    EXPECT_FALSE(confirmations.consume("token", review, start + 5s));
    field->pop_back();
  }
  ++review.sourceId;
  EXPECT_FALSE(confirmations.consume("token", review, start + 5s));
  --review.sourceId;
  EXPECT_TRUE(confirmations.consume("token", review, start + 5s));
  EXPECT_FALSE(confirmations.consume("token", review, start + 6s));
  ASSERT_TRUE(confirmations.issue("expired", review, start));
  EXPECT_FALSE(confirmations.consume("expired", review, start + 10min));
}
