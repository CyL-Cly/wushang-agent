#include "../src/panel/core/store_confirmation.hpp"
#include "../src/panel/core/store_signature.hpp"
#include <gtest/gtest.h>

using namespace panel;

TEST(StoreTrust, MissingKeyAllowsUnverifiedV2Only) {
  const std::string body = R"({"schema_version":2,"apps":[{"id":"demo"}]})";
  std::string error;
  auto catalog = checkStoreCatalog(body, "", "", error);
  EXPECT_TRUE(error.empty());
  EXPECT_FALSE(catalog.trusted);
  EXPECT_EQ(catalog.body, body);
  auto cache = cachedStoreCatalog("unverified\n" + body, "");
  EXPECT_EQ(cache.body, body);
  EXPECT_FALSE(cache.trusted);
  EXPECT_TRUE(cachedStoreCatalog(body, "").body.empty());
  EXPECT_TRUE(cachedStoreCatalog("unverified\n{\"schema_version\":1}", "").body.empty());
  EXPECT_TRUE(cachedStoreCatalog("unverified\n" + body, kOfficialStorePublicKey).body.empty());
  EXPECT_TRUE(checkStoreCatalog(body, "", kOfficialStorePublicKey, error).body.empty());
  EXPECT_FALSE(error.empty());
}

TEST(StoreTrust, RechecksSignatureOnKeyChange) {
  const std::string body = R"({"schema_version":2,"apps":[]})";
  const std::string key = "8de93fb5b425724cd1be410f770ec883fba2dc6b88a818e89fce7905592eee52";
  const std::string cache =
      "eabcbe5261c47ac311ea9a901cb9df91a626825bd39ada18394cd83fee539207"
      "35aa27939a2dc24db02071f8250d9227a4ce5c0a03748d00b54a8c0e1720e608\n" + body;
  EXPECT_TRUE(cachedStoreCatalog(cache, key).trusted);
  EXPECT_FALSE(cachedStoreCatalog(cache, "").trusted);
  EXPECT_EQ(cachedStoreCatalog(cache, "").body, body);
  EXPECT_TRUE(cachedStoreCatalog(cache + " ", key).body.empty());
  EXPECT_TRUE(cachedStoreCatalog(cache, "invalid").body.empty());
  EXPECT_TRUE(cachedStoreCatalog(cache, kOfficialStorePublicKey).body.empty());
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
