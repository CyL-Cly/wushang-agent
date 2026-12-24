#include "../src/panel/core/tls_policy.hpp"
#include "../src/panel/core/ssh_policy_transaction.hpp"
#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <memory>
using namespace panel::pq;

TEST(SecurityPolicy, Downgrade) {
  EXPECT_TRUE(isDowngrade(Mode::PqOnly, Mode::Hybrid));
  EXPECT_TRUE(isDowngrade(Mode::PqOnly, Mode::Legacy));
  EXPECT_TRUE(isDowngrade(Mode::Hybrid, Mode::Legacy));
  EXPECT_FALSE(isDowngrade(Mode::Legacy, Mode::Hybrid));
  EXPECT_FALSE(isDowngrade(Mode::Hybrid, Mode::PqOnly));
  EXPECT_FALSE(isDowngrade(Mode::PqOnly, Mode::PqOnly));
}

TEST(SecurityPolicy, StrictTlsRejectsUnavailableOrClassicalGroups) {
  std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
  ASSERT_NE(ctx, nullptr);
  EXPECT_FALSE(configureTlsPolicy(ctx.get(), Mode::PqOnly, ""));
  EXPECT_FALSE(configureTlsPolicy(ctx.get(), Mode::PqOnly, "X25519"));
  EXPECT_FALSE(configureTlsPolicy(ctx.get(), Mode::PqOnly, "X25519MLKEM768:X25519"));
  EXPECT_FALSE(configureTlsPolicy(ctx.get(), Mode::Hybrid, "not-a-real-group"));
}

namespace {
bool handshake(SSL_CTX *serverCtx, const char *clientGroups, const char *expectedGroup) {
  std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
  if (!ctx || SSL_CTX_set1_groups_list(ctx.get(), clientGroups) != 1) return false;
  std::unique_ptr<SSL, decltype(&SSL_free)> server(SSL_new(serverCtx), SSL_free), client(SSL_new(ctx.get()), SSL_free);
  if (!server || !client) return false;
  BIO *serverBio = nullptr, *clientBio = nullptr;
  if (BIO_new_bio_pair(&serverBio, 0, &clientBio, 0) != 1) return false;
  SSL_set_bio(server.get(), serverBio, serverBio);
  SSL_set_bio(client.get(), clientBio, clientBio);
  SSL_set_accept_state(server.get());
  SSL_set_connect_state(client.get());
  for (int i = 0; i < 100; ++i) {
    for (auto *peer : {client.get(), server.get()}) {
      if (SSL_is_init_finished(peer)) continue;
      int ret = SSL_do_handshake(peer);
      if (ret != 1) {
        int error = SSL_get_error(peer, ret);
        if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) return false;
      }
    }
    if (SSL_is_init_finished(server.get()) && SSL_is_init_finished(client.get())) {
      if (expectedGroup) EXPECT_STREQ(expectedGroup, SSL_group_to_name(server.get(), SSL_get_negotiated_group(server.get())));
      return true;
    }
  }
  return false;
}
}

TEST(SecurityPolicy, StrictTlsRealHandshakeRejectsClassicalClient) {
  std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
  ASSERT_NE(ctx, nullptr);
  if (SSL_CTX_set1_groups_list(ctx.get(), "X25519MLKEM768") != 1) GTEST_SKIP() << "OpenSSL lacks hybrid group";
  ASSERT_TRUE(configureTlsPolicy(ctx.get(), Mode::PqOnly, "X25519MLKEM768"));
  EXPECT_EQ(SSL_CTX_get_min_proto_version(ctx.get()), TLS1_3_VERSION);
  EXPECT_EQ(SSL_CTX_get_num_tickets(ctx.get()), 0u);
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_EC_gen("prime256v1"), EVP_PKEY_free);
  ASSERT_NE(key, nullptr);
  std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
  ASSERT_NE(cert, nullptr);
  ASSERT_EQ(X509_set_version(cert.get(), 2), 1);
  ASSERT_EQ(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1), 1);
  ASSERT_NE(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60), nullptr);
  ASSERT_NE(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600), nullptr);
  auto *name = X509_get_subject_name(cert.get());
  ASSERT_EQ(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("localhost"), -1, -1, 0), 1);
  ASSERT_EQ(X509_set_issuer_name(cert.get(), name), 1);
  ASSERT_EQ(X509_set_pubkey(cert.get(), key.get()), 1);
  ASSERT_GT(X509_sign(cert.get(), key.get(), EVP_sha256()), 0);
  ASSERT_EQ(SSL_CTX_use_certificate(ctx.get(), cert.get()), 1);
  ASSERT_EQ(SSL_CTX_use_PrivateKey(ctx.get(), key.get()), 1);
  EXPECT_TRUE(handshake(ctx.get(), "X25519MLKEM768", "X25519MLKEM768"));
  EXPECT_FALSE(handshake(ctx.get(), "X25519", nullptr));
}

TEST(SecurityPolicy, SshApplyChecksAndRollsBackEveryFailure) {
  const SshApplyStage stages[] = {SshApplyStage::Applied, SshApplyStage::Write, SshApplyStage::Validate,
    SshApplyStage::EffectiveBeforeReload, SshApplyStage::Reload, SshApplyStage::EffectiveAfterReload};
  for (int failedAt = 0; failedAt < 6; ++failedAt) {
    int step = 0, restoreCalls = 0;
    bool reloadedOnRestore = false;
    auto operation = [&] { return ++step != failedAt; };
    auto result = applySshPolicyTransaction(operation, operation, operation, operation,
      [&](bool reload) { ++restoreCalls; reloadedOnRestore = reload; return true; });
    EXPECT_EQ(result.stage, stages[failedAt]);
    EXPECT_EQ(restoreCalls, failedAt == 0 ? 0 : 1);
    EXPECT_EQ(result.restored, failedAt != 0);
    EXPECT_EQ(reloadedOnRestore, failedAt >= 4);
  }
  auto ok = [] { return true; };
  auto error = [] { return false; };
  auto result = applySshPolicyTransaction(ok, ok, ok, error,
    [](bool reload) { EXPECT_TRUE(reload); return false; });
  EXPECT_EQ(result.stage, SshApplyStage::Reload);
  EXPECT_FALSE(result.restored);
}
