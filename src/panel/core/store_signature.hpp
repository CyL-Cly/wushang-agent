#pragma once
#include "../json.hpp"
#include "pqcrypto.hpp"
#include <openssl/evp.h>
#include <string>

namespace panel {

// Pinned only for the exact official catalog URL, never for a source's display name or builtin flag.
inline constexpr char kOfficialStorePublicKey[] = "66582e22f8a339ee2765cfcd0b2aa5d28807f41717f620550c3de7ee41c4b499";
// ML-DSA-65 public key of the official catalog, hex encoded.
// The private signing seed is never distributed.
inline constexpr char kOfficialStorePublicKeyPq[] =
    "aa03270f4d6540e70c6c872c3edf640d2637b1550c9ca465c4acca9794ac88619f93b35e836691fab4577ee6cba4002c"
    "f49ea778d782037ece0ec9452efe62028c70c1151d8af8cc2c8263f397ab7a7b1b280cee165427469251cce03509f5f8"
    "37764ecfa47af689f80f36fff19978c501b5ebae53165162fa86074684097deee149752987379bdb0d9f11871e5eeb35"
    "5ca6496c6a0711bc223c045f8581bf39576d8d1d4075760d6eeb9a6d463e0852a3be272e9afc9387a371f0cc5c522ced"
    "5ca160cadd4c317bd56fa5c1eb57bdde1b501ee1aa2ee741e69f30382014c7a55efd2bd87fee76c1a9e817d1487e0e84"
    "076b3d6d3306d9ebe5186b73c4609169803816089c7d9d396a6208d7c6ffd523b279b628ef6228eb7f95304fba561e8f"
    "67faa3aff816fa019a50ad2882811e5c109dc348c7b22218f9f86854917b4c14a8b70383602d1a6f1b21a611bcc68a51"
    "611c06b4adf76b25fdaad1d81a0fd3fe77f6e6d2e6877709fc820c62750b0dfc6dc24eb805548270e7f86fec5cd2c940"
    "2725e2a4507eae26183305b370d3b5a719dd90477095cec2ca2d115221927b5e676c85069232e66b8d0724f585ad67fe"
    "a272344d35b7cca8a7cd6e657aa446c23e05f641032827d155ac3b404351de1d70b5194c22dea2a4a38608316ba62f27"
    "74ba7c3d3ecd71c0d34fcb312cdf9082b326d11fa1440ed28dc579436e93e0baf7c3b6e213963c8bd86d61b1993417d2"
    "25c11a48c1a75004181ce777fb34a5eaba31ec08fbd4ad41823c6a965a6bd79856cc43f2b73a3991bba168f5d625f9e0"
    "636f39c657685552eafc0b6495de950026ae17b3bbbb0f0e89241dc4bd5d00fffa2e01e47e07b95a40f2e97e8a68f140"
    "b94d08ff97e9dcbad6240e9d4567d7da873f5b09a86ed39ec84d2172ad9b38f3c2444d53b0355a6e1cdebbcb64b59a6e"
    "802d4c8e66ef370455add64629f2b706405c7bfce14f3dbb4a927feaba1958b5f5c34f562dbdb7c76dcc2dbb94a8dafc"
    "4587abf96e37d1471a629da921caae12200ab5b59b3c3cfee93a857149fbf16b73ad9571456c42737238632ccfeba84c"
    "b1f1413e210051511bc83112ba1c5f316ebcd08fa545fd436112834d48f3e055cc0e8720639aa559db6e3cce28f9d6c5"
    "fc3616866bd536d86df790a25f68dff0dc451af29558d81e23c52b5d641f390d0e9817d6c8132f02f3cb13c5ace1aa55"
    "12f07c541c46293683f8ac4f825b273b6a5e5f4fe62a880c0550b4891d2e34e66d78df71ec573e5a006349dcb6db7aba"
    "c1ac55f364896fdefc421974aceb503a82e5e50e8d3e20cdaf676add3dfe99b353dac77670562c9adb19395a8f83cd87"
    "c67f3ca8fbbe0b4bcf0d094053be41244699dcbd09669ce6ec544b3cd942501037f1a7c658b85c36d0b9d271ab2e28b8"
    "40695746f7c479b5b4629f4d8ea0f856bc3aa3a84811ae665d596f07046536b7e9c5ccbcd51d1ae737898ee0fb27ca95"
    "e79995479ee508c7de0ff780642179d9c7dc693cf1885d832f578fcdd4bf38eb2c254dd13eaceb7e38573cd8c2f22808"
    "e4d8aed372716dee308e6c8d98f0c113b5d58c1328c94be7b7f28a242e40eeb85252698de58dd5c19df55a2f3f4f8f8d"
    "d083ca7f4a582488e4ac89e38370cc50cf369756be3514cfd40c70a32c6b5054150cdb991ef60c8b9d80d0640574f037"
    "42b41e3776e28ae9f072087a348f5cfe37ec64dc145975f92e90409b894aa3b45158d623ac788dbb666b2684ca76d6c9"
    "1e2beb491a53623b6d9ebb4c5902bc65878d32825e06fffed0c58031daa5665da896512b2aebe6328708ff107d1c677c"
    "49f3ab9d9e33f58bc63cc44ab9e33aae2583bd6ed481bd530dfce3948a7d70f24b85df83e1f8e0a73a9630a8a63e7b1a"
    "a2e5536d3643579364f3bfa075fdd74c2f376d45ef7b557c9b61ca91f95d6838ffbffd88df59600f091067dd8ca63a3e"
    "8a2c71d7065b97c8950d926d747d9bd085c49da9f9c51e70f3b8d456c6b77c2cb3780786f48a90bf648bfa0e6e38e66c"
    "a0d7faf5fa12755ce544437acc626d12a5d42e64080606e28226d40ed65644ede192464f9d71343deb94da9fd07a02f2"
    "66ac03ceb6c5ae3d555e0482b4ce837b041161dfcc582f8fc8bf5a50357dac3898d1e5deb0eaee692eadbb787e62e09c"
    "fc69e0d4852171bf6c6d88d8a84e97c9ad16e423b5b5f870e8a4baadfa7df8f6b0cf22b6cb6debd8dcdc3a0d890f9962"
    "51fe1daa2841735ce98892f93929fdd9cc5fb0af4dc45cb38d26711e15e242d9f96e86176d41077884ef336579fa57de"
    "75ded260151ee004ebb929252b6a2351988584788282af88d3b03d1080aa85d4b0ce56f92f138935e0227dfe0f1b7777"
    "6a0f87c2aee7509c6c20ed6d3117576f1591f9c38fbeddaa7ed43d32f517ddc1f3ea51d0ce3124b44db47f8f32f47f4f"
    "376a4bb1062bbfde6e73e6c90b720f4943b357016dcfa3ffb990e16772bedbe6e41f06e49c5762784d20f55361432213"
    "a8e35fbae69d7e57b7b8b036b348e69729306796aecdb137a1e15c4185f6f73abb4776d08e8e1a46294e26b4586684e9"
    "129c3a55a2d74186fcf2439bb59521a58fe58ebf144e1911b9bc6deb3f64aa7e2d9ecf3c158ee272563b1a45ed5222b7"
    "abb403759ed6ae24ae15df04a907bf556eb50449022f9aa35922cd617bd2977099c7c6a499caa29781777331f79b1f97"
    "11aa0cc20750782d73cf5c3ea0b2135654af8e3d01d9820924bab66abcf94e2e";

inline std::string decodeStoreHex(const std::string &s, size_t bytes) {
  if (s.size() != 2 * bytes || s.find_first_not_of("0123456789abcdef") != std::string::npos) return {};
  std::string out;
  for (size_t i = 0; i < s.size(); i += 2) out.push_back(char(std::stoi(s.substr(i, 2), nullptr, 16)));
  return out;
}

inline bool verifyCatalog(const std::string &body, const std::string &signature, const std::string &pubHex) {
  auto sig = decodeStoreHex(signature, 64);
  auto pub = decodeStoreHex(pubHex, 32);
  if (sig.empty() || pub.empty()) return false;
  auto *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                         reinterpret_cast<const unsigned char *>(pub.data()), pub.size());
  auto *ctx = EVP_MD_CTX_new();
  bool ok = key && ctx && EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, key) == 1 &&
            EVP_DigestVerify(ctx, reinterpret_cast<const unsigned char *>(sig.data()), sig.size(),
                             reinterpret_cast<const unsigned char *>(body.data()), body.size()) == 1;
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(key);
  return ok;
}

// Post-quantum half of the hybrid signature. Always false when the linked
// OpenSSL cannot verify ML-DSA, so an unsupported build can never accept one.
inline bool verifyCatalogPq(const std::string &body, const std::string &signature, const std::string &pubHex) {
  auto sig = decodeStoreHex(signature, pq::kMlDsa65SignatureBytes);
  auto pub = decodeStoreHex(pubHex, pq::kMlDsa65PublicKeyBytes);
  if (sig.empty() || pub.empty()) return false;
  return pq::verifyMlDsa65(pub, sig, body);
}

struct StoreCatalog {
  std::string body;
  bool trusted = false;
  bool pq = false; // the post-quantum signature verified as well
};

// A missing key permits review. A failed signature check never falls back to that mode.
// With `requirePq` the catalog must also carry a valid ML-DSA signature: a
// release signed with Ed25519 alone is refused, because a quantum computer can
// forge that half.
inline StoreCatalog checkStoreCatalog(std::string body, const std::string &signature, const std::string &pqSignature,
                                      const std::string &key, const std::string &pqKey, bool requirePq,
                                      std::string &error) {
  if (!key.empty() && !verifyCatalog(body, signature, key)) {
    error = "应用商店目录签名无效";
    return {};
  }
  bool pqOk = false;
  if (requirePq) {
    if (pqKey.empty()) {
      error = "未配置应用商店后量子公钥（/etc/wushang/app-store.pub.pq），已拒绝仅经典签名的目录";
      return {};
    }
    if (pqKey == "invalid") {
      error = "商店后量子公钥无效，请检查 /etc/wushang/app-store.pub.pq";
      return {};
    }
    if (!verifyCatalogPq(body, pqSignature, pqKey)) {
      error = "应用商店目录后量子签名无效";
      return {};
    }
    pqOk = true;
  } else if (!pqKey.empty() && pqKey != "invalid" && !pqSignature.empty()) {
    // A post-quantum signature that is present must still verify; it is never
    // ignored just because the policy allows classical-only releases.
    if (!verifyCatalogPq(body, pqSignature, pqKey)) {
      error = "应用商店目录后量子签名无效";
      return {};
    }
    pqOk = true;
  }
  if (Json::parseOr(body, Json::object()).at("schema_version").asInt() != 2) {
    error = "请使用应用商店目录 v2";
    return {};
  }
  error.clear();
  return {std::move(body), !key.empty(), pqOk};
}

// Re-evaluate trust using today's keys. Never accept legacy raw JSON as a framed v2 cache.
inline StoreCatalog cachedStoreCatalog(const std::string &raw, const std::string &key, const std::string &pqKey,
                                       bool requirePq) {
  auto split = raw.find('\n');
  if (split == std::string::npos || split > 128) return {};
  auto signature = raw.substr(0, split);
  if (signature != "unverified" && decodeStoreHex(signature, 64).empty()) return {};
  auto rest = raw.substr(split + 1);
  std::string pqSignature;
  // Caches written after the upgrade carry the post-quantum signature on a
  // second line. An older cache has none and is re-checked under today's policy.
  auto second = rest.find('\n');
  if (second != std::string::npos) {
    auto candidate = rest.substr(0, second);
    if (candidate == "none" || !decodeStoreHex(candidate, pq::kMlDsa65SignatureBytes).empty()) {
      pqSignature = candidate == "none" ? std::string() : candidate;
      rest = rest.substr(second + 1);
    }
  }
  std::string error;
  return checkStoreCatalog(std::move(rest), signature, pqSignature, key, pqKey, requirePq, error);
}

} // namespace panel
