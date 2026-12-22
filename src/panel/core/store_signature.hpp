#pragma once
#include "../json.hpp"
#include <openssl/evp.h>
#include <string>

namespace panel {

// Pinned only for the exact official catalog URL, never for a source's display name or builtin flag.
inline constexpr char kOfficialStorePublicKey[] = "66582e22f8a339ee2765cfcd0b2aa5d28807f41717f620550c3de7ee41c4b499";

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

struct StoreCatalog {
  std::string body;
  bool trusted = false;
};

// A missing key permits review. A failed signature check never falls back to that mode.
inline StoreCatalog checkStoreCatalog(std::string body, const std::string &signature, const std::string &key,
                                      std::string &error) {
  if (!key.empty() && !verifyCatalog(body, signature, key)) {
    error = "应用商店目录签名无效";
    return {};
  }
  if (Json::parseOr(body, Json::object()).at("schema_version").asInt() != 2) {
    error = "请使用应用商店目录 v2";
    return {};
  }
  error.clear();
  return {std::move(body), !key.empty()};
}

// Re-evaluate trust using today's key. Never accept legacy raw JSON as a framed v2 cache.
inline StoreCatalog cachedStoreCatalog(const std::string &raw, const std::string &key) {
  auto split = raw.find('\n');
  if (split == std::string::npos || split > 128) return {};
  auto signature = raw.substr(0, split);
  if (signature != "unverified" && decodeStoreHex(signature, 64).empty()) return {};
  std::string error;
  return checkStoreCatalog(raw.substr(split + 1), signature, key, error);
}

} // namespace panel
