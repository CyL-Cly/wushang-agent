#pragma once
#include <openssl/evp.h>
#include <string>

namespace panel {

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

} // namespace panel
