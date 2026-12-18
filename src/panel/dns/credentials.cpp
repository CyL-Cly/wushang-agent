#include "credentials.hpp"
#include "core/crypto.hpp"
#include <stdexcept>

namespace panel::dns {

std::string credentialAad(const std::string &accountId) { return "dns_account:" + accountId; }

Json loadCredentials(const Db::Row &row) {
  std::string id = row.get("id");
  std::string enc = row.get("credentials_enc");
  std::string plain;
  if (!enc.empty() && crypto::unseal(enc, plain, credentialAad(id))) return Json::parseOr(plain, Json::object());
  std::string legacy = row.get("credentials");
  if (legacy.empty()) return Json::object();
  std::string blob;
  if (crypto::seal(legacy, blob, credentialAad(id))) {
    try {
      db().insert("UPDATE dns_accounts SET credentials_enc=?,credentials='' WHERE id=?", {blob, id});
    } catch (...) {
    }
  }
  return Json::parseOr(legacy, Json::object());
}

void storeCredentials(const std::string &accountId, const Json &credentials) {
  std::string blob;
  if (!crypto::seal(credentials.dump(), blob, credentialAad(accountId)))
    throw std::runtime_error("凭据加密失败：主密钥不可用");
  db().insert("UPDATE dns_accounts SET credentials_enc=?,credentials='' WHERE id=?", {blob, accountId});
}

} // namespace panel::dns
