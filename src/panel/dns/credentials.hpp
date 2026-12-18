#pragma once
// Encrypted DNS account credentials.
//
// Values are sealed with the panel master key (AES-256-GCM) and bound to the
// account id, so a copied row cannot be decrypted under a different account.
// Legacy plaintext rows are migrated transparently on the first read.
#include "json.hpp"
#include "store.hpp"
#include <string>

namespace panel::dns {

std::string credentialAad(const std::string &accountId);

// Decrypts the credentials of an account row, migrating plaintext when needed.
Json loadCredentials(const Db::Row &row);

// Seals and stores the credentials; throws std::runtime_error when the master
// key is unavailable. The plaintext column is cleared.
void storeCredentials(const std::string &accountId, const Json &credentials);

} // namespace panel::dns
