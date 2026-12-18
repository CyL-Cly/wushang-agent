#pragma once
// Site settings: one JSON document per site holding every option that is not
// already represented by a dedicated column (root, proxy target, SSL, WAF ...).
// All values are validated and normalised here so the renderer can trust the
// stored document.
#include "api.hpp"

namespace panel::sites {

// Complete settings object with every key present and its default value.
Json defaultSettings();
// Validates `in` and returns a complete normalised object. Unknown keys are
// rejected when `strict` is true (API input) and ignored otherwise (stored data).
Json normalizeSettings(const Json &in, bool strict = true);
// Applies a partial patch on top of an already normalised settings object.
// `basic_auth` users sent without a password keep their stored hash.
Json mergeSettings(const Json &base, const Json &patch);
// Copy safe for API responses: Basic Auth password hashes are replaced by a
// `set` marker so credentials never leave the panel.
Json publicSettings(const Json &settings);

// Basic Auth credentials are stored as htpasswd hashes only, never plaintext.
// "{SHA}" + base64(sha1(password)) is understood by nginx out of the box.
std::string hashBasicAuthPassword(const std::string &password);
// Accepts {SHA}..., Apache MD5 ($apr1$), crypt(3) and $1$/$2*$/$5$/$6$ hashes.
bool validHtpasswdHash(const std::string &hash);

} // namespace panel::sites