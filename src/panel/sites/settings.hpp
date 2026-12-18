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
Json mergeSettings(const Json &base, const Json &patch);

} // namespace panel::sites