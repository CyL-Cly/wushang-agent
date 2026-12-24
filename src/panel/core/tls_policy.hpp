#pragma once
#include "pqcrypto.hpp"
#include <openssl/ssl.h>
#include <string>

namespace panel::pq {

// A strict listener may only advertise the designated hybrid group and TLS
// 1.3. Returning false means the caller must discard the entire context.
inline bool configureTlsPolicy(SSL_CTX *ctx, Mode mode, const std::string &groups) {
  if (!ctx || (mode == Mode::PqOnly && groups != "X25519MLKEM768")) return false;
  if (!groups.empty() && SSL_CTX_set1_groups_list(ctx, groups.c_str()) != 1) return false;
  if (SSL_CTX_set_min_proto_version(ctx, mode == Mode::PqOnly ? TLS1_3_VERSION : TLS1_2_VERSION) != 1)
    return false;
  if (mode == Mode::PqOnly) {
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    if (SSL_CTX_set_num_tickets(ctx, 0) != 1) return false;
  }
  return true;
}

} // namespace panel::pq
