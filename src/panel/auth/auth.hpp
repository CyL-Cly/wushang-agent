#pragma once
#include "http.hpp"
#include <atomic>
#include <memory>
#include <string>
#include <vector>

namespace panel::auth {

// ------------------------- secure entry -------------------------
// The entry is a 128-bit random path segment that every panel request must carry.

std::string entry();              // raw segment, e.g. "a7f93b61d88e42cf812e749d76ca1429"
std::string entryPrefix();        // "/<entry>"
std::string ensureEntry();        // generates and persists one when missing
std::string resetEntry();
bool setEntry(const std::string &entry, std::string &err);
bool isValidEntry(const std::string &entry);
// True when `path` carries the entry prefix; `stripped` receives the remaining path.
bool matchEntry(const std::string &path, std::string &stripped);

// ------------------------- bootstrap -------------------------
// Generates a random administrator username starting with a letter.
std::string generateUsername(size_t len = 8);
// Returns the primary administrator account name, or empty when no user exists.
std::string primaryAdminUsername();
// Creates the initial administrator when no user exists. Returns the generated
// password (empty when an account already existed). When `createdUsername` is
// non-null it receives the created (or existing primary) username.
std::string ensureAdmin(std::string *createdUsername = nullptr);
// Generates a password that satisfies the current policy.
std::string generatePassword(size_t len = 24);

// ------------------------- sessions -------------------------
struct Session {
  bool ok = false;
  std::string user, role, token;
  int64_t expires = 0;
};

std::string tokenHash(const std::string &token);
std::string createSession(const std::string &user, const Request &req);
Session sessionFromRequest(const Request &req);
void touchSession(const std::string &tokenHash);
void destroySession(const std::string &token);
void destroyOtherSessions(const std::string &user, const std::string &keepToken);
void destroyAllSessions();
void invalidateSessionCache();
void pruneExpiredSessions(int64_t now = 0);
int64_t sessionTimeout();
int64_t sessionIdle();

// ------------------------- live connections -------------------------
// A long-lived connection (the WebSocket terminal) keeps the privileges it had
// when it was opened, so it registers the session that authorized it. Revoking
// that session - logout, session revoke, password change, disable, demotion -
// signals the connection immediately instead of leaving a privileged stream
// alive until the client disconnects.
struct LiveSession {
  int wakeFd = -1; // eventfd; becomes readable once the session is no longer valid
  std::shared_ptr<std::atomic_bool> revoked;
  std::string tokenHash;
  std::string user;
};
std::shared_ptr<LiveSession> registerLiveSession(const std::string &token, const std::string &user);
void unregisterLiveSession(const std::shared_ptr<LiveSession> &live);
// Closes every live connection of one user (used when the account is disabled,
// deleted, demoted or its password is reset).
void closeUserLiveSessions(const std::string &user);
// Re-checks a session against the database, bypassing the in-process cache.
// Returns false when it expired, was revoked, went idle, or the user was
// disabled; `role` receives the current role so a demotion can be detected.
bool revalidateSession(const std::string &token, const std::string &user, std::string &role);

// ------------------------- guards -------------------------
// Router guard: validates the session, enforces CSRF header and role limits.
bool guard(Request &req, Response &resp);
bool isAdmin(const Request &req);
bool readonlyAllowed(const std::string &method, const std::string &path);

// Applies the bind domain, authorized IP list and trusted proxy settings.
// Returns false and fills `resp` with a featureless response when the request
// must be refused. Also rewrites remote_ip when a trusted proxy is in front.
bool networkGuard(Request &req, Response &resp);

// ------------------------- routes -------------------------
void registerAuthRoutes();

// ------------------------- policy -------------------------
struct PasswordPolicy {
  int minLength = 10;
  bool requireMixed = true;
};
PasswordPolicy passwordPolicy();
bool checkPasswordPolicy(const std::string &pw, std::string &reason);

} // namespace panel::auth
