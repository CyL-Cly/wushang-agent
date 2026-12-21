#include "audit.hpp"
#include "http.hpp"
#include "store.hpp"
#include "util.hpp"
#include <cctype>
#include <cstring>

namespace panel {

namespace {

bool isHexChar(char c) { return isdigit((unsigned char)c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

bool sensitiveKey(const std::string &key) {
  std::string k = util::lower(key);
  if (k == "key" || k == "--key" || k == "requirepass" || k == "--requirepass") return true;
  static const char *needles[] = {"authorization", "bearer", "token", "secret", "password", "passwd",
                                  "api_key",       "api-key", "apikey", "private_key", "private-key",
                                  "credential",    "signature"};
  for (auto *n : needles)
    if (k.find(n) != std::string::npos) return true;
  return false;
}

// Masks "key=value", "key: value" and JSON `"key":"value"` pairs whose key looks like a credential.
std::string maskAssignments(const std::string &in) {
  std::string out;
  out.reserve(in.size());
  for (size_t i = 0; i < in.size();) {
    size_t start = i;
    while (i < in.size() && (isalnum((unsigned char)in[i]) || in[i] == '_' || in[i] == '-')) ++i;
    std::string word = in.substr(start, i - start);
    size_t j = i;
    // Allow a closing quote right after the key, e.g. JSON `"password": "..."`.
    if (j < in.size() && (in[j] == '"' || in[j] == '\'')) {
      ++j;
    }
    while (j < in.size() && (in[j] == ' ' || in[j] == '\t')) ++j;
    // Shell flags may take the next argument or carry an attached value.
    // Stop at the first high-risk flag rather than leaking quoted substrings.
    if ((word.starts_with("--") && sensitiveKey(word) && j > i) ||
        (word.starts_with("-p") && (word.size() > 2 || j > i))) {
      out += word.starts_with("-p") ? "-p******" : word + " ******";
      break;
    }
    if (!word.empty() && j < in.size() && (in[j] == '=' || in[j] == ':') && sensitiveKey(word)) {
      out += in.substr(start, j - start + 1);
      size_t v = j + 1;
      while (v < in.size() && (in[v] == ' ' || in[v] == '\t')) ++v;
      if (v < in.size() && (in[v] == '"' || in[v] == '\'')) {
        // Quoted value: mask through the closing quote instead of stopping at it.
        char q = in[v++];
        while (v < in.size() && in[v] != q) ++v;
        if (v < in.size()) ++v;
      } else {
        while (v < in.size() && in[v] != '\n' && in[v] != '\r' && in[v] != ',' && in[v] != ';' && in[v] != '&' &&
               in[v] != '"' && in[v] != '}' && in[v] != ']')
          ++v;
      }
      out += "******";
      i = v;
      continue;
    }
    out += word;
    if (i == start) {
      out.push_back(in[i]);
      ++i;
    }
  }
  return out;
}

std::string maskPemBlocks(const std::string &in) {
  static const std::string begin = "-----BEGIN ";
  static const std::string keyMarker = "PRIVATE KEY-----";
  std::string out;
  size_t pos = 0;
  while (true) {
    size_t b = in.find(begin, pos);
    if (b == std::string::npos) break;
    size_t bLineEnd = in.find('\n', b);
    if (bLineEnd == std::string::npos) bLineEnd = in.size();
    size_t marker = in.find(keyMarker, b);
    if (marker == std::string::npos || marker > bLineEnd) {
      // Not a private key block (e.g. a certificate); copy the BEGIN line untouched.
      out += in.substr(pos, bLineEnd - pos);
      pos = bLineEnd;
      continue;
    }
    // Redact the entire PEM body, through the closing "-----END ...-----" line.
    size_t endPos = in.find("-----END ", bLineEnd);
    size_t lineEnd = in.size();
    if (endPos != std::string::npos) {
      size_t lf = in.find('\n', endPos);
      lineEnd = lf == std::string::npos ? in.size() : lf;
    }
    out += in.substr(pos, b - pos);
    out += "[private key redacted]";
    pos = lineEnd;
  }
  out += in.substr(pos);
  return out;
}

std::string maskHexRuns(const std::string &in) {
  std::string out;
  size_t i = 0;
  while (i < in.size()) {
    if (isHexChar(in[i])) {
      size_t j = i;
      while (j < in.size() && isHexChar(in[j])) ++j;
      if (j - i >= 32) {
        out += "[hex redacted]";
        i = j;
        continue;
      }
      out.append(in, i, j - i);
      i = j;
    } else {
      out.push_back(in[i]);
      ++i;
    }
  }
  return out;
}

} // namespace

std::string redactSecrets(const std::string &text) {
  std::string out = maskPemBlocks(text);
  out = maskAssignments(out);
  out = maskHexRuns(out);
  if (out.size() > 4000) out.resize(4000);
  return out;
}

void auditLog(const std::string &action, const std::string &target, const std::string &result,
              const std::string &detail, const Request *req) {
  std::string user = req ? req->user : "";
  std::string ip = req ? req->remote_ip : "";
  // Auditing must never break the caller: while a backup is being restored the
  // connection is closed on purpose, and background threads must survive that.
  try {
    db().insert("INSERT INTO audit_logs(t,user,ip,action,target,result,detail) VALUES(?,?,?,?,?,?,?)",
                {std::to_string(util::nowSec()), user, ip, action, target, result, redactSecrets(detail)});
  } catch (...) {
  }
}

void auditLogSystem(const std::string &action, const std::string &target, const std::string &result,
                    const std::string &detail) {
  try {
    db().insert("INSERT INTO audit_logs(t,user,ip,action,target,result,detail) VALUES(?,?,?,?,?,?,?)",
                {std::to_string(util::nowSec()), "system", "", action, target, result, redactSecrets(detail)});
  } catch (...) {
  }
}

} // namespace panel
