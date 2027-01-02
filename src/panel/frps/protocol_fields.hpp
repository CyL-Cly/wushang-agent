#pragma once
#include "core/crypto.hpp"
#include "util.hpp"
#include <curl/curl.h>
#include <string>

namespace panel::frps {

inline constexpr const char *kClientVerifyModeKey = "auth.method";
inline constexpr const char *kClientVerifySecretKey = "auth.token";
inline constexpr const char *kClientVerifyTable = "auth";

inline std::string tomlQuote(const std::string &raw) {
  std::string out;
  out.reserve(raw.size() + 2);
  out.push_back('"');
  for (unsigned char c : raw) {
    switch (c) {
    case '\\': out += "\\\\"; break;
    case '"': out += "\\\""; break;
    case '\n': out += "\\n"; break;
    case '\r': out += "\\r"; break;
    case '\t': out += "\\t"; break;
    default:
      if (c >= 0x20 && c != 0x7f) out.push_back(static_cast<char>(c));
      break;
    }
  }
  out.push_back('"');
  return out;
}

inline void appendClientVerifyToml(std::string &out, const std::string &secret) {
  if (secret.empty()) return;
  out += std::string(kClientVerifyModeKey) + " = \"token\"\n";
  out += std::string(kClientVerifySecretKey) + " = " + tomlQuote(secret) + "\n";
}

inline bool isClientVerifyLine(const std::string &trimmedLine) {
  return trimmedLine.rfind(std::string(kClientVerifyModeKey) + " ", 0) == 0 ||
         trimmedLine.rfind(std::string(kClientVerifyModeKey) + "=", 0) == 0 ||
         trimmedLine.rfind(std::string(kClientVerifySecretKey) + " ", 0) == 0 ||
         trimmedLine.rfind(std::string(kClientVerifySecretKey) + "=", 0) == 0;
}

inline bool isClientVerifyTable(const std::string &sectionName) {
  return sectionName == kClientVerifyTable;
}

inline std::string extractClientVerifySecret(const std::string &tomlText) {
  std::string section;
  size_t pos = 0;
  while (pos <= tomlText.size()) {
    size_t nl = tomlText.find('\n', pos);
    std::string line = (nl == std::string::npos) ? tomlText.substr(pos) : tomlText.substr(pos, nl - pos);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::string t = util::trim(line);
    if (!t.empty() && t[0] != '#') {
      if (t.front() == '[' && t.back() == ']') {
        section = util::trim(t.substr(1, t.size() - 2));
      } else {
        auto eq = t.find('=');
        if (eq != std::string::npos) {
          std::string key = util::trim(t.substr(0, eq));
          std::string val = util::trim(t.substr(eq + 1));
          // Strip inline trailing comment outside quotes.
          bool inQuote = false;
          for (size_t i = 0; i < val.size(); ++i) {
            if (val[i] == '"' && (i == 0 || val[i - 1] != '\\')) inQuote = !inQuote;
            else if (val[i] == '#' && !inQuote) {
              val = util::trim(val.substr(0, i));
              break;
            }
          }
          if (val.size() >= 2 && val.front() == '"' && val.back() == '"') {
            std::string unq;
            for (size_t i = 1; i + 1 < val.size(); ++i) {
              if (val[i] == '\\' && i + 1 < val.size() - 1) {
                char nxt = val[++i];
                if (nxt == 'n') unq.push_back('\n');
                else if (nxt == 'r') unq.push_back('\r');
                else if (nxt == 't') unq.push_back('\t');
                else unq.push_back(nxt);
              } else {
                unq.push_back(val[i]);
              }
            }
            val = std::move(unq);
          } else if (val.size() >= 2 && val.front() == '\'' && val.back() == '\'') {
            val = val.substr(1, val.size() - 2);
          }
          bool match = (key == kClientVerifySecretKey) || (section == kClientVerifyTable && key == "token");
          if (match) return val;
        }
      }
    }
    if (nl == std::string::npos) break;
    pos = nl + 1;
  }
  return "";
}

inline std::string redactClientVerifyToml(const std::string &tomlText) {
  std::string out;
  std::string section;
  size_t pos = 0;
  while (pos <= tomlText.size()) {
    size_t nl = tomlText.find('\n', pos);
    std::string line = (nl == std::string::npos) ? tomlText.substr(pos) : tomlText.substr(pos, nl - pos);
    std::string clean = line;
    if (!clean.empty() && clean.back() == '\r') clean.pop_back();
    std::string t = util::trim(clean);
    if (!t.empty() && t[0] == '[' && t.back() == ']') {
      section = util::trim(t.substr(1, t.size() - 2));
      out += line + (nl == std::string::npos ? "" : "\n");
    } else if (!t.empty() && t[0] != '#') {
      auto eq = t.find('=');
      std::string key = eq == std::string::npos ? "" : util::trim(t.substr(0, eq));
      bool isSecret = (key == kClientVerifySecretKey) || (section == kClientVerifyTable && key == "token") ||
                      key == "webServer.password" || (section == "webServer" && key == "password");
      if (isSecret) {
        out += key + " = \"__KEEP__\"" + (nl == std::string::npos ? "" : "\n");
      } else {
        out += line + (nl == std::string::npos ? "" : "\n");
      }
    } else {
      out += line + (nl == std::string::npos ? "" : "\n");
    }
    if (nl == std::string::npos) break;
    pos = nl + 1;
  }
  return out;
}

inline std::string generateSecret(size_t bytes = 24) { return panel::crypto::randomHex(bytes); }

inline std::string maskSecret(const std::string &s) {
  if (s.empty()) return "";
  if (s.size() <= 8) return "********";
  return s.substr(0, 4) + "********" + s.substr(s.size() - 4);
}

inline void applyLoopbackBasicCredential(CURL *curl, const std::string &user, const std::string &secret) {
  if (!curl || user.empty()) return;
  std::string pair = user + ":" + secret;
  curl_easy_setopt(curl, CURLOPT_HTTPAUTH, CURLAUTH_BASIC);
  curl_easy_setopt(curl, CURLOPT_USERPWD, pair.c_str());
}

} // namespace panel::frps
