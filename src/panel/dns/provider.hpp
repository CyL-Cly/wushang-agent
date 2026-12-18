#pragma once
// Unified DNS provider layer.
//
// Every supported provider implements the same capability set so the panel can
// list hosted zones, manage records and drive ACME DNS-01 challenges without
// knowing which vendor is behind an account. HTTP is injectable so the signing
// and pagination logic can be unit tested without real credentials.
#include "json.hpp"
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace panel::dns {

struct Zone {
  std::string domain;  // normalised, lower case, no trailing dot
  std::string zoneId;  // provider side identifier
  std::string status = "active";
  std::vector<std::string> nameServers; // authoritative NS reported by the provider
  int64_t recordCount = 0;
};

struct Record {
  std::string id, zoneId, type, name, value;
  int ttl = 0;
  int priority = 0;
  std::string line;
  int weight = 0;
  int proxied = -1; // -1 unknown, 0 off, 1 on (Cloudflare only)
  // Providers that keep several values in one record set (Huawei) fill this in;
  // `value` is always the first entry. Writing a record set preserves the
  // values that are not being edited.
  std::vector<std::string> values;
};

struct Result {
  bool ok = true;
  std::string error;      // Chinese, safe to show to the operator
  int code = 0;           // provider or HTTP status code when known
  bool permission = false; // credentials valid but lacking rights
  bool rateLimited = false;
  explicit operator bool() const { return ok; }
};

struct HttpResponse {
  long code = 0;
  std::string body, error;
};

using HttpFn = std::function<HttpResponse(const std::string &method, const std::string &url,
                                          const std::vector<std::string> &headers, const std::string &body)>;

// Replaces the default curl based transport (tests inject a stub).
void setHttp(HttpFn fn);
HttpFn defaultHttp();

class DnsProvider {
public:
  virtual ~DnsProvider() = default;
  virtual std::string type() const = 0;
  virtual std::string displayName() const = 0;
  // False for providers that only support acme.sh based issuance.
  virtual bool supportsRecords() const { return true; }

  virtual Result testCredentials() = 0;
  virtual Result listZones(std::vector<Zone> &out) = 0;
  // Value the provider expects in Record::zoneId when writing a record.
  virtual std::string recordZoneKey(const Zone &zone) const { return zone.zoneId; }
  // Fields the provider silently ignores (line / weight / priority / proxied),
  // so the API can disable the control and explain why.
  virtual std::vector<std::string> unsupportedRecordFields() const { return {}; }

  virtual Result listRecords(const Zone &zone, std::vector<Record> &out);
  virtual Result createRecord(const Record &record);
  virtual Result updateRecord(const Record &record);
  virtual Result deleteRecord(const Zone &zone, const std::string &recordId);
  // Adds / removes a DNS-01 TXT record without touching unrelated values that
  // share the same name.
  virtual Result addChallengeTxt(const std::string &domain, const std::string &value);
  virtual Result removeChallengeTxt(const std::string &domain, const std::string &value);

protected:
  // Shared helpers for the record implementations.
  Result unsupported(const std::string &what) const;
};

// Returns nullptr when the type or the credentials are unusable.
std::unique_ptr<DnsProvider> makeProvider(const std::string &type, const Json &credentials);

// Lower cases, strips the trailing dot and trims; returns "" for junk.
std::string normalizeDomain(const std::string &raw);
// True for a syntactically valid registrable domain name.
bool validDomain(const std::string &domain);

// Signature helpers shared by the vendor implementations (exposed for tests).
std::string hmacSha256Hex(const std::string &key, const std::string &data);
std::string sha256Hex(const std::string &data);

} // namespace panel::dns
