#pragma once
// Certificate inspection, coverage rules and the versioned certificate store.
//
// Certificates live in <certs>/dns/<domain>/v<timestamp>/ and are activated by
// atomically switching the `current` symlink, so a renewal never leaves a
// half written certificate behind and a failed deployment can roll back.
#include <cstdint>
#include <string>
#include <vector>

namespace panel::ssl {

struct CertInfo {
  bool valid = false;
  int64_t notBefore = 0, notAfter = 0;
  std::string subject, issuer, fingerprint; // SHA-256, colon separated
  std::string algorithm;                    // e.g. "ec:P-256" or "rsa:2048"
  std::vector<std::string> sans;
};

// Reads the leaf certificate of a PEM file (chain files are accepted).
CertInfo readCertInfo(const std::string &certPath);

// True when the private key belongs to the certificate.
bool keyMatchesCert(const std::string &certPath, const std::string &keyPath);

// Host matching: exact names plus single label wildcards (`*.example.com`
// covers `www.example.com` but not `a.b.example.com`).
bool sanMatchesHost(const std::string &san, const std::string &host);
bool certCoversHost(const CertInfo &info, const std::string &host);
bool certCoversAll(const CertInfo &info, const std::vector<std::string> &hosts);

// True when the certificate carries the wildcard entry for `domain`. Together
// with certCoversHost this is the "main domain + wildcard" coverage the
// automatic issuance guarantees.
bool certHasWildcard(const CertInfo &info, const std::string &domain);

// Renewal window: one third of the lifetime before expiry.
bool needsRenewal(const CertInfo &info, int64_t now);

// Best effort name of the issuing CA, derived from the issuer subject.
std::string caName(const std::string &issuer);

// ------------------------- versioned store -------------------------

std::string domainDir(const std::string &domain);
std::string currentCertPath(const std::string &domain);
std::string currentKeyPath(const std::string &domain);
std::vector<std::string> listVersions(const std::string &domain);
std::string activeVersion(const std::string &domain);

// Copies the PEM files into a new version directory and activates it.
// Returns false and fills `err` on failure; the previous version stays active.
bool installVersion(const std::string &domain, const std::string &certSrc, const std::string &keySrc,
                    std::string &version, std::string &err);

// Atomically points `current` at an existing version.
bool activateVersion(const std::string &domain, const std::string &version, std::string &err);

// Removes old versions, keeping the active one and the newest `keep` entries.
int pruneVersions(const std::string &domain, size_t keep);

} // namespace panel::ssl
