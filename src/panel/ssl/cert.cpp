#include "cert.hpp"
#include "api.hpp"
#include "util.hpp"
#include <algorithm>
#include <filesystem>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <time.h>

namespace fs = std::filesystem;

namespace panel::ssl {

namespace {

std::string lowerStr(std::string s) {
  for (auto &c : s) c = char(tolower((unsigned char)c));
  return s;
}

int64_t asn1ToEpoch(const ASN1_TIME *t) {
  struct tm tmv {};
  if (!t || ASN1_TIME_to_tm(t, &tmv) != 1) return 0;
  return timegm(&tmv);
}

std::string nameToString(X509_NAME *n) {
  if (!n) return "";
  BIO *b = BIO_new(BIO_s_mem());
  X509_NAME_print_ex(b, n, 0, XN_FLAG_RFC2253 & ~ASN1_STRFLGS_ESC_MSB);
  char *data = nullptr;
  long len = BIO_get_mem_data(b, &data);
  std::string s(data ? data : "", len > 0 ? size_t(len) : 0);
  BIO_free(b);
  return s;
}

X509 *loadCert(const std::string &path) {
  FILE *f = fopen(path.c_str(), "r");
  if (!f) return nullptr;
  X509 *x = PEM_read_X509(f, nullptr, nullptr, nullptr);
  fclose(f);
  return x;
}

std::string stripPort(std::string host) {
  host = lowerStr(util::trim(host));
  while (!host.empty() && host.back() == '.') host.pop_back();
  auto colon = host.rfind(':');
  if (colon != std::string::npos && host.find(':') == colon) host = host.substr(0, colon);
  return host;
}

} // namespace

CertInfo readCertInfo(const std::string &certPath) {
  CertInfo info;
  X509 *x = loadCert(certPath);
  if (!x) return info;
  info.valid = true;
  info.notBefore = asn1ToEpoch(X509_getm_notBefore(x));
  info.notAfter = asn1ToEpoch(X509_getm_notAfter(x));
  info.subject = nameToString(X509_get_subject_name(x));
  info.issuer = nameToString(X509_get_issuer_name(x));

  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int mdLen = 0;
  if (X509_digest(x, EVP_sha256(), md, &mdLen) == 1) {
    static const char *hex = "0123456789ABCDEF";
    for (unsigned int i = 0; i < mdLen; ++i) {
      if (i) info.fingerprint += ":";
      info.fingerprint.push_back(hex[md[i] >> 4]);
      info.fingerprint.push_back(hex[md[i] & 15]);
    }
  }

  GENERAL_NAMES *gens = static_cast<GENERAL_NAMES *>(X509_get_ext_d2i(x, NID_subject_alt_name, nullptr, nullptr));
  if (gens) {
    int count = sk_GENERAL_NAME_num(gens);
    for (int i = 0; i < count; ++i) {
      GENERAL_NAME *gn = sk_GENERAL_NAME_value(gens, i);
      if (!gn || gn->type != GEN_DNS) continue;
      const unsigned char *p = ASN1_STRING_get0_data(gn->d.dNSName);
      int l = ASN1_STRING_length(gn->d.dNSName);
      if (p && l > 0) info.sans.push_back(lowerStr(std::string(reinterpret_cast<const char *>(p), size_t(l))));
    }
    GENERAL_NAMES_free(gens);
  }
  if (info.sans.empty()) {
    // Fall back to the common name for certificates without SAN.
    char buf[256] = {0};
    int len = X509_NAME_get_text_by_NID(X509_get_subject_name(x), NID_commonName, buf, sizeof buf);
    if (len > 0) info.sans.push_back(lowerStr(std::string(buf, size_t(len))));
  }

  EVP_PKEY *pk = X509_get_pubkey(x);
  if (pk) {
    int id = EVP_PKEY_base_id(pk);
    if (id == EVP_PKEY_EC) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
      char gname[80] = {0};
      size_t glen = 0;
      if (EVP_PKEY_get_group_name(pk, gname, sizeof gname, &glen) == 1) {
        info.algorithm = std::string("ec:") + gname;
      } else {
        info.algorithm = "ec";
      }
#else
      const EC_KEY *ec = EVP_PKEY_get0_EC_KEY(pk);
      const EC_GROUP *group = ec ? EC_KEY_get0_group(ec) : nullptr;
      int nid = group ? EC_GROUP_get_curve_name(group) : 0;
      info.algorithm = nid ? std::string("ec:") + OBJ_nid2sn(nid) : "ec";
#endif
    } else if (id == EVP_PKEY_RSA) {
      info.algorithm = "rsa:" + std::to_string(EVP_PKEY_bits(pk));
    } else {
      info.algorithm = OBJ_nid2sn(id);
    }
    EVP_PKEY_free(pk);
  }
  X509_free(x);
  return info;
}

bool keyMatchesCert(const std::string &certPath, const std::string &keyPath) {
  X509 *x = loadCert(certPath);
  if (!x) return false;
  EVP_PKEY *pub = X509_get_pubkey(x);
  X509_free(x);
  if (!pub) return false;
  FILE *f = fopen(keyPath.c_str(), "r");
  if (!f) {
    EVP_PKEY_free(pub);
    return false;
  }
  EVP_PKEY *priv = PEM_read_PrivateKey(f, nullptr, nullptr, nullptr);
  fclose(f);
  if (!priv) {
    EVP_PKEY_free(pub);
    return false;
  }
  bool ok = EVP_PKEY_cmp(pub, priv) == 1;
  EVP_PKEY_free(pub);
  EVP_PKEY_free(priv);
  return ok;
}

bool sanMatchesHost(const std::string &san, const std::string &rawHost) {
  std::string host = stripPort(rawHost);
  std::string s = lowerStr(util::trim(san));
  while (!s.empty() && s.back() == '.') s.pop_back();
  if (s.empty() || host.empty()) return false;
  if (s == host) return true;
  if (s.size() > 2 && s[0] == '*' && s[1] == '.') {
    std::string base = s.substr(2);
    if (host.size() <= base.size()) return false;
    if (host.compare(host.size() - base.size() - 1, base.size() + 1, "." + base) != 0) return false;
    std::string label = host.substr(0, host.size() - base.size() - 1);
    // A wildcard covers exactly one label: a.b.example.com is not covered.
    return !label.empty() && label.find('.') == std::string::npos;
  }
  return false;
}

bool certCoversHost(const CertInfo &info, const std::string &host) {
  if (!info.valid) return false;
  for (auto &san : info.sans)
    if (sanMatchesHost(san, host)) return true;
  return false;
}

bool certCoversAll(const CertInfo &info, const std::vector<std::string> &hosts) {
  if (hosts.empty()) return false;
  for (auto &h : hosts)
    if (!certCoversHost(info, h)) return false;
  return true;
}

bool certHasWildcard(const CertInfo &info, const std::string &domain) {
  std::string want = "*." + lowerStr(util::trim(domain));
  while (!want.empty() && want.back() == '.') want.pop_back();
  for (auto &san : info.sans) {
    std::string s = lowerStr(util::trim(san));
    while (!s.empty() && s.back() == '.') s.pop_back();
    if (s == want) return true;
  }
  return false;
}

bool needsRenewal(const CertInfo &info, int64_t now) {
  if (!info.valid || info.notAfter <= 0 || info.notBefore <= 0) return true;
  int64_t lifetime = info.notAfter - info.notBefore;
  if (lifetime <= 0) return true;
  return now >= info.notAfter - lifetime / 3;
}

std::string caName(const std::string &issuer) {
  std::string s = lowerStr(issuer);
  if (s.find("let's encrypt") != std::string::npos || s.find("letsencrypt") != std::string::npos) return "Let's Encrypt";
  if (s.find("zerossl") != std::string::npos) return "ZeroSSL";
  if (s.find("google trust services") != std::string::npos) return "Google Trust Services";
  if (s.find("buypass") != std::string::npos) return "Buypass";
  if (s.find("ssl.com") != std::string::npos) return "SSL.com";
  if (s.find("actalis") != std::string::npos) return "Actalis";
  // Fall back to the organisation part of the issuer, without the certificate
  // name, so the UI always has something readable.
  auto cn = issuer.find("CN=");
  if (cn != std::string::npos) return util::trim(issuer.substr(cn + 3));
  auto o = issuer.find("O=");
  if (o != std::string::npos) return util::trim(issuer.substr(o + 2));
  return issuer;
}

// ------------------------- versioned store -------------------------

std::string domainDir(const std::string &domain) { return certsDir() + "/dns/" + domain; }
std::string currentCertPath(const std::string &domain) { return domainDir(domain) + "/current/fullchain.pem"; }
std::string currentKeyPath(const std::string &domain) { return domainDir(domain) + "/current/privkey.pem"; }

std::vector<std::string> listVersions(const std::string &domain) {
  std::vector<std::string> out;
  std::error_code ec;
  for (auto &e : fs::directory_iterator(domainDir(domain), ec)) {
    if (!e.is_directory(ec)) continue;
    std::string name = e.path().filename().string();
    if (name.size() > 1 && name[0] == 'v') out.push_back(name);
  }
  std::sort(out.begin(), out.end());
  return out;
}

std::string activeVersion(const std::string &domain) {
  std::error_code ec;
  auto target = fs::read_symlink(domainDir(domain) + "/current", ec);
  if (ec) return "";
  return target.filename().string();
}

bool activateVersion(const std::string &domain, const std::string &version, std::string &err) {
  std::string dir = domainDir(domain);
  std::error_code ec;
  if (!fs::is_directory(dir + "/" + version, ec)) {
    err = "证书版本不存在：" + version;
    return false;
  }
  std::string tmp = dir + "/current.tmp";
  fs::remove(tmp, ec);
  fs::create_symlink(version, tmp, ec);
  if (ec) {
    err = "无法创建证书链接：" + ec.message();
    return false;
  }
  fs::rename(tmp, dir + "/current", ec); // atomic replace of the active version
  if (ec) {
    fs::remove(tmp, ec);
    err = "切换证书版本失败：" + ec.message();
    return false;
  }
  return true;
}

bool installVersion(const std::string &domain, const std::string &certSrc, const std::string &keySrc,
                    std::string &version, std::string &err) {
  std::string cert, key;
  if (!util::readFile(certSrc, cert, 4u << 20) || !util::readFile(keySrc, key, 4u << 20)) {
    err = "无法读取证书或私钥文件";
    return false;
  }
  std::string dir = domainDir(domain);
  if (!util::mkdirp(dir)) {
    err = "无法创建证书目录：" + dir;
    return false;
  }
  version = "v" + std::to_string(util::nowSec());
  std::error_code ec;
  int suffix = 1;
  while (fs::exists(dir + "/" + version, ec)) version = "v" + std::to_string(util::nowSec()) + "-" + std::to_string(++suffix);
  std::string vdir = dir + "/" + version;
  if (!util::mkdirp(vdir)) {
    err = "无法创建证书版本目录：" + vdir;
    return false;
  }
  if (!util::writeFileAtomic(vdir + "/fullchain.pem", cert, 0644, &err) ||
      !util::writeFileAtomic(vdir + "/privkey.pem", key, 0600, &err)) {
    fs::remove_all(vdir, ec);
    return false;
  }
  if (!activateVersion(domain, version, err)) {
    fs::remove_all(vdir, ec);
    return false;
  }
  return true;
}

int pruneVersions(const std::string &domain, size_t keep) {
  auto versions = listVersions(domain);
  std::string active = activeVersion(domain);
  int removed = 0;
  std::error_code ec;
  size_t remaining = versions.size();
  for (const auto &v : versions) {
    if (remaining <= keep) break;
    if (v == active) continue;
    fs::remove_all(domainDir(domain) + "/" + v, ec);
    if (!ec) {
      removed++;
      remaining--;
    }
    ec.clear();
  }
  return removed;
}

} // namespace panel::ssl
