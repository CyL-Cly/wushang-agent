#include "selfcert.hpp"
#include "util.hpp"
#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <sys/stat.h>
#include <unistd.h>

namespace panel::selfcert {

namespace {

std::string opensslError() {
  unsigned long e = ERR_get_error();
  char buf[256] = {0};
  if (e) ERR_error_string_n(e, buf, sizeof buf);
  return buf[0] ? buf : "unknown openssl error";
}

bool isIpLiteral(const std::string &s) {
  struct in_addr a{};
  struct in6_addr b{};
  return inet_pton(AF_INET, s.c_str(), &a) == 1 || inet_pton(AF_INET6, s.c_str(), &b) == 1;
}

} // namespace

std::vector<std::string> localSans() {
  std::vector<std::string> out;
  char host[256] = {0};
  if (gethostname(host, sizeof host - 1) == 0 && host[0]) out.push_back(host);
  out.push_back("localhost");
  struct ifaddrs *ifa = nullptr;
  if (getifaddrs(&ifa) == 0) {
    for (auto *p = ifa; p; p = p->ifa_next) {
      if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
      char ip[INET_ADDRSTRLEN] = {0};
      auto *sin = reinterpret_cast<sockaddr_in *>(p->ifa_addr);
      if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof ip) && ip[0]) out.push_back(ip);
    }
    freeifaddrs(ifa);
  }
  out.push_back("127.0.0.1");
  return out;
}

bool generate(const std::string &certPath, const std::string &keyPath, const std::vector<std::string> &sans, int days,
              std::string &err) {
  EVP_PKEY *pkey = EVP_EC_gen("P-256");
  if (!pkey) {
    err = "生成私钥失败：" + opensslError();
    return false;
  }
  X509 *x = X509_new();
  if (!x) {
    EVP_PKEY_free(pkey);
    err = "X509_new 失败";
    return false;
  }
  bool ok = false;
  do {
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x), int64_t(days) * 86400);
    X509_set_pubkey(x, pkey);
    X509_NAME *name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("wushang-panel"), -1,
                               -1, 0);
    X509_set_issuer_name(x, name);
    std::string san;
    for (const auto &s : sans) {
      if (s.empty()) continue;
      if (!san.empty()) san += ",";
      san += isIpLiteral(s) ? ("IP:" + s) : ("DNS:" + s);
    }
    if (san.empty()) san = "DNS:localhost,IP:127.0.0.1";
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name, san.c_str());
    if (!ext) {
      err = "构造 SAN 失败：" + opensslError();
      break;
    }
    X509_add_ext(x, ext, -1);
    X509_EXTENSION_free(ext);
    X509_EXTENSION *basic = X509V3_EXT_conf_nid(nullptr, nullptr, NID_basic_constraints, "critical,CA:FALSE");
    if (basic) {
      X509_add_ext(x, basic, -1);
      X509_EXTENSION_free(basic);
    }
    if (!X509_sign(x, pkey, EVP_sha256())) {
      err = "签名失败：" + opensslError();
      break;
    }
    int fd = ::open(keyPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
      err = "无法写入私钥文件：" + std::string(std::strerror(errno));
      break;
    }
    ::close(fd);
    FILE *kf = fopen(keyPath.c_str(), "w");
    if (!kf || !PEM_write_PrivateKey(kf, pkey, nullptr, nullptr, 0, nullptr, nullptr)) {
      if (kf) fclose(kf);
      err = "写入私钥失败";
      break;
    }
    fclose(kf);
    ::chmod(keyPath.c_str(), 0600);
    FILE *cf = fopen(certPath.c_str(), "w");
    if (!cf || !PEM_write_X509(cf, x)) {
      if (cf) fclose(cf);
      err = "写入证书失败";
      break;
    }
    fclose(cf);
    ok = true;
  } while (false);
  X509_free(x);
  EVP_PKEY_free(pkey);
  return ok;
}

} // namespace panel::selfcert
