#include "catalog.hpp"
#include "util.hpp"
#include <cctype>

namespace panel::dns {

const std::vector<Provider> &providers() {
  static const std::vector<Provider> v = {
      {"cloudflare", "Cloudflare", "dns_cf", true,
       {{"api_token", "API Token", "推荐：具备 Zone:DNS:Edit 权限的 API Token", true, false},
        {"email", "邮箱（Global API Key 方式）", "使用 API Token 时可留空", false, false},
        {"api_key", "Global API Key", "使用 API Token 时可留空", true, false}}},
      {"dnspod", "DNSPod（腾讯云）", "dns_dp", true,
       {{"login_token_id", "ID", "DNSPod 控制台「用户中心 - 安全设置 - API 令牌」中的 ID", false, true},
        {"login_token", "Token", "与 ID 配对的 Token", true, true}}},
      {"aliyun", "阿里云 DNS", "dns_ali", true,
       {{"access_key_id", "AccessKey ID", "需具备 AliyunDNSFullAccess 权限", false, true},
        {"access_key_secret", "AccessKey Secret", "", true, true}}},
      {"tencentcloud", "腾讯云 DNS（DNSPod API 3.0）", "dns_tencent", true,
       {{"secret_id", "SecretId", "腾讯云访问密钥", false, true},
        {"secret_key", "SecretKey", "", true, true}}},
      {"godaddy", "GoDaddy", "dns_gd", true,
       {{"api_key", "API Key", "GoDaddy 开发者中心创建的 Key", false, true},
        {"api_secret", "API Secret", "", true, true}}},
      {"huaweicloud", "华为云 DNS", "dns_huaweicloud", true,
       {{"access_key", "AccessKey（AK）", "用于自动查询域名与解析管理", false, false},
        {"secret_key", "SecretAccessKey（SK）", "与 AK 配对使用", true, false},
        {"username", "用户名", "acme.sh 插件使用，可留空", false, false},
        {"password", "密码", "acme.sh 插件使用，可留空", true, false},
        {"domain_name", "账号名（Domain Name）", "acme.sh 插件使用，可留空", false, false},
        {"region", "区域", "如 cn-north-4", false, false}}},
      {"generic", "其他 acme.sh DNS 插件", "", false,
       {{"plugin", "插件名", "如 dns_linode、dns_aws、dns_azure、dns_gcloud、dns_ovh 等", false, true},
        {"env", "环境变量", "每行一条 KEY=VALUE，插件所需凭据", true, true}}},
  };
  return v;
}

const Provider *findProvider(const std::string &type) {
  for (auto &p : providers())
    if (p.type == type) return &p;
  return nullptr;
}

std::string credOf(const Json &cred, const char *key) { return util::trim(cred.at(key).str()); }

std::map<std::string, std::string> envFor(const Provider &p, const Json &cred) {
  std::map<std::string, std::string> env;
  if (p.type == "cloudflare") {
    if (!credOf(cred, "api_token").empty()) {
      env["CF_Token"] = credOf(cred, "api_token");
    } else {
      env["CF_Key"] = credOf(cred, "api_key");
      env["CF_Email"] = credOf(cred, "email");
    }
  } else if (p.type == "dnspod") {
    env["DP_Id"] = credOf(cred, "login_token_id");
    env["DP_Key"] = credOf(cred, "login_token");
  } else if (p.type == "aliyun") {
    env["Ali_Key"] = credOf(cred, "access_key_id");
    env["Ali_Secret"] = credOf(cred, "access_key_secret");
  } else if (p.type == "tencentcloud") {
    env["Tencent_SecretId"] = credOf(cred, "secret_id");
    env["Tencent_SecretKey"] = credOf(cred, "secret_key");
  } else if (p.type == "godaddy") {
    env["GD_Key"] = credOf(cred, "api_key");
    env["GD_Secret"] = credOf(cred, "api_secret");
  } else if (p.type == "huaweicloud") {
    env["HUAWEICLOUD_Username"] = credOf(cred, "username");
    env["HUAWEICLOUD_Password"] = credOf(cred, "password");
    env["HUAWEICLOUD_DomainName"] = credOf(cred, "domain_name");
    env["HUAWEICLOUD_Region"] = credOf(cred, "region");
    if (!credOf(cred, "access_key").empty()) {
      env["HUAWEICLOUD_AccessKey"] = credOf(cred, "access_key");
      env["HUAWEICLOUD_SecretKey"] = credOf(cred, "secret_key");
    }
  } else if (p.type == "generic") {
    for (auto &line : util::splitLines(credOf(cred, "env"))) {
      std::string l = util::trim(line);
      if (l.empty() || l[0] == '#') continue;
      auto eq = l.find('=');
      if (eq == std::string::npos || eq == 0) continue;
      std::string k = util::trim(l.substr(0, eq));
      std::string v = util::trim(l.substr(eq + 1));
      if (v.size() >= 2 && ((v.front() == '"' && v.back() == '"') || (v.front() == '\'' && v.back() == '\'')))
        v = v.substr(1, v.size() - 2);
      bool okKey = !k.empty();
      for (char c : k)
        if (!(isalnum((unsigned char)c) || c == '_')) okKey = false;
      if (okKey) env[k] = v;
    }
  }
  // Empty values would confuse the acme.sh plugins; drop them.
  for (auto it = env.begin(); it != env.end();) {
    if (it->second.empty()) {
      it = env.erase(it);
    } else {
      ++it;
    }
  }
  return env;
}

std::string pluginFor(const Provider &p, const Json &cred) {
  if (p.type == "generic") {
    std::string pl = credOf(cred, "plugin");
    for (char c : pl)
      if (!(isalnum((unsigned char)c) || c == '_' || c == '-')) return "";
    return pl;
  }
  return p.plugin;
}

} // namespace panel::dns
