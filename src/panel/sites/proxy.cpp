#include "sites/proxy.hpp"
#include "sites/model.hpp"

namespace panel::sites {

namespace {

void checkRulePath(const std::string &path, bool regex) {
  check(!path.empty(), "代理规则路径不能为空");
  if (!regex) check(path[0] == '/', "代理规则路径必须以 / 开头");
  check(path.size() <= 512, "代理规则路径过长");
  for (unsigned char c : path)
    if (c < 0x20 || c == 0x7f || c == ';' || c == '{' || c == '}' || c == ' ' || c == '\t' || c == '"' || c == '\\')
      fail("代理规则路径包含非法字符");
}

void checkTarget(const std::string &target) {
  check(!target.empty() && target.size() <= 1024, "代理目标无效");
  if (util::startsWith(target, "http://") || util::startsWith(target, "https://")) {
    check(target.find_first_of(" \t\r\n;{}#$") == std::string::npos, "代理目标包含非法字符");
    check(target.find("://") + 3 < target.size(), "代理目标格式无效");
    return;
  }
  check(target[0] == '/', "代理目标必须以 http://、https:// 或 / 开头");
  check(target.find_first_of(" \t\r\n;{}") == std::string::npos, "代理目标包含非法字符");
}

void checkBoolValue(const Json &v, const char *name) {
  check(v.isBool() || (v.isNumber() && (v.asInt() == 0 || v.asInt() == 1)), std::string(name) + "必须是布尔值");
}

Json normalizeHeaders(const Json &in) {
  check(in.isArray(), "请求头必须是数组");
  check(in.size() <= 100, "请求头数量过多");
  Json out = Json::array();
  for (auto &kv : in.arr()) {
    std::string k = util::trim(kv.at("k").str()), v = kv.at("v").str();
    if (k.empty() && v.empty()) continue;
    check(!k.empty() && k.size() <= 64, "请求头名称无效");
    check(k.find_first_of(" \t\r\n;:{}") == std::string::npos, "请求头名称包含非法字符");
    check(v.find_first_of("\r\n;{}") == std::string::npos, "请求头值包含非法字符");
    Json o = Json::object();
    o["k"] = k;
    o["v"] = v;
    out.push(o);
  }
  return out;
}

} // namespace

Json normalizeProxyOpts(const Json &in) {
  Json out = Json::object();
  if (in.isNull()) return out;
  check(in.isObject(), "代理选项必须是对象");
  for (const auto &[k, v] : in.obj()) {
    if (k == "websocket") {
      checkBoolValue(v, "WebSocket 开关");
      out["websocket"] = v.asBool();
    } else if (k == "send_host") {
      check(v.isString(), "发送主机必须是字符串");
      std::string s = util::trim(v.str());
      if (s.empty()) s = "$http_host";
      for (unsigned char c : s)
        if (!(isalnum(c) || c == '_' || c == '$' || c == '.' || c == ':' || c == '-')) fail("发送主机包含非法字符");
      out["send_host"] = s;
    } else if (k == "ssl_name") {
      check(validProxySslName(v.str()), "上游 TLS 主机名无效");
      out[k] = v;
    } else if (k == "timeout") {
      check(v.isNumber(), "超时时间必须是数字");
      int t = int(v.asInt(60));
      if (t < 1 || t > 3600) t = 60;
      out["timeout"] = t;
    } else if (k == "buffering") {
      checkBoolValue(v, "代理缓冲开关");
      out["buffering"] = v.asBool();
    } else if (k == "headers") {
      out["headers"] = normalizeHeaders(v);
    } else {
      fail("代理选项不支持：" + k);
    }
  }
  return out;
}

std::vector<ProxyRule> parseProxyRules(const Json &arr) {
  check(arr.isArray(), "代理规则必须是数组");
  check(arr.size() <= 200, "代理规则数量过多");
  std::vector<ProxyRule> rules;
  int idx = 0;
  for (auto &item : arr.arr()) {
    check(item.isObject(), "代理规则格式无效");
    ProxyRule r;
    r.path = util::trim(item.at("path").str("/"));
    if (r.path.empty()) r.path = "/";
    std::string mt = util::trim(item.at("match_type").str("prefix"));
    if (mt.empty()) mt = "prefix";
    check(mt == "prefix" || mt == "exact" || mt == "regex", "匹配方式只能是 prefix、exact 或 regex");
    r.matchType = mt;
    checkRulePath(r.path, r.matchType == "regex");
    r.target = util::trim(item.at("target").str());
    if (r.target.empty()) r.target = "/";
    checkTarget(r.target);
    r.opts = item.contains("opts") ? normalizeProxyOpts(item.at("opts")) : Json::object();
    if (item.contains("enabled")) {
      checkBoolValue(item.at("enabled"), "代理规则启用开关");
      r.enabled = item.at("enabled").asBool(true);
    }
    r.sort = item.contains("sort") ? int(item.at("sort").asInt(idx)) : idx;
    rules.push_back(r);
    ++idx;
  }
  return rules;
}

Json proxyRulesJson(const std::vector<ProxyRule> &rules) {
  Json arr = Json::array();
  int idx = 0;
  for (const auto &r : rules) {
    Json o = Json::object();
    o["id"] = r.id;
    o["path"] = r.path;
    o["match_type"] = r.matchType;
    o["target"] = r.target;
    o["opts"] = r.opts;
    o["enabled"] = r.enabled;
    o["sort"] = r.sort ? r.sort : idx;
    arr.push(o);
    ++idx;
  }
  return arr;
}

Json legacyRewriteFromRules(const std::vector<ProxyRule> &rules) {
  Json arr = Json::array();
  for (const auto &r : rules) {
    if (!r.enabled || r.matchType != "prefix") continue;
    if (r.target.empty() || r.target[0] != '/') continue;
    if (r.opts.isObject() && !r.opts.obj().empty()) continue;
    Json o = Json::object();
    o["from"] = r.path;
    o["to"] = r.target;
    arr.push(o);
  }
  return arr;
}

std::vector<ProxyRule> legacyRewriteToRules(const Json &rewrite) {
  std::vector<ProxyRule> rules;
  if (!rewrite.isArray()) return rules;
  int idx = 0;
  for (auto &item : rewrite.arr()) {
    std::string from = util::trim(item.at("from").str()), to = util::trim(item.at("to").str());
    if (from.empty() && to.empty()) continue;
    check(!from.empty() && !to.empty(), "URL 重写需要同时填写源路径和目标路径");
    check(from[0] == '/' && to[0] == '/', "URL 重写必须以 / 开头");
    check(from.find_first_of(" \t\r\n;{}") == std::string::npos &&
              to.find_first_of(" \t\r\n;{}") == std::string::npos,
          "URL 重写包含非法字符");
    ProxyRule r;
    r.path = from;
    r.matchType = "prefix";
    r.target = to;
    r.opts = Json::object();
    r.enabled = true;
    r.sort = idx++;
    rules.push_back(r);
  }
  return rules;
}

std::vector<ProxyRule> loadProxyRules(int64_t siteId) {
  std::vector<ProxyRule> rules;
  for (auto &row : db().query("SELECT * FROM proxy_rules WHERE site_id=? ORDER BY sort, id", {std::to_string(siteId)})) {
    ProxyRule r;
    r.id = row.getInt("id");
    r.path = row.get("path", "/");
    r.matchType = row.get("match_type", "prefix");
    r.target = row.get("target", "/");
    r.opts = Json::parseOr(row.get("opts"), Json::object());
    r.enabled = row.getInt("enabled", 1) == 1;
    r.sort = int(row.getInt("sort"));
    rules.push_back(r);
  }
  return rules;
}

void saveProxyRules(int64_t siteId, const std::vector<ProxyRule> &rules) {
  db().insert("DELETE FROM proxy_rules WHERE site_id=?", {std::to_string(siteId)});
  int64_t now = util::nowSec();
  for (size_t i = 0; i < rules.size(); ++i) {
    const auto &r = rules[i];
    db().insert("INSERT INTO proxy_rules(site_id,path,match_type,target,opts,enabled,sort,created,updated) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                {std::to_string(siteId), r.path, r.matchType, r.target, r.opts.dump(), r.enabled ? "1" : "0",
                 std::to_string(i), std::to_string(now), std::to_string(now)});
  }
}

} // namespace panel::sites
