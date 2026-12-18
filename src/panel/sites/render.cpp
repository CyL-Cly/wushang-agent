#include "sites/render.hpp"
#include "sites/waf.hpp"
#include <unistd.h>

namespace panel::sites {

namespace {

const Json &optValue(const Json &siteOpts, const Json &ruleOpts, const char *key) {
  if (ruleOpts.isObject() && ruleOpts.contains(key)) return ruleOpts.at(key);
  return siteOpts.at(key);
}

std::string proxyHeaders(const Json &siteOpts, const Json &ruleOpts, const std::string &indent) {
  bool websocket = optValue(siteOpts, ruleOpts, "websocket").asBool(false);
  std::string sendHost = optValue(siteOpts, ruleOpts, "send_host").str("$http_host");
  if (sendHost.empty()) sendHost = "$http_host";
  for (char c : sendHost)
    if (!(isalnum((unsigned char)c) || c == '_' || c == '$' || c == '.' || c == ':' || c == '-'))
      fail("发送主机包含非法字符");
  std::string h;
  h += indent + "proxy_set_header Host " + sendHost + ";\n";
  h += indent + "proxy_set_header X-Real-IP $remote_addr;\n";
  h += indent + "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n";
  h += indent + "proxy_set_header X-Forwarded-Proto $scheme;\n";
  if (websocket) {
    h += indent + "proxy_set_header Upgrade $http_upgrade;\n";
    h += indent + "proxy_set_header Connection \"upgrade\";\n";
  } else {
    h += indent + "proxy_set_header Connection \"\";\n";
  }
  const Json &headers = optValue(siteOpts, ruleOpts, "headers");
  if (headers.isArray()) {
    for (auto &kv : headers.arr()) {
      std::string k = kv.at("k").str(), v = kv.at("v").str();
      if (k.empty() || k.find_first_of(" \t\r\n;") != std::string::npos) continue;
      if (v.find_first_of("\r\n;") != std::string::npos) continue;
      h += indent + "proxy_set_header " + k + " " + v + ";\n";
    }
  }
  return h;
}

int proxyTimeout(const Json &siteOpts, const Json &ruleOpts) {
  int timeout = int(optValue(siteOpts, ruleOpts, "timeout").asInt(60));
  if (timeout < 1 || timeout > 3600) timeout = 60;
  return timeout;
}

std::string locationSection(const Site &s, const WebServer &ws) {
  (void)ws;
  std::string out;
  if (!s.root.empty() && s.type != "proxy") {
    out += "    root " + s.root + ";\n";
    std::string indexFiles;
    Json files = s.settings.at("index_files");
    for (auto &f : files.arr()) {
      if (!indexFiles.empty()) indexFiles += " ";
      indexFiles += f.str();
    }
    if (indexFiles.empty()) indexFiles = "index.html index.htm";
    out += "    index " + indexFiles + ";\n";
  }
  if (s.type == "proxy") {
    check(util::startsWith(s.proxyTarget, "http://") || util::startsWith(s.proxyTarget, "https://"),
          "代理目标必须以 http:// 或 https:// 开头");
    check(s.proxyTarget.find_first_of(" \t\r\n;{}#$") == std::string::npos, "代理目标包含非法字符");
    std::string base = s.proxyTarget;
    while (!base.empty() && base.back() == '/') base.pop_back();

    for (const auto &r : s.proxyRules) {
      if (!r.enabled) continue;
      check(!r.path.empty() && (r.matchType == "regex" || r.path[0] == '/'), "代理规则路径无效");
      check(r.path.find_first_of(" \t\r\n;{}") == std::string::npos, "代理规则路径包含非法字符");
      check(!r.target.empty(), "代理目标无效");
      std::string pass;
      if (util::startsWith(r.target, "http://") || util::startsWith(r.target, "https://")) {
        check(r.target.find_first_of(" \t\r\n;{}#$") == std::string::npos, "代理规则目标包含非法字符");
        pass = r.target;
      } else {
        check(r.target[0] == '/', "代理规则目标必须以 http://、https:// 或 / 开头");
        check(r.target.find_first_of(" \t\r\n;{}") == std::string::npos, "代理规则目标包含非法字符");
        pass = base + r.target;
      }
      std::string loc = "location ^~ " + r.path;
      if (r.matchType == "exact") loc = "location = " + r.path;
      else if (r.matchType == "regex") loc = "location ~ " + r.path;
      out += "\n    " + loc + " {\n";
      out += "        proxy_pass " + pass + ";\n";
      out += "        proxy_http_version 1.1;\n";
      out += proxyHeaders(s.proxyOpts, r.opts, "        ");
      out += "        proxy_connect_timeout 30s;\n";
      int timeout = proxyTimeout(s.proxyOpts, r.opts);
      out += "        proxy_read_timeout " + std::to_string(timeout) + "s;\n";
      out += "        proxy_send_timeout " + std::to_string(timeout) + "s;\n";
      const Json &buf = optValue(s.proxyOpts, r.opts, "buffering");
      if (buf.isBool() && !buf.asBool()) out += "        proxy_buffering off;\n";
      out += "    }\n";
    }
    const Json &noRuleOpts = Json::object();
    out += "\n    location / {\n";
    out += "        proxy_pass " + s.proxyTarget + ";\n";
    out += "        proxy_http_version 1.1;\n";
    out += proxyHeaders(s.proxyOpts, noRuleOpts, "        ");
    out += "        proxy_connect_timeout 30s;\n";
    int timeout = proxyTimeout(s.proxyOpts, noRuleOpts);
    out += "        proxy_read_timeout " + std::to_string(timeout) + "s;\n";
    out += "        proxy_send_timeout " + std::to_string(timeout) + "s;\n";
    if (s.proxyOpts.at("buffering").isBool() && !s.proxyOpts.at("buffering").asBool()) {
      out += "        proxy_buffering off;\n";
    }
    out += "    }\n";
  } else {
    out += "\n    location / {\n        try_files $uri $uri/ =404;\n    }\n";
    out += "    location ~ /\\.ht {\n        deny all;\n    }\n";
  }
  if (!util::trim(s.rewriteRules).empty()) {
    out += "\n    # custom rewrite / rules\n" + s.rewriteRules + "\n";
  }
  return out;
}

} // namespace

std::string renderConf(const Site &s, const WebServer &ws) {
  std::vector<std::string> names, extraPorts;
  for (auto &d : s.domains.arr()) {
    std::string host, port;
    splitDomain(d.str(), host, port);
    names.push_back(host);
    if (!port.empty() && port != "80" && port != "443") extraPorts.push_back(port);
  }
  check(!names.empty(), "站点缺少域名");
  std::string out = "# managed by wushang-panel site=" + s.name + ", regenerate will overwrite this file\n";
  std::string body = locationSection(s, ws);
  if (s.waf && ws.isOpenResty) {
    body += "\n    access_by_lua_file " + ws.wafDir + "/waf.lua;\n";
  }
  std::string serverName = util::join(names, " ");
  std::string base = "    server_name " + serverName + ";\n";
  base += "    client_max_body_size 64m;\n";
  base += "    access_log " + std::string(kWebLogs) + "/" + s.name + ".log;\n";
  base += "    error_log " + std::string(kWebLogs) + "/" + s.name + ".error.log;\n";
  base += body;

  bool http2 = s.settings.at("http2").asBool(true);
  if (s.ssl) {
    if (s.forceHttps) {
      out += "server {\n    listen 80;\n";
      for (auto &p : extraPorts) out += "    listen " + p + ";\n";
      out += base;
      out += "\n    return 301 https://$host$request_uri;\n}\n\n";
    } else {
      out += "server {\n    listen 80;\n";
      for (auto &p : extraPorts) out += "    listen " + p + ";\n";
      out += base;
      out += "}\n\n";
    }
    out += "server {\n    listen 443 ssl;\n";
    if (http2) out += "    http2 on;\n";
    for (auto &p : extraPorts) out += "    listen " + p + " ssl;\n";
    out += base;
    out += "    ssl_certificate " + certPath(s.name) + ";\n";
    out += "    ssl_certificate_key " + keyPath(s.name) + ";\n";
    out += "    ssl_protocols TLSv1.2 TLSv1.3;\n";
    out += "    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n";
    out += "    ssl_prefer_server_ciphers on;\n";
    out += "    ssl_session_cache shared:SSL:10m;\n    ssl_session_timeout 10m;\n";
    out += "    add_header Strict-Transport-Security \"max-age=31536000\" always;\n";
    out += "}\n";
  } else {
    out += "server {\n    listen 80;\n";
    for (auto &p : extraPorts) out += "    listen " + p + ";\n";
    out += base;
    out += "}\n";
  }
  return out;
}

void applySite(const Site &s, const WebServer &ws, bool reload) {
  if (!ws.installed) fail("请先在软件管理中编译安装 OpenResty 或 Nginx");
  ensureWebConfigs(ws);
  if (ws.isOpenResty) writeWafLua(ws);
  auto file = siteFile(ws, s.name);
  if (!s.enabled) {
    ::unlink(file.c_str());
    if (reload) reloadWeb(ws);
    return;
  }
  std::string previous;
  bool hadPrevious = util::readFile(file, previous, 4 << 20);
  std::string content = s.customConfig ? s.customConf : renderConf(s, ws);
  check(util::writeFileAtomic(file, content, 0644), "无法写入站点配置");
  if (reload) {
    std::string out;
    if (!testWebOk(ws, out)) {
      if (hadPrevious) util::writeFileAtomic(file, previous, 0644);
      else ::unlink(file.c_str());
      fail("配置测试失败：\n" + out);
    }
    reloadWeb(ws);
  }
}

} // namespace panel::sites