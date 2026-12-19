#include "sites/waf.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <vector>

namespace panel::sites {

namespace {

// One whitelist / blacklist entry. Addresses are kept as arrays of 16-bit
// groups (2 for IPv4, 8 for IPv6) so the generated Lua can compare prefixes
// for both families with a single matcher.
struct IpRule {
  bool v6 = false;
  bool cidr = false;
  int bits = 0;
  std::vector<uint16_t> groups;
  std::string text; // canonical form stored in the database
};

// Parses "ip" or "ip/prefix". Anything that is not a literal address is
// rejected: "1.2.3", "dead.beef" and friends must never reach the config file.
// Host bits of a prefix are cleared so "10.1.2.3/8" is stored as 10.0.0.0/8.
bool parseIpRule(const std::string &raw, IpRule &out) {
  std::string s = util::trim(raw);
  if (s.empty() || s.size() > 64) return false;
  for (unsigned char c : s)
    if (!(isxdigit(c) || c == ':' || c == '.' || c == '/')) return false;
  std::string base = s;
  int bits = -1;
  auto slash = s.find('/');
  if (slash != std::string::npos) {
    base = s.substr(0, slash);
    std::string p = s.substr(slash + 1);
    if (p.empty() || p.size() > 3 || p.find_first_not_of("0123456789") != std::string::npos) return false;
    bits = std::stoi(p);
  }
  if (base.empty()) return false;
  char buf[INET6_ADDRSTRLEN] = {0};
  if (base.find(':') == std::string::npos) {
    in_addr a4{};
    if (inet_pton(AF_INET, base.c_str(), &a4) != 1) return false;
    if (bits < 0) bits = 32;
    if (bits > 32) return false;
    uint32_t v = ntohl(a4.s_addr);
    if (bits < 32) {
      uint32_t mask = bits == 0 ? 0u : ~((1u << (32 - bits)) - 1);
      v &= mask;
      a4.s_addr = htonl(v);
    }
    out.v6 = false;
    out.bits = bits;
    out.cidr = bits != 32;
    out.groups = {uint16_t(v >> 16), uint16_t(v & 0xffff)};
    if (!inet_ntop(AF_INET, &a4, buf, sizeof buf)) return false;
    out.text = buf;
  } else {
    in6_addr a6{};
    if (inet_pton(AF_INET6, base.c_str(), &a6) != 1) return false;
    if (bits < 0) bits = 128;
    if (bits > 128) return false;
    int full = bits / 8, rem = bits % 8;
    for (int i = full; i < 16; ++i) {
      if (i == full && rem) a6.s6_addr[i] &= uint8_t(0xff << (8 - rem));
      else a6.s6_addr[i] = 0;
    }
    out.v6 = true;
    out.bits = bits;
    out.cidr = bits != 128;
    out.groups.resize(8);
    for (int i = 0; i < 8; ++i) out.groups[i] = uint16_t((a6.s6_addr[2 * i] << 8) | a6.s6_addr[2 * i + 1]);
    if (!inet_ntop(AF_INET6, &a6, buf, sizeof buf)) return false;
    out.text = buf;
  }
  if (out.cidr) out.text += "/" + std::to_string(out.bits);
  return true;
}

// SafeLine skynet 通用规则数据，内嵌自 waf_rules_data.inc（来源见该文件顶部说明）。
const char *kWafRulesData =
#include "waf_rules_data.inc"
    ;

const char *kWafLua = R"LUA(
-- Wushang Panel WAF (OpenResty access_by_lua_file)
local cfg = dofile(WAF_CONFIG_PATH)
if cfg.enabled == false then return end
local ip = ngx.var.remote_addr or ""
-- Addresses are compared as arrays of 16-bit groups (2 for IPv4, 8 for IPv6),
-- so one prefix matcher covers both families. The panel writes the CIDR bases
-- already expanded into groups, which keeps this file free of parsing rules.
local function ipv4_int(s)
    local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
    return ((a * 256 + b) * 256 + c) * 256 + d
end
local function group_values(g)
    if g:find(".", 1, true) then
        local v = ipv4_int(g)
        if not v then return nil end
        return { math.floor(v / 65536), v % 65536 }
    end
    if #g > 4 or not g:match("^%x+$") then return nil end
    return { tonumber(g, 16) }
end
local function ipv6_groups(s)
    local head, tail = s:match("^(.-)::(.*)$")
    local hg, tg = {}, {}
    local function collect(t, out)
        for g in t:gmatch("[^:]+") do
            local vals = group_values(g)
            if not vals then return false end
            for _, v in ipairs(vals) do out[#out + 1] = v end
        end
        return true
    end
    if head then
        if not collect(head, hg) or not collect(tail, tg) then return nil end
        if #hg + #tg > 8 then return nil end
        local out = {}
        for i = 1, #hg do out[i] = hg[i] end
        for i = #hg + 1, 8 - #tg do out[i] = 0 end
        for i = 1, #tg do out[8 - #tg + i] = tg[i] end
        return out
    end
    if not collect(s, hg) or #hg ~= 8 then return nil end
    return hg
end
local function parse_addr(s)
    if type(s) ~= "string" or s == "" then return nil end
    s = s:gsub("%%.*$", "")
    local v4 = ipv4_int(s)
    if v4 then return { math.floor(v4 / 65536), v4 % 65536 } end
    local g = ipv6_groups(s)
    if not g then return nil end
    -- An IPv4-mapped IPv6 peer matches the plain IPv4 rules.
    if g[1] == 0 and g[2] == 0 and g[3] == 0 and g[4] == 0 and g[5] == 0 and g[6] == 65535 then
        return { g[7], g[8] }
    end
    return g
end
local function addr_match(a, b, bits)
    local i = 1
    while bits >= 16 do
        if a[i] ~= b[i] then return false end
        i = i + 1
        bits = bits - 16
    end
    if bits > 0 then
        if i > #a then return false end
        local d = 2 ^ (16 - bits)
        if math.floor(a[i] / d) ~= math.floor(b[i] / d) then return false end
    end
    return true
end
local ip_groups = nil
local function ip_in(exact, cidrs)
    if exact and exact[ip] then return true end
    if not cidrs or #cidrs == 0 then return false end
    if ip_groups == nil then ip_groups = parse_addr(ip) or false end
    if not ip_groups then return false end
    for _, c in ipairs(cidrs) do
        if c.g and #c.g == #ip_groups and addr_match(ip_groups, c.g, c.bits) then return true end
    end
    return false
end
if ip_in(cfg.ip_whitelist, cfg.ip_whitelist_cidr) then return end
local function block(rule)
    local ua = ngx.var.http_user_agent or "-"
    local f = io.open(cfg.log_file, "a")
    if f then
        f:write(string.format("%s\t%s\t%s\t%s\t%s\t%s\n", os.date("%Y-%m-%d %H:%M:%S"), ip,
            ngx.var.host or "-", ngx.var.request_uri or "-", (tostring(rule):gsub("[\r\n\t]", " ")),
            string.gsub(ua, "[\r\n\t]", " ")))
        f:close()
    end
    ngx.status = cfg.block_status
    ngx.header["Content-Type"] = "text/html; charset=utf-8"
    ngx.say("<html><head><title>" .. tostring(cfg.block_status) .. " Forbidden</title></head><body><h1>" ..
        tostring(cfg.block_status) .. " Forbidden</h1><p>Request blocked by Wushang WAF: " .. rule .. "</p></body></html>")
    return ngx.exit(cfg.block_status)
end
if ip_in(cfg.ip_blacklist, cfg.ip_blacklist_cidr) then return block("ip_blacklist") end
if cfg.rules.cc then
    local dict = ngx.shared.wushang_waf
    if dict then
        local key = "cc:" .. ip .. ":" .. os.date("%Y%m%d%H%M")
        local n = dict:incr(key, 1, 0, 120)
        if n and n > cfg.cc_rate then return block("cc_rate") end
    end
end
local uri = ngx.var.request_uri or ""
local okd, decoded = pcall(ngx.unescape_uri, uri)
if not okd or not decoded then decoded = uri end
decoded = decoded:gsub("+", " ")
local body = ""
if ngx.req.get_method() == "POST" then
    ngx.req.read_body()
    body = ngx.req.get_body_data()
    if not body then
        local fname = ngx.req.get_body_file()
        if fname then
            local f = io.open(fname, "rb")
            if f then body = f:read("*a") or ""; f:close() end
        end
    end
    if not body then body = "" end
end
if #body > 65536 then body = string.sub(body, 1, 65536) end
local target = uri .. " " .. decoded .. " " .. body
local function match(pattern)
    if not pattern or pattern == "" then return false end
    local ok, from = pcall(ngx.re.find, target, pattern, "ijo")
    return ok and from ~= nil
end
if cfg.rules.sql and match([[(\bunion\b.{0,20}\bselect\b|\bselect\b.{0,40}\bfrom\b|\binsert\s+into\b|\bdelete\s+from\b|\bdrop\s+table\b|\bupdate\b.{0,30}\bset\b|\bsleep\s*\(|\bbenchmark\s*\(|information_schema|\bload_file\s*\(|into\s+outfile|\bwaitfor\s+delay\b|order\s+by\s+\d+)]]) then return block("sql_injection") end
if cfg.rules.xss and match([[(\<script|javascript\s*:|onerror\s*=|onload\s*=|eval\s*\(|document\.cookie|alert\s*\(|\<iframe|srcdoc=)]]) then return block("xss") end
if cfg.rules.path and match([[(\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self/environ|\.\.%2f|\.\.%5c)]]) then return block("path_traversal") end
if cfg.rules.cmd and match([[(;\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh)\b|\$\(|\|\s*(cat|ls|id|whoami|bash|sh|nc)\b)]]) then return block("command_injection") end
if cfg.rules.scanner then
    local ua = ngx.var.http_user_agent or ""
    if ua ~= "" then
        local ok, from = pcall(ngx.re.find, ua, [[(sqlmap|nikto|nmap|masscan|acunetix|nessus|openvas|dirbuster|gobuster|wpscan|zmeu|w3af)]], "ijo")
        if ok and from ~= nil then return block("scanner_ua") end
    end
end
-- ===== 扩展规则组（移植自 myweb 的 SafeLine 风格 WAF，默认关闭） =====
-- 规则数据见 waf_rules_data.lua；命中即 block()（403 + waf.log），不做临时/永久封禁。
local function re_find(s, pat, flags)
    if type(s) ~= "string" then return false end
    local ok, from = pcall(ngx.re.find, s, pat, flags or "jo")
    return ok and from ~= nil
end
local function kv_match(args, key_re, val_re)
    if type(args) ~= "table" then return false end
    for k, v in pairs(args) do
        if re_find(k, key_re) then
            if type(v) == "table" then
                for _, val in ipairs(v) do
                    if re_find(val, val_re) then return true end
                end
            elseif re_find(v, val_re) then
                return true
            end
        end
    end
    return false
end
local SKYNET_GROUP = {
    [65830] = "skynet_xxe", [65844] = "skynet_xxe",
    [65595] = "skynet_webshell", [65596] = "skynet_webshell", [65597] = "skynet_webshell",
    [65628] = "skynet_webshell", [65818] = "skynet_webshell",
    [65647] = "skynet_file", [65648] = "skynet_file", [65669] = "skynet_file", [65702] = "skynet_file",
    [65704] = "skynet_file", [65705] = "skynet_file", [65718] = "skynet_file", [65719] = "skynet_file",
    [65820] = "skynet_file", [65821] = "skynet_file", [65822] = "skynet_file",
    [65736] = "skynet_inject", [65756] = "skynet_inject", [65794] = "skynet_inject",
    [65875] = "skynet_inject", [65876] = "skynet_inject",
    [65561] = "skynet_proto", [65562] = "skynet_proto", [65585] = "skynet_proto",
    [65757] = "skynet_proto", [65758] = "skynet_proto", [65763] = "skynet_proto", [65789] = "skynet_proto",
}
local function ext_rules_data()
    local cached = package.loaded["wushang_waf_rules_data"]
    if cached ~= nil then return cached end
    local ok, d = pcall(dofile, WAF_RULES_DATA_PATH)
    if not ok or type(d) ~= "table" then d = {} end
    if type(d.rules) ~= "table" then d.rules = {} end
    if type(d.ua_rules) ~= "table" then d.ua_rules = {} end
    package.loaded["wushang_waf_rules_data"] = d
    return d
end
do
    local rules = cfg.rules or {}
    local ext_on = rules.skynet_xxe or rules.skynet_webshell or rules.skynet_file or rules.skynet_inject
        or rules.skynet_proto or rules.ua_scan or rules.sensitive_path or rules.danger_ext
        or rules.probe_path or rules.empty_ua or rules.traversal_enc
    local uri_path = ngx.var.uri or ""
    -- ACME http-01 校验路径必须放行，否则面板签发证书会被自己的 WAF 拦掉
    local acme = re_find(uri_path, [[^/\.well-known/acme-challenge/]], "jo")
    if ext_on and not acme then
        local disabled = cfg.disabled or {}
        local okd, dec = pcall(ngx.unescape_uri, uri_path)
        local ctx = {
            method = ngx.var.request_method or "",
            decoded_path = (okd and type(dec) == "string") and dec or uri_path,
            user_agent = ngx.var.http_user_agent,
            cookie_raw = ngx.var.http_cookie,
            content_type = ngx.var.content_type or "",
            referer = ngx.var.http_referer,
            host = ngx.var.host,
            x_forwarded_for = ngx.var.http_x_forwarded_for,
        }
        local lazy = {}
        local function once(key, fn)
            if lazy[key] == nil then lazy[key] = fn() end
            return lazy[key]
        end
        local get = {
            uri_args = function()
                return once("uri_args", function()
                    local ok, a = pcall(ngx.req.get_uri_args)
                    return (ok and type(a) == "table") and a or {}
                end)
            end,
            headers = function()
                return once("headers", function()
                    local ok, h = pcall(ngx.req.get_headers)
                    return (ok and type(h) == "table") and h or {}
                end)
            end,
            cookie_kv = function()
                return once("cookie_kv", function()
                    local ck = {}
                    if type(ctx.cookie_raw) == "string" and ctx.cookie_raw ~= "" then
                        for k, v in ctx.cookie_raw:gmatch("([^=;]+)=([^;]*)") do
                            ck[k:gsub("^%s+", "")] = v:gsub("^%s+", "")
                        end
                    end
                    return ck
                end)
            end,
            form_args = function()
                return once("form_args", function()
                    local ct = ctx.content_type or ""
                    if not ct:find("application/x-www-form-urlencoded", 1, true) then return {} end
                    local ok, f = pcall(ngx.req.get_post_args)
                    return (ok and type(f) == "table") and f or {}
                end)
            end,
            body = function()
                return once("body", function()
                    local m = ctx.method
                    if m ~= "POST" and m ~= "PUT" and m ~= "PATCH" then return false end
                    local cl = tonumber(ngx.var.http_content_length or 0) or 0
                    if cl > 16384 then return false end
                    local ok = pcall(ngx.req.read_body)
                    if not ok then return false end
                    return ngx.req.get_body_data() or false
                end)
            end,
        }
        local function match_cond(cond)
            local f = cond.field
            if f == "query" then return kv_match(get.uri_args(), cond.key, cond.value) end
            if f == "form" then return kv_match(get.form_args(), cond.key, cond.value) end
            if f == "custom_header" then return kv_match(get.headers(), cond.key, cond.value) end
            if f == "cookie" then return kv_match(get.cookie_kv(), cond.key, cond.value) end
            if f == "request_body" then
                local b = get.body()
                return b ~= false and re_find(b, cond.re)
            end
            local v = ctx[f]
            if v == nil then return false end
            return re_find(v, cond.re)
        end
        local raw_uri = ngx.var.request_uri or ""
        if rules.traversal_enc then
            if re_find(raw_uri, [[(%2e%2e|%252e|%c0%ae|\.\./|\.\.\\)]], "ijo")
                or re_find(raw_uri, [==[[.][.]%2f|[.][.]%5c]==], "ijo") then
                return block("traversal_enc")
            end
        end
        if rules.sensitive_path then
            if re_find(uri_path, [[(^|/)\.(git|svn|hg|bzr)(/|$)]], "ijo")
                or re_find(uri_path, [[(^|/)\.(env|DS_Store|idea|vscode)(/|$)]], "ijo")
                or re_find(uri_path, [[\.env(\.|$)]], "ijo") then
                return block("sensitive_path")
            end
        end
        if rules.danger_ext then
            if re_find(uri_path, [[\.(do|action|aspx?|ashx|asmx|axd|cshtml|php\d?|phtml|jspx?|cgi|pl|py|rb|cfm|sql)(/|$)]], "ijo") then
                return block("danger_ext")
            end
        end
        if rules.probe_path then
            if re_find(uri_path, [[(^|/)(phpmyadmin|adminer|wp-admin|wp-login\.php|xmlrpc\.php|web\.config)(/|$)]], "ijo") then
                return block("probe_path")
            end
        end
        if rules.empty_ua then
            local ua = ctx.user_agent
            if ua == nil or re_find(ua, [[^\s*$]], "ijo") then
                return block("empty_ua")
            end
        end
        local need_data = rules.ua_scan or rules.skynet_xxe or rules.skynet_webshell or rules.skynet_file
            or rules.skynet_inject or rules.skynet_proto
        local data = need_data and ext_rules_data() or nil
        if data and rules.ua_scan then
            local ua = ctx.user_agent
            if type(ua) == "string" and ua ~= "" then
                for _, r in ipairs(data.ua_rules) do
                    if not disabled[r.id] then
                        local c = r.conds and r.conds[1]
                        if c and re_find(ua, c.re) then
                            return block("ua_scan:" .. tostring(r.id) .. " " .. tostring(r.name or ""))
                        end
                    end
                end
            end
        end
        if data then
            for _, r in ipairs(data.rules) do
                local g = SKYNET_GROUP[r.id]
                if g and rules[g] and not disabled[r.id] then
                    local all = true
                    for _, c in ipairs(r.conds or {}) do
                        local ok, res = pcall(match_cond, c)
                        if not ok or not res then
                            all = false
                            break
                        end
                    end
                    if all then
                        return block("skynet:" .. tostring(r.id) .. " " .. tostring(r.name or ""))
                    end
                end
            end
        end
    end
end
for i = 1, #cfg.custom do
    local pat = cfg.custom[i]
    if pat ~= "" then
        local ok, res = pcall(ngx.re.find, target, pat, "ijo")
        if ok and res ~= nil then return block("custom_" .. tostring(i)) end
    end
end
)LUA";

// Rule groups exposed by the WAF page. The first six keep their historical
// default (on) so existing installations behave exactly as before; the groups
// ported from the SafeLine-style rule set stay off until explicitly enabled.
struct WafRuleDef {
  const char *id;
  const char *name;
  bool defaultOn;
};

const std::vector<WafRuleDef> kRuleDefs = {
    {"sql", "SQL 注入防护", true},
    {"xss", "XSS 跨站脚本防护", true},
    {"path", "目录穿越防护", true},
    {"cmd", "命令注入防护", true},
    {"scanner", "恶意扫描器 UA 拦截", true},
    {"cc", "CC 频率限制", true},
    {"skynet_xxe", "XXE / XML 实体注入（SafeLine 规则）", false},
    {"skynet_webshell", "后门 / Webshell / 解析漏洞（SafeLine 规则）", false},
    {"skynet_file", "敏感文件与路径探测（SafeLine 规则）", false},
    {"skynet_inject", "LDAP / 命令执行 / NoSQL / SSI 注入（SafeLine 规则）", false},
    {"skynet_proto", "CRLF / 异常上传 / Range / ffmpeg SSRF（SafeLine 规则）", false},
    {"ua_scan", "扫描器 / 工具 / CVE 探测 UA", false},
    {"sensitive_path", "敏感目录与文件（.git / .svn / .env 等）", false},
    {"danger_ext", "危险脚本与数据后缀（.php / .asp / .jsp / .sql 等）", false},
    {"probe_path", "常见扫描器探测路径（phpmyadmin / wp-admin 等）", false},
    {"traversal_enc", "路径穿越编码变体（%2e%2e / %252e / ..%2f 等）", false},
    {"empty_ua", "空 User-Agent 拦截", false},
};

bool ruleDefaultOn(const std::string &id) {
  for (auto &d : kRuleDefs)
    if (id == d.id) return d.defaultOn;
  return false;
}

bool wafRuleOn(const Json &rules, const std::string &id) {
  bool def = ruleDefaultOn(id);
  if (rules.isObject() && rules.contains(id)) return rules.at(id).asBool(def);
  if (rules.isArray()) {
    if (rules.size() == 0) return def;
    for (auto &x : rules.arr())
      if (x.str() == id) return true;
    return false;
  }
  return def;
}

// Rule ids are numeric in the embedded data file; anything else is ignored so a
// hand-edited setting can never inject Lua into the generated config.
std::string disabledRulesLua() {
  std::string out;
  Json dis = Json::parseOr(getSetting("waf_rule_disabled", "[]"), Json::array());
  for (auto &d : dis.arr()) {
    std::string id = d.isNumber() ? std::to_string(d.asInt()) : util::trim(d.str());
    if (id.empty() || id.find_first_not_of("0123456789") != std::string::npos) continue;
    out += "[" + id + "] = true, ";
  }
  return out;
}

void buildWafConfigFile(const WebServer &ws) {
  if (!ws.isOpenResty) return;
  util::mkdirp(ws.wafDir);
  Json rules = Json::parseOr(getSetting("waf_rules", "[]"), Json::array());
  auto ruleOn = [&](const std::string &id) { return wafRuleOn(rules, id); };
  std::string s;
  s += "-- generated by wushang-panel, do not edit\nreturn {\n";
  s += std::string("  enabled = ") + (getSetting("waf_enabled", "0") == "1" ? "true" : "false") + ",\n";
  s += "  rules = {\n";
  for (auto &d : kRuleDefs) {
    if (std::string(d.id) == "cc") continue; // cc is driven by waf_cc_enabled
    s += std::string("    ") + d.id + " = " + (ruleOn(d.id) ? "true" : "false") + ",\n";
  }
  s += std::string("    cc = ") + (getSetting("waf_cc_enabled", "1") == "1" ? "true" : "false") + ",\n";
  s += "  },\n";
  int rate = 120;
  try {
    rate = std::stoi(getSetting("waf_cc_rate", "120"));
  } catch (...) {
  }
  s += "  cc_rate = " + std::to_string(rate) + ",\n  block_status = 403,\n";
  s += "  log_file = " + util::jsonQuote(wafLogPath()) + ",\n";
  std::string blacklist, whitelist, blacklistCidr, whitelistCidr;
  for (auto &r : db().query("SELECT ip,mode FROM waf_ips")) {
    IpRule rule;
    // Rows written by an older build (or by hand) may be malformed: skip them
    // instead of letting arbitrary text into the generated Lua.
    if (!parseIpRule(r.get("ip"), rule)) continue;
    bool block = r.get("mode") == "block";
    if (rule.cidr) {
      std::string entry = "{ bits = " + std::to_string(rule.bits) + ", g = {";
      for (size_t i = 0; i < rule.groups.size(); ++i) entry += (i ? ", " : "") + std::to_string(rule.groups[i]);
      entry += "} }, ";
      (block ? blacklistCidr : whitelistCidr) += entry;
    } else {
      // rule.text only ever holds digits, hex letters, dots and colons.
      (block ? blacklist : whitelist) += "[\"" + rule.text + "\"] = true, ";
    }
  }
  s += "  ip_blacklist = { " + blacklist + "},\n  ip_blacklist_cidr = { " + blacklistCidr + "},\n";
  s += "  ip_whitelist = { " + whitelist + "},\n  ip_whitelist_cidr = { " + whitelistCidr + "},\n";
  s += "  disabled = { " + disabledRulesLua() + "},\n";
  s += "  custom = {\n";
  Json custom = Json::parseOr(getSetting("waf_custom", "[]"), Json::array());
  for (auto &c : custom.arr()) {
    std::string pat = c.str();
    if (pat.empty()) continue;
    // Lua long-bracket string: use [==[ ]==] to avoid collisions; a pattern
    // that contains the closing sequence would terminate the literal early
    // and turn the rest of the regex into executable Lua code.
    if (pat.find("]==]") != std::string::npos) continue;
    s += "    [==[" + pat + "]==],\n";
  }
  s += "  },\n}\n";
  util::writeFileAtomic(ws.wafDir + "/waf_config.lua", s, 0644);
}

Json parseWafLogs(size_t maxLines) {
  Json arr = Json::array();
  auto lines = util::tailLines(wafLogPath(), 512 * 1024, maxLines);
  for (size_t i = lines.size(); i > 0; --i) {
    auto &line = lines[i - 1];
    auto parts = util::split(line, '\t', true);
    if (parts.size() < 5) continue;
    Json o = Json::object();
    o["time"] = parts[0];
    o["ip"] = parts[1];
    o["host"] = parts[2];
    o["uri"] = parts[3];
    o["rule"] = parts[4];
    o["ua"] = parts.size() > 5 ? parts[5] : "";
    arr.push(o);
  }
  return arr;
}

Response wafGet(Request &req) {
  (void)req;
  auto ws = detectWebServer();
  Json rules = Json::parseOr(getSetting("waf_rules", "[]"), Json::object());
  auto ruleOn = [&](const std::string &id) { return wafRuleOn(rules, id); };
  Json data = Json::object();
  data["openresty"] = ws.isOpenResty && ws.installed;
  data["enabled"] = getSetting("waf_enabled", "0") == "1";
  data["cc_enabled"] = getSetting("waf_cc_enabled", "1") == "1";
  data["cc_rate"] = getSetting("waf_cc_rate", "120");
  Json rl = Json::array();
  for (auto &d : kRuleDefs) {
    Json r = Json::object();
    r["id"] = d.id;
    r["name"] = d.name;
    r["enabled"] = ruleOn(d.id);
    rl.push(r);
  }
  data["rules"] = rl;
  data["custom"] = Json::parseOr(getSetting("waf_custom", "[]"), Json::array());
  data["disabled_rules"] = Json::parseOr(getSetting("waf_rule_disabled", "[]"), Json::array());
  Json ips = Json::array();
  for (auto &row : db().query("SELECT id,ip,mode,remark,created FROM waf_ips ORDER BY id DESC")) {
    Json o = Json::object();
    o["id"] = row.getInt("id");
    o["ip"] = row.get("ip");
    o["mode"] = row.get("mode");
    o["remark"] = row.get("remark");
    o["created"] = row.getInt("created");
    ips.push(o);
  }
  data["ips"] = ips;
  data["attacks"] = parseWafLogs(50);
  return Response::ok(data);
}

Response wafSet(Request &req) {
  auto body = req.json();
  auto ws = detectWebServer();
  check(ws.isOpenResty && ws.installed, "WAF 依赖 OpenResty，请先编译安装 OpenResty");
  if (body.contains("enabled")) setSetting("waf_enabled", body.at("enabled").asBool() ? "1" : "0");
  if (body.contains("cc_enabled")) setSetting("waf_cc_enabled", body.at("cc_enabled").asBool() ? "1" : "0");
  if (body.contains("cc_rate")) {
    int r = int(body.at("cc_rate").asInt(120));
    check(r >= 1 && r <= 100000, "CC 阈值范围 1-100000");
    setSetting("waf_cc_rate", std::to_string(r));
  }
  if (body.contains("rules") && body.at("rules").isObject()) {
    Json rules = Json::object();
    for (auto &[k, v] : body.at("rules").obj()) rules[k] = v.asBool();
    setSetting("waf_rules", rules.dump());
  }
  if (body.contains("custom")) {
    Json arr = Json::array();
    if (body.at("custom").isArray()) {
      for (auto &c : body.at("custom").arr()) {
        std::string pat = util::trim(c.isString() ? c.asString() : c.dump());
        if (!pat.empty()) arr.push(pat);
      }
    }
    setSetting("waf_custom", arr.dump());
  }
  if (body.contains("disabled_rules") && body.at("disabled_rules").isArray()) {
    Json arr = Json::array();
    for (auto &d : body.at("disabled_rules").arr()) {
      std::string id = d.isNumber() ? std::to_string(d.asInt()) : util::trim(d.str());
      if (id.empty() || id.find_first_not_of("0123456789") != std::string::npos) continue;
      arr.push(id);
    }
    setSetting("waf_rule_disabled", arr.dump());
  }
  ensureWebConfigs(ws);
  writeWafLua(ws);
  if (webPid(ws)) reloadWeb(ws, false);
  Json data = Json::object();
  data["saved"] = true;
  return Response::ok(data);
}

Response wafIpAdd(Request &req) {
  auto body = req.json();
  std::string ip = util::trim(body.at("ip").str());
  std::string mode = body.at("mode").str("block");
  std::string remark = body.at("remark").str();
  check(!ip.empty() && ip.size() <= 64, "请输入 IP 地址");
  IpRule rule;
  check(parseIpRule(ip, rule), "IP 格式无效，请填写 IP 地址或 CIDR（如 10.0.0.0/8）");
  check(mode == "block" || mode == "allow", "模式无效");
  db().insert("INSERT INTO waf_ips(ip,mode,remark,created) VALUES(?,?,?,?)",
              {rule.text, mode, remark, std::to_string(util::nowSec())});
  auto ws = detectWebServer();
  if (ws.isOpenResty && ws.installed) {
    writeWafLua(ws);
    if (webPid(ws)) reloadWeb(ws, false);
  }
  return Response::ok();
}

Response wafIpDelete(Request &req) {
  db().insert("DELETE FROM waf_ips WHERE id=?", {req.param("id")});
  auto ws = detectWebServer();
  if (ws.isOpenResty && ws.installed) {
    writeWafLua(ws);
    if (webPid(ws)) reloadWeb(ws, false);
  }
  return Response::ok();
}

Response wafLogs(Request &req) {
  size_t lines = 200;
  try {
    lines = std::clamp<size_t>(std::stoull(req.queryParam("lines", "200")), 1, 2000);
  } catch (...) {
  }
  return Response::ok(parseWafLogs(lines));
}

Response wafLogsClear(Request &req) {
  (void)req;
  std::ofstream out(wafLogPath(), std::ios::trunc);
  return Response::ok();
}

} // namespace

// The Lua WAF appends to this file from the OpenResty worker process, which runs
// as an unprivileged user. The panel data directory is 0700 root-only, so the log
// lives in the web log directory the workers can traverse.
std::string wafLogPath() { return std::string(kWebLogs) + "/waf.log"; }

void writeWafConfig(const WebServer &ws) { buildWafConfigFile(ws); }

void writeWafLua(const WebServer &ws) {
  if (!ws.isOpenResty) return;
  util::mkdirp(ws.wafDir);
  util::mkdirp(kWebLogs);
  auto script = std::string(kWafLua);
  script = util::replaceAll(script, "WAF_CONFIG_PATH", util::jsonQuote(ws.wafDir + "/waf_config.lua"));
  script = util::replaceAll(script, "WAF_RULES_DATA_PATH", util::jsonQuote(ws.wafDir + "/waf_rules_data.lua"));
  util::writeFileAtomic(ws.wafDir + "/waf.lua", script, 0644);
  util::writeFileAtomic(ws.wafDir + "/waf_rules_data.lua", kWafRulesData, 0644);
  buildWafConfigFile(ws);
  std::string lp = wafLogPath();
  if (!util::exists(lp)) {
    std::ofstream f(lp, std::ios::app);
    f.close();
  }
  ::chmod(lp.c_str(), 0666);
}

void registerWafRoutes() {
  auto &r = router();
  r.add("GET", "/api/waf", wafGet);
  r.add("POST", "/api/waf/settings", wafSet);
  r.add("POST", "/api/waf/ips", wafIpAdd);
  r.add("DELETE", "/api/waf/ips/:id", wafIpDelete);
  r.add("GET", "/api/waf/logs", wafLogs);
  r.add("POST", "/api/waf/logs/clear", wafLogsClear);
}

} // namespace panel::sites