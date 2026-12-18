#pragma once
// OpenResty Lua WAF: generated files plus the /api/waf* routes.
#include "api.hpp"
#include "sites/web.hpp"

namespace panel::sites {

std::string wafLogPath();
void writeWafConfig(const WebServer &ws);
void writeWafLua(const WebServer &ws);
void registerWafRoutes();

} // namespace panel::sites