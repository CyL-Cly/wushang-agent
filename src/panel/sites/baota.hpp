#pragma once
#include "sites/model.hpp"
#include <set>

namespace panel::sites {

// Discovery is read-only. Only an explicit takeover creates a managed site.
inline constexpr auto kBaotaPanel = "/www/server/panel";
std::vector<Site> baotaSites(const std::set<std::string> &managedNames,
                            const std::string &panelDir = kBaotaPanel);
Json baotaSiteJson(Site site, const std::string &panelDir = kBaotaPanel);
Json takeOverBaota(int64_t id, const std::string &name, const WebServer &ws, const std::string &user,
                   const std::string &panelDir = kBaotaPanel);

} // namespace panel::sites
