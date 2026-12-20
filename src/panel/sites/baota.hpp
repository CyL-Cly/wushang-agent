#pragma once
#include "sites/model.hpp"
#include <set>

namespace panel::sites {

// Discovery only. Never pass external sites to configuration or persistence code.
inline constexpr auto kBaotaPanel = "/www/server/panel";
std::vector<Site> baotaSites(const std::set<std::string> &managedNames,
                            const std::string &panelDir = kBaotaPanel);
Json baotaSiteJson(Site site, const std::string &panelDir = kBaotaPanel);

} // namespace panel::sites
