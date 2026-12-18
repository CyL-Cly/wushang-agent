#pragma once
// Site configuration rendering and the write -> test -> rollback -> reload
// skeleton shared by every operation that changes a site's nginx config.
#include "sites/model.hpp"
#include "sites/web.hpp"

namespace panel::sites {

std::string renderConf(const Site &s, const WebServer &ws);
// Writes the site file (or removes it when the site is disabled). With
// `reload` the configuration is tested first and restored on failure before
// the web server is reloaded.
void applySite(const Site &s, const WebServer &ws, bool reload = true);

} // namespace panel::sites