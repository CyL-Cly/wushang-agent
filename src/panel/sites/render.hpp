#pragma once
// Site configuration rendering and the write -> test -> rollback -> reload
// skeleton shared by every operation that changes a site's nginx config.
#include "sites/model.hpp"
#include "sites/web.hpp"

namespace panel::sites {

// Renders the site configuration. The overload taking explicit capabilities is
// the unit-testable entry point; the two argument form probes the installed
// web server (`nginx -V`) and never writes a directive it does not support.
std::string renderConf(const Site &s, const WebServer &ws);
std::string renderConf(const Site &s, const WebServer &ws, const WebCaps &caps);
// htpasswd file body for the site's Basic Auth users (hashes only).
std::string htpasswdContent(const Site &s);
bool basicAuthEnabled(const Site &s);
// Writes the site file (or removes it when the site is disabled). With
// `reload` the configuration is tested first and restored on failure before
// the web server is reloaded.
void applySite(const Site &s, const WebServer &ws, bool reload = true);
// Syncs active `server_name` directives and custom listen ports in a custom
// nginx configuration when site domains change.
std::string syncCustomConfDomains(const std::string &conf, const Json &oldDomains, const Json &newDomains);

} // namespace panel::sites
