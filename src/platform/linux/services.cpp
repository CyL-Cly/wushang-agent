#include "service_policy.hpp"
#include <systemd/sd-bus.h>
#include <filesystem>
namespace agent {
namespace {
constexpr auto dest = "org.freedesktop.systemd1", path = "/org/freedesktop/systemd1",
               iface = "org.freedesktop.systemd1.Manager";
struct Bus {
  sd_bus *bus = nullptr;
  sd_bus_message *response = nullptr;
  Bus() {
    if (sd_bus_open_system(&bus) < 0)
      throw std::runtime_error("system bus unavailable");
    sd_bus_set_method_call_timeout(bus, 1500000);
  }
  ~Bus() {
    sd_bus_message_unref(response);
    sd_bus_unref(bus);
  }
  template <class... T> bool invoke(const char *method, const char *signature, T... args) {
    response = sd_bus_message_unref(response);
    return sd_bus_call_method(bus, dest, path, iface, method, nullptr, &response, signature, args...) >= 0;
  }
};
} // namespace
Rows services(bool startup) {
  Bus b;
  Rows out;
  std::map<string, string> files;
  if (!b.invoke("ListUnitFiles", "") || sd_bus_message_enter_container(b.response, 'a', "(ss)") <= 0)
    throw std::runtime_error("unit files");
  const char *file, *mode;
  while (sd_bus_message_read(b.response, "(ss)", &file, &mode) > 0) {
    string name = std::filesystem::path(file).filename().string();
    if (!name.ends_with(".service") || name.ends_with("@.service"))
      continue;
    auto &r = add(out, name, name);
    auto &l = labels(r);
    l["source"] = "systemd";
    l["service"] = name;
    l["mode"] = mode;
    l["status"] = startup ? mode : "stopped";
    files[name] = file;
  }
  if (!startup) {
    if (!b.invoke("ListUnits", "") || sd_bus_message_enter_container(b.response, 'a', "(ssssssouso)") <= 0)
      throw std::runtime_error("unit list");
    const char *name, *description, *load, *state, *sub, *following, *object, *jobType, *jobPath;
    uint32_t job;
    while (sd_bus_message_read(b.response, "(ssssssouso)", &name, &description, &load, &state, &sub,
                               &following, &object, &job, &jobType, &jobPath) > 0) {
      if (!string(name).ends_with(".service"))
        continue;
      auto &r = add(out, name, name);
      auto &l = labels(r);
      l["source"] = "systemd";
      l["service"] = name;
      l["description"] = description;
      l["status"] = string(state) == "active" ? "running" : string(state) == "inactive" ? "stopped" : state;
      if (l["status"] == "running") {
        uint32_t pid = 0;
        if (sd_bus_get_property_trivial(b.bus, dest, object, "org.freedesktop.systemd1.Service", "MainPID",
                                        nullptr, 'u', &pid) >= 0 &&
            pid)
          metrics(r)["pid"] = pid;
      }
    }
  }
  for (auto &[name, fileName] : files) {
    auto &r = out.at(name);
    auto &m = labels(r)["mode"];
    if (m == "enabled" || m == "disabled" || (!startup && (m == "static" || m == "indirect")))
      grant(r, startup, fileName);
  }
  return out;
}
string control(const Row &r, Action a) {
  if (!unchanged(r, a))
    return "changed";
  Bus b;
  auto name = r.labels().at("service").c_str();
  bool ok = false;
  switch (a) {
  case ENABLE:
    ok = b.invoke("EnableUnitFiles", "asbb", 1, name, 0, 0);
    if (ok) b.invoke("Reload", "");
    break;
  case DISABLE:
    ok = b.invoke("DisableUnitFiles", "asb", 1, name, 0);
    if (ok) b.invoke("Reload", "");
    break;
  case START:
  case STOP:
  case RESTART:
    ok = b.invoke(a == START ? "StartUnit" : a == STOP ? "StopUnit" : "RestartUnit", "ss", name, "fail");
    break;
  default:
    return "unsupported";
  }
  if (!ok)
    return "unknown";
  return readBack(r, a);
}
} // namespace agent
