#include "service_policy.hpp"
extern "C" {
#include <libubus.h>
#include <libubox/blobmsg_json.h>
#include <json-c/json.h>
}
namespace agent {
namespace {
// libubus uses process-wide message buffers.
std::mutex busMutex;
struct Request {
  ubus_context *ctx = ubus_connect(nullptr);
  blob_buf msg{};
  json_object *reply = nullptr;
  Request() { blob_buf_init(&msg, 0); }
  ~Request() {
    if (ctx)
      ubus_free(ctx);
    blob_buf_free(&msg);
    if (reply)
      json_object_put(reply);
  }
  static void receive(ubus_request *req, int, blob_attr *attr) {
    auto *self = static_cast<Request *>(req->priv);
    if (!attr || self->reply)
      return;
    char *data = blobmsg_format_json(attr, true);
    if (data) {
      self->reply = json_tokener_parse(data);
      free(data);
    }
  }
  bool call(const char *name, const char *method) {
    uint32_t object;
    return ctx && ubus_lookup_id(ctx, name, &object) == 0 &&
           ubus_invoke(ctx, object, method, msg.head, receive, this, 2500) == 0;
  }
};
} // namespace
Rows services(bool startup) {
  std::lock_guard lock(busMutex);
  Rows rows;
  Request rc, procd;
  blobmsg_add_u8(&rc.msg, "skip_running_check", 1);
  bool listed = rc.call("rc", "list") && rc.reply;
  bool live = !startup && procd.call("service", "list") && procd.reply;
  if ((!listed && startup) || (!startup && !live))
    throw std::runtime_error("ubus unavailable");
  if (listed) {
    json_object_object_foreach(rc.reply, name, info) {
      auto &r = add(rows, name, name);
      auto &l = labels(r);
      l["source"] = "procd";
      l["service"] = name;
      auto *enabled = json_object_object_get(info, "enabled");
      l["mode"] = !enabled ? "unknown" : json_object_get_boolean(enabled) ? "enabled" : "disabled";
      l["status"] = startup ? l["mode"] : "stopped";
    }
  }
  if (live) {
    json_object_object_foreach(procd.reply, name, info) {
      auto &r = add(rows, name, name);
      auto &l = labels(r);
      l["source"] = "procd";
      l["service"] = name;
      l["status"] = "stopped";
      auto *instances = json_object_object_get(info, "instances");
      if (!instances)
        continue;
      json_object_object_foreach(instances, instance, data) {
        (void)instance;
        if (!json_object_get_boolean(json_object_object_get(data, "running")))
          continue;
        l["status"] = "running";
        auto pid = json_object_get_int(json_object_object_get(data, "pid"));
        if (pid > 0)
          metrics(r)["pid"] = pid;
      }
    }
  }
  if (listed)
    for (auto &[key, r] : rows)
      if (json_object_object_get(rc.reply, key.c_str()))
        grant(r, startup, "/etc/init.d/" + key);
  return rows;
}
string control(const Row &r, Action a) {
  if (!unchanged(r, a))
    return "changed";
  {
    std::lock_guard lock(busMutex);
    Request q;
    const char *action = nullptr;
    switch (a) {
    case START:
      action = "start";
      break;
    case STOP:
      action = "stop";
      break;
    case RESTART:
      action = "restart";
      break;
    case ENABLE:
      action = "enable";
      break;
    case DISABLE:
      action = "disable";
      break;
    default:
      return "unsupported";
    }
    blobmsg_add_string(&q.msg, "name", r.labels().at("service").c_str());
    blobmsg_add_string(&q.msg, "action", action);
    if (!q.call("rc", "init"))
      return "unknown";
  }
  return readBack(r, a);
}
} // namespace agent