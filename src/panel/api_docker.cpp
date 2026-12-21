#include "api.hpp"
#include "auth.hpp"
#include <algorithm>
#include <filesystem>
#include <mutex>
#include <sstream>
#include <unistd.h>

namespace fs = std::filesystem;

namespace panel {
namespace {

std::string dockerBin() {
  for (auto p : {"/usr/bin/docker", "/usr/local/bin/docker"}) {
    if (access(p, X_OK) == 0) return p;
  }
  return "";
}

void requireDocker() {
  if (dockerBin().empty()) fail("未安装 Docker，请先在「软件管理」中安装");
}

util::ExecResult dk(const std::vector<std::string> &args, int timeout = 60) {
  requireDocker();
  auto r = util::execArgs(args, timeout);
  if (r.code != 0) fail("Docker 命令失败：" + util::trim(r.out));
  return r;
}

Json parseLines(const std::string &out) {
  Json arr = Json::array();
  for (auto &line : util::splitLines(out)) {
    auto t = util::trim(line);
    if (t.empty() || t[0] != '{') continue;
    try {
      arr.push(Json::parse(t));
    } catch (...) {
    }
  }
  return arr;
}

bool validId(const std::string &id) {
  return !id.empty() && id.size() <= 128 &&
         id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-:/@") ==
             std::string::npos &&
         id.find("..") == std::string::npos;
}

struct DockerOverviewCache {
  std::mutex mu;
  Json data;
  int64_t atMs = 0;
};

DockerOverviewCache &dockerOverviewCache() {
  static DockerOverviewCache c;
  return c;
}

void invalidateDockerOverviewCache() {
  auto &c = dockerOverviewCache();
  std::lock_guard lk(c.mu);
  c.data = Json();
  c.atMs = 0;
}

Response dockerOverview(Request &req) {
  (void)req;
  const int64_t nowMs = util::nowMs();
  {
    auto &c = dockerOverviewCache();
    std::lock_guard lk(c.mu);
    if (!c.data.isNull() && nowMs - c.atMs >= 0 && nowMs - c.atMs < 5000) {
      return Response::ok(c.data);
    }
  }
  Json data = Json::object();
  std::string bin = dockerBin();
  data["installed"] = !bin.empty();
  if (bin.empty()) {
    auto &c = dockerOverviewCache();
    std::lock_guard lk(c.mu);
    c.data = data;
    c.atMs = util::nowMs();
    return Response::ok(data);
  }
  auto ver = util::execArgs({"docker", "version", "--format", "{{.Server.Version}}"}, 10);
  data["running"] = ver.code == 0;
  data["version"] = ver.code == 0 ? util::trim(ver.out) : "";
  if (ver.code != 0) {
    data["error"] = util::trim(ver.out);
    auto &c = dockerOverviewCache();
    std::lock_guard lk(c.mu);
    c.data = data;
    c.atMs = util::nowMs();
    return Response::ok(data);
  }
  auto info = util::execArgs({"docker", "info", "--format",
                              "{{.Containers}}|{{.ContainersRunning}}|{{.ContainersPaused}}|{{.ContainersStopped}}|{{.Images}}|{{.Driver}}|{{.ServerVersion}}"},
                             10);
  if (info.code == 0) {
    auto parts = util::split(util::trim(info.out), '|', true);
    if (parts.size() >= 6) {
      auto toNum = [](const std::string &s) -> int64_t {
        try {
          return s.empty() ? 0 : std::stoll(s);
        } catch (...) {
          return 0;
        }
      };
      Json i = Json::object();
      i["containers"] = toNum(parts[0]);
      i["running"] = toNum(parts[1]);
      i["paused"] = toNum(parts[2]);
      i["stopped"] = toNum(parts[3]);
      i["images"] = toNum(parts[4]);
      i["driver"] = parts[5];
      data["info"] = i;
    }
  }
  auto comp = util::execArgs({"docker", "compose", "version"}, 5);
  data["compose"] = comp.code == 0;
  {
    auto &c = dockerOverviewCache();
    std::lock_guard lk(c.mu);
    c.data = data;
    c.atMs = util::nowMs();
  }
  return Response::ok(data);
}

Response containersList(Request &req) {
  requireDocker();
  std::vector<std::string> args = {"docker", "ps", "--format", "{{json .}}"};
  if (req.queryParam("all", "1") == "1") args.insert(args.begin() + 2, "--all");
  auto r = util::execArgs(args, 20);
  if (r.code != 0) fail("Docker 命令失败：" + util::trim(r.out));
  return Response::ok(parseLines(r.out));
}

Response containersAction(Request &req) {
  std::string id = req.param("id");
  check(validId(id), "无效的容器 ID");
  auto body = req.json();
  std::string action = body.at("action").str();
  util::ExecResult r;
  if (action == "start" || action == "stop" || action == "restart" || action == "pause" || action == "unpause" || action == "kill") {
    r = dk({"docker", action, id}, 60);
  } else if (action == "remove") {
    r = dk({"docker", "rm", "-f", id}, 60);
  } else {
    fail("未知操作");
  }
  invalidateDockerOverviewCache();
  Json j = Json::object();
  j["output"] = util::trim(r.out);
  return Response::ok(j);
}

Response containersCreate(Request &req) {
  auto body = req.json();
  std::string image = util::trim(body.at("image").str());
  check(!image.empty() && image.size() < 256 &&
            image.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/:@-") == std::string::npos,
        "镜像名称无效");
  std::vector<std::string> args = {"docker", "run", "-d"};
  std::string name = util::trim(body.at("name").str());
  if (!name.empty()) {
    check(name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == std::string::npos,
          "容器名称无效");
    args.push_back("--name");
    args.push_back(name);
  }
  std::string restart = body.at("restart").str("unless-stopped");
  if (restart == "always" || restart == "unless-stopped" || restart == "on-failure" || restart == "no") {
    args.push_back("--restart");
    args.push_back(restart);
  }
  for (auto &line : util::splitLines(body.at("ports").str())) {
    auto p = util::trim(line);
    if (p.empty()) continue;
    check(p.find_first_not_of("0123456789.:-/abcdefghijklmnopqrstuvwxyz") == std::string::npos, "端口映射无效：" + p);
    args.push_back("-p");
    args.push_back(p);
  }
  for (auto &line : util::splitLines(body.at("volumes").str())) {
    auto v = util::trim(line);
    if (v.empty()) continue;
    check(v.find('\0') == std::string::npos && v.find("..") == std::string::npos, "卷映射无效：" + v);
    args.push_back("-v");
    args.push_back(v);
  }
  for (auto &line : util::splitLines(body.at("env").str())) {
    auto e = util::trim(line);
    if (e.empty()) continue;
    args.push_back("-e");
    args.push_back(e);
  }
  args.push_back(image);
  for (auto &tok : util::split(body.at("cmd").str(), ' ')) args.push_back(tok);
  auto r = util::execArgs(args, 600);
  if (r.code != 0) fail("创建容器失败：" + util::trim(r.out).substr(0, 2000));
  invalidateDockerOverviewCache();
  Json j = Json::object();
  j["output"] = util::trim(r.out);
  return Response::ok(j);
}

Response containersLogs(Request &req) {
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  std::string id = req.param("id");
  check(validId(id), "无效的容器 ID");
  size_t lines = 200;
  try {
    lines = std::clamp<size_t>(std::stoull(req.queryParam("lines", "200")), 1, 2000);
  } catch (...) {
  }
  auto r = dk({"docker", "logs", "--tail", std::to_string(lines), id}, 20);
  Json j = Json::object();
  j["output"] = r.out;
  return Response::ok(j);
}

Response containersInspect(Request &req) {
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  std::string id = req.param("id");
  check(validId(id), "无效的容器 ID");
  auto r = dk({"docker", "inspect", id}, 20);
  Json j = Json::parseOr(r.out, Json::array());
  if (j.isArray()) {
    for (auto &item : j.arr()) {
      for (auto key : {"Config", "ContainerConfig"}) {
        if (!item.at(key).at("Env").isArray()) continue;
        for (auto &env : item[key]["Env"].arr()) {
          auto entry = env.str();
          env = entry.substr(0, entry.find('='));
        }
      }
    }
  }
  return Response::ok(j);
}

Response dockerStats(Request &req) {
  (void)req;
  auto r = dk({"docker", "stats", "--no-stream", "--format", "{{json .}}"}, 30);
  return Response::ok(parseLines(r.out));
}

Response imagesList(Request &req) {
  (void)req;
  auto r = dk({"docker", "images", "--format", "{{json .}}"}, 20);
  return Response::ok(parseLines(r.out));
}

Response imagesPull(Request &req) {
  auto body = req.json();
  std::string image = util::trim(body.at("image").str());
  check(!image.empty() && image.size() < 256 &&
            image.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/:@-") == std::string::npos,
        "镜像名称无效");
  requireDocker();
  auto task = startTask("拉取镜像 " + image, "docker", [image](Task &t) {
    return taskRun(t, "docker pull " + util::shellQuote(image), 1800);
  });
  return Response::ok(taskToJson(*task));
}

Response imagesRemove(Request &req) {
  auto body = req.json();
  std::string id = util::trim(body.at("id").str());
  check(validId(id), "无效的镜像 ID");
  std::vector<std::string> args = {"docker", "rmi"};
  if (body.at("force").asBool(false)) args.push_back("-f");
  args.push_back(id);
  auto r = dk(args, 60);
  invalidateDockerOverviewCache();
  Json j = Json::object();
  j["output"] = util::trim(r.out);
  return Response::ok(j);
}

Response networksList(Request &req) {
  (void)req;
  auto r = dk({"docker", "network", "ls", "--format", "{{json .}}"}, 20);
  return Response::ok(parseLines(r.out));
}

Response volumesList(Request &req) {
  (void)req;
  auto r = dk({"docker", "volume", "ls", "--format", "{{json .}}"}, 20);
  return Response::ok(parseLines(r.out));
}

Json composeJson(const std::string &name, const std::string &dir) {
  Json j = Json::object();
  j["name"] = name;
  j["path"] = dir + "/docker-compose.yml";
  std::string content;
  util::readFile(dir + "/docker-compose.yml", content, 1 << 20);
  j["content"] = content;
  return j;
}

Response composeList(Request &req) {
  (void)req;
  util::mkdirp(composeDir());
  Json arr = Json::array();
  std::error_code ec;
  for (auto &e : fs::directory_iterator(composeDir(), ec)) {
    if (!e.is_directory()) continue;
    if (!util::exists(e.path().string() + "/docker-compose.yml")) continue;
    arr.push(composeJson(e.path().filename().string(), e.path().string()));
  }
  return Response::ok(arr);
}

Response composeAction(Request &req) {
  auto body = req.json();
  std::string rawName = req.param("name");
  if (rawName.empty()) rawName = body.at("name").str();
  std::string name = requireResourceName(rawName, 48);
  std::string action = body.at("action").str("save");
  check(action == "save" || action == "up" || action == "down" || action == "restart" || action == "pull" ||
            action == "ps" || action == "remove",
        "未知操作");
  std::string dir = composeDir() + "/" + name;
  std::string file = dir + "/docker-compose.yml";
  util::mkdirp(dir);
  if (body.contains("content") && !body.at("content").str().empty()) {
    util::writeFileAtomic(file, body.at("content").str(), 0644);
  }
  Json j = Json::object();
  if (action == "save") {
    j["saved"] = true;
    return Response::ok(j);
  }
  check(util::exists(file), "请先填写 docker-compose.yml 内容");
  requireDocker();
  std::vector<std::string> args = {"docker", "compose", "-f", file, "-p", name};
  util::ExecResult r;
  if (action == "up") {
    args.push_back("up");
    args.push_back("-d");
    args.push_back("--remove-orphans");
    r = util::execArgs(args, 900);
  } else if (action == "down") {
    args.push_back("down");
    r = util::execArgs(args, 300);
  } else if (action == "restart") {
    args.push_back("restart");
    r = util::execArgs(args, 300);
  } else if (action == "pull") {
    args.push_back("pull");
    r = util::execArgs(args, 900);
  } else if (action == "ps") {
    args.push_back("ps");
    r = util::execArgs(args, 30);
  } else if (action == "remove") {
    args.push_back("down");
    args.push_back("--remove-orphans");
    util::execArgs(args, 300);
    std::error_code ec;
    fs::remove_all(dir, ec);
    invalidateDockerOverviewCache();
    j["removed"] = true;
    return Response::ok(j);
  } else {
    fail("未知操作");
  }
  if (r.code != 0) fail("docker compose 失败：" + util::trim(r.out).substr(0, 3000));
  if (action != "ps") invalidateDockerOverviewCache();
  j["output"] = r.out;
  return Response::ok(j);
}

} // namespace

void registerDockerRoutes() {
  auto &r = router();
  r.add("GET", "/api/docker", dockerOverview);
  r.add("GET", "/api/docker/containers", containersList);
  r.add("POST", "/api/docker/containers/create", containersCreate);
  r.add("POST", "/api/docker/containers/:id/action", containersAction);
  r.add("GET", "/api/docker/containers/:id/logs", containersLogs);
  r.add("GET", "/api/docker/containers/:id/inspect", containersInspect);
  r.add("GET", "/api/docker/stats", dockerStats);
  r.add("GET", "/api/docker/images", imagesList);
  r.add("POST", "/api/docker/images/pull", imagesPull);
  r.add("POST", "/api/docker/images/remove", imagesRemove);
  r.add("GET", "/api/docker/networks", networksList);
  r.add("GET", "/api/docker/volumes", volumesList);
  r.add("GET", "/api/docker/compose", composeList);
  r.add("POST", "/api/docker/compose/:name/action", composeAction);
  r.add("POST", "/api/docker/compose/action", composeAction);
}

} // namespace panel