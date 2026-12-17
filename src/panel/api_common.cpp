#include "api.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <map>
#include <thread>

namespace fs = std::filesystem;

namespace panel {

namespace {
std::string g_panelRoot = "/www/server/panel";
std::mutex g_tasksMu;
std::map<std::string, std::shared_ptr<Task>> g_tasks;
std::atomic<int> g_taskSeq{0};

void matchPattern(const std::string &pattern, const std::string &path, bool &matched,
                  std::map<std::string, std::string> &params) {
  auto ps = util::split(pattern, '/');
  auto xs = util::split(path, '/');
  if (ps.size() != xs.size()) {
    matched = false;
    return;
  }
  for (size_t i = 0; i < ps.size(); ++i) {
    if (!ps[i].empty() && ps[i][0] == ':') {
      params[ps[i].substr(1)] = xs[i];
    } else if (ps[i] != xs[i]) {
      matched = false;
      return;
    }
  }
  matched = true;
}
} // namespace

void Router::add(const std::string &method, const std::string &pattern, HttpServer::Handler handler, bool auth) {
  routes_.push_back(Route{method, pattern, std::move(handler), auth});
}

bool Router::dispatch(Request &req, Response &resp, bool &matched) {
  bool pathMatched = false;
  matched = false;
  for (auto &r : routes_) {
    std::map<std::string, std::string> params;
    bool m = false;
    matchPattern(r.pattern, req.path, m, params);
    if (!m) continue;
    pathMatched = true;
    if (r.method != "*" && r.method != req.method) continue;
    req.params = params;
    matched = true;
    if (r.auth && guard_ && !guard_(req, resp)) return true;
    resp = r.handler(req);
    return true;
  }
  if (pathMatched) {
    matched = true;
    resp = Response::error("method not allowed", 405);
    return true;
  }
  return false;
}

Router &router() {
  static Router r;
  return r;
}

std::atomic_bool &rebindRequested() {
  static std::atomic_bool flag{false};
  return flag;
}
std::atomic_bool &restartRequested() {
  static std::atomic_bool flag{false};
  return flag;
}

void setPanelRoot(const std::string &dir) { g_panelRoot = dir; }
std::string panelRoot() { return g_panelRoot; }
std::string dataDir() { return g_panelRoot + "/data"; }
std::string logsDir() { return g_panelRoot + "/logs"; }
std::string certsDir() { return g_panelRoot + "/certs"; }
std::string trashDir() { return g_panelRoot + "/trash"; }
std::string backupDir() { return g_panelRoot + "/backup"; }
std::string composeDir() { return g_panelRoot + "/compose"; }

void Task::append(const std::string &line) {
  std::lock_guard lock(mu);
  if (log.size() > 400000) log.erase(0, log.size() - 300000);
  log += line;
  log += '\n';
}

Json taskToJson(const Task &t) {
  Json j = Json::object();
  j["id"] = t.id;
  j["name"] = t.name;
  j["kind"] = t.kind;
  j["status"] = int(t.status.load());
  j["created"] = t.created;
  j["finished"] = t.finished;
  {
    std::lock_guard lock(t.mu);
    j["log"] = t.log;
  }
  return j;
}

std::shared_ptr<Task> startTask(const std::string &name, const std::string &kind, std::function<int(Task &)> fn) {
  auto task = std::make_shared<Task>();
  task->id = util::randomHex(8);
  task->name = name;
  task->kind = kind;
  task->created = util::nowSec();
  task->append("[" + util::formatLocal(task->created) + "] 开始任务：" + name);
  {
    std::lock_guard lock(g_tasksMu);
    g_tasks[task->id] = task;
  }
  try {
    std::thread([task, fn = std::move(fn)]() {
      int rc = -1;
      try {
        rc = fn(*task);
      } catch (const std::exception &e) {
        task->append(std::string("异常：") + e.what());
        rc = 1;
      } catch (...) {
        rc = 1;
      }
      task->finished = util::nowSec();
      if (task->cancel.load())
        task->status = 3;
      else
        task->status = rc == 0 ? 1 : 2;
      task->append("[" + util::formatLocal(task->finished) + "] " +
                   (task->status == 1 ? "任务完成" : task->status == 3 ? "任务已取消" : "任务失败，退出码 " + std::to_string(rc)));
      try {
        std::string log;
        {
          std::lock_guard lock(task->mu);
          log = task->log.size() > 200000 ? task->log.substr(task->log.size() - 200000) : task->log;
        }
        db().insert("INSERT OR REPLACE INTO tasks(id,name,kind,status,log,created,finished) VALUES(?,?,?,?,?,?,?)",
                    {task->id, task->name, task->kind, std::to_string(int(task->status.load())), log,
                     std::to_string(task->created), std::to_string(task->finished)});
        db().exec("DELETE FROM tasks WHERE id NOT IN (SELECT id FROM tasks ORDER BY created DESC LIMIT 60)");
      } catch (...) {
      }
    }).detach();
  } catch (const std::exception &e) {
    task->status = 2;
    task->append(std::string("无法启动任务线程：") + e.what());
  }
  return task;
}

int taskRun(Task &task, const std::string &cmd, int timeoutSec) {
  task.append("$ " + cmd);
  int rc = util::runStream(
      cmd,
      [&](const std::string &line) { task.append(line); },
      [&](pid_t pid) { task.pid->store(int(pid)); }, timeoutSec, &task.cancel);
  task.pid->store(0);
  return rc;
}

std::shared_ptr<Task> findTask(const std::string &id) {
  std::lock_guard lock(g_tasksMu);
  auto it = g_tasks.find(id);
  return it == g_tasks.end() ? nullptr : it->second;
}

void cancelTask(const std::string &id) {
  auto t = findTask(id);
  if (!t) return;
  t->cancel = true;
  int pid = t->pid->load();
  if (pid > 0) {
    ::kill(-pid, SIGTERM);
  }
}

std::vector<Json> listTasks() {
  std::vector<Json> out;
  std::map<std::string, bool> seen;
  {
    std::lock_guard lock(g_tasksMu);
    for (auto &[id, t] : g_tasks) {
      out.push_back(taskToJson(*t));
      seen[id] = true;
    }
  }
  for (auto &r : db().query("SELECT id,name,kind,status,created,finished FROM tasks ORDER BY created DESC LIMIT 40")) {
    if (seen.count(r.get("id"))) continue;
    Json j = Json::object();
    j["id"] = r.get("id");
    j["name"] = r.get("name");
    j["kind"] = r.get("kind");
    j["status"] = r.getInt("status");
    j["created"] = r.getInt("created");
    j["finished"] = r.getInt("finished");
    j["log"] = "";
    out.push_back(j);
  }
  std::sort(out.begin(), out.end(), [](const Json &a, const Json &b) { return a.at("created").asInt() > b.at("created").asInt(); });
  if (out.size() > 50) out.resize(50);
  return out;
}

} // namespace panel