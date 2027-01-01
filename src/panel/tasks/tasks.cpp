#include "tasks.hpp"
#include "agent.hpp"
#include "core/audit.hpp"
#include "store.hpp"
#include "util.hpp"
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <list>
#include <map>
#include <set>
#include <sys/types.h>
#include <thread>
#include <vector>

namespace panel {

namespace {

struct KindRunner {
  TaskRunner fn;
  bool resumable = false;
};

std::mutex g_mu; // guards g_tasks, g_locks and g_kinds
std::map<std::string, std::shared_ptr<Task>> g_tasks;
std::set<std::string> g_locks;
std::map<std::string, KindRunner> g_kinds;

const char *const kStateNames[] = {"pending", "running", "retry_wait", "paused",
                                   "success", "failed",  "cancelled",   "interrupted"};
const char *const kStateLabels[] = {"等待中", "运行中", "等待重试", "已暂停",
                                    "已完成", "已失败", "已取消",   "已中断"};

void flushLogLocked(Task &t) {
  if (t.pendingLog.empty()) return;
  try {
    std::string now = std::to_string(util::nowSec());
    db().transaction([&] {
      for (auto &line : t.pendingLog)
        db().insert("INSERT INTO task_logs(task_id,t,line) VALUES(?,?,?)", {t.id, now, line});
    });
    t.pendingLog.clear();
  } catch (...) {
  }
}

void persistCreateLocked(const Task &t) {
  try {
    db().insert("INSERT OR REPLACE INTO tasks(id,name,kind,status,state,log,created,finished,progress,parent,"
                "attempts,max_attempts,retry_at,lock_key,started,result,payload,resumable,user) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                {t.id, t.name, t.kind, std::to_string(taskLegacyStatus(t.state)), taskStateName(t.state), "",
                 std::to_string(t.created), "0", std::to_string(t.progress), t.parent, "0",
                 std::to_string(t.maxAttempts), "0", t.lockKey, "0", "", t.payload, t.resumable ? "1" : "0",
                 t.user});
  } catch (...) {
  }
}

void persistUpdateLocked(const Task &t) {
  try {
    std::string log = t.log.size() > 200000 ? t.log.substr(t.log.size() - 200000) : t.log;
    db().insert("UPDATE tasks SET status=?,state=?,progress=?,log=?,started=?,finished=?,attempts=?,retry_at=?,"
                "result=? WHERE id=?",
                {std::to_string(taskLegacyStatus(t.state)), taskStateName(t.state), std::to_string(t.progress), log,
                 std::to_string(t.started), std::to_string(t.finished), std::to_string(t.attempts),
                 std::to_string(t.retryAt), t.result, t.id});
  } catch (...) {
  }
}

// Persists state and flushes buffered log lines. Takes the task lock itself.
void syncTask(const std::shared_ptr<Task> &t) {
  std::lock_guard lock(t->mu);
  flushLogLocked(*t);
  persistUpdateLocked(*t);
}

bool dbLockBusy(const std::string &key, const std::string &selfId) {
  try {
    auto rows = db().query("SELECT id FROM tasks WHERE lock_key=? AND id<>? AND (state IN "
                           "('pending','running','retry_wait','paused') OR (state='' AND status='0')) LIMIT 1",
                           {key, selfId});
    return !rows.empty();
  } catch (...) {
    return false;
  }
}

TaskState stateOfRow(const Db::Row &r) {
  TaskState s = TaskState::Interrupted;
  std::string name = r.get("state");
  if (!name.empty() && taskStateFromName(name, s)) return s;
  switch (r.getInt("status")) {
  case 0: return TaskState::Running;
  case 1: return TaskState::Success;
  case 2: return TaskState::Failed;
  case 3: return TaskState::Cancelled;
  default: return TaskState::Interrupted;
  }
}

std::shared_ptr<Task> taskFromRow(const Db::Row &r) {
  auto t = std::make_shared<Task>();
  t->id = r.get("id");
  t->name = r.get("name");
  t->kind = r.get("kind");
  t->state = stateOfRow(r);
  t->status = taskLegacyStatus(t->state);
  t->progress = int(r.getInt("progress"));
  t->parent = r.get("parent");
  t->lockKey = r.get("lock_key");
  t->payload = r.get("payload");
  t->result = r.get("result");
  t->user = r.get("user");
  t->attempts = int(r.getInt("attempts"));
  t->maxAttempts = int(r.getInt("max_attempts"));
  t->retryAt = r.getInt("retry_at");
  t->started = r.getInt("started");
  t->created = r.getInt("created");
  t->finished = r.getInt("finished");
  t->resumable = r.getInt("resumable") == 1;
  t->log = r.get("log");
  // A task restored as paused must still carry the pause flag: runTaskBody
  // reads pauseRequested to decide whether it may take a concurrency slot,
  // and a row recovered without it would grab and hand back a slot forever.
  t->pauseRequested = (t->state == TaskState::Paused);
  return t;
}

int64_t backoffSeconds(int attempts) {
  int64_t s = 60;
  for (int i = 1; i < attempts && s < 3600; ++i) s *= 2;
  return std::min<int64_t>(s, 3600);
}

// Per-kind concurrency limits. A task of a limited kind waits in the pending
// state until a slot is free, so a queued task is never reported as running.
std::mutex g_limitMu;
std::condition_variable g_limitCv;
struct TaskThread {
  std::shared_ptr<Task> task;
  std::atomic_bool done{false};
  std::jthread thread;
};
std::list<TaskThread> g_taskThreads; // guarded by g_limitMu
std::map<std::string, int> g_kindLimits;
std::map<std::string, int> g_kindRunning;

// Returns false on cancellation or service shutdown.
// A paused task does not take a slot: it stays queued until it is resumed, so
// pausing a queued task can never starve the other tasks of its kind. Kinds
// without a limit go through the same wait, so a pause landing in the window
// around the state flip can never make a thread spin on a slot it keeps
// handing back.
bool acquireKindSlot(const std::shared_ptr<Task> &task) {
  std::unique_lock lk(g_limitMu);
  bool limited = false;
  g_limitCv.wait(lk, [&] {
    if (agent::stopping.load() || task->cancel.load()) return true;
    if (task->pauseRequested.load()) return false;
    // The limit is read inside the predicate so a change made by
    // setKindConcurrencyLimit() is picked up by the waiters.
    auto it = g_kindLimits.find(task->kind);
    limited = it != g_kindLimits.end();
    return !limited || g_kindRunning[task->kind] < it->second;
  });
  if (agent::stopping.load() || task->cancel.load()) return false;
  if (limited) ++g_kindRunning[task->kind];
  return true;
}

void releaseKindSlot(const std::string &kind) {
  {
    std::lock_guard lk(g_limitMu);
    auto it = g_kindRunning.find(kind);
    if (it != g_kindRunning.end() && it->second > 0) --it->second;
  }
  g_limitCv.notify_all();
}

struct KindSlotGuard {
  std::string kind;
  bool held = false;
  ~KindSlotGuard() {
    if (held) releaseKindSlot(kind);
  }
};

// Releases the task's lockKey only when this task is still the owner, so a
// late cancellation can never erase a lock that a newer task has already taken.
void releaseTaskLock(const std::shared_ptr<Task> &task) {
  std::lock_guard glock(g_mu);
  if (task->lockOwned) {
    if (!task->lockKey.empty()) g_locks.erase(task->lockKey);
    task->lockOwned = false;
  }
}

// Runs fn in a detached thread, driving the persisted state machine.
void spawn(const std::shared_ptr<Task> &task, TaskFn fn);

// Body of one task thread: waits for a concurrency slot, runs fn and records
// the outcome.
void runTaskBody(const std::shared_ptr<Task> &task, TaskFn fn, std::stop_token shutdown) {
  if (!acquireKindSlot(task)) {
    if (agent::stopping.load()) {
      releaseTaskLock(task); // leave pending/paused rows for recoverTasks()
      return;
    }
    int64_t now = util::nowSec();
    {
      std::lock_guard lock(task->mu);
      if (task->state != TaskState::Cancelled) {
        task->state = TaskState::Cancelled;
        task->status = taskLegacyStatus(task->state);
        task->finished = now;
        task->append("[" + util::formatLocal(now) + "] 任务已取消");
      }
      syncTask(task);
    }
    releaseTaskLock(task);
    return;
  }
  KindSlotGuard slotGuard{task->kind, true};
  int rc = -1;
  bool cancelledEarly = false;
  for (;;) {
    bool pausedNow = false;
    {
      std::lock_guard lock(task->mu);
      if (agent::stopping.load() || task->cancel.load() || task->state == TaskState::Cancelled) {
        cancelledEarly = true;
        break;
      }
      if (task->state == TaskState::Paused) {
        pausedNow = true;
      } else {
        task->state = TaskState::Running;
        task->status = taskLegacyStatus(task->state);
        task->started = util::nowSec();
        task->finished = 0;
        task->attempts += 1;
        task->skipAutoRetry = false;
        break;
      }
    }
    if (pausedNow) {
      // A pause can land in the tiny window between taking a slot and
      // flipping the state: hand the slot back and queue again, so a paused
      // task never idles on a concurrency slot.
      slotGuard.held = false;
      releaseKindSlot(task->kind);
      if (!acquireKindSlot(task)) {
        cancelledEarly = true;
        break;
      }
      slotGuard.held = true;
    }
  }
  if (cancelledEarly) {
    releaseTaskLock(task);
    return;
  }
  try {
    task->runId = db().insert("INSERT INTO task_runs(task_id,started,status,exit_code) VALUES(?,?,?,?)",
                              {task->id, std::to_string(task->started), "running", "0"});
  } catch (...) {
  }
  task->append("[" + util::formatLocal(task->started) + "] 开始任务：" + task->name);
  syncTask(task);
  try {
    rc = fn(*task);
  } catch (const std::exception &e) {
    task->append(std::string("异常：") + e.what());
    rc = 1;
  } catch (...) {
    task->append("未知异常");
    rc = 1;
  }
  // An interrupted runner is recovered according to its persisted kind. A
  // service stop must not turn resumable work into a user cancellation.
  if (shutdown.stop_requested() && rc != 0) {
    syncTask(task);
    releaseTaskLock(task);
    return;
  }
  int64_t now = util::nowSec();
  TaskState finalState;
  if (task->cancel.load() && !shutdown.stop_requested()) {
    finalState = TaskState::Cancelled;
  } else if (rc == 0) {
    finalState = TaskState::Success;
  } else if (!task->skipAutoRetry && task->maxAttempts > 0 && task->attempts < task->maxAttempts) {
    finalState = TaskState::RetryWait;
  } else {
    finalState = TaskState::Failed;
  }
  {
    std::lock_guard lock(task->mu);
    task->state = finalState;
    task->status = taskLegacyStatus(finalState);
    if (finalState == TaskState::RetryWait) {
      task->retryAt = now + backoffSeconds(task->attempts);
      task->finished = 0;
    } else {
      task->finished = now;
      task->retryAt = 0;
    }
    if (finalState == TaskState::Success) task->progress = 100;
  }
  std::string tail;
  if (finalState == TaskState::Success)
    tail = "任务完成";
  else if (finalState == TaskState::Cancelled)
    tail = "任务已取消";
  else if (finalState == TaskState::RetryWait)
    tail = "任务失败，将于 " + util::formatLocal(now + backoffSeconds(task->attempts)) + " 重试（退出码 " +
           std::to_string(rc) + "）";
  else
    tail = "任务失败，退出码 " + std::to_string(rc);
  task->append("[" + util::formatLocal(now) + "] " + tail);
  try {
    if (task->runId > 0)
      db().insert("UPDATE task_runs SET finished=?,status=?,exit_code=? WHERE id=?",
                  {std::to_string(now), taskStateName(finalState), std::to_string(rc),
                   std::to_string(task->runId)});
  } catch (...) {
  }
  syncTask(task);
  if (finalState == TaskState::RetryWait) {
    // Keep the lock while waiting so a duplicate submission stays blocked.
    std::unique_lock lk(g_limitMu);
    g_limitCv.wait_for(lk, std::chrono::seconds(backoffSeconds(task->attempts)),
                       [&] { return task->cancel.load() || agent::stopping.load(); });
    lk.unlock();
    if (agent::stopping.load()) {
      releaseTaskLock(task);
      return;
    }
    if (task->cancel.load()) {
      {
        std::lock_guard lock(task->mu);
        if (task->state != TaskState::Cancelled) {
          task->state = TaskState::Cancelled;
          task->status = taskLegacyStatus(task->state);
          task->finished = util::nowSec();
          task->retryAt = 0;
          task->append("[" + util::formatLocal(task->finished) + "] 任务已取消");
          syncTask(task);
        }
      }
      releaseTaskLock(task);
      pruneFinishedTasks();
      return;
    }
    task->append("[" + util::formatLocal(util::nowSec()) + "] 自动重试（第 " + std::to_string(task->attempts + 1) +
                 " 次）");
    spawn(task, fn);
    return;
  }
  releaseTaskLock(task);
  pruneFinishedTasks();
}

// Register before launching so even a fast retry cannot escape the stop barrier.
void spawn(const std::shared_ptr<Task> &task, TaskFn fn) {
  try {
    std::unique_lock lock(g_limitMu);
    if (agent::stopping.load()) {
      lock.unlock();
      releaseTaskLock(task);
      return;
    }
    g_taskThreads.remove_if([](const TaskThread &worker) { return worker.done.load(); });
    auto &worker = g_taskThreads.emplace_back();
    worker.task = task;
    try {
      worker.thread = std::jthread([task, fn = std::move(fn), &worker](std::stop_token shutdown) mutable {
        // A restore may temporarily close the database. Contain task failures.
        try {
          runTaskBody(task, std::move(fn), shutdown);
        } catch (...) {
          try {
            releaseTaskLock(task);
          } catch (...) {
          }
        }
        worker.done.store(true);
      });
    } catch (...) {
      g_taskThreads.pop_back();
      throw;
    }
  } catch (const std::exception &e) {
    {
      std::lock_guard lock(task->mu);
      task->state = TaskState::Failed;
      task->status = taskLegacyStatus(task->state);
      task->finished = util::nowSec();
      task->append(std::string("无法启动任务线程：") + e.what());
      syncTask(task);
    }
    releaseTaskLock(task);
  }
}

} // namespace

void stopTaskThreads() {
  std::list<TaskThread> workers;
  {
    std::lock_guard lock(g_limitMu);
    workers.swap(g_taskThreads);
    for (auto &worker : workers) {
      if (worker.done.load() || worker.task->cancel.load()) continue;
      worker.thread.request_stop();
      worker.task->cancel.store(true); // interrupt running subprocesses
    }
  }
  g_limitCv.notify_all();
  // Joining under g_limitMu would deadlock slot release and retry waiters.
  for (auto &worker : workers) worker.thread.join();
}

const char *taskStateName(TaskState s) { return kStateNames[int(s)]; }
const char *taskStateLabel(TaskState s) { return kStateLabels[int(s)]; }

bool taskStateFromName(const std::string &name, TaskState &out) {
  for (int i = 0; i < 8; ++i)
    if (name == kStateNames[i]) {
      out = TaskState(i);
      return true;
    }
  return false;
}

bool taskStateActive(TaskState s) {
  return s == TaskState::Pending || s == TaskState::Running || s == TaskState::RetryWait || s == TaskState::Paused;
}

int taskLegacyStatus(TaskState s) {
  switch (s) {
  case TaskState::Success: return 1;
  case TaskState::Failed:
  case TaskState::Interrupted: return 2;
  case TaskState::Cancelled: return 3;
  default: return 0;
  }
}

void Task::append(const std::string &line) {
  std::string safe = redactSecrets(line);
  std::lock_guard lock(mu);
  if (log.size() > 400000) log.erase(0, log.size() - 300000);
  log += safe;
  log += '\n';
  pendingLog.push_back(safe);
  if (pendingLog.size() >= 20) flushLogLocked(*this);
}

void Task::setProgress(int percent) {
  std::lock_guard lock(mu);
  progress = std::clamp(percent, 0, 100);
}

void Task::setState(TaskState s) {
  std::lock_guard lock(mu);
  state = s;
  status = taskLegacyStatus(s);
}

void Task::setResult(const std::string &text) {
  std::lock_guard lock(mu);
  result = redactSecrets(text);
}

std::shared_ptr<Task> startTask(const std::string &name, const std::string &kind, TaskFn fn,
                                const TaskOptions &opt) {
  if (agent::stopping.load()) return nullptr;
  auto task = std::make_shared<Task>();
  task->id = util::randomHex(8);
  task->name = name;
  task->kind = kind;
  task->created = util::nowSec();
  task->lockKey = opt.lockKey;
  task->payload = opt.payload;
  task->parent = opt.parent;
  task->user = opt.user;
  task->maxAttempts = opt.maxAttempts;
  task->resumable = opt.resumable;
  {
    std::lock_guard lock(g_mu);
    if (!task->lockKey.empty()) {
      if (g_locks.count(task->lockKey) || dbLockBusy(task->lockKey, task->id)) return nullptr;
      g_locks.insert(task->lockKey);
      task->lockOwned = true;
    }
    g_tasks[task->id] = task;
  }
  {
    std::lock_guard lock(task->mu);
    persistCreateLocked(*task);
  }
  spawn(task, std::move(fn));
  return task;
}

void registerTaskKind(const std::string &kind, TaskRunner runner, bool resumable) {
  std::lock_guard lock(g_mu);
  g_kinds[kind] = KindRunner{std::move(runner), resumable};
}

void setKindConcurrencyLimit(const std::string &kind, int limit) {
  {
    std::lock_guard lk(g_limitMu);
    if (limit <= 0)
      g_kindLimits.erase(kind);
    else
      g_kindLimits[kind] = limit;
  }
  g_limitCv.notify_all();
}

void recoverTasks() {
  std::vector<Db::Row> rows;
  try {
    rows = db().query("SELECT * FROM tasks WHERE state IN ('pending','running','retry_wait','paused') "
                      "OR (state='' AND status='0') ORDER BY created");
  } catch (...) {
    return;
  }
  for (auto &r : rows) {
    std::string kind = r.get("kind");
    TaskRunner runner;
    bool resumable = false;
    {
      std::lock_guard lock(g_mu);
      auto it = g_kinds.find(kind);
      if (it != g_kinds.end()) {
        runner = it->second.fn;
        resumable = it->second.resumable;
      }
    }
    if (!runner || !resumable || r.getInt("resumable") != 1) {
      try {
        db().insert("UPDATE tasks SET state='interrupted',status='2',finished=?,result=? WHERE id=?",
                    {std::to_string(util::nowSec()), "服务重启，任务被中断", r.get("id")});
      } catch (...) {
      }
      continue;
    }
    auto task = taskFromRow(r);
    {
      std::lock_guard lock(g_mu);
      if (!task->lockKey.empty()) {
        if (g_locks.count(task->lockKey) || dbLockBusy(task->lockKey, task->id)) {
          db().insert("UPDATE tasks SET state='interrupted',status='2',finished=?,result=? WHERE id=?",
                      {std::to_string(util::nowSec()), "服务重启后锁被占用，任务被中断", task->id});
          continue;
        }
        g_locks.insert(task->lockKey);
        task->lockOwned = true;
      }
      g_tasks[task->id] = task;
    }
    task->append("[" + util::formatLocal(util::nowSec()) + "] 服务重启后恢复执行");
    std::string payload = task->payload;
    spawn(task, [runner, payload](Task &t) { return runner(t, payload); });
  }
}

std::shared_ptr<Task> findTask(const std::string &id) {
  std::lock_guard lock(g_mu);
  auto it = g_tasks.find(id);
  return it == g_tasks.end() ? nullptr : it->second;
}

Json taskToJson(const Task &t) {
  Json j = Json::object();
  j["id"] = t.id;
  j["name"] = t.name;
  j["kind"] = t.kind;
  TaskState s;
  int progress = 0, attempts = 0, maxAttempts = 0;
  int64_t retryAt = 0;
  std::string log, result;
  {
    std::lock_guard lock(t.mu);
    s = t.state;
    progress = t.progress;
    attempts = t.attempts;
    maxAttempts = t.maxAttempts;
    retryAt = t.retryAt;
    log = t.log;
    result = t.result;
  }
  j["status"] = taskLegacyStatus(s);
  j["state"] = taskStateName(s);
  j["state_label"] = taskStateLabel(s);
  j["progress"] = progress;
  j["parent"] = t.parent;
  j["lock_key"] = t.lockKey;
  j["user"] = t.user;
  j["attempts"] = attempts;
  j["max_attempts"] = maxAttempts;
  j["retry_at"] = retryAt;
  j["resumable"] = t.resumable;
  j["payload"] = t.payload;
  j["created"] = t.created;
  j["started"] = t.started;
  j["finished"] = t.finished;
  j["result"] = result;
  j["log"] = log;
  return j;
}

std::vector<Json> listTasks() {
  std::vector<Json> out;
  std::set<std::string> seen;
  {
    std::lock_guard lock(g_mu);
    for (auto &[id, t] : g_tasks) {
      Json j = taskToJson(*t);
      // The task list is polled frequently; logs are streamed through the
      // detail endpoint so each list response stays small.
      j["log"] = "";
      out.push_back(std::move(j));
      seen.insert(id);
    }
  }
  try {
    for (auto &r :
         db().query("SELECT id,name,kind,status,state,created,started,finished,progress,parent,attempts,"
                    "max_attempts,retry_at,lock_key,result,payload,resumable,user FROM tasks "
                    "ORDER BY created DESC LIMIT 40")) {
      if (seen.count(r.get("id"))) continue;
      auto t = taskFromRow(r);
      Json j = taskToJson(*t);
      j["log"] = ""; // history rows only expose the log through the detail endpoint
      out.push_back(std::move(j));
    }
  } catch (...) {
  }
  std::sort(out.begin(), out.end(),
            [](const Json &a, const Json &b) { return a.at("created").asInt() > b.at("created").asInt(); });
  if (out.size() > 50) out.resize(50);
  return out;
}

void pruneFinishedTasks(int64_t now) {
  if (now == 0) now = util::nowSec();
  constexpr size_t kKeepRecentFinished = 10;
  constexpr int64_t kMaxFinishedAgeSec = 300;
  struct Entry {
    std::string id;
    int64_t finished;
  };
  std::lock_guard glock(g_mu);
  std::vector<Entry> finished;
  for (auto &[id, t] : g_tasks) {
    TaskState s;
    int64_t fin = 0;
    {
      std::lock_guard tlock(t->mu);
      s = t->state;
      fin = t->finished;
      if (!taskStateActive(s) && t->pendingLog.empty()) {
        // Already flushed to SQLite; trim oversized in-memory buffers only after leaving g_tasks below.
      }
    }
    if (!taskStateActive(s)) finished.push_back({id, fin});
  }
  std::sort(finished.begin(), finished.end(), [](const Entry &a, const Entry &b) { return a.finished > b.finished; });
  for (size_t i = 0; i < finished.size(); ++i) {
    if (i >= kKeepRecentFinished || (finished[i].finished > 0 && now - finished[i].finished > kMaxFinishedAgeSec)) {
      g_tasks.erase(finished[i].id);
    }
  }
}

Json taskDetailJson(const std::string &id) {
  if (auto t = findTask(id)) return taskToJson(*t);
  auto rows = db().query("SELECT * FROM tasks WHERE id=?", {id});
  if (rows.empty()) return Json();
  auto t = taskFromRow(rows[0]);
  Json j = taskToJson(*t);
  // Prefer the streamed log rows when the summary log was trimmed.
  try {
    auto logs = db().query("SELECT line FROM task_logs WHERE task_id=? ORDER BY id", {id});
    if (!logs.empty()) {
      std::string text;
      for (auto &l : logs) {
        text += l.get("line");
        text += '\n';
      }
      j["log"] = text;
    }
  } catch (...) {
  }
  return j;
}

void cancelTask(const std::string &id) {
  auto t = findTask(id);
  if (!t) return;
  {
    // The flag has to change under g_limitMu: a thread that just evaluated the
    // acquireKindSlot predicate still holds the mutex until it blocks inside
    // wait(), so a flag written outside the lock can be missed by a notify
    // that lands before the waiter is queued.
    std::lock_guard lk(g_limitMu);
    t->cancel = true;
  }
  int pid = t->pid->load();
  if (pid > 0) ::kill(-pid, SIGTERM);
  bool released = false;
  {
    // t->mu is deliberately not held while touching g_mu: listTasks() takes
    // g_mu then t->mu, so the reverse order here could deadlock.
    std::lock_guard lock(t->mu);
    if (t->state == TaskState::Pending || t->state == TaskState::Paused || t->state == TaskState::RetryWait) {
      t->state = TaskState::Cancelled;
      t->status = taskLegacyStatus(t->state);
      t->finished = util::nowSec();
      t->retryAt = 0;
      t->append("[" + util::formatLocal(t->finished) + "] 任务已取消");
      syncTask(t);
      released = true;
    }
  }
  if (released) releaseTaskLock(t);
  // Wake tasks queued on a concurrency slot so they observe the cancellation.
  g_limitCv.notify_all();
}

void retryTask(const std::string &id) {
  std::shared_ptr<Task> t = findTask(id);
  if (!t) {
    auto rows = db().query("SELECT * FROM tasks WHERE id=?", {id});
    if (rows.empty()) throw std::runtime_error("任务不存在");
    t = taskFromRow(rows[0]);
  }
  TaskState s;
  {
    std::lock_guard lock(t->mu);
    s = t->state;
  }
  if (taskStateActive(s)) throw std::runtime_error("任务仍在执行，无法重试");
  TaskRunner runner;
  {
    std::lock_guard lock(g_mu);
    auto it = g_kinds.find(t->kind);
    if (it != g_kinds.end()) runner = it->second.fn;
  }
  if (!runner) throw std::runtime_error("该任务类型不支持重试，请重新发起操作");
  {
    std::lock_guard lock(g_mu);
    if (!t->lockKey.empty()) {
      if (g_locks.count(t->lockKey) || dbLockBusy(t->lockKey, t->id)) throw std::runtime_error("已有相同任务正在执行");
      g_locks.insert(t->lockKey);
      t->lockOwned = true;
    }
    g_tasks[t->id] = t;
  }
  t->cancel = false;
  t->append("[" + util::formatLocal(util::nowSec()) + "] 手动重试");
  std::string payload = t->payload;
  spawn(t, [runner, payload](Task &task) { return runner(task, payload); });
}

void pauseTask(const std::string &id) {
  auto t = findTask(id);
  if (!t) throw std::runtime_error("任务不存在或已结束");
  std::lock_guard lock(t->mu);
  if (t->state != TaskState::Pending && t->state != TaskState::RetryWait)
    throw std::runtime_error("只有等待中的任务可以暂停");
  t->state = TaskState::Paused;
  t->status = taskLegacyStatus(t->state);
  {
    // Changed under g_limitMu so a waiter that is about to block in
    // acquireKindSlot cannot miss the notification below.
    std::lock_guard lk(g_limitMu);
    t->pauseRequested = true;
  }
  t->append("[" + util::formatLocal(util::nowSec()) + "] 任务已暂停");
  syncTask(t);
  // The task may be queued on a concurrency slot: re-evaluate the waiters.
  g_limitCv.notify_all();
}

void resumeTask(const std::string &id) {
  auto t = findTask(id);
  if (!t) throw std::runtime_error("任务不存在或已结束");
  std::lock_guard lock(t->mu);
  if (t->state != TaskState::Paused) throw std::runtime_error("任务未处于暂停状态");
  t->state = TaskState::Pending;
  t->status = taskLegacyStatus(t->state);
  {
    // Same reason as in pauseTask(): flag and condition variable must be
    // synchronised on g_limitMu, otherwise the resume can be lost.
    std::lock_guard lk(g_limitMu);
    t->pauseRequested = false;
  }
  t->append("[" + util::formatLocal(util::nowSec()) + "] 任务已恢复排队");
  syncTask(t);
  // A resumed task may be able to take a slot now.
  g_limitCv.notify_all();
}

int taskRun(Task &task, const std::string &cmd, int timeoutSec) {
  task.append("$ " + cmd);
  int rc = util::runStream(
      cmd, [&](const std::string &line) { task.append(line); },
      [&](pid_t pid) { task.pid->store(int(pid)); }, timeoutSec, &task.cancel);
  task.pid->store(0);
  return rc;
}

} // namespace panel
