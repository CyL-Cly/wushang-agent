#pragma once
// Persistent background task system.
//
// Every task is written to the `tasks` table the moment it is created, keeps
// streaming its log into `task_logs`, and records one row per attempt in
// `task_runs`. Tasks that survive a restart are re-queued when their kind has a
// registered runner and the task was marked resumable; everything else is
// marked interrupted so the operator can see what was lost.
#include "json.hpp"
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

namespace panel {

enum class TaskState { Pending, Running, RetryWait, Paused, Success, Failed, Cancelled, Interrupted };

const char *taskStateName(TaskState s);
const char *taskStateLabel(TaskState s);
bool taskStateFromName(const std::string &name, TaskState &out);
// True while the task still occupies its lock key and may still produce work.
bool taskStateActive(TaskState s);
// Legacy numeric status kept for the old front end: 0 running, 1 success,
// 2 failed, 3 cancelled.
int taskLegacyStatus(TaskState s);

struct Task {
  std::string id, name, kind;
  bool lockOwned = false; // guarded by the task-system mutex; true while this task holds its lockKey in g_locks
  std::atomic<int> status{0}; // legacy numeric mirror of `state`
  TaskState state = TaskState::Pending;
  int progress = 0; // 0..100
  std::string parent, lockKey, payload, result, user;
  int attempts = 0, maxAttempts = 0;
  bool skipAutoRetry = false; // runner-owned, applies only to the current attempt
  int64_t retryAt = 0, started = 0;
  bool resumable = false;
  int64_t runId = 0;
  // Recursive on purpose: state changes call append()/sync helpers that lock again.
  mutable std::recursive_mutex mu;
  std::string log;
  std::vector<std::string> pendingLog;
  int64_t created = 0, finished = 0;
  std::shared_ptr<std::atomic<int>> pid = std::make_shared<std::atomic<int>>(0);
  std::atomic_bool cancel{false};
  std::atomic_bool pauseRequested{false};

  void append(const std::string &line);
  void setProgress(int percent);
  void setState(TaskState s);
  void setResult(const std::string &text);
};

struct TaskOptions {
  std::string lockKey;  // mutual exclusion key, e.g. "software:nginx"
  std::string payload;  // JSON handed to a registered runner on recovery
  std::string parent;   // parent task id for sub tasks
  std::string user;     // operator who created the task
  int maxAttempts = 0;  // 0 disables automatic retry
  bool resumable = false;
};

using TaskFn = std::function<int(Task &)>;
// Runner used for recovery and manual retry; receives the stored payload.
using TaskRunner = std::function<int(Task &, const std::string &payload)>;

// Returns nullptr during shutdown or when another task holds the lock key.
std::shared_ptr<Task> startTask(const std::string &name, const std::string &kind, TaskFn fn,
                                const TaskOptions &opt = TaskOptions());
// Kinds registered here can be recovered after a restart and retried by hand.
void registerTaskKind(const std::string &kind, TaskRunner runner, bool resumable);
// Limits how many tasks of one kind may run at the same time. Tasks waiting for
// a slot stay in the pending state. A limit of 0 removes the limit.
void setKindConcurrencyLimit(const std::string &kind, int limit);
// Call once after the database is open: re-queues resumable work and marks the
// rest as interrupted.
void recoverTasks();
// Called by the panel owner after setting agent::stopping, before closing storage.
void stopTaskThreads();
void pruneFinishedTasks(int64_t now = 0);

std::shared_ptr<Task> findTask(const std::string &id);
std::vector<Json> listTasks();
Json taskToJson(const Task &t);
Json taskDetailJson(const std::string &id);
void cancelTask(const std::string &id);
void retryTask(const std::string &id);
void pauseTask(const std::string &id);
void resumeTask(const std::string &id);
int taskRun(Task &task, const std::string &cmd, int timeoutSec = 0);

} // namespace panel
