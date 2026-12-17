#pragma once
#include "agent.hpp"
#include <condition_variable>
#include <ctime>
namespace agent::ssh {
std::optional<SSHLogin> parse(const string &message, int64_t at);
std::optional<SSHLogin> syslog(const string &line, std::time_t now);
class Channel {
  std::mutex mutex;
  std::condition_variable_any available;
  std::optional<Frame> pending;
  std::jthread worker;

public:
  explicit Channel(SSHSettings settings);
  std::optional<Frame> take();
};
} // namespace agent::ssh
