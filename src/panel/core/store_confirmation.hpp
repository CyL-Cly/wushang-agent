#pragma once
#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>

namespace panel {

// A confirmation is single-use and specific to the review displayed in one session.
class StoreConfirmations {
public:
  using Clock = std::chrono::steady_clock;
  struct Review {
    std::string session, action, appId, sourceUrl, sha256;
    int64_t sourceId;
    bool operator==(const Review &) const = default;
  };

  bool issue(const std::string &token, const Review &review, Clock::time_point now = Clock::now()) {
    std::lock_guard lock(mu_);
    std::erase_if(pending_, [&](const auto &entry) { return now - entry.second.created >= lifetime; });
    if (pending_.size() >= 256) return false;
    return pending_.emplace(token, Pending{review, now}).second;
  }

  bool consume(const std::string &token, const Review &review, Clock::time_point submitted) {
    std::lock_guard lock(mu_);
    auto it = pending_.find(token);
    if (it == pending_.end() || it->second.review != review) return false;
    auto age = submitted - it->second.created;
    if (age < std::chrono::seconds(5) || age >= lifetime) return false;
    pending_.erase(it);
    return true;
  }

private:
  static constexpr auto lifetime = std::chrono::minutes(10);
  struct Pending {
    Review review;
    Clock::time_point created;
  };
  std::mutex mu_;
  std::map<std::string, Pending> pending_;
};

} // namespace panel
