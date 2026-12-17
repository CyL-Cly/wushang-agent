#pragma once
#include "agent.hpp"
#include <filesystem>
#include <future>

namespace agent::qwenwork {
std::future<ManagementResult> request(const string &id, std::weak_ptr<void> session);
using Launch = std::function<string(const std::filesystem::path &)>;
string install(const std::function<bool()> &authorized, const Launch &launch);
bool trusted(const std::filesystem::path &file);
std::wstring arguments(bool service);
} // namespace agent::qwenwork
