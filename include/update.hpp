#pragma once
#include "agent.hpp"
#include <future>
namespace agent::update {
struct Release {
  string version, sha;
  size_t size;
};
Release verify(const string &envelope, const string &platform);
bool matches(const Release &, const string &);
bool newer(const string &candidate, const string &current);
int check(bool stage);
std::future<UpdateCheckResult> request(const string &id);
} // namespace agent::update
