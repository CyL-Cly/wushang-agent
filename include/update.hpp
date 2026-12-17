#pragma once
#include "agent.hpp"
namespace agent::update {
struct Release {
  string version, sha;
  size_t size;
};
Release verify(const string &envelope, const string &platform);
bool matches(const Release &, const string &);
bool newer(const string &candidate, const string &current);
int check(bool stage);
} // namespace agent::update
