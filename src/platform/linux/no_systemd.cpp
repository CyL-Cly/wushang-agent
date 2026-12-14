#include "agent.hpp"
namespace agent {
Rows services(bool) { throw std::runtime_error("systemd unavailable"); }
string control(const Row &, Action) { return "unsupported"; }
} // namespace agent
