#pragma once
namespace panel::pq {

// Separate the apply ordering from platform-specific filesystem/daemon
// operations so failure paths can be tested without touching a real sshd.
enum class SshApplyStage { Applied, Write, Validate, EffectiveBeforeReload, Reload, EffectiveAfterReload };
struct SshApplyResult {
  SshApplyStage stage;
  bool restored;
};

template<class Write, class Validate, class Verify, class Reload, class Restore>
SshApplyResult applySshPolicyTransaction(Write write, Validate validate, Verify verify, Reload reload, Restore restore) {
  auto reject = [&](SshApplyStage stage, bool daemonMayHaveChanged) {
    return SshApplyResult{stage, restore(daemonMayHaveChanged)};
  };
  if (!write()) return reject(SshApplyStage::Write, false);
  if (!validate()) return reject(SshApplyStage::Validate, false);
  if (!verify()) return reject(SshApplyStage::EffectiveBeforeReload, false);
  if (!reload()) return reject(SshApplyStage::Reload, true);
  if (!verify()) return reject(SshApplyStage::EffectiveAfterReload, true);
  return {SshApplyStage::Applied, false};
}
} // namespace panel::pq
