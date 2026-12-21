#pragma once

namespace panel {
int runPanel(int argc, char **argv);
// Async-signal-safe wakeup for the panel main loop on SIGINT/SIGTERM.
void notifyStopFromSignal() noexcept;
} // namespace panel
