#pragma once
namespace panel {
// Default panel entry point. Starting the binary with no arguments brings the
// panel up; management subcommands are handled here as well.
int runPanel(int argc, char **argv);
} // namespace panel
