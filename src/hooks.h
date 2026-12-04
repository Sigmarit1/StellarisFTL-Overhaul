#pragma once

namespace ftl::hooks {

// Finds all known game functions by signature, logs the results and installs the
// enabled hooks. Returns false if a required signature is missing (no hooks are
// installed in that case).
// dry_run = true (unknown exe build): only scan signatures and check the byte
// patterns the DLL relies on, log the results, install nothing.
bool Install(bool dry_run = false);

// Logs counters of the FTL rules (searches with rules, removed bypass exits).
void LogStats();

// The game's main (UI) thread: short-lived path search cache is used only there.
void SetMainThreadId(unsigned long id);

}  // namespace ftl::hooks
