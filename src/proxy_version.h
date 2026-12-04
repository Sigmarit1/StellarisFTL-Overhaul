#pragma once

// Loads the real System32 version.dll once and fills the stub targets.
// Safe to call from any thread, any number of times.
extern "C" void ResolveVersionExports();

// True after the real version.dll was loaded.
bool ProxyVersionResolved();
