// SPDX-License-Identifier: Apache-2.0

// The entire file body — including the #includes — is wrapped in _WIN32 so
// the translation unit is empty on Linux: verify.sh runs clang-tidy over
// every src/*.cpp and <windows.h> does not exist on this host. An empty TU
// passes the naming gate; the definitions below compile only under MSVC on
// the Windows CI job, where CMake selects this file under WIN32.
#ifdef _WIN32

#include "windows10_probe.hpp"

#include <windows.h>

namespace synsight::windows10 {

Windows10Probe probe_windows10() noexcept {
  Windows10Probe probe;
  HANDLE token = nullptr;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) != 0) {
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation),
                            &size) != 0) {
      probe.token_query_ok = true;
      probe.elevated = elevation.TokenIsElevated != 0;
    }
    CloseHandle(token);
  }
  // Stream support is measured from the ambient token (windows-v2 design.md
  // Decision 5): elevated AND the token query succeeded; unknown elevation
  // never claims support.
  probe.stream_supported =
      stream_supported_from_elevation(probe.token_query_ok, probe.elevated);
  // IP Helper availability (task 2.2): the extended-table entry points
  // resolve from iphlpapi.dll. Deterministic and privilege-independent —
  // unlike a live sizing call, which would conflate "API exists" with
  // "caller may enumerate" (ERROR_ACCESS_DENIED is also a well-formed
  // answer). iphlpapi.dll is a known DLL on the 1809+ floor (ADR-0018),
  // already loaded through the import table, so this cannot realistically
  // fail; the live truth is task 4.3.
  const HMODULE module = GetModuleHandleW(L"iphlpapi.dll");
  probe.iphlp_available =
      module != nullptr &&
      GetProcAddress(module, "GetExtendedTcpTable") != nullptr &&
      GetProcAddress(module, "GetExtendedUdpTable") != nullptr;
  return probe;
}

}  // namespace synsight::windows10

#endif  // _WIN32
