#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <intrin.h>

#pragma comment(lib, "wintrust.lib")

// 1. Verify an on-disk file's Authenticode trust chain without loading the file.
extern "C" __declspec(dllexport) BOOL WINAPI VerifyFileSignature(
    const wchar_t* file_path,
    LONG* status_code) {
    if (status_code != nullptr) {
        *status_code = ERROR_INVALID_PARAMETER;
    }
    if (file_path == nullptr || file_path[0] == L'\0') {
        return FALSE;
    }

    WINTRUST_FILE_INFO file_info = {};
    file_info.cbStruct = sizeof(WINTRUST_FILE_INFO);
    file_info.pcwszFilePath = file_path;

    WINTRUST_DATA trust_data = {};
    trust_data.cbStruct = sizeof(WINTRUST_DATA);
    trust_data.dwUIChoice = WTD_UI_NONE;
    trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
    trust_data.dwUnionChoice = WTD_CHOICE_FILE;
    trust_data.pFile = &file_info;
    trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
    trust_data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG result = static_cast<LONG>(
        WinVerifyTrust(nullptr, &policy, &trust_data));

    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &trust_data);

    if (status_code != nullptr) {
        *status_code = result;
    }
    return result == ERROR_SUCCESS ? TRUE : FALSE;
}

// 2. Detect user-mode or remote debuggers attached to the scanner.
extern "C" __declspec(dllexport) int WINAPI CheckDebuggerPresent() {
    BOOL remote_dbg = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote_dbg);
    return (IsDebuggerPresent() || remote_dbg) ? 1 : 0;
}

// 3. Measure average CPUID latency using RDTSC to detect hypervisor VM-Exits.
extern "C" __declspec(dllexport) unsigned long long WINAPI MeasureCpuidLatency() {
    int cpu_info[4] = {0};
    unsigned long long total_cycles = 0;
    const int iterations = 100;

    for (int i = 0; i < iterations; ++i) {
        _mm_lfence();
        unsigned long long start = __rdtsc();
        __cpuid(cpu_info, 0);
        _mm_lfence();
        unsigned long long end = __rdtsc();
        total_cycles += (end - start);
    }
    return total_cycles / iterations;
}