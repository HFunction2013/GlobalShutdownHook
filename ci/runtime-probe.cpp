// CI-only, non-CRITICAL probe for the Auxiliary user-mode IOCTL contract.
// Never issues a shutdown or power action.
#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstring>
#include "../driver/GlobalShutdownHook/gsh_common.h"
#include "../driver/Auxiliary/Auxiliary.h"

static bool SendAux(DWORD code, void* input = nullptr, DWORD inputSize = 0) {
    HANDLE device = CreateFileW(AUX_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (device == INVALID_HANDLE_VALUE) {
        std::fprintf(stderr, "Open Auxiliary failed: %lu\n", GetLastError());
        return false;
    }
    DWORD returned = 0;
    BOOL ok = DeviceIoControl(device, code, input, inputSize, nullptr, 0, &returned, nullptr);
    DWORD error = GetLastError();
    CloseHandle(device);
    if (!ok) std::fprintf(stderr, "Auxiliary IOCTL %lu failed: %lu\n", code, error);
    return ok != FALSE;
}

static bool IsProcessVisible(DWORD pid) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    bool found = false;
    for (BOOL more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
        if (entry.th32ProcessID == pid) { found = true; break; }
    }
    CloseHandle(snapshot);
    return found;
}

int main(int argc, char** argv) {
    const DWORD pid = GetCurrentProcessId();
    const char* test = argc > 1 ? argv[1] : "all";
    if (std::strcmp(test, "unload-stage") == 0) {
        HANDLE device = CreateFileW(AUX_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (device == INVALID_HANDLE_VALUE) {
            std::printf("Unload stage query open failed: %lu\n", GetLastError());
            return 1;
        }
        ULONG stage = 0;
        DWORD returned = 0;
        BOOL ok = DeviceIoControl(device, IOCTL_AUX_GET_UNLOAD_STAGE, nullptr, 0,
                                  &stage, sizeof(stage), &returned, nullptr);
        DWORD error = GetLastError();
        CloseHandle(device);
        std::printf("Unload stage: %lu (driver=%lu, KHook::Stop=%lu), ok=%d, error=%lu\n",
                    stage, stage / 100, stage % 100, ok, error);
        return ok ? 0 : 1;
    }
    const bool doPpl = std::strcmp(test, "all") == 0 || std::strcmp(test, "ppl") == 0;
    const bool doDkom = std::strcmp(test, "all") == 0 || std::strcmp(test, "dkom") == 0;
    const bool doTerminate = std::strcmp(test, "all") == 0 || std::strcmp(test, "terminate") == 0;
    int failures = 0;

    if (doPpl) {
    AUX_PROTECTION_INPUT protection = { (HANDLE)(ULONG_PTR)pid, AUX_PROTECTION_LEVEL_WINTCB };
    bool pplSet = SendAux(IOCTL_AUX_SET_PROTECTION, &protection, sizeof(protection));
    PROCESS_PROTECTION_LEVEL_INFORMATION protectionInfo = {};
    bool queryProtected = GetProcessInformation(GetCurrentProcess(), ProcessProtectionLevelInfo,
                                                &protectionInfo, sizeof(protectionInfo)) != FALSE;
    bool effectivePpl = queryProtected && protectionInfo.ProtectionLevel == PROTECTION_LEVEL_WINTCB_LIGHT;
    std::printf("PPL WinTcb set/read-back: %s; GetProcessInformation: %s (0x%08lX)\n",
                pplSet ? "PASS" : "FAIL", effectivePpl ? "WINTCB_LIGHT" : "UNEXPECTED",
                protectionInfo.ProtectionLevel);
    if (!pplSet || !effectivePpl) ++failures;
    protection.ProtectionLevel = AUX_PROTECTION_LEVEL_NONE;
    bool pplCleared = SendAux(IOCTL_AUX_SET_PROTECTION, &protection, sizeof(protection));
    protectionInfo = {};
    bool queryCleared = GetProcessInformation(GetCurrentProcess(), ProcessProtectionLevelInfo,
                                              &protectionInfo, sizeof(protectionInfo)) != FALSE;
    bool effectiveNone = queryCleared && protectionInfo.ProtectionLevel == PROTECTION_LEVEL_NONE;
    std::printf("PPL restore/read-back: %s; GetProcessInformation: %s (0x%08lX)\n",
                pplCleared ? "PASS" : "FAIL", effectiveNone ? "NONE" : "UNEXPECTED",
                protectionInfo.ProtectionLevel);
    if (!pplCleared || !effectiveNone) ++failures;
    }

    if (doDkom) {
    AUX_HIDE_INPUT hide = { (HANDLE)(ULONG_PTR)pid };
    bool hideRequest = SendAux(IOCTL_AUX_HIDE_PROCESS, &hide, sizeof(hide));
    bool hidden = hideRequest && !IsProcessVisible(pid);
    std::printf("DKOM hidden from snapshot: %s\n", hidden ? "PASS" : "FAIL");
    if (!hidden) ++failures;
    bool unhideRequest = SendAux(IOCTL_AUX_UNHIDE_PROCESS, &hide, sizeof(hide));
    bool restored = unhideRequest && IsProcessVisible(pid);
    std::printf("DKOM restored to snapshot: %s\n", restored ? "PASS" : "FAIL");
    if (!restored) ++failures;
    }

    if (doTerminate) {
    // Use a disposable non-critical child as the registered BgSrv stand-in.
    // Use a disposable non-critical child as the registered BgSrv stand-in.
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    WCHAR command[] = L"cmd.exe /c ping -n 30 127.0.0.1 >nul";
    if (!CreateProcessW(nullptr, command, nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        std::fprintf(stderr, "Create child failed: %lu\n", GetLastError());
        return failures + 1;
    }
    CloseHandle(pi.hThread);
    AUX_HIDE_INPUT child = { (HANDLE)(ULONG_PTR)pi.dwProcessId };
    bool registered = SendAux(IOCTL_AUX_SET_BGSRV_PID, &child, sizeof(child));
    HANDLE target = OpenProcess(PROCESS_TERMINATE, FALSE, pi.dwProcessId);
    bool terminated = target && TerminateProcess(target, 1);
    DWORD terminateError = GetLastError();
    bool blocked = registered && target && !terminated && terminateError == ERROR_ACCESS_DENIED;
    std::printf("NtTerminateProcess blocked with ACCESS_DENIED: %s (error=%lu)\n",
                blocked ? "PASS" : "FAIL", terminateError);
    if (!blocked) ++failures;

    // Open the legitimate cleanup window, then prove the child can terminate.
    SendAux(IOCTL_AUX_SET_QUITTING);
    if (target && !terminated) TerminateProcess(target, 1);
    if (target) CloseHandle(target);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hProcess);
    }
    std::printf("CI runtime probe failures: %d\n", failures);
    return failures;
}
