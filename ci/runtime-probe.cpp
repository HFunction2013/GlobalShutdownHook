// CI-only, non-CRITICAL probe for the Auxiliary user-mode IOCTL contract.
// Never issues a shutdown or power action.
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <winsvc.h>
#include <cstdio>
#include <cstring>
#include <cstdarg>
#include <string>
#include <intrin.h>
#include <cstdlib>
#include "../driver/GlobalShutdownHook/gsh_common.h"
#include "../driver/Auxiliary/Auxiliary.h"


static std::wstring Widen(const char* s) {
    if (!s) return std::wstring();
    int len = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
    if (len <= 1) return std::wstring();
    std::wstring out(len - 1, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s, -1, &out[0], len - 1);
    return out;
}

// Fire-and-forget issue comment. Never waits on the child, so a blocked
// network/timer path cannot freeze the probe.
static void SpawnGhComment(int issue, const std::string& message) {
    std::string clean;
    for (unsigned char c : message) {
        if (c == '\r' || c == '\n') clean.push_back(' ');
        else if (c == '"') clean.push_back('\'');
        else if (c < 0x20) continue;
        else clean.push_back((char)c);
    }
    if (clean.size() > 900) clean.resize(900);
    std::string cmdStr = "gh.exe issue comment " + std::to_string(issue) +
        " --repo HFunction2013/GlobalShutdownHook --body \"" + clean + "\"";
    std::wstring cmd = Widen(cmdStr.c_str());
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    wchar_t ghPath[MAX_PATH] = {};
    wchar_t appBuffer[MAX_PATH] = {};
    LPCWSTR appName = nullptr;
    DWORD ghLen = GetEnvironmentVariableW(L"GH_EXE", ghPath, MAX_PATH);
    if (ghLen > 0 && ghLen < MAX_PATH) {
        wcscpy_s(appBuffer, ghPath);
        appName = appBuffer;
    }
    if (CreateProcessW(appName, &cmd[0], nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static void LogIssue(int issue, const char* fmt, ...) {
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    std::printf("%s\n", buf);
    std::fflush(stdout);
    if (issue > 0) SpawnGhComment(issue, buf);
}

static bool ReadRegDword(const wchar_t* name, DWORD* value) {
    DWORD data = 0, size = sizeof(data), type = 0;
    LONG rc = RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\GlobalShutdownHook",
                           name, RRF_RT_REG_DWORD, &type, &data, &size);
    if (rc != ERROR_SUCCESS) return false;
    *value = data;
    return true;
}

static bool ReadRegQword(const wchar_t* name, unsigned long long* value) {
    unsigned long long data = 0;
    DWORD size = sizeof(data), type = 0;
    LONG rc = RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\GlobalShutdownHook",
                           name, RRF_RT_REG_QWORD | RRF_RT_REG_BINARY | RRF_RT_REG_DWORD,
                           &type, &data, &size);
    if (rc != ERROR_SUCCESS) return false;
    *value = data;
    return true;
}

static std::string FormatSnapshot() {
    DWORD unload = 0xFFFFFFFF, kstop = 0xFFFFFFFF;
    unsigned long long before = 0, after = 0, delta = 0, lock = 0, lockVal = 0, c1 = 0, c2 = 0;
    bool hu = ReadRegDword(L"AuxiliaryDriverUnloadStage", &unload);
    bool hk = ReadRegDword(L"AuxiliaryKHookStopStage", &kstop);
    bool hb = ReadRegQword(L"AuxQpcBefore", &before);
    bool ha = ReadRegQword(L"AuxQpcAfter", &after);
    bool hd = ReadRegQword(L"AuxQpcDelta", &delta);
    bool hl = ReadRegQword(L"AuxLockAddress", &lock);
    bool hv = ReadRegQword(L"AuxLockValue", &lockVal);
    bool h1 = ReadRegQword(L"AuxLockCandidate1", &c1);
    bool h2 = ReadRegQword(L"AuxLockCandidate2", &c2);
    char buf[1024];
    std::snprintf(buf, sizeof(buf),
        "stage: unload=%s%lu kstop=%s%lu qpc(before=%s%llX after=%s%llX delta=%s%lld) lock(addr=%s%llX val=%s%llX c1=%s%llX c2=%s%llX)",
        hu ? "" : "?", hu ? unload : 0, hk ? "" : "?", hk ? kstop : 0,
        hb ? "" : "?", hb ? before : 0, ha ? "" : "?", ha ? after : 0,
        hd ? "" : "?", hd ? (long long)delta : 0,
        hl ? "" : "?", hl ? lock : 0, hv ? "" : "?", hv ? lockVal : 0,
        h1 ? "" : "?", h1 ? c1 : 0, h2 ? "" : "?", h2 ? c2 : 0);
    return buf;
}

static int WatchUnloadProcess(DWORD scPid, int timeoutSeconds, const char* logPath) {
    const unsigned long long cyclesPerSecond = 2500000000ULL;
    HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, scPid);
    FILE* logFile = nullptr;
    if (logPath && *logPath) {
        fopen_s(&logFile, logPath, "a");
    }
    auto emit = [&](const std::string& line) {
        std::printf("%s\n", line.c_str());
        std::fflush(stdout);
        if (logFile) { std::fprintf(logFile, "%s\n", line.c_str()); std::fflush(logFile); }
    };

    unsigned long long start = __rdtsc();
    unsigned long long last = start;
    unsigned long long lastEmit = 0;
    DWORD lastUnload = 0xFFFFFFFF, lastKstop = 0xFFFFFFFF;
    emit("Unload watchdog start: " + FormatSnapshot());
    for (;;) {
        unsigned long long now = __rdtsc();
        DWORD unload = 0xFFFFFFFF, kstop = 0xFFFFFFFF;
        ReadRegDword(L"AuxiliaryDriverUnloadStage", &unload);
        ReadRegDword(L"AuxiliaryKHookStopStage", &kstop);
        bool exited = process && WaitForSingleObject(process, 0) == WAIT_OBJECT_0;
        DWORD exitCode = 0;
        if (exited) GetExitCodeProcess(process, &exitCode);

        bool changed = (unload != lastUnload || kstop != lastKstop);
        if (changed || (now - lastEmit) > cyclesPerSecond / 2) {
            char head[160];
            double elapsed = double(now - start) / double(cyclesPerSecond ? cyclesPerSecond : 2500000000ULL);
            std::snprintf(head, sizeof(head), "Unload diag t=%.1fs exited=%d exit=%lu ", elapsed, exited ? 1 : 0, exitCode);
            emit(std::string(head) + FormatSnapshot());
            lastEmit = now;
            lastUnload = unload;
            lastKstop = kstop;
        }
        if (exited) {
            char head[160];
            std::snprintf(head, sizeof(head), "Unload watchdog: sc stop exited exit=%lu ", exitCode);
            emit(std::string(head) + FormatSnapshot());
            if (logFile) std::fclose(logFile);
            return exitCode == 0 ? 0 : 1;
        }
        unsigned long long timeoutCycles =
            (unsigned long long)timeoutSeconds * (cyclesPerSecond ? cyclesPerSecond : 2500000000ULL);
        if (now - start > timeoutCycles) {
            emit("Unload watchdog TIMEOUT after bounded wait: " + FormatSnapshot());
            if (logFile) std::fclose(logFile);
            return 124;
        }
        if ((now - last) < 200000) {
            for (volatile int spin = 0; spin < 1000; ++spin) {}
        } else {
            last = now;
            SwitchToThread();
        }
    }
}


static int WatchUnloadRegistry(int timeoutSeconds, const char* logPath) {
    const unsigned long long cyclesPerSecond = 2500000000ULL;
    FILE* logFile = nullptr;
    if (logPath && *logPath) fopen_s(&logFile, logPath, "a");
    auto emit = [&](const std::string& line) {
        std::printf("%s\n", line.c_str());
        std::fflush(stdout);
        if (logFile) { std::fprintf(logFile, "%s\n", line.c_str()); std::fflush(logFile); }
    };

    unsigned long long start = __rdtsc();
    unsigned long long lastEmit = 0;
    DWORD lastUnload = 0xFFFFFFFF, lastKstop = 0xFFFFFFFF;
    emit("Unload registry watchdog armed");
    emit("Unload watchdog start: " + FormatSnapshot());
    for (;;) {
        unsigned long long now = __rdtsc();
        DWORD unload = 0xFFFFFFFF, kstop = 0xFFFFFFFF;
        ReadRegDword(L"AuxiliaryDriverUnloadStage", &unload);
        ReadRegDword(L"AuxiliaryKHookStopStage", &kstop);
        bool changed = (unload != lastUnload || kstop != lastKstop);
        if (changed || (now - lastEmit) > cyclesPerSecond / 2) {
            char head[160];
            double elapsed = double(now - start) / double(cyclesPerSecond);
            std::snprintf(head, sizeof(head), "Unload diag t=%.1fs ", elapsed);
            emit(std::string(head) + FormatSnapshot());
            lastEmit = now;
            lastUnload = unload;
            lastKstop = kstop;
        }
        if (unload == 3) {
            emit("Unload watchdog: driver unload stage 3 reached");
            if (logFile) std::fclose(logFile);
            return 0;
        }
        unsigned long long timeoutCycles = (unsigned long long)timeoutSeconds * cyclesPerSecond;
        if (now - start > timeoutCycles) {
            emit("Unload watchdog TIMEOUT after bounded wait: " + FormatSnapshot());
            if (logFile) std::fclose(logFile);
            return 124;
        }
        for (volatile int spin = 0; spin < 5000; ++spin) {}
        SwitchToThread();
    }
}

static bool SendAux(DWORD code, void* input = nullptr, DWORD inputSize = 0, bool quiet = false) {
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
    if (!ok && !quiet) std::fprintf(stderr, "Auxiliary IOCTL %lu failed: %lu\n", code, error);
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

static bool QueryDkomDiag() {
    HANDLE device = CreateFileW(AUX_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (device == INVALID_HANDLE_VALUE) {
        LogIssue(15, "DKOM diag open failed: %lu", GetLastError());
        return false;
    }
    AUX_DKOM_DIAG diag = {};
    DWORD returned = 0;
    BOOL ok = DeviceIoControl(device, IOCTL_AUX_GET_DKOM_DIAG, nullptr, 0,
                              &diag, sizeof(diag), &returned, nullptr);
    DWORD error = GetLastError();
    CloseHandle(device);
    LogIssue(15, "DKOM diag ok=%d error=%lu ready=%lu lock=%llX value=%llX candidates=%lu c1=%llX c2=%llX linksOffset=%ld",
                ok, error, diag.LockReady, diag.LockAddress, diag.LockValue,
                diag.CandidateCount, diag.Candidate1, diag.Candidate2, diag.LinksOffset);
    LogIssue(15, "DKOM resolver rawLea=%lu raw1=%llX flags=%lX raw2=%llX flags=%lX ntBase=%llX ntSize=%llX",
                diag.RawLeaCount, diag.RawLea1, diag.RawLea1Flags,
                diag.RawLea2, diag.RawLea2Flags, diag.NtBase, diag.NtSize);
    LogIssue(15, "DKOM api stage=%lu PsGetNextProcess=%llX Ex=%llX Thread=%llX acq=%llX rel=%llX",
                diag.ResolveStage, diag.PsNextProcessAddress, diag.PsNextProcessExAddress,
                diag.PsNextProcessThreadAddress, diag.AcquireAddress, diag.ReleaseAddress);
    LogIssue(15, "DKOM serviceTable=%llX entry=%X candFlags=%lu cand1=%llX cand2=%llX sharedAcq=%llX sharedRel=%llX scanLeas=%lu lea1=%llX/%lX lea2=%llX/%lX",
                diag.ServiceTable, diag.ServiceEntryRaw, diag.ServiceCandFlags,
                diag.ServiceCand1, diag.ServiceCand2, diag.SharedAcquireAddress,
                diag.SharedReleaseAddress, diag.ServiceScanLeaCount,
                diag.ServiceScanLea1, diag.ServiceScanLea1Flags,
                diag.ServiceScanLea2, diag.ServiceScanLea2Flags);
    LogIssue(15, "DKOM serviceExtra secRva=%lX secChars=%lX raw0=%X raw1=%X raw2=%X raw3=%X cand3=%llX call1=%llX call2=%llX",
                diag.ServiceSectionRva, diag.ServiceSectionChars, diag.ServiceRaw0, diag.ServiceRaw1,
                diag.ServiceRaw2, diag.ServiceRaw3, diag.ServiceCand3, diag.ServiceFnCall1, diag.ServiceFnCall2);
    {
        char bbuf[512];
        int pos = std::snprintf(bbuf, sizeof(bbuf), "DKOM ServiceFn bytes:");
        for (int i = 0; i < 8 && pos < (int)sizeof(bbuf) - 24; ++i)
            pos += std::snprintf(bbuf + pos, sizeof(bbuf) - pos, " %016llX", diag.ServiceFnBytes[i]);
        LogIssue(15, "%s", bbuf);
    }
    LogIssue(15, "DKOM NtGetNextProcess=%llX leaCount=%lu callCount=%lu",
                diag.NtNextProcessAddress, diag.NtNextLeaCount, diag.NtNextCallCount);
    for (ULONG i = 0; i < diag.NtNextLeaCount && i < 8; ++i)
        LogIssue(15, "DKOM NtNext LEA[%lu]=%llX flags=%lX", i, diag.NtNextLea[i], diag.NtNextLeaFlags[i]);
    for (ULONG i = 0; i < diag.NtNextCallCount && i < 8; ++i)
        LogIssue(15, "DKOM NtNext CALL[%lu]=%llX", i, diag.NtNextCalls[i]);
    {
        char bbuf[512];
        int pos = std::snprintf(bbuf, sizeof(bbuf), "DKOM NtNext bytes:");
        for (int i = 0; i < 16 && pos < (int)sizeof(bbuf) - 24; ++i)
            pos += std::snprintf(bbuf + pos, sizeof(bbuf) - pos, " %016llX", diag.NtNextBytes[i]);
        LogIssue(15, "%s", bbuf);
    }
    {
        char bbuf[512];
        int pos = std::snprintf(bbuf, sizeof(bbuf), "DKOM PsGetNextProcess bytes:");
        for (int i = 0; i < 8 && pos < (int)sizeof(bbuf) - 24; ++i)
            pos += std::snprintf(bbuf + pos, sizeof(bbuf) - pos, " %016llX", diag.FunctionBytes[i]);
        LogIssue(15, "%s", bbuf);
    }
    return ok != FALSE;
}

static LONG TryDirectAuxiliaryUnload(void) {
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        TOKEN_PRIVILEGES tp = {};
        tp.PrivilegeCount = 1;
        if (LookupPrivilegeValueW(nullptr, L"SeLoadDriverPrivilege", &tp.Privileges[0].Luid)) {
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        }
        CloseHandle(token);
    }
    typedef NTSTATUS (NTAPI *PNtUnloadDriver)(PUNICODE_STRING);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    PNtUnloadDriver fn = ntdll ? (PNtUnloadDriver)GetProcAddress(ntdll, "NtUnloadDriver") : nullptr;
    if (!fn) return (LONG)0xC0000002L;
    static const wchar_t servicePath[] =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\GshCiAuxiliary";
    UNICODE_STRING serviceName;
    serviceName.Buffer = (PWSTR)servicePath;
    serviceName.Length = (USHORT)((sizeof(servicePath) / sizeof(servicePath[0]) - 1) * sizeof(wchar_t));
    serviceName.MaximumLength = (USHORT)(serviceName.Length + sizeof(wchar_t));
    return (LONG)fn(&serviceName);
}

static bool AuxiliaryDevicePresent(DWORD* openError) {
    HANDLE device = CreateFileW(AUX_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (device != INVALID_HANDLE_VALUE) {
        CloseHandle(device);
        *openError = 0;
        return true;
    }
    *openError = GetLastError();
    return false;
}

static int RunGshAuthTest() {
    HANDLE device = CreateFileW(GSH_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (device == INVALID_HANDLE_VALUE) {
        std::printf("GSH auth test: open failed error=%lu FAIL\n", GetLastError());
        return 1;
    }
    auto send = [&](DWORD code, void* input, DWORD inputSize, DWORD* error) -> bool {
        DWORD returned = 0;
        BOOL ok = DeviceIoControl(device, code, input, inputSize, nullptr, 0, &returned, nullptr);
        if (error) *error = ok ? 0 : GetLastError();
        return ok != FALSE;
    };
    int failures = 0;
    DWORD err = 0;
    bool unhookNoPwd = send(IOCTL_GSH_UNHOOK_ALL, nullptr, 0, &err);
    std::printf("GSH unhook without password rejected: %s (error=%lu)\n",
                !unhookNoPwd ? "PASS" : "FAIL", err);
    if (unhookNoPwd) ++failures;
    WCHAR wrong[] = L"wrong-password";
    bool unhookWrongPwd = send(IOCTL_GSH_UNHOOK_ALL, wrong, sizeof(wrong), &err);
    std::printf("GSH unhook with wrong password rejected: %s (error=%lu)\n",
                !unhookWrongPwd ? "PASS" : "FAIL", err);
    if (unhookWrongPwd) ++failures;
    bool exitNoPwd = send(IOCTL_GSH_REQUEST_EXIT, nullptr, 0, &err);
    std::printf("GSH request_exit without password rejected: %s (error=%lu)\n",
                !exitNoPwd ? "PASS" : "FAIL", err);
    if (exitNoPwd) ++failures;
    bool exitWrongPwd = send(IOCTL_GSH_REQUEST_EXIT, wrong, sizeof(wrong), &err);
    std::printf("GSH request_exit with wrong password rejected: %s (error=%lu)\n",
                !exitWrongPwd ? "PASS" : "FAIL", err);
    if (exitWrongPwd) ++failures;
    WCHAR defaultPwd[] = L"FuckingShit";
    bool verifyGood = send(IOCTL_GSH_VERIFY_PASS, defaultPwd, sizeof(defaultPwd), &err);
    std::printf("GSH verify default password accepted: %s (error=%lu)\n",
                verifyGood ? "PASS" : "FAIL", err);
    if (!verifyGood) ++failures;
    bool verifyWrong = send(IOCTL_GSH_VERIFY_PASS, wrong, sizeof(wrong), &err);
    std::printf("GSH verify wrong password rejected: %s (error=%lu)\n",
                !verifyWrong ? "PASS" : "FAIL", err);
    if (verifyWrong) ++failures;
    GSH_LOCK_STATUS lockStatus = {};
    DWORD returned = 0;
    BOOL queryOk = DeviceIoControl(device, IOCTL_GSH_QUERY_LOCK_STATUS, nullptr, 0,
                                   &lockStatus, sizeof(lockStatus), &returned, nullptr);
    bool exitNotRequested = queryOk && lockStatus.Reserved[0] == 0;
    std::printf("GSH exit not requested by failed auth: %s (query_ok=%d state=%lu)\n",
                exitNotRequested ? "PASS" : "FAIL", queryOk ? 1 : 0,
                (unsigned long)lockStatus.Reserved[0]);
    if (!exitNotRequested) ++failures;
    CloseHandle(device);
    std::printf("GSH auth test failures: %d\n", failures);
    return failures == 0 ? 0 : 1;
}

static int RunUnloadCycle(int timeoutSeconds, const char* logPath) {
    const unsigned long long cyclesPerSecond = 2500000000ULL;
    FILE* logFile = nullptr;
    if (logPath && *logPath) fopen_s(&logFile, logPath, "a");
    auto emit = [&](const std::string& line) {
        std::printf("%s\n", line.c_str());
        std::fflush(stdout);
        if (logFile) { std::fprintf(logFile, "%s\n", line.c_str()); std::fflush(logFile); }
    };
    auto finish = [&](int code) {
        if (logFile) { std::fclose(logFile); logFile = nullptr; }
        return code;
    };
    emit("Unload cycle: start");
    /* Never call ControlService on this thread and never read the registry from
     * the polling loop: a hung DriverUnload may hold the registry lock, and a
     * blocking RegGetValueW would mask our own timeout. */
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    wchar_t cmd[] = L"sc.exe stop GshCiAuxiliary";
    unsigned long long start = __rdtsc();
    for (int attempt = 1; attempt <= 3; ++attempt) {
        char ab[128];
        std::snprintf(ab, sizeof(ab), "Unload cycle: attempt %d", attempt);
        emit(ab);
        PROCESS_INFORMATION pi = {};
        BOOL launched = CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE,
                                       CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
        if (!launched) {
            char b[128]; std::snprintf(b, sizeof(b), "Unload cycle: CreateProcess sc failed err=%lu", GetLastError());
            emit(b); return finish(2);
        }
        if (pi.hThread) CloseHandle(pi.hThread);
        emit("Unload cycle: sc stop child launched");
        unsigned long long lastEmit = __rdtsc();
        DWORD childCode = 0;
        bool childExited = false;
        for (;;) {
            unsigned long long now = __rdtsc();
            childExited = WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0;
            if (childExited) GetExitCodeProcess(pi.hProcess, &childCode);
            if (childExited) {
                char b[220]; std::snprintf(b, sizeof(b),
                    "Unload cycle: attempt %d child exited code=%lu elapsed=%.1fs",
                    attempt, childCode, double(now - start) / double(cyclesPerSecond));
                emit(b);
                break;
            }
            if ((now - lastEmit) > cyclesPerSecond * 2) {
                char head[220];
                double elapsed = double(now - start) / double(cyclesPerSecond);
                std::snprintf(head, sizeof(head),
                    "Unload cycle t=%.1fs childExited=0", elapsed);
                emit(head);
                lastEmit = now;
            }
            if (now - start > (unsigned long long)timeoutSeconds * cyclesPerSecond) {
                char b[220]; std::snprintf(b, sizeof(b),
                    "Unload cycle: TIMEOUT childExited=0 elapsed=%.1fs", double(now - start) / double(cyclesPerSecond));
                emit(b);
                TerminateProcess(pi.hProcess, 124);
                CloseHandle(pi.hProcess);
                return finish(124);
            }
            for (volatile int spin = 0; spin < 20000; ++spin) {}
            SwitchToThread();
        }
        CloseHandle(pi.hProcess);
        if (childCode != 0) {
            DWORD openError = 0;
            if (!AuxiliaryDevicePresent(&openError)) {
                char vb[200]; std::snprintf(vb, sizeof(vb),
                    "Unload cycle: device removed (open error=%lu) PASS", openError);
                emit(vb);
                return finish(0);
            }
            for (volatile int spin = 0; spin < 500000; ++spin) {}
            SwitchToThread();
            continue;
        }
        DWORD openError = 0;
        if (AuxiliaryDevicePresent(&openError)) {
            emit("Unload cycle: device still present after stop request; trying direct unload");
            LONG directStatus = TryDirectAuxiliaryUnload();
            char db[160]; std::snprintf(db, sizeof(db),
                "Unload cycle: direct NtUnloadDriver status=0x%08lX", (unsigned long)directStatus);
            emit(db);
            if (!AuxiliaryDevicePresent(&openError)) {
                char vb[200]; std::snprintf(vb, sizeof(vb),
                    "Unload cycle: device removed (open error=%lu) PASS", openError);
                emit(vb);
                return finish(0);
            }
            emit("Unload cycle: device still present after direct unload; retrying");
            for (volatile int spin = 0; spin < 500000; ++spin) {}
            SwitchToThread();
            continue;
        }
        char vb[200]; std::snprintf(vb, sizeof(vb),
            "Unload cycle: device removed (open error=%lu) PASS", openError);
        emit(vb);
        return finish(0);
    }
    emit("Unload cycle: FAIL after retries");
    return finish(1);
}

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    const DWORD pid = GetCurrentProcessId();
    const char* test = argc > 1 ? argv[1] : "all";
    if (std::strcmp(test, "gsh-auth") == 0) {
        return RunGshAuthTest();
    }
    if (std::strcmp(test, "unload-cycle") == 0) {
        int timeout = argc > 2 ? std::atoi(argv[2]) : 30;
        const char* logPath = argc > 3 ? argv[3] : nullptr;
        return RunUnloadCycle(timeout, logPath);
    }
    if (std::strcmp(test, "spin-wait") == 0) {
        int seconds = argc > 2 ? std::atoi(argv[2]) : 5;
        unsigned long long cycles = (unsigned long long)seconds * 2500000000ULL;
        unsigned long long start = __rdtsc();
        while ((__rdtsc() - start) < cycles) { for (volatile int spin = 0; spin < 10000; ++spin) {} SwitchToThread(); }
        std::printf("spin-wait done\n");
        return 0;
    }
    if (std::strcmp(test, "watch-unload-reg") == 0) {
        int timeout = argc > 2 ? std::atoi(argv[2]) : 30;
        const char* logPath = argc > 3 ? argv[3] : nullptr;
        return WatchUnloadRegistry(timeout, logPath);
    }
    if (std::strcmp(test, "watch-unload") == 0) {
        if (argc < 3) { std::fprintf(stderr, "watch-unload requires sc process id\n"); return 2; }
        DWORD scPid = (DWORD)std::strtoul(argv[2], nullptr, 10);
        int timeout = argc > 3 ? std::atoi(argv[3]) : 30;
        const char* logPath = argc > 4 ? argv[4] : nullptr;
        return WatchUnloadProcess(scPid, timeout, logPath);
    }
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
    QueryDkomDiag();
    AUX_HIDE_INPUT hide = { (HANDLE)(ULONG_PTR)pid };
    for (int iteration = 0; iteration < 5; ++iteration) {
        LogIssue(15, "DKOM iteration %d: before hide IOCTL\n", iteration + 1);
        bool hideRequest = SendAux(IOCTL_AUX_HIDE_PROCESS, &hide, sizeof(hide));
        LogIssue(15, "DKOM iteration %d: hide IOCTL returned %d; before snapshot\n", iteration + 1, hideRequest);
        bool hidden = hideRequest && !IsProcessVisible(pid);
        LogIssue(15, "DKOM iteration %d: hidden snapshot returned %d; before unhide IOCTL\n", iteration + 1, hidden);
        bool unhideRequest = SendAux(IOCTL_AUX_UNHIDE_PROCESS, &hide, sizeof(hide));
        LogIssue(15, "DKOM iteration %d: unhide IOCTL returned %d; before snapshot\n", iteration + 1, unhideRequest);
        bool restored = unhideRequest && IsProcessVisible(pid);
        LogIssue(15, "DKOM iteration %d: restored snapshot returned %d\n", iteration + 1, restored);
        LogIssue(15, "DKOM iteration %d: hide=%s restore=%s\n", iteration + 1,
                    hidden ? "PASS" : "FAIL", restored ? "PASS" : "FAIL");
        if (!hidden || !restored) ++failures;
    }

    // Keep a target hidden while unrelated processes exit, then restore it.
    STARTUPINFOW dkomSi = {};
    dkomSi.cb = sizeof(dkomSi);
    PROCESS_INFORMATION dkomPi = {};
    WCHAR dkomCommand[] = L"cmd.exe /c ping -n 30 127.0.0.1 >nul";
    if (CreateProcessW(nullptr, dkomCommand, nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &dkomSi, &dkomPi)) {
        CloseHandle(dkomPi.hThread);
        AUX_HIDE_INPUT child = { (HANDLE)(ULONG_PTR)dkomPi.dwProcessId };
        bool childHidden = SendAux(IOCTL_AUX_HIDE_PROCESS, &child, sizeof(child)) &&
                           !IsProcessVisible(dkomPi.dwProcessId);
        for (int iteration = 0; iteration < 5; ++iteration) {
            STARTUPINFOW exitSi = {};
            exitSi.cb = sizeof(exitSi);
            PROCESS_INFORMATION exitPi = {};
            WCHAR exitCommand[] = L"cmd.exe /c exit";
            if (CreateProcessW(nullptr, exitCommand, nullptr, nullptr, FALSE,
                               CREATE_NO_WINDOW, nullptr, nullptr, &exitSi, &exitPi)) {
                CloseHandle(exitPi.hThread);
                WaitForSingleObject(exitPi.hProcess, 5000);
                CloseHandle(exitPi.hProcess);
            }
        }
        bool childRestored = SendAux(IOCTL_AUX_UNHIDE_PROCESS, &child, sizeof(child)) &&
                             IsProcessVisible(dkomPi.dwProcessId);
        LogIssue(15, "DKOM neighbor exits: hide=%s restore=%s\n",
                    childHidden ? "PASS" : "FAIL", childRestored ? "PASS" : "FAIL");
        if (!childHidden || !childRestored) ++failures;
        TerminateProcess(dkomPi.hProcess, 1);
        WaitForSingleObject(dkomPi.hProcess, 5000);
        CloseHandle(dkomPi.hProcess);
    } else {
        LogIssue(15, "DKOM neighbor test child creation failed: %lu\n", GetLastError());
        ++failures;
    }

    // Exiting while hidden must restore the target before list teardown.
    STARTUPINFOW exitTargetSi = {};
    exitTargetSi.cb = sizeof(exitTargetSi);
    PROCESS_INFORMATION exitTargetPi = {};
    WCHAR exitTargetCommand[] = L"cmd.exe /c ping -n 30 127.0.0.1 >nul";
    if (CreateProcessW(nullptr, exitTargetCommand, nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &exitTargetSi, &exitTargetPi)) {
        CloseHandle(exitTargetPi.hThread);
        AUX_HIDE_INPUT child = { (HANDLE)(ULONG_PTR)exitTargetPi.dwProcessId };
        bool childHidden = SendAux(IOCTL_AUX_HIDE_PROCESS, &child, sizeof(child)) &&
                           !IsProcessVisible(exitTargetPi.dwProcessId);
        TerminateProcess(exitTargetPi.hProcess, 1);
        DWORD waitResult = WaitForSingleObject(exitTargetPi.hProcess, 5000);
        CloseHandle(exitTargetPi.hProcess);
        bool finalHide = SendAux(IOCTL_AUX_HIDE_PROCESS, &hide, sizeof(hide)) &&
                         !IsProcessVisible(pid);
        bool finalRestore = SendAux(IOCTL_AUX_UNHIDE_PROCESS, &hide, sizeof(hide)) &&
                            IsProcessVisible(pid);
        LogIssue(15, "DKOM hidden-target exit: hide=%s wait=%s subsequent-list=%s\n",
                    childHidden ? "PASS" : "FAIL", waitResult == WAIT_OBJECT_0 ? "PASS" : "FAIL",
                    finalHide && finalRestore ? "PASS" : "FAIL");
        if (!childHidden || waitResult != WAIT_OBJECT_0 || !finalHide || !finalRestore) ++failures;
    } else {
        LogIssue(15, "DKOM hidden-target child creation failed: %lu\n", GetLastError());
        ++failures;
    }
    }

    if (doTerminate) {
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

    // Password gate: unauthenticated destructive Auxiliary IOCTLs must be rejected.
    bool quitNoPwd = SendAux(IOCTL_AUX_SET_QUITTING, nullptr, 0, true);
    bool armNoPwd = SendAux(IOCTL_AUX_ARM_SHUTDOWN, nullptr, 0, true);
    std::printf("Auxiliary password gate (no password rejected): quit=%s arm=%s\n",
                !quitNoPwd ? "PASS" : "FAIL", !armNoPwd ? "PASS" : "FAIL");
    if (quitNoPwd || armNoPwd) ++failures;

    // Open the legitimate cleanup window, then prove the child can terminate.
    WCHAR defaultPwd[] = L"FuckingShit";
    bool authQuit = SendAux(IOCTL_AUX_SET_QUITTING, defaultPwd, sizeof(defaultPwd));
    std::printf("Auxiliary set_quitting with password: %s\n", authQuit ? "PASS" : "FAIL");
    if (!authQuit) ++failures;
    if (target && !terminated) TerminateProcess(target, 1);
    if (target) CloseHandle(target);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hProcess);
    }
    std::printf("CI runtime probe failures: %d\n", failures);
    return failures;
}
