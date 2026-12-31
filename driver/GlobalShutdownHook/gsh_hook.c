/*
 * gsh_hook.c - inline hook 核心
 *
 * 流程：
 *   1. PsLookupProcessByProcessId
 *   2. KeStackAttachProcess
 *   3. PeGetModuleBase → PeFindExport
 *   4. 保存原始字节
 *   5. ZwProtectVirtualMemory 改为 RWX
 *   6. 写入 hook 字节（mov eax/rax, 1; ret）
 *   7. 恢复原保护属性
 *   8. 记录状态 / 失败日志
 *   9. KeUnstackDetachProcess
 */
#include "gsh_hook.h"
#include "gsh_pe.h"
#include "gsh_faillog.h"

/* ---- 需手动声明的 API ---- */
NTSYSAPI
NTSTATUS
NTAPI
ZwProtectVirtualMemory(
    _In_ HANDLE ProcessHandle,
    _Inout_ PVOID *BaseAddress,
    _Inout_ PSIZE_T RegionSize,
    _In_ ULONG NewProtect,
    _Out_ PULONG OldProtect
);

NTSYSAPI
NTSTATUS
NTAPI
ZwAllocateVirtualMemory(
    _In_ HANDLE ProcessHandle,
    _Inout_ PVOID *BaseAddress,
    _In_ ULONG_PTR ZeroBits,
    _Inout_ PSIZE_T RegionSize,
    _In_ ULONG AllocationType,
    _In_ ULONG Protect
);

#ifndef PAGE_EXECUTE_READWRITE
#define PAGE_EXECUTE_READWRITE 0x40
#endif
#ifndef PAGE_READWRITE
#define PAGE_READWRITE 0x04
#endif
#ifndef MEM_COMMIT
#define MEM_COMMIT 0x1000
#endif
#ifndef MEM_RESERVE
#define MEM_RESERVE 0x2000
#endif
#define GSH_COUNTER_PAGE_SIZE 0x1000
#define GSH_ALLOC_GRANULARITY 0x10000

/* ---- Hook byte builders ----
 * x64: F0 FF 05 <rip-rel32>  lock inc dword ptr [counter]
 *      6A 01 58 C3          push 1; pop rax; ret
 * x86: F0 FF 05 <abs32>      lock inc dword ptr [counter]
 *      6A 01 58 C3          push 1; pop eax; ret
 * Remaining bytes are NOP padding up to GSH_HOOK_BYTE_COUNT (16).
 */
static BOOLEAN BuildCounterHookBytes(BOOLEAN isWow64, PVOID targetAddr, PVOID counterAddr,
                                     UCHAR out[GSH_HOOK_BYTE_COUNT])
{
    if (!targetAddr || !counterAddr) return FALSE;
    RtlZeroMemory(out, GSH_HOOK_BYTE_COUNT);
    out[0] = 0xF0; /* LOCK */
    out[1] = 0xFF;
    out[2] = 0x05; /* INC r/m32 with RIP-relative / absolute modrm */
    if (isWow64) {
        ULONG_PTR counter32 = (ULONG_PTR)counterAddr;
        if (counter32 > 0xFFFFFFFFULL) return FALSE;
        ULONG addr32 = (ULONG)counter32;
        RtlCopyMemory(out + 3, &addr32, sizeof(addr32));
    } else {
        LONGLONG disp = (LONGLONG)counterAddr - ((LONGLONG)targetAddr + 7);
        if (disp < (-2147483647LL - 1) || disp > 2147483647LL) return FALSE;
        LONG disp32 = (LONG)disp;
        RtlCopyMemory(out + 3, &disp32, sizeof(disp32));
    }
    out[7] = 0x6A;  /* push 1 */
    out[8] = 0x01;
    out[9] = 0x58;  /* pop rax/eax */
    out[10] = 0xC3; /* ret */
    for (int i = 11; i < GSH_HOOK_BYTE_COUNT; i++) out[i] = 0x90;
    return TRUE;
}

static void BuildNoCounterHookBytes(BOOLEAN isWow64, UCHAR out[GSH_HOOK_BYTE_COUNT])
{
    RtlZeroMemory(out, GSH_HOOK_BYTE_COUNT);
    if (isWow64) {
        const UCHAR stub[6] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
        RtlCopyMemory(out, stub, sizeof(stub));
    } else {
        const UCHAR stub[8] = { 0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00, 0xC3 };
        RtlCopyMemory(out, stub, sizeof(stub));
    }
    for (int i = (isWow64 ? 6 : 8); i < GSH_HOOK_BYTE_COUNT; i++) out[i] = 0x90;
}

/* Allocate a zeroed user page in the already-attached target process near the
 * target function so a 32-bit RIP-relative displacement can reach it. */
static NTSTATUS AllocateCounterPage(PVOID targetAddr, BOOLEAN isWow64, PVOID *OutCounter)
{
    *OutCounter = NULL;
    SIZE_T size = GSH_COUNTER_PAGE_SIZE;
    PVOID base = NULL;
    NTSTATUS status = STATUS_UNSUCCESSFUL;

    if (isWow64) {
        ULONG_PTR hint = 0x10000000ULL;
        for (ULONG i = 0; i < 1024; i++, hint += GSH_ALLOC_GRANULARITY) {
            base = (PVOID)hint;
            size = GSH_COUNTER_PAGE_SIZE;
            status = ZwAllocateVirtualMemory(NtCurrentProcess(), &base, 0, &size,
                                             MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (NT_SUCCESS(status)) { *OutCounter = base; return STATUS_SUCCESS; }
        }
        return status;
    }

    ULONG_PTR target = (ULONG_PTR)targetAddr;
    ULONG_PTR aligned = target & ~(GSH_ALLOC_GRANULARITY - 1);
    for (ULONG i = 1; i <= 512; i++) {
        ULONG_PTR delta = (ULONG_PTR)i * GSH_ALLOC_GRANULARITY;
        ULONG_PTR candidates[2];
        candidates[0] = (aligned > delta) ? (aligned - delta) : 0;
        candidates[1] = aligned + delta;
        for (int c = 0; c < 2; c++) {
            ULONG_PTR hint = candidates[c];
            if (hint < 0x10000ULL || hint > 0x7FFFFFFF0000ULL) continue;
            if ((LONGLONG)hint - ((LONGLONG)targetAddr + 7) < (-2147483647LL - 1) ||
                (LONGLONG)hint - ((LONGLONG)targetAddr + 7) > 2147483647LL) continue;
            base = (PVOID)hint;
            size = GSH_COUNTER_PAGE_SIZE;
            status = ZwAllocateVirtualMemory(NtCurrentProcess(), &base, 0, &size,
                                             MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (NT_SUCCESS(status)) { *OutCounter = base; return STATUS_SUCCESS; }
        }
    }

    /* Last resort: let Windows choose any address within RIP-relative range. */
    base = NULL;
    size = GSH_COUNTER_PAGE_SIZE;
    status = ZwAllocateVirtualMemory(NtCurrentProcess(), &base, 0, &size,
                                     MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (NT_SUCCESS(status)) {
        LONGLONG disp = (LONGLONG)base - ((LONGLONG)targetAddr + 7);
        if (disp >= (-2147483647LL - 1) && disp <= 2147483647LL) {
            *OutCounter = base;
            return STATUS_SUCCESS;
        }
    }
    return STATUS_UNSUCCESSFUL;
}

/* ---- 辅助：安全写用户态内存 ---- */
static NTSTATUS SafeWrite(PVOID Dst, PVOID Src, SIZE_T Size)
{
    if (!Dst || !Src || Size == 0) return STATUS_INVALID_PARAMETER;
    __try {
        ProbeForWrite(Dst, Size, 1);
        RtlCopyMemory(Dst, Src, Size);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return STATUS_SUCCESS;
}

/* ---- 公开：函数名/模块名映射 ---- */
PCWSTR HookGetFunctionName(ULONG FunctionId)
{
    switch (FunctionId) {
        case FUNC_EXIT_WINDOWS_EX:                return L"ExitWindowsEx";
        case FUNC_INITIATE_SYSTEM_SHUTDOWN_EX_A:  return L"InitiateSystemShutdownExA";
        case FUNC_INITIATE_SYSTEM_SHUTDOWN_EX_W:  return L"InitiateSystemShutdownExW";
        case FUNC_INITIATE_SHUTDOWN_A:            return L"InitiateShutdownA";
        case FUNC_INITIATE_SHUTDOWN_W:            return L"InitiateShutdownW";
        case FUNC_INITIATE_SYSTEM_SHUTDOWN_A:     return L"InitiateSystemShutdownA";
        case FUNC_INITIATE_SYSTEM_SHUTDOWN_W:     return L"InitiateSystemShutdownW";
        default:                                   return L"Unknown";
    }
}

PCWSTR HookGetModuleName(ULONG FunctionId)
{
    switch (FunctionId) {
        case FUNC_EXIT_WINDOWS_EX:                return L"user32.dll";
        case FUNC_INITIATE_SYSTEM_SHUTDOWN_EX_A:  return L"advapi32.dll";
        case FUNC_INITIATE_SYSTEM_SHUTDOWN_EX_W:  return L"advapi32.dll";
        case FUNC_INITIATE_SHUTDOWN_A:            return L"advapi32.dll";
        case FUNC_INITIATE_SHUTDOWN_W:            return L"advapi32.dll";
        case FUNC_INITIATE_SYSTEM_SHUTDOWN_A:     return L"advapi32.dll";
        case FUNC_INITIATE_SYSTEM_SHUTDOWN_W:     return L"advapi32.dll";
        default:                                   return L"unknown.dll";
    }
}

PCSTR HookGetExportName(ULONG FunctionId)
{
    switch (FunctionId) {
        case FUNC_EXIT_WINDOWS_EX:                return "ExitWindowsEx";
        case FUNC_INITIATE_SYSTEM_SHUTDOWN_EX_A:  return "InitiateSystemShutdownExA";
        case FUNC_INITIATE_SYSTEM_SHUTDOWN_EX_W:  return "InitiateSystemShutdownExW";
        case FUNC_INITIATE_SHUTDOWN_A:            return "InitiateShutdownA";
        case FUNC_INITIATE_SHUTDOWN_W:            return "InitiateShutdownW";
        case FUNC_INITIATE_SYSTEM_SHUTDOWN_A:     return "InitiateSystemShutdownA";
        case FUNC_INITIATE_SYSTEM_SHUTDOWN_W:     return "InitiateSystemShutdownW";
        default:                                   return "";
    }
}

/* ---- 核心：执行 hook ---- */
NTSTATUS HookPerform(HANDLE Pid, PCWSTR ModuleName, ULONG FunctionId)
{
    NTSTATUS status;
    PEPROCESS process = NULL;
    KAPC_STATE apcState;
    PVOID moduleBase = NULL;
    PVOID funcAddr = NULL;
    BOOLEAN isWow64 = FALSE;
    UCHAR originalBytes[GSH_HOOK_BYTE_COUNT];
    ULONG oldProtect = 0;
    SIZE_T regionSize = GSH_HOOK_BYTE_COUNT;
    PVOID targetAddr = NULL;
    WCHAR processName[GSH_PROCESS_NAME_LEN] = {0};
    PGSH_HOOK_ENTRY entry = NULL;

    UNREFERENCED_PARAMETER(ModuleName);

    /* 0. 快速检查：如果已经 hook 成功，跳过（去重） */
    PGSH_HOOK_ENTRY existingEntry = StateFind(Pid, FunctionId);
    if (existingEntry && existingEntry->State == HOOK_STATE_HOOKED) {
        return STATUS_SUCCESS;
    }

    /* 1. 查找进程对象 */
    status = PsLookupProcessByProcessId(Pid, &process);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* 检查进程是否已终止 */
    if (PsGetProcessExitStatus(process) != STATUS_PENDING) {
        ObDereferenceObject(process);
        return STATUS_PROCESS_IS_TERMINATING;
    }

    PeGetProcessName(process, processName, GSH_PROCESS_NAME_LEN);

    /* 跳过系统关键进程（PPL 等），避免写内存失败或系统不稳定 */
    /* 这里不做硬性跳过，让实际写入结果决定 */

    /* 2. Attach 到目标进程 */
    KeStackAttachProcess(process, &apcState);

    /* 3. 获取模块基址 */
    status = PeGetModuleBase(process, HookGetModuleName(FunctionId),
                             &moduleBase, &isWow64);
    if (!NT_SUCCESS(status)) {
        KeUnstackDetachProcess(&apcState);
        ObDereferenceObject(process);
        /* 模块未加载不算错误，可能是进程还没加载该 DLL */
        return status;
    }

    /* 4. 查找导出函数 */
    status = PeFindExport(moduleBase, HookGetExportName(FunctionId), &funcAddr);
    if (!NT_SUCCESS(status)) {
        KeUnstackDetachProcess(&apcState);
        ObDereferenceObject(process);
        return status;
    }

    targetAddr = funcAddr;

    /* 4b. Reuse or allocate the per-entry user-mode counter page. */
    PVOID counterAddr = NULL;
    BOOLEAN newCounter = FALSE;
    if (existingEntry && existingEntry->CounterAddress != NULL) {
        counterAddr = existingEntry->CounterAddress;
    } else if (NT_SUCCESS(AllocateCounterPage(targetAddr, isWow64, &counterAddr))) {
        newCounter = TRUE;
    } else {
        counterAddr = NULL;
    }

    /* 5. 保存原始字节 */
    __try {
        ProbeForRead(targetAddr, GSH_HOOK_BYTE_COUNT, 1);
        RtlCopyMemory(originalBytes, targetAddr, GSH_HOOK_BYTE_COUNT);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        KeUnstackDetachProcess(&apcState);
        ObDereferenceObject(process);
        return status;
    }

    /* 6. 修改内存保护为可写 */
    PVOID protectAddr = targetAddr;
    SIZE_T protectSize = GSH_HOOK_BYTE_COUNT;
    status = ZwProtectVirtualMemory(
        NtCurrentProcess(),
        &protectAddr,
        &protectSize,
        PAGE_EXECUTE_READWRITE,
        &oldProtect);
    if (!NT_SUCCESS(status)) {
        KeUnstackDetachProcess(&apcState);
        ObDereferenceObject(process);
        return status;
    }

    /* 7. 写入 hook 字节（包含每进程计数 stub） */
    UCHAR hookBytes[GSH_HOOK_BYTE_COUNT];
    if (counterAddr && BuildCounterHookBytes(isWow64, targetAddr, counterAddr, hookBytes)) {
        status = SafeWrite(targetAddr, hookBytes, GSH_HOOK_BYTE_COUNT);
    } else {
        BuildNoCounterHookBytes(isWow64, hookBytes);
        status = SafeWrite(targetAddr, hookBytes, GSH_HOOK_BYTE_COUNT);
        counterAddr = NULL;
    }

    /* 8. 恢复原保护属性（无论写入成功与否） */
    PVOID restoreAddr = targetAddr;
    SIZE_T restoreSize = GSH_HOOK_BYTE_COUNT;
    ULONG dummyProtect;
    ZwProtectVirtualMemory(NtCurrentProcess(), &restoreAddr, &restoreSize,
                           oldProtect, &dummyProtect);

    if (!NT_SUCCESS(status)) {
        KeUnstackDetachProcess(&apcState);
        ObDereferenceObject(process);
        return status;
    }

    /* 9. 刷新指令缓存（用户态代码，保险起见） */
    // NtFlushInstructionCache 不需要在 attach 后特别调用，CPU 会自动处理
    // 但跨核心修改代码页时，建议调用
    __try {
        /* 直接使用内核导出的 FlushInstructionCache 等价操作 */
        /* KeInvalidateAllCaches 是内核函数，但可能过于重量级 */
        /* 实际上 x86/x64 是强一致性架构，自修改代码会自动同步 */
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        (VOID)GetExceptionCode();
    }

    KeUnstackDetachProcess(&apcState);

    /* 10. 记录到状态表 */
    entry = StateFindOrCreate(Pid, HookGetModuleName(FunctionId), FunctionId);
    if (entry) {
        entry->TargetAddress = targetAddr;
        if (existingEntry && existingEntry->CounterAddress == counterAddr) {
            /* Reused counter keeps its cumulative value and reported baseline. */
        } else {
            entry->CounterAddress = counterAddr;
            entry->ReportedCount = 0;
        }
        if (newCounter && counterAddr) {
            /* Newly allocated page is already zeroed; baseline starts at 0. */
            entry->ReportedCount = 0;
        }
        RtlCopyMemory(entry->OriginalBytes, originalBytes, GSH_HOOK_BYTE_COUNT);
        entry->OriginalProtection = oldProtect;
        entry->IsWow64 = isWow64;
        RtlCopyMemory(entry->ProcessName, processName,
                      (wcslen(processName) + 1) * sizeof(WCHAR));
        /* 转移进程对象引用给状态表（若已有旧引用则先释放） */
        if (entry->Process) {
            ObDereferenceObject(entry->Process);
        }
        entry->Process = process;
        StateSetState(entry, HOOK_STATE_HOOKED);
    } else {
        ObDereferenceObject(process);
    }

    return STATUS_SUCCESS;
}

/* ---- 恢复单个 hook ---- */
NTSTATUS HookRestore(PGSH_HOOK_ENTRY Entry)
{
    NTSTATUS status;
    KAPC_STATE apcState;
    ULONG oldProtect = 0;

    if (!Entry || Entry->State != HOOK_STATE_HOOKED || !Entry->Process) {
        return STATUS_INVALID_PARAMETER;
    }

    KeStackAttachProcess(Entry->Process, &apcState);

    /* 改可写 */
    PVOID addr = Entry->TargetAddress;
    SIZE_T size = GSH_HOOK_BYTE_COUNT;
    status = ZwProtectVirtualMemory(NtCurrentProcess(), &addr, &size,
                                    PAGE_EXECUTE_READWRITE, &oldProtect);
    if (NT_SUCCESS(status)) {
        /* 写回原始字节 */
        __try {
            ProbeForWrite(Entry->TargetAddress, GSH_HOOK_BYTE_COUNT, 1);
            RtlCopyMemory(Entry->TargetAddress, Entry->OriginalBytes, GSH_HOOK_BYTE_COUNT);
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
        }

        /* 恢复保护 */
        PVOID addr2 = Entry->TargetAddress;
        SIZE_T size2 = GSH_HOOK_BYTE_COUNT;
        ULONG dummy;
        ZwProtectVirtualMemory(NtCurrentProcess(), &addr2, &size2,
                               Entry->OriginalProtection, &dummy);
    }

    KeUnstackDetachProcess(&apcState);

    if (NT_SUCCESS(status)) {
        StateSetState(Entry, HOOK_STATE_NONE);
    }

    return status;
}

/* ---- 恢复所有 hook ---- */
typedef struct _RESTORE_CTX {
    ULONG Restored;
    ULONG Failed;
} RESTORE_CTX;

static BOOLEAN RestoreCallback(PGSH_HOOK_ENTRY Entry, PVOID Context)
{
    RESTORE_CTX *ctx = (RESTORE_CTX *)Context;
    if (Entry->State == HOOK_STATE_HOOKED) {
        NTSTATUS status = HookRestore(Entry);
        if (NT_SUCCESS(status)) {
            ctx->Restored++;
        } else {
            ctx->Failed++;
        }
    }
    return TRUE;
}

VOID HookRestoreAll(VOID)
{
    RESTORE_CTX ctx = {0, 0};
    StateEnumerate(RestoreCallback, &ctx);
    DbgPrint("GSH: Restored %u hooks, %u failed\n", ctx.Restored, ctx.Failed);
}


/* ---- Sample per-process hook counters ---- */
typedef struct _BLOCKED_SAMPLE_CTX {
    ULONG Delta;
} BLOCKED_SAMPLE_CTX;

static BOOLEAN SampleBlockedCallback(PGSH_HOOK_ENTRY Entry, PVOID Context)
{
    BLOCKED_SAMPLE_CTX *ctx = (BLOCKED_SAMPLE_CTX *)Context;
    if (!Entry || Entry->State != HOOK_STATE_HOOKED || !Entry->Process || !Entry->CounterAddress)
        return TRUE;

    ULONG observed = 0;
    KAPC_STATE apcState;
    KeStackAttachProcess(Entry->Process, &apcState);
    __try {
        ProbeForRead(Entry->CounterAddress, sizeof(LONG), 1);
        observed = (ULONG)(*(volatile LONG *)Entry->CounterAddress);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        observed = 0;
    }
    KeUnstackDetachProcess(&apcState);

    ULONG delta = 0;
    if (observed > Entry->ReportedCount)
        delta = observed - Entry->ReportedCount;
    else if (observed < Entry->ReportedCount)
        delta = observed; /* counter page was reset or PID was reused */
    Entry->ReportedCount = observed;
    ctx->Delta += delta;
    return TRUE;
}

ULONG HookSampleBlockedCount(VOID)
{
    BLOCKED_SAMPLE_CTX ctx = {0};
    StateEnumerate(SampleBlockedCallback, &ctx);
    return ctx.Delta;
}
