/*
 * Auxiliary.sys - InfinityHook 系统调用拦截驱动 (独立编译对象)
 * 基于 zhutingxf/InfinityHookPro 最小改动嵌入
 *
 * 公共头文件：定义设备名称、IOCTL 码和数据结构
 */
#ifndef _AUXILIARY_PUBLIC_H_
#define _AUXILIARY_PUBLIC_H_
/* 用户态/内核态通用头文件，不包含内核专用头 */
#ifdef __cplusplus
extern "C" {
#endif
#ifndef _NTDEF_
typedef long NTSTATUS;
typedef void* HANDLE;
typedef unsigned long ULONG;
typedef unsigned char UCHAR;
#endif
/* ---- 设备名称 ---- */
#define AUX_DEVICE_NAME     L"\\Device\\Auxiliary"
#define AUX_DOS_DEVICE_NAME L"\\DosDevices\\Auxiliary"
#define AUX_WIN32_NAME      L"\\\\.\\Auxiliary"
/* ---- IOCTL 码 ---- */
#define AUX_IOCTL_BASE      0x800
#define IOCTL_AUX_GET_BLOCKED_COUNT CTL_CODE(FILE_DEVICE_UNKNOWN, AUX_IOCTL_BASE + 2, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AUX_SET_BGSRV_PID     CTL_CODE(FILE_DEVICE_UNKNOWN, AUX_IOCTL_BASE + 3, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AUX_SET_PROTECTION    CTL_CODE(FILE_DEVICE_UNKNOWN, AUX_IOCTL_BASE + 4, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AUX_HIDE_PROCESS      CTL_CODE(FILE_DEVICE_UNKNOWN, AUX_IOCTL_BASE + 5, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AUX_UNHIDE_PROCESS    CTL_CODE(FILE_DEVICE_UNKNOWN, AUX_IOCTL_BASE + 6, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AUX_SET_QUITTING      CTL_CODE(FILE_DEVICE_UNKNOWN, AUX_IOCTL_BASE + 7, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AUX_ARM_SHUTDOWN      CTL_CODE(FILE_DEVICE_UNKNOWN, AUX_IOCTL_BASE + 8, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AUX_GET_UNLOAD_STAGE  CTL_CODE(FILE_DEVICE_UNKNOWN, AUX_IOCTL_BASE + 9, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AUX_GET_DKOM_DIAG     CTL_CODE(FILE_DEVICE_UNKNOWN, AUX_IOCTL_BASE + 10, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AUX_HIDE_DRIVER       CTL_CODE(FILE_DEVICE_UNKNOWN, AUX_IOCTL_BASE + 11, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AUX_UNHIDE_DRIVER     CTL_CODE(FILE_DEVICE_UNKNOWN, AUX_IOCTL_BASE + 12, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* Raw EPROCESS Protection encoding: (PS_PROTECTED_SIGNER << 4) | type.
 * These names MUST NOT collide with Win32 PROTECTION_LEVEL_* constants:
 * winnt.h defines PROTECTION_LEVEL_WINTCB as 5 and PROTECTION_LEVEL_NONE as
 * 0xFFFFFFFE, which are a different API enumeration (issue #14). */
#define AUX_PROTECTION_LEVEL_WINTCB     0x61  /* PPL (1), WinTcb signer (6) */
#define AUX_PROTECTION_LEVEL_NONE       0x00  /* no protection */
/* ---- 输入结构 ---- */
typedef struct _AUX_PROTECTION_INPUT {
    HANDLE Pid;
    UCHAR  ProtectionLevel;
} AUX_PROTECTION_INPUT, *PAUX_PROTECTION_INPUT;
typedef struct _AUX_HIDE_INPUT {
    HANDLE Pid;
} AUX_HIDE_INPUT, *PAUX_HIDE_INPUT;
typedef struct _AUX_HIDE_DRIVER_INPUT {
    WCHAR Name[64];
} AUX_HIDE_DRIVER_INPUT, *PAUX_HIDE_DRIVER_INPUT;
typedef struct _AUX_DKOM_DIAG {
    ULONGLONG LockAddress;
    ULONGLONG LockValue;
    ULONGLONG Candidate1;
    ULONGLONG Candidate2;
    ULONG CandidateCount;
    ULONG LockReady;
    LONG LinksOffset;
    ULONG RawLeaCount;
    ULONG RawLea1Flags;
    ULONG RawLea2Flags;
    ULONGLONG RawLea1;
    ULONGLONG RawLea2;
    ULONGLONG NtBase;
    ULONGLONG NtSize;
    ULONGLONG FunctionBytes[8];
    ULONGLONG PsNextProcessAddress;
    ULONGLONG PsNextProcessExAddress;
    ULONGLONG PsNextProcessThreadAddress;
    ULONGLONG AcquireAddress;
    ULONGLONG ReleaseAddress;
    ULONG ResolveStage;
    ULONG NtNextLeaCount;
    ULONG NtNextCallCount;
    ULONGLONG NtNextProcessAddress;
    ULONGLONG NtNextLea[8];
    ULONG NtNextLeaFlags[8];
    ULONGLONG NtNextCalls[8];
    ULONGLONG NtNextBytes[16];
    ULONG ServiceEntryRaw;
    ULONG ServiceCandFlags;
    ULONGLONG ServiceTable;
    ULONGLONG ServiceCand1;
    ULONGLONG ServiceCand2;
    ULONGLONG SharedAcquireAddress;
    ULONGLONG SharedReleaseAddress;
    ULONG ServiceScanLeaCount;
    ULONGLONG ServiceScanLea1;
    ULONGLONG ServiceScanLea2;
    ULONG ServiceScanLea1Flags;
    ULONG ServiceScanLea2Flags;
    ULONGLONG ServiceFnBytes[8];
    ULONGLONG ServiceFnCall1;
    ULONGLONG ServiceFnCall2;
    ULONGLONG ServiceCand3;
    ULONG ServiceSectionRva;
    ULONG ServiceSectionChars;
    ULONG ServiceRaw0;
    ULONG ServiceRaw1;
    ULONG ServiceRaw2;
    ULONG ServiceRaw3;
} AUX_DKOM_DIAG, *PAUX_DKOM_DIAG;
#ifdef __cplusplus
}
#endif
#endif /* _AUXILIARY_PUBLIC_H_ */
