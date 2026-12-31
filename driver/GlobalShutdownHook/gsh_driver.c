/*
 * gsh_driver.c - 驱动入口、设备对象、IOCTL 分发
 */
#include "gsh_common.h"
#include "gsh_state.h"
#include "gsh_worker.h"
#include "gsh_faillog.h"
#include "gsh_notify.h"
#include "gsh_hook.h"
#include "gsh_lock.h"

#define GSH_POOL_TAG 'HShG'

/* ZwShutdownSystem - 未在 WDK 导入库中导出，运行时动态解析 */
typedef enum _SHUTDOWN_ACTION {
    ShutdownNoReboot = 0,
    ShutdownReboot = 1,
    ShutdownPowerOff = 2
} SHUTDOWN_ACTION;
typedef NTSTATUS (NTAPI *PFN_ZW_SHUTDOWN_SYSTEM)(_In_ SHUTDOWN_ACTION Action);
static PFN_ZW_SHUTDOWN_SYSTEM g_pfnZwShutdownSystem = NULL;

/* Absolute count of shutdown calls blocked by GSH inline hooks and sampled from per-process counters. */
static volatile ULONG g_BlockedCount = 0;
static volatile BOOLEAN g_ExitRequested = FALSE;

/* ---- 前置声明 ---- */
DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD     GshUnload;
DRIVER_DISPATCH   GshCreateClose;
DRIVER_DISPATCH   GshDeviceControl;

static NTSTATUS GshIoctlGetStatus(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlGetFailLog(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlClearFailLog(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlUnhookAll(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlGetHookedList(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlLock(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlUnlock(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlSetPass(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlRmPass(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlShutdownNow(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlQueryLockStatus(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlRequestExit(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlVerifyPass(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlCheckQuitting(PIRP Irp, PIO_STACK_LOCATION IrpSp);
static NTSTATUS GshIoctlGetQueue(PIRP Irp, PIO_STACK_LOCATION IrpSp);

/* ---- 驱动入口 ---- */
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING devName;
    UNICODE_STRING symName;
    PDEVICE_OBJECT deviceObj = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    DbgPrint("GSH: DriverEntry loading\n");

    /* 1. 初始化子系统 */
    StateInitialize();
    FailLogInitialize();
    LockInitialize();

    /* 动态解析 ZwShutdownSystem（未在 WDK 导入库中导出） */
    UNICODE_STRING funcName;
    RtlInitUnicodeString(&funcName, L"ZwShutdownSystem");
    g_pfnZwShutdownSystem = (PFN_ZW_SHUTDOWN_SYSTEM)MmGetSystemRoutineAddress(&funcName);
    if (!g_pfnZwShutdownSystem) {
        DbgPrint("GSH: WARNING - ZwShutdownSystem not found, shutdown_now will fail\n");
    }

    status = WorkerInitialize();
    if (!NT_SUCCESS(status)) {
        DbgPrint("GSH: WorkerInitialize failed: 0x%X\n", status);
        StateDestroy();
        FailLogDestroy();
    LockDestroy();
        return status;
    }

    /* 2. 创建设备对象 */
    RtlInitUnicodeString(&devName, GSH_DEVICE_NAME);
    status = IoCreateDevice(
        DriverObject,
        0,
        &devName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &deviceObj);

    if (!NT_SUCCESS(status)) {
        DbgPrint("GSH: IoCreateDevice failed: 0x%X\n", status);
        WorkerShutdown();
        StateDestroy();
        FailLogDestroy();
    LockDestroy();
        return status;
    }

    /* 3. 创建符号链接 */
    RtlInitUnicodeString(&symName, GSH_SYMLINK_NAME);
    status = IoCreateSymbolicLink(&symName, &devName);
    if (!NT_SUCCESS(status)) {
        DbgPrint("GSH: IoCreateSymbolicLink failed: 0x%X\n", status);
        IoDeleteDevice(deviceObj);
        WorkerShutdown();
        StateDestroy();
        FailLogDestroy();
    LockDestroy();
        return status;
    }

    /* 4. 设置分发例程 */
    DriverObject->MajorFunction[IRP_MJ_CREATE]         = GshCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = GshCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL]  = GshDeviceControl;
    DriverObject->DriverUnload                           = GshUnload;

    deviceObj->Flags |= DO_BUFFERED_IO;

    /* 5. 注册映像加载回调（先注册，再枚举，避免竞态） */
    status = NotifyRegister();
    if (!NT_SUCCESS(status)) {
        DbgPrint("GSH: NotifyRegister failed: 0x%X\n", status);
        IoDeleteSymbolicLink(&symName);
        IoDeleteDevice(deviceObj);
        WorkerShutdown();
        StateDestroy();
        FailLogDestroy();
    LockDestroy();
        return status;
    }

    /* 6. 枚举现存进程并入队 */
    NotifyEnumerateProcesses();

    /* InfinityHook 已拆分为独立驱动 Auxiliary.sys，通过 IOCTL 通信 */

    DbgPrint("GSH: Driver loaded successfully\n");
    return STATUS_SUCCESS;
}

/* ---- 驱动卸载 ---- */
VOID GshUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symName;

    DbgPrint("GSH: Unloading driver\n");

    /* Auxiliary.sys 独立卸载，主驱动不直接控制 */

    /* 1. 停止接收新镜像通知 */
    NotifyUnregister();

    /* 2. 停止工作线程（等待队列排空） */
    WorkerShutdown();

    /* 3. 恢复所有已 hook 的函数 */
    HookRestoreAll();

    /* 4. 清理资源 */
    StateDestroy();
    FailLogDestroy();
    LockDestroy();

    /* 5. 删除符号链接和设备 */
    RtlInitUnicodeString(&symName, GSH_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symName);
    IoDeleteDevice(DriverObject->DeviceObject);

    DbgPrint("GSH: Driver unloaded\n");
}

/* ---- IRP_MJ_CREATE / IRP_MJ_CLOSE ---- */
NTSTATUS GshCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

/* ---- IRP_MJ_DEVICE_CONTROL 分发 ---- */
NTSTATUS GshDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;

    switch (irpSp->Parameters.DeviceIoControl.IoControlCode) {
        case IOCTL_GSH_GET_STATUS:
            status = GshIoctlGetStatus(Irp, irpSp);
            break;
        case IOCTL_GSH_GET_FAIL_LOG:
            status = GshIoctlGetFailLog(Irp, irpSp);
            break;
        case IOCTL_GSH_CLEAR_FAIL_LOG:
            status = GshIoctlClearFailLog(Irp, irpSp);
            break;
        case IOCTL_GSH_UNHOOK_ALL:
            status = GshIoctlUnhookAll(Irp, irpSp);
            break;
        case IOCTL_GSH_GET_HOOKED_LIST:
            status = GshIoctlGetHookedList(Irp, irpSp);
            break;
        case IOCTL_GSH_GET_QUEUE:
            status = GshIoctlGetQueue(Irp, irpSp);
            break;
        case IOCTL_GSH_LOCK:
            status = GshIoctlLock(Irp, irpSp);
            break;
        case IOCTL_GSH_UNLOCK:
            status = GshIoctlUnlock(Irp, irpSp);
            break;
        case IOCTL_GSH_SET_PASS:
            status = GshIoctlSetPass(Irp, irpSp);
            break;
        case IOCTL_GSH_RM_PASS:
            status = GshIoctlRmPass(Irp, irpSp);
            break;
        case IOCTL_GSH_SHUTDOWN_NOW:
            /* issue #11: GshIoctlShutdownNow completes the IRP itself before
             * ZwShutdownSystem; returning directly avoids double-completing
             * the same IRP in the generic completion path below. */
            return GshIoctlShutdownNow(Irp, irpSp);
        case IOCTL_GSH_QUERY_LOCK_STATUS:
            status = GshIoctlQueryLockStatus(Irp, irpSp);
            break;
        case IOCTL_GSH_REQUEST_EXIT:
            status = GshIoctlRequestExit(Irp, irpSp);
            break;
        case IOCTL_GSH_CHECK_QUITTING:
            status = GshIoctlCheckQuitting(Irp, irpSp);
            break;
        case IOCTL_GSH_VERIFY_PASS:
            status = GshIoctlVerifyPass(Irp, irpSp);
            break;
        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
            break;
    }

    Irp->IoStatus.Status = status;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

/* ---- IOCTL: 获取驱动状态 ---- */
static NTSTATUS GshIoctlGetStatus(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;
    if (outLen < sizeof(GSH_DRIVER_STATUS)) {
        Irp->IoStatus.Information = 0;
        return STATUS_BUFFER_TOO_SMALL;
    }

    GSH_DRIVER_STATUS *status = (GSH_DRIVER_STATUS *)Irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(status, sizeof(*status));

    ULONG hooked = 0, failed = 0, pending = 0, total = 0;
    StateGetCounts(&hooked, &failed, &pending, &total);

    status->TotalProcessesSeen = total;
    status->HookedCount = hooked;
    status->FailedCount = failed;
    status->PendingCount = pending;
    status->FailLogCount = FailLogCount();

    Irp->IoStatus.Information = sizeof(GSH_DRIVER_STATUS);
    return STATUS_SUCCESS;
}

/* ---- IOCTL: 获取失败日志 ---- */
static NTSTATUS GshIoctlGetFailLog(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;
    if (outLen < sizeof(ULONG)) {
        Irp->IoStatus.Information = 0;
        return STATUS_BUFFER_TOO_SMALL;
    }

    PUCHAR buffer = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
    ULONG maxRecords = (outLen - sizeof(ULONG)) / sizeof(GSH_FAIL_RECORD);
    if (maxRecords == 0) {
        *(PULONG)buffer = 0;
        Irp->IoStatus.Information = sizeof(ULONG);
        return STATUS_SUCCESS;
    }

    ULONG count = FailLogGet((PGSH_FAIL_RECORD)(buffer + sizeof(ULONG)), maxRecords);
    *(PULONG)buffer = count;
    Irp->IoStatus.Information = sizeof(ULONG) + count * sizeof(GSH_FAIL_RECORD);
    return STATUS_SUCCESS;
}

/* ---- IOCTL: 清空失败日志 ---- */
static NTSTATUS GshIoctlClearFailLog(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    UNREFERENCED_PARAMETER(IrpSp);
    FailLogClear();
    Irp->IoStatus.Information = 0;
    return STATUS_SUCCESS;
}

/* Extract a NUL-terminated password string from the IOCTL input buffer. */
static BOOLEAN GshGetPasswordInput(PIRP Irp, PIO_STACK_LOCATION IrpSp, PCWSTR *Password)
{
    ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    PCWSTR buffer = (PCWSTR)Irp->AssociatedIrp.SystemBuffer;
    ULONG maxChars;
    if (!buffer || inLen < sizeof(WCHAR)) return FALSE;
    maxChars = inLen / sizeof(WCHAR);
    if (maxChars > GSH_MAX_PASS_LEN) maxChars = GSH_MAX_PASS_LEN;
    for (ULONG i = 0; i < maxChars; i++) {
        if (buffer[i] == 0) {
            *Password = buffer;
            return TRUE;
        }
    }
    return FALSE;
}

/* ---- IOCTL: 恢复所有 hook（必须提供当前密码） ---- */
static NTSTATUS GshIoctlUnhookAll(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    PCWSTR password = NULL;
    NTSTATUS status;
    if (!GshGetPasswordInput(Irp, IrpSp, &password)) {
        Irp->IoStatus.Information = 0;
        return STATUS_ACCESS_DENIED;
    }
    status = LockDoUnlock(password);
    Irp->IoStatus.Information = 0;
    return status;
}

/* ---- IOCTL: 获取已 hook 列表 ---- */
typedef struct _HOOKED_LIST_CTX {
    PGSH_HOOKED_ENTRY Buffer;
    ULONG MaxCount;
    ULONG Count;
} HOOKED_LIST_CTX;

static BOOLEAN HookedListCallback(PGSH_HOOK_ENTRY Entry, PVOID Context)
{
    HOOKED_LIST_CTX *ctx = (HOOKED_LIST_CTX *)Context;
    if (ctx->Count >= ctx->MaxCount) return FALSE;

    PGSH_HOOKED_ENTRY out = &ctx->Buffer[ctx->Count];
    out->Pid = PtrToUint(Entry->Pid);
    out->FunctionId = Entry->FunctionId;
    out->State = Entry->State;
    out->Reserved = 0;
    RtlCopyMemory(out->ProcessName, Entry->ProcessName, sizeof(out->ProcessName));
    RtlCopyMemory(out->ModuleName, Entry->ModuleName, sizeof(out->ModuleName));
    ctx->Count++;
    return TRUE;
}

static NTSTATUS GshIoctlGetHookedList(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;
    if (outLen < sizeof(ULONG)) {
        Irp->IoStatus.Information = 0;
        return STATUS_BUFFER_TOO_SMALL;
    }

    PUCHAR buffer = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
    ULONG maxEntries = (outLen - sizeof(ULONG)) / sizeof(GSH_HOOKED_ENTRY);
    if (maxEntries == 0) {
        *(PULONG)buffer = 0;
        Irp->IoStatus.Information = sizeof(ULONG);
        return STATUS_SUCCESS;
    }

    HOOKED_LIST_CTX ctx;
    ctx.Buffer = (PGSH_HOOKED_ENTRY)(buffer + sizeof(ULONG));
    ctx.MaxCount = maxEntries;
    ctx.Count = 0;

    StateEnumerate(HookedListCallback, &ctx);

    *(PULONG)buffer = ctx.Count;
    Irp->IoStatus.Information = sizeof(ULONG) + ctx.Count * sizeof(GSH_HOOKED_ENTRY);
    return STATUS_SUCCESS;
}


/* ---- IOCTL: 获取工作队列中待处理任务 ---- */
static NTSTATUS GshIoctlGetQueue(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;
    if (outLen < sizeof(ULONG)) {
        Irp->IoStatus.Information = 0;
        return STATUS_BUFFER_TOO_SMALL;
    }
    PUCHAR buffer = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
    ULONG maxEntries = (outLen - sizeof(ULONG)) / sizeof(GSH_QUEUE_ENTRY);
    if (maxEntries == 0) {
        *(PULONG)buffer = 0;
        Irp->IoStatus.Information = sizeof(ULONG);
        return STATUS_SUCCESS;
    }
    ULONG count = WorkerGetQueue((PGSH_QUEUE_ENTRY)(buffer + sizeof(ULONG)), maxEntries);
    *(PULONG)buffer = count;
    Irp->IoStatus.Information = sizeof(ULONG) + count * sizeof(GSH_QUEUE_ENTRY);
    return STATUS_SUCCESS;
}

/* ============================================================
 *  新 IOCTL：锁 / 解锁 / 密码 / 强制关机 / 状态查询
 * ============================================================ */

/* ---- IOCTL: LOCK（无需密码） ---- */
static NTSTATUS GshIoctlLock(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    UNREFERENCED_PARAMETER(IrpSp);
    NTSTATUS status = LockDoLock();
    Irp->IoStatus.Information = 0;
    return status;
}

/* ---- IOCTL: UNLOCK（需密码） ---- */
static NTSTATUS GshIoctlUnlock(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    PCWSTR password = NULL;
    NTSTATUS status;
    if (!GshGetPasswordInput(Irp, IrpSp, &password)) {
        Irp->IoStatus.Information = 0;
        return STATUS_ACCESS_DENIED;
    }
    status = LockDoUnlock(password);
    Irp->IoStatus.Information = 0;
    return status;
}

/* ---- IOCTL: VERIFY_PASS（仅校验密码，不改变锁状态） ---- */
static NTSTATUS GshIoctlVerifyPass(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    PCWSTR password = NULL;
    Irp->IoStatus.Information = 0;
    if (!GshGetPasswordInput(Irp, IrpSp, &password))
        return STATUS_ACCESS_DENIED;
    return LockCheckPassword(password) ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
}

/* ---- IOCTL: SET_PASS（有密码需旧密码，无密码直接设置） ---- */
static NTSTATUS GshIoctlSetPass(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    if (inLen < sizeof(GSH_PASSWORD_INPUT)) {
        Irp->IoStatus.Information = 0;
        return STATUS_BUFFER_TOO_SMALL;
    }
    PGSH_PASSWORD_INPUT input = (PGSH_PASSWORD_INPUT)Irp->AssociatedIrp.SystemBuffer;
    BOOLEAN oldTerminated = FALSE, newTerminated = FALSE;
    NTSTATUS status;
    for (ULONG i = 0; i < GSH_MAX_PASS_LEN; i++) {
        if (input->OldPassword[i] == 0) oldTerminated = TRUE;
        if (input->NewPassword[i] == 0) newTerminated = TRUE;
    }
    if (!oldTerminated || !newTerminated) {
        Irp->IoStatus.Information = 0;
        return STATUS_INVALID_PARAMETER;
    }
    status = LockSetPassword(input->OldPassword, input->NewPassword);
    Irp->IoStatus.Information = 0;
    return status;
}

/* ---- IOCTL: RM_PASS（需当前密码） ---- */
static NTSTATUS GshIoctlRmPass(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    PCWSTR password = NULL;
    NTSTATUS status;
    if (!GshGetPasswordInput(Irp, IrpSp, &password)) {
        Irp->IoStatus.Information = 0;
        return STATUS_ACCESS_DENIED;
    }
    status = LockRemovePassword(password);
    Irp->IoStatus.Information = 0;
    return status;
}

/* ---- IOCTL: SHUTDOWN_NOW（需解锁 + 密码，强制关机） ---- */
static NTSTATUS GshIoctlShutdownNow(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    PCWSTR password = NULL;
    /* 必须处于解锁状态 */
    if (LockIsLocked()) {
        Irp->IoStatus.Information = 0;
        return STATUS_ACCESS_DENIED;
    }
    if (!GshGetPasswordInput(Irp, IrpSp, &password) || !LockCheckPassword(password)) {
        Irp->IoStatus.Information = 0;
        return STATUS_ACCESS_DENIED;
    }
    if (!g_pfnZwShutdownSystem) {
        DbgPrint("GSH: shutdown_now failed - ZwShutdownSystem not resolved\n");
        Irp->IoStatus.Information = 0;
        return STATUS_NOT_SUPPORTED;
    }
    DbgPrint("GSH: shutdown_now authorized, initiating shutdown...\n");
    Irp->IoStatus.Information = 0;
    /* 先完成 IRP，再执行关机（避免关机时 IRP 未完成） */
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    g_pfnZwShutdownSystem(ShutdownPowerOff);
    return STATUS_SUCCESS;
}

/* ---- IOCTL: QUERY_LOCK_STATUS（无需密码） ---- */
static NTSTATUS GshIoctlQueryLockStatus(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;
    if (outLen < sizeof(GSH_LOCK_STATUS)) {
        Irp->IoStatus.Information = 0;
        return STATUS_BUFFER_TOO_SMALL;
    }
    PGSH_LOCK_STATUS status = (PGSH_LOCK_STATUS)Irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(status, sizeof(*status));
    status->LockState = LockGetState();
    status->PasswordSet = LockHasPassword() ? 1 : 0;
    ULONG hooked = 0, failed = 0, pending = 0, total = 0;
    StateGetCounts(&hooked, &failed, &pending, &total);
    status->HookedCount = hooked;
    status->FailedCount = failed;
    status->PendingCount = pending;
    g_BlockedCount += HookSampleBlockedCount();
    status->BlockedCount = g_BlockedCount;
    status->Reserved[0] = g_ExitRequested ? 1 : 0;
    Irp->IoStatus.Information = sizeof(GSH_LOCK_STATUS);
    return STATUS_SUCCESS;
}

/* ---- IOCTL: REQUEST_EXIT（通知 BgSrv 退出；必须提供当前密码） ---- */
static NTSTATUS GshIoctlRequestExit(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    PCWSTR password = NULL;
    if (!GshGetPasswordInput(Irp, IrpSp, &password) || !LockCheckPassword(password)) {
        Irp->IoStatus.Information = 0;
        return STATUS_ACCESS_DENIED;
    }
    g_ExitRequested = TRUE;
    DbgPrintEx(0, 0, "[GSH] Exit requested by client.\n");
    Irp->IoStatus.Information = 0;
    return STATUS_SUCCESS;
}

/* ---- IOCTL: CHECK_QUITTING（BgSrv 查询是否允许退出） ---- */
static NTSTATUS GshIoctlCheckQuitting(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    UNREFERENCED_PARAMETER(IrpSp);
    if (Irp->AssociatedIrp.SystemBuffer &&
        Irp->MdlAddress == NULL &&
        IrpSp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ULONG))
    {
        *(PULONG)Irp->AssociatedIrp.SystemBuffer = g_ExitRequested ? 1UL : 0UL;
        Irp->IoStatus.Information = sizeof(ULONG);
        return STATUS_SUCCESS;
    }
    Irp->IoStatus.Information = 0;
    return STATUS_SUCCESS;
}

