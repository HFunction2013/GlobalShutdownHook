/*
 * variant_prep.c - build-variant environmental preparation.
 *
 *   GSH_VARIANT_BYOVD          : no preparation (embedded gdrv handles DSE).
 *   GSH_VARIANT_TESTSIGNING    : ensure Windows test signing is enabled.
 *   GSH_VARIANT_TESTSIGNING_CER: also install the adjacent HFunction2013.cer
 *                                into LocalMachine Root + TrustedPublisher.
 */
#include <windows.h>
#include <wchar.h>
#include <stdlib.h>
#include <wincrypt.h>
#include <stdio.h>

typedef long NTSTATUS;
typedef NTSTATUS (NTAPI *PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

typedef struct _GSH_CI_INFO {
    ULONG Length;
    ULONG CodeIntegrityOptions;
} GSH_CI_INFO;

#define GSH_SystemCodeIntegrityInformation 103
#define GSH_CODEINTEGRITY_OPTION_ENABLED   0x01
#define GSH_CODEINTEGRITY_OPTION_TESTSIGN  0x02

const WCHAR* GshVariantName(void)
{
#if defined(GSH_VARIANT_TESTSIGNING_CER)
    return L"testsigning-cer";
#elif defined(GSH_VARIANT_TESTSIGNING)
    return L"testsigning";
#elif defined(GSH_VARIANT_BYOVD)
    return L"BYOVD";
#else
    return L"BYOVD(default)";
#endif
}

static void VariantModuleDirectory(WCHAR* out, DWORD outChars)
{
    if (!out || outChars == 0) return;
    out[0] = L'\0';
    DWORD len = GetModuleFileNameW(NULL, out, outChars);
    if (len == 0 || len >= outChars) { out[0] = L'\0'; return; }
    WCHAR* slash = wcsrchr(out, L'\\');
    if (slash) *(slash + 1) = L'\0';
    else out[0] = L'\0';
}

int GshIsTestSigningEnabled(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    PFN_NtQuerySystemInformation pf = ntdll
        ? (PFN_NtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation") : NULL;
    if (!pf) return 0;
    GSH_CI_INFO info;
    ZeroMemory(&info, sizeof(info));
    info.Length = sizeof(info);
    ULONG ret = 0;
    if (pf(GSH_SystemCodeIntegrityInformation, &info, sizeof(info), &ret) < 0)
        return 0;
    return (info.CodeIntegrityOptions & GSH_CODEINTEGRITY_OPTION_TESTSIGN) != 0;
}

/* Returns: 0 already enabled, 1 newly enabled (reboot required), -1 failed. */
int GshEnsureTestSigningEnabled(void)
{
    if (GshIsTestSigningEnabled()) return 0;
    WCHAR sysDir[MAX_PATH] = {0};
    if (GetSystemDirectoryW(sysDir, MAX_PATH) == 0) return -1;
    WCHAR cmd[MAX_PATH * 2];
    swprintf_s(cmd, _countof(cmd), L"\"%ls\\bcdedit.exe\" /set testsigning on", sysDir);
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return -1;
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (exitCode == 0) ? 1 : -1;
}

static int AddCertToStore(const char* storeName, const BYTE* data, DWORD dataLen)
{
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_LOCAL_MACHINE, storeName);
    if (!store) return -1;
    PCCERT_CONTEXT ctx = CertCreateCertificateContext(
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, data, dataLen);
    if (!ctx) { CertCloseStore(store, 0); return -1; }
    BOOL ok = CertAddCertificateContextToStore(store, ctx,
        CERT_STORE_ADD_REPLACE_EXISTING, NULL);
    CertFreeCertificateContext(ctx);
    CertCloseStore(store, 0);
    return ok ? 0 : -1;
}

/* Returns 0 if installed/already present, -1 if cer missing/unreadable, -2 store failed. */
int GshInstallAdjacentCertificate(void)
{
    WCHAR dir[MAX_PATH];
    VariantModuleDirectory(dir, MAX_PATH);
    if (dir[0] == L'\0') return -1;
    WCHAR cerPath[MAX_PATH];
    swprintf_s(cerPath, _countof(cerPath), L"%lsHFunction2013.cer", dir);
    HANDLE h = CreateFileW(cerPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD size = GetFileSize(h, NULL);
    if (size == 0 || size == INVALID_FILE_SIZE || size > 1024 * 1024) {
        CloseHandle(h);
        return -1;
    }
    BYTE* data = (BYTE*)HeapAlloc(GetProcessHeap(), 0, size);
    if (!data) { CloseHandle(h); return -1; }
    DWORD read = 0;
    BOOL ok = ReadFile(h, data, size, &read, NULL) && read == size;
    CloseHandle(h);
    int result = 0;
    if (!ok) result = -1;
    else {
        if (AddCertToStore("Root", data, size) != 0) result = -2;
        if (AddCertToStore("TrustedPublisher", data, size) != 0) result = -2;
    }
    HeapFree(GetProcessHeap(), 0, data);
    return result;
}

/*
 * Combined preparation called by ClientGUI/ShutdownHookClient before loading drivers.
 * Returns 0 ready, 1 test signing was enabled but a reboot is required, <0 error.
 */
int GshPrepareBuildVariant(void)
{
#if defined(GSH_VARIANT_TESTSIGNING) || defined(GSH_VARIANT_TESTSIGNING_CER)
    int ts = GshEnsureTestSigningEnabled();
    if (ts < 0) return -10;
    if (ts == 1) return 1; /* reboot required */
#if defined(GSH_VARIANT_TESTSIGNING_CER)
    int cer = GshInstallAdjacentCertificate();
    if (cer == -1) return -11; /* HFunction2013.cer missing */
    if (cer == -2) return -12; /* store add failed (need admin?) */
#endif
#endif
    return 0;
}
