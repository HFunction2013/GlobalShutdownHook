#include "KernelIo.h"

extern "C" int GdrvReadKernel(unsigned long long Address, void* Buffer, unsigned long Size);
extern "C" int GdrvWriteKernel(unsigned long long Address, const void* Buffer, unsigned long Size);

KernelIo::KernelIo()
{
}

KernelIo::~KernelIo()
{
}

BOOL KernelIo::Read8(ULONG_PTR Address, PBYTE Value)
{
	DWORD dwValue = 0;
	if (!GdrvReadKernel((unsigned long long)Address, &dwValue, sizeof(dwValue)))
		return FALSE;
	*Value = (BYTE)(dwValue & 0xff);
	return TRUE;
}

BOOL KernelIo::Read16(ULONG_PTR Address, PWORD Value)
{
	DWORD dwValue = 0;
	if (!GdrvReadKernel((unsigned long long)Address, &dwValue, sizeof(dwValue)))
		return FALSE;
	*Value = (WORD)(dwValue & 0xffff);
	return TRUE;
}

BOOL KernelIo::Read32(ULONG_PTR Address, PDWORD Value)
{
	return GdrvReadKernel((unsigned long long)Address, Value, sizeof(*Value)) ? TRUE : FALSE;
}

BOOL KernelIo::Read64(ULONG_PTR Address, PDWORD64 Value)
{
	DWORD64 v = 0;
	if (!GdrvReadKernel((unsigned long long)Address, &v, sizeof(v)))
		return FALSE;
	*Value = v;
	return TRUE;
}

BOOL KernelIo::ReadPtr(ULONG_PTR Address, PULONG_PTR Value)
{
	return Read64(Address, Value);
}

BOOL KernelIo::Write8(ULONG_PTR Address, BYTE Value)
{
	return GdrvWriteKernel((unsigned long long)Address, &Value, sizeof(Value)) ? TRUE : FALSE;
}

BOOL KernelIo::Write16(ULONG_PTR Address, WORD Value)
{
	return GdrvWriteKernel((unsigned long long)Address, &Value, sizeof(Value)) ? TRUE : FALSE;
}

BOOL KernelIo::Write32(ULONG_PTR Address, DWORD Value)
{
	return GdrvWriteKernel((unsigned long long)Address, &Value, sizeof(Value)) ? TRUE : FALSE;
}

BOOL KernelIo::Write64(ULONG_PTR Address, DWORD64 Value)
{
	return GdrvWriteKernel((unsigned long long)Address, &Value, sizeof(Value)) ? TRUE : FALSE;
}
