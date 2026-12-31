#include "RTCore.h"

extern "C" int GdrvReadKernel(unsigned long long Address, void* Buffer, unsigned long Size);
extern "C" int GdrvWriteKernel(unsigned long long Address, const void* Buffer, unsigned long Size);

RTCore::RTCore()
{
}

RTCore::~RTCore()
{
}

BOOL RTCore::Read8(ULONG_PTR Address, PBYTE Value)
{
	DWORD dwValue = 0;
	if (!GdrvReadKernel((unsigned long long)Address, &dwValue, sizeof(dwValue)))
		return FALSE;
	*Value = (BYTE)(dwValue & 0xff);
	return TRUE;
}

BOOL RTCore::Read16(ULONG_PTR Address, PWORD Value)
{
	DWORD dwValue = 0;
	if (!GdrvReadKernel((unsigned long long)Address, &dwValue, sizeof(dwValue)))
		return FALSE;
	*Value = (WORD)(dwValue & 0xffff);
	return TRUE;
}

BOOL RTCore::Read32(ULONG_PTR Address, PDWORD Value)
{
	return GdrvReadKernel((unsigned long long)Address, Value, sizeof(*Value)) ? TRUE : FALSE;
}

BOOL RTCore::Read64(ULONG_PTR Address, PDWORD64 Value)
{
	DWORD64 v = 0;
	if (!GdrvReadKernel((unsigned long long)Address, &v, sizeof(v)))
		return FALSE;
	*Value = v;
	return TRUE;
}

BOOL RTCore::ReadPtr(ULONG_PTR Address, PULONG_PTR Value)
{
	return Read64(Address, Value);
}

BOOL RTCore::Write8(ULONG_PTR Address, BYTE Value)
{
	return GdrvWriteKernel((unsigned long long)Address, &Value, sizeof(Value)) ? TRUE : FALSE;
}

BOOL RTCore::Write16(ULONG_PTR Address, WORD Value)
{
	return GdrvWriteKernel((unsigned long long)Address, &Value, sizeof(Value)) ? TRUE : FALSE;
}

BOOL RTCore::Write32(ULONG_PTR Address, DWORD Value)
{
	return GdrvWriteKernel((unsigned long long)Address, &Value, sizeof(Value)) ? TRUE : FALSE;
}

BOOL RTCore::Write64(ULONG_PTR Address, DWORD64 Value)
{
	return GdrvWriteKernel((unsigned long long)Address, &Value, sizeof(Value)) ? TRUE : FALSE;
}
