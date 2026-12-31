#pragma once

#include "common.h"

/* Embedded PPLControl backend.
 * The original RTCore64.sys IOCTL transport is intentionally gone; all kernel
 * reads/writes go through the persistent GIO (gdrv) BYOVD bridge instead. */
class RTCore
{
public:
	RTCore();
	~RTCore();
	BOOL Read8(ULONG_PTR Address, PBYTE Value);
	BOOL Read16(ULONG_PTR Address, PWORD Value);
	BOOL Read32(ULONG_PTR Address, PDWORD Value);
	BOOL Read64(ULONG_PTR Address, PDWORD64 Value);
	BOOL ReadPtr(ULONG_PTR Address, PULONG_PTR Value);
	BOOL Write8(ULONG_PTR Address, BYTE Value);
	BOOL Write16(ULONG_PTR Address, WORD Value);
	BOOL Write32(ULONG_PTR Address, DWORD Value);
	BOOL Write64(ULONG_PTR Address, DWORD64 Value);
};
