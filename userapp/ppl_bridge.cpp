/*
 * ppl_bridge.cpp - C entry point around the embedded PPLControl sources.
 *
 * KernelIo Read/Write in this folder are implemented with the persistent GIO
 * (gdrv) device, so ClientGUI/ShutdownHookClient no longer extract RTCore64.sys
 * or execute an external PPLcontrol.exe.
 */
#include "pplcontrol/Controller.h"
#include "pplcontrol/OffsetFinder.h"
#include "pplcontrol/KernelIo.h"

extern "C" int EmbeddedPplProtectProcess(unsigned long pid)
{
    if (pid == 0)
        return 1;

    KernelIo rtc;
    OffsetFinder offsets;
    if (!offsets.FindAllOffsets())
        return 2;

    Controller controller(&rtc, &offsets);
    return controller.ProtectProcess((DWORD)pid, L"PPL", L"WinTcb") ? 0 : 3;
}
