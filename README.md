# 必读: 操作限制
[已知问题](KNOWN_ISSUES.md)

# GlobalShutdownHook

全局拦截 Windows 关机/注销 API 的内核驱动，阻止系统关机、重启和注销。

## 许可证: MIT

本项目仅供学习和研究使用。请勿用于非法用途。

## Build variants (x64)

Use `build.bat` with one of the three switches (or call `scripts/build.ps1 -Variant <name>`):

| Switch | Driver load path | Requirements |
| --- | --- | --- |
| `-BYOVD` | Embedded signed gdrv/GIO driver temporarily disables DSE; embedded PPLControl uses gdrv for kernel R/W | Administrator, no test signing |
| `-testsigning` | Drivers are loaded through the Service Control Manager | Run `enable-testsigning.bat` as Administrator, reboot |
| `-testsigning-cer` | Same as `-testsigning`, plus installs the bundled `HFunction2013.cer` (Root + TrustedPublisher) automatically or via `install-cert.bat` | Run `install-cert.bat` (or let client install adjacent cert), test signing enabled |

All release packages are Authenticode-signed with an `HFunction2013` code-signing certificate in CI.

### Implemented components

- `ClientGUI.exe` / `ShutdownHookClient.exe`: `PPLControl` sources are compiled into the clients (`userapp/pplcontrol`) with a gdrv-backed kernel read/write backend; no `RTCore64.sys` or external `PPLcontrol.exe`/`HideProcess.sys` is required.
- `Auxiliary.sys`: DKOM hides the BgSrv process and unlinks `GlobalShutdownHook.sys`/`Auxiliary.sys` from the kernel module lists; links are restored on password-protected quit/unload.
- GUI uses native Win32 `BUTTON`/`EDIT` controls (UIAutomation accessible), embeds a `requireAdministrator` + Per-Monitor V2 DPI manifest, fixes the modal dialog show/loop hang (`WS_VISIBLE` + done flag), and supports `--ui-selftest` for the automated UIAutomation check in `ci/gui-uia-test.ps1`.
- `BlockedCount` sums real shutdown attempts blocked by GSH inline-hook per-process counters and Auxiliary `NtShutdownSystem`/`NtInitiatePowerAction`; BgSrv refreshes the Auxiliary counter before painting.
