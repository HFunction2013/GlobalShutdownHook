# 2. `InfinityHook` 问题 — FIXED (issue #8)
### ~~初始化成功无法拦截 `NtTerminateProcess`.~~
根因：`FakeNtTerminateProcess` 用 `KernelMode` 访问模式引用用户态句柄，`ObReferenceObjectByHandle` 失败导致 BgSrv PID 判断永远不触发。
修复：改用 `ExGetPreviousMode()` + `*PsProcessType`；`g_Quitting` 时放行合法退出。

# 3. 阻止关机计数问题 — FIXED (issue #10)
### ~~貌似 `Blocked` 统计有问题(乱统计....其实没统计).~~
根因：GSH 主驱动 `g_BlockedCount` 从未递增；BgSrv 用 LOCKED 状态变化伪造本地计数；Auxiliary 的真实拦截计数只用于弹窗，未并入 overlay。
修复：overlay Blocked = GSH BlockedCount + Auxiliary 拦截总数（绝对值查询），删除伪造统计。

# 5. `queue` 指令的实际情况和 `inqueue` 情况不对应 — FIXED (issue #9)
根因：模块未加载/进程退出等良性失败时状态永远停留在 NEED_HOOK，pending 只增不减。
修复：worker 将此类条目转为 HOOK_STATE_NONE（不记失败日志）。

# 6. 大部分进程都可以注入 — 已知限制（by design，非 bug）
### 唯独一些 `PPL` 和 `Wow64` 无法注入.
PPL 进程受内核保护，无法注入属预期行为（fail log 中有对应原因）；Wow64 注入明确不支持（STATUS_NOT_SUPPORTED）。

# 7. DKOM/PPL 给 BgSrv 还是无法工作 — FIXED (issue #7)
根因：Auxiliary 内联 PPL 的偏移扫描模式错误；SignatureLevel/SectionSignatureLevel 写到 Protection+1/+2（正确为 -2/-1）且三字段写同一字节（正确为查表，WinTcb -> 0x0E/0x0C）；DKOM 硬编码 ActiveProcessLinks=0x448。
修复：照抄 PPLcontrol OffsetFinder（PsIsProtectedProcess[Light]+2 WORD 交叉验证，PsGetProcessId+3 推导 ActiveProcessLinks）；三字段正确写入并读回验证；Client init 优先走 Auxiliary IOCTL（PsLookupProcessByProcessId 不受 DKOM 隐藏影响），失败回退 PPLcontrol.exe。

# 8. shutdown_now 双重完成 IRP — FIXED (issue #11)
根因：`GshIoctlShutdownNow` 内部 complete 后，外层 dispatch 又 complete 同一 IRP，可能 bugcheck。
修复：dispatch 对 SHUTDOWN_NOW 直接 return；Client shutdown_now 先向 Auxiliary 发送 ARM 打开放行窗口。

# 9. Client GUI 问题 — FIXED (issue #6)
修复：Per-Monitor V2 DPI 感知与字体缩放；按钮 hover 高亮真正生效（WM_MOUSELEAVE）；输出区等宽字体对齐表格；按钮均分客户区宽度、组标签不再被裁；缓存 GDI 画刷修复泄漏。
