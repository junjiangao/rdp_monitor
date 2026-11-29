# RDP Monitor

[![CI](https://github.com/junjiangao/rdp_monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/junjiangao/rdp_monitor/actions/workflows/ci.yml)

部署在 Windows 被控端的 RDP 监控服务。通过 Windows 服务控制管理器（SCM）接收会话变化通知，每秒增量读取事件日志，并定期使用 WTS 补查当前会话。服务以 LocalSystem 身份在会话 0 运行，RDP 断开或用户注销后继续监控。

## 安装和查看

支持 Windows 10/11 或 Windows Server 2016+。在被控机上以管理员身份运行 PowerShell。将 EXE 放到管理员控制的位置，例如 `C:\Program Files\RdpMonitor`。请确保 EXE、配置和日志目录只允许 Administrators 与 SYSTEM 写入。日志包含用户名和客户端地址，应限制读取权限。

```powershell
Set-Location "$env:ProgramFiles\RdpMonitor"
.\rdp_monitor.exe install
Get-Service RdpMonitor
.\rdp_monitor.exe sessions
.\rdp_monitor.exe check
Get-ChildItem .\logs\rdp_monitor.*.log | Sort-Object LastWriteTime
```

`install` 注册开机启动、发出启动请求，并为服务异常退出配置 5 秒、15 秒、60 秒重启。正常停止服务不会触发恢复。前台命令 `run` 适合调试，经由 RDP 启动的前台进程会随交互登录会话结束而退出。升级已安装的旧版本时，在管理员终端运行旧版 `uninstall`，确认服务已停止后替换 EXE，再运行新版 `install`。配置和既有日志保留在原目录。

`sessions` 输出当前主机可见的会话 ID、状态、锁定状态、域和用户名、客户端名称、客户端报告的 IPv4/IPv6，以及 Windows 提供的登录和连接时间。若断开会话已无协议或站点名，程序会保留已知的 RDP 标识，无法确认协议的会话会标为 `rdp_confirmed=false`。管理员可使用此命令快速检查当前状态。`check` 继续检查 RDP 开关、TermService、监听端口、NLA 和网卡状态。

## 断连排查

| 日志 | 可以确认的信息 |
| --- | --- |
| `scm_session_change`、`wts_session_*` | 建立、断开、登录、注销、锁定、解锁等会话通知，或 WTS 查到的会话状态及变化 |
| `windows_rdp_event` | RdpCoreTS 131 到达服务端的连接、RemoteConnectionManager 1149 认证事件、LocalSessionManager 21–25、39、40，以及 Security 4625 的远程交互登录失败状态 |
| `rdp_port_wfp_block` | Security 5157/5152 确认 WFP 阻止了读到的连接或报文。保留客户端地址、原始两端地址及端口、传输协议、被拦应用/PID、过滤器运行时 ID。Windows 提供 Filter Origin 时一并记录，仍可查询的活动过滤器补充名称、提供商和服务名 |
| `rdp_disconnect_observed`、`disconnect_snapshot` | 首次发现断开时的 TermService、IPv4/IPv6 TCP 状态和监听 PID、内存与网卡等主机侧现场 |
| `rdp_disconnect_evidence` | 汇总同一 Windows 会话在断开前后 5 秒内的原因码、发起断开的会话和注销事件，以及同一对端地址上可能相关的本机 WFP 记录 |

日志带 UTC 时间。Windows 事件保留来源、事件编号、记录编号和可用的 Activity ID。WFP 的 PID 指流量被拦截的应用，过滤器和提供商字段用来定位执行拦截的策略。基于地址与时间的 WFP 匹配属于线索，共享 NAT 或网关时尤其需要结合源端口、Windows 事件及网关日志核对。没有 Windows 原因码、注销事件或相关 WFP 记录时，汇总记录为 `unknown`。客户端掉电、上游 VPN/防火墙丢包、NLA 阶段只被记录成网络登录失败等情况，需要相应设备或客户端日志补证。Windows 重启、系统事件滚动覆盖或通道禁用也会影响可观测范围。服务启动会补读最近 60 秒的系统事件，跨重启可能看到同一事件记录编号。

### 查看或开启 Windows 审核

程序读取已有审核事件，审核策略由管理员或域 GPO 管理。可在管理员 PowerShell 中启用失败审核，GUID 跨 Windows 显示语言通用。

```powershell
# 5157，过滤平台连接被阻止
auditpol.exe /set '/subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}' /failure:enable
# 4625，登录失败
auditpol.exe /set '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /failure:enable
# 5152，按报文记录，建议只在短期排查需要时启用
auditpol.exe /set '/subcategory:{0CCE9225-69AE-11D9-BED3-505054503030}' /failure:enable
```

MS 文档：[Windows 防火墙过滤器来源](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/filter-origin-documentation)、[RDP 客户端报告地址的限制](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/ns-wtsapi32-wts_client_address)。

## 配置

`config.toml` 位于 EXE 同目录，首次运行时生成。Windows 自定义 RDP 监听端口后，请同步配置 `rdp_port`。日志按 UTC 日期轮转，默认保留 30 天，设为 `0` 时停用自动清理。相对目录以 EXE 的目录为基准。

```toml
[monitor]
poll_interval_secs = 10
rdp_port = 3389

[logging]
log_dir = "logs"
log_retention_days = 30
log_level = "info"

[service]
service_name = "RdpMonitor"
service_display_name = "Remote Desktop Monitor Service"
service_description = "Monitors RDP client connections, disconnections, and service status on the local host."
```

## 构建和验收

在 Windows 上使用支持 Rust 2024 Edition 的稳定工具链。

```powershell
cargo test --locked
cargo build --locked --release
```

上线前，可用两个客户端先后登录，记录会话 ID，然后锁定、重连和注销其中一个会话，确认另一会话持续被监控、服务仍为 Running、日志仍在追加。排查本机防火墙时，从隔离的测试客户端验证端口拦截，确认 `rdp_port_wfp_block` 能关联 Windows Security 记录。

## 许可

[MIT](LICENSE)
