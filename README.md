# RDP Monitor

Windows 远程桌面服务监听工具。以 Windows 服务方式运行在被远程的服务器上，持续监控 RDP 服务状态和客户端连接活动，在异常断连时自动诊断根因并输出环境快照，辅助运维人员排查 RDP 连接问题。

## 功能特性

- **服务状态监控** — 实时轮询 TermService（Remote Desktop Services）运行状态，状态变化自动记录
- **客户端连接追踪** — 通过 Windows 事件日志捕获会话登录/注销/断开/重连，辅以 WTS API 轮询防止事件遗漏
- **异常断连诊断** — 综合检查服务状态、端口监听、断开原因码（Reason Code），判定为服务问题/网络问题/客户端问题
- **环境诊断快照** — 断开时自动收集 TCP 连接状态、ICMP 网络探测、CPU/内存使用率、网卡状态，辅助排查"服务端无响应"类问题
- **日志记录** — 人类可读纯文本格式，按天轮转，默认保留 30 天，超期自动清理
- **Windows 服务** — 以 SCM 服务运行，支持 `install`/`uninstall`/`run`（前台调试）子命令
- **TOML 配置** — 可执行文件同目录下 `config.toml`，首次启动自动生成默认配置

## 使用方式

```bash
# 前台调试运行（测试用）
rdp_monitor run

# 安装为 Windows 服务（自动启动）
rdp_monitor install

# 卸载服务
rdp_monitor uninstall

# 无参数 = SCM 启动服务模式
rdp_monitor
```

## 日志输出示例

```
2026-06-28 16:35:00.123 WARN  [日志] 会话异常断开 | id=Some(2) user=Some("admin") reason=5 诊断=客户端侧问题: 客户端网络连接中断
2026-06-28 16:35:00.456 WARN  [诊断快照]
--- 诊断快照 ---
TCP连接: LISTEN=1 ESTABLISHED=0 TIME_WAIT=1 CLOSE_WAIT=0 other=0
ICMP探测: 成功 RTT=12ms
系统资源: CPU空闲=95.2% 内存使用=42% 可用=4096MB
网卡状态:
  [UP] {GUID} (Intel PRO/1000) ip=192.168.1.100
--- 快照结束 ---
```

## 构建

### 环境要求

- Rust 2024 Edition（1.85+）
- Windows 10/11 或 Windows Server 2016+
- 管理员权限（安装服务时需要）

### 构建步骤

```bash
# 克隆仓库
git clone https://github.com/your-username/rdp_monitor.git
cd rdp_monitor

# 构建 release 版本
cargo build --release

# 产物位于 target/release/rdp_monitor.exe
```

## 配置

配置文件 `config.toml` 位于可执行文件同目录，首次运行自动生成：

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

## 诊断快照说明

当前场收到"服务端无响应"但 Windows 实际正常运行时，可从日志中的诊断快照获得以下信息：

| 快照数据 | 排查方向 |
|---------|---------|
| TCP 连接状态 | ESTABLISHED=0 表示无活跃连接；TIME_WAIT 多表示频繁重连 |
| ICMP 探测 | ping 成功 = 网络已恢复（瞬断）；ping 失败 = 网络持续异常 |
| CPU 空闲率 | <5% 表示 CPU 满载导致无响应 |
| 内存使用率 | >95% 表示内存不足 |
| 网卡状态 | DOWN 表示虚拟机网络适配器异常 |

## 许可证

[MIT License](LICENSE)
