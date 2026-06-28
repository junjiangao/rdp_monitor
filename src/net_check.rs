//! 网络与系统环境诊断快照
//!
//! 在 RDP 异常断连时收集以下信息，辅助前场技术人员排查：
//!
//! 1. TCP 连接状态：RDP 端口当前 ESTABLISHED 连接数及各状态分布
//! 2. ICMP 探测：断开时主动 ping 客户端 IP，判断网络是否恢复
//! 3. 系统资源：CPU 空闲率、内存使用率，排除"卡死"
//! 4. 网卡状态：UP 状态网卡列表及 IP，排除虚拟机网络栈异常

use std::mem;

use windows::Win32::Foundation::FILETIME;
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::GetSystemTimes;

/// 诊断快照 — 断连时刻的环境信息
#[derive(Debug, Clone)]
pub struct DiagnosticSnapshot {
    /// TCP 连接状态摘要
    pub tcp_connections: TcpConnectionSummary,
    /// ICMP 探测结果
    pub ping_result: PingResult,
    /// 系统资源
    pub system_resources: SystemResources,
    /// 网卡状态列表
    pub adapters: Vec<AdapterInfo>,
}

impl std::fmt::Display for DiagnosticSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "--- 诊断快照 ---")?;
        writeln!(f, "TCP连接: {}", self.tcp_connections)?;
        writeln!(f, "ICMP探测: {}", self.ping_result)?;
        writeln!(f, "系统资源: {}", self.system_resources)?;
        writeln!(f, "网卡状态:")?;
        if self.adapters.is_empty() {
            writeln!(f, "  (无可用网卡)")?;
        } else {
            for adapter in &self.adapters {
                writeln!(f, "  {}", adapter)?;
            }
        }
        write!(f, "--- 快照结束 ---")
    }
}

/// TCP 连接状态摘要
#[derive(Debug, Clone)]
pub struct TcpConnectionSummary {
    pub established: u32,
    pub time_wait: u32,
    pub close_wait: u32,
    pub listening: u32,
    pub other: u32,
}

impl std::fmt::Display for TcpConnectionSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "LISTEN={} ESTABLISHED={} TIME_WAIT={} CLOSE_WAIT={} other={}",
            self.listening, self.established, self.time_wait, self.close_wait, self.other
        )
    }
}

/// ICMP 探测结果
#[derive(Debug, Clone)]
pub enum PingResult {
    Skipped(String),
    Success { rtt_ms: u32 },
    Failed(String),
}

impl std::fmt::Display for PingResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Skipped(reason) => write!(f, "跳过({})", reason),
            Self::Success { rtt_ms } => write!(f, "成功 RTT={}ms", rtt_ms),
            Self::Failed(reason) => write!(f, "失败({})", reason),
        }
    }
}

/// 系统资源快照
#[derive(Debug, Clone)]
pub struct SystemResources {
    pub cpu_idle_percent: f64,
    pub memory_usage_percent: u32,
    pub available_memory_mb: u64,
}

impl std::fmt::Display for SystemResources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CPU空闲={:.1}% 内存使用={}% 可用={}MB",
            self.cpu_idle_percent, self.memory_usage_percent, self.available_memory_mb
        )
    }
}

/// 网卡信息
#[derive(Debug, Clone)]
pub struct AdapterInfo {
    pub name: String,
    pub friendly_name: String,
    pub ipv4_addresses: Vec<String>,
    pub is_up: bool,
}

impl std::fmt::Display for AdapterInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let status = if self.is_up { "UP" } else { "DOWN" };
        let ips = if self.ipv4_addresses.is_empty() {
            "无IP".to_string()
        } else {
            self.ipv4_addresses.join(",")
        };
        write!(
            f,
            "[{}] {} ({}) ip={}",
            status, self.name, self.friendly_name, ips
        )
    }
}

/// 收集完整诊断快照
pub fn collect_snapshot(rdp_port: u16, client_ip: Option<&str>) -> DiagnosticSnapshot {
    DiagnosticSnapshot {
        tcp_connections: collect_tcp_connections(rdp_port),
        ping_result: ping_client(client_ip),
        system_resources: collect_system_resources(),
        adapters: collect_adapters(),
    }
}

/// 收集 RDP 端口的 TCP 连接状态分布
fn collect_tcp_connections(rdp_port: u16) -> TcpConnectionSummary {
    let mut summary = TcpConnectionSummary {
        established: 0,
        time_wait: 0,
        close_wait: 0,
        listening: 0,
        other: 0,
    };

    unsafe {
        // 查 LISTEN 状态
        let mut buf_size: u32 = 0;
        let _ = GetExtendedTcpTable(
            None,
            &mut buf_size as *mut u32,
            false,
            AF_INET.0.into(),
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
        if buf_size > 0 {
            let mut buf = vec![0u8; buf_size as usize];
            let result = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut buf_size,
                false,
                AF_INET.0.into(),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );
            if result == 0 {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let count = table.dwNumEntries;
                let rows = std::slice::from_raw_parts(
                    &table.table as *const MIB_TCPROW_OWNER_PID,
                    count as usize,
                );
                let target = rdp_port.to_be() as u32;
                for row in rows.iter().take(count as usize) {
                    if row.dwLocalPort == target {
                        summary.listening = 1;
                        break;
                    }
                }
            }
        }

        // 查所有连接状态
        let mut buf_size: u32 = 0;
        let _ = GetExtendedTcpTable(
            None,
            &mut buf_size as *mut u32,
            false,
            AF_INET.0.into(),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if buf_size == 0 {
            return summary;
        }

        let mut buf = vec![0u8; buf_size as usize];
        let result = GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut buf_size,
            false,
            AF_INET.0.into(),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if result != 0 {
            return summary;
        }

        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries;
        let rows =
            std::slice::from_raw_parts(&table.table as *const MIB_TCPROW_OWNER_PID, count as usize);
        let target = rdp_port.to_be() as u32;

        for row in rows.iter().take(count as usize) {
            if row.dwLocalPort != target {
                continue;
            }
            match row.dwState {
                5 => summary.established += 1,
                12 => summary.time_wait += 1,
                8 => summary.close_wait += 1,
                2 => {}
                _ => summary.other += 1,
            }
        }
    }

    summary
}

/// ICMP ping 客户端 IP（超时 3 秒）
fn ping_client(client_ip: Option<&str>) -> PingResult {
    use std::net::Ipv4Addr;

    let ip_str = match client_ip {
        Some(ip) if !ip.is_empty() => ip,
        _ => return PingResult::Skipped("无客户端IP".to_string()),
    };

    let dest: Ipv4Addr = match ip_str.parse() {
        Ok(addr) => addr,
        Err(_) => return PingResult::Skipped(format!("IP格式无效: {}", ip_str)),
    };

    let dest_bytes = dest.octets();
    let timeout_ms: u32 = 3000;

    unsafe {
        let icmp_handle = match IcmpCreateFile() {
            Ok(h) => h,
            Err(e) => return PingResult::Failed(format!("IcmpCreateFile 失败: {}", e)),
        };

        let send_data = [0u8; 32];
        let mut reply_buf = vec![0u8; mem::size_of::<ICMP_ECHO_REPLY>() + send_data.len() + 8];

        let reply_count = IcmpSendEcho(
            icmp_handle,
            u32::from_ne_bytes(dest_bytes),
            send_data.as_ptr() as *const core::ffi::c_void,
            send_data.len() as u16,
            None,
            reply_buf.as_mut_ptr() as *mut core::ffi::c_void,
            reply_buf.len() as u32,
            timeout_ms,
        );

        let _ = IcmpCloseHandle(icmp_handle);

        if reply_count == 0 {
            let err = windows::core::Error::from_win32();
            return PingResult::Failed(format!("超时或不可达: {}", err));
        }

        let reply = &*(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY);
        PingResult::Success {
            rtt_ms: reply.RoundTripTime,
        }
    }
}

/// 收集系统资源
fn collect_system_resources() -> SystemResources {
    let cpu_idle = get_cpu_idle_percent();
    let (mem_usage, avail_mb) = get_memory_status();
    SystemResources {
        cpu_idle_percent: cpu_idle,
        memory_usage_percent: mem_usage,
        available_memory_mb: avail_mb,
    }
}

/// 获取 CPU 空闲率（系统启动至今平均，用于判断是否卡死）
fn get_cpu_idle_percent() -> f64 {
    unsafe {
        let mut idle = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();

        let result = GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user));
        if result.is_err() {
            return -1.0;
        }

        let idle_time = filetime_to_u64(&idle);
        let kernel_time = filetime_to_u64(&kernel);
        let user_time = filetime_to_u64(&user);

        let total = kernel_time + user_time;
        if total == 0 {
            return -1.0;
        }

        (idle_time as f64 / total as f64) * 100.0
    }
}

fn filetime_to_u64(ft: &FILETIME) -> u64 {
    (ft.dwLowDateTime as u64) | ((ft.dwHighDateTime as u64) << 32)
}

/// 获取内存状态
fn get_memory_status() -> (u32, u64) {
    unsafe {
        let mut mem_status: MEMORYSTATUSEX = mem::zeroed();
        mem_status.dwLength = mem::size_of::<MEMORYSTATUSEX>() as u32;
        let result = GlobalMemoryStatusEx(&mut mem_status);
        if result.is_err() {
            return (0, 0);
        }
        let avail_mb = mem_status.ullAvailPhys / (1024 * 1024);
        (mem_status.dwMemoryLoad, avail_mb)
    }
}

/// 收集 UP 状态网卡的 IPv4 信息（使用 GetAdaptersInfo，更简单）
pub(crate) fn collect_adapters() -> Vec<AdapterInfo> {
    let mut adapters = Vec::new();

    unsafe {
        let mut buf_size: u32 = 0;
        let _ = GetAdaptersInfo(None, &mut buf_size);
        if buf_size == 0 {
            return adapters;
        }

        let mut buf = vec![0u8; buf_size as usize];
        let result = GetAdaptersInfo(
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_INFO),
            &mut buf_size,
        );
        if result != 0 {
            return adapters;
        }

        let mut current: *const IP_ADAPTER_INFO = buf.as_ptr() as *const IP_ADAPTER_INFO;

        while !current.is_null() {
            let adapter = &*current;

            let name = cstr_to_string(adapter.AdapterName.as_ptr(), adapter.AdapterName.len());
            let friendly = cstr_to_string(adapter.Description.as_ptr(), adapter.Description.len());

            let is_up = adapter.Type != 0; // 简单判断：有类型即存在
            let mut ipv4_addrs = Vec::new();

            let mut addr_ptr: *const IP_ADDR_STRING = &raw const adapter.IpAddressList;
            while !addr_ptr.is_null() {
                let addr_entry = &*addr_ptr;
                let ip = cstr_to_string(
                    addr_entry.IpAddress.String.as_ptr(),
                    addr_entry.IpAddress.String.len(),
                );
                if !ip.is_empty() && ip != "0.0.0.0" {
                    ipv4_addrs.push(ip);
                }
                addr_ptr = addr_entry.Next;
            }

            adapters.push(AdapterInfo {
                name,
                friendly_name: friendly,
                ipv4_addresses: ipv4_addrs,
                is_up,
            });

            current = adapter.Next;
        }
    }

    adapters
}

fn cstr_to_string(ptr: *const i8, max_len: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let bytes = std::slice::from_raw_parts(ptr as *const u8, max_len);
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(max_len);
        String::from_utf8_lossy(&bytes[..end]).to_string()
    }
}
