//! Passive, host-side diagnostics at the time a disconnect is observed.

use std::collections::{BTreeMap, BTreeSet};
use std::mem;

use anyhow::{bail, Result};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, FILETIME};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::GetSystemTimes;

#[derive(Debug, Default)]
pub struct TcpSnapshot {
    pub listener_pids: BTreeSet<u32>,
    states: BTreeMap<u32, usize>,
}

impl TcpSnapshot {
    fn add(&mut self, state: u32, pid: u32) {
        if state == 2 {
            self.listener_pids.insert(pid);
        }
        *self.states.entry(state).or_default() += 1;
    }
}

pub fn tcp_snapshot(port: u16) -> (Result<TcpSnapshot>, Result<TcpSnapshot>) {
    let v4 = tcp_rows::<MIB_TCPROW_OWNER_PID>(
        AF_INET.0.into(),
        mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table),
    )
    .map(|rows| {
        let mut snapshot = TcpSnapshot::default();
        for row in rows {
            if u16::from_be(row.dwLocalPort as u16) == port {
                snapshot.add(row.dwState, row.dwOwningPid);
            }
        }
        snapshot
    });
    let v6 = tcp_rows::<MIB_TCP6ROW_OWNER_PID>(
        AF_INET6.0.into(),
        mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
    )
    .map(|rows| {
        let mut snapshot = TcpSnapshot::default();
        for row in rows {
            if u16::from_be(row.dwLocalPort as u16) == port {
                snapshot.add(row.dwState, row.dwOwningPid);
            }
        }
        snapshot
    });
    (v4, v6)
}

fn tcp_rows<T: Copy>(family: u32, row_offset: usize) -> Result<Vec<T>> {
    let mut bytes = 0;
    let mut buffer = Vec::<u32>::new();
    for _ in 0..4 {
        let data = (!buffer.is_empty()).then(|| buffer.as_mut_ptr().cast());
        let result = unsafe {
            GetExtendedTcpTable(data, &mut bytes, false, family, TCP_TABLE_OWNER_PID_ALL, 0)
        };
        if result == ERROR_INSUFFICIENT_BUFFER.0 {
            buffer.resize((bytes as usize).div_ceil(size_of::<u32>()), 0);
            continue;
        }
        if result != 0 {
            bail!("GetExtendedTcpTable error {result}");
        }
        let count = buffer.first().copied().unwrap_or_default() as usize;
        if count == 0 {
            return Ok(Vec::new());
        }
        let capacity = (bytes as usize).min(buffer.len() * size_of::<u32>());
        anyhow::ensure!(
            count <= capacity.saturating_sub(row_offset) / size_of::<T>(),
            "Invalid TCP table size"
        );
        let data = buffer.as_ptr().cast::<u8>();
        // Both callers use the row type associated with the requested table family.
        return Ok((0..count)
            .map(|index| unsafe {
                data.add(row_offset + index * size_of::<T>())
                    .cast::<T>()
                    .read_unaligned()
            })
            .collect());
    }
    bail!("TCP table changed before it could be read")
}

pub fn write_snapshot(
    session_id: u32,
    rdp_port: u16,
    service: Option<crate::rdp_status::ServiceState>,
) {
    let (ipv4, ipv6) = tcp_snapshot(rdp_port);
    let resources = collect_system_resources().to_string();
    let adapters = collect_adapters()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    tracing::info!(session_id, rdp_port, term_service = ?service, tcp_ipv4 = ?ipv4, tcp_ipv6 = ?ipv6, %resources, ?adapters, "disconnect_snapshot");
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
            "自启动以来平均CPU空闲={:.1}% 内存使用={}% 可用={}MB",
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
    pub is_up: Option<bool>,
}

impl std::fmt::Display for AdapterInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let status = match self.is_up {
            Some(true) => "UP",
            Some(false) => "DOWN",
            None => "UNKNOWN",
        };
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

        let mut buf = vec![0usize; (buf_size as usize).div_ceil(size_of::<usize>())];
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

            let mut row = MIB_IFROW {
                dwIndex: adapter.Index,
                ..Default::default()
            };
            let is_up = match GetIfEntry(&mut row) {
                0 => Some(matches!(row.dwOperStatus.0, 4 | 5)),
                _ => None,
            };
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
