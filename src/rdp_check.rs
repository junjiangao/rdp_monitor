//! RDP 环境一键检查
//!
//! 前场可随时运行 `rdp_monitor check` 检查当前主机远程桌面环境的完整状态，
//! 无需等待断开事件发生。输出内容包括：
//!
//! 1. 远程桌面是否已启用（注册表 fDenyTSConnections）
//! 2. TermService 是否在运行
//! 3. RDP 端口是否在监听
//! 4. 网络级别认证（NLA）是否关闭
//! 5. 网卡状态概要

use std::mem;

use anyhow::Result;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::*;

use crate::net_check;
use crate::rdp_status::RdpStatusMonitor;

/// RDP 环境健康报告
pub struct RdpHealthReport {
    /// 远程桌面功能是否启用（注册表 fDenyTSConnections = 0）
    pub rdp_enabled: Option<bool>,
    /// TermService 是否在运行
    pub service_running: Option<bool>,
    /// RDP 端口是否在监听
    pub port_listening: bool,
    /// 网络级别认证(NLA)是否启用（注册表 UserAuthentication = 1）
    pub nla_enabled: Option<bool>,
    /// 网卡状态概要
    pub adapter_summary: String,
}

impl RdpHealthReport {
    /// 是否所有条件都满足
    pub fn all_ok(&self) -> bool {
        let rdp_ok = self.rdp_enabled.unwrap_or(false);
        let svc_ok = self.service_running.unwrap_or(false);
        let port_ok = self.port_listening;
        rdp_ok && svc_ok && port_ok
    }
}

impl std::fmt::Display for RdpHealthReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "========== RDP 环境检查报告 ==========")?;
        writeln!(f)?;

        // 1. 远程桌面功能
        writeln!(f, "[1] 远程桌面功能: {}", status_str(self.rdp_enabled))?;
        match self.rdp_enabled {
            Some(true) => writeln!(f, "    注册表 fDenyTSConnections = 0，远程桌面已启用")?,
            Some(false) => writeln!(f, "    注册表 fDenyTSConnections != 0，远程桌面未启用")?,
            None => writeln!(f, "    无法读取注册表（可能权限不足）")?,
        }
        writeln!(f)?;

        // 2. TermService 状态
        writeln!(
            f,
            "[2] 远程桌面服务(TermService): {}",
            status_str(self.service_running)
        )?;
        match self.service_running {
            Some(true) => writeln!(f, "    服务正在运行")?,
            Some(false) => writeln!(f, "    服务未运行，请启动 Remote Desktop Services")?,
            None => writeln!(f, "    无法查询服务状态")?,
        }
        writeln!(f)?;

        // 3. 端口监听
        writeln!(
            f,
            "[3] RDP 端口: {}",
            if self.port_listening {
                "✅ 已监听"
            } else {
                "❌ 未监听"
            }
        )?;
        if !self.port_listening {
            writeln!(
                f,
                "    3389 端口未在监听，请检查服务是否已启动或端口是否被占用"
            )?;
        }
        writeln!(f)?;

        // 4. NLA
        writeln!(f, "[4] 网络级别认证(NLA): {}", nla_str(self.nla_enabled))?;
        match self.nla_enabled {
            Some(true) => writeln!(f, "    NLA 已开启，客户端需支持 NLA 才能连接")?,
            Some(false) => writeln!(
                f,
                "    NLA 已关闭（受信任的网络级别认证已禁用），兼容旧客户端"
            )?,
            None => writeln!(f, "    无法读取注册表（可能权限不足）")?,
        }
        writeln!(f)?;

        // 5. 网卡
        writeln!(f, "[5] 网卡状态: {}", self.adapter_summary)?;
        writeln!(f)?;

        // 总体结论
        writeln!(f, "----------------------------------------")?;
        if self.all_ok() {
            writeln!(f, "✅ 环境通过: 远程桌面可正常使用")?;
        } else {
            writeln!(f, "❌ 环境异常: 以上未通过项需修复")?;
        }
        write!(f, "========================================")
    }
}

fn status_str(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "✅ 正常",
        Some(false) => "❌ 异常",
        None => "⚠️  未知",
    }
}

fn nla_str(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "已启用",
        Some(false) => "已关闭",
        None => "未知",
    }
}

/// 执行一键检查
pub fn check_environment(rdp_port: u16) -> RdpHealthReport {
    let rdp_enabled = check_rdp_enabled();
    let service_running = check_term_service();
    let port_listening = check_port(rdp_port);
    let nla_enabled = check_nla();
    let adapter_summary = get_adapter_summary();

    RdpHealthReport {
        rdp_enabled,
        service_running,
        port_listening,
        nla_enabled,
        adapter_summary,
    }
}

/// 检查注册表：远程桌面是否启用
///
/// HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server
/// fDenyTSConnections: 0=启用, 1=禁用
fn check_rdp_enabled() -> Option<bool> {
    unsafe {
        let mut hkey = HKEY::default();
        let key =
            windows::core::HSTRING::from("SYSTEM\\CurrentControlSet\\Control\\Terminal Server");

        let result = RegOpenKeyExW(HKEY_LOCAL_MACHINE, &key, 0, KEY_READ, &mut hkey);

        if result != ERROR_SUCCESS {
            return None;
        }

        let value_name = windows::core::HSTRING::from("fDenyTSConnections");
        let mut value: u32 = 0;
        let mut value_size: u32 = mem::size_of::<u32>() as u32;

        let query_result = RegQueryValueExW(
            hkey,
            &value_name,
            None,
            None,
            Some(&mut value as *mut u32 as *mut u8),
            Some(&mut value_size as *mut u32),
        );

        let _ = RegCloseKey(hkey);

        if query_result == ERROR_SUCCESS {
            Some(value == 0) // 0=启用
        } else {
            None
        }
    }
}

/// 检查 TermService 是否在运行
fn check_term_service() -> Option<bool> {
    let mut monitor = RdpStatusMonitor::new();
    match monitor.poll() {
        Ok(Some(state)) => Some(state == crate::rdp_status::ServiceState::Running),
        Ok(None) => None,
        Err(_) => None,
    }
}

/// 检查端口是否在监听
fn check_port(port: u16) -> bool {
    check_port_raw(port).unwrap_or_default()
}

fn check_port_raw(port: u16) -> Result<bool> {
    use windows::Win32::NetworkManagement::IpHelper::*;
    use windows::Win32::Networking::WinSock::AF_INET;

    unsafe {
        let mut buf_size: u32 = 0;
        let _ = GetExtendedTcpTable(
            None,
            &mut buf_size as *mut u32,
            false,
            AF_INET.0.into(),
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
        if buf_size == 0 {
            return Ok(false);
        }

        let mut buf = vec![0u8; buf_size as usize];
        let result = GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut buf_size,
            false,
            AF_INET.0.into(),
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
        if result != 0 {
            return Ok(false);
        }

        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries;
        let rows =
            std::slice::from_raw_parts(&table.table as *const MIB_TCPROW_OWNER_PID, count as usize);
        let target = port.to_be() as u32;
        for row in rows.iter().take(count as usize) {
            if row.dwState == 2 && row.dwLocalPort == target {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// 检查注册表：网络级别认证(NLA)状态
///
/// HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp
/// UserAuthentication: 0=关闭, 1=启用
fn check_nla() -> Option<bool> {
    unsafe {
        let mut hkey = HKEY::default();
        let key = windows::core::HSTRING::from(
            "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
        );

        let result = RegOpenKeyExW(HKEY_LOCAL_MACHINE, &key, 0, KEY_READ, &mut hkey);

        if result != ERROR_SUCCESS {
            return None;
        }

        let value_name = windows::core::HSTRING::from("UserAuthentication");
        let mut value: u32 = 0;
        let mut value_size: u32 = mem::size_of::<u32>() as u32;

        let query_result = RegQueryValueExW(
            hkey,
            &value_name,
            None,
            None,
            Some(&mut value as *mut u32 as *mut u8),
            Some(&mut value_size as *mut u32),
        );

        let _ = RegCloseKey(hkey);

        if query_result == ERROR_SUCCESS {
            Some(value != 0) // 非0=启用
        } else {
            None
        }
    }
}

/// 获取网卡状态概要（UP 数量 / 总数）
fn get_adapter_summary() -> String {
    let adapters = net_check::collect_adapters();
    if adapters.is_empty() {
        return "无可用网卡".to_string();
    }

    let total = adapters.len();
    let up = adapters.iter().filter(|a| a.is_up).count();
    let ips: Vec<&str> = adapters
        .iter()
        .filter(|a| a.is_up)
        .flat_map(|a| a.ipv4_addresses.iter().map(|s| s.as_str()))
        .collect();

    format!(
        "UP={}/{} IP={}",
        up,
        total,
        if ips.is_empty() {
            "无".to_string()
        } else {
            ips.join(",")
        }
    )
}
