//! Windows 服务注册/卸载/运行入口

use std::sync::{mpsc, Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result};
use windows_service::service::*;
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::*;

use crate::config::Config;
use crate::logger;
use crate::monitor::Command;

/// 全局配置引用（由 run_as_service 设置，service_dispatcher::start 回调中读取）
static SERVICE_CONFIG: OnceLock<Arc<Config>> = OnceLock::new();

/// 服务名称（从配置中读取，与 SCM 注册名一致）
static SERVICE_NAME: OnceLock<String> = OnceLock::new();

/// 安装并启动 Windows 服务
pub fn install_service(config: &Config) -> Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .context("Failed to open service manager")?;

    let exe_path = std::env::current_exe().context("Failed to get executable path")?;

    let service_info = ServiceInfo {
        name: config.service.service_name.clone().into(),
        display_name: config.service.service_display_name.clone().into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path,
        launch_arguments: vec![],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };

    let service = manager.create_service(
        &service_info,
        ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::DELETE,
    )?;
    let setup = (|| -> Result<()> {
        service.set_description(&config.service.service_description)?;
        let actions = [5, 15, 60]
            .into_iter()
            .map(|seconds| ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(seconds),
            })
            .collect();
        service.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
            reboot_msg: None,
            command: None,
            actions: Some(actions),
        })?;
        service.set_failure_actions_on_non_crash_failures(true)?;
        service.start::<&str>(&[])?;
        Ok(())
    })();
    if let Err(error) = setup {
        if let Err(rollback) = service.delete() {
            return Err(error.context(format!(
                "Service installation failed and cleanup failed: {rollback}"
            )));
        }
        return Err(error.context("Service installation failed"));
    }

    println!(
        "Service '{}' installed and start requested.",
        config.service.service_name
    );
    Ok(())
}

/// 卸载 Windows 服务
pub fn uninstall_service(config: &Config) -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("Failed to open service manager")?;

    let service = manager.open_service(
        config.service.service_name.clone(),
        ServiceAccess::DELETE | ServiceAccess::STOP,
    )?;

    let _ = service.stop();
    service.delete()?;

    println!(
        "Service '{}' uninstalled successfully.",
        config.service.service_name
    );
    Ok(())
}

/// 前台调试模式（非服务方式运行）
pub fn run_foreground(config: Arc<Config>) -> Result<()> {
    let _guard = logger::init_logging(&config.log_dir_abs(), &config.logging.log_level)
        .context("Failed to initialize logging")?;

    tracing::info!("RDP Monitor started (foreground mode)");

    let (tx, rx) = mpsc::channel();
    ctrlc::set_handler(move || {
        let _ = tx.send(Command::Stop);
    })
    .context("Failed to set Ctrl+C handler")?;

    crate::monitor::run_monitor(&config, rx);

    tracing::info!("RDP Monitor stopped");
    Ok(())
}

/// Windows 服务模式入口
pub fn run_as_service(config: Arc<Config>) -> Result<()> {
    // 从配置初始化服务名，后续 service_dispatcher::start + register 均使用此名称
    SERVICE_NAME.get_or_init(|| config.service.service_name.clone());
    SERVICE_CONFIG
        .set(config)
        .map_err(|_| anyhow::anyhow!("Service config already set"))?;

    let service_name = SERVICE_NAME
        .get()
        .map(|s| s.as_str())
        .unwrap_or("RdpMonitor");
    windows_service::service_dispatcher::start(service_name, service_main_entry)
        .context("Failed to start service dispatcher")?;

    Ok(())
}

/// SCM 回调入口（extern "system" 函数指针，非闭包）
extern "system" fn service_main_entry(_argc: u32, _argv: *mut *mut u16) {
    let config = match SERVICE_CONFIG.get() {
        Some(c) => c.clone(),
        None => {
            eprintln!("Service config not initialized");
            return;
        }
    };

    if let Err(e) = run_service_main(config) {
        eprintln!("Service main error: {}", e);
    }
}

/// 服务核心逻辑
fn run_service_main(config: Arc<Config>) -> Result<()> {
    let (tx, rx) = mpsc::channel();

    let event_handler = move |control_event| match control_event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(Command::Stop);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::SessionChange(change) => {
            let _ = tx.send(Command::Session {
                id: change.notification.session_id,
                reason: change.reason,
                time: chrono::Utc::now(),
            });
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };

    let service_name = SERVICE_NAME
        .get()
        .map(|s| s.as_str())
        .unwrap_or("RdpMonitor");
    let status_handle = service_control_handler::register(service_name, event_handler)
        .context("Failed to register service control handler")?;

    let report = |state, accepted, exit_code, checkpoint, wait_hint| {
        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accepted,
            exit_code,
            checkpoint,
            wait_hint,
            process_id: None,
        })
    };
    let no_controls = ServiceControlAccept::empty();
    let ok = ServiceExitCode::NO_ERROR;
    report(
        ServiceState::StartPending,
        no_controls,
        ok,
        1,
        Duration::from_secs(10),
    )?;
    let result = (|| -> Result<()> {
        let log_dir = config.log_dir_abs();
        let _guard = logger::init_logging(&log_dir, &config.logging.log_level)
            .with_context(|| format!("Failed to initialize logging in {}", log_dir.display()))?;
        report(
            ServiceState::Running,
            ServiceControlAccept::STOP
                | ServiceControlAccept::SHUTDOWN
                | ServiceControlAccept::SESSION_CHANGE,
            ok,
            0,
            Duration::ZERO,
        )?;
        tracing::info!("RDP Monitor service started");
        crate::monitor::run_monitor(&config, rx);
        report(
            ServiceState::StopPending,
            no_controls,
            ok,
            1,
            Duration::from_secs(10),
        )?;
        tracing::info!("RDP Monitor service stopped");
        Ok(())
    })();
    let code = if result.is_ok() {
        ok
    } else {
        ServiceExitCode::ServiceSpecific(1)
    };
    report(ServiceState::Stopped, no_controls, code, 0, Duration::ZERO)?;
    result
}
