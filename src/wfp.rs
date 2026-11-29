//! Resolve read-only WFP filter metadata while the runtime filter ID is still valid.

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

#[derive(Debug)]
pub struct Filter {
    pub name: Option<String>,
    pub provider: Option<String>,
    pub provider_service: Option<String>,
}

impl std::fmt::Display for Filter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "name={:?} provider={:?} provider_service={:?}",
            self.name, self.provider, self.provider_service
        )
    }
}

pub struct Engine(HANDLE);

impl Engine {
    pub fn open() -> Result<Self, u32> {
        let mut handle = HANDLE::default();
        let status =
            unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut handle) };
        if status == 0 {
            Ok(Self(handle))
        } else {
            Err(status)
        }
    }

    pub fn filter(&self, id: u64) -> Option<Filter> {
        let mut filter = std::ptr::null_mut();
        if unsafe { FwpmFilterGetById0(self.0, id, &mut filter) } != 0 || filter.is_null() {
            return None;
        }
        let filter_mem = WfpBuffer(filter.cast());
        let filter = unsafe { &*filter };
        let mut result = Filter {
            name: read_string(filter.displayData.name),
            provider: None,
            provider_service: None,
        };
        let mut provider = std::ptr::null_mut();
        if !filter.providerKey.is_null()
            && unsafe { FwpmProviderGetByKey0(self.0, filter.providerKey, &mut provider) } == 0
            && !provider.is_null()
        {
            let _provider_mem = WfpBuffer(provider.cast());
            let provider = unsafe { &*provider };
            result.provider = read_string(provider.displayData.name);
            result.provider_service = read_string(provider.serviceName);
        }
        drop(filter_mem);
        Some(result)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

struct WfpBuffer(*mut std::ffi::c_void);

impl Drop for WfpBuffer {
    fn drop(&mut self) {
        unsafe { FwpmFreeMemory0(&mut self.0) };
    }
}

fn read_string(text: PWSTR) -> Option<String> {
    if text.is_null() {
        return None;
    }
    unsafe { text.to_string() }
        .ok()
        .filter(|text| !text.is_empty())
}
