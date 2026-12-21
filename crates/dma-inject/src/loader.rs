//! Local dynamic Rust `cdylib` (`.so`) loader backed by `libloading`.

use crate::InjectError;
use libloading::{Library, Symbol};
use std::os::raw::{c_int, c_void};
use std::path::Path;

/// C-ABI context passed into a dynamically loaded Rust `cdylib` plugin's `dma_plugin_entry`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PluginContext {
    pub abi_version: u32,
    pub target_pid: u32,
    pub flags: u64,
    pub user_data: *mut c_void,
}

pub type PluginEntryFn = unsafe extern "C" fn(ctx: *const PluginContext) -> c_int;

/// Safe RAII wrapper around `libloading::Library`.
pub struct LocalRustModule {
    library: Library,
    path: String,
}

impl LocalRustModule {
    /// Load a compiled Rust `cdylib` `.so` library.
    ///
    /// # Safety
    /// Executing library initializers (`__attribute__((constructor))`) runs foreign code.
    pub unsafe fn load(path: impl AsRef<Path>) -> Result<Self, InjectError> {
        let path_ref = path.as_ref();
        let path_str = path_ref
            .to_str()
            .ok_or_else(|| InjectError::InvalidPath(path_ref.to_path_buf()))?;

        let library = Library::new(path_ref).map_err(|e| InjectError::DynamicLoad {
            target: path_str.to_string(),
            detail: e.to_string(),
        })?;
        Ok(Self {
            library,
            path: path_str.to_string(),
        })
    }

    /// Invoke a standard Rust `cdylib` entry point `extern "C" fn(*const PluginContext) -> c_int`.
    ///
    /// # Safety
    /// Caller must ensure `symbol` in the loaded library matches the `PluginEntryFn` ABI.
    pub unsafe fn invoke_entry(
        &self,
        symbol: &str,
        ctx: &PluginContext,
    ) -> Result<i32, InjectError> {
        let func: Symbol<'_, PluginEntryFn> =
            self.library
                .get(symbol.as_bytes())
                .map_err(|e| InjectError::DynamicLoad {
                    target: format!("{}::{symbol}", self.path),
                    detail: e.to_string(),
                })?;
        Ok(func(ctx as *const PluginContext))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_library_returns_error() {
        let err = unsafe { LocalRustModule::load("/nonexistent/libmissing_dma_plugin.so") }
            .err()
            .unwrap();
        assert!(matches!(err, InjectError::DynamicLoad { .. }));
    }
}
