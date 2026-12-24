//! Thin Win32 COM STA & late-bound `IDispatch` helper for Windows Classic Outlook.
//!
//! All `unsafe` Win32 COM/OLE FFI calls are isolated in this module behind explicit
//! `// SAFETY:` invariants. Queries execute on dedicated OS STA threads with a bounded
//! concurrency cap and 15-second timeout so a blocked Outlook modal can never wedge Tokio.

#![allow(unsafe_code)]

use std::mem::ManuallyDrop;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, S_FALSE, S_OK};
use windows::Win32::System::Com::{
    CLSCTX_LOCAL_SERVER, CLSIDFromProgID, COINIT_APARTMENTTHREADED, CoCreateInstance,
    CoInitializeEx, CoUninitialize, DISPATCH_FLAGS, DISPATCH_METHOD, DISPATCH_PROPERTYGET,
    DISPATCH_PROPERTYPUT, DISPPARAMS, EXCEPINFO, IDispatch,
};
use windows::Win32::System::Ole::{DISPID_PROPERTYPUT, GetActiveObject};
use windows::Win32::System::Variant::{
    VARIANT, VT_BOOL, VT_BSTR, VT_DATE, VT_DISPATCH, VT_EMPTY, VT_I2, VT_I4, VT_INT, VT_NULL,
    VT_R8, VT_UI4,
};
use windows::core::{GUID, HSTRING, IUnknown, Interface, PCWSTR};

use crate::error::{FolioError, Result};
use crate::sanitize::sanitize_single_line;

/// Outlook COM `ProgID` for Classic Outlook for Windows.
pub const OUTLOOK_PROG_ID: &str = "Outlook.Application";

/// English-US LCID for standard Outlook Object Model property/method names.
const LCID_EN_US: u32 = 0x0409;

/// Upper bound on asynchronous Outlook COM operations.
const OUTLOOK_COM_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum concurrent in-flight Outlook COM STA worker threads.
const MAX_INFLIGHT_COM_OPS: usize = 4;

static INFLIGHT_COM_OPS: LazyLock<Arc<AtomicUsize>> =
    LazyLock::new(|| Arc::new(AtomicUsize::new(0)));

/// RAII guard initializing a Win32 COM Single-Threaded Apartment (STA) on the current thread.
pub struct ComStaGuard {
    should_uninit: bool,
}

impl ComStaGuard {
    /// Initializes COM in STA mode on the calling OS thread.
    pub fn init() -> Result<Self> {
        // SAFETY: `CoInitializeEx` with `None` reserved pointer and `COINIT_APARTMENTTHREADED`
        // is thread-local and safe to call on any worker OS thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(FolioError::Backend(format!(
                "COM STA initialization failed (HRESULT 0x{:08X})",
                hr.0.cast_unsigned()
            )))
        }
    }
}

impl Drop for ComStaGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Paired 1:1 with a successful `CoInitializeEx` on this exact thread.
            unsafe { CoUninitialize() };
        }
    }
}

/// RAII wrapper ensuring `EXCEPINFO` `BSTR` fields are always freed when dropped.
struct ExcepGuard(EXCEPINFO);

impl ExcepGuard {
    fn new() -> Self {
        Self(EXCEPINFO::default())
    }

    fn description(&self) -> Option<String> {
        let desc = self.0.bstrDescription.display().to_string();
        let clean = sanitize_single_line(&desc, 200);
        (!clean.is_empty()).then_some(clean)
    }
}

impl Drop for ExcepGuard {
    fn drop(&mut self) {
        // SAFETY: `EXCEPINFO` fields are valid `ManuallyDrop<BSTR>` values (empty/null or COM-allocated).
        unsafe {
            ManuallyDrop::drop(&mut self.0.bstrSource);
            ManuallyDrop::drop(&mut self.0.bstrDescription);
            ManuallyDrop::drop(&mut self.0.bstrHelpFile);
        }
    }
}

/// Safe ergonomic wrapper around a Win32 COM `IDispatch` interface pointer.
#[derive(Clone)]
pub struct DispObject {
    inner: IDispatch,
}

impl DispObject {
    /// Wraps an existing COM `IDispatch` pointer.
    #[must_use]
    pub const fn new(inner: IDispatch) -> Self {
        Self { inner }
    }

    /// Resolves a COM member name to its numeric `DISPID`.
    pub fn get_id_of_name(&self, name: &str) -> Result<i32> {
        let wide = HSTRING::from(name);
        let name_ptr = PCWSTR(wide.as_ptr());
        let mut dispid: i32 = 0;
        let iid_null = GUID::zeroed();
        // SAFETY: `name_ptr` points to a null-terminated UTF-16 `HSTRING` live across the call,
        // `iid_null` is `IID_NULL` as required by `GetIDsOfNames`, and `dispid` is writable.
        unsafe {
            self.inner.GetIDsOfNames(
                &raw const iid_null,
                &raw const name_ptr,
                1,
                LCID_EN_US,
                &raw mut dispid,
            )
        }
        .map_err(|err| {
            let msg = sanitize_single_line(&err.message(), 160);
            FolioError::Backend(format!("COM member '{name}' lookup failed: {msg}"))
        })?;
        Ok(dispid)
    }

    /// Invokes a property getter by name and returns the raw `VARIANT`.
    pub fn get_prop(&self, name: &str) -> Result<VARIANT> {
        self.invoke(name, DISPATCH_PROPERTYGET, Vec::new())
    }

    /// Invokes a property setter (`DISPATCH_PROPERTYPUT`) by name.
    pub fn put_prop(&self, name: &str, value: VARIANT) -> Result<()> {
        let dispid = self.get_id_of_name(name)?;
        let mut args = [value];
        let mut named = [DISPID_PROPERTYPUT];
        let params = DISPPARAMS {
            rgvarg: args.as_mut_ptr(),
            rgdispidNamedArgs: named.as_mut_ptr(),
            cArgs: 1,
            cNamedArgs: 1,
        };
        let mut excep = ExcepGuard::new();
        let mut arg_err: u32 = 0;
        let iid_null = GUID::zeroed();
        // SAFETY: `params` pointers remain valid for the duration of `Invoke`, and `excep` is
        // owned and freed by `ExcepGuard`.
        unsafe {
            self.inner.Invoke(
                dispid,
                &raw const iid_null,
                LCID_EN_US,
                DISPATCH_PROPERTYPUT,
                &raw const params,
                None,
                Some(&raw mut excep.0),
                Some(&raw mut arg_err),
            )
        }
        .map_err(|err| format_invoke_error(name, &err, &excep))
    }

    /// Invokes a method (or indexed property getter) with positional arguments in normal
    /// left-to-right order (reversed internally for COM `rgvarg` conventions).
    pub fn call(&self, name: &str, args: Vec<VARIANT>) -> Result<VARIANT> {
        self.invoke(name, DISPATCH_METHOD | DISPATCH_PROPERTYGET, args)
    }

    fn invoke(&self, name: &str, flags: DISPATCH_FLAGS, mut args: Vec<VARIANT>) -> Result<VARIANT> {
        let dispid = self.get_id_of_name(name)?;
        // COM `DISPPARAMS.rgvarg` expects positional arguments in right-to-left order.
        args.reverse();
        let c_args = u32::try_from(args.len()).map_err(|_| {
            FolioError::InvalidArgument(format!("too many COM arguments for '{name}'"))
        })?;
        let params = DISPPARAMS {
            rgvarg: if args.is_empty() {
                ptr::null_mut()
            } else {
                args.as_mut_ptr()
            },
            rgdispidNamedArgs: ptr::null_mut(),
            cArgs: c_args,
            cNamedArgs: 0,
        };
        let mut result = VARIANT::default();
        let mut excep = ExcepGuard::new();
        let mut arg_err: u32 = 0;
        let iid_null = GUID::zeroed();
        // SAFETY: `params`, `result`, `excep`, and `arg_err` are properly initialized and valid
        // for the full duration of `IDispatch::Invoke`.
        unsafe {
            self.inner.Invoke(
                dispid,
                &raw const iid_null,
                LCID_EN_US,
                flags,
                &raw const params,
                Some(&raw mut result),
                Some(&raw mut excep.0),
                Some(&raw mut arg_err),
            )
        }
        .map_err(|err| format_invoke_error(name, &err, &excep))?;
        Ok(result)
    }

    /// Reads a string property, returning `None` if absent, empty, or non-string.
    #[must_use]
    pub fn get_string(&self, name: &str) -> Option<String> {
        self.get_prop(name).ok().and_then(|v| variant_to_string(&v))
    }

    /// Reads an integer property, returning `None` if absent or non-integer.
    #[must_use]
    pub fn get_i32(&self, name: &str) -> Option<i32> {
        self.get_prop(name).ok().and_then(|v| variant_to_i32(&v))
    }

    /// Reads a boolean property, returning `None` if absent or non-boolean.
    #[must_use]
    pub fn get_bool(&self, name: &str) -> Option<bool> {
        self.get_prop(name).ok().and_then(|v| variant_to_bool(&v))
    }

    /// Reads an OLE Automation `VT_DATE` (`f64`) property, returning `None` if absent.
    #[must_use]
    pub fn get_ole_date(&self, name: &str) -> Option<f64> {
        self.get_prop(name).ok().and_then(|v| variant_to_f64(&v))
    }

    /// Reads a nested COM object property as a [`DispObject`].
    pub fn get_dispatch(&self, name: &str) -> Result<Self> {
        let var = self.get_prop(name)?;
        variant_to_dispatch(&var).ok_or_else(|| {
            FolioError::Backend(format!("COM property '{name}' did not return an object"))
        })
    }

    /// Calls a COM method expecting a nested COM object result.
    pub fn call_dispatch(&self, name: &str, args: Vec<VARIANT>) -> Result<Self> {
        let var = self.call(name, args)?;
        variant_to_dispatch(&var).ok_or_else(|| {
            FolioError::Backend(format!("COM method '{name}' did not return an object"))
        })
    }
}

/// Extracts a UTF-8 `String` from a `VT_BSTR` variant.
#[must_use]
pub fn variant_to_string(var: &VARIANT) -> Option<String> {
    if var.vt() != VT_BSTR {
        return None;
    }
    // SAFETY: `vt == VT_BSTR` guarantees the `bstrVal` union field is active.
    let s = unsafe {
        var.Anonymous
            .Anonymous
            .Anonymous
            .bstrVal
            .display()
            .to_string()
    };
    Some(s)
}

/// Extracts an `i32` from an integer `VARIANT`.
#[must_use]
pub fn variant_to_i32(var: &VARIANT) -> Option<i32> {
    let vt = var.vt();
    // SAFETY: Each match arm accesses only the union member matching `vt`.
    unsafe {
        if vt == VT_I4 {
            Some(var.Anonymous.Anonymous.Anonymous.lVal)
        } else if vt == VT_I2 {
            Some(i32::from(var.Anonymous.Anonymous.Anonymous.iVal))
        } else if vt == VT_INT {
            Some(var.Anonymous.Anonymous.Anonymous.intVal)
        } else if vt == VT_UI4 {
            i32::try_from(var.Anonymous.Anonymous.Anonymous.ulVal).ok()
        } else {
            None
        }
    }
}

/// Extracts a `bool` from a `VT_BOOL` variant.
#[must_use]
pub fn variant_to_bool(var: &VARIANT) -> Option<bool> {
    if var.vt() != VT_BOOL {
        return None;
    }
    // SAFETY: `vt == VT_BOOL` guarantees the `boolVal` union field is active.
    let raw = unsafe { var.Anonymous.Anonymous.Anonymous.boolVal };
    Some(raw.0 != 0)
}

/// Extracts an `f64` from a `VT_DATE` or `VT_R8` variant.
#[must_use]
pub fn variant_to_f64(var: &VARIANT) -> Option<f64> {
    let vt = var.vt();
    // SAFETY: Each match arm accesses only the union member matching `vt`.
    unsafe {
        if vt == VT_DATE {
            Some(var.Anonymous.Anonymous.Anonymous.date)
        } else if vt == VT_R8 {
            Some(var.Anonymous.Anonymous.Anonymous.dblVal)
        } else {
            None
        }
    }
}

/// Extracts a cloned [`DispObject`] from a `VT_DISPATCH` variant.
#[must_use]
pub fn variant_to_dispatch(var: &VARIANT) -> Option<DispObject> {
    if var.vt() == VT_EMPTY || var.vt() == VT_NULL || var.vt() != VT_DISPATCH {
        return None;
    }
    IDispatch::try_from(var).ok().map(DispObject::new)
}

/// Looks up a COM class ID (`CLSID`) by `ProgID` without instantiating the COM server.
pub fn clsid_from_prog_id(prog_id: &str) -> Result<GUID> {
    let wide = HSTRING::from(prog_id);
    // SAFETY: `wide` is a valid null-terminated UTF-16 string live for the call.
    unsafe { CLSIDFromProgID(PCWSTR(wide.as_ptr())) }.map_err(|err| {
        let msg = sanitize_single_line(&err.message(), 160);
        FolioError::Backend(format!("COM ProgID '{prog_id}' lookup failed: {msg}"))
    })
}

/// Connects to an already-running Classic Outlook instance via `GetActiveObject`, falling
/// back to `CoCreateInstance(..., CLSCTX_LOCAL_SERVER)` if Outlook is registered but idle.
pub fn connect_outlook_application() -> Result<DispObject> {
    let clsid = clsid_from_prog_id(OUTLOOK_PROG_ID)?;
    let mut active: Option<IUnknown> = None;
    // SAFETY: `clsid` is a valid GUID and `active` is an initialized `Option<IUnknown>` out-slot.
    let active_res = unsafe { GetActiveObject(&raw const clsid, None, &raw mut active) };
    if active_res.is_ok()
        && let Some(unk) = active
        && let Ok(disp) = unk.cast::<IDispatch>()
    {
        return Ok(DispObject::new(disp));
    }

    // SAFETY: Caller has initialized COM STA via `ComStaGuard`; `clsid` was resolved from
    // `Outlook.Application`.
    let disp: IDispatch = unsafe { CoCreateInstance(&raw const clsid, None, CLSCTX_LOCAL_SERVER) }
        .map_err(|err| {
            let msg = sanitize_single_line(&err.message(), 160);
            FolioError::Backend(format!(
                "failed to connect to Outlook.Application COM: {msg}"
            ))
        })?;
    Ok(DispObject::new(disp))
}

/// Runs a COM STA closure on a dedicated OS thread with bounded concurrency and a 15s timeout.
pub async fn run_on_sta_thread<T, F>(stage: &str, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let guard =
        InflightGuard::try_acquire(&INFLIGHT_COM_OPS, MAX_INFLIGHT_COM_OPS).ok_or_else(|| {
            FolioError::Backend(
                "too many Outlook COM operations in flight (is an Outlook dialog blocking COM?)"
                    .into(),
            )
        })?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("folio-outlook-com".into())
        .spawn(move || {
            let tx = tx;
            let guard = guard;
            let result = match ComStaGuard::init() {
                Ok(_com) => f(),
                Err(err) => Err(err),
            };
            drop(guard);
            let _ = tx.send(result);
        })
        .map_err(|err| {
            FolioError::Backend(format!("failed to spawn Outlook COM STA thread: {err}"))
        })?;

    tokio::time::timeout(OUTLOOK_COM_TIMEOUT, rx)
        .await
        .map_err(|_| {
            FolioError::Backend(format!(
                "Outlook COM {stage} timed out after {}s",
                OUTLOOK_COM_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|_| FolioError::Backend(format!("Outlook COM {stage} worker panicked")))?
}

struct InflightGuard(Arc<AtomicUsize>);

impl InflightGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        loop {
            let current = counter.load(Ordering::Acquire);
            if current >= max {
                return None;
            }
            if counter
                .compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(Self(Arc::clone(counter)));
            }
        }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn format_invoke_error(name: &str, err: &windows::core::Error, excep: &ExcepGuard) -> FolioError {
    if let Some(desc) = excep.description() {
        return FolioError::Backend(format!("Outlook COM '{name}' failed: {desc}"));
    }
    let msg = sanitize_single_line(&err.message(), 160);
    FolioError::Backend(format!(
        "Outlook COM '{name}' failed (0x{:08X}): {msg}",
        err.code().0.cast_unsigned()
    ))
}
