//! Storage implementations for browser environments.
//!
//! Two impls ship out of the box:
//!
//! - [`MemStorage`] — pure in-memory store, useful for tests and ephemeral
//!   wallets. Cleared when the page reloads.
//! - [`JsStorage`] — delegates to a JS object that implements a small
//!   synchronous interface. Real persistence (OPFS via sync access handles
//!   in a Worker, IndexedDB via a sync shim, localStorage, etc.) lives on
//!   the JS side. The SDK does not depend on any single backend.
//!
//! The `Storage` trait in `axiom-sdk-core` is synchronous, which matches
//! what is available inside Web Workers (OPFS sync access handles). On the
//! main thread, only async storage APIs exist — callers there must use a
//! shim that buffers data before the SDK call, or run the SDK in a Worker.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::RefCell;

use axiom_sdk_core::traits::Storage;
use axiom_sdk_core::{ErrorCode, SdkError, SdkResult};
use wasm_bindgen::prelude::*;

/// Pure in-memory storage. Lives only as long as the JS reference.
#[derive(Default, Clone)]
pub struct MemStorage {
    inner: alloc::rc::Rc<RefCell<MemInner>>,
}

#[derive(Default)]
struct MemInner {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeMap<String, ()>,
}

impl MemStorage {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Storage for MemStorage {
    fn read(&self, path: &str) -> SdkResult<Option<Vec<u8>>> {
        Ok(self.inner.borrow().files.get(path).cloned())
    }

    fn write_atomic(&self, path: &str, data: &[u8]) -> SdkResult<()> {
        let mut inner = self.inner.borrow_mut();
        if let Some(parent) = parent_dir(path) {
            inner.dirs.insert(parent, ());
        }
        inner.files.insert(path.to_string(), data.to_vec());
        Ok(())
    }

    fn list_dir(&self, path: &str) -> SdkResult<Vec<String>> {
        let inner = self.inner.borrow();
        let prefix = if path.ends_with('/') {
            path.to_string()
        } else {
            alloc::format!("{}/", path)
        };
        let mut out = Vec::new();
        for k in inner.files.keys() {
            if let Some(rest) = k.strip_prefix(&prefix) {
                if !rest.contains('/') {
                    out.push(rest.to_string());
                }
            }
        }
        Ok(out)
    }

    fn rename(&self, from: &str, to: &str) -> SdkResult<()> {
        let mut inner = self.inner.borrow_mut();
        let data = inner.files.remove(from).ok_or_else(|| {
            SdkError::fatal(ErrorCode::StorageError, alloc::format!("rename: missing {}", from))
        })?;
        inner.files.insert(to.to_string(), data);
        Ok(())
    }

    fn mkdir_p(&self, path: &str) -> SdkResult<()> {
        self.inner.borrow_mut().dirs.insert(path.to_string(), ());
        Ok(())
    }

    fn remove(&self, path: &str) -> SdkResult<()> {
        self.inner.borrow_mut().files.remove(path);
        Ok(())
    }
}

fn parent_dir(path: &str) -> Option<String> {
    path.rsplit_once('/').map(|(p, _)| p.to_string())
}

/// Storage backed by a JS object that exposes synchronous methods.
///
/// The JS side must provide an object with this shape:
///
/// ```js
/// const storage = {
///   read(path)              { return Uint8Array | null; },
///   writeAtomic(path, data) { /* throws on failure */ },
///   listDir(path)           { return string[]; },
///   rename(from, to)        { /* throws on failure */ },
///   mkdirP(path)            { /* throws on failure */ },
///   remove(path)            { /* no-op if missing */ },
/// };
/// ```
///
/// In a Web Worker the implementation can use OPFS sync access handles.
/// On the main thread only async APIs exist — wrap them in a synchronous
/// shim (e.g. `SharedArrayBuffer` + `Atomics.wait`) or run the SDK in a
/// Worker.
#[derive(Clone)]
pub struct JsStorage {
    obj: JsValue,
}

// JsValue is !Send/!Sync. Single-threaded WASM is fine.
unsafe impl Send for JsStorage {}
unsafe impl Sync for JsStorage {}

impl JsStorage {
    pub fn new(obj: JsValue) -> Self {
        Self { obj }
    }

    fn call(&self, method: &str, args: &js_sys::Array) -> SdkResult<JsValue> {
        let func = js_sys::Reflect::get(&self.obj, &JsValue::from_str(method))
            .map_err(|_| storage_err(alloc::format!("missing method: {}", method)))?;
        let func: js_sys::Function = func.dyn_into().map_err(|_| {
            storage_err(alloc::format!("storage.{} is not a function", method))
        })?;
        func.apply(&self.obj, args)
            .map_err(|e| storage_err(js_err_msg(method, &e)))
    }
}

impl Storage for JsStorage {
    fn read(&self, path: &str) -> SdkResult<Option<Vec<u8>>> {
        let args = js_sys::Array::of1(&JsValue::from_str(path));
        let result = self.call("read", &args)?;
        if result.is_null() || result.is_undefined() {
            return Ok(None);
        }
        let arr: js_sys::Uint8Array = result.dyn_into().map_err(|_| {
            storage_err("storage.read must return Uint8Array | null".to_string())
        })?;
        Ok(Some(arr.to_vec()))
    }

    fn write_atomic(&self, path: &str, data: &[u8]) -> SdkResult<()> {
        let arr = js_sys::Uint8Array::new_with_length(data.len() as u32);
        arr.copy_from(data);
        let args = js_sys::Array::of2(&JsValue::from_str(path), &arr);
        self.call("writeAtomic", &args)?;
        Ok(())
    }

    fn list_dir(&self, path: &str) -> SdkResult<Vec<String>> {
        let args = js_sys::Array::of1(&JsValue::from_str(path));
        let result = self.call("listDir", &args)?;
        if result.is_null() || result.is_undefined() {
            return Ok(Vec::new());
        }
        let arr: js_sys::Array = result.dyn_into().map_err(|_| {
            storage_err("storage.listDir must return string[]".to_string())
        })?;
        let mut out = Vec::with_capacity(arr.length() as usize);
        for i in 0..arr.length() {
            if let Some(s) = arr.get(i).as_string() {
                out.push(s);
            }
        }
        Ok(out)
    }

    fn rename(&self, from: &str, to: &str) -> SdkResult<()> {
        let args = js_sys::Array::of2(&JsValue::from_str(from), &JsValue::from_str(to));
        self.call("rename", &args)?;
        Ok(())
    }

    fn mkdir_p(&self, path: &str) -> SdkResult<()> {
        let args = js_sys::Array::of1(&JsValue::from_str(path));
        self.call("mkdirP", &args)?;
        Ok(())
    }

    fn remove(&self, path: &str) -> SdkResult<()> {
        let args = js_sys::Array::of1(&JsValue::from_str(path));
        self.call("remove", &args)?;
        Ok(())
    }
}

fn storage_err(msg: String) -> SdkError {
    SdkError::fatal(ErrorCode::StorageError, msg)
}

fn js_err_msg(method: &str, e: &JsValue) -> String {
    let s = e
        .as_string()
        .or_else(|| {
            js_sys::Reflect::get(e, &JsValue::from_str("message"))
                .ok()
                .and_then(|v| v.as_string())
        })
        .unwrap_or_else(|| "unknown JS error".to_string());
    alloc::format!("storage.{}: {}", method, s)
}
