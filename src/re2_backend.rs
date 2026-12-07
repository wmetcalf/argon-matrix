//! Own a compiled system RE2 byte regex across calls to the C++ bridge.

use std::ffi::{c_char, c_int, c_void};
use std::ptr::NonNull;

#[repr(C)]
#[derive(Default)]
struct Span {
    start: usize,
    end: usize,
}

extern "C" {
    fn argon_re2_compile(
        pattern: *const c_char,
        len: usize,
        error: *mut c_char,
        error_capacity: usize,
    ) -> *mut c_void;
    fn argon_re2_free(re: *mut c_void);
    fn argon_re2_match(
        re: *const c_void,
        bytes: *const c_char,
        len: usize,
        start: usize,
        spans: *mut Span,
    ) -> c_int;
}

pub(crate) struct Re2(NonNull<c_void>);

// The compiled object supports concurrent const RE2 operations.
// The handle is owned here and freed only when its owner is dropped.
unsafe impl Send for Re2 {}
unsafe impl Sync for Re2 {}

impl Re2 {
    pub(crate) fn new(pattern: &str) -> Result<Self, String> {
        let mut error = [0u8; 512];
        // The native compiler copies the pattern and bounds writes to error.
        let handle = unsafe {
            argon_re2_compile(
                pattern.as_ptr().cast(),
                pattern.len(),
                error.as_mut_ptr().cast(),
                error.len(),
            )
        };
        NonNull::new(handle).map(Self).ok_or_else(|| {
            let end = error
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(error.len());
            format!(
                "RE2 compile failed: {}",
                String::from_utf8_lossy(&error[..end])
            )
        })
    }

    pub(crate) fn find_at(
        &self,
        bytes: &[u8],
        start: usize,
    ) -> Result<Option<(usize, usize)>, String> {
        let mut span = Span::default();
        // The bridge borrows the live buffer and writes only one span.
        let result = unsafe {
            argon_re2_match(
                self.0.as_ptr(),
                bytes.as_ptr().cast(),
                bytes.len(),
                start,
                &mut span,
            )
        };
        match result {
            0 => Ok(None),
            1 if span.start <= span.end && span.end <= bytes.len() => {
                Ok(Some((span.start, span.end)))
            }
            _ => Err("RE2 search failed".into()),
        }
    }
}

impl Drop for Re2 {
    fn drop(&mut self) {
        // This is the sole owner of the pointer returned by argon_re2_compile.
        unsafe { argon_re2_free(self.0.as_ptr()) };
    }
}
