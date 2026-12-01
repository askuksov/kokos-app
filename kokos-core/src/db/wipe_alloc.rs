//! Wipes SQLite's heap blocks before they go back to the system allocator.
//!
//! SQLite frees the database image, page cache, journals and its value buffers
//! without zeroing them, so decrypted vault data would outlive a lock until the
//! memory happens to be reused. SQLite's own allocator stays in place; only its
//! free and realloc are wrapped, hence a block allocated before the wrapper was
//! installed can still be released through it.

use std::os::raw::{c_int, c_void};
use std::sync::OnceLock;

use rusqlite::ffi;

/// The wrapped allocator's methods. Contract, as SQLite states it for
/// `sqlite3_mem_methods`: `malloc`/`free`/`realloc` behave like the C library's,
/// and `size` is the usable size of a live block.
#[derive(Clone, Copy)]
struct Methods {
    malloc: unsafe extern "C" fn(c_int) -> *mut c_void,
    free: unsafe extern "C" fn(*mut c_void),
    realloc: unsafe extern "C" fn(*mut c_void, c_int) -> *mut c_void,
    size: unsafe extern "C" fn(*mut c_void) -> c_int,
}

static INNER: OnceLock<Methods> = OnceLock::new();

/// Installs the wiping allocator for every SQLite connection in this process.
/// Runs at most once; call it before the first SQLite use (opening a vault
/// does). Returns whether the wrapper is in place. When SQLite is already
/// initialised it refuses the configuration and the default allocator stays,
/// without wiping: that is tolerated, because the only way back,
/// `sqlite3_shutdown`, is unsound while anyone uses SQLite.
pub fn install() -> bool {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    *INSTALLED.get_or_init(|| {
        let mut methods = ffi::sqlite3_mem_methods {
            xMalloc: None,
            xFree: None,
            xRealloc: None,
            xSize: None,
            xRoundup: None,
            xInit: None,
            xShutdown: None,
            pAppData: std::ptr::null_mut(),
        };
        // SAFETY: GETMALLOC takes one `sqlite3_mem_methods*` and fills it.
        let rc = unsafe { ffi::sqlite3_config(ffi::SQLITE_CONFIG_GETMALLOC, &raw mut methods) };
        if rc != ffi::SQLITE_OK {
            return false;
        }
        let (Some(malloc), Some(free), Some(realloc), Some(size)) =
            (methods.xMalloc, methods.xFree, methods.xRealloc, methods.xSize)
        else {
            return false;
        };
        // Set before SQLite can reach the wrappers.
        let _ = INNER.set(Methods { malloc, free, realloc, size });
        methods.xFree = Some(wiping_free);
        methods.xRealloc = Some(wiping_realloc);
        // SAFETY: MALLOC takes one `sqlite3_mem_methods*` and copies it; every
        // other method is SQLite's own, unchanged. A refusal leaves the default.
        let rc = unsafe { ffi::sqlite3_config(ffi::SQLITE_CONFIG_MALLOC, &raw mut methods) };
        // Initialising now pins the wrapper: until then anything else in the
        // process could still replace the allocator.
        // SAFETY: no arguments; safe to call at any time.
        rc == ffi::SQLITE_OK && unsafe { ffi::sqlite3_initialize() } == ffi::SQLITE_OK
    })
}

/// SAFETY: called by SQLite with a live block from the wrapped allocator.
unsafe extern "C" fn wiping_free(p: *mut c_void) {
    if let Some(m) = INNER.get() {
        unsafe { free_wiped(m, p) }
    }
}

/// SAFETY: called by SQLite with a live block from the wrapped allocator and a
/// size that went through xRoundup.
unsafe extern "C" fn wiping_realloc(p: *mut c_void, n: c_int) -> *mut c_void {
    match INNER.get() {
        Some(m) => unsafe { realloc_wiped(m, p, n) },
        None => std::ptr::null_mut(),
    }
}

/// SAFETY: `p` is null or a live block of `m`; it must not be used afterwards.
unsafe fn free_wiped(m: &Methods, p: *mut c_void) {
    if p.is_null() {
        return;
    }
    // SAFETY: `p` is live, and all `size` bytes of it belong to the caller. A
    // non-positive size (unknown block, or one past c_int) wipes nothing.
    unsafe {
        let size = usize::try_from((m.size)(p)).unwrap_or(0);
        wipe(p.cast(), size);
        (m.free)(p);
    }
}

/// SAFETY: `p` is null or a live block of `m`. As with C realloc, `p` is dead
/// after a non-null return and untouched after a null one (except `n <= 0`,
/// which frees).
unsafe fn realloc_wiped(m: &Methods, p: *mut c_void, n: c_int) -> *mut c_void {
    // SQLite routes these two to malloc/free itself; handled for completeness.
    if p.is_null() {
        return unsafe { (m.malloc)(n) };
    }
    if n <= 0 {
        unsafe { free_wiped(m, p) };
        return std::ptr::null_mut();
    }
    // SAFETY: `p` is live; the copy stays within both blocks, which are
    // distinct allocations.
    unsafe {
        let old = (m.size)(p);
        if old <= 0 {
            // Without the size a copy would lose data; keep the bytes over wiping.
            return (m.realloc)(p, n);
        }
        // Still fits: xSize may exceed the request, and the tail is wiped with
        // the rest of the block on free. A big shrink moves, to release memory.
        if n <= old && n > old / 2 {
            return p;
        }
        let new = (m.malloc)(n);
        if !new.is_null() {
            std::ptr::copy_nonoverlapping(p.cast::<u8>(), new.cast::<u8>(), n.min(old) as usize);
            free_wiped(m, p);
        }
        new
    }
}

/// Volatile, so the write cannot be dropped as dead. Word-sized because byte
/// stores would be slow on a whole vault image.
///
/// SAFETY: `p` is valid for writes of `len` bytes.
unsafe fn wipe(p: *mut u8, len: usize) {
    let words = p.cast::<u64>();
    let n_words = if words.is_aligned() { len / 8 } else { 0 };
    for i in 0..n_words {
        // SAFETY: `i * 8 + 8 <= len`, and the pointer is aligned.
        unsafe { words.add(i).write_volatile(0) };
    }
    for i in n_words * 8..len {
        // SAFETY: `i < len`.
        unsafe { p.add(i).write_volatile(0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::{alloc, dealloc, Layout};
    use std::cell::{Cell, RefCell};

    // Fake inner allocator: the size sits in a 16-byte prefix, and every free
    // records (size, was fully zero). Thread-local, so tests do not mix.
    const HEADER: usize = 16;

    thread_local! {
        static FREED: RefCell<Vec<(usize, bool)>> = const { RefCell::new(Vec::new()) };
        static INNER_REALLOCS: Cell<usize> = const { Cell::new(0) };
        static FAIL_MALLOC: Cell<bool> = const { Cell::new(false) };
        static HIDE_SIZE: Cell<bool> = const { Cell::new(false) };
    }

    unsafe fn stored_size(p: *mut c_void) -> usize {
        p.cast::<u8>().sub(HEADER).cast::<usize>().read()
    }

    unsafe extern "C" fn fake_malloc(n: c_int) -> *mut c_void {
        if FAIL_MALLOC.get() {
            return std::ptr::null_mut();
        }
        let base = alloc(Layout::from_size_align(HEADER + n as usize, 16).unwrap());
        base.cast::<usize>().write(n as usize);
        let p = base.add(HEADER);
        p.write_bytes(0xAA, n as usize);
        p.cast()
    }

    unsafe extern "C" fn fake_free(p: *mut c_void) {
        let n = stored_size(p);
        let zero = std::slice::from_raw_parts(p.cast::<u8>(), n).iter().all(|b| *b == 0);
        FREED.with_borrow_mut(|f| f.push((n, zero)));
        dealloc(p.cast::<u8>().sub(HEADER), Layout::from_size_align(HEADER + n, 16).unwrap());
    }

    // Only counts: it does not resize, and the wrapper must pass the result on.
    unsafe extern "C" fn fake_realloc(p: *mut c_void, _n: c_int) -> *mut c_void {
        INNER_REALLOCS.set(INNER_REALLOCS.get() + 1);
        p
    }

    unsafe extern "C" fn fake_size(p: *mut c_void) -> c_int {
        if HIDE_SIZE.get() { 0 } else { stored_size(p) as c_int }
    }

    const FAKE: Methods =
        Methods { malloc: fake_malloc, free: fake_free, realloc: fake_realloc, size: fake_size };

    fn freed() -> Vec<(usize, bool)> {
        FREED.with_borrow(|f| f.clone())
    }

    unsafe fn filled(n: c_int) -> *mut c_void {
        let p = fake_malloc(n);
        for i in 0..n as usize {
            p.cast::<u8>().add(i).write(i as u8 | 1);
        }
        p
    }

    unsafe fn prefix_intact(p: *mut c_void, n: usize) -> bool {
        (0..n).all(|i| p.cast::<u8>().add(i).read() == i as u8 | 1)
    }

    #[test]
    fn free_hands_over_a_zeroed_block() {
        // 13 and 7 exercise the byte tail after (or instead of) whole words.
        for n in [4096, 13, 7] {
            unsafe { free_wiped(&FAKE, filled(n)) };
            assert_eq!(freed().last(), Some(&(n as usize, true)));
        }
    }

    #[test]
    fn free_of_null_is_a_no_op() {
        unsafe { free_wiped(&FAKE, std::ptr::null_mut()) };
        assert!(freed().is_empty());
    }

    #[test]
    fn wipe_stops_at_len_and_handles_a_misaligned_start() {
        let mut buf = [0xAA_u8; 40];
        unsafe { wipe(buf.as_mut_ptr().add(3), 21) };
        assert!(buf[..3].iter().chain(&buf[24..]).all(|b| *b == 0xAA));
        assert!(buf[3..24].iter().all(|b| *b == 0));
    }

    #[test]
    fn growing_moves_the_data_and_wipes_the_old_block() {
        unsafe {
            let new = realloc_wiped(&FAKE, filled(64), 256);
            assert!(prefix_intact(new, 64));
            assert_eq!(freed(), [(64, true)]);
            assert_eq!(INNER_REALLOCS.get(), 0, "a plain realloc would free the old block unwiped");
            free_wiped(&FAKE, new);
        }
    }

    #[test]
    fn a_small_shrink_stays_in_place_and_the_tail_is_wiped_on_free() {
        unsafe {
            let p = filled(64);
            let same = realloc_wiped(&FAKE, p, 40);
            assert_eq!(same, p);
            assert!(freed().is_empty());
            free_wiped(&FAKE, same);
            assert_eq!(freed(), [(64, true)]);
        }
    }

    #[test]
    fn a_big_shrink_moves_the_kept_prefix() {
        unsafe {
            let new = realloc_wiped(&FAKE, filled(256), 64);
            assert!(prefix_intact(new, 64));
            assert_eq!(freed(), [(256, true)]);
            free_wiped(&FAKE, new);
        }
    }

    #[test]
    fn a_failed_allocation_leaves_the_old_block_intact() {
        unsafe {
            let p = filled(64);
            FAIL_MALLOC.set(true);
            assert!(realloc_wiped(&FAKE, p, 256).is_null());
            FAIL_MALLOC.set(false);
            assert!(freed().is_empty());
            assert!(prefix_intact(p, 64));
            free_wiped(&FAKE, p);
        }
    }

    #[test]
    fn realloc_conventions_for_null_and_zero() {
        unsafe {
            let p = realloc_wiped(&FAKE, std::ptr::null_mut(), 32);
            assert!(!p.is_null());
            assert!(realloc_wiped(&FAKE, p, 0).is_null());
            assert_eq!(freed(), [(32, true)]);
        }
    }

    #[test]
    fn an_unknown_size_falls_back_to_the_inner_realloc() {
        unsafe {
            let p = filled(64);
            HIDE_SIZE.set(true);
            assert_eq!(realloc_wiped(&FAKE, p, 256), p);
            HIDE_SIZE.set(false);
            assert_eq!(INNER_REALLOCS.get(), 1);
            assert!(prefix_intact(p, 64));
            free_wiped(&FAKE, p);
        }
    }
}
