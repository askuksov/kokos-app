//! End to end: every block SQLite gives back is zeroed first. Its own binary
//! with a single test, because the allocator can only be configured before the
//! process first uses SQLite.

use std::os::raw::{c_int, c_void};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::OnceLock;

use kokos_core::db;
use rusqlite::ffi;

struct Inner {
    free: unsafe extern "C" fn(*mut c_void),
    realloc: unsafe extern "C" fn(*mut c_void, c_int) -> *mut c_void,
    size: unsafe extern "C" fn(*mut c_void) -> c_int,
}

static INNER: OnceLock<Inner> = OnceLock::new();
static FREED: AtomicUsize = AtomicUsize::new(0);
static DIRTY: AtomicUsize = AtomicUsize::new(0);
static LARGEST: AtomicUsize = AtomicUsize::new(0);
static REALLOCS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn checking_free(p: *mut c_void) {
    let d = INNER.get().unwrap();
    let n = (d.size)(p) as usize;
    if std::slice::from_raw_parts(p.cast::<u8>(), n).iter().any(|b| *b != 0) {
        DIRTY.fetch_add(1, Relaxed);
    }
    FREED.fetch_add(1, Relaxed);
    LARGEST.fetch_max(n, Relaxed);
    (d.free)(p);
}

unsafe extern "C" fn counting_realloc(p: *mut c_void, n: c_int) -> *mut c_void {
    REALLOCS.fetch_add(1, Relaxed);
    (INNER.get().unwrap().realloc)(p, n)
}

#[test]
fn sqlite_memory_is_zeroed_before_it_is_freed() {
    const VALUE_LEN: usize = 256 * 1024;

    // Put a checking allocator underneath, so that the one kokos-core installs
    // on the first open wraps it.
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
    unsafe {
        let rc = ffi::sqlite3_config(ffi::SQLITE_CONFIG_GETMALLOC, &raw mut methods);
        assert_eq!(rc, ffi::SQLITE_OK, "SQLite must not be initialised yet");
        let inner = Inner {
            free: methods.xFree.unwrap(),
            realloc: methods.xRealloc.unwrap(),
            size: methods.xSize.unwrap(),
        };
        assert!(INNER.set(inner).is_ok());
        methods.xFree = Some(checking_free);
        methods.xRealloc = Some(counting_realloc);
        let rc = ffi::sqlite3_config(ffi::SQLITE_CONFIG_MALLOC, &raw mut methods);
        assert_eq!(rc, ffi::SQLITE_OK);
    }

    let mut fresh = db::create_fresh().unwrap();
    let image = db::serialize(&mut fresh).unwrap();
    drop(fresh);

    // Writes past the image size, so the in-memory file is reallocated.
    let mut conn = db::open_in_memory(&image).unwrap();
    let value = "s".repeat(VALUE_LEN);
    for i in 0..8 {
        db::set_meta(&conn, &format!("k{i}"), &value).unwrap();
    }
    let grown = db::serialize(&mut conn).unwrap();
    drop(conn);

    let reopened = db::open_in_memory(&grown).unwrap();
    for i in 0..8 {
        assert_eq!(db::get_meta(&reopened, &format!("k{i}")).unwrap().as_deref(), Some(value.as_str()));
    }
    drop(reopened);

    assert!(FREED.load(Relaxed) > 0, "the checking allocator was never used");
    assert!(LARGEST.load(Relaxed) >= 8 * VALUE_LEN, "the database image was never freed");
    assert_eq!(DIRTY.load(Relaxed), 0, "SQLite blocks were freed with data in them");
    assert_eq!(REALLOCS.load(Relaxed), 0, "a block was resized without wiping the old copy");
}
