//! The scanning loop must not touch the heap: count allocations on the scanning thread around `Scanner::scan`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::AtomicU64;

use qbit_grind::{Scanner, Suffix, Table};

thread_local! {
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

struct Counting;

fn count() {
    ALLOCATIONS.with(|c| c.set(c.get() + 1));
}

// SAFETY: every call is forwarded unchanged to the system allocator; only a per-thread counter is added.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count();
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

#[test]
fn scan_does_not_allocate() {
    let table = Table::global(); // builds the table: allocates, outside the measured region
    let suffix = Suffix::parse("qbitqbit").unwrap(); // 58^8 candidates per match: none in the range below
    let entropy = [9u8; 32];
    let scanner = Scanner::new(table, &entropy, &suffix);
    let never = AtomicU64::new(u64::MAX);
    let len = if cfg!(debug_assertions) { 600 } else { 40_000 }; // not a multiple of the batch size
    let before = ALLOCATIONS.with(|c| c.get());
    let (hit, derived) = scanner.scan(0, len, &never);
    let after = ALLOCATIONS.with(|c| c.get());
    assert_eq!((hit, derived), (None, len));
    assert_eq!(after - before, 0, "Scanner::scan allocated");
}

#[test]
fn counter_sees_allocations() {
    // negative control: the counter must move when this thread does allocate
    let before = ALLOCATIONS.with(|c| c.get());
    let v = std::hint::black_box(vec![1u8; 64]);
    let after = ALLOCATIONS.with(|c| c.get());
    assert!(after > before && v.len() == 64);
}
