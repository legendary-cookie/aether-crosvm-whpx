// Copyright 2026 AetherDroid Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Opt-in Win32 Named Shared Memory (v2) framebuffer producer for AetherDroid.
//!
//! Activated only when both `AETHERDROID_CROSVM_SHM_MAP` and
//! `AETHERDROID_CROSVM_SHM_EVT` environment variables are set and non-empty.
//! Binary-compatible with `aetherdroid_core::shm_fb::AetherShmReader` (v2).

use std::ffi::c_void;
use std::ffi::CString;
use std::sync::atomic::fence;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use base::error;
use base::info;

pub const AETHER_SHM_MAGIC: u32 = 0x4145_4642; // 'AEFB'
pub const AETHER_SHM_VERSION: u32 = 2;
pub const AETHER_SHM_NUM_SLOTS: u32 = 4;
pub const AETHER_SHM_GLOBAL_HEADER_SIZE: usize = 64;
pub const AETHER_SHM_SLOT_HEADER_SIZE: usize = 64;
pub const AETHER_SHM_HEADER_TOTAL_SIZE: usize =
    AETHER_SHM_GLOBAL_HEADER_SIZE + (AETHER_SHM_NUM_SLOTS as usize) * AETHER_SHM_SLOT_HEADER_SIZE;
pub const AETHER_SHM_DEFAULT_SLOT_SIZE: usize = 2560 * 1440 * 4;
pub const AETHER_SHM_MAX_SLOT_SIZE: usize = 3840 * 2160 * 4;
#[allow(dead_code)]
pub const AETHER_SHM_FORMAT_RGBA8888: u32 = 1;
pub const AETHER_SHM_FORMAT_BGRA8888: u32 = 2;
pub const AETHER_SHM_SLOT_FLAG_DIRTY_RECT: u32 = 1 << 0;

#[inline]
pub const fn pack_dirty_rect(x: u16, y: u16, w: u16, h: u16) -> u64 {
    (x as u64) | ((y as u64) << 16) | ((w as u64) << 32) | ((h as u64) << 48)
}

#[inline]
pub const fn unpack_dirty_rect(v: u64) -> (u16, u16, u16, u16) {
    (
        (v & 0xFFFF) as u16,
        ((v >> 16) & 0xFFFF) as u16,
        ((v >> 32) & 0xFFFF) as u16,
        ((v >> 48) & 0xFFFF) as u16,
    )
}

#[repr(C)]
struct ShmGlobalHeader {
    magic: AtomicU32,
    version: AtomicU32,
    num_slots: AtomicU32,
    slot_size: AtomicU32,
    generation: AtomicU64,
    global_seq: AtomicU64,
    active_slot: AtomicU32,
    producer_pid: AtomicU32,
    shutdown_flag: AtomicU32,
    flags: AtomicU32,
    reserved: [AtomicU64; 2],
}

#[repr(C)]
struct ShmSlotHeader {
    slot_seq: AtomicU64,
    readers: AtomicU32,
    width: AtomicU32,
    height: AtomicU32,
    stride: AtomicU32,
    format: AtomicU32,
    flags: AtomicU32,
    timestamp_us: AtomicU64,
    generation: AtomicU64,
    pub_global_seq: AtomicU64,
    reserved: AtomicU64,
}

const _: () = assert!(std::mem::size_of::<ShmGlobalHeader>() == AETHER_SHM_GLOBAL_HEADER_SIZE);
const _: () = assert!(std::mem::size_of::<ShmSlotHeader>() == AETHER_SHM_SLOT_HEADER_SIZE);

#[allow(non_camel_case_types, clippy::upper_case_acronyms)]
mod win32 {
    use std::ffi::c_void;

    pub type HANDLE = *mut c_void;
    pub const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;
    pub const PAGE_READWRITE: u32 = 0x04;
    pub const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
    pub const ERROR_ALREADY_EXISTS: i32 = 183;
    pub const SDDL_REVISION_1: u32 = 1;

    #[repr(C)]
    pub struct SECURITY_ATTRIBUTES {
        pub n_length: u32,
        pub lp_security_descriptor: *mut c_void,
        pub b_inherit_handle: i32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn CreateFileMappingA(
            hfile: HANDLE,
            attrs: *const SECURITY_ATTRIBUTES,
            protect: u32,
            max_high: u32,
            max_low: u32,
            name: *const u8,
        ) -> HANDLE;
        pub fn MapViewOfFile(
            mapping: HANDLE,
            access: u32,
            offset_high: u32,
            offset_low: u32,
            bytes: usize,
        ) -> *mut c_void;
        pub fn UnmapViewOfFile(base: *const c_void) -> i32;
        pub fn CloseHandle(h: HANDLE) -> i32;
        pub fn CreateEventA(
            attrs: *const SECURITY_ATTRIBUTES,
            manual_reset: i32,
            initial_state: i32,
            name: *const u8,
        ) -> HANDLE;
        pub fn SetEvent(h: HANDLE) -> i32;
        pub fn GetLastError() -> i32;
        pub fn GetCurrentProcessId() -> u32;
        pub fn QueryPerformanceCounter(counter: *mut i64) -> i32;
        pub fn QueryPerformanceFrequency(freq: *mut i64) -> i32;
        pub fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        pub fn ConvertStringSecurityDescriptorToSecurityDescriptorA(
            string_sd: *const u8,
            revision: u32,
            sd: *mut *mut c_void,
            sd_size: *mut u32,
        ) -> i32;
    }

    pub struct OwnerOnlySecurity {
        sd: *mut c_void,
        pub attrs: SECURITY_ATTRIBUTES,
    }

    impl OwnerOnlySecurity {
        pub fn new() -> Option<Self> {
            let mut sd: *mut c_void = std::ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorA(
                    b"D:P(A;;GA;;;OW)\0".as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || sd.is_null() {
                return None;
            }
            Some(Self {
                sd,
                attrs: SECURITY_ATTRIBUTES {
                    n_length: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lp_security_descriptor: sd,
                    b_inherit_handle: 0,
                },
            })
        }
    }

    impl Drop for OwnerOnlySecurity {
        fn drop(&mut self) {
            if !self.sd.is_null() {
                unsafe {
                    LocalFree(self.sd);
                }
            }
        }
    }

    pub fn qpc_now_us() -> u64 {
        let mut freq: i64 = 0;
        let mut now: i64 = 0;
        unsafe {
            QueryPerformanceFrequency(&mut freq);
            QueryPerformanceCounter(&mut now);
        }
        if freq <= 0 || now <= 0 {
            return 0;
        }
        let n = now as u64;
        let f = freq as u64;
        let secs = n / f;
        let rem = n % f;
        secs.saturating_mul(1_000_000)
            .saturating_add((rem as u128 * 1_000_000u128 / f as u128) as u64)
    }
}

pub fn required_shm_slot_size(width: u32, height: u32) -> usize {
    let needed = (width as usize)
        .saturating_mul(height as usize)
        .saturating_mul(4);
    needed.clamp(AETHER_SHM_DEFAULT_SLOT_SIZE, AETHER_SHM_MAX_SLOT_SIZE)
}

pub struct AetherShmProducer {
    mapping: win32::HANDLE,
    event: win32::HANDLE,
    ptr: *mut u8,
    slot_size: usize,
    num_slots: u32,
    generation: u64,
    next_cursor: usize,
}

unsafe impl Send for AetherShmProducer {}

impl AetherShmProducer {
    pub fn from_env(width: u32, height: u32) -> Option<Self> {
        let map_name = std::env::var("AETHERDROID_CROSVM_SHM_MAP").ok()?;
        let evt_name = std::env::var("AETHERDROID_CROSVM_SHM_EVT").ok()?;
        if map_name.is_empty() || evt_name.is_empty() {
            return None;
        }
        let slot_size = required_shm_slot_size(width, height);
        match Self::create(&map_name, &evt_name, slot_size) {
            Ok(p) => {
                info!(
                    "AetherShmProducer attached: map={} evt={} slot_size={}",
                    map_name, evt_name, slot_size
                );
                Some(p)
            }
            Err(e) => {
                error!("AetherShmProducer::create failed: {}", e);
                None
            }
        }
    }

    pub fn create(mapping_name: &str, event_name: &str, slot_size: usize) -> std::io::Result<Self> {
        if slot_size == 0 || slot_size > AETHER_SHM_MAX_SLOT_SIZE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("slot_size {slot_size} out of bounds"),
            ));
        }
        let map_c = CString::new(mapping_name).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in mapping_name")
        })?;
        let evt_c = CString::new(event_name).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in event_name")
        })?;
        let sec = win32::OwnerOnlySecurity::new().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Other, "failed to create OwnerOnlySecurity")
        })?;

        let num_slots = AETHER_SHM_NUM_SLOTS;
        let total_size = AETHER_SHM_HEADER_TOTAL_SIZE
            .checked_add((num_slots as usize).checked_mul(slot_size).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "SHM size overflow")
            })?)
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "SHM total overflow")
            })?;

        let size_high = ((total_size as u64) >> 32) as u32;
        let size_low = (total_size as u64 & 0xFFFF_FFFF) as u32;

        let mapping = unsafe {
            win32::CreateFileMappingA(
                win32::INVALID_HANDLE_VALUE,
                &sec.attrs,
                win32::PAGE_READWRITE,
                size_high,
                size_low,
                map_c.as_ptr().cast::<u8>(),
            )
        };
        if mapping.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        if unsafe { win32::GetLastError() } == win32::ERROR_ALREADY_EXISTS {
            unsafe { win32::CloseHandle(mapping) };
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "SHM mapping already exists",
            ));
        }

        let ptr = unsafe {
            win32::MapViewOfFile(mapping, win32::FILE_MAP_ALL_ACCESS, 0, 0, total_size)
        } as *mut u8;
        if ptr.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { win32::CloseHandle(mapping) };
            return Err(err);
        }

        let event = unsafe {
            win32::CreateEventA(&sec.attrs, 0, 0, evt_c.as_ptr().cast::<u8>())
        };
        if event.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe {
                win32::UnmapViewOfFile(ptr as *const c_void);
                win32::CloseHandle(mapping);
            }
            return Err(err);
        }
        if unsafe { win32::GetLastError() } == win32::ERROR_ALREADY_EXISTS {
            unsafe {
                win32::CloseHandle(event);
                win32::UnmapViewOfFile(ptr as *const c_void);
                win32::CloseHandle(mapping);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "SHM event already exists",
            ));
        }

        unsafe {
            std::ptr::write_bytes(ptr, 0, AETHER_SHM_HEADER_TOTAL_SIZE);
        }
        let generation = win32::qpc_now_us().max(1);
        let pid = unsafe { win32::GetCurrentProcessId() };
        let g = unsafe { &*(ptr as *const ShmGlobalHeader) };
        g.magic.store(AETHER_SHM_MAGIC, Ordering::Relaxed);
        g.version.store(AETHER_SHM_VERSION, Ordering::Relaxed);
        g.num_slots.store(num_slots, Ordering::Relaxed);
        g.slot_size.store(slot_size as u32, Ordering::Relaxed);
        g.generation.store(generation, Ordering::Relaxed);
        g.global_seq.store(0, Ordering::Relaxed);
        g.active_slot.store(0, Ordering::Relaxed);
        g.producer_pid.store(pid, Ordering::Relaxed);
        g.shutdown_flag.store(0, Ordering::Release);

        Ok(Self {
            mapping,
            event,
            ptr,
            slot_size,
            num_slots,
            generation,
            next_cursor: 0,
        })
    }

    pub fn slot_size(&self) -> usize {
        self.slot_size
    }

    pub fn publish_frame(
        &mut self,
        width: u32,
        height: u32,
        stride: u32,
        format: u32,
        pixels: &[u8],
    ) {
        self.publish_frame_dirty(width, height, stride, format, pixels, None);
    }

    pub fn publish_frame_dirty(
        &mut self,
        width: u32,
        height: u32,
        stride: u32,
        format: u32,
        pixels: &[u8],
        dirty_rect: Option<(u16, u16, u16, u16)>,
    ) {
        let needed = (stride as usize).saturating_mul(height as usize);
        if width == 0 || height == 0 || needed == 0 || needed > self.slot_size || pixels.len() < needed {
            return;
        }
        let g = unsafe { &*(self.ptr as *const ShmGlobalHeader) };
        let active = g.active_slot.load(Ordering::Relaxed) as usize;
        let n = self.num_slots as usize;
        let mut chosen = None;
        for step in 0..n {
            let idx = (self.next_cursor + step) % n;
            if idx == active && n > 1 {
                continue;
            }
            let slot = unsafe {
                &*(self.ptr.add(AETHER_SHM_GLOBAL_HEADER_SIZE + idx * AETHER_SHM_SLOT_HEADER_SIZE)
                    as *const ShmSlotHeader)
            };
            if slot.readers.load(Ordering::Acquire) == 0 {
                chosen = Some(idx);
                break;
            }
        }
        let Some(slot_idx) = chosen else {
            return;
        };
        self.next_cursor = (slot_idx + 1) % n;

        let slot = unsafe {
            &*(self.ptr.add(AETHER_SHM_GLOBAL_HEADER_SIZE + slot_idx * AETHER_SHM_SLOT_HEADER_SIZE)
                as *const ShmSlotHeader)
        };
        let next_global_seq = g.global_seq.load(Ordering::Relaxed).wrapping_add(1).max(1);
        let prev_seq = slot.slot_seq.load(Ordering::Relaxed);
        let odd_seq = if (prev_seq & 1) == 0 {
            prev_seq.wrapping_add(1)
        } else {
            prev_seq.wrapping_add(2)
        };
        slot.slot_seq.store(odd_seq, Ordering::Release);

        let dst_off = AETHER_SHM_HEADER_TOTAL_SIZE + slot_idx * self.slot_size;
        unsafe {
            std::ptr::copy_nonoverlapping(pixels.as_ptr(), self.ptr.add(dst_off), needed);
        }

        slot.width.store(width, Ordering::Relaxed);
        slot.height.store(height, Ordering::Relaxed);
        slot.stride.store(stride, Ordering::Relaxed);
        slot.format.store(format, Ordering::Relaxed);
        if let Some((dx, dy, dw, dh)) = dirty_rect.filter(|&(dx, dy, dw, dh)| {
            dw > 0
                && dh > 0
                && (dx as u32).saturating_add(dw as u32) <= width
                && (dy as u32).saturating_add(dh as u32) <= height
        }) {
            slot.flags.store(AETHER_SHM_SLOT_FLAG_DIRTY_RECT, Ordering::Relaxed);
            slot.reserved.store(pack_dirty_rect(dx, dy, dw, dh), Ordering::Relaxed);
        } else {
            slot.flags.store(0, Ordering::Relaxed);
            slot.reserved.store(0, Ordering::Relaxed);
        }
        slot.timestamp_us.store(win32::qpc_now_us(), Ordering::Relaxed);
        slot.generation.store(self.generation, Ordering::Relaxed);
        slot.pub_global_seq.store(next_global_seq, Ordering::Relaxed);

        fence(Ordering::Release);
        slot.slot_seq.store(odd_seq.wrapping_add(1), Ordering::Release);
        g.active_slot.store(slot_idx as u32, Ordering::Release);
        g.global_seq.store(next_global_seq, Ordering::Release);
        unsafe {
            win32::SetEvent(self.event);
        }
    }
}

impl Drop for AetherShmProducer {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            let g = unsafe { &*(self.ptr as *const ShmGlobalHeader) };
            g.shutdown_flag.store(1, Ordering::Release);
            unsafe {
                if !self.event.is_null() {
                    win32::SetEvent(self.event);
                }
                win32::UnmapViewOfFile(self.ptr as *const c_void);
            }
        }
        unsafe {
            if !self.event.is_null() {
                win32::CloseHandle(self.event);
            }
            if !self.mapping.is_null() {
                win32::CloseHandle(self.mapping);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shm_header_sizes_and_publish() {
        assert_eq!(std::mem::size_of::<ShmGlobalHeader>(), 64);
        assert_eq!(std::mem::size_of::<ShmSlotHeader>(), 64);
        let pid = std::process::id();
        let map = format!("Local\\AetherCrosvmShmTest_{pid}");
        let evt = format!("Local\\AetherCrosvmShmEvtTest_{pid}");
        let mut prod = AetherShmProducer::create(&map, &evt, 1920 * 1080 * 4).expect("create");
        // Duplicate mapping name must fail closed with AlreadyExists.
        assert!(AetherShmProducer::create(&map, &evt, 1920 * 1080 * 4).is_err());

        // Resolution changes on the same producer must succeed without recreating SHM.
        let px_720 = vec![0x7Fu8; 1280 * 720 * 4];
        prod.publish_frame(1280, 720, 1280 * 4, AETHER_SHM_FORMAT_BGRA8888, &px_720);
        let px_1080 = vec![0x33u8; 1920 * 1080 * 4];
        prod.publish_frame(1920, 1080, 1920 * 4, AETHER_SHM_FORMAT_BGRA8888, &px_1080);
        let px_port = vec![0x55u8; 720 * 1280 * 4];
        prod.publish_frame(720, 1280, 720 * 4, AETHER_SHM_FORMAT_BGRA8888, &px_port);

        // Zero / undersized / oversized buffers must be ignored safely.
        prod.publish_frame(0, 720, 0, AETHER_SHM_FORMAT_BGRA8888, &px_720);
        prod.publish_frame(1280, 720, 1280 * 4, AETHER_SHM_FORMAT_BGRA8888, &[0u8; 16]);
        prod.publish_frame(4096, 4096, 4096 * 4, AETHER_SHM_FORMAT_BGRA8888, &px_1080);

        let g = unsafe { &*(prod.ptr as *const ShmGlobalHeader) };
        assert_eq!(g.global_seq.load(Ordering::Acquire), 3);
    }
}
