#![no_std]
#![no_main]

use aya_ebpf::helpers::generated::bpf_ktime_get_ns;
use aya_ebpf::maps::PerCpuArray;
use aya_ebpf::{
    cty::c_void,
    helpers::{bpf_get_current_pid_tgid, bpf_probe_read_kernel, generated},
    macros::{kprobe, map},
    maps::{HashMap, PerfEventArray},
    programs::ProbeContext,
};

const MAX_MSG_SIZE: usize = 8192;

#[map]
static SCRATCH_BUFFER: PerCpuArray<DataEvent> = PerCpuArray::with_max_entries(1, 0);

#[repr(C)]
pub struct Iovec {
    pub iov_base: u64,
    pub iov_len: u64,
}

#[repr(C)]
pub struct IovIter {
    pub iter_type: u8,
    pub flags: u8,
    pub _pad: [u8; 6],
    pub count: usize,
    pub union_ptr: u64,
}

#[repr(C)]
pub struct Msghdr {
    pub msg_name: *mut c_void,
    pub msg_namelen: i32,
    pub _pad1: i32,
    pub msg_iter: IovIter,
}

#[repr(C)]
pub struct DataEvent {
    pub pid: u32,
    pub kind: u32,
    pub timestamp: u64,
    pub sock_ptr: u64,
    pub saddr: u32,
    pub daddr: u32,
    pub sport: u16,
    pub dport: u16,
    pub data_len: u32,
    pub payload: [u8; MAX_MSG_SIZE], // 30KB
}

#[map]
static EVENTS: PerfEventArray<DataEvent> = PerfEventArray::new(0);

#[map]
static TARGET_CGROUP: HashMap<u64, u8> = HashMap::with_max_entries(1, 0);

#[map]
static CONFIG: HashMap<u32, u32> = HashMap::with_max_entries(1, 0);

const CONFIG_FILTER_ENABLED: u32 = 1;

#[kprobe]
pub fn trace_send(ctx: ProbeContext) -> u32 {
    match try_trace_collect(ctx, 1) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

#[kprobe]
pub fn trace_recv(ctx: ProbeContext) -> u32 {
    match try_trace_collect(ctx, 2) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_trace_collect(ctx: ProbeContext, kind: u32) -> Result<u32, u32> {
    let filter_enabled = unsafe { CONFIG.get(&CONFIG_FILTER_ENABLED).is_some() };

    if filter_enabled {
        let cgroup_id = unsafe { aya_ebpf::helpers::bpf_get_current_cgroup_id() };
        if unsafe { TARGET_CGROUP.get(&cgroup_id) }.is_none() {
            return Ok(0);
        }
    }

    let sk: *const u8 = ctx.arg(0).ok_or(0u32)?;

    let ptr = match SCRATCH_BUFFER.get_ptr_mut(0).ok_or(0) {
        Ok(p) => p,
        Err(_) => return Ok(0),
    };

    let event = unsafe { &mut *ptr };

    event.pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    event.kind = kind;
    event.timestamp = unsafe { bpf_ktime_get_ns() };
    event.sock_ptr = match ctx.arg(0) {
        Some(p) => p,
        None => 0,
    };

    // 【修改点 2】千万不要在这里做 event.payload = [0; MAX_MSG_SIZE];
    // 大数组清零会导致栈溢出或验证器拒绝。
    // 我们相信 data_len，只读有效数据即可。
    event.data_len = 0;

    unsafe {
        event.daddr =
            aya_ebpf::helpers::bpf_probe_read_kernel(sk as *const u32).map_err(|_| 0u32)?;
        event.saddr =
            aya_ebpf::helpers::bpf_probe_read_kernel(sk.add(4) as *const u32).map_err(|_| 0u32)?;
        event.dport =
            aya_ebpf::helpers::bpf_probe_read_kernel(sk.add(12) as *const u16).map_err(|_| 0u32)?;
        event.sport =
            aya_ebpf::helpers::bpf_probe_read_kernel(sk.add(14) as *const u16).map_err(|_| 0u32)?;
    }

    let size: usize = ctx.arg(2).ok_or(0u32)?;
    event.data_len = size as u32;

    let capture_len = if size > MAX_MSG_SIZE {
        MAX_MSG_SIZE
    } else {
        size
    };

    // 长度为0直接返回，避免无效 output
    if capture_len == 0 {
        return Ok(0);
    }

    let msg_ptr: *const Msghdr = match ctx.arg(1) {
        Some(p) => p,
        None => return Ok(0),
    };

    unsafe {
        if let Ok(msg) = bpf_probe_read_kernel(msg_ptr) {
            let iter_type = msg.msg_iter.iter_type;
            let ptr_val = msg.msg_iter.union_ptr;
            let mut final_user_ptr: u64 = 0;

            if iter_type == 0 || iter_type == 1 {
                let iovec_ptr = ptr_val as *const Iovec;
                if let Ok(iov) = bpf_probe_read_kernel(iovec_ptr) {
                    final_user_ptr = iov.iov_base;
                }
            } else {
                final_user_ptr = ptr_val;
            }

            if final_user_ptr != 0 {
                let dst_ptr = event.payload.as_mut_ptr() as *mut c_void;
                let ret = generated::bpf_probe_read(
                    dst_ptr,
                    capture_len as u32,
                    final_user_ptr as *const c_void,
                );

                if ret == 0 {
                    event.data_len = capture_len as u32;
                } else {
                    event.data_len = 0;
                }
            } else {
                // 指针获取失败
                event.data_len = 0;
            }
        }
    }

    EVENTS.output(&ctx, &*event, 0);
    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
