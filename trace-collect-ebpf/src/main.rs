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

// 定义最大负载长度
const MAX_MSG_SIZE: usize = 4096;

#[map]
static SCRATCH_BUFFER: PerCpuArray<DataEvent> = PerCpuArray::with_max_entries(1, 0);

#[repr(C)]
pub struct Iovec {
    pub iov_base: u64,
    pub iov_len: u64,
}

#[repr(C)]
pub struct IovIter {
    // 在不同版本中，type 可能单独存在，也可能藏在 flags 里
    // 但通常第一个字节能告诉我们很多信息
    pub iter_type: u8,
    pub flags: u8,
    pub _pad: [u8; 6],  // 填充到 8 字节
    pub count: usize,   // 剩余数据长度 (offset 8)
    pub union_ptr: u64, // offset 16 (关键！可能是 iov 指针，也可能是 ubuf 地址)
}

#[repr(C)]
pub struct Msghdr {
    pub msg_name: *mut c_void,
    pub msg_namelen: i32,
    pub _pad1: i32,
    pub msg_iter: IovIter, // 内嵌结构体
}

#[repr(C)]
pub struct DataEvent {
    pub pid: u32,
    pub kind: u32, // 1: SEND, 2: RECV
    pub timestamp: u64,
    pub sock_ptr: u64,
    pub saddr: u32,
    pub daddr: u32,
    pub sport: u16,
    pub dport: u16,
    pub data_len: u32,
    pub payload: [u8; MAX_MSG_SIZE],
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
    // 检查是否开启了过滤
    let filter_enabled = unsafe { CONFIG.get(&CONFIG_FILTER_ENABLED).is_some() };

    if filter_enabled {
        // 获取当前进程同步的 Cgroup V2 ID
        let cgroup_id = unsafe { aya_ebpf::helpers::bpf_get_current_cgroup_id() };
        if unsafe { TARGET_CGROUP.get(&cgroup_id) }.is_none() {
            return Ok(0);
        }
    }

    // 获取第一个参数 sk (struct sock *)
    let sk: *const u8 = ctx.arg(0).ok_or(0u32)?;

    let ptr = match SCRATCH_BUFFER.get_ptr_mut(0).ok_or(0) {
        Ok(p) => p,
        Err(_) => return Ok(0),
    };

    // 2. 将指针转换为可变引用
    let event = unsafe { &mut *ptr };

    event.pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    event.kind = kind;
    event.timestamp = unsafe { bpf_ktime_get_ns() };
    event.sock_ptr = match ctx.arg(0) {
        Some(p) => p,
        None => 0,
    };
    // 注意：每次使用前最好清零 payload，或者只覆盖用到的部分
    event.payload = [0; MAX_MSG_SIZE]; // 这一步可能太慢，通常只设置 data_len 即可
    event.data_len = 0;

    // 从 struct sock 中提取五元组 (sock_common 偏移量)
    // skc_daddr: 0, skc_rcv_saddr: 4, skc_dport: 12, skc_num: 14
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

    // 获取数据长度
    let size: usize = ctx.arg(2).ok_or(0u32)?;
    event.data_len = size as u32;

    //获得负载
    let capture_len = if size > MAX_MSG_SIZE {
        MAX_MSG_SIZE
    } else {
        size
    };
    if capture_len == 0 {
        return Ok(0);
    }
    let msg_ptr: *const Msghdr = match ctx.arg(1) {
        Some(p) => p,
        None => return Ok(0),
    };

    unsafe {
        // 1. 读取 Msghdr
        if let Ok(msg) = bpf_probe_read_kernel(msg_ptr) {
            let iter_type = msg.msg_iter.iter_type;
            let ptr_val = msg.msg_iter.union_ptr;

            let mut final_user_ptr: u64 = 0;

            // 2. 根据类型判断路径
            // ITER_IOVEC = 0 (通常)
            // ITER_KVEC = 1
            // ITER_BVEC = 2
            // ITER_XARRAY = 3
            // ITER_UBUF = 4 (或者在新内核里是 3)

            // 策略：如果 type > 1，很有可能是 UBUF，直接用 ptr_val
            // 如果 type == 0 或 1，可能是 IOVEC，需要多跳一级

            if iter_type == 0 || iter_type == 1 {
                // --- 旧模式：IOVEC ---
                let iovec_ptr = ptr_val as *const Iovec;
                if let Ok(iov) = bpf_probe_read_kernel(iovec_ptr) {
                    final_user_ptr = iov.iov_base;
                }
            } else {
                // --- 新模式：UBUF (User Buffer) ---
                // 在这种模式下，msg_iter.union_ptr 直接就是 buffer 的地址！
                // 不需要再去读 iovec 结构体了。
                final_user_ptr = ptr_val;
            }

            // 3. 最终读取
            if final_user_ptr != 0 {
                let dst_ptr = event.payload.as_mut_ptr() as *mut c_void;
                let ret = generated::bpf_probe_read(
                    dst_ptr,
                    capture_len as u32,
                    final_user_ptr as *const c_void,
                );

                if ret == 0 {
                    event.data_len = capture_len as u32;
                }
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
