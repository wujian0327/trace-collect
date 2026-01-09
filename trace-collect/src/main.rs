use aya::{
    maps::{HashMap, PerfEventArray},
    programs::KProbe,
};
use bytes::BytesMut;
use std::process::Command;
#[rustfmt::skip]
use log::info;
use clap::Parser;
use tokio::signal;

#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long)]
    container: Option<String>,
}

// 对应内核态的结构体
#[repr(C)]
struct DataEvent {
    pid: u32,
    kind: u32,
    timestamp: u64,
    sock_ptr: u64,
    saddr: u32,
    daddr: u32,
    sport: u16,
    dport: u16,
    data_len: u32,
    payload: [u8; 4096],
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    let opt = Opt::parse();

    // 1. 加载 eBPF 程序
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/trace-collect"
    )))?;
    // 初始化日志但同时使用 println 确保可见性
    let _ = aya_log::EbpfLogger::init(&mut ebpf);

    // 处理 Docker 容器过滤
    if let Some(container_name) = opt.container {
        // 先开启过滤标志位
        {
            let mut config_map: HashMap<_, u32, u32> =
                HashMap::try_from(ebpf.map_mut("CONFIG").unwrap())?;
            config_map.insert(1, 1, 0)?;
        }

        let mut cgroup_map: HashMap<_, u64, u8> =
            HashMap::try_from(ebpf.map_mut("TARGET_CGROUP").unwrap())?;

        // 1. 获取容器的 PID (用于查找 cgroup 路径)
        let output = Command::new("docker")
            .args(&["inspect", "--format", "{{.State.Pid}}", &container_name])
            .output()?;

        if !output.status.success() {
            return Err(anyhow::anyhow!("Container not found"));
        }
        let pid: u32 = String::from_utf8(output.stdout)?.trim().parse()?;

        // 2. 从 /proc/<pid>/cgroup 获取 cgroup 路径
        // 对于 cgroup v2, 格式通常是 "0::/some/path"
        let cgroup_content = std::fs::read_to_string(format!("/proc/{}/cgroup", pid))?;
        let cgroup_path_part = cgroup_content
            .lines()
            .find(|l| l.contains("0::"))
            .map(|l| l.trim_start_matches("0::"))
            .ok_or_else(|| anyhow::anyhow!("Could not find cgroup v2 path"))?;

        // 3. 构造完整的宿主机路径并获取 Inode (即 Cgroup ID)
        let full_cgroup_path = format!("/sys/fs/cgroup{}", cgroup_path_part);
        let metadata = std::fs::metadata(&full_cgroup_path)?;
        use std::os::unix::fs::MetadataExt;
        let cgroup_id = metadata.ino();

        println!(
            "✅ Container: {}, Cgroup ID: {}, Path: {}",
            container_name, cgroup_id, full_cgroup_path
        );
        cgroup_map.insert(cgroup_id, 1, 0)?;
    } else {
        println!("ℹ️ No container specified, capturing ALL processes.");
    }

    // 2. 挂载到内核函数 tcp_sendmsg 和 tcp_recvmsg
    let send_program: &mut KProbe = ebpf.program_mut("trace_send").unwrap().try_into()?;
    send_program.load()?;
    send_program.attach("tcp_sendmsg", 0)?;

    let recv_program: &mut KProbe = ebpf.program_mut("trace_recv").unwrap().try_into()?;
    recv_program.load()?;
    recv_program.attach("tcp_recvmsg", 0)?;

    println!("🚀 eBPF programs attached to tcp_sendmsg and tcp_recvmsg. Press Ctrl-C to stop.");

    // 3. 读取 Perf Event 数据
    let mut perf_array = PerfEventArray::try_from(ebpf.map_mut("EVENTS").unwrap())?;

    // 每个 CPU 一个 buffer
    let mut bufs = Vec::new();
    for cpu_id in aya::util::online_cpus().unwrap_or_default() {
        let buf = perf_array.open(cpu_id, None)?;
        bufs.push(buf);
    }

    let mut buffers = (0..10)
        .map(|_| BytesMut::with_capacity(8792))
        .collect::<Vec<_>>();

    info!("Waiting for Ctrl-C...");
    let ctrl_c = signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            _ = &mut ctrl_c => {
                info!("Exiting...");
                break;
            }
            _ = async {
                for buf in &mut bufs {
                    if let Ok(events) = buf.read_events(&mut buffers) {
                        for i in 0..events.read {
                            let b = &buffers[i];
                            // 解析原始字节为 DataEvent 结构体
                            let event_ptr = b.as_ptr() as *const DataEvent;
                            let event = unsafe { &*event_ptr };

                            // 打印捕获的数据
                            // IP 地址在内核是 Network Endian，需要转为 Host Endian 给 Ipv4Addr
                            let saddr = std::net::Ipv4Addr::from(u32::from_be(event.saddr));
                            let daddr = std::net::Ipv4Addr::from(u32::from_be(event.daddr));
                            // dport 是网络字节序 (__be16)，sport 是主机字节序 (__u16)
                            let dport = u16::from_be(event.dport);
                            let sport = event.sport;
                            let payload = event.payload;
                            let payload = String::from_utf8(payload.to_vec()).unwrap_or_else(|_| "<non-UTF8 data>".to_string());

                            if event.kind == 1 {
                                // SEND: 本地 -> 远程
                                println!(
                                    "CAPTURED: [SEND] [{}] PID={} SOCK=0x{:x} {}:{} -> {}:{} Len={} Payload={}",
                                    event.timestamp,
                                    event.pid,
                                    event.sock_ptr,
                                    saddr, sport,
                                    daddr, dport,
                                    event.data_len,
                                    payload
                                );
                            } else {
                                // RECV: 本地 <- 远程
                                println!(
                                    "CAPTURED: [RECV] [{}] PID={} SOCK=0x{:x} {}:{} <- {}:{} Len={}, Payload={}",
                                    event.timestamp,
                                    event.pid,
                                    event.sock_ptr,
                                    saddr, sport,
                                    daddr, dport,
                                    event.data_len,
                                    payload
                                );
                            }
                        }
                    }
                }
                tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
            } => {}
        }
    }

    Ok(())
}
