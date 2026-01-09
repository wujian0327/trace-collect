use aya::{
    maps::{HashMap, PerfEventArray},
    programs::KProbe,
};
use bytes::BytesMut;
use std::process::Command;
#[rustfmt::skip]
use log::info;
use clap::Parser;
use flate2::read::GzDecoder;
use std::fs::OpenOptions;
use std::io::Read;
use std::io::Write;
use tokio::signal;

#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long)]
    pid: Option<u32>,
    #[clap(short, long)]
    container: Option<String>,
    #[clap(short, long)]
    output: Option<String>,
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
    payload: [u8; 8192],
}

struct ParsedHttp {
    header: String,
    body: String,
    protocol: String, // "HTTP/1.1", "HTTP/2 (gRPC)", "Unknown"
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

    // 处理过滤（优先 PID，然后 Docker 容器）
    let target_pid: Option<u32> = if let Some(pid) = opt.pid {
        Some(pid)
    } else if let Some(container_name) = opt.container {
        // 1. 获取容器的 PID (用于查找 cgroup 路径)
        let output = Command::new("docker")
            .args(&["inspect", "--format", "{{.State.Pid}}", &container_name])
            .output()?;

        if !output.status.success() {
            return Err(anyhow::anyhow!("Container not found"));
        }
        Some(String::from_utf8(output.stdout)?.trim().parse()?)
    } else {
        None
    };

    if let Some(pid) = target_pid {
        // 先开启过滤标志位
        {
            let mut config_map: HashMap<_, u32, u32> =
                HashMap::try_from(ebpf.map_mut("CONFIG").unwrap())?;
            config_map.insert(1, 1, 0)?;
        }

        let mut cgroup_map: HashMap<_, u64, u8> =
            HashMap::try_from(ebpf.map_mut("TARGET_CGROUP").unwrap())?;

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
            "✅ PID: {}, Cgroup ID: {}, Path: {}",
            pid, cgroup_id, full_cgroup_path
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
        let buf = perf_array.open(cpu_id, Some(1024))?;
        bufs.push(buf);
    }

    let mut buffers = (0..10)
        .map(|_| BytesMut::with_capacity(1024 * 8 * 8))
        .collect::<Vec<_>>();

    // 打开输出文件（如果指定了）
    let mut output_file = if let Some(output_path) = &opt.output {
        Some(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(output_path)?,
        )
    } else {
        None
    };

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
                            // --- 处理 Payload (关键修改) ---
                            let len = event.data_len as usize;
                            // 安全截断：防止 data_len 比实际 buffer 还大
                            let valid_len = std::cmp::min(len, event.payload.len());
                            let payload_slice = &event.payload[..valid_len];

                            let direction = match event.kind {
                                1 => "SEND",
                                2 => "RECV",
                                _ => "UNKNOWN",
                            };
                             let direction_flag = match event.kind {
                                1 => "->",
                                2 => "<-",
                                _ => "?",
                            };
                            println!("===============================================================");
                            println!(
                                "CAPTURED: [{}] PID={} Sock={} Timestamp={} {}:{} {} {}:{} TotalLen={}",
                                direction, event.pid, event.sock_ptr, event.timestamp, saddr, sport, direction_flag, daddr, dport, valid_len
                            );
                            // 如果payload_slice都是0，则跳过解析
                            if payload_slice.iter().all(|&b| b == 0) {
                                println!("(Payload is all zeros, skipping parsing)");
                                continue;
                            }
                            // 直接utf8解码，如果失败则显示为二进制
                            match std::str::from_utf8(payload_slice) {
                                Ok(text) => {
                                    println!("--- RAW PAYLOAD (UTF-8) ---");
                                    println!("{}", text);

                                    // 写入到文件
                                    if let Some(ref mut file) = output_file {
                                        let _ = writeln!(file, "===============================================================");
                                        let _ = writeln!(file,
                                            "CAPTURED: [{}] PID={} Sock={} Timestamp={} {}:{} {} {}:{} TotalLen={}",
                                            direction, event.pid, event.sock_ptr, event.timestamp, saddr, sport, direction_flag, daddr, dport, valid_len
                                        );
                                        let _ = writeln!(file, "--- RAW PAYLOAD (UTF-8) ---");
                                        let _ = writeln!(file, "{}", text);
                                    }
                                }
                                Err(_) => {
                                    println!("--- RAW PAYLOAD (Binary) ---");
                                    println!("skip printing binary data of length {}", valid_len);

                                    // 写入到文件
                                    if let Some(ref mut file) = output_file {
                                        let _ = writeln!(file, "===============================================================");
                                        let _ = writeln!(file,
                                            "CAPTURED: [{}] PID={} Sock={} Timestamp={} {}:{} {} {}:{} TotalLen={}",
                                            direction, event.pid, event.sock_ptr, event.timestamp, saddr, sport, direction_flag, daddr, dport, valid_len
                                        );
                                        let _ = writeln!(file, "--- RAW PAYLOAD (Binary) ---");
                                        let _ = writeln!(file, "skip printing binary data of length {}", valid_len);
                                    }
                                }
                            }
                            // let parsed = parse_and_decode(payload_slice);

                            //     // --- 单独打印 Header ---
                            //     if !parsed.header.is_empty() && !parsed.header.starts_with("[No Header") {
                            //         println!("--- HEADER ---");
                            //         // 去掉每行末尾多余的 \r，看起来更整洁
                            //         println!("{}", parsed.header.replace("\r", ""));
                            //     }

                            //     // --- 单独打印 Body ---
                            //     println!("--- BODY ({}) ---", parsed.protocol);
                            //     if parsed.body.is_empty() {
                            //         println!("(Empty)");
                            //     } else {
                            //         // 如果 Body 太长，可以考虑只打印前 500 字符，或者全部打印
                            //         // 这里我们选择全部打印，但把连续换行符处理一下
                            //         println!("{}", parsed.body.trim());
                            //     }
                            // }
                        }
                    }
                    }
                tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
            } => {}
        }
    }

    Ok(())
}

fn parse_and_decode(payload: &[u8]) -> ParsedHttp {
    // --- 特征 1: HTTP/2 连接序言 (Client 发送的第一个包) ---
    // 固定的 24 字节魔法字符串
    if payload.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        return ParsedHttp {
            header: "[HTTP/2 Connection Preface]".to_string(),
            body: "New gRPC/HTTP2 Connection Established".to_string(),
            protocol: "HTTP/2 (Preface)".to_string(),
        };
    }

    // 2. 特征检测: HTTP/1.1 (寻找双换行)
    if let Some(split_idx) = payload.windows(4).position(|w| w == b"\r\n\r\n") {
        let header_bytes = &payload[..split_idx];
        let body_bytes = &payload[split_idx + 4..]; // 跳过 \r\n\r\n

        let header_str = String::from_utf8_lossy(header_bytes).into_owned();

        // --- Gzip 解压逻辑在这里！---
        if header_str.to_lowercase().contains("content-encoding: gzip") {
            let mut decoder = GzDecoder::new(body_bytes);
            let mut s = String::new();

            match decoder.read_to_string(&mut s) {
                Ok(_) => {
                    return ParsedHttp {
                        header: header_str,
                        body: s, // 解压后的 JSON
                        protocol: "HTTP/1.1 (Gzip Decompressed)".to_string(),
                    };
                }
                Err(e) => {
                    // 解压部分失败也要显示出来
                    let content = if !s.is_empty() {
                        s
                    } else {
                        format!("<Binary Gzip Data, len={}>", body_bytes.len())
                    };
                    return ParsedHttp {
                        header: header_str,
                        body: format!("{}\n[Error: Gzip truncated - {}]", content, e),
                        protocol: "HTTP/1.1 (Gzip Partial)".to_string(),
                    };
                }
            }
        } else {
            // 普通文本 (非 Gzip)
            return ParsedHttp {
                header: header_str,
                body: String::from_utf8_lossy(body_bytes).into_owned(),
                protocol: "HTTP/1.1 (Text)".to_string(),
            };
        }
    }

    // --- 特征 3: HTTP/2 帧探测 (gRPC) ---
    if payload.len() >= 9 {
        let frame_type = payload[3];

        // 如果是 DATA 帧 (0x00)，尝试强行解析 gRPC
        if frame_type == 0x00 {
            let grpc_info = try_parse_grpc(payload);
            return ParsedHttp {
                header: "[HTTP/2 DATA Frame]".to_string(),
                body: grpc_info,
                protocol: "HTTP/2 (gRPC)".to_string(),
            };
        }

        // 其它类型的帧 (HEADERS, SETTINGS, PING...)
        // HEADERS 帧 (0x01) 里面是 HPACK 压缩的头，很难强行解析，只能打印类型
        if frame_type <= 0x09 {
            return ParsedHttp {
                header: format!("[HTTP/2 Frame Type=0x{:02x}]", frame_type),
                body: "Control Frame (Headers/Settings/etc)".to_string(),
                protocol: "HTTP/2".to_string(),
            };
        }
    }

    // --- 无法识别 ---
    ParsedHttp {
        header: "[Unknown/Binary]".to_string(),
        body: format!("<Binary len={}>", payload.len()),
        protocol: "Unknown".to_string(),
    }
}

// 尝试解析 gRPC 包装
fn try_parse_grpc(_payload: &[u8]) -> String {
    "".to_string()
}
