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
use std::io::Read;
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
                            // --- 处理 Payload (关键修改) ---
                            let len = event.data_len as usize;
                            // 安全截断：防止 data_len 比实际 buffer 还大
                            let valid_len = std::cmp::min(len, event.payload.len());
                            let payload_slice = &event.payload[..valid_len];


                            // 调用上面的解析函数
                            let parsed = parse_and_decode(payload_slice);

                            let direction = match event.kind {
                                1 => "SEND",
                                2 => "RECV",
                                _ => "UNKNOWN",
                            };
                            println!("===============================================================");
                            println!(
                                "CAPTURED: [{}] PID={} {}:{} -> {}:{} TotalLen={}",
                                direction, event.pid, saddr, sport, daddr, dport, valid_len
                            );

                            // --- 单独打印 Header ---
                            if !parsed.header.is_empty() && !parsed.header.starts_with("[No Header") {
                                println!("--- HEADER ---");
                                // 去掉每行末尾多余的 \r，看起来更整洁
                                println!("{}", parsed.header.replace("\r", ""));
                            }

                            // --- 单独打印 Body ---
                            println!("--- BODY ({}) ---", parsed.protocol);
                            if parsed.body.is_empty() {
                                println!("(Empty)");
                            } else {
                                // 如果 Body 太长，可以考虑只打印前 500 字符，或者全部打印
                                // 这里我们选择全部打印，但把连续换行符处理一下
                                println!("{}", parsed.body.trim());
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

// 暴力解析 Protobuf 中的字符串
fn brute_force_protobuf_strings(data: &[u8]) -> Vec<String> {
    let mut results = Vec::new();
    let mut i = 0;

    // Protobuf 是紧凑二进制，我们遍历整个数组
    while i < data.len() {
        // 1. 尝试读取 Varint 作为 Tag (Key)
        // 在 Protobuf 中，Tag 通常占 1 个字节 (field_number < 16)
        // Tag = (field_number << 3) | wire_type
        let tag = data[i];
        let wire_type = tag & 0x07;
        let field_number = tag >> 3;

        // 我们只对 Wire Type 2 (Length Delimited) 感兴趣
        // 因为 String, Bytes, Embedded Messages 都是 Type 2
        if wire_type == 2 {
            // 假设 Tag 只占 1 字节 (最常见情况)，后面紧跟的是 Length (Varint)
            if i + 1 < data.len() {
                let len_byte = data[i + 1];
                // 简化处理：假设长度小于 128 (只占1字节)，大字符串先忽略
                if len_byte < 128 {
                    let len = len_byte as usize;
                    let start = i + 2;
                    let end = start + len;

                    if end <= data.len() {
                        let potential_str_slice = &data[start..end];
                        // 核心判断：这段二进制是合法的 UTF-8 文本吗？
                        // 且长度大于 1 (过滤掉无意义的单字符)
                        if let Ok(s) = std::str::from_utf8(potential_str_slice) {
                            // 过滤掉不可见字符，增加准确率
                            if s.len() > 1 && s.chars().all(|c| !c.is_control()) {
                                results.push(format!("Field#{}: \"{}\"", field_number, s));
                                // 跳过这段已识别的数据
                                i = end;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        // 如果没匹配上，步进 1 字节继续盲搜
        i += 1;
    }
    results
}

// 尝试解析 gRPC 包装
fn try_parse_grpc(payload: &[u8]) -> String {
    // 至少需要 9 (HTTP2 Frame) + 5 (gRPC Header) = 14 字节
    if payload.len() < 14 {
        return "Data too short".to_string();
    }

    // --- Layer 1: HTTP/2 Frame Header ---
    // 字节 0-2: Length
    // 字节 3: Type (0x00 = DATA)
    let frame_type = payload[3];
    if frame_type != 0x00 {
        return format!("HTTP/2 Frame (Type=0x{:02x}, Not DATA)", frame_type);
    }

    // --- Layer 2: gRPC Header ---
    // 跳过 HTTP/2 的 9 字节头
    let grpc_payload = &payload[9..];

    // gRPC Header: [Flag(1)] + [Length(4)]
    let compressed_flag = grpc_payload[0];
    let msg_len = u32::from_be_bytes([
        grpc_payload[1],
        grpc_payload[2],
        grpc_payload[3],
        grpc_payload[4],
    ]) as usize;

    let mut info = format!(
        "gRPC Message (Len={}, Compressed={})",
        msg_len,
        compressed_flag == 1
    );

    // --- Layer 3: Protobuf Data ---
    let protobuf_data = &grpc_payload[5..];

    // 如果压缩了，我们没办法在不解压的情况下读内容
    if compressed_flag == 1 {
        info.push_str(" [Gzipped Content - Cannot Parse]");
        return info;
    }

    // 开始暴力提取字符串
    let strings = brute_force_protobuf_strings(protobuf_data);
    if !strings.is_empty() {
        info.push_str("\n   [Extracted Strings]:\n");
        for s in strings {
            info.push_str(&format!("    - {}\n", s));
        }
    } else {
        info.push_str("\n   [No readable strings found]");
    }

    info
}
