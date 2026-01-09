use aya::{
    maps::{HashMap, PerfEventArray},
    programs::KProbe,
};
use bytes::BytesMut;
use clap::Parser;
use flate2::read::GzDecoder;
use log::info;
use std::collections::HashMap as StdHashMap;
use std::fs::OpenOptions;
use std::io::Read;
use std::io::Write;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH}; // 用于计算耗时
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

// 对应内核态的结构体，必须保持一致
#[repr(C)]
struct DataEvent {
    pid: u32,
    kind: u32, // 1: SEND, 2: RECV
    timestamp: u64,
    sock_ptr: u64,
    saddr: u32,
    daddr: u32,
    sport: u16,
    dport: u16,
    data_len: u32,
    payload: [u8; 8192], // 确保这个大小和内核态一致
}

struct ParsedHttp {
    header: String,
    body: String,
    protocol: String,
}

// --- 用于追踪会话上下文 ---
struct SessionInfo {
    req_id: u64,            // 全局唯一的请求ID
    start_time: u64,        // 内核单调时钟 (ns)，用于计算精准 Latency
    wall_start: SystemTime, // 墙上时钟 (SystemTime)，用于打印时间
    method: String,         // 请求方法 (GET/POST...)
    url: String,            // 请求 URL
}

// --- 简易时间格式化 (UTC) ---
fn fmt_time(t: SystemTime) -> String {
    if let Ok(duration) = t.duration_since(UNIX_EPOCH) {
        let secs = duration.as_secs();
        let nanos = duration.subsec_nanos();
        let seconds_in_day = secs % 86400;
        let h = seconds_in_day / 3600;
        let m = (seconds_in_day % 3600) / 60;
        let s = seconds_in_day % 60;
        // 毫秒 = nanos / 1_000_000
        // 微秒 = nanos / 1_000
        let micros = nanos / 1_000;
        format!("{:02}:{:02}:{:02}.{:06}", h, m, s, micros)
    } else {
        "Unknown".to_string()
    }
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
    let _ = aya_log::EbpfLogger::init(&mut ebpf);

    // --- 过滤逻辑开始 ---
    let target_pid: Option<u32> = if let Some(pid) = opt.pid {
        Some(pid)
    } else if let Some(container_name) = opt.container {
        // Docker 容器 PID 查找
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
        let mut config_map: HashMap<_, u32, u32> =
            HashMap::try_from(ebpf.map_mut("CONFIG").unwrap())?;
        config_map.insert(1, 1, 0)?;

        let mut cgroup_map: HashMap<_, u64, u8> =
            HashMap::try_from(ebpf.map_mut("TARGET_CGROUP").unwrap())?;

        let cgroup_content = std::fs::read_to_string(format!("/proc/{}/cgroup", pid))?;
        let cgroup_path_part = cgroup_content
            .lines()
            .find(|l| l.contains("0::"))
            .map(|l| l.trim_start_matches("0::"))
            .ok_or_else(|| anyhow::anyhow!("Could not find cgroup v2 path"))?;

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
    // --- 过滤逻辑结束 ---

    // 2. 挂载探针
    // 注意：如果你内核里改成了 trace_recv_exit，这里字符串可能需要调整
    // 但通常保持 trace_recv 也能加载，取决于你 aya-bpf 的 section 定义
    if let Some(program) = ebpf.program_mut("trace_send") {
        let program: &mut KProbe = program.try_into()?;
        program.load()?;
        program.attach("tcp_sendmsg", 0)?;
    }

    // 尝试挂载 recv (可能是 trace_recv 或 trace_recv_exit)
    if let Some(program) = ebpf.program_mut("trace_recv") {
        let program: &mut KProbe = program.try_into()?;
        program.load()?;
        program.attach("tcp_recvmsg", 0)?;
    } else if let Some(program) = ebpf.program_mut("trace_recv_exit") {
        // 兼容之前提到的 kretprobe 命名
        let program: &mut KProbe = program.try_into()?;
        program.load()?;
        program.attach("tcp_recvmsg", 0)?;
    }

    println!("🚀 eBPF running. Press Ctrl-C to stop.");

    // 3. 准备 PerfEvent
    let mut perf_array = PerfEventArray::try_from(ebpf.map_mut("EVENTS").unwrap())?;
    let mut bufs = Vec::new();
    for cpu_id in aya::util::online_cpus().unwrap_or_default() {
        let buf = perf_array.open(cpu_id, Some(1024))?; // 1024页缓存
        bufs.push(buf);
    }
    let mut buffers = (0..10)
        .map(|_| BytesMut::with_capacity(1024 * 8 * 8))
        .collect::<Vec<_>>();

    // 4. 打开输出文件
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

    // --- 状态管理 Map ---
    let mut sessions: StdHashMap<u64, SessionInfo> = StdHashMap::new();
    let mut global_req_counter: u64 = 0;

    // --- 主循环 ---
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
                            let event_ptr = b.as_ptr() as *const DataEvent;
                            let event = unsafe { &*event_ptr };

                            // IP/Port 解析
                            let saddr = std::net::Ipv4Addr::from(u32::from_be(event.saddr));
                            let daddr = std::net::Ipv4Addr::from(u32::from_be(event.daddr));
                            let dport = u16::from_be(event.dport);
                            let sport = event.sport;

                            // 提取有效 Payload
                            let len = event.data_len as usize;
                            let valid_len = std::cmp::min(len, event.payload.len());
                            let payload_slice = &event.payload[..valid_len];

                            // 跳过全0数据
                            if payload_slice.iter().all(|&b| b == 0) { continue; }

                            // 获取当前时间
                            let current_wall_time = SystemTime::now();
                            let raw_text = String::from_utf8_lossy(payload_slice);

                            // --- Session & Protocol Logic ---
                            let mut req_id_display = String::from("???");
                            let mut latency_display = String::from("");
                            let mut info_display = String::from("");
                            let mut time_range_display = String::new();

                            // 标志位：是否是起始包
                            let mut is_start_packet = false;

                            if is_http_request(&raw_text) {
                                is_start_packet = true;
                                global_req_counter += 1;
                                let (method, url) = parse_method_url(&raw_text);

                                // 记录新会话
                                sessions.insert(event.sock_ptr, SessionInfo {
                                    req_id: global_req_counter,
                                    start_time: event.timestamp,
                                    wall_start: current_wall_time,
                                    method: method.clone(),
                                    url: url.clone(),
                                });
                                req_id_display = format!("#{}", global_req_counter);
                                info_display = format!("🆕 Request: {} {}", method, url);
                                time_range_display = format!("Start: {}", fmt_time(current_wall_time));

                            } else if is_http_response(&raw_text) {
                                is_start_packet = true;
                                if let Some(session) = sessions.get(&event.sock_ptr) {
                                    req_id_display = format!("#{}", session.req_id);

                                    // 原始纳秒差值
                                    let duration_ns = event.timestamp.saturating_sub(session.start_time);

                                    // 转换为微秒 (µs)
                                    let duration_us = duration_ns as f64 / 1_000.0;

                                    // 格式化显示：例如 "(Latency: 125.5 µs)"
                                    if duration_us < 1000.0 {
                                        latency_display = format!("(Latency: {:.1}µs)", duration_us);
                                    } else {
                                        // 如果超过1ms，显示 ms 但保留3位小数，例如 "1.234ms"
                                        let duration_ms = duration_us / 1000.0;
                                        latency_display = format!("(Latency: {:.3}ms)", duration_ms);
                                    }

                                    info_display = format!("✅ Response to {} {}", session.method, session.url);

                                    time_range_display = format!("Time:  {} ~ {}", fmt_time(session.wall_start), fmt_time(current_wall_time));
                                }
                            } else {
                                // Body 分片
                                is_start_packet = false;
                                if let Some(session) = sessions.get(&event.sock_ptr) {
                                    req_id_display = format!("#{}", session.req_id);
                                    info_display = String::from("📦 Body/Chunk");
                                    time_range_display = format!("Time:  {}", fmt_time(current_wall_time));
                                }
                            }

                            // --- 构造日志字符串 ---
                            let direction = if event.kind == 1 { "SEND ->" } else { "<- RECV" };
                            let log_summary = format!(
                                "SESSION [{}] {} PID={} Sock=0x{:x} | {} | {}",
                                req_id_display, direction, event.pid, event.sock_ptr, info_display, latency_display
                            );
                            let addr_info = format!("addr: {}:{} <-> {}:{}", saddr, sport, daddr, dport);

                            // --- 控制台打印 ---
                            println!("===============================================================");
                            println!("{}", log_summary);
                            if !time_range_display.is_empty() {
                                println!("{}", time_range_display);
                            }
                            println!("{}", addr_info);

                            // --- 文件写入 ---
                            if let Some(ref mut file) = output_file {
                                let _ = writeln!(file, "===============================================================");
                                let _ = writeln!(file, "{}", log_summary);
                                if !time_range_display.is_empty() {
                                    let _ = writeln!(file, "{}", time_range_display);
                                }
                                let _ = writeln!(file, "{}", addr_info);
                            }

                            // --- 内容解析与打印 ---
                            if is_start_packet {
                                // 解析起始包 (Header + Body)
                                let parsed = parse_and_decode(payload_slice);

                                // 1. Header (只打印 Start Line)
                                if !parsed.header.is_empty() && !parsed.header.starts_with("[Unknown") {
                                    let start_line = parsed.header.lines().next().unwrap_or("").trim();
                                    println!("--- HEADER (Start Line) ---");
                                    println!("{}", start_line);
                                    if let Some(ref mut file) = output_file {
                                        let _ = writeln!(file, "--- HEADER (Start Line) ---\n{}", start_line);
                                    }
                                }

                                // 2. Body (完整)
                                if !parsed.body.is_empty() {
                                    println!("--- BODY ---");
                                    println!("{}", parsed.body.trim());
                                    if let Some(ref mut file) = output_file {
                                        let _ = writeln!(file, "--- BODY ---\n{}", parsed.body.trim());
                                    }
                                }
                            } else {
                                // 分片包 (直接打印内容，避免将 JSON 误判为 Header)
                                println!("--- BODY (Continued Chunk) ---");
                                println!("{}", raw_text.trim());
                                if let Some(ref mut file) = output_file {
                                    let _ = writeln!(file, "--- BODY (Continued Chunk) ---\n{}", raw_text.trim());
                                }
                            }
                        }
                    }
                }
                tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
            } => {}
        }
    }

    Ok(())
}

// --- 辅助函数 ---

fn is_http_request(text: &str) -> bool {
    let methods = [
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ",
    ];
    methods.iter().any(|&m| text.starts_with(m))
}

fn is_http_response(text: &str) -> bool {
    text.starts_with("HTTP/")
}

fn parse_method_url(text: &str) -> (String, String) {
    let parts: Vec<&str> = text
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    if parts.len() >= 2 {
        (parts[0].to_string(), parts[1].to_string())
    } else {
        ("?".to_string(), "?".to_string())
    }
}

// 核心解析函数 (含 Header 截断保护 和 Gzip 解压)
fn parse_and_decode(payload: &[u8]) -> ParsedHttp {
    // 1. HTTP/2 Preface
    if payload.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        return ParsedHttp {
            header: "[HTTP/2 Connection Preface]".to_string(),
            body: "New gRPC/HTTP2 Connection Established".to_string(),
            protocol: "HTTP/2 (Preface)".to_string(),
        };
    }

    let payload_str = String::from_utf8_lossy(payload);

    // 2. 寻找 \r\n\r\n 分隔符
    if let Some(split_idx) = payload.windows(4).position(|w| w == b"\r\n\r\n") {
        let header_bytes = &payload[..split_idx];
        let body_bytes = &payload[split_idx + 4..];

        let header_str = String::from_utf8_lossy(header_bytes).into_owned();

        // Gzip 解压
        if header_str.to_lowercase().contains("content-encoding: gzip") {
            let mut decoder = GzDecoder::new(body_bytes);
            let mut s = String::new();
            match decoder.read_to_string(&mut s) {
                Ok(_) => {
                    return ParsedHttp {
                        header: header_str,
                        body: s,
                        protocol: "HTTP/1.1 (Gzip Decompressed)".to_string(),
                    };
                }
                Err(e) => {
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
            // 普通文本
            return ParsedHttp {
                header: header_str,
                body: String::from_utf8_lossy(body_bytes).into_owned(),
                protocol: "HTTP/1.1 (Text)".to_string(),
            };
        }
    }

    // 3. Header 截断保护
    // 如果是 HTTP 起始行但没找到 \r\n\r\n，说明 Header 没发完，Body 视为空
    if is_http_request(&payload_str) || is_http_response(&payload_str) {
        return ParsedHttp {
            header: payload_str.into_owned(),
            body: String::new(),
            protocol: "HTTP/1.1 (Partial Header)".to_string(),
        };
    }

    // 4. HTTP/2 帧探测
    if payload.len() >= 9 {
        let frame_type = payload[3];
        if frame_type == 0x00 {
            return ParsedHttp {
                header: "[HTTP/2 DATA Frame]".to_string(),
                body: "".to_string(),
                protocol: "HTTP/2 (gRPC)".to_string(),
            };
        }
        if frame_type <= 0x09 {
            return ParsedHttp {
                header: format!("[HTTP/2 Frame Type=0x{:02x}]", frame_type),
                body: "Control Frame".to_string(),
                protocol: "HTTP/2".to_string(),
            };
        }
    }

    // 5. 未知
    ParsedHttp {
        header: "[Unknown/Binary]".to_string(),
        body: format!("<Binary len={}>", payload.len()),
        protocol: "Unknown".to_string(),
    }
}
