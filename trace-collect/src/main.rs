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
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::signal;

#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long)]
    pid: Option<u32>,
    #[clap(short, long)]
    container: Option<String>,

    /// 输出原本的详细文本日志
    #[clap(short, long)]
    output: Option<String>,

    /// [新增] 输出 CSV 格式的统计数据
    #[clap(long)]
    csv: Option<String>,
}

// 对应内核态的结构体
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
    payload: [u8; 8192],
}

struct ParsedHttp {
    header: String,
    body: String,
    protocol: String,
}

// 会话上下文
struct SessionInfo {
    req_id: u64,
    start_time: u64,        // 内核单调时钟 (ns)
    wall_start: SystemTime, // 墙上时钟
    method: String,
    url: String,
    // 记录五元组信息，方便在 Response 时输出
    saddr: String,
    daddr: String,
    sport: u16,
    dport: u16,
}

// 时间格式化 (UTC, 精确到微秒)
fn fmt_time(t: SystemTime) -> String {
    if let Ok(duration) = t.duration_since(UNIX_EPOCH) {
        let secs = duration.as_secs();
        let nanos = duration.subsec_nanos();
        let seconds_in_day = secs % 86400;
        let h = seconds_in_day / 3600;
        let m = (seconds_in_day % 3600) / 60;
        let s = seconds_in_day % 60;
        let micros = nanos / 1_000;
        format!("{:02}:{:02}:{:02}.{:06}", h, m, s, micros)
    } else {
        "Unknown".to_string()
    }
}

// 简易的 Unix Timestamp (Seconds.Micros) 方便程序解析
fn fmt_timestamp(t: SystemTime) -> String {
    if let Ok(duration) = t.duration_since(UNIX_EPOCH) {
        format!("{}.{:06}", duration.as_secs(), duration.subsec_micros())
    } else {
        "0.0".to_string()
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    let opt = Opt::parse();

    // 1. 加载 eBPF
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/trace-collect"
    )))?;
    let _ = aya_log::EbpfLogger::init(&mut ebpf);

    // --- 过滤逻辑 ---
    let target_pid: Option<u32> = if let Some(pid) = opt.pid {
        Some(pid)
    } else if let Some(container_name) = opt.container {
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
        println!("✅ PID: {}, Cgroup ID: {}", pid, cgroup_id);
        cgroup_map.insert(cgroup_id, 1, 0)?;
    }

    if let Some(program) = ebpf.program_mut("trace_send") {
        let program: &mut KProbe = program.try_into()?;
        program.load()?;
        program.attach("tcp_sendmsg", 0)?;
    }
    if let Some(program) = ebpf.program_mut("trace_recv") {
        let program: &mut KProbe = program.try_into()?;
        program.load()?;
        program.attach("tcp_recvmsg", 0)?;
    }

    println!("🚀 eBPF running...");

    let mut perf_array = PerfEventArray::try_from(ebpf.map_mut("EVENTS").unwrap())?;
    let mut bufs = Vec::new();
    for cpu_id in aya::util::online_cpus().unwrap_or_default() {
        let buf = perf_array.open(cpu_id, Some(1024))?;
        bufs.push(buf);
    }
    let mut buffers = (0..10)
        .map(|_| BytesMut::with_capacity(1024 * 8 * 8))
        .collect::<Vec<_>>();

    // --- 文件处理 ---
    // 1. 详细文本日志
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

    // 2. CSV 文件
    let mut csv_file = if let Some(csv_path) = &opt.csv {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(csv_path)?;
        // 如果文件是空的，写入表头
        if f.metadata()?.len() == 0 {
            writeln!(
                f,
                "SockID,PID,Method,URL,SrcIP,SrcPort,DstIP,DstPort,StartTime_Str,EndTime_Str,Duration_us,Start_TS,End_TS"
            )?;
        }
        Some(f)
    } else {
        None
    };

    info!("Waiting for Ctrl-C...");
    let ctrl_c = signal::ctrl_c();
    tokio::pin!(ctrl_c);

    let mut sessions: StdHashMap<u64, SessionInfo> = StdHashMap::new();
    let mut global_req_counter: u64 = 0;

    loop {
        tokio::select! {
            _ = &mut ctrl_c => { break; }
            _ = async {
                for buf in &mut bufs {
                    if let Ok(events) = buf.read_events(&mut buffers) {
                        for i in 0..events.read {
                            let b = &buffers[i];
                            let event_ptr = b.as_ptr() as *const DataEvent;
                            let event = unsafe { &*event_ptr };

                            let saddr = std::net::Ipv4Addr::from(u32::from_be(event.saddr));
                            let daddr = std::net::Ipv4Addr::from(u32::from_be(event.daddr));
                            let dport = u16::from_be(event.dport);
                            let sport = event.sport;

                            let len = event.data_len as usize;
                            let valid_len = std::cmp::min(len, event.payload.len());
                            let payload_slice = &event.payload[..valid_len];

                            if payload_slice.iter().all(|&b| b == 0) { continue; }

                            let current_wall_time = SystemTime::now();
                            let raw_text = String::from_utf8_lossy(payload_slice);

                            let mut req_id_display = String::from("???");
                            let mut latency_display = String::from("");
                            let mut info_display = String::from("");
                            let mut time_range_display = String::new();
                            let mut is_start_packet = false;

                            // --- 核心逻辑 ---

                            if is_http_request(&raw_text) {
                                is_start_packet = true;
                                global_req_counter += 1;
                                let (method, url) = parse_method_url(&raw_text);

                                // 记录请求上下文
                                sessions.insert(event.sock_ptr, SessionInfo {
                                    req_id: global_req_counter,
                                    start_time: event.timestamp,
                                    wall_start: current_wall_time,
                                    method: method.clone(),
                                    url: url.clone(),
                                    // 记录本次连接的五元组信息
                                    saddr: saddr.to_string(),
                                    daddr: daddr.to_string(),
                                    sport,
                                    dport,
                                });
                                req_id_display = format!("#{}", global_req_counter);
                                info_display = format!("🆕 Request: {} {}", method, url);
                                time_range_display = format!("Start: {}", fmt_time(current_wall_time));

                            } else if is_http_response(&raw_text) {
                                is_start_packet = true;
                                if let Some(session) = sessions.get(&event.sock_ptr) {
                                    req_id_display = format!("#{}", session.req_id);

                                    // 计算耗时 (微秒)
                                    let duration_ns = event.timestamp.saturating_sub(session.start_time);
                                    let duration_us = duration_ns as f64 / 1_000.0;

                                    // 显示逻辑
                                    if duration_us < 1000.0 {
                                        latency_display = format!("(Latency: {:.1}µs)", duration_us);
                                    } else {
                                        let duration_ms = duration_us / 1000.0;
                                        latency_display = format!("(Latency: {:.3}ms)", duration_ms);
                                    }

                                    info_display = format!("✅ Response to {} {}", session.method, session.url);
                                    time_range_display = format!("Time:  {} ~ {}", fmt_time(session.wall_start), fmt_time(current_wall_time));

                                    // --- 写入 CSV (核心修改) ---
                                    if let Some(ref mut csv) = csv_file {
                                        // 格式: SockID,PID,Method,URL,SrcIP,SrcPort,DstIP,DstPort,StartTime,EndTime,Duration_us,StartTS,EndTS
                                        let _ = writeln!(csv,
                                            "0x{:x},{},{},\"{}\",{},{},{},{},{},{},{:.1},{},{}",
                                            event.sock_ptr,
                                            event.pid,
                                            session.method,
                                            session.url, // URL 可能包含逗号，加引号比较安全
                                            session.saddr,
                                            session.sport,
                                            session.daddr,
                                            session.dport,
                                            fmt_time(session.wall_start),
                                            fmt_time(current_wall_time),
                                            duration_us,
                                            fmt_timestamp(session.wall_start),
                                            fmt_timestamp(current_wall_time)
                                        );
                                    }
                                }
                            } else {
                                is_start_packet = false;
                                if let Some(session) = sessions.get(&event.sock_ptr) {
                                    req_id_display = format!("#{}", session.req_id);
                                    info_display = String::from("📦 Body/Chunk");
                                    time_range_display = format!("Time:  {}", fmt_time(current_wall_time));
                                }
                            }

                            // --- 打印日志 (保持不变) ---
                            let direction = if event.kind == 1 { "SEND ->" } else { "<- RECV" };
                            let log_summary = format!(
                                "SESSION [{}] {} PID={} Sock=0x{:x} | {} | {}",
                                req_id_display, direction, event.pid, event.sock_ptr, info_display, latency_display
                            );
                            let addr_info = format!("addr: {}:{} <-> {}:{}", saddr, sport, daddr, dport);

                            println!("===============================================================");
                            println!("{}", log_summary);
                            if !time_range_display.is_empty() { println!("{}", time_range_display); }
                            println!("{}", addr_info);

                            if let Some(ref mut file) = output_file {
                                let _ = writeln!(file, "===============================================================");
                                let _ = writeln!(file, "{}", log_summary);
                                if !time_range_display.is_empty() { let _ = writeln!(file, "{}", time_range_display); }
                                let _ = writeln!(file, "{}", addr_info);
                            }

                            if is_start_packet {
                                let parsed = parse_and_decode(payload_slice);
                                if !parsed.header.is_empty() && !parsed.header.starts_with("[Unknown") {
                                    let start_line = parsed.header.lines().next().unwrap_or("").trim();
                                    println!("--- HEADER (Start Line) ---\n{}", start_line);
                                    if let Some(ref mut file) = output_file { let _ = writeln!(file, "--- HEADER (Start Line) ---\n{}", start_line); }
                                }
                                if !parsed.body.is_empty() {
                                    println!("--- BODY ---\n{}", parsed.body.trim());
                                    if let Some(ref mut file) = output_file { let _ = writeln!(file, "--- BODY ---\n{}", parsed.body.trim()); }
                                }
                            } else {
                                println!("--- BODY (Continued Chunk) ---\n{}", raw_text.trim());
                                if let Some(ref mut file) = output_file { let _ = writeln!(file, "--- BODY (Continued Chunk) ---\n{}", raw_text.trim()); }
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

fn parse_and_decode(payload: &[u8]) -> ParsedHttp {
    if payload.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        return ParsedHttp {
            header: "[HTTP/2 Preface]".to_string(),
            body: "".to_string(),
            protocol: "HTTP/2".to_string(),
        };
    }
    let payload_str = String::from_utf8_lossy(payload);

    if let Some(split_idx) = payload.windows(4).position(|w| w == b"\r\n\r\n") {
        let header_str = String::from_utf8_lossy(&payload[..split_idx]).into_owned();
        let body_bytes = &payload[split_idx + 4..];

        if header_str.to_lowercase().contains("content-encoding: gzip") {
            let mut s = String::new();
            match GzDecoder::new(body_bytes).read_to_string(&mut s) {
                Ok(_) => {
                    return ParsedHttp {
                        header: header_str,
                        body: s,
                        protocol: "HTTP/1.1 (Gzip)".to_string(),
                    };
                }
                Err(e) => {
                    return ParsedHttp {
                        header: header_str,
                        body: format!("<Gzip Err: {}>", e),
                        protocol: "HTTP/1.1 (Gzip Err)".to_string(),
                    };
                }
            }
        } else {
            return ParsedHttp {
                header: header_str,
                body: String::from_utf8_lossy(body_bytes).into_owned(),
                protocol: "HTTP/1.1".to_string(),
            };
        }
    }

    if is_http_request(&payload_str) || is_http_response(&payload_str) {
        return ParsedHttp {
            header: payload_str.into_owned(),
            body: String::new(),
            protocol: "HTTP/1.1 (Partial)".to_string(),
        };
    }

    if payload.len() >= 9 && payload[3] == 0x00 {
        return ParsedHttp {
            header: "[HTTP/2 DATA]".to_string(),
            body: "".to_string(),
            protocol: "HTTP/2 (gRPC)".to_string(),
        };
    }

    ParsedHttp {
        header: "[Unknown]".to_string(),
        body: format!("<Binary len={}>", payload.len()),
        protocol: "Unknown".to_string(),
    }
}
