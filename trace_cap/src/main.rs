use anyhow::{Context, Result};
use chrono::Local;
use clap::Parser;
use csv::Writer;
use pnet::packet::Packet;
use pnet::packet::ipv4::Ipv4Packet; // 不需要 EthernetPacket 了，直接跳过链路层
use pnet::packet::tcp::TcpPacket;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Args {
    #[arg(short, long)]
    interface: Option<String>,

    #[arg(long, value_delimiter = ',', default_value = "80,8080,3000,5000")]
    http_ports: Vec<u16>,

    #[arg(long, value_delimiter = ',', default_value = "3306,5432,5236,1433")]
    sql_ports: Vec<u16>,
}

struct TrafficLog {
    start_time: String,
    end_time: String,
    duration_ms: u128,
    src: String,
    dst: String,
    protocol: String,
    action: String,
    request_info: String,
    status: String,
    response_body: String,
}

struct PendingRequest {
    start_time: Instant,
    start_time_str: String,
    protocol: String, // "HTTP" or "SQL"
    action: String,   // Method or SQL Op
    info: String,     // Path or Query
}

#[derive(Hash, Eq, PartialEq, Debug, Clone)]
struct SessionKey {
    client_ip: Ipv4Addr,
    client_port: u16,
    server_ip: Ipv4Addr,
    server_port: u16,
}

fn main() -> Result<()> {
    let args = Args::parse();
    println!("🚀 Stateful Sniffer (HTTP + SQL/UTF-16LE) Started...");

    let csv_path = "traffic_log.csv";
    init_csv(csv_path)?;

    // 1. 获取设备
    let device = if let Some(name) = args.interface {
        pcap::Device::list()?
            .into_iter()
            .find(|d| d.name == name)
            .context(format!("Device {} not found", name))?
    } else {
        pcap::Device::lookup()?.context("No default device found")?
    };

    println!("📡 Listening on: {}", device.name);

    // 2. 打开抓包句柄
    let mut cap = pcap::Capture::from_device(device)?
        .promisc(true)
        .snaplen(65535)
        .timeout(1000)
        .immediate_mode(true)
        .open()?;

    // 3. 设置过滤器
    let mut all_ports = Vec::new();
    all_ports.extend(args.http_ports.clone());
    all_ports.extend(args.sql_ports.clone());

    let filter_str = all_ports
        .iter()
        .map(|p| format!("tcp port {}", p))
        .collect::<Vec<_>>()
        .join(" or ");
    cap.filter(&filter_str, true)?;

    // 4. [关键] 判断链路层偏移量 (解决 Docker/Any 问题)
    let link_type = cap.get_datalink();
    let header_offset = match link_type {
        pcap::Linktype::ETHERNET => 14,
        pcap::Linktype::LINUX_SLL => 16, // "any" 设备通常是这个
        _ => {
            eprintln!(
                "⚠️ Warning: Unknown link type {:?}, assuming Ethernet (14)",
                link_type
            );
            14
        }
    };
    println!("ℹ️ LinkType: {:?} (Offset: {})", link_type, header_offset);

    let file = OpenOptions::new().append(true).open(csv_path)?;
    let mut wtr = Writer::from_writer(file);
    let mut sessions: HashMap<SessionKey, PendingRequest> = HashMap::new();

    println!("✅ Sniffer is running...");

    loop {
        match cap.next_packet() {
            Ok(packet) => {
                // 安全检查：防止包太短 panic
                if packet.data.len() <= header_offset {
                    continue;
                }

                // 传入 header_offset
                if let Some(log) = process_packet(
                    packet.data,
                    header_offset,
                    &args.http_ports,
                    &args.sql_ports,
                    &mut sessions,
                ) {
                    print_log(&log);

                    wtr.write_record(&[
                        &log.start_time,
                        &log.end_time,
                        &log.duration_ms.to_string(),
                        &log.src,
                        &log.dst,
                        &log.protocol,
                        &log.action,
                        &log.status,
                        &log.request_info,
                        &log.response_body,
                    ])
                    .ok();
                    wtr.flush().ok();
                }
            }
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(e) => {
                eprintln!("❌ Error: {:?}", e);
                // 稍微休眠防止死循环刷屏
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
}

fn process_packet(
    data: &[u8],
    offset: usize, // 接收动态偏移量
    http_ports: &[u16],
    sql_ports: &[u16],
    sessions: &mut HashMap<SessionKey, PendingRequest>,
) -> Option<TrafficLog> {
    // [修改] 直接跳过链路层，从 offset 开始解析 IP
    let ip_data = &data[offset..];

    // 假设是 IPv4，如果需要 IPv6 可在此扩展
    let ip = Ipv4Packet::new(ip_data)?;

    if ip.get_next_level_protocol() != pnet::packet::ip::IpNextHeaderProtocols::Tcp {
        return None;
    }

    let tcp = TcpPacket::new(ip.payload())?;
    let payload = tcp.payload();
    if payload.is_empty() {
        return None;
    }

    let src_ip = ip.get_source();
    let dst_ip = ip.get_destination();
    let src_port = tcp.get_source();
    let dst_port = tcp.get_destination();

    // --- 1. 请求处理 (Client -> Server) ---
    let is_http_req = http_ports.contains(&dst_port);
    let is_sql_req = sql_ports.contains(&dst_port);

    if is_http_req || is_sql_req {
        let key = SessionKey {
            client_ip: src_ip,
            client_port: src_port,
            server_ip: dst_ip,
            server_port: dst_port,
        };

        if is_http_req {
            if let Some((method, path)) = try_parse_http_req(payload) {
                sessions.insert(
                    key,
                    PendingRequest {
                        start_time: Instant::now(),
                        start_time_str: Local::now().format("%H:%M:%S%.3f").to_string(),
                        protocol: "HTTP".to_string(),
                        action: method,
                        info: path,
                    },
                );
            }
        } else if is_sql_req {
            // [关键] 使用支持 UTF-16 的解析器
            if let Some((op, query)) = try_parse_sql_req(payload) {
                sessions.insert(
                    key,
                    PendingRequest {
                        start_time: Instant::now(),
                        start_time_str: Local::now().format("%H:%M:%S%.3f").to_string(),
                        protocol: "SQL".to_string(),
                        action: op,
                        info: query,
                    },
                );
            }
        }
        return None;
    }

    // --- 2. 响应处理 (Server -> Client) ---
    let is_http_resp = http_ports.contains(&src_port);
    let is_sql_resp = sql_ports.contains(&src_port);

    if is_http_resp || is_sql_resp {
        let key = SessionKey {
            client_ip: dst_ip,
            client_port: dst_port,
            server_ip: src_ip,
            server_port: src_port,
        };

        if let Some(req) = sessions.remove(&key) {
            let duration = req.start_time.elapsed().as_millis();
            let mut status = "OK".to_string();
            let mut resp_body = "-".to_string();

            if req.protocol == "HTTP" {
                if let Some((code, reason, body)) = try_parse_http_resp(payload) {
                    status = format!("{} {}", code, reason);
                    resp_body = body;
                }
            } else if req.protocol == "SQL" {
                resp_body = extract_ascii_string(payload);
                if resp_body.is_empty() {
                    resp_body = "[Binary/No Text]".to_string();
                }
            }

            return Some(TrafficLog {
                start_time: req.start_time_str,
                end_time: Local::now().format("%H:%M:%S%.3f").to_string(),
                duration_ms: duration,
                src: format!("{}:{}", key.client_ip, key.client_port),
                dst: format!("{}:{}", key.server_ip, key.server_port),
                protocol: req.protocol,
                action: req.action,
                status: status,
                request_info: req.info,
                response_body: resp_body,
            });
        }
    }

    None
}

// --- SQL 请求解析器 (升级版：支持 UTF-8 和 UTF-16LE) ---
fn try_parse_sql_req(data: &[u8]) -> Option<(String, String)> {
    let keywords = [
        "SELECT", "INSERT", "UPDATE", "DELETE", "call ", "BEGIN", "COMMIT",
    ];

    // 1. 尝试标准 UTF-8/ASCII 匹配
    for &kw in keywords.iter() {
        if let Some(offset) = find_subsequence(data, kw.as_bytes()) {
            let sql_full = String::from_utf8_lossy(&data[offset..]);
            let preview: String = sql_full.chars().take(100).collect();
            let clean_preview = preview.replace('\n', " ").replace('\r', "");
            return Some((kw.trim().to_string(), clean_preview));
        }
    }

    // 2. [新增] 尝试 UTF-16LE 匹配 (针对你抓到的 d6 03 包)
    for &kw in keywords.iter() {
        // 将关键字转为 LE 字节: "SELECT" -> [S, 0, E, 0...]
        let kw_utf16: Vec<u8> = kw.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();

        if let Some(offset) = find_subsequence(data, &kw_utf16) {
            // 找到后，将剩余部分按 u16 数组读取并转 String
            let remaining_bytes = &data[offset..];
            let u16_vec: Vec<u16> = remaining_bytes
                .chunks_exact(2)
                .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
                .collect();

            if let Ok(sql_full) = String::from_utf16(&u16_vec) {
                let preview: String = sql_full.chars().take(100).collect();
                let clean_preview = preview.replace('\n', " ").replace('\r', "");
                // 标记一下是 UTF-16 解出来的
                return Some((format!("{} (U16)", kw.trim()), clean_preview));
            }
        }
    }

    None
}

fn extract_ascii_string(data: &[u8]) -> String {
    let mut result = String::new();
    let mut last_was_dot = false;
    for &b in data {
        if b >= 32 && b <= 126 {
            result.push(b as char);
            last_was_dot = false;
        } else {
            if !last_was_dot {
                result.push('.');
                last_was_dot = true;
            }
        }
    }
    if result.len() > 200 {
        result.truncate(200);
        result.push_str("...");
    }
    result
}

fn try_parse_http_resp(data: &[u8]) -> Option<(u16, String, String)> {
    let mut headers = [httparse::Header {
        name: "",
        value: &[],
    }; 64];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(data) {
        Ok(httparse::Status::Complete(offset)) => {
            if let Some(code) = resp.code {
                let reason = resp.reason.unwrap_or("").to_string();
                let body_str = String::from_utf8_lossy(&data[offset..]);
                let preview: String = body_str.chars().take(200).collect();
                let clean_preview = preview.replace('\n', " ").replace('\r', "");
                return Some((code, reason, clean_preview));
            }
        }
        _ => {}
    }
    None
}

fn try_parse_http_req(data: &[u8]) -> Option<(String, String)> {
    let mut headers = [httparse::Header {
        name: "",
        value: &[],
    }; 32];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(data) {
        Ok(httparse::Status::Complete(_)) | Ok(httparse::Status::Partial) => {
            if let (Some(m), Some(p)) = (req.method, req.path) {
                return Some((m.to_string(), p.to_string()));
            }
        }
        _ => {}
    }
    None
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| {
        window
            .iter()
            .zip(needle.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn init_csv(path: &str) -> Result<()> {
    // 只有当文件不存在时（第一次创建），才写入 BOM 和表头
    if !Path::new(path).exists() {
        let mut file = OpenOptions::new().create(true).write(true).open(path)?;

        // ---------------------------------------------------------
        // ✅ 核心修复：写入 UTF-8 BOM (0xEF, 0xBB, 0xBF)
        // 告诉 Excel 这是一个 UTF-8 文件，不要用 GBK 打开
        // ---------------------------------------------------------
        file.write_all(b"\xEF\xBB\xBF")?;

        // 接下来再初始化 CSV Writer
        let mut wtr = Writer::from_writer(file);
        wtr.write_record(&[
            "Start", "End", "Duration", "Src", "Dst", "Proto", "Action", "Status", "Req", "Resp",
        ])?;
        wtr.flush()?;
    }
    Ok(())
}

fn print_log(log: &TrafficLog) {
    let color = if log.protocol == "HTTP" {
        "\x1b[32m"
    } else {
        "\x1b[33m"
    };
    println!(
        "{} | {}[{}] {} ({}ms) {}",
        log.end_time, color, log.protocol, log.action, log.duration_ms, "\x1b[0m"
    );
    println!("   Req:  {:.80}", log.request_info);
    println!("   Resp: \x1b[90m{:.80}...\x1b[0m", log.response_body);
    println!("------------------------------------------------");
}
