use anyhow::{Context, Result};
use chrono::Local;
use clap::Parser;
use csv::Writer;
use pnet::packet::Packet;
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::tcp::TcpPacket;
use std::collections::HashMap;
use std::fs::OpenOptions;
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

    #[arg(long, value_delimiter = ',', default_value = "3306,5432,5236")]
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
    println!("🚀 Stateful Sniffer (HTTP + SQL Results) Started...");

    let csv_path = "traffic_log.csv";
    init_csv(csv_path)?;

    let device = if let Some(name) = args.interface {
        pcap::Device::list()?
            .into_iter()
            .find(|d| d.name == name)
            .context(format!("Device {} not found", name))?
    } else {
        pcap::Device::lookup()?.context("No default device found")?
    };

    println!("📡 Listening on: {}", device.name);

    let mut cap = pcap::Capture::from_device(device)?
        .promisc(true)
        .snaplen(65535)
        .timeout(1000)
        .immediate_mode(true)
        .open()?;

    let mut all_ports = Vec::new();
    all_ports.extend(args.http_ports.clone());
    all_ports.extend(args.sql_ports.clone());

    let filter_str = all_ports
        .iter()
        .map(|p| format!("tcp port {}", p))
        .collect::<Vec<_>>()
        .join(" or ");
    cap.filter(&filter_str, true)?;

    let file = OpenOptions::new().append(true).open(csv_path)?;
    let mut wtr = Writer::from_writer(file);
    let mut sessions: HashMap<SessionKey, PendingRequest> = HashMap::new();

    println!("✅ Sniffer is running...");

    // 替换原来的 while let Ok(...) 循环
    loop {
        match cap.next_packet() {
            Ok(packet) => {
                // 这里放原来的 process_packet 逻辑
                if let Some(log) = process_packet(
                    packet.data,
                    &args.http_ports,
                    &args.sql_ports,
                    &mut sessions,
                ) {
                    print_log(&log);
                    // ... 写 CSV ...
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
                    .ok(); // 忽略 CSV 写入错误防止 panic
                    wtr.flush().ok();
                }
            }
            Err(pcap::Error::TimeoutExpired) => {
                // 超时了，没抓到包。这很正常，继续下一次循环！
                continue;
            }
            Err(e) => {
                // 真正的错误（比如网卡掉线），打印并退出
                eprintln!("❌ Error capturing packet: {:?}", e);
                break;
            }
        }
    }
    Ok(())
}

fn process_packet(
    data: &[u8],
    http_ports: &[u16],
    sql_ports: &[u16],
    sessions: &mut HashMap<SessionKey, PendingRequest>,
) -> Option<TrafficLog> {
    // ⚠️ 如果用 any 设备，请加上 offset 判断逻辑
    let eth = EthernetPacket::new(data)?;
    if eth.get_ethertype() != EtherTypes::Ipv4 {
        return None;
    }

    let ip = Ipv4Packet::new(eth.payload())?;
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

    // ---------------------------------------------------------
    //  通用会话处理逻辑 (HTTP & SQL)
    // ---------------------------------------------------------

    // 1. 判断是否是发往服务器的请求 (Client -> Server)
    let is_http_req = http_ports.contains(&dst_port);
    let is_sql_req = sql_ports.contains(&dst_port);

    if is_http_req || is_sql_req {
        let key = SessionKey {
            client_ip: src_ip,
            client_port: src_port,
            server_ip: dst_ip,
            server_port: dst_port,
        };

        // 尝试解析 HTTP 请求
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
        }
        // 尝试解析 SQL 请求
        else if is_sql_req {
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
        return None; // 请求包本身不产生日志
    }

    // 2. 判断是否是发回客户端的响应 (Server -> Client)
    let is_http_resp = http_ports.contains(&src_port);
    let is_sql_resp = sql_ports.contains(&src_port);

    if is_http_resp || is_sql_resp {
        // 反转 Key 查找 Session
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
                // SQL 响应处理：提取可见字符
                resp_body = extract_ascii_string(payload);

                // 简单的错误检测 (MySQL ERR 包通常以 0xFF 开头，但这里 payload 有 4字节头部)
                // 这里只做最简单的文本提取，不深度解析协议
                if resp_body.is_empty() {
                    resp_body = "[Binary Data / No Text Found]".to_string();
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

// --- SQL 响应“脏”解析器 ---
fn extract_ascii_string(data: &[u8]) -> String {
    // 过滤掉不可见字符，只保留 ASCII 可打印字符 (32-126)
    // 为了美观，把连续的不可见字符替换成一个 "."
    let mut result = String::new();
    let mut last_was_dot = false;

    for &b in data {
        if b >= 32 && b <= 126 {
            result.push(b as char);
            last_was_dot = false;
        } else {
            if !last_was_dot {
                result.push('.'); // 用点代替乱码
                last_was_dot = true;
            }
        }
    }

    // 截取前 200 个字符避免刷屏
    if result.len() > 200 {
        result.truncate(200);
        result.push_str("...");
    }

    result
}

// --- SQL 请求解析器 (复用之前的逻辑) ---
fn try_parse_sql_req(data: &[u8]) -> Option<(String, String)> {
    let keywords = [
        "SELECT", "INSERT", "UPDATE", "DELETE", "call ", "BEGIN", "COMMIT",
    ];
    for &kw in keywords.iter() {
        if let Some(offset) = find_subsequence(data, kw.as_bytes()) {
            let sql_full = String::from_utf8_lossy(&data[offset..]);
            let preview: String = sql_full.chars().take(100).collect();
            let clean_preview = preview.replace('\n', " ").replace('\r', "");
            return Some((kw.trim().to_string(), clean_preview));
        }
    }
    None
}

// --- HTTP 解析 (保持不变) ---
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
    if !Path::new(path).exists() {
        let file = OpenOptions::new().create(true).write(true).open(path)?;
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
    }; // Green or Yellow (SQL)
    println!(
        "{} | {}[{}] {} ({}ms) {}",
        log.end_time, color, log.protocol, log.action, log.duration_ms, "\x1b[0m"
    );
    println!("   Req:  {:.80}", log.request_info);
    println!("   Resp: \x1b[90m{:.80}...\x1b[0m", log.response_body);
    println!("------------------------------------------------");
}
