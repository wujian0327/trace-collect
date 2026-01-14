use anyhow::Result;
use nfq::{Queue, Verdict};
use pnet::packet::{Packet, ipv4::Ipv4Packet, tcp::TcpPacket};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{BufWriter, Write}; // 引入文件写入相关库
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

// 五元组 Key
#[derive(Hash, Eq, PartialEq, Debug, Clone, Copy)]
struct FlowKey {
    client_ip: Ipv4Addr,
    client_port: u16,
    server_ip: Ipv4Addr,
    server_port: u16,
}

struct SessionInfo {
    start_time: SystemTime,
    method: String,
    path: String,
}

enum HttpEvent {
    Request { method: String, path: String },
    Response { code: u16 },
}

#[tokio::main]
async fn main() -> Result<()> {
    println!("🚀 API Latency Monitor (Saving to http_trace.csv)...");

    // --- 1. 初始化 CSV 文件 ---
    let file_path = "http_trace.csv";
    let file_exists = std::path::Path::new(file_path).exists();

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(file_path)?;

    // 使用 BufWriter 提高写入性能
    let mut writer = BufWriter::new(file);

    // 如果是新文件，写入 CSV 表头
    if !file_exists {
        writeln!(
            writer,
            "ClientIP,ClientPort,ServerIP,ServerPort,Method,Path,StatusCode,StartTime,EndTime,Latency_ms"
        )?;
        writer.flush()?;
    }

    // --- 2. 初始化 Netfilter Queue ---
    let mut queue = Queue::open()?;
    queue.bind(0)?;

    let _ = queue.set_recv_conntrack(0, true);
    let _ = queue.set_recv_uid_gid(0, true);
    queue.set_recv_gso(0, true)?;

    let mut sessions: HashMap<FlowKey, SessionInfo> = HashMap::new();

    println!("✅ Logging started. Check http_trace.csv");

    loop {
        let mut msg = queue.recv()?;
        let payload_bytes = msg.get_payload().to_vec();

        // 解析 IP
        let ip_packet = match Ipv4Packet::new(&payload_bytes) {
            Some(p) => p,
            None => {
                msg.set_verdict(Verdict::Accept);
                queue.verdict(msg)?;
                continue;
            }
        };

        println!(
            "Packet: {} -> {}  ",
            ip_packet.get_source(),
            ip_packet.get_destination(),
        );

        // 解析 TCP
        let tcp_packet = match TcpPacket::new(ip_packet.payload()) {
            Some(p) => p,
            None => {
                msg.set_verdict(Verdict::Accept);
                queue.verdict(msg)?;
                continue;
            }
        };

        let src_ip = ip_packet.get_source();
        let dst_ip = ip_packet.get_destination();
        let src_port = tcp_packet.get_source();
        let dst_port = tcp_packet.get_destination();

        let tcp_payload = tcp_packet.payload();

        // 业务逻辑
        if !tcp_payload.is_empty() {
            let now = SystemTime::now();

            match parse_http_event(tcp_payload) {
                // -> Request
                Some(HttpEvent::Request { method, path }) => {
                    let key = FlowKey {
                        client_ip: src_ip,
                        client_port: src_port,
                        server_ip: dst_ip,
                        server_port: dst_port,
                    };

                    // 屏幕打印简报
                    println!("🆕 [REQ] {} {} -> {}:{}", method, path, dst_ip, dst_port);

                    sessions.insert(
                        key,
                        SessionInfo {
                            start_time: now,
                            method,
                            path,
                        },
                    );
                }

                // <- Response
                Some(HttpEvent::Response { code }) => {
                    let key = FlowKey {
                        client_ip: dst_ip, // 反向查找：接收到的目的IP是当年的客户端IP
                        client_port: dst_port,
                        server_ip: src_ip,
                        server_port: src_port,
                    };

                    if let Some(session) = sessions.remove(&key) {
                        let duration = now.duration_since(session.start_time).unwrap_or_default();
                        let latency_ms = duration.as_secs_f64() * 1000.0;

                        // 格式化时间字符串
                        let start_str = fmt_time(session.start_time);
                        let end_str = fmt_time(now);

                        // --- 3. 写入 CSV ---
                        // 格式: ClientIP,ClientPort,ServerIP,ServerPort,Method,Path,StatusCode,StartTime,EndTime,Latency_ms
                        writeln!(
                            writer,
                            "{},{},{},{},{},\"{}\",{},{},{},{:.3}",
                            key.client_ip,
                            key.client_port,
                            key.server_ip,
                            key.server_port,
                            session.method,
                            session.path, // URL 可能包含逗号，加引号保护
                            code,
                            start_str,
                            end_str,
                            latency_ms
                        )
                        .unwrap_or_else(|e| eprintln!("CSV Write Error: {}", e));

                        // 每次写入后刷新缓冲区，防止程序意外中断导致数据丢失
                        // 如果追求极致性能，可以去掉这行，但实验环境建议保留
                        let _ = writer.flush();

                        println!(
                            "✅ [RES] Status:{} Latency:{:.3}ms Saved to CSV.",
                            code, latency_ms
                        );
                    }
                }
                None => {}
            }
        }

        msg.set_verdict(Verdict::Accept);
        queue.verdict(msg)?;
    }
}

fn parse_http_event(data: &[u8]) -> Option<HttpEvent> {
    let mut headers = [httparse::Header {
        name: "",
        value: &[],
    }; 64];

    // Request
    let mut req = httparse::Request::new(&mut headers);
    if let Ok(httparse::Status::Complete(_)) | Ok(httparse::Status::Partial) = req.parse(data) {
        if let (Some(method), Some(path)) = (req.method, req.path) {
            if is_target_content_type(req.headers) {
                return Some(HttpEvent::Request {
                    method: method.to_string(),
                    path: path.to_string(),
                });
            } else {
                return None;
            }
        }
    }

    // Response
    let mut headers = [httparse::Header {
        name: "",
        value: &[],
    }; 64];
    let mut res = httparse::Response::new(&mut headers);
    if let Ok(httparse::Status::Complete(_)) | Ok(httparse::Status::Partial) = res.parse(data) {
        if let Some(code) = res.code {
            return Some(HttpEvent::Response { code });
        }
    }

    None
}

// 宽松的 Content-Type 检查 (支持 JSON, Text, */*)
fn is_target_content_type(headers: &[httparse::Header]) -> bool {
    for h in headers {
        let name = h.name;
        let val = String::from_utf8_lossy(h.value);

        if name.eq_ignore_ascii_case("Content-Type") {
            if val.contains("json") || val.contains("text/plain") {
                return true;
            }
        }

        if name.eq_ignore_ascii_case("Accept") {
            if val.contains("json") || val.contains("text/plain") || val.contains("*/*") {
                return true;
            }
        }
    }
    // 默认稍微严格一点，如果想抓所有，这里改为 true
    true
}

// 时间格式化 (HH:MM:SS.mmm)
fn fmt_time(t: SystemTime) -> String {
    let duration = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = duration.as_secs();
    let nanos = duration.subsec_nanos();
    let seconds_in_day = secs % 86400;
    let h = seconds_in_day / 3600;
    let m = (seconds_in_day % 3600) / 60;
    let s = seconds_in_day % 60;
    let ms = nanos / 1_000_000;
    format!("{:02}:{:02}:{:02}.{:03}", h, m, s, ms)
}
