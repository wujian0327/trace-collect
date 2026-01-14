use anyhow::Result;
use nfq::{Queue, Verdict};
use pnet::packet::{Packet, ipv4::Ipv4Packet, tcp::TcpPacket};
use std::io::{Write, stdout};

// 监听端口：如果不确定，先设为数据库实际端口
// 国网常用端口可能是 3306 (MySQL魔改), 5236 (达梦), 5432 (人大金仓), 或自定义中间件端口
const TARGET_PORTS: &[u16] = &[3306, 5236, 5432, 8080, 9000];

#[tokio::main]
async fn main() -> Result<()> {
    println!("🚀 SGCC/NDS Driver Sniffer Started...");
    println!("I will scan packets for SQL keywords to find the protocol offset.");

    let mut queue = Queue::open()?;
    queue.bind(0)?;
    queue.set_recv_gso(0, true)?;

    loop {
        let mut msg = queue.recv()?;
        let payload_bytes = msg.get_payload().to_vec();

        if let Some(ip_packet) = Ipv4Packet::new(&payload_bytes) {
            if let Some(tcp_packet) = TcpPacket::new(ip_packet.payload()) {
                let data = tcp_packet.payload();

                // 只有当有数据时才分析
                if !data.is_empty() {
                    analyze_packet(data, ip_packet.get_source(), tcp_packet.get_source());
                }
            }
        }

        msg.set_verdict(Verdict::Accept);
        queue.verdict(msg)?;
    }
}

fn analyze_packet(data: &[u8], src_ip: std::net::Ipv4Addr, src_port: u16) {
    // 常见的 SQL 动词
    let keywords = ["SELECT", "INSERT", "UPDATE", "DELETE", "call "];

    for keyword in keywords.iter() {
        // 在 payload 中暴力搜索关键字
        if let Some(offset) = find_subsequence(data, keyword.as_bytes()) {
            println!("---------------------------------------------------------------");
            println!("🔥 FOUND SQL via keyword '{}'", keyword);
            println!("📡 Source: {}:{}", src_ip, src_port);
            println!(
                "📏 Offset: \x1b[31m{}\x1b[0m bytes (This is likely the SGCC header size)",
                offset
            );

            // 打印找到的 SQL 语句 (假设它是以 ASCII 结尾)
            let sql_part = String::from_utf8_lossy(&data[offset..]);
            // 只打印第一行，防止刷屏
            let preview = sql_part.lines().next().unwrap_or("");
            println!("📝 SQL: \x1b[32m{}\x1b[0m...", preview);

            // 打印 Header 的 Hex，方便分析私有协议头
            if offset > 0 {
                println!("🔒 Header (0..{}):", offset);
                print_hex(&data[..offset]);
            }

            // 为了防止同一个包刷多次，找到一个关键字就退出当前包的分析
            break;
        }
    }
}

// 简单的字节数组搜索，忽略大小写
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| {
        window
            .iter()
            .zip(needle.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn print_hex(data: &[u8]) {
    for byte in data {
        print!("{:02x} ", byte);
    }
    println!();
}
