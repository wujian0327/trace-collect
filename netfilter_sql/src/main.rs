use anyhow::Result;
use chrono::Local; // 用于处理时间
use csv::Writer; // 用于处理 CSV
use nfq::{Queue, Verdict};
use pnet::packet::{Packet, ipv4::Ipv4Packet, tcp::TcpPacket};
use std::fs::OpenOptions;

// 监听端口：数据库常见端口
const TARGET_PORTS: &[u16] = &[3306, 5236, 5432, 8080, 9000];

#[tokio::main]
async fn main() -> Result<()> {
    println!("🚀 SGCC/NDS Driver Sniffer Started...");
    println!("📂 Data will be saved to 'sql_traffic.csv'");

    // 1. 初始化 CSV Writer
    // OpenOptions::append(true) 保证追加写入，不会覆盖旧数据
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open("sql_traffic.csv")?;

    let mut wtr = Writer::from_writer(file);

    // 写入 CSV 表头（如果文件是空的，建议手动处理一次表头，这里为了简单每次启动可能会追加表头，实际使用可加判断）
    // 为了防止重复表头，你可以在外部手动建好文件，或者这里加个文件大小判断
    if let Ok(metadata) = std::fs::metadata("sql_traffic.csv") {
        if metadata.len() == 0 {
            wtr.write_record(&[
                "Timestamp",
                "Source_IP",
                "Source_Port",
                "Offset",
                "SQL_Preview",
                "Full_SQL",
            ])?;
        }
    }

    // 2. 初始化 NFQueue
    let mut queue = Queue::open()?;
    queue.bind(0)?;
    // 设置较大的接收缓冲，防止高并发丢包
    // queue.set_recv_gso(0, true)?;

    println!("✅ Listening on queue 0...");

    loop {
        // 使用 match 处理接收错误，防止程序因单个错误崩溃
        let mut msg = match queue.recv() {
            Ok(m) => m,
            Err(_) => continue,
        };

        let payload_bytes = msg.get_payload().to_vec();

        // 默认放行所有流量
        msg.set_verdict(Verdict::Accept);

        // 3. 解析逻辑
        if let Some(ip_packet) = Ipv4Packet::new(&payload_bytes) {
            if let Some(tcp_packet) = TcpPacket::new(ip_packet.payload()) {
                let src_port = tcp_packet.get_source();
                let dst_port = tcp_packet.get_destination();

                // 增加端口过滤，提高效率
                if TARGET_PORTS.contains(&src_port) || TARGET_PORTS.contains(&dst_port) {
                    let data = tcp_packet.payload();
                    if !data.is_empty() {
                        // 传入 writer 的可变引用
                        analyze_packet(data, ip_packet.get_source(), src_port, &mut wtr);
                    }
                }
            }
        }

        // 提交裁决
        if let Err(e) = queue.verdict(msg) {
            eprintln!("Verdict error: {}", e);
        }
    }
}

fn analyze_packet(
    data: &[u8],
    src_ip: std::net::Ipv4Addr,
    src_port: u16,
    wtr: &mut Writer<std::fs::File>,
) {
    let keywords = ["SELECT", "INSERT", "UPDATE", "DELETE", "call "];

    // 获取当前时间，格式：2023-01-01 12:00:00.123
    let now = Local::now().format("%Y-%m-%d %H:%M:%S%.3f").to_string();

    for keyword in keywords.iter() {
        if let Some(offset) = find_subsequence(data, keyword.as_bytes()) {
            // 提取 SQL 字符串
            let sql_part = String::from_utf8_lossy(&data[offset..]);
            // 预览（第一行）
            let preview = sql_part.lines().next().unwrap_or("").trim();

            // 控制台打印 (保留用于实时观察)
            println!("---------------------------------------------------------------");
            println!("⏰ Time: {}", now);
            println!("🔥 Found {}", keyword);
            println!("📡 {}:{} (Offset: {})", src_ip, src_port, offset);
            println!("📝 SQL: {:.50}...", preview);

            // 写入 CSV
            // 格式: [时间, 源IP, 源端口, 偏移量, 预览, 完整SQL]
            // csv 库会自动处理 sql_part 里的逗号和换行符
            let record = &[
                &now,
                &src_ip.to_string(),
                &src_port.to_string(),
                &offset.to_string(),
                preview,
                &sql_part,
            ];

            if let Err(e) = wtr.write_record(record) {
                eprintln!("❌ Failed to write to CSV: {}", e);
            }

            // 立即刷新缓冲区，防止程序异常退出时数据丢失
            // 高并发下如果觉得慢，可以去掉这行，改由 OS 调度刷新
            let _ = wtr.flush();

            // 找到一个关键字就退出，避免重复记录
            break;
        }
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| {
        window
            .iter()
            .zip(needle.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}
