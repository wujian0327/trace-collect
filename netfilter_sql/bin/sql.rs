use sqlx::mysql::{MySqlConnectOptions, MySqlSslMode};
use sqlx::{Connection, Row};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // ================= 配置区域 =================
    let host = "127.0.0.1"; // 数据库 IP
    let port = 3306; // 端口
    let user = "root"; // 用户名
    let pass = "123456"; // 密码
    let db = "test_db"; // 数据库名
    let sql = "SELECT * FROM users WHERE id = 1"; // 想抓取的 SQL
    // ===========================================

    println!("准备连接到 mysql://{}@{} ...", user, host);

    // 1. 构建连接选项 (强制明文)
    let options = MySqlConnectOptions::new()
        .host(host)
        .port(port)
        .username(user)
        .password(pass)
        .database(db)
        // 【关键】强制禁用 SSL，否则抓包看到的都是加密乱码
        .ssl_mode(MySqlSslMode::Disabled);

    // 2. 建立连接
    // 使用 Connection::connect 而不是 Pool，为了产生最纯净的单次握手流量
    let mut conn = sqlx::MySqlConnection::connect_with(&options).await?;
    println!("✅ TCP 连接建立 & 握手成功 (SSL Disabled)");

    // 3. 执行 SQL
    println!(">> 发送 SQL: {}", sql);
    let rows = sqlx::query(sql).fetch_all(&mut conn).await?;

    println!("<< 收到响应: {} 行数据", rows.len());

    // 简单打印一下第一行数据证明通信成功
    if let Some(row) = rows.first() {
        // 尝试获取第一列，假设是 ID 或 String，这里用 debug 打印整行
        println!(
            "   首行数据概览: {:?}",
            row.try_get::<String, _>(0).unwrap_or_default()
        );
    }

    Ok(())
}
