```
# 抓取进入本机的 TCP 流量（假设目标端口是 3306 或其他）
sudo iptables -I INPUT -p tcp --dport 3306 -j NFQUEUE --queue-num 0

# 如果是抓取本机发出的流量 (Client端)
sudo iptables -I OUTPUT -p tcp --dport 3306 -j NFQUEUE --queue-num 0
```
