# 规则

sudo iptables -I FORWARD -d 172.17.0.14 -p tcp -j NFQUEUE --queue-num 0
sudo iptables -I FORWARD -s 172.17.0.14 -p tcp -j NFQUEUE --queue-num 0
sudo iptables -I OUTPUT -d 172.17.0.14 -p tcp -j NFQUEUE --queue-num 0
sudo iptables -I INPUT -s 172.17.0.14 -p tcp -j NFQUEUE --queue-num 0

# 1. 清理 FORWARD 链 (针对容器流量)

sudo iptables -D FORWARD -d 172.17.0.14 -p tcp -j NFQUEUE --queue-num 0 2>/dev/null
sudo iptables -D FORWARD -s 172.17.0.14 -p tcp -j NFQUEUE --queue-num 0 2>/dev/null

# 2. 清理 INPUT/OUTPUT 链 (针对本机流量)

sudo iptables -D OUTPUT -d 172.17.0.14 -p tcp -j NFQUEUE --queue-num 0 2>/dev/null
sudo iptables -D INPUT -s 172.17.0.14 -p tcp -j NFQUEUE --queue-num 0 2>/dev/null

# 3. 如果你之前还加过通用的 5000 端口规则，也删掉

sudo iptables -D OUTPUT -p tcp --dport 5000 -j NFQUEUE --queue-num 0 2>/dev/null
sudo iptables -D INPUT -p tcp --sport 5000 -j NFQUEUE --queue-num 0 2>/dev/null

sudo iptables -L INPUT -n --line-numbers | grep NFQUEUE
sudo iptables -D INPUT 1
sudo iptables -L OUTPUT -n --line-numbers | grep NFQUEUE
sudo iptables -D OUTPUT 1
