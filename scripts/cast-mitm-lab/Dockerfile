FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      dnsmasq dsniff tcpdump openssl iptables iproute2 net-tools nmap curl procps ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir pychromecast zeroconf bleak
WORKDIR /work
