import sys
import json
import socket
from datetime import datetime
import ipaddress
from dataclasses import dataclass
from typing import Optional, Dict, List
from pydantic import BaseModel

podset = "62.181.44.116/29"

@dataclass
class ServInf:
    name: str
    port: int

class WebServOtv(BaseModel):
    serv_head: Optional[str] = None
    content_type: Optional[str] = None
    title: Optional[str] = None
    otv_start: Optional[str] = None

class PortScanRes(BaseModel):
    port: int
    service: str
    is_web: bool = False
    web_info: Optional[WebServOtv] = None

class ScanRes(BaseModel):
    scan_time: datetime
    podset: str
    hosts: Dict[str, List[PortScanRes]]

service_names = {
    22: "SSH",
    80: "HTTP",
    443: "HTTPS",
    21: "FTP",
    25: "SMTP",
    53: "DNS",
    3306: "MySQL",
    3389: "RDP",
}


def get_serv_n(port: int) -> str:
    try:
        name = socket.getservbyport(port, 'tcp')
    except Exception as e:
        print(str(e))

    return {
        'ssh': 'ssh',
        'http': 'http',
        'https': 'https',
        'ftp': 'ftp',
        'smtp': 'smtp',
        'domain': 'dns'
    }.get(name, "unknown")


def is_web(target: str, port: int) -> bool:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect((target, port))
        s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        otv = s.recv(1024).decode('utf-8', errors='ignore')
        s.close()
        return any(header in otv.lower() for header in ['http/', 'server:', 'content-type:'])
    except Exception:
        return False


def web_serv_inf(target: str, port: int) -> Optional[WebServOtv]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect((target, port))
        s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        otv = s.recv(1024).decode('utf-8', errors='ignore')
        s.close()

        serv_head = None
        title = None
        c_type = None

        for line in otv.split('\n'):
            if line.lower().startswith('server:'):
                serv_head = line.split(':', 1)[1].strip()
            elif line.lower().startswith('content-type:'):
                c_type = line.split(':', 1)[1].strip()

        if '<title>' in otv.lower():
            start = otv.lower().find('<title>') + 7
            end = otv.lower().find('</title>')
            if end > start:
                title = otv[start:end].strip()

        return WebServOtv(
            serv_head = serv_head,
            content_type = c_type,
            title = title,
            otv_start = otv[:200]
        )
    except Exception as e:
        print(f"Error get web server info: {e}")
        return None


def print_web_info(port: int, web_info: WebServOtv) -> None:
    print("\n" + "=" * 50)
    print(f"Веб-сервер обнаружен на порту {port}")
    print("-" * 50)
    if web_info.serv_head:
        print(f"Server: {web_info.serv_head}")
    if web_info.content_type:
        print(f"Content-Type: {web_info.content_type}")
    if web_info.title:
        print(f"Title: {web_info.title}")
    print("\nНачало ответа сервера:")
    print(web_info.otv_start)
    print("=" * 50 + "\n")


try:
    network = ipaddress.IPv4Network(podset, strict=False)
    ips = [str(host) for host in network.hosts()]
except Exception as e:
    print(f"Error analys: {e}")
    sys.exit(1)

scan_time = datetime.now()
results = {}

for target in ips:
    print("-" * 50)
    print("Scanning target: " + target)
    print("Time started: " + str(datetime.now()))
    print("-" * 50)

    results[target] = []
    open_ports = 0

    for port in range(80, 444):
        print(f"\rScanning port: {port}", end='', flush=True)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        result = s.connect_ex((target, port))
        print(f" code {result}")

        if result == 0:
            service = get_serv_n(port)
            print(f"\nPort {port} is open({service})")

            port_info = PortScanRes(
                port = port,
                service = service,
                is_web = False
            )

            if is_web(target, port):
                web_info = web_serv_inf(target, port)
                if web_info:
                    port_info.is_web = True
                    port_info.web_info = web_info
                    print_web_info(port, web_info)

            results[target].append(port_info)
            open_ports += 1
        s.close()

    print(f"\nScan completed for {target}. Open ports found: {open_ports}")

scan_res = ScanRes(
    scan_time=scan_time,
    podset=podset,
    hosts=results
)

with open('scanres.json', 'w') as f:
    json.dump(scan_res.dict(), f, indent=2, default=str)

print("\nСканирование произведено в:", datetime.now())
print(f"Результаты сохранены в файл\nПодсеть просканена: {podset}")
