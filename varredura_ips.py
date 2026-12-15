#!/usr/bin/env python3
"""
Varredura de IPs: ping sweep + varredura de portas TCP (opcional).

Use APENAS em redes suas ou com autorização explícita.

Exemplos:
    python varredura_ips.py 192.168.0.0/24
    python varredura_ips.py 192.168.0.0/24 -p 22,80,443,3389
    python varredura_ips.py 192.168.0.0/24 -p 1-1024 --csv resultado.csv
    python varredura_ips.py 192.168.0.10 -p 1-1024 --sem-ping
"""
import argparse
import csv
import ipaddress
import platform
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed


def host_ativo(ip: str, timeout: float = 1.0) -> bool:
    """Envia 1 ping e retorna True se o host respondeu."""
    sistema = platform.system().lower()
    if sistema == "windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    elif sistema == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), ip]
    else:  # Linux / WSL
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]

    try:
        r = subprocess.run(
            cmd, capture_output=True, text=True, errors="ignore", timeout=timeout + 2
        )
    except subprocess.TimeoutExpired:
        return False

    # No Windows, "host inacessível" pode retornar código 0; checar o TTL evita falso positivo.
    return r.returncode == 0 and "TTL=" in r.stdout.upper()


def porta_aberta(ip: str, porta: int, timeout: float = 0.5) -> bool:
    """Tenta conexão TCP completa (connect scan)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((ip, porta)) == 0


def nome_host(ip: str) -> str:
    """Resolução reversa de DNS (pode retornar vazio)."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def varrer_host(ip: str, portas: list[int], timeout: float, usar_ping: bool):
    if usar_ping and not host_ativo(ip, timeout):
        return None

    abertas = [p for p in portas if porta_aberta(ip, p, timeout / 2)]

    # Sem ping, só consideramos o host "encontrado" se alguma porta abriu.
    if not usar_ping and not abertas:
        return None

    return {"ip": ip, "host": nome_host(ip), "portas_abertas": abertas}


def parse_portas(texto: str) -> list[int]:
    """Aceita '22,80,443' e/ou intervalos '1-1024'."""
    portas = set()
    for parte in texto.split(","):
        parte = parte.strip()
        if "-" in parte:
            ini, fim = parte.split("-")
            portas.update(range(int(ini), int(fim) + 1))
        elif parte:
            portas.add(int(parte))
    return sorted(p for p in portas if 0 < p < 65536)


def main():
    ap = argparse.ArgumentParser(description="Varredura de IPs em Python")
    ap.add_argument("rede", help="IP ou rede em CIDR, ex.: 192.168.0.0/24")
    ap.add_argument("-p", "--portas", default="", help="portas: 22,80,443 ou 1-1024")
    ap.add_argument("-t", "--timeout", type=float, default=1.0, help="timeout em segundos")
    ap.add_argument("-w", "--workers", type=int, default=100, help="threads simultâneas")
    ap.add_argument("--sem-ping", action="store_true", help="pula o ping (host que bloqueia ICMP)")
    ap.add_argument("--csv", metavar="ARQUIVO", help="salva o resultado em CSV")
    args = ap.parse_args()

    portas = parse_portas(args.portas) if args.portas else []
    if args.sem_ping and not portas:
        ap.error("--sem-ping exige --portas")

    rede = ipaddress.ip_network(args.rede, strict=False)
    ips = [str(ip) for ip in (rede.hosts() if rede.num_addresses > 1 else [rede.network_address])]

    print(f"Varrendo {len(ips)} IP(s) em {rede}"
          + (f" | portas: {len(portas)}" if portas else ""))

    resultados = []
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futuros = [
            ex.submit(varrer_host, ip, portas, args.timeout, not args.sem_ping)
            for ip in ips
        ]
        for f in as_completed(futuros):
            r = f.result()
            if r:
                resultados.append(r)
                extra = f" | portas: {r['portas_abertas']}" if portas else ""
                print(f"[+] {r['ip']:<15} {r['host']}{extra}")

    resultados.sort(key=lambda r: ipaddress.ip_address(r["ip"]))
    print(f"\n{len(resultados)} host(s) encontrado(s).")

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["ip", "host", "portas_abertas"])
            for r in resultados:
                w.writerow([r["ip"], r["host"], " ".join(map(str, r["portas_abertas"]))])
        print(f"Resultado salvo em {args.csv}")


if __name__ == "__main__":
    main()
