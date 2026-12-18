#!/usr/bin/env bash
# Один переносимый файл. Все изменения сервера выполняются только после preflight.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
if [[ ! -x /usr/bin/python3 ]]; then
    echo 'Установите Python 3 командой apt-get update && apt-get install -y python3' >&2
    exit 1
fi
exec /usr/bin/python3 -I - "$@" <<'PYTHON_INSTALLER'
import argparse
import base64
import contextlib
import fcntl
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess as sp
import sys
import tempfile
import time
import urllib.parse as url
import urllib.request as http
import uuid

VERSION = "v3.12.0"
SHA256 = {
    "amd64": "1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2",
    "arm64": "0c86dbb958849a92f0c80203267b74055cb1783066fba5570784ab30b82d10c3",
}
APP = Path("/usr/local/x-ui")
DB = Path("/etc/x-ui/x-ui.db")
INFO = Path("/root/3xui-info.txt")
GUARD = Path("/usr/local/sbin/reality-guard")
CONF = Path("/etc/reality-guard")
SYSTEM = Path("/etc/systemd/system")
NGINX = Path("/etc/nginx/conf.d/reality-site.conf")
STREAM = Path("/etc/nginx/modules-enabled/99-reality-stream.conf")
XRAY_INTERNAL = 10443
HOOK = Path("/etc/letsencrypt/renewal-hooks/deploy/reality-nginx")
WWW = Path("/var/www/reality-site")
UNIT = "reality-guard.service"
TIMER = "reality-guard-update.timer"
REFRESH = "reality-guard-update.service"
PANEL = 2053
SUB = 2096
FLOW = "xtls-rprx-vision"
LOCAL = "127.0.0.1"
TOKEN_NAME = "reality-setup"
GUARD_SOURCE = r'''#!/usr/bin/python3 -I
"""Управляет только таблицей inet reality_guard. Без загрузки из сети при старте."""
import fcntl
import ipaddress as ip
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import urllib.request

BASE = Path("/etc/reality-guard")
CACHE = BASE / "sources.json"
SOURCES = {
    "antiscanner": "https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/antiscanner.list",
    "skipa": "https://raw.githubusercontent.com/tread-lightly/CyberOK_Skipa_ips/refs/heads/main/lists/skipa_cidr.txt",
    "AS61280": "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS61280",
}
STATIC = ["85.142.100.0/24", "46.161.48.0/22", "95.215.0.0/24", "45.91.64.0/24"]


def parse(lines, remote=False):
    result = set()
    for line in lines:
        item = line.partition("#")[0].strip()
        if not item:
            continue
        if "%" in item:
            raise ValueError("Недопустимый IPv6 scope")
        net = ip.ip_network(item, strict=True)
        if remote and (not net.is_global or net.is_multicast or
                       net.prefixlen < (16 if net.version == 4 else 32)):
            raise ValueError(f"Недопустимая сеть из внешнего источника: {net}")
        result.add(net)
    return result


def fetch(name, url, previous):
    req = urllib.request.Request(url, headers={"User-Agent": "reality-guard/1"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read(2_000_001)
        if len(data) > 2_000_000 or not resp.url.startswith("https://"):
            raise ValueError("Недопустимый размер ответа или протокол")
    if name == "AS61280":
        rows = [r["prefix"] for r in json.loads(data)["data"]["prefixes"]]
    else:
        rows = data.decode("utf-8-sig").splitlines()
    nets = parse(rows, remote=True)
    floor = 1 if name == "AS61280" else 50
    if not floor <= len(nets) <= 30000 or len(nets) * 2 < len(previous):
        raise ValueError(f"Подозрительное число сетей: {len(nets)}")
    if sum(n.num_addresses for n in nets if n.version == 4) > 2**20:
        raise ValueError("Превышен лимит адресов IPv4")
    if sum(n.num_addresses for n in nets if n.version == 6) > 2**100:
        raise ValueError("Превышен лимит адресов IPv6")
    return sorted(map(str, nets))


def render(cfg, denied, allowed):
    ports = sorted(set(cfg["ssh"] + ([80, 443] if cfg["local"] else [443])))
    if not all(type(p) is int and 1 <= p <= 65535 for p in ports):
        raise ValueError("Некорректный порт")
    lines = ["add table inet reality_guard", "delete table inet reality_guard",
             "table inet reality_guard {"]
    for label, networks in (("allow", allowed), ("drop", denied)):
        for version in (4, 6):
            subnets = list(ip.collapse_addresses(n for n in networks if n.version == version))
            lines.append(f" set {label}{version} {{ type ipv{version}_addr; flags interval;")
            if subnets:
                lines.append("  elements = { " + ", ".join(map(str, subnets)) + " }")
            lines.append(" }")
    lines.extend([
        " chain scanners {",
        "  ip saddr @allow4 return", "  ip6 saddr @allow6 return",
        '  ip saddr @drop4 limit rate 10/minute log prefix "RKN-DROP: "',
        "  ip saddr @drop4 counter drop",
        '  ip6 saddr @drop6 limit rate 10/minute log prefix "RKN-DROP: "',
        "  ip6 saddr @drop6 counter drop", " }",
        " chain input { type filter hook input priority -10; policy drop;",
        '  iifname "lo" accept', "  ct state established,related accept",
        "  jump scanners", "  meta l4proto { icmp, ipv6-icmp } accept",
        "  udp sport 67 udp dport 68 accept", "  udp sport 547 udp dport 546 accept",
        "  tcp dport { " + ", ".join(map(str, ports)) + " } accept",
        " }", "}", "",
    ])
    return "\n".join(lines)


def refresh(action):
    cfg = json.loads((BASE / "config.json").read_text())
    cache = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    failed = []
    deny = set()
    if cfg["enabled"]:
        if action == "update":
            for name, url in SOURCES.items():
                try:
                    cache[name] = fetch(name, url, cache.get(name, []))
                    print(f"{name}: {len(cache[name])}")
                except Exception as exc:
                    failed.append(name)
                    print(f"{name}: {exc}. Сохранённые сети: {len(cache.get(name, []))}", file=sys.stderr)
        if not any(cache.get(name) for name in ("antiscanner", "skipa")):
            raise RuntimeError("Нет ни одного проверенного основного списка")
        for name in SOURCES:
            deny.update(parse(cache.get(name, []), remote=True))
        deny.update(parse(STATIC))
        deny.update(parse((BASE / "extra.txt").read_text().splitlines()))
    allow = parse((BASE / "allow.txt").read_text().splitlines())
    rules = render(cfg, deny, allow)
    # Один пакет netlink. Ошибка в любом правиле оставляет старую таблицу целиком.
    sp.run(["nft", "-c", "-f", "-"], text=True, input=rules, check=True)
    sp.run(["nft", "-f", "-"], text=True, input=rules, check=True)
    if action == "update":
        with tempfile.NamedTemporaryFile(mode="w", dir=BASE, delete=False) as out:
            json.dump(cache, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(out.name, CACHE)
    print(f"Применено сетей до объединения: {len(deny)}. Исключений: {len(allow)}.")
    return 2 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("update", "restore"):
        sys.exit("reality-guard update | restore")
    os.umask(0o077)
    with (BASE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        sys.exit(refresh(sys.argv[1]))
'''


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def step(message):
    print(f"\n==> {message}", flush=True)


def run(*args, capture=False, **kw):
    p = sp.run(args, check=True, text=True, stdout=sp.PIPE if capture else None, **kw)
    return p.stdout if capture else None


def output(*args):
    return run(*args, capture=True).strip()


def succeeds(*args):
    return sp.run(args, stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode == 0


def write(path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as tmp:
        tmp.write(content)
        os.fchmod(tmp.fileno(), mode)
    os.replace(tmp.name, path)


def ask(prompt):
    try:
        with open("/dev/tty", "r") as terminal:
            print(prompt, end="", flush=True, file=sys.stderr)
            value = terminal.readline()
            check(value, "Нет ответа. См. --help для запуска без диалога.")
            return value.strip()
    except OSError:
        raise RuntimeError("Нужен терминал либо явные параметры и --yes.") from None


def hostname(value):
    name = value.strip().lower().rstrip(".")
    parts = name.split(".")
    check(2 <= len(parts) and len(name) <= 253 and not parts[-1].isdigit() and
          all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in parts),
          "Укажите DNS-имя в ASCII без схемы, порта и пути. Для IDN используйте Punycode.")
    return name


def options():
    p = argparse.ArgumentParser(prog="bash install.sh", description="3x-ui + VLESS · TCP · REALITY · Vision",
                                allow_abbrev=False)
    p.add_argument("-d", "--domain", metavar="DOMAIN", help="свой домен для сайта, панели и подписки с Let's Encrypt")
    p.add_argument("--sni", metavar="HOST", help="внешний SNI и target REALITY. Совместим с -d")
    p.add_argument("--ip", help="публичный IPv4 сервера для ссылки (в том числе при NAT)")
    p.add_argument("--client", default="user1", help="имя клиента, по умолчанию user1")
    p.add_argument("--ssh-port", action="append", type=int, default=[], help="дополнительный локальный порт SSH")
    p.add_argument("--no-rkn", action="store_true", help="отключить списки сканеров и таймер")
    p.add_argument("--no-ru-block", action="store_true", help="не добавлять ограничения РФ в Xray")
    p.add_argument("--check", action="store_true", help="проверить параметры и сеть без установки")
    p.add_argument("-y", "--yes", action="store_true", help="не спрашивать подтверждение")
    a = p.parse_args()
    check(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}", a.client), "Некорректное имя клиента.")
    if a.domain is None and a.sni is None:
        check(not a.yes, "Укажите -d DOMAIN или --sni HOST.")
        choice = ask("1 — свой домен для сайта и REALITY (selfsteal)\n"
                     "2 — внешний SNI, панель через SSH, без подписки\n"
                     "3 — свой домен для сайта, панели и подписки + внешний SNI для REALITY\n"
                     "Выберите режим [1/2/3]: ")
        check(choice in ("1", "2", "3"), "Ожидается 1, 2 или 3.")
        if choice in ("1", "3"):
            a.domain = ask("Ваш домен с A-записью на VPS: ")
        if choice in ("2", "3"):
            a.sni = ask("Домен внешнего TLS-сайта (SNI): ")
    if a.domain is not None:
        a.domain = hostname(a.domain)
    a.selfsteal = a.sni is None
    a.hybrid = bool(a.domain and not a.selfsteal)
    a.sni = a.domain if a.selfsteal else hostname(a.sni)
    check(not a.hybrid or a.domain != a.sni, "Внешний SNI должен отличаться от вашего домена.")
    a.inbound_port = XRAY_INTERNAL if a.hybrid else 443
    a.target = "127.0.0.1:8443" if a.selfsteal else a.sni + ":443"
    if a.ip is not None:
        a.ip = str(ip.IPv4Address(a.ip))
        check(ip.ip_address(a.ip).is_global and not ip.ip_address(a.ip).is_multicast,
              "--ip должен быть публичным IPv4.")
    return a


def tls_check(host, address=None):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2"])
    with socket.create_connection((address or host, 443), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as remote:
            check(remote.selected_alpn_protocol() == "h2", f"{host} не согласовал HTTP/2.")
            print(f"{host}: сертификат проверен, {remote.version()}, h2")


def public_ips(host):
    ips = {ip.ip_address(r[4][0]) for r in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    check(ips and all(x.is_global and not x.is_multicast for x in ips),
          f"DNS {host} должен возвращать только публичные адреса.")
    return ips


def preflight(a):
    check(os.geteuid() == 0 and Path("/run/systemd/system").is_dir(), "Нужны root и systemd.")
    osinfo = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
    distro = osinfo["ID"].strip('"')
    release = osinfo["VERSION_ID"].strip('"')
    check((distro == "ubuntu" and release in ("22.04", "24.04", "26.04")) or
          (distro == "debian" and release in ("12", "13")), "Нужна Ubuntu 22.04/24.04/26.04 или Debian 12/13.")
    a.arch = output("dpkg", "--print-architecture")
    check(a.arch in SHA256, "Поддерживаются только amd64 и arm64.")
    paths = [APP, DB.parent, INFO, GUARD, CONF, SYSTEM / UNIT, SYSTEM / TIMER, SYSTEM / REFRESH,
             SYSTEM / "x-ui.service", Path("/usr/bin/x-ui"), Path("/etc/default/x-ui"),
             Path("/var/log/x-ui"), Path("/etc/systemd/system/x-ui.service.d")]
    if a.domain:
        paths.extend([WWW, NGINX, HOOK])
    if a.hybrid:
        paths.append(STREAM)
    a.paths = paths
    for path in paths:
        check(not os.path.lexists(path), f"Найден {path}. Установка только на чистый сервер.")
    check(not shutil.which("x-ui") and not succeeds("systemctl", "cat", "x-ui.service"),
          "На сервере уже есть x-ui.")
    check(not succeeds("systemctl", "is-active", "--quiet", "firewalld"), "Обнаружен активный firewalld.")
    if Path("/etc/ufw/ufw.conf").exists():
        check(not re.search(r"(?im)^\s*ENABLED\s*=\s*yes", Path("/etc/ufw/ufw.conf").read_text()),
              "UFW активен. Нужен чистый VPS без параллельного управления фаерволом.")
    if shutil.which("nft"):
        check(not succeeds("nft", "list", "table", "inet", "reality_guard"), "Таблица reality_guard уже есть.")
    check(shutil.which("ip") and shutil.which("ss"), "Сначала установите iproute2.")
    check(shutil.disk_usage("/usr/local").free > 650 * 1024**2, "Недостаточно места в /usr/local.")
    used, ssh = set(), set(a.ssh_port)
    for row in output("ss", "-Hlnpt").splitlines():
        port = int(row.split()[3].rsplit(":", 1)[1])
        used.add(port)
        if '"sshd"' in row or '"sshd-session"' in row:
            ssh.add(port)
    conn = os.environ.get("SSH_CONNECTION", "").split()
    a.peer = None
    if len(conn) == 4:
        ssh.add(int(conn[3]))
        a.peer = str(ip.ip_address(conn[0]))
    if shutil.which("sshd"):
        cfg = sp.run(["sshd", "-T"], text=True, capture_output=True)
        for port in re.findall(r"^port (\d+)$", cfg.stdout, re.M):
            if int(port) in used:
                ssh.add(int(port))
    check(ssh & used and all(0 < n <= 65535 for n in ssh), "Порт SSH не найден. Укажите --ssh-port.")
    a.ssh = sorted(ssh)
    busy = (ssh | used) & ({443, a.inbound_port, PANEL, SUB, 62789, 11111} | ({80, 8443} if a.domain else set()))
    check(not busy, f"Нужны свободные TCP-порты: {sorted(busy)}")
    addrs = {ip.ip_address(x["local"]) for iface in json.loads(output("ip", "-j", "addr"))
             for x in iface["addr_info"] if x.get("scope") == "global"}
    if a.ip:
        addrs.add(ip.ip_address(a.ip))
    if a.domain:
        dns = public_ips(a.domain)
        check(any(x.version == 4 for x in dns) and dns <= addrs,
              "Проверьте A/AAAA. Все адреса должны вести на этот VPS. Для NAT задайте --ip.")
        a.address = a.domain
    else:
        if not a.ip:
            public = [str(x) for x in addrs if x.version == 4 and x.is_global]
            if len(public) == 1:
                a.ip = public[0]
            elif not a.yes:
                a.ip = str(ip.IPv4Address(ask("Публичный IPv4 сервера: ")))
            check(a.ip and ip.ip_address(a.ip).is_global and not ip.ip_address(a.ip).is_multicast,
                  "Укажите публичный IPv4 сервера через --ip.")
        addrs.add(ip.ip_address(a.ip))
        a.address = a.ip
    if not a.selfsteal:
        check(not (public_ips(a.sni) & addrs), "Внешний SNI указывает на этот VPS.")
        tls_check(a.sni)
    print(f"{distro} {release} {a.arch}, 3x-ui {VERSION}, {a.address}:443, SNI {a.sni}")
    if a.hybrid:
        print(f"HTTPS на {a.domain} → nginx, REALITY с SNI {a.sni} → Xray на {LOCAL}:{a.inbound_port}")
    print("Открытые TCP-порты:", sorted(ssh | ({80, 443} if a.domain else {443})))
    print("DROP сканеров:", "выкл." if a.no_rkn else "вкл.", "| Ограничения РФ в Xray:",
          "выкл." if a.no_ru_block else "вкл.")


def dependencies(a, tmp):
    step("Установка зависимостей без полного обновления ОС")
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    packages = ["ca-certificates", "curl", "qrencode", "nftables", "python3-bcrypt", "tar", "gzip"]
    if a.domain:
        packages.extend(["nginx", "certbot"])
    if a.hybrid:
        packages.append("libnginx-mod-stream")
    run("apt-get", "-o", "Acquire::Retries=2", "update", "-qq")
    run("apt-get", "install", "-y", "--no-install-recommends", "-qq", *packages)
    archive = tmp / "x-ui.tar.gz"
    step(f"Загрузка 3x-ui {VERSION} и проверка SHA-256")
    link = f"https://github.com/MHSanaei/3x-ui/releases/download/{VERSION}/x-ui-linux-{a.arch}.tar.gz"
    run("curl", "-q", "--proto", "=https", "--proto-redir", "=https", "-fsSL", "--retry", "3",
        "--connect-timeout", "15", "--max-time", "300", "-o", archive, link)
    sha = hashlib.sha256()
    with archive.open("rb") as f:
        for chunk in iter(lambda: f.read(1024**2), b""):
            sha.update(chunk)
    check(sha.hexdigest() == SHA256[a.arch], "SHA-256 архива 3x-ui не совпадает. Распаковка отменена.")
    run("tar", "--no-same-owner", "-xzf", archive, "-C", tmp)
    return tmp / "x-ui"


def firewall(a):
    step("Настройка nftables для IPv4 и IPv6")
    CONF.mkdir(mode=0o700)
    write(CONF / "config.json", json.dumps({"enabled": not a.no_rkn, "local": bool(a.domain), "ssh": a.ssh}))
    write(CONF / "allow.txt", "# Только исключения из DROP. Открытые порты не меняются.\n" +
          (a.peer + " # IP текущего SSH-подключения\n" if a.peer else ""))
    write(CONF / "extra.txt", "# Дополнительные IP или CIDR, по одному в строке\n")
    write(GUARD, GUARD_SOURCE, 0o750)
    write(SYSTEM / UNIT, f"""[Unit]
Description=Restore REALITY ingress rules from local sources
DefaultDependencies=no
After=local-fs.target nftables.service
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={GUARD} restore
ExecReload={GUARD} restore

[Install]
WantedBy=multi-user.target
""", 0o644)
    if not a.no_rkn:
        write(SYSTEM / REFRESH, f"""[Unit]
Description=Refresh scanner prefixes for REALITY
Wants=network-online.target
After=network-online.target {UNIT}

[Service]
Type=oneshot
ExecStart={GUARD} update
TimeoutStartSec=5min
""", 0o644)
        write(SYSTEM / TIMER, f"""[Unit]
Description=Daily REALITY scanner list refresh

[Timer]
OnCalendar=*-*-* 05:00:00
RandomizedDelaySec=1h
Persistent=true
AccuracySec=1s
Unit={REFRESH}

[Install]
WantedBy=timers.target
""", 0o644)
    run("systemctl", "daemon-reload")
    result = sp.run([GUARD, "update"])
    check(result.returncode in (0, 2), "Ошибка применения списков или nftables.")
    if result.returncode:
        print("ВНИМАНИЕ: часть источников недоступна. Таймер повторит загрузку.")
    run("systemctl", "enable", "--now", UNIT)
    if not a.no_rkn:
        run("systemctl", "enable", "--now", TIMER)
    return result.returncode == 0


def split_tls(a):
    # Debian/Ubuntu загружают modules-enabled/*.conf вне блока http,
    # после 50-mod-stream.conf можно объявить отдельный блок stream.
    ipv6 = "listen [::]:443;" if Path("/proc/net/if_inet6").exists() else ""
    write(STREAM, f"""stream {{
    map $ssl_preread_server_name $reality_backend {{
        {a.sni} 127.0.0.1:{a.inbound_port};
        default 127.0.0.1:8443;
    }}
    server {{
        listen 443;
        {ipv6}
        ssl_preread on;
        preread_timeout 10s;
        proxy_connect_timeout 5s;
        proxy_timeout 1h;
        proxy_protocol on;
        proxy_pass $reality_backend;
    }}
}}
""")
    check("map $ssl_preread_server_name $reality_backend" in output("nginx", "-qT"),
          "nginx не подключил конфигурацию stream из modules-enabled.")


def website(a):
    step("nginx и сертификат Let's Encrypt")
    domain = a.domain
    WWW.mkdir(mode=0o755)
    write(WWW / "index.html", f"""<!doctype html>
<html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{domain}</title>
<style>body{{margin:12vh 9vw;background:#f6f5ee;color:#192f34;font:18px/1.6 system-ui}}
main{{max-width:48rem;border-top:solid 3px;padding-top:1rem}}
h1{{font:normal clamp(2.4rem,7vw,5rem)/1.1 Georgia,serif;letter-spacing:-.04em}}
p{{max-width:35rem}}small{{letter-spacing:.14em;color:#44635c}}</style>
<main><small>{domain}</small><h1>Страница в разработке</h1>
<p>Здесь появится первая публикация. Загляните позже.</p></main></html>
""", 0o644)
    ipv6 = "listen [::]:80;" if Path("/proc/net/if_inet6").exists() else ""
    base = f"""server {{
    listen 80;
    {ipv6}
    server_name {domain};
    access_log off;
    server_tokens off;
    location ^~ /.well-known/acme-challenge/ {{ root {WWW}; }}
    location / {{ return 301 https://{domain}$request_uri; }}
}}
"""
    write(NGINX, base, 0o600)
    if a.hybrid:
        split_tls(a)
    run("nginx", "-t")
    run("systemctl", "enable", "--now", "nginx")
    run("systemctl", "reload", "nginx")
    run("certbot", "certonly", "--webroot", "-w", WWW, "-d", domain, "--cert-name", domain,
        "--non-interactive", "--agree-tos", "--register-unsafely-without-email", "--keep-until-expiring")
    write(HOOK, "#!/bin/sh\nset -eu\n/usr/sbin/nginx -qt\nsystemctl reload nginx\n", 0o755)
    run("systemctl", "enable", "--now", "certbot.timer")

    def proxy(path, port):
        return f"""
    location ^~ /{path}/ {{
        proxy_pass http://127.0.0.1:{port};
        proxy_http_version 1.1;
        proxy_set_header Host {domain};
        proxy_set_header X-Forwarded-Host {domain};
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Forwarded "";
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $reality_conn;
        proxy_read_timeout 3600s;
        proxy_buffering off;
        client_max_body_size 32m;
        add_header Cache-Control "no-store" always;
        add_header Referrer-Policy "no-referrer" always;
    }}
"""
    write(NGINX, base + f"""
map $http_upgrade $reality_conn {{ default upgrade; '' close; }}
server {{
    listen 127.0.0.1:8443 ssl http2 proxy_protocol;
    server_name {domain};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate /etc/letsencrypt/live/{domain}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;
    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;
    server_tokens off;
    absolute_redirect off;
    access_log off;
    error_log /var/log/nginx/reality-error.log crit;
    if ($host != {domain}) {{ return 404; }}
    root {WWW};
    {proxy(a.web, PANEL)}
    {proxy(a.sub, SUB)}
    location / {{ try_files $uri $uri/ =404; }}
}}
""")
    run("nginx", "-t")
    run("systemctl", "reload", "nginx")


@contextlib.contextmanager
def database():
    with contextlib.closing(sqlite3.connect(f"file:{DB}?mode=rw", uri=True, timeout=15)) as db:
        with db:
            yield db


def put(db, key, value):
    if not db.execute("UPDATE settings SET value=? WHERE key=?", (value, key)).rowcount:
        db.execute("INSERT INTO settings (key,value) VALUES (?,?)", (key, value))


def init_panel(a, unpacked):
    import bcrypt
    step("Локальная панель 3x-ui, SQLite и временный токен")
    shutil.move(unpacked, APP)
    os.chdir(APP)
    APP.chmod(0o750)
    a.xray = APP / "bin" / ("xray-linux-" + a.arch)
    for path in (APP / "x-ui", APP / "x-ui.sh", a.xray):
        path.chmod(0o750)
    shutil.copyfile(APP / "x-ui.sh", "/usr/bin/x-ui")
    Path("/usr/bin/x-ui").chmod(0o750)
    Path("/var/log/x-ui").mkdir(mode=0o700)
    DB.parent.mkdir(mode=0o700)
    write(SYSTEM / "x-ui.service", (APP / "x-ui.service.debian").read_text(), 0o644)
    write(SYSTEM / "x-ui.service.d/20-reality.conf", f"""[Unit]
Requires={UNIT}
After={UNIT}
[Service]
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
""", 0o644)
    run("systemctl", "daemon-reload")
    init = output(APP / "x-ui", "setting", "-getApiToken", "-tokenName", TOKEN_NAME)
    token = re.search(r"apiToken:\s*(\S+)", init)
    check(token, "Не удалось создать временный токен.")
    a.api_token = token[1]
    with database() as db:
        check(db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0, "База панели не пустая.")
        password_hash = bcrypt.hashpw(a.password.encode(), bcrypt.gensalt(rounds=12)).decode()
        db.execute("INSERT INTO users (username,password) VALUES (?,?)", (a.user, password_hash))
        for key, value in {
            "webListen": LOCAL, "webPort": str(PANEL), "webBasePath": f"/{a.web}/",
            "webCertFile": "", "webKeyFile": "", "subListen": LOCAL,
            "subEnable": "true" if a.domain else "false", "subPort": str(SUB),
            "subPath": f"/{a.sub}/", "subURI": f"https://{a.domain}/{a.sub}/" if a.domain else "",
            "subEncrypt": "true", "subCertFile": "", "subKeyFile": "",
        }.items():
            put(db, key, value)
    run("systemctl", "start", "x-ui")


def api(a, path, body=None):
    req = http.Request(f"http://{LOCAL}:{PANEL}/{a.web}/panel/api/{path}",
                       data=None if body is None else json.dumps(body).encode(),
                       headers={"Authorization": "Bearer " + a.api_token, "Content-Type": "application/json"})
    with http.build_opener(http.ProxyHandler({})).open(req, timeout=45) as response:
        result = json.load(response)
    check(result.get("success") is True, "Ошибка 3x-ui API: " + "/".join(path.split("/")[:2]))
    return result.get("obj")


def retry(func, timeout=90):
    end = time.monotonic() + timeout
    while True:
        try:
            return func()
        except (OSError, ValueError, RuntimeError) as err:
            if time.monotonic() >= end:
                raise RuntimeError(f"Время ожидания истекло: {err}") from None
            time.sleep(2)


def routing(template):
    if isinstance(template, str):
        template = json.loads(template)
    tags = {o["tag"]: o["protocol"] for o in template["outbounds"]}
    check(tags.get("blocked") == "blackhole" and tags.get("direct") == "freedom",
          "Неожиданный стандартный шаблон Xray.")
    r = template["routing"]
    r["domainStrategy"] = "IPIfNonMatch"
    r["rules"].extend([
        {"type": "field", "domain": ["domain:" + d for d in (
            "googlevideo.com", "youtube.com", "ytimg.com", "ggpht.com", "youtubei.googleapis.com")],
         "outboundTag": "direct"},
        {"type": "field", "ip": ["ext:geoip_RU.dat:ru"], "outboundTag": "blocked"},
        {"type": "field", "domain": ["ext:geosite_RU.dat:ru-available-only-inside", r"regexp:.*\.ru$"],
         "outboundTag": "blocked"},
    ])
    return json.dumps(template)


def create_client(a):
    step("Создание VLESS + REALITY + xtls-rprx-vision")
    retry(lambda: api(a, "inbounds/list"))
    cfg = None if a.no_ru_block else routing(api(a, "xray/getDefaultJsonConfig"))
    keypair = output(a.xray, "x25519")
    keys = re.findall(r"(?m)^(?:PrivateKey|Password \(PublicKey\)|PublicKey):\s*([\w-]{43})\s*$", keypair)
    check(len(keys) == 2, "Xray не вернул пару ключей X25519.")
    private, a.pub = keys
    a.sid = secrets.token_hex(8)
    inbound = {
        "remark": "VLESS-REALITY-Vision", "enable": True, "protocol": "vless",
        "listen": LOCAL if a.hybrid else "", "port": a.inbound_port,
        "shareAddrStrategy": "custom", "shareAddr": a.address,
        "settings": {"decryption": "none", "encryption": "none", "clients": []},
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True},
        "streamSettings": {
            "network": "tcp", "security": "reality",
            "tcpSettings": {"acceptProxyProtocol": a.hybrid, "header": {"type": "none"}},
            "realitySettings": {
                "target": a.target, "xver": 1 if a.selfsteal else 0, "show": False, "serverNames": [a.sni],
                "privateKey": private, "shortIds": [a.sid],
                "settings": {"publicKey": a.pub, "fingerprint": "firefox", "serverName": a.sni, "spiderX": "/"},
            },
        },
    }
    inbound_id = api(a, "inbounds/add", inbound)["id"]
    if a.hybrid:
        # 3x-ui публикует внешний адрес для всех клиентов этого inbound.
        api(a, "hosts/add", {"inboundIds": [inbound_id], "remark": "REALITY",
                             "hosts": [a.domain], "port": 443, "security": "same",
                             "sni": a.sni, "snis": [a.sni], "fingerprint": "firefox",
                             "randomCount": 1})
    api(a, "clients/add", {"client": {"email": a.client, "flow": FLOW, "enable": True},
                            "inboundIds": [inbound_id]})
    client = api(a, "clients/get/" + a.client)
    client = client.get("client", client)
    a.uid = str(uuid.UUID(client["uuid"]))
    check(re.fullmatch(r"[a-zA-Z0-9_-]+", client["subId"]), "Некорректный ID подписки.")
    a.sub_url = f"https://{a.domain}/{a.sub}/" + client["subId"] if a.domain else ""
    run("systemctl", "stop", "x-ui")
    with database() as db:
        if cfg:
            put(db, "xrayTemplateConfig", cfg)
        check(db.execute("DELETE FROM api_tokens WHERE name=?", (TOKEN_NAME,)).rowcount == 1,
              "Не удалось отозвать токен установки.")
    del a.api_token
    run("systemctl", "enable", "--now", "x-ui")


def credentials(a):
    fields = {"type": "tcp", "encryption": "none", "security": "reality", "flow": FLOW,
              "sni": a.sni, "fp": "firefox", "pbk": a.pub, "sid": a.sid, "spx": "/"}
    a.link = f"vless://{a.uid}@{a.address}:443?{url.urlencode(fields)}#{a.client}"
    a.panel_url = f"https://{a.domain}/{a.web}/" if a.domain else f"http://127.0.0.1:{PANEL}/{a.web}/"
    lines = ["3x-ui · VLESS · REALITY · Vision", f"Сервер: {a.address}:443", f"SNI REALITY: {a.sni}"]
    if not a.domain:
        lines += ["На своём компьютере откройте туннель и оставьте окно открытым:",
                  f"ssh -N -L 127.0.0.1:{PANEL}:127.0.0.1:{PANEL} -p {a.ssh[0]} root@{a.address}",
                  "При необходимости замените root и порт на свои данные SSH."]
    lines += [f"Панель: {a.panel_url}", f"Логин: {a.user}", f"Пароль: {a.password}"]
    if a.sub_url:
        lines.append("Подписка: " + a.sub_url)
    lines += [f"Клиент: {a.client}", a.link, ""]
    write(INFO, "\n".join(lines))


def web_request(a, endpoint):
    # URL с секретным путём передаём по stdin, не в аргументах процесса.
    cmd = ["curl", "-q", "-fsS", "--noproxy", "*", "--max-time", "12",
           "-A", "curl/8.0", "--config", "-"]
    if a.domain:
        cmd.extend(["--resolve", f"{a.domain}:443:{LOCAL}"])
    proc = sp.run(cmd, input=f'url = "{endpoint}"\n', capture_output=True, text=True)
    check(proc.returncode == 0 and proc.stdout, f"HTTP-проверка не прошла, curl {proc.returncode}.")
    return proc.stdout


def runtime(a):
    cfg = json.loads((APP / "bin/config.json").read_text())
    ib = next((i for i in cfg["inbounds"] if str(i.get("port")) == str(a.inbound_port)), None)
    check(ib and ib["protocol"] == "vless", f"В Xray пока нет входящего VLESS на {a.inbound_port}.")
    stream = ib["streamSettings"]
    if a.hybrid:
        check(ib.get("listen") == LOCAL and stream.get("tcpSettings", {}).get("acceptProxyProtocol"),
              "Xray должен принимать PROXY protocol только на локальном порту.")
    reality = stream.get("realitySettings", {})
    check(reality.get("target", reality.get("dest")) == a.target and a.sni in reality.get("serverNames", []),
          "Не совпадают цель или SNI REALITY.")
    check(stream["security"] == "reality" and any(
        c.get("id") == a.uid and c.get("flow") == FLOW for c in ib["settings"]["clients"]),
        "Xray не применил REALITY или Vision.")
    if not a.no_ru_block:
        rules = json.dumps([r for r in cfg["routing"]["rules"] if r.get("outboundTag") == "blocked"])
        check("ext:geoip_RU.dat:ru" in rules and "ru-available-only-inside" in rules,
              "Xray не применил правила РФ.")
    with socket.create_connection((LOCAL, 443), timeout=5):
        pass


def tunnel_test(a, tmp):
    with socket.socket() as sock:
        sock.bind((LOCAL, 0))
        port = sock.getsockname()[1]
    incoming = {"listen": LOCAL, "port": port, "protocol": "socks"}
    outgoing = {
        "protocol": "vless",
        "settings": {"vnext": [{"address": LOCAL, "port": 443, "users": [
            {"id": a.uid, "encryption": "none", "flow": FLOW}]}]},
        "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
            "serverName": a.sni, "fingerprint": "firefox", "password": a.pub, "shortId": a.sid, "spiderX": "/"}},
    }
    test = tmp / "client.json"
    write(test, json.dumps({"log": {"loglevel": "none"}, "inbounds": [incoming], "outbounds": [outgoing]}))
    proc = sp.Popen([a.xray, "run", "-c", test], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    try:
        retry(lambda: socket.create_connection((LOCAL, port), timeout=1).close(), timeout=20)
        check(proc.poll() is None, "Тестовый клиент Xray не запустился.")
        for destination in ("https://example.com/", "https://www.cloudflare.com/cdn-cgi/trace"):
            if succeeds("curl", "-q", "-fsS", "--max-time", "20", "--noproxy", "",
                        "--proxy", f"socks5h://{LOCAL}:{port}", "-o", "/dev/null", destination):
                return
        raise RuntimeError("Через тестовый клиент Xray не прошёл ни один запрос HTTPS.")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


def verify(a, tmp):
    step("Проверка фактического конфига Xray, панели и тестового клиента")
    retry(lambda: runtime(a))
    retry(lambda: web_request(a, a.panel_url), timeout=30)
    if a.domain:
        tls_check(a.domain, LOCAL)
        web_request(a, "https://" + a.domain + "/")
        encoded = web_request(a, a.sub_url).strip()
        links = base64.b64decode(encoded + "===").decode().splitlines()
        check(len(links) == 1, "В подписке первого клиента ожидалась одна ссылка.")
        parsed = url.urlsplit(links[0])
        q = dict(url.parse_qsl(parsed.query))
        check(parsed.scheme == "vless" and parsed.hostname == a.address and parsed.port == 443
              and parsed.username == a.uid and q.get("security") == "reality"
              and q.get("flow") == FLOW and q.get("pbk") == a.pub
              and q.get("sid") == a.sid and q.get("sni") == a.sni,
              "В подписке нет ожидаемого ключа REALITY Vision.")
        run("systemctl", "is-active", "--quiet", "certbot.timer")
    run("systemctl", "is-active", "--quiet", UNIT)
    run("nft", "list", "chain", "inet", "reality_guard", "input", capture=True)
    if not a.no_rkn:
        run("systemctl", "is-active", "--quiet", TIMER)
    tunnel_test(a, tmp)
    print("Тестовый клиент REALITY Vision передал HTTPS-запрос через Xray.")


def show(a):
    print(f"\nДанные сохранены в {INFO} (права 600).")
    if sys.stdout.isatty():
        print(INFO.read_text())
        print("QR подписки" if a.domain else "QR прямого ключа")
        run("qrencode", "-t", "ANSIUTF8", input=a.sub_url or a.link)


def rollback(a):
    # Только наши новые файлы. Уже существующие пути исключены в preflight.
    step("Ошибка до выдачи ключей. Отключаю новые службы и сохраняю их файлы для диагностики")
    if (SYSTEM / "x-ui.service").exists():
        succeeds("systemctl", "disable", "--now", "x-ui.service")
    if (SYSTEM / TIMER).exists():
        succeeds("systemctl", "disable", "--now", TIMER)
        succeeds("systemctl", "stop", REFRESH)
    if a.domain and NGINX.exists():
        succeeds("systemctl", "stop", "nginx")
    if (SYSTEM / UNIT).exists():
        succeeds("systemctl", "disable", "--now", UNIT)
        succeeds("nft", "delete", "table", "inet", "reality_guard")
    backup = Path(tempfile.mkdtemp(dir="/root", prefix="reality-failed-"))
    for path in a.paths:
        if path.exists():
            dest = backup / path.relative_to("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(path, dest)
    succeeds("systemctl", "daemon-reload")
    print(f"Архив файлов: {backup}. Пакеты apt и данные Certbot сохранены.")


def main():
    a = options()
    step("Предварительная проверка")
    preflight(a)
    if a.check:
        print("Проверка пройдена. Установка не запускалась.")
        return 0
    print("Будет включён входящий фильтр nftables. Проверьте порт SSH.")
    if a.domain:
        print("При установке Certbot примет условия Let's Encrypt и запросит сертификат без email.")
    if not a.yes and ask("Продолжить установку? [y/N] ").lower() not in ("y", "yes", "д", "да"):
        print("Отменено.")
        return 0
    with open("/run/lock/reality-setup.lock", "w") as lock, tempfile.TemporaryDirectory() as work:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        tmp = Path(work)
        check(not any(os.path.lexists(p) for p in a.paths), "Файлы установки уже появились.")
        unpacked = dependencies(a, tmp)
        a.user = "u" + secrets.token_hex(6)
        a.password = secrets.token_urlsafe(24)
        a.web, a.sub = secrets.token_hex(16), secrets.token_hex(16)
        try:
            a.lists_ok = firewall(a)
            if a.domain:
                website(a)
            init_panel(a, unpacked)
            create_client(a)
            credentials(a)
        except BaseException:
            os.chdir("/")
            rollback(a)
            raise
        os.chdir("/")
        try:
            verify(a, tmp)
        except Exception:
            print(f"Установка завершена, но проверка не прошла. Доступы в {INFO}.", file=sys.stderr)
            print("Диагностика: systemctl status x-ui; journalctl -u x-ui -n 50", file=sys.stderr)
            raise
        show(a)
        if not a.lists_ok:
            print("Не все списки получены. Проверьте: systemctl start " + REFRESH, file=sys.stderr)
            return 2
        return 0


def interrupted(*_):
    raise KeyboardInterrupt


if __name__ == "__main__":
    for key in list(os.environ):
        if key.startswith(("XUI_", "XRAY_")):
            del os.environ[key]
    os.environ["HOME"] = "/root"
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("Установка прервана.")
    except sp.CalledProcessError as exc:
        sys.exit(f"Сбой команды {exc.cmd[0]}, код {exc.returncode}.")
    except Exception as exc:
        sys.exit(f"Ошибка: {exc}")
PYTHON_INSTALLER
