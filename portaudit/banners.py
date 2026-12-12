"""Lectura del banner de cada servicio para saber qué programa y versión corre.

Muchos servicios, al conectarte, te saludan con una línea que dice quién son.
Por ejemplo, un SSH responde algo como "SSH-2.0-OpenSSH_8.9". A eso se le llama
banner, y es la base para saber si el software está anticuado.
"""

from __future__ import annotations

import re
import socket

# Puertos donde hay que pedir algo primero (los servidores web no saludan solos)
HTTP_PORTS = {80, 8000, 8080, 3000, 5000, 9200}

# De qué servicio es cada puerto, para ponerle nombre aunque no suelte banner
PORT_SERVICE = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    8080: "http", 27017: "mongodb",
}


def grab(host: str, port: int, timeout: float = 2.0) -> str:
    """Se conecta al puerto y devuelve el banner en texto, o cadena vacía."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            if port in HTTP_PORTS:
                sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = sock.recv(1024)
        return data.decode("utf-8", errors="replace").strip()
    except (OSError, socket.timeout):
        return ""


def identify(port: int, banner: str) -> tuple[str, str]:
    """A partir del banner saca (servicio, versión). La versión puede ir vacía."""
    service = PORT_SERVICE.get(port, "")

    # SSH: SSH-2.0-OpenSSH_8.9p1
    match = re.search(r"SSH-\d+\.\d+-(\S+)", banner)
    if match:
        return "ssh", match.group(1)

    # HTTP: cabecera Server: nginx/1.18.0
    match = re.search(r"[Ss]erver:\s*(.+)", banner)
    if match:
        return service or "http", match.group(1).strip()

    # FTP y SMTP saludan con un número y luego el nombre del programa
    match = re.match(r"220[- ](.+)", banner)
    if match:
        return service or "ftp", match.group(1).strip()

    return service, ""
