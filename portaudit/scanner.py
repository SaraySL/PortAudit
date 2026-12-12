"""Escaneo de puertos TCP con varios hilos.

Usa el método "connect": intenta abrir una conexión normal a cada puerto.
Si la conexión se abre, el puerto está abierto. Es lo mismo que haría
cualquier programa al conectarse, así que no tiene nada de raro ni de oculto.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

# Puertos más habituales, para no escanear los 65535 cuando no hace falta
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
    993, 995, 1433, 1521, 2049, 2375, 3000, 3306, 3389, 5000, 5432, 5900,
    5985, 6379, 8000, 8080, 8443, 9200, 11211, 27017,
]


@dataclass(frozen=True)
class OpenPort:
    port: int
    service: str = ""
    version: str = ""
    banner: str = ""


def parse_ports(text: str) -> list[int]:
    """Convierte "22,80,1-100" en una lista de números de puerto."""
    ports: set[int] = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            low, high = part.split("-", 1)
            low, high = int(low), int(high)
            if low > high or low < 1 or high > 65535:
                raise ValueError(f"Rango de puertos no válido: {part}")
            ports.update(range(low, high + 1))
        else:
            port = int(part)
            if not 1 <= port <= 65535:
                raise ValueError(f"Puerto fuera de rango: {port}")
            ports.add(port)
    return sorted(ports)


def is_open(host: str, port: int, timeout: float = 1.0) -> bool:
    """Devuelve True si el puerto acepta la conexión."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        # connect_ex devuelve 0 si la conexión se abre, sin lanzar excepción
        return sock.connect_ex((host, port)) == 0


def scan(host: str, ports: list[int], timeout: float = 1.0, workers: int = 100) -> list[int]:
    """Escanea una lista de puertos a la vez y devuelve los que están abiertos."""
    found: list[int] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda p: (p, is_open(host, p, timeout)), ports)
        for port, open_ in results:
            if open_:
                found.append(port)
    return sorted(found)
