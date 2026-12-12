"""Nota de riesgo de cada puerto abierto.

La idea viene de lo que di en Seguridad y Alta Disponibilidad con el CVSS:
no todos los puertos abiertos son igual de peligrosos. Un telnet abierto es
muchísimo peor que un HTTPS. Aquí cada puerto lleva su nivel y el motivo.
"""

from __future__ import annotations

from dataclasses import dataclass

CRITICA, ALTA, MEDIA, BAJA, INFO = "CRITICA", "ALTA", "MEDIA", "BAJA", "INFO"
_ORDER = {CRITICA: 4, ALTA: 3, MEDIA: 2, BAJA: 1, INFO: 0}

# puerto: (nivel, motivo)
RULES = {
    21: (ALTA, "FTP manda el usuario y la contraseña sin cifrar"),
    23: (CRITICA, "Telnet da una consola remota con todo en texto plano"),
    25: (MEDIA, "SMTP abierto puede usarse para reenviar correo basura"),
    110: (ALTA, "POP3 manda la contraseña del correo sin cifrar"),
    143: (ALTA, "IMAP manda la contraseña del correo sin cifrar"),
    135: (ALTA, "RPC de Windows, no debería verse desde fuera"),
    139: (ALTA, "NetBIOS, no debería verse desde fuera"),
    445: (CRITICA, "SMB expuesto ha sido la vía de ataques como WannaCry"),
    1433: (ALTA, "Base de datos SQL Server expuesta"),
    3306: (ALTA, "Base de datos MySQL expuesta"),
    5432: (ALTA, "Base de datos PostgreSQL expuesta"),
    27017: (ALTA, "Base de datos MongoDB, a veces sin contraseña"),
    6379: (CRITICA, "Redis suele venir sin contraseña por defecto"),
    3389: (ALTA, "Escritorio remoto RDP, objetivo habitual de fuerza bruta"),
    5900: (ALTA, "VNC, control remoto que a veces va sin contraseña"),
    2375: (CRITICA, "API de Docker sin cifrar, da control total de la máquina"),
    80: (MEDIA, "HTTP sin cifrar, lo que viaje va en texto plano"),
    8080: (MEDIA, "HTTP alternativo sin cifrar"),
    22: (BAJA, "SSH, correcto si está actualizado y no deja entrar a root"),
    443: (INFO, "HTTPS, lo normal en un servidor web"),
    53: (BAJA, "DNS, normal en un servidor de nombres"),
}


@dataclass(frozen=True)
class Finding:
    port: int
    service: str
    version: str
    level: str
    reason: str

    @property
    def rank(self) -> int:
        return _ORDER.get(self.level, 0)


def assess(port: int, service: str, version: str) -> Finding:
    level, reason = RULES.get(port, (INFO, "Puerto abierto, revisa si tiene que estarlo"))
    # Si deja ver la versión del software, aviso de que conviene comprobar si es vieja
    if version:
        reason = f"{reason}. Versión detectada: {version}"
    return Finding(port, service, version, level, reason)


def worst_level(findings: list[Finding]) -> str:
    if not findings:
        return INFO
    return max(findings, key=lambda f: f.rank).level
