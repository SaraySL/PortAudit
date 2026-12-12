"""Guarda cada escaneo y compara con el anterior.

Esta es la parte que diferencia a PortAudit de un escáner normal: lleva un
historial de cada equipo, así que puede decirte qué ha cambiado desde la última
vez. Por ejemplo, si ayer un puerto estaba cerrado y hoy está abierto, te avisa.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

DEFAULT_DIR = Path("portaudit-data")


def _safe_name(host: str) -> str:
    return "".join(c if c.isalnum() or c in ".-" else "_" for c in host)


def save_scan(host: str, ports: list[int], data_dir: Path = DEFAULT_DIR) -> Path:
    """Añade el escaneo de hoy al historial del equipo."""
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / f"{_safe_name(host)}.json"
    history = load_history(host, data_dir)
    history.append({"time": datetime.now().isoformat(timespec="seconds"), "ports": sorted(ports)})
    path.write_text(json.dumps(history, indent=2), encoding="utf-8")
    return path


def load_history(host: str, data_dir: Path = DEFAULT_DIR) -> list[dict]:
    path = data_dir / f"{_safe_name(host)}.json"
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Diff:
    opened: list[int]
    closed: list[int]
    previous_time: str | None

    @property
    def has_changes(self) -> bool:
        return bool(self.opened or self.closed)


def diff_with_last(host: str, current_ports: list[int], data_dir: Path = DEFAULT_DIR) -> Diff:
    """Compara los puertos de ahora con los del último escaneo guardado."""
    history = load_history(host, data_dir)
    if not history:
        return Diff([], [], None)
    last = history[-1]
    previous = set(last["ports"])
    now = set(current_ports)
    return Diff(
        opened=sorted(now - previous),
        closed=sorted(previous - now),
        previous_time=last["time"],
    )
