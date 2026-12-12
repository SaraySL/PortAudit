"""Genera el informe del escaneo, en texto para la terminal o en HTML."""

from __future__ import annotations

import html
from datetime import datetime

from .risk import Finding

COLORS = {
    "CRITICA": "#b00020", "ALTA": "#d9534f", "MEDIA": "#e0a800",
    "BAJA": "#5bc0de", "INFO": "#6c757d",
}


def text_report(host: str, findings: list[Finding]) -> str:
    if not findings:
        return f"No se han encontrado puertos abiertos en {host}."
    lines = [f"Puertos abiertos en {host}:", ""]
    for f in findings:
        name = f.service or "desconocido"
        lines.append(f"  [{f.level:<8}] {f.port:<6} {name:<12} {f.reason}")
    return "\n".join(lines)


def html_report(host: str, findings: list[Finding]) -> str:
    rows = ""
    for f in findings:
        color = COLORS.get(f.level, "#6c757d")
        rows += (
            "<tr>"
            f'<td><span style="background:{color};color:#fff;padding:2px 8px;border-radius:4px">{f.level}</span></td>'
            f"<td>{f.port}</td><td>{html.escape(f.service or '-')}</td>"
            f"<td>{html.escape(f.version or '-')}</td><td>{html.escape(f.reason)}</td>"
            "</tr>\n"
        )
    now = datetime.now().strftime("%d/%m/%Y %H:%M")
    return f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>PortAudit: {html.escape(host)}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 40px; color: #222; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ text-align: left; padding: 8px 12px; border-bottom: 1px solid #ddd; }}
th {{ background: #f2f2f2; }}
</style>
</head>
<body>
<h1>Informe de PortAudit</h1>
<p>Equipo: <strong>{html.escape(host)}</strong><br>Fecha: {now}</p>
<table>
<tr><th>Riesgo</th><th>Puerto</th><th>Servicio</th><th>Versión</th><th>Motivo</th></tr>
{rows}</table>
</body>
</html>
"""
