"""Interfaz de línea de comandos de PortAudit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .banners import grab, identify
from .cve import CveLookupError, lookup
from .report import html_report, text_report
from .risk import assess, worst_level
from .scanner import TOP_PORTS, parse_ports, scan
from .storage import diff_with_last, save_scan


def run_scan(args: argparse.Namespace) -> int:
    host = args.host
    ports = parse_ports(args.ports) if args.ports else TOP_PORTS

    print(f"Escaneando {host} ({len(ports)} puertos)...")
    open_ports = scan(host, ports, timeout=args.timeout, workers=args.threads)

    findings = []
    for port in open_ports:
        banner = "" if args.no_banner else grab(host, port)
        service, version = identify(port, banner)
        findings.append(assess(port, service, version))

    print()
    print(text_report(host, findings))

    if findings:
        print()
        print(f"Nivel de riesgo más alto: {worst_level(findings)}")

    if args.cve and findings:
        _show_cves(findings)

    if args.save:
        diff = diff_with_last(host, open_ports, Path(args.data_dir))
        if diff.previous_time:
            _show_diff(diff)
        save_scan(host, open_ports, Path(args.data_dir))
        print(f"\nEscaneo guardado en {args.data_dir}")

    if args.html:
        Path(args.html).write_text(html_report(host, findings), encoding="utf-8")
        print(f"Informe HTML guardado en {args.html}")

    return 0


def _show_cves(findings) -> None:
    print("\nPosibles vulnerabilidades conocidas (CVE). Son pistas, hay que verificarlas:")
    for f in findings:
        if not f.version:
            continue
        product = f.service or ""
        try:
            cves = lookup(product, f.version, limit=3)
        except CveLookupError as exc:
            print(f"  {f.service}: {exc}")
            continue
        if not cves:
            print(f"  {f.service} {f.version}: sin coincidencias")
            continue
        print(f"  {f.service} {f.version}:")
        for cve in cves:
            score = f"CVSS {cve.score}" if cve.score is not None else "sin puntuación"
            print(f"    {cve.cve_id} ({score}, {cve.severity})")


def _show_diff(diff) -> None:
    print(f"\nCambios desde el último escaneo ({diff.previous_time}):")
    if not diff.has_changes:
        print("  Sin cambios.")
        return
    for port in diff.opened:
        print(f"  ABIERTO ahora: puerto {port} (antes estaba cerrado)")
    for port in diff.closed:
        print(f"  CERRADO ahora: puerto {port} (antes estaba abierto)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portaudit",
        description="Escáner de puertos con auditoría de seguridad. Úsalo solo en tu red o con permiso.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scan", help="Escanea un equipo")
    p.add_argument("host", help="IP o nombre del equipo a escanear")
    p.add_argument("--ports", "-p", help="Puertos, por ejemplo 22,80,443 o 1-1000 (por defecto los más comunes)")
    p.add_argument("--timeout", type=float, default=1.0, help="Segundos de espera por puerto")
    p.add_argument("--threads", type=int, default=100, help="Cuántos puertos probar a la vez")
    p.add_argument("--no-banner", action="store_true", help="No leer el banner de los servicios")
    p.add_argument("--cve", action="store_true", help="Buscar CVE conocidos en la NVD (necesita internet)")
    p.add_argument("--save", action="store_true", help="Guardar el escaneo y comparar con el anterior")
    p.add_argument("--data-dir", default="portaudit-data", help="Carpeta del historial")
    p.add_argument("--html", help="Guardar un informe en HTML")
    p.set_defaults(func=run_scan)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
