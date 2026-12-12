"""Búsqueda de vulnerabilidades conocidas (CVE) en la base de datos oficial NVD.

A partir del programa y la versión que saca el banner, consulta la API gratis
del NIST y devuelve los CVE que coinciden, con su puntuación CVSS.

Aviso importante que explico también en el README: adivinar el CVE solo por el
banner falla mucho, así que estos resultados son POSIBLES, no seguros. Hay que
comprobarlos a mano. Aun así sirven como primera pista de por dónde mirar.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@dataclass(frozen=True)
class Cve:
    cve_id: str
    score: float | None
    severity: str
    summary: str


class CveLookupError(Exception):
    """No se ha podido consultar la base de datos (sin internet, límite de la API...)."""


def _best_score(metrics: dict) -> tuple[float | None, str]:
    """Saca la puntuación CVSS, probando primero la versión 3.1 y luego la 2."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0]["cvssData"]
            score = data.get("baseScore")
            severity = data.get("baseSeverity") or entries[0].get("baseSeverity", "")
            return score, severity
    return None, ""


def parse_response(payload: dict, limit: int = 5) -> list[Cve]:
    """Convierte la respuesta JSON de la NVD en una lista de CVE."""
    results: list[Cve] = []
    for item in payload.get("vulnerabilities", [])[:limit]:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        score, severity = _best_score(cve.get("metrics", {}))
        descriptions = cve.get("descriptions", [])
        summary = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
        results.append(Cve(cve_id, score, severity, summary[:200]))
    return results


def lookup(product: str, version: str = "", limit: int = 5, timeout: float = 10.0) -> list[Cve]:
    """Busca en la NVD los CVE del programa y la versión indicados."""
    keyword = f"{product} {version}".strip()
    if not keyword:
        return []
    query = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": limit})
    request = urllib.request.Request(f"{NVD_URL}?{query}", headers={"User-Agent": "PortAudit"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        raise CveLookupError(f"No se pudo consultar la NVD: {exc}") from exc
    return parse_response(payload, limit)
