"""EPSS público de FIRST. Si no responde, el issue se crea igual."""

from __future__ import annotations

import logging

LOGGER = logging.getLogger("cve_scanner.epss")


def parse_epss_payload(payload: dict) -> dict[str, float]:
    scores: dict[str, float] = {}
    for row in payload.get("data") or []:
        cve = row.get("cve")
        if not cve or row.get("epss") is None:
            continue
        try:
            scores[str(cve)] = float(row["epss"])
        except (TypeError, ValueError):
            continue
    return scores


def fetch_epss(cve_ids: list[str], session) -> dict[str, float]:
    wanted = [cve for cve in dict.fromkeys(cve_ids) if cve.startswith("CVE-")]
    found: dict[str, float] = {}
    for offset in range(0, len(wanted), 50):
        chunk = wanted[offset : offset + 50]
        try:
            response = session.get("https://api.first.org/data/v1/epss", params={"cve": ",".join(chunk)}, timeout=30)
        except Exception:
            LOGGER.warning("EPSS no disponible")
            return found
        if response.status_code != 200:
            LOGGER.warning("EPSS respondió %s", response.status_code)
            return found
        try:
            found.update(parse_epss_payload(response.json()))
        except Exception:
            LOGGER.warning("EPSS devolvió un JSON inesperado")
            return found
    return found
