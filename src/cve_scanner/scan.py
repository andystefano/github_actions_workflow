"""Clona cada repo y corre osv-scanner, Trivy y, si aplica, Grype."""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from pathlib import Path

from cve_scanner.models import BatchResult, Finding, RepoResult, Snippet
from cve_scanner.snippets import SKIP_DIRS, find_snippets
from cve_scanner.sources.osv import parse_osv
from cve_scanner.sources.technologies import cyclonedx_for, load_technologies, parse_grype
from cve_scanner.sources.trivy import count_misconfigurations, docker_from_images, parse_trivy, parse_trivy_packages

LOGGER = logging.getLogger("cve_scanner.scan")
MAX_IMAGES = 5


def require_tools() -> None:
    missing = [name for name in ("git", "osv-scanner", "trivy", "grype") if shutil.which(name) is None]
    if missing:
        raise SystemExit("Faltan herramientas: " + ", ".join(missing))


def scan_batch(
    *,
    org: str,
    repos: list[str],
    token: str,
    work_dir: Path,
    technologies_path: Path,
    batch_id: str,
) -> BatchResult:
    technologies = load_technologies(technologies_path)
    results = [
        scan_repo(
            org=org,
            repo=repo,
            token=token,
            work_dir=work_dir / repo,
            components=technologies.get(repo, []),
        )
        for repo in repos
    ]
    return BatchResult(batch_id=batch_id, repos=results)


def scan_repo(*, org: str, repo: str, token: str, work_dir: Path, components: list[dict[str, str]]) -> RepoResult:
    result = RepoResult(repo=repo)
    if work_dir.exists():
        shutil.rmtree(work_dir)
    cloned = clone_repository(org, repo, work_dir, token)
    if cloned is not None:
        shutil.rmtree(work_dir, ignore_errors=True)
        result.errors.append(f"clone: {cloned}")
        return result
    findings: list[Finding] = []
    findings.extend(_run_osv(work_dir, repo, result))
    findings.extend(_run_trivy(work_dir, repo, result))
    findings.extend(_run_images(work_dir, repo, result))
    if components:
        findings.extend(_run_grype(work_dir, repo, components, result))
    _attach_snippets(work_dir, findings)
    result.findings = findings
    shutil.rmtree(work_dir, ignore_errors=True)
    return result


def clone_repository(org: str, repo: str, dest: Path, token: str) -> str | None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    askpass = dest.parent / f".askpass-{repo}.sh"
    askpass.write_text(
        "#!/bin/sh\ncase \"$1\" in\n*Username*) echo x-access-token ;;\n*) printf '%s\\n' \"$CVE_SCAN_TOKEN\" ;;\nesac\n",
        encoding="utf-8",
    )
    askpass.chmod(0o700)
    env = os.environ.copy()
    env["GIT_ASKPASS"] = str(askpass)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "Never"
    env["CVE_SCAN_TOKEN"] = token
    completed = subprocess.run(
        ["git", "clone", "--depth", "1", f"https://github.com/{org}/{repo}.git", str(dest)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    askpass.unlink(missing_ok=True)
    if completed.returncode != 0:
        return _redact(completed.stderr or completed.stdout or "falló el clone", token)
    return None


def _run_osv(root: Path, repo: str, result: RepoResult) -> list[Finding]:
    output = root.parent / f"{repo}-osv.json"
    try:
        subprocess.run(
            [
                "osv-scanner",
                "scan",
                "source",
                "--recursive",
                "--allow-no-lockfiles",
                "--format",
                "json",
                "--output-file",
                str(output),
                str(root),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=600,
        )
    except subprocess.TimeoutExpired:
        result.errors.append("osv: timeout")
        return []
    document = _read_json(output)
    if document is None:
        result.errors.append("osv: el escaneo no produjo JSON")
        return []
    return _relativize(parse_osv(document, repo), root)


def _run_trivy(root: Path, repo: str, result: RepoResult) -> list[Finding]:
    output = root.parent / f"{repo}-trivy.json"
    try:
        subprocess.run(
            [
                "trivy",
                "fs",
                "--scanners",
                "vuln,misconfig",
                "--list-all-pkgs",
                "--format",
                "json",
                "--output",
                str(output),
                "--quiet",
                "--no-progress",
                str(root),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=600,
        )
    except subprocess.TimeoutExpired:
        result.errors.append("trivy: timeout")
        result.inventory_complete = False
        return []
    document = _read_json(output)
    if document is None:
        result.errors.append("trivy: el escaneo no produjo JSON")
        result.inventory_complete = False
        return []
    result.inventory_complete = True
    result.packages = parse_trivy_packages(document)
    result.misconfig_count = count_misconfigurations(document)
    return _relativize(parse_trivy(document, repo), root)


def _run_images(root: Path, repo: str, result: RepoResult) -> list[Finding]:
    images: list[str] = []
    for path in root.rglob("*"):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.name != "Dockerfile" and not path.name.startswith("Dockerfile.") and not path.name.endswith(".Dockerfile"):
            continue
        try:
            images.extend(docker_from_images(path.read_text(encoding="utf-8", errors="ignore")))
        except OSError:
            continue
    findings: list[Finding] = []
    for image in list(dict.fromkeys(images))[:MAX_IMAGES]:
        output = root.parent / f"{repo}-image.json"
        try:
            completed = subprocess.run(
                ["trivy", "image", "--quiet", "--no-progress", "--format", "json", "--output", str(output), image],
                capture_output=True,
                text=True,
                check=False,
                timeout=180,
            )
        except subprocess.TimeoutExpired:
            result.errors.append(f"image: timeout {image}")
            continue
        document = _read_json(output)
        if document is None:
            result.errors.append(f"image: no se pudo escanear {image} ({completed.returncode})")
            continue
        findings.extend(parse_trivy(document, repo, source="trivy-image"))
    return findings


def _run_grype(root: Path, repo: str, components: list[dict[str, str]], result: RepoResult) -> list[Finding]:
    sbom_path = root.parent / f"{repo}-tech.cdx.json"
    output = root.parent / f"{repo}-grype.json"
    sbom_path.write_text(json.dumps(cyclonedx_for(components)), encoding="utf-8")
    try:
        completed = subprocess.run(
            ["grype", f"sbom:{sbom_path}", "-o", "json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=180,
        )
    except subprocess.TimeoutExpired:
        result.errors.append("grype: timeout")
        return []
    if completed.stdout.strip().startswith("{"):
        output.write_text(completed.stdout, encoding="utf-8")
    document = _read_json(output)
    if document is None:
        result.errors.append(f"grype: sin JSON ({completed.returncode})")
        return []
    return parse_grype(document, repo)


def _attach_snippets(root: Path, findings: list[Finding]) -> None:
    cache: dict[str, list[Snippet]] = {}
    for finding in findings:
        if finding.package not in cache:
            cache[finding.package] = [Snippet.model_validate(item) for item in find_snippets(root, finding.package)]
        finding.snippets = cache[finding.package]


def _read_json(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _relativize(findings: list[Finding], root: Path) -> list[Finding]:
    for finding in findings:
        finding.manifest = _relative(finding.manifest, root)
    return findings


def _relative(path: str | None, root: Path) -> str | None:
    if not path:
        return None
    try:
        return str(Path(path).resolve().relative_to(root.resolve()))
    except (OSError, ValueError):
        return path


def _redact(text: str, token: str) -> str:
    cleaned = text.replace(token, "***") if token else text
    return " ".join(cleaned.split())[-400:]
