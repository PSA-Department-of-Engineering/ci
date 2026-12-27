"""The dependency audit: every npm, pnpm, Python and Maven bundle a repo ships, judged
against the advisories its optional root accepted-advisories.yaml accepts.

A bundle is a tracked package-lock.json (npm), a pnpm-lock.yaml (pnpm), a
pyproject.toml with a [project] table or a requirements.txt (Python), or a pom.xml
that roots a Maven build: one no other tracked pom.xml lists among its modules, its
modules audited with it. Discovery skips the docs site (REF-AppContract section 4:
the docs bundle is not the bar) and test harnesses (tests/, test/, fixtures/, e2e*/).

npm bundles are audited with `npm audit --omit=dev` and pnpm bundles with
`pnpm audit --prod`, counting high and critical advisories. Python bundles are
audited with pip-audit, counting every advisory, since pip-audit reports no
severity. A Maven build is resolved by Maven itself (its runtime-scope dependency
tree) and Trivy matches the resolved artifacts against its vulnerability database,
counting high and critical advisories. The audit fails on a finding that no entry
accepts, on an accepted-advisories.yaml that does not validate against
accepted-advisories.schema.json beside this script, and on a bundle it cannot
audit.

A repository can see one ecosystem's failures as warnings for a while before they
fail its runs: `--repository <name> --report-first <name>:<ecosystem>:<first day it
gates>`.

Run locally from a repo root:
  python <this folder>/audit.py [--report-only]
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import hashlib
import http.client
import io
import json
import os
import platform
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Callable
from xml.etree import ElementTree

import jsonschema
import yaml

SCHEMA = Path(__file__).resolve().parent / "accepted-advisories.schema.json"
ACCEPTED_FILE = "accepted-advisories.yaml"
NPM_SEVERITIES = {"high", "critical"}
HARNESS_DIRS = {"node_modules", "tests", "test", "fixtures"}
ECOSYSTEMS = ("npm", "pnpm", "pypi", "maven")
PNPM_TIMEOUT = 600

# Maven's own resolution of a build: the dependency plugin's tree goal, which reads poms
# and never downloads a jar. Central is reached through Google's mirror of it.
MAVEN_TREE_GOAL = "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree"
MAVEN_CENTRAL_MIRROR = "https://maven-central.storage-download.googleapis.com/maven2/"
MAVEN_TIMEOUT = 900
MAVEN_LEFT_OUT_SCOPES = {"test", "provided", "system"}
MAVEN_TEMPLATE_DIRS = {"resources", "templates", "archetype-resources"}
NARROWS = f", which would narrow the tree this audit reads; accept advisories in {ACCEPTED_FILE}"
# The tree goal's parameters, and the properties that set them, a build could use to narrow or
# move the tree the audit reads; and the .mvn/maven.config options that pick which modules build.
MAVEN_TREE_PARAMETERS = {"scope", "includes", "excludes", "skip", "appendOutput", "outputFile", "outputType"}
MAVEN_TREE_PROPERTIES = MAVEN_TREE_PARAMETERS | {"mdep.skip"}
MAVEN_CONFIG_PROPERTY = re.compile(
    r"(?:-D|--define[\s=])\s*(" + "|".join(re.escape(p) for p in sorted(MAVEN_TREE_PROPERTIES)) + r")(?==|\s|$)"
)
MAVEN_CONFIG_MODULES = re.compile(r"(?:^|\s)(-pl|--projects|-N|--non-recursive|-rf|--resume-from|-f|--file)(?==|\s|$)")
MAVEN_SETTINGS ="""<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">
  <mirrors>
    <mirror>
      <id>central-mirror</id>
      <url>{mirror}</url>
      <mirrorOf>central</mirrorOf>
    </mirror>
  </mirrors>
</settings>
"""
# The Trivy a Maven build's artifacts are matched with; TRIVY_VERSION overrides it.
TRIVY_VERSION = "0.69.3"
TRIVY_SEVERITIES = {severity.upper() for severity in NPM_SEVERITIES}


class AuditError(Exception):
    """An audit tool failed, so the bundle's state is unknown."""


class MalformedFile(Exception):
    """accepted-advisories.yaml does not validate against the schema."""


@dataclass(frozen=True)
class Bundle:
    ecosystem: str  # one of ECOSYSTEMS
    directory: str  # relative to the repo root, forward slashes; "." is the root
    source: str  # the file the audit reads
    modules: tuple[str, ...] = ()  # Maven: every pom of the build, the root's included
    profiles: tuple[str, ...] = ()  # Maven: the profiles that list modules, activated


@dataclass(frozen=True)
class Finding:
    ecosystem: str
    bundle: str
    package: str
    id: str
    aliases: frozenset[str] = frozenset()
    severity: str = "any"
    detail: str = ""


@dataclass(frozen=True)
class Failure:
    kind: str  # unaccepted, malformed, error
    message: str
    ecosystem: str = ""  # the bundle's ecosystem; none for the accepted file
    gating: bool = True  # False while its ecosystem reports first for this repository


@dataclass(frozen=True)
class ReportFirst:
    """One repository whose failures in one ecosystem are reported, before the day they gate."""

    repository: str
    ecosystem: str
    gates_from: datetime.date


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _plain(text: str) -> str:
    """One line holding no pipeline logging command: a report's text (an advisory's title, a
    tool's error) cannot open one with ##vso[ or ##[."""
    text = _one_line(text)
    while "##" in text:
        text = text.replace("##", "#")
    return text


# --- Discovery ---------------------------------------------------------------


def git_tracked(root: Path) -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
    return [name for name in out.decode("utf-8").split("\0") if name]


def _excluded(rel: PurePosixPath) -> bool:
    parts = rel.parts[:-1]
    if parts and parts[0] == "docs":
        return True
    return any(part in HARNESS_DIRS or part.startswith("e2e") for part in parts)


def _has_project_table(file: Path) -> bool:
    try:
        return "project" in tomllib.loads(file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return False


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _pom(file: Path) -> ElementTree.Element | None:
    try:
        return ElementTree.parse(file).getroot()
    except (OSError, ElementTree.ParseError):
        return None


def _pom_modules(pom: str, file: Path) -> tuple[set[str], set[str], set[str]]:
    """The poms a pom lists as its modules, as repo paths, its profiles' modules included;
    the ids of the profiles that list any; and the ids of its profiles active by default,
    which an explicit -P would switch off. Nothing when it does not parse: it is then a build
    of its own, and Maven says what is wrong with it."""
    project = _pom(file)
    if project is None:
        return set(), set(), set()
    directory = posixpath.dirname(pom)

    def listed_in(parent: ElementTree.Element) -> set[str]:
        listed = set()
        for modules in (child for child in parent if _local(child.tag) == "modules"):
            for module in modules:
                if _local(module.tag) != "module" or not (module.text or "").strip():
                    continue
                path = posixpath.normpath(posixpath.join(directory, module.text.strip().replace("\\", "/")))
                listed.add(path if path.endswith(".xml") else posixpath.join(path, "pom.xml"))
        return listed

    listed, listing, by_default = listed_in(project), set(), set()
    for profile in (p for c in project if _local(c.tag) == "profiles" for p in c if _local(p.tag) == "profile"):
        ids = {(c.text or "").strip() for c in profile if _local(c.tag) == "id" and (c.text or "").strip()}
        in_profile = listed_in(profile)
        if in_profile:
            listed |= in_profile
            listing |= ids
        if any(_local(e.tag) == "activeByDefault" and (e.text or "").strip() == "true" for e in profile.iter()):
            by_default |= ids
    listed.discard(pom)
    return listed, listing, by_default


def _maven_builds(root: Path, poms: list[str]) -> dict[str, tuple[tuple[str, ...], tuple[str, ...]]]:
    """Each pom that roots a build, with every pom of its build and the profiles that list
    modules in it. A root is a pom no other pom lists as a module; a pom no root reaches
    (poms that list each other in a ring, which Maven refuses itself) is a build alone."""
    parsed = {pom: _pom_modules(pom, root / pom) for pom in poms}
    roots = [pom for pom in poms if not any(pom in found[0] for other, found in parsed.items() if other != pom)]

    def build(top: str, reached: set[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
        listing = set().union(*(parsed[pom][1] for pom in reached if pom in parsed))
        by_default = set().union(*(parsed[pom][2] for pom in reached if pom in parsed))
        return tuple(sorted(reached)), tuple(sorted(listing | by_default)) if listing else ()

    builds, covered = {}, set()
    for top in roots:
        reached, todo = {top}, [top]
        while todo:
            for module in parsed.get(todo.pop(), (set(), set(), set()))[0]:
                if module not in reached:
                    reached.add(module)
                    todo.append(module)
        covered |= reached
        builds[top] = build(top, reached)
    for pom in poms:
        if pom not in covered:
            builds[pom] = build(pom, {pom})
    return builds


def _maven_sources(tracked: list[str]) -> list[str]:
    """The pom.xml files that can root a build. A template is none: one under a resources/ or
    templates/ folder, or under the src/ of a folder that has a pom.xml of its own (that
    module's invoker test projects)."""
    poms = [name for name in tracked if PurePosixPath(name).name == "pom.xml" and not _excluded(PurePosixPath(name))]
    every = {name for name in tracked if PurePosixPath(name).name == "pom.xml"}

    def a_template(rel: PurePosixPath) -> bool:
        folders = rel.parts[:-1]
        return any(part in MAVEN_TEMPLATE_DIRS for part in folders) or any(
            part == "src" and posixpath.join(*folders[:i], "pom.xml") in every for i, part in enumerate(folders)
        )

    return [name for name in poms if not a_template(PurePosixPath(name))]


def discover(root: Path, tracked: list[str]) -> list[Bundle]:
    """The bundles among the tracked files."""
    bundles = []
    poms = _maven_sources(tracked)
    builds = _maven_builds(root, poms) if poms else {}
    for name in sorted(tracked):
        rel = PurePosixPath(name)
        if _excluded(rel):
            continue
        directory = str(rel.parent)
        if rel.name == "package-lock.json":
            bundles.append(Bundle("npm", directory, name))
        elif rel.name == "pnpm-lock.yaml":
            bundles.append(Bundle("pnpm", directory, name))
        elif rel.name == "requirements.txt" or (rel.name == "pyproject.toml" and _has_project_table(root / rel)):
            bundles.append(Bundle("pypi", directory, name))
        elif name in builds:
            modules, profiles = builds[name]
            bundles.append(Bundle("maven", directory, name, modules=modules, profiles=profiles))
    return bundles


# --- Audits ------------------------------------------------------------------


def run_npm_audit(root: Path, bundle: Bundle) -> dict:
    """npm's advisory service now and then answers an error with no summary and no detail;
    that answer is asked again once before it counts, and counts as an error if it repeats."""
    npm = shutil.which("npm") or "npm"
    for attempt in (1, 2):
        proc = subprocess.run(
            [npm, "audit", "--omit=dev", "--json"],
            cwd=root / bundle.directory,
            capture_output=True,
            text=True,
        )
        try:
            report = json.loads(proc.stdout)
        except json.JSONDecodeError:
            raise AuditError(f"npm audit printed no report (exit {proc.returncode}): {_one_line(proc.stderr)[-400:]}")
        error = report.get("error") if isinstance(report, dict) else None
        if attempt == 2 or not (isinstance(error, dict) and not error.get("summary") and not error.get("detail")):
            return report
    return report


def npm_findings(bundle: Bundle, report: dict) -> list[Finding]:
    """High and critical advisories, each on the package it names.

    A package that is vulnerable only through a dependency lists that
    dependency's name as a string in `via`; the advisory itself is counted once,
    on the dependency.
    """
    if "error" in report:
        error = report["error"]
        raise AuditError(f"npm audit failed: {_one_line(str(error.get('summary') or error))}")
    found = []
    for vuln in report.get("vulnerabilities", {}).values():
        for via in vuln.get("via", []):
            if not isinstance(via, dict) or via.get("severity") not in NPM_SEVERITIES:
                continue
            url = str(via.get("url", ""))
            advisory = url.rsplit("/", 1)[-1] if "/advisories/" in url else str(via.get("source"))
            found.append(
                Finding(
                    "npm",
                    bundle.directory,
                    str(via.get("name") or vuln.get("name")),
                    advisory,
                    severity=via["severity"],
                    detail=_one_line(f"{via.get('title', '')} (vulnerable {via.get('range', '?')})"),
                )
            )
    return found


def run_pip_audit(root: Path, bundle: Bundle) -> dict:
    """pip-audit's JSON report for one bundle. Its cache is a private directory of this
    run, never one under $HOME: platformdirs refuses a home another user can write to
    (the ARC runners' /home/runner), and pip-audit dies before printing a report."""
    target = ["-r", bundle.source] if PurePosixPath(bundle.source).name == "requirements.txt" else [bundle.directory]
    with tempfile.TemporaryDirectory(prefix="pip-audit-cache-") as cache:
        proc = subprocess.run(
            [
                sys.executable, "-m", "pip_audit", "-f", "json", "--progress-spinner", "off",
                "--cache-dir", cache, *target,
            ],
            cwd=root,
            capture_output=True,
            text=True,
        )
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise AuditError(f"pip-audit printed no report (exit {proc.returncode}): {_one_line(proc.stderr)[-400:]}")


def pip_findings(bundle: Bundle, report: dict) -> list[Finding]:
    """Every advisory pip-audit reports: it carries no severity to filter on."""
    found = []
    for dep in report.get("dependencies", []):
        for vuln in dep.get("vulns") or []:
            found.append(
                Finding(
                    "pypi",
                    bundle.directory,
                    str(dep["name"]),
                    str(vuln["id"]),
                    aliases=frozenset(vuln.get("aliases") or []),
                    detail=_one_line(f"{dep['name']} {dep.get('version', '?')}"),
                )
            )
    return found


def _pnpm_ignores(root: Path, directory: str) -> str | None:
    """The settings file, in the bundle's folder or a folder above it in the repo, that gives
    pnpm an ignore list of its own, which would accept advisories outside accepted-advisories.yaml;
    or one the audit cannot read, which might."""

    def text(path: Path) -> str | None:
        if not path.is_file():
            return None
        try:
            return path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError):
            raise AuditError(f"{path.relative_to(root).as_posix()} cannot be read to look for pnpm's own ignore list")

    def read(path: Path, parse: Callable[[str], object]) -> object:
        content = text(path)
        try:
            return None if content is None else parse(content)
        except (ValueError, yaml.YAMLError):
            raise AuditError(f"{path.relative_to(root).as_posix()} cannot be read to look for pnpm's own ignore list")

    def ignores(settings: object) -> bool:
        if not isinstance(settings, dict):
            return False
        audit_settings = settings.get("audit")
        return bool(settings.get("auditConfig")) or (
            isinstance(audit_settings, dict) and any("ignore" in str(key).lower() for key in audit_settings)
        )

    folder = PurePosixPath(directory)
    while True:
        workspace = read(root / folder / "pnpm-workspace.yaml", yaml.safe_load)
        if ignores(workspace):
            return str(folder / "pnpm-workspace.yaml")
        for name, parse in (("package.json", json.loads), ("package.yaml", yaml.safe_load)):
            manifest = read(root / folder / name, parse)
            if ignores(manifest.get("pnpm") if isinstance(manifest, dict) else None):
                return str(folder / name)
        # package.json5 has no parser here: any mention of audit settings is refused.
        if "audit" in (text(root / folder / "package.json5") or "").lower():
            return str(folder / "package.json5")
        # A pnpmfile's hooks can rewrite pnpm's settings (updateConfig): the default ones and any
        # the pnpmfile setting names (pnpm-workspace.yaml, .npmrc) are refused when they name Config.
        hook_files = [".pnpmfile.cjs", ".pnpmfile.mjs"]
        if isinstance(workspace, dict) and isinstance(workspace.get("pnpmfile"), str):
            hook_files.append(workspace["pnpmfile"])
        for line in (text(root / folder / ".npmrc") or "").splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "pnpmfile" and value.strip():
                hook_files.append(value.strip())
        for name in hook_files:
            path = posixpath.normpath(posixpath.join(str(folder), name))
            hooks = text(root / path) if not path.startswith(("/", "../")) and path != ".." else None
            if hooks is not None and "Config" in hooks:
                return path
        if folder == folder.parent:
            return None
        folder = folder.parent


def run_pnpm_audit(root: Path, bundle: Bundle) -> dict:
    """pnpm's report for one lockfile, through corepack: the pnpm the project pins in
    package.json's packageManager, else corepack's own. pnpm reads the lockfile alone,
    so nothing is installed and no script runs."""
    ignores = _pnpm_ignores(root, bundle.directory)
    if ignores:
        raise AuditError(
            f"{ignores} can give pnpm audit an ignore list of its own; record an accepted advisory in {ACCEPTED_FILE}"
        )
    corepack = shutil.which("corepack") or "corepack"
    env = {**os.environ, "COREPACK_ENABLE_DOWNLOAD_PROMPT": "0", "COREPACK_ENABLE_AUTO_PIN": "0"}
    try:
        proc = subprocess.run(
            [corepack, "pnpm", "audit", "--prod", "--json"],
            cwd=root / bundle.directory,
            capture_output=True,
            text=True,
            env=env,
            timeout=PNPM_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        raise AuditError(f"pnpm audit did not answer within {PNPM_TIMEOUT} seconds")
    except OSError as exc:
        raise AuditError(f"pnpm audit could not start: {exc}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise AuditError(f"pnpm audit printed no report (exit {proc.returncode}): {_one_line(proc.stderr)[-400:]}")


def pnpm_findings(bundle: Bundle, report: dict) -> list[Finding]:
    """High and critical advisories, each on the package it names, by its GHSA id."""
    if not isinstance(report, dict) or "error" in report or not isinstance(report.get("advisories"), dict):
        error = report.get("error") if isinstance(report, dict) else report
        summary = error.get("message") or error.get("summary") or error if isinstance(error, dict) else error
        raise AuditError(f"pnpm audit failed: {_one_line(str(summary or 'its report names no advisories'))[-400:]}")
    found = []
    for advisory in report["advisories"].values():
        if not isinstance(advisory, dict) or advisory.get("severity") not in NPM_SEVERITIES:
            continue
        url = str(advisory.get("url", ""))
        advisory_id = advisory.get("github_advisory_id") or (
            url.rsplit("/", 1)[-1] if "/advisories/" in url else str(advisory.get("id"))
        )
        installed = sorted({str(f["version"]) for f in advisory.get("findings") or [] if f.get("version")})
        found.append(
            Finding(
                "pnpm",
                bundle.directory,
                str(advisory.get("module_name")),
                str(advisory_id),
                aliases=frozenset(advisory.get("cves") or []),
                severity=advisory["severity"],
                detail=_one_line(
                    f"{advisory.get('title', '')} (vulnerable {advisory.get('vulnerable_versions', '?')}, "
                    f"installed {', '.join(installed) or '?'})"
                ),
            )
        )
    return found


def maven_artifacts(tree: str, modules: int = 0) -> list[tuple[str, str, str]]:
    """Every artifact the build ships in the dependency plugin's JSON tree, which holds one
    document per module of the build: the build's own modules, and test, provided and system
    dependencies, left out. A tree with fewer documents than the build has modules left one
    unread."""
    decoder = json.JSONDecoder()
    documents, index = [], 0
    while True:
        while index < len(tree) and tree[index].isspace():
            index += 1
        if index == len(tree):
            break
        try:
            node, index = decoder.raw_decode(tree, index)
        except json.JSONDecodeError as exc:
            raise AuditError(f"Maven's dependency tree is not JSON: {exc}")
        if not isinstance(node, dict):
            raise AuditError("Maven's dependency tree is not a tree of artifacts")
        documents.append(node)
    if not documents:
        raise AuditError("Maven's dependency tree names no module")
    if len(documents) < modules:
        raise AuditError(f"Maven's dependency tree covers {len(documents)} of the build's {modules} modules")
    own = {(document.get("groupId"), document.get("artifactId")) for document in documents}
    found, todo = set(), [child for document in documents for child in _children(document)]
    while todo:
        node = todo.pop()
        if str(node.get("scope") or "") in MAVEN_LEFT_OUT_SCOPES:
            continue
        todo += _children(node)
        group, artifact, version = (str(node.get(key) or "") for key in ("groupId", "artifactId", "version"))
        if (group, artifact) in own:
            continue
        if not (group and artifact and version):
            raise AuditError(
                f"Maven's dependency tree has an artifact without coordinates: {_one_line(json.dumps(node))[:200]}"
            )
        found.add((group, artifact, version))
    return sorted(found)


def _children(node: dict) -> list[dict]:
    children = node.get("children") or []
    if not isinstance(children, list) or not all(isinstance(child, dict) for child in children):
        raise AuditError("Maven's dependency tree is not a tree of artifacts")
    return children


def _parents_in_checkout(pom: str, project: ElementTree.Element) -> list[str]:
    """The parent pom a pom names by its relativePath (../pom.xml when it names none), when
    that path stays inside the checkout."""
    found = []
    for parent in (c for c in project if _local(c.tag) == "parent"):
        relative = [(c.text or "").strip() for c in parent if _local(c.tag) == "relativePath"]
        if relative == [""]:
            continue  # an empty relativePath looks the parent up in repositories only
        path = posixpath.normpath(posixpath.join(posixpath.dirname(pom), (relative or ["../pom.xml"])[0]))
        path = path if path.endswith(".xml") else posixpath.join(path, "pom.xml")
        if not path.startswith(("/", "../")) and path != "..":
            found.append(path)
    return found


def _tree_narrowed(root: Path, bundle: Bundle) -> str | None:
    """Where the build sets the dependency plugin's tree goal in a way that would narrow or
    move the tree the audit reads, in every place the audit can read: the plugin's own
    configuration or its command-line execution's, and a property of the goal's, in each pom
    of the build and each parent pom in the checkout; a property of the goal's in
    .mvn/maven.config or .mvn/jvm.config; and a .mvn/maven.config option that picks which
    modules build. A pom of these the audit cannot parse is named too: what it sets is unknown."""
    seen, todo = set(), list(bundle.modules)
    while todo:
        pom = todo.pop(0)
        if pom in seen or not (root / pom).is_file():
            continue
        seen.add(pom)
        project = _pom(root / pom)
        if project is None:
            return f"{pom} does not parse as XML here, so what it sets is unknown"
        todo += _parents_in_checkout(pom, project)
        for properties in (element for element in project.iter() if _local(element.tag) == "properties"):
            named = sorted({_local(p.tag) for p in properties} & MAVEN_TREE_PROPERTIES)
            if named:
                return f"{pom} sets the propert{'y' if len(named) == 1 else 'ies'} {', '.join(named)}{NARROWS}"
        for plugin in (element for element in project.iter() if _local(element.tag) == "plugin"):
            names = {(c.text or "").strip() for c in plugin if _local(c.tag) == "artifactId"}
            if "maven-dependency-plugin" not in names:
                continue
            configurations = [c for c in plugin if _local(c.tag) == "configuration"]
            for execution in (e for c in plugin if _local(c.tag) == "executions" for e in c):
                if any(_local(c.tag) == "id" and (c.text or "").strip() == "default-cli" for c in execution):
                    configurations += [c for c in execution if _local(c.tag) == "configuration"]
            named = sorted({_local(p.tag) for c in configurations for p in c} & MAVEN_TREE_PARAMETERS)
            if named:
                return f"{pom} configures the dependency plugin's {', '.join(named)}{NARROWS}"
    folder = PurePosixPath(bundle.directory)
    while not (root / folder / ".mvn").is_dir():
        if folder == folder.parent:
            return None
        folder = folder.parent
    configs = (
        ("maven.config", (MAVEN_CONFIG_PROPERTY, MAVEN_CONFIG_MODULES)),
        ("jvm.config", (MAVEN_CONFIG_PROPERTY,)),
    )
    for name, patterns in configs:
        config = root / folder / ".mvn" / name
        if not config.is_file():
            continue
        try:
            text = config.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return f"{folder / '.mvn' / name} cannot be read, so what it sets is unknown"
        named = sorted({match for pattern in patterns for match in pattern.findall(text)})
        if named:
            return f"{folder / '.mvn' / name} sets {', '.join(named)}{NARROWS}"
    return None


def resolve_maven(root: Path, bundle: Bundle, work: Path, repository: Path | None = None) -> list[tuple[str, str, str]]:
    """The artifacts a Maven build ships: its runtime-scope dependency tree (compile and
    runtime), as Maven resolves it from parents, BOMs and every module of the build, the
    profiles that list modules activated, into a local repository of this run."""
    narrowed = _tree_narrowed(root, bundle)
    if narrowed:
        raise AuditError(narrowed)
    settings = work / "settings.xml"
    settings.write_text(MAVEN_SETTINGS.format(mirror=MAVEN_CENTRAL_MIRROR), encoding="utf-8")
    tree = work / "dependency-tree.json"
    mvn = shutil.which("mvn") or "mvn"
    command = [
        mvn, "-B", "-ntp", "-s", str(settings), f"-Dmaven.repo.local={repository or work / 'repository'}",
        "-f", bundle.source, *([f"-P{','.join(bundle.profiles)}"] if bundle.profiles else []), MAVEN_TREE_GOAL,
        "-Dscope=runtime", "-DoutputType=json", f"-DoutputFile={tree}", "-DappendOutput=true",
    ]
    try:
        proc = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=MAVEN_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise AuditError(f"Maven did not resolve the build within {MAVEN_TIMEOUT} seconds")
    except OSError as exc:
        raise AuditError(f"Maven could not start: {exc}")
    if proc.returncode != 0:
        errors = " ".join(line for line in proc.stdout.splitlines() if line.startswith("[ERROR]"))
        raise AuditError(
            f"Maven could not resolve the build (exit {proc.returncode}): {_one_line(errors or proc.stderr)[:400]}"
        )
    try:
        text = tree.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise AuditError("Maven wrote no dependency tree")
    return maven_artifacts(text, modules=len(bundle.modules))


def _purl(group: str, artifact: str, version: str) -> str:
    def part(text: str) -> str:
        return urllib.parse.quote(text, safe=".-_~")

    return f"pkg:maven/{part(group)}/{part(artifact)}@{part(version)}"


def cyclonedx(name: str, artifacts: list[tuple[str, str, str]]) -> dict:
    """A CycloneDX document of the resolved artifacts, the build as its root; Trivy reads
    each component by its purl."""
    components = [
        {"type": "library", "bom-ref": _purl(*a), "group": a[0], "name": a[1], "version": a[2], "purl": _purl(*a)}
        for a in artifacts
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": name, "bom-ref": "build"}},
        "components": components,
        "dependencies": [{"ref": "build", "dependsOn": [c["bom-ref"] for c in components]}]
        + [{"ref": c["bom-ref"], "dependsOn": []} for c in components],
    }


def _download(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=300) as response:
            return response.read()
    except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
        raise AuditError(f"could not download {url}: {exc}")


def _linux_x64() -> bool:
    return sys.platform == "linux" and platform.machine() in ("x86_64", "amd64")


def trivy_binary(tools: Path) -> str:
    """Trivy at the audit's version: one this run already fetched into tools, the
    one on PATH when it is that version, else that release, downloaded and checked against
    its published checksums."""
    version = os.environ.get("TRIVY_VERSION") or TRIVY_VERSION
    target = tools / "trivy"
    if target.is_file():
        return str(target)
    found = shutil.which("trivy")
    if found:
        try:
            printed = subprocess.run([found, "--version"], capture_output=True, text=True).stdout
        except OSError:
            printed = ""
        if f"Version: {version}" in printed.splitlines():
            return found
    if not _linux_x64():
        raise AuditError(f"Trivy {version} is not on PATH")
    base = f"https://github.com/aquasecurity/trivy/releases/download/v{version}"
    name = f"trivy_{version}_Linux-64bit.tar.gz"
    archive = _download(f"{base}/{name}")
    sums = _download(f"{base}/trivy_{version}_checksums.txt").decode("utf-8", "replace")
    expected = [line.split()[0] for line in sums.splitlines() if line.split()[-1:] == [name]]
    if expected != [hashlib.sha256(archive).hexdigest()]:
        raise AuditError(f"{name} does not match its published checksum")
    try:
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            binary = tar.extractfile("trivy")
            content = binary.read() if binary else b""
    except (tarfile.TarError, KeyError):
        content = b""
    if not content:
        raise AuditError(f"{name} holds no trivy binary")
    target.write_bytes(content)
    target.chmod(0o700)
    return str(target)


def run_trivy(work: Path, sbom: dict, tools: Path | None = None) -> dict:
    """Trivy's JSON report on a CycloneDX document: every package it read, and their
    advisories at every severity, fixed or not. Trivy runs in the audit's own folder with
    no TRIVY_ setting of the job and an empty ignore file, so nothing in the repository
    (its .trivyignore, its trivy.yaml) narrows it. The database is kept in
    TRIVY_CACHE_DIR when the job sets one, and refreshed when it is stale."""
    trivy = trivy_binary(tools or work)
    source, output, ignore = work / "build.cdx.json", work / "trivy-report.json", work / "trivyignore"
    source.write_text(json.dumps(sbom), encoding="utf-8")
    ignore.write_text("", encoding="utf-8")
    cache = os.environ.get("TRIVY_CACHE_DIR")
    command = [
        trivy, "sbom", "--scanners", "vuln", "--severity", "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
        "--ignorefile", str(ignore), "--format", "json", "--list-all-pkgs",
        "--skip-java-db-update", "--skip-version-check", "--quiet", "--timeout", "10m",
        *(["--cache-dir", cache] if cache else []), "--exit-code", "0", "--output", str(output), str(source),
    ]
    env = {key: value for key, value in os.environ.items() if not key.startswith("TRIVY_")}
    try:
        proc = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True)
    except OSError as exc:
        raise AuditError(f"Trivy could not start: {exc}")
    try:
        return json.loads(output.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise AuditError(f"Trivy printed no report (exit {proc.returncode}): {_one_line(proc.stderr)[-400:]}")


_MAVEN_WORK: tempfile.TemporaryDirectory | None = None


def _maven_work() -> Path:
    """One folder for every Maven build of the run: their local repository and Trivy."""
    global _MAVEN_WORK
    if _MAVEN_WORK is None:
        _MAVEN_WORK = tempfile.TemporaryDirectory(prefix="maven-audit-")
    return Path(_MAVEN_WORK.name)


def run_maven_audit(root: Path, bundle: Bundle) -> dict:
    """The build's resolved artifacts and Trivy's report on them; a build that ships no
    artifact of its own needs no report."""
    shared = _maven_work()
    with tempfile.TemporaryDirectory(dir=shared) as work:
        artifacts = resolve_maven(root, bundle, Path(work), repository=shared / "repository")
        report = run_trivy(Path(work), cyclonedx(bundle.source, artifacts), tools=shared) if artifacts else {}
    return {"artifacts": [list(a) for a in artifacts], "report": report}


def maven_findings(bundle: Bundle, audit: dict) -> list[Finding]:
    """High and critical advisories on the resolved artifacts, each by Trivy's id. Trivy must
    have read every artifact Maven resolved: one it skipped is an artifact nobody judged."""
    expected = {(f"{group}:{artifact}", version) for group, artifact, version in audit["artifacts"]}
    results = audit["report"].get("Results") or [] if expected else []
    read = {(str(p["Name"]), str(p["Version"])) for r in results for p in r.get("Packages") or []}
    unread = sorted(expected - read)
    if unread:
        names = ", ".join(f"{name} {version}" for name, version in unread[:5])
        raise AuditError(
            f"Trivy read {len(expected) - len(unread)} of the {len(expected)} artifacts Maven resolved; "
            f"unread: {names}"
        )
    found = []
    for result in results:
        for vuln in result.get("Vulnerabilities") or []:
            severity = str(vuln.get("Severity", "")).upper()
            if severity not in TRIVY_SEVERITIES:
                continue
            advisory_id = str(vuln["VulnerabilityID"])
            found.append(
                Finding(
                    "maven",
                    bundle.directory,
                    str(vuln.get("PkgName")),
                    advisory_id,
                    aliases=frozenset(str(alias) for alias in vuln.get("VendorIDs") or []) - {advisory_id},
                    severity=severity.lower(),
                    detail=_one_line(
                        f"{vuln.get('Title') or advisory_id} "
                        f"({vuln.get('PkgName')} {vuln.get('InstalledVersion', '?')}, "
                        f"fixed in {vuln.get('FixedVersion') or 'no release yet'})"
                    ),
                )
            )
    return found


# --- The accepted file and the judgement -------------------------------------


def load_accepted(path: Path) -> list[dict]:
    """The accepted entries; none when the file is absent."""
    if not path.is_file():
        return []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except UnicodeDecodeError:
        raise MalformedFile(f"{ACCEPTED_FILE} is not UTF-8")
    except yaml.YAMLError as exc:
        raise MalformedFile(f"{ACCEPTED_FILE} is not YAML: {_one_line(str(exc))}")
    validator = jsonschema.Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))
    errors = sorted(validator.iter_errors(data), key=lambda error: [str(p) for p in error.absolute_path])
    if errors:
        problems = "; ".join(
            f"{'/'.join(str(p) for p in error.absolute_path) or '(root)'}: {_one_line(error.message)}"
            for error in errors
        )
        raise MalformedFile(f"{ACCEPTED_FILE} does not match its schema: {problems}")
    return data


def judge(findings: list[Finding], entries: list[dict]) -> list[Failure]:
    """A failure for every finding no entry accepts, by its id or one of its aliases."""
    accepted = {entry["vulnerability"] for entry in entries}
    return [
        Failure(
            "unaccepted",
            f"{finding.ecosystem} {finding.bundle}: {finding.id} in {finding.package} ({finding.severity}): "
            f"{finding.detail}. Fix it; if no fix exists and the repo is not affected by it, "
            f"accept it in {ACCEPTED_FILE}.",
            ecosystem=finding.ecosystem,
        )
        for finding in findings
        if finding.id not in accepted and not finding.aliases & accepted
    ]


def report_first_entry(text: str) -> ReportFirst:
    """<repository>:<ecosystem>:<YYYY-MM-DD>, the date being the first day the ecosystem gates."""
    parts = text.split(":")
    if len(parts) != 3 or not parts[0] or parts[1] not in ECOSYSTEMS:
        raise argparse.ArgumentTypeError(
            f"{text!r} is not <repository>:<ecosystem>:<YYYY-MM-DD>, the ecosystem one of {', '.join(ECOSYSTEMS)}"
        )
    try:
        gates_from = datetime.date.fromisoformat(parts[2])
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r}: {parts[2]!r} is not a YYYY-MM-DD date")
    return ReportFirst(parts[0], parts[1], gates_from)


def held(repository: str | None, entries: list[ReportFirst], today: datetime.date) -> dict[str, datetime.date]:
    """The ecosystems this repository still reports first, each with the day it starts to gate."""
    return {e.ecosystem: e.gates_from for e in entries if e.repository == repository and today < e.gates_from}


def run(
    root: Path,
    *,
    tracked: list[str] | None = None,
    npm_audit: Callable[[Path, Bundle], dict] = run_npm_audit,
    pip_audit: Callable[[Path, Bundle], dict] = run_pip_audit,
    pnpm_audit: Callable[[Path, Bundle], dict] = run_pnpm_audit,
    maven_audit: Callable[[Path, Bundle], dict] = run_maven_audit,
    repository: str | None = None,
    report_first: list[ReportFirst] = (),
    today: datetime.date | None = None,
) -> tuple[list[Bundle], list[Failure]]:
    failures = []
    try:
        entries = load_accepted(root / ACCEPTED_FILE)
    except MalformedFile as exc:
        failures.append(Failure("malformed", str(exc)))
        entries = []
    bundles = discover(root, git_tracked(root) if tracked is None else tracked)
    audits = {
        "npm": (npm_audit, npm_findings),
        "pnpm": (pnpm_audit, pnpm_findings),
        "pypi": (pip_audit, pip_findings),
        "maven": (maven_audit, maven_findings),
    }
    findings: dict[tuple[str, str, str, str], Finding] = {}
    for bundle in bundles:
        audit_bundle, findings_in = audits[bundle.ecosystem]
        try:
            found = findings_in(bundle, audit_bundle(root, bundle))
        except AuditError as exc:
            failures.append(Failure("error", f"{bundle.source}: {exc}", ecosystem=bundle.ecosystem))
            continue
        except (KeyError, TypeError, AttributeError, ValueError) as exc:
            if bundle.ecosystem not in ("pnpm", "maven"):
                raise
            message = f"{bundle.source}: its report has an unexpected shape ({type(exc).__name__}: {exc})"
            failures.append(Failure("error", _one_line(message)[:600], ecosystem=bundle.ecosystem))
            continue
        for finding in found:
            findings.setdefault((finding.ecosystem, finding.bundle, finding.package, finding.id), finding)
    failures += judge(list(findings.values()), entries)
    failures = [
        dataclasses.replace(failure, message=_plain(failure.message))
        if failure.ecosystem in ("pnpm", "maven")
        else failure
        for failure in failures
    ]
    holding = held(repository, list(report_first), today or datetime.datetime.now(datetime.timezone.utc).date())
    return bundles, [
        dataclasses.replace(
            failure,
            gating=False,
            message=f"{failure.message} Reported only: from {holding[failure.ecosystem]} it fails the build.",
        )
        if failure.ecosystem in holding
        else failure
        for failure in failures
    ]


# --- The report --------------------------------------------------------------


def report(bundles: list[Bundle], failures: list[Failure], report_only: bool) -> int:
    gating = [failure for failure in failures if failure.gating]
    print("Bundles audited: " + (", ".join(b.source for b in bundles) or "none"))
    for failure in failures:
        level = "warning" if report_only or not failure.gating else "error"
        print(f"::{level} title=Dependency audit ({failure.kind})::{failure.message}")
        if not failure.gating and os.environ.get("TF_BUILD"):
            # Azure Pipelines shows a warning line in the step's log; the step's result stays as it is.
            print(f"##[warning]Dependency audit ({failure.kind}): {_plain(failure.message)}")
    if not failures:
        print("  OK: every finding is accepted")
    elif report_only:
        print(f"{len(failures)} failure(s), reported only: this audit does not fail the build.")
    elif not gating:
        print(f"{len(failures)} failure(s), reported only until the date each names.")
    elif len(gating) < len(failures):
        held_back = len(failures) - len(gating)
        print(f"Dependency audit failed: {len(gating)} failure(s) above, and {held_back} reported only.")
    else:
        print(f"Dependency audit failed: {len(gating)} failure(s) above.")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        lines = ["## Dependency audit", ""]
        lines.append("Bundles: " + (", ".join(f"`{b.source}`" for b in bundles) or "none"))
        lines.append("")
        if failures:
            if report_only:
                lines += ["Reported only: these do not fail the build.", ""]
            lines += [
                f"- **{failure.kind}**{'' if failure.gating else ' (reported only)'}: {failure.message}"
                for failure in failures
            ]
        else:
            lines.append("Every finding is accepted.")
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    return 0 if report_only or not gating else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="the repo checkout (default: here)")
    parser.add_argument("--report-only", action="store_true", help="report every failure and exit 0")
    parser.add_argument("--repository", help="the repository's name, which --report-first entries are matched to")
    parser.add_argument(
        "--report-first",
        type=report_first_entry,
        action="append",
        default=[],
        metavar="REPOSITORY:ECOSYSTEM:DATE",
        help="report that repository's failures in that ecosystem as warnings before DATE (YYYY-MM-DD, "
        "a UTC day); from DATE on they fail the build",
    )
    args = parser.parse_args(argv)
    if args.report_first and not args.repository:
        parser.error("--report-first needs --repository, the name its entries are matched to")
    bundles, failures = run(args.root.resolve(), repository=args.repository, report_first=args.report_first)
    return report(bundles, failures, args.report_only)


if __name__ == "__main__":
    sys.exit(main())
