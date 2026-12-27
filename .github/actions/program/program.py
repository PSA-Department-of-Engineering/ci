"""A program's checks: its contract, its parts, its pins, and the proof its system tests left.

A program is the repository over a project's parts. Each part is a git submodule at
parts/<name>, declared in .gitmodules with its url and its source branch; its pin is the
commit the program records for it (the submodule's gitlink). A repository is a program
when its .gitmodules has at least one path under parts/.

  parts     the parts and their pins, as JSON.
  contract  the program's own files: its parts in .gitmodules, tests/system/, intent.yaml,
            no image or chart, and a caller that triggers on push and workflow_dispatch.
  checkout  each part cloned with its full history into parts/<name>, from the repository
            its url names on the server the program runs on, read with PARTS_READ_TOKEN.
  pins      every part is set at its pin, after checking that the pin is on the part's
            source branch and that its earlier pins on a source branch are its ancestors.
  proof     the system tests' proof, tests/system/proof/proof.json (format version 2) and
            junit.xml: once any part has moved, it must name exactly the pins and record a
            passing run. When it matches the pins, the run publishes it.

A part's earlier pins are every pin a commit reachable from HEAD recorded for it under
its name, through every parent. Its source branches are every branch .gitmodules named
for it in those commits. An earlier pin on one of its source branches must be an
ancestor of its pin. A part has moved when its history holds more than one pin, removed
since or not. Both checks read the commit and the commits it reaches, so a run of a
commit gets the same pin and proof verdict whatever started it: a push, a pull request,
or a dispatch. The system tests themselves run on the line that moves the pins, where
the entry environment is reachable; nothing here calls an environment.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

PARTS_DIR = "parts/"
PROOF_DIR = "tests/system/proof"
#: The one proof.json format read. Its parts are [commit, name] pairs: no commit is the value
#: of a key, and a part's name ends its pair, so a name such as shop-api never reads to the
#: secrets scan as a key assigned a credential.
PROOF_VERSION = 2
SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
#: A part's name is its folder under parts/ and the <PART> of SYSTEM_URL_<PART>.
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")
RESERVED = {"self", "none"}
#: An owner or a repository name on the server.
SEGMENT = re.compile(r"[A-Za-z0-9_.-]+")
#: Files a deployable app ships from; a program ships nothing.
SHIPPED = ("Dockerfile", "devops/Dockerfile", "devops/docker-compose.yml", "k8s/Chart.yaml", "k8s/helm/Chart.yaml", "docs/Dockerfile")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
#: The runner acts on a line that starts with "::" (a workflow command) or with "##[" (the
#: older form). Both are broken wherever they occur, so no text read from a proof or a
#: .gitmodules acts on the run, whatever starts the line it lands in.
COMMAND = re.compile(r"#{2,}(?=\s*\[)")


class HistoryError(Exception):
    """The program's history cannot be read in full."""


def clean(text: str) -> str:
    """One inert line: text read from a proof or .gitmodules never acts as a workflow command."""
    text = COMMAND.sub("#", CONTROL.sub(" ", text))
    while "::" in text:
        text = text.replace("::", ": :")
    return text


def annotate(problem: str) -> None:
    """An error annotation on the run, and the same line on stderr."""
    line = clean(problem)
    print("::error::" + line.replace("%", "%25"))
    print(f"ERROR: {line}", file=sys.stderr)


def part_name_ok(name: str) -> bool:
    return bool(NAME.fullmatch(name)) and name.casefold() not in RESERVED


def declared_parts(listing: str) -> list[dict]:
    """The parts in `git config --null --list` output of a .gitmodules: submodules whose
    path is under parts/, sorted by name. Git's own reader is the one that decides what
    a .gitmodules declares, so no spelling git accepts hides a part."""
    modules: dict[str, dict] = {}
    for entry in listing.split("\0"):
        key, _, value = entry.partition("\n")
        if not key.startswith("submodule."):
            continue
        subsection, _, variable = key[len("submodule."):].rpartition(".")
        if subsection:
            modules.setdefault(subsection, {})[variable] = value
    parts = []
    for module in modules.values():
        path = module.get("path", "").rstrip("/")
        if path.startswith(PARTS_DIR) and len(path) > len(PARTS_DIR):
            parts.append({"name": path[len(PARTS_DIR):], "path": path,
                          "url": module.get("url") or None, "branch": module.get("branch") or None})
    return sorted(parts, key=lambda part: part["name"])


def parts_in_file(gitmodules: Path) -> list[dict]:
    """The parts a .gitmodules file declares; none when git cannot read it."""
    if not gitmodules.is_file():
        return []
    listing = git(gitmodules.parent, "config", "--no-includes", "--file", str(gitmodules), "--null", "--list", check=False)
    return declared_parts(listing.stdout) if listing.returncode == 0 else []


class UnreadableGitmodules(HistoryError):
    """A .gitmodules version that git's config reader cannot parse."""


def parts_in_blob(root: Path, blob: str) -> list[dict]:
    """The parts a .gitmodules blob of the program declares, read as git's submodule code
    reads it: no include is followed, so nothing outside the blob can change it."""
    where = blob[:12] if SHA.fullmatch(blob) else blob
    if git(root, "cat-file", "-e", blob, check=False).returncode != 0:
        raise HistoryError(f"the program's history lacks .gitmodules at {where}")
    listing = git(root, "config", "--no-includes", "--blob", blob, "--null", "--list", check=False)
    if listing.returncode != 0:
        raise UnreadableGitmodules(f"git cannot read .gitmodules at {where}: {listing.stderr.strip()}")
    return declared_parts(listing.stdout)


def is_program(root: Path) -> bool:
    """The one test: the checkout's .gitmodules has a path under parts/."""
    return bool(parts_in_file(root / ".gitmodules"))


def repository_name(url: str) -> str:
    """The repository a submodule url names: its last path segment, without .git."""
    name = url.rstrip("/").replace("\\", "/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    return name.removesuffix(".git")


def git(cwd: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, check=check, text=True, capture_output=True)


def has_commit(root: Path, rev: str) -> bool:
    return bool(rev) and git(root, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}", check=False).returncode == 0


def is_ancestor(root: Path, older: str, newer: str) -> bool:
    return git(root, "merge-base", "--is-ancestor", older, newer, check=False).returncode == 0


def pins_at(root: Path, rev: str) -> dict[str, str]:
    """Every gitlink under parts/ at a commit, at any depth, by its path after parts/."""
    listing = git(root, "ls-tree", "-r", "-z", rev, "--", PARTS_DIR, check=False)
    pins = {}
    for entry in listing.stdout.split("\0"):
        meta, _, path = entry.partition("\t")
        fields = meta.split()
        if len(fields) == 3 and fields[0] == "160000" and path.startswith(PARTS_DIR):
            pins[path[len(PARTS_DIR):]] = fields[2]
    return pins


def parts_at(root: Path, rev: str = "HEAD") -> list[dict]:
    """The parts and their pins at a commit of the program; HistoryError when git cannot
    read the commit's .gitmodules."""
    if git(root, "cat-file", "-e", f"{rev}:.gitmodules", check=False).returncode != 0:
        return []
    parts = parts_in_blob(root, f"{rev}:.gitmodules")
    pins = pins_at(root, rev)
    return [{**part, "pin": pins.get(part["name"])} for part in parts]


def pin_history(root: Path) -> dict[str, set[str]]:
    """Every pin a commit reachable from HEAD recorded for each part, through every parent.

    One git log over parts/, with full history (no side of a merge is simplified away)
    and each merge compared with each of its parents."""
    if git(root, "rev-parse", "--is-shallow-repository").stdout.strip() == "true":
        raise HistoryError("the program's checkout is shallow; its pins are judged over its full history")
    log = git(root, "-c", "log.diffMerges=separate", "log", "--full-history", "-m", "--root", "--raw", "--no-abbrev",
              "--no-renames", "--ignore-submodules=none", "--format=", "HEAD", "--", PARTS_DIR, check=False)
    if log.returncode != 0:
        raise HistoryError(f"the program's history cannot be read: {log.stderr.strip()}")
    history: dict[str, set[str]] = {}
    for line in log.stdout.splitlines():
        if not line.startswith(":") or line.startswith("::"):
            continue
        meta, _, path = line.partition("\t")
        fields = meta[1:].split()
        name = path[len(PARTS_DIR):] if path.startswith(PARTS_DIR) else ""
        if len(fields) < 4 or not name or "/" in name:
            continue
        for mode, sha in ((fields[0], fields[2]), (fields[1], fields[3])):
            if mode == "160000" and SHA.fullmatch(sha) and sha.strip("0"):
                history.setdefault(name, set()).add(sha)
    return history


def branch_history(root: Path) -> dict[str, set[str]]:
    """Every source branch .gitmodules named for each part in a commit reachable from HEAD.

    Each distinct version of .gitmodules is read once, by git's own reader."""
    log = git(root, "-c", "log.diffMerges=separate", "log", "--full-history", "-m", "--root", "--raw", "--no-abbrev",
              "--no-renames", "--format=", "HEAD", "--", ".gitmodules", check=False)
    if log.returncode != 0:
        raise HistoryError(f"the program's history cannot be read: {log.stderr.strip()}")
    blobs = set()
    for line in log.stdout.splitlines():
        meta, _, path = line.partition("\t")
        fields = meta[1:].split()
        if line.startswith(":") and not line.startswith("::") and path == ".gitmodules" and len(fields) >= 4:
            # Only a regular file is a .gitmodules git reads; any other entry at that path declares nothing.
            blobs.update(sha for mode, sha in ((fields[0], fields[2]), (fields[1], fields[3]))
                         if mode in {"100644", "100755"} and SHA.fullmatch(sha) and sha.strip("0"))
    branches: dict[str, set[str]] = {}
    for blob in sorted(blobs):
        try:
            parts = parts_in_blob(root, blob)
        except UnreadableGitmodules as exc:
            # Git's submodule code cannot read this version either, so it names no part and
            # no branch: what it could hide, a readable version could equally leave unnamed.
            print(clean(f"{exc}; that version declares no part"))
            continue
        for part in parts:
            if part["branch"]:
                branches.setdefault(part["name"], set()).add(part["branch"])
    return branches


def earlier_pins(history: dict[str, set[str]], pins: dict[str, str]) -> dict[str, set[str]]:
    """Each pinned part's earlier pins: what its history holds besides its pin now."""
    return {name: history.get(name, set()) - {pin} for name, pin in pins.items() if history.get(name, set()) - {pin}}


def moved_parts(history: dict[str, set[str]]) -> list[str]:
    """The parts that have had more than one pin, including parts removed since."""
    return sorted(name for name, recorded in history.items() if len(recorded) > 1)


def name_rule() -> str:
    return f"a part's name is its folder under parts/: letters, digits, '_' or '-', starting with a letter or digit, and none of {', '.join(sorted(RESERVED))}"


def triggers(document: object) -> set[str]:
    """The events a workflow file triggers on. YAML 1.1 reads the key `on` as true."""
    if not isinstance(document, dict):
        return set()
    on = document.get("on", document.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(event) for event in on}
    if isinstance(on, dict):
        return {str(event) for event in on}
    return set()


def check_contract(root: Path, caller: str = "") -> list[str]:
    """The program's own files: its parts, its system tests, its claims, nothing shipped, and
    the caller this run came from. Prints each check that passes."""
    problems: list[str] = []

    def record(name: str, condition: bool, detail: str) -> None:
        if condition:
            print(clean(f"PASS {name}: {detail}"))
        else:
            problems.append(f"{name}: {detail}")

    parts = parts_in_file(root / ".gitmodules")
    record("program/parts", bool(parts), ".gitmodules declares at least one part under parts/")
    for part in parts:
        record(f"program/part-{part['name']}", part_name_ok(part["name"]) and bool(part["url"]) and bool(part["branch"]),
               f"{part['path']}: {name_rule()}, with a url and a source branch in .gitmodules")
    system, proof = root / "tests/system", root / PROOF_DIR
    tests = [path for path in system.rglob("*") if path.is_file() and proof not in path.parents] if system.is_dir() else []
    record("program/system-tests", bool(tests), f"tests/system/ holds the tests that cross the parts, beside {PROOF_DIR}/")
    record("program/intent", (root / "intent.yaml").is_file(), "intent.yaml holds the claims about the whole system")
    shipped = [path for path in SHIPPED if (root / path).exists()]
    record("program/ships-nothing", not shipped, "a program builds no image and no chart" + (f": remove {', '.join(shipped)}" if shipped else ""))
    # The caller is the workflow this run started from (github.workflow_ref, owner/repo/<path>@<ref>).
    # The merge of a program's ticket reads its runs on the pin commit and queues one where none
    # ran, so the caller runs on push and takes workflow_dispatch.
    path = caller.split("@", 1)[0].split("/", 2)[-1] if caller else ""
    if path:
        try:
            import yaml  # noqa: PLC0415 - the workflow installs it; the other operations stay stdlib only
            document = yaml.safe_load((root / path).read_text(encoding="utf-8"))
        except (OSError, ValueError, ImportError) as exc:
            problems.append(f"ci/caller: {path} cannot be read: {exc}")
        else:
            events = triggers(document)
            missing = sorted({"push", "workflow_dispatch"} - events)
            record("ci/caller", not missing, f"{path} runs on push and takes workflow_dispatch"
                   + (f": add {' and '.join(missing)}" if missing else ""))
    return problems


def part_remote(url: str, server: str, repository: str) -> str | None:
    """The repository a part's url names on the server the program runs on, as a URL with no
    credential, or None when it names none there. A relative url resolves against the
    program's own repository, as git resolves it (``../shop-bff`` beside ``owner/shop``)."""
    url, server = (url or "").strip(), server.rstrip("/")
    host = urllib.parse.urlsplit(server).netloc
    if url.startswith(("./", "../")):
        segments = repository.strip("/").split("/")
        for segment in url.split("/"):
            if segment in ("", "."):
                continue
            if segment == "..":
                if not segments:
                    return None
                segments.pop()
            else:
                segments.append(segment)
        path = "/".join(segments)
    else:
        ssh = re.fullmatch(r"(?:ssh://)?git@([^:/]+)[:/](.+)", url)
        if ssh:
            if not host or ssh.group(1).casefold() != host.casefold():
                return None
            path = ssh.group(2)
        elif url.casefold().startswith(server.casefold() + "/"):
            path = url[len(server) + 1:]
        else:
            return None
    segments = path.strip("/").removesuffix(".git").split("/")
    if len(segments) != 2 or not all(SEGMENT.fullmatch(s) and s not in (".", "..") for s in segments):
        return None
    return f"{server}/{segments[0]}/{segments[1]}"


def checkout_parts(root: Path, server: str, repository: str, token: str) -> list[str]:
    """Clone each part with its full history into parts/<name>, every branch under origin/.

    The token goes to git as a header for the server alone, through the environment, so it
    is never in a command line, a remote url or a file the run leaves behind."""
    try:
        parts = parts_at(root)
    except HistoryError as exc:
        return [str(exc)]
    if not parts:
        return ["not a program: .gitmodules declares no path under parts/"]
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    if token:
        header = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0=f"http.{server.rstrip('/')}/.extraheader",
                   GIT_CONFIG_VALUE_0=f"AUTHORIZATION: basic {header}")
    problems = []
    for part in parts:
        name = part["name"]
        if not part_name_ok(name) or not part["url"]:
            continue  # the pins check names it
        remote = part_remote(part["url"], server, repository)
        if not remote:
            problems.append(f"{name}: its url {part['url']} names no repository on {server}, the server this program runs on")
            continue
        target = root / part["path"]
        if target.exists() and any(target.iterdir()):
            problems.append(f"{name}: {part['path']} is not empty before its checkout")
            continue
        done = subprocess.run(["git", "clone", "--quiet", "--no-checkout", "--", remote, str(target)],
                              env=env, text=True, capture_output=True, check=False)
        if done.returncode != 0:
            why = (done.stderr.strip().splitlines() or ["git clone failed"])[-1]
            access = "PARTS_READ_TOKEN must read it" if token else "no PARTS_READ_TOKEN reached the run"
            problems.append(f"{name}: {remote} could not be cloned ({access}): {why}")
            continue
        print(clean(f"{name}: cloned {remote} into {part['path']}"))
    return problems


def check_pins(root: Path) -> list[str]:
    """Set every part at its pin, refusing a pin off its source branch or behind an earlier pin."""
    try:
        parts = parts_at(root)
    except HistoryError as exc:
        return [str(exc)]
    if not parts:
        return ["not a program: .gitmodules declares no path under parts/"]
    try:
        earlier = earlier_pins(pin_history(root), {part["name"]: part["pin"] for part in parts if part["pin"]})
        named = branch_history(root)
    except HistoryError as exc:
        return [str(exc)]
    declared = {part["name"] for part in parts}
    problems = [f"parts/{name}: a gitlink under parts/ that .gitmodules does not declare as a part" for name in sorted(set(pins_at(root, "HEAD")) - declared)]
    for part in parts:
        name, branch, pin = part["name"], part["branch"], part["pin"]
        checkout = root / part["path"]
        if not part_name_ok(name):
            problems.append(f"{name}: {name_rule()}")
            continue
        if not branch or not part["url"]:
            problems.append(f"{name}: .gitmodules gives the part no {'branch' if not branch else 'url'}")
            continue
        if not pin:
            problems.append(f"{name}: the program records no pin at {part['path']}")
            continue
        if not (checkout / ".git").exists():
            problems.append(f"{name}: {part['path']} is not checked out; the checkout of the parts says why")
            continue
        origin = git(checkout, "remote", "get-url", "origin", check=False).stdout.strip()
        if repository_name(origin).casefold() != repository_name(part["url"]).casefold():
            problems.append(f"{name}: {part['path']} holds {repository_name(origin) or 'no repository'}, .gitmodules names {repository_name(part['url'])}")
            continue
        # A full clone holds every branch under origin/.
        tracking = f"refs/remotes/origin/{branch}"
        if not has_commit(checkout, tracking):
            problems.append(f"{name}: its source branch {branch} is not in the checkout of {part['path']}")
            continue
        if not has_commit(checkout, pin) or not is_ancestor(checkout, pin, tracking):
            problems.append(f"{name}: pin {pin[:7]} is not on {branch}")
            continue
        # An earlier pin judged is one on a branch .gitmodules ever named as this part's
        # source branch, while the part still has that branch. A pin taken from a branch the
        # program never named (a commit the part then merged by squash or rebase) is on none
        # of them, and is reported and not judged.
        sources = sorted(named.get(name, set()) | {branch})
        tips = [f"refs/remotes/origin/{source}" for source in sources if has_commit(checkout, f"refs/remotes/origin/{source}")]
        on_branch = {old for old in earlier.get(name, ()) if has_commit(checkout, old) and any(is_ancestor(checkout, old, tip) for tip in tips)}
        behind = sorted(old for old in on_branch if not is_ancestor(checkout, old, pin))
        if behind:
            problems.append(f"{name}: pin {pin[:7]} is not ahead of its earlier pin {', '.join(old[:7] for old in behind)}; a pin moves forward only")
            continue
        off = sorted(old[:7] for old in earlier.get(name, set()) - on_branch)
        if off:
            print(clean(f"{name}: earlier pin {', '.join(off)} is on none of {', '.join(sources)} and is not judged"))
        git(checkout, "checkout", "--quiet", "--detach", pin)
        ahead = git(checkout, "rev-list", "--count", f"{pin}..{tracking}").stdout.strip()
        moved = f", {len(earlier[name])} earlier pin(s)" if name in earlier else ", never moved"
        print(clean(f"{name}: pinned at {pin[:7]} on {branch}, {ahead} commit(s) behind its tip{moved}"))
    return problems


def junit_cases(path: Path) -> list[tuple[str, str]]:
    """(name, outcome) of each test case in a JUnit report."""
    try:
        tree = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return []
    cases = []
    for case in tree.iter("testcase"):
        outcome = ("failed" if case.find("failure") is not None or case.find("error") is not None
                   else "skipped" if case.find("skipped") is not None else "passed")
        label = ".".join(part for part in (case.get("classname"), case.get("name")) if part)
        cases.append((clean(label or "(unnamed)"), outcome))
    return cases


def junit_verdict(path: Path) -> tuple[int, list[str]]:
    """Executed tests in a JUnit report, and why it is not a pass."""
    try:
        tree = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as exc:
        return 0, [f"{path.name}: {exc}"]
    if tree.tag not in {"testsuite", "testsuites"}:
        return 0, [f"{path.name}: not a JUnit testsuite or testsuites document"]
    cases = list(tree.iter("testcase"))
    executed = [case for case in cases if case.find("skipped") is None]
    problems = []
    failed = any(case.find("failure") is not None or case.find("error") is not None for case in cases)
    try:
        failed |= any(int(suite.get(key) or "0") > 0 for suite in tree.iter() if suite.tag in {"testsuite", "testsuites"} for key in ("errors", "failures"))
    except ValueError:
        problems.append(f"{path.name}: a suite's failure or error count is not a number")
    if not executed:
        problems.append(f"{path.name}: the run executed no tests")
    if failed:
        problems.append(f"{path.name}: the run has failures or errors")
    return len(executed), problems


def proven_pins(entries: object) -> dict[str, str] | None:
    """A proof's parts by name, from its [full commit sha, part name] pairs; None unless every
    entry is such a pair and each name comes once."""
    if not isinstance(entries, list):
        return None
    proven: dict[str, str] = {}
    for entry in entries:
        if not (isinstance(entry, list) and len(entry) == 2 and all(isinstance(value, str) for value in entry)):
            return None
        sha, name = entry
        if not SHA.fullmatch(sha) or not part_name_ok(name) or name in proven:
            return None
        proven[name] = sha
    return proven


def read_proof(root: Path, pins: dict[str, str]) -> tuple[dict | None, list[str]]:
    """The proof at HEAD and why it does not prove these pins (empty when it does)."""
    proof_path, report = root / PROOF_DIR / "proof.json", root / PROOF_DIR / "junit.xml"
    if not proof_path.is_file():
        return None, [f"no {PROOF_DIR}/proof.json"]
    try:
        proof = json.loads(proof_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, [f"{PROOF_DIR}/proof.json: {exc}"]
    if not isinstance(proof, dict):
        return None, [f"{PROOF_DIR}/proof.json is not an object"]
    if type(proof.get("version")) is not int or proof["version"] != PROOF_VERSION:
        return None, [f'{PROOF_DIR}/proof.json is not format version {PROOF_VERSION} ("version": {PROOF_VERSION}), the only version read']
    problems = []
    proven = proven_pins(proof.get("parts"))
    if proven is None:
        problems.append("proof.json parts is not a list of [full commit sha, part name] pairs naming each part once")
    elif proven != pins:
        for name in sorted(set(proven) | set(pins)):
            if proven.get(name) != pins.get(name):
                problems.append(f"proof ran {name} at {(proven.get(name) or 'nothing')[:7]}, the pin is {(pins.get(name) or 'absent')[:7]}")
    if not report.is_file():
        problems.append(f"no {PROOF_DIR}/junit.xml")
    else:
        executed, report_problems = junit_verdict(report)
        problems += report_problems
        if not report_problems:
            print(clean(f"{PROOF_DIR}/junit.xml: {executed} executed; {title(proof)}"))
    return proof, problems


def check_proof(root: Path) -> tuple[list[str], dict | None]:
    """Problems that fail the run, and the proof to publish when it proves the pins."""
    try:
        parts = parts_at(root)
    except HistoryError as exc:
        return [str(exc)], None
    if not parts:
        return ["not a program: .gitmodules declares no path under parts/"], None
    pins = {part["name"]: part["pin"] for part in parts if part["pin"]}
    try:
        moved = moved_parts(pin_history(root))
    except HistoryError as exc:
        return [str(exc)], None
    proof, problems = read_proof(root, pins)
    if moved:
        print(clean(f"Parts that have moved: {', '.join(moved)}"))
        return [f"pins moved without a proof of them: {problem}" for problem in problems], None if problems else proof
    if problems:
        print(clean("No part has moved, and there is no system-test proof of these pins: " + "; ".join(problems)))
        return [], None
    return [], proof


def title(proof: dict) -> str:
    """The published test run's title: where and when the suite ran."""
    environment = proof.get("environment") if isinstance(proof.get("environment"), str) and proof["environment"].strip() else "an unnamed environment"
    finished = proof.get("finished_at") if isinstance(proof.get("finished_at"), str) and proof["finished_at"].strip() else "an unrecorded time"
    return clean(f"System tests against {environment} at {finished}")[:240]


def summary(root: Path, proof: dict) -> str:
    """The proof as the run's summary: where and when, each pin, and each test's outcome."""
    cases = junit_cases(root / PROOF_DIR / "junit.xml")
    counts = {outcome: sum(1 for _, seen in cases if seen == outcome) for outcome in ("passed", "failed", "skipped")}
    pins = proven_pins(proof.get("parts")) or {}
    cell = lambda text: text.replace("|", "\\|").replace("`", "'")  # noqa: E731
    lines = [f"### {cell(title(proof))}", "",
             f"{counts['passed']} passed, {counts['failed']} failed, {counts['skipped']} skipped. "
             + "Pins: " + ", ".join(f"{cell(clean(name))} `{sha[:7]}`" for name, sha in sorted(pins.items())), "",
             "| Test | Outcome |", "| --- | --- |"]
    lines += [f"| {cell(label)} | {outcome} |" for label, outcome in cases[:500]]
    if len(cases) > 500:
        lines.append(f"| {len(cases) - 500} more in junit.xml | |")
    return "\n".join(lines) + "\n"


def publish(root: Path, proof: dict) -> None:
    """Hand the proof to the run: its report path and title as step outputs, its summary on the run."""
    report = (root / PROOF_DIR / "junit.xml").as_posix()
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write(f"report={report}\ntitle={title(proof)}\n")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.write(summary(root, proof))
    print(clean(f"Publishing {report}: {title(proof)}"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("operation", choices=("parts", "contract", "checkout", "pins", "proof"))
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--caller", default=os.environ.get("PROGRAM_CALLER", ""), help="contract: the caller's workflow ref")
    parser.add_argument("--server", default=os.environ.get("GITHUB_SERVER_URL", "https://github.com"), help="checkout: the server the program runs on")
    parser.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY", ""), help="checkout: the program's owner/name")
    args = parser.parse_args()
    root = args.root.resolve()
    if args.operation == "parts":
        try:
            parts = parts_at(root)
        except HistoryError as exc:
            print(f"ERROR: {clean(str(exc))}", file=sys.stderr)
            return 4
        print(clean(json.dumps({"program": bool(parts), "parts": parts})))
        return 0 if parts else 3
    if args.operation == "contract":
        problems = check_contract(root, args.caller)
    elif args.operation == "checkout":
        problems = checkout_parts(root, args.server, args.repository, os.environ.get("PARTS_READ_TOKEN", ""))
    elif args.operation == "pins":
        problems = check_pins(root)
    else:
        problems, proof = check_proof(root)
        if proof is not None:
            publish(root, proof)
    for problem in problems:
        annotate(problem)
    return int(bool(problems))


if __name__ == "__main__":
    raise SystemExit(main())
