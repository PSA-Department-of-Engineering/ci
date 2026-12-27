"""A program's pins and proof, on throwaway repositories: the shop over frontend, bff, cart-service."""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[1]
SCRIPT = ROOT / ".github/actions/program/program.py"
spec = importlib.util.spec_from_file_location("program", SCRIPT)
program = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = program
spec.loader.exec_module(program)

PARTS = ("bff", "cart-service", "frontend")


def gitmodules(names):
    return "".join(f'[submodule "parts/{name}"]\n\tpath = parts/{name}\n\turl = ../{name}\n\tbranch = master\n' for name in names)


GITMODULES = gitmodules(PARTS)
#: gitleaks' generic-api-key rule: a secret word, up to 20 name characters, an assignment mark, then a value.
GENERIC_SECRET = re.compile(
    r"""(?i)[\w.-]{0,50}?(?:access|auth|(?-i:[Aa]pi|API)|credential|creds|key|passw(?:or)?d|secret|token)"""
    r"""(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}"""
    r"""([\w.=-]{10,150}|[a-z0-9][a-z0-9+/]{11,}={0,3})(?:[\x60'"\s;]|\\[nr]|$)""")


def git(cwd, *args):
    return subprocess.run(["git", "-c", "commit.gpgsign=false", *args], cwd=cwd, text=True, capture_output=True, check=True).stdout.strip()


def new_repo(path):
    path.mkdir(parents=True)
    git(path, "init", "-q", "-b", "master")
    git(path, "config", "user.name", "Test")
    git(path, "config", "user.email", "test@example.invalid")
    return path


def commit(repo, message, name="file.txt"):
    (repo / name).write_text(message)
    git(repo, "add", name)
    git(repo, "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


def set_pins(shop, pins, message):
    for name, sha in pins.items():
        git(shop, "update-index", "--add", "--cacheinfo", f"160000,{sha},parts/{name}")
    git(shop, "commit", "-q", "--allow-empty", "-m", message)
    return git(shop, "rev-parse", "HEAD")


def make_shop(tmp_path, names=PARTS):
    """The program, its part remotes (two commits each on master), pinned at the first."""
    remotes = {name: new_repo(tmp_path / "remotes" / name) for name in names}
    history = {name: [commit(repo, f"feat: {name} one"), commit(repo, f"feat: {name} two")] for name, repo in remotes.items()}
    root = new_repo(tmp_path / "shop")
    (root / ".gitmodules").write_text(gitmodules(names))
    git(root, "add", ".gitmodules")
    set_pins(root, {name: shas[0] for name, shas in history.items()}, "feat: pin the parts")
    for name, repo in remotes.items():
        git(tmp_path, "clone", "-q", str(repo), str(root / "parts" / name))
    return {"root": root, "remotes": remotes, "history": history}


@pytest.fixture
def shop(tmp_path):
    """The shop over frontend, bff and cart-service."""
    return make_shop(tmp_path)


def proof_pairs(pins):
    return [[pins[name], name] for name in sorted(pins)]


def write_proof(root, pins, failures=0, environment="dev"):
    proof = root / program.PROOF_DIR
    proof.mkdir(parents=True, exist_ok=True)
    (proof / "proof.json").write_text(json.dumps(
        {"version": 2, "environment": environment, "finished_at": "2026-11-28T10:00:00Z", "parts": proof_pairs(pins)}))
    case = '<testcase name="cart shows its items"><failure message="no"/></testcase>' if failures else '<testcase name="cart shows its items"/>'
    (proof / "junit.xml").write_text(f'<testsuite name="system" tests="1" failures="{failures}">{case}</testsuite>')
    git(root, "add", program.PROOF_DIR)


def test_gitmodules_parts_are_the_paths_under_parts(tmp_path):
    (tmp_path / ".gitmodules").write_text(GITMODULES + '[submodule "vendor/lib"]\n\tpath = vendor/lib\n\turl = ../lib\n')
    parts = program.parts_in_file(tmp_path / ".gitmodules")
    assert [part["name"] for part in parts] == ["bff", "cart-service", "frontend"]
    assert parts[0] == {"name": "bff", "path": "parts/bff", "url": "../bff", "branch": "master"}


def test_gitmodules_is_read_the_way_git_reads_it(tmp_path):
    (tmp_path / ".gitmodules").write_text(
        '[Submodule "parts/bff"]\n\tpath = parts/bff\n\turl = ../bff\n\tbranch = master\n'
        '[submodule "parts/cart-service"] ; a note\n\tPath = parts/cart-service\n\turl = ../cart-service\n\tbranch = master\n')
    assert [part["name"] for part in program.parts_in_file(tmp_path / ".gitmodules")] == ["bff", "cart-service"]
    assert program.is_program(tmp_path)


def test_a_header_spelled_another_way_hides_no_part(shop):
    root, bff = shop["root"], shop["history"]["bff"]
    text = (root / ".gitmodules").read_text().replace('[submodule "parts/bff"]', '[Submodule "parts/bff"] ; as git allows')
    (root / ".gitmodules").write_text(text)
    git(root, "add", ".gitmodules")
    set_pins(root, {"bff": bff[1]}, "chore(pins): move bff")
    set_pins(root, {"bff": bff[0]}, "chore(pins): move bff back")
    assert program.check_pins(root) == [f"bff: pin {bff[0][:7]} is not ahead of its earlier pin {bff[1][:7]}; a pin moves forward only"]


def test_a_gitlink_not_declared_as_a_part_is_refused(shop):
    root = shop["root"]
    set_pins(root, {"stray": shop["history"]["bff"][0], "group/nested": shop["history"]["bff"][0]}, "chore: stray gitlinks")
    assert program.check_pins(root) == ["parts/group/nested: a gitlink under parts/ that .gitmodules does not declare as a part",
                                        "parts/stray: a gitlink under parts/ that .gitmodules does not declare as a part"]


def test_an_include_in_gitmodules_is_not_followed(shop, tmp_path):
    root = shop["root"]
    override = tmp_path / "override.cfg"
    override.write_text('[submodule "parts/bff"]\n\tbranch = elsewhere\n')
    with (root / ".gitmodules").open("a") as gitmodules:
        gitmodules.write(f"[include]\n\tpath = {override.as_posix()}\n")
    git(root, "add", ".gitmodules")
    git(root, "commit", "-q", "-m", "chore: include a file")
    assert {part["name"]: part["branch"] for part in program.parts_at(root)}["bff"] == "master"
    assert {part["name"]: part["branch"] for part in program.parts_in_file(root / ".gitmodules")}["bff"] == "master"
    assert program.branch_history(root)["bff"] == {"master"}


def test_a_past_gitmodules_git_cannot_read_declares_nothing(shop):
    root = shop["root"]
    good = (root / ".gitmodules").read_text()
    (root / ".gitmodules").write_text(good + "<<<<<<< HEAD\n[submodule \"parts/x]\n")
    git(root, "add", ".gitmodules")
    git(root, "commit", "-q", "-m", "fix: a bad merge")
    assert program.check_pins(root)[0].startswith("git cannot read .gitmodules at ")
    (root / ".gitmodules").write_text(good)
    git(root, "add", ".gitmodules")
    git(root, "commit", "-q", "-m", "fix: repair .gitmodules")
    assert program.check_pins(root) == []
    assert program.check_proof(root)[0] == []


def test_a_repository_is_a_program_only_with_a_part(tmp_path):
    assert not program.is_program(tmp_path)
    (tmp_path / ".gitmodules").write_text('[submodule "vendor/lib"]\n\tpath = vendor/lib\n\turl = ../lib\n')
    assert not program.is_program(tmp_path)
    (tmp_path / ".gitmodules").write_text(GITMODULES)
    assert program.is_program(tmp_path)


def test_repository_name_reads_relative_and_hosted_urls():
    assert program.repository_name("../cart-service") == "cart-service"
    assert program.repository_name("https://github.com/owner/shop-bff") == "shop-bff"
    assert program.repository_name("git@github.com:owner/shop-bff.git") == "shop-bff"
    assert program.repository_name("https://example.invalid/shop/frontend.git/") == "frontend"


def test_pins_on_their_source_branches_are_checked_out_at_the_pins(shop):
    for name in PARTS:
        checkout = shop["root"] / "parts" / name
        git(checkout, "checkout", "-q", "--detach", "origin/master")
        git(checkout, "branch", "-q", "-D", "master")
    assert program.check_pins(shop["root"]) == []
    for name, shas in shop["history"].items():
        assert git(shop["root"] / "parts" / name, "rev-parse", "HEAD") == shas[0]


def test_a_pin_off_its_source_branch_is_refused(shop):
    bff = shop["remotes"]["bff"]
    git(bff, "checkout", "-q", "-b", "fix/elsewhere")
    stray = commit(bff, "fix: not merged")
    git(bff, "checkout", "-q", "master")
    git(shop["root"] / "parts/bff", "fetch", "-q", "origin", "fix/elsewhere")
    set_pins(shop["root"], {"bff": stray}, "chore(pins): move bff")
    problems = program.check_pins(shop["root"])
    assert problems == [f"bff: pin {stray[:7]} is not on master"]


def test_a_pin_moved_backward_is_refused(shop):
    root, history = shop["root"], shop["history"]
    set_pins(root, {"frontend": history["frontend"][1]}, "chore(pins): move frontend")
    set_pins(root, {"frontend": history["frontend"][0]}, "chore(pins): move frontend back")
    commit(root, "docs: a later commit hides nothing")
    problems = program.check_pins(root)
    assert problems == [f"frontend: pin {history['frontend'][0][:7]} is not ahead of its earlier pin {history['frontend'][1][:7]}; a pin moves forward only"]


def test_a_checkout_of_another_repository_is_refused(shop):
    git(shop["root"] / "parts/bff", "remote", "set-url", "origin", "../other-repository")
    problems = program.check_pins(shop["root"])
    assert problems == ["bff: parts/bff holds other-repository, .gitmodules names bff"]


def test_a_part_that_is_not_checked_out_names_its_resource(shop):
    shutil.rmtree(shop["root"] / "parts/cart-service")
    problems = program.check_pins(shop["root"])
    assert problems == ["cart-service: parts/cart-service is not checked out; the checkout of the parts says why"]


def test_moved_pins_need_a_proof_of_exactly_those_pins(shop):
    root, history = shop["root"], shop["history"]
    set_pins(root, {"bff": history["bff"][1]}, "chore(pins): move bff")
    problems, proof = program.check_proof(root)
    assert proof is None and problems == [f"pins moved without a proof of them: no {program.PROOF_DIR}/proof.json"]

    pins = {name: shas[0] for name, shas in history.items()} | {"bff": history["bff"][1]}
    stale = dict(pins, bff=history["bff"][0])
    write_proof(root, stale)
    git(root, "commit", "-q", "-m", "test(system): proof")
    problems, proof = program.check_proof(root)
    assert proof is None
    assert problems == [f"pins moved without a proof of them: proof ran bff at {history['bff'][0][:7]}, the pin is {history['bff'][1][:7]}"]

    write_proof(root, pins)
    git(root, "commit", "-q", "-m", "test(system): proof of the pins")
    problems, proof = program.check_proof(root)
    assert problems == [] and program.proven_pins(proof["parts"]) == pins


def test_a_later_commit_does_not_hide_an_unproven_move(shop):
    root, history = shop["root"], shop["history"]
    set_pins(root, {"bff": history["bff"][1]}, "chore(pins): move bff")
    commit(root, "docs: describe the shop")
    problems, proof = program.check_proof(root)
    assert proof is None and problems == [f"pins moved without a proof of them: no {program.PROOF_DIR}/proof.json"]


def test_a_pull_request_merge_commit_gets_the_branch_tips_verdict(shop):
    root, history = shop["root"], shop["history"]
    git(root, "checkout", "-q", "-b", "fix/41-voucher")
    pins = {name: shas[0] for name, shas in history.items()} | {"frontend": history["frontend"][1]}
    write_proof(root, pins)
    tip = set_pins(root, {"frontend": history["frontend"][1]}, "chore(pins): move frontend (#41)")
    branch = program.check_proof(root), program.check_pins(root)
    git(root, "checkout", "-q", "master")
    commit(root, "docs: meanwhile on master", name="NOTES.md")
    git(root, "checkout", "-q", "--detach")
    git(root, "merge", "-q", "--no-ff", "-m", "Merge pull request 41 from fix/41-voucher into master", tip)
    merged = program.check_proof(root), program.check_pins(root)
    assert branch == merged
    assert branch[0][0] == [] and program.proven_pins(branch[0][1]["parts"]) == pins and branch[1] == []


def test_environment_and_time_are_recorded_and_not_judged(shop):
    root, history = shop["root"], shop["history"]
    pins = {name: shas[1] for name, shas in history.items()}
    write_proof(root, pins)
    (root / program.PROOF_DIR / "proof.json").write_text(json.dumps({"version": 2, "parts": proof_pairs(pins)}))
    git(root, "add", program.PROOF_DIR)
    set_pins(root, pins, "chore(pins): move bff, cart-service, frontend")
    problems, proof = program.check_proof(root)
    assert problems == []
    assert program.title(proof) == "System tests against an unnamed environment at an unrecorded time"
    injected = {"environment": "dev\n::add-mask::x", "finished_at": "now"}
    assert "\n" not in program.title(injected) and "::" not in program.title(injected)
    assert program.clean("a\r\n::error::y ##[error]z") == "a  : :error: :y #[error]z"
    for text in (":::stop-commands::t", "::::x", "a::b::c", "#\t##[group]x", "#####[x]", "::set-output name=a::b"):
        cleaned = program.clean(text)
        assert "::" not in cleaned and "##[" not in cleaned and program.clean(cleaned) == cleaned, text


def test_a_part_name_is_a_folder_and_a_variable_suffix():
    assert program.part_name_ok("cart-service") and program.part_name_ok("cart_service")
    assert not any(map(program.part_name_ok, ("cart.service", "-cart", "self", "None", "cart/service")))


def test_proof_names_are_part_names_and_its_text_stays_inert(shop):
    root, history = shop["root"], shop["history"]
    pins = {name: shas[1] for name, shas in history.items()}
    write_proof(root, pins)
    (root / program.PROOF_DIR / "proof.json").write_text(json.dumps({
        "version": 2, "environment": "dev ::add-mask::released",
        "parts": proof_pairs(pins) + [[pins["bff"], "x::error::"]]}))
    git(root, "add", program.PROOF_DIR)
    set_pins(root, pins, "chore(pins): move bff, cart-service, frontend")
    result = subprocess.run([sys.executable, str(SCRIPT), "proof", "--root", str(root)],
                            text=True, capture_output=True, check=False)
    assert result.returncode == 1
    assert "proof.json parts is not a list of [full commit sha, part name] pairs naming each part once" in result.stdout
    for stream in (result.stdout, result.stderr):
        for line in stream.splitlines():
            rest = line.removeprefix("::error::")
            assert "::" not in rest and "##[" not in rest, line


def add_part(tmp_path, root, name):
    remote = new_repo(tmp_path / "remotes" / name)
    shas = [commit(remote, f"feat: {name} one"), commit(remote, f"feat: {name} two")]
    with (root / ".gitmodules").open("a") as gitmodules:
        gitmodules.write(f'[submodule "parts/{name}"]\n\tpath = parts/{name}\n\turl = ../{name}\n\tbranch = master\n')
    git(root, "add", ".gitmodules")
    git(tmp_path, "clone", "-q", str(remote), str(root / "parts" / name))
    return shas


def verdicts(root):
    return program.check_proof(root)[0], program.check_pins(root)


def branch_and_merge(root, work):
    """The verdicts at a ticket branch's tip and at the merge commit a pull request build makes of it.

    The merge commit is built from the tip's tree plus master's own change, so the parts'
    checkouts never meet a tree that lacks them."""
    base = git(root, "rev-parse", "HEAD")
    commit(root, "docs: meanwhile on master", name="NOTES.md")
    git(root, "checkout", "-q", "-b", "fix/41-voucher", base)
    work()
    tip = git(root, "rev-parse", "HEAD")
    at_tip = verdicts(root)
    git(root, "checkout", "-q", "master", "--", "NOTES.md")
    tree = git(root, "write-tree")
    merge = git(root, "commit-tree", tree, "-p", "master", "-p", tip, "-m", "Merge pull request 41 from fix/41-voucher into master")
    git(root, "checkout", "-q", "--detach", merge)
    assert git(root, "rev-parse", "HEAD^1") == git(root, "rev-parse", "master")
    return at_tip, verdicts(root)


def test_a_bump_and_its_revert_on_one_branch_are_refused_at_the_tip_and_in_the_merge(shop):
    root, frontend = shop["root"], shop["history"]["frontend"]

    def work():
        set_pins(root, {"frontend": frontend[1]}, "chore(pins): move frontend")
        set_pins(root, {"frontend": frontend[0]}, "chore(pins): move frontend back")

    at_tip, merged = branch_and_merge(root, work)
    assert at_tip == merged
    assert at_tip[1] == [f"frontend: pin {frontend[0][:7]} is not ahead of its earlier pin {frontend[1][:7]}; a pin moves forward only"]


def test_a_part_added_then_moved_on_one_branch_needs_a_proof_at_the_tip_and_in_the_merge(shop, tmp_path):
    root = shop["root"]

    def work():
        search = add_part(tmp_path, root, "search")
        set_pins(root, {"search": search[0]}, "feat: add the search part")
        set_pins(root, {"search": search[1]}, "chore(pins): move search")

    at_tip, merged = branch_and_merge(root, work)
    assert at_tip == merged
    assert at_tip[0] == [f"pins moved without a proof of them: no {program.PROOF_DIR}/proof.json"] and at_tip[1] == []


def test_a_part_re_added_at_an_older_pin_is_refused_at_the_tip_and_in_the_merge(shop):
    root, bff = shop["root"], shop["history"]["bff"]
    pins = {name: shas[0] for name, shas in shop["history"].items()} | {"bff": bff[1]}
    write_proof(root, pins)
    set_pins(root, {"bff": bff[1]}, "chore(pins): move bff")

    def work():
        git(root, "rm", "-q", "--cached", "parts/bff")
        git(root, "commit", "-q", "-m", "refactor: drop bff")
        set_pins(root, {"bff": bff[0]}, "feat: bring bff back")

    at_tip, merged = branch_and_merge(root, work)
    assert at_tip == merged
    assert at_tip[1] == [f"bff: pin {bff[0][:7]} is not ahead of its earlier pin {bff[1][:7]}; a pin moves forward only"]


def test_a_pin_a_branch_only_tried_is_not_judged(shop):
    root, remotes = shop["root"], shop["remotes"]
    bff = remotes["bff"]
    git(bff, "checkout", "-q", "-b", "feature/voucher")
    tried = commit(bff, "feat: voucher, as first tried")
    git(bff, "checkout", "-q", "master")
    landed = commit(bff, "feat: voucher, as it landed")
    git(root / "parts/bff", "fetch", "-q", "origin", "+refs/heads/*:refs/remotes/origin/*")
    set_pins(root, {"bff": tried}, "chore(pins): try bff's voucher")
    set_pins(root, {"bff": landed}, "chore(pins): move bff")
    assert program.check_pins(root) == []
    git(root / "parts/bff", "update-ref", "-d", "refs/remotes/origin/feature/voucher")
    assert program.check_pins(root) == []


def test_removing_a_part_that_moved_needs_a_proof_of_the_new_set(shop):
    root, history = shop["root"], shop["history"]
    pins = {name: shas[0] for name, shas in history.items()} | {"bff": history["bff"][1]}
    write_proof(root, pins)
    set_pins(root, {"bff": history["bff"][1]}, "chore(pins): move bff")
    assert program.check_proof(root)[0] == []
    git(root, "rm", "-q", "--cached", "parts/bff")
    git(root, "config", "-f", ".gitmodules", "--remove-section", "submodule.parts/bff")
    git(root, "add", ".gitmodules")
    git(root, "commit", "-q", "-m", "refactor: drop bff")
    problems, proof = program.check_proof(root)
    assert proof is None and problems == [f"pins moved without a proof of them: proof ran bff at {history['bff'][1][:7]}, the pin is absent"]


def test_a_part_ignored_in_gitmodules_keeps_its_history(shop):
    root, frontend = shop["root"], shop["history"]["frontend"]
    gitmodules = (root / ".gitmodules").read_text().replace("url = ../frontend\n", "url = ../frontend\n\tignore = all\n")
    (root / ".gitmodules").write_text(gitmodules)
    git(root, "add", ".gitmodules")
    set_pins(root, {"frontend": frontend[1]}, "chore(pins): move frontend")
    set_pins(root, {"frontend": frontend[0]}, "chore(pins): move frontend back")
    assert program.check_pins(root) == [f"frontend: pin {frontend[0][:7]} is not ahead of its earlier pin {frontend[1][:7]}; a pin moves forward only"]


def test_naming_another_source_branch_does_not_take_a_pin_back(shop):
    root, bff, history = shop["root"], shop["remotes"]["bff"], shop["history"]["bff"]
    git(bff, "branch", "release", history[0])
    git(root / "parts/bff", "fetch", "-q", "origin")
    set_pins(root, {"bff": history[1]}, "chore(pins): move bff")
    git(root, "config", "-f", ".gitmodules", "submodule.parts/bff.branch", "release")
    git(root, "add", ".gitmodules")
    set_pins(root, {"bff": history[0]}, "chore(pins): pin bff from its release branch")
    assert program.branch_history(root)["bff"] == {"master", "release"}
    assert program.check_pins(root) == [f"bff: pin {history[0][:7]} is not ahead of its earlier pin {history[1][:7]}; a pin moves forward only"]


def test_a_merge_that_records_its_own_pin_is_read(shop):
    root, remotes = shop["root"], shop["remotes"]
    git(root, "config", "log.diffMerges", "off")
    cart = remotes["cart-service"]
    third = commit(cart, "feat: cart-service three")
    git(root / "parts/cart-service", "fetch", "-q", "origin")
    base = git(root, "rev-parse", "HEAD")
    side = git(root, "commit-tree", git(root, "write-tree"), "-p", base, "-m", "docs: a side line")
    for name, sha in {"cart-service": third}.items():
        git(root, "update-index", "--cacheinfo", f"160000,{sha},parts/{name}")
    evil = git(root, "commit-tree", git(root, "write-tree"), "-p", base, "-p", side, "-m", "Merge a side line")
    git(root, "update-index", "--cacheinfo", f"160000,{shop['history']['cart-service'][1]},parts/cart-service")
    again = git(root, "commit-tree", git(root, "write-tree"), "-p", evil, "-p", side, "-m", "Merge the side line again")
    git(root, "reset", "-q", "--hard", again)
    assert third in program.pin_history(root)["cart-service"]
    assert program.check_pins(root) == [f"cart-service: pin {shop['history']['cart-service'][1][:7]} is not ahead of its earlier pin {third[:7]}; a pin moves forward only"]


def test_a_shallow_checkout_is_refused(shop, tmp_path):
    shallow = tmp_path / "shallow"
    git(tmp_path, "clone", "-q", "--depth", "1", shop["root"].as_uri(), str(shallow))
    assert program.check_pins(shallow) == ["the program's checkout is shallow; its pins are judged over its full history"]
    assert program.check_proof(shallow)[0] == ["the program's checkout is shallow; its pins are judged over its full history"]


def test_a_failed_run_is_no_proof(shop):
    root, history = shop["root"], shop["history"]
    pins = {name: shas[1] for name, shas in history.items()}
    write_proof(root, pins, failures=1)
    set_pins(root, pins, "chore(pins): move bff, cart-service, frontend")
    problems, proof = program.check_proof(root)
    assert proof is None
    assert problems == ["pins moved without a proof of them: junit.xml: the run has failures or errors"]


def test_only_a_version_2_proof_is_read(shop):
    root, history = shop["root"], shop["history"]
    pins = {name: shas[1] for name, shas in history.items()}
    write_proof(root, pins)
    set_pins(root, pins, "chore(pins): move bff, cart-service, frontend")
    proof = root / program.PROOF_DIR / "proof.json"
    current = json.loads(proof.read_text())
    refused = [f'pins moved without a proof of them: {program.PROOF_DIR}/proof.json is not format version 2 ("version": 2), the only version read']
    unversioned = {key: value for key, value in current.items() if key != "version"}
    for written in [unversioned, {"environment": "dev", "finished_at": "2026-11-28T10:00:00Z", "parts": pins}] + [
            dict(unversioned, version=version) for version in (1, 3, "2", 2.0, True, None)]:
        proof.write_text(json.dumps(written))
        assert program.check_proof(root) == (refused, None), written
    proof.write_text(json.dumps(current))
    assert program.check_proof(root)[0] == []


def test_proof_parts_are_commit_then_name_pairs(shop):
    root, history = shop["root"], shop["history"]
    pins = {name: shas[1] for name, shas in history.items()}
    write_proof(root, pins)
    set_pins(root, pins, "chore(pins): move bff, cart-service, frontend")
    proof = root / program.PROOF_DIR / "proof.json"
    current = json.loads(proof.read_text())
    pairs = current["parts"]
    refused = ["pins moved without a proof of them: proof.json parts is not a list of [full commit sha, part name] pairs naming each part once"]
    for parts in (pins, [[name, sha] for sha, name in pairs], pairs + pairs[:1], [pair + ["dev"] for pair in pairs],
                  [" ".join(pair) for pair in pairs], [[sha.upper(), name] for sha, name in pairs], [[sha[:12], name] for sha, name in pairs]):
        proof.write_text(json.dumps(dict(current, parts=parts)))
        assert program.check_proof(root) == (refused, None), parts
    proof.write_text(json.dumps(dict(current, parts=list(reversed(pairs)))))
    assert program.check_proof(root)[0] == []


def test_part_names_that_carry_secret_words_never_read_as_a_secret(tmp_path):
    names = (
        "shop-api",
        "api-key-store",
        "token-service",
        "secret-vault",
        "auth",
        "access-log",
    )
    built = make_shop(tmp_path, names)
    root = built["root"]
    pins = {name: shas[1] for name, shas in built["history"].items()}
    assert GENERIC_SECRET.search(json.dumps({"parts": pins})), "the earlier map of name to commit is what the rule reads as a key"
    write_proof(root, pins)
    set_pins(root, pins, "chore(pins): move every part")
    proof = root / program.PROOF_DIR / "proof.json"
    current = json.loads(proof.read_text())
    texts = [json.dumps(current, separators=(",", ":"))] + [json.dumps(current, indent=indent) for indent in (None, 1, 2, 4, "\t")]
    for text in texts:
        proof.write_text(text)
        assert not GENERIC_SECRET.search(text), (text, GENERIC_SECRET.search(text))
        for name in names:
            assert re.findall(rf'"{name}"\s*(\S)', text) == ["]"], (text, name)
        assert program.check_proof(root)[0] == [], text


def test_unmoved_pins_need_no_proof_and_publish_a_matching_one(shop):
    root, history = shop["root"], shop["history"]
    assert program.check_proof(root) == ([], None)
    pins = {name: shas[0] for name, shas in history.items()}
    write_proof(root, pins)
    git(root, "commit", "-q", "-m", "docs: describe the shop")
    problems, proof = program.check_proof(root)
    assert problems == [] and proof["environment"] == "dev"


def test_the_first_commit_pins_without_a_proof(tmp_path):
    part = new_repo(tmp_path / "remotes/frontend")
    pin = commit(part, "feat: first page")
    root = new_repo(tmp_path / "shop")
    (root / ".gitmodules").write_text('[submodule "parts/frontend"]\n\tpath = parts/frontend\n\turl = ../frontend\n\tbranch = master\n')
    git(root, "add", ".gitmodules")
    set_pins(root, {"frontend": pin}, "feat: scaffold the shop")
    assert program.check_proof(root) == ([], None)


def test_the_cli_hands_a_proof_to_the_run_to_publish(shop, tmp_path):
    root, history = shop["root"], shop["history"]
    pins = {name: shas[1] for name, shas in history.items()}
    write_proof(root, pins)
    set_pins(root, pins, "chore(pins): move bff, cart-service, frontend")
    output, summary = tmp_path / "output", tmp_path / "summary"
    env = {**os.environ, "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary)}
    result = subprocess.run([sys.executable, str(SCRIPT), "proof", "--root", str(root)],
                            text=True, capture_output=True, check=False, env=env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert output.read_text().splitlines() == [
        f"report={(root / program.PROOF_DIR / 'junit.xml').resolve().as_posix()}",
        "title=System tests against dev at 2026-11-28T10:00:00Z"]
    text = summary.read_text()
    assert "### System tests against dev at 2026-11-28T10:00:00Z" in text
    assert "1 passed, 0 failed, 0 skipped" in text and "| cart shows its items | passed |" in text
    assert f"bff `{pins['bff'][:7]}`" in text


def test_an_unproven_run_publishes_nothing(shop, tmp_path):
    output = tmp_path / "output"
    set_pins(shop["root"], {"bff": shop["history"]["bff"][1]}, "chore(pins): move bff")
    result = subprocess.run([sys.executable, str(SCRIPT), "proof", "--root", str(shop["root"])], text=True,
                            capture_output=True, check=False, env={**os.environ, "GITHUB_OUTPUT": str(output)})
    assert result.returncode == 1 and not output.exists()
    assert f"::error::pins moved without a proof of them: no {program.PROOF_DIR}/proof.json" in result.stdout.splitlines()


def test_parts_are_cloned_from_the_server_the_program_runs_on(shop, tmp_path):
    root = shop["root"]
    for name in PARTS:
        shutil.rmtree(root / "parts" / name)
        (root / "parts" / name).mkdir()
    server = tmp_path.as_uri()
    assert program.checkout_parts(root, server, "remotes/shop", "a-token") == []
    assert program.check_pins(root) == []
    for name, shas in shop["history"].items():
        checkout = root / "parts" / name
        assert git(checkout, "rev-parse", "HEAD") == shas[0]
        assert git(checkout, "remote", "get-url", "origin") == f"{server}/remotes/{name}"
        assert "a-token" not in (checkout / ".git/config").read_text()


def test_a_part_outside_the_server_is_not_cloned(shop, tmp_path):
    root = shop["root"]
    for name in PARTS:
        shutil.rmtree(root / "parts" / name)
    git(root, "config", "-f", ".gitmodules", "submodule.parts/bff.url", "https://example.invalid/owner/bff")
    git(root, "add", ".gitmodules")
    git(root, "commit", "-q", "-m", "chore: move bff elsewhere")
    assert program.checkout_parts(root, tmp_path.as_uri(), "remotes/shop", "") == [
        f"bff: its url https://example.invalid/owner/bff names no repository on {tmp_path.as_uri()}, the server this program runs on"]


def test_a_part_url_resolves_as_git_resolves_it():
    def remote(url):
        return program.part_remote(url, "https://github.com", "owner/shop")

    assert remote("../shop-bff") == "https://github.com/owner/shop-bff"
    assert remote("../../other/bff.git") == "https://github.com/other/bff"
    assert remote("https://github.com/owner/bff.git") == "https://github.com/owner/bff"
    assert remote("git@github.com:owner/bff.git") == "https://github.com/owner/bff"
    assert remote("ssh://git@github.com/owner/bff") == "https://github.com/owner/bff"
    for elsewhere in ("./bff", "../../../bff", "https://user:secret@github.com/owner/bff", "https://example.invalid/owner/bff",
                      "git@example.invalid:owner/bff", "file:///tmp/bff", "https://github.com/owner/bff/tree/main", "../..", ""):
        assert remote(elsewhere) is None, elsewhere


def program_tree(tmp_path, caller="on:\n  push:\n  workflow_dispatch:\n"):
    root = tmp_path / "shop"
    (root / "tests/system/proof").mkdir(parents=True)
    (root / ".gitmodules").write_text(GITMODULES)
    (root / "tests/system/test_checkout.py").write_text("def test_checkout(): ...\n")
    (root / "intent.yaml").write_text("claims: {}\n")
    (root / ".github/workflows").mkdir(parents=True)
    (root / ".github/workflows/program.yml").write_text(
        caller + "jobs:\n  program:\n    uses: owner/ci/.github/workflows/program.yml@main\n")
    return root


CALLER = "owner/shop/.github/workflows/program.yml@refs/heads/main"


def test_the_contract_reads_the_programs_own_files(tmp_path):
    root = program_tree(tmp_path)
    assert program.check_contract(root, CALLER) == []
    (root / "k8s").mkdir()
    (root / "k8s/Chart.yaml").write_text("name: shop\n")
    (root / "tests/system/test_checkout.py").unlink()
    (root / "intent.yaml").unlink()
    assert program.check_contract(root, CALLER) == [
        f"program/system-tests: tests/system/ holds the tests that cross the parts, beside {program.PROOF_DIR}/",
        "program/intent: intent.yaml holds the claims about the whole system",
        "program/ships-nothing: a program builds no image and no chart: remove k8s/Chart.yaml"]


def test_the_contract_refuses_a_caller_the_merge_cannot_queue(tmp_path):
    root = program_tree(tmp_path, caller="on:\n  push:\n    branches: [main]\n")
    assert program.check_contract(root, CALLER) == [
        "ci/caller: .github/workflows/program.yml runs on push and takes workflow_dispatch: add workflow_dispatch"]
    root = program_tree(tmp_path / "list", caller="on: [push, workflow_dispatch]\n")
    assert program.check_contract(root, CALLER) == []


def test_the_contract_refuses_a_part_without_a_branch_or_with_a_bad_name(tmp_path):
    root = program_tree(tmp_path)
    (root / ".gitmodules").write_text(gitmodules(["bff"]) + '[submodule "parts/self"]\n\tpath = parts/self\n\turl = ../self\n')
    problems = program.check_contract(root, CALLER)
    assert [problem.split(":")[0] for problem in problems] == ["program/part-self"]


def test_the_workflow_clones_the_parts_after_the_gates_and_judges_them_after():
    workflow = yaml.safe_load((ROOT / ".github/workflows/program.yml").read_text())
    assert set(workflow[True]) == {"workflow_call"}
    job = workflow["jobs"]["program"]
    assert job["permissions"] == {"contents": "read"} and "environment" not in job
    steps = job["steps"]
    names = [step.get("name") or step.get("uses") for step in steps]
    gates = [names.index(name) for name in ("Commit hygiene", "Secrets scan", "Dependency audit", "Audit intent.yaml (csd-intent)")]
    program_checkout = names.index("Check out the program with its full history")
    assert max(gates) < program_checkout
    assert steps[program_checkout]["with"] == {"fetch-depth": 0, "persist-credentials": False}
    operations = [step["with"]["operation"] for step in steps if step.get("uses", "").endswith("/.github/actions/program@main")]
    assert operations == ["contract", "checkout", "pins", "proof"]
    checkout = next(step for step in steps if step.get("with", {}).get("operation") == "checkout")
    assert checkout["with"]["token"] == "${{ secrets.PARTS_READ_TOKEN }}"
    publish = steps[-1]
    assert publish["uses"] == "actions/upload-artifact@v4" and "steps.proof.outputs.report" in publish["if"]
    assert all(step.get("if", "").startswith("${{ !cancelled()") for step in steps[program_checkout:])


def test_existing_callers_get_what_they_got_before():
    for path in (".github/workflows/build.yml", ".github/workflows/library.yml", ".github/workflows/test.yml"):
        assert "program" not in (ROOT / path).read_text().lower()
