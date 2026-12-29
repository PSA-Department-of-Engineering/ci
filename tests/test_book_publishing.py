"""Exercise the actual workflow scripts with a local registry double."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml


WORKFLOWS = Path(__file__).parents[1] / ".github/workflows"
BASH = (str(Path(shutil.which("git")).parents[1] / "bin/bash.exe")
        if os.name == "nt" else shutil.which("bash"))


def test_only_the_root_portal_follows_the_chart_version(tmp_path):
    release = yaml.safe_load((WORKFLOWS / "build.yml").read_text())["jobs"]["release"]
    script = next(step["run"] for step in release["steps"] if "push_image()" in step.get("run", ""))
    assert "-docs:latest" not in script
    block = script[script.index('if [ "$DOCS_BASE"'):script.index("# --- Helm chart")]
    harness = """
docker() { echo "$*"; }
push_image() { echo "push $1"; }
REG=registry/org APP=site VERSION=1.2.3
"""
    for base in ["", "/apps/site", "/"]:
        result = subprocess.run([BASH, "-ec", harness + block], cwd=tmp_path, check=True,
                                env={**os.environ, "DOCS_BASE": base}, capture_output=True, text=True)
        if base == "/":
            assert "push registry/org/site-docs:1.2.3" in result.stdout
        else:
            assert not result.stdout


@pytest.mark.parametrize("difference", [0, 1, 2])
def test_channel_requires_matching_inputs_and_a_successful_comparison(tmp_path, difference):
    job = yaml.safe_load((WORKFLOWS / "publish-documentation.yml").read_text())["jobs"]["publish"]
    script = job["steps"][-1]["run"]
    harness = """
docker() {
    case "$1" in
      manifest) echo "manifest unknown" >&2; return 1 ;;
      tag) return 0 ;;
      push) echo "$2" >> pushed ;;
      buildx) printf 'sha256:%064d' 1 ;;
      *) return 2 ;;
    esac
}
git() {
    case "$1" in
      fetch) return 0 ;;
      diff) [[ "$*" == *" -- docs .github/workflows/documentation.yml" ]] || return 2
            return "$DIFFERENCE" ;;
    esac
}
"""
    result = subprocess.run(
        [BASH, "-c", harness + script], cwd=tmp_path, capture_output=True,
        env={**os.environ, "REGISTRY": "ghcr.io/Org", "PACKAGE": "widget", "GITHUB_SHA": "abc",
             "DEFAULT_BRANCH": "main", "LOCAL_IMAGE": "test", "GITHUB_STEP_SUMMARY": "summary",
             "DIFFERENCE": str(difference)},
    )
    assert result.returncode == (1 if difference == 2 else 0), result.stderr
    pushed = (tmp_path / "pushed").read_text().splitlines()
    expected = ["ghcr.io/org/widget-docs:docs-abc"]
    if difference == 0:
        expected.append("ghcr.io/org/widget-docs:docs-current")
    assert pushed == expected
