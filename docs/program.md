# A program's pipeline

A **program** is the repository over a project whose code lives in several repositories. Each of those repositories is a **part**: a git submodule at `parts/<name>`, declared in `.gitmodules` with its `url` and its source `branch`. The commit of a part that the program records is its **pin**. A repository is a program when its `.gitmodules` has at least one path under `parts/`, read the way git's submodule code reads it: by git's own reader, following no include. A gitlink anywhere under `parts/` that `.gitmodules` does not declare as a part fails the run, and so does a `.gitmodules` git cannot read. A past version of `.gitmodules` git cannot read declares no part, and the run says so.

A program ships nothing. Its caller uses `.github/workflows/program.yml`, which runs one job:

1. **The gates every repository runs**, over the program's own files: the intent audit (`csd-intent` on its `intent.yaml`), commit hygiene, the secrets scan and the dependency audit, the same composites `build.yml` runs.
2. **The program's contract**: at least one part in `.gitmodules`, each with a name, a `url` and a `branch`; tests in `tests/system/`; an `intent.yaml`; no image or chart (`Dockerfile`, `devops/Dockerfile`, `devops/docker-compose.yml`, `k8s/Chart.yaml`, `k8s/helm/Chart.yaml`, `docs/Dockerfile`); and a caller that runs on `push` and takes `workflow_dispatch` (below).
3. **The parts at their pins.** Each part is cloned with its full history into `parts/<name>` and set at its pin. The run fails for a pin that is not on its part's source branch, and for a pin behind an earlier pin of its part (below). A part whose source branch is ahead of its pin is reported and passes.
4. **The system tests' proof** (below): required once any part has moved. When it proves the pins, the run publishes it: its tests and the pins go in the run's summary, and `tests/system/proof/` is uploaded as the `system-tests-proof` artifact.

The parts are cloned after the gates, so each part is scanned and audited by its own pipeline alone. The verdict is the job's check run, as for every workflow here; each step after the first runs when an earlier one failed, so a red run names every failure.

## The caller

```yaml
name: program

on:
  push:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  program:
    uses: PSA-Department-of-Engineering/ci/.github/workflows/program.yml@main
    secrets:
      PARTS_READ_TOKEN: ${{ secrets.PARTS_READ_TOKEN }}
```

with `.gitmodules`:

```ini
[submodule "parts/frontend"]
	path = parts/frontend
	url = ../shop-frontend
	branch = main
```

and one such entry for each part. The inputs are `runner` (default `arc-dind`; a fork's own runs fall back to a GitHub-hosted runner, as in `build.yml`), `intent-audit` and `dependency-audit` (both default `true`).

**Why `push` and `workflow_dispatch`.** The merge of a program's ticket reads the program's runs on the commit that moved the pins and merges only on a green one; where no run built that commit, it queues one with `workflow_dispatch`. A `push` trigger with no branch filter builds every branch a ticket uses; one restricted to `main` leaves the ticket's commits to the dispatch. The contract fails a caller without both triggers. Every workflow the program defines is read that way, so a program keeps this caller as its one workflow, or gives each other workflow the same two triggers.

## Reading the parts

A part's `url` names a repository on the server the program runs on: relative to the program's own repository, as git resolves it (`../shop-frontend` beside `owner/shop` is `owner/shop-frontend`), or absolute (`https://github.com/owner/shop-frontend`, `git@github.com:owner/shop-frontend.git`). A `url` naming another server, a path inside a repository or a credential fails the run.

The workflow token reads the program's repository alone, so a private part is cloned with `PARTS_READ_TOKEN`: a token with read access to the contents of every part's repository, stored as a secret of the program's repository. A fine-grained personal access token whose resource owner is the organisation, scoped to the parts' repositories with **Contents: read**, is enough; it needs no access to the program, which the workflow token reads. An organisation secret reaches a private repository only on plans that share them with private repositories, so a repository secret is the one that always arrives. Unset, the parts are cloned without a token, which reads public repositories alone.

The token reaches git as an `Authorization` header for the server alone, through the environment: it is never in a command line, a remote URL or a file the run leaves behind, and the program's own checkout keeps no credential (`persist-credentials: false`).

The workflow sets no limit on the number of parts.

## The system tests and their proof

`tests/system/` holds the tests that cross the parts, run against the entry environment. The workflow calls no environment: the system tests run on the line that moves the pins, from where the environment is reachable, and the pins carry the proof of that run:

- `tests/system/proof/junit.xml`: the suite's JUnit report;
- `tests/system/proof/proof.json`, format version 2:

  ```json
  {
    "version": 2,
    "environment": "dev",
    "finished_at": "2026-11-28T10:00:00Z",
    "parts": [
      ["<full sha>", "bff"],
      ["<full sha>", "cart-service"],
      ["<full sha>", "frontend"]
    ]
  }
  ```

  naming, for every part, the commit the environment served when the suite ran: one `[commit, name]` pair per part, the full lowercase sha first and the part's name last, sorted by part name; any order reads the same. `version` is the integer `2`, and a proof without it is refused. Any JSON whitespace reads the same.

  The pairs keep the proof clear of the secrets scan. No commit is the value of a key, and a part's name always ends its pair, so a part named `shop-api` or `token-service` never reads as a key assigned a credential.

The line that runs the suite gives it each part's address in an environment variable, `SYSTEM_URL_<PART>` (the part's name in capitals, `-` as `_`: `SYSTEM_URL_CART_SERVICE`), so the same suite runs from any place that reaches the environment. That is the suite's convention with the line; this workflow neither sets nor reads those variables.

## Earlier pins, and when a proof is required

A part's **earlier pins** are every pin, other than its pin now, that a commit the run's commit reaches recorded for the part under its name, through every parent of every merge. A part **has moved** when its history holds more than one pin, whether it is still a part or was removed since.

- **A pin moves forward only.** A part's source branches are every branch `.gitmodules` named for it in those same commits. The run fails when an earlier pin that is on one of them is not an ancestor of the part's pin now, so naming another branch does not take a part back. A part is taken back by a revert in the part, pinned like any other move. An earlier pin on none of its source branches is reported and not judged: a commit taken from a branch the program never named, which the part then merged under another sha, or a commit a rewritten source branch no longer holds. Naming a branch in `.gitmodules` makes the pins taken from it binding while the part keeps that branch, so a trial pin is taken from the part's source branch or with the trial branch left unnamed.
- **Once any part has moved**, the run fails unless `proof.json` names every part that has a pin, each at exactly that pin, and `junit.xml` executed at least one test with no failure or error. A part added or removed after that changes the set, so the commit that adds or removes it carries a proof of the new set.
- **While no part has moved**, the run needs no proof, and publishes the one it finds when it names the pins.

A part keeps its earlier pins and its source branches while it keeps its name: a part removed and added again under its name is held to them, and a part under a new name starts with none.

`environment` and `finished_at` are recorded for the reader: the run's summary is titled with them, so the run page says where and when the suite ran. Past its `version`, the proof's verdict rests on `parts` and `junit.xml` alone.

The pin and proof checks read the commit and the commits it reaches, from the program's full history; a shallow checkout is refused. A run of a commit gets the same pin and proof verdict whether a push, a pull request or a dispatch started it. A pull request run judges the merge commit GitHub makes, which reaches every commit of the branch, so a pin the branch moved and moved back is refused there as at the branch's tip. Commit hygiene and the secrets scan judge the commits the run introduced, as on every repository.

Text the checks read from `proof.json` and `.gitmodules` is printed with control characters replaced and workflow command markers (`::`, `##[`) broken, so it never acts on the run.

## What a part is

A part is an app. It keeps its own caller of `build.yml`, and the per-app conformance suite judges it as one. This workflow judges the program alone.

## Files

- `.github/workflows/program.yml`: the program's job.
- `.github/actions/program/`: the checks, as an action: `program.py` runs `parts` (the parts and their pins as JSON), `contract`, `checkout`, `pins` and `proof`.
- `tests/test_program.py`: the checks on throwaway repositories.
