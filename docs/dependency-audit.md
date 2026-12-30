# The dependency audit

The `gates` job of `build.yml` runs the dependency audit, the `.github/actions/dependency-audit` composite, over the app's checkout; `program.yml` runs it too, unless the caller sets `dependency-audit: false`. It finds the npm and Python bundles the repository ships, reads the advisories against each from its ecosystem's advisory source, and fails the job on any finding the repository has not accepted. It reports advisories that have no fix yet, and holds the acceptance contract of REF-AppContract section 4.

## What a bundle is

Discovery reads the files git tracks. It skips `docs/` (the docs bundle is not the bar) and every path under `node_modules/`, `tests/`, `test/`, `fixtures/` or a folder whose name starts with `e2e`.

| Ecosystem | A bundle is | Audited with | Counted |
| --- | --- | --- | --- |
| npm | a `package-lock.json` | `npm audit --omit=dev` in its folder | high and critical |
| Python | a `pyproject.toml` with a `[project]` table, or a `requirements.txt` | pip-audit | every advisory (pip-audit reports no severity) |

npm's development dependencies are left out. The audit reads no other package manager's files: a repository that ships only pnpm or Maven packages has nothing to audit here, and passes.

npm's advisory service now and then answers an error with no summary and no detail. The audit asks once more, and counts the error if it repeats. pip-audit gets a cache folder of its own for each run.

## Accepting an advisory

A repository accepts an advisory in its root `accepted-advisories.yaml`, validated on every run against `accepted-advisories.schema.json` beside the script. An entry accepts a finding by its id or one of its aliases:

| Ecosystem | Id | Aliases |
| --- | --- | --- |
| npm | the GHSA id | none |
| Python | the PYSEC or GHSA id pip-audit names | the ids pip-audit lists as aliases |

REF-AppContract section 4 says when an advisory may be accepted.

## The verdict

Each failure is printed on a line of the step's log, in GitHub Actions' annotation form, and written to the job summary when the runner keeps one (`GITHUB_STEP_SUMMARY`); then the step fails, unless the run is `--report-only`. The failures:

- `unaccepted`: a finding no entry accepts;
- `malformed`: an `accepted-advisories.yaml` that does not match its schema;
- `error`: a bundle the audit could not judge (npm or pip-audit printed no report, or npm answered with an error). A bundle whose state is unknown fails as one with findings does.

A repository with none of these bundles has nothing to audit, and passes unless its `accepted-advisories.yaml` is malformed.

## Running it locally

```
python .github/actions/dependency-audit/audit.py [--report-only]
```

from the root of a repository checkout, with `pip-audit`, `jsonschema` and `pyyaml` installed, and npm on `PATH` for the bundles that need it. `--report-only` prints every failure and exits 0.
