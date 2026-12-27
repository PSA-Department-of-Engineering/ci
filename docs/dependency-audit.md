# The dependency audit

The `gates` job of `build.yml` runs the dependency audit, the `.github/actions/dependency-audit` composite, over the app's checkout; `program.yml` runs it too, unless the caller sets `dependency-audit: false`. It finds the bundles the repository ships, reads the advisories against each from its ecosystem's advisory source, and fails the job on any finding the repository has not accepted, unless its ecosystem still reports first. It reports advisories that have no fix yet, and holds the acceptance contract of REF-AppContract section 4.

## What a bundle is

Discovery reads the files git tracks. It skips `docs/` (the docs bundle is not the bar) and every path under `node_modules/`, `tests/`, `test/`, `fixtures/` or a folder whose name starts with `e2e`.

| Ecosystem | A bundle is | Audited with | Counted |
| --- | --- | --- | --- |
| npm | a `package-lock.json` | `npm audit --omit=dev` in its folder | high and critical |
| pnpm | a `pnpm-lock.yaml` | `pnpm audit --prod` in its folder, through corepack | high and critical |
| Python | a `pyproject.toml` with a `[project]` table, or a `requirements.txt` | pip-audit | every advisory (pip-audit reports no severity) |
| Maven | a `pom.xml` that roots a build | Maven's dependency tree, matched by Trivy | high and critical |

Development dependencies are left out in every ecosystem: npm's and pnpm's dev dependencies, and Maven's `test`, `provided` and `system` scopes.

### pnpm

corepack runs the pnpm the project pins in `package.json`'s `packageManager`, else its own. pnpm reads the lockfile alone: nothing is installed and no package script runs. pnpm can keep an ignore list of its own, and the audit refuses each way it knows, in the lockfile's folder and every folder above it in the repository:

- `auditConfig`, or a key under `audit` whose name holds `ignore`, in `pnpm-workspace.yaml`, or under `pnpm` in `package.json` or `package.yaml`;
- a `package.json5` that mentions `audit` (the audit has no parser for it);
- a pnpmfile that mentions `Config`, since its `updateConfig` hook can rewrite pnpm's settings: `.pnpmfile.cjs`, `.pnpmfile.mjs`, or the one the `pnpmfile` setting names in `pnpm-workspace.yaml` or `.npmrc`.

A bundle that has one fails as an `error`, because it would accept advisories outside `accepted-advisories.yaml`, and so does one whose settings files the audit cannot read or parse.

### Maven

A `pom.xml` roots a build when no other tracked `pom.xml` lists it as a module. Its modules, and theirs, are audited with it, the modules a `<profile>` lists included. A template roots no build: a `pom.xml` under a `resources/`, `templates/` or `archetype-resources/` folder, or under the `src/` of a folder that has a `pom.xml` of its own (that module's invoker test projects).

When a repository has a `pom.xml`, the composite sets up a JDK and, on a runner without Maven, a pinned Maven checked against its checksum. Maven resolves the build itself, so versions that come from parents, BOMs and `dependencyManagement` are the ones the build ships:

```
mvn -B -ntp -s <settings> -Dmaven.repo.local=<the run's repository> -f <pom.xml> [-P<profiles>] \
  org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree \
  -Dscope=runtime -DoutputType=json -DoutputFile=<file> -DappendOutput=true
```

- The tree goal reads the dependencies' poms and downloads none of their jars; Maven downloads the plugin itself and any build extension the build declares.
- `-P` activates every profile that lists modules in the build, with the profiles active by default, which an explicit `-P` would switch off.
- The settings file names Google's mirror of Maven Central as the mirror of `central`; repositories a pom declares itself are reached directly. Every Maven build of one run shares one local repository, which belongs to that run alone.
- A build that needs a private feed cannot be resolved here, and fails as an `error`.

The tree goal's parameters that narrow or move its output are `scope`, `includes`, `excludes`, `skip`, `appendOutput`, `outputFile` and `outputType`, and the audit refuses `mdep.skip` with them. A build fails as an `error` when any of these is set where the audit can read it:

- in a pom of the build, or a parent pom in the checkout that one of them names by a relative `relativePath` (`../pom.xml` when it names none): in the dependency plugin's own configuration, in its `default-cli` execution's, or as a property of the same name;
- in the `.mvn` folder Maven uses (the nearest one at or above the build's folder): as a `-D` or `--define` in `maven.config` or `jvm.config`.

It also fails when one of those poms does not parse here (what it sets is unknown), when `maven.config` picks which modules build (`-pl`, `--projects`, `-N`, `--non-recursive`, `-rf`, `--resume-from`, `-f`, `--file`), and when the tree holds fewer documents than the build has modules. A parent pom fetched from a repository is outside what the audit reads.

Every resolved artifact other than the build's own modules goes to Trivy as a CycloneDX document, one component per `pkg:maven/<group>/<artifact>@<version>` purl, and `trivy sbom` matches them against its vulnerability database, kept in `TRIVY_CACHE_DIR` when the job sets one and refreshed when stale. Trivy runs in a folder of the audit's own, with every severity asked for, an empty ignore file and none of the job's `TRIVY_` settings, so the repository's `.trivyignore`, `.trivyignore.yaml` and `trivy.yaml` leave this audit alone. Trivy runs at the version `audit.py` pins, from `PATH` when it is that version, else downloaded once per run from its release and checked against the published checksums. Trivy must report every artifact Maven resolved; an artifact it did not read fails the bundle as an `error`.

## Accepting an advisory

A repository accepts an advisory in its root `accepted-advisories.yaml`, validated on every run against `accepted-advisories.schema.json` beside the script. An entry accepts a finding by its id or one of its aliases:

| Ecosystem | Id | Aliases |
| --- | --- | --- |
| npm | the GHSA id | none |
| pnpm | the GHSA id | the CVE ids pnpm names |
| Python | the PYSEC or GHSA id pip-audit names | the ids pip-audit lists as aliases |
| Maven | Trivy's id, a CVE id when one exists | the vendor ids Trivy lists for it |

REF-AppContract section 4 says when an advisory may be accepted.

## The verdict

Each failure is printed on a line of the step's log, in GitHub Actions' annotation form, and written to the job summary when the runner keeps one (`GITHUB_STEP_SUMMARY`); then the step fails, unless every failure is in an ecosystem that reports first or the run is `--report-only`. Text a pnpm or Maven report carries (an advisory's title, a tool's error) is printed with every `##` shortened to `#`, so it cannot open a logging command of the runner. The failures:

- `unaccepted`: a finding no entry accepts;
- `malformed`: an `accepted-advisories.yaml` that does not match its schema;
- `error`: a bundle the audit could not judge (a tool that did not start, did not answer in time or printed no report, a report of an unexpected shape, a build Maven could not resolve or whose tree is narrowed, an artifact Trivy did not read). A bundle whose state is unknown fails as one with findings does.

A repository with none of these bundles has nothing to audit, and passes unless its `accepted-advisories.yaml` is malformed.

## Reporting first

An ecosystem the audit starts to read can show its failures as warnings for a while before they fail a run. The composite's last step in `action.yml` says which: one `--report-first <repository>:<ecosystem>:<YYYY-MM-DD>` argument each, the ecosystem being `npm`, `pnpm`, `pypi` or `maven`. pnpm and Maven bundles report first in every repository until 2027-01-11.

The date is the first UTC day the ecosystem gates. Before it, `unaccepted` and `error` failures in that ecosystem print as warnings that name the date, and leave the verdict alone. From the date on, they fail the job like any other. An ecosystem that reports first never covers another one, or a `malformed` file. An argument past its date changes nothing and can be removed.

## Running it locally

```
python .github/actions/dependency-audit/audit.py [--report-only]
```

from the root of a repository checkout, with `pip-audit`, `jsonschema` and `pyyaml` installed, and npm, corepack or Maven with a JDK on `PATH` for the bundles that need them. Trivy is taken from `PATH` at the version `audit.py` pins; on Linux x64 the audit downloads that version when `PATH` has another. `--report-only` prints every failure and exits 0.
