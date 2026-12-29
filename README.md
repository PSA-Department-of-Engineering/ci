# ci

Shared, reusable GitHub Actions workflows for `PSA-Department-of-Engineering` repos. A repo calls one of these with a thin `.github/workflows/*.yml`, so the build and release logic lives here once and cannot drift across repos.

This repo is the **GitHub Actions distribution of the platform's CI contract**, named in the platform book: `/capabilities/delivery/#the-ci-contract` on the docs portal (`docs/src/content/docs/capabilities/delivery.md` in `foundry-platform`). A second CI is authored against that contract, never generated from these files, and proven by the same question: does the app publish versioned runtime images and a chart, and independently publish its book by digest?

## Workflows

### `build.yml`: deployable services

On a releasing push to `main`, semantic-release cuts a repo-wide SemVer from Conventional Commits. The build publishes the runtime and test images and the chart at that version. The platform build also publishes the portal image at the chart version. Each app uses the independent publisher below for its book.

Before the release runs, a `conformance` job audits the repo against the REF-AppContract section 4 app contract (`devops/`, `k8s/`, a `docs/` site that honors `DOCS_BASE`, the README sections, `.env.example`, `intent.yaml`) and runs `csd-intent` on its `intent.yaml`. The release `needs` it, so a non-conformant app is never tagged or published: this is where the platform's per-app repo-contract tests run, in the app's own CI where its files are checked out. The docs-only platform portal is not an onboardable app and opts out with `app-contract: false`.

Caller:

```yaml
on:
  push:
    branches: [main]
jobs:
  build:
    uses: PSA-Department-of-Engineering/ci/.github/workflows/build.yml@main
    permissions:
      contents: write
      packages: write
    secrets: inherit
```

Inputs: `runner` (default `arc-dind`), `image-name` (default repo name), `docs-base` (empty for apps, `/` for the platform portal), `app-contract` (default `true`; the docs-only platform portal passes `false`).

### `library.yml`: library monorepos

For a repo that publishes one or more reusable packages (npm and/or Python) rather than a deployment. On push to `main`, release-please maintains a per-package release PR from Conventional Commits; merging it tags `<pkg>-vX.Y.Z`, creates the GitHub release + CHANGELOG, and publishes any released npm package to GitHub Packages. Python packages have no publish step: the tag is the release, and consumers `pip install` it. Used by `csd-library` (see its ADR-0002).

The calling repo must contain `release-please-config.json` and `.release-please-manifest.json` at its root (the package map and current versions).

Caller:

```yaml
on:
  push:
    branches: [main]
jobs:
  release:
    uses: PSA-Department-of-Engineering/ci/.github/workflows/library.yml@main
    permissions:
      contents: write
      pull-requests: write
      packages: write
    secrets: inherit
```

Inputs: `node-version` (default `22`), `npm-scope` (default `@psa-department-of-engineering`), `runner` (default `ubuntu-latest`).

One-time repo settings the caller needs: **Settings â†’ Actions â†’ General â†’ Allow GitHub Actions to create and approve pull requests** (so release-please can open the release PR), and a branch-protection rule on `main` that marks the caller's `tests` checks required (so a release PR cannot merge red).

### `program.yml`: programs

For a program: the repository over a project's parts, each a git submodule under `parts/` recorded at its pin. A program ships nothing, so there is no release. One job runs the gates over the program's own files (the intent audit, commit hygiene, the secrets scan and the dependency audit), checks the program's contract, clones each part with its full history and sets it at its pin, refusing a pin off its source branch or behind an earlier pin, and checks the system tests' proof the pins carry, publishing it when it proves them. It calls no environment.

Caller:

```yaml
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

`PARTS_READ_TOKEN` reads the contents of every part's repository; the workflow token reads the program alone. [A program's pipeline](docs/program.md) has the triggers, the token, the pin rules and the proof's format.

## Conventions

- Both workflows enforce the platform's commit convention before releasing, via the shared `check-commit-hygiene` composite over every commit a push introduced; the convention itself (the admitted types, what each releases, the no-trailer rule) is documented once, on the platform portal's GitOps delivery page under "Commit convention". The `types` list in the composite is its source.
- In a monorepo, scope the commit to the package (`fix(csd-intent): â€¦`) so only that package's version moves.
- Both workflows also run a **secrets gate** before releasing, via the shared `secrets-scan` composite: [gitleaks](https://github.com/gitleaks/gitleaks) scans the commits a push introduced and fails the run when one adds a credential, so a leaked secret is never tagged, published, or built into an image. It needs no per-repo config; a repo with a false positive drops a root `.gitleaks.toml` (`[extend] useDefault = true` plus an `allowlists` entry) to suppress it. The gitleaks version is pinned in the composite and moves for every workflow at once.
- `build.yml` also enforces a **dependency gate** before releasing, via the shared `dependency-audit` composite: `npm audit --omit=dev` (high and critical advisories) over every tracked `package-lock.json`, and pip-audit over every `pyproject.toml` with a `[project]` table and every `requirements.txt`, outside `docs/` and test harnesses. pnpm lockfiles and Maven builds are audited too, and report first until 2027-01-11: [The dependency audit](docs/dependency-audit.md) has what each ecosystem reads and counts. The release `needs` it, so a repo carrying an advisory it has not accepted is never tagged, published, or built into an image; the finding is printed and written to the job summary of the run that refused it. **The two ecosystems sit at different floors, deliberately**: npm counts high and critical only, while pip-audit reports no severity at all, so every advisory it finds counts. The Python floor is therefore zero, which is the stricter bar and the one a Python repo should expect. A repo accepts an advisory it cannot fix and is not affected by with an entry in a root `accepted-advisories.yaml`:

  ```yaml
  - vulnerability: GHSA-xxxx-xxxx-xxxx
    justification: vulnerable_code_not_in_execute_path
    impact_statement: Used only by the build-time image cache; the site builds static.
  ```

  Each entry carries the fields of a VEX not_affected statement, in VEX's names and justification values; its status, not_affected, is implied. `accepted-advisories.schema.json` beside the composite defines the file, and every run checks it. The gate **fails closed**: a bundle the audit cannot read, and a setup step that errors, refuse the release exactly as an unaccepted advisory does, because a bundle whose state is unknown is not a bundle known to be clean.
- Pin callers to `@main`; these workflows are versioned by this repo's history.

## Publish an engineering book independently

Every app calls `.github/workflows/publish-documentation.yml` from its own `.github/workflows/documentation.yml` on default-branch changes to `docs/**` or the caller itself. Include `workflow_dispatch` for an operator-initiated republish. Give the caller `contents: read` and `packages: write`, and pass the fleet name in `app-name` and the canonical HTTPS origin in `docs-origin`. One book can serve several installs at the same path.

The publisher verifies the book at its portal origin, publishes a source-specific `docs-<commit>` tag, then advances `docs-current` to that digest if the book and its caller still match the default branch. Its job summary records both references. The runtime app images, Helm chart and published application releases are outside this workflow. Image Updater tracks `docs-current` by digest and writes the immutable selection into the entry environment. Publish and verify the channel before enabling that binding.
