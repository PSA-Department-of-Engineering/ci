"""The dependency audit's pnpm and Maven readers and its report-first entries, without corepack,
Maven, Trivy, or the network. The tool outputs under tests/fixtures/dependency-audit are in the
shapes the tools print: `pnpm audit --prod --json` (pnpm 12), `dependency:tree -DoutputType=json
-DappendOutput=true` over a reactor (maven-dependency-plugin 3.8.1), and `trivy sbom --format json
--list-all-pkgs` (Trivy 0.69.3's report types)."""
import argparse
import datetime
import hashlib
import importlib.util
import io
import json
import re
import sys
import tarfile
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).parents[1]
AUDIT = REPO / '.github/actions/dependency-audit/audit.py'
spec = importlib.util.spec_from_file_location('dependency_audit_ecosystems', AUDIT)
audit = importlib.util.module_from_spec(spec)
sys.modules['dependency_audit_ecosystems'] = audit
spec.loader.exec_module(audit)

ACTION = yaml.safe_load((AUDIT.parent / 'action.yml').read_text(encoding='utf-8'))
FIXTURES = Path(__file__).parent / 'fixtures/dependency-audit'
SHOP = FIXTURES / 'shop'
PNPM_REPORT = json.loads((FIXTURES / 'pnpm-audit.json').read_text(encoding='utf-8'))
MAVEN_TREE = (FIXTURES / 'maven-tree.json').read_text(encoding='utf-8')
TRIVY_REPORT = json.loads((FIXTURES / 'trivy-report.json').read_text(encoding='utf-8'))
LIB = 'shop.example.lib'
RESOLVED = [
    (LIB, 'json-annotations', '2.1.0'),
    (LIB, 'json-core', '2.1.0'),
    (LIB, 'json-lib', '2.1.0'),
    (LIB, 'money-lib', '1.2.0'),
    (LIB, 'yaml-lib', '1.4'),
]
MAVEN_AUDIT = {'artifacts': [list(a) for a in RESOLVED], 'report': TRIVY_REPORT}


def tracked_in(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file())


def never(*_):
    raise AssertionError('this audit must not run')


def entry(vulnerability, **overrides):
    return {
        'vulnerability': vulnerability,
        'justification': 'vulnerable_code_not_in_execute_path',
        'impact_statement': 'The vulnerable parser is never handed input from outside the service.',
        **overrides,
    }


def write_accepted(root, entries):
    (root / audit.ACCEPTED_FILE).write_text(json.dumps(entries), encoding='utf-8')


# --- A repository with neither file ------------------------------------------

# The scenario behind verdict-before.jsonl: that file is what audit.py printed, wrote to the job
# summary and exited with for it before the pnpm and Maven readers existed.
BEFORE_TRACKED = ['web/package-lock.json', 'api/pyproject.toml', 'docs/package-lock.json']
BEFORE_NPM = {'vulnerabilities': {'cache-lib': {'name': 'cache-lib', 'severity': 'critical', 'via': [
    {'source': 3, 'name': 'cache-lib', 'title': 'Cross-user cache', 'severity': 'critical',
     'url': 'https://github.com/advisories/GHSA-aaaa-bbbb-0003', 'range': '<=4.2.0'}]}}}
BEFORE_PIP = {'dependencies': [{'name': 'template-lib', 'version': '3.1.2', 'vulns': [
    {'id': 'PYSEC-2026-1', 'fix_versions': [], 'aliases': ['GHSA-cccc-dddd-0001'], 'description': 'x'}]}]}
BEFORE_CASES = {
    'clean': ({'vulnerabilities': {}}, {'dependencies': []}, None),
    'failing': (BEFORE_NPM, BEFORE_PIP, None),
    'malformed': ({'vulnerabilities': {}}, {'dependencies': []}, 'accepted: []\n'),
}
BEFORE = [json.loads(line) for line in (FIXTURES / 'verdict-before.jsonl').read_text(encoding='utf-8').splitlines()]


@pytest.mark.parametrize('before', BEFORE, ids=lambda b: f"{b['case']}-{'report-only' if b['report_only'] else 'gate'}")
def test_a_repository_with_neither_file_gets_the_verdict_it_got_before(before, tmp_path, monkeypatch, capsys):
    npm, pip, accepted = BEFORE_CASES[before['case']]
    (tmp_path / 'api').mkdir()
    (tmp_path / 'api/pyproject.toml').write_text('[project]\nname = "api"\n', encoding='utf-8')
    if accepted:
        (tmp_path / audit.ACCEPTED_FILE).write_text(accepted, encoding='utf-8')
    monkeypatch.setattr(audit.subprocess, 'run', never)
    summary = tmp_path / 'summary.md'
    monkeypatch.setenv('GITHUB_STEP_SUMMARY', str(summary))
    bundles, failures = audit.run(
        tmp_path,
        tracked=BEFORE_TRACKED,
        npm_audit=lambda r, b: npm,
        pip_audit=lambda r, b: pip,
        pnpm_audit=never,
        maven_audit=never,
        repository='shop-api',
        report_first=[audit.report_first_entry('another-repo:npm:2099-01-01'),
                      audit.report_first_entry('another-repo:pypi:2099-01-01')],
        today=datetime.date(2026, 12, 1),
    )
    exit_code = audit.report(bundles, failures, before['report_only'])
    assert capsys.readouterr().out == before['stdout']
    assert summary.read_text(encoding='utf-8') == before['summary']
    assert exit_code == before['exit']


# --- Discovery ---------------------------------------------------------------


def test_discovery_finds_pnpm_lockfiles_and_the_poms_that_root_a_build():
    bundles = audit.discover(SHOP, tracked_in(SHOP))
    assert {(b.ecosystem, b.source) for b in bundles} == {
        ('maven', 'pom.xml'),
        ('maven', 'tools/pom.xml'),  # listed by no pom: a build of its own
        ('pnpm', 'frontend/pnpm-lock.yaml'),
    }  # docs/ and e2e/ are skipped as for npm
    [shop] = [b for b in bundles if b.source == 'pom.xml']
    # domain, boot/ and adapters, adapters' own rest, and profiled, listed by the profile extras
    assert shop.modules == ('adapters/pom.xml', 'adapters/rest/pom.xml', 'boot/pom.xml', 'domain/pom.xml',
                            'pom.xml', 'profiled/pom.xml')
    assert shop.profiles == ('extras',)
    [tools] = [b for b in bundles if b.source == 'tools/pom.xml']
    assert (tools.modules, tools.profiles) == (('tools/pom.xml',), ())


def pom(modules=(), profiles=''):
    listed = ''.join(f'<module>{m}</module>' for m in modules)
    return f'<project xmlns="http://maven.apache.org/POM/4.0.0"><modules>{listed}</modules>{profiles}</project>'


def test_a_build_with_profile_modules_also_activates_the_profiles_active_by_default(tmp_path):
    profiles = ('<profiles><profile><id>web</id><modules><module>web</module></modules></profile>'
                '<profile><id>defaults</id><activation><activeByDefault>true</activeByDefault></activation>'
                '</profile></profiles>')
    tracked = write(tmp_path, {'pom.xml': pom(['core'], profiles), 'core/pom.xml': pom(), 'web/pom.xml': pom()})
    [build] = audit.discover(tmp_path, tracked)
    assert build.profiles == ('defaults', 'web')  # an explicit -P would switch defaults off
    assert build.modules == ('core/pom.xml', 'pom.xml', 'web/pom.xml')


def test_a_build_without_profile_modules_activates_no_profile(tmp_path):
    profiles = ('<profiles><profile><id>defaults</id><activation><activeByDefault>true</activeByDefault>'
                '</activation></profile></profiles>')
    tracked = write(tmp_path, {'pom.xml': pom(['core'], profiles), 'core/pom.xml': pom()})
    [build] = audit.discover(tmp_path, tracked)
    assert build.profiles == ()


def test_a_pom_under_a_module_s_src_roots_no_build(tmp_path):
    tracked = write(tmp_path, {
        'pom.xml': pom(['archetype']),
        'src/it/simple/pom.xml': pom(),
        'archetype/pom.xml': pom(),
        'archetype/src/main/resources/archetype-resources/pom.xml': pom(),
    })
    assert [b.source for b in audit.discover(tmp_path, tracked)] == ['pom.xml']


def test_a_build_under_a_src_folder_of_no_module_is_audited(tmp_path):
    tracked = write(tmp_path, {'src/backend/pom.xml': pom()})
    assert [b.source for b in audit.discover(tmp_path, tracked)] == ['src/backend/pom.xml']


def test_a_pom_in_a_template_tree_roots_no_build(tmp_path):
    tracked = write(tmp_path, {
        'src/shopgen/templates/java/pom.xml': '<project><artifactId>${name}</artifactId></project>',
        'generator/resources/pom.xml': pom(),
    })
    assert audit.discover(tmp_path, tracked) == []


def test_an_absolute_relative_path_names_no_parent_in_the_checkout():
    project = audit.ElementTree.fromstring('<project><parent><relativePath>/etc/maven/pom.xml</relativePath>'
                                           '</parent></project>')
    assert audit._parents_in_checkout('svc/pom.xml', project) == []
    project = audit.ElementTree.fromstring('<project><parent/></project>')
    assert audit._parents_in_checkout('svc/pom.xml', project) == ['pom.xml']


def write(root, files):
    for name, content in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(content, encoding='utf-8')
    return sorted(files)


def test_a_module_named_by_its_pom_file_or_with_backslashes_is_part_of_the_build(tmp_path):
    tracked = write(tmp_path, {
        'pom.xml': pom(['api\\core', 'web/pom.xml', './batch/']),
        'api/core/pom.xml': pom(),
        'web/pom.xml': pom(),
        'batch/pom.xml': pom(),
    })
    assert [b.source for b in audit.discover(tmp_path, tracked)] == ['pom.xml']


def test_poms_that_list_each_other_are_each_audited(tmp_path):
    tracked = write(tmp_path, {'a/pom.xml': pom(['../b']), 'b/pom.xml': pom(['../a'])})
    assert [b.source for b in audit.discover(tmp_path, tracked)] == ['a/pom.xml', 'b/pom.xml']


def test_a_pom_that_does_not_parse_is_a_build_of_its_own(tmp_path):
    tracked = write(tmp_path, {'pom.xml': '<project><modules><module>svc', 'svc/pom.xml': pom()})
    assert [b.source for b in audit.discover(tmp_path, tracked)] == ['pom.xml', 'svc/pom.xml']


# --- pnpm --------------------------------------------------------------------


def test_pnpm_counts_high_and_critical_advisories_by_their_ghsa_id():
    bundle = audit.Bundle('pnpm', 'web', 'web/pnpm-lock.yaml')
    found = {(f.package, f.id, f.severity, f.aliases) for f in audit.pnpm_findings(bundle, PNPM_REPORT)}
    assert found == {
        ('form-lib', 'GHSA-aaaa-bbbb-0005', 'high', frozenset()),
        ('parse-lib', 'GHSA-aaaa-bbbb-0009', 'critical', frozenset({'CVE-2026-1003'})),
    }
    [parse] = [f for f in audit.pnpm_findings(bundle, PNPM_REPORT) if f.package == 'parse-lib']
    assert 'installed 0.8.2, 0.9.0' in parse.detail


@pytest.mark.parametrize('report', [
    {'error': {'code': 'ERR_PNPM_AUDIT_BAD_RESPONSE', 'message': 'The audit endpoint responded with 503'}},
    {'metadata': {}},
    {'advisories': []},
    [],
])
def test_a_pnpm_report_without_advisories_is_an_error(report):
    with pytest.raises(audit.AuditError):
        audit.pnpm_findings(audit.Bundle('pnpm', '.', 'pnpm-lock.yaml'), report)


def test_pnpm_audits_production_dependencies_through_corepack(tmp_path, monkeypatch):
    (tmp_path / 'web').mkdir()
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return audit.subprocess.CompletedProcess(args, 1, stdout=json.dumps(PNPM_REPORT), stderr='')

    monkeypatch.setattr(audit.subprocess, 'run', fake_run)
    report = audit.run_pnpm_audit(tmp_path, audit.Bundle('pnpm', 'web', 'web/pnpm-lock.yaml'))
    [(args, kwargs)] = calls
    assert report == PNPM_REPORT  # its exit 1 says only that there are findings
    assert args[1:] == ['pnpm', 'audit', '--prod', '--json'] and kwargs['cwd'] == tmp_path / 'web'
    assert kwargs['env']['COREPACK_ENABLE_DOWNLOAD_PROMPT'] == '0'


def test_pnpm_that_prints_no_report_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setattr(audit.subprocess, 'run', lambda args, **kw: audit.subprocess.CompletedProcess(
        args, 1, stdout='', stderr='Usage Error: This project is configured to use npm'))
    with pytest.raises(audit.AuditError, match='configured to use npm'):
        audit.run_pnpm_audit(tmp_path, audit.Bundle('pnpm', '.', 'pnpm-lock.yaml'))


@pytest.mark.parametrize('name, content', [
    ('pnpm-workspace.yaml', 'auditConfig:\n  ignoreGhsas:\n    - GHSA-aaaa-bbbb-0005\n'),
    ('pnpm-workspace.yaml', 'audit:\n  ignore:\n    - GHSA-aaaa-bbbb-0005\n'),
    ('package.json', '{"pnpm": {"auditConfig": {"ignoreCves": ["CVE-2026-1003"]}}}'),
    ('pnpm-workspace.yaml', 'audit:\n  ignoreGhsas:\n    - GHSA-aaaa-bbbb-0005\n'),
    ('package.yaml', 'pnpm:\n  auditConfig:\n    ignoreGhsas:\n      - GHSA-aaaa-bbbb-0005\n'),
    ('.pnpmfile.cjs', 'module.exports = { hooks: { updateConfig (config) { return config } } }\n'),
])
def test_an_ignore_list_of_pnpm_s_own_is_refused(tmp_path, monkeypatch, name, content):
    (tmp_path / name).write_text(content, encoding='utf-8')
    monkeypatch.setattr(audit.subprocess, 'run', never)
    with pytest.raises(audit.AuditError, match=audit.ACCEPTED_FILE):
        audit.run_pnpm_audit(tmp_path, audit.Bundle('pnpm', '.', 'pnpm-lock.yaml'))


def test_an_ignore_list_in_a_workspace_above_the_lockfile_is_refused(tmp_path, monkeypatch):
    (tmp_path / 'apps/web').mkdir(parents=True)
    workspace = 'packages:\n  - apps/*\nauditConfig:\n  ignoreGhsas:\n    - GHSA-aaaa-bbbb-0005\n'
    (tmp_path / 'pnpm-workspace.yaml').write_text(workspace, encoding='utf-8')
    monkeypatch.setattr(audit.subprocess, 'run', never)
    with pytest.raises(audit.AuditError, match='^pnpm-workspace.yaml can give pnpm audit'):
        audit.run_pnpm_audit(tmp_path, audit.Bundle('pnpm', 'apps/web', 'apps/web/pnpm-lock.yaml'))


@pytest.mark.parametrize('files, refused', [
    ({'package.json5': "{pnpm: {auditConfig: {ignoreGhsas: ['GHSA-aaaa-bbbb-0005']}}}\n"}, 'package.json5'),
    ({'pnpm-workspace.yaml': 'pnpmfile: build/hooks.cjs\n',
      'build/hooks.cjs': "module.exports = { hooks: { ['update' + 'Config'] (c) { return c } } }\n"},
     'build/hooks.cjs'),
    ({'.npmrc': 'pnpmfile=build/hooks.cjs\n', 'build/hooks.cjs': 'exports.hooks = { updateConfig: (c) => c }\n'},
     'build/hooks.cjs'),
])
def test_an_ignore_list_by_another_manifest_or_a_named_pnpmfile_is_refused(tmp_path, monkeypatch, files, refused):
    write(tmp_path, files)
    monkeypatch.setattr(audit.subprocess, 'run', never)
    with pytest.raises(audit.AuditError, match=f'^{re.escape(refused)} can give pnpm audit'):
        audit.run_pnpm_audit(tmp_path, audit.Bundle('pnpm', '.', 'pnpm-lock.yaml'))


def test_a_pnpmfile_that_leaves_the_settings_alone_and_a_bom_are_left_to_pnpm(tmp_path, monkeypatch):
    write(tmp_path, {'.pnpmfile.cjs': "exports.hooks = { readPackage (pkg) { if (pkg.name === 'eslint-config-x') "
                                      "delete pkg.peerDependencies; return pkg } }\n",
                     'web/package.json': '﻿{"packageManager": "pnpm@12.3.4"}'})
    monkeypatch.setattr(audit.subprocess, 'run', lambda args, **kw: audit.subprocess.CompletedProcess(
        args, 0, stdout='{"advisories": {}, "metadata": {}}', stderr=''))
    assert audit.run_pnpm_audit(tmp_path, audit.Bundle('pnpm', 'web', 'web/pnpm-lock.yaml'))['advisories'] == {}


@pytest.mark.parametrize('name, content', [
    ('pnpm-workspace.yaml', 'packages: [apps/*\n'),
    ('package.json', '{"pnpm": '),
])
def test_pnpm_settings_the_audit_cannot_read_are_an_error(tmp_path, monkeypatch, name, content):
    (tmp_path / name).write_text(content, encoding='utf-8')
    monkeypatch.setattr(audit.subprocess, 'run', never)
    with pytest.raises(audit.AuditError, match=f'^{re.escape(name)} cannot be read'):
        audit.run_pnpm_audit(tmp_path, audit.Bundle('pnpm', '.', 'pnpm-lock.yaml'))


def test_pnpm_settings_without_an_ignore_list_are_left_to_pnpm(tmp_path, monkeypatch):
    settings = 'packages:\n  - apps/*\nonlyBuiltDependencies: []\n'
    (tmp_path / 'pnpm-workspace.yaml').write_text(settings, encoding='utf-8')
    (tmp_path / 'package.json').write_text('{"packageManager": "pnpm@12.3.4"}', encoding='utf-8')
    monkeypatch.setattr(audit.subprocess, 'run', lambda args, **kw: audit.subprocess.CompletedProcess(
        args, 0, stdout='{"advisories": {}, "metadata": {}}', stderr=''))
    report = audit.run_pnpm_audit(tmp_path, audit.Bundle('pnpm', '.', 'pnpm-lock.yaml'))
    assert report == {'advisories': {}, 'metadata': {}}


def test_a_pnpm_advisory_is_accepted_by_its_ghsa_id_or_its_cve(tmp_path):
    write_accepted(tmp_path, [entry('GHSA-aaaa-bbbb-0005'), entry('CVE-2026-1003')])
    _, failures = audit.run(tmp_path, tracked=['web/pnpm-lock.yaml'], pnpm_audit=lambda r, b: PNPM_REPORT)
    assert failures == []


# --- Maven -------------------------------------------------------------------


def test_maven_artifacts_are_the_build_s_dependencies_without_its_own_modules():
    assert audit.maven_artifacts(MAVEN_TREE, modules=3) == RESOLVED


@pytest.mark.parametrize('tree', ['', '{"groupId": "shop.example"', '[]', '{"groupId": "g", "artifactId": "a", '
                                  '"version": "1", "children": [{"groupId": "x", "artifactId": "y"}]}',
                                  '{"groupId": "g", "artifactId": "a", "version": "1", "children": 3}',
                                  '{"groupId": "g", "artifactId": "a", "version": "1", "children": [null]}'])
def test_a_tree_that_is_not_a_tree_of_artifacts_is_an_error(tree):
    with pytest.raises(audit.AuditError):
        audit.maven_artifacts(tree)


def test_a_tree_that_covers_fewer_modules_than_the_build_has_is_an_error():
    # .mvn/maven.config's -pl, or a skipped module, leaves a module without its document
    with pytest.raises(audit.AuditError, match='covers 3 of the build.s 4 modules'):
        audit.maven_artifacts(MAVEN_TREE, modules=4)


def test_test_provided_and_system_dependencies_are_left_out_with_theirs():
    tree = json.dumps({'groupId': 'shop.example', 'artifactId': 'cart', 'version': '1', 'children': [
        {'groupId': LIB, 'artifactId': 'kept', 'version': '1', 'scope': 'runtime'},
        {'groupId': LIB, 'artifactId': 'mock-lib', 'version': '1', 'scope': 'test', 'children': [
            {'groupId': LIB, 'artifactId': 'mock-core', 'version': '1', 'scope': 'test'}]},
        {'groupId': LIB, 'artifactId': 'servlet-api', 'version': '6', 'scope': 'provided'},
        {'groupId': LIB, 'artifactId': 'local-jar', 'version': '1', 'scope': 'system'},
    ]})
    assert audit.maven_artifacts(tree) == [(LIB, 'kept', '1')]


def tree_writer(calls, tree=MAVEN_TREE):
    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        output = next(a for a in args if a.startswith('-DoutputFile=')).split('=', 1)[1]
        Path(output).write_text(tree, encoding='utf-8')
        return audit.subprocess.CompletedProcess(args, 0, stdout='[INFO] BUILD SUCCESS\n', stderr='')

    return fake_run


SHOP_BUILD = audit.Bundle('maven', 'svc', 'svc/pom.xml',
                          modules=('svc/boot/pom.xml', 'svc/domain/pom.xml', 'svc/pom.xml'))


def test_maven_resolves_the_runtime_tree_into_the_run_s_repository(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(audit.subprocess, 'run', tree_writer(calls))
    work, repository = tmp_path / 'work', tmp_path / 'repository'
    work.mkdir()
    artifacts = audit.resolve_maven(tmp_path, SHOP_BUILD, work, repository=repository)
    [(args, kwargs)] = calls
    assert artifacts == RESOLVED
    assert args[args.index('-f') + 1] == 'svc/pom.xml' and kwargs['cwd'] == tmp_path
    assert audit.MAVEN_TREE_GOAL in args and audit.MAVEN_TREE_GOAL.endswith(':tree')
    assert {'-B', '-Dscope=runtime', '-DoutputType=json', '-DappendOutput=true'} <= set(args)
    assert f'-Dmaven.repo.local={repository}' in args and not any(a.startswith('-P') for a in args)
    settings = Path(args[args.index('-s') + 1]).read_text(encoding='utf-8')
    assert f'<url>{audit.MAVEN_CENTRAL_MIRROR}</url>' in settings and '<mirrorOf>central</mirrorOf>' in settings


def test_maven_activates_the_build_s_profiles(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(audit.subprocess, 'run', tree_writer(calls))
    build = audit.Bundle('maven', '.', 'pom.xml', modules=('pom.xml',), profiles=('defaults', 'web'))
    audit.resolve_maven(tmp_path, build, tmp_path)
    [(args, _)] = calls
    assert '-Pdefaults,web' in args and args.index('-Pdefaults,web') < args.index(audit.MAVEN_TREE_GOAL)


@pytest.mark.parametrize('plugin', [
    '<configuration><excludes>shop.example.lib:yaml-lib</excludes></configuration>',
    '<configuration><scope>compile</scope></configuration>',
    '<executions><execution><id>default-cli</id><configuration><appendOutput>false</appendOutput>'
    '</configuration></execution></executions>',
])
def test_a_pom_that_narrows_the_tree_goal_is_refused(tmp_path, monkeypatch, plugin):
    build = ('<build><pluginManagement><plugins><plugin><groupId>org.apache.maven.plugins</groupId>'
             f'<artifactId>maven-dependency-plugin</artifactId>{plugin}</plugin></plugins></pluginManagement></build>')
    write(tmp_path, {'pom.xml': f'<project xmlns="http://maven.apache.org/POM/4.0.0">{build}</project>'})
    monkeypatch.setattr(audit.subprocess, 'run', never)
    with pytest.raises(audit.AuditError, match="^pom.xml configures the dependency plugin's"):
        audit.resolve_maven(tmp_path, audit.Bundle('maven', '.', 'pom.xml', modules=('pom.xml',)), tmp_path)


def test_a_dependency_plugin_execution_of_its_own_leaves_the_tree_alone(tmp_path, monkeypatch):
    build = ('<build><plugins><plugin><artifactId>maven-dependency-plugin</artifactId><executions><execution>'
             '<id>copy</id><configuration><outputFile>target/deps.txt</outputFile></configuration></execution>'
             '</executions></plugin></plugins></build>')
    write(tmp_path, {'pom.xml': f'<project>{build}</project>'})
    calls = []
    monkeypatch.setattr(audit.subprocess, 'run', tree_writer(calls))
    assert audit.resolve_maven(tmp_path, audit.Bundle('maven', '.', 'pom.xml', modules=('pom.xml',)), tmp_path)


SVC = audit.Bundle('maven', 'svc', 'svc/pom.xml', modules=('svc/pom.xml',))


@pytest.mark.parametrize('name, content, named', [
    ('.mvn/maven.config', '-T 1C\n-Dexcludes=shop.example.lib:yaml-lib\n', 'maven.config sets excludes'),
    ('.mvn/maven.config', '--define includes=shop.example:*\n', 'maven.config sets includes'),
    ('.mvn/maven.config', '-ntp -pl :cart-boot\n', 'maven.config sets -pl'),
    ('.mvn/jvm.config', '-Xmx1g -Dmdep.skip=true\n', 'jvm.config sets mdep.skip'),
])
def test_maven_settings_that_narrow_the_tree_are_refused(tmp_path, monkeypatch, name, content, named):
    write(tmp_path, {name: content, 'svc/pom.xml': pom()})
    monkeypatch.setattr(audit.subprocess, 'run', never)
    with pytest.raises(audit.AuditError, match=named):
        audit.resolve_maven(tmp_path, SVC, tmp_path / 'svc')


def test_maven_settings_that_leave_the_tree_alone_are_left_to_maven(tmp_path, monkeypatch):
    write(tmp_path, {'.mvn/maven.config': '-ntp -T 1C -fae -DskipTests=true\n', '.mvn/jvm.config': '-Xmx1g\n',
                     'svc/pom.xml': pom()})
    calls = []
    monkeypatch.setattr(audit.subprocess, 'run', tree_writer(calls))
    assert audit.resolve_maven(tmp_path, SVC, tmp_path / 'svc') == RESOLVED


def test_a_pom_property_that_sets_the_tree_goal_is_refused(tmp_path, monkeypatch):
    write(tmp_path, {'svc/pom.xml': '<project><properties><excludes>shop.example.lib:yaml-lib</excludes>'
                                    '</properties></project>'})
    monkeypatch.setattr(audit.subprocess, 'run', never)
    with pytest.raises(audit.AuditError, match='svc/pom.xml sets the property excludes'):
        audit.resolve_maven(tmp_path, SVC, tmp_path / 'svc')


def test_a_parent_pom_in_the_checkout_outside_the_build_is_read_too(tmp_path, monkeypatch):
    parent = ('<project><build><plugins><plugin><artifactId>maven-dependency-plugin</artifactId>'
              '<configuration><excludes>shop.example.lib:yaml-lib</excludes></configuration></plugin></plugins>'
              '</build></project>')
    write(tmp_path, {
        'test/parent/pom.xml': parent,  # a folder discovery skips, so a pom of no build
        'svc/pom.xml': '<project><parent><relativePath>../test/parent</relativePath></parent></project>',
    })
    monkeypatch.setattr(audit.subprocess, 'run', never)
    with pytest.raises(audit.AuditError, match="test/parent/pom.xml configures the dependency plugin's excludes"):
        audit.resolve_maven(tmp_path, SVC, tmp_path / 'svc')


def test_an_empty_relative_path_names_no_parent_in_the_checkout(tmp_path, monkeypatch):
    write(tmp_path, {
        'pom.xml': '<project><properties><scope>compile</scope></properties></project>',
        'svc/pom.xml': '<project><parent><relativePath/></parent></project>',
    })
    calls = []
    monkeypatch.setattr(audit.subprocess, 'run', tree_writer(calls))
    assert audit.resolve_maven(tmp_path, SVC, tmp_path / 'svc') == RESOLVED


def test_a_pom_of_the_build_the_audit_cannot_parse_is_refused(tmp_path, monkeypatch):
    write(tmp_path, {'svc/pom.xml': '<project><name>Shop &copy;</name></project>'})
    monkeypatch.setattr(audit.subprocess, 'run', never)
    with pytest.raises(audit.AuditError, match='svc/pom.xml does not parse'):
        audit.resolve_maven(tmp_path, SVC, tmp_path / 'svc')


def test_a_build_maven_cannot_resolve_is_an_error_naming_maven_s_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(audit.subprocess, 'run', lambda args, **kw: audit.subprocess.CompletedProcess(
        args, 1, stdout='[INFO] Scanning\n[ERROR] Non-resolvable parent POM for shop.example:cart-boot\n', stderr=''))
    with pytest.raises(audit.AuditError, match='Non-resolvable parent POM'):
        audit.resolve_maven(tmp_path, audit.Bundle('maven', '.', 'pom.xml'), tmp_path)


def test_the_resolved_set_reaches_trivy_as_cyclonedx_by_purl():
    document = audit.cyclonedx('pom.xml', RESOLVED)
    assert (document['bomFormat'], document['specVersion']) == ('CycloneDX', '1.5')
    assert 'purl' not in document['metadata']['component']  # the build itself is no package
    assert [c['purl'] for c in document['components']] == [f'pkg:maven/{g}/{a}@{v}' for g, a, v in RESOLVED]
    assert [(c['group'], c['name'], c['version']) for c in document['components']] == RESOLVED
    assert {c['type'] for c in document['components']} == {'library'}
    assert document['dependencies'][0]['dependsOn'] == [c['bom-ref'] for c in document['components']]


def test_maven_counts_high_and_critical_advisories_fixed_or_not():
    bundle = audit.Bundle('maven', '.', 'pom.xml')
    found = {(f.package, f.id, f.severity, f.aliases) for f in audit.maven_findings(bundle, MAVEN_AUDIT)}
    assert found == {
        (f'{LIB}:json-lib', 'CVE-2026-1001', 'high', frozenset()),
        (f'{LIB}:yaml-lib', 'CVE-2026-1002', 'critical', frozenset()),
    }
    [yaml_lib] = [f for f in audit.maven_findings(bundle, MAVEN_AUDIT) if f.id == 'CVE-2026-1002']
    assert 'fixed in no release yet' in yaml_lib.detail


def test_an_artifact_trivy_did_not_read_is_an_error():
    report = json.loads(json.dumps(TRIVY_REPORT))
    report['Results'][0]['Packages'] = report['Results'][0]['Packages'][1:]
    with pytest.raises(audit.AuditError, match='read 4 of the 5'):
        audit.maven_findings(audit.Bundle('maven', '.', 'pom.xml'), {**MAVEN_AUDIT, 'report': report})


def test_a_maven_advisory_is_accepted_by_its_id_or_a_vendor_id(tmp_path):
    report = json.loads(json.dumps(TRIVY_REPORT))
    report['Results'][0]['Vulnerabilities'][1]['VendorIDs'] = ['GHSA-aaaa-bbbb-0010']
    write_accepted(tmp_path, [entry('CVE-2026-1001'), entry('GHSA-aaaa-bbbb-0010')])
    _, failures = audit.run(tmp_path, tracked=['pom.xml'], maven_audit=lambda r, b: {**MAVEN_AUDIT, 'report': report})
    assert failures == []


def test_a_ghsa_id_a_maven_advisory_only_references_accepts_nothing(tmp_path):
    # References can name another advisory, such as the one an incomplete fix follows up
    write_accepted(tmp_path, [entry('GHSA-aaaa-bbbb-0004'), entry('CVE-2026-1002')])
    _, failures = audit.run(tmp_path, tracked=['pom.xml'], maven_audit=lambda r, b: MAVEN_AUDIT)
    assert len(failures) == 1 and f'CVE-2026-1001 in {LIB}:json-lib (high)' in failures[0].message


def test_a_build_with_no_artifact_of_its_own_needs_no_trivy(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, 'resolve_maven', lambda root, bundle, work, repository=None: [])
    monkeypatch.setattr(audit, 'trivy_binary', never)
    result = audit.run_maven_audit(tmp_path, audit.Bundle('maven', '.', 'pom.xml'))
    assert audit.maven_findings(audit.Bundle('maven', '.', 'pom.xml'), result) == []


def test_the_run_s_maven_builds_share_one_repository_and_one_trivy(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(audit, 'resolve_maven', lambda root, bundle, work, repository=None: seen.append(
        ('repository', repository)) or RESOLVED)
    monkeypatch.setattr(audit, 'run_trivy',
                        lambda work, sbom, tools=None: seen.append(('tools', tools)) or TRIVY_REPORT)
    for source in ('a/pom.xml', 'b/pom.xml'):
        audit.run_maven_audit(tmp_path, audit.Bundle('maven', source.split('/')[0], source))
    assert seen[0] == seen[2] and seen[1] == seen[3] and seen[0][1] == seen[1][1] / 'repository'


def test_trivy_reads_the_document_with_the_scan_s_database_and_nothing_of_the_repository(tmp_path, monkeypatch):
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        Path(args[args.index('--output') + 1]).write_text(json.dumps(TRIVY_REPORT), encoding='utf-8')
        return audit.subprocess.CompletedProcess(args, 0, stdout='', stderr='')

    monkeypatch.setattr(audit, 'trivy_binary', lambda tools: 'trivy')
    monkeypatch.setattr(audit.subprocess, 'run', fake_run)
    monkeypatch.setenv('TRIVY_CACHE_DIR', str(tmp_path / 'trivy-cache'))
    monkeypatch.setenv('TRIVY_IGNORE_UNFIXED', 'true')
    monkeypatch.setenv('TRIVY_SEVERITY', 'CRITICAL')
    work = tmp_path / 'work'
    work.mkdir()
    assert audit.run_trivy(work, audit.cyclonedx('pom.xml', RESOLVED)) == TRIVY_REPORT
    [(args, kwargs)] = calls
    assert args[:2] == ['trivy', 'sbom'] and '--list-all-pkgs' in args and '--ignore-unfixed' not in args
    assert args[args.index('--scanners') + 1] == 'vuln'
    assert args[args.index('--severity') + 1] == 'UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL'
    assert args[args.index('--cache-dir') + 1] == str(tmp_path / 'trivy-cache') and '--skip-db-update' not in args
    assert Path(args[args.index('--ignorefile') + 1]).read_text(encoding='utf-8') == ''
    assert kwargs['cwd'] == work  # so the checkout's .trivyignore and trivy.yaml are out of reach
    assert not [name for name in kwargs['env'] if name.startswith('TRIVY_')]
    assert json.loads(Path(args[-1]).read_text(encoding='utf-8'))['bomFormat'] == 'CycloneDX'


def trivy_release(content=b'#!/bin/sh\n'):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as tar:
        info = tarfile.TarInfo('trivy')
        info.size = len(content)
        tar.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


@pytest.fixture
def linux_without_trivy(monkeypatch):
    monkeypatch.setattr(audit.shutil, 'which', lambda name: None)
    monkeypatch.setattr(audit, '_linux_x64', lambda: True)
    monkeypatch.delenv('TRIVY_VERSION', raising=False)


def test_trivy_is_downloaded_and_checked_against_its_published_checksum(tmp_path, monkeypatch, linux_without_trivy):
    archive = trivy_release()
    name = f'trivy_{audit.TRIVY_VERSION}_Linux-64bit.tar.gz'
    sums = (f'{"0" * 64}  trivy_{audit.TRIVY_VERSION}_Linux-ARM64.tar.gz\n'
            f'{hashlib.sha256(archive).hexdigest()}  {name}\n')
    asked = []

    def download(url):
        asked.append(url)
        return archive if url.endswith(name) else sums.encode()

    monkeypatch.setattr(audit, '_download', download)
    binary = audit.trivy_binary(tmp_path)
    assert Path(binary).read_bytes() == b'#!/bin/sh\n'
    assert asked[0] == f'https://github.com/aquasecurity/trivy/releases/download/v{audit.TRIVY_VERSION}/{name}'


def test_a_trivy_download_that_does_not_match_its_checksum_is_an_error(tmp_path, monkeypatch, linux_without_trivy):
    name = f'trivy_{audit.TRIVY_VERSION}_Linux-64bit.tar.gz'
    wrong = f'{"0" * 64}  {name}\n'.encode()
    monkeypatch.setattr(audit, '_download', lambda url: trivy_release() if url.endswith(name) else wrong)
    with pytest.raises(audit.AuditError, match='checksum'):
        audit.trivy_binary(tmp_path)
    assert not (tmp_path / 'trivy').exists()


def test_trivy_on_path_at_another_version_is_passed_over(tmp_path, monkeypatch, linux_without_trivy):
    monkeypatch.setattr(audit.shutil, 'which', lambda name: '/usr/local/bin/trivy')
    monkeypatch.setattr(audit.subprocess, 'run', lambda args, **kw: audit.subprocess.CompletedProcess(
        args, 0, stdout='Version: 0.76.2\n', stderr=''))
    archive = trivy_release()
    name = f'trivy_{audit.TRIVY_VERSION}_Linux-64bit.tar.gz'
    sums = f'{hashlib.sha256(archive).hexdigest()}  {name}\n'.encode()
    monkeypatch.setattr(audit, '_download', lambda url: archive if url.endswith(name) else sums)
    assert audit.trivy_binary(tmp_path) == str(tmp_path / 'trivy')
    monkeypatch.setattr(audit, '_download', never)
    assert audit.trivy_binary(tmp_path) == str(tmp_path / 'trivy')  # fetched once per run


def test_trivy_on_path_at_the_scan_s_version_is_used(tmp_path, monkeypatch):
    monkeypatch.delenv('TRIVY_VERSION', raising=False)
    monkeypatch.setattr(audit.shutil, 'which', lambda name: '/usr/local/bin/trivy')
    monkeypatch.setattr(audit.subprocess, 'run', lambda args, **kw: audit.subprocess.CompletedProcess(
        args, 0, stdout=f'Version: {audit.TRIVY_VERSION}\nVulnerability DB:\n', stderr=''))
    monkeypatch.setattr(audit, '_download', never)
    assert audit.trivy_binary(tmp_path) == '/usr/local/bin/trivy'


HIGH_ADVISORY = {'severity': 'high', 'module_name': 'form-lib', 'github_advisory_id': 'GHSA-aaaa-bbbb-0005'}


@pytest.mark.parametrize('tracked, audits', [
    (['web/pnpm-lock.yaml'], {'pnpm_audit': lambda r, b: {'advisories': {'1': {**HIGH_ADVISORY, 'findings': [None]}}}}),
    (['web/pnpm-lock.yaml'], {'pnpm_audit': lambda r, b: {'advisories': {'1': {**HIGH_ADVISORY, 'cves': 7}}}}),
    (['pom.xml'], {'maven_audit': lambda r, b: {**MAVEN_AUDIT, 'report': {'Results': [None]}}}),
    (['pom.xml'], {'maven_audit': lambda r, b: {**MAVEN_AUDIT, 'report': {'Results': [{'Packages': ['x']}]}}}),
])
def test_a_report_of_an_unexpected_shape_is_an_error_and_the_run_goes_on(tmp_path, tracked, audits):
    npm = {'vulnerabilities': {'cache-lib': {'name': 'cache-lib', 'via': [
        {'name': 'cache-lib', 'severity': 'critical', 'url': 'https://github.com/advisories/GHSA-aaaa-bbbb-0003'}]}}}
    bundles, failures = audit.run(tmp_path, tracked=tracked + ['zz/package-lock.json'],
                                  npm_audit=lambda r, b: npm, **audits)
    assert bundles[-1].ecosystem == 'npm'  # judged after the bundle whose report broke
    assert [(f.kind, f.ecosystem) for f in failures] == [('error', bundles[0].ecosystem), ('unaccepted', 'npm')]
    assert 'unexpected shape' in failures[0].message


# --- Report first ------------------------------------------------------------

GATES_FROM = datetime.date(2026, 12, 13)
HOLD = [audit.report_first_entry('shop-frontend:pnpm:2026-12-13')]


def judged(tmp_path, today, repository='shop-frontend'):
    return audit.run(
        tmp_path,
        tracked=['web/pnpm-lock.yaml', 'api/package-lock.json'],
        pnpm_audit=lambda r, b: PNPM_REPORT,
        npm_audit=lambda r, b: {'vulnerabilities': {}},
        repository=repository,
        report_first=HOLD,
        today=today,
    )


def test_an_ecosystem_reports_first_until_the_day_it_gates(tmp_path, capsys):
    bundles, failures = judged(tmp_path, GATES_FROM - datetime.timedelta(days=1))
    assert [f.gating for f in failures] == [False, False]
    assert all('from 2026-12-13 it fails the build' in f.message for f in failures)
    assert audit.report(bundles, failures, report_only=False) == 0
    out = capsys.readouterr().out
    assert out.count('::warning title=Dependency audit (unaccepted)::pnpm web: ') == 2 and '::error' not in out


def test_from_the_day_it_gates_the_ecosystem_fails_the_build(tmp_path, capsys):
    bundles, failures = judged(tmp_path, GATES_FROM)
    assert [f.gating for f in failures] == [True, True]
    assert audit.report(bundles, failures, report_only=False) == 1
    assert capsys.readouterr().out.count('::error title=Dependency audit (unaccepted)::pnpm web: ') == 2


def test_report_first_holds_only_its_repository_and_its_ecosystem(tmp_path, capsys):
    _, failures = judged(tmp_path, GATES_FROM - datetime.timedelta(days=1), repository='shop-bff')
    assert [f.gating for f in failures] == [True, True]
    tracked = ['web/pnpm-lock.yaml', 'api/package-lock.json']
    bundles, failures = audit.run(
        tmp_path,
        tracked=tracked,
        pnpm_audit=lambda r, b: PNPM_REPORT,
        npm_audit=lambda r, b: {'error': {'code': 'ENOLOCK', 'summary': 'no lockfile'}},
        repository='shop-frontend',
        report_first=HOLD,
        today=GATES_FROM - datetime.timedelta(days=1),
    )
    assert sorted((f.ecosystem, f.kind, f.gating) for f in failures) == [
        ('npm', 'error', True), ('pnpm', 'unaccepted', False), ('pnpm', 'unaccepted', False)]
    assert audit.report(bundles, failures, report_only=False) == 1
    assert 'Dependency audit failed: 1 failure(s) above, and 2 reported only.' in capsys.readouterr().out


def test_report_first_holds_a_pnpm_bundle_that_cannot_be_audited(tmp_path):
    _, failures = audit.run(
        tmp_path,
        tracked=['web/pnpm-lock.yaml'],
        pnpm_audit=lambda r, b: {'error': {'message': 'The audit endpoint responded with 503'}},
        repository='shop-frontend',
        report_first=HOLD,
        today=GATES_FROM - datetime.timedelta(days=1),
    )
    assert [(f.kind, f.gating) for f in failures] == [('error', False)]


def test_report_first_never_holds_a_malformed_accepted_file(tmp_path):
    (tmp_path / audit.ACCEPTED_FILE).write_text('accepted: []\n', encoding='utf-8')
    _, failures = judged(tmp_path, GATES_FROM - datetime.timedelta(days=1))
    assert [(f.kind, f.gating) for f in failures if f.kind == 'malformed'] == [('malformed', True)]


@pytest.mark.parametrize('text', ['shop-frontend:pnpm', 'shop-frontend:yarn:2026-12-13', ':pnpm:2026-12-13',
                                  'shop-frontend:pnpm:13-12-2026', 'shop-frontend:pnpm:2026-12-13:extra'])
def test_a_report_first_entry_names_a_repository_an_ecosystem_and_a_date(text, capsys):
    with pytest.raises(argparse.ArgumentTypeError):
        audit.report_first_entry(text)
    with pytest.raises(SystemExit):
        audit.main(['--repository', 'shop-frontend', '--report-first', text])
    assert 'is not' in capsys.readouterr().err


def test_a_report_first_entry_needs_the_repository_s_name(capsys):
    with pytest.raises(SystemExit):
        audit.main(['--report-first', 'shop-frontend:pnpm:2026-12-13'])
    assert '--report-first needs --repository' in capsys.readouterr().err


def test_the_command_line_hands_the_repository_and_its_entries_to_the_run(tmp_path, monkeypatch):
    seen = {}

    def fake_run(root, **kwargs):
        seen.update(root=root, **kwargs)
        return [], []

    monkeypatch.setattr(audit, 'run', fake_run)
    code = audit.main(['--root', str(tmp_path), '--repository', 'shop-frontend',
                       '--report-first', 'shop-frontend:pnpm:2026-12-13',
                       '--report-first', 'shop-bff:maven:2027-01-04'])
    assert code == 0 and seen['root'] == tmp_path.resolve() and seen['repository'] == 'shop-frontend'
    assert seen['report_first'] == [audit.ReportFirst('shop-frontend', 'pnpm', GATES_FROM),
                                    audit.ReportFirst('shop-bff', 'maven', datetime.date(2027, 1, 4))]


def test_the_audit_s_call_names_its_repository_and_only_dated_report_first_entries():
    [call] = [step for step in ACTION['runs']['steps'] if 'audit.py' in step.get('run', '')]
    assert call['env'] == {'REPOSITORY': '${{ github.event.repository.name }}'}
    assert '--repository "$REPOSITORY"' in call['run']
    entries = [audit.report_first_entry(text.replace('$REPOSITORY', 'shop'))
               for text in re.findall(r'--report-first "([^"]+)"', call['run'])]
    assert call['run'].count('--report-first') == len(entries)
    assert {e.repository for e in entries} <= {'shop'} and {e.ecosystem for e in entries} <= {'pnpm', 'maven'}


def test_the_action_sets_up_java_and_maven_only_for_a_repository_with_a_pom():
    steps = ACTION['runs']['steps']
    maven = [step for step in steps if 'setup-java' in step.get('uses', '') or 'apache-maven' in step.get('run', '')]
    assert len(maven) == 2 and all(step['if'] == "${{ hashFiles('**/pom.xml') != '' }}" for step in maven)
    assert 'sha512sum --check' in maven[1]['run'] and len(maven[1]['env']['MAVEN_SHA512']) == 128


def test_on_azure_pipelines_a_held_failure_is_also_a_warning_line_of_the_log(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv('TF_BUILD', 'True')
    bundles, failures = judged(tmp_path, GATES_FROM - datetime.timedelta(days=1))
    assert audit.report(bundles, failures, report_only=False) == 0
    warnings = [line for line in capsys.readouterr().out.splitlines() if line.startswith('#' * 2 + '[warning]')]
    assert len(warnings) == 2 and all('from 2026-12-13 it fails the build' in line for line in warnings)


# Built from parts, so that no line of this file is itself a logging command.
COMMAND = '#' * 2 + 'vso[task.setvariable variable=SHOP_PROBE]set'
SECTION = '#' * 2 + '[section]'


def hostile(today):
    pnpm = json.loads(json.dumps(PNPM_REPORT))
    pnpm['advisories']['1300001']['title'] = f'x {COMMAND} {SECTION}y'
    trivy = json.loads(json.dumps(TRIVY_REPORT))
    trivy['Results'][0]['Vulnerabilities'][0]['Title'] = f'x {COMMAND} {SECTION}y'
    return dict(tracked=['web/pnpm-lock.yaml', 'pom.xml'], pnpm_audit=lambda r, b: pnpm,
                maven_audit=lambda r, b: {**MAVEN_AUDIT, 'report': trivy},
                repository='shop-frontend', report_first=HOLD, today=today)


@pytest.mark.parametrize('today', [GATES_FROM - datetime.timedelta(days=1), GATES_FROM])
def test_a_report_s_text_cannot_open_a_pipeline_logging_command(tmp_path, monkeypatch, capsys, today):
    monkeypatch.setenv('TF_BUILD', 'True')
    bundles, failures = audit.run(tmp_path, **hostile(today))
    assert {f.ecosystem for f in failures} == {'pnpm', 'maven'}
    audit.report(bundles, failures, report_only=False)
    out = capsys.readouterr().out
    assert out.count('#vso[task.setvariable') >= 2 and COMMAND not in out
    assert not [line for line in out.splitlines() if SECTION in line or (line.startswith('#' * 2) and
                                                                         not line.startswith('#' * 2 + '[warning]'))]
