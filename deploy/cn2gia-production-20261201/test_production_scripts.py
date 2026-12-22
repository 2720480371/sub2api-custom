"""Pure-stdlib unittest suite for CN2-GIA production deployment scripts."""
import contextlib
import fcntl
import grp
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
BINARY_SHA = '4d0b393da1c38de724622853bec7081938e5138c8d99418eb50de4216a3ffbdc'
LEGACY_SOURCE_SHA = 'bbfb5b85463ed102b21d0e100d0c33a322a1fdbdf9b36803cc9c4c3d750ebd0e'
FALLBACK_SHA = 'e092d8fe3fb6abd66ecdc1da5ac1c094d9aaadd07a8d3df752dc5f7d09997812'
BASELINE_424 = ('20d86805aa7d54a3e7614cb8ce3a4f0c790d3ae0', 424)
BASELINE_433 = ('1e1a48f7d6990bdc0398085e39c2f186582dac08', 433)
APP_UID = 901
APP_GID = 902


def sha256(data):
    if isinstance(data, str):
        data = data.encode('utf-8')
    return hashlib.sha256(data).hexdigest()


def make_stat(st_mode, st_uid=0, st_gid=0):
    return os.stat_result((st_mode, 1, 1, 1, st_uid, st_gid, 0, 0, 0, 0))


def load_common():
    spec = importlib.util.spec_from_file_location('production_common_under_test', HERE / 'production-common.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_script_as_root(filename, module_name, common_mod):
    """Load one of the three entry scripts while simulating root-owned script files."""
    script_path = HERE / filename
    orig_lstat = Path.lstat
    real_exec_module = importlib.machinery.SourceFileLoader.exec_module

    bootstrap_targets = {
        str(HERE),
        str(script_path),
        str(HERE / 'production-common.py'),
    }

    def fake_lstat(self, *args, **kwargs):
        info = orig_lstat(self, *args, **kwargs)
        if str(self) in bootstrap_targets:
            mode = stat.S_IFMT(info.st_mode) | (stat.S_IMODE(info.st_mode) & ~0o022)
            return make_stat(mode, st_uid=0, st_gid=0)
        return info

    def fake_exec_module(loader, module):
        if module.__name__ == 'production_common':
            module.__dict__.update(common_mod.__dict__)
            return
        return real_exec_module(loader, module)

    spec = importlib.util.spec_from_file_location(module_name, script_path)
    mod = importlib.util.module_from_spec(spec)
    with mock.patch.object(Path, 'lstat', fake_lstat), \
            mock.patch.object(importlib.machinery.SourceFileLoader, 'exec_module', fake_exec_module):
        spec.loader.exec_module(mod)
    mod.m = common_mod
    return mod


class ProductionFixture:
    """Self-contained temp directory mirroring /opt/cn2gia-migration/02."""

    def __init__(self, test_case):
        self.tmp = tempfile.TemporaryDirectory()
        test_case.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / '02'
        self.private = self.root / 'private'
        self.production = self.root / 'production'
        self.data = self.production / 'data'
        self.tmp_dir = self.production / 'tmp'
        self.artifacts = self.root / 'artifacts'
        self.fallback = self.artifacts / 'runtime-resources/old-fire-model-pricing-fallback.json'
        self.sources = Path(self.tmp.name) / 'sources'
        self.etc_unit = Path(self.tmp.name) / 'cn2gia-fire.service'
        self.cred_config = Path(self.tmp.name) / 'fire-config'
        self.dropin_dir = Path(self.tmp.name) / 'dropin'

        for d in [self.private, self.production, self.data, self.data / 'secrets',
                  self.tmp_dir, self.fallback.parent, self.sources, self.dropin_dir]:
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)

        self.config_bytes = b'server:\n  mode: release\ngateway:\n  timeout: 30s\n'
        self.pricing_bytes = b'{"models":{}}\n'
        self.pricing_sha = sha256(self.pricing_bytes)
        self.installed_bytes = b'installed\n'
        self.key_bytes = b'super-secret-credential-key'
        self.binary_bytes = b'fake-binary-v0.2.26'
        self.fallback_bytes = b'fake-fallback-pricing'

        (self.artifacts / 'sub2api').write_bytes(self.binary_bytes)
        os.chmod(self.artifacts / 'sub2api', 0o755)
        self.fallback.write_bytes(self.fallback_bytes)
        os.chmod(self.fallback, 0o644)

        for name in ['cn2gia-fire.service', 'production-preflight.py',
                     'production-common.py', 'configure-production.py']:
            target = self.production / name
            target.write_bytes((HERE / name).read_bytes())
            os.chmod(target, 0o644)
        self.etc_unit.write_bytes((HERE / 'cn2gia-fire.service').read_bytes())
        os.chmod(self.etc_unit, 0o644)

        (self.data / 'config.yaml').write_bytes(self.config_bytes)
        (self.data / '.installed').write_bytes(self.installed_bytes)
        (self.data / 'model_pricing.json').write_bytes(self.pricing_bytes)
        (self.data / 'model_pricing.sha256').write_text(self.pricing_sha + '\n', encoding='utf-8')
        self.key_path = self.data / 'secrets/credential-operations.key'
        self.key_path.write_bytes(self.key_bytes)
        os.chmod(self.key_path, 0o600)
        self.cred_config.write_bytes(self.config_bytes)
        os.chmod(self.cred_config, 0o400)

        self.source_env_list = [
            'RUN_MODE=standard',
            'TOTP_ENCRYPTION_KEY=totp-secret-value',
            'CUSTOM_TASK_ENABLED=true',
            'GOMEMLIMIT=384MiB',
            'GOMAXPROCS=2',
            'SSL_CERT_FILE=/tmp/synthetic.pem',
        ]
        self.inspect_obj = [{
            'Name': '/fire-sub2api',
            'Image': 'sha256:1aa17093d71ae1c72c56065daefe4681d64ad1755d311fd3f1d02cf4ed50df15',
            'Config': {'Env': self.source_env_list},
        }]
        self.deps_obj = {
            'DATABASE_HOST': '127.0.0.1',
            'DATABASE_PORT': '5432',
            'DATABASE_USER': 'fire_app',
            'DATABASE_PASSWORD': 'db-password',
            'DATABASE_DBNAME': 'fire_sub2api',
            'DATABASE_SSLMODE': 'disable',
            'REDIS_HOST': '127.0.0.1',
            'REDIS_PORT': '6379',
            'REDIS_USERNAME': '',
            'REDIS_PASSWORD': 'redis-password',
            'REDIS_DB': '0',
            'REDIS_ENABLE_TLS': 'false',
        }
        self.source_inspect_path = self.sources / 'inspect.json'
        self.source_config_path = self.sources / 'config.yaml'
        self.deps_path = self.sources / 'deps.json'
        self.source_inspect_path.write_text(json.dumps(self.inspect_obj), encoding='utf-8')
        self.source_config_path.write_bytes(self.config_bytes)
        self.deps_path.write_text(json.dumps(self.deps_obj), encoding='utf-8')
        for p in [self.source_inspect_path, self.source_config_path, self.deps_path]:
            os.chmod(p, 0o600)

        self.mode_overrides = {}
        self.uid_overrides = {}
        self.gid_overrides = {}
        self.app_paths = {self.data, self.tmp_dir, self.key_path,
                          self.data / 'model_pricing.json', self.data / 'model_pricing.sha256'}

    def make_descriptor(self, finalized=False, include_key=True):
        state_files = {
            'config.yaml': sha256(self.config_bytes),
            '.installed': sha256(self.installed_bytes),
            'model_pricing.json': self.pricing_sha,
            'model_pricing.sha256': sha256(self.pricing_sha + '\n'),
        }
        if include_key:
            state_files['secrets/credential-operations.key'] = sha256(self.key_bytes)
        return {
            'owner': '06',
            'kind': 'final-production-target',
            'contract_revision': 6,
            'candidate_id': 'cand-20261201',
            'fixed_binary_sha256': BINARY_SHA,
            'source_inspect_file': str(self.source_inspect_path),
            'source_inspect_sha256': sha256(self.source_inspect_path.read_bytes()),
            'source_runtime_sha256': LEGACY_SOURCE_SHA,
            'source_identity_at_final_boundary_verified': finalized,
            'source_config_file': str(self.source_config_path),
            'source_config_sha256': sha256(self.config_bytes),
            'source_config_reviewed_no_synthetic_or_external_paths': True,
            'final_dependencies_file': str(self.deps_path),
            'final_dependencies_sha256': sha256(self.deps_path.read_bytes()),
            'final_database_name': 'fire_sub2api',
            'final_pg_host': '127.0.0.1',
            'final_pg_port': 5432,
            'final_pg_role': 'fire_app',
            'final_pg_version': '18.6',
            'final_pg_role_non_superuser': finalized,
            'final_pg_role_connection_limit': 16,
            'final_redis_host': '127.0.0.1',
            'final_redis_port': 6379,
            'final_redis_db': 0,
            'final_redis_version': '8.10.2',
            'final_data_directory': str(self.data),
            'state_files': state_files,
            'pricing_override_relative_path': '',
            'file_references_reviewed': finalized,
            'task_settings_preserved': finalized,
            'secret_session_continuity_verified': finalized,
            'jwt_bootstrap_secret_preserved': finalized,
            'totp_key_matches_source': finalized,
            'credential_operations_key_required': include_key,
            'payment_resume_key_preserved': finalized,
            'redis_state_and_absolute_ttl_verified': finalized,
            'migration_review': {
                'source_commit': BASELINE_433[0],
                'source_count': BASELINE_433[1],
                'exact_matches': BASELINE_433[1] if finalized else 0,
                'missing': [],
                'mismatches': [],
                'extra_history_retained': finalized,
                'atlas_metadata_unchanged': finalized,
                'startup_role_permissions_reviewed': finalized,
                'startup_secret_persistence_reviewed': finalized,
            },
            'final_data_ready': finalized,
            'source_fire_stopped': finalized,
            'fire_billing_queues_reconciled': finalized,
            'final_boundary_id': 'boundary-001' if finalized else '',
        }

    def make_release(self, seal_sha, boundary='boundary-001'):
        return {
            'owner': '00',
            'contract_revision': 6,
            'candidate_id': 'cand-20261201',
            'start_authorized': True,
            'fixed_binary_sha256': BINARY_SHA,
            'final_boundary_id': boundary,
            'production_seal_sha256': seal_sha,
            'old_writers_stopped': True,
            'old_fire_stopped': True,
            'old_main_fire_callers_quiesced_or_redirected': True,
            'final_data_ready': True,
            'billing_and_sessions_reconciled': True,
            'schema_startup_reviewed': True,
            'tasks_single_writer_confirmed': True,
            'pricing_and_config_reviewed': True,
            'resource_budget_approved': True,
            'external_egress_approved': True,
            'callbacks_unique_authority': True,
        }

    def write_descriptor(self, path, data):
        path = Path(path)
        path.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
        os.chmod(path, 0o600)
        return path

    @contextlib.contextmanager
    def patch_env(self, common_mod, binary_sha=None, fallback_sha=None):
        orig_path_lstat = Path.lstat
        orig_fstat = os.fstat
        orig_digest = common_mod.digest

        def fake_lstat(path_obj, *args, **kwargs):
            info = orig_path_lstat(path_obj, *args, **kwargs)
            uid = self.uid_overrides.get(path_obj, APP_UID if path_obj in self.app_paths else 0)
            gid = self.gid_overrides.get(path_obj, APP_GID if path_obj in self.app_paths else 0)
            if path_obj in self.mode_overrides:
                mode = stat.S_IFMT(info.st_mode) | self.mode_overrides[path_obj]
            else:
                mode = info.st_mode
            return make_stat(mode, st_uid=uid, st_gid=gid)

        def fake_fstat(fd):
            info = orig_fstat(fd)
            return make_stat(info.st_mode, st_uid=0, st_gid=0)

        def fake_digest(path):
            p = Path(path)
            if p == self.artifacts / 'sub2api' and binary_sha is not None:
                return binary_sha
            if p == self.fallback and fallback_sha is not None:
                return fallback_sha
            return orig_digest(path)

        fake_group = types.SimpleNamespace(gr_gid=APP_GID)
        fake_passwd = types.SimpleNamespace(pw_uid=APP_UID, pw_gid=APP_GID)

        with mock.patch.object(common_mod, 'ROOT', self.root), \
                mock.patch.object(common_mod, 'PRIVATE', self.private), \
                mock.patch.object(common_mod, 'DATA', self.data), \
                mock.patch.object(common_mod, 'FALLBACK', self.fallback), \
                mock.patch.object(common_mod, 'FIXED', {
                    **common_mod.FIXED,
                    'CONFIG_FILE': str(self.cred_config),
                    'DATA_DIR': str(self.data),
                    'TMPDIR': str(self.tmp_dir),
                    'PRICING_DATA_DIR': str(self.data),
                    'PRICING_FALLBACK_FILE': str(self.fallback),
                    'LOG_OUTPUT_FILE_PATH': str(self.data / 'logs/sub2api.log'),
                }), \
                mock.patch.object(common_mod, 'digest', side_effect=fake_digest), \
                mock.patch.object(Path, 'lstat', fake_lstat), \
                mock.patch('os.fstat', side_effect=fake_fstat), \
                mock.patch('os.geteuid', return_value=0), \
                mock.patch('os.fchown'), \
                mock.patch('os.chown'), \
                mock.patch('grp.getgrnam', return_value=fake_group), \
                mock.patch('pwd.getpwnam', return_value=fake_passwd):
            yield


class TestProductionScripts(unittest.TestCase):
    def setUp(self):
        self.common = load_common()

    # --- Item 1: Version hashes, source-alignment.json, templates, migration baselines ---
    def test_item1_hashes_templates_and_service_aligned(self):
        alignment = json.loads((HERE / 'source-alignment.json').read_text(encoding='utf-8'))
        self.assertEqual(self.common.BINARY_SHA, alignment['authority']['production_binary_sha256'])
        self.assertEqual(self.common.BINARY_SHA, BINARY_SHA)
        self.assertEqual(self.common.SOURCE_SHA, LEGACY_SOURCE_SHA)
        self.assertEqual(self.common.ALLOWED_SOURCE_SHAS, {LEGACY_SOURCE_SHA, BINARY_SHA})
        self.assertEqual(self.common.verify_source_alignment()['authority']['production_binary_sha256'], BINARY_SHA)

        for tmpl in ['production-06.descriptor.template.json',
                     'production-activated.template.json',
                     'production-release.template.json']:
            data = json.loads((HERE / tmpl).read_text(encoding='utf-8'))
            self.assertEqual(data['fixed_binary_sha256'], BINARY_SHA, tmpl)

        service = (HERE / 'cn2gia-fire.service').read_text(encoding='utf-8')
        self.assertIn('v0.2.26-custom.1', service)
        self.assertIn('4d0b393d', service)

    def test_item1_verify_source_alignment_negative_and_missing(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / 'source-alignment.json'
            self.assertIsNone(self.common.verify_source_alignment(missing))

            missing.write_text(json.dumps({'authority': {'production_binary_sha256': '0' * 64}}), encoding='utf-8')
            with self.assertRaises(SystemExit):
                self.common.verify_source_alignment(missing)

            real = Path(td) / 'real.json'
            real.write_text(json.dumps({'authority': {'production_binary_sha256': BINARY_SHA}}), encoding='utf-8')
            link = Path(td) / 'link.json'
            link.symlink_to(real)
            with self.assertRaises(SystemExit):
                self.common.verify_source_alignment(link)

            missing.write_text('[]', encoding='utf-8')
            with self.assertRaises(SystemExit):
                self.common.verify_source_alignment(missing)

    def test_item1_allowed_migration_baselines(self):
        self.assertEqual(self.common.ALLOWED_MIGRATION_BASELINES, {BASELINE_424, BASELINE_433})
        for commit, count in [BASELINE_424, BASELINE_433]:
            d = {'migration_review': {
                'source_commit': commit, 'source_count': count, 'exact_matches': count,
                'missing': [], 'mismatches': [],
                'extra_history_retained': True, 'atlas_metadata_unchanged': True,
                'startup_role_permissions_reviewed': True, 'startup_secret_persistence_reviewed': True,
            }}
            self.common.verify_migration_review(d)

        bad_cases = [
            {'source_commit': 'deadbeef', 'source_count': 424, 'exact_matches': 424},
            {'source_commit': BASELINE_424[0], 'source_count': 433, 'exact_matches': 433},
            {'source_commit': BASELINE_433[0], 'source_count': 433, 'exact_matches': 432},
            {'source_commit': BASELINE_433[0], 'source_count': True, 'exact_matches': True},
            {'source_commit': BASELINE_433[0], 'source_count': 433, 'exact_matches': 433, 'missing': ['x']},
            {'source_commit': BASELINE_433[0], 'source_count': 433, 'exact_matches': 433, 'mismatches': ['x']},
            {'source_commit': BASELINE_433[0], 'source_count': 433, 'exact_matches': 433, 'atlas_metadata_unchanged': False},
        ]
        base = {
            'missing': [], 'mismatches': [],
            'extra_history_retained': True, 'atlas_metadata_unchanged': True,
            'startup_role_permissions_reviewed': True, 'startup_secret_persistence_reviewed': True,
        }
        for patch in bad_cases:
            with self.assertRaises(SystemExit, msg=str(patch)):
                self.common.verify_migration_review({'migration_review': {**base, **patch}})

    # --- Item 2: Lock & finalize journal crash recovery ---
    def test_item2_private_lock_exclusive_and_rejects_bad_perms(self):
        fx = ProductionFixture(self)
        with fx.patch_env(self.common):
            with self.common.private_lock() as lock_path:
                fd = os.open(lock_path, os.O_RDWR)
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(fd)

            # Group-writable lock directory rejected.
            fx.mode_overrides[fx.private] = 0o770
            with self.assertRaises(SystemExit):
                with self.common.private_lock():
                    pass
            fx.mode_overrides.clear()

            # Symlink lock file rejected.
            lock_target = fx.sources / 'lock-target'
            lock_target.write_bytes(b'')
            lock_link = fx.private / '.symlink.lock'
            lock_link.symlink_to(lock_target)
            with self.assertRaises(SystemExit):
                with self.common.private_lock(lock_link):
                    pass

            # World-readable existing lock file rejected.
            bad_lock = fx.private / '.bad.lock'
            bad_lock.write_bytes(b'')
            os.chmod(bad_lock, 0o644)
            with self.assertRaises(SystemExit):
                with self.common.private_lock(bad_lock):
                    pass

    def test_item2_finalize_happy_path_and_journal_recovery(self):
        fx = ProductionFixture(self)
        cfg = load_script_as_root('configure-production.py', 'cfg_item2', self.common)
        fin = load_script_as_root('finalize-descriptor.py', 'fin_item2', self.common)
        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA):
            initial_desc_path = fx.write_descriptor(fx.sources / 'desc-initial.json', fx.make_descriptor(finalized=False))
            with mock.patch('sys.stdout', io.StringIO()):
                cfg.main(['--descriptor-file', str(initial_desc_path)])

            seal_path = fx.private / 'production-seal.json'
            desc_path = fx.private / 'production-06.json'
            journal_path = fx.private / self.common.JOURNAL_FILENAME
            old_desc_bytes = desc_path.read_bytes()
            old_seal_bytes = seal_path.read_bytes()
            old_desc_sha = sha256(old_desc_bytes)
            old_seal_sha = sha256(old_seal_bytes)

            final_desc = fx.make_descriptor(finalized=True)
            final_desc_path = fx.write_descriptor(fx.sources / 'desc-final.json', final_desc)

            # Simulate crash AFTER first os.replace (descriptor replaced, seal still old).
            new_desc_bytes = (json.dumps(final_desc, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
            new_desc_sha = sha256(new_desc_bytes)
            new_seal = json.loads(old_seal_bytes.decode('utf-8'))
            new_seal['private_files']['production-06.json'] = new_desc_sha
            new_seal_text = json.dumps(new_seal, ensure_ascii=False, indent=2) + '\n'
            new_seal_sha = sha256(new_seal_text)
            journal = {
                'schema_version': 1,
                'old_descriptor_sha256': old_desc_sha,
                'new_descriptor_sha256': new_desc_sha,
                'old_seal_sha256': old_seal_sha,
                'new_seal_sha256': new_seal_sha,
                'new_seal_text': new_seal_text,
            }
            desc_path.write_bytes(new_desc_bytes)
            journal_path.write_text(json.dumps(journal), encoding='utf-8')
            os.chmod(journal_path, 0o600)

            with mock.patch('subprocess.check_output', return_value='inactive\n'), \
                    mock.patch('sys.stdout', io.StringIO()) as out:
                fin.main(['--descriptor-file', str(final_desc_path), '--final-boundary-id', 'boundary-001'])
            result = json.loads(out.getvalue())
            self.assertTrue(result['finalized'])
            self.assertEqual(result['production_seal_sha256'], new_seal_sha)
            self.assertEqual(seal_path.read_text(encoding='utf-8'), new_seal_text)
            self.assertFalse(os.path.lexists(journal_path))

            # Case A: journal created before replace -> cleaned up without changing files.
            journal_path.write_text(json.dumps({
                'schema_version': 1,
                'old_descriptor_sha256': new_desc_sha,
                'new_descriptor_sha256': 'a' * 64,
                'old_seal_sha256': new_seal_sha,
                'new_seal_sha256': sha256(json.dumps({'private_files': {'production-06.json': 'a' * 64}})),
                'new_seal_text': json.dumps({'private_files': {'production-06.json': 'a' * 64}}),
            }), encoding='utf-8')
            os.chmod(journal_path, 0o600)
            self.assertEqual(fin.recover_journal(desc_path, seal_path, journal_path), 'aborted_before_replace')
            self.assertFalse(os.path.lexists(journal_path))

            # Case C: both replaces finished before unlink -> cleaned up.
            journal_path.write_text(json.dumps({
                'schema_version': 1,
                'old_descriptor_sha256': old_desc_sha,
                'new_descriptor_sha256': new_desc_sha,
                'old_seal_sha256': old_seal_sha,
                'new_seal_sha256': new_seal_sha,
                'new_seal_text': new_seal_text,
            }), encoding='utf-8')
            os.chmod(journal_path, 0o600)
            self.assertEqual(fin.recover_journal(desc_path, seal_path, journal_path), 'cleaned_completed')
            self.assertFalse(os.path.lexists(journal_path))

            # Case D: corrupted journal fails closed and remains on disk.
            journal_path.write_text(json.dumps({**journal, 'new_seal_sha256': 'b' * 64}), encoding='utf-8')
            os.chmod(journal_path, 0o600)
            with self.assertRaises(SystemExit):
                fin.recover_journal(desc_path, seal_path, journal_path)
            self.assertTrue(os.path.lexists(journal_path))
            journal_path.unlink()

            # Case D2: journal mode 0640 rejected.
            journal_path.write_text(json.dumps(journal), encoding='utf-8')
            os.chmod(journal_path, 0o640)
            with self.assertRaises(SystemExit):
                fin.recover_journal(desc_path, seal_path, journal_path)

    def test_item2_finalize_preserves_journal_on_second_replace_failure(self):
        fx = ProductionFixture(self)
        cfg = load_script_as_root('configure-production.py', 'cfg_item2b', self.common)
        fin = load_script_as_root('finalize-descriptor.py', 'fin_item2b', self.common)
        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA):
            d0_path = fx.write_descriptor(fx.sources / 'd0.json', fx.make_descriptor(finalized=False))
            with mock.patch('sys.stdout', io.StringIO()):
                cfg.main(['--descriptor-file', str(d0_path)])

            d1_path = fx.write_descriptor(fx.sources / 'd1.json', fx.make_descriptor(finalized=True))
            real_replace = os.replace
            calls = []

            def fail_on_seal(src, dst):
                calls.append(Path(dst).name)
                if Path(dst).name == 'production-seal.json':
                    raise OSError('simulated power loss before seal replace')
                return real_replace(src, dst)

            with mock.patch('subprocess.check_output', return_value='inactive\n'), \
                    mock.patch('os.replace', side_effect=fail_on_seal):
                with self.assertRaises(OSError):
                    fin.main(['--descriptor-file', str(d1_path), '--final-boundary-id', 'boundary-001'])

            journal_path = fx.private / self.common.JOURNAL_FILENAME
            self.assertTrue(os.path.lexists(journal_path))
            # Temp files for failed seal replace must have been cleaned up.
            leftovers = [p.name for p in fx.private.iterdir() if p.name.startswith('.production-seal.json.')]
            self.assertEqual(leftovers, [])
            # Retry recovers cleanly.
            with mock.patch('subprocess.check_output', return_value='inactive\n'), \
                    mock.patch('sys.stdout', io.StringIO()) as out:
                fin.main(['--descriptor-file', str(d1_path), '--final-boundary-id', 'boundary-001'])
            self.assertTrue(json.loads(out.getvalue())['finalized'])
            self.assertFalse(os.path.lexists(journal_path))

    # --- Item 3: configure-production.py root, lexists, single-read TOCTOU, atomic cleanup ---
    def test_item3_configure_guards_toctou_and_cleanup(self):
        fx = ProductionFixture(self)
        cfg = load_script_as_root('configure-production.py', 'cfg_item3', self.common)
        d0_path = fx.write_descriptor(fx.sources / 'd0.json', fx.make_descriptor(finalized=False))

        # Non-root rejected before touching private dir.
        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA), \
                mock.patch('os.geteuid', return_value=1000):
            with self.assertRaises(SystemExit):
                cfg.main(['--descriptor-file', str(d0_path)])
        self.assertEqual(list(fx.private.iterdir()), [])

        # Dangling symlink output caught by lexists.
        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA):
            dangling = fx.private / 'production-seal.json'
            dangling.symlink_to(fx.sources / 'does-not-exist')
            with self.assertRaises(SystemExit):
                cfg.main(['--descriptor-file', str(d0_path)])
            dangling.unlink()

        # TOCTOU: mutate source_config_file after expected_environment() returns;
        # configure-production.py must write original validated bytes and never re-read.
        orig_expected = self.common.expected_environment
        original_config = fx.source_config_path.read_bytes()

        def tamper_after_read(d):
            res = orig_expected(d)
            fx.source_config_path.write_bytes(b'tampered: true\n')
            return res

        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA), \
                mock.patch.object(self.common, 'expected_environment', side_effect=tamper_after_read), \
                mock.patch('sys.stdout', io.StringIO()):
            cfg.main(['--descriptor-file', str(d0_path)])

        self.assertEqual((fx.private / 'production-config.yaml').read_bytes(), original_config)
        seal = json.loads((fx.private / 'production-seal.json').read_text(encoding='utf-8'))
        self.assertEqual(seal['private_files']['production-config.yaml'], sha256(original_config))
        self.assertEqual(
            list(seal['candidate_files']),
            ['cn2gia-fire.service', 'production-preflight.py', 'production-common.py', 'configure-production.py'],
        )

    def test_item3_configure_cleans_temp_and_partial_outputs_on_failure(self):
        fx = ProductionFixture(self)
        cfg = load_script_as_root('configure-production.py', 'cfg_item3b', self.common)
        d0_path = fx.write_descriptor(fx.sources / 'd0.json', fx.make_descriptor(finalized=False))
        real_replace = os.replace
        count = {'n': 0}

        def fail_third(src, dst):
            count['n'] += 1
            if count['n'] == 3:
                raise OSError('disk failure')
            return real_replace(src, dst)

        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA), \
                mock.patch('os.replace', side_effect=fail_third):
            with self.assertRaises(OSError):
                cfg.main(['--descriptor-file', str(d0_path)])

        # Only the persistent lock file should remain; no partial outputs or temp files.
        remaining = {p.name for p in fx.private.iterdir()}
        self.assertEqual(remaining, {'.production-seal.lock'})

    # --- Item 4: canonical_data_relpath & symlink / duplicate protections ---
    def test_item4_canonical_data_relpath_and_state_files(self):
        fx = ProductionFixture(self)
        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA):
            self.assertEqual(self.common.canonical_data_relpath('secrets/credential-operations.key'),
                             'secrets/credential-operations.key')
            for bad in ['', None, 123, '/etc/passwd', '.', '..', './config.yaml',
                        'secrets/./credential-operations.key', 'secrets//credential-operations.key',
                        'secrets/a/../credential-operations.key', 'secrets/', 'a\x00b', 'a\\b']:
                with self.assertRaises(SystemExit, msg=repr(bad)):
                    self.common.canonical_data_relpath(bad)

            # Intermediate symlink directory rejected even if target is inside DATA.
            real_dir = fx.data / 'real'
            real_dir.mkdir()
            (real_dir / 'k').write_bytes(b'ok')
            symdir = fx.data / 'symdir'
            symdir.symlink_to(real_dir)
            with self.assertRaises(SystemExit):
                self.common.canonical_data_relpath('symdir/k')

            # Leaf symlink rejected.
            leaf_sym = fx.data / 'leaf-link'
            leaf_sym.symlink_to(real_dir / 'k')
            with self.assertRaises(SystemExit):
                self.common.canonical_data_relpath('leaf-link')

            # Broken symlink rejected.
            broken = fx.data / 'broken-link'
            broken.symlink_to(fx.data / 'missing')
            with self.assertRaises(SystemExit):
                self.common.canonical_data_relpath('broken-link')

            # Duplicate canonical keys detected.
            with mock.patch.object(self.common, 'canonical_data_relpath', return_value='dup.txt'):
                with self.assertRaises(SystemExit):
                    self.common.canonical_state_files({'state_files': {'a': '1', 'b': '2'}})

            # verify_final_files rejects alias key and '.' pricing override.
            d = fx.make_descriptor(finalized=True, include_key=False)
            d['state_files']['secrets/./credential-operations.key'] = sha256(fx.key_bytes)
            with self.assertRaises(SystemExit):
                self.common.verify_final_files(d, activated=True)

            d2 = fx.make_descriptor(finalized=True, include_key=True)
            d2['pricing_override_relative_path'] = '.'
            with self.assertRaises(SystemExit):
                self.common.verify_final_files(d2, activated=True)

            # After activation, mutable pricing can change, immutable key cannot.
            d3 = fx.make_descriptor(finalized=True, include_key=True)
            (fx.data / 'model_pricing.json').write_bytes(b'{"models":{"new":true}}\n')
            self.common.verify_final_files(d3, activated=True)
            fx.key_path.write_bytes(b'TAMPERED')
            with self.assertRaises(SystemExit):
                self.common.verify_final_files(d3, activated=True)

    # --- Items 5, 6, 9: preflight env allowlist, perms, credential key ---
    def _prepare_ready_preflight(self, fx, include_key=True, extra_source_env=None):
        if extra_source_env:
            fx.inspect_obj[0]['Config']['Env'].extend(extra_source_env)
            fx.source_inspect_path.write_text(json.dumps(fx.inspect_obj), encoding='utf-8')
        cfg = load_script_as_root('configure-production.py', 'cfg_pf', self.common)
        fin = load_script_as_root('finalize-descriptor.py', 'fin_pf', self.common)
        pf = load_script_as_root('production-preflight.py', 'pf_test', self.common)
        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA):
            d0_path = fx.write_descriptor(fx.sources / 'd0.json', fx.make_descriptor(finalized=False, include_key=include_key))
            with mock.patch('sys.stdout', io.StringIO()):
                cfg.main(['--descriptor-file', str(d0_path)])
            d1_path = fx.write_descriptor(fx.sources / 'd1.json', fx.make_descriptor(finalized=True, include_key=include_key))
            with mock.patch('subprocess.check_output', return_value='inactive\n'), \
                    mock.patch('sys.stdout', io.StringIO()):
                fin.main(['--descriptor-file', str(d1_path), '--final-boundary-id', 'boundary-001'])
            seal_sha = self.common.digest(fx.private / 'production-seal.json')
            fx.write_descriptor(fx.private / 'production-release.json', fx.make_release(seal_sha))
            env, _, _ = self.common.expected_environment(fx.make_descriptor(finalized=True, include_key=include_key))
        return pf, env

    def _systemctl_stub(self, fragment, dropins=''):
        def fake_check_output(cmd, text=True):
            if 'FragmentPath' in cmd:
                return fragment + '\n'
            if 'DropInPaths' in cmd:
                return dropins + '\n'
            return 'inactive\n'
        return fake_check_output

    def test_item5_preflight_env_allowlist_and_removed_empty_string(self):
        fx = ProductionFixture(self)
        pf, env = self._prepare_ready_preflight(fx)
        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA), \
                mock.patch('subprocess.check_output', side_effect=self._systemctl_stub(str(fx.etc_unit))):
            # Baseline with allowed systemd env vars passes.
            allowed_env = {**env, 'INVOCATION_ID': 'inv-1', 'JOURNAL_STREAM': '8:123',
                           'CREDENTIALS_DIRECTORY': '/run/credentials/cn2gia-fire.service',
                           'LANG': 'C.UTF-8', 'SYSTEMD_EXEC_PID': '42'}
            with mock.patch.dict(os.environ, allowed_env, clear=True), mock.patch('sys.stdout', io.StringIO()):
                pf.main()

            # Empty string for REMOVED key must fail.
            for removed_key in ['GOMEMLIMIT', 'GOMAXPROCS', 'SSL_CERT_FILE']:
                with mock.patch.dict(os.environ, {**env, removed_key: ''}, clear=True):
                    with self.assertRaises(SystemExit, msg=removed_key):
                        pf.main()

            # Unsealed injected env vars must fail.
            for bad_key in ['PRICING_REMOTE_URL', 'HTTP_PROXY', 'LD_PRELOAD', 'SECURITY_URL_ALLOWLIST_ENABLED']:
                with mock.patch.dict(os.environ, {**env, bad_key: 'evil'}, clear=True):
                    with self.assertRaises(SystemExit, msg=bad_key):
                        pf.main()

    def test_item6_bootstrap_and_private_file_and_preflight_perms(self):
        # Running real script in non-root directory must fail before importing production-common.py.
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / 'production-common.py').write_text("raise RuntimeError('SHOULD NOT LOAD')\n", encoding='utf-8')
            for script in ['production-preflight.py', 'configure-production.py', 'finalize-descriptor.py']:
                copy = d / script
                copy.write_bytes((HERE / script).read_bytes())
                proc = subprocess.run([sys.executable, str(copy)], capture_output=True, text=True)
                self.assertNotEqual(proc.returncode, 0, script)
                self.assertIn('root-owned', proc.stderr, script)
                self.assertNotIn('SHOULD NOT LOAD', proc.stderr, script)

        # private_file checks parent perms and 0640 group allowlist.
        fx = ProductionFixture(self)
        test_file = fx.private / 'secret.json'
        test_file.write_text('{}', encoding='utf-8')
        os.chmod(test_file, 0o640)
        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA):
            fx.gid_overrides[test_file] = 0
            self.common.private_file(test_file, allowed_gids={0, APP_GID})
            fx.gid_overrides[test_file] = APP_GID
            self.common.private_file(test_file, allowed_gids={0, APP_GID})
            fx.gid_overrides[test_file] = 12345
            with self.assertRaises(SystemExit):
                self.common.private_file(test_file, allowed_gids={0, APP_GID})
            fx.gid_overrides.clear()

            # Group-writable parent rejected.
            fx.mode_overrides[fx.private] = 0o775
            with self.assertRaises(SystemExit):
                self.common.private_file(test_file)
            fx.mode_overrides.clear()

        # Preflight rejects writable binary, writable fragment, world-writable DATA/tmp.
        pf, env = self._prepare_ready_preflight(fx)
        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA), \
                mock.patch('subprocess.check_output', side_effect=self._systemctl_stub(str(fx.etc_unit))), \
                mock.patch.dict(os.environ, env, clear=True):
            fx.mode_overrides[fx.artifacts / 'sub2api'] = 0o775
            with self.assertRaises(SystemExit):
                pf.main()
            fx.mode_overrides.clear()

            fx.mode_overrides[fx.etc_unit] = 0o664
            with self.assertRaises(SystemExit):
                pf.main()
            fx.mode_overrides.clear()

            fx.mode_overrides[fx.data] = 0o777
            with self.assertRaises(SystemExit):
                pf.main()
            fx.mode_overrides.clear()

            fx.mode_overrides[fx.tmp_dir] = 0o777
            with self.assertRaises(SystemExit):
                pf.main()
            fx.mode_overrides.clear()

    def test_item9_credential_key_checked_even_when_not_required(self):
        fx = ProductionFixture(self)
        pf, env = self._prepare_ready_preflight(fx, include_key=False)
        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA), \
                mock.patch('subprocess.check_output', side_effect=self._systemctl_stub(str(fx.etc_unit))), \
                mock.patch.dict(os.environ, env, clear=True):
            # Existing key with 0600 owned by cn2-fire passes.
            with mock.patch('sys.stdout', io.StringIO()):
                pf.main()

            # Existing key with 0644 fails even though credential_operations_key_required=False.
            fx.mode_overrides[fx.key_path] = 0o644
            with self.assertRaises(SystemExit):
                pf.main()
            fx.mode_overrides.clear()

            # Existing key owned by root (not cn2-fire) fails.
            fx.uid_overrides[fx.key_path] = 0
            with self.assertRaises(SystemExit):
                pf.main()
            fx.uid_overrides.clear()

            # Symlink key fails.
            real_key = fx.sources / 'real-key'
            real_key.write_bytes(fx.key_bytes)
            fx.key_path.unlink()
            fx.key_path.symlink_to(real_key)
            with self.assertRaises(SystemExit):
                pf.main()

            # Missing key passes when not required.
            fx.key_path.unlink()
            with mock.patch('sys.stdout', io.StringIO()):
                pf.main()

    # --- Item 7: Budget removal preserved + TasksMax=16384 + default body memory budget ---
    def test_item7_budgets_and_docs(self):
        service_bytes = (HERE / 'cn2gia-fire.service').read_bytes()
        self.assertNotIn(b'\r', service_bytes)
        service = service_bytes.decode('utf-8')
        self.assertIn('MemoryHigh=infinity', service)
        self.assertIn('MemoryMax=infinity', service)
        self.assertIn('TasksMax=16384', service)
        self.assertIn('GOMEMLIMIT', self.common.REMOVED)
        self.assertIn('GOMAXPROCS', self.common.REMOVED)

        fx = ProductionFixture(self)
        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA):
            env, _, _ = self.common.expected_environment(fx.make_descriptor(finalized=False))
            self.assertEqual(env['GATEWAY_REQUEST_BODY_MEMORY_BUDGET_BYTES'], str(256 * 1024 * 1024))
            self.assertNotIn('GOMEMLIMIT', env)
            self.assertNotIn('GOMAXPROCS', env)

            # Empty string also receives safe default.
            fx.inspect_obj[0]['Config']['Env'].append('GATEWAY_REQUEST_BODY_MEMORY_BUDGET_BYTES=')
            fx.source_inspect_path.write_text(json.dumps(fx.inspect_obj), encoding='utf-8')
            env2, _, _ = self.common.expected_environment(fx.make_descriptor(finalized=False))
            self.assertEqual(env2['GATEWAY_REQUEST_BODY_MEMORY_BUDGET_BYTES'], str(256 * 1024 * 1024))

            # Explicit value (including '0') is preserved.
            fx.inspect_obj[0]['Config']['Env'][-1] = 'GATEWAY_REQUEST_BODY_MEMORY_BUDGET_BYTES=0'
            fx.source_inspect_path.write_text(json.dumps(fx.inspect_obj), encoding='utf-8')
            env3, _, _ = self.common.expected_environment(fx.make_descriptor(finalized=False))
            self.assertEqual(env3['GATEWAY_REQUEST_BODY_MEMORY_BUDGET_BYTES'], '0')

        for doc_name in ['README.cn2gia.md', 'README.md']:
            doc = (HERE / doc_name).read_text(encoding='utf-8')
            self.assertIn('TasksMax=16384', doc, doc_name)
            self.assertIn('GATEWAY_REQUEST_BODY_MEMORY_BUDGET_BYTES', doc, doc_name)
            self.assertIn(BINARY_SHA, doc, doc_name)

    # --- Item 8: Reject bool-as-int, non-string role, malformed Config.Env ---
    def test_item8_strict_types_and_env_parsing(self):
        fx = ProductionFixture(self)
        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA):
            bad_descriptors = [
                {'contract_revision': True},
                {'final_pg_port': True},
                {'final_redis_port': True},
                {'final_redis_db': False},
                {'final_pg_role': 123},
                {'final_pg_role': '   '},
                {'final_pg_role': 'postgres_app'},
                {'source_runtime_sha256': ['unhashable']},
            ]
            for patch in bad_descriptors:
                d = fx.make_descriptor(finalized=False)
                d.update(patch)
                p = fx.write_descriptor(fx.sources / 'bad-desc.json', d)
                with self.assertRaises(SystemExit, msg=str(patch)):
                    self.common.descriptor(p)

            for bad_row in ['NO_EQUALS', 42, '1BAD=x', 'BAD-KEY=x', '变量=1', 'FOOÉ=1']:
                fx.inspect_obj[0]['Config']['Env'] = [
                    'RUN_MODE=standard', 'TOTP_ENCRYPTION_KEY=totp', bad_row
                ]
                fx.source_inspect_path.write_text(json.dumps(fx.inspect_obj), encoding='utf-8')
                with self.assertRaises(SystemExit, msg=repr(bad_row)):
                    self.common.expected_environment(fx.make_descriptor(finalized=False))

            # Valid key containing underscore, digits, and '=' in value passes.
            fx.inspect_obj[0]['Config']['Env'] = [
                'RUN_MODE=standard', 'TOTP_ENCRYPTION_KEY=totp', '_VALID_1=a=b'
            ]
            fx.source_inspect_path.write_text(json.dumps(fx.inspect_obj), encoding='utf-8')
            env, source, _ = self.common.expected_environment(fx.make_descriptor(finalized=False))
            self.assertEqual(source['_VALID_1'], 'a=b')
            self.assertEqual(env['_VALID_1'], 'a=b')

    def test_extra_edge_cases(self):
        fx = ProductionFixture(self)
        pf, env = self._prepare_ready_preflight(fx)
        fin = load_script_as_root('finalize-descriptor.py', 'fin_extra', self.common)
        with fx.patch_env(self.common, binary_sha=BINARY_SHA, fallback_sha=FALLBACK_SHA), \
                mock.patch('subprocess.check_output', side_effect=self._systemctl_stub(str(fx.etc_unit))), \
                mock.patch.dict(os.environ, env, clear=True):
            # Incomplete journal blocks preflight.
            journal_path = fx.private / self.common.JOURNAL_FILENAME
            journal_path.write_text('{}', encoding='utf-8')
            os.chmod(journal_path, 0o600)
            with self.assertRaises(SystemExit):
                pf.main()
            journal_path.unlink()

            # bool contract_revision in release JSON rejected.
            release_path = fx.private / 'production-release.json'
            orig_release = json.loads(release_path.read_text(encoding='utf-8'))
            fx.write_descriptor(release_path, {**orig_release, 'contract_revision': True})
            with self.assertRaises(SystemExit):
                pf.main()
            fx.write_descriptor(release_path, orig_release)

            # Dangling symlink activation marker blocks finalize and preflight.
            act_path = fx.private / 'production-activated.json'
            act_path.symlink_to(fx.sources / 'nonexistent')
            with self.assertRaises(SystemExit):
                pf.main()
            d1_path = fx.write_descriptor(fx.sources / 'd1-act.json', fx.make_descriptor(finalized=True))
            with self.assertRaises(SystemExit):
                fin.main(['--descriptor-file', str(d1_path), '--final-boundary-id', 'boundary-001'])
            act_path.unlink()

            # finalize-descriptor rejects bool connection limit and uncanonical key alias.
            bad_limit = fx.make_descriptor(finalized=True)
            bad_limit['final_pg_role_connection_limit'] = True
            p_limit = fx.write_descriptor(fx.sources / 'd1-limit.json', bad_limit)
            with self.assertRaises(SystemExit):
                fin.main(['--descriptor-file', str(p_limit), '--final-boundary-id', 'boundary-001'])

            bad_alias = fx.make_descriptor(finalized=True)
            bad_alias['state_files']['secrets/./credential-operations.key'] = sha256(fx.key_bytes)
            p_alias = fx.write_descriptor(fx.sources / 'd1-alias.json', bad_alias)
            with self.assertRaises(SystemExit):
                fin.main(['--descriptor-file', str(p_alias), '--final-boundary-id', 'boundary-001'])

            # Traversal key in seal candidate_files rejected by preflight.
            seal_path = fx.private / 'production-seal.json'
            orig_seal = json.loads(seal_path.read_text(encoding='utf-8'))
            bad_seal = {**orig_seal, 'candidate_files': {**orig_seal['candidate_files'], '../escape': '0' * 64}}
            fx.write_descriptor(seal_path, bad_seal)
            bad_seal_sha = self.common.digest(seal_path)
            fx.write_descriptor(release_path, {**orig_release, 'production_seal_sha256': bad_seal_sha})
            with self.assertRaises(SystemExit):
                pf.main()


if __name__ == '__main__':
    unittest.main()
