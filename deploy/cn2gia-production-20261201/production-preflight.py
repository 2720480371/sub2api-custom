"""Fail closed on00/06 final facts; local files only, never probe database or HTTP."""
import importlib.util
import os
from pathlib import Path
import pwd
import subprocess
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('production_common', Path(__file__).with_name('production-common.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
d = m.descriptor(m.PRIVATE / 'production-06.json')
release = m.read_json(m.PRIVATE / 'production-release.json')
seal = m.read_json(m.PRIVATE / 'production-seal.json')
activation_path = m.PRIVATE / 'production-activated.json'
activated = activation_path.exists()
if activated:
    activation = m.read_json(activation_path)
    m.require(activation.get('owner') == '00' and activation.get('kind') == 'production-activated'
              and activation.get('first_validation_completed') is True, '00 actual first acceptance marker')
    m.require(activation.get('candidate_id') == d['candidate_id'] and activation.get('contract_revision') == d['contract_revision']
              and activation.get('fixed_binary_sha256') == m.BINARY_SHA
              and activation.get('production_seal_sha256') == m.digest(m.PRIVATE / 'production-seal.json')
              and activation.get('final_boundary_id') == d.get('final_boundary_id'), 'activation bound to same candidate/binary/seal/boundary')
m.require(release.get('owner') == '00' and release.get('start_authorized') is True, '00 actual final start fact required')
m.require(release.get('contract_revision') == 6 and release.get('candidate_id') == d['candidate_id'], 'same final candidate/revision')
m.require(release.get('fixed_binary_sha256') == m.BINARY_SHA and m.digest(m.ROOT / 'artifacts/sub2api') == m.BINARY_SHA, 'exact fixed binary')
m.require(bool(d.get('final_boundary_id')) and release.get('final_boundary_id') == d['final_boundary_id'], 'one00/06 final boundary')
m.require(release.get('production_seal_sha256') == m.digest(m.PRIVATE / 'production-seal.json'), '00 approved exact env/config seal')
for key in ['old_writers_stopped', 'old_fire_stopped', 'old_main_fire_callers_quiesced_or_redirected',
            'final_data_ready', 'billing_and_sessions_reconciled', 'schema_startup_reviewed',
            'tasks_single_writer_confirmed', 'pricing_and_config_reviewed', 'resource_budget_approved',
            'external_egress_approved', 'callbacks_unique_authority']:
    m.require(release.get(key) is True, '00 actual fact missing: ' + key)
for key in ['final_data_ready', 'source_fire_stopped', 'fire_billing_queues_reconciled',
            'source_identity_at_final_boundary_verified', 'final_pg_role_non_superuser',
            'file_references_reviewed', 'task_settings_preserved', 'secret_session_continuity_verified',
            'jwt_bootstrap_secret_preserved', 'totp_key_matches_source', 'payment_resume_key_preserved',
            'redis_state_and_absolute_ttl_verified']:
    m.require(d.get(key) is True, '06 final data fact missing: ' + key)
m.require(isinstance(d.get('final_pg_role_connection_limit'), int) and d['final_pg_role_connection_limit'] >= 16, '06 approved app role connection budget')
review = d.get('migration_review', {})
m.require(review.get('source_commit') == '20d86805aa7d54a3e7614cb8ce3a4f0c790d3ae0'
          and review.get('source_count') == review.get('exact_matches') == 424
          and review.get('missing') == [] and review.get('mismatches') == [], '06 final424 migration compatibility')
for key in ['extra_history_retained', 'atlas_metadata_unchanged', 'startup_role_permissions_reviewed', 'startup_secret_persistence_reviewed']:
    m.require(review.get(key) is True, '06 InitEnt startup review: ' + key)
env, _ = m.expected_environment(d)
m.require(all(os.environ.get(k) == v for k, v in env.items()), 'effective env differs from preserved source/approved overrides')
m.require(all(not os.environ.get(k) for k in m.REMOVED), 'synthetic CA/updater socket must not be inherited')
m.require(not any(k.startswith('MIGRATION_') for k in os.environ), 'unexpected synthetic migration environment')
for name, expected in seal['private_files'].items():
    m.require(m.digest(m.private_file(m.PRIVATE / name)) == expected, 'private config seal mismatch: ' + name)
for name, expected in seal['candidate_files'].items():
    m.require(m.digest(m.ROOT / 'production' / name) == expected, 'candidate script/unit identity changed: ' + name)
fragment = subprocess.check_output(['systemctl', 'show', 'cn2gia-fire.service', '-p', 'FragmentPath', '--value'], text=True).strip()
dropins = subprocess.check_output(['systemctl', 'show', 'cn2gia-fire.service', '-p', 'DropInPaths', '--value'], text=True).strip()
m.require(fragment and m.digest(fragment) == seal['candidate_files']['cn2gia-fire.service'], '00 installed exact reviewed production base unit')
if dropins:
    restart_dropin = Path('/etc/systemd/system/cn2gia-fire.service.d/restart-after-acceptance.conf')
    m.require(activated and dropins.split() == [str(restart_dropin)], 'no unreviewed production drop-ins')
    m.require(restart_dropin.is_file() and not restart_dropin.is_symlink()
              and restart_dropin.stat().st_uid == 0 and restart_dropin.stat().st_mode & 0o022 == 0
              and restart_dropin.read_text().strip() == '[Service]\nRestart=on-failure\nRestartSec=5s', '00 accepted restart-only policy')
m.require(seal.get('candidate_id') == d['candidate_id'] and seal.get('binary_sha256') == m.BINARY_SHA, '02 seal candidate identity')
m.verify_final_files(d, activated=activated)
m.require(m.digest(m.PRIVATE / 'production-config.yaml') == d['source_config_sha256'], 'original config preserved')
credential_config = Path(os.environ['CONFIG_FILE'])
m.require(credential_config.is_file() and m.digest(credential_config) == d['source_config_sha256'], 'systemd LoadCredential config identity')
account = pwd.getpwnam('cn2-fire')
for directory in [m.DATA, m.ROOT / 'production/tmp']:
    m.require(directory.is_dir() and not directory.is_symlink() and directory.stat().st_uid == account.pw_uid, 'prepared writable production paths')
for relative in ['model_pricing.json', 'model_pricing.sha256'] + ([d['pricing_override_relative_path']] if d.get('pricing_override_relative_path') else []):
    if activated and not (m.DATA / relative).exists():
        continue  # Preserve normal application fallback behavior after initial acceptance.
    info = (m.DATA / relative).stat()
    m.require((info.st_uid == account.pw_uid and info.st_mode & 0o400) or (info.st_gid == account.pw_gid and info.st_mode & 0o040) or info.st_mode & 0o004, 'application must read final pricing files')
if d.get('credential_operations_key_required') is True:
    info = (m.DATA / 'secrets/credential-operations.key').stat()
    m.require(info.st_uid == account.pw_uid and info.st_mode & 0o077 == 0 and info.st_mode & 0o400, 'credential key private and readable by app owner')
m.require(not (m.ROOT / 'production/.env').exists(), 'unexpected dotenv file in production working directory')
state = subprocess.check_output(['systemctl', 'show', 'cn2gia-fire-candidate.service', '-p', 'ActiveState', '--value'], text=True).strip()
m.require(state in ('inactive', 'failed'), 'synthetic Fire must be stopped by00 before occupying8081')
print('02 production preflight passed: ' + ('accepted restart; immutable identity and final target preserved' if activated else 'first start; final restore hashes and00/06 sole-writer facts verified'))
