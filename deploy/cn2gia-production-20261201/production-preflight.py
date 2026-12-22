"""Fail closed on00/06 final facts; local files only, never probe database or HTTP."""
import importlib.util
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys


def _verify_bootstrap_paths(script_path):
    script = Path(script_path)
    parent = script.parent
    common = script.with_name('production-common.py')
    for label, target, expect_dir in [
        ('script directory', parent, True),
        ('script file', script, False),
        ('production-common.py', common, False),
    ]:
        if not os.path.lexists(target):
            raise SystemExit('02 production preparation: missing ' + label)
        info = target.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise SystemExit('02 production preparation: symlink not allowed for ' + label)
        if expect_dir and not stat.S_ISDIR(info.st_mode):
            raise SystemExit('02 production preparation: ' + label + ' must be a directory')
        if not expect_dir and not stat.S_ISREG(info.st_mode):
            raise SystemExit('02 production preparation: ' + label + ' must be a regular file')
        if info.st_uid != 0 or (info.st_mode & 0o022) != 0:
            raise SystemExit('02 production preparation: ' + label + ' must be root-owned and not group/world writable')
    return common


sys.dont_write_bytecode = True
_common_path = _verify_bootstrap_paths(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('production_common', _common_path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def main():
    m.require(not os.path.lexists(m.PRIVATE / m.JOURNAL_FILENAME),
              'incomplete finalize journal present; re-run finalize-descriptor.py')
    d = m.descriptor(m.PRIVATE / 'production-06.json')
    release = m.read_json(m.PRIVATE / 'production-release.json')
    seal_path = m.private_file(m.PRIVATE / 'production-seal.json')
    seal_sha = m.digest(seal_path)
    seal = m.read_json(seal_path)
    m.require(isinstance(release, dict) and isinstance(seal, dict), '00/02 metadata objects required')
    activation_path = m.PRIVATE / 'production-activated.json'
    activated = os.path.lexists(activation_path)
    if activated:
        activation = m.read_json(activation_path)
        m.require(isinstance(activation, dict), '00 activation marker object required')
        m.require(activation.get('owner') == '00' and activation.get('kind') == 'production-activated'
                  and activation.get('first_validation_completed') is True, '00 actual first acceptance marker')
        m.require(activation.get('candidate_id') == d['candidate_id']
                  and type(activation.get('contract_revision')) is int
                  and activation.get('contract_revision') == d['contract_revision']
                  and activation.get('fixed_binary_sha256') == m.BINARY_SHA
                  and activation.get('production_seal_sha256') == seal_sha
                  and activation.get('final_boundary_id') == d.get('final_boundary_id'),
                  'activation bound to same candidate/binary/seal/boundary')
    m.require(release.get('owner') == '00' and release.get('start_authorized') is True,
              '00 actual final start fact required')
    m.require(type(release.get('contract_revision')) is int and release.get('contract_revision') == 6
              and release.get('candidate_id') == d['candidate_id'], 'same final candidate/revision')
    binary_path = m.verify_root_readonly_file(m.ROOT / 'artifacts/sub2api', 'exact fixed binary')
    m.require(release.get('fixed_binary_sha256') == m.BINARY_SHA and m.digest(binary_path) == m.BINARY_SHA,
              'exact fixed binary')
    m.require(isinstance(d.get('final_boundary_id'), str) and bool(d.get('final_boundary_id'))
              and release.get('final_boundary_id') == d['final_boundary_id'], 'one 00/06 final boundary')
    m.require(release.get('production_seal_sha256') == seal_sha, '00 approved exact env/config seal')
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
    conn_limit = d.get('final_pg_role_connection_limit')
    m.require(type(conn_limit) is int and conn_limit >= 16, '06 approved app role connection budget')
    m.verify_migration_review(d)
    env, _, config_bytes = m.expected_environment(d)
    m.require(all(os.environ.get(k) == v for k, v in env.items()),
              'effective env differs from preserved source/approved overrides')
    m.require(all(k not in os.environ for k in m.REMOVED),
              'synthetic CA/updater socket/runtime budget overrides must not be inherited')
    m.require(not any(k.startswith('MIGRATION_') for k in os.environ),
              'unexpected synthetic migration environment')
    unexpected_env = sorted(set(os.environ) - set(env) - m.ALLOWED_SYSTEMD_ENV)
    m.require(not unexpected_env, 'unexpected unsealed environment variables: ' + ','.join(unexpected_env))
    m.require(isinstance(seal.get('private_files'), dict), '02 seal private_files object required')
    for name, expected in seal['private_files'].items():
        m.require(m.digest(m.private_file(m.PRIVATE / name)) == expected, 'private config seal mismatch: ' + name)
    m.require(isinstance(seal.get('candidate_files'), dict) and 'cn2gia-fire.service' in seal['candidate_files'],
              '02 seal candidate_files object required')
    for name, expected in seal['candidate_files'].items():
        m.require(isinstance(name, str) and '/' not in name and '\\' not in name and name not in ('', '.', '..'),
                  'invalid candidate file name')
        candidate_path = m.verify_root_readonly_file(m.ROOT / 'production' / name, 'candidate file: ' + name)
        m.require(m.digest(candidate_path) == expected, 'candidate script/unit identity changed: ' + name)
    fragment = subprocess.check_output(
        ['systemctl', 'show', 'cn2gia-fire.service', '-p', 'FragmentPath', '--value'], text=True).strip()
    dropins = subprocess.check_output(
        ['systemctl', 'show', 'cn2gia-fire.service', '-p', 'DropInPaths', '--value'], text=True).strip()
    m.require(bool(fragment), '00 installed exact reviewed production base unit')
    fragment_path = m.verify_root_readonly_file(fragment, '00 installed exact reviewed production base unit')
    m.require(m.digest(fragment_path) == seal['candidate_files']['cn2gia-fire.service'],
              '00 installed exact reviewed production base unit')
    if dropins:
        restart_dropin = Path('/etc/systemd/system/cn2gia-fire.service.d/restart-after-acceptance.conf')
        m.require(activated and dropins.split() == [str(restart_dropin)], 'no unreviewed production drop-ins')
        m.verify_root_readonly_file(restart_dropin, '00 accepted restart-only policy')
        m.require(restart_dropin.read_text(encoding='utf-8').strip() == '[Service]\nRestart=on-failure\nRestartSec=5s',
                  '00 accepted restart-only policy')
    m.require(seal.get('candidate_id') == d['candidate_id'] and seal.get('binary_sha256') == m.BINARY_SHA,
              '02 seal candidate identity')
    m.verify_final_files(d, activated=activated)
    m.require(config_bytes == m.private_file(m.PRIVATE / 'production-config.yaml').read_bytes(),
              'original config preserved')
    m.require('CONFIG_FILE' in os.environ, 'CONFIG_FILE missing')
    credential_config = Path(os.environ['CONFIG_FILE'])
    m.require(os.path.lexists(credential_config), 'systemd LoadCredential config identity')
    cinfo = credential_config.lstat()
    m.require(not stat.S_ISLNK(cinfo.st_mode) and stat.S_ISREG(cinfo.st_mode)
              and m.digest(credential_config) == d['source_config_sha256'],
              'systemd LoadCredential config identity')
    account = pwd.getpwnam('cn2-fire')
    for directory in [m.DATA, m.ROOT / 'production/tmp']:
        m.require(os.path.lexists(directory), 'prepared writable production paths')
        dinfo = directory.lstat()
        m.require(not stat.S_ISLNK(dinfo.st_mode) and stat.S_ISDIR(dinfo.st_mode)
                  and dinfo.st_uid == account.pw_uid and (dinfo.st_mode & 0o002) == 0,
                  'prepared writable production paths')
    pricing_relpaths = ['model_pricing.json', 'model_pricing.sha256']
    if d.get('pricing_override_relative_path'):
        pricing_relpaths.append(m.canonical_data_relpath(d['pricing_override_relative_path']))
    for relative in pricing_relpaths:
        p = m.DATA / relative
        if activated and not os.path.lexists(p):
            continue  # Preserve normal application fallback behavior after initial acceptance.
        m.require(os.path.lexists(p), 'application must read final pricing files')
        info = p.lstat()
        m.require(not stat.S_ISLNK(info.st_mode) and stat.S_ISREG(info.st_mode),
                  'application must read final pricing files')
        m.require((info.st_uid == account.pw_uid and (info.st_mode & 0o400) != 0)
                  or (info.st_gid == account.pw_gid and (info.st_mode & 0o040) != 0)
                  or (info.st_mode & 0o004) != 0,
                  'application must read final pricing files')
    key_path = m.DATA / 'secrets/credential-operations.key'
    if d.get('credential_operations_key_required') is True or os.path.lexists(key_path):
        m.canonical_data_relpath('secrets/credential-operations.key')
        m.require(os.path.lexists(key_path), 'credential key missing')
        info = key_path.lstat()
        m.require(not stat.S_ISLNK(info.st_mode) and stat.S_ISREG(info.st_mode),
                  'credential key must be a regular file')
        m.require(info.st_uid == account.pw_uid and (info.st_mode & 0o077) == 0 and (info.st_mode & 0o400) != 0,
                  'credential key private and readable by app owner')
    m.require(not os.path.lexists(m.ROOT / 'production/.env'),
              'unexpected dotenv file in production working directory')
    state = subprocess.check_output(
        ['systemctl', 'show', 'cn2gia-fire-candidate.service', '-p', 'ActiveState', '--value'], text=True).strip()
    m.require(state in ('inactive', 'failed'), 'synthetic Fire must be stopped by 00 before occupying 8081')
    print('02 production preflight passed: ' + (
        'accepted restart; immutable identity and final target preserved'
        if activated else
        'first start; final restore hashes and 00/06 sole-writer facts verified'))


if __name__ == '__main__':
    main()
