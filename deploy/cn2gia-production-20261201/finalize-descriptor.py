"""Finalize only06 descriptor + its seal SHA; preserve prepared env/config/keys."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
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


def recover_journal(descriptor_path, seal_path, journal_path):
    if not os.path.lexists(journal_path):
        return None
    jpath = m.private_file(journal_path)
    m.require(stat.S_IMODE(jpath.lstat().st_mode) == 0o600, 'finalize journal must be 0600')
    journal = json.loads(jpath.read_text(encoding='utf-8'))
    m.require(isinstance(journal, dict) and type(journal.get('schema_version')) is int
              and journal.get('schema_version') == 1, 'invalid finalize journal schema')
    old_desc_sha = journal.get('old_descriptor_sha256')
    new_desc_sha = journal.get('new_descriptor_sha256')
    old_seal_sha = journal.get('old_seal_sha256')
    new_seal_sha = journal.get('new_seal_sha256')
    new_seal_text = journal.get('new_seal_text')
    m.require(all(isinstance(v, str) and bool(v) for v in
                  [old_desc_sha, new_desc_sha, old_seal_sha, new_seal_sha, new_seal_text]),
              'invalid finalize journal entries')
    new_seal_bytes = new_seal_text.encode('utf-8')
    m.require(m.digest_bytes(new_seal_bytes) == new_seal_sha, 'finalize journal seal SHA mismatch')
    new_seal_obj = json.loads(new_seal_text)
    m.require(isinstance(new_seal_obj, dict)
              and isinstance(new_seal_obj.get('private_files'), dict)
              and new_seal_obj['private_files'].get('production-06.json') == new_desc_sha,
              'finalize journal seal payload mismatch')

    curr_desc_sha = m.digest(m.private_file(descriptor_path))
    curr_seal_sha = m.digest(m.private_file(seal_path))
    if curr_desc_sha == old_desc_sha and curr_seal_sha == old_seal_sha:
        jpath.unlink()
        m.fsync_dir(m.PRIVATE)
        return 'aborted_before_replace'
    if curr_desc_sha == new_desc_sha and curr_seal_sha == old_seal_sha:
        seal_gid = seal_path.lstat().st_gid
        staged_seal = m.stage_private_file(seal_path, new_seal_bytes, gid=seal_gid, mode=0o600)
        try:
            os.replace(staged_seal, seal_path)
            staged_seal = None
        finally:
            if staged_seal is not None:
                staged_seal.unlink(missing_ok=True)
        m.fsync_dir(m.PRIVATE)
        jpath.unlink()
        m.fsync_dir(m.PRIVATE)
        return 'completed_pending_seal'
    if curr_desc_sha == new_desc_sha and curr_seal_sha == new_seal_sha:
        jpath.unlink()
        m.fsync_dir(m.PRIVATE)
        return 'cleaned_completed'
    m.require(False, 'unrecognized finalize journal state; manual review required')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--descriptor-file', required=True)
    parser.add_argument('--final-boundary-id', required=True)
    args = parser.parse_args(argv)
    m.require(os.geteuid() == 0, 'root required')
    m.require(args.final_boundary_id.strip(), 'explicit final boundary required')

    descriptor_path = m.PRIVATE / 'production-06.json'
    seal_path = m.PRIVATE / 'production-seal.json'
    journal_path = m.PRIVATE / m.JOURNAL_FILENAME
    with m.private_lock():
        m.require(not os.path.lexists(m.PRIVATE / 'production-activated.json'),
                  'already activated; finalizer is first-switch only')
        state = subprocess.check_output(
            ['systemctl', 'show', 'cn2gia-fire.service', '-p', 'ActiveState', '--value'], text=True).strip()
        m.require(state in ('inactive', 'failed'), 'formal Fire must remain stopped')
        recover_journal(descriptor_path, seal_path, journal_path)

        old = m.descriptor(descriptor_path)
        d = m.descriptor(args.descriptor_file)
        seal = m.read_json(seal_path)
        m.require(isinstance(seal, dict), '02 seal object required')
        m.require(d['candidate_id'] == old['candidate_id'] == seal.get('candidate_id')
                  and seal.get('owner') == '02'
                  and type(seal.get('contract_revision')) is int and seal.get('contract_revision') == 6
                  and seal.get('binary_sha256') == m.BINARY_SHA, 'same prepared candidate/seal required')
        m.require(d.get('final_boundary_id') == args.final_boundary_id,
                  '06 descriptor must match explicit final boundary')
        for key in ['final_data_ready', 'source_fire_stopped', 'fire_billing_queues_reconciled',
                    'source_identity_at_final_boundary_verified', 'final_pg_role_non_superuser',
                    'file_references_reviewed', 'task_settings_preserved', 'secret_session_continuity_verified',
                    'jwt_bootstrap_secret_preserved', 'totp_key_matches_source', 'payment_resume_key_preserved',
                    'redis_state_and_absolute_ttl_verified']:
            m.require(d.get(key) is True, '06 final fact missing: ' + key)
        conn_limit = d.get('final_pg_role_connection_limit')
        m.require(type(conn_limit) is int and conn_limit >= 16, 'final role connection budget')
        m.verify_migration_review(d)
        m.require(isinstance(seal.get('private_files'), dict)
                  and set(seal['private_files']) == {'production-06.json', 'production.env', 'production-config.yaml'},
                  'original three-file private seal required')
        for name, expected in seal['private_files'].items():
            m.require(m.digest(m.private_file(m.PRIVATE / name)) == expected, 'prepared private seal mismatch: ' + name)
        m.require(isinstance(seal.get('candidate_files'), dict), 'prepared candidate_files object required')
        for name, expected in seal['candidate_files'].items():
            m.require(isinstance(name, str) and '/' not in name and '\\' not in name and name not in ('', '.', '..'),
                      'invalid candidate file name')
            candidate_path = m.verify_root_readonly_file(m.ROOT / 'production' / name, 'candidate file: ' + name)
            m.require(m.digest(candidate_path) == expected, 'prepared candidate mismatch: ' + name)
        binary_path = m.verify_root_readonly_file(m.ROOT / 'artifacts/sub2api', 'fixed binary')
        m.require(m.digest(binary_path) == m.BINARY_SHA, 'fixed binary identity')
        config_path = m.private_file(m.PRIVATE / 'production-config.yaml')
        existing_config_bytes = config_path.read_bytes()
        m.require(d['source_config_sha256'] == old['source_config_sha256'] == m.digest_bytes(existing_config_bytes),
                  'original config changed; explicit review required')
        m.require(d.get('credential_operations_key_required') == old.get('credential_operations_key_required'),
                  'original credential-key requirement changed')
        old_state = m.canonical_state_files(old)
        new_state = m.canonical_state_files(d)
        key_name = 'secrets/credential-operations.key'
        if key_name in old_state:
            m.require(new_state.get(key_name) == old_state[key_name], 'original credential key changed')
        env, _, config_bytes = m.expected_environment(d)
        m.require(config_bytes == existing_config_bytes, 'original config changed; explicit review required')

        # Byte equality with the existing canonical configure output verifies all final
        # DSN/secret/source effective parameters, without printing or rewriting them.
        expected_env = ''.join(k + '=' + m.quote_env(v) + '\n' for k, v in sorted(env.items())).encode('utf-8')
        m.require(expected_env == m.private_file(m.PRIVATE / 'production.env').read_bytes(),
                  'final expected environment changed (DSN/keys/source); no files changed')
        m.verify_final_files(d, activated=False)

        old_desc_sha = m.digest(m.private_file(descriptor_path))
        old_seal_sha = m.digest(m.private_file(seal_path))
        desc_gid = descriptor_path.lstat().st_gid
        seal_gid = seal_path.lstat().st_gid
        descriptor_bytes = (json.dumps(d, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
        new_desc_sha = m.digest_bytes(descriptor_bytes)
        seal['private_files']['production-06.json'] = new_desc_sha
        seal_text = json.dumps(seal, ensure_ascii=False, indent=2) + '\n'
        seal_bytes = seal_text.encode('utf-8')
        new_seal_sha = m.digest_bytes(seal_bytes)
        journal_payload = {
            'schema_version': 1,
            'old_descriptor_sha256': old_desc_sha,
            'new_descriptor_sha256': new_desc_sha,
            'old_seal_sha256': old_seal_sha,
            'new_seal_sha256': new_seal_sha,
            'new_seal_text': seal_text,
        }
        journal_bytes = (json.dumps(journal_payload, ensure_ascii=False, indent=2) + '\n').encode('utf-8')

        staged = {}
        try:
            staged['journal'] = m.stage_private_file(journal_path, journal_bytes, gid=0, mode=0o600)
            staged['descriptor'] = m.stage_private_file(descriptor_path, descriptor_bytes, gid=desc_gid, mode=0o600)
            staged['seal'] = m.stage_private_file(seal_path, seal_bytes, gid=seal_gid, mode=0o600)
            os.replace(staged['journal'], journal_path)
            staged.pop('journal')
            m.fsync_dir(m.PRIVATE)
            # Descriptor first: between the two atomic replaces, preflight fails closed
            # on the old seal and journal, and re-running finalizer completes recovery.
            os.replace(staged['descriptor'], descriptor_path)
            staged.pop('descriptor')
            os.replace(staged['seal'], seal_path)
            staged.pop('seal')
            m.fsync_dir(m.PRIVATE)
            journal_path.unlink()
            m.fsync_dir(m.PRIVATE)
        finally:
            for path in staged.values():
                path.unlink(missing_ok=True)
        final_seal_sha = m.digest(seal_path)
    print(json.dumps({'owner': '02', 'finalized': True, 'production_seal_sha256': final_seal_sha,
                      'environment_config_keys_unchanged': True, 'app_started': False}))


if __name__ == '__main__':
    main()
