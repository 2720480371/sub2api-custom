"""Materialize owner02 private production env from06 originals; never start/connect."""
import argparse
import grp
import importlib.util
import json
import os
from pathlib import Path
import stat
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--descriptor-file', required=True)
    args = parser.parse_args(argv)
    m.require(os.geteuid() == 0, 'root required')
    outputs = ['production-06.json', 'production.env', 'production-config.yaml', 'production-seal.json']
    candidate_names = ['cn2gia-fire.service', 'production-preflight.py', 'production-common.py', 'configure-production.py']
    with m.private_lock():
        m.require(all(not os.path.lexists(m.PRIVATE / n) for n in outputs),
                  'production files exist; review explicitly before replacement')
        m.require(not os.path.lexists(m.PRIVATE / m.JOURNAL_FILENAME),
                  'incomplete finalize journal exists; review explicitly before replacement')
        d = m.descriptor(args.descriptor_file)
        # Preserve original YAML bytes read once and verified inside expected_environment().
        env, source, config_bytes = m.expected_environment(d)
        binary_path = m.verify_root_readonly_file(m.ROOT / 'artifacts/sub2api', 'fixed binary')
        m.require(m.digest(binary_path) == m.BINARY_SHA, 'fixed binary SHA')
        m.require(os.path.lexists(m.FALLBACK) and not m.FALLBACK.is_symlink() and m.FALLBACK.is_file()
                  and m.digest(m.FALLBACK) == m.FALLBACK_SHA, 'preserved old fallback')
        gid = grp.getgrnam('cn2-fire').gr_gid

        descriptor_bytes = (json.dumps(d, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
        env_bytes = ''.join(k + '=' + m.quote_env(v) + '\n' for k, v in sorted(env.items())).encode('utf-8')
        contents = {
            'production-06.json': descriptor_bytes,
            'production.env': env_bytes,
            'production-config.yaml': config_bytes,
        }
        seal = {
            'owner': '02',
            'contract_revision': 6,
            'candidate_id': d['candidate_id'],
            'binary_sha256': m.BINARY_SHA,
            'private_files': {n: m.digest_bytes(contents[n]) for n in outputs if n != 'production-seal.json'},
            'candidate_files': {
                n: m.digest(m.verify_root_readonly_file(m.ROOT / 'production' / n, 'candidate file: ' + n))
                for n in candidate_names
            },
            'source_parameter_count': len(source),
            'changed_parameter_names': sorted(k for k in env if source.get(k) != env[k]),
            'removed_parameter_names': sorted(set(source) & m.REMOVED),
            'application_started': False,
        }
        contents['production-seal.json'] = (json.dumps(seal, ensure_ascii=False, indent=2) + '\n').encode('utf-8')

        staged = {}
        published = []
        try:
            for name in outputs:
                staged[name] = m.stage_private_file(m.PRIVATE / name, contents[name], gid=gid, mode=0o600)
            for name in outputs:
                target = m.PRIVATE / name
                os.replace(staged[name], target)
                staged.pop(name)
                published.append(target)
        except BaseException:
            for target in published:
                target.unlink(missing_ok=True)
            raise
        finally:
            for path in staged.values():
                path.unlink(missing_ok=True)
        m.fsync_dir(m.PRIVATE)
    print('02 production private files prepared from 06 originals; no app start, database connection or secret output')


if __name__ == '__main__':
    main()
