"""Shared local-file checks. No database, Redis, HTTP or application startup."""
import hashlib
import json
from pathlib import Path
import stat

ROOT = Path('/opt/cn2gia-migration/02')
PRIVATE = ROOT / 'private'
DATA = ROOT / 'production/data'
BINARY_SHA = '25854d349fa22793ec95e3ea1c0b915dad01742e3ce232e3e36efd1541164722'
SOURCE_SHA = 'bbfb5b85463ed102b21d0e100d0c33a322a1fdbdf9b36803cc9c4c3d750ebd0e'
FALLBACK_SHA = 'e092d8fe3fb6abd66ecdc1da5ac1c094d9aaadd07a8d3df752dc5f7d09997812'
FALLBACK = ROOT / 'artifacts/runtime-resources/old-fire-model-pricing-fallback.json'
DEP_KEYS = {'DATABASE_HOST', 'DATABASE_PORT', 'DATABASE_USER', 'DATABASE_PASSWORD', 'DATABASE_DBNAME',
            'DATABASE_SSLMODE', 'REDIS_HOST', 'REDIS_PORT', 'REDIS_USERNAME', 'REDIS_PASSWORD',
            'REDIS_DB', 'REDIS_ENABLE_TLS'}
FIXED = {
    'SERVER_HOST': '127.0.0.1', 'SERVER_PORT': '8081',
    'SERVER_TRUSTED_PROXIES': '127.0.0.1/32,::1/128',
    'CONFIG_FILE': '/run/credentials/cn2gia-fire.service/fire-config', 'DATA_DIR': str(DATA),
    'TMPDIR': str(ROOT / 'production/tmp'),
    'PATH': '/usr/lib/postgresql/18/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
    'SKIP_SETUP': 'true', 'AUTO_SETUP': 'false',
    'PRICING_DATA_DIR': str(DATA), 'PRICING_FALLBACK_FILE': str(FALLBACK),
    'LOG_OUTPUT_FILE_PATH': str(DATA / 'logs/sub2api.log'),
    'DATABASE_MAX_OPEN_CONNS': '16', 'DATABASE_MAX_IDLE_CONNS': '4',
    'REDIS_POOL_SIZE': '16', 'REDIS_MIN_IDLE_CONNS': '2',
    'GATEWAY_MAX_IDLE_CONNS': '128', 'GATEWAY_MAX_IDLE_CONNS_PER_HOST': '16', 'GATEWAY_MAX_CONNS_PER_HOST': '64',
}
# No updater socket is deployed on the host. Do not point it at the old
# container socket; all automatic business tasks retain their source settings.
REMOVED = {'GOMEMLIMIT', 'GOMAXPROCS', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'SUB2API_UPDATER_SOCKET', 'SUB2API_UPDATER_TOKEN'}


def require(ok, label):
    if not ok:
        raise SystemExit('02 production preparation: ' + label)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def private_file(path):
    p = Path(path)
    require(p.is_absolute() and p.is_file() and not p.is_symlink(), 'private regular file required')
    info = p.stat()
    require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) in (0o400, 0o600, 0o640), 'root-owned0400/0600/0640 private file required')
    return p


def read_json(path):
    return json.loads(private_file(path).read_text(encoding='utf-8-sig'))


def descriptor(path):
    d = read_json(path)
    require(d.get('owner') == '06' and d.get('kind') == 'final-production-target', '06 final production descriptor')
    require(d.get('contract_revision') == 6 and bool(d.get('candidate_id')), 'revision6 candidate identity required')
    require(d.get('fixed_binary_sha256') == BINARY_SHA and d.get('source_runtime_sha256') == SOURCE_SHA, 'fixed source/binary identity')
    require(d.get('final_database_name') == 'fire_sub2api' and d.get('final_pg_host') == '127.0.0.1', 'final Fire loopback database only')
    role = d.get('final_pg_role', '')
    require(bool(role) and not any(x in role.lower() for x in ['synthetic', 'rehearsal', 'postgres', 'root']), 'final non-super app role')
    require(isinstance(d.get('final_pg_port'), int) and 0 < d['final_pg_port'] < 65536, '06 final PG port')
    require(d.get('final_redis_host') == '127.0.0.1' and isinstance(d.get('final_redis_port'), int)
            and 0 < d['final_redis_port'] < 65536 and isinstance(d.get('final_redis_db'), int)
            and 0 <= d['final_redis_db'] < 16, '06 final loopback Redis binding')
    require(d.get('final_pg_version') == '18.6' and d.get('final_redis_version') == '8.10.2', 'preserved PG/Redis versions')
    require(d.get('final_data_directory') == str(DATA), '06 final data directory must match unit')
    require(d.get('source_config_reviewed_no_synthetic_or_external_paths') is True, 'source YAML paths reviewed by06')
    return d


def expected_environment(d):
    for key in ['source_inspect', 'source_config', 'final_dependencies']:
        p = private_file(d[key + '_file'])
        require(digest(p) == d[key + '_sha256'], '06 private source identity: ' + key)
    inspect = read_json(d['source_inspect_file'])
    inspect = inspect[0] if isinstance(inspect, list) else inspect
    require(inspect.get('Name') == '/fire-sub2api' and inspect.get('Image') == 'sha256:1aa17093d71ae1c72c56065daefe4681d64ad1755d311fd3f1d02cf4ed50df15', 'actual Fire container identity; not otherSub2API')
    source = dict(row.split('=', 1) for row in inspect['Config']['Env'])
    require(source.get('RUN_MODE') == 'standard' and source.get('TOTP_ENCRYPTION_KEY'), 'original standard mode/fixedTOTP key required')
    deps = read_json(d['final_dependencies_file'])
    require(set(deps) <= DEP_KEYS and all(isinstance(v, str) for v in deps.values()), 'final dependency JSON key/value contract')
    identity = {'DATABASE_HOST': '127.0.0.1', 'DATABASE_PORT': str(d['final_pg_port']),
                'DATABASE_USER': d['final_pg_role'], 'DATABASE_DBNAME': 'fire_sub2api',
                'REDIS_HOST': '127.0.0.1', 'REDIS_PORT': str(d['final_redis_port']), 'REDIS_DB': str(d['final_redis_db'])}
    require(all(deps.get(k) == v for k, v in identity.items()), 'final dependencies match06 descriptor')
    require(deps.get('DATABASE_PASSWORD') and deps.get('REDIS_PASSWORD'), 'final dependency secrets present')
    require(all(k.replace('_', '').isalnum() and not k[0].isdigit() for k in source), 'invalid source env variable name')
    env = {k: v for k, v in source.items() if k not in REMOVED}
    env.update(deps)
    env.update(FIXED)
    override = d.get('pricing_override_relative_path', '')
    p = DATA / override
    require(not override or (not Path(override).is_absolute() and p.resolve().is_relative_to(DATA.resolve())), 'pricing override must be within final Fire data')
    env['PRICING_OVERRIDE_FILE'] = str(p) if override else ''
    require(not source.get('PRICING_OVERRIDE_FILE') or override, 'preserve source configured pricing override')
    # Task/stream/retry, URL policies and remote pricing switches come from the
    # complete source env + byte-identical source YAML, not synthetic YAML.
    return env, source


def verify_final_files(d, activated=False):
    require(DATA.is_dir() and not DATA.is_symlink(), 'final Fire data must be06 materialized directory')
    files = d.get('state_files', {})
    require({'model_pricing.json', 'model_pricing.sha256', '.installed', 'config.yaml'} <= set(files), '06 final state file hashes required')
    if d.get('credential_operations_key_required') is True:
        require('secrets/credential-operations.key' in files, 'original credential encryption key file required')
    override = d.get('pricing_override_relative_path')
    require(not override or override in files, 'pricing override final hash required')
    immutable = {'config.yaml', '.installed', 'secrets/credential-operations.key'}
    for name, expected in files.items():
        p = DATA / name
        require(not Path(name).is_absolute() and p.resolve().is_relative_to(DATA.resolve()) and not p.is_symlink(), 'state file path within final Fire data')
        if not activated or name in immutable:
            require(p.is_file() and digest(p) == expected, 'final state SHA mismatch: ' + name)
    if not activated:
        actual = digest(DATA / 'model_pricing.json')
        require((DATA / 'model_pricing.sha256').read_text().strip().lower() == actual, 'final active pricing sidecar mismatch')
    require(digest(FALLBACK) == FALLBACK_SHA, 'old-image fallback identity')
    require(digest(DATA / 'config.yaml') == d['source_config_sha256'], 'original data/config.yaml preserved')
