"""Shared local-file checks. No database, Redis, HTTP or application startup."""
import contextlib
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

ROOT = Path('/opt/cn2gia-migration/02')
PRIVATE = ROOT / 'private'
DATA = ROOT / 'production/data'
# Current production binary SHA-256 (v0.2.26-custom.1, cross-checked against source-alignment.json).
BINARY_SHA = '4d0b393da1c38de724622853bec7081938e5138c8d99418eb50de4216a3ffbdc'
# Historical source runtime identity retained for migration continuity from v0.2.25-custom.1.
SOURCE_SHA = 'bbfb5b85463ed102b21d0e100d0c33a322a1fdbdf9b36803cc9c4c3d750ebd0e'
ALLOWED_SOURCE_SHAS = {SOURCE_SHA, BINARY_SHA}
ALLOWED_MIGRATION_BASELINES = {
    ('20d86805aa7d54a3e7614cb8ce3a4f0c790d3ae0', 424),
    ('1e1a48f7d6990bdc0398085e39c2f186582dac08', 433),
}
FALLBACK_SHA = 'e092d8fe3fb6abd66ecdc1da5ac1c094d9aaadd07a8d3df752dc5f7d09997812'
FALLBACK = ROOT / 'artifacts/runtime-resources/old-fire-model-pricing-fallback.json'
LOCK_FILENAME = '.production-seal.lock'
JOURNAL_FILENAME = '.finalize-journal.json'
DEFAULT_REQUEST_BODY_MEMORY_BUDGET_BYTES = str(256 * 1024 * 1024)
ENV_KEY_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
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
# Standard runtime variables injected by systemd that are not part of the sealed app environment.
ALLOWED_SYSTEMD_ENV = frozenset({
    'INVOCATION_ID', 'JOURNAL_STREAM', 'CREDENTIALS_DIRECTORY',
    'LISTEN_PID', 'LISTEN_FDS', 'LISTEN_FDNAMES', 'NOTIFY_SOCKET',
    'WATCHDOG_PID', 'WATCHDOG_USEC',
    'USER', 'LOGNAME', 'HOME', 'SHELL',
    'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'TERM',
    'RUNTIME_DIRECTORY', 'STATE_DIRECTORY', 'CACHE_DIRECTORY',
    'LOGS_DIRECTORY', 'CONFIGURATION_DIRECTORY',
    'MANAGERPID', 'SYSTEMD_EXEC_PID',
})
IMMUTABLE_STATE_FILES = frozenset({'config.yaml', '.installed', 'secrets/credential-operations.key'})


def require(ok, label):
    if not ok:
        raise SystemExit('02 production preparation: ' + label)


def digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    return digest_bytes(Path(path).read_bytes())


def quote_env(value):
    require(isinstance(value, str) and '\x00' not in value, 'NUL in source environment')
    # systemd EnvironmentFile quoting, not shell/JSON encoding. $ and ` are
    # literal; real newlines stay inside the quoted assignment.
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


def fsync_dir(directory):
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def stage_private_file(target, contents, gid=0, mode=0o600):
    target = Path(target)
    fd, name = tempfile.mkstemp(prefix='.' + target.name + '.', dir=target.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchown(stream.fileno(), 0, gid)
            os.fchmod(stream.fileno(), mode)
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    return Path(name)


def verify_source_alignment(alignment_path=None):
    path = Path(alignment_path) if alignment_path is not None else Path(__file__).with_name('source-alignment.json')
    if not os.path.lexists(path):
        return None
    info = path.lstat()
    require(not stat.S_ISLNK(info.st_mode) and stat.S_ISREG(info.st_mode),
            'source-alignment.json must be a non-symlink regular file')
    alignment = json.loads(path.read_text(encoding='utf-8-sig'))
    require(isinstance(alignment, dict), 'source-alignment.json must be a JSON object')
    authority = alignment.get('authority')
    require(isinstance(authority, dict) and authority.get('production_binary_sha256') == BINARY_SHA,
            'BINARY_SHA mismatch with source-alignment.json authority.production_binary_sha256')
    return alignment


def _default_allowed_private_gids():
    gids = {0}
    try:
        gids.add(grp.getgrnam('cn2-fire').gr_gid)
    except KeyError:
        pass
    return frozenset(gids)


def verify_root_readonly_file(path, label):
    p = Path(path)
    require(p.is_absolute() and os.path.lexists(p), label + ' missing')
    info = p.lstat()
    require(not stat.S_ISLNK(info.st_mode) and stat.S_ISREG(info.st_mode),
            label + ' must be a non-symlink regular file')
    require(info.st_uid == 0 and (info.st_mode & 0o022) == 0,
            label + ' must be root-owned and not group/world writable')
    return p


def private_file(path, allowed_gids=None):
    p = Path(path)
    require(p.is_absolute(), 'private regular file required')
    parent = p.parent
    require(os.path.lexists(parent), 'private file parent directory missing')
    pinfo = parent.lstat()
    require(not stat.S_ISLNK(pinfo.st_mode) and stat.S_ISDIR(pinfo.st_mode),
            'private file parent must be a non-symlink directory')
    require(pinfo.st_uid == 0 and (pinfo.st_mode & 0o022) == 0,
            'private file parent must be root-owned and not group/world writable')
    require(os.path.lexists(p), 'private regular file required')
    info = p.lstat()
    require(not stat.S_ISLNK(info.st_mode) and stat.S_ISREG(info.st_mode),
            'private regular file required')
    mode = stat.S_IMODE(info.st_mode)
    require(info.st_uid == 0 and (mode & 0o022) == 0 and mode in (0o400, 0o600, 0o640),
            'root-owned 0400/0600/0640 private file required')
    if mode == 0o640:
        gids = _default_allowed_private_gids() if allowed_gids is None else frozenset(allowed_gids)
        require(info.st_gid in gids, '0640 private file group not allowed')
    return p


@contextlib.contextmanager
def private_lock(lock_path=None):
    path = Path(lock_path) if lock_path is not None else PRIVATE / LOCK_FILENAME
    parent = path.parent
    require(parent.is_absolute() and os.path.lexists(parent), 'private lock directory missing')
    pinfo = parent.lstat()
    require(not stat.S_ISLNK(pinfo.st_mode) and stat.S_ISDIR(pinfo.st_mode),
            'private lock directory must be a non-symlink directory')
    require(pinfo.st_uid == 0 and (pinfo.st_mode & 0o022) == 0,
            'private lock directory must be root-owned and not group/world writable')
    require(not os.path.islink(path), 'private lock file must not be a symlink')
    flags = os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags, 0o600)
    try:
        finfo = os.fstat(fd)
        require(stat.S_ISREG(finfo.st_mode), 'private lock file must be a regular file')
        require(finfo.st_uid == 0 and (finfo.st_mode & 0o077) == 0,
                'private lock file must be root-owned 0600')
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield path
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def read_json(path):
    return json.loads(private_file(path).read_text(encoding='utf-8-sig'))


def verify_migration_review(d):
    review = d.get('migration_review')
    require(isinstance(review, dict), '06 final migration review object required')
    source_commit = review.get('source_commit')
    source_count = review.get('source_count')
    exact_matches = review.get('exact_matches')
    require(isinstance(source_commit, str) and type(source_count) is int
            and (source_commit, source_count) in ALLOWED_MIGRATION_BASELINES,
            '06 final migration baseline not allowed')
    require(type(exact_matches) is int and exact_matches == source_count
            and review.get('missing') == [] and review.get('mismatches') == [],
            '06 final migration compatibility')
    for key in ['extra_history_retained', 'atlas_metadata_unchanged',
                'startup_role_permissions_reviewed', 'startup_secret_persistence_reviewed']:
        require(review.get(key) is True, '06 final migration review: ' + key)


def canonical_data_relpath(rel_path):
    require(isinstance(rel_path, str) and bool(rel_path), 'state file name must be non-empty string')
    require('\x00' not in rel_path and '\\' not in rel_path, 'invalid character in data relative path')
    require(not rel_path.startswith('/'), 'state file path within final Fire data')
    parts = rel_path.split('/')
    require(all(part not in ('', '.', '..') for part in parts), 'state file path must not contain empty, dot, or parent segments')
    require(os.path.lexists(DATA), 'final Fire data must be 06 materialized directory')
    data_info = DATA.lstat()
    require(not stat.S_ISLNK(data_info.st_mode) and stat.S_ISDIR(data_info.st_mode),
            'final Fire data must be 06 materialized directory')
    cur = DATA
    for idx, part in enumerate(parts):
        cur = cur / part
        if os.path.lexists(cur):
            info = cur.lstat()
            require(not stat.S_ISLNK(info.st_mode), 'symlink not allowed in data path: ' + rel_path)
            if idx < len(parts) - 1:
                require(stat.S_ISDIR(info.st_mode), 'intermediate data path component must be a directory: ' + rel_path)
    data_root = DATA.resolve()
    resolved = (DATA / Path(*parts)).resolve()
    require(resolved.is_relative_to(data_root), 'state file path within final Fire data')
    canonical = resolved.relative_to(data_root).as_posix()
    require(canonical != '.', 'state file path cannot be data root')
    return canonical


def canonical_state_files(d):
    files = d.get('state_files', {})
    require(isinstance(files, dict), '06 final state_files must be an object')
    canonical_files = {}
    for name, expected in files.items():
        canonical = canonical_data_relpath(name)
        require(canonical not in canonical_files, 'duplicate canonical state file key: ' + canonical)
        require(isinstance(expected, str), 'state file SHA must be a string: ' + canonical)
        canonical_files[canonical] = expected
    return canonical_files


def descriptor(path):
    d = read_json(path)
    require(isinstance(d, dict), '06 final production descriptor object required')
    require(d.get('owner') == '06' and d.get('kind') == 'final-production-target', '06 final production descriptor')
    require(type(d.get('contract_revision')) is int and d.get('contract_revision') == 6
            and isinstance(d.get('candidate_id'), str) and bool(d.get('candidate_id').strip()),
            'revision6 candidate identity required')
    source_runtime_sha = d.get('source_runtime_sha256')
    require(d.get('fixed_binary_sha256') == BINARY_SHA
            and isinstance(source_runtime_sha, str) and source_runtime_sha in ALLOWED_SOURCE_SHAS,
            'fixed source/binary identity')
    require(d.get('final_database_name') == 'fire_sub2api' and d.get('final_pg_host') == '127.0.0.1',
            'final Fire loopback database only')
    role = d.get('final_pg_role', '')
    require(isinstance(role, str) and bool(role.strip())
            and not any(x in role.lower() for x in ['synthetic', 'rehearsal', 'postgres', 'root']),
            'final non-super app role')
    pg_port = d.get('final_pg_port')
    require(type(pg_port) is int and 0 < pg_port < 65536, '06 final PG port')
    redis_port, redis_db = d.get('final_redis_port'), d.get('final_redis_db')
    require(d.get('final_redis_host') == '127.0.0.1' and type(redis_port) is int
            and 0 < redis_port < 65536 and type(redis_db) is int
            and 0 <= redis_db < 16, '06 final loopback Redis binding')
    require(d.get('final_pg_version') == '18.6' and d.get('final_redis_version') == '8.10.2',
            'preserved PG/Redis versions')
    require(d.get('final_data_directory') == str(DATA), '06 final data directory must match unit')
    require(d.get('source_config_reviewed_no_synthetic_or_external_paths') is True,
            'source YAML paths reviewed by 06')
    return d


def expected_environment(d):
    raw_inputs = {}
    for key in ['source_inspect', 'source_config', 'final_dependencies']:
        file_path = d.get(key + '_file')
        expected_sha = d.get(key + '_sha256')
        require(isinstance(file_path, str) and isinstance(expected_sha, str),
                '06 private source descriptor field: ' + key)
        p = private_file(file_path)
        raw = p.read_bytes()
        require(digest_bytes(raw) == expected_sha, '06 private source identity: ' + key)
        raw_inputs[key] = raw
    inspect = json.loads(raw_inputs['source_inspect'].decode('utf-8-sig'))
    inspect = inspect[0] if isinstance(inspect, list) and inspect else inspect
    require(isinstance(inspect, dict), 'actual Fire container inspect object required')
    require(inspect.get('Name') == '/fire-sub2api'
            and inspect.get('Image') == 'sha256:1aa17093d71ae1c72c56065daefe4681d64ad1755d311fd3f1d02cf4ed50df15',
            'actual Fire container identity; not other Sub2API')
    config_obj = inspect.get('Config')
    require(isinstance(config_obj, dict) and isinstance(config_obj.get('Env'), list),
            'actual Fire container Config.Env list required')
    source = {}
    for row in config_obj['Env']:
        require(isinstance(row, str) and '=' in row, 'invalid source env entry')
        k, v = row.split('=', 1)
        require(ENV_KEY_RE.fullmatch(k) is not None, 'invalid source env variable name')
        source[k] = v
    require(source.get('RUN_MODE') == 'standard' and isinstance(source.get('TOTP_ENCRYPTION_KEY'), str)
            and bool(source.get('TOTP_ENCRYPTION_KEY')),
            'original standard mode/fixed TOTP key required')
    deps = json.loads(raw_inputs['final_dependencies'].decode('utf-8-sig'))
    require(isinstance(deps, dict) and set(deps) <= DEP_KEYS and all(isinstance(v, str) for v in deps.values()),
            'final dependency JSON key/value contract')
    identity = {'DATABASE_HOST': '127.0.0.1', 'DATABASE_PORT': str(d['final_pg_port']),
                'DATABASE_USER': d['final_pg_role'], 'DATABASE_DBNAME': 'fire_sub2api',
                'REDIS_HOST': '127.0.0.1', 'REDIS_PORT': str(d['final_redis_port']), 'REDIS_DB': str(d['final_redis_db'])}
    require(all(deps.get(k) == v for k, v in identity.items()), 'final dependencies match 06 descriptor')
    require(bool(deps.get('DATABASE_PASSWORD')) and bool(deps.get('REDIS_PASSWORD')),
            'final dependency secrets present')
    env = {k: v for k, v in source.items() if k not in REMOVED}
    env.update(deps)
    env.update(FIXED)
    # Without MemoryMax/GOMEMLIMIT, unconfigured Go ingress budget auto-expands to 25% of host RAM.
    if not env.get('GATEWAY_REQUEST_BODY_MEMORY_BUDGET_BYTES'):
        env['GATEWAY_REQUEST_BODY_MEMORY_BUDGET_BYTES'] = DEFAULT_REQUEST_BODY_MEMORY_BUDGET_BYTES
    override = d.get('pricing_override_relative_path', '')
    require(isinstance(override, str), 'pricing_override_relative_path must be a string')
    if override:
        canonical_override = canonical_data_relpath(override)
        env['PRICING_OVERRIDE_FILE'] = str(DATA / canonical_override)
    else:
        env['PRICING_OVERRIDE_FILE'] = ''
    require(not source.get('PRICING_OVERRIDE_FILE') or bool(override), 'preserve source configured pricing override')
    # Task/stream/retry, URL policies and remote pricing switches come from the
    # complete source env + byte-identical source YAML, not synthetic YAML.
    return env, source, raw_inputs['source_config']


def verify_final_files(d, activated=False):
    require(os.path.lexists(DATA), 'final Fire data must be 06 materialized directory')
    data_info = DATA.lstat()
    require(not stat.S_ISLNK(data_info.st_mode) and stat.S_ISDIR(data_info.st_mode),
            'final Fire data must be 06 materialized directory')
    canonical_files = canonical_state_files(d)
    require({'model_pricing.json', 'model_pricing.sha256', '.installed', 'config.yaml'} <= set(canonical_files),
            '06 final state file hashes required')
    if d.get('credential_operations_key_required') is True:
        require('secrets/credential-operations.key' in canonical_files, 'original credential encryption key file required')
    override = d.get('pricing_override_relative_path', '')
    require(isinstance(override, str), 'pricing_override_relative_path must be a string')
    if override:
        canonical_override = canonical_data_relpath(override)
        require(canonical_override in canonical_files, 'pricing override final hash required')
    for canonical, expected in canonical_files.items():
        p = DATA / canonical
        if not activated or canonical in IMMUTABLE_STATE_FILES:
            require(os.path.lexists(p), 'final state file missing: ' + canonical)
            pinfo = p.lstat()
            require(not stat.S_ISLNK(pinfo.st_mode) and stat.S_ISREG(pinfo.st_mode)
                    and digest(p) == expected, 'final state SHA mismatch: ' + canonical)
    if not activated:
        pricing_path = DATA / 'model_pricing.json'
        sidecar_path = DATA / 'model_pricing.sha256'
        actual = digest(pricing_path)
        require(sidecar_path.read_text(encoding='utf-8').strip().lower() == actual, 'final active pricing sidecar mismatch')
    require(os.path.lexists(FALLBACK) and not FALLBACK.is_symlink() and FALLBACK.is_file()
            and digest(FALLBACK) == FALLBACK_SHA, 'old-image fallback identity')
    config_path = DATA / 'config.yaml'
    require(os.path.lexists(config_path) and not config_path.is_symlink() and config_path.is_file()
            and digest(config_path) == d['source_config_sha256'], 'original data/config.yaml preserved')


verify_source_alignment()
