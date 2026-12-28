"""Local preparation and read-only review. Only the human-run Bash script uses Docker."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import sys
import time

BASE = Path(__file__).resolve().parent
RUNS = BASE / 'runs'
UID, GID = os.getuid(), os.getgid()
IMAGE = 'sha256:239af82b5092901ccf086942e1312a535faf6e329053ba653dad310eba119d19'
PROFILES = ('recovery', 'evidence')
ROLES = ('gateway', 'n8n')
DIRS = ('operator/submitted', 'gateway/evidence', 'n8n/evidence', 'n8n/home',
        'n8n/profile', 'ipc', 'docker-cli-gateway', 'docker-cli-n8n')
PINS = ('trusted/probe/spec.json', 'client/pin.json')
CHECKSUMS = BASE / 'SHA256SUMS'


def need(value, message):
    if not value:
        raise ValueError(message)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(p):
    st = p.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid == UID and st.st_nlink == 1
         and st.st_size <= 16 * 1024 * 1024 and p.resolve(strict=True) == p, 'Unsafe file ' + p.name)
    with os.fdopen(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        need(os.path.samestat(st, os.fstat(f.fileno())), 'File changed during open')
        data = f.read(st.st_size + 1)
    after = p.lstat()
    need(len(data) == st.st_size and os.path.samestat(st, after) and
         st.st_ctime_ns == after.st_ctime_ns, 'File changed during read')
    return data


def obj(p):
    return json.loads(read(p))


def encoded(data):
    return (json.dumps(data, ensure_ascii=False, indent=2) + '\n').encode()


def put(p, data):
    with p.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def directory(p, private=True):
    st = p.lstat()
    need(stat.S_ISDIR(st.st_mode) and p.resolve(strict=True) == p and st.st_uid == UID
         and (not private or (st.st_gid == GID and stat.S_IMODE(st.st_mode) == 0o700)),
         'Unsafe directory ' + p.name)


def tree(root, skip=()):
    directory(root, private=False)
    result = {}
    for p in root.iterdir():
        if p.name in skip:
            continue
        need(not p.is_symlink(), 'Unexpected link ' + p.name)
        if p.is_dir():
            result.update({p.name + '/' + n: data for n, data in tree(p).items()})
        else:
            result[p.name] = read(p)
    return result


def check():
    need(Path.cwd() == BASE and not Path(__file__).is_symlink(), 'Run in the physical example directory')
    need(sys.platform == 'linux' and sys.version_info >= (3, 11) and
         hasattr(sqlite3.Connection, 'deserialize') and Path('/proc/locks').is_file(),
         'Use Linux, Python 3.11+ with SQLite deserialize, and mounted procfs')
    need(UID > 0 and GID > 0 and os.geteuid() == UID and os.getegid() == GID,
         'Use an ordinary user and primary group')
    need(not any(x in str(BASE) for x in (',', '"', '\r', '\n', '\\', ':')),
         'Use a path without Docker mount delimiters or line breaks')
    files = tree(BASE, (CHECKSUMS.name, 'runs', '.git'))
    manifest = ''.join(sha(data) + '  ' + n + '\n' for n, data in sorted(files.items())).encode()
    need(read(CHECKSUMS) == manifest, 'Package changed. Start from a clean, verified copy')
    for profile in PROFILES:
        src = BASE / profile
        spec, pin = [obj(src / p) for p in PINS]
        need(spec['run'] == pin['run'] == 'unprepared' and
             spec['image'] == pin['imageId'] == IMAGE and
             spec['version'] == pin['n8n']['version'] == '3.4.4' and
             pin['n8n']['node'] == '26.13.0' and spec['gateway'] == '0.3.0-rc.1',
             'Runtime pins do not match')
        source = tree(src / 'trusted/source')
        need({k: sha(b) for k, b in source.items()} == spec['source'], 'Gateway source mismatch')
        if profile == 'evidence':
            need(spec['cases'] == sha(read(src / 'trusted/cases.json')), 'Input mismatch')
        need(obj(src / 'trusted/source/app/gateway/package.json')['version'] == spec['gateway'],
             'Gateway version mismatch')
    return sha(manifest)


def payload(profile, run):
    files = {}
    for role in ('trusted', 'client'):
        files.update({role + '/' + n: data for n, data in tree(BASE / profile / role).items()})
    for name in PINS:
        files[name] = encoded({**json.loads(files[name]), 'run': run})
    return files


def metadata(run, profile, digest):
    return dict(run=run, profile=profile, packageSha256=digest, uid=UID, gid=GID, image=IMAGE)


def prepare(profile, digest):
    RUNS.mkdir(mode=0o700, exist_ok=True)
    directory(RUNS)
    run = profile + '-' + secrets.token_hex(6)
    root = RUNS / run
    root.mkdir(mode=0o700)
    for name in DIRS:
        (root / name).mkdir(mode=0o700, parents=True)
    for name, data in payload(profile, run).items():
        p = root / name
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        put(p, data)
    put(root / 'run.json', encoded(metadata(run, profile, digest)))
    identify(run, digest)
    clean(root)
    print(run)


def identify(run, digest):
    need(re.fullmatch(r'(recovery|evidence)-[0-9a-f]{12}', run), 'Bad run ID')
    profile = run.split('-')[0]
    root = RUNS / run
    need(root.is_dir(), 'Unknown run ID. Use the exact ID printed by prepare.')
    directory(RUNS)
    directory(root)
    for name in ('gateway', 'n8n', 'operator', 'ipc', 'operator/submitted',
                 'gateway/evidence', 'n8n/evidence', 'client', 'trusted'):
        directory(root / name)
    need(read(root / 'run.json') == encoded(metadata(run, profile, digest)), 'Run metadata mismatch')
    actual = {role + '/' + name: b for role in ('trusted', 'client')
              for name, b in tree(root / role).items()}
    need(actual == payload(profile, run), 'Run code or pin changed')
    return profile, root


def empty(p):
    directory(p)
    need(not any(p.iterdir()) and os.access(p, os.W_OK), 'Not empty or not writable ' + str(p))


def only(p, names):
    need({x.name for x in p.iterdir()} == set(names), 'Unexpected entries in ' + p.name)


def clean(root):
    only(root, {'gateway', 'n8n', 'ipc', 'operator', 'client', 'trusted', 'docker-cli-gateway',
                'docker-cli-n8n', 'run.json'})
    only(root / 'gateway', {'evidence'})
    only(root / 'n8n', {'home', 'profile', 'evidence'})
    only(root / 'operator', {'submitted'})
    for name in DIRS:
        empty(root / name)


def claimed(root):
    need((root / 'started').is_file(), 'This run is prepared but has not started. Review run.sh first.')
    need(read(root / 'started') == read(root / 'run.json'), 'Run identity changed')


def ready(root):
    role = root / 'gateway'
    note = role / 'evidence/ready.json'
    for _ in range(300):
        if note.is_file() and note.stat().st_size and (root / 'ipc/gateway.sock').is_socket():
            break
        time.sleep(0.2)
    need(note.is_file(), 'Gateway was not ready within 60 seconds')
    s = obj(note)
    sock = root / 'ipc/gateway.sock'
    need(stat.S_ISSOCK(sock.lstat().st_mode) and sock.lstat().st_uid == UID, 'Missing IPC socket')
    only(root / 'ipc', {'gateway.sock'})
    directory(role / 'data')
    db = role / 'data/pilot-crm.sqlite'
    data = read(db)
    snapshot = s['open']
    need(s['run'] == root.name and s['uid'] == UID and s['node'] == '26.13.0' and
         s['isolation'] == dict(rootRO=True, codeRO=True, gid=GID, effectiveCaps='0'*16,
                                boundingCaps='0'*16, noNewPrivileges=1, onlyLoopback=True) and
         snapshot['rows'] == snapshot['proofs'] == 0 and sha(data) == snapshot['sha256'] and
         str(db.stat().st_dev) == snapshot['dev'] and str(db.stat().st_ino) == snapshot['ino'],
         'Gateway or physical CRM identity mismatch')
    only(root / 'operator', {'submitted'})
    only(root / 'n8n', {'home', 'profile', 'evidence'})
    for name in ('n8n/home', 'n8n/profile', 'n8n/evidence', 'docker-cli-n8n', 'operator/submitted'):
        empty(root / name)


def launched(root, role):
    cid = read(root / (role + '.cid')).decode().strip()
    need(re.fullmatch('[a-f0-9]{64}', cid), 'Bad container id')
    return cid


def expected(root, role):
    return dict(id=launched(root, role), image=IMAGE, name='/lt-' + root.name + '-' + role,
                user=f'{UID}:{GID}', network='none', readOnlyRoot='true', running='true')


def require_record(root, role):
    need((root / (role + '.json')).is_file() and (root / (role + '.cid')).is_file(),
         'Missing Docker identity for ' + role + '. Keep the run for inspection.')
    need(obj(root / (role + '.json')) == expected(root, role), 'Incorrect container identity')


def record(root, role, action):
    if role == 'n8n':
        require_record(root, 'gateway')
    raw = sys.stdin.buffer.read(1024)
    need(0 < len(raw) < 1024 and raw.count(b'\n') == 1 and raw.endswith(b'\n'), 'Unexpected Docker output')
    fields = raw.decode('ascii').split()
    if action == 'started':
        need(len(fields) == 1 and re.fullmatch('[a-f0-9]{64}', fields[0]), 'Expected Docker id')
        put(root / (role + '.cid'), (fields[0] + '\n').encode())
        return
    wanted = expected(root, role)
    need(fields == list(wanted.values()), 'Container image, name, identity or restrictions differ')
    put(root / (role + '.json'), encoded(wanted))
    print(role, wanted['id'], wanted['image'])


def sealed(root):
    for role in ROLES:
        require_record(root, role)
    need(launched(root, 'gateway') != launched(root, 'n8n'), 'Roles must be separate')


def verify(root, profile, digest):
    sealed(root)
    g, n = root / 'gateway', root / 'n8n'
    need((g / 'evidence/finished.json').is_file() and (n / 'evidence/ack.json').is_file(),
         'Both shutdown records are required. Check for stopped.json or failed.json.')
    directory(g / 'data')
    need(not (root / 'ipc/gateway.sock').is_socket() and
         not (root / 'operator/cancelled').exists() and
         not (root / 'ipc/stop').exists(), 'Run active or stopped early')
    end, ack = g / 'evidence/finished.json', n / 'evidence/ack.json'
    need(obj(end) == obj(ack) == dict(run=root.name, trace=sha(read(g / 'evidence/measure.jsonl'))),
         'Inconsistent shutdown')
    # Read only the approved experiment outputs. Never traverse the n8n profile.
    def snapshot():
        paths = ('gateway/data', 'gateway/evidence', 'operator/submitted', 'ipc', 'n8n/evidence')
        return {d + '/' + k: sha(b) for d in paths for k, b in tree(root / d).items()}
    before = snapshot()
    sys.path.insert(0, str(BASE / profile / 'checks'))
    from boundary import review
    result = review(g, n, obj(root / 'client/pin.json'))
    need(result['run'] == root.name and before == snapshot() and check() == digest,
         'Inputs changed during review')
    identify(root.name, digest)
    sealed(root)
    result['evidenceSha256'] = sha(''.join(v + '  ' + k + '\n' for k, v in sorted(before.items())).encode())
    result['evidenceFiles'] = len(before)
    result['image'] = IMAGE
    result['humanReviewRequired'] = True
    print(json.dumps(result, indent=2))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('check', help='Check the package and host without running Docker')
    sub.add_parser('prepare', help='Make a new, private run').add_argument('profile', choices=PROFILES)
    for name in ('preflight', 'claim', 'started', 'inspect', 'ready', 'decide', 'verify'):
        p = sub.add_parser(name)
        p.add_argument('run')
        if name in ('started', 'inspect'):
            p.add_argument('role', choices=ROLES)
    args = parser.parse_args()
    action = args.action
    digest = check()
    if action == 'check':
        print('Package and offline prerequisites OK', digest)
        print('Docker and local image availability have not been checked.')
        return
    if action == 'prepare':
        return prepare(args.profile, digest)
    profile, root = identify(args.run, digest)
    if action in ('preflight', 'claim'):
        clean(root)
        if action == 'claim':
            put(root / 'started', read(root / 'run.json'))
        print(action, root.name, 'OK')
        return
    claimed(root)
    if action in ('started', 'inspect'):
        return record(root, args.role, action)
    if action == 'ready':
        require_record(root, 'gateway')
        ready(root)
        print('Empty, read-only client target checked.')
    elif action == 'decide':
        sealed(root)
        sys.path.insert(0, str(BASE / profile))
        from decide import collect
        collect(root, root.name)
    elif action == 'verify':
        verify(root, profile, digest)


if __name__ == '__main__':
    try:
        main()
    except (KeyboardInterrupt, InterruptedError):
        sys.exit('Stopped. Keep this run and use a fresh ID for another experiment.')
    except Exception as exc:
        if isinstance(exc, FileNotFoundError):
            detail = 'Missing file or folder ' + ascii(Path(exc.filename).name) if exc.filename else 'Missing file or folder'
        elif isinstance(exc, OSError):
            detail = exc.strerror or type(exc).__name__
        elif type(exc) is ValueError and str(exc).isprintable():
            detail = str(exc)[:160]
        else:
            detail = type(exc).__name__
        sys.exit('Check incomplete. ' + detail)

