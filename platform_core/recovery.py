"""Encrypted consistent SQLite snapshots and quarantined restore to a new file."""
import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import time
from urllib.parse import quote

from .identity_cli import AdminError,_existing_private_path

_MAGIC=b'UAIPBK01'
_LIMIT=512*1024*1024


class RecoveryError(Exception): pass


def _destination(value):
    path=Path(os.path.abspath(value)); current=Path(path.anchor)
    for part in path.parent.parts[1:]:
        current=current/part
        if stat.S_ISLNK(current.lstat().st_mode): raise RecoveryError('private destination required')
    info=path.parent.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o077:
        raise RecoveryError('private destination directory required')
    if path.exists() or path.is_symlink(): raise RecoveryError('destination must be new')
    return path


def _key(value):
    if not isinstance(value,bytes) or len(value)!=32: raise RecoveryError('32-byte private recovery key required')
    return value


def _connect(path,readonly=False):
    return sqlite3.connect('file:'+quote(str(path),safe='/')+('?mode=ro' if readonly else '?mode=rw'),uri=True,timeout=10)


def _check(db):
    if db.execute('PRAGMA quick_check').fetchall()!=[('ok',)] or db.execute('PRAGMA foreign_key_check').fetchone() is not None:
        raise RecoveryError('database integrity check failed')
    names={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {'projects','memberships','context_revisions','audit_events'}.issubset(names):
        raise RecoveryError('platform database required')
    return names


def _publish(source,destination):
    with open(source,'rb') as file: os.fsync(file.fileno())
    os.link(source,destination)  # atomic refusal to replace even a dangling symlink
    os.unlink(source)
    descriptor=os.open(destination.parent,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(descriptor)
    finally: os.close(descriptor)


def backup(source,destination,key):
    from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
    source=_existing_private_path(source); destination=_destination(destination); key=_key(key)
    with tempfile.TemporaryDirectory(prefix='uaip-snapshot-',dir=destination.parent) as temporary:
        snapshot=Path(temporary)/'snapshot.sqlite'; snapshot.touch(mode=0o600)
        deadline=time.monotonic()+60
        with closing(_connect(source,True)) as original,closing(_connect(snapshot)) as copied:
            page_size=original.execute('PRAGMA page_size').fetchone()[0]
            if original.execute('PRAGMA page_count').fetchone()[0]*page_size>_LIMIT:
                raise RecoveryError('snapshot exceeds size limit')
            def progress(status,remaining,total):
                if total*page_size>_LIMIT or time.monotonic()>deadline: raise RecoveryError('snapshot resource limit exceeded')
            _check(original); original.backup(copied,pages=256,progress=progress); _check(copied)
            copied.execute('PRAGMA journal_mode=DELETE')
        if snapshot.stat().st_size>_LIMIT: raise RecoveryError('snapshot exceeds size limit')
        sealed=Path(temporary)/'sealed'; sealed.touch(mode=0o600)
        nonce=os.urandom(12); header=_MAGIC+nonce
        encryptor=Cipher(algorithms.AES(key),modes.GCM(nonce)).encryptor(); encryptor.authenticate_additional_data(header)
        with snapshot.open('rb') as plain,sealed.open('wb') as encrypted:
            encrypted.write(header)
            while chunk:=plain.read(65536): encrypted.write(encryptor.update(chunk))
            encrypted.write(encryptor.finalize()); encrypted.write(encryptor.tag)
        _publish(sealed,destination)


def _quarantine(db,names):
    db.execute('BEGIN IMMEDIATE')
    for table in ('memberships','tenant_administrators','provenance_statements','task_outbox'):
        if table in names: db.execute('DELETE FROM '+table)
    for table,column in (('identity_bindings','active'),('workload_certificates','enabled'),
                         ('credential_bindings','enabled'),('agents','enabled'),('model_deployments','enabled')):
        if table in names: db.execute('UPDATE '+table+' SET '+column+'=0')
    if 'tasks' in names:
        db.execute("UPDATE tasks SET status='cancelled',revision=revision+1,claim_token=NULL,deadline=NULL WHERE status IN ('approval','queued','running')")
    if 'approved_actions' in names:
        db.execute("UPDATE approved_actions SET status=CASE WHEN status='approval' THEN 'cancelled' ELSE 'unknown' END,revision=revision+1 WHERE status IN ('approval','queued','running')")
    if 'task_costs' in names: db.execute("UPDATE task_costs SET state='unknown' WHERE state='reserved'")
    if 'siem_delivery' in names: db.execute('UPDATE siem_delivery SET claim=NULL,expires=NULL')
    from .context_store import ContextStore,Principal
    for tenant,project in db.execute('SELECT tenant_id,project_id FROM projects').fetchall():
        ContextStore._audit(db,Principal(tenant,'recovery-operator'),project,'recovery.quarantined')
    db.commit()


def restore(source,destination,key):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
    source=_existing_private_path(source); destination=_destination(destination); key=_key(key)
    size=source.stat().st_size
    if not 36<size<=_LIMIT+36: raise RecoveryError('invalid backup size')
    with tempfile.TemporaryDirectory(prefix='uaip-restore-',dir=destination.parent) as temporary:
        snapshot=Path(temporary)/'restored.sqlite'; snapshot.touch(mode=0o600)
        with source.open('rb') as encrypted,snapshot.open('wb') as plain:
            header=encrypted.read(20)
            if header[:8]!=_MAGIC: raise RecoveryError('unsupported backup format')
            encrypted.seek(-16,os.SEEK_END); tag=encrypted.read(16); encrypted.seek(20)
            decryptor=Cipher(algorithms.AES(key),modes.GCM(header[8:],tag)).decryptor()
            decryptor.authenticate_additional_data(header); remaining=size-36
            try:
                while remaining:
                    chunk=encrypted.read(min(65536,remaining))
                    if not chunk: raise RecoveryError('truncated backup')
                    remaining-=len(chunk); plain.write(decryptor.update(chunk))
                plain.write(decryptor.finalize())
            except InvalidTag: raise RecoveryError('backup authentication failed') from None
        with closing(_connect(snapshot)) as db:
            names=_check(db); _quarantine(db,names); _check(db)
            db.execute('PRAGMA wal_checkpoint(TRUNCATE)'); db.execute('PRAGMA journal_mode=DELETE')
        _publish(snapshot,destination)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation',choices=['backup','restore'])
    parser.add_argument('--source',required=True); parser.add_argument('--output',required=True)
    parser.add_argument('--key-file',required=True)
    args=parser.parse_args(argv)
    try:
        key_path=_existing_private_path(args.key_file)
        with key_path.open('rb') as file: key=file.read(33)
        (backup if args.operation=='backup' else restore)(args.source,args.output,key)
    except (RecoveryError,AdminError,OSError,sqlite3.Error,ValueError):
        parser.exit(1,'Recovery operation rejected; check private paths, key, integrity and new destination.\n')
    print('Encrypted snapshot created.' if args.operation=='backup' else 'Database restored in quarantine; reconcile identities and work before serving.')


if __name__=='__main__': main()
