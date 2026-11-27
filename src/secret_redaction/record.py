"""The record of files read clean, so that a run reads only what changed.

A file read clean is recorded by (size, mtime in ns, inode) in the state dir,
under a digest of this package's own code. The next run reads only what is new
or changed since: without the record a nightly run reads a whole corpus of
transcripts to find the little that was written that day. Any change to the
code reads everything again, a changed rule among them, which no list of
patterns would catch.

The stat recorded for a clean file is the one taken BEFORE it was read, so a
file that changed during the read differs from its record and is read again
next time. A rewritten file is recorded at the stat taken right after the
write. A refused, skipped or unreadable file is never recorded. A record that
cannot be read is said so, and every file is read again.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sys
import tempfile

from secret_redaction import roots

RECORD_NAME = "seen.json"
# A new format version reads everything again rather than trusting an entry it
# does not understand.
RECORD_FORMAT_VERSION = 2
STAT_KEY_FIELDS = 3
PROGRAM = "scrub-transcript-secrets"

# What the record maps a path to: its size, its mtime in ns and its inode.
StatKey = list[int]
Record = dict[str, StatKey]


def stat_key(status: os.stat_result) -> StatKey:
    """Give what says a file is the one recorded, without reading it.

    Size and mtime can both be carried over by a copy (cp -p, rsync -a, a
    restore), so the inode is in it too: a file renamed into a recorded one's
    place has a new one. A copy written INTO the recorded file keeps its
    inode, and with the same size and mtime it is not read: a known limit.
    ctime would catch it, and is left out because a chmod or a rename moves it
    with no change to the bytes.

    Parameters
    ----------
    status : os.stat_result
        The file's stat.

    Returns
    -------
    list of int
        Size, mtime in nanoseconds, inode.
    """
    return [status.st_size, status.st_mtime_ns, status.st_ino]


def code_digest() -> str | None:
    """Digest every module of this package, which keys the record.

    Returns
    -------
    str or None
        The sha256 of the modules' names and bytes, or None when the package's
        source cannot be read.
    """
    package_dir = pathlib.Path(__file__).resolve().parent
    digest = hashlib.sha256()
    try:
        modules = sorted(package_dir.glob("*.py"))
        for module in modules:
            digest.update(module.name.encode() + b"\0" + module.read_bytes() + b"\0")
    except OSError:
        return None
    return digest.hexdigest() if modules else None


def load_record(state: pathlib.Path, digest: str | None) -> Record:
    """Load the files this code last read clean.

    Parameters
    ----------
    state : pathlib.Path
        The state dir.
    digest : str or None
        This code's digest, as code_digest() gives it.

    Returns
    -------
    dict of str to list of int
        Each recorded path's stat key. Empty, so that every file is read, when
        there is no record yet, when other code made it, or when it cannot be
        read; the last two are said on standard output.
    """
    if digest is None:
        print("cannot read this tool's own code to key the record -- reading every file")
        return {}
    try:
        raw = (state / RECORD_NAME).read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError) as error:
        print("record unreadable (%s) -- reading every file again" % error)
        return {}
    try:
        record = json.loads(raw)
        files = record["files"]
        if record["version"] != RECORD_FORMAT_VERSION or not isinstance(files, dict):
            raise ValueError("an unknown format")
    except (ValueError, KeyError, TypeError) as error:
        print("record unreadable (%s) -- reading every file again" % error)
        return {}
    if record.get("code") != digest:
        print("the scrubber changed since the record -- reading every file again")
        return {}
    return {
        path: key
        for path, key in files.items()
        if isinstance(key, list) and len(key) == STAT_KEY_FIELDS and all(isinstance(field, int) for field in key)
    }


def save_record(state: pathlib.Path, digest: str | None, files: Record) -> None:
    """Replace the record atomically. A failure costs the next run a full read, so it only warns.

    Parameters
    ----------
    state : pathlib.Path
        The state dir.
    digest : str or None
        This code's digest; with none, nothing is saved.
    files : dict of str to list of int
        Each path's stat key.
    """
    if digest is None:
        return
    record = {"version": RECORD_FORMAT_VERSION, "code": digest, "files": files}
    staging = None
    try:
        descriptor, name = tempfile.mkstemp(prefix=RECORD_NAME + ".", dir=state)
        staging = pathlib.Path(name)
        with os.fdopen(descriptor, "w", encoding="utf-8") as staged:
            json.dump(record, staged)
        os.replace(staging, state / RECORD_NAME)
    except OSError as error:
        if staging is not None:
            staging.unlink(missing_ok=True)
        sys.stderr.write("%s: could not save the record (%s): the next run reads every file again\n" % (PROGRAM, error))


def outside_roots(record: Record, run_roots: list[roots.Root]) -> Record:
    """Keep the record's entries for files in none of a run's roots that still exist.

    The run did not look at them, so it keeps them. One whose file is gone is
    dropped, or the record would grow with every directory ever removed.

    Parameters
    ----------
    record : dict of str to list of int
        The loaded record.
    run_roots : list of Root
        The roots of this run.

    Returns
    -------
    dict of str to list of int
        The entries to carry over.
    """
    return {
        path: key for path, key in record.items() if not roots.is_in_a_root(path, run_roots) and os.path.lexists(path)
    }
