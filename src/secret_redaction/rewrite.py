"""The pieces of an in-place rewrite: staging, the copy, backups, and what an interrupted run left.

A file is rewritten in place, through the inode a live session may be
appending to, never by a rename: a rename would leave that session writing to
a file nobody reads. So the scrubbed form is written to a staging file first,
which holds no credential, and copied over the original in the kernel, as
quickly as one write of the file.

A BACKUP IS A SECOND COPY OF THE SAME SECRETS. Each file is backed up beside
itself (BACKUP_SUFFIX) before it is truncated, and the backup is shredded as
soon as the rewrite is verified. One that survives is reported, never ignored.
A backup an interrupted run left may be the only whole copy of its file, so it
is shredded only once the file beside it is seen to be finished or untouched;
a file left part-written is restored from it first, and one that is neither is
left with its backup, for a person to compare.
"""

from __future__ import annotations

import contextlib
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
from collections.abc import Iterator
from typing import BinaryIO

from secret_redaction import at_rest, roots

# The scrubbed form is staged in the state dir under this prefix. One older
# than STALE_STAGING_SECONDS was left by a killed run.
STAGING_PREFIX = "scrubbing-"
STALE_STAGING_SECONDS = 3600
# What a record being saved is called until it replaces the last one (record.save_record).
STAGED_RECORD_GLOB = "seen.json.*"

SHRED_COMMAND = "shred"
BACKUP_FILE_MODE = 0o600

# What an interrupted rewrite left in the original, beside its backup.
LEFT_FINISHED = "finished"
LEFT_UNTOUCHED = "untouched"
LEFT_PARTIAL = "partial"
LEFT_UNKNOWN = "unknown"


class StagingError(Exception):
    """The scrubbed form could not be written to the state dir (it is full, say)."""


def backup_path(original: pathlib.Path) -> pathlib.Path:
    """Name the backup taken beside a file.

    Parameters
    ----------
    original : pathlib.Path
        The file to be rewritten.

    Returns
    -------
    pathlib.Path
        The same name with BACKUP_SUFFIX appended.
    """
    return original.with_name(original.name + roots.BACKUP_SUFFIX)


def original_of(backup: pathlib.Path) -> pathlib.Path:
    """Name the file a backup was taken from.

    Parameters
    ----------
    backup : pathlib.Path
        A path whose name ends in BACKUP_SUFFIX.

    Returns
    -------
    pathlib.Path
        The same name without the suffix.
    """
    return backup.with_name(backup.name[: -len(roots.BACKUP_SUFFIX)])


def take_backup(original: pathlib.Path) -> pathlib.Path:
    """Copy a file to a new backup beside it, private from its first byte.

    The backup is created exclusively. A file already at its place is another
    run's backup, perhaps the only whole copy of something, and is never
    written over.

    Parameters
    ----------
    original : pathlib.Path
        The file about to be rewritten.

    Returns
    -------
    pathlib.Path
        The backup, holding the original's bytes and its modification time.

    Raises
    ------
    FileExistsError
        When a file is already at the backup's place.
    OSError
        When the original cannot be read or the backup cannot be written.
    """
    backup = backup_path(original)
    descriptor = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, BACKUP_FILE_MODE)
    with os.fdopen(descriptor, "wb") as target, original.open("rb") as source:
        shutil.copyfileobj(source, target)
    # A restore copies the backup's times back, so it carries the original's.
    status = original.stat()
    os.utime(backup, ns=(status.st_atime_ns, status.st_mtime_ns))
    return backup


def begins_with(path: pathlib.Path, staging: pathlib.Path) -> bool:
    """Tell whether a file begins with exactly the bytes of its staged scrubbed form.

    Whole records a session appended after them are not this tool's to judge.

    Parameters
    ----------
    path : pathlib.Path
        The file that was rewritten.
    staging : pathlib.Path
        The staged form that was copied over it.

    Returns
    -------
    bool
        True when the staged bytes are all there, in order, from the first byte.

    Raises
    ------
    OSError
        When either file cannot be read.
    """
    with path.open("rb") as written, staging.open("rb") as staged:
        while True:
            expected = staged.read(at_rest.STREAM_BLOCK_BYTES)
            if not expected:
                return True
            if written.read(len(expected)) != expected:
                return False


def stage_scrubbed(source: pathlib.Path, state: pathlib.Path, mode: at_rest.FileMode) -> tuple[pathlib.Path, int]:
    """Write a file's scrubbed form to a new private file in the state dir.

    Every rule runs over every block here, before the file is touched, so the
    copy over it afterwards is as quick as one write of the file.

    Parameters
    ----------
    source : pathlib.Path
        The file to scrub.
    state : pathlib.Path
        The state dir.
    mode : at_rest.FileMode
        How the file is read.

    Returns
    -------
    tuple of (pathlib.Path, int)
        The staging file, and how many of its lines would not parse as JSON
        (none are counted for a file read as text).

    Raises
    ------
    StagingError
        When the state dir cannot take the staging file.
    OSError
        When the source cannot be read.
    """
    try:
        descriptor, name = tempfile.mkstemp(prefix=STAGING_PREFIX, dir=state)
    except OSError as error:
        raise StagingError(error.strerror) from error
    staging = pathlib.Path(name)
    unparseable = 0
    try:
        with os.fdopen(descriptor, "wb") as staged:
            for block in at_rest.file_blocks(source, scrubbed=True, mode=mode):
                unparseable += mode.unparseable_lines(block)
                try:
                    staged.write(block)
                except OSError as error:
                    raise StagingError(error.strerror) from error
            try:
                staged.flush()
            except OSError as error:
                raise StagingError(error.strerror) from error
    except BaseException:
        # Whatever stopped it, an interrupt included, a half-written staging file is of no use.
        staging.unlink(missing_ok=True)
        raise
    return staging, unparseable


def copy_in_kernel(source: BinaryIO, target: BinaryIO) -> None:
    """Copy all of source to target's current position with sendfile.

    In the kernel, with no buffer in this process and as few calls as the
    kernel allows, so the copy over a file is as quick as one write of it and
    costs no memory however large the file is.

    Parameters
    ----------
    source : BinaryIO
        The staging file, open for reading.
    target : BinaryIO
        The file being rewritten, open for writing and already truncated.

    Raises
    ------
    OSError
        When the kernel stops before the last byte.
    """
    size = os.fstat(source.fileno()).st_size
    offset = 0
    while offset < size:
        sent = os.sendfile(target.fileno(), source.fileno(), offset, size - offset)
        if sent == 0:
            raise OSError("sendfile stopped at byte %d of %d" % (offset, size))
        offset += sent


def discard(staging: pathlib.Path | None) -> None:
    """Remove a staging file. It holds the scrubbed form, with no credential in it.

    Parameters
    ----------
    staging : pathlib.Path or None
        The staging file, if one was written.
    """
    if staging is not None:
        staging.unlink(missing_ok=True)


def shred(path: pathlib.Path) -> bool:
    """Remove a backup so that it cannot be recovered.

    Parameters
    ----------
    path : pathlib.Path
        The backup.

    Returns
    -------
    bool
        True if the file is gone afterwards.
    """
    subprocess.run([SHRED_COMMAND, "-u", str(path)], check=False)
    if not path.exists():
        return True
    # A failure here is the caller's to report: it is told the backup is still there.
    with contextlib.suppress(OSError):
        path.unlink()
    return not path.exists()


def _starts_with(path: pathlib.Path, blocks: Iterator[bytes]) -> bool:
    """Tell whether the file begins with exactly the bytes the blocks spell."""
    with path.open("rb") as source:
        return all(source.read(len(block)) == block for block in blocks)


def _is_beginning_of(path: pathlib.Path, blocks: Iterator[bytes]) -> bool:
    """Tell whether the whole file is a beginning of what the blocks spell."""
    with path.open("rb") as source:
        for block in blocks:
            got = source.read(len(block))
            if got != block[: len(got)]:
                return False
            if len(got) < len(block):
                return True
        return source.read(1) == b""


def leftover_state(original: pathlib.Path, backup: pathlib.Path, mode: at_rest.FileMode) -> str:
    """Say what an interrupted rewrite left in the original.

    Finished and untouched may both have a live session's appends after them.
    Partial is a beginning of the scrubbed form: the copy was cut short. The
    backup is read in the original's mode, since its own name ends in the
    backup suffix.

    Parameters
    ----------
    original : pathlib.Path
        The file beside the backup.
    backup : pathlib.Path
        The backup.
    mode : at_rest.FileMode
        How the original is read.

    Returns
    -------
    str
        LEFT_FINISHED, LEFT_UNTOUCHED, LEFT_PARTIAL or LEFT_UNKNOWN.

    Raises
    ------
    OSError
        When either file cannot be read.
    """
    if _starts_with(original, at_rest.file_blocks(backup, scrubbed=True, mode=mode)):
        return LEFT_FINISHED
    if _starts_with(original, at_rest.file_blocks(backup, scrubbed=False, mode=mode)):
        return LEFT_UNTOUCHED
    if _is_beginning_of(original, at_rest.file_blocks(backup, scrubbed=True, mode=mode)):
        return LEFT_PARTIAL
    return LEFT_UNKNOWN


def _leftover_backups(run_roots: list[roots.Root]) -> list[tuple[pathlib.Path, at_rest.FileMode]]:
    """Find each backup an earlier run left under the roots, with the mode of the file it was taken from.

    A text root holds other people's files, so there a backup counts as this
    tool's only when its original is beside it, and none is looked for in a
    skipped directory.
    """
    left: list[tuple[pathlib.Path, at_rest.FileMode]] = []
    for root in run_roots:
        if not root.path.is_dir():
            beside_one_file_root = backup_path(root.path)
            if beside_one_file_root.exists():
                left.append((beside_one_file_root, at_rest.mode_of(root.path, root.in_use)))
            continue
        if root.is_text:
            files, _unlisted = roots.regular_files_under(root.path, root.skipped_dirs)
            backups = [path for path in files if path.name.endswith(roots.BACKUP_SUFFIX) and original_of(path).exists()]
        else:
            backups = sorted(root.path.rglob("*" + roots.BACKUP_SUFFIX))
        for backup in backups:
            left.append((backup, at_rest.mode_of(original_of(backup), root.in_use)))
    return left


def sweep_backups(run_roots: list[roots.Root], apply: bool) -> tuple[int, int]:
    """Deal with the backups an interrupted earlier run left behind.

    An applying run shreds a backup only once the file beside it is seen to be
    finished or untouched, restores a part-written file from it first (the run
    then scrubs it), and keeps it, reported, when the file is neither. A dry
    run only reports.

    Parameters
    ----------
    run_roots : list of Root
        The roots of this run.
    apply : bool
        Whether this run writes.

    Returns
    -------
    tuple of (int, int)
        How many backups were found, and how many are still there.
    """
    left = _leftover_backups(run_roots)
    still_there = 0
    for backup, mode in left:
        if not apply:
            print(
                "LEFTOVER BACKUP %s -- a second copy of the same secrets; --apply "
                "shreds it once the transcript beside it is seen whole, restoring "
                "the transcript from it first if it was cut short" % roots.display(backup)
            )
            continue
        original = original_of(backup)
        if original.exists():
            try:
                found = leftover_state(original, backup, mode)
            except OSError:
                found = LEFT_UNKNOWN
            if found == LEFT_UNKNOWN:
                print(
                    "LEFTOVER BACKUP KEPT %s: %s is neither its scrubbed form, the "
                    "original, nor a part of the scrubbed form -- compare them by hand"
                    % (roots.display(backup), roots.display(original))
                )
                still_there += 1
                continue
            if found == LEFT_PARTIAL:
                try:
                    shutil.copy2(backup, original)
                except OSError as error:
                    print(
                        "FAILED to restore %s from its leftover backup (%s) -- the "
                        "backup is kept" % (roots.display(original), error.strerror)
                    )
                    still_there += 1
                    continue
                print(
                    "restored %s from the backup an interrupted rewrite left; "
                    "it is scrubbed below" % roots.display(original)
                )
        if shred(backup):
            print("shredded leftover backup %s" % roots.display(backup))
        else:
            print("FAILED to shred leftover backup %s" % roots.display(backup))
            still_there += 1
    return len(left), still_there


def sweep_staging(state: pathlib.Path) -> None:
    """Remove what a killed run staged: scrubbed forms, and a record it was saving.

    A fresh one may be a run's that is still going.

    Parameters
    ----------
    state : pathlib.Path
        The state dir.
    """
    cutoff = time.time() - STALE_STAGING_SECONDS
    leftovers = [*state.glob(STAGING_PREFIX + "*"), *state.glob(STAGED_RECORD_GLOB)]
    for staged in leftovers:
        # Gone already, or not ours to remove: the next run looks again.
        with contextlib.suppress(OSError):
            if staged.stat().st_mtime < cutoff:
                staged.unlink()
