"""One run of the scrub over a set of roots, file by file.

THE SAFETY RULES, in order of how much they matter:

 1. Never prints a matched value. Output is counts and file names.
 2. Refuses a .jsonl file whose scrubbed form would not parse as JSON, line by
    line. A file read as text that holds a NUL byte is binary, and is refused
    rather than rewritten when it has a match.
 3. Checks the file again (size, mtime, inode) after reading it and before
    refusing or writing. A transcript a live session is appending to WILL have
    changed, and is skipped rather than rewritten from a stale read, which
    would silently drop whatever was appended in between. A scheduled run
    meets live sessions routinely, so a skip is the normal case and NOT a
    failure: the next run catches it. The file is checked once more after it
    is backed up, just before it is truncated.
 4. Backs each file up, writes, reads back, verifies, and shreds the backup at
    once (rewrite). A failed verification restores the file from the backup.
    What a session appends once the copy has landed is whole and stays: the
    check is that the file begins with what was written. An append during the
    copy itself is overwritten, and that window is not closed.
 5. Never writes over a backup. A file with one already beside it is refused:
    that backup is an interrupted run's, perhaps the only whole copy.

A file with something to scrub is scrubbed twice, once to count and once to
stage. A single line so long that scrubbing it passes the memory a run is
allowed would stop every run at the same file.
"""

from __future__ import annotations

import collections
import dataclasses
import os
import pathlib
import shutil
import subprocess
import time
from collections.abc import Callable

from secret_redaction import at_rest, record, rewrite, roots

# The record is saved this often during a run, so that a run killed part-way
# keeps what it read.
RECORD_SAVE_EVERY_FILES = 200

# A dry run marks a file written this recently as possibly a live session's.
LIVE_SESSION_HINT_SECONDS = 3600

# TEST SEAM, and the only one: a command run at the two points rule 3 checks
# again, so that a test can change the file there. Rule 3 guards races nothing
# can provoke on purpose, and a branch that cannot be tested is not tested.
# Never set it in production.
PRE_WRITE_HOOK_ENV = "SCRUB_TRANSCRIPT_PRE_WRITE_HOOK"
HOOK_FILE_ENV = "SCRUB_TRANSCRIPT_FILE"
HOOK_POINT_ENV = "SCRUB_TRANSCRIPT_HOOK_POINT"
# Between the read and the stat that follows it.
HOOK_AFTER_READ = "after-read"
# Between the backup and the truncate.
HOOK_AFTER_BACKUP = "after-backup"
# Between the copy over the file and the read that verifies it.
HOOK_AFTER_COPY = "after-copy"

SaveProgress = Callable[[record.Record], None]


def run_test_hook(path: pathlib.Path, point: str) -> None:
    """Run the test seam's command, if one is set, telling it the file and the point.

    Parameters
    ----------
    path : pathlib.Path
        The file being scrubbed.
    point : str
        HOOK_AFTER_READ or HOOK_AFTER_BACKUP.
    """
    hook = os.environ.get(PRE_WRITE_HOOK_ENV, "")
    if hook:
        hook_environment = dict(os.environ, **{HOOK_FILE_ENV: str(path), HOOK_POINT_ENV: point})
        subprocess.run(["sh", "-c", hook], check=False, env=hook_environment)


@dataclasses.dataclass
class Tally:
    """What a run did, counted."""

    # Files read, whatever was found in them.
    scanned: int = 0
    # Files not read: their stat matched the record.
    unchanged: int = 0
    # Files not read yet: in use, and changed within the settle time.
    settling: int = 0
    # Files rewritten, or in a dry run, files that would be.
    scrubbed: int = 0
    skipped: int = 0
    # Files refused or rolled back.
    refused: int = 0
    # Backups still on disk: kept on purpose, or not shredded.
    backups_left: int = 0
    by_kind: collections.Counter[str] = dataclasses.field(default_factory=collections.Counter)
    # The record's new entries: files read clean, rewritten and verified, or unchanged.
    seen: record.Record = dataclasses.field(default_factory=dict)

    def counters(self) -> dict[str, int]:
        """Give the counts a run prints and logs, by the names they are printed under.

        Returns
        -------
        dict of str to int
            One entry per counter, and the replacements in total.
        """
        return {
            "scanned": self.scanned,
            "unchanged": self.unchanged,
            "settling": self.settling,
            "scrubbed": self.scrubbed,
            "skipped": self.skipped,
            "refused": self.refused,
            "shred_failed": self.backups_left,
            "replacements": sum(self.by_kind.values()),
        }


class Scrubber:
    """Scrubs every file under a run's roots that changed since its record.

    Parameters
    ----------
    apply : bool
        Whether files are rewritten; otherwise the run only says what it would do.
    state : pathlib.Path
        The state dir, where scrubbed forms are staged.
    known : dict of str to list of int
        The record of files read clean, as record.load_record() gives it.
    settle_seconds : float
        How long a file in a root in use must have gone unchanged.
    self_marker : str
        A file whose path holds this text is left alone; empty for none.
    """

    def __init__(
        self,
        apply: bool,
        state: pathlib.Path,
        known: record.Record,
        settle_seconds: float,
        self_marker: str = "",
    ) -> None:
        self._apply = apply
        self._state = state
        self._known = known
        self._settle_seconds = settle_seconds
        self._self_marker = self_marker
        self._started_at = time.time()
        self.tally = Tally()

    def run(self, run_roots: list[roots.Root], save_progress: SaveProgress) -> Tally:
        """Scrub the files of every root, each once, as the first root that lists it reads it.

        Parameters
        ----------
        run_roots : list of Root
            The roots, as roots.usable_roots() gives them.
        save_progress : callable
            Handed the record's entries so far every RECORD_SAVE_EVERY_FILES
            files read.

        Returns
        -------
        Tally
            What the run did, and the record's new entries.
        """
        next_save_after_reading = RECORD_SAVE_EVERY_FILES
        for path, root in self._listed_files(run_roots):
            # At the top of the loop, so the file that reached the count is in it.
            if self.tally.scanned >= next_save_after_reading:
                save_progress(self.tally.seen)
                next_save_after_reading += RECORD_SAVE_EVERY_FILES
            if self._self_marker and self._self_marker in str(path):
                continue
            self._scrub_file(path, root)
        return self.tally

    def _listed_files(self, run_roots: list[roots.Root]) -> list[tuple[pathlib.Path, roots.Root]]:
        """List each file once, with the first root that lists it, counting unlistable directories as skips."""
        files: list[tuple[pathlib.Path, roots.Root]] = []
        listed: set[pathlib.Path] = set()
        for root in run_roots:
            paths_in_root, unlisted = roots.root_files(root)
            for directory, reason in unlisted:
                self._skip("unreadable directory", directory, reason)
            for path in paths_in_root:
                if path not in listed:
                    listed.add(path)
                    files.append((path, root))
        return files

    def _skip(self, why: str, path: pathlib.Path, detail: object = None) -> None:
        """Count one skip, and say it."""
        suffix = "" if detail is None else ": %s" % detail
        print("SKIP (%s) %s%s" % (why, roots.display(path), suffix))
        self.tally.skipped += 1

    def _refuse(self, path: pathlib.Path, why: str) -> None:
        """Count one refusal, and say it."""
        print("REFUSED %s: %s" % (roots.display(path), why))
        self.tally.refused += 1

    def _shred_backup(self, backup: pathlib.Path) -> bool:
        """Shred a backup, counting it as left behind when it will not go."""
        if rewrite.shred(backup):
            return True
        self.tally.backups_left += 1
        return False

    def _scrub_file(self, path: pathlib.Path, root: roots.Root) -> None:
        """Read one file if it changed since its record, and scrub it or say what stopped that."""
        try:
            stat_before_read = path.stat()
        except OSError as error:
            self._skip("unreadable", path, error)
            return
        key_before_read = record.stat_key(stat_before_read)
        if self._known.get(str(path)) == key_before_read:
            self.tally.seen[str(path)] = key_before_read
            self.tally.unchanged += 1
            return
        # ctime, not mtime: a checkpoint keeps the mtime of the file it copied.
        if root.in_use and self._started_at - stat_before_read.st_ctime < self._settle_seconds:
            self.tally.settling += 1
            return
        mode = at_rest.mode_of(path, root.in_use)
        try:
            counts, has_nul = at_rest.scan_counts(path, mode)
        except OSError as error:
            self._skip("unreadable", path, error)
            return
        self.tally.scanned += 1
        if not counts:
            # The stat from before the read: had the file changed during it,
            # the next run's stat differs from this and reads it again.
            self.tally.seen[str(path)] = key_before_read
            return
        self._scrub_matches(path, mode, counts, has_nul, stat_before_read)

    def _scrub_matches(
        self,
        path: pathlib.Path,
        mode: at_rest.FileMode,
        counts: collections.Counter[str],
        has_nul: bool,
        stat_before_read: os.stat_result,
    ) -> None:
        """Deal with a file that has something to replace: stage it, check it again, then write or report."""
        key_before_read = record.stat_key(stat_before_read)
        leftover_backup = rewrite.backup_path(path)
        if self._apply and leftover_backup.exists():
            # Safety rule 5. The sweep before this run kept it, or could not shred it.
            self._refuse(
                path,
                "a backup is already beside it (%s) -- neither is touched; compare them by hand"
                % roots.display(leftover_backup),
            )
            return
        # A NUL byte in a file read as text: never rewritten (safety rule 2).
        # A .jsonl with one is refused by the parse check instead.
        is_binary = has_nul and not mode.is_json_lines
        staging = None
        try:
            if is_binary:
                unparseable = 0
            elif self._apply:
                staging, unparseable = rewrite.stage_scrubbed(path, self._state, mode)
                run_test_hook(path, HOOK_AFTER_READ)
            else:
                unparseable = at_rest.unparseable_after_scrub(path, mode)
            key_after_read = record.stat_key(path.stat())
        except rewrite.StagingError as error:
            self._refuse(path, "its scrubbed form could not be staged in the state dir: %s" % error)
            return
        except OSError as error:
            self._skip("unreadable or vanished while reading", path, error)
            rewrite.discard(staging)
            return
        # Before any refusal: a live session's half-written last line does not
        # parse, and is a skip, not a fault.
        if key_after_read != key_before_read:
            self._skip("changed while reading -- live session", path)
            rewrite.discard(staging)
            return
        replacements = sum(counts.values())
        if is_binary:
            self._refuse(
                path,
                "a binary file, with %d replacement(s) to make -- it is "
                "never rewritten; remove it, or clean it by hand" % replacements,
            )
            return
        if unparseable:
            self._refuse(path, "%d line(s) would not parse as JSON" % unparseable)
            rewrite.discard(staging)
            return
        if staging is None:
            # Only an applying run stages a scrubbed form: this is a dry run.
            self.tally.by_kind.update(counts)
            self.tally.scrubbed += 1
            is_recent = self._started_at - stat_before_read.st_mtime < LIVE_SESSION_HINT_SECONDS
            live_hint = "  <-- modified recently, may be a LIVE session" if is_recent else ""
            print("would scrub %s: %d replacement(s)%s" % (roots.display(path), replacements, live_hint))
            return
        self._rewrite_in_place(path, staging, counts, key_before_read)

    def _rewrite_in_place(
        self,
        path: pathlib.Path,
        staging: pathlib.Path,
        counts: collections.Counter[str],
        key_before_read: record.StatKey,
    ) -> None:
        """Back the file up, copy its staged scrubbed form over it, verify, and shred the backup."""
        backup = rewrite.backup_path(path)
        try:
            rewrite.take_backup(path)
        except FileExistsError:
            # Appeared since the check before staging. It is not this run's: leave it.
            self._refuse(path, "a backup is already beside it (%s) -- neither is touched" % roots.display(backup))
            rewrite.discard(staging)
            return
        except OSError as error:
            self._refuse(path, str(error))
            if backup.exists():
                self._shred_backup(backup)
            rewrite.discard(staging)
            return
        try:
            run_test_hook(path, HOOK_AFTER_BACKUP)
            # Opened without truncating, so a file that cannot be opened for
            # writing is refused with nothing changed; truncated only once
            # open, so the inode a live session appends to is the one rewritten.
            target = path.open("r+b")
            key_before_truncate = record.stat_key(os.fstat(target.fileno()))
        except OSError as error:
            self._refuse(path, str(error))
            if backup.exists():
                self._shred_backup(backup)
            rewrite.discard(staging)
            return
        # The backup took as long as a read: an append during it would be
        # truncated away below, so the file must still be the one read.
        if key_before_truncate != key_before_read:
            target.close()
            self._skip("changed while it was backed up -- live session", path)
            self._shred_backup(backup)
            rewrite.discard(staging)
            return

        key_written: record.StatKey = []
        try:
            staged_size = staging.stat().st_size
            with target, staging.open("rb") as staged:
                target.truncate(0)
                rewrite.copy_in_kernel(staged, target)
            status_after_copy = path.stat()
            # Taken before the verifying read: a record appended after it
            # leaves a stat that differs from this one, and the next run reads
            # the file again.
            key_written = record.stat_key(status_after_copy)
            run_test_hook(path, HOOK_AFTER_COPY)
            # A size that is already different means something was appended
            # during the copy and partly written over: that is rolled back.
            # After the copy, what a session appends is whole, and the file
            # need only begin with what was written.
            is_copy_whole = status_after_copy.st_size == staged_size
            is_verified = is_copy_whole and rewrite.begins_with(path, staging)
        except OSError as error:
            print("rewrite failed for %s: %s" % (roots.display(path), error))
            is_verified = False
        rewrite.discard(staging)
        if not is_verified:
            try:
                shutil.copy2(backup, path)
            except OSError as error:
                print(
                    "ROLLBACK FAILED %s (%s) -- its backup %s is kept, the only whole copy"
                    % (roots.display(path), error.strerror, roots.display(backup))
                )
                self.tally.refused += 1
                self.tally.backups_left += 1
                return
            print("ROLLED BACK %s: verification failed" % roots.display(path))
            self.tally.refused += 1
        else:
            self.tally.by_kind.update(counts)
            self.tally.scrubbed += 1
            self.tally.seen[str(path)] = key_written
        if not self._shred_backup(backup):
            print("FAILED to shred %s -- it holds the same credentials" % roots.display(backup))
