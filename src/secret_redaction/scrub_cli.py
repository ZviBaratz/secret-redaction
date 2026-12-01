"""Scrub credentials out of Claude Code's transcripts and the files it keeps beside them, in place.

The file-at-rest half of the pair whose other half is the filter. That one
stops a credential on its way to the terminal; this one removes the ones
already written to disk, with the same rules.

WHAT IT WILL NOT DO. Scrubbing is a disk measure. A transcript is conversation
context, so anything captured has already left the machine; for a credential
that is still live, rotation is the part that revokes. This stops the next
reader of the disk, not the last one.

Usage:
    scrub-transcript-secrets [--dry-run]         survey; rewrites nothing
    scrub-transcript-secrets --apply             do it
    scrub-transcript-secrets --root PATH ...     a transcript root: a directory of
                                                 *.jsonl, or one file (repeatable)
    scrub-transcript-secrets --text-root PATH ...
                                                 a root read as text (repeatable)
    scrub-transcript-secrets --json              machine-readable summary
    scrub-transcript-secrets --rules             the redaction labels it applies

Environment:
    SCRUB_TRANSCRIPT_ROOTS   colon-separated transcript roots, replacing discovery
    SCRUB_TEXT_ROOTS         colon-separated text roots, replacing discovery
    SCRUB_CONFIG_DIRS_FILE   the list of extra config dirs discovery searches
                             (default $XDG_CONFIG_HOME/secret-redaction/config-dirs)
    SCRUB_SETTLE_HOURS       how long a file in a discovered file-history/ or
                             jobs/ must go unchanged before it is read (72)
    SCRUB_TRANSCRIPT_STATE   state dir (default $XDG_STATE_HOME/scrub-transcript-secrets):
                             the log, the lock, and the record of files read clean
    SCRUB_SELF_TRANSCRIPT    a file whose path holds this text is left alone

Exit codes:
    0  ran clean. Skips are included here: a skipped live session is the
       mechanism working, not a fault.
    1  a file was REFUSED, ROLLED BACK, or left with an unshredded backup.
    2  COULD NOT RUN: no root exists, a named root does not exist, the list of
       config dirs cannot be used, SCRUB_SETTLE_HOURS is not a number of hours,
       `shred` is missing, the state directory could not be created, or another
       run holds the lock.
       Never a pass: "0 credentials found" and "I never looked" are otherwise
       the same sentence, and the second one reads as success.
"""

from __future__ import annotations

import argparse
import datetime
import fcntl
import json
import os
import pathlib
import shutil
import sys

from secret_redaction import __version__, record, rewrite, roots, rules, scrubber

PROGRAM = "scrub-transcript-secrets"

EXIT_OK = 0
EXIT_FILES_LEFT = 1
EXIT_COULD_NOT_RUN = 2

STATE_ENV = "SCRUB_TRANSCRIPT_STATE"
STATE_HOME_ENV = "XDG_STATE_HOME"
STATE_SUBDIR = "scrub-transcript-secrets"
SELF_TRANSCRIPT_ENV = "SCRUB_SELF_TRANSCRIPT"

# Held for the whole run. A second run (a manual one during the timer's, say)
# would read the first one's backups and staged files as an interrupted run's.
LOCK_NAME = "lock"
# What asked_roots() calls its source when no root was named.
DISCOVERY = "discovery"
# The state dir holds the record of every path read: for its owner alone.
STATE_DIR_MODE = 0o700
LOCK_FILE_MODE = 0o600
LOG_NAME = "log"
LOG_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

# Every counter of a run, in the order the log line carries them.
LOGGED_COUNTERS = (
    "roots", "scanned", "unchanged", "settling", "scrubbed", "replacements", "skipped", "refused", "shred_failed",
)  # fmt: skip


def could_not_run(message: str) -> int:
    """Say why the run cannot start, and give its exit status. Checked before any write.

    Parameters
    ----------
    message : str
        The reason.

    Returns
    -------
    int
        EXIT_COULD_NOT_RUN.
    """
    sys.stderr.write("%s: %s\n" % (PROGRAM, message))
    return EXIT_COULD_NOT_RUN


def state_dir() -> pathlib.Path:
    """Locate the state dir.

    Returns
    -------
    pathlib.Path
        SCRUB_TRANSCRIPT_STATE when set, else `scrub-transcript-secrets` under
        XDG_STATE_HOME or `~/.local/state`.
    """
    named = os.environ.get(STATE_ENV, "")
    if named:
        return pathlib.Path(named)
    state_home = os.environ.get(STATE_HOME_ENV, "") or str(pathlib.Path.home() / ".local" / "state")
    return pathlib.Path(state_home) / STATE_SUBDIR


def write_log(state: pathlib.Path, line: str) -> None:
    """Append one line to the log in the state dir, warning when it cannot be written.

    Parameters
    ----------
    state : pathlib.Path
        The state dir.
    line : str
        The line, without its newline.
    """
    try:
        with (state / LOG_NAME).open("a", encoding="utf-8") as log:
            log.write(line + "\n")
    except OSError as error:
        sys.stderr.write("%s: could not append to the log: %s\n" % (PROGRAM, error))


def parse_arguments(arguments: list[str]) -> argparse.Namespace:
    """Parse the command line.

    Parameters
    ----------
    arguments : list of str
        The command line, without the program's name.

    Returns
    -------
    argparse.Namespace
        The options.
    """
    summary = (__doc__ or "").splitlines()[0]
    parser = argparse.ArgumentParser(prog=PROGRAM, description=summary)
    parser.add_argument("--apply", action="store_true", help="write the scrubbed files (default: survey only)")
    parser.add_argument("--dry-run", action="store_true", help="survey only; the default, accepted for symmetry")
    parser.add_argument(
        "--root", action="append", default=[], metavar="PATH",
        help="a transcript root: a directory of *.jsonl, or one file (repeatable); "
             "any named root replaces discovery",
    )  # fmt: skip
    parser.add_argument(
        "--text-root", action="append", default=[], metavar="PATH",
        help="a root read as text: every regular file under it (repeatable); "
             "any named root replaces discovery",
    )  # fmt: skip
    parser.add_argument("--json", action="store_true", help="print the summary as one JSON object")
    parser.add_argument("--rules", action="store_true", help="print the redaction labels this tool applies, and exit")
    parser.add_argument("--version", action="version", version="%s %s" % (PROGRAM, __version__))
    return parser.parse_args(arguments)


def asked_roots(options: argparse.Namespace) -> tuple[list[roots.Root], str]:
    """Decide which roots a run was asked for, and name where they came from.

    Any named root replaces discovery whole: a run given only a text root that
    also discovered `~/.claude` would rewrite a tree nobody named.

    Parameters
    ----------
    options : argparse.Namespace
        The parsed command line.

    Returns
    -------
    tuple of (list of Root, str)
        The roots, before they are narrowed to the usable ones, and their source.

    Raises
    ------
    roots.ConfigDirsError
        When discovery is used and the list of config dirs cannot be used.
    """
    if options.root or options.text_root:
        return roots.named_roots(options.root, options.text_root), "--root, --text-root"
    env_transcript_roots = roots.roots_from_env(roots.TRANSCRIPT_ROOTS_ENV)
    env_text_roots = roots.roots_from_env(roots.TEXT_ROOTS_ENV)
    if env_transcript_roots or env_text_roots:
        source = "%s, %s" % (roots.TRANSCRIPT_ROOTS_ENV, roots.TEXT_ROOTS_ENV)
        return roots.named_roots(env_transcript_roots, env_text_roots), source
    return roots.discover_roots(roots.config_dirs()), DISCOVERY


def print_summary(counters: dict[str, int], by_kind: dict[str, int], apply: bool, settle_seconds: float) -> None:
    """Print a run's summary for a person: the verdict, the counts, then each kind replaced.

    Parameters
    ----------
    counters : dict of str to int
        The run's counters.
    by_kind : dict of str to int
        The replacements, by rule label or variable name.
    apply : bool
        Whether the run wrote.
    settle_seconds : float
        The settle time, named beside the files that wait for it.
    """
    verdict = "APPLIED" if apply else "DRY RUN"
    # Every file read is counted once; the files rewritten, or that a dry run would rewrite, are a part of them.
    rewritten = "rewritten" if apply else "would be rewritten"
    settle_hours = settle_seconds / roots.SECONDS_PER_HOUR
    print(
        "\n%s: %d file(s) read, %d of them %s, %d replacement(s); %d unchanged since they "
        "were read clean, not read; %d settling (changed in the last %g h), not "
        "read yet; skipped %d; refused/rolled back %d"
        % (
            verdict,
            counters["scanned"],
            counters["scrubbed"],
            rewritten,
            counters["replacements"],
            counters["unchanged"],
            counters["settling"],
            settle_hours,
            counters["skipped"],
            counters["refused"],
        )
    )
    for kind, count in sorted(by_kind.items(), key=lambda kind_and_count: -kind_and_count[1]):
        print("    %-32s %d" % (kind, count))
    if counters["shred_failed"]:
        print(
            "    %d backup(s) are still there, each holding the same credentials "
            "-- kept on purpose or not shredded, as the lines above say" % counters["shred_failed"]
        )
    if not apply and counters["scrubbed"]:
        print("\nRe-run with --apply to write.")


def main(arguments: list[str]) -> int:
    """Run the scrub.

    Parameters
    ----------
    arguments : list of str
        The command line, without the program's name.

    Returns
    -------
    int
        EXIT_OK, EXIT_FILES_LEFT or EXIT_COULD_NOT_RUN.
    """
    options = parse_arguments(arguments)

    # Before every precondition: --rules reads no file and writes nothing, and
    # must answer on a machine with no transcript at all.
    if options.rules:
        for label in rules.rule_labels():
            print(label)
        return EXIT_OK

    if options.apply and options.dry_run:
        return could_not_run("--apply and --dry-run are mutually exclusive")
    apply = options.apply

    settle_seconds = roots.settle_seconds_from_env()
    if settle_seconds is None:
        return could_not_run(
            "%s must be a number of hours, 0 or more, not %r"
            % (roots.SETTLE_HOURS_ENV, os.environ.get(roots.SETTLE_HOURS_ENV))
        )

    try:
        asked, source = asked_roots(options)
    except roots.ConfigDirsError as error:
        return could_not_run(
            "the list of config dirs cannot be used (%s) -- refusing to sweep fewer places than it names" % error
        )
    if source != DISCOVERY:
        missing = roots.missing_roots(asked)
        if missing:
            missing_paths = ", ".join(str(path) for path in missing)
            return could_not_run(
                "no such root (%s: %s) -- refusing to sweep fewer places than were named" % (source, missing_paths)
            )
    run_roots = roots.usable_roots(asked)
    if not run_roots:
        asked_paths = ", ".join(str(root.path) for root in asked)
        return could_not_run(
            "no root exists (%s: %s) -- refusing to report a clean sweep of nothing" % (source, asked_paths)
        )

    if apply and shutil.which(rewrite.SHRED_COMMAND) is None:
        return could_not_run(
            "shred is not on PATH, and every backup this takes is a second copy "
            "of the same credentials -- refusing to write"
        )

    state = state_dir()
    try:
        state.mkdir(mode=STATE_DIR_MODE, parents=True, exist_ok=True)
    except OSError as error:
        return could_not_run("cannot create the state directory %s: %s" % (state, error))

    lock_path = state / LOCK_NAME
    try:
        # Never closed: the lock is held until the process ends.
        lock_descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT, LOCK_FILE_MODE)
        fcntl.flock(lock_descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return could_not_run(
            "another run holds %s -- refusing to run beside it, since each would "
            "take the other's backups for an interrupted run's" % lock_path
        )
    except OSError as error:
        return could_not_run("cannot lock %s: %s" % (lock_path, error.strerror))

    for root in run_roots:
        print("root %s%s" % (roots.display(root.path), roots.describe_root(root, settle_seconds)))
    leftover_backups, leftover_backups_kept = rewrite.sweep_backups(run_roots, apply)
    rewrite.sweep_staging(state)

    digest = record.code_digest()
    known = record.load_record(state, digest)
    kept_from_other_roots = record.outside_roots(known, run_roots)

    def save_progress(seen_so_far: record.Record) -> None:
        """Save the record part-way: what was known, updated with what this run has read."""
        record.save_record(state, digest, {**known, **seen_so_far})

    self_marker = os.environ.get(SELF_TRANSCRIPT_ENV, "")
    tally = scrubber.Scrubber(apply, state, known, settle_seconds, self_marker).run(run_roots, save_progress)
    record.save_record(state, digest, {**kept_from_other_roots, **tally.seen})

    tally.backups_left += leftover_backups_kept
    counters = tally.counters()
    counters["leftover_backups"] = leftover_backups
    counters["roots"] = len(run_roots)
    by_kind = dict(tally.by_kind)
    # In the log line too: a dry run that logged scrubbed=0 would otherwise
    # read exactly like an apply that did nothing.
    mode = "apply" if apply else "dry"

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime(LOG_TIME_FORMAT)
    logged_counters = " ".join("%s=%d" % (counter, counters[counter]) for counter in LOGGED_COUNTERS)
    write_log(state, "%s mode=%s %s" % (stamp, mode, logged_counters))

    if options.json:
        print(json.dumps({**counters, "by_kind": by_kind, "mode": mode}, sort_keys=True))
    else:
        print_summary(counters, by_kind, apply, settle_seconds)

    return EXIT_FILES_LEFT if (counters["refused"] or counters["shred_failed"]) else EXIT_OK


def run() -> None:
    """Run the scrub on this process's command line, and exit with its status."""
    sys.exit(main(sys.argv[1:]))
