"""Where the scrub looks: the roots, and the files under each.

ROOTS ARE DERIVED, NEVER HARDCODED INTO A CALLER. Claude Code keeps its files
in a config dir, `~/.claude` unless CLAUDE_CONFIG_DIR says otherwise, and a
machine that runs sessions under several config dirs has a transcript tree in
each. So discovery starts from a list of config dirs: `~/.claude`, built in,
plus every line of the list file (CONFIG_DIRS_FILE_NAME), a path or a glob.
The list only adds: a missing list leaves the built-in, and a list that exists
and cannot be read stops the run, because a half-read list is a narrower sweep
that looks like a full one. CLAUDE_CONFIG_DIR itself is never read: a timer
has no session, and a run that covered more by hand than it does on its timer
would hide what the timer misses.

MORE THAN TRANSCRIPTS. Each config dir holds four more places a credential
lands in as surely as a transcript, by being typed, pasted, or in a file a
session edited. Discovery looks for all five (CONFIG_DIR_ENTRIES):

    projects/       transcripts, its *.jsonl files, and the tool output spilled beside them
    history.jsonl   the prompt history: one JSON-lines file, appended to live
    paste-cache/    pasted text
    file-history/   checkpoints: the copies a rewind writes back
    jobs/           background jobs: their records and working copies

The last three are text roots: every regular file under one is read, found
without following a symlink. A checkpoint is what a rewind writes back over a
working file, and a job's file may be a running job's working copy, so in
file-history/ and jobs/ a file is read only once it has gone the settle time
unchanged; until then it is counted as settling, and a later run reads it. A
root named on the command line or in the environment never waits, and any
named root replaces discovery whole.
"""

from __future__ import annotations

import fnmatch
import glob
import math
import os
import pathlib
from typing import NamedTuple

BACKUP_SUFFIX = ".prescrub"
JSON_LINES_SUFFIX = ".jsonl"
# The characters that make a line of the list a glob and not a plain path.
GLOB_CHARACTERS = "*?["

BUILT_IN_CONFIG_DIRS = ("~/.claude",)
CONFIG_HOME_ENV = "XDG_CONFIG_HOME"
CONFIG_SUBDIR = "secret-redaction"
CONFIG_DIRS_FILE_NAME = "config-dirs"
# Names the list file outright, in place of the one under the config home.
CONFIG_DIRS_FILE_ENV = "SCRUB_CONFIG_DIRS_FILE"
LIST_COMMENT_PREFIX = "#"

TRANSCRIPT_ROOTS_ENV = "SCRUB_TRANSCRIPT_ROOTS"
TEXT_ROOTS_ENV = "SCRUB_TEXT_ROOTS"
ROOTS_ENV_SEPARATOR = ":"

# Under a discovered file-history/ or jobs/, a file is read only once it has
# gone this long unchanged. Three days covers a session left overnight, or
# over a weekend, and then rewound.
SETTLE_HOURS_DEFAULT = 72.0
SETTLE_HOURS_ENV = "SCRUB_SETTLE_HOURS"
SECONDS_PER_HOUR = 3600

# Where Claude Code spills a large tool output, beside the transcript that
# points at it: projects/<project>/<session>/tool-results/.
TOOL_RESULTS_DIR = "tool-results"


class Root(NamedTuple):
    """A place to scrub: a directory, or one file."""

    path: pathlib.Path
    # Every regular file under it, read as text unless it is a .jsonl.
    # Otherwise, only its *.jsonl files.
    is_text: bool
    # Claude Code may still use its files: a rewind writes a checkpoint back
    # over a working file, and a job reads its own records. A file changed
    # within the settle time is left for a later run, and code under a
    # credential's name is left alone (at_rest.IN_USE_TEXT).
    in_use: bool
    # Directories under it, as globs relative to it, that are never read.
    skipped_dirs: tuple[str, ...] = ()


class ConfigDirEntry(NamedTuple):
    """One of the places Claude Code keeps in each of its config dirs."""

    name: str
    is_text: bool
    in_use: bool
    skipped_dirs: tuple[str, ...] = ()


# A job's tmp/ is a working copy of a repository: scrubbing it would rewrite a
# job's tests under it, and protect nothing the repository itself does not hold.
CONFIG_DIR_ENTRIES = (
    ConfigDirEntry("projects", is_text=False, in_use=False),
    ConfigDirEntry("history.jsonl", is_text=False, in_use=False),
    ConfigDirEntry("paste-cache", is_text=True, in_use=False),
    ConfigDirEntry("file-history", is_text=True, in_use=True),
    ConfigDirEntry("jobs", is_text=True, in_use=True, skipped_dirs=("*/tmp",)),
)


class ConfigDirsError(Exception):
    """The list of config dirs exists and cannot be used: unreadable, or holding a line that is no path."""


def config_dirs_file() -> pathlib.Path:
    """Locate the list of extra config dirs.

    Returns
    -------
    pathlib.Path
        SCRUB_CONFIG_DIRS_FILE when set, else `secret-redaction/config-dirs`
        under XDG_CONFIG_HOME or `~/.config`. The file need not exist.
    """
    named = os.environ.get(CONFIG_DIRS_FILE_ENV, "")
    if named:
        return pathlib.Path(named)
    config_home = os.environ.get(CONFIG_HOME_ENV, "") or str(pathlib.Path.home() / ".config")
    return pathlib.Path(config_home) / CONFIG_SUBDIR / CONFIG_DIRS_FILE_NAME


def listed_config_dirs(list_file: pathlib.Path) -> list[pathlib.Path]:
    """Read the config dirs the list file adds.

    Each line is a directory's path or a glob, with `~` for the home
    directory. A blank line and a line starting with `#` are skipped. A glob
    that matches no directory adds nothing; a plain path must name one.

    Parameters
    ----------
    list_file : pathlib.Path
        The list; a missing one adds nothing.

    Returns
    -------
    list of pathlib.Path
        The paths the lines name or match, in the list's order.

    Raises
    ------
    ConfigDirsError
        When the list exists and cannot be read, or a line is not an absolute
        path once `~` is expanded, or a plain path names no directory.
    """
    try:
        text = list_file.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as error:
        raise ConfigDirsError("%s cannot be read: %s" % (list_file, error)) from error
    listed: list[pathlib.Path] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        entry = line.strip()
        if not entry or entry.startswith(LIST_COMMENT_PREFIX):
            continue
        pattern = os.path.expanduser(entry)
        if not os.path.isabs(pattern):
            raise ConfigDirsError(
                "%s, line %d: %r is not an absolute path or a path under ~" % (list_file, line_number, entry)
            )
        matches = [pathlib.Path(match) for match in sorted(glob.glob(pattern)) if os.path.isdir(match)]
        is_glob = any(character in pattern for character in GLOB_CHARACTERS)
        if not matches and not is_glob:
            # A plain path that names no directory is a typo until shown
            # otherwise. A config dir that may be absent is named by a glob.
            raise ConfigDirsError(
                "%s, line %d: %r names no directory; name a directory that may be absent by a glob"
                % (list_file, line_number, entry)
            )
        listed += matches
    return listed


def config_dirs() -> list[pathlib.Path]:
    """List every config dir discovery searches: the built-in ones, then the list file's.

    Returns
    -------
    list of pathlib.Path
        The config dirs, existing or not.

    Raises
    ------
    ConfigDirsError
        When the list file exists and cannot be used.
    """
    built_in = [pathlib.Path(os.path.expanduser(config_dir)) for config_dir in BUILT_IN_CONFIG_DIRS]
    return built_in + listed_config_dirs(config_dirs_file())


def discover_roots(searched_config_dirs: list[pathlib.Path]) -> list[Root]:
    """Name every place to scrub under the config dirs, before usable_roots() narrows them.

    One config dir's entries are often links into another's, which
    usable_roots() resolves and keeps once.

    Parameters
    ----------
    searched_config_dirs : list of pathlib.Path
        The config dirs, as config_dirs() lists them.

    Returns
    -------
    list of Root
        One root per entry of CONFIG_DIR_ENTRIES in each config dir.
    """
    return [
        Root(config_dir / entry.name, entry.is_text, entry.in_use, entry.skipped_dirs)
        for config_dir in searched_config_dirs
        for entry in CONFIG_DIR_ENTRIES
    ]


def named_roots(transcript_paths: list[str], text_paths: list[str]) -> list[Root]:
    """Build the roots named on the command line or in the environment. None is in use.

    Parameters
    ----------
    transcript_paths : list of str
        Transcript roots: a directory of *.jsonl files, or one file.
    text_paths : list of str
        Roots whose every regular file is read as text.

    Returns
    -------
    list of Root
        The transcript roots, then the text roots.
    """
    transcript_roots = [Root(pathlib.Path(path), is_text=False, in_use=False) for path in transcript_paths]
    text_roots = [Root(pathlib.Path(path), is_text=True, in_use=False) for path in text_paths]
    return transcript_roots + text_roots


def missing_roots(candidates: list[Root]) -> list[pathlib.Path]:
    """Name the roots that are neither a directory nor a file.

    Discovery asks for places a config dir may not have, and usable_roots()
    drops those in silence. A root somebody named is different: one that is
    not there is a mistake, and a run that left it out would look complete.

    Parameters
    ----------
    candidates : list of Root
        The roots asked for.

    Returns
    -------
    list of pathlib.Path
        The paths that do not exist, as they were given.
    """
    missing: list[pathlib.Path] = []
    for candidate in candidates:
        try:
            path = candidate.path.expanduser().resolve()
        except (OSError, RuntimeError):
            missing.append(candidate.path)
            continue
        if not (path.is_dir() or path.is_file()):
            missing.append(candidate.path)
    return missing


def roots_from_env(name: str) -> list[str]:
    """Read a colon-separated list of roots from the environment, without its empty entries.

    An empty entry would be the empty path, which resolves to the working directory.

    Parameters
    ----------
    name : str
        The variable's name.

    Returns
    -------
    list of str
        The paths it lists.
    """
    return [path for path in os.environ.get(name, "").split(ROOTS_ENV_SEPARATOR) if path]


def usable_roots(candidates: list[Root]) -> list[Root]:
    """Resolve the roots, drop what does not exist, deduplicate, and drop nested ones.

    A root is a directory or one file. Of two roots of the same kind where one
    contains the other, the outer is kept: the inner adds nothing, and a file
    read twice in one run would look, the second time, like one a live session
    had just written. Roots of different kinds are both kept, since each lists
    files the other does not.

    Parameters
    ----------
    candidates : list of Root
        The roots asked for.

    Returns
    -------
    list of Root
        The roots to read, outermost first.
    """
    resolved: list[Root] = []
    for candidate in candidates:
        try:
            path = candidate.path.expanduser().resolve()
        except (OSError, RuntimeError):
            # RuntimeError is a home directory that cannot be found, or a loop of links.
            continue
        if not (path.is_dir() or path.is_file()):
            continue
        if any(kept.path == path and kept.is_text == candidate.is_text for kept in resolved):
            continue
        resolved.append(candidate._replace(path=path))
    usable: list[Root] = []
    for root in sorted(resolved, key=lambda resolved_root: len(resolved_root.path.parts)):
        if any(kept.is_text == root.is_text and kept.path in root.path.parents for kept in usable):
            continue
        usable.append(root)
    return usable


def settle_seconds_from_env() -> float | None:
    """Read SCRUB_SETTLE_HOURS, in seconds.

    Returns
    -------
    float or None
        The settle time, its default when the variable is unset, or None when
        the variable is not a number of hours, 0 or more.
    """
    raw = os.environ.get(SETTLE_HOURS_ENV, "")
    if raw == "":
        return SETTLE_HOURS_DEFAULT * SECONDS_PER_HOUR
    try:
        hours = float(raw)
    except ValueError:
        return None
    if not math.isfinite(hours) or hours < 0:
        return None
    return hours * SECONDS_PER_HOUR


def describe_root(root: Root, settle_seconds: float) -> str:
    """Say how a root is read, for the line that names it.

    Parameters
    ----------
    root : Root
        The root.
    settle_seconds : float
        The settle time.

    Returns
    -------
    str
        Empty for a transcript root, else a parenthesis.
    """
    if not root.is_text:
        return ""
    if not root.in_use:
        return " (read as text)"
    settle_hours = settle_seconds / SECONDS_PER_HOUR
    return " (read as text, once a file has gone %g h unchanged)" % settle_hours


def display(path: pathlib.Path) -> str:
    """Spell a path for a printed line: under `~/` when it is in the home directory.

    Parameters
    ----------
    path : pathlib.Path
        The path.

    Returns
    -------
    str
        The path, never anything read from the file.
    """
    try:
        return "~/" + str(path.relative_to(pathlib.Path.home()))
    except (ValueError, RuntimeError):
        return str(path)


def is_in_a_root(path: str, roots: list[Root]) -> bool:
    """Tell whether a path is one of the roots (a one-file root), or under one.

    Parameters
    ----------
    path : str
        An absolute path.
    roots : list of Root
        The roots of a run.

    Returns
    -------
    bool
        True when a run over these roots would list the path.
    """
    for root in roots:
        root_path = str(root.path)
        if path == root_path or path.startswith(root_path + os.sep):
            return True
    return False


def regular_files_under(
    top: pathlib.Path, skipped_dirs: tuple[str, ...]
) -> tuple[list[pathlib.Path], list[tuple[pathlib.Path, str]]]:
    """List every regular file under a directory, and each directory under it that could not be listed.

    No symlink is followed, to a file or a directory, and no directory matching
    one of skipped_dirs is entered. scandir, not os.walk: its entries tell a
    regular file from a FIFO or a socket with no stat, and opening a FIFO to
    read it would block the run.

    Parameters
    ----------
    top : pathlib.Path
        The directory.
    skipped_dirs : tuple of str
        Globs, relative to top, of directories never entered.

    Returns
    -------
    tuple of (list of pathlib.Path, list of (pathlib.Path, str))
        The files, sorted, and each unlisted directory with the reason.
    """
    found: list[pathlib.Path] = []
    unlisted: list[tuple[pathlib.Path, str]] = []
    pending = [top]
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        relative = os.path.relpath(entry.path, top)
                        if not any(fnmatch.fnmatchcase(relative, pattern) for pattern in skipped_dirs):
                            pending.append(pathlib.Path(entry.path))
                    elif entry.is_file(follow_symlinks=False):
                        found.append(pathlib.Path(entry.path))
        except OSError as error:
            unlisted.append((directory, error.strerror or str(error)))
    return sorted(found), unlisted


def root_files(root: Root) -> tuple[list[pathlib.Path], list[tuple[pathlib.Path, str]]]:
    """List the files to read in a root, and each directory under it that could not be listed.

    A one-file root is itself. A transcript root gives its *.jsonl files and
    the tool output spilled beside them. A text root gives every regular file
    under it but its skipped directories. Neither follows a symlink, which
    could lead to a file outside every root, and neither gives a backup this
    tool left: those are the backup sweep's, and one it keeps must stay as it
    is.

    Parameters
    ----------
    root : Root
        The root.

    Returns
    -------
    tuple of (list of pathlib.Path, list of (pathlib.Path, str))
        The files, and each unlisted directory with the reason.
    """
    if not root.path.is_dir():
        return [root.path], []
    found, unlisted = regular_files_under(root.path, root.skipped_dirs)
    if not root.is_text:
        found = [path for path in found if _is_transcript_or_spilled_output(path, root.path)]
    return [path for path in found if not path.name.endswith(BACKUP_SUFFIX)], unlisted


def _is_transcript_or_spilled_output(path: pathlib.Path, transcript_root: pathlib.Path) -> bool:
    """Tell whether a file under a transcript root is a transcript, or tool output spilled beside one."""
    if path.suffix == JSON_LINES_SUFFIX:
        return True
    directories_above = path.relative_to(transcript_root).parts[:-1]
    return TOOL_RESULTS_DIR in directories_above
