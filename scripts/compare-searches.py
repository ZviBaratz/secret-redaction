#!/usr/bin/env -S python3 -I -S
"""Compare the scrub's search with the plain one, over files read as the scrub reads them.

THE PLAIN SEARCH IS THE DEFINITION of what the scrub replaces: every rule's
pattern, substituted over the whole of every block by the regex engine itself.
The scrub tries its costly rules only where a fixed string says a match could
be, which is several times quicker and must give the same answer. A form of
private-key is read in steps by both searches (key_steps): what the steps read
is not what this compares. This scrubs
each block both ways, in memory, and says whether the two gave the same bytes
and the same counts, and what each cost.

It writes nothing, takes no lock and keeps no record. It prints no content of
any file: counts, seconds, the name of a file in which the two differ, and the
name of a file or a directory it could not read.

Usage:
    compare-searches.py [--in-use] PATH ...   the named files; --in-use reads a text file as
                                              one that may be written back over working code
    compare-searches.py --discover            every file the scrub would read on this machine

Prints one line of `name=value` fields:
    files (read to their end), unreadable (files and directories), blocks
    (every block read, those of a file that failed partway among them),
    differing_blocks, replacements (the plain search's), plain_seconds and
    scrub_seconds (processor time).

Exit codes:
    0  the two searches gave the same bytes and counts in every block read, and
       at least one block was read from a file read to its end. A file or a
       directory that could not be read is named and counted, and does not
       change the status while such a block was read.
    1  a block differed, in any file.
    2  could not run: no file was named or found, no file read to its end held
       a block (none could be read to its end, or those that could were
       empty), or the list of config dirs cannot be used. The blocks of a file
       that failed partway are compared and counted, but are not enough for a
       pass. Never a pass: "the same" and "I could look at nothing whole" must
       not be the same answer.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import functools
import os
import pathlib
import re
import sys
import time
from collections.abc import Callable

SOURCE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "src")
sys.path.insert(0, SOURCE_DIR)

from secret_redaction import at_rest, key_steps, roots, rules  # noqa: E402  (the path comes first)

PROGRAM = "compare-searches"

EXIT_SAME = 0
EXIT_DIFFERS = 1
EXIT_COULD_NOT_RUN = 2

# Why nothing was compared whole, for the line on standard error.
NO_FILE_READ_WHOLE = "no file could be read to its end"
NO_BLOCK_IN_FILES_READ_WHOLE = "no file read to its end held a block"

ScrubOutput = tuple[bytes, collections.Counter[str]]


@dataclasses.dataclass
class Comparison:
    """What comparing the two searches over a set of files found, counted."""

    # Files read to their end.
    files: int = 0
    # Files that could not be read to their end, and directories that could not be listed.
    unreadable: int = 0
    # Every block read, those of a file that failed partway among them.
    blocks: int = 0
    # The blocks of the files read to their end: what was compared whole.
    blocks_in_whole_files: int = 0
    differing_blocks: int = 0
    # What the plain search replaced.
    replacements: int = 0
    plain_seconds: float = 0.0
    scrub_seconds: float = 0.0


def plain_scrub(block: bytes, mode: at_rest.FileMode) -> ScrubOutput:
    """Scrub a block by the definition: each rule's pattern, substituted over the whole block.

    A form of private-key is read in steps, here as in the scrub.

    Parameters
    ----------
    block : bytes
        A block of a file, cut where its mode cuts.
    mode : at_rest.FileMode
        How the file is read.

    Returns
    -------
    tuple of (bytes, collections.Counter)
        The scrubbed block and the replacements by kind, as at_rest.scrub() returns them.
    """
    counts: collections.Counter[str] = collections.Counter()
    for rule in mode.shapes:
        if rule.key_steps is not None:
            block, replaced = key_steps.substitute(block, rule)
        else:
            block, replaced = rule.pattern.subn(rule.replacement, block)
        if replaced:
            counts[rule.label] += replaced
    for name_rule in mode.name_rules:
        hits: collections.Counter[str] = collections.Counter()

        def replace_value(
            match: re.Match[bytes],
            _hits: collections.Counter[str] = hits,
            _rule: at_rest.NameRule = name_rule,
        ) -> bytes:
            """Replace one match's value, counting it by variable name, unless it is a placeholder."""
            named = at_rest.read_named_value(match, _rule)
            if rules.is_placeholder(named.value, named.quote_form, mode.placeholder):
                return match.group(0)
            _hits[match.group("name").decode()] += 1
            return named.replacement

        block = name_rule.pattern.sub(replace_value, block)
        counts.update(hits)
    return block, counts


def seconds_and_output(scrub_block: Callable[[bytes], ScrubOutput], block: bytes) -> tuple[float, ScrubOutput]:
    """Scrub a block one way, and give the processor time it took with what it returned.

    Parameters
    ----------
    scrub_block : callable
        One of the two searches.
    block : bytes
        A block of a file.

    Returns
    -------
    tuple of (float, (bytes, collections.Counter))
        The seconds, then the scrubbed block and its counts.
    """
    started = time.process_time()
    output = scrub_block(block)
    return time.process_time() - started, output


def compare_file(path: pathlib.Path, in_use: bool, comparison: Comparison) -> None:
    """Scrub each block of one file both ways, and add what was found to the comparison.

    The counts are added block by block, so a file that cannot be read to its
    end still leaves what its first blocks showed.

    Parameters
    ----------
    path : pathlib.Path
        The file.
    in_use : bool
        Whether the file may be written back over working code.
    comparison : Comparison
        The counts so far, updated in place.

    Raises
    ------
    OSError
        When the file cannot be opened or read.
    """
    mode = at_rest.mode_of(path, in_use)
    plain_search = functools.partial(plain_scrub, mode=mode)
    for block in at_rest.file_blocks(path, scrubbed=False, mode=mode):
        # The search that runs second reads a block the first left in the
        # processor's cache, so the two take turns going first.
        if comparison.blocks % 2 == 0:
            plain_seconds, plain_output = seconds_and_output(plain_search, block)
            scrub_seconds, scrub_output = seconds_and_output(mode.scrub, block)
        else:
            scrub_seconds, scrub_output = seconds_and_output(mode.scrub, block)
            plain_seconds, plain_output = seconds_and_output(plain_search, block)
        comparison.plain_seconds += plain_seconds
        comparison.scrub_seconds += scrub_seconds
        comparison.blocks += 1
        comparison.replacements += sum(plain_output[1].values())
        if scrub_output != plain_output:
            comparison.differing_blocks += 1


def discovered_files() -> tuple[list[tuple[pathlib.Path, bool]], list[tuple[pathlib.Path, str]]]:
    """List every file the scrub would read on this machine, and every directory it could not list.

    Returns
    -------
    tuple of (list of (pathlib.Path, bool), list of (pathlib.Path, str))
        Each file once, as the first root that lists it reads it, with whether
        it is in use; and each unlisted directory with the reason.

    Raises
    ------
    roots.ConfigDirsError
        When the list of config dirs cannot be used.
    """
    files: list[tuple[pathlib.Path, bool]] = []
    unlisted_directories: list[tuple[pathlib.Path, str]] = []
    listed: set[pathlib.Path] = set()
    for root in roots.usable_roots(roots.discover_roots(roots.config_dirs())):
        paths_in_root, unlisted_in_root = roots.root_files(root)
        unlisted_directories += unlisted_in_root
        for path in paths_in_root:
            if path not in listed:
                listed.add(path)
                files.append((path, root.in_use))
    return files, unlisted_directories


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
    parser.add_argument("paths", nargs="*", metavar="PATH", help="a file to read as the scrub would")
    parser.add_argument(
        "--in-use", action="store_true", help="read a named text file as one that may be written back over working code"
    )
    parser.add_argument("--discover", action="store_true", help="read every file the scrub would read on this machine")
    return parser.parse_args(arguments)


def main(arguments: list[str]) -> int:
    """Compare the two searches over the files asked for, and print what was found.

    Parameters
    ----------
    arguments : list of str
        The command line, without the program's name.

    Returns
    -------
    int
        EXIT_SAME, EXIT_DIFFERS or EXIT_COULD_NOT_RUN.
    """
    options = parse_arguments(arguments)
    if options.discover and options.paths:
        sys.stderr.write("%s: name files or pass --discover, not both\n" % PROGRAM)
        return EXIT_COULD_NOT_RUN
    unlisted_directories: list[tuple[pathlib.Path, str]] = []
    if options.discover:
        try:
            files, unlisted_directories = discovered_files()
        except roots.ConfigDirsError as error:
            sys.stderr.write("%s: the list of config dirs cannot be used (%s)\n" % (PROGRAM, error))
            return EXIT_COULD_NOT_RUN
    else:
        files = [(pathlib.Path(path), options.in_use) for path in options.paths]
    if not files and not unlisted_directories:
        sys.stderr.write("%s: no file to read\n" % PROGRAM)
        return EXIT_COULD_NOT_RUN

    comparison = Comparison()
    for directory, reason in unlisted_directories:
        print("UNREADABLE %s: %s" % (roots.display(directory), reason))
        comparison.unreadable += 1
    for path, in_use in files:
        differing_blocks_before = comparison.differing_blocks
        blocks_before = comparison.blocks
        try:
            compare_file(path, in_use, comparison)
        except OSError as error:
            print("UNREADABLE %s: %s" % (roots.display(path), error.strerror or error))
            comparison.unreadable += 1
        else:
            comparison.files += 1
            comparison.blocks_in_whole_files += comparison.blocks - blocks_before
        # Named even when the file could not be read to its end: a block of it differed.
        if comparison.differing_blocks > differing_blocks_before:
            print("DIFFERS %s" % roots.display(path))
    print(
        "files=%d unreadable=%d blocks=%d differing_blocks=%d replacements=%d plain_seconds=%.2f scrub_seconds=%.2f"
        % (
            comparison.files,
            comparison.unreadable,
            comparison.blocks,
            comparison.differing_blocks,
            comparison.replacements,
            comparison.plain_seconds,
            comparison.scrub_seconds,
        )
    )
    if comparison.differing_blocks:
        return EXIT_DIFFERS
    # A pass needs a block of a file read to its end. The blocks of a file that
    # failed partway were compared, but alone they are not the file compared.
    if comparison.blocks_in_whole_files == 0:
        reason = NO_FILE_READ_WHOLE if comparison.files == 0 else NO_BLOCK_IN_FILES_READ_WHOLE
        sys.stderr.write("%s: %s -- nothing was compared whole\n" % (PROGRAM, reason))
        return EXIT_COULD_NOT_RUN
    return EXIT_SAME


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
