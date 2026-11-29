#!/usr/bin/env -S python3 -I -S
"""Compare the scrub's search with the plain one, over files read as the scrub reads them.

THE PLAIN SEARCH IS THE DEFINITION of what the scrub replaces: every rule's
pattern, substituted over the whole of every block by the regex engine itself.
The scrub tries its costly rules only where a fixed string says a match could
be, which is several times quicker and must give the same answer. This scrubs
each block both ways, in memory, and says whether the two gave the same bytes
and the same counts, and what each cost.

It writes nothing, takes no lock and keeps no record. It prints no content of
any file: counts, seconds, and the name of a file in which the two differ.

Usage:
    compare-searches.py [--in-use] PATH ...   the named files; --in-use reads a text file as
                                              one that may be written back over working code
    compare-searches.py --discover            every file the scrub would read on this machine

Prints one line of `name=value` fields:
    files, unreadable, blocks, differing_blocks, replacements (the plain search's),
    plain_seconds and scrub_seconds (processor time).

Exit codes:
    0  the two searches gave the same bytes and counts in every block.
    1  a block differed.
    2  could not run: no file was named or found, or the list of config dirs cannot be used.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import os
import pathlib
import re
import sys
import time

SOURCE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "src")
sys.path.insert(0, SOURCE_DIR)

from secret_redaction import at_rest, roots, rules  # noqa: E402  (the path comes first)

PROGRAM = "compare-searches"

EXIT_SAME = 0
EXIT_DIFFERS = 1
EXIT_COULD_NOT_RUN = 2

ScrubOutput = tuple[bytes, collections.Counter[str]]


@dataclasses.dataclass
class Comparison:
    """What comparing the two searches over a set of files found, counted."""

    files: int = 0
    unreadable: int = 0
    blocks: int = 0
    differing_blocks: int = 0
    # What the plain search replaced.
    replacements: int = 0
    plain_seconds: float = 0.0
    scrub_seconds: float = 0.0


def plain_scrub(block: bytes, mode: at_rest.FileMode) -> ScrubOutput:
    """Scrub a block by the definition: each rule's pattern, substituted over the whole block.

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


def compare_file(path: pathlib.Path, in_use: bool, comparison: Comparison) -> bool:
    """Scrub each block of one file both ways, and add what was found to the comparison.

    Parameters
    ----------
    path : pathlib.Path
        The file.
    in_use : bool
        Whether the file may be written back over working code.
    comparison : Comparison
        The counts so far, updated in place.

    Returns
    -------
    bool
        True when the two searches gave the same bytes and counts in every block.

    Raises
    ------
    OSError
        When the file cannot be opened or read.
    """
    mode = at_rest.mode_of(path, in_use)
    is_same_in_every_block = True
    for block in at_rest.file_blocks(path, scrubbed=False, mode=mode):
        plain_started = time.process_time()
        plain_output = plain_scrub(block, mode)
        scrub_started = time.process_time()
        scrub_output = mode.scrub(block)
        scrub_ended = time.process_time()
        comparison.plain_seconds += scrub_started - plain_started
        comparison.scrub_seconds += scrub_ended - scrub_started
        comparison.blocks += 1
        comparison.replacements += sum(plain_output[1].values())
        if scrub_output != plain_output:
            comparison.differing_blocks += 1
            is_same_in_every_block = False
    return is_same_in_every_block


def discovered_files() -> list[tuple[pathlib.Path, bool]]:
    """List every file the scrub would read on this machine, each once, with whether it is in use.

    Returns
    -------
    list of (pathlib.Path, bool)
        The files, as the first root that lists each reads it.

    Raises
    ------
    roots.ConfigDirsError
        When the list of config dirs cannot be used.
    """
    files: list[tuple[pathlib.Path, bool]] = []
    listed: set[pathlib.Path] = set()
    for root in roots.usable_roots(roots.discover_roots(roots.config_dirs())):
        for path in roots.root_files(root)[0]:
            if path not in listed:
                listed.add(path)
                files.append((path, root.in_use))
    return files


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
    if options.discover:
        try:
            files = discovered_files()
        except roots.ConfigDirsError as error:
            sys.stderr.write("%s: the list of config dirs cannot be used (%s)\n" % (PROGRAM, error))
            return EXIT_COULD_NOT_RUN
    else:
        files = [(pathlib.Path(path), options.in_use) for path in options.paths]
    if not files:
        sys.stderr.write("%s: no file to read\n" % PROGRAM)
        return EXIT_COULD_NOT_RUN

    comparison = Comparison()
    for path, in_use in files:
        try:
            is_same = compare_file(path, in_use, comparison)
        except OSError as error:
            print("UNREADABLE %s: %s" % (roots.display(path), error.strerror or error))
            comparison.unreadable += 1
            continue
        comparison.files += 1
        if not is_same:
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
    return EXIT_DIFFERS if comparison.differing_blocks else EXIT_SAME


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
