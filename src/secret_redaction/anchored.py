"""A rule tried only where it could match: what keeps a scan near the cost of reading.

THE COST THIS SAVES. A pattern that starts with a fixed string (`gho_`,
`sk-ant-`) is cheap to run over a block: the regex engine goes from one
occurrence of the string to the next. A pattern that starts with a class is
not. A name may open with any capital and a URL's scheme with any letter, so
the engine tries a match at every byte. Three such rules, the two name rules
and url-password, took 85 % of a scan.

AN ANCHOR lets the engine go from place to place for such a rule too. It has:

- a GATE: a pattern that starts with fixed strings, and that every match of
  the rule holds (`://` and what follows it for a URL, a credential word for
  a name);
- for a place the gate matched, THE ONE PLACE a match of the rule that holds
  it would start: the letter that opens the scheme in front of `://`, the
  start of the run of name characters around the word.

The rule's own pattern is then tried at exactly that place, in the whole
block, so its lookbehind and its lookahead see the text they always saw.

WHY THE ANSWER IS THE SAME as `pattern.sub` over the whole block, which is the
definition of what a rule replaces:

 1. Every match of the rule holds a match of its gate, so there is no match
    where no gate matched. The gates are built from the same pieces as the
    rules (rules.URL_PASSWORD_ENDING_AT_REST, rules.CREDENTIAL_NAME_WORDS).
 2. The place tried for a gate match is the leftmost place at which a match
    holding it can start. If the pattern fails there, it fails at every other
    place that could hold that gate match: a name is read only from the start
    of its run, and a scheme that fails from its first letter fails from each
    later one, since what is left to match is the same.
 3. Gate matches are taken from left to right, and no place before the end of
    the last replacement is tried. So the matches are found in the order the
    engine finds them, and none overlaps another.

AND THE SEARCH ADDS NO COST OF ITS OWN to what a rule's pattern costs. After
a gate match the gate is looked for again from a place that leaves out every
gate match that would give the same place to try: for a name, past the end of
its run of name characters. A megabyte of one credential word after another is
one run, tried once. What that one try costs is the pattern's affair, here as
in a search of the whole block. The gate is always looked for again from past
where it last matched, so a search ends whatever its anchor says.

It is not quicker on every text. Each gate match costs a few calls, so text
that is little but credential words is searched slower than the whole block
would be, by up to about four times; on ordinary text and on base64 there are
few gate matches and the search takes about a fifth of the time.

A rule with no anchor is run over the whole block. That is right for a rule
that starts with a fixed string, and it is kept for a rule whose match can
start somewhere an anchor here cannot name (at_rest's assignment-line rules).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import NamedTuple

from secret_redaction import rules

# A run of bytes is followed backwards in steps this long: a short run costs
# one small copy, and a long one costs its length.
BACKWARD_STEP_BYTES = 256

# (block, where the gate matched, where the last replacement ended) -> the
# place to try the rule's pattern, or None when no match can hold that gate
# match.
MatchStart = Callable[[bytes, int, int], "int | None"]
# (block, the gate's match) -> where to look for the gate next.
NextSearchStart = Callable[[bytes, "re.Match[bytes]"], int]


class Anchor(NamedTuple):
    """How one rule is tried only where it could match. See the module's docstring for what must hold."""

    # Starts with fixed strings; every match of the rule holds a match of it.
    gate: re.Pattern[bytes]
    # The leftmost place a match of the rule holding a gate match can start.
    match_start: MatchStart
    # Past every gate match that would give the same place to try.
    next_search_start: NextSearchStart


def run_start(data: bytes, run_end: int, run_bytes: bytes, earliest: int) -> int:
    """Find where the run of the given bytes that ends just before run_end starts.

    Parameters
    ----------
    data : bytes
        A block.
    run_end : int
        The index right after the run.
    run_bytes : bytes
        The bytes a run is made of.
    earliest : int
        The run is followed no further back than this index.

    Returns
    -------
    int
        The index of the run's first byte, never under earliest; run_end when
        the byte before it is not one of the run's, or run_end is not past
        earliest.
    """
    start = run_end
    while start > earliest:
        step_start = max(earliest, start - BACKWARD_STEP_BYTES)
        step = data[step_start:start]
        bytes_before_the_run = len(step.rstrip(run_bytes))
        start = step_start + bytes_before_the_run
        if bytes_before_the_run:
            break
    return start


def substitute(
    data: bytes,
    anchor: Anchor,
    pattern: re.Pattern[bytes],
    replacement_of: Callable[[re.Match[bytes]], bytes],
) -> tuple[bytes, int]:
    """Replace a rule's matches as `pattern.sub` over the block would, trying the pattern only where its anchor says.

    Parameters
    ----------
    data : bytes
        A block.
    anchor : Anchor
        The rule's gate, and where a match holding a gate match starts.
    pattern : re.Pattern of bytes
        The rule's own pattern.
    replacement_of : callable
        What replaces one match; it may give the match back unchanged.

    Returns
    -------
    tuple of (bytes, int)
        The block after the replacements, and how many matches were found.
    """
    pieces: list[bytes] = []
    last_replacement_end = 0
    found = 0
    search_from = 0
    # `search` reads a start past the end as the end, where an empty gate
    # matches again: the loop's own bound is what ends such a search.
    while search_from <= len(data):
        gate_match = anchor.gate.search(data, search_from)
        if gate_match is None:
            break
        # Past where the gate matched, whatever the anchor says: the search always goes forward.
        search_from = max(anchor.next_search_start(data, gate_match), gate_match.start() + 1)
        match_start = anchor.match_start(data, gate_match.start(), last_replacement_end)
        # The engine, past a match, tries no place before that match's end.
        if match_start is None or match_start < last_replacement_end:
            continue
        match = pattern.match(data, match_start)
        if match is None:
            continue
        pieces.append(data[last_replacement_end : match.start()])
        pieces.append(replacement_of(match))
        last_replacement_end = match.end()
        search_from = max(search_from, last_replacement_end)
        found += 1
    if not pieces:
        return data, 0
    pieces.append(data[last_replacement_end:])
    return b"".join(pieces), found


_NAME_CHAR_BYTES = rules.bytes_matching(rules.NAME_CHAR)
_NAME_RUN = re.compile(rules.NAME_CHAR + b"*")
_URL_SCHEME_LATER_CHAR_BYTES = rules.bytes_matching(rules.URL_SCHEME_LATER_CHAR)
_URL_SCHEME_FIRST_CHAR = re.compile(rules.URL_SCHEME_FIRST_CHAR)
_URL_SCHEME_MAX_CHARS = 1 + rules.URL_SCHEME_MAX_LATER_CHARS


def _name_start(data: bytes, word_start: int, last_replacement_end: int) -> int:
    """Give where a name that holds the word at word_start starts: the start of its run of name characters.

    A name rule reads a name only from there (rules._NAME_RUN_START), so it
    is the one place a match holding the word can start.

    Parameters
    ----------
    data : bytes
        A block.
    word_start : int
        Where the gate matched a word: inside the name.
    last_replacement_end : int
        Where the last replacement ended.

    Returns
    -------
    int
        The place to try the rule's pattern.
    """
    return run_start(data, word_start, _NAME_CHAR_BYTES, last_replacement_end)


def _past_name_run(data: bytes, gate_match: re.Match[bytes]) -> int:
    """Give the end of the run of name characters a word was found in: every word in it is in the same name.

    Parameters
    ----------
    data : bytes
        A block.
    gate_match : re.Match of bytes
        The gate's match: one word.

    Returns
    -------
    int
        Where to look for the next word.
    """
    name_run = _NAME_RUN.match(data, gate_match.start())
    return name_run.end() if name_run is not None else gate_match.end()


def _url_start(data: bytes, scheme_end: int, last_replacement_end: int) -> int | None:
    """Give where a URL whose `://` is at scheme_end starts: the leftmost character that can open its scheme.

    A scheme is one first character and up to URL_SCHEME_MAX_LATER_CHARS later
    ones (rules._URL_SCHEME). So a character can open this one when it is a
    first character, lies no further back than a scheme is long, and has only
    later characters between it and the `://`.

    Parameters
    ----------
    data : bytes
        A block.
    scheme_end : int
        Where the gate matched: at the `://`.
    last_replacement_end : int
        Where the last replacement ended.

    Returns
    -------
    int or None
        The place to try the rule's pattern, or None when nothing in front of
        the `://` can open a scheme.
    """
    earliest = max(last_replacement_end, scheme_end - _URL_SCHEME_MAX_CHARS)
    later_chars_start = run_start(data, scheme_end, _URL_SCHEME_LATER_CHAR_BYTES, earliest)
    # In the table as it stands every first character is a later character too,
    # so the opener is always inside the run and the `- 1` changes nothing. It
    # is there for a table in which a scheme may open with a character that
    # cannot follow: that one would stand in front of the run.
    opener_search_start = max(earliest, later_chars_start - 1)
    opener = _URL_SCHEME_FIRST_CHAR.search(data, opener_search_start, scheme_end)
    return opener.start() if opener is not None else None


def _past_gate_start(data: bytes, gate_match: re.Match[bytes]) -> int:
    """Give the index right after where a gate matched: its next match is a place of its own.

    Parameters
    ----------
    data : bytes
        A block; unused, the signature is NextSearchStart's.
    gate_match : re.Match of bytes
        The gate's match.

    Returns
    -------
    int
        Where to look for the gate next.
    """
    del data
    return gate_match.start() + 1


def for_name(words: tuple[bytes, ...]) -> Anchor:
    """Build the anchor of a name rule whose pattern starts at the name.

    Parameters
    ----------
    words : tuple of bytes
        The words of which every name the rule matches holds one, as
        rules.CREDENTIAL_NAME_WORDS lists them.

    Returns
    -------
    Anchor
        The anchor: its gate is any of the words.
    """
    any_word = re.compile(b"|".join(re.escape(word) for word in words))
    return Anchor(any_word, _name_start, _past_name_run)


def for_url_password_at_rest() -> Anchor:
    """Build the anchor of url-password in its form at rest.

    Returns
    -------
    Anchor
        The anchor: its gate is the rule's ending, from `://` on.
    """
    return Anchor(re.compile(rules.URL_PASSWORD_ENDING_AT_REST), _url_start, _past_gate_start)
