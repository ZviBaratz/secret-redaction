"""Redaction of text at rest: a transcript's JSON lines, or a file read as plain text.

The shapes are the table's (rules), in their form for text at rest. This
module adds what a name rule needs there, which is the whole reason a file on
disk is not simply fed to the filter: inside a JSON string there is no real
whitespace in front of a name, and a value that ran to the next real space
would take the rest of the record with it.

A BARE value ends at a quote, a backslash, whitespace or a separator. A QUOTED
value ends at its own closing quote on the same line, so it may hold spaces:
`NAME="..."` in a text file, `NAME=\\"...\\"` inside a JSON string, `NAME='...'`
in either. Only the value is replaced. The quotes stay around the marker, so a
shell or .env file still parses. A value whose quote never closes is not
quoted, and falls to the bare grammar. Unquoted text glued to the closing
quote is the same value to a shell (`'abc'def` is `abcdef`), so it goes too.

WHAT BOUNDS A FALSE POSITIVE, since a scrub runs unattended and keeps no copy:

- only the value is replaced, and the name stays;
- a value under VALUE_MIN_CHARS is left alone, and so is a placeholder: a
  shell variable, a marker, documentation filler;
- in a file that may be written back over working code (FileMode.IN_USE_TEXT),
  a quoted value is read only on a whole assignment line, and a value that
  opens with a bracket is taken for code.

Knowingly accepted: a path under a credential's name
(`GOOGLE_APPLICATION_CREDENTIALS=/home/u/key.json`) is replaced. Exempting
values that start with `/` would exempt base64 secrets too, which trades a
harmless false positive for a real miss.

Every file is read in blocks that end at a newline, never whole. No rule can
match a newline but the text form of private-key, and a text file's blocks are
never cut inside a key, so a block is scrubbed exactly as the whole file would
be and memory does not grow with the file.
"""

from __future__ import annotations

import collections
import json
import pathlib
import re
from collections.abc import Callable, Iterator
from typing import BinaryIO, NamedTuple

from secret_redaction import roots, rules

# Read and rewrite in blocks this size, each cut at a newline. Small enough
# that memory stays flat whatever a transcript weighs, large enough that the
# cost of calling every pattern once per block is noise.
STREAM_BLOCK_BYTES = 1024 * 1024

_BARE_VALUE_CHAR = rb"[^\"\s\\,;)}\]]"
_BARE_VALUE = b"(?P<bare>" + _BARE_VALUE_CHAR + b"{%d,})" % rules.VALUE_MIN_CHARS
# The glued tail stops at any quote: `'abcdefghij''next one'` keeps its second
# string, and its quotes stay balanced.
_GLUED_TAIL = rb"[^\"'\s\\,;)}\]]*"
# A quoted value never opens with whitespace or a quote. What follows a
# closing quote there is code, not a value: `'GH_TOKEN=' + token`. A separator
# (`.`, `&`, `:`, `,`) is not refused, though `"MY_TOKEN=".value."&x"` is code
# too: a generated password can open with any of them. Files where a misread
# costs working code are guarded by the assignment-line rule instead.
_QUOTED_VALUE_OPENER = rb"(?![\s\"'])"
# A whole assignment line: indentation, an optional `export`, the name, the
# quoted value, then nothing but spaces and an optional comment, before a `\n`
# or a `\r\n`. The .env and shell form.
_ASSIGNMENT_LEAD = rb"(?P<lead>^[ \t]*(?:export[ \t]+)?)"
_ASSIGNMENT_END = rb"(?=[ \t]*(?:#[^\r\n]*)?\r?$)"

_PRIVATE_KEY_BEGIN = re.compile(rules.PRIVATE_KEY_BEGIN)
_PRIVATE_KEY_END = re.compile(rules.PRIVATE_KEY_END)


class NameRule(NamedTuple):
    """A credential's name, then its value: quoted in one of quote_forms, or bare.

    The pattern's group `name` is the name, group `quoted<i>` the value inside
    quote_forms[i], and group `bare` a bare value. The quoted forms are tried
    first, so a bare value never starts at a quote that closes. An
    assignment-line rule also has group `lead`, kept as it was.
    """

    pattern: re.Pattern[bytes]
    quote_forms: tuple[rules.QuoteForm, ...]


def _quoted_group(index: int) -> str:
    """Name the group that holds the value inside a rule's quote_forms[index]."""
    return "quoted%d" % index


def _quoted_value(form: rules.QuoteForm, index: int, after_closing_quote: bytes) -> bytes:
    """Build one quote form's pattern: the quote, at least VALUE_MIN_CHARS units, the quote.

    Parameters
    ----------
    form : QuoteForm
        The quoting to read.
    index : int
        The form's position in its rule, which names its group.
    after_closing_quote : bytes
        What follows the closing quote: _GLUED_TAIL, taken with the value, or
        _ASSIGNMENT_END, a lookahead that takes nothing.

    Returns
    -------
    bytes
        The pattern's source, its value in group `quoted<index>`.
    """
    escaped_mark = re.escape(form.mark)
    group_opening = b"(?P<" + _quoted_group(index).encode() + b">"
    units = form.value_unit + b"{%d,}" % rules.VALUE_MIN_CHARS
    captured_value = group_opening + _QUOTED_VALUE_OPENER + units + b")"
    return escaped_mark + captured_value + escaped_mark + after_closing_quote


def _name_rule(name: bytes, quote_forms: tuple[rules.QuoteForm, ...]) -> NameRule:
    """Compile a name, `=`, then a value in any of quote_forms, or a bare one.

    Parameters
    ----------
    name : bytes
        The pattern for a credential's name.
    quote_forms : tuple of QuoteForm
        The quotings read, tried in order before the bare value.

    Returns
    -------
    NameRule
        The compiled rule and its quote forms.
    """
    quoted_alternatives = [_quoted_value(form, index, _GLUED_TAIL) for index, form in enumerate(quote_forms)]
    value_alternatives = b"|".join(quoted_alternatives + [_BARE_VALUE])
    pattern = b"(?P<name>" + name + b")=(?:" + value_alternatives + b")"
    return NameRule(re.compile(pattern), quote_forms)


def _assignment_line_rule(name: bytes, quote_forms: tuple[rules.QuoteForm, ...]) -> NameRule:
    """Compile a rule that reads a quoted value only on a whole assignment line.

    Anywhere else the name takes a bare value only. The conditional
    `(?(lead)...|(?!))` lets the quoted forms match only where the line's lead
    matched, at the start of a line.

    Parameters
    ----------
    name : bytes
        The pattern for a credential's name.
    quote_forms : tuple of QuoteForm
        The quotings read on an assignment line, tried in order.

    Returns
    -------
    NameRule
        The compiled rule (multiline, for `^` and `$`) and its quote forms.
    """
    quoted_alternatives = [_quoted_value(form, index, _ASSIGNMENT_END) for index, form in enumerate(quote_forms)]
    quoted_on_an_assignment_line = b"(?(lead)(?:" + b"|".join(quoted_alternatives) + b")|(?!))"
    value_alternatives = quoted_on_an_assignment_line + b"|" + _BARE_VALUE
    pattern = _ASSIGNMENT_LEAD + b"?(?P<name>" + name + b")=(?:" + value_alternatives + b")"
    return NameRule(re.compile(pattern, re.MULTILINE), quote_forms)


def _name_rules(
    build: Callable[[bytes, tuple[rules.QuoteForm, ...]], NameRule],
    quote_forms: tuple[rules.QuoteForm, ...],
) -> tuple[NameRule, ...]:
    """Build one rule per pattern of credential name, in the table's order."""
    return tuple(build(name, quote_forms) for name in rules.CREDENTIAL_NAMES)


class NamedValue(NamedTuple):
    """One name-rule match, read: what would replace it, and the value it holds."""

    replacement: bytes
    value: bytes
    # The quote around the value; None for a bare value.
    quote_form: rules.QuoteForm | None


def read_named_value(match: re.Match[bytes], rule: NameRule) -> NamedValue:
    """Read one name-rule match: its value, its quote, and what would replace it.

    A quoted value keeps its quotes around the marker, and any text glued to
    the closing quote goes with the value. A bare one is replaced whole. An
    assignment line's lead (indentation, `export`) is kept as it was.

    Parameters
    ----------
    match : re.Match of bytes
        A match of rule.pattern.
    rule : NameRule
        The rule that matched, whose quote_forms name its groups.

    Returns
    -------
    NamedValue
        The replacement, the value it replaces, and the value's quote form.
    """
    lead = match.groupdict().get("lead") or b""
    name_and_equals = lead + match.group("name") + b"="
    for index, form in enumerate(rule.quote_forms):
        quoted_value = match.group(_quoted_group(index))
        if quoted_value is not None:
            quoted_marker = form.mark + rules.NAME_MARKER + form.mark
            return NamedValue(name_and_equals + quoted_marker, quoted_value, form)
    return NamedValue(name_and_equals + rules.NAME_MARKER, match.group("bare"), None)


def scrub(
    data: bytes,
    shapes: tuple[rules.Rule, ...],
    placeholder: re.Pattern[bytes],
    name_rules: tuple[NameRule, ...],
) -> tuple[bytes, collections.Counter[str]]:
    """Scrub a block of text, and count what was replaced by kind.

    A shape is counted under its label. A name-rule hit is counted under the
    VARIABLE'S NAME, never under `by-name`: a dry run then lists exactly which
    variables would be rewritten, which is the only review there is of a job
    that runs unattended.

    Never returns, logs or raises a matched value. The counter's keys are rule
    labels and variable names.

    Parameters
    ----------
    data : bytes
        A block of the file, cut where its mode cuts.
    shapes : tuple of Rule
        The shape rules for the file's kind.
    placeholder : re.Pattern of bytes
        What marks a named value as a placeholder, to be left alone.
    name_rules : tuple of NameRule
        The name rules for the file's kind.

    Returns
    -------
    tuple of (bytes, collections.Counter)
        The scrubbed block, and the replacements by kind.
    """
    counts: collections.Counter[str] = collections.Counter()
    for rule in shapes:
        data, replaced = rule.pattern.subn(rule.replacement, data)
        if replaced:
            counts[rule.label] += replaced
    for name_rule in name_rules:
        hits: collections.Counter[str] = collections.Counter()

        def replace_value(
            match: re.Match[bytes],
            _hits: collections.Counter[str] = hits,
            _rule: NameRule = name_rule,
        ) -> bytes:
            """Replace one match's value, counting it by variable name, unless it is a placeholder."""
            named = read_named_value(match, _rule)
            if rules.is_placeholder(named.value, named.quote_form, placeholder):
                return match.group(0)
            _hits[match.group("name").decode()] += 1
            return named.replacement

        data = name_rule.pattern.sub(replace_value, data)
        counts.update(hits)
    return data, counts


def line_blocks(source: BinaryIO) -> Iterator[bytes]:
    """Yield a file's bytes in blocks of about STREAM_BLOCK_BYTES, each ending at a newline.

    Only the last block may end without one. A line longer than a block is
    yielded whole, gathered piece by piece so that it costs linear time.

    Parameters
    ----------
    source : BinaryIO
        The open file.

    Yields
    ------
    bytes
        The next block.
    """
    pending: list[bytes] = []
    while True:
        piece = source.read(STREAM_BLOCK_BYTES)
        if not piece:
            if pending:
                yield b"".join(pending)
            return
        cut = piece.rfind(b"\n")
        if cut == -1:
            pending.append(piece)
            continue
        pending.append(piece[: cut + 1])
        yield b"".join(pending)
        rest = piece[cut + 1 :]
        pending = [rest] if rest else []


def _unfinished_key_start(block: bytes) -> int:
    """Find where the line of block's last private-key BEGIN starts, if no END follows it, else -1."""
    begins = list(_PRIVATE_KEY_BEGIN.finditer(block))
    if not begins:
        return -1
    last_begin = begins[-1]
    if _PRIVATE_KEY_END.search(block, last_begin.end()):
        return -1
    return block.rfind(b"\n", 0, last_begin.start()) + 1


def text_blocks(source: BinaryIO) -> Iterator[bytes]:
    """Yield a file's blocks as line_blocks does, except that no block ends inside a private key.

    The text form of private-key spans real lines, so a key cut between two
    blocks would match in neither. When a block's last BEGIN line has no END
    after it, the block is cut before that line and the rest is carried into
    the next one. A block that begins with the BEGIN line is never held back
    again, so a header with no key after it costs one block more at most.

    Parameters
    ----------
    source : BinaryIO
        The open file.

    Yields
    ------
    bytes
        The next block.
    """
    carried = b""
    for block in line_blocks(source):
        block = carried + block
        carried = b""
        hold_from = _unfinished_key_start(block)
        if hold_from > 0:
            block, carried = block[:hold_from], block[hold_from:]
        yield block
    if carried:
        yield carried


def unparseable_lines(data: bytes) -> int:
    """Count the non-blank lines that do not parse as JSON.

    Parameters
    ----------
    data : bytes
        Whole lines.

    Returns
    -------
    int
        How many of them are not JSON.
    """
    unparseable = 0
    for line in data.split(b"\n"):
        if not line.strip():
            continue
        try:
            json.loads(line)
        except (ValueError, RecursionError):
            # ValueError covers a line that is not JSON and one that is not UTF-8.
            unparseable += 1
    return unparseable


class FileMode(NamedTuple):
    """How a file is read: its rules, how it is cut into blocks, and whether its lines must parse."""

    shapes: tuple[rules.Rule, ...]
    placeholder: re.Pattern[bytes]
    name_rules: tuple[NameRule, ...]
    blocks: Callable[[BinaryIO], Iterator[bytes]]
    is_json_lines: bool

    def unparseable_lines(self, block: bytes) -> int:
        """Count the block's lines that would not parse as JSON; none, for a file read as text."""
        return unparseable_lines(block) if self.is_json_lines else 0

    def scrub(self, block: bytes) -> tuple[bytes, collections.Counter[str]]:
        """Scrub one block with this mode's rules.

        Parameters
        ----------
        block : bytes
            A block of the file, as this mode's blocks() cut it.

        Returns
        -------
        tuple of (bytes, collections.Counter)
            The scrubbed block and the replacements by kind, as scrub() returns them.
        """
        return scrub(block, self.shapes, self.placeholder, self.name_rules)


JSON_LINES = FileMode(
    rules.shape_rules(rules.Place.AT_REST),
    rules.PLACEHOLDER,
    _name_rules(_name_rule, rules.JSON_QUOTE_FORMS),
    line_blocks,
    is_json_lines=True,
)
PLAIN_TEXT = FileMode(
    rules.text_shape_rules(),
    rules.PLACEHOLDER,
    _name_rules(_name_rule, rules.TEXT_QUOTE_FORMS),
    text_blocks,
    is_json_lines=False,
)
# A file that may be written back over working code: a checkpoint, or a
# running job's working copy.
IN_USE_TEXT = FileMode(
    rules.text_shape_rules(),
    rules.IN_USE_PLACEHOLDER,
    _name_rules(_assignment_line_rule, rules.TEXT_QUOTE_FORMS),
    text_blocks,
    is_json_lines=False,
)


def mode_of(path: pathlib.Path, in_use: bool) -> FileMode:
    """Choose how a file is read: JSON lines for a .jsonl, wherever it is, and plain text for any other.

    Parameters
    ----------
    path : pathlib.Path
        The file.
    in_use : bool
        Whether the file may be written back over working code.

    Returns
    -------
    FileMode
        JSON_LINES, PLAIN_TEXT or IN_USE_TEXT.
    """
    if path.suffix == roots.JSON_LINES_SUFFIX:
        return JSON_LINES
    return IN_USE_TEXT if in_use else PLAIN_TEXT


def file_blocks(path: pathlib.Path, scrubbed: bool, mode: FileMode) -> Iterator[bytes]:
    """Yield the file's blocks, as they are or scrubbed, read as its mode says.

    Parameters
    ----------
    path : pathlib.Path
        The file.
    scrubbed : bool
        Whether each block is scrubbed first.
    mode : FileMode
        How the file is read.

    Yields
    ------
    bytes
        The next block.

    Raises
    ------
    OSError
        When the file cannot be opened or read.
    """
    with path.open("rb") as source:
        for block in mode.blocks(source):
            yield mode.scrub(block)[0] if scrubbed else block


def scan_counts(path: pathlib.Path, mode: FileMode) -> tuple[collections.Counter[str], bool]:
    """Count what scrubbing the file would replace, by kind, and tell whether it holds a NUL byte.

    Parameters
    ----------
    path : pathlib.Path
        The file.
    mode : FileMode
        How the file is read.

    Returns
    -------
    tuple of (collections.Counter, bool)
        The replacements by kind, and whether the file is binary.

    Raises
    ------
    OSError
        When the file cannot be opened or read.
    """
    counts: collections.Counter[str] = collections.Counter()
    has_nul = False
    for block in file_blocks(path, scrubbed=False, mode=mode):
        counts.update(mode.scrub(block)[1])
        has_nul = has_nul or b"\0" in block
    return counts, has_nul


def unparseable_after_scrub(path: pathlib.Path, mode: FileMode) -> int:
    """Count the lines of the file's scrubbed form that would not parse as JSON; 0 for text.

    Parameters
    ----------
    path : pathlib.Path
        The file.
    mode : FileMode
        How the file is read.

    Returns
    -------
    int
        How many lines would not parse.

    Raises
    ------
    OSError
        When the file cannot be opened or read.
    """
    return sum(mode.unparseable_lines(block) for block in file_blocks(path, scrubbed=True, mode=mode))
