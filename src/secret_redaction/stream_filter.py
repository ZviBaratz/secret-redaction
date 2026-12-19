"""The filter: standard input to standard output, with credentials replaced.

    <a command that may print a credential> 2>&1 | redact-secrets

It fails open on content and never on the pipeline. A filter that swallowed
output, reordered it or slowed it down would be taken out of a command within
a day, and would then protect nothing. So it only ever substitutes, it passes
on each run of lines as soon as it has read it, and its exit status says
nothing about what it found.

The rules are the table's (rules), read as text is read in a pipe: whitespace
is real, and a value ends at it. Every pattern is written so that it cannot
match a newline, which is what lets many lines be redacted in one pass and
still come out exactly as they would one line at a time.

THE NAME RULES, in the order they run. A name in capitals is read wherever
its run of name characters starts: at the start of a line, after whitespace,
and after a quote, an `=`, a comma or a bracket.

0. `"NAME=a value"`, a whole assignment inside quotes, as an environment
   printed as a list of strings spells one. The value runs to the quote that
   opened the string, which is kept.
1. `NAME="a quoted value"`, to its closing quote. The bare rule ends a value
   at the first space, so alone it would print the rest of a passphrase. The
   quotes go with the value. Three quotings are read:
       "..."    a backslash escapes the next character, an inner \\" among them;
       '...'    nothing is escaped, and '\\'' is the shell's way to put a ' inside;
       \\"...\\"  JSON output: an escape pair is part of the value, \\" ends it,
                and so do \\n and \\r, which are a line break.
   A quoted value never opens with whitespace or a quote. There the quote
   after `=` closes a string, and what follows is code (`"GH_TOKEN=" + token`)
   that a source listing must still show.
2. `NAME=value`, to the next whitespace. A quote that never closes is not a
   quoted value, and falls to this rule.
3. `"name": "value"`, a quoted key in JSON or a dict's repr, in any letter case.
4. `name: value` or `name = value` where the key opens the line, in any
   letter case: YAML, TOML, an ini file.

Rules 3 and 4 keep the quotes, need a value of at least VALUE_MIN_CHARS, and
leave a placeholder alone (a variable, a marker, filler): keys in lower case
are far more common in ordinary output than names in capitals. A NUL byte
separates entries as whitespace does, which is how `/proc/<pid>/environ`
spells an environment.

`--shapes-only` drops every name rule. It is for a gate over text at rest (a
file about to be committed), where prose such as `FOO_TOKEN=value` would be
withheld forever by a name rule. Such a gate cannot count shape markers in the
full output instead: the name rules run last and overwrite the marker on a
line like `GH_TOKEN=gho_...`, hiding exactly that credential from the count.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable
from typing import BinaryIO, NamedTuple

from secret_redaction import __version__, rules

EXIT_OK = 0
EXIT_USAGE = 64
# What a shell reports for a command killed by SIGPIPE: 128 + 13.
EXIT_BROKEN_PIPE = 141
# What a shell reports for a command ended by an interrupt: 128 + 2.
EXIT_INTERRUPTED = 130

PROGRAM = "redact-secrets"
SHAPES_ONLY_FLAG = "--shapes-only"
RULES_FLAG = "--rules"
VERSION_FLAG = "--version"
HELP_FLAGS = ("-h", "--help")
USAGE = "usage: %s [%s] < input" % (PROGRAM, SHAPES_ONLY_FLAG)
HELP = """%s
       %s %s | %s | --help

Reads standard input and writes it to standard output with credentials
replaced by <REDACTED:label>. Pipe anything that might print one through it:

    gh auth status --show-token 2>&1 | %s

  %s  apply the shape rules only, without the rules that go by a name
  %s         print the labels a redaction can carry, and exit
  %s       print the version, and exit
""" % (USAGE, PROGRAM, RULES_FLAG, VERSION_FLAG, PROGRAM, SHAPES_ONLY_FLAG, RULES_FLAG, VERSION_FLAG)

# How much is asked of the input at a time. One read returns as soon as any
# bytes are there, so a slow command's lines are not held back to fill it.
READ_BYTES = 64 * 1024

_NAME_FLAGS = re.MULTILINE

# EVERY RUN OF A QUOTED STRING IS A RUN OF UNITS (rules.run_of_units): plain
# characters with an escape now and then. Written as a repeat of the two, it
# cost 150 to 230 bytes of memory for each byte of the run.
#
# A quote that closes a string: whitespace, a separator or the end of the
# line follows it.
_CLOSES_A_STRING = rb"[\"'](?=[\s\0,\]})]|$)"
# A bare value runs to whitespace or a NUL. One that is already a marker stops
# at a quote that closes a string, so that the bare rule, which runs last,
# leaves the quote the whole-assignment rule kept. Text glued to the marker is
# still part of the value, and still goes: any character but a quote, and a
# quote that does not close a string.
#
# The tail is read a byte at a time, as few bytes as it may, up to the first
# place where whitespace, a NUL, the line's end or a closing quote follows.
# Nothing follows the tail in its rule, so the first match is the one taken,
# and it ends where a greedy run of those units ends: at the first byte that
# is not one of them. A repeat of one character keeps no state for each byte.
# A run of units kept state for every quote in a run of quotes, where each
# quote is an escape of its own.
_MARKER_TAIL = rb"[^\s\0]*?(?=[\s\0]|$|" + _CLOSES_A_STRING + rb")"
_BARE_VALUE = rb"(?:" + re.escape(rules.NAME_MARKER) + _MARKER_TAIL + rb"|[^\s\0]+)"
# A string that holds one whole assignment: its quote, and what may stand
# between the `=` and the same quote again. A backslash escapes the next
# character inside double quotes; inside single quotes nothing is escaped.
_ASSIGNMENT_STRINGS = (
    (rb"\"", rules.run_of_units(rb"[^\"\\\n\0]", rb"\\.", at_least=1)),
    (rb"'", rb"[^'\n\0]+"),
)
# What a quoted value may not open with: after such a quote comes code.
_NOT_A_VALUE_OPENER = rb"\s\"'"
# A first character that is neither refused nor a backslash, which opens an
# escape unit instead. Inside single quotes a backslash is literal.
_ESCAPABLE_FIRST_CHAR = rb"[^\\" + _NOT_A_VALUE_OPENER + rb"]"
_LITERAL_FIRST_CHAR = rb"[^" + _NOT_A_VALUE_OPENER + rb"]"
_DOUBLE_QUOTED = rb'"(?:' + _ESCAPABLE_FIRST_CHAR + rb"|\\.)" + rules.run_of_units(rb'[^"\\\n]', rb"\\.") + rb'"'
_SINGLE_QUOTED = rb"'(?:" + _LITERAL_FIRST_CHAR + rb"|'\\'')" + rules.run_of_units(rb"[^'\n]", rb"'\\''") + rb"'"
_ESCAPED_DOUBLE_QUOTED = (
    rb'\\"(?:' + _ESCAPABLE_FIRST_CHAR + rb'|\\[^"nr\n])' + rules.run_of_units(rb'[^"\\\n]', rb'\\[^"nr\n]') + rb'\\"'
)
_QUOTED_VALUE = rb"(?:" + _DOUBLE_QUOTED + rb"|" + _SINGLE_QUOTED + rb"|" + _ESCAPED_DOUBLE_QUOTED + rb")"


class AssignmentRule(NamedTuple):
    """One rule for `NAME=value` with a name in capitals: its pattern, and what replaces a match."""

    pattern: re.Pattern[bytes]
    # A template, or a function for a rule that also matches what it leaves as it is.
    replacement: bytes | Callable[[re.Match[bytes]], bytes]


def _whole_assignment_replacement(match: re.Match[bytes]) -> bytes:
    """Replace the value of a whole assignment inside quotes, when its string closes.

    A STRING THAT NEVER CLOSES IS MATCHED TOO, to where it stops, and given
    back as it is. A pattern that required the closing quote would fail there
    and be tried again from the next quote, and inside JSON carried in JSON
    every quote is an escaped one, which a string's reading passes over: on a
    line with no bare quote after them, each would open a reading that ran to
    the line's end, the square of the line. Matched once and left alone, the
    line is read once. The quotes passed over could not have opened a string
    that closes: each stands inside the one that did not, and would read the
    same text to the same end.

    Parameters
    ----------
    match : re.Match of bytes
        A match of a whole-assignment rule.

    Returns
    -------
    bytes
        The opening quote, the name and its marker, then the closing quote;
        or the match unchanged when no quote closes it.
    """
    closing_quote = match.group(rules.KEPT_AFTER_GROUP)
    if not closing_quote:
        return match.group(0)
    return match.group(rules.KEPT_BEFORE_GROUP) + rules.NAME_MARKER + closing_quote


def _assignment_rules() -> tuple[AssignmentRule, ...]:
    """Compile `NAME=value` for a name in capitals: a whole quoted assignment, a quoted value, a bare one.

    Each form runs for every name before the next form does, so that the bare
    rule, last, meets only the others' marker and writes it back.

    Returns
    -------
    tuple of AssignmentRule
        The rules, in the order they run.
    """
    compiled: list[AssignmentRule] = []
    for quote, value in _ASSIGNMENT_STRINGS:
        for name in rules.CREDENTIAL_NAMES:
            # The closing quote is optional: see _whole_assignment_replacement.
            pattern = rb"(?P<before>" + quote + name + rb"=)" + value + rb"(?P<after>(?:" + quote + rb")?)"
            compiled.append(AssignmentRule(re.compile(pattern, _NAME_FLAGS), _whole_assignment_replacement))
    for value in (_QUOTED_VALUE, _BARE_VALUE):
        for name in rules.CREDENTIAL_NAMES:
            pattern = rb"(?P<before>" + name + rb"=)" + value
            rule = rules.compile_rule(rules.NAME_LABEL, pattern, _NAME_FLAGS)
            compiled.append(AssignmentRule(rule.pattern, rule.replacement))
    return tuple(compiled)


class KeyRule:
    """A key named like a credential, then its value: quoted in one of quote_forms, or bare.

    The pattern's group `before` is everything up to the value's opening
    quote, group `quoted<i>` the value inside quote_forms[i], and group `bare`
    a bare value.
    """

    def __init__(self, pattern: bytes, quote_forms: tuple[rules.QuoteForm, ...]) -> None:
        self.pattern = re.compile(pattern, _NAME_FLAGS)
        self.quote_forms = quote_forms

    def redact(self, text: bytes) -> bytes:
        """Replace each value this rule finds, unless it is a placeholder.

        Parameters
        ----------
        text : bytes
            Whole lines.

        Returns
        -------
        bytes
            The text, with each value replaced by the name rules' marker.
        """
        return self.pattern.sub(self._replacement, text)

    def _replacement(self, match: re.Match[bytes]) -> bytes:
        """Give what replaces one match: itself for a placeholder, else its key and the marker."""
        for index, form in enumerate(self.quote_forms):
            quoted_value = match.group(_quoted_group(index))
            if quoted_value is None:
                continue
            if rules.is_placeholder(quoted_value, form, rules.PLACEHOLDER):
                return match.group(0)
            return match.group("before") + form.mark + rules.NAME_MARKER + form.mark
        if rules.is_placeholder(match.group("bare"), None, rules.PLACEHOLDER):
            return match.group(0)
        return match.group("before") + rules.NAME_MARKER


def _quoted_group(index: int) -> str:
    """Name the group that holds the value inside a rule's quote_forms[index]."""
    return "quoted%d" % index


def _quoted_value(form: rules.QuoteForm, index: int) -> bytes:
    """Build the pattern for a value of at least VALUE_MIN_CHARS units inside one quoting."""
    escaped_mark = re.escape(form.mark)
    units = form.value_of_at_least(rules.VALUE_MIN_CHARS)
    return escaped_mark + b"(?P<" + _quoted_group(index).encode() + b">" + units + b")" + escaped_mark


# How a key and a value are quoted in output: JSON, a dict's repr, and JSON
# carried inside a JSON string. Inside a pipe's quotes a backslash escapes the
# next character whatever the quote is.
_OUTPUT_DOUBLE_QUOTE = rules.QuoteForm(b'"', rb'[^"\\\n]', rb"\\.", is_literal=False)
_OUTPUT_SINGLE_QUOTE = rules.QuoteForm(b"'", rb"[^'\\\n]", rb"\\.", is_literal=True)
_OUTPUT_QUOTE_FORMS = (_OUTPUT_DOUBLE_QUOTE, _OUTPUT_SINGLE_QUOTE, rules.ESCAPED_DOUBLE_QUOTE)
_KEY_GAP = rb"[ \t]*"
# A bare value after a key: no quote opens it, and it ends at whitespace.
_BARE_KEY_VALUE_REST = rb"[^\s\0]{%d,}" % (rules.VALUE_MIN_CHARS - 1)
_BARE_KEY_VALUE = rb"(?P<bare>[^\s\0\"']" + _BARE_KEY_VALUE_REST + rb")"
# What may stand in front of a key that opens its line: indentation, a shell's
# `export`, or a YAML list item's dash.
_LINE_KEY_LEAD = rb"(?:^|(?<=\0))[ \t]*(?:export[ \t]+|-[ \t]+)?"


def _key_rules() -> tuple[KeyRule, ...]:
    """Compile the rules for a key in any letter case: a quoted key, then a key that opens its line.

    Returns
    -------
    tuple of KeyRule
        One rule per way a key can be quoted, and one for an unquoted key.
    """
    compiled: list[KeyRule] = []
    for form in _OUTPUT_QUOTE_FORMS:
        escaped_mark = re.escape(form.mark)
        quoted_key = escaped_mark + rules.KEY_NAME + escaped_mark + _KEY_GAP + b":" + _KEY_GAP
        pattern = b"(?P<before>" + quoted_key + b")" + _quoted_value(form, 0)
        compiled.append(KeyRule(pattern, (form,)))
    line_key = _LINE_KEY_LEAD + rules.KEY_NAME + _KEY_GAP + b"[:=]" + _KEY_GAP
    value_forms = (_OUTPUT_DOUBLE_QUOTE, _OUTPUT_SINGLE_QUOTE)
    quoted_values = [_quoted_value(form, index) for index, form in enumerate(value_forms)]
    value = b"(?:" + b"|".join(quoted_values + [_BARE_KEY_VALUE]) + b")"
    compiled.append(KeyRule(b"(?P<before>" + line_key + b")" + value, value_forms))
    return tuple(compiled)


# WHAT EVERY NAME RULE NEEDS, looked for once per run of lines before any of
# them runs: one of a credential's words. A name rule has no literal for the
# pattern engine to search for, so it is slow, and a plain substring test is
# not. Ordinary output holds none of the words, and skips every name rule. The
# needles are the table's own words, so a word added there is looked for here.
#
# PAT is too short to look for alone (`path`), so it is looked for with what
# must follow it: the `=` of an assignment, or after a key, the key's closing
# quote, the gap, or the separator.
_ASSIGNMENT_NEEDLES = (*rules.CREDENTIAL_WORDS, rules.PAT_WORD + b"=")
_AFTER_A_KEY = (b'"', b"'", b"\\", b" ", b"\t", b":", b"=")
_KEY_NEEDLES = (
    *(word.lower() for word in rules.KEY_WORDS),
    *(rules.PAT_WORD.lower() + follower for follower in _AFTER_A_KEY),
)


def _may_hold_an_assignment(text: bytes) -> bool:
    """Tell whether a name in capitals could match in the text: one of their words stands in it."""
    return any(needle in text for needle in _ASSIGNMENT_NEEDLES)


def _may_hold_a_key(text: bytes) -> bool:
    """Tell whether a key could match in the text: one of their words stands in it, in any letter case."""
    lowered = text.lower()
    return any(needle in lowered for needle in _KEY_NEEDLES)


# A key's header with nothing after it on its line: the key's body follows on
# the lines below, as in a key file.
_KEY_HEADER_ENDS_LINE = re.compile(rules.PRIVATE_KEY_BEGIN + rb"[ \t\r]*$", re.MULTILINE)
# What may stand in front of a key's line is the table's: indentation, the
# marks of a quote, and the line number a tool may have printed
# (rules.KEY_LINE_LEAD, which reads one way). Each line below is matched whole,
# so two runs of blanks side by side in one of these would cost the square of a
# line of blanks.
_LINE_END = rb"[ \t\r]*\n?"
# One line of a key's body: base64 and nothing else.
_KEY_BODY_LINE = re.compile(rules.KEY_LINE_LEAD + rb"[A-Za-z0-9+/=]+" + _LINE_END)
# A key in the old encrypted PEM format (RFC 1421) has two header lines and a
# blank one between its BEGIN line and its body.
_KEY_ENCRYPTION_HEADER_LINE = re.compile(
    rules.KEY_LINE_LEAD + rb"(?:Proc-Type|DEK-Info):[ \t]*[A-Za-z0-9,-]+" + _LINE_END
)
# A PGP key's header with nothing after it on its line. Armor header lines
# (`Version: ...`), or none, and a blank line stand between it and the body.
_PGP_KEY_HEADER_ENDS_LINE = re.compile(rules.PGP_KEY_HEADER_END + rb"[ \t\r]*$", re.MULTILINE)
_PGP_ARMOR_HEADER_LINE = re.compile(rules.KEY_LINE_LEAD + rules.PGP_ARMOR_HEADER_NAME + rb"[^\n]*\n?")
# A blank line: a line number or none, and nothing but blanks and the marks of a
# quote. These are one run up to the line's end, so it takes the number without
# the lead around it.
_BLANK_LINE_END = rb"[\r" + rules.LEAD_CHARS + rb"]*\n?"
_BLANK_LINE = re.compile(rb"(?:" + rules.LEAD_CHAR + rb"*" + rules.LINE_NUMBER + rb")?" + _BLANK_LINE_END)


class StreamRedactor:
    """Redacts a stream handed over as runs of whole lines, in order.

    It remembers between runs whether the last line opened a private key
    whose body is still arriving. The shape rule cuts the header's own line
    after the header; the lines of base64 below it are dropped here, up to the
    first line that is not base64 (the END line, in a whole key). A line of
    one word right under a bare header is taken for a key's line too. A key in
    the old encrypted PEM format loses its two header lines and the blank line
    under them as well: its body is encrypted under a passphrase that can be
    searched for, so it goes like any other. A PGP key loses its armor header
    lines, if it has any, and the one blank line above its body.

    Parameters
    ----------
    shapes_only : bool
        Leave out every name rule.
    """

    def __init__(self, shapes_only: bool = False) -> None:
        self._shape_rules = rules.shape_rules(rules.Place.PIPE)
        self._assignment_rules: tuple[AssignmentRule, ...] = () if shapes_only else _assignment_rules()
        self._key_rules: tuple[KeyRule, ...] = () if shapes_only else _key_rules()
        self._is_inside_private_key = False
        self._is_under_an_encryption_header = False
        self._is_above_a_pgp_key_body = False

    def redact(self, lines: bytes) -> bytes:
        """Redact a run of whole lines.

        Parameters
        ----------
        lines : bytes
            Lines, each ending in a newline but perhaps the stream's last.

        Returns
        -------
        bytes
            The same lines with every credential replaced, and without the
            body lines of a private key.
        """
        if not self._is_inside_private_key and not _KEY_HEADER_ENDS_LINE.search(lines):
            return self._apply_rules(lines)
        return b"".join(self._redact_line(line) for line in _split_keeping_newlines(lines))

    def _apply_rules(self, text: bytes) -> bytes:
        """Run every rule over the text, in order: shapes, then names in capitals, then keys."""
        for shape_rule in self._shape_rules:
            text = shape_rule.pattern.sub(shape_rule.replacement, text)
        if self._assignment_rules and _may_hold_an_assignment(text):
            for assignment_rule in self._assignment_rules:
                text = assignment_rule.pattern.sub(assignment_rule.replacement, text)
        if self._key_rules and _may_hold_a_key(text):
            for key_rule in self._key_rules:
                text = key_rule.redact(text)
        return text

    def _redact_line(self, line: bytes) -> bytes:
        """Redact one line, dropping it when it is a line of a private key's body."""
        if self._is_inside_private_key and self._is_a_line_of_the_key(line):
            return b""
        self._is_under_an_encryption_header = False
        self._is_inside_private_key = _KEY_HEADER_ENDS_LINE.search(line) is not None
        self._is_above_a_pgp_key_body = (
            self._is_inside_private_key and _PGP_KEY_HEADER_ENDS_LINE.search(line) is not None
        )
        return self._apply_rules(line)

    def _is_a_line_of_the_key(self, line: bytes) -> bool:
        """Tell whether a line under a key's header belongs to the key, noting an encryption header.

        A blank line belongs to it only right under an encryption header, or
        as the one line between a PGP key's headers and its body: under a
        bare PEM header it ends the key.
        """
        if self._is_above_a_pgp_key_body:
            if _PGP_ARMOR_HEADER_LINE.fullmatch(line):
                return True
            self._is_above_a_pgp_key_body = False
            if _BLANK_LINE.fullmatch(line):
                return True
        was_under_an_encryption_header = self._is_under_an_encryption_header
        self._is_under_an_encryption_header = _KEY_ENCRYPTION_HEADER_LINE.fullmatch(line) is not None
        if self._is_under_an_encryption_header or _KEY_BODY_LINE.fullmatch(line):
            return True
        return was_under_an_encryption_header and _BLANK_LINE.fullmatch(line) is not None


def _split_keeping_newlines(text: bytes) -> list[bytes]:
    """Split text into its lines, each with its newline, at `\\n` only.

    `bytes.splitlines` also breaks at a lone `\\r`, which a progress bar
    prints many of inside one line.
    """
    pieces = text.split(b"\n")
    last = pieces.pop()
    lines = [piece + b"\n" for piece in pieces]
    if last:
        lines.append(last)
    return lines


def filter_stream(source: BinaryIO, sink: BinaryIO, redactor: StreamRedactor) -> None:
    """Copy source to sink through the redactor, a run of whole lines at a time.

    Each read's whole lines are redacted, written and flushed before the next
    read, so nothing is held back but the start of a line whose end has not
    arrived. A line longer than one read is gathered piece by piece, which
    costs linear time.

    Parameters
    ----------
    source : BinaryIO
        Where the text comes from; read with `read1`.
    sink : BinaryIO
        Where the redacted text goes.
    redactor : StreamRedactor
        The rules, and what they remember between runs of lines.

    Raises
    ------
    OSError
        When the source cannot be read or the sink cannot be written. A sink
        whose reader has gone raises BrokenPipeError.
    """
    unfinished_line: list[bytes] = []
    while True:
        # read1 is a buffered reader's, which standard input's is; BinaryIO does not declare it.
        piece = source.read1(READ_BYTES)  # type: ignore[attr-defined]
        if not piece:
            break
        line_end = piece.rfind(b"\n")
        if line_end == -1:
            unfinished_line.append(piece)
            continue
        unfinished_line.append(piece[: line_end + 1])
        sink.write(redactor.redact(b"".join(unfinished_line)))
        sink.flush()
        rest = piece[line_end + 1 :]
        unfinished_line = [rest] if rest else []
    if unfinished_line:
        sink.write(redactor.redact(b"".join(unfinished_line)))
    sink.flush()


def _discard_further_output() -> None:
    """Point standard output at the null device, so that nothing more is written to a closed pipe.

    Without it the interpreter flushes standard output once more as it exits,
    and reports the same broken pipe on standard error.
    """
    null_device = os.open(os.devnull, os.O_WRONLY)
    os.dup2(null_device, sys.stdout.fileno())
    os.close(null_device)


def main(arguments: list[str]) -> int:
    """Run the filter.

    One empty argument is the same as none, so a caller may pass a flag that
    is sometimes empty. Any other argument, or a second one, is a usage error:
    `--shapes-only file` would otherwise read standard input and quietly
    ignore the file it was given.

    Parameters
    ----------
    arguments : list of str
        The command line, without the program's name.

    Returns
    -------
    int
        0, 64 for a usage error, 141 when the reader of the output has gone,
        or 130 after an interrupt.
    """
    if len(arguments) > 1:
        sys.stderr.write(USAGE + "\n")
        return EXIT_USAGE
    argument = arguments[0] if arguments else ""
    if argument in HELP_FLAGS:
        sys.stdout.write(HELP)
        return EXIT_OK
    if argument == VERSION_FLAG:
        sys.stdout.write("%s %s\n" % (PROGRAM, __version__))
        return EXIT_OK
    if argument == RULES_FLAG:
        sys.stdout.write("".join(label + "\n" for label in rules.rule_labels()))
        return EXIT_OK
    if argument not in ("", SHAPES_ONLY_FLAG):
        sys.stderr.write(USAGE + "\n")
        return EXIT_USAGE

    redactor = StreamRedactor(shapes_only=argument == SHAPES_ONLY_FLAG)
    try:
        filter_stream(sys.stdin.buffer, sys.stdout.buffer, redactor)
    except BrokenPipeError:
        _discard_further_output()
        return EXIT_BROKEN_PIPE
    except KeyboardInterrupt:
        # Ended by hand in the middle of a pipeline: no traceback over the output.
        _discard_further_output()
        return EXIT_INTERRUPTED
    return EXIT_OK


def run() -> None:
    """Run the filter on this process's command line, and exit with its status."""
    sys.exit(main(sys.argv[1:]))
