"""The rule table: what counts as a credential, and what replaces it.

Both tools read this one table: the filter for a pipe (stream_filter) and the
scrub for files at rest (at_rest). A shape or a name added here reaches both.
Each tool then adds what its place needs: the filter also reads a key in any
letter case, and the scrub leaves a value under VALUE_MIN_CHARS alone, because
what it rewrites cannot be put back.

TWO WAYS TO KNOW A CREDENTIAL, because either alone leaks:

- by SHAPE: a prefix and a length no ordinary text has (`gho_...`,
  `sk-ant-...`). A shape is found anywhere, bare in prose included.
- by NAME: the value of a variable named like a credential (`...TOKEN=`,
  `...SECRET=`, `..._PAT=`). Thirty-two hex characters are a secret after
  `MESSAGING_TOKEN=` and a checksum everywhere else, so only the name can say.

WHERE THE TEXT IS READ decides where a value ends, so a shape may be written
twice (Place):

- IN A PIPE whitespace is real, and a value ends at it.
- AT REST, in a transcript, each line is a JSON record and the text sits
  inside a JSON string. A newline there is the two characters backslash-n,
  and a value ends at a quote or a backslash as well. A rule that ran on to
  the next real space would swallow the rest of the record.

A replacement is `<REDACTED:label>`. It holds no quote and no backslash, so a
JSON string that held the credential is still a JSON string. A second pass
over redacted text changes nothing: at rest no rule matches a marker, and in
a pipe a rule that does writes the same marker back.
"""

from __future__ import annotations

import enum
import functools
import re
from typing import NamedTuple

MARKER_PREFIX = b"<REDACTED:"
MARKER_SUFFIX = b">"

# The label every name rule replaces with. A shape's label names the shape.
NAME_LABEL = "by-name"

# The named groups a pattern uses for the text it keeps around the value.
KEPT_BEFORE_GROUP = "before"
KEPT_AFTER_GROUP = "after"


def marker(label: str) -> bytes:
    """Spell the replacement for a rule.

    Parameters
    ----------
    label : str
        The rule's label, such as `github-token`.

    Returns
    -------
    bytes
        `<REDACTED:label>`.
    """
    return MARKER_PREFIX + label.encode() + MARKER_SUFFIX


NAME_MARKER = marker(NAME_LABEL)


class Place(enum.Enum):
    """Where text is read, which decides where a value ends."""

    PIPE = "in a pipe"
    AT_REST = "at rest"


class KeySteps(NamedTuple):
    """How a private key's form at rest goes on from the lines its rule's pattern read (KEY_LINES_PER_STEP)."""

    # At most KEY_LINES_PER_STEP more of the key's lines, tried where the last step ended.
    more_lines: re.Pattern[bytes]
    # What must follow the key's last line. It may take the last of the key, and keep a group `after`.
    ending: re.Pattern[bytes]


class Rule(NamedTuple):
    """A compiled rule: its label, its pattern, and the template that replaces a match."""

    label: str
    pattern: re.Pattern[bytes]
    replacement: bytes
    # Only for a form of private-key at rest, which is read in steps (key_steps). The pattern is
    # then the form's opening: the header, what is kept, and the key's first lines.
    key_steps: KeySteps | None = None


def compile_rule(label: str, pattern: bytes, flags: int = 0) -> Rule:
    """Compile a pattern into a rule that keeps its `before` and `after` groups.

    A pattern names what it keeps: `(?P<before>...)` stays in front of the
    marker and `(?P<after>...)` behind it, so a redacted line still reads as
    what it was. Everything else the pattern matches is the value.

    Parameters
    ----------
    label : str
        The rule's label, which goes into the marker.
    pattern : bytes
        The regular expression's source.
    flags : int, optional
        Flags for `re.compile`.

    Returns
    -------
    Rule
        The compiled rule.
    """
    compiled = re.compile(pattern, flags)
    kept_before = rb"\g<%s>" % KEPT_BEFORE_GROUP.encode() if KEPT_BEFORE_GROUP in compiled.groupindex else b""
    kept_after = rb"\g<%s>" % KEPT_AFTER_GROUP.encode() if KEPT_AFTER_GROUP in compiled.groupindex else b""
    return Rule(label, compiled, kept_before + marker(label) + kept_after)


class KeyForm(NamedTuple):
    """One form of private-key at rest, as the sources of the three patterns its steps are read with.

    See KEY_LINES_PER_STEP for why a key is read in steps, and key_steps for how.
    """

    # The header, what is kept of it (group `before`), and the key's first lines.
    opening: bytes
    # More of the key's lines, from where the last step ended.
    more_lines: bytes
    # What must follow the key's last line.
    ending: bytes


def compile_key_rule(label: str, form: KeyForm) -> Rule:
    """Compile a form of private-key at rest into a rule that is read in steps.

    Parameters
    ----------
    label : str
        The rule's label, which goes into the marker.
    form : KeyForm
        The sources of the form's three patterns.

    Returns
    -------
    Rule
        The rule: its pattern is the form's opening, its template keeps the
        opening's `before` group, and its key_steps hold the other two patterns.
    """
    opening_rule = compile_rule(label, form.opening)
    return opening_rule._replace(key_steps=KeySteps(re.compile(form.more_lines), re.compile(form.ending)))


class Shape(NamedTuple):
    """One credential shape: its label, and its pattern in each place it is read."""

    label: str
    in_a_pipe: bytes
    # None when the pattern is the same in both places. A KeyForm for a shape read in steps there.
    at_rest: bytes | KeyForm | None = None

    def rule_for(self, place: Place) -> Rule:
        """Compile the shape's rule for a place.

        Parameters
        ----------
        place : Place
            Where the text is read.

        Returns
        -------
        Rule
            The compiled rule: one read in steps, for a KeyForm at rest.
        """
        if place is not Place.AT_REST or self.at_rest is None:
            return compile_rule(self.label, self.in_a_pipe)
        if isinstance(self.at_rest, KeyForm):
            return compile_key_rule(self.label, self.at_rest)
        return compile_rule(self.label, self.at_rest)


# Whitespace inside a line. A pipe's rules run over many lines at a time, so no
# class in them may match a newline: a rule that did could join two lines.
LINE_SPACE = rb"[ \t\r\f\v]"


def run_of_units(plain_char: bytes, escape: bytes, at_least: int = 0) -> bytes:
    """Build the pattern for a run of units, each a plain character or an escape, read in constant memory.

    MEMORY. Python's regex engine runs a repeat of one character by counting,
    and keeps nothing per character. A repeat of anything else, an alternation
    among them, keeps state for every turn until the whole match ends. Written
    as `(?:<plain>|<escape>)*`, a run cost 150 to 230 bytes of memory for each
    byte of it, and one line of a 10 MB quoted run took 1.5 to 2.5 GB. Written
    as plain characters with an escape now and then,
    `<plain>*(?:<escape><plain>*)*`, the only repeat with state turns once for
    each escape. A run of plain characters costs nothing, and a run of nothing
    but escapes what it did or less: 38 to about 120 bytes for each byte, by
    the quoting and the kind of file.

    THE SAME TEXT IS MATCHED, on two conditions: plain_char matches one byte,
    and every match of escape opens with a byte plain_char does not match and
    has one length. Then a text is made of units in one way only, and the
    engine tries a run's possible ends in the same order either way: every
    end between two units, the longest first, then one unit shorter. So what
    follows the run is tried at the same places in the same order, and the
    pattern built around it matches what it matched before. The units required
    first are a fixed count of the old repeat, which keeps state for that many
    turns and no more. A lookahead for them would let the run end inside them.

    Parameters
    ----------
    plain_char : bytes
        A class that matches one byte, none of which opens an escape.
    escape : bytes
        One escape, such as `\\\\.`, of one length, opening with a byte
        plain_char does not match.
    at_least : int, optional
        How many units the run must hold.

    Returns
    -------
    bytes
        The pattern's source.
    """
    unit = b"(?:" + plain_char + b"|" + escape + b")"
    required_units = unit + b"{%d}" % at_least if at_least else b""
    return required_units + plain_char + b"*(?:" + escape + plain_char + b"*)*"


# A PEM key's first and last line, or an armored PGP private key's, which end in
# one word more. A PGP public key's and a signature's hold no `PRIVATE KEY`.
#
# WHAT THE LABEL SAYS OF THE KEY'S TYPE, in front of `PRIVATE KEY`: nothing, or
# capitals, digits and spaces (`RSA`, `ED25519`, `NEBULA ECDSA P256`), and single
# hyphens between them (`ML-DSA-65`). No two hyphens in a row: a type that could
# read the five that open the next header would be read again from every header
# of a line of them, the square of its length. Each hyphen keeps state in the
# regex engine, so their count is bounded.
KEY_TYPE_HYPHENS_MAX = 8
_KEY_TYPE = rb"[A-Z0-9 ]*(?:-[A-Z0-9 ]+){0,%d}" % KEY_TYPE_HYPHENS_MAX
PRIVATE_KEY_BEGIN = rb"-----BEGIN " + _KEY_TYPE + rb"PRIVATE KEY(?: BLOCK)?-----"
PRIVATE_KEY_END = rb"-----END " + _KEY_TYPE + rb"PRIVATE KEY(?: BLOCK)?-----"
# A KEY QUOTED IN A REPLY has `> ` in front of every line, its blank line among
# them, once for each reply it was quoted in (`> > `, `>> `). So what may stand
# in front of a key's line, and make up its blank line, is blanks and quote
# marks, in any order: one class, so that a lead still reads one way. A mark is
# no character of base64, so a line of a key's body is never taken for a lead.
# Another prefix (`# `, `// `) is not read.
QUOTE_MARK = rb">"
LEAD_CHARS = rb" \t" + QUOTE_MARK
LEAD_CHAR = rb"[" + LEAD_CHARS + rb"]"
# WHAT STANDS ABOVE A PGP KEY'S BODY: armor headers (`Version: ...`), or none,
# then a blank line (RFC 9580, section 6.2). Only a PGP key has them: under a
# PEM key's header a blank line ends the key. Each form below reads them right
# after PRIVATE_KEY_BEGIN, so a look behind says which of the two it matched.
# The names read are the five RFC 4880 lists (section 6.2); RFC 9580 lists the
# same without MessageID. Under a line of another name the key is not found.
#
# At rest they are kept, and the marker follows them. Each is read in one way
# only: a header's text runs to its line end and takes the blanks there, and
# the blank line's own blanks are left to the lead of the body's first line.
# Read two ways, a header under which no key stands would cost the square of
# its length, and several such lines a power of it.
PGP_KEY_HEADER_END = rb"PRIVATE KEY BLOCK-----"
_AFTER_A_PGP_HEADER = rb"(?<=" + PGP_KEY_HEADER_END + rb")"
PGP_ARMOR_HEADER_NAME = rb"(?:Version|Comment|MessageID|Hash|Charset):"
# Each header line read keeps state in the regex engine, so their count is bounded.
PGP_ARMOR_HEADERS_MAX = 16
_BASE64_RUN = rb"[A-Za-z0-9+/=]+"
# A KEY'S LINES ARE READ KEY_LINES_PER_STEP AT A STEP, in every form at rest,
# and a form goes on step after step until the key ends: a key keeps no line
# for being long. Each turn of the repeat that reads a line keeps state until
# its match ends, some 300 bytes for each byte of a line two bytes long, and a
# transcript record is not bounded by a block: a header followed by 2 MiB of
# such lines, read in one match, would cost some 600 MB. So a form is three
# patterns (KeyForm). Its opening reads the header and the key's first lines.
# Its more_lines reads further lines from where the last step ended, as often
# as it matches. Its ending reads what must follow the last line. No match
# reads more than KEY_LINES_PER_STEP lines, and each lets its state go before
# the next begins, so a key of any length costs the memory of one step
# (key_steps, which also says why the steps read what one pattern with no
# bound on its repeat would).
#
# A 16384-bit RSA key is about 200 lines of 64: one step. An armored PGP key
# holds its subkeys too, the secret ones last: with one user id and no one
# else's signature, an RSA-4096 key with four subkeys is 262 lines and with
# five 324, and each signature or user id adds to it. v0.1.4 read one step of
# a key and no more: a longer key kept its later lines at rest.
KEY_LINES_PER_STEP = 256
# The arrow some file-reading tools print after a line number, as bytes.
LINE_NUMBER_ARROW = "\N{RIGHTWARDS ARROW}".encode()

# A KEY INSIDE A JSON STRING, line by line. A key reaches a transcript the way
# a tool printed it, so each of its lines may open with a line number (and the
# tab or the arrow after it) or with indentation, and may end in `\r\n`. A
# line counts as a key's only when base64 runs to its end: to an escaped line
# end or quote, or to where its real line ends, with a `\r` there or without.
# Words after a quoted header are left alone, and so is a line number, whose
# digits are base64's too but end at a tab or an arrow.
#
# The real line's end is `$` read for every line (`(?m:$)`). A bare `$` is the
# end of the text the pattern was handed, which is a block of the file: a key
# cut off after a line of base64 would be replaced as the last line of its
# block and left anywhere else.
#
# The indentation in front of a line number, and after it, is spaces, the marks
# of a quote (LEAD_CHAR) and escaped tabs, read as a run of units (run_of_units):
# a space or a mark costs no memory, and an escaped tab, an escape, about 76
# bytes for each byte of a run of them.
#
# A LINE MAY END IN BLANKS, spaces and escaped tabs, before its line end: a
# key pasted from an editor, or a YAML block. Each line's blanks are read in
# front of the next line's lead, and the last line's are left where they are.
# Without them an escaped tab at the end of the header's line, or any blank at
# the end of a key's line, ended the key there: at its first line, the whole
# key stayed on disk. A blank and a line end cannot be read as each other, so
# a line still reads one way.
#
# The escaped tabs are bounded, JSON_LINE_END_TABS_MAX at a line's end, where
# the spaces are not: an escape costs memory for each one in a run, so an
# unbounded run of them would cost memory for its length.
# The bound keeps a line's end at a cost that does not grow; a line that ends
# in more escaped tabs than that is not read as a key's.
JSON_LINE_END_TABS_MAX = 8
_JSON_NEWLINE = rb"(?:\\r)?\\n"
_JSON_LEAD_CHAR = rb"[ " + QUOTE_MARK + rb"]"
_JSON_INDENTATION = run_of_units(_JSON_LEAD_CHAR, rb"\\t")
_JSON_LINE_NUMBER = rb"(?:" + _JSON_INDENTATION + rb"[0-9]+(?:\\t|" + LINE_NUMBER_ARROW + rb"|\\u2192))?"
_JSON_BLANKS = rb"[ ]*(?:\\t[ ]*){0,%d}" % JSON_LINE_END_TABS_MAX
_JSON_LINE_END = rb"(?:\\[nr\"]|\"|\r?(?m:$))"
_JSON_LINE_LEAD = _JSON_BLANKS + _JSON_NEWLINE + _JSON_LINE_NUMBER + _JSON_INDENTATION
# A LINE NUMBER IS NOT A KEY'S LINE: a line read with no number may not be
# digits followed by a number's tab or arrow. Otherwise an empty line of a
# numbered listing (`     3\t`, then the line end) reads as a line of one
# word that ends in a blank, and a header with no key under it loses the
# lines of one word that follow.
_JSON_NOT_A_LINE_NUMBER = rb"(?![0-9]+(?:\\t|" + LINE_NUMBER_ARROW + rb"|\\u2192))"
_JSON_KEY_LINE = (
    _JSON_LINE_LEAD + _JSON_NOT_A_LINE_NUMBER + _BASE64_RUN + rb"(?=" + _JSON_BLANKS + _JSON_LINE_END + rb")"
)
# A KEY AN EARLIER VERSION PARTLY REPLACED: v0.1.3 ended a key in a transcript
# at the first line that ended in a blank, and v0.1.4 at its 256th line. Each
# put its marker right after the header and left the lines from there on. The
# transcript form reads such a marker as part of the key, so the next full read
# takes the rest. A marker with no key line after it is left as it is, so the
# output stays a fixed point.
# The whole text form reads the marker too: see _TEXT_EARLIER_PRIVATE_KEY_MARKER.
_EARLIER_PRIVATE_KEY_MARKER = re.escape(marker("private-key"))

# What stands above a PGP key's body, inside a JSON string. An escape in a
# header's text costs memory, so a text holds a bounded number of them: a quote,
# a backslash, or a character outside ASCII spelled `\u00e9`.
JSON_PGP_ARMOR_HEADER_ESCAPES_MAX = 64
_JSON_PGP_ARMOR_HEADER_TEXT = rb'[^"\\\n]*(?:\\[^nr\n][^"\\\n]*){0,%d}' % JSON_PGP_ARMOR_HEADER_ESCAPES_MAX
# The marks of a quoted blank line, with what indents them, up to the last one: the blanks after it
# are the next lead's. An escaped tab may stand in front of a mark here as on any other line.
_JSON_BLANK_LINE_MARKS = rb"(?:" + _JSON_INDENTATION + QUOTE_MARK + rb")?"
_JSON_PGP_ARMOR = (
    rb"(?:"
    + _AFTER_A_PGP_HEADER
    + _JSON_BLANKS
    + _JSON_NEWLINE
    + _JSON_LINE_NUMBER
    + rb"(?:"
    + _JSON_INDENTATION
    + PGP_ARMOR_HEADER_NAME
    + _JSON_PGP_ARMOR_HEADER_TEXT
    + _JSON_NEWLINE
    + _JSON_LINE_NUMBER
    + rb"){0,%d}" % PGP_ARMOR_HEADERS_MAX
    + _JSON_BLANK_LINE_MARKS
    + rb")?"
)

# What may open a URL: a scheme of bounded length, so that a long run of
# letters costs no more than its length. It is one first character, up to
# URL_SCHEME_MAX_LATER_CHARS later ones, then URL_SCHEME_END.
URL_SCHEME_FIRST_CHAR = rb"[A-Za-z]"
URL_SCHEME_LATER_CHAR = rb"[A-Za-z0-9+.-]"
URL_SCHEME_MAX_LATER_CHARS = 31
URL_SCHEME_END = b"://"
_URL_SCHEME = (
    URL_SCHEME_FIRST_CHAR + URL_SCHEME_LATER_CHAR + b"{0,%d}" % URL_SCHEME_MAX_LATER_CHARS + re.escape(URL_SCHEME_END)
)
# What follows a scheme in url-password at rest: the user with its colon, the
# password, and the `@` that ends it. The rule and URL_PASSWORD_ENDING_AT_REST
# are both built from these, so neither can change without the other.
_URL_USER_AT_REST = rb'[^:@/\s"\\]*:'
_URL_PASSWORD_AT_REST = rb'[^@/\s"\\<]+'
_URL_PASSWORD_END = rb"@"
# The label of the one shape that reads a URL.
URL_SHAPE_LABEL = "url-password"
# THE ENDING of url-password at rest, from the scheme's `://` on. Every match
# of the rule holds a match of it, and it starts with a fixed string, so a
# search can go from one `://` to the next and try the rule only there
# (anchored). The rule itself starts with a class, any letter, and run over a
# block it makes the regex engine try a match at every byte.
URL_PASSWORD_ENDING_AT_REST = re.escape(URL_SCHEME_END) + _URL_USER_AT_REST + _URL_PASSWORD_AT_REST + _URL_PASSWORD_END

# A TOKEN STANDS ALONE: what follows a key of a fixed length is none of the
# characters a key or base64 holds. Read with no such end, `AIza` and 35
# characters would be found inside a longer identifier, or a run of base64 (an
# image in a transcript holds megabytes of it), and cut there.
_ENDS_A_TOKEN = rb"(?![A-Za-z0-9_+/=-])"
_BASE64URL_CHAR = rb"[A-Za-z0-9_-]"

# A JWT IS THREE PARTS OF BASE64URL JOINED BY DOTS, the first two each a JSON
# object, so each opens with `eyJ` (the base64 of `{"`). The signature has a
# floor: an unsigned token, or a file's extension after a header and a payload
# (`.json`), is left alone. Each part's floor counts the characters after `eyJ`
# that the shortest object, `{"a":1}`, has.
#
# A PART IS READ FROM THE START OF ITS RUN. `eyJ` is base64url itself, so in a
# run of base64url each `eyJ` would open a try that read to the run's end and
# failed there for want of the dot: the square of the run's length. So an
# `eyJ` with a base64url character before it opens no JWT, unless that
# character ends an escape (`\n`, `\t`, `\r`), as at a line's start inside a
# JSON string. The look behind follows the fixed string, which the regex
# engine still looks for first.
_JWT_OBJECT_START = rb"eyJ"
_JWT_PART_MIN_CHARS = 7
_JWT_SIGNATURE_MIN_CHARS = 16
_JWT_OPENS_A_RUN = rb"(?:(?<!" + _BASE64URL_CHAR + _JWT_OBJECT_START + rb")|(?<=\\[nrt]" + _JWT_OBJECT_START + rb"))"
_JWT_PART_TAIL = _BASE64URL_CHAR + rb"{%d,}" % _JWT_PART_MIN_CHARS
_JWT = (
    _JWT_OBJECT_START
    + _JWT_OPENS_A_RUN
    + _JWT_PART_TAIL
    + rb"\."
    + _JWT_OBJECT_START
    + _JWT_PART_TAIL
    + rb"\."
    + _BASE64URL_CHAR
    + rb"{%d,}" % _JWT_SIGNATURE_MIN_CHARS
)

# HTTP BASIC: the base64 of `user:password` after `Authorization: Basic`, as
# curl -v and a request log print it. The header's name and the scheme are
# kept; a header in lower case, as HTTP/2 prints it, is read too, and so is
# `Proxy-Authorization`. Prose has the same words, so the value must look like
# what a client sends: whole groups of four, the last of which may end in `=`
# padding, at least BASIC_AUTH_MIN_CHARS long not counting a group so padded,
# with a capital, a digit, `+` or `/` in it, and nothing after it that base64
# or a plain `user:password` holds. A word in lower case, `Authentication`,
# `<base64>` and `username:password` all stay. A user and a password of seven
# bytes or fewer together pass.
#
# THE PATTERN OPENS AT `uthorization:`, a fixed string, and a look behind it
# reads the `A` or `a` in front: a pattern that opened with the class `[Aa]`
# made the regex engine stop at every `a` of a block, and cost six to eight
# times as much. The letter stays outside the match, so it is kept as the
# rest of the header's words are.
BASIC_AUTH_MIN_CHARS = 12
_BASIC_AUTH_HEADER_TAIL = rb"uthorization:"
_BASIC_AUTH_VALUE = (
    rb"(?=[A-Za-z0-9+/]*[A-Z0-9+/])"
    + rb"(?:[A-Za-z0-9+/]{4}){%d,}" % (BASIC_AUTH_MIN_CHARS // 4)
    + rb"(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"
    + rb"(?![A-Za-z0-9+/=_:-])"
)


def _basic_auth(space: bytes) -> bytes:
    """Build the pattern of basic-auth for a place, given the blanks a header may hold there.

    Parameters
    ----------
    space : bytes
        A class of one blank: LINE_SPACE in a pipe, a space or a tab at rest.

    Returns
    -------
    bytes
        The pattern's source, which keeps the header's words in group `before`.
    """
    header = _BASIC_AUTH_HEADER_TAIL + rb"(?<=[Aa]" + _BASIC_AUTH_HEADER_TAIL + rb")"
    return rb"(?P<before>" + header + space + rb"*[Bb]asic" + space + rb"+)" + _BASIC_AUTH_VALUE


# The form of private-key inside a JSON string, read in steps. The ending can
# match nothing, for a key cut off before its END line.
_JSON_KEY_LINES_OF_A_STEP = rb"(?:" + _JSON_KEY_LINE + rb"){1,%d}" % KEY_LINES_PER_STEP
JSON_PRIVATE_KEY_FORM = KeyForm(
    opening=(
        rb"(?P<before>"
        + PRIVATE_KEY_BEGIN
        + _JSON_PGP_ARMOR
        + rb")"
        + rb"(?:"
        + _EARLIER_PRIVATE_KEY_MARKER
        + rb")?"
        + _JSON_KEY_LINES_OF_A_STEP
    ),
    more_lines=_JSON_KEY_LINES_OF_A_STEP,
    ending=rb"(?:" + _JSON_LINE_LEAD + rb"(?P<after>" + PRIVATE_KEY_END + rb"))?",
)

# Longest and most specific first, so a broader pattern cannot take half of a
# narrower one's match.
#
# Where a shape is written twice, the form at rest differs for one of three
# reasons, each forced by the JSON string it sits in:
#
#  1. Whitespace between a key and its value is a space or a tab only. The
#     scrub reads a block of many records at once, and a class that matched a
#     newline would let a rule bridge two of them.
#  2. A value's class also excludes `"` and `\`. In a pipe the whitespace that
#     ends a value is real; inside a JSON string it is an escaped `\n`, and a
#     rule that ran past the closing quote would mangle the record.
#  3. A value's class also excludes `<`, so no rule matches its own marker and
#     a second run counts nothing.
#
# saml-request and vpn-auth-challenge are not bearer credentials. A SAML
# AuthnRequest names the identity provider, the service provider and the local
# endpoint, which is what a phishing payload is built from; the AWS Client VPN
# challenge (`CRV1:...`) carries a session identifier. Both appear bare in a
# log line or a URL, so no name rule can reach them. `CRV1:` is the whole
# anchor: clients differ in what they print in front of it.
#
# private-key differs most. In a pipe the header's line is cut after the
# header, and the filter then drops the lines of base64 that follow
# (stream_filter). At rest the same cut would run to the end of the JSON
# record and take its closing quote, so there the body is matched as what a
# key inside a JSON string is: lines of base64 after escaped newlines
# (_JSON_KEY_LINE), up to the END marker, which is kept. At least one line is
# required: without it a header quoted in prose would gain a marker. It is
# read in steps (JSON_PRIVATE_KEY_FORM, KEY_LINES_PER_STEP).
#
# url-password takes any scheme. A database's address
# (`postgres://app:password@host/db`) is the one credential in an environment
# that no name rule reaches, and the user in front of the colon may be empty
# (`redis://:password@host`).
SHAPES: tuple[Shape, ...] = (
    Shape("github-token", rb"gh[pousr]_[A-Za-z0-9]{30,}"),
    Shape("github-pat", rb"github_pat_[A-Za-z0-9_]{20,}"),
    Shape("anthropic-key", rb"sk-ant-[A-Za-z0-9_-]{20,}"),
    Shape("slack-token", rb"xox[baprse]-[A-Za-z0-9-]{10,}"),
    Shape("aws-access-key-id", rb"AKIA[0-9A-Z]{16}"),
    Shape("aws-temp-key-id", rb"ASIA[0-9A-Z]{16}"),
    Shape(
        "aws-secret",
        in_a_pipe=rb"(?P<before>aws_secret_access_key" + LINE_SPACE + rb"*=" + LINE_SPACE + rb"*)[A-Za-z0-9/+=]{30,}",
        at_rest=rb"(?P<before>aws_secret_access_key[ \t]*=[ \t]*)[A-Za-z0-9/+=]{30,}",
    ),
    Shape("gitlab-pat", rb"glpat-[A-Za-z0-9_-]{20,}"),
    Shape("notion-token", rb"ntn_[A-Za-z0-9]{40,}"),
    Shape("linear-key", rb"lin_api_[A-Za-z0-9]{30,}"),
    # Two entries under one label, each opening with a fixed string: an
    # alternation of the two openings made the regex engine stop at every `s`
    # and `r` of a block.
    Shape("stripe-key", rb"sk_(?:live|test)_[A-Za-z0-9]{16,}"),
    Shape("stripe-key", rb"rk_live_[A-Za-z0-9]{16,}"),
    Shape("openai-key", rb"sk-(?:proj|svcacct)-[A-Za-z0-9_-]{32,}"),
    Shape("google-api-key", rb"AIza" + _BASE64URL_CHAR + rb"{35}" + _ENDS_A_TOKEN),
    Shape("npm-token", rb"npm_[A-Za-z0-9]{36}" + _ENDS_A_TOKEN),
    # Before bearer, so that a JWT after `Bearer` is named for what it is.
    Shape("jwt", _JWT),
    Shape("basic-auth", in_a_pipe=_basic_auth(LINE_SPACE), at_rest=_basic_auth(rb"[ \t]")),
    # The floor of 20 keeps a bare `SAMLRequest=` in prose as it is.
    Shape("saml-request", rb"(?P<before>SAMLRequest=)[A-Za-z0-9%+/=_-]{20,}"),
    Shape(
        "vpn-auth-challenge",
        in_a_pipe=rb'(?P<before>CRV1:)[^\s"<]+',
        at_rest=rb'(?P<before>CRV1:)[^\s"\\<]+',
    ),
    Shape(
        "bearer",
        in_a_pipe=rb"(?P<before>[Bb]earer" + LINE_SPACE + rb"+)[A-Za-z0-9._~+/-]{20,}=*",
        at_rest=rb"(?P<before>[Bb]earer[ \t]+)[A-Za-z0-9._~+/-]{20,}=*",
    ),
    Shape(
        "private-key",
        in_a_pipe=rb"(?P<before>" + PRIVATE_KEY_BEGIN + rb").*",
        at_rest=JSON_PRIVATE_KEY_FORM,
    ),
    Shape(
        URL_SHAPE_LABEL,
        in_a_pipe=rb"(?P<before>" + _URL_SCHEME + rb"[^:@\s/]*:)[^@\s/]+(?P<after>@)",
        at_rest=(
            rb"(?P<before>"
            + _URL_SCHEME
            + _URL_USER_AT_REST
            + rb")"
            + _URL_PASSWORD_AT_REST
            + rb"(?P<after>"
            + _URL_PASSWORD_END
            + rb")"
        ),
    ),
)

# The form of private-key for a file read as plain text, where a key is what a
# key file holds: the BEGIN line, lines of base64, then the END line. Only a
# whole key matches, its END line required, so a header quoted in prose with
# words after it is left alone. The lines may be indented and end in spaces,
# as in a YAML block scalar or a heredoc, and may each open with a line number,
# as a tool prints a file. The BEGIN and END lines are kept and
# the body becomes one line, indented as its first line was (a YAML block
# would end at a line less indented), so a second run finds `<` where base64
# must start and matches nothing. A key in the old encrypted PEM format
# (Proc-Type and DEK-Info headers) does not match, in this form or the JSON
# one: at rest its body stays, encrypted under its passphrase. The filter
# drops it.
#
# A LEAD READS ONE WAY: blanks and the marks of a quote (LEAD_CHAR), then a
# line number with the same after it, or no number. Written as two runs of
# blanks with an optional number between them, a lead with no number can be
# read as many ways as it has blanks and one more, and a key with no END line
# to stop at made the regex engine try every way for every line: three to the
# power of a key's lines at two spaces of indentation.
#
# The key's lines are read in steps (KEY_LINES_PER_STEP), and the END line is
# looked for once no further line is one of a key's. A key's line is base64 up
# to its line break, blanks before the break allowed, and carries its own look
# ahead for that break, so that a step can end at any line: a line is then a
# key's or an END line, never both, and no END line follows an earlier line
# when none follows the last. In v0.1.4 only the next line's break, or the END
# line's, held a line to that, and the digits of a numbered END line's number
# were read as one more line, then given back. The same lines are taken.
#
# A KEY THE SCRUB PARTLY REPLACED in a file read as text: the cut-off form took
# a key's first lines, from a file still being written (or, in v0.1.4, past
# its 256th line), and put its marker on the line under the header. This form
# reads that marker as the key's start, alone on its line or with the rest of
# a line written after the run right after it, so a later read takes the lines
# under it once the key's END line is there, and the key keeps one marker. Only
# this form reads it: it takes only lines of _BASE64_RUN (a word, a path or a
# setting such as PORT=8080 as well as a key's line) that an END line closes,
# as it would have at a first read. So what the cut-off form left after a key's
# last line stays, unless such an END line closes it, and then one more read
# takes it. A marker with no key line under it is left as it is, and the output
# stays a fixed point. The cut-off form does not read the marker: under it,
# each later read would take what follows a key's last line.
LINE_NUMBER = rb"[0-9]+(?:\t|" + LINE_NUMBER_ARROW + rb")"
KEY_LINE_LEAD = LEAD_CHAR + rb"*(?:" + LINE_NUMBER + LEAD_CHAR + rb"*)?"
_TEXT_KEY_LINE_BREAK = rb"[ \t]*\r?\n" + KEY_LINE_LEAD
# What stands above a PGP key's body, across real lines. A quoted blank line's
# marks are read up to the last one: the blanks after it are the line break's.
_TEXT_LINE_NUMBER = rb"(?:" + LEAD_CHAR + rb"*" + LINE_NUMBER + rb")?"
_TEXT_BLANK_LINE_MARKS = rb"(?:" + LEAD_CHAR + rb"*" + QUOTE_MARK + rb")?"
_TEXT_PGP_ARMOR = (
    rb"(?:"
    + _AFTER_A_PGP_HEADER
    + rb"[ \t]*\r?\n"
    + _TEXT_LINE_NUMBER
    + rb"(?:"
    + LEAD_CHAR
    + rb"*"
    + PGP_ARMOR_HEADER_NAME
    + rb"[^\r\n]*\r?\n"
    + _TEXT_LINE_NUMBER
    + rb"){0,%d}" % PGP_ARMOR_HEADERS_MAX
    + _TEXT_BLANK_LINE_MARKS
    + rb")?"
)
_TEXT_EARLIER_PRIVATE_KEY_MARKER = rb"(?:" + _EARLIER_PRIVATE_KEY_MARKER + rb"(?:" + _TEXT_KEY_LINE_BREAK + rb")?)?"
_TEXT_KEY_LINE = _BASE64_RUN + rb"(?=[ \t]*\r?\n)"
_TEXT_KEY_LINE_AFTER_ANOTHER = _TEXT_KEY_LINE_BREAK + _TEXT_KEY_LINE
TEXT_PRIVATE_KEY_FORM = KeyForm(
    opening=(
        rb"(?P<before>"
        + PRIVATE_KEY_BEGIN
        + _TEXT_PGP_ARMOR
        + _TEXT_KEY_LINE_BREAK
        + rb")"
        + _TEXT_EARLIER_PRIVATE_KEY_MARKER
        + _TEXT_KEY_LINE
        + rb"(?:"
        + _TEXT_KEY_LINE_AFTER_ANOTHER
        + rb"){0,%d}" % (KEY_LINES_PER_STEP - 1)
    ),
    more_lines=rb"(?:" + _TEXT_KEY_LINE_AFTER_ANOTHER + rb"){1,%d}" % KEY_LINES_PER_STEP,
    ending=rb"(?=" + _TEXT_KEY_LINE_BREAK + PRIVATE_KEY_END + rb")",
)

# A KEY CUT OFF BEFORE ITS END LINE, in a file read as plain text: output that
# stopped, a file written in part. The whole form above needs the END line and
# leaves such a key whole, so this form runs after it and meets only a key
# that has no END line in its block. With nothing to close it, the key's lines
# are what tell it from a header quoted in prose, and from what follows it.
#
# A key's lines are base64 and nothing else, each as long as the others, 64
# (PEM) to 70 (OpenSSH), but the last, which is shorter and may end in `=`
# padding. So this form takes a first line of at least
# CUT_OFF_KEY_FULL_LINE_CHARS, base64 with no `=`, then more lines as long,
# then at most one more line: either the `=` padding of the line before, or a
# shorter line, base64 with up to two `=` at its end. A header with words
# under it, or a short word, stays. The lines end at the first line that is
# not one of these. One word right under a key's full lines is taken as its
# last line, as the filter takes a word under a header; a second stays, and so
# does a setting (`=` inside a line) or a heredoc's EOF after a short last line.
# A setting with no value (`MODE=`) reads as such a word with its padding. The
# last line is not a line number with its tab or arrow, so that a numbered
# listing's empty line under a key keeps its number, nor a line number's digits
# at the block's end: a numbered listing whose write stopped before a number's
# tab or arrow keeps the digits on their own line under the marker, where the
# whole form reads them as that line's number once the rest is written.
#
# Every line taken is base64 to its end, blanks after it allowed, at a line
# end or the block's end, with a `\r` before the end allowed: a file of `\r\n`
# line ends cut between a line's `\r` and its `\n` (every block but a file's
# last ends in `\n`). A full line is held to that by its own lookahead, which
# also lets the `=` padding of the key's last full line stand before the line's
# end, and the last line by the ending's. The header is kept, the body becomes
# one line indented as its first line was, and what follows the body stays.
# Each lead reads one way, as above, and no full line can be read as part of
# its neighbour: a full line holds no blank, line break or `=`, which is where
# one ends.
#
# The full lines are read in steps (KEY_LINES_PER_STEP). A full line carries
# its lookahead so that a step can end at any of them: the ending then matches
# after every count of full lines, and takes the most. In v0.1.4 the one
# lookahead stood at the pattern's end, and a full line with words after it was
# read, then given back for want of a line end. The same lines are taken.
CUT_OFF_KEY_FULL_LINE_CHARS = 40
_TEXT_LINE_END = rb"[ \t]*(?:\r?\n|\r?\Z)"
_CUT_OFF_KEY_PADDING = rb"={1,2}"
_CUT_OFF_KEY_FULL_LINE_END_AHEAD = rb"(?=(?:" + _CUT_OFF_KEY_PADDING + rb")?" + _TEXT_LINE_END + rb")"
_CUT_OFF_KEY_FULL_LINE = rb"[A-Za-z0-9+/]{%d,}" % CUT_OFF_KEY_FULL_LINE_CHARS + _CUT_OFF_KEY_FULL_LINE_END_AHEAD
_CUT_OFF_KEY_FULL_LINE_AFTER_ANOTHER = _TEXT_KEY_LINE_BREAK + _CUT_OFF_KEY_FULL_LINE
_LINE_NUMBER_OR_ITS_DIGITS_AT_THE_END = rb"[0-9]+(?:\t|" + LINE_NUMBER_ARROW + rb"|\r?\Z)"
_CUT_OFF_KEY_LAST_LINE = rb"(?!" + _LINE_NUMBER_OR_ITS_DIGITS_AT_THE_END + rb")[A-Za-z0-9+/]+={0,2}"
TEXT_CUT_OFF_PRIVATE_KEY_FORM = KeyForm(
    opening=(
        rb"(?P<before>"
        + PRIVATE_KEY_BEGIN
        + _TEXT_PGP_ARMOR
        + _TEXT_KEY_LINE_BREAK
        + rb")"
        + _CUT_OFF_KEY_FULL_LINE
        + rb"(?:"
        + _CUT_OFF_KEY_FULL_LINE_AFTER_ANOTHER
        + rb"){0,%d}" % (KEY_LINES_PER_STEP - 1)
    ),
    more_lines=rb"(?:" + _CUT_OFF_KEY_FULL_LINE_AFTER_ANOTHER + rb"){1,%d}" % KEY_LINES_PER_STEP,
    ending=(
        rb"(?:"
        + _CUT_OFF_KEY_PADDING
        + rb"|"
        + _TEXT_KEY_LINE_BREAK
        + _CUT_OFF_KEY_LAST_LINE
        + rb")?"
        + rb"(?="
        + _TEXT_LINE_END
        + rb")"
    ),
)
PRIVATE_KEY_LABEL = "private-key"


@functools.cache
def shape_rules(place: Place) -> tuple[Rule, ...]:
    """Compile every shape for a place, in the table's order.

    Parameters
    ----------
    place : Place
        Where the text is read.

    Returns
    -------
    tuple of Rule
        One rule per shape.
    """
    return tuple(shape.rule_for(place) for shape in SHAPES)


@functools.cache
def text_shape_rules() -> tuple[Rule, ...]:
    """Compile the shapes for a file at rest that is read as plain text.

    These are the shapes at rest, with the text forms of private-key right
    after the JSON one: the whole key, then a key cut off before its END line.
    The JSON form stays: a source file can hold a key with escaped newlines
    inside a string literal, which only that form matches.

    Returns
    -------
    tuple of Rule
        The rules, in order.
    """
    rules: list[Rule] = []
    for rule in shape_rules(Place.AT_REST):
        rules.append(rule)
        if rule.label == PRIVATE_KEY_LABEL:
            rules.append(compile_key_rule(PRIVATE_KEY_LABEL, TEXT_PRIVATE_KEY_FORM))
            rules.append(compile_key_rule(PRIVATE_KEY_LABEL, TEXT_CUT_OFF_PRIVATE_KEY_FORM))
    return tuple(rules)


# NAMES. A word in the variable's name, never a list of names: a list cannot
# name what the next project calls its secret. The word may be the whole name
# (`PASSWORD=`, `API_KEY=`) or follow a prefix (`DB_PASSWORD=`).
#
# The words are literals, so that a caller can look for one with a plain
# substring test before it runs a name rule.
CREDENTIAL_WORDS: tuple[bytes, ...] = (
    b"TOKEN",
    b"SECRET",
    b"PASSWORD",
    b"PASSWD",
    b"API_KEY",
    b"APIKEY",
    b"CREDENTIAL",
)
PAT_WORD = b"PAT"
# A NAME IS READ FROM THE START OF ITS RUN of name characters, and only when
# that run ends in `=`. Both are settled before any word is looked for, which
# keeps the cost in proportion to the text: a pattern that tried a name at
# every capital would spend the square of the length of a run of capitals
# (base64 of zero bytes, a hex dump) and never finish a large file. It also
# means a name need not follow whitespace: it may follow a quote, an `=` or a
# comma, or the `n` of an escaped newline.
#
# THE WORD IS LOOKED FOR IN A LOOKAHEAD, and the name is then its whole run of
# name characters, taken once. Written as "name characters, a word, name
# characters", the pattern would try each word of the name in turn whenever
# what follows the name does not match, and read the rest of the run again
# from every one of them: a megabyte of one credential word after another,
# before a value no rule takes, would cost the square of its length. The names
# matched are the same either way: a name always runs to its `=`, so it is its
# whole run, and all the word decides is whether there is a name at all.
#
# That rests on two things outside this pattern. Every rule that uses it puts
# an `=` right after it, which no name holds (at_rest, stream_filter). And
# every word is made of name characters, so the lookahead cannot find one past
# the name's end. A rule that followed a name with a name character, or a word
# with another character in it, would need the argument made again.
NAME_CHAR = rb"[A-Z0-9_]"
_NAME_RUN_START = rb"(?<!" + NAME_CHAR + rb")(?=" + NAME_CHAR + rb"*=)"
_HOLDS_A_CREDENTIAL_WORD = rb"(?=" + NAME_CHAR + rb"*(?:" + b"|".join(CREDENTIAL_WORDS) + rb"))"
CREDENTIAL_NAME = _NAME_RUN_START + _HOLDS_A_CREDENTIAL_WORD + NAME_CHAR + rb"*"
# PAT is a rule of its own, and it must end the name. Inside the alternation
# above, the trailing `[A-Z0-9_]*` would absorb what follows it, and
# `SOME_PATH=`, `MY_PATHS=` and `COMPATIBLE=` would all be redacted. Requiring
# PAT right before the `=` excludes all three. It follows an underscore, or is
# the whole name, which read from the start of its run keeps `COMPAT=` out. A
# redactor that mangles ordinary variables is one somebody takes out of the
# pipeline.
PAT_NAME = _NAME_RUN_START + rb"(?:" + NAME_CHAR + rb"*_)?" + PAT_WORD
CREDENTIAL_NAMES: tuple[bytes, ...] = (CREDENTIAL_NAME, PAT_NAME)
# THE WORDS EACH PATTERN OF A NAME MUST HOLD, in the order of CREDENTIAL_NAMES:
# every name a pattern matches holds one of its words. A search can go from
# one word to the next and try the pattern only at the name around it
# (anchored). Both patterns start with a class, any name character, and run
# over a block they make the regex engine try a match at every byte.
CREDENTIAL_NAME_WORDS: tuple[tuple[bytes, ...], ...] = (CREDENTIAL_WORDS, (PAT_WORD,))

# The same names in any letter case, with the separators a key in JSON, YAML,
# TOML or an ini file may hold (`apiKey`, `client-secret`, `aws.secret.key`). A
# key is only ever read right after its opening quote or at the start of its
# line, so a PAT that is the whole key needs no look behind it.
#
# A key that holds a word opens with a letter or a digit (`2fa_token`) and is
# its whole run of key characters, up to the quote or the separator that ends
# it. The word is looked for in a lookahead, as in CREDENTIAL_NAME and for the
# same reason, and on the same two conditions: every rule that uses a key
# follows it with a quote, the backslash of an escaped one, a blank, `:` or
# `=`, none of them a key character (stream_filter), and every word is made of
# key characters.
KEY_WORDS: tuple[bytes, ...] = (*CREDENTIAL_WORDS, b"API-KEY")
_KEY_CHAR = rb"[A-Z0-9_.-]"
_HOLDS_A_KEY_WORD = rb"(?=" + _KEY_CHAR + rb"*(?:" + b"|".join(KEY_WORDS) + rb"))"
KEY_NAME = (
    rb"(?i:" + _HOLDS_A_KEY_WORD + rb"[A-Z0-9]" + _KEY_CHAR + rb"*"
    rb"|(?:[A-Z0-9]" + _KEY_CHAR + rb"*[_-])?" + PAT_WORD + rb")"
)

# A value shorter than this is not a credential, whatever its name suggests:
# `TOKENIZERS_PARALLELISM=false`, `MAX_TOKENS=4096`. Counted in units: a
# character, or one escape.
VALUE_MIN_CHARS = 8


class QuoteForm(NamedTuple):
    """One way a value can be quoted: the quote as the text spells it, and what may stand inside."""

    mark: bytes
    # A unit of the value is one plain character or one escape the quoting
    # allows, and VALUE_MIN_CHARS counts units. The plain character is a class
    # of single bytes; every escape opens with a byte it does not match, as
    # run_of_units requires.
    plain_char: bytes
    escape: bytes
    # Nothing expands inside it, as in a shell's single quotes, so a `$` there
    # opens literal text and not a variable (OPENS_LITERAL_TEXT).
    is_literal: bool

    def value_of_at_least(self, units: int) -> bytes:
        """Build the pattern for a value inside these quotes, of at least the given number of units.

        Parameters
        ----------
        units : int
            How many units the value must hold.

        Returns
        -------
        bytes
            The pattern's source, without the quotes.
        """
        return run_of_units(self.plain_char, self.escape, at_least=units)


# Inside a JSON string an unescaped `"` ENDS the string, so it is never a
# value's quote there: `["MY_TOKEN=",12345678901,"x"]` would otherwise read the
# JSON between two strings as a value. A JSON string escapes every `"` and `\`
# it holds, so a value is read in units: a character that is neither, or an
# escape pair. Never `\"`, which ends the value, and never `\n` or `\r`, which
# end the line the value must close on. Pairs keep the reading aligned, so
# `\\"` at a string's end (an escaped backslash, then the end) is never read
# as a closing `\"`.
ESCAPED_DOUBLE_QUOTE = QuoteForm(rb"\"", rb'[^"\\\n]', rb'\\[^"nr\n]', is_literal=False)
JSON_SINGLE_QUOTE = QuoteForm(b"'", rb"[^'\"\\\n]", rb"\\[^\"nr\n]", is_literal=True)
# In a text file the quotes are real ones. Inside double quotes a backslash
# escapes the next character, an inner \" among them. Inside single quotes
# nothing is escaped, and '\'' is the shell's way to put a ' inside.
TEXT_DOUBLE_QUOTE = QuoteForm(b'"', rb'[^"\\\n]', rb"\\[^\n]", is_literal=False)
TEXT_SINGLE_QUOTE = QuoteForm(b"'", rb"[^'\n]", rb"'\\''", is_literal=True)
JSON_QUOTE_FORMS = (ESCAPED_DOUBLE_QUOTE, JSON_SINGLE_QUOTE)
# The escaped form is in a text file too: a JSON file, or a string literal in source.
TEXT_QUOTE_FORMS = (ESCAPED_DOUBLE_QUOTE, TEXT_DOUBLE_QUOTE, TEXT_SINGLE_QUOTE)

# A value already redacted, a shell variable, or documentation filler. Left
# alone, so that a second pass changes nothing and a shell variable after the
# name stays readable.
_PLACEHOLDER_STARTS = rb"<|\$|\*|x{3,}|your[-_]|REDACTED|\.\.\.|&lt;|%"
PLACEHOLDER = re.compile(rb"^(" + _PLACEHOLDER_STARTS + rb")", re.I)
# Inside single quotes nothing expands, so these openers are literal text, and
# a generated password can open with any of them. A marker is still left
# alone, and so is a value with whitespace in it: `'${{ secrets.X }}'` or
# `'<your token>'` is a template or filler.
OPENS_LITERAL_TEXT = re.compile(rb"^(?:[$*%]|<(?!REDACTED:))")
HOLDS_WHITESPACE = re.compile(rb"\s")
# In a file that may be written back over working code, a value that opens
# with a bracket is code too: a regex class in a grep, a template, a call.
# Elsewhere it is still replaced: a generated password can open with a
# bracket, and a log is never written back.
IN_USE_PLACEHOLDER = re.compile(rb"^(" + _PLACEHOLDER_STARTS + rb"|\[|\{|\()", re.I)


def is_placeholder(value: bytes, quote_form: QuoteForm | None, placeholder: re.Pattern[bytes]) -> bool:
    """Tell whether a named value is a placeholder: a variable, a marker, filler, or code.

    Inside quotes where nothing expands, a value opening with `$`, `*`, `%` or
    `<` and holding no whitespace is literal text, never a placeholder.

    Parameters
    ----------
    value : bytes
        The value, without its quotes.
    quote_form : QuoteForm or None
        The quote around the value; None for a bare value.
    placeholder : re.Pattern of bytes
        PLACEHOLDER, or IN_USE_PLACEHOLDER for a file that may be written back.

    Returns
    -------
    bool
        True when the value is left as it is.
    """
    is_literal_quote = quote_form is not None and quote_form.is_literal
    if is_literal_quote and OPENS_LITERAL_TEXT.match(value) and not HOLDS_WHITESPACE.search(value):
        return False
    return placeholder.match(value) is not None


def bytes_matching(char_class: bytes) -> bytes:
    """List the bytes a character class matches, for a test of one byte without the regex engine.

    Read from the class itself, so that a list of bytes cannot fall behind the
    pattern it stands for.

    Parameters
    ----------
    char_class : bytes
        The source of a pattern that matches one byte, such as NAME_CHAR.

    Returns
    -------
    bytes
        Every byte the class matches, in order.
    """
    return bytes(byte for byte in range(256) if re.fullmatch(char_class, bytes([byte])))


def rule_labels() -> list[str]:
    """List every label a redaction can carry, sorted. What `--rules` prints.

    Derived from the table, never from a second list, so a rule cannot exist
    without being advertised.

    Returns
    -------
    list of str
        The shape labels and the name rules' label.
    """
    return sorted({shape.label for shape in SHAPES} | {NAME_LABEL})
