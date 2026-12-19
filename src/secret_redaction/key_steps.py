"""A private key at rest, read a step at a time: what keeps a long key's cost at one step's.

THE COST THIS BOUNDS. A key's lines are read by a repeat, one turn a line, and
Python's regex engine keeps state for every turn until the whole match ends:
some 300 bytes for each byte of a short line. A transcript record is not
bounded by a block, so one match over a header and 2 MiB of one-letter lines
would cost some 600 MB. A bound on the repeat keeps the cost down and the
key's later lines on disk: a PGP key's last lines are its last secret subkeys.

SO A FORM IS READ IN STEPS (rules.KeyForm). Its opening is searched for as any
rule's pattern is: the header, what is kept of it, and the key's first lines,
rules.KEY_LINES_PER_STEP of them at most. Where that match ends, more_lines is
tried, and again where it ends, until it matches no longer: each is a match of
its own, at most as many lines, whose state the engine lets go before the
next. Then the ending is tried there: what must follow the key's last line.
If it matches, everything from the opening's start to the ending's end is one
replacement, which keeps the opening's `before` group and the ending's `after`
group around the marker. If it does not, the header opens no key of this form,
and the opening is searched for again from the next byte, as the engine would.

WHY THE ANSWER IS THE SAME as one pattern with no bound on the repeat (the
opening with its lines repeated without end, then the ending), substituted
over the whole block:

 1. A step ends where a turn of the repeat ends, and the next step starts
    there with the same turn. A turn reads one whole line and ends at one
    place only, the end of that line's base64: every form's line carries its
    own look ahead for the line's end, and read shorter it would stand in
    front of a base64 character, where no line end is. So what a turn meets
    does not depend on how the turns before it were read, no turn is a part
    of a line that a later failure would give back, and the steps read the
    lines the one repeat would, in the same order.
 2. The engine would take the most lines the repeat can read, and fewer only
    if what follows cannot match after the most. It never needs fewer: each
    form's ending either matches after the most lines, or matches after no
    smaller count.
    - In a transcript the ending can match nothing.
    - The whole text form's ending is the END line, and a line is a key's
      line or an END line, never both: when none follows the last line read,
      none follows an earlier one.
    - The cut-off text form reads a full line only where its line end follows
      it (or the `=` padding and then the line end), so the ending's own look
      for a line end holds after every count.
 3. Matches are taken from left to right, and the search goes on from the end
    of the last replacement, as `sub` does.

The cost in time is in proportion to the block's length: a line is read once
by each form that gets as far as it, and a header whose ending fails is tried
again from its next byte. Before the lines already read are past, a header can
stand only in the text of a PGP key's armor header lines, at most
rules.PGP_ARMOR_HEADERS_MAX of them, and it opens the same lines again. So the
whole text form, the one form whose ending can fail, reads a line at most that
many times and once more.
"""

from __future__ import annotations

from secret_redaction import rules

# How far past a header that opened no key the search for the next one starts.
_PAST_A_FAILED_OPENING_BYTES = 1


def _end_of_key_lines(data: bytes, steps: rules.KeySteps, first_lines_end: int) -> int:
    """Find where a key's lines end, reading on from its first lines a step at a time.

    Parameters
    ----------
    data : bytes
        A block.
    steps : rules.KeySteps
        The form's patterns for the steps after its opening.
    first_lines_end : int
        Where the opening's match ended.

    Returns
    -------
    int
        The end of the last line that is one of the key's.
    """
    lines_end = first_lines_end
    while True:
        more_lines = steps.more_lines.match(data, lines_end)
        if more_lines is None:
            return lines_end
        lines_end = more_lines.end()


def substitute(data: bytes, rule: rules.Rule) -> tuple[bytes, int]:
    """Replace every private key that one form at rest reads in a block, each read in steps.

    Parameters
    ----------
    data : bytes
        A block of a file, cut where its mode cuts.
    rule : rules.Rule
        A rule that is read in steps: a form of private-key at rest.

    Returns
    -------
    tuple of (bytes, int)
        The block with each key replaced, and how many were.

    Raises
    ------
    ValueError
        When the rule is not one that is read in steps.
    """
    steps = rule.key_steps
    if steps is None:
        raise ValueError("the rule %r is not read in steps" % rule.label)
    kept_and_replaced: list[bytes] = []
    replaced_count = 0
    copied_to = 0
    search_from = 0
    while True:
        opening = rule.pattern.search(data, search_from)
        if opening is None:
            break
        ending = steps.ending.match(data, _end_of_key_lines(data, steps, opening.end()))
        if ending is None:
            search_from = opening.start() + _PAST_A_FAILED_OPENING_BYTES
            continue
        kept_after = ending.groupdict().get(rules.KEPT_AFTER_GROUP) or b""
        kept_and_replaced += [data[copied_to : opening.start()], opening.expand(rule.replacement), kept_after]
        replaced_count += 1
        copied_to = search_from = ending.end()
    if not replaced_count:
        return data, 0
    kept_and_replaced.append(data[copied_to:])
    return b"".join(kept_and_replaced), replaced_count
