# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.1.6 - 2026-12-27

### Added

- **Six token shapes passed both tools when printed bare, with no name in front** (#1). Each is
  now a shape in the one rule table, so the filter and the scrub carry it, and both print 22
  labels with `--rules`, from 16:
  - `stripe-key`: `sk_live_`, `sk_test_` or `rk_live_` and 16 or more letters and digits;
  - `openai-key`: `sk-proj-` or `sk-svcacct-` and 32 or more letters, digits, `_` and `-`;
  - `google-api-key`: `AIza` and 35 letters, digits, `_` and `-`;
  - `npm-token`: `npm_` and 36 letters and digits;
  - `jwt`: three parts of base64url joined by dots, the first two opening `eyJ`, the third of 16
    or more. It runs before `bearer`, so a JWT after `Bearer` is labelled `jwt`;
  - `basic-auth`: the base64 after `Authorization: Basic`, in lower case too and after `Proxy-`,
    with the header's words kept.

  A floor or an end keeps prose and identifiers out. A Google key and an npm token must be
  followed by none of their characters or base64's, so a longer identifier or a run of base64 is
  not cut. A Basic value must be whole groups of four, at least 12 characters not counting a last
  group padded with `=`, with a capital, a digit, `+` or `/` in it and no `:` after it, so "Basic
  auth", `Basic Authentication` and `Basic username:password` stay. A JWT is read only from the
  start of its run, or after an escaped line end: tried at every `eyJ`, a megabyte of `eyJ` took
  the filter more than twenty seconds, and it now takes a tenth of one. Each new pattern starts
  with a fixed string, as the search needs: `stripe-key` is two patterns under one label, and
  `basic-auth` opens at `uthorization:` with a look behind for the letter in front. The guide
  lists what each shape still passes: an unsigned JWT, a short Basic value or one after a header
  name in quotes or in capitals, a key glued to the next word, and the Stripe and OpenAI prefixes
  not read. With rows for each shape and its near misses, in a transcript and in a plain text
  file, and for the cost, the filter's table is at 237 checks, from 219, and the scrub's at 467,
  from 445.

### Fixed

- **A private key whose label holds a digit or a hyphen passed both tools whole**:
  `BEGIN ED25519 PRIVATE KEY`, `BEGIN NEBULA ECDSA P256 PRIVATE KEY`, `BEGIN ML-DSA-65 PRIVATE
  KEY`. The rule read a label of capitals and spaces only. It now reads digits too, and up to
  eight single hyphens. A label in lower case, or with a dot or an underscore, is still not read,
  and a public key, a certificate and a signature stay as they are.
- **A private key quoted in a reply, `> ` in front of every line, kept its body.** The filter cut
  the header's line and passed every line under it, and the scrub left the key whole. The `>`
  marks are now read as indentation is, in the filter and in every form of the scrub, for a PGP
  key and a PEM one: once or nested (`> > `, `>> `), with a line number or without, and as the
  whole of a PGP key's blank line. The marks stay on the lines that stay. Another prefix (`# `,
  `// `) is still not read; the guide lists it. As under a header that is not quoted, each line
  of one word under a quoted header is taken for the key's, up to the first line that is not one.
- **The scrub left a private key whole in a transcript when a tab stood in front of its line
  numbers**: `<tab>     1<tab>-----BEGIN …`, or the same behind a quote's mark (`<tab>> `). A
  transcript spells the tab as `\t`, and only spaces and `>` marks were read in front of a line
  number there. The tab is now read too, for a PEM key and a PGP one. The filter and the scrub of
  a plain text file took these keys already. As behind any other line number, each line of one
  word behind such a number, under a header, is now taken for the key's too, up to the first line
  that is not one.

## 0.1.5 - 2026-12-19

### Fixed

- **An armored PGP private key passed both tools whole.** Its header ends in `PRIVATE KEY BLOCK`,
  where a PEM key's ends in `PRIVATE KEY`, and the rule asked for the second only. Both are now
  read, with what stands between a PGP key's header and its body: a blank line, and the
  `Version:`, `Comment:`, `MessageID:`, `Hash:` and `Charset:` lines some writers put above it.
  The filter drops those lines with the body; the scrub keeps them and replaces the body, in a
  transcript and in a plain text file, whole or cut off before its END line. A PGP public key and
  a signature stay as they are, and under a PEM key's header a blank line still ends the key.
- **The scrub left the lines of a private key past its 256th on disk, said "rewritten", and
  recorded the file as read clean.** 0.1.4 bounded the lines a key's forms read, for the memory
  each line costs the regex engine, and sized the bound for a PEM key. An armored PGP key, read
  since the change above, holds every subkey, user id and signature, its secret subkeys last: an
  RSA-4096 key with five subkeys is 324 lines as GnuPG 2.4.8 writes it, and kept its last 68, a
  whole secret subkey in them, in a transcript, a paste and a checkpoint alike. No later run read
  the file until it changed. A form now reads a key 256 lines at a step, each step a match of its
  own whose memory is let go before the next, and goes on until the key ends: a key is taken
  whole in one run, in the memory of one step, as far as its block holds it. A transcript's record
  is read whole. A plain text file is read in blocks of about 1 MiB, as before, so there a key of
  more than some 16,000 lines of 64 still keeps the lines past its block's end, and its file is
  recorded as read clean (the guide lists it with what the scrub misses). Up to there, what 0.1.4
  listed for a long key no longer stays: a plain text key of more than 512 lines, one of more than
  256 whose lines are under 40 characters and whose END line follows, and what the next read used
  to take 256 lines at a time. A key of which 0.1.4 took the first 256 lines keeps its marker and
  loses the rest at this version's first run, which reads every file again: always in a
  transcript, and in a plain text file only when its END line follows them, as a key cut off
  before its END line is not read from its marker on. What a key of 256 lines or fewer loses is
  unchanged:
  60,000 generated texts of up to 256 lines give the same output and counts as before in each of
  the scrub's three ways of reading a file. Those, and 2,500 more whose keys are one to three steps
  long, give what the forms give as one pattern each with the bound lifted, on Python 3.10 and
  3.14.

## 0.1.4 - 2026-12-05

### Fixed

- **In a transcript, a private key whose lines end in blanks stayed on disk.** The scrub read a
  key's line only when its base64 ran straight to the line's end. A space or an escaped tab at
  the end of a key's line, or an escaped tab at the end of its header's, ended the key there: at
  the header's line or the key's first line the rule matched no line and the whole key stayed,
  END line or not; at a later line the key stayed from there on. Each line's blanks are now read
  in front of the next line's lead, in the transcript form and in the end line it may have: any
  spaces, and up to eight escaped tabs, since each escaped tab costs the regex engine memory.
  A key that 0.1.3 or earlier replaced only up to such a line kept its marker right after the
  header and its lines from there on. That marker is now read as part of the key, so the first
  run of this version, which reads every file again, takes the rest. A line number alone, as on
  a numbered listing's empty line, is not read as a key's line.
- **In a plain text file, a private key cut off before its END line stayed whole.** The text
  form of the rule needs the END line, so that a header quoted in prose is left alone. A second
  form now follows it, for a key with no END line in its block. A key's lines are base64 alone
  and as long as each other, 64 to 70 characters, but the last, which is shorter and may end in
  `=` padding. So the form takes a first line of at least 40 such characters, every line of 40
  or more in a row after it, then at most one shorter line. It keeps the header and what follows
  the body: a setting, a second word, a heredoc's `EOF` after a key's short last line. One token
  right under a key's full lines is taken as its last line: a word, a path, a number, a setting
  with no value. Lines of 40 or more base64 characters under a header are read as a key's, so a
  list of 40-character hashes there goes, with one token after it. A header with words or a short
  word under it stays as it was. The whole form reads the marker this form leaves under a header,
  alone on its line or with the rest of a key's line after it, so a key whose first lines were
  taken while its file was still being written loses the rest at a later read, once its END line
  is there. The cut-off form does not read it: what follows a key's last line stays, unless it is
  lines of one token each (base64 characters with `=` anywhere: a word, a path, a setting such as
  `PORT=8080`) that the key's END line closes within 256 lines of the marker, and a key cut off for
  good keeps the lines written after its first lines were taken. A run of digits at a file's end,
  or before a last `\r` there, is not taken as a key's last line, so a numbered listing whose write
  stopped after a line number's digits keeps them, and a later read takes the rest of the key once
  its END line is there. A key's own last line of digits alone at a file's end stays with them.
- **In a plain text file, a whole private key at the file's start stayed on disk when its END
  line had no line break after it.** A file's last line with no line break after it was read as
  a block of its own, away from the key it ended. It is now read with the block before it, which
  also lets a key cut off before its END line keep none of its lines at a file's end, a file of
  `\r\n` line ends cut after a line's `\r` among them.
- **The filter passed a key whose name opens with a digit** (`2fa_token: …`, `"2fa_token": "…"`).
  A key is one because of a credential's word it holds, and may now open with a digit as well as
  a letter. A name in capitals (`2FA_TOKEN=…`) was already read, and the scrub reads no key in
  lower case.

### Changed

- **A private key's lines are read up to 256, in every form at rest.** Each line read cost the
  regex engine memory, some 300 bytes for each byte of a short line, and a transcript record is
  not bounded by a block: 2 MiB of one-letter lines after a header cost some 600 MB. A 16384-bit
  RSA key is about 200 lines of 64; a longer key keeps the lines past 256. In a plain text file a
  key of more than 256 lines whose first line is under 40 characters (as when every line is) stays
  whole, where 0.1.3 took it: the whole form stops before its END line, and the cut-off form needs
  a first line of 40 or more. In a transcript the next read of the file takes up to 256 more; in a
  plain text file it takes the rest when that is 256 lines or fewer and the END line follows, so a
  key of more than 512 lines there keeps the lines past its 256th. The scrub reads a file again
  when it changes or when a new version runs.

Each change replaces only what it is meant to: 942,904 generated texts give the same output from v0.1.3
and v0.1.4 through the filter and the scrub's three ways of reading a file, each read in blocks as
a file is, except where one of the changes applies. Every such difference was checked to be
exactly what v0.1.4's key forms take there, by a checker that holds a copy of the forms and runs
them over whole texts in the scrub's order, or a digit-led key's value replaced, on Python 3.10
and 3.14. That check finds a change that takes more or less than the forms, or other text, wherever
its output differs from v0.1.3's; a change that takes no more than v0.1.3 did leaves no difference
to judge, and the test rows hold those. The generated texts hold no key of more than 256 lines, no
line ending in more than eight escaped tabs, no text ending in a lone `\r` and no key line under a
marker, and the rows hold all four. Each output, of the generated texts and of others built around
the marker, is read again and must not change, and a key file cut at every byte, read, completed and
read again must read as the whole file does.

## 0.1.3 - 2026-12-02

### Changed

- **The scrub's summary counts each file read once.** It said "108 of 15756 file(s) read", which
  reads as 108 files read out of 15,756. It meant 108 rewritten of the 15,756 read. It now says
  "15756 file(s) read, 108 of them rewritten" ("would be rewritten" in a dry run). The audit
  log's counters and `--json` are unchanged.

### Fixed

- **A long quoted value held memory in proportion to its length, in both tools.** A quoted run
  was written as a repeat of units, each a plain character or an escape. The regex engine keeps
  state for every turn of such a repeat until the match ends: 150 to 230 bytes for each byte of
  the run. A line holding a 2 MiB run inside quotes took the filter to 418 MiB, and the scrub to
  431 to 559 MiB, by the kind of file. Each run is now read as a run of plain
  characters, then any number of escapes each followed by plain characters again
  (`rules.run_of_units`), which keeps no state for a plain character. It matches the same text,
  in the same order: about 2.3 million generated texts give the same output from the old
  patterns and the new, through the filter and through the scrub's three ways of reading a file,
  on Python 3.10 and 3.14. The same lines now take the filter 20 to 22 MiB and the scrub 27 to
  30, and rows in each table hold every kind of quotes to 64 MiB. What a marker may have glued
  to it in the filter is read as one repeat of a character, so a run after a marker costs no
  memory either, whether of letters, of quotes, or of both. What remains is measured and
  documented in the guide: a run of nothing but escapes costs 38 to about 120 bytes for each of
  its bytes, no more than before, and in the scrub a private key about 700 bytes for each of its
  lines in a transcript, about a tenth more than before, and 540 in a text file.

## 0.1.2 - 2026-11-30

### Changed

- **The scrub's scan takes about a fifth of the time on ordinary text and on base64, and
  replaces exactly what it did.** Three of the 17 patterns run over a transcript took 85 % of
  a scan: the two name rules and `url-password`. None starts with a fixed string, so run over
  a block each made the regex engine try a match at every byte. Each is now tried only where
  a fixed string says a match could be (`://`, a credential word, `PAT`), at the one place
  such a match would start, with its own unchanged pattern
  (`src/secret_redaction/anchored.py`). The search changes no pattern. The assignment-line
  rules of a text file in use (`file-history/`, `jobs/`) are still run over the whole block.
  On text that is little but credential words the search is slower than before, by up to
  about four times: a megabyte of it takes a fifth of a second.

### Fixed

- **A line of one credential word after another could hold either tool for minutes.** A name
  rule reads a name up to its `=` or `:`, and then its value. Its pattern tried each of a
  credential's words in the name in turn whenever the value did not follow, and read the rest
  of the name again from every one of them: the square of the name's length. Through the
  filter, 80 KB of `token` repeated before `: x` took 14 seconds, and a megabyte would have
  taken the better part of an hour. In the scrub, a megabyte of `TOKEN` before `=x` held a run
  for minutes, at the same file every night. The word is now looked for in a lookahead and the
  name taken once. The names matched are the same: about 530,000 generated texts give the same
  output from the old patterns and the new, through the filter and through the scrub's three
  ways of reading a file. Both megabytes now pass in under a second, and a row in each table
  holds them to seconds. `rules.CREDENTIAL_NAME` and `rules.KEY_NAME` changed.
- **An indented private key with no END line could hold the scrub for hours, and a line of
  blanks under a key's header the filter.** A key's line may open with indentation and a line
  number. That lead was written as two runs of blanks with an optional number between them,
  so with no number it could be read as many ways as it has blanks, and one more. In a text
  file, a key cut off before its END line made the scrub try every reading of every line:
  three to the power of the key's lines at two spaces of indentation. Twelve lines, 853
  bytes, took four seconds, and thirty would not have finished. Through the filter, a line of
  blanks under a key's header cost the square of its length, and under an old-format key's
  `Proc-Type` line the cube. A lead now reads one way (`rules.KEY_LINE_LEAD`, which both
  tools use). What matches is the same: about 1.2 million generated texts of key lines give
  the same output from the old lead and the new, through the filter and through the scrub's
  three ways of reading a file. Rows in each table hold the cost to seconds, and a lead with
  blanks after its line number.
- **A line of escaped quotes could hold the filter for minutes.** In a whole assignment inside
  double quotes (`"A_TOKEN=value"`) the filter replaces the value and keeps the quotes. Its
  rule was tried at every `"` of a line, the one of an escaped `\"` among them, and its value
  read on past every escaped quote to the next bare one or the line's end. On a line of
  `\"A_TOKEN=x` repeated with no bare quote after, as JSON carried inside JSON prints, it read
  the rest of the line again from every quote: the square of the line. 44 KB took four
  seconds, 88 KB thirteen, and a megabyte did not finish within its row's 20 seconds. The
  closing quote is now optional: a string that never closes is matched once, to where it
  stops, and given back as it is, so the line is read once. The output is the same: about 1.27
  million generated texts give the same output from the old rule and the new, and a review
  found no difference in about a million more, fed whole and split across calls. The same 44
  KB now takes a hundredth of a second, and a row holds the megabyte to seconds. The scrub has
  no rule that opens at a quote, and was not affected.
- **A private key written with escaped newlines, cut off after a line of base64, was replaced
  only as the last line of its block.** Such a key ends where its line does, with no closing
  quote: a value in an `.env` file, say. The rule took "the end" for the end of the text it was
  handed, which is a block of about 1 MiB, so the key was replaced when its line happened to be
  the last of a block and left on disk anywhere else. A key's line now ends where its real line
  does, wherever that is and with a `\r` there or without. The same goes for one word after a
  header and an escaped newline, which the guide lists as knowingly taken for a key's body: it
  is now taken on any line. Four rows hold the change.

### Added

- **`scripts/compare-searches.py`**, which scrubs every block of the files it is given both
  ways, by the scrub's search and by every rule over the whole block, and says whether the two
  gave the same bytes and counts and what each cost. `--discover` runs it over every file the
  scrub would read. It writes nothing and prints no content of a file. When no file it read to
  its end held a block (none could be read to its end, or those that could were empty), it
  exits 2, never 0: a file that fails partway is named and counted as unreadable, and its
  blocks, though compared, do not make a pass.
- **Rows for the search and its comparison** in `scripts/test-scrub-transcript-secrets.sh`.
  The search takes under half the plain one's time on ordinary text and on base64, and gives
  the same bytes and counts on hard cases in each way a file is read. It reads a scheme at its
  longest and a name of 700 characters, adds no cost of its own on a megabyte of one fixed
  string after another, and always moves on from where it last looked. The comparison is held
  to reporting a difference when there is one: a copy of the package with a broken anchor must
  make it say so. With the rows for the fixes above, the scrub's table is at 291 checks, from
  258, and the filter's at 172, from 158.

## 0.1.1 - 2026-11-29

### Fixed

- **The scrub's unit gave a run 30 minutes, and a full read can take longer.** A full read
  happens after every update of the tool. On a history of 14,815 files it took 32 min 32 s
  at the unit's priority. A run the cap kills keeps its record, so nothing is lost, but the
  unit fails and the read takes another night. `TimeoutStartSec` is now 3 h, and a row in
  `scripts/test-install.sh` holds it to two hours or more (48 checks, from 47).

## 0.1.0 - 2026-11-27

The first release: a filter for what is about to be printed and a scrub for what is already on
disk, on one table of shapes and names.

### Added

- **One rule table** (`src/secret_redaction/rules.py`), read by both tools: 15 credential
  shapes and the rules that go by a name in capitals. Each shape is written for the two places
  text is read, a pipe and a JSON string at rest, and both tools print the same 16 labels with
  `--rules`.
- **`redact-secrets`**, the filter. It streams a run of lines at a time and passes bytes that
  are not UTF-8 unchanged. Beside the shapes it reads:
  - `NAME=value` for a name in capitals, quoted or bare, wherever the name starts;
  - a whole assignment inside quotes (`"NAME=a value"`), as an environment is printed as a
    list of strings;
  - a key in any letter case, where it is quoted (`"accessToken": "…"`) or opens its line
    (`password = …`, `token: …`);
  - entries separated by NUL, as `/proc/<pid>/environ` spells them;
  - a private key across lines, whose body lines are dropped, with or without line numbers,
    and in the old encrypted PEM format too.
- **`--shapes-only`**, the shape rules without the name rules, for a gate over text at rest.
- **`scrub-transcript-secrets`**, the scrub. It covers Claude Code's transcripts, prompt
  history, pastes, checkpoints and job files, in `~/.claude` and in every config dir listed in
  `~/.config/secret-redaction/config-dirs`.
- **A rewrite built for a machine where sessions do not stop.** A file is rewritten in place,
  and only if it has not changed since it was read; a file a session is appending to is skipped
  and caught by the next run. What a session appends once the copy has landed is kept. A
  `.jsonl` file whose scrubbed form would not parse is refused. One window stays open, and the
  guide names it.
- **No backup outlives its rewrite, and none is written over.** Each backup is shredded once
  the rewrite is verified. A backup an interrupted run left is used to repair the file beside
  it, or is kept with that file untouched when it does not explain it.
- **A run that says what it did not look at.** A named root that does not exist, a list of
  config dirs that cannot be used and a directory that cannot be listed are each an error or a
  counted skip, never a quieter sweep.
- **A record of files read clean**, keyed by a digest of the tool's own code, so that a nightly
  run reads only what changed and any update reads everything again.
- **`install.sh`**, with `--check`, `--arm`, `--disarm` and `--remove`. It links the two
  commands and the scrub's systemd user units from the checkout, replaces nothing that is not
  its own link, and arms the nightly timer only with `--arm`, after checking the unit's own
  PATH for `python3` and `shred`.
- **Three hermetic state tables**, for the filter, the scrub and the installer, each asserting
  its own row total.
