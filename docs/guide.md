# Guide

How the two tools read text, what each rule does and leaves alone, how the scrub rewrites a
file, what each tool is known to miss, and how to run and check all of it. The
[README](../README.md) is the short version.

## The rule table

Both tools read `src/secret_redaction/rules.py`, so the filter and the scrub carry
the same 22 rule labels: 21 shapes and `by-name`. `redact-secrets --rules` and
`scrub-transcript-secrets --rules` print them, and a row in each state table holds the two
lists equal.

The labels are shared; the reach is not. Each tool adds what its place needs, and the two lists
of known misses below are different lists.

A replacement is `<REDACTED:label>`. It holds no quote and no backslash, so a JSON string that
held a credential is still a JSON string. A second pass over redacted text changes nothing.

### Shapes

| Label | Matches | Kept |
|---|---|---|
| `github-token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` and 30 or more letters and digits | |
| `github-pat` | `github_pat_` and 20 or more | |
| `anthropic-key` | `sk-ant-` and 20 or more | |
| `slack-token` | `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-`, `xoxe-` and 10 or more | |
| `aws-access-key-id` | `AKIA` and 16 capitals or digits | |
| `aws-temp-key-id` | `ASIA` and 16 capitals or digits | |
| `aws-secret` | the value after `aws_secret_access_key =`, 30 or more characters | the key |
| `gitlab-pat` | `glpat-` and 20 or more | |
| `notion-token` | `ntn_` and 40 or more | |
| `linear-key` | `lin_api_` and 30 or more | |
| `stripe-key` | `sk_live_`, `sk_test_`, `rk_live_` and 16 or more letters and digits | |
| `openai-key` | `sk-proj-`, `sk-svcacct-` and 32 or more letters, digits, `_` and `-` | |
| `google-api-key` | `AIza` and 35 letters, digits, `_` and `-`, then none of those, nor `+`, `/` or `=` | |
| `npm-token` | `npm_` and 36 letters and digits, then no letter, digit, `_`, `-`, `+`, `/` or `=` | |
| `jwt` | three parts of base64url joined by dots, the first two opening `eyJ` and the third of 16 or more | |
| `saml-request` | the value of `SAMLRequest=`, 20 or more characters | the key |
| `vpn-auth-challenge` | what follows `CRV1:`, the AWS Client VPN re-authentication challenge | `CRV1:` |
| `bearer` | 20 or more characters after `Bearer` | `Bearer` |
| `basic-auth` | the base64 after `Authorization: Basic`, 12 or more characters in groups of four, not counting a last group padded with `=` | `Authorization: Basic` |
| `private-key` | the body of a PEM private key or an armored PGP one | the BEGIN and END lines |
| `url-password` | the password in `scheme://user:password@host`, for any scheme | everything else |

- **A length floor keeps prose out.** `ntn_short`, a bare `SAMLRequest=` and "the bearer of bad
  news" are left as they are, and so are `sk_test_`, `sk-proj-short` and a header and a payload
  with no signature after them, or a file's extension (`.json`).
- **A key of a fixed length stands alone.** `AIza` and `npm_` must be followed by no character
  their keys or base64 hold, so a longer identifier, or `AIza` inside a run of base64 such as an
  image in a transcript, is not cut. `npm_config_registry` stops at its `_`.
- **A Basic value must look like what a client sends**: whole groups of four base64 characters,
  the last of which may end in `=` padding, at least 12 of them not counting a group so padded,
  a capital, a digit, `+` or `/` among them, and no `:` after them. "Authorization: Basic auth",
  `Basic Authentication`, `Basic <base64>` and `Basic username:password` stay. The header may be
  in lower case, as HTTP/2 prints it, or be `Proxy-Authorization`. A header name in quotes, as a
  map of headers in JSON or Python holds it (`"Authorization": "Basic …"`), and a name or a
  scheme in capitals (`AUTHORIZATION:`, `BASIC`) are not read: their value passes both tools.
- **A JWT after `Bearer` is labelled `jwt`.** The rule runs before `bearer`, and `Bearer` stays.
- **A JWT is read only from the start of its run.** `eyJ` is base64url itself, so a run of it
  tried at every `eyJ` would cost the square of its length. An `eyJ` right after a letter, a
  digit, `_` or `-` opens no JWT, unless that character ends an escape (`\n`, `\t`, `\r`), as
  at a line's start in a transcript.
- **An AWS secret key has no shape of its own.** It is found after its name, not bare.
- **A private key is known by its label**, `PRIVATE KEY` or PGP's `PRIVATE KEY BLOCK`, with the
  key's type in front or nothing: capitals, digits and spaces, and up to eight single hyphens
  (`RSA`, `ED25519`, `NEBULA ECDSA P256`, `ML-DSA-65`). A `PUBLIC KEY`, a `CERTIFICATE` and a
  signature are left alone.
- **A private key quoted in a reply is read as one that is not.** `> ` may open every line, its
  blank line among them, once for each reply it was quoted in (`> > `, `>> `). The space after a
  mark may be missing, and a line number may stand on either side of the marks. A tab may stand
  in front of the marks or the number, in a transcript (`\t`) too.
- **`saml-request` and `vpn-auth-challenge` are not bearer credentials.** A SAML request names
  the identity provider, the service provider and the local endpoint, which is what a phishing
  payload is built from. The VPN challenge carries a session identifier. Both appear bare in a
  log line or a URL, where no name rule reaches.

What both tools pass of the shapes, because the floor or the end that keeps prose out keeps
these out too. Rows in each state table pin each of them, and the last two sentences name what
no shape reads:

- **A JWT with a signature under 16 characters**, an unsigned one (`alg: none`) among them, and
  one glued to a letter, a digit, `_` or `-` in front of its `eyJ`, as one is after a
  percent-escape in a URL (`Bearer%20eyJ…`, `token%3DeyJ…`).
- **An HTTP Basic value under 12 characters, not counting a last group padded with `=`**: a user
  and a password of seven bytes or fewer together; one with no capital, digit, `+` or `/` in it;
  and one whose length is not a whole number of groups of four, which no client sends. A user
  and a password given to `curl -u` have no shape at all.
- **A Google API key or an npm token with a letter, a digit, `_`, `-`, `+`, `/` or `=` right
  after it**, as when it is glued to the next word, or followed by `/` in a URL's path.
- **A Stripe key under another prefix**: `rk_test_`, and the publishable `pk_live_`, which is
  not a secret. An OpenAI key under another prefix than `sk-proj-` and `sk-svcacct-`, such as an
  older `sk-` key, is known only by its name (`OPENAI_API_KEY=`).

### Names

A credential with no shape is known only by the name it is assigned to.

- **The words:** `TOKEN`, `SECRET`, `PASSWORD`, `PASSWD`, `API_KEY`, `APIKEY`, `CREDENTIAL`,
  anywhere in a name in capitals: `DB_PASSWORD`, `GITHUB_TOKEN`, `PASSWORD`,
  `GOOGLE_APPLICATION_CREDENTIALS`.
- **`PAT`** must end the name, after an underscore or as the whole name: `NOTION_PAT`, `PAT`.
  Inside the list above it would also take `SOME_PATH`, `MY_PATHS` and `COMPATIBLE`.
- **Never a list of names.** A list cannot name what the next project calls its secret.
- **A name is read from the start of its run of capitals, digits and underscores.** It may
  follow whitespace, a quote, an `=`, a comma or a bracket.

A redacted name rule reads `DB_PASSWORD=<REDACTED:by-name>`: the name stays, and only the value
goes.

## The filter

```
<command> 2>&1 | redact-secrets
redact-secrets < file
redact-secrets --shapes-only < file
redact-secrets --rules | --version | --help
```

It reads standard input and writes it to standard output:

- **It substitutes, and drops one thing:** the lines of a private key under its header. Text with no
  credential in it comes out byte for byte, bytes that are not UTF-8 included. A last line with
  no newline gets none.
- **It streams.** Each run of whole lines is redacted, written and flushed as it arrives, so a
  slow command's output is not held back.
- **Its exit status says nothing about what it found.** 0; 64 for a usage error; 141 when the
  reader of its output leaves early (`| head -1`), as for a command killed by SIGPIPE; 130
  after an interrupt. Any other failure is a Python traceback and status 1. Use
  `set -o pipefail` or `PIPESTATUS` for the status of the command in front of it.
- **One empty argument is the same as none**, so a script may pass a flag that is sometimes
  empty. Any other argument, or a second one, is a usage error.

### How it reads names

In a pipe whitespace is real, and a value ends at it. The name rules run in this order:

1. **`"NAME=a value"`**, a whole assignment inside quotes, as `docker inspect` prints an
   environment. The value runs to the quote that opened the string, which is kept.
2. **`NAME="a quoted value"`**, to its closing quote. The quotes go with the value. Three
   quotings are read: `"…"`, `'…'`, and `\"…\"` as JSON output spells it.
3. **`NAME=value`**, to the next whitespace. A quote that never closes falls to this rule.
4. **`"name": "value"`**, a quoted key in any letter case: JSON, a Python dict as it prints,
   and JSON carried inside a JSON string.
5. **`name: value`** or **`name = value`** where the key opens its line, in any letter case:
   YAML, TOML, an ini file, a `.env` file in lower case.

A key is one because of a credential's word it holds, and may open with a letter or a digit
(`2fa_token: …`).

| Input | Output |
|---|---|
| `"DB_PASSWORD=correct horse",` | `"DB_PASSWORD=<REDACTED:by-name>",` |
| `export DB_PASSWORD="correct horse" # set` | `export DB_PASSWORD=<REDACTED:by-name> # set` |
| `Environment=GH_TOKEN=abc123 and more` | `Environment=GH_TOKEN=<REDACTED:by-name> and more` |
| `{"password": "correct horse battery"}` | `{"password": "<REDACTED:by-name>"}` |
| `  token: hunter2hunter2` | `  token: <REDACTED:by-name>` |
| `client-secret = 'correct horse battery'` | `client-secret = '<REDACTED:by-name>'` |

Rules 4 and 5 are stricter than the first three, because keys in lower case are far more common
in ordinary output than names in capitals:

- the value must be at least 8 characters, so `"token_type": "bearer"` and `token: null` stay;
- a number is not a quoted value, so `"max_tokens": 4096` stays;
- a placeholder stays: a value that opens with `$`, `<`, `*`, `%`, `xxx`, `your-`, `REDACTED`
  or `...`, such as `$DB_PASSWORD`, `********` and `your-token-here`.

Three more things it does:

- **A NUL byte separates entries as whitespace does.** `/proc/<pid>/environ` spells an
  environment that way.
- **A private key across lines.** The header's line is cut after the header, the lines of
  base64 below it are dropped, and the END line is kept. A line number in front of each line,
  as `cat -n` prints, does not hide the key. A key in the old encrypted PEM format loses its
  `Proc-Type` and `DEK-Info` lines and its body too: it is encrypted under a passphrase, and a
  weak passphrase can be searched for. An armored PGP key, as `gpg --armor
  --export-secret-keys` writes it, loses its `Version:` and `Comment:` lines, the blank line
  above its body, and the checksum line under it.

  ```
  -----BEGIN … PRIVATE KEY-----<REDACTED:private-key>
  -----END … PRIVATE KEY-----
  ```

- **`--shapes-only`** applies the shape rules and no name rule. It is for a gate over text at
  rest, such as a file about to be committed, where prose like `FOO_TOKEN=value` would be
  withheld forever by a name rule. Such a gate cannot count shape markers in the full output:
  the name rules run last and overwrite the marker on a line like `GH_TOKEN=gho_…`.

### What the filter is known to pass

Pinned by rows in its state table where a row can pin it:

- a key in lower case in the middle of a line: `note that password = … here`;
- a command-line flag's value: `mysql --password=…`;
- a query string's parameter in lower case: `?access_token=…`;
- a value under 8 characters after a key in lower case;
- an AWS secret key that does not follow its name;
- a private key whose lines carry anything but a line number, indentation or the `>` marks of a
  quote in front of them: `# ` or `// ` in a comment, `| `, `+ ` in a diff;
- a private key whose label holds anything but capitals, digits, spaces and up to eight single
  hyphens: a lower-case one, or one with a dot or an underscore;
- an armored PGP private key with a header line of another name than `Version:`, `Comment:`,
  `MessageID:`, `Hash:` and `Charset:`, spelled so (`Key-ID:`, or `version:` in lower case), or
  with a second blank line above its body: the whole key passes;
- a key under PGP 2's header, which says `SECRET KEY BLOCK` where later ones say
  `PRIVATE KEY BLOCK`;
- the shapes' near misses, the same in both tools (see the rule table).

It also errs the other way, on purpose:

- **A name in capitals is redacted whatever its value**, so `TOKENIZERS_PARALLELISM=false`
  comes out redacted.
- **A line that quotes a key's header is cut after the header**, and under a bare header each
  line of one word, with a line number or `>` in front of it or not, is dropped as if it were
  the key's, up to the first line that is anything else: a blank line, two words, a word with a
  hyphen. Under a PGP key's bare header every line that opens with `Version:`, `Comment:`,
  `MessageID:`, `Hash:` or `Charset:` is dropped, however many there are and whether or not a
  key follows, then a blank line, and each line of one word under that.
- **A value runs to the next whitespace.** Read over a transcript's JSON line, that is past the
  end of the string the value sits in, and the record's closing quote goes with it. A
  transcript belongs to the scrub, never to the filter.

In a pipe each of these costs masked text on a screen.

### Using it with a hook

The filter redacts what is piped through it. A `PreToolUse` hook is what makes an agent pipe:
it refuses the commands that print credentials, unless the command names the filter. This is a
minimal one for Claude Code, to show the shape. It is a papercut guard, not a boundary: it
knows a handful of commands, and any command that mentions the filter passes.

```bash
#!/usr/bin/env bash
# ~/.claude/hooks/print-through-the-filter.sh, registered for PreToolUse on Bash.
PRINTS_CREDENTIALS='(^|[;&|[:space:]])(gh auth token|gh auth status[^|;&]*--show-token|printenv|env([[:space:]]+2>&1)?[[:space:]]*($|[|;&]))'
command="$(jq -r '.tool_input.command // empty' 2>/dev/null)" || exit 0
[[ "$command" =~ $PRINTS_CREDENTIALS ]] || exit 0
[[ "$command" == *redact-secrets* ]] && exit 0
jq -n '{hookSpecificOutput: {hookEventName: "PreToolUse", permissionDecision: "deny",
  permissionDecisionReason: "This prints credentials, and everything printed is recorded in the transcript. Pipe it through the filter: <command> 2>&1 | redact-secrets"}}'
```

For a maintained guard with far more rules, see the projects the README links, and add the rule
above to the one you choose.

## The scrub

```
scrub-transcript-secrets [--dry-run]         survey; rewrites nothing
scrub-transcript-secrets --apply             rewrite
scrub-transcript-secrets --root PATH …       a transcript root: a directory of *.jsonl, or one file
scrub-transcript-secrets --text-root PATH …  a root whose every regular file is read as text
scrub-transcript-secrets --json              the summary as one JSON object, on the last line
scrub-transcript-secrets --rules | --version
```

A dry run rewrites no file under any root. It does write to its state directory: the lock, a
line in the log, and the record of files it read clean, which the next run trusts.

### Where it looks

Claude Code keeps its files in a config dir: `~/.claude`, or whatever `CLAUDE_CONFIG_DIR` names
for a session. In each config dir the scrub reads five places:

| Place | Read as | Waits before reading |
|---|---|---|
| `projects/` | transcripts (`*.jsonl`), and the tool output spilled beside them in `tool-results/` | no |
| `history.jsonl` | the prompt history | no |
| `paste-cache/` | pasted text | no |
| `file-history/` | checkpoints: the copies a rewind writes back | 72 hours unchanged |
| `jobs/` | background jobs' records, never a job's `tmp/` | 72 hours unchanged |

- **`~/.claude` is always searched.** To add config dirs, list them in
  `~/.config/secret-redaction/config-dirs`, one directory or glob per line, with `~` for the
  home directory. Blank lines and lines starting with `#` are skipped.
- **The list only adds, and it is strict.** With no list, `~/.claude` is still covered. A list
  that cannot be read, or holds a line that is not an absolute path, or holds a plain path that
  names no directory, stops the run with exit 2: read loosely, it would be a narrower sweep
  that looks like a full one. Name a directory that may be absent by a glob.
- **`CLAUDE_CONFIG_DIR` is never read.** A timer has no session, and a run by hand should cover
  what the timer covers.
- **A root named on the command line or in the environment replaces discovery whole**, never
  waits, and must exist.
- **No symlink is followed**, to a file or to a directory, under any root. A root itself may be
  a link: it is resolved once.

The wait is for files Claude Code may still use. A checkpoint is written back over a working
file by a rewind, and a job's file may be a running job's working copy. Age is read from the
file's change time, because a checkpoint keeps the modification time of the file it copied.

### How it reads a file

- **A `.jsonl` file** is JSON lines, wherever it is. Inside a JSON string there is no real
  whitespace in front of a name, and a newline is the two characters `\n`. So a bare value
  ends at a quote, a backslash, whitespace or a separator (`,` `;` `)` `}` `]`), and a quoted
  value (`NAME=\"…\"`, `NAME='…'`) at its closing quote.
- **Any other file** is plain text, with the same rules, real quotes, and two forms of
  `private-key` for a key across real lines: a whole key, and a key cut off before its END
  line. A key's lines are base64 alone and as long as each other, 64 to 70 characters, but
  the last, which is shorter and may end in `=`. So the cut-off form takes a first line of at
  least 40 such characters, every line of 40 or more in a row after it, then at most one
  shorter line. A header quoted in prose has words under it, or a short word.
- **An armored PGP private key** has a blank line between its header and its body, and may have
  `Version:`, `Comment:`, `MessageID:`, `Hash:` or `Charset:` lines above that blank line: the
  five names RFC 4880 lists, of which RFC 9580 keeps all but `MessageID`. They are read, up to
  16 of them, and kept: the marker stands where the body did. The checksum line under the body
  goes with it. A PGP public key and a signature are left alone.
- **A key's lines are read 256 at a step, and all that its block holds are taken**, in every
  form at rest. Each line read costs the regex engine memory until its match ends, so a form
  reads a key in matches of at most 256 lines, one after another until the key ends, and a key
  of any length costs the memory of one step. A transcript's record is read whole. A plain text
  file is read in blocks of about 1 MiB, so there a key of more than some 16,000 lines of 64
  keeps the lines past its block's end (see what the scrub misses, below). A 16384-bit RSA key
  is about 200 lines of 64: one step. An armored PGP key is longer, as it holds every subkey,
  user id and signature, and its secret subkeys stand last: with one user id and no one else's
  signature, GnuPG 2.4.8 writes an RSA-4096 key with three subkeys in 213 lines, with four in
  262 and with five in 324. v0.1.4 read one step of a key and stopped, so a longer key kept its
  later lines on disk. The escaped tabs that indent a line in a transcript are not bounded, and
  cost memory for their length (see the costs below).
- **A marker right after a key's header is read as part of the key**: in a transcript right
  after the header; in a plain text file under the header, alone on its line or with the rest of
  a key's line after it, up to the key's END line. A key that 0.1.3 or earlier replaced only up
  to a line ending in a blank in a transcript loses the rest at this version's first run, which
  reads every file again. A key whose first lines the scrub took while its file was still being
  written, or of which v0.1.4 took the first 256 and no more, loses the rest when the scrub next
  reads its file, which it does when the file changes or a new version runs; in a plain text
  file, only once its END line follows them. What follows a cut-off key's last line stays,
  unless it is lines of one token each (base64 characters with `=` anywhere: a word, a path, a
  setting such as `PORT=8080`) that the key's END line closes.
- **A key's lines may end in blanks**, in either kind of file: spaces, or tabs (in a
  transcript `\t`, up to eight at a line's end).
- **In `file-history/` and `jobs/`** a file may be written back over working code. There a
  quoted value is read only on a whole assignment line (`export NAME="…"  # comment`), and a
  value that opens with a bracket is taken for code: a regex class, a template, a call.

What bounds a false positive, since the scrub keeps no copy:

- only the value is replaced, and the name stays;
- a value under 8 characters is left alone: `MAX_TOKENS=4096`, `TOKENIZERS_PARALLELISM=false`;
- a placeholder is left alone: a value that opens with `$`, `<`, `*`, `%`, `xxx`, `your-`,
  `REDACTED`, `...` or `&lt;`.

Knowingly accepted:

- a path under a credential's name (`GOOGLE_APPLICATION_CREDENTIALS=/home/u/key.json`) is
  replaced. Exempting values that start with `/` would exempt base64 secrets too;
- one word alone on the line under a private key's header (in a transcript, also under the
  blank line after a PGP key's), with a line number or the `>` marks of a quote in front of it
  or not, is taken for the key's body, and in a plain text file so is one under the full lines
  of a key cut off before its END line: a word, a path, a number, a setting with no value
  (`MODE=`), or a heredoc's `EOF` when the key's last line is a full one. A line of 40 or more
  base64 characters there is read as one more full line, and so is each such line after it, so
  the token under the last of them goes too. A header followed by a line of several words is
  left alone, and so is a second word. A numbered listing's empty line keeps its number when
  the number has its tab or arrow, and so do a line number's digits at a file's end, where a
  write may have stopped before the tab. So does a key's own last line when it is digits alone
  at a file's end (or before a last `\r` there): a key cut off for good keeps it, at most 39
  digits, and a later read takes it once the END line follows;
- in a transcript, every line of one word under a key's lines is taken with them, as it was
  before 0.1.4, and now also one that ends in blanks. A line number alone, as on a numbered
  listing's empty line, is not read as a word there;
- a token of 40 or more base64 characters alone on the line under a header (a hex digest, a
  long identifier), or in a plain text file under the blank line after a PGP key's, is taken
  for a cut-off key's first line, with every such line in a row after it and one token under
  them: a list of 40-character git hashes under a header goes. In a documentation example whose
  body has a line of `...` the lines above it are taken;
- the password in an address of any scheme is replaced, a documentation example's too
  (`postgres://admin:…@host/db`). A database's address is the one credential an environment
  holds that no name rule reaches;
- a pattern under the bare name `PAT` (`PAT='^v[0-9]+'`) is replaced, in a transcript and in a
  checkpoint alike. To a shell script the name is as often a pattern as a personal access
  token, and only the value could say which. A token read with a `$`, a `*` or a `|` beside it
  cannot be told from a pattern, so leaving patterns alone would leave such a token on disk.

### What the scrub is known to leave

The scrub runs unattended and is the last measure, so this list matters more than the filter's:

- **A key in lower case**, quoted or not: `{"access_token": "…"}`, `password: …`,
  `api_key = …`. The filter reads these; the scrub does not, because a rewrite cannot be put
  back and such keys are common in ordinary text.
- **A value under 8 characters** after a name: `DB_PASSWORD=hunter2`.
- **What follows a separator.** A bare value ends at `,` `;` `)` `}` `]`: of
  `DB_PASSWORD=abcdefgh,ijklmnop` the part after the comma stays, and `DB_PASSWORD=abc;defgh…`
  is left whole, since fewer than 8 characters stand before the separator.
- **A value that opens like a placeholder:** `$`, `<`, `*`, `%`, `xxx`, `your-`, `REDACTED`,
  `...`. A generated password can open with any of them. Inside single quotes `$`, `*`, `%` and
  `<` are taken literally and the value is replaced.
- **A quoted value inside JSON inside JSON** (`NAME=\\\"…\\\"`).
- **A private key inside a JSON file, as a transcript shows it**: a service account's key file
  that a tool read, `"private_key": "-----BEGIN…\n…"`. In the file the key's line breaks are
  `\n`, and in the transcript's record that backslash is escaped again (`\\n`), which the
  transcript form does not read as a line break, so the key stays whole there. Where the scrub
  reads such a file as plain text (a checkpoint of it in `file-history/`), its key is taken.
- **An AWS secret key that does not follow its name.**
- **A private key cut off before its END line in a plain text file**, when its first line is
  under 40 characters or holds anything but base64: a key cut off within its first line. A
  header quoted in prose looks the same.
- **The lines of a private key after one that does not look like a key's line**: a blank
  line, a line of words or of `...`, and in a key cut off before its END line, a line shorter
  than 40 characters before its last. The lines before it are replaced, and those after it,
  the END line among them, stay. A key's line cut off within itself (its start, then `...` or
  ` [truncated]`) is such a line, and stays too.
- **The last line of a private key cut off before its END line in a string literal**, when the
  closing quote or backtick follows it on that line. The lines before it are replaced.
- **A private key whose every line opens with a prefix other than the `>` marks of a quote**, such
  as `# ` or `// ` in a comment: no form reads it. Nor is a mark read that a transcript's record
  spells as an escape (`\u003e`).
- **A private key whose label holds anything but capitals, digits, spaces and up to eight single
  hyphens**: a lower-case one, or one with a dot or an underscore.
- **The lines of a private key written to a plain text file after a run took its first
  lines**, until its END line is written: a key cut off for good keeps them. The next run after
  the file changes takes them once the END line follows them, and the END line stays.
- **The lines of a private key past its first MiB in a plain text file.** A file is read in
  blocks of about 1 MiB. A key that would cross a block's end is moved to the start of the
  next block, but one longer than a block is still cut at that block's end, and its file is
  recorded as read clean. A key is a few KB: GnuPG's RSA-4096 key with five subkeys is 21 KB.
- **A private key in a transcript whose line ends in more than eight escaped tabs** (`\t`).
  Each escaped tab costs the regex engine memory, so the run of them at a line's end is
  bounded, and a longer run ends the key at that line: at the header's line or the key's first,
  the whole key stays.
- **The checksum line of an armored PGP private key cut off before its END line in a plain text
  file** (`=` and four characters). It is 24 bits computed from the key, and no part of it.
- **An armored PGP private key with anything else above its body than the header lines and the
  one blank line described above.** The whole key stays, though GnuPG still reads the first
  three of these:
  - a header line of another name (`Key-ID:`), or a name in lower case (`version:`);
  - header lines with no blank line under them;
  - a second blank line;
  - more than 16 header lines, or, in a transcript, a header line with more than 64 escapes.
- **A private key under PGP 2's header**, `SECRET KEY BLOCK` where later ones say `PRIVATE KEY
  BLOCK`. GnuPG still reads it; nothing since PGP 2 is known to write it.
- **A private key whose lines end in a bare `\r`** (classic Mac line ends), in either kind of
  file: no form reads a `\r` alone as a line break, so the key stays whole. The filter takes it.
- **A private key in the old encrypted PEM format** (`Proc-Type` and `DEK-Info` headers). Its
  body stays, encrypted under its passphrase, and a weak passphrase can be searched for. The
  filter drops such a body; the scrub does not.
- **A transcript whose last line was cut short**, when it also holds a credential. Its lines do
  not all parse, so it is refused on every run until the line is completed or removed.
- **A file under a symlink**, and a file in a config dir the list does not name.
- **The shapes' near misses**, the same in both tools (see the rule table).

Four consequences of a rewrite, to know before arming it:

- **A rewritten file gets a new modification time.** Anything that sorts or expires transcripts
  by it sees a scrubbed transcript as new.
- **A checkpoint is rewritten after 72 hours, and a later rewind writes the rewritten text
  back**, a false positive included: `NAME=some.call(` in a language that writes no spaces
  around `=`.
- **Whether a session whose transcript was scrubbed still resumes cleanly has not been
  verified** for every kind of record a transcript holds.
- **A file still open for writing when it is rewritten**, in a root read without a wait, keeps
  what is written to it after the run. A writer that appends goes on at the new end. One that
  does not (a shell's `>`, a file opened for writing) writes at its old place, past the new end,
  and leaves a run of NUL bytes before what it writes; a key cut off there keeps its later lines.

### How it rewrites a file

In place, through the same inode, never by a rename: a rename would leave a live session
appending to a file nobody reads.

1. **It never prints a matched value.** Output is counts, file names, rule labels and variable
   names.
2. **It refuses what it cannot rewrite safely.** A `.jsonl` file whose scrubbed form would not
   parse as JSON, line by line, is refused. So is a text file with a NUL byte and a match.
3. **It checks the file again before writing.** Size, modification time and inode are compared
   after the read and again after the backup. A transcript a live session is appending to will
   have changed, and is skipped: rewritten from a stale read, it would lose what was appended.
   A skip is the normal case on a busy machine, exits 0, and is caught by the next run.
4. **A backup never outlives the rewrite.** The file is copied beside itself (`.prescrub`,
   readable by its owner alone), rewritten, read back, and the backup is shredded at once. A
   failed check restores the file from the backup first. A backup that will not go is reported,
   and an applying run exits 1.
5. **What a session appends after the copy has landed stays.** The check is that the file
   begins with what was written. The file's record is the one taken before the append, so the
   next run reads it again.
6. **An interrupted run is repaired by the next one.** A leftover backup is shredded only once
   the file beside it is seen to be finished or untouched. A file left part-written is restored
   from it first. A file that is neither is left with its backup, both untouched, and reported:
   a backup is never written over.
7. **It runs alone.** A lock in the state directory stops a second run with exit 2. The lock is
   per state directory: two runs given different state directories are not kept apart.

One window is not closed: an append that lands during the copy itself is partly written over,
the check fails, and the file is restored from its backup without the appended record. The copy
is one `sendfile` of a staged file, as quick as a single write.

Under a transcript root, every `*.prescrub` file is taken for a leftover backup of this tool,
and is shredded when no file stands beside it. Under a root read as text, one is taken for a
backup only when its original is beside it.

`shred` is used so that a backup does not linger in a deleted file's blocks on a filesystem that
overwrites in place. On a copy-on-write filesystem or an SSD it promises little. The threat this
tool is built for is a later reader of the files, not forensics.

Every file is read in blocks of about 1 MiB that end at a newline, so memory does not grow with
the size of a file. A single line is held whole, however long it is. A quoted value in it costs
memory for each escape it holds, not for its length (see Measurements).

What a rule replaces is defined by its pattern, substituted over a whole block. Most patterns
start with a fixed string (`gho_`, `sk-ant-`), and the regex engine goes from one occurrence of
it to the next. Three start with a class instead: a name may open with any capital, and a URL's
scheme with any letter. Run over a block, those make the engine try a match at every byte, and
they took 85 % of a scan. The scrub tries each of them only where a fixed string says a match
could be (`://`, a credential word, `PAT`), at the one place such a match would start, with the
rule's own pattern. What is replaced is the same. A text file under `file-history/` or `jobs/`
keeps the plain search for its name rules, whose match there can start in front of the name: at
a line's indentation or its `export`.

A new shape starts with a fixed string too. `basic-auth` opens at `uthorization:` and reads the
`A` or `a` in front of it with a look behind, and `stripe-key` is two patterns, one for `sk_live_`
and `sk_test_` and one for `rk_live_`: a pattern that opens with a class of two letters, or with
two strings to choose from, makes the engine stop at every byte that could open it. Over 4 MiB
of text or of base64, `[Aa]` cost six to eight times as much as the fixed string, and the two
strings three to five times as much as the two patterns.

`scripts/compare-searches.py` holds the two searches against each other. It scrubs every block
of the files it is given both ways, in memory, and says whether they gave the same bytes and
counts and what each cost. With `--discover` it does so over every file the scrub would read
on your machine. It writes nothing and prints counts, seconds, and the name of a file in which
the two differ.

### Only what changed is read

A file read clean is recorded by path, size, modification time and inode, under a digest of the
tool's own code. The next run reads only what is new or changed. Any update of the tool reads
everything again, a changed rule included. The record does not note how a file was read: a
checkpoint read clean by a discovered run is not read again by a `--text-root` run that names
it, until it changes.

### Exit status, state and environment

| Exit | Meaning |
|---|---|
| 0 | Ran clean. Skips are included, and so is a dry run that found a leftover backup. |
| 1 | A file was refused or rolled back, or an applying run left a backup on disk. |
| 2 | Could not run: no root exists, a named root does not exist, the list of config dirs cannot be used, `shred` is missing, the state directory cannot be created, another run holds the lock, or `SCRUB_SETTLE_HOURS` is not a number. Never a pass. |

The state directory is `~/.local/state/scrub-transcript-secrets` (`$XDG_STATE_HOME` moves it).
It holds the lock, the record (`seen.json`), and `log`, one line per run:

```
2026-01-02T03:10:11Z mode=apply roots=5 scanned=212 unchanged=11840 settling=37 scrubbed=3 replacements=9 skipped=4 refused=0 shred_failed=0
```

| Variable | Effect |
|---|---|
| `SCRUB_TRANSCRIPT_ROOTS` | colon-separated transcript roots, replacing discovery |
| `SCRUB_TEXT_ROOTS` | colon-separated text roots, replacing discovery |
| `SCRUB_CONFIG_DIRS_FILE` | the list of extra config dirs, in place of the one under `~/.config` |
| `SCRUB_SETTLE_HOURS` | how long a checkpoint or a job's file must go unchanged (72) |
| `SCRUB_TRANSCRIPT_STATE` | the state directory |
| `SCRUB_SELF_TRANSCRIPT` | a file whose path holds this text is left alone, and not counted |
| `SCRUB_TRANSCRIPT_PRE_WRITE_HOOK` | a test seam: a shell command run at three points of each rewrite. Never set it |

### The timer

`install.sh` links `scrub-transcript-secrets.service` and `.timer` as systemd user units and
arms nothing. `install.sh --arm` enables the timer, which runs `--apply` once a day at about
03:00.

- **Daily, at night**, because the useful work of a run falls as the number of live sessions
  rises: their transcripts are the ones skipped.
- **A missed night costs nothing.** The run is repeated safely, and the next one catches up.
- **A machine with neither `~/.claude/projects` nor a list of config dirs skips the unit**,
  which is not a failure.
- **The timer runs in the user manager's environment, not your shell's.** The unit has a PATH of
  its own, and `--arm` checks that `python3` and `shred` are on it. If your shell sets
  `XDG_CONFIG_HOME` or `XDG_STATE_HOME` and the user manager has other values, the timer reads
  another list and keeps another state directory than a run by hand.
- **Watch it** with `journalctl --user -u scrub-transcript-secrets.service -e`.
- **To disarm it**, use `install.sh --disarm`. A plain `systemctl --user disable` also removes
  the unit's link, because the unit file is a link.

## Measurements

Taken on one laptop (x86-64, Python 3.14), to say what the filter costs:

- **Start-up:** 25 to 35 ms for `redact-secrets </dev/null`, of which the interpreter and its
  `re` module are about 12.
- **Throughput:** about 27 MB/s on ordinary log lines. A run of lines with none of a
  credential's words in it skips the name rules, which are the slow ones.

The scrub reads only what changed since its last run. Rows in the two tables hold each of these
to seconds:

- a run of 300,000 capitals, in the scrub;
- a megabyte of one credential word after another: with nothing assigned after it in the scrub,
  and before a value no rule takes in both tools;
- an indented private key cut off before its END line in the scrub, and a megabyte of blanks, or
  of `>` marks, under a key's header in both tools;
- a megabyte of `-----BEGIN ` with no label's end, in both tools;
- a megabyte of `eyJ`, of a JWT's parts with too short a signature, and of Basic headers with no
  value, in both tools;
- a megabyte of assignments inside escaped quotes, on a line that never closes one, in the
  filter.

Others hold each tool to 64 MiB of memory over a run of 2 MiB inside each kind of quotes it
reads, in the filter after a marker too (letters, quotes, or both), and in the scrub over 2 MiB
of blanks before a key's line in a transcript. There the filter measured 20 to 22 MiB, and the
scrub 27 to 31 (Python 3.10 and 3.14). Each closed quoted run has a space halfway through it, at
which the bare rule would stop, so that the rows also fail when the quoted rule did not read the
run, and the filter's output is compared whole with what each line should become. Since 0.1.4
the scrub's row also holds 2 MiB of escaped tabs after a key's header and after a key's line,
which bring it to 40 to 44 MiB, and more rows hold the scrub to 64 MiB: in a transcript over 2
MiB of one-letter key lines after a header (and of ones ending in a space); in a text file over
a key of 900 KiB cut off before its END line, and over 900 KiB of one-letter lines between a
header and an END line. Another holds a text file whose last line, 32 MiB with no newline after
it, to under two and a half times that line's size.

What still costs memory for its length, measured on synthetic lines: a quoted run costs memory
for its escapes only. A run of nothing but escapes costs 38 to about 120 bytes for each of its
bytes, by the quoting and the kind of file (Python 3.10 and 3.14), no more than in v0.1.2: the
same on 3.14, less on 3.10. A run of escaped tabs before a key's line in a transcript, or
before its line number, costs about 76 (3.14). In the scrub a private key costs about 700 bytes
for each of its lines in a transcript and 540 in a text file (3.14). Since 0.1.4 no match reads
more than 256 of them, so a longer key costs no more: its later lines are read in further
matches of that size. A block with something to replace costs the scrub about five times its
size while it is read, in a dry run as well. Since 0.1.4 a file's last line with no newline is
read with the block before it, so a long such line after a line with a credential costs about
five times its length, where 0.1.3 read it as a block of its own and took two; a credential
inside such a line costs five in both.

Two more rows hold the scrub's search to under half the time of trying every rule at every
byte, on ordinary text and on base64, where it takes about a fifth. On text that is little but
credential words the search is the slower of the two, by up to about four times.

On the same laptop, on three synthetic transcripts of 128 MiB each (the tracked text of a
repository, as prose and code only, with a quarter of it base64, and with a tenth base64 and
synthetic credentials), the scrub's search read 60 to 69 MiB per second of processor time,
against 12 to 14 for trying every rule at every byte: 5.0 to 5.1 times as fast, with the same
bytes and counts in every block. `scripts/compare-searches.py --discover` takes the same two
measures over your own history, and says whether the two searches agree on it.

## Tests

The tests are state tables: shell scripts of one-line checks, each named for the behaviour it
pins, run against the commands as a user runs them. Each asserts its own row total.

- `scripts/test-redact-secrets.sh` (237 checks): the filter.
- `scripts/test-scrub-transcript-secrets.sh` (467 checks): the scrub.
- `scripts/test-install.sh` (48 checks): `install.sh`.

Every fixture shaped like a real credential is assembled at run time, so that the repository's
own secret scan stays quiet over its test data; the few literal values are plain words. No
suite reads a real transcript or reaches a real user manager: the home directory is a
throwaway, and `systemctl` is a stand-in.

`scripts/check-state-table-totals.sh` holds every suite to asserting its total, and
`scripts/shellcheck-bounded.sh` runs shellcheck under a memory bound, because a large table can
drive an unbounded run to several GB.
