# secret-redaction

Two tools that keep credentials out of an AI coding agent's transcripts:

- **`redact-secrets`** is a filter. Pipe anything that might print a credential through it, and
  the credential comes out as `<REDACTED:label>`.
- **`scrub-transcript-secrets`** removes the credentials already written to disk: Claude Code's
  transcripts, and the prompt history, pastes, checkpoints and job files it keeps beside them.

```console
$ gh auth status --show-token 2>&1 | redact-secrets
  ✓ Logged in to github.com account octocat (keyring)
  - Token: <REDACTED:github-token>

$ scrub-transcript-secrets --dry-run
root ~/.claude/projects
root ~/.claude/history.jsonl
root ~/.claude/paste-cache (read as text)
would scrub ~/.claude/projects/-home-u-app/3f1c0d2e.jsonl: 4 replacement(s)

DRY RUN: 212 file(s) read, 1 of them would be rewritten, 4 replacement(s); 0 unchanged since they were read clean, not read; …
    DB_PASSWORD                      2
    OPENAI_API_KEY                   1
    github-token                     1

Re-run with --apply to write.
```

## Why

Everything a command prints in an agent session is recorded. The transcript is a file on disk,
and it is conversation context, so what is in it has also left the machine. Nothing dramatic has
to go wrong: `ps` shows a process started with `-e GH_TOKEN=…`, a script echoes its
environment, somebody runs `cat .env`, and a live credential is in a transcript.

Rotating the credential afterwards does nothing about the next capture. These two tools work on
the capture itself, once on each side of it:

- **Before it is recorded**, the filter replaces the credential in the output.
- **After it is recorded**, the scrub replaces it in the file. It runs nightly, because a
  credential in a command the model writes, or in its reply, never passes through a filter.

## The rules

Both tools read one table of shapes and names (`src/secret_redaction/rules.py`). A credential
is recognised in two ways, because either alone leaks:

- **By shape**, wherever it stands: GitHub, Anthropic, OpenAI, Stripe, Slack, GitLab, Notion,
  Linear and npm tokens, Google API keys, AWS key ids, a JWT, a `Bearer` value, an HTTP Basic
  value, a private key (PEM or armored PGP), a password in a URL, an AWS secret key after its
  name, a SAML request, and the AWS Client VPN challenge.
- **By name**, for the credentials no shape describes: the value assigned to a name in capitals
  that holds `TOKEN`, `SECRET`, `PASSWORD`, `PASSWD`, `API_KEY` or `CREDENTIAL`, or ends in
  `PAT`. Thirty-two hex characters are a secret after `MESSAGING_TOKEN=` and a checksum
  everywhere else, so only the name can say.

Each tool then adds what its place needs:

- **The filter also reads a key in any letter case**, where it is quoted
  (`"accessToken": "…"`) or opens its line (`password = …`, `token: …`). A false positive in a
  pipe costs a masked word on a screen.
- **The scrub does not, and it leaves a value under 8 characters alone.** What it rewrites
  cannot be put back.

`redact-secrets --rules` prints the 22 labels. [docs/guide.md](docs/guide.md) has each rule,
what each tool is known to miss, and why.

## What it is not

- **Not a boundary.** The filter redacts what is piped through it, and nothing makes an agent
  pipe. That takes a hook that refuses the commands which print credentials unless they are
  piped through the filter. This repository does not ship one: see
  [Related projects](#related-projects).
- **Not a revocation.** Scrubbing is a disk measure. A credential that reached a transcript has
  already left the machine, and only rotating it revokes it. The scrub stops the next reader of
  the disk, not the last one, and it is no defence against forensics: the file is rewritten in
  place, and the blocks it used to hold are not overwritten.
- **Not a general secret scanner.** The shapes are the ones that reach a terminal in practice,
  not a catalogue. For a repository, use a scanner such as
  [betterleaks](https://github.com/betterleaks/betterleaks).
- **Not complete.** Each tool has a list of what it is known to pass, in the guide. Read it
  before you rely on either.

## Supported platform

- **`redact-secrets`:** Python 3.10 or newer, standard library only. Built and tested on Linux.
- **`scrub-transcript-secrets`:** Linux only. It needs `shred` from GNU coreutils, and copies
  with `sendfile` between two files, which Linux supports. It reads the layout Claude Code 2.1
  uses for its config dir.

## Install

```bash
git clone https://github.com/ZviBaratz/secret-redaction ~/.local/share/secret-redaction
~/.local/share/secret-redaction/install.sh
```

`install.sh` links the two commands into `~/.local/bin` and the scrub's two systemd user units
into `~/.config/systemd/user`. It links and never copies, so updating the checkout updates what
runs. It replaces nothing of yours: a file already at a link's place is left as it is and
reported.

For the commands alone, without the units, any installer that reads `pyproject.toml` works:

```bash
uv tool install git+https://github.com/ZviBaratz/secret-redaction
```

## Arm the nightly scrub

Installing does not arm it. The scrub rewrites session transcripts unattended and keeps no copy,
so read one real dry run first. It prints file names, rule labels and variable names, never a
value.

```bash
scrub-transcript-secrets --dry-run
~/.local/share/secret-redaction/install.sh --arm
```

The timer runs once a day at about 03:00. A transcript a live session is writing to is skipped
and caught by the next run. `install.sh --disarm` turns the timer off again.

**If sessions run under more than one config dir** (`CLAUDE_CONFIG_DIR`), list the others in
`~/.config/secret-redaction/config-dirs`, one directory or glob per line. `~/.claude` is always
covered.

## Check and remove

```bash
~/.local/share/secret-redaction/install.sh --check    # what is in place; changes nothing
~/.local/share/secret-redaction/install.sh --remove   # disable the timer, remove the links
```

## Related projects

- **A hook that makes an agent use the filter.** [cc-safety-net](https://github.com/kenryu42/cc-safety-net)
  and [claude-code-hooks](https://github.com/karanb192/claude-code-hooks) each guard credential
  files and commands that expose them. Pairing one with `redact-secrets` takes a rule of your
  own, of the form "refuse this command unless it is piped through the filter". The guide has
  a minimal `PreToolUse` hook that shows the shape.
- **Other transcript scrubbers.** [agent-sweep](https://github.com/Ishannaik/agent-sweep)
  covers more agents and many more shapes; by default it does not run while Claude Code does,
  and it keeps a backup of each file until told to purge it.
  [transcript-scrubber](https://github.com/brendanlong/transcript-scrubber) skips live
  sessions and keeps the originals for seven days. This one is built for a machine where
  sessions never stop: it reads names as well as shapes, skips a file only while it is being
  written, and shreds each backup as soon as its rewrite is verified.
- **Rule sets.** [betterleaks](https://github.com/betterleaks/betterleaks) maintains far more
  shapes than this table. It reports what it finds and does not write its input back out with
  the findings masked ([betterleaks#210](https://github.com/betterleaks/betterleaks/issues/210)
  asks for that), so it is a source of rules here and not a replacement for the filter.

## Development

```bash
bash scripts/test-redact-secrets.sh            # the filter
bash scripts/test-scrub-transcript-secrets.sh  # the scrub
bash scripts/test-install.sh                   # install.sh
pre-commit run --all-files                     # lint, types, secret scan
```

The tests are state tables: shell scripts of one-line checks, each named for the behaviour it
pins, run against the commands as a user runs them. Every table is hermetic (a throwaway home
directory, a stand-in for `systemctl`, and every fixture shaped like a real credential
assembled at run time) and asserts its own row total. Nothing in them reads a real transcript.

To report a credential the tools miss, see [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE).
