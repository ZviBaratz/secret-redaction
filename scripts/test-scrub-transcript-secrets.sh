#!/usr/bin/env bash
#
# scripts/test-scrub-transcript-secrets.sh
# ========================================
#
# State table for the scrub, bin/scrub-transcript-secrets.
#
# HERMETIC, AND IT HAS TO BE. The subject rewrites Claude Code transcripts in
# place. Every row here runs against a throwaway tree under mktemp, and nothing
# in this file ever names a real config dir. A suite that could touch a real
# transcript is one nobody should run.
#
# THE FIXTURE CREDENTIALS ARE ASSEMBLED AT RUNTIME: this file must contain no
# literal that `gitleaks` or `detect-private-key` would flag over its own test
# data. A pre-commit hook that trips on the test data for the secret tooling is
# how the secret tooling stops being testable.
#
# WHAT EACH GROUP IS FOR
# ----------------------
#   catches      all twenty-one shapes and the name rules, and the one row that is
#                the entire premise of the tool: a name-rule credential inside a
#                JSON string, which the filter cannot see. That row asserts
#                BOTH halves, so the premise cannot rot silently. Shape rows are
#                driven by SHAPE_FIXTURES, one entry per rule, and a row in
#                `one table` asserts that it covers every rule the subject
#                advertises.
#   leaves alone placeholders, the names PAT must not reach, and byte-for-byte
#                idempotence on a second run. Most of a redactor's value is in
#                what it does not touch.
#   discretion   refuse, roll back, skip: the paths where it declines. The
#                live-session skip is reachable only through the documented
#                test seam; a branch that cannot be tested is not tested.
#   hygiene      no backup survives, and a leftover one from an interrupted
#                run is swept, after a part-written transcript beside it is
#                restored from it, and never when the transcript is unexplained.
#   incremental  a transcript read clean is not read again until it changes or
#                the scrubber does, and no file is ever held whole in memory.
#                "Not read" is seen from outside: the recorded files are made
#                unreadable, so a run that opened one would say SKIP.
#   the search   a costly rule is tried only where a fixed string says it could
#                match, which must take under half the time of trying it at
#                every byte on ordinary text, give the same bytes and counts,
#                and add no cost of its own. scripts/compare-searches.py scrubs
#                a block both ways, and must never say "the same" unless a
#                file it read to its end held a block.
#   contract     exit codes, the audit line, and nested roots.
#   more places  prompt history, pastes, checkpoints and jobs: a root that is
#                one file, a root read as text (a private key across real
#                lines, a binary file refused, a .jsonl still parse-checked),
#                and the wait before a checkpoint or a job's file is touched.
#   memory       a long quoted run, in each way a file is read, is scrubbed in
#                memory that does not grow with the run.
#   discovery    the config dirs: the built-in one, and the list that adds more.
#   one table    the scrub and the filter advertise the same rules.
#   counts       the row total, and the two numbers the guide quotes back.
#
# HOME IS A THROWAWAY DIRECTORY, for the whole suite, and every variable the
# subject reads is unset first. The discovery rows point HOME at a fake tree of
# their own, and every other row names its roots. A scrubber that ignored the
# roots it was given (a mutant, say) would otherwise fall back to discovering
# the real ~/.claude, and some rows pass --apply.
#
# Every row is one `check`. A row that silently stops running is otherwise
# indistinguishable from a row that passes, so the total is asserted at the end.
#
# Requires: bash, python3 and GNU coreutils (shred, stat -c, touch -d). Linux.
#
# Usage: scripts/test-scrub-transcript-secrets.sh
# Exit:  0 every row passed, 1 a row failed, 2 could not run.

set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Overridable, so that a candidate can be tested where it is.
SCRUB="${SCRUB:-$REPO/bin/scrub-transcript-secrets}"
REDACT="${REDACT:-$REPO/bin/redact-secrets}"
# The package the launchers run, which one row copies and changes.
PACKAGE_SOURCE="$REPO/src"

PASS=0; FAIL=0
ok()    { printf '  \033[0;32m✓\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
bad()   { printf '  \033[1;31m✗\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
check() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1 — expected '$3', got '$2'"; fi; }
fatal() { printf '\033[1;31mFATAL\033[0m: %s\n' "$*" >&2; exit 2; }

# One name per `command -v` call: with two operands the shells disagree about
# both the output and the status, so a two-name check is a silent pass.
for tool in python3 shred; do
    command -v "$tool" >/dev/null 2>&1 || fatal "$tool is required to run this suite"
done
PY="$(command -v python3)"
# Absolute, because a row runs the subject from another directory.
[[ "$SCRUB" == /* ]] || SCRUB="$PWD/$SCRUB"
[[ -x "$SCRUB" ]] || fatal "not executable: $SCRUB"
[[ -x "$REDACT" ]] || fatal "not executable: $REDACT"
[[ -d "$PACKAGE_SOURCE/secret_redaction" ]] || fatal "no package at $PACKAGE_SOURCE"

# Everything the subject reads from the environment, so that no row inherits a
# root, a list of config dirs or a state dir from the machine it runs on.
unset SCRUB_TRANSCRIPT_ROOTS SCRUB_TEXT_ROOTS SCRUB_CONFIG_DIRS_FILE SCRUB_SETTLE_HOURS \
      SCRUB_TRANSCRIPT_STATE SCRUB_SELF_TRANSCRIPT SCRUB_TRANSCRIPT_PRE_WRITE_HOOK \
      XDG_CONFIG_HOME XDG_STATE_HOME

# The two numbers this suite asserts about itself, and that the guide quotes
# back. Both live here rather than beside the totals assertion because
# EXPECTED_RULES is read by the `one table` group, which runs long before it.
# `grep -c ✗` counts row NAMES, not outcomes; only the total at the end catches
# a check that silently stopped running.
EXPECTED_ROWS=467
EXPECTED_RULES=22

T="$(mktemp -d)" || fatal "cannot create a temp dir"
trap 'rm -rf "$T"' EXIT
ROOT="$T/projects"
STATE="$T/state"
export HOME="$T/home-of-the-suite"
mkdir -p "$HOME" || fatal "cannot create the suite's HOME"

# --- fixture credentials, none of them a literal in this file ---------------
GHO="gho_$(printf 'A%.0s' {1..36})"
PAT="github_pat_$(printf 'B%.0s' {1..30})"
ANT="sk-ant-$(printf 'C%.0s' {1..40})"
XOX="xoxb-$(printf '1%.0s' {1..20})"
GLP="glpat-$(printf 'D%.0s' {1..24})"
NTN="ntn_$(printf 'e%.0s' {1..43})"
LIN="lin_api_$(printf 'f%.0s' {1..40})"
# 32 hex-ish characters: no distinctive shape at all, which is the point. This
# is the class that only a NAME rule can reach.
SHAPELESS="$(printf 'ab%.0s' {1..16})"
# A passphrase: words with spaces between them, so only a quote can bound it.
SPACED="horse$SHAPELESS battery$SHAPELESS"
# Assembled the same way and for the same reason, the PEM header especially:
# `detect-private-key` refuses the whole header as a SUBSTRING, so it must not
# appear spelled out here, not even in a comment that explains why. Prose about
# a secret trips the same check the secret does.
AKID="AKIA$(printf 'Q%.0s' {1..16})"
ASID="ASIA$(printf 'Q%.0s' {1..16})"
AWSSEC="$(printf 'z%.0s' {1..40})"
SAMLV="fZ%2B$(printf 'a%.0s' {1..24})"
VPNCHAL="R:instance-abc,U:$(printf 'd%.0s' {1..24})"
BTOK="$(printf 't%.0s' {1..32})"
KEYTYPE="RSA"
PEMHDR="-----BEGIN $KEYTYPE PRIVATE KEY-----"
PEMFTR="-----END $KEYTYPE PRIVATE KEY-----"
PEMB64="$(printf 'M%.0s' {1..64})"
PRIVATE_WORD="PRIV""ATE"
# An armored PGP private key: its header and footer, and the checksum line under its body.
PGPHDR="-----BEGIN PGP $PRIVATE_WORD KEY BLOCK-----"
PGPFTR="-----END PGP $PRIVATE_WORD KEY BLOCK-----"
PGPSUM="=AbCd"
URLPW="$(printf 'p%.0s' {1..20})"
# The six shapes of issue 1. The OpenAI key holds `_` and `-`, which are in its
# alphabet; the Basic value is the base64 of a user and a password.
STRIPE="sk_live_$(printf 'S%.0s' {1..24})"
OPENAI_PROJECT="sk-proj-$(printf 'P%.0s' {1..20})_-$(printf 'Q%.0s' {1..20})"
OPENAI_SERVICE="sk-svcacct-$(printf 'V%.0s' {1..40})"
GOOGLE_KEY="AIza$(printf 'G%.0s' {1..30})_-$(printf 'g%.0s' {1..3})"
NPM_TOKEN="npm_$(printf 'N%.0s' {1..36})"
JWT="eyJ$(printf 'h%.0s' {1..20}).eyJ$(printf 'p%.0s' {1..30}).$(printf 's%.0s' {1..40})_-x"
BASIC_VALUE="$(printf 'user:%s' "$SHAPELESS" | base64 | tr -d '\n')"

# --- helpers ---------------------------------------------------------------
# A transcript line. The body is embedded in a JSON string, so a `\n` written
# here is the two characters backslash-n, exactly as Claude Code records a
# multi-line command -- which is the condition the filter cannot see past.
line() { printf '{"type":"user","message":{"role":"user","content":"%s"}}\n' "$1"; }

fresh() {
    rm -rf "$ROOT" "$STATE"
    mkdir -p "$ROOT/proj" "$STATE"
}

# Prints combined output and returns the subject's exit status. It must NOT
# stash the status in a variable: every capturing caller runs it in a command
# substitution, where an assignment cannot reach this shell, and the row would
# then read whatever the PREVIOUS run left behind -- green for the wrong reason.
run() {
    SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
        "$SCRUB" "$@" 2>&1
}

manifest() { find "$ROOT" -type f -exec sha256sum {} + 2>/dev/null | sort; }
# Named fields of a --json run's summary (its last line), joined by `:`. A field
# the summary lacks prints `-`, so an older scrubber reads as itself, not as 0.
summary() {
    tail -n 1 | "$PY" -c 'import json,sys
d = json.load(sys.stdin)
print(":".join(str(d.get(k, "-")) for k in sys.argv[1:]))' "$@" 2>/dev/null || echo "NOT A SUMMARY"
}
logline()  { tail -n 1 "$STATE/log" 2>/dev/null; }
# A SECOND RUN READS NOTHING unless the record is forgotten first: a rewritten
# file's stat goes into the record, so the next run skips it, and a row about a
# second pass would then pass without reading a byte. Each such row forgets the
# record and asserts that the file was read.
forget_record() { rm -rf "$STATE" && mkdir -p "$STATE"; }
read_and_replaced() {
    logline | grep -o -e 'scanned=[0-9]*' -e 'replacements=[0-9]*' | paste -sd ' ' -
}

# Whether two files hold the same bytes.
same_or_differs() { cmp -s "$1" "$2" && echo same || echo differs; }

# "ok" only if EVERY non-blank line parses. Anything else -- a mangled record,
# an unreadable file -- is not a pass, so the row names what it got.
json_ok() {
    "$PY" -c 'import json,sys
[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
print("ok")' "$1" 2>/dev/null || echo "NOT JSON"
}

echo "=== catches: all twenty-one shapes, the same set the filter carries ==="

# One entry per shape rule: label|payload|the value that must disappear.
# KEYED rules (aws-secret, saml-request, vpn-auth-challenge, bearer,
# basic-auth, private-key, url-password) keep their key and replace only the value, so the
# needle is the value alone -- a rule that redacted the key instead would still
# print its marker, and only this column would notice.
#
# Payloads embed `\n` as the two characters backslash-n, exactly as Claude Code
# records a multi-line command: that is the condition every rule here has to
# survive, and the condition the filter's name rules cannot see past.
SHAPE_FIXTURES=(
    "github-token|a token $GHO here|$GHO"
    "github-pat|a token $PAT here|$PAT"
    "anthropic-key|a token $ANT here|$ANT"
    "slack-token|a token $XOX here|$XOX"
    "aws-access-key-id|aws sts\\nkey id $AKID\\nend|$AKID"
    "aws-temp-key-id|assumed a role, $ASID, expiring|$ASID"
    "aws-secret|credentials\\naws_secret_access_key=$AWSSEC\\nregion=x|$AWSSEC"
    "gitlab-pat|a token $GLP here|$GLP"
    "notion-token|a token $NTN here|$NTN"
    "linear-key|a token $LIN here|$LIN"
    "saml-request|GET /sso?SAMLRequest=$SAMLV&RelayState=x|$SAMLV"
    "vpn-auth-challenge|log AUTH_FAILED,CRV1:$VPNCHAL please re-auth|$VPNCHAL"
    "vpn-auth-challenge|OvpnEvent { info: \\\"CRV1:$VPNCHAL\\\" }|$VPNCHAL"
    "bearer|curl -H 'Authorization: Bearer $BTOK' https://x|$BTOK"
    "private-key|key follows:\\n$PEMHDR\\n$PEMB64\\n$PEMFTR\\ndone|$PEMB64"
    "url-password|clone https://svc:$URLPW@git.example.com/r.git|$URLPW"
    "url-password|DATABASE_URL=postgres://app:$URLPW@db.internal/app|$URLPW"
    "stripe-key|a key $STRIPE here|$STRIPE"
    "openai-key|a key $OPENAI_PROJECT here|$OPENAI_PROJECT"
    "openai-key|export KEY=\\\"$OPENAI_SERVICE\\\"|$OPENAI_SERVICE"
    "google-api-key|GET /maps/api?key=$GOOGLE_KEY&lang=en|$GOOGLE_KEY"
    "npm-token|.npmrc:\\n//registry.npmjs.org/:_authToken=$NPM_TOKEN\\n|$NPM_TOKEN"
    "jwt|id token:\\n$JWT\\nend|$JWT"
    "jwt|curl -H 'Authorization: Bearer $JWT' https://x|$JWT"
    "basic-auth|curl -H 'Authorization: Basic $BASIC_VALUE' https://x|$BASIC_VALUE"
    "basic-auth|* Connected\\n> authorization: Basic $BASIC_VALUE\\r\\n|$BASIC_VALUE"
)

for fx in "${SHAPE_FIXTURES[@]}"; do
    label="${fx%%|*}"; rest="${fx#*|}"
    payload="${rest%|*}"; needle="${rest##*|}"
    fresh
    line "$payload" > "$ROOT/proj/s.jsonl"
    run --apply >/dev/null
    check "shape $label is replaced" \
          "$(grep -c "REDACTED:$label" "$ROOT/proj/s.jsonl")" "1"
    check "...and the $label value itself is gone" \
          "$(grep -cF -- "$needle" "$ROOT/proj/s.jsonl")" "0"
done

# All twenty-one in one file, which is the only place their INTERACTION is tested:
# the rules run in sequence over the whole byte blob, so one rule's replacement
# is the next rule's input. This is also where idempotence is proved for the
# shapes that keep a key: every one of their value classes excludes `<` for
# exactly this row, because a rule that matches its own output again reports
# replacements it did not make on every nightly run forever.
fresh
: > "$ROOT/proj/s.jsonl"
for fx in "${SHAPE_FIXTURES[@]}"; do
    rest="${fx#*|}"
    line "${rest%|*}" >> "$ROOT/proj/s.jsonl"
done
run --apply >/dev/null
seen=0
for fx in "${SHAPE_FIXTURES[@]}"; do
    label="${fx%%|*}"
    grep -q "REDACTED:$label" "$ROOT/proj/s.jsonl" && seen=$((seen+1))
done
check "all ${#SHAPE_FIXTURES[@]} shapes fire in one file, side by side" \
      "$seen" "${#SHAPE_FIXTURES[@]}"
survived=0
for fx in "${SHAPE_FIXTURES[@]}"; do
    rest="${fx#*|}"
    grep -qF -- "${rest##*|}" "$ROOT/proj/s.jsonl" && survived=$((survived+1))
done
check "...and not one of their values survives" "$survived" "0"
check "...and every line still parses as JSON" "$(json_ok "$ROOT/proj/s.jsonl")" "ok"
cp "$ROOT/proj/s.jsonl" "$T/allshapes.jsonl"
forget_record
run --apply >/dev/null
check "...a second run over all of them is a byte-for-byte no-op" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/allshapes.jsonl" && echo same || echo changed)" "same"
check "...and counts nothing, so no rule re-matched its own replacement" \
      "$(read_and_replaced)" "scanned=1 replacements=0"

# private-key is the shape that differs most between the two places, and these
# two rows are what stop it regressing to the pipe's form. `.*` to end of line
# is right in a pipe and wrong here: inside a JSON string the end of the line is
# the end of the RECORD, so it swallows the closing `"}`, the parse check
# refuses the whole file, and the key stays on disk while the run reports a
# refusal.
fresh
line "key follows:\\n$PEMHDR\\n$PEMB64\\n$PEMFTR\\nand prose after it" \
    > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a PEM body is replaced without eating the rest of the JSON record" \
      "$(grep -c 'and prose after it' "$ROOT/proj/s.jsonl")" "1"
# `--` because the END marker begins with five dashes: without it grep reads
# the needle as an option bundle and the row fails with an empty result, which
# is not the same thing as the marker being absent.
check "...keeping the END marker, so the line still reads as what it was" \
      "$(grep -cF -- "$PEMFTR" "$ROOT/proj/s.jsonl")" "1"

# A PEM cut off by the end of the record has no END marker at all. It must
# still be redacted, and must still stop at the JSON string boundary.
fresh
line "truncated key:\\n$PEMHDR\\n$PEMB64" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a truncated PEM is redacted and the record still parses" \
      "$(json_ok "$ROOT/proj/s.jsonl")" "ok"
check "...with its body gone" "$(grep -cF -- "$PEMB64" "$ROOT/proj/s.jsonl")" "0"

# A key reaches a transcript the way a tool printed it: with a line number in
# front of every line, indented, or with CRLF line ends. Each spelling must lose
# its body and nothing else: the END line follows the marker, with no piece of
# a line number between them. A rule that takes only the bare spelling adds its
# marker after the header, leaves the key, and never looks at the record again.
KEY_SPELLINGS=(
    "with numbered lines|     1\\t$PEMHDR\\n     2\\t$PEMB64\\n     3\\t$PEMB64\\n     4\\t$PEMFTR"
    "with numbered lines and an arrow|     1→$PEMHDR\\n     2→$PEMB64\\n     3→$PEMFTR"
    "with numbered lines and an escaped arrow|     1\\u2192$PEMHDR\\n     2\\u2192$PEMB64\\n     3\\u2192$PEMFTR"
    "indented|tls:\\n  key: |\\n    $PEMHDR\\n    $PEMB64\\n    $PEMB64\\n    $PEMFTR"
    "with CRLF line ends|$PEMHDR\\r\\n$PEMB64\\r\\n$PEMB64\\r\\n$PEMFTR"
    "quoted|> $PEMHDR\\n> $PEMB64\\n> $PEMB64\\n> $PEMFTR"
    "with tabs in front of every line number, and after one|\\t     1\\t$PEMHDR\\n\\t\\t     2\\t$PEMB64\\n  \\t 3\\t\\t$PEMB64\\n\\t     4\\t$PEMFTR"
    "quoted, with tabs around its marks and line numbers|\\t>      1\\t$PEMHDR\\n\\t\\t> 2\\t$PEMB64\\n> \\t 3\\t\\t$PEMB64\\n\\t>      4\\t$PEMFTR"
)
for spelling in "${KEY_SPELLINGS[@]}"; do
    fresh
    line "${spelling#*|}" > "$ROOT/proj/s.jsonl"
    run --apply >/dev/null
    check "a private key in a transcript, ${spelling%%|*}, loses its body" \
          "$(grep -cF -- "$PEMB64" "$ROOT/proj/s.jsonl"):$(grep -cF "<REDACTED:private-key>$PEMFTR" "$ROOT/proj/s.jsonl"):$(json_ok "$ROOT/proj/s.jsonl")" \
          "0:1:ok"
done

# A key's lines may end in blanks, as a key pasted from an editor or a YAML
# block does: spaces, or a tab, escaped in a transcript. A blank before a line's
# end must not end the key. When the first line ended in one, the rule matched
# no line at all and the whole key stayed on disk; when a later line did, the
# key stayed from that line on.
KEY_SPELLINGS_WITH_BLANKS=(
    "its lines ending in a space|$PEMHDR \\n$PEMB64 \\n$PEMB64 \\n$PEMFTR"
    "its lines ending in an escaped tab|$PEMHDR\\t\\n$PEMB64\\t\\n$PEMB64\\t\\n$PEMFTR"
    "only its last line ending in spaces|$PEMHDR\\n$PEMB64\\n$PEMB64  \\n$PEMFTR"
    "numbered, its lines ending in a space|     1\\t$PEMHDR \\n     2\\t$PEMB64 \\n     3\\t$PEMB64 \\n     4\\t$PEMFTR"
)
for spelling in "${KEY_SPELLINGS_WITH_BLANKS[@]}"; do
    fresh
    line "${spelling#*|}" > "$ROOT/proj/s.jsonl"
    run --apply >/dev/null
    check "a private key in a transcript, ${spelling%%|*}, loses its body" \
          "$(grep -cF -- "$PEMB64" "$ROOT/proj/s.jsonl"):$(grep -cF "<REDACTED:private-key>$PEMFTR" "$ROOT/proj/s.jsonl"):$(json_ok "$ROOT/proj/s.jsonl")" \
          "0:1:ok"
done
fresh
line "truncated key:\\n$PEMHDR\\n$PEMB64\\n$PEMB64 " > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a key cut off in a transcript, a blank after its last line, loses its body" \
      "$(grep -cF -- "$PEMB64" "$ROOT/proj/s.jsonl"):$(json_ok "$ROOT/proj/s.jsonl")" "0:ok"
# Two key lines, each ending in a blank: v0.1.3 took none of them, so the first
# read must have replaced the key for the second to be a fixed point of anything.
fresh
line "key:\\n$PEMHDR \\n$PEMB64 \\n$PEMB64 \\n$PEMFTR\\nand prose after it" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
cp "$ROOT/proj/s.jsonl" "$T/blanks-once.jsonl"
forget_record
run --apply >/dev/null
check "...and a key whose lines end in blanks, once scrubbed, is a fixed point of the next full read" \
      "$(grep -cF -- "$PEMB64" "$T/blanks-once.jsonl"):$(same_or_differs "$ROOT/proj/s.jsonl" "$T/blanks-once.jsonl"):$(read_and_replaced)" \
      "0:same:scanned=1 replacements=0"
# The escaped tabs at a line's end are read up to JSON_LINE_END_TABS_MAX. A key whose lines end in
# that many loses its body; one more, at its first line, ends the key there, and it stays whole.
JSON_LINE_END_TABS_MAX=8
TABS_AT_THE_BOUND="$(printf '\\t%.0s' $(seq "$JSON_LINE_END_TABS_MAX"))"
TABS_PAST_THE_BOUND="$TABS_AT_THE_BOUND\\t"
fresh
line "$PEMHDR\\n$PEMB64$TABS_AT_THE_BOUND\\n$PEMB64$TABS_AT_THE_BOUND\\n$PEMFTR" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a private key in a transcript whose lines end in $JSON_LINE_END_TABS_MAX escaped tabs loses its body" \
      "$(grep -cF -- "$PEMB64" "$ROOT/proj/s.jsonl"):$(grep -cF "<REDACTED:private-key>$PEMFTR" "$ROOT/proj/s.jsonl"):$(json_ok "$ROOT/proj/s.jsonl")" "0:1:ok"
fresh
line "$PEMHDR\\n$PEMB64$TABS_PAST_THE_BOUND\\n$PEMB64$TABS_PAST_THE_BOUND\\n$PEMFTR" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "...and one whose lines end in $((JSON_LINE_END_TABS_MAX + 1)) stays whole, as documented" \
      "$(grep -o -F -- "$PEMB64" "$ROOT/proj/s.jsonl" | wc -l):$(grep -c 'REDACTED:private-key' "$ROOT/proj/s.jsonl")" "2:0"
# An armored PGP private key, as `gpg --armor --export-secret-keys` writes it: a blank line stands
# between its header and its body, some writers put Version and Comment lines above that blank line,
# and a checksum line follows the body. What stands above the body is kept, and the marker follows it.
PGP_KEY_SPELLINGS=(
    "as gpg writes it|$PGPHDR\\n\\n$PEMB64\\n$PEMB64\\nMMMM=\\n$PGPSUM\\n$PGPFTR|$PGPHDR\\n<REDACTED:private-key>$PGPFTR"
    "with no blank line|$PGPHDR\\n$PEMB64\\n$PGPSUM\\n$PGPFTR|$PGPHDR<REDACTED:private-key>$PGPFTR"
    "with Version and Comment lines|$PGPHDR\\nVersion: GnuPG v2\\nComment: \\\"C:\\\\new\\\" \\u00e9 \\n\\n$PEMB64\\n$PGPSUM\\n$PGPFTR|$PGPHDR\\nVersion: GnuPG v2\\nComment: \\\"C:\\\\new\\\" \\u00e9 \\n<REDACTED:private-key>$PGPFTR"
    "with numbered lines|     1\\t$PGPHDR\\n     2\\tVersion: GnuPG v2\\n     3\\t\\n     4\\t$PEMB64\\n     5\\t$PGPSUM\\n     6\\t$PGPFTR|     1\\t$PGPHDR\\n     2\\tVersion: GnuPG v2\\n     3\\t<REDACTED:private-key>$PGPFTR"
    "indented, its blank line of spaces|  $PGPHDR\\n  Version: GnuPG v2\\n  \\n  $PEMB64\\n  $PGPFTR|  $PGPHDR\\n  Version: GnuPG v2\\n<REDACTED:private-key>$PGPFTR"
    "with CRLF line ends|$PGPHDR\\r\\nVersion: GnuPG v2\\r\\n\\r\\n$PEMB64\\r\\n$PGPFTR|$PGPHDR\\r\\nVersion: GnuPG v2\\r\\n<REDACTED:private-key>$PGPFTR"
    "cut off before its END line|$PGPHDR\\n\\n$PEMB64\\n$PEMB64|$PGPHDR\\n<REDACTED:private-key>"
    "quoted|> $PGPHDR\\n> Version: GnuPG v2\\n> \\n> $PEMB64\\n> $PGPSUM\\n> $PGPFTR\\n> after|> $PGPHDR\\n> Version: GnuPG v2\\n><REDACTED:private-key>$PGPFTR\\n> after"
    "quoted, its blank line the mark alone|> $PGPHDR\\n>\\n> $PEMB64\\n> $PGPFTR|> $PGPHDR\\n><REDACTED:private-key>$PGPFTR"
    "quoted twice|> > $PGPHDR\\n> >\\n> > $PEMB64\\n> > $PGPFTR|> > $PGPHDR\\n> ><REDACTED:private-key>$PGPFTR"
    "quoted, with numbered lines|     1\\t> $PGPHDR\\n     2\\t> \\n     3\\t> $PEMB64\\n     4\\t> $PGPFTR|     1\\t> $PGPHDR\\n     2\\t><REDACTED:private-key>$PGPFTR"
    "quoted, with line numbers inside the quote|>      1\\t$PGPHDR\\n>      2\\t\\n>      3\\t$PEMB64\\n>      4\\t$PGPFTR|>      1\\t$PGPHDR\\n>      2\\t<REDACTED:private-key>$PGPFTR"
    "quoted, with a tab in front of every mark|\\t> $PGPHDR\\n\\t> Version: GnuPG v2\\n\\t> \\n\\t> $PEMB64\\n\\t> $PGPFTR|\\t> $PGPHDR\\n\\t> Version: GnuPG v2\\n\\t><REDACTED:private-key>$PGPFTR"
    "with a tab in front of every line number|\\t     1\\t$PGPHDR\\n\\t     2\\tVersion: GnuPG v2\\n\\t     3\\t\\n\\t     4\\t$PEMB64\\n\\t     5\\t$PGPFTR|\\t     1\\t$PGPHDR\\n\\t     2\\tVersion: GnuPG v2\\n\\t     3\\t<REDACTED:private-key>$PGPFTR"
    "quoted, with a tab in front of every mark and a line number after it|\\t>      1\\t$PGPHDR\\n\\t>      2\\t\\n\\t>      3\\t$PEMB64\\n\\t>      4\\t$PGPFTR|\\t>      1\\t$PGPHDR\\n\\t>      2\\t<REDACTED:private-key>$PGPFTR"
)
for spelling in "${PGP_KEY_SPELLINGS[@]}"; do
    without_name="${spelling#*|}"
    fresh
    line "key:\\n${without_name%|*}" > "$ROOT/proj/s.jsonl"
    line "key:\\n${without_name##*|}" > "$T/pgp-key.expected"
    run --apply >/dev/null
    first_read="$(same_or_differs "$ROOT/proj/s.jsonl" "$T/pgp-key.expected")"
    forget_record
    run --apply >/dev/null
    check "a PGP private key in a transcript, ${spelling%%|*}, loses its body, and the next full read changes nothing" \
          "$first_read:$(json_ok "$ROOT/proj/s.jsonl"):$(same_or_differs "$ROOT/proj/s.jsonl" "$T/pgp-key.expected"):$(read_and_replaced)" \
          "same:ok:same:scanned=1 replacements=0"
done
# What may stand above a PGP key's body, at each bound and past it, each spelled with `\n` for a line
# break: a transcript holds the spelling as it is, and a text file (below) as printf's %b writes it.
repeated() {
    local repetition
    for ((repetition = 0; repetition < $2; repetition++)); do printf '%s' "$1"; done
}
PGP_ARMOR_HEADERS_MAX=16
JSON_PGP_ARMOR_HEADER_ESCAPES_MAX=64
PGP_COMMENT_LINES_AT_THE_BOUND="$(repeated "Comment: x\\n" "$PGP_ARMOR_HEADERS_MAX")"
PGP_ESCAPES_AT_THE_BOUND="$(repeated "\\u00e9" "$JSON_PGP_ARMOR_HEADER_ESCAPES_MAX")"
PGP_BODY_AND_END="$PEMB64\\n$PGPSUM\\n$PGPFTR"
PGP_ARMOR_READ=(
    "under a MessageID line|$PGPHDR\\nMessageID: x\\n\\n$PGP_BODY_AND_END"
    "under a Hash line|$PGPHDR\\nHash: SHA256\\n\\n$PGP_BODY_AND_END"
    "under a Charset line|$PGPHDR\\nCharset: UTF-8\\n\\n$PGP_BODY_AND_END"
    "under $PGP_ARMOR_HEADERS_MAX header lines|$PGPHDR\\n$PGP_COMMENT_LINES_AT_THE_BOUND\\n$PGP_BODY_AND_END"
)
PGP_ARMOR_NOT_READ=(
    "under $((PGP_ARMOR_HEADERS_MAX + 1)) header lines|$PGPHDR\\n${PGP_COMMENT_LINES_AT_THE_BOUND}Comment: x\\n\\n$PGP_BODY_AND_END"
    "under a header line of another name|$PGPHDR\\nKey-ID: 0123\\n\\n$PGP_BODY_AND_END"
    "under a header line in lower case|$PGPHDR\\nversion: GnuPG v2\\n\\n$PGP_BODY_AND_END"
    "under a header line with no blank line after it|$PGPHDR\\nVersion: GnuPG v2\\n$PGP_BODY_AND_END"
    "under a second blank line|$PGPHDR\\n\\n\\n$PGP_BODY_AND_END"
    "under the header PGP 2 wrote|-----BEGIN PGP SECRET KEY BLOCK-----\\n\\n$PEMB64\\n$PGPSUM\\n-----END PGP SECRET KEY BLOCK-----"
)
# The body lines a file still holds, the markers in it: "0:1" for one key taken, "1:0" for one left.
body_lines_and_markers() {
    printf '%s:%s' "$(grep -o -F -- "$PEMB64" "$1" | wc -l)" "$(grep -o -F '<REDACTED:private-key>' "$1" | wc -l)"
}
PGP_TRANSCRIPT_ARMOR_READ=(
    "${PGP_ARMOR_READ[@]}"
    "under a header line of $JSON_PGP_ARMOR_HEADER_ESCAPES_MAX escapes|$PGPHDR\\nComment: $PGP_ESCAPES_AT_THE_BOUND\\n\\n$PGP_BODY_AND_END"
)
PGP_TRANSCRIPT_ARMOR_NOT_READ=(
    "${PGP_ARMOR_NOT_READ[@]}"
    "under a header line of $((JSON_PGP_ARMOR_HEADER_ESCAPES_MAX + 1)) escapes|$PGPHDR\\nComment: $PGP_ESCAPES_AT_THE_BOUND\\u00e9\\n\\n$PGP_BODY_AND_END"
)
for spelling in "${PGP_TRANSCRIPT_ARMOR_READ[@]}"; do
    fresh
    line "${spelling#*|}" > "$ROOT/proj/s.jsonl"
    run --apply >/dev/null
    check "a PGP private key in a transcript, ${spelling%%|*}, loses its body" \
          "$(body_lines_and_markers "$ROOT/proj/s.jsonl"):$(json_ok "$ROOT/proj/s.jsonl")" "0:1:ok"
done
for spelling in "${PGP_TRANSCRIPT_ARMOR_NOT_READ[@]}"; do
    fresh
    line "${spelling#*|}" > "$ROOT/proj/s.jsonl"
    run --apply >/dev/null
    check "a PGP private key in a transcript, ${spelling%%|*}, stays whole, as documented" \
          "$(body_lines_and_markers "$ROOT/proj/s.jsonl"):$(read_and_replaced)" "1:0:scanned=1 replacements=0"
done
# What is armored the same way and is no secret stays, and so does a header quoted in prose.
PGP_NOT_A_SECRET=(
    "a PGP public key block|-----BEGIN PGP PUBLIC KEY BLOCK-----\\nVersion: GnuPG v2\\n\\n$PEMB64\\n$PGPSUM\\n-----END PGP PUBLIC KEY BLOCK-----"
    "a PGP signature|-----BEGIN PGP SIGNATURE-----\\n\\n$PEMB64\\n$PGPSUM\\n-----END PGP SIGNATURE-----"
    "a PGP private key's header with words under its blank line|$PGPHDR\\n\\nand then prose follows it"
    "a quoted PGP public key block|> -----BEGIN PGP PUBLIC KEY BLOCK-----\\n> \\n> $PEMB64\\n> -----END PGP PUBLIC KEY BLOCK-----"
    "a quoted private key's header with quoted words under it|> $PGPHDR\\n> \\n> and then prose follows it"
    "a quoted text that names a private key and holds none|> a private key\\n> \\n> $PEMB64\\n> word"
    "a public key whose label holds a digit|-----BEGIN ED25519 PUBLIC KEY-----\\n$PEMB64\\n-----END ED25519 PUBLIC KEY-----"
    "a certificate|-----BEGIN CERTIFICATE-----\\n$PEMB64\\n-----END CERTIFICATE-----"
)
for spelling in "${PGP_NOT_A_SECRET[@]}"; do
    fresh
    line "${spelling#*|}" > "$ROOT/proj/s.jsonl"
    cp "$ROOT/proj/s.jsonl" "$T/pgp-not-a-secret.expected"
    run --apply >/dev/null
    check "${spelling%%|*} in a transcript is left as it is" \
          "$(same_or_differs "$ROOT/proj/s.jsonl" "$T/pgp-not-a-secret.expected"):$(read_and_replaced)" "same:scanned=1 replacements=0"
done
# The label of a key's header may hold digits and hyphens as well as capitals and spaces. Each key
# loses its body between its two lines, and the next full read changes nothing.
KEY_TYPES_WITH_DIGITS=(ED25519 "NEBULA ECDSA P256" ML-DSA-65)
for key_type in "${KEY_TYPES_WITH_DIGITS[@]}"; do
    fresh
    line "key:\\n-----BEGIN $key_type $PRIVATE_WORD KEY-----\\n$PEMB64\\n-----END $key_type $PRIVATE_WORD KEY-----\\nafter" > "$ROOT/proj/s.jsonl"
    line "key:\\n-----BEGIN $key_type $PRIVATE_WORD KEY-----<REDACTED:private-key>-----END $key_type $PRIVATE_WORD KEY-----\\nafter" > "$T/key-type.expected"
    run --apply >/dev/null
    first_read="$(same_or_differs "$ROOT/proj/s.jsonl" "$T/key-type.expected")"
    forget_record
    run --apply >/dev/null
    check "a private key in a transcript whose label is '$key_type' loses its body, and the next full read changes nothing" \
          "$first_read:$(same_or_differs "$ROOT/proj/s.jsonl" "$T/key-type.expected"):$(read_and_replaced)" "same:same:scanned=1 replacements=0"
done
# A key an earlier version partly replaced: v0.1.3 stopped at the first line that ended in a
# blank, and left the lines from there on behind its marker. The marker right after the header is
# read as part of the key, so the next full read takes the rest; and once taken, nothing more.
fresh
line "key:\\n$PEMHDR<REDACTED:private-key>\\n$PEMB64 \\n$PEMB64\\n$PEMFTR\\nand prose after it" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
cp "$ROOT/proj/s.jsonl" "$T/partly-replaced-once.jsonl"
check "a key in a transcript that an earlier version partly replaced loses the rest of its lines" \
      "$(grep -cF -- "$PEMB64" "$ROOT/proj/s.jsonl"):$(grep -cF -- "$PEMHDR<REDACTED:private-key>$PEMFTR" "$ROOT/proj/s.jsonl"):$(json_ok "$ROOT/proj/s.jsonl")" "0:1:ok"
forget_record
run --apply >/dev/null
check "...and the next full read changes nothing" \
      "$(same_or_differs "$ROOT/proj/s.jsonl" "$T/partly-replaced-once.jsonl"):$(read_and_replaced)" "same:scanned=1 replacements=0"
# A file printed with a line number and a tab on every line: an empty line's number, followed by
# the tab, is not a key's line. Under a header with no key, the listing stays as it is.
fresh
line "     1\\tTEMPLATE:\\n     2\\t$PEMHDR\\n     3\\t\\n     4\\tfoo\\n     5\\tbar = 1" > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/numbered-listing.expected"
run --apply >/dev/null
check "a numbered listing in a transcript, an empty line under a header with no key, is left alone" \
      "$(same_or_differs "$ROOT/proj/s.jsonl" "$T/numbered-listing.expected")" "same"
fresh
line "\\t     1\\tTEMPLATE:\\n\\t     2\\t$PEMHDR\\n\\t     3\\t\\n\\t     4\\tfoo\\n\\t     5\\tbar = 1" > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/tab-led-numbered-listing.expected"
run --apply >/dev/null
check "...and so is one with a tab in front of every line number" \
      "$(same_or_differs "$ROOT/proj/s.jsonl" "$T/tab-led-numbered-listing.expected")" "same"

# What follows a header's line must look like a key's line to be taken for one:
# base64 to the end of the line. Words after a quoted header stay.
fresh
line "the header is:\\n$PEMHDR\\nand then words follow it" > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/header-then-words.jsonl"
run --apply >/dev/null
check "a header followed by a line of words is left alone" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/header-then-words.jsonl" && echo same || echo changed)" "same"
# A line number is not a line of base64, though its digits are base64's: a key's
# line ends where a line or the string ends, never at a tab.
fresh
line "     7\\t$PEMHDR\\n     8\\tand then words follow it" > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/numbered-header-then-words.jsonl"
run --apply >/dev/null
check "a numbered header followed by a numbered line of words is left alone too" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/numbered-header-then-words.jsonl" && echo same || echo changed)" "same"

echo
echo "=== catches: the names, which is why this tool exists at all ==="

# THE row. Same bytes through both tools. In a pipe a value runs to the next
# whitespace, and inside a JSON string that is past the end of the string: the
# filter takes the record's closing quote with the value. This tool replaces
# the value alone. If either half changes, a transcript could be fed to the
# filter, or could not be fed to this, and this is where it is caught.
fresh
line "ran env\\nEXAMPLE_API_KEY=$SHAPELESS" > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/before.jsonl"
"$REDACT" < "$T/before.jsonl" > "$T/filtered.jsonl"
check "the filter, read over a transcript line, takes the end of the record with the value (the premise)" \
      "$(grep -cF "$SHAPELESS" "$T/filtered.jsonl"):$(json_ok "$T/filtered.jsonl")" "0:NOT JSON"
run --apply >/dev/null
check "...and this tool replaces the value alone" \
      "$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl")" "0"
check "...replacing it by name" \
      "$(grep -c 'EXAMPLE_API_KEY=<REDACTED:by-name>' "$ROOT/proj/s.jsonl")" "1"
check "...and the line still parses as JSON" \
      "$("$PY" -c 'import json,sys; [json.loads(l) for l in open(sys.argv[1]) if l.strip()]; print("ok")' \
         "$ROOT/proj/s.jsonl")" "ok"

for name in LINEAR_API_KEY GH_TOKEN ANTHROPIC_API_KEY APP_MESSAGING_TOKEN \
            GITHUB_PERSONAL_ACCESS_TOKEN ANTHROPIC_AUTH_TOKEN; do
    fresh
    line "env dump\\n$name=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
    run --apply >/dev/null
    check "name $name is replaced" \
          "$(grep -c "$name=<REDACTED:by-name>" "$ROOT/proj/s.jsonl")" "1"
done

fresh
line "a value ending at a quote: GH_TOKEN=$SHAPELESS\" and then prose" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "the value stops at the closing quote, not at the next real space" \
      "$(grep -c 'and then prose' "$ROOT/proj/s.jsonl")" "1"

# The name rule is a generic pattern, never a list of names: no list could name
# what the next project calls its secret. One row per word the alternation
# carries, so a word dropped from it fails here, not by under-scrubbing quietly.
for name in DB_PASSWORD OPENAI_API_KEY GITHUB_TOKEN OIDC_CLIENT_SECRET \
            MYSQL_PASSWD GCP_CREDENTIALS STRIPE_APIKEY; do
    fresh
    line "env dump\\n$name=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
    run --apply >/dev/null
    check "no list could name it: $name is replaced by pattern" \
          "$(grep -c "$name=<REDACTED:by-name>" "$ROOT/proj/s.jsonl")" "1"
done

# PAT is a rule of its own, for the reason the rule table gives: it must end
# the name.
fresh
line "env dump\\nNOTION_PAT=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "the PAT rule reaches a name no word in the alternation does" \
      "$(grep -c 'NOTION_PAT=<REDACTED:by-name>' "$ROOT/proj/s.jsonl")" "1"

# A name may be the whole of a credential's word, with nothing in front of it.
# The name follows an escaped newline here, whose `n` is not part of a word.
for name in PASSWORD TOKEN SECRET API_KEY PAT; do
    fresh
    line "env dump\\n$name=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
    run --apply >/dev/null
    check "a name that is the whole word: $name is replaced" \
          "$(grep -c "n$name=<REDACTED:by-name>" "$ROOT/proj/s.jsonl")" "1"
done

# QUOTED VALUES. The bare value stops at a quote, so alone it never reaches
# `NAME=\"…\"` inside a JSON string, and cuts `NAME='…'` at its first space. A
# quoted value ends at its own closing quote, may hold spaces, and keeps its
# quotes.
fresh
{
  line "cat .env\\nOIDC_CLIENT_SECRET=\\\"$SPACED\\\"\\nend"
  line "and under a _PAT name: NOTION_PAT=\\\"$SPACED\\\""
} > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a value in escaped double quotes, inside a JSON string, is replaced whole" \
      "$(grep -c -F -e "horse$SHAPELESS" -e "battery$SHAPELESS" "$ROOT/proj/s.jsonl")" "0"
check "...keeping its escaped quotes around the marker" \
      "$(grep -cF 'OIDC_CLIENT_SECRET=\"<REDACTED:by-name>\"\nend' "$ROOT/proj/s.jsonl")" "1"
check "...and the line still parses as JSON" "$(json_ok "$ROOT/proj/s.jsonl")" "ok"

# An escape inside the value is a unit of it: here an escaped backslash, in
# each quoting a transcript has.
fresh
{
  line "env\\nGH_TOKEN=\\\"pa\\\\\\\\ss $SPACED\\\"\\nend"
  line "export SMTP_PASSWORD='pa\\\\\\\\ss $SPACED' && make"
} > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a value holding a JSON escape is replaced whole, and the line still parses" \
      "$(grep -c -F -e "horse$SHAPELESS" -e "battery$SHAPELESS" "$ROOT/proj/s.jsonl"):$(json_ok "$ROOT/proj/s.jsonl")" \
      "0:ok"

# The escape anywhere in the value: here past its first eight characters, with
# more of the value after it. A pattern that read no character after an escape
# there left the value on disk: whole, or from its first space on.
fresh
{
  line "env\\nGH_TOKEN=\\\"$SPACED\\\\\\\\tail$SHAPELESS\\\"\\nend"
  line "export SMTP_PASSWORD='$SPACED\\\\\\\\tail$SHAPELESS' && make"
} > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "...and so is one whose escape stands past its first eight characters, with more after it" \
      "$(grep -c -F -e "horse$SHAPELESS" -e "tail$SHAPELESS" "$ROOT/proj/s.jsonl"):$(grep -c 'REDACTED:by-name' "$ROOT/proj/s.jsonl"):$(json_ok "$ROOT/proj/s.jsonl")" \
      "0:2:ok"

# But never `\"`, which ends the value: an escape pair that took it would run
# on to the last quote on the line.
fresh
line "A_TOKEN=\\\"$SHAPELESS\\\" then MODE=\\\"kept as it is\\\"" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a quoted value ends at its first closing quote, not the last on the line" \
      "$(grep -cF 'A_TOKEN=\"<REDACTED:by-name>\" then MODE=\"kept as it is\"' "$ROOT/proj/s.jsonl")" "1"

# Nor `\n` or `\r`: inside a JSON string they are a line break, and a quoted
# value closes on its own line. Here each quote after `=` closes a string, and
# a value read across the break would take part of the next line with it.
fresh
{
  line "cmd = 'export GH_TOKEN='\\n    print('hello world')"
  line "x \\\"export GH_TOKEN=\\\"\\n    run(\\\"hello there\\\")"
} > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/linebreak.jsonl"
run --apply >/dev/null
check "a quoted value never runs past a line break inside a JSON string" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/linebreak.jsonl" && echo same || echo changed)" "same"

# A value may open with a separator: a generated password can start with `&`
# or `.`, and refusing them left these on disk.
fresh
line "DB_PASSWORD=\\\"&$SPACED\\\" and SMTP_PASSWORD='.$SPACED'" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a quoted value opening with a separator is replaced whole" \
      "$(grep -c -F -e "horse$SHAPELESS" -e "battery$SHAPELESS" "$ROOT/proj/s.jsonl")" "0"

fresh
line "export SMTP_PASSWORD='$SPACED' && make" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a single-quoted value is replaced whole, not to its first space" \
      "$(grep -c -F -e "horse$SHAPELESS" -e "battery$SHAPELESS" "$ROOT/proj/s.jsonl")" "0"
check "...keeping its quotes and the rest of the line" \
      "$(grep -cF "SMTP_PASSWORD='<REDACTED:by-name>' && make" "$ROOT/proj/s.jsonl")" "1"

# Text glued to a closing quote is the same value to a shell: `'abc'def` is `abcdef`.
fresh
line "export SMTP_PASSWORD='$SHAPELESS'glued$SHAPELESS && make" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "text glued to a closing quote is replaced with the value, and the quotes kept" \
      "$(grep -cF "glued$SHAPELESS" "$ROOT/proj/s.jsonl"):$(grep -cF "SMTP_PASSWORD='<REDACTED:by-name>' && make" "$ROOT/proj/s.jsonl")" \
      "0:1"

# Inside single quotes nothing expands, so `$`, `*`, `%` and `<` open literal
# text, and a generated password can open with any of them. Before quoted
# values were read, the opening quote kept these from the placeholder test.
fresh
line "A_TOKEN='\$abcdefgh1' B_TOKEN='*abcdefgh1' C_TOKEN='%abcdefgh1' D_TOKEN='<abcdefgh1'" \
    > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a single-quoted value opening with \$, *, % or < is replaced, not taken for a placeholder" \
      "$(grep -o "_TOKEN='<REDACTED:by-name>'" "$ROOT/proj/s.jsonl" | wc -l | tr -d ' ')" "4"

# A quote that never closes does not make a value quoted: it falls to the bare
# grammar.
fresh
line "GH_TOKEN='$SHAPELESS and prose after it" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a value after a quote that never closes is still replaced, as a bare one" \
      "$(grep -cF "GH_TOKEN=<REDACTED:by-name> and prose after it" "$ROOT/proj/s.jsonl")" "1"

# Inside a JSON string an unescaped quote ENDS the string. Read as a value's
# quote, it would take the JSON between two strings for a value, and the
# rewritten line would not parse.
fresh
printf '{"type":"user","args":["MY_TOKEN=",12345678901,true,"tail"]}\n' > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/jsonquote.jsonl"
OUT="$(run --apply)"
check "in a transcript, a bare quote after a name is a string's end, not a value's quote" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/jsonquote.jsonl" && echo same || echo changed):$(grep -c 'REFUSED' <<< "$OUT")" \
      "same:0"

# For the same reason a single-quoted value never runs past a string's end:
# this one never closes inside its string, so it is a bare value.
fresh
printf '{"type":"user","a":"MY_TOKEN='\''abcdefgh","b":"ijklmnop'\''"}\n' > "$ROOT/proj/s.jsonl"
OUT="$(run --apply)"
check "in a transcript, a single-quoted value does not run past its JSON string's end" \
      "$(grep -cF "MY_TOKEN=<REDACTED:by-name>\",\"b\":\"ijklmnop'" "$ROOT/proj/s.jsonl"):$(grep -c 'REFUSED' <<< "$OUT")" \
      "1:0"

# A JSON string escapes a backslash as `\\`, so `\\"` at a string's end is an
# escaped backslash, then the end: never a closing `\"`.
fresh
printf '{"type":"user","a":"MY_TOKEN=\\"abcdefgh\\\\"}\n' > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/jsonbackslash.jsonl"
OUT="$(run --apply)"
check "in a transcript, an escaped backslash before a string's end is not a closing quote" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/jsonbackslash.jsonl" && echo same || echo changed):$(grep -c 'REFUSED' <<< "$OUT")" \
      "same:0"

# The counter is keyed by the VARIABLE NAME, not by `by-name`. (`tail -n 1`
# because --json prints its object after the per-root lines, not instead of
# them.) With the rule a
# pattern rather than a list, `--dry-run --json` is the only review surface
# there is for what an unattended, backup-shredding job would rewrite -- and it
# is useless if every hit collapses into one bucket.
fresh
line "env\\nDB_PASSWORD=$SHAPELESS\\nOPENAI_API_KEY=$SHAPELESS\\nend" \
    > "$ROOT/proj/s.jsonl"
check "a dry run names each variable it would rewrite, not just a total" \
      "$(run --dry-run --json | tail -n 1 | "$PY" -c \
         'import json,sys; d=json.load(sys.stdin); print(",".join(sorted(d["by_kind"])))')" \
      "DB_PASSWORD,OPENAI_API_KEY"

echo
echo "=== leaves alone: most of the value is in what it does not touch ==="

# A value that opens with a bracket is left alone only where a file may be
# written back over working code (a checkpoint; see "more places"). In a
# transcript it is still replaced: a generated password can open with one.
fresh
line "grep -E '^SERVICE_PASSWORD=[^-a-z0-9]' .env" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a value that opens with a bracket is still replaced in a transcript" \
      "$(grep -c 'SERVICE_PASSWORD=<REDACTED:by-name>' "$ROOT/proj/s.jsonl")" "1"

fresh
{
  # shellcheck disable=SC2016  # the literal $GH_TOKEN is the fixture: an
  # unexpanded shell variable is one of the placeholders that must survive.
  line 'a shell variable: GH_TOKEN=$GH_TOKEN stays readable'
  line 'already done: LINEAR_API_KEY=<REDACTED:by-name>'
  line 'documentation filler: ANTHROPIC_API_KEY=your-token-here'
  line 'masked already: GH_TOKEN=xxxxxxxxxxxx'
  line 'an ellipsis: ANTHROPIC_API_KEY=...redacted'
  line 'a short value is not a credential: GH_TOKEN=abc'
  line 'a bare prefix in prose: ntn_ and lin_api_ and gho_'
} > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/untouched.jsonl"
run --apply >/dev/null
check "placeholders, filler and short values are all left alone" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/untouched.jsonl" && echo same || echo changed)" "same"

# The same exemptions inside quotes: the placeholder is judged on what stands
# between them, and the 8-character floor counts only that.
fresh
{
  # shellcheck disable=SC2016  # the literal $GH_TOKEN is the fixture, as above.
  line 'a quoted shell variable: GH_TOKEN=\"$GH_TOKEN\" stays readable'
  line 'quoted filler: OPENAI_API_KEY=\"your-api-key-here\"'
  line 'quoted and already done: DB_PASSWORD=\"<REDACTED:by-name>\"'
  line "single-quoted and masked: SMTP_PASSWORD='xxxxxxxxxxxx'"
  line 'a short quoted value: GH_TOKEN=\"abcdefg\" is not a credential'
  line 'an empty one: GH_TOKEN=\"\"'
} > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/untouched-quoted.jsonl"
run --apply >/dev/null
check "quoted placeholders, filler and short values are all left alone" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/untouched-quoted.jsonl" && echo same || echo changed)" "same"
check "...and none of them is counted" "$(logline | grep -o 'replacements=[0-9]*')" "replacements=0"

# The names the rule table's comment pins, and the reason PAT is a separate
# rule and not another branch of the alternation: inside it, the trailing
# `[A-Z0-9_]*=` absorbs whatever follows and every one of the first five is
# redacted. The last two end in PAT without being one: a PAT that is the whole
# name must not continue a word. A scrubber that mangles ordinary variables is
# one somebody stops running, and this one runs unattended.
fresh
{
  line 'a path: SOME_PATH=/usr/local/bin/thing'
  line 'a path list: MY_PATHS=/a/bb:/c/dd'
  line 'an ordinary word: COMPATIBLE=yesyesyesyes'
  line 'a regex: PATTERN=abcdefghijk'
  line 'the big one: PATH=/usr/bin:/bin:/sbin'
  line 'a setting: COMPAT=yesyesyesyes'
  line 'another: XPAT=abcdefghijk'
} > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/patsafe.jsonl"
run --apply >/dev/null
check "PATH, SOME_PATH, MY_PATHS, COMPATIBLE, PATTERN, COMPAT and XPAT are all untouched" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/patsafe.jsonl" && echo same || echo changed)" "same"

# The 8-character floor, which is what keeps a rule this wide off the ordinary
# uses of these words. Neither of these is a credential and neither is long.
fresh
{
  line 'a setting: TOKENIZERS_PARALLELISM=false'
  line 'a limit: MAX_TOKENS=4096'
} > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/shortval.jsonl"
run --apply >/dev/null
check "...and a short value is not a credential whatever the name suggests" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/shortval.jsonl" && echo same || echo changed)" "same"

# The six shapes of issue 1, each next to what looks like it and is not a
# credential: a prefix with a short or an identifier's tail, a run longer than
# a key, a JWT with no signature or a file's extension for one, and the words of
# a Basic header in prose. What the scrub rewrites cannot be put back.
LONGER_THAN_A_GOOGLE_KEY="AIza$(printf 'G%.0s' {1..40})"
LONGER_THAN_AN_NPM_TOKEN="npm_$(printf 'N%.0s' {1..40})"
JWT_UNSIGNED="eyJ$(printf 'h%.0s' {1..20}).eyJ$(printf 'p%.0s' {1..30})."
OTHER_STRIPE_PREFIXES="rk_test_$(printf 'R%.0s' {1..24}) pk_live_$(printf 'K%.0s' {1..24})"
fresh
{
  line 'stripe prefixes: sk_test_ and sk_live_short and rk_live_mode_is_enabled_here'
  line "stripe prefixes no rule reads: $OTHER_STRIPE_PREFIXES"
  line 'openai prefixes: sk-proj-short and sk-svcacct-your-key-goes-here'
  line "google: AIzaShortOne and $LONGER_THAN_A_GOOGLE_KEY"
  line "npm: npm_config_registry=https://r.example npm_package_version=1.2.3 $LONGER_THAN_AN_NPM_TOKEN"
  line "jwt: eyJ is how JSON opens in base64\\n$JWT_UNSIGNED and ${JWT_UNSIGNED}json and glued_$JWT"
  line 'basic: Authorization: Basic auth\nAuthorization: Basic Authentication'
  line 'basic: Authorization: Basic <base64> and Authorization: Basic username:password'
  line 'basic: Authorization: Basic passwordpassword'
} > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/near-misses.jsonl"
run --apply >/dev/null
check "the near misses of the six newer shapes are all left alone" \
      "$(same_or_differs "$ROOT/proj/s.jsonl" "$T/near-misses.jsonl")" "same"
check "...and none of them is counted" "$(read_and_replaced)" "scanned=1 replacements=0"

# A bare PEM header in prose has no body, and the `+` in the private-key rule
# is what stops it matching. With `*` it would match, append a marker, and
# append another on every run after that.
fresh
line "the header is written $PEMHDR in docs" > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/hdr.jsonl"
run --apply >/dev/null
check "a PEM header with no body after it is left alone" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/hdr.jsonl" && echo same || echo changed)" "same"
check "...and a file with nothing to do is not counted as scrubbed" \
      "$(logline | grep -o 'scrubbed=[0-9]*')" "scrubbed=0"

fresh
line "env dump\\nGH_TOKEN=$SHAPELESS\\nand a token $ANT" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
cp "$ROOT/proj/s.jsonl" "$T/once.jsonl"
forget_record
run --apply >/dev/null
check "a second run is a byte-for-byte no-op (idempotence)" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/once.jsonl" && echo same || echo changed)" "same"
check "...and reports nothing left to scrub" \
      "$(read_and_replaced)" "scanned=1 replacements=0"

# A quoted marker must not match again: `\"<REDACTED:by-name>\"` read as a
# value would be counted on every nightly run, and `'<REDACTED:by-name>'` read
# as a BARE value (a quote can open one) would lose its quotes.
fresh
{
  line "env\\nOIDC_CLIENT_SECRET=\\\"$SPACED\\\"\\nend"
  line "export SMTP_PASSWORD='$SPACED' && make"
} > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
cp "$ROOT/proj/s.jsonl" "$T/once-quoted.jsonl"
forget_record
run --apply >/dev/null
check "a second run over quoted values is a byte-for-byte no-op" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/once-quoted.jsonl" && echo same || echo changed)" "same"
check "...and counts no quoted marker again" \
      "$(read_and_replaced)" "scanned=1 replacements=0"

echo
echo "=== it never prints a matched value ==="

fresh
line "env\\nGH_TOKEN=$SHAPELESS\\ntoken $GHO and $ANT and $NTN" > "$ROOT/proj/s.jsonl"
OUT="$(run --apply)"
leaked=0
for cred in "$GHO" "$ANT" "$NTN" "$SHAPELESS"; do
    grep -qF "$cred" <<< "$OUT" && leaked=$((leaked+1))
done
check "no fixture credential appears in stdout or stderr" "$leaked" "0"
check "...while the run really did replace them" \
      "$(logline | grep -o 'replacements=[0-9]*')" "replacements=4"

fresh
line "env\\nGH_TOKEN=$SHAPELESS\\ntoken $GHO and $ANT" > "$ROOT/proj/s.jsonl"
OUT="$(run --dry-run)"
leaked=0
for cred in "$GHO" "$ANT" "$SHAPELESS"; do
    grep -qF "$cred" <<< "$OUT" && leaked=$((leaked+1))
done
check "...nor in the DRY RUN, which prints a line per file" "$leaked" "0"

echo
echo "=== discretion: refuse, roll back, skip ==="

# A line that is not JSON to begin with cannot be made worse by scrubbing, but
# the file must still be refused rather than rewritten: the tool's promise is
# that what it writes parses, and it cannot keep that promise here.
fresh
printf 'this is not json at all GH_TOKEN=%s\n' "$SHAPELESS" > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/bad.jsonl"
OUT="$(run --apply)"; RC_REFUSE=$?
check "a file whose result would not parse is REFUSED" \
      "$(grep -c 'REFUSED' <<< "$OUT")" "1"
check "...and is left exactly as it was" \
      "$(cmp -s "$ROOT/proj/s.jsonl" "$T/bad.jsonl" && echo same || echo changed)" "same"
check "...and the run exits 1" "$RC_REFUSE" "1"

# Rule 3, through the one documented seam. The hook appends to the file between
# the read and the re-stat, which is precisely the live-session race.
fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/live.jsonl"
# shellcheck disable=SC2016  # the hook body is expanded by the subject, not here:
# $SCRUB_TRANSCRIPT_FILE is set per file in the environment it runs the hook with.
OUT="$(SCRUB_TRANSCRIPT_PRE_WRITE_HOOK='printf "\n" >> "$SCRUB_TRANSCRIPT_FILE"' \
       SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
       "$SCRUB" --apply 2>&1)"; RC_SKIP=$?
check "a file that changed under us is SKIPPED, not rewritten from a stale read" \
      "$(grep -c 'SKIP (changed while reading' <<< "$OUT")" "1"
check "...and the credential is still there for the next run to catch" \
      "$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl")" "1"
check "...and a skip is NOT a failure" "$RC_SKIP" "0"
check "...and it is counted as a skip" \
      "$(logline | grep -o 'skipped=[0-9]*')" "skipped=1"

# A live session's half-written last line does not parse. Read with one, then
# changed under us: a skip, never a refusal, which would fail the unit.
fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
printf '{"type":"user","message":' >> "$ROOT/proj/s.jsonl"
# shellcheck disable=SC2016  # expanded by the subject's sh, per file
OUT="$(SCRUB_TRANSCRIPT_PRE_WRITE_HOOK='printf "{}}\n" >> "$SCRUB_TRANSCRIPT_FILE"' \
       SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
       "$SCRUB" --apply 2>&1)"; RC_HALF=$?
check "a file read with a half-written last line, then changed under us, is a skip, not a refusal" \
      "$(grep -c 'SKIP (changed while reading' <<< "$OUT"):$(grep -c 'REFUSED' <<< "$OUT"):$RC_HALF" "1:0:0"

# The backup takes as long as a read. An append landing during it would be
# truncated away by the rewrite, so the file is checked once more, after it.
fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
# shellcheck disable=SC2016  # expanded by the subject's sh, per file and point
OUT="$(SCRUB_TRANSCRIPT_PRE_WRITE_HOOK='if [ "$SCRUB_TRANSCRIPT_HOOK_POINT" = after-backup ]; then printf "appended while backing up\n" >> "$SCRUB_TRANSCRIPT_FILE"; fi' \
       SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
       "$SCRUB" --apply 2>&1)"; RC_BACKUP=$?
check "a file that changed while it was backed up is SKIPPED, and what was appended is kept" \
      "$(grep -c 'SKIP (changed while it was backed up' <<< "$OUT"):$(grep -c 'appended while backing up' "$ROOT/proj/s.jsonl"):$RC_BACKUP:$(find "$ROOT" -name '*.prescrub' | wc -l | tr -d ' ')" "1:1:0:0"

# A session appends a whole record after the copy has landed, while the rewrite
# is being read back. The record is whole and the rewrite is good: rolling back
# would lose the record and put the credential back.
fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
# shellcheck disable=SC2016  # expanded by the subject's sh, per file and point
OUT="$(SCRUB_TRANSCRIPT_PRE_WRITE_HOOK='if [ "$SCRUB_TRANSCRIPT_HOOK_POINT" = after-copy ]; then printf "{\"appended\":\"after the copy\"}\n" >> "$SCRUB_TRANSCRIPT_FILE"; fi' \
       SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
       "$SCRUB" --apply 2>&1)"; RC_AFTER_COPY=$?
check "a record appended after the copy landed is kept, the rewrite stands, and nothing is rolled back" \
      "$(grep -c 'after the copy' "$ROOT/proj/s.jsonl"):$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl"):$(grep -c 'ROLLED BACK' <<< "$OUT"):$RC_AFTER_COPY:$(json_ok "$ROOT/proj/s.jsonl")" \
      "1:0:0:0:ok"
check "...and no backup is left beside it" "$(find "$ROOT" -name '*.prescrub' | wc -l | tr -d ' ')" "0"
OUT="$(run --apply --json)"
check "...and the next run reads the file again, since it grew after it was recorded" \
      "$(summary scanned unchanged <<< "$OUT")" "1:0"

# A backup that appears beside a file after the run has looked for one is
# another run's, and is not written over either.
fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
# shellcheck disable=SC2016  # expanded by the subject's sh, per file and point
OUT="$(SCRUB_TRANSCRIPT_PRE_WRITE_HOOK='if [ "$SCRUB_TRANSCRIPT_HOOK_POINT" = after-read ]; then printf "another run took this\n" > "$SCRUB_TRANSCRIPT_FILE.prescrub"; fi' \
       SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
       "$SCRUB" --apply 2>&1)"; RC_LATE_BACKUP=$?
check "a backup that appears while a file is being staged is not written over, and the file is refused" \
      "$(cat "$ROOT/proj/s.jsonl.prescrub" 2>&1):$(grep -c '^REFUSED .*a backup is already beside it' <<< "$OUT"):$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl"):$RC_LATE_BACKUP" \
      "another run took this:1:1:1"

# The copy over a file is checked by reading it back. One that did not land
# whole is undone from the backup: the file is as it was before the run.
fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
cp "$ROOT/proj/s.jsonl" "$T/before-rollback.jsonl"
# shellcheck disable=SC2016  # expanded by the subject's sh, per file and point
OUT="$(SCRUB_TRANSCRIPT_PRE_WRITE_HOOK='if [ "$SCRUB_TRANSCRIPT_HOOK_POINT" = after-copy ]; then printf "X" | dd of="$SCRUB_TRANSCRIPT_FILE" bs=1 count=1 conv=notrunc 2>/dev/null; fi' \
       SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
       "$SCRUB" --apply 2>&1)"; RC_ROLLED_BACK=$?
check "a rewrite that did not land whole is rolled back: the file is as it was, the run exits 1, no backup is left" \
      "$(grep -c '^ROLLED BACK ' <<< "$OUT"):$(cmp -s "$ROOT/proj/s.jsonl" "$T/before-rollback.jsonl" && echo same || echo changed):$RC_ROLLED_BACK:$(find "$ROOT" -name '*.prescrub' | wc -l | tr -d ' ')" \
      "1:same:1:0"

# The scrubbed form is staged in the state dir. A state dir that cannot take it
# (full, unwritable) is a refusal and a failed run: as a skip, the credential
# would stay on disk night after night with the unit green.
fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
: > "$STATE/lock"
chmod 500 "$STATE"
OUT="$(run --apply)"; RC_STAGE=$?
chmod 700 "$STATE"
check "a scrubbed form the state dir cannot take is REFUSED, the run exits 1, and the credential is left for the next run" \
      "$(grep -c 'could not be staged in the state dir' <<< "$OUT"):$RC_STAGE:$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl")" "1:1:1"

# One run at a time: a second, started while the first holds the lock, would
# take the first one's backups and staged files for an interrupted run's.
fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
RC_LOCKED="$("$PY" -c 'import fcntl, os, subprocess, sys
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
print(subprocess.run(sys.argv[2:], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode)' \
    "$STATE/lock" env SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply)"
check "a run started while another holds the lock exits 2, touching nothing" \
      "$RC_LOCKED:$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl")" "2:1"

fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "the next run does catch it (idempotence is what makes a skip cheap)" \
      "$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl")" "0"

fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
OUT="$(SCRUB_SELF_TRANSCRIPT="proj" SCRUB_TRANSCRIPT_ROOTS="$ROOT" \
       SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply 2>&1)"
check "SCRUB_SELF_TRANSCRIPT excludes a matching path outright" \
      "$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl")" "1"

echo
echo "=== hygiene: a backup is a second copy of the same secrets ==="

fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "no .prescrub survives a successful run" \
      "$(find "$ROOT" -name '*.prescrub' | wc -l | tr -d ' ')" "0"
check "...nor the staged scrubbed form, in the state dir" \
      "$(find "$STATE" -name 'scrubbing-*' | wc -l | tr -d ' ')" "0"

# Killed between the verify and the shred: the transcript is its finished
# scrubbed form, and the backup only a second copy of the credentials.
fresh
line "an interrupted run left this\\nGH_TOKEN=<REDACTED:by-name>" > "$ROOT/proj/s.jsonl"
line "an interrupted run left this\\nGH_TOKEN=$SHAPELESS" > "$ROOT/proj/s.jsonl.prescrub"
OUT="$(run --apply)"
check "a leftover backup beside its finished rewrite is swept by --apply" \
      "$(find "$ROOT" -name '*.prescrub' | wc -l | tr -d ' ')" "0"
check "...and the sweep says so" "$(grep -c 'shredded leftover backup' <<< "$OUT")" "1"

# Killed mid-copy: the transcript is a beginning of its scrubbed form, and the
# backup the only whole copy. Shredding it would lose the rest.
fresh
{ line "the first record\\nGH_TOKEN=$SHAPELESS"; line "the second record"; } > "$ROOT/proj/s.jsonl.prescrub"
line "the first record\\nGH_TOKEN=<REDACTED:by-name>" > "$ROOT/proj/s.jsonl"
OUT="$(run --apply)"
check "a transcript an interrupted rewrite left part-written is restored from its backup, then scrubbed" \
      "$(grep -c 'restored .* from the backup an interrupted rewrite left' <<< "$OUT"):$(grep -c 'the second record' "$ROOT/proj/s.jsonl"):$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl"):$(find "$ROOT" -name '*.prescrub' | wc -l | tr -d ' ')" "1:1:0:0"

# Neither finished, untouched nor part-written: the backup may be the only copy
# of something, so it is kept and the run fails, for a person to compare.
fresh
line "nothing to do here" > "$ROOT/proj/s.jsonl"
line "an interrupted run left this\\nGH_TOKEN=$SHAPELESS" > "$ROOT/proj/s.jsonl.prescrub"
OUT="$(run --apply)"; RC_KEPT=$?
check "a leftover backup beside a transcript it does not explain is kept, and the run exits 1" \
      "$(grep -c 'LEFTOVER BACKUP KEPT' <<< "$OUT"):$(find "$ROOT" -name '*.prescrub' | wc -l | tr -d ' '):$RC_KEPT" "1:1:1"

# The same, with something to scrub in the transcript. The kept backup's place
# is where a new backup would go: taken, the kept one is overwritten and then
# shredded, in the run that said it was kept.
fresh
line "appended since\\nGH_TOKEN=$SHAPELESS" > "$ROOT/proj/s.jsonl"
line "an interrupted run left this\\nLINEAR_API_KEY=$SHAPELESS" > "$ROOT/proj/s.jsonl.prescrub"
KEPT_BACKUP_BEFORE="$(sha256sum < "$ROOT/proj/s.jsonl.prescrub")"
OUT="$(run --apply)"; RC_KEPT_WITH_A_MATCH=$?
check "a kept backup is never overwritten: the transcript beside it is refused with its credential, and the run exits 1" \
      "$(sha256sum < "$ROOT/proj/s.jsonl.prescrub" 2>&1):$(grep -c '^REFUSED .*a backup is already beside it' <<< "$OUT"):$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl"):$RC_KEPT_WITH_A_MATCH" \
      "$KEPT_BACKUP_BEFORE:1:1:1"

fresh
line "nothing to do here" > "$ROOT/proj/s.jsonl"
line "left behind\\nGH_TOKEN=$SHAPELESS" > "$ROOT/proj/s.jsonl.prescrub"
OUT="$(run --dry-run)"
check "a dry run REPORTS a leftover backup" \
      "$(grep -c 'LEFTOVER BACKUP' <<< "$OUT")" "1"
check "...and does not remove it, because a dry run writes nothing" \
      "$(find "$ROOT" -name '*.prescrub' | wc -l | tr -d ' ')" "1"

echo
echo "=== incremental: only what changed is read ==="

# Three clean transcripts, read once and recorded, then made unreadable: a run
# that opened any of them again would print SKIP (unreadable).
fresh
for n in 1 2 3; do line "nothing to see, transcript $n" > "$ROOT/proj/c$n.jsonl"; done
run --apply >/dev/null
chmod 000 "$ROOT"/proj/c*.jsonl
OUT="$(run --apply --json)"
chmod 600 "$ROOT"/proj/c*.jsonl
check "a second run with nothing changed opens no transcript" \
      "$(grep -c 'SKIP (unreadable)' <<< "$OUT"):$(summary scanned unchanged <<< "$OUT")" "0:0:3"

# Any change to the scrubber reads everything again. A copy of the package with
# one rule widened stands in for a new rule: keyed on anything less, the
# widened rule would never reach a transcript already recorded clean.
mkdir -p "$T/changed-rule/bin" || fatal "could not make the changed-rule copy"
cp -R "$PACKAGE_SOURCE" "$T/changed-rule/src" || fatal "could not copy the package"
cp "$REPO/bin/scrub-transcript-secrets" "$T/changed-rule/bin/" || fatal "could not copy the launcher"
"$PY" - "$T/changed-rule/src/secret_redaction/rules.py" <<'PY' || fatal "could not change the rule in the copy"
import sys
source = open(sys.argv[1]).read()
rule = 'rb"gh[pousr]_[A-Za-z0-9]{30,}"'
assert source.count(rule) == 1
open(sys.argv[1], "w").write(source.replace(rule, 'rb"gh[pousr]_[A-Za-z0-9]{29,}"'))
PY
OUT="$(SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
       "$T/changed-rule/bin/scrub-transcript-secrets" --apply --json 2>&1)"
check "a changed rule reads every transcript again, and says why" \
      "$(summary scanned unchanged <<< "$OUT"):$(grep -c 'the scrubber changed since the record' <<< "$OUT")" "3:0:1"

# Recorded again under the real scrubber, then one transcript goes on growing,
# as a live session's does.
run --apply >/dev/null
line "env\\nGH_TOKEN=$SHAPELESS\\nend" >> "$ROOT/proj/c2.jsonl"
OUT="$(run --apply --json)"
check "a transcript that grew since its record is read again, alone, and scrubbed" \
      "$(summary scanned unchanged scrubbed <<< "$OUT"):$(grep -cF "$SHAPELESS" "$ROOT/proj/c2.jsonl")" "1:2:1:0"

# The rewritten file is recorded at its new stat, not at the one it was read
# at. At the old one, every file scrubbed would be read again on every run.
chmod 000 "$ROOT"/proj/c*.jsonl
OUT="$(run --apply --json)"
chmod 600 "$ROOT"/proj/c*.jsonl
check "a transcript just scrubbed is recorded as rewritten: the next run opens nothing" \
      "$(grep -c 'SKIP (unreadable)' <<< "$OUT"):$(summary scanned unchanged <<< "$OUT")" "0:0:3"

# A dry run records what it read clean, and nothing it would have scrubbed.
fresh
line "nothing to see" > "$ROOT/proj/c.jsonl"
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
run --dry-run >/dev/null
chmod 000 "$ROOT/proj/c.jsonl"
OUT="$(run --apply --json)"
chmod 600 "$ROOT/proj/c.jsonl"
check "a dry run records the clean transcript, not the one it would scrub: the apply after it opens and scrubs only that one" \
      "$(grep -c 'SKIP (unreadable)' <<< "$OUT"):$(summary scanned unchanged scrubbed <<< "$OUT"):$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl")" "0:1:1:1:0"

fresh
printf 'this is not json at all GH_TOKEN=%s\n' "$SHAPELESS" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
OUT="$(run --apply)"
check "a refused transcript is not recorded: the next run refuses it again" \
      "$(grep -c 'REFUSED' <<< "$OUT")" "1"

# A run killed part-way (the unit's time limit, its memory ceiling) keeps what it
# read: the record is saved every 200 files read. The hook kills the run at the
# 251st file, the only one with something to scrub.
fresh
for n in $(seq -w 1 250); do line "nothing to see, transcript $n" > "$ROOT/proj/c$n.jsonl"; done
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/zz.jsonl"
# shellcheck disable=SC2016  # $PPID is the subject, as its hook's sh sees it
SCRUB_TRANSCRIPT_PRE_WRITE_HOOK='kill -KILL $PPID' SCRUB_TRANSCRIPT_ROOTS="$ROOT" \
    SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply >/dev/null 2>&1; RC_KILLED=$?
OUT="$(run --apply --json)"
check "a run killed part-way keeps the record of the first 200 files it read" \
      "$RC_KILLED:$(summary unchanged scanned scrubbed <<< "$OUT")" "137:200:51:1"

# A run over some roots keeps the record of the others, which it did not read.
fresh
rm -rf "$T/other" && mkdir -p "$T/other/proj"
line "nothing to see" > "$ROOT/proj/c.jsonl"
line "nothing to see either" > "$T/other/proj/o.jsonl"
SCRUB_TRANSCRIPT_ROOTS="$ROOT:$T/other" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply >/dev/null 2>&1
run --apply >/dev/null
chmod 000 "$T/other/proj/o.jsonl"
OUT="$(SCRUB_TRANSCRIPT_ROOTS="$ROOT:$T/other" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply --json 2>&1)"
chmod 600 "$T/other/proj/o.jsonl"
check "a run over one root keeps the record of another: the next run over both opens neither" \
      "$(grep -c 'SKIP (unreadable)' <<< "$OUT"):$(summary unchanged <<< "$OUT")" "0:2"
rm -rf "$T/other"

# Kept only while the file exists, or the record would grow with every
# directory ever removed.
fresh
mkdir -p "$T/other/proj"
line "nothing to see" > "$ROOT/proj/c.jsonl"
line "gone soon" > "$T/other/proj/gone.jsonl"
SCRUB_TRANSCRIPT_ROOTS="$ROOT:$T/other" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply >/dev/null 2>&1
grep -q 'gone.jsonl' "$STATE/seen.json" || fatal "the other root's file was never recorded, so the row has no premise"
rm "$T/other/proj/gone.jsonl"
run --apply >/dev/null
check "a recorded file outside this run's roots that is gone is dropped from the record" \
      "$(grep -c 'gone.jsonl' "$STATE/seen.json")" "0"
rm -rf "$T/other"

# Size and mtime can be carried over by a copy (cp -p, a restore). A file put
# in a recorded one's place has a new inode, and is read.
fresh
line "env\\nGX_TOKEX=$SHAPELESS\\nend" > "$ROOT/proj/c.jsonl"
run --apply >/dev/null
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$T/same-size.jsonl"
touch -r "$ROOT/proj/c.jsonl" "$T/same-size.jsonl"
[[ "$(stat -c %s "$T/same-size.jsonl")" == "$(stat -c %s "$ROOT/proj/c.jsonl")" ]] \
    || fatal "the replacement is not the same size, so the row has no premise"
mv "$T/same-size.jsonl" "$ROOT/proj/c.jsonl"
run --apply >/dev/null
check "a transcript replaced by a copy with the same size and mtime is read, and scrubbed" \
      "$(grep -cF "$SHAPELESS" "$ROOT/proj/c.jsonl")" "0"

fresh
line "nothing here" > "$ROOT/proj/c.jsonl"
run --apply >/dev/null
printf 'not json' > "$STATE/seen.json"
OUT="$(run --apply --json)"; RC_RECORD=$?
check "an unreadable record is said so, every transcript is read again, and the run passes" \
      "$(grep -c 'record unreadable' <<< "$OUT"):$(summary scanned <<< "$OUT"):$RC_RECORD" "1:1:0"

# What a killed run left in the state directory is removed once it is stale: a
# staged scrubbed form, and a record that was being saved. A fresh one may be a
# run's that is still going.
fresh
touch -d '2 hours ago' "$STATE/scrubbing-killed" "$STATE/seen.json.killed"
touch "$STATE/scrubbing-fresh" "$STATE/seen.json.fresh"
run --apply >/dev/null
check "a stale staged file and a stale record being saved are removed, and fresh ones are left" \
      "$(cd "$STATE" && printf '%s\n' scrubbing-* seen.json.* | paste -sd ' ' -)" "scrubbing-fresh seen.json.fresh"

# The state directory holds the path of every file read, and the staged forms:
# a run creates it for its owner alone, whatever the umask.
NEW_STATE="$T/new-state"
(umask 022; SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$NEW_STATE" "$SCRUB" --dry-run >/dev/null 2>&1)
check "a state directory the run creates is its owner's alone" "$(stat -c %a "$NEW_STATE" 2>&1)" "700"

# A backup is a second copy of the same credentials: it is its owner's alone
# from the moment it exists, whatever the mode of the file beside it.
fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
chmod 644 "$ROOT/proj/s.jsonl"
# shellcheck disable=SC2016  # expanded by the subject's sh, per file and point
BACKUP_MODE_FILE="$T/backup-mode" \
    SCRUB_TRANSCRIPT_PRE_WRITE_HOOK='if [ "$SCRUB_TRANSCRIPT_HOOK_POINT" = after-backup ]; then stat -c %a "$SCRUB_TRANSCRIPT_FILE.prescrub" > "$BACKUP_MODE_FILE"; fi' \
    SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply >/dev/null 2>&1
check "a backup is readable by its owner alone while it exists, and the file keeps its own mode" \
      "$(cat "$T/backup-mode" 2>&1):$(stat -c %a "$ROOT/proj/s.jsonl")" "600:644"

# A live session's last line may have no newline yet. A block reader that
# dropped it would verify against the same short stream, pass, and lose it.
fresh
printf '{"type":"user","message":{"role":"user","content":"env\\nGH_TOKEN=%s\\nthe last words"}}' \
    "$SHAPELESS" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a credential on a last line with no newline is scrubbed, and the line kept" \
      "$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl"):$(grep -c 'the last words' "$ROOT/proj/s.jsonl"):$(json_ok "$ROOT/proj/s.jsonl")" "0:1:ok"

# A line longer than a block (2 MiB of tool output, against 1 MiB blocks) is
# read whole. Cut in two, each half would fail to parse and the file be refused.
fresh
"$PY" - "$ROOT/proj/s.jsonl" "$SHAPELESS" <<'PY' || fatal "could not write the long line"
import json, sys
LONG_LINE_BYTES = 2 * 1024 * 1024
text = "x" * LONG_LINE_BYTES + "\nGH_TOKEN=" + sys.argv[2] + "\nend"
open(sys.argv[1], "w").write(json.dumps({"type": "user", "message": {"role": "user", "content": text}}) + "\n")
PY
run --apply >/dev/null
check "a line longer than a block is read whole: its credential is scrubbed and it still parses" \
      "$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl"):$(json_ok "$ROOT/proj/s.jsonl")" "0:ok"

# Read in blocks, never whole. Peak memory for a 64 MB transcript with one
# credential in it, scanned, scrubbed and verified, against the same run over a
# one-line transcript: what the interpreter itself costs differs by version, the
# growth with the file's size is the rule. A reader that held the whole file
# would grow by several times its size.
peak_kb_of_apply() {
    SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" "$PY" -c 'import resource, subprocess, sys
subprocess.run(sys.argv[1:], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)' "$SCRUB" --apply
}
fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/one.jsonl"
ONE_LINE_PEAK_KB="$(peak_kb_of_apply)"
fresh
"$PY" - "$ROOT/proj/big.jsonl" "$SHAPELESS" <<'PY' || fatal "could not write the big transcript"
import json, sys
path, value = sys.argv[1], sys.argv[2]
FILLER_LINES = 64 * 1024
record = lambda text: json.dumps({"type": "user", "message": {"role": "user", "content": text}}) + "\n"
filler = record("x" * 1000)
with open(path, "w") as fh:
    for i in range(FILLER_LINES):
        fh.write(filler)
        if i == FILLER_LINES // 2:
            fh.write(record("env\nGH_TOKEN=%s\nend" % value))
PY
BIG_BYTES="$(stat -c %s "$ROOT/proj/big.jsonl")"
BIG_PEAK_KB="$(peak_kb_of_apply)"
if [[ "$ONE_LINE_PEAK_KB" =~ ^[0-9]+$ && "$BIG_PEAK_KB" =~ ^[0-9]+$ ]]; then
    growth_under_a_quarter="$(( (BIG_PEAK_KB - ONE_LINE_PEAK_KB) * 1024 < BIG_BYTES / 4 ))"
else
    growth_under_a_quarter="no measurement: $ONE_LINE_PEAK_KB, $BIG_PEAK_KB"
fi
check "a 64 MB transcript is scanned, scrubbed and verified in under a quarter of its size more memory than one line" \
      "$growth_under_a_quarter:$(grep -cF "$SHAPELESS" "$ROOT/proj/big.jsonl")" "1:0"

# A long run of capitals with no name in it must cost time in proportion to its
# length: base64 of zero bytes is all `A`, and a hex dump may be in capitals.
# Read with a pattern that tries a name at every capital, 300,000 of them take
# many minutes, and a nightly run would stop at the same file every night.
fresh
"$PY" - "$ROOT/proj/s.jsonl" <<'PY' || fatal "could not write the run of capitals"
import json, sys
LONG_RUN_CHARS = 300_000
HEX_WORDS = 2_000
text = "A" * LONG_RUN_CHARS + " 0123456789ABCDEF" * HEX_WORDS + "0123456789ABCDEF" * HEX_WORDS
open(sys.argv[1], "w").write(json.dumps({"type": "user", "message": {"role": "user", "content": text}}) + "\n")
PY
LONG_RUN_TIMEOUT_SECONDS=30
timeout "$LONG_RUN_TIMEOUT_SECONDS" env SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
    "$SCRUB" --dry-run >/dev/null 2>&1
check "a long run of capitals with no name in it is read in seconds, not minutes" "$?" "0"

# A JWT's first part runs up to its dot, and `eyJ` is base64url itself. Tried
# at every `eyJ` in a run of them, each try read on to the run's end before
# failing for want of the dot: the square of the run. A part is read only from
# the start of its run, so the run is read once. Three records: `eyJ`
# repeated, parts joined by dots whose signature is too short, and Basic
# headers one after another, each with a value no rule takes.
fresh
"$PY" - "$ROOT/proj/s.jsonl" <<'PY' || fatal "could not write the runs of a JWT's parts"
import json, sys
REPEATS = 300_000
texts = ("eyJ" * REPEATS, "eyJabcdefgh." * (REPEATS // 4), "Authorization: Basic " * (REPEATS // 6))
with open(sys.argv[1], "w") as transcript:
    for text in texts:
        transcript.write(json.dumps({"type": "user", "message": {"role": "user", "content": text}}) + "\n")
PY
cp "$ROOT/proj/s.jsonl" "$T/runs-of-jwt-parts.jsonl"
timeout "$LONG_RUN_TIMEOUT_SECONDS" env SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
    "$SCRUB" --apply >/dev/null 2>&1
check "a megabyte of eyJ, of a JWT's parts, and of Basic headers is read in seconds, and left as it was" \
      "$?:$(same_or_differs "$ROOT/proj/s.jsonl" "$T/runs-of-jwt-parts.jsonl")" "0:same"

echo
echo "=== the search: a costly rule is tried only where it could match ==="

# THREE RULES COST MOST OF A SCAN, because none starts with a fixed string: a
# name may open with any capital, and a URL's scheme with any letter. Run over
# a whole block, each makes the regex engine try a match at every byte. The
# scrub tries each only where a fixed string says a match could be (`://`, a
# credential word, PAT), at the one place such a match would start, with the
# rule's own pattern.
#
# compare-searches.py scrubs each block both ways, in memory: by the scrub's
# search, and by the plain one, every rule over the whole block, which is the
# definition of what is replaced. It says whether the two gave the same bytes
# and counts, and what each cost.
COMPARE="$REPO/scripts/compare-searches.py"
[[ -f "$COMPARE" ]] || fatal "no $COMPARE"
SEARCH_DIR="$T/search"
mkdir -p "$SEARCH_DIR" || fatal "cannot create $SEARCH_DIR"
"$PY" - "$SEARCH_DIR" "$SHAPELESS" "$URLPW" "$GHO" "$PEMHDR" "$PEMB64" "$PEMFTR" <<'PY' || fatal "could not write the search corpora"
import base64, json, random, sys

directory, shapeless, url_password, github_token, key_header, key_body, key_footer = sys.argv[1:8]
MEBIBYTE = 1024 * 1024
PROSE_CORPUS_BYTES = 8 * MEBIBYTE
BASE64_CORPUS_BYTES = 6 * MEBIBYTE
HARD_CORPUS_BYTES = 3 * MEBIBYTE
# What ordinary tool output holds: mostly plain words, and now and then a path, a plain URL, or
# capitals that are no credential's name. One word in OCCASIONAL_EVERY_WORDS is an occasional one.
PLAIN_WORDS = (
    "the", "scrub", "reads", "each", "file", "in", "blocks", "and", "a", "rule", "is", "tried",
    "where", "it", "could", "match", "x = y + 1;", "README.md", "2026-11-29T03:18:32Z", "return",
    "def", "import", "line", "of", "output", "from", "tool", "with", "some", "words", "before",
    "after", "result", "status", "ok", "true", "None", "42", "src/main.py:17", "{", "}",
)
OCCASIONAL_WORDS = (
    "PATH=/usr/local/bin:/usr/bin", "export LANG=C.UTF-8", "see https://example.com/docs/page",
    "ssh://git@example.com/team/repository.git", "the TOKEN", "a PATTERN", "COMPAT=1",
    "MAX_TOKENS=4096", "HTTP_PROXY=", "the SECRET",
)
OCCASIONAL_EVERY_WORDS = 200
RECORD_CHARACTERS = (500, 4_000, 30_000)
BASE64_EVERY_RECORDS = 7
BASE64_RAW_BYTES = 3_000
TEXT_LINE_WORDS = 14
generator = random.Random(20261129)


def word():
    is_occasional = generator.randrange(OCCASIONAL_EVERY_WORDS) == 0
    return generator.choice(OCCASIONAL_WORDS if is_occasional else PLAIN_WORDS)


def prose(characters):
    words = []
    length = 0
    while length < characters:
        words.append(word())
        length += len(words[-1]) + 1
    return " ".join(words)


def record(text):
    return json.dumps({"type": "user", "message": {"role": "user", "content": text}}) + "\n"


longest_scheme = "a" + "1" * 31
userinfo = "://user:" + url_password + "@db.example.com/app"
HARD_CASES = [
    "token " + github_token + " here",
    "MY_SERVICE_TOKEN=" + shapeless,
    'export DB_PASSWORD="horse ' + shapeless + '"',
    '    export API_KEY="indented ' + shapeless + '"  # with a comment',
    "GITHUB_PAT='" + shapeless + "'",
    "PAT=" + shapeless,
    "CLIENT_SECRET=" + shapeless + " and APIKEY=" + shapeless,
    "FIRST_TOKEN=" + shapeless + ",SECOND_PASSWD=" + shapeless,
    "GLUED_TOKEN=" + shapeless + "INNER_TOKEN=" + shapeless,
    'if [ "$SERVICE_TOKEN" = "' + shapeless + '" ]; then OTHER_CREDENTIAL=\'' + shapeless + "'; fi",
    "A" * 700 + "_TOKEN=" + shapeless,
    "TOKEN" * 300 + " is no assignment",
    "SECRET" * 300 + "=" + shapeless,
    "API_KEY=$API_KEY_FROM_VAULT and SECRET=<your secret here>",
    "COMPAT=" + shapeless + " XPAT=" + shapeless + " MY_PATH=/usr/local/bin MAX_TOKENS=4096",
    "TOKEN=[" + shapeless + "] and SECRET=(" + shapeless + ")",
    "Authorization: Bearer " + shapeless,
    "postgres" + userinfo,
    "redis://:" + url_password + "@cache.example.com:6379",
    "see https" + userinfo + " and ftp" + userinfo + " on one line",
    longest_scheme + userinfo,
    "b" + longest_scheme + userinfo,
    "1234" + userinfo,
    "9" * 40 + "ab" + userinfo,
    "a.b+c-d" + userinfo,
    "x+1.2-3" + userinfo,
    "ssh://git@github.com/example/repository.git and https://example.com:8443/path?user=a@b",
    "://" * 200 + " and " + ("a://b:" + "c" * 20) * 50,
    key_header + "\n" + key_body + "\n" + key_body + "\n" + key_footer,
]

with open(directory + "/prose.jsonl", "w") as transcript:
    written = 0
    index = 0
    while written < PROSE_CORPUS_BYTES:
        if index % BASE64_EVERY_RECORDS == BASE64_EVERY_RECORDS - 1:
            text = base64.b64encode(generator.randbytes(BASE64_RAW_BYTES)).decode()
        else:
            text = prose(RECORD_CHARACTERS[index % len(RECORD_CHARACTERS)])
        written += transcript.write(record(text))
        index += 1

with open(directory + "/base64.jsonl", "w") as transcript:
    written = 0
    while written < BASE64_CORPUS_BYTES:
        written += transcript.write(record(base64.b64encode(generator.randbytes(BASE64_RAW_BYTES)).decode()))

with open(directory + "/hard.jsonl", "w") as transcript:
    written = 0
    index = 0
    while written < HARD_CORPUS_BYTES:
        hard_case = HARD_CASES[index % len(HARD_CASES)]
        written += transcript.write(record(prose(2_000) + "\n" + hard_case + "\n" + prose(2_000)))
        index += 1

with open(directory + "/hard.txt", "w") as text_file:
    written = 0
    index = 0
    while written < HARD_CORPUS_BYTES:
        lines = [" ".join(word() for _ in range(TEXT_LINE_WORDS)) for _ in range(20)]
        lines.append(HARD_CASES[index % len(HARD_CASES)])
        written += text_file.write("\n".join(lines) + "\n")
        index += 1
PY
# The summary line of a comparison, and one field of it.
compared() { "$PY" -I -S "$COMPARE" "$@" 2>&1 | tail -n 1; }
field() { grep -o "\\b$1=[0-9.]*" | cut -d= -f2; }
# "yes" when a comparison's summary line shows the scrub's search taking under
# half the plain one's time. Anything else, a line that is no summary among
# them, is not a pass.
took_under_half() {
    "$PY" -c 'import sys
plain_seconds, scrub_seconds = float(sys.argv[1]), float(sys.argv[2])
print("yes" if plain_seconds > 0 and scrub_seconds * 2 < plain_seconds else "no")' \
        "$(field plain_seconds <<<"$1")" "$(field scrub_seconds <<<"$1")" 2>/dev/null || echo "no measurement"
}

# Two transcripts with nothing to replace in them. The plain search takes five
# to six times as long on each; half is the bar, so that a slow machine does
# not fail a row and a search back at every byte does. It takes both to hold
# every anchor: without the name rules' the first reads at 1.3 times the plain
# search's speed, and without url-password's the second reads at 1.7 times
# (the first still at 2.3, since a scheme can open at any letter and ordinary
# text has fewer of them in a row).
check "a transcript of ordinary text is scrubbed in under half the time that trying every rule at every byte takes" \
      "$(took_under_half "$(compared "$SEARCH_DIR/prose.jsonl")")" "yes"
check "...and so is one of base64, where a scheme could open at any letter" \
      "$(took_under_half "$(compared "$SEARCH_DIR/base64.jsonl")")" "yes"

# The same answer, in every way a file is read: names quoted every way, two on
# a line, one glued behind another's value, a name of 700 characters, schemes at
# the longest length read and one past it, placeholders and the names PAT must
# not reach, a private key.
SEARCH_CORPORA=(
    "a transcript|hard.jsonl|"
    "a text file|hard.txt|"
    "a text file in use|hard.txt|--in-use"
)
for corpus in "${SEARCH_CORPORA[@]}"; do
    title="${corpus%%|*}"; rest="${corpus#*|}"
    file="${rest%%|*}"; option="${rest#*|}"
    # shellcheck disable=SC2086  # the option is one word or none
    COMPARED="$(compared $option "$SEARCH_DIR/$file")"
    replaced_any="$([[ "$(field replacements <<<"$COMPARED")" -gt 0 ]] 2>/dev/null && echo some || echo none)"
    check "the scrub's search and the plain one give the same bytes and counts in $title" \
          "$(field differing_blocks <<<"$COMPARED"):$replaced_any" "0:some"
done

# A scheme is a letter and up to 31 more characters. The search looks back from
# `://` for the letter that opens it, no further than a scheme is long. The two
# rows that leave a line alone hold the rule's own bound from the other side:
# the search tries the rule's pattern and nothing else, so it can make no match
# the pattern does not make.
URL_USERINFO="://user:$URLPW@db.example.com/app"
LONGEST_SCHEME="a$(printf '1%.0s' {1..31})"
fresh
line "the address $LONGEST_SCHEME$URL_USERINFO is read" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a scheme of a letter and 31 digits, the longest read, has its password replaced" \
      "$(grep -cF "$URLPW" "$ROOT/proj/s.jsonl"):$(grep -c 'REDACTED:url-password' "$ROOT/proj/s.jsonl")" "0:1"
fresh
line "the address ${LONGEST_SCHEME}1$URL_USERINFO is not" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "...and a letter with 32 digits after it is no scheme: the line is left alone" \
      "$(grep -cF "$URLPW" "$ROOT/proj/s.jsonl"):$(grep -c 'REDACTED' "$ROOT/proj/s.jsonl")" "1:0"
fresh
line "the address 99ab$URL_USERINFO is read" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "digits in front of a scheme do not hide it" \
      "$(grep -cF "$URLPW" "$ROOT/proj/s.jsonl"):$(grep -c 'REDACTED:url-password' "$ROOT/proj/s.jsonl")" "0:1"
fresh
line "the address 1234$URL_USERINFO is not" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a scheme with no letter in it is none: the line is left alone" \
      "$(grep -cF "$URLPW" "$ROOT/proj/s.jsonl"):$(grep -c 'REDACTED' "$ROOT/proj/s.jsonl")" "1:0"
fresh
line "the address x+1.2-3$URL_USERINFO is read" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a scheme may hold digits and signs after its letter, and none of them hides the letter" \
      "$(grep -cF "$URLPW" "$ROOT/proj/s.jsonl"):$(grep -c 'x+1.2-3://user:<REDACTED:url-password>@' "$ROOT/proj/s.jsonl")" "0:1"
fresh
line "first https$URL_USERINFO then ftp$URL_USERINFO and no more" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "two URLs on one line both lose their passwords" \
      "$(grep -cF "$URLPW" "$ROOT/proj/s.jsonl"):$(grep -o 'REDACTED:url-password' "$ROOT/proj/s.jsonl" | wc -l | tr -d ' ')" "0:2"

# A name is read from the start of its run of name characters, however far
# back from the credential word that is, and each name on a line is read.
fresh
line "env\\n$(printf 'A%.0s' {1..700})_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a name of 700 characters is read from its start, and its value replaced" \
      "$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl"):$(grep -c '_TOKEN=<REDACTED:by-name>' "$ROOT/proj/s.jsonl")" "0:1"
fresh
line "env FIRST_TOKEN=$SHAPELESS,SECOND_PASSWD=$SHAPELESS end" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "two names on one line both lose their values" \
      "$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl"):$(grep -o 'REDACTED:by-name' "$ROOT/proj/s.jsonl" | wc -l | tr -d ' ')" "0:2"
fresh
line "env GLUED_TOKEN=${SHAPELESS}INNER_TOKEN=$SHAPELESS end" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "a name inside another's value is part of that value, replaced with it and not read again" \
      "$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl"):$(grep -o 'REDACTED:by-name' "$ROOT/proj/s.jsonl" | wc -l | tr -d ' '):$(grep -c 'INNER_TOKEN' "$ROOT/proj/s.jsonl")" "0:1:0"
fresh
line "A_TOKEN=$SHAPELESS B_SECRET=$SHAPELESS C_PASSWORD=$SHAPELESS D_PASSWD=$SHAPELESS E_API_KEY=$SHAPELESS F_APIKEY=$SHAPELESS G_CREDENTIAL=$SHAPELESS H_PAT=$SHAPELESS" \
    > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "every credential word, and PAT, is a place the search looks" \
      "$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl"):$(grep -o 'REDACTED:by-name' "$ROOT/proj/s.jsonl" | wc -l | tr -d ' ')" "0:8"

# The search must add no cost of its own to what a rule's pattern costs. A
# megabyte of one credential word after another is one run of name characters:
# looked at again from every word in it, it would take minutes. The same goes
# for a run of `PAT_`, and for `://` over and over: where nothing follows it,
# where a URL's ending follows it and a scheme is in front, and where the
# ending follows and no scheme is.
fresh
"$PY" - "$ROOT/proj/s.jsonl" <<'PY' || fatal "could not write the runs of fixed strings"
import json, sys
WORD_REPEATS = 200_000
SCHEME_END_REPEATS = 300_000
URL_REPEATS = 50_000
text = " ".join((
    "TOKEN" * WORD_REPEATS,
    "PAT_" * WORD_REPEATS,
    "://" * SCHEME_END_REPEATS,
    ("a://b:" + "c" * 20) * URL_REPEATS,
    "x://y:z@" * URL_REPEATS,
    "1://y:z@" * URL_REPEATS,
))
open(sys.argv[1], "w").write(json.dumps({"type": "user", "message": {"role": "user", "content": text}}) + "\n")
PY
timeout "$LONG_RUN_TIMEOUT_SECONDS" env SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
    "$SCRUB" --dry-run >/dev/null 2>&1
check "a megabyte of credential words, of PAT_, and of :// is read in seconds, not minutes" "$?" "0"

# A run of credential words is one name, read once, whatever follows it. With
# an `=` after it and no value long enough to take, a name pattern that tries
# each word of the name in turn reads the rest of the run again from every one
# of them: the square of the run's length, and a nightly run that stops at the
# same file every night.
fresh
"$PY" - "$ROOT/proj/s.jsonl" <<'PY' || fatal "could not write the runs of words before an assignment"
import json, sys
WORD_REPEATS = 200_000
text = " ".join((
    "TOKEN" * WORD_REPEATS + "=x and on",
    "A_SECRET_" * (WORD_REPEATS // 2) + "=",
    "PAT_" * WORD_REPEATS + "PAT=x",
))
open(sys.argv[1], "w").write(json.dumps({"type": "user", "message": {"role": "user", "content": text}}) + "\n")
PY
timeout "$LONG_RUN_TIMEOUT_SECONDS" env SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
    "$SCRUB" --dry-run >/dev/null 2>&1
check "...and so is a megabyte of credential words that ends in an assignment with no value to take" "$?" "0"
# The same text in a plain text file, where a name rule reads real quotes too.
# In a directory of this group's own: the text roots' helpers come later.
SEARCH_TEXT_ROOT="$SEARCH_DIR/text-root"
mkdir -p "$SEARCH_TEXT_ROOT" || fatal "cannot create $SEARCH_TEXT_ROOT"
"$PY" -c 'import json, sys
sys.stdout.write(json.load(open(sys.argv[1]))["message"]["content"] + "\n")' "$ROOT/proj/s.jsonl" > "$SEARCH_TEXT_ROOT/runs-of-words.txt"
forget_record
timeout "$LONG_RUN_TIMEOUT_SECONDS" env SCRUB_TRANSCRIPT_STATE="$STATE" \
    "$SCRUB" --text-root "$SEARCH_TEXT_ROOT" --dry-run >/dev/null 2>&1
check "...and so is the same megabyte in a text file" "$?" "0"

# Whatever an anchor says, the search goes on from past the place its gate
# matched. A gate that matched nothing, and an anchor that asked to look again
# from the same place, would otherwise hold a run at one byte for ever.
SEARCH_MOVES_ON_TIMEOUT_SECONDS=10
timeout "$SEARCH_MOVES_ON_TIMEOUT_SECONDS" "$PY" -I -S - "$PACKAGE_SOURCE" <<'PY' >/dev/null 2>&1
import re, sys

sys.path.insert(0, sys.argv[1])
from secret_redaction import anchored

stays_in_place = anchored.Anchor(
    gate=re.compile(b""),
    match_start=lambda data, gate_start, last_replacement_end: None,
    next_search_start=lambda data, gate_match: gate_match.start(),
)
scrubbed, found = anchored.substitute(b"x" * 1000, stays_in_place, re.compile(b"y"), lambda match: b"")
sys.exit(0 if (scrubbed, found) == (b"x" * 1000, 0) else 1)
PY
check "a search moves on from a gate that matched nothing, and ends" "$?" "0"

# The comparison must not read "I could not look" as "the same": it is what a
# search is held against before it is trusted with a real history.
"$PY" -I -S "$COMPARE" "$T/no-such-file.jsonl" >/dev/null 2>&1
check "a comparison that could read no file is COULD NOT RUN (2), never 'the same'" "$?" "2"
: > "$T/empty.jsonl"
"$PY" -I -S "$COMPARE" "$T/empty.jsonl" >/dev/null 2>&1
check "...and so is one whose only file is empty: it read no block" "$?" "2"
# A file that stops being readable after its first block gave a block and was
# not read: with no other file, nothing was compared to its end. A copy of the
# package whose reader fails there stands in for a disk that does.
mkdir -p "$T/failing-read/scripts" || fatal "cannot create the failing copy's directory"
cp -R "$PACKAGE_SOURCE" "$T/failing-read/src" || fatal "could not copy the package"
cp "$COMPARE" "$T/failing-read/scripts/" || fatal "could not copy the comparison"
cat >> "$T/failing-read/src/secret_redaction/at_rest.py" <<'PY' || fatal "could not make the copy's reader fail"


_file_blocks_that_reads_to_the_end = file_blocks


def file_blocks(path, scrubbed, mode):
    """Yield a file's first block, then fail as a disk that stopped answering would.

    An empty file has no first block, and is read to its end.
    """
    for block in _file_blocks_that_reads_to_the_end(path, scrubbed, mode):
        yield block
        raise OSError(5, "Input/output error")
PY
OUT="$("$PY" -I -S -B "$T/failing-read/scripts/compare-searches.py" "$SEARCH_DIR/hard.jsonl" 2>&1)"; RC_HALF_READ=$?
check "...and so is one whose only file stopped being readable after its first block" \
      "$(tail -n 1 <<<"$OUT" | field files):$(tail -n 1 <<<"$OUT" | field unreadable):$(tail -n 1 <<<"$OUT" | field blocks):$RC_HALF_READ" "0:1:1:2"
# Beside it, an empty file is read to its end and holds no block: the one block
# read came from a file that was not, so nothing was compared whole.
OUT="$("$PY" -I -S -B "$T/failing-read/scripts/compare-searches.py" "$T/empty.jsonl" "$SEARCH_DIR/hard.jsonl" 2>&1)"; RC_EMPTY_BESIDE_HALF_READ=$?
check "...and so is an empty file beside one that stopped being readable: no file read to its end held a block" \
      "$(tail -n 1 <<<"$OUT" | field files):$(tail -n 1 <<<"$OUT" | field unreadable):$(tail -n 1 <<<"$OUT" | field blocks):$RC_EMPTY_BESIDE_HALF_READ" "1:1:1:2"
# A comparison that never counted a difference would pass every row above. A
# copy of the package whose name anchor tries a name at its word, and not at
# the start of its run, misses a name with a prefix: the copy's own comparison
# must say so, name the file, and exit 1.
mkdir -p "$T/broken-search/scripts" || fatal "cannot create the broken copy's directory"
cp -R "$PACKAGE_SOURCE" "$T/broken-search/src" || fatal "could not copy the package"
cp "$COMPARE" "$T/broken-search/scripts/" || fatal "could not copy the comparison"
"$PY" - "$T/broken-search/src/secret_redaction/anchored.py" <<'PY' || fatal "could not break the copy's name anchor"
import pathlib, sys
anchor = pathlib.Path(sys.argv[1])
source = anchor.read_text()
tried_at_the_runs_start = "    return run_start(data, word_start, _NAME_CHAR_BYTES, last_replacement_end)\n"
if source.count(tried_at_the_runs_start) != 1:
    sys.exit("the line that finds a name's start is not there once")
anchor.write_text(source.replace(tried_at_the_runs_start, "    return word_start\n"))
PY
line "env\\nMY_TOKEN=$SHAPELESS\\nend" > "$T/a-name-with-a-prefix.jsonl"
OUT="$("$PY" -I -S -B "$T/broken-search/scripts/compare-searches.py" "$T/a-name-with-a-prefix.jsonl" 2>&1)"; RC_DIFFERS=$?
check "a comparison of a search that misses a name says DIFFERS, names the file, counts the block and exits 1" \
      "$(grep -c '^DIFFERS .*a-name-with-a-prefix.jsonl' <<<"$OUT"):$(tail -n 1 <<<"$OUT" | field differing_blocks):$RC_DIFFERS" "1:1:1"
COMPARED="$(compared "$SEARCH_DIR/hard.jsonl" "$T/no-such-file.jsonl")"
check "...and one that could read some says how many it could not" \
      "$(field files <<<"$COMPARED"):$(field unreadable <<<"$COMPARED"):$(field differing_blocks <<<"$COMPARED")" "1:1:0"
COMPARE_HOME="$T/compare-home"
mkdir -p "$COMPARE_HOME/.claude/projects/open" "$COMPARE_HOME/.claude/projects/shut"
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$COMPARE_HOME/.claude/projects/open/s.jsonl"
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$COMPARE_HOME/.claude/projects/shut/s.jsonl"
chmod 000 "$COMPARE_HOME/.claude/projects/shut"
OUT="$(HOME="$COMPARE_HOME" "$PY" -I -S "$COMPARE" --discover 2>&1)"
chmod 755 "$COMPARE_HOME/.claude/projects/shut"
check "...and over what the scrub would read, a directory it could not list is said and counted" \
      "$(grep -c '^UNREADABLE .*shut' <<<"$OUT"):$(tail -n 1 <<<"$OUT" | field files):$(tail -n 1 <<<"$OUT" | field unreadable)" "1:1:1"

echo
echo "=== contract: exit codes, the audit line, root discovery ==="

fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
BEFORE="$(manifest)"
OUT="$(run --dry-run)"; RC_DRY=$?
check "a dry run changes nothing under the roots" \
      "$([[ "$BEFORE" == "$(manifest)" ]] && echo same || echo changed)" "same"
check "...exits 0" "$RC_DRY" "0"
check "...and says what it would do" "$(grep -c 'would scrub' <<< "$OUT")" "1"
check "...and logs mode=dry, not mode=apply" \
      "$(logline | grep -o 'mode=[a-z]*')" "mode=dry"

# The summary counts each file read once, and the ones with something to replace
# among them: "1 of 2 file(s) read" was read as one file read out of two.
fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
line "nothing here" > "$ROOT/proj/clean.jsonl"
check "a dry run's summary counts every file read, then those it would rewrite" \
      "$(run --dry-run | grep -o 'DRY RUN: [0-9]* file(s) read, [0-9]* of them would be rewritten')" \
      "DRY RUN: 2 file(s) read, 1 of them would be rewritten"
# The dry run recorded the clean file as read clean: forgotten, so the apply reads both again.
forget_record
check "...and an apply's, those it rewrote" \
      "$(run --apply | grep -o 'APPLIED: [0-9]* file(s) read, [0-9]* of them rewritten')" \
      "APPLIED: 2 file(s) read, 1 of them rewritten"

fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null
check "an apply logs mode=apply" "$(logline | grep -o 'mode=[a-z]*')" "mode=apply"
check "...and the audit line carries every counter" \
      "$(logline | grep -oE '(roots|scanned|unchanged|settling|scrubbed|replacements|skipped|refused|shred_failed)=' | wc -l | tr -d ' ')" "9"

fresh
line "nothing here" > "$ROOT/proj/s.jsonl"
run --apply >/dev/null; RC_CLEAN=$?
check "a clean sweep exits 0" "$RC_CLEAN" "0"

SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --root "$T/does-not-exist" >/dev/null 2>&1
check "no usable root is COULD NOT RUN (2), never a clean sweep of nothing" "$?" "2"

SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
    "$SCRUB" --apply --dry-run >/dev/null 2>&1
check "--apply with --dry-run is a usage error (2)" "$?" "2"

mkdir -p "$T/emptybin"
fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
# The interpreter is named here: with PATH emptied the launcher could not find it.
PATH="$T/emptybin" SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" \
    "$PY" -I -S "$SCRUB" --apply >/dev/null 2>&1
check "a missing shred refuses to write at all (2)" "$?" "2"
check "...having touched nothing" "$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl")" "1"

# Two roots, one of them nested inside the other. The nested one must be
# dropped: scanning a file twice in one run makes the second pass see the mtime
# the first pass just set, and report a live-session skip that never happened.
fresh
mkdir -p "$T/other/proj"
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
line "env\\nLINEAR_API_KEY=$SHAPELESS\\nend" > "$T/other/proj/s.jsonl"
SCRUB_TRANSCRIPT_ROOTS="$ROOT:$T/other" SCRUB_TRANSCRIPT_STATE="$STATE" \
    "$SCRUB" --apply >/dev/null 2>&1
check "two roots are both swept" \
      "$(( $(grep -c 'REDACTED:by-name' "$ROOT/proj/s.jsonl") + \
           $(grep -c 'REDACTED:by-name' "$T/other/proj/s.jsonl") ))" "2"
check "...and the audit line counts them" "$(logline | grep -o 'roots=[0-9]*')" "roots=2"

fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
SCRUB_TRANSCRIPT_ROOTS="$ROOT:$ROOT/proj" SCRUB_TRANSCRIPT_STATE="$STATE" \
    "$SCRUB" --apply >/dev/null 2>&1
check "a root nested in another is dropped, not scanned twice" \
      "$(logline | grep -o 'roots=[0-9]*')" "roots=1"
check "...and nothing is reported as a phantom skip" \
      "$(logline | grep -o 'skipped=[0-9]*')" "skipped=0"

# A run must look at everything it was asked to, or say what it did not.
fresh
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/s.jsonl"
OUT="$(SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --root "$ROOT" --root "$T/no-such-root" --apply 2>&1)"; RC_MISSING_ROOT=$?
check "a named root that does not exist is COULD NOT RUN (2), named, with the other root untouched" \
      "$RC_MISSING_ROOT:$(grep -c 'no-such-root' <<<"$OUT"):$(grep -cF "$SHAPELESS" "$ROOT/proj/s.jsonl")" "2:1:1"
SCRUB_TRANSCRIPT_ROOTS="$ROOT:$T/no-such-root" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply >/dev/null 2>&1
check "...and so is one named in the environment" "$?" "2"

fresh
mkdir -p "$ROOT/proj/locked"
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/locked/s.jsonl"
chmod 000 "$ROOT/proj/locked"
OUT="$(run --apply --json)"
chmod 755 "$ROOT/proj/locked"
check "a directory under a transcript root that cannot be listed is a SKIP, said and counted" \
      "$(grep -c '^SKIP (unreadable directory) ' <<<"$OUT"):$(summary skipped <<<"$OUT")" "1:1"

# A link named like a transcript, to a file outside the root: followed, it would
# rewrite a file nobody named.
fresh
rm -rf "$T/outside"; mkdir -p "$T/outside/dir"
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$T/outside/target.jsonl"
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$T/outside/dir/inner.jsonl"
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$ROOT/proj/own.jsonl"
ln -s "$T/outside/target.jsonl" "$ROOT/proj/link.jsonl"
ln -s "$T/outside/dir" "$ROOT/proj/linkdir"
run --apply >/dev/null
check "a transcript root's own transcript is scrubbed" "$(grep -cF "$SHAPELESS" "$ROOT/proj/own.jsonl")" "0"
check "...a link under it to a transcript outside it is not followed" \
      "$(grep -cF "$SHAPELESS" "$T/outside/target.jsonl")" "1"
check "...nor one to a directory" "$(grep -cF "$SHAPELESS" "$T/outside/dir/inner.jsonl")" "1"

echo
echo "=== more places: prompt history, pastes, checkpoints and jobs ==="

# Text roots: every regular file under them, read as text, with no JSON check
# unless the file is a .jsonl.
TX="$T/text"
fresh_text() {
    rm -rf "$TX" "$STATE"
    mkdir -p "$TX" "$STATE"
}
run_text() {
    SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --text-root "$TX" "$@" 2>&1
}

fresh_text
printf 'export PATH=/usr/bin\nGH_TOKEN=%s\nexport EDITOR=vi\n' "$SHAPELESS" > "$TX/env.sh"
printf 'export PATH=/usr/bin\nGH_TOKEN=<REDACTED:by-name>\nexport EDITOR=vi\n' > "$T/env.expected"
run_text --apply >/dev/null
check "a credential in a plain text file under a text root is replaced" \
      "$(grep -c 'REDACTED:by-name' "$TX/env.sh")" "1"
check "...and every other byte of it is kept" "$(same_or_differs "$TX/env.sh" "$T/env.expected")" "same"

# The six shapes of issue 1 in a plain text file, where the quotes and the
# line ends are real ones: a JWT at a line's start, a Basic header as curl -v
# prints it, and each of the others bare.
fresh_text
{
  printf '%s\n' "$JWT"
  printf '> Authorization: Basic %s\r\n' "$BASIC_VALUE"
  printf 'keys: %s %s "%s"\n' "$STRIPE" "$OPENAI_PROJECT" "$OPENAI_SERVICE"
  printf "key='%s' token=%s\n" "$GOOGLE_KEY" "$NPM_TOKEN"
} > "$TX/notes.txt"
{
  printf '<REDACTED:jwt>\n'
  printf '> Authorization: Basic <REDACTED:basic-auth>\r\n'
  printf 'keys: <REDACTED:stripe-key> <REDACTED:openai-key> "<REDACTED:openai-key>"\n'
  printf "key='<REDACTED:google-api-key>' token=<REDACTED:npm-token>\n"
} > "$T/notes.expected"
run_text --apply >/dev/null
check "the six newer shapes are replaced in a plain text file, and every other byte of it is kept" \
      "$(same_or_differs "$TX/notes.txt" "$T/notes.expected")" "same"

# In a text file the quotes are real ones, and kept, so the file still parses
# as the shell or .env file it was. The JSON form, `NAME=\"…\"`, is in text
# files too: a string literal in source, or a JSON file.
# Each line pins one form: double, single, a _PAT name, text glued to the
# closing quote, a single-quoted value opening with what would elsewhere be a
# placeholder, an escaped quote inside double quotes, and the shell's '\''.
# The last two put each escape past the value's first eight characters, with
# more of the value after it: a pattern that read no character after an
# escape there left the value on disk.
SHELL_QUOTE_IDIOM="'\\''"
fresh_text
{
  printf 'export PATH=/usr/bin\n'
  printf 'OIDC_CLIENT_SECRET="%s"\n' "$SPACED"
  printf 'DB_PASSWORD='\''%s'\'' # set\n' "$SPACED"
  printf 'NOTION_PAT="%s"\n' "$SPACED"
  printf 'SMTP_PASSWORD="%s"glued%s # set\n' "$SHAPELESS" "$SHAPELESS"
  printf 'MAIL_PASSWORD='\''%%abcdefgh1'\''\n'
  printf 'QUOTE_PASSWORD="abc\\"def %s"\n' "$SPACED"
  printf 'IDIOM_TOKEN=%s\n' "'it${SHELL_QUOTE_IDIOM}s $SPACED'"
  printf 'FIRST_TOKEN="%s" MODE="kept as it is"\n' "$SHAPELESS"
  printf 'NEXT_TOKEN='\''abcdefghij'\'''\''next one'\'' tail\n'
  printf 'LATE_PASSWORD="%s\\"tail %s"\n' "$SPACED" "$SHAPELESS"
  printf 'LATE_TOKEN=%s\n' "'$SPACED${SHELL_QUOTE_IDIOM}s tail $SHAPELESS'"
} > "$TX/settings.env"
{
  printf 'export PATH=/usr/bin\n'
  printf 'OIDC_CLIENT_SECRET="<REDACTED:by-name>"\n'
  printf 'DB_PASSWORD='\''<REDACTED:by-name>'\'' # set\n'
  printf 'NOTION_PAT="<REDACTED:by-name>"\n'
  printf 'SMTP_PASSWORD="<REDACTED:by-name>" # set\n'
  printf 'MAIL_PASSWORD='\''<REDACTED:by-name>'\''\n'
  printf 'QUOTE_PASSWORD="<REDACTED:by-name>"\n'
  printf 'IDIOM_TOKEN='\''<REDACTED:by-name>'\''\n'
  printf 'FIRST_TOKEN="<REDACTED:by-name>" MODE="kept as it is"\n'
  printf 'NEXT_TOKEN='\''<REDACTED:by-name>'\'''\''next one'\'' tail\n'
  printf 'LATE_PASSWORD="<REDACTED:by-name>"\n'
  printf 'LATE_TOKEN='\''<REDACTED:by-name>'\''\n'
} > "$T/settings.expected"
printf 'cmd = "export GH_TOKEN=\\"%s\\" && run"\n' "$SHAPELESS" > "$TX/deploy.py"
printf 'cmd = "export GH_TOKEN=\\"<REDACTED:by-name>\\" && run"\n' > "$T/deploy.expected"
run_text --apply >/dev/null
check "in a text file, a double- or single-quoted value is replaced whole, its quotes kept" \
      "$(same_or_differs "$TX/settings.env" "$T/settings.expected")" "same"
check "...and so is one in escaped quotes, in a string literal" \
      "$(same_or_differs "$TX/deploy.py" "$T/deploy.expected")" "same"

# A quoted value never opens with whitespace or a quote: what follows a
# closing quote there is code. Read as values, these were rewritten into a
# syntax error, and a text root has no parse check to refuse it. (Code after a
# quote that opens with a separator, `".value."`, is guarded only where files
# are written back: see the checkpoint rows under discovery.)
fresh_text
{
  printf "cmd = 'export GH_TOKEN=' + token + ' && run'\n"
  printf 'env = "GITHUB_TOKEN=" + token + " more"\n'
  # shellcheck disable=SC2016  # the literal $GH_TOKEN is the fixture.
  printf '%s\n' "echo 'GH_TOKEN='\"\$GH_TOKEN\"' >> out.log'"
} > "$TX/concat.py"
cp "$TX/concat.py" "$T/concat.expected"
run_text --apply >/dev/null
check "string concatenation after a credential's name is code, not a quoted value" \
      "$(same_or_differs "$TX/concat.py" "$T/concat.expected")" "same"

# A PEM key in a text file is many real lines. The JSON form of the rule reads
# an escaped one inside a string, and never matches this.
fresh_text
printf 'key follows:\n%s\n%s\n%s\n%s\ndone\n' "$PEMHDR" "$PEMB64" "$PEMB64" "$PEMFTR" > "$TX/id_test"
run_text --apply >/dev/null
check "a private key in plain text, across real lines, is replaced" \
      "$(grep -c 'REDACTED:private-key' "$TX/id_test")" "1"
check "...its body is gone" "$(grep -cF -- "$PEMB64" "$TX/id_test")" "0"
check "...and the lines around it are kept, its two markers among them" \
      "$(grep -c -e '^key follows:$' -e '^done$' -e "^$PEMHDR\$" -e "^$PEMFTR\$" "$TX/id_test")" "4"
SCRUBBED_KEY_FILE="$(sha256sum < "$TX/id_test")"
rm -rf "$STATE"; mkdir -p "$STATE"
run_text --apply >/dev/null
check "a scrubbed key is a fixed point of the next full read" \
      "$(sha256sum < "$TX/id_test")" "$SCRUBBED_KEY_FILE"

# A key in a YAML block scalar: indented, with trailing spaces after its
# header. The marker keeps the body's indentation, or the block would end.
fresh_text
printf 'tls:\n  key: |\n    %s  \n    %s\n    %s\n    %s\n  other: x\n' \
    "$PEMHDR" "$PEMB64" "$PEMB64" "$PEMFTR" > "$TX/values.yaml"
run_text --apply >/dev/null
check "an indented key, its header followed by spaces, is replaced" \
      "$(grep -cF -- "$PEMB64" "$TX/values.yaml")" "0"
check "...its marker indented as the body was, the lines around it kept" \
      "$(grep -c -e '^    <REDACTED:private-key>$' -e '^  other: x$' -e "^    $PEMFTR\$" "$TX/values.yaml")" "3"

# A key as a file-reading tool prints it into a spilled output: a line number
# in front of every line.
fresh_text
printf '     1\t%s\n     2\t%s\n     3\t%s\n     4\t%s\n' "$PEMHDR" "$PEMB64" "$PEMB64" "$PEMFTR" > "$TX/numbered.txt"
run_text --apply >/dev/null
check "a private key in plain text with a line number on every line loses its body" \
      "$(grep -cF -- "$PEMB64" "$TX/numbered.txt"):$(grep -c 'REDACTED:private-key' "$TX/numbered.txt")" "0:1"
# The blanks after a line's number are part of its lead, as a listing that
# pads its lines prints them.
fresh_text
printf '   1\t  %s\n   2\t  %s\n   3\t  %s\n   4\t  %s\n' "$PEMHDR" "$PEMB64" "$PEMB64" "$PEMFTR" > "$TX/numbered-and-padded.txt"
run_text --apply >/dev/null
check "...and so does one with blanks after each line's number" \
      "$(grep -cF -- "$PEMB64" "$TX/numbered-and-padded.txt"):$(grep -c 'REDACTED:private-key' "$TX/numbered-and-padded.txt")" "0:1"
# The arrow some file-reading tools print after a line number, in place of the tab.
fresh_text
printf '     1→%s\n     2→%s\n     3→%s\n     4→%s\n' "$PEMHDR" "$PEMB64" "$PEMB64" "$PEMFTR" > "$TX/numbered-with-arrows.txt"
run_text --apply >/dev/null
check "...and one whose line numbers end in an arrow" \
      "$(grep -cF -- "$PEMB64" "$TX/numbered-with-arrows.txt"):$(grep -c 'REDACTED:private-key' "$TX/numbered-with-arrows.txt")" "0:1"

fresh_text
printf "grep -E '^SERVICE_PASSWORD=[^-a-z0-9]' .env\nAPI_TOKEN={{secrets.API_TOKEN}}\nCI_SECRET=(lookup_the_value)\nGH_TOKEN=%s\n" \
    "$SHAPELESS" > "$TX/deploy.sh"
run_text --apply >/dev/null
check "in a text root not in use, bracket-opened values are replaced like any other" \
      "$(grep -c -e "=\[^-a-z0-9\]" -e '={{secrets' -e '=(lookup' "$TX/deploy.sh"):$(grep -cF "$SHAPELESS" "$TX/deploy.sh")" "0:0"

# A rewritten file gets the rewrite's mtime. Put back, a rewrite that keeps the
# file's length would leave size, mtime and inode all as they were, and a
# size-and-mtime check (rsync, an editor) would not see it.
fresh_text
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$TX/old.txt"
touch -d '2020-01-02 03:04:05' "$TX/old.txt"
MTIME_BEFORE="$(stat -c %Y "$TX/old.txt")"
run_text --apply >/dev/null
check "a rewritten file's mtime is the rewrite's, not the one it had" \
      "$(grep -cF "$SHAPELESS" "$TX/old.txt"):$(( $(stat -c %Y "$TX/old.txt") > MTIME_BEFORE ))" "0:1"

# The sweep shreds a backup whose original is gone only where every backup is
# this tool's own. A text root holds other people's files.
fresh_text
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$TX/theirs.prescrub"
run_text --apply >/dev/null
check "a .prescrub in a text root with no original beside it is left alone" \
      "$(grep -cF "$SHAPELESS" "$TX/theirs.prescrub")" "1"

# A text root inside a transcript root is a different request, and is kept. A
# file both list (a .jsonl in it) is read once.
fresh
rm -rf "$T/both"; mkdir -p "$T/both/fh"
line "nothing here" > "$T/both/a.jsonl"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$T/both/fh/notes.txt"
line "nothing here" > "$T/both/fh/x.jsonl"
OUT="$(SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --root "$T/both" --text-root "$T/both/fh" --apply --json 2>&1)"
check "a text root inside a transcript root is kept, and its files read" \
      "$(grep -cF "$SHAPELESS" "$T/both/fh/notes.txt")" "0"
check "...and a file both list is read once" "$(summary scanned <<<"$OUT")" "3"

# Large tool output is spilled to projects/<proj>/<session>/tool-results/,
# and the transcript keeps only a pointer to it.
fresh
mkdir -p "$ROOT/proj/sess/tool-results" "$ROOT/proj/memory"
printf 'POSTGRES_PASSWORD=%s\n' "$SHAPELESS" > "$ROOT/proj/sess/tool-results/t1.txt"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$ROOT/proj/memory/note.md"
run --apply >/dev/null
check "a transcript root's spilled tool output (tool-results/) is scrubbed" \
      "$(grep -cF "$SHAPELESS" "$ROOT/proj/sess/tool-results/t1.txt")" "0"
check "...and no other file in it that is not a .jsonl is touched" \
      "$(grep -cF "$SHAPELESS" "$ROOT/proj/memory/note.md")" "1"

# The same key in a .py string literal, its newlines escaped: what the JSON
# form of the rule exists for, and text mode must keep it.
fresh_text
printf 'KEY = "%s\\n%s\\n%s\\n"\n' "$PEMHDR" "$PEMB64" "$PEMFTR" > "$TX/fixture.py"
run_text --apply >/dev/null
check "a key with escaped newlines in a source file is replaced too" \
      "$(grep -cF -- "$PEMB64" "$TX/fixture.py")" "0"

# A key written that way may end where its line does: a value cut off after a
# line of base64, with no closing quote. Whether it is replaced must not depend
# on what comes after it in the file. A pattern that takes "the end" for the end
# of the text it was handed sees the end of a block of about 1 MiB: the key was
# replaced as the last line of its block, and left anywhere else.
fresh_text
printf 'KEY=%s\\n%s\n' "$PEMHDR" "$PEMB64" > "$TX/cut-off-last.env"
printf 'KEY=%s\\n%s\nMODE=production\n' "$PEMHDR" "$PEMB64" > "$TX/cut-off-then-a-line.env"
printf 'KEY=%s\\n%s\r\nMODE=production\r\n' "$PEMHDR" "$PEMB64" > "$TX/cut-off-crlf.env"
run_text --apply >/dev/null
check "a key with escaped newlines that ends where its line does is replaced as a file's last line" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-last.env"):$(grep -c 'REDACTED:private-key' "$TX/cut-off-last.env")" "0:1"
check "...and with a line after it, which stays as it was" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-then-a-line.env"):$(grep -cx 'MODE=production' "$TX/cut-off-then-a-line.env")" "0:1"
check "...and on a line ending in \\r\\n, which keeps its line end" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-crlf.env"):$(grep -c $'REDACTED:private-key>\r$' "$TX/cut-off-crlf.env"):$(grep -c $'^MODE=production\r$' "$TX/cut-off-crlf.env")" "0:1:1"
cp "$TX/cut-off-then-a-line.env" "$T/cut-off.expected"
forget_record
run_text --apply >/dev/null
check "...and a second run leaves it as the first did, and counts nothing" \
      "$(same_or_differs "$TX/cut-off-then-a-line.env" "$T/cut-off.expected"):$(read_and_replaced)" "same:scanned=3 replacements=0"

# A key across real lines may be indented, and may be cut off before its END
# line. A line's lead read as two runs of blanks, with a line number between
# them or none, can be read as many ways as it has blanks, and one more. With
# no END line to stop at, the engine tried every way of reading every line:
# three to the power of the lines at two spaces, so that a file of under a
# kilobyte held a run until the unit's cap ended it. A megabyte of blanks
# under a header cost the square of its length the same way.
fresh_text
{
  printf 'key: |\n  %s\n' "$PEMHDR"
  for _ in {1..30}; do printf '  %s\n' "$PEMB64"; done
  printf 'next: 1\n'
} > "$TX/cut-off-indented.yaml"
"$PY" -c 'import sys
BLANKS = 1_000_000
sys.stdout.write(sys.argv[1] + "\n" + " " * BLANKS + "!\n")' "$PEMHDR" > "$TX/blanks-under-a-header.txt"
timeout "$LONG_RUN_TIMEOUT_SECONDS" env SCRUB_TRANSCRIPT_STATE="$STATE" \
    "$SCRUB" --text-root "$TX" --dry-run >/dev/null 2>&1
check "an indented key cut off before its END line, and a megabyte of blanks under a header, are read in seconds" "$?" "0"

# The same for a PGP key, whose blank line and Version or Comment lines are read too, in a text file
# and in a transcript. Neither header has a key under it, so nothing is replaced.
fresh_text
"$PY" -c 'import sys
BLANKS = " " * 1_000_000
sys.stdout.write(sys.argv[1] + "\n" + BLANKS + "!\n")
sys.stdout.write(sys.argv[1] + "\n" + ("Comment: " + BLANKS + "\n") * 4 + BLANKS + "!\n")' "$PGPHDR" > "$TX/blanks-under-a-pgp-header.txt"
"$PY" -c 'import sys
NEWLINE = chr(92) + "n"
BLANKS = " " * 1_000_000
def record(content): return "{\"content\":\"%s\"}\n" % content
sys.stdout.write(record(sys.argv[1] + NEWLINE + BLANKS + "!"))
sys.stdout.write(record(sys.argv[1] + NEWLINE + ("Comment: " + BLANKS + NEWLINE) * 4 + BLANKS + "!"))' "$PGPHDR" > "$TX/blanks-under-a-pgp-header.jsonl"
timeout "$LONG_RUN_TIMEOUT_SECONDS" env SCRUB_TRANSCRIPT_STATE="$STATE" \
    "$SCRUB" --text-root "$TX" --dry-run >/dev/null 2>&1
check "...and a megabyte of blanks under a PGP key's header and in its Comment lines, in both kinds of file" \
      "$?:$(read_and_replaced)" "0:scanned=2 replacements=0"

# The marks of a quote are read as blanks are, and a label may hold a hyphen, which a header opens
# with five of: a megabyte of marks under a header, and of header openings, cost their length too.
fresh_text
"$PY" -c 'import sys
header, text_path, transcript_path = sys.argv[1:]
MARKS = ">" * 500_000 + "> " * 250_000
LINES = [header, MARKS + "!", header, "Comment: x", MARKS + "!", "-----BEGIN " * 100_000]
ESCAPED_NEWLINE = chr(92) + "n"
with open(text_path, "w") as text, open(transcript_path, "w") as transcript:
    text.write("\n".join(LINES) + "\n")
    transcript.write("{\"content\":\"%s\"}\n" % ESCAPED_NEWLINE.join(LINES))' "$PGPHDR" "$TX/marks.txt" "$TX/marks.jsonl"
timeout "$LONG_RUN_TIMEOUT_SECONDS" env SCRUB_TRANSCRIPT_STATE="$STATE" \
    "$SCRUB" --text-root "$TX" --dry-run >/dev/null 2>&1
check "...and a megabyte of quote marks under a PGP key's header, and of header openings, in both kinds of file" \
      "$?:$(read_and_replaced)" "0:scanned=2 replacements=0"

# A line number may have escaped tabs in front of it and one after it. A megabyte of them under a
# header, with no number, with digits after them, and with a digit between each two, is read one way.
fresh_text
"$PY" -c 'import sys
pem_header, pgp_header = sys.argv[1:]
ESCAPED_TAB, ESCAPED_NEWLINE = chr(92) + "t", chr(92) + "n"
RUNS = (ESCAPED_TAB * 500_000, ESCAPED_TAB * 250_000 + "1" * 500_000, (ESCAPED_TAB + "1") * 333_333)
for header in (pem_header, pgp_header, pgp_header + ESCAPED_NEWLINE + "Comment: x"):
    for run in RUNS:
        sys.stdout.write("{\"content\":\"%s\"}\n" % (header + ESCAPED_NEWLINE + run + "!"))' \
    "$PEMHDR" "$PGPHDR" > "$TX/escaped-tabs-and-digits.jsonl"
timeout "$LONG_RUN_TIMEOUT_SECONDS" env SCRUB_TRANSCRIPT_STATE="$STATE" \
    "$SCRUB" --text-root "$TX" --dry-run >/dev/null 2>&1
check "...and a megabyte of escaped tabs, and of tabs and digits, under a private key's header in a transcript" \
      "$?:$(read_and_replaced)" "0:scanned=1 replacements=0"

# Blocks are cut at newlines, about 1 MiB apart. 10,485 lines of 100 bytes put
# the key's first line 76 bytes before the first cut, so its body falls in the
# next block, where a rule that needs the whole key would match in neither.
fresh_text
"$PY" -c 'import sys; sys.stdout.write(("x" * 99 + "\n") * 10485)' > "$TX/long.log"
printf '%s\n%s\n%s\n%s\nend\n' "$PEMHDR" "$PEMB64" "$PEMB64" "$PEMFTR" >> "$TX/long.log"
run_text --apply >/dev/null
check "a key that straddles the cut between two blocks is replaced whole" \
      "$(grep -cF -- "$PEMB64" "$TX/long.log"):$(grep -c 'REDACTED:private-key' "$TX/long.log")" "0:1"

# The block reader holds back a key's opening lines until its END arrives. A
# header with no END is held to the end of the file, and must still be written.
fresh_text
printf 'GH_TOKEN=%s\nthe notes end on a header with no key:\n%s\n' "$SHAPELESS" "$PEMHDR" > "$TX/cut.txt"
run_text --apply >/dev/null
check "a key header with no key after it, last in a file, is kept when the file is rewritten" \
      "$(grep -cF "$SHAPELESS" "$TX/cut.txt"):$(tail -n 1 "$TX/cut.txt")" "0:$PEMHDR"

# A key across real lines cut off before its END line: output that stopped, a
# file written in part. Its body is replaced when its first line looks like a
# key's: base64 and nothing else, at least CUT_OFF_KEY_FULL_LINE_CHARS long
# (a key's lines are 64 to 70). Its later lines are taken while they are as
# long, then at most one shorter line, as a key ends: `=` only as padding at
# that line's end. So one word right under a key's full lines goes with it (a
# known cost); a second word, a setting or a heredoc's EOF after a key's short
# last line stays. The header is kept and the body becomes one marker line
# indented as its first line was. A header quoted in prose, with words or a
# short word under it, stays as it is.
#
# A file need not end in a line break: a pasted key often does not. Its last
# line is read with the block before it, so a key at the file's start keeps
# none of its lines.
#
# A key's lines are read KEY_LINES_PER_STEP at a step, in every form, and a form
# goes on step after step until the key ends: a key of one line more than a
# step loses that line too.
CUT_OFF_KEY_FULL_LINE_CHARS=40
KEY_LINES_PER_STEP=256
SHORT_BASE64="$(printf 'M%.0s' $(seq $((CUT_OFF_KEY_FULL_LINE_CHARS - 1))))"
EDGE_BASE64="$(printf 'M%.0s' $(seq "$CUT_OFF_KEY_FULL_LINE_CHARS"))"
KEY_LAST_LINE="MMMM=="
# A full line that ends in padding: a key of one line, cut off before its END line.
PADDED_KEY_LINE="${PEMB64:0:62}=="
# A key line too short for the cut-off form, which a whole key with its END line may hold.
SHORT_KEY_LINE="${PEMB64:0:32}"
# A whole key of N lines of $PEMB64 with its END line: whole_key_of_lines N
whole_key_of_lines() {
    local line_index
    printf '%s\n' "$PEMHDR"
    for ((line_index = 0; line_index < $1; line_index++)); do printf '%s\n' "$PEMB64"; done
    printf '%s\n' "$PEMFTR"
}
fresh_text
printf 'key follows:\n%s\n%s\n%s\n' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/cut-off-at-the-end.txt"
printf 'key follows:\n%s\n%s\n%s\nand then the output stopped\n' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/cut-off-then-prose.txt"
printf 'tls:\n  key: |\n    %s\n    %s  \n    %s\n  other: x\n' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/cut-off-indented.yaml"
printf '     1\t%s\n     2\t%s\n     3\t%s\n' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/cut-off-numbered.txt"
printf '%s\r\n%s\r\n%s\r\nMODE=production\r\n' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/cut-off-crlf.txt"
printf '%s\n%s\n' "$PEMHDR" "$EDGE_BASE64" > "$TX/cut-off-edge.txt"
printf '%s\n%s\n%s' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/cut-off-no-final-newline.txt"
printf '%s\n%s' "$PEMHDR" "$PEMB64" > "$TX/cut-off-one-line-no-final-newline.txt"
printf 'key follows:\n%s\n%s\n%s' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/prose-then-cut-off-no-final-newline.txt"
# A file of \r\n line ends cut between a key line's \r and its \n: the \r is the file's last byte.
printf '%s\r\n%s\r\n%s\r' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/cut-off-crlf-lone-cr.txt"
printf '%s\r\n%s\r' "$PEMHDR" "$PEMB64" > "$TX/cut-off-one-line-lone-cr.txt"
printf '%s\r\n<REDACTED:private-key>\r' "$PEMHDR" > "$T/cut-off-lone-cr.expected"
# Lines under CUT_OFF_KEY_FULL_LINE_CHARS: only the whole form reads them, and it needs the END line.
printf '%s\n%s\n%s\n%s' "$PEMHDR" "$SHORT_KEY_LINE" "$SHORT_KEY_LINE" "$PEMFTR" > "$TX/whole-key-no-final-newline.txt"
printf '%s\n%s\n%s\n%s\nMM==\n%s\n' "$PEMHDR" "$SHORT_KEY_LINE" "$SHORT_KEY_LINE" "$SHORT_KEY_LINE" "$PEMFTR" > "$TX/whole-key-short-lines.txt"
printf '     1\t%s\n     2\t%s\n     3\t%s\n     4\t\n     5\tdone\n' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/cut-off-numbered-then-empty.txt"
printf '%s\n%s\n%s\nPORT=8080\nHOST=example\n' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/cut-off-then-settings.txt"
printf '%s\n%s\n%s\nThanks\nRegards\nOps\n\nreal prose\n' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/cut-off-then-words.txt"
printf 'cat > deploy-key <<EOF\n%s\n%s\n%s\n%s\nEOF\nchmod 600 deploy-key\n' \
    "$PEMHDR" "$PEMB64" "$PEMB64" "$KEY_LAST_LINE" > "$TX/cut-off-in-a-heredoc.sh"
whole_key_of_lines "$KEY_LINES_PER_STEP" > "$TX/whole-key-of-one-step.txt"
whole_key_of_lines $((KEY_LINES_PER_STEP + 1)) > "$TX/whole-key-of-one-step-and-a-line.txt"
printf '%s\n%s\nand then it stopped\n' "$PEMHDR" "$PADDED_KEY_LINE" > "$TX/cut-off-one-padded-line.txt"
# A line as long as a full one with words after it is no key's line: the body ends above it. A full
# line carries its own look ahead for the line's end, so the step that reads the body stops there.
printf '%s\n%s\n%s\n%s and words after it\nmore words\n' \
    "$PEMHDR" "$PEMB64" "$PEMB64" "$EDGE_BASE64" > "$TX/cut-off-then-a-full-line-and-words.txt"
printf '%s\n<REDACTED:private-key>\n%s and words after it\nmore words\n' \
    "$PEMHDR" "$EDGE_BASE64" > "$T/cut-off-then-a-full-line-and-words.expected"
# A line of words longer than a full line: only its blanks keep it from being taken.
printf 'the header is:\n%s\nand then words follow it, a whole line of them\n' "$PEMHDR" > "$TX/header-then-words.txt"
printf 'the header is:\n%s\n%s\nand more\n' "$PEMHDR" "$SHORT_BASE64" > "$TX/header-then-a-short-word.txt"
cp "$TX/header-then-words.txt" "$T/header-then-words.expected"
cp "$TX/header-then-a-short-word.txt" "$T/header-then-a-short-word.expected"
# A header that opens no key, then a whole key in the same file: the search for a key goes on past
# the first header, whose word has no END line after it.
printf 'the header is:\n%s\n%s\nand more\n%s\n%s\n%s\n%s\n' \
    "$PEMHDR" "$SHORT_BASE64" "$PEMHDR" "$SHORT_KEY_LINE" "$SHORT_KEY_LINE" "$PEMFTR" > "$TX/header-then-a-key.txt"
printf 'the header is:\n%s\n%s\nand more\n%s\n<REDACTED:private-key>\n%s\n' \
    "$PEMHDR" "$SHORT_BASE64" "$PEMHDR" "$PEMFTR" > "$T/header-then-a-key.expected"
run_text --apply >/dev/null
check "a key cut off before its END line, last in a text file, loses its body" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-at-the-end.txt"):$(grep -c -e "^$PEMHDR\$" -e '^<REDACTED:private-key>$' "$TX/cut-off-at-the-end.txt")" "0:2"
check "...and with prose after it, which stays" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-then-prose.txt"):$(grep -c -e "^$PEMHDR\$" -e '^<REDACTED:private-key>$' -e '^and then the output stopped$' "$TX/cut-off-then-prose.txt")" "0:3"
check "...and indented, its marker indented as its first line was" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-indented.yaml"):$(grep -c -e '^    <REDACTED:private-key>$' -e '^  other: x$' "$TX/cut-off-indented.yaml")" "0:2"
check "...and with a line number on every line" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-numbered.txt"):$(grep -c 'REDACTED:private-key' "$TX/cut-off-numbered.txt")" "0:1"
check "...and on lines ending in \\r\\n, which keep their line ends" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-crlf.txt"):$(grep -c $'^<REDACTED:private-key>\r$' "$TX/cut-off-crlf.txt"):$(grep -c $'^MODE=production\r$' "$TX/cut-off-crlf.txt")" "0:1:1"
check "...and with a first line of $CUT_OFF_KEY_FULL_LINE_CHARS characters" \
      "$(grep -cF -- "$EDGE_BASE64" "$TX/cut-off-edge.txt"):$(grep -c 'REDACTED:private-key' "$TX/cut-off-edge.txt")" "0:1"
check "...and with no line break after its last line, the file's end" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-no-final-newline.txt"):$(grep -c 'REDACTED:private-key' "$TX/cut-off-no-final-newline.txt")" "0:1"
check "...and of one line, with no line break after it" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-one-line-no-final-newline.txt"):$(grep -c 'REDACTED:private-key' "$TX/cut-off-one-line-no-final-newline.txt")" "0:1"
check "...and with prose before its header and no line break after its last line" \
      "$(grep -cF -- "$PEMB64" "$TX/prose-then-cut-off-no-final-newline.txt"):$(grep -c 'REDACTED:private-key' "$TX/prose-then-cut-off-no-final-newline.txt")" "0:1"
check "...and on lines ending in \\r\\n, the file cut after its last line's \\r, which stays" \
      "$(same_or_differs "$TX/cut-off-crlf-lone-cr.txt" "$T/cut-off-lone-cr.expected")" "same"
check "...and of one line, the file cut after its \\r" \
      "$(same_or_differs "$TX/cut-off-one-line-lone-cr.txt" "$T/cut-off-lone-cr.expected")" "same"
check "a whole key of short lines at a text file's start with no line break after its END line loses its body" \
      "$(grep -cF -- "$SHORT_KEY_LINE" "$TX/whole-key-no-final-newline.txt"):$(grep -c 'REDACTED:private-key' "$TX/whole-key-no-final-newline.txt"):$(grep -c "^$PEMFTR\$" "$TX/whole-key-no-final-newline.txt")" "0:1:1"
check "a cut-off key's body ends at a line that is not one run of base64: settings under it stay" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-then-settings.txt"):$(grep -c -e '^PORT=8080$' -e '^HOST=example$' "$TX/cut-off-then-settings.txt")" "0:2"
check "...and of the words under its full lines, all but the first stay" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-then-words.txt"):$(grep -c -e '^Regards$' -e '^Ops$' -e '^$' -e '^real prose$' "$TX/cut-off-then-words.txt")" "0:4"
check "...and a heredoc's EOF after the key's short last line stays" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-in-a-heredoc.sh"):$(grep -c "^$KEY_LAST_LINE\$" "$TX/cut-off-in-a-heredoc.sh"):$(grep -c -e '^<REDACTED:private-key>$' -e '^EOF$' -e '^chmod 600 deploy-key$' "$TX/cut-off-in-a-heredoc.sh")" "0:0:3"
check "...and of a single full line ending in \`=\` padding" \
      "$(grep -cF -- "$PADDED_KEY_LINE" "$TX/cut-off-one-padded-line.txt"):$(grep -c -e '^<REDACTED:private-key>$' -e '^and then it stopped$' "$TX/cut-off-one-padded-line.txt")" "0:2"
check "...and under its full lines a line of $CUT_OFF_KEY_FULL_LINE_CHARS characters with words after it stays, and ends the body" \
      "$(same_or_differs "$TX/cut-off-then-a-full-line-and-words.txt" "$T/cut-off-then-a-full-line-and-words.expected")" "same"
check "a whole key of lines shorter than a cut-off key's, its END line after them, loses its body" \
      "$(grep -cF -- "$SHORT_KEY_LINE" "$TX/whole-key-short-lines.txt"):$(grep -c -e '^MM==$' "$TX/whole-key-short-lines.txt"):$(grep -c -e '^<REDACTED:private-key>$' -e "^$PEMFTR\$" "$TX/whole-key-short-lines.txt")" "0:0:2"
check "an empty numbered line under a cut-off key in a text file keeps its number" \
      "$(grep -cF -- "$PEMB64" "$TX/cut-off-numbered-then-empty.txt"):$(grep -c -e $'^     4\t$' -e $'^     5\tdone$' "$TX/cut-off-numbered-then-empty.txt")" "0:2"
check "a whole key of $KEY_LINES_PER_STEP lines in a text file loses its body" \
      "$(grep -cF -- "$PEMB64" "$TX/whole-key-of-one-step.txt"):$(grep -c 'REDACTED:private-key' "$TX/whole-key-of-one-step.txt"):$(grep -c "^$PEMFTR\$" "$TX/whole-key-of-one-step.txt")" "0:1:1"
check "...and so does one of $((KEY_LINES_PER_STEP + 1)), its last line read in a second step" \
      "$(grep -cF -- "$PEMB64" "$TX/whole-key-of-one-step-and-a-line.txt"):$(grep -c 'REDACTED:private-key' "$TX/whole-key-of-one-step-and-a-line.txt"):$(grep -c "^$PEMFTR\$" "$TX/whole-key-of-one-step-and-a-line.txt")" "0:1:1"
check "a header in a text file followed by a line of words is left alone" \
      "$(same_or_differs "$TX/header-then-words.txt" "$T/header-then-words.expected")" "same"
check "...and so is one followed by a word under $CUT_OFF_KEY_FULL_LINE_CHARS characters" \
      "$(same_or_differs "$TX/header-then-a-short-word.txt" "$T/header-then-a-short-word.expected")" "same"
check "...and a whole key under such a header in the same file still loses its body" \
      "$(same_or_differs "$TX/header-then-a-key.txt" "$T/header-then-a-key.expected")" "same"
cp "$TX/cut-off-then-prose.txt" "$T/cut-off-then-prose.expected"
forget_record
run_text --apply >/dev/null
# The next full read takes nothing: the first took every key whole, the one longer than a step
# among them. What follows a cut-off key's last line stays: the cut-off form does not read the marker.
check "...and a scrubbed cut-off key is a fixed point of the next full read, which takes nothing from any of them" \
      "$(same_or_differs "$TX/cut-off-then-prose.txt" "$T/cut-off-then-prose.expected"):$(read_and_replaced)" "same:scanned=24 replacements=0"

# An armored PGP private key in a text file: whole and cut off, with what stands above its body kept.
fresh_text
printf 'key follows:\n%s\n\n%s\n%s\nMMMM=\n%s\n%s\ndone\n' "$PGPHDR" "$PEMB64" "$PEMB64" "$PGPSUM" "$PGPFTR" > "$TX/pgp-whole.asc"
printf 'key follows:\n%s\n\n<REDACTED:private-key>\n%s\ndone\n' "$PGPHDR" "$PGPFTR" > "$T/pgp-whole.expected"
printf '%s\r\nVersion: GnuPG v2\r\nComment: made "here" \r\n\r\n%s\r\n%s\r\n%s\r\n' "$PGPHDR" "$PEMB64" "$PGPSUM" "$PGPFTR" > "$TX/pgp-armor-headers-crlf.asc"
printf '%s\r\nVersion: GnuPG v2\r\nComment: made "here" \r\n\r\n<REDACTED:private-key>\r\n%s\r\n' "$PGPHDR" "$PGPFTR" > "$T/pgp-armor-headers-crlf.expected"
printf '     1\t%s\n     2\tVersion: GnuPG v2\n     3\t\n     4\t%s\n     5\t%s\n     6\t%s\n' "$PGPHDR" "$PEMB64" "$PGPSUM" "$PGPFTR" > "$TX/pgp-numbered.asc"
printf '     1\t%s\n     2\tVersion: GnuPG v2\n     3\t\n     4\t<REDACTED:private-key>\n     6\t%s\n' "$PGPHDR" "$PGPFTR" > "$T/pgp-numbered.expected"
printf 'key: |\n  %s\n  \n  %s\n  %s\n  %s\nother: x\n' "$PGPHDR" "$PEMB64" "$PGPSUM" "$PGPFTR" > "$TX/pgp-indented.asc"
printf 'key: |\n  %s\n  \n  <REDACTED:private-key>\n  %s\nother: x\n' "$PGPHDR" "$PGPFTR" > "$T/pgp-indented.expected"
printf '%s\n\n%s\n%s\nand then it stopped\n' "$PGPHDR" "$PEMB64" "$PEMB64" > "$TX/pgp-cut-off.asc"
printf '%s\n\n<REDACTED:private-key>\nand then it stopped\n' "$PGPHDR" > "$T/pgp-cut-off.expected"
printf '%s\n\n%s\n%s\n' "$PGPHDR" "$PEMB64" "$PEMB64" > "$TX/pgp-across-a-run.asc"
printf '%s\n\n<REDACTED:private-key>\n%s\n' "$PGPHDR" "$PGPFTR" > "$T/pgp-across-a-run.expected"
printf -- '-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n%s\n%s\n-----END PGP PUBLIC KEY BLOCK-----\n' "$PEMB64" "$PGPSUM" > "$TX/pgp-public.asc"
cp "$TX/pgp-public.asc" "$T/pgp-public.expected"
printf -- '-----BEGIN PGP SIGNATURE-----\n\n%s\n%s\n-----END PGP SIGNATURE-----\n' "$PEMB64" "$PGPSUM" > "$TX/pgp-signature.asc"
cp "$TX/pgp-signature.asc" "$T/pgp-signature.expected"
printf '%s\n\nand then words follow it, a whole line of them\n' "$PGPHDR" > "$TX/pgp-header-then-words.asc"
cp "$TX/pgp-header-then-words.asc" "$T/pgp-header-then-words.expected"
run_text --apply >/dev/null
printf '%s\n%s\n%s\n' "$PEMB64" "$PGPSUM" "$PGPFTR" >> "$TX/pgp-across-a-run.asc"
run_text --apply >/dev/null
check "a PGP private key in a text file loses its body and its checksum, and keeps its blank line" \
      "$(same_or_differs "$TX/pgp-whole.asc" "$T/pgp-whole.expected")" "same"
check "...and with Version and Comment lines, which stay, on lines ending in \\r\\n" \
      "$(same_or_differs "$TX/pgp-armor-headers-crlf.asc" "$T/pgp-armor-headers-crlf.expected")" "same"
check "...and with a line number on every line, the blank line's among them" \
      "$(same_or_differs "$TX/pgp-numbered.asc" "$T/pgp-numbered.expected")" "same"
check "...and indented, its blank line of spaces" \
      "$(same_or_differs "$TX/pgp-indented.asc" "$T/pgp-indented.expected")" "same"
check "...and cut off before its END line, with prose after it, which stays" \
      "$(same_or_differs "$TX/pgp-cut-off.asc" "$T/pgp-cut-off.expected")" "same"
check "...and written across a run: the next one takes the lines written since, once its END line is there" \
      "$(same_or_differs "$TX/pgp-across-a-run.asc" "$T/pgp-across-a-run.expected")" "same"
check "a PGP public key block in a text file is left as it is" \
      "$(same_or_differs "$TX/pgp-public.asc" "$T/pgp-public.expected")" "same"
check "a PGP signature in a text file is left as it is" \
      "$(same_or_differs "$TX/pgp-signature.asc" "$T/pgp-signature.expected")" "same"
check "a PGP private key's header in a text file with words under its blank line is left as it is" \
      "$(same_or_differs "$TX/pgp-header-then-words.asc" "$T/pgp-header-then-words.expected")" "same"
forget_record
run_text --apply >/dev/null
check "...and the next full read of them all changes nothing" "$(read_and_replaced)" "scanned=9 replacements=0"

# In a text file, a key quoted in a reply, and a key whose label holds a digit or a hyphen. A quoted
# key's marker stands where its body did, behind the same marks.
fresh_text
quoted() { sed "s/^/$1/"; }
PGP_KEY_IN_A_MAIL="$(printf 'key follows:\n%s\nVersion: GnuPG v2\n\n%s\n%s\n%s\n%s\ndone' "$PGPHDR" "$PEMB64" "$PEMB64" "$PGPSUM" "$PGPFTR")"
PGP_KEY_SCRUBBED="$(printf 'key follows:\n%s\nVersion: GnuPG v2\n\n<REDACTED:private-key>\n%s\ndone' "$PGPHDR" "$PGPFTR")"
quoted "> " <<< "$PGP_KEY_IN_A_MAIL" > "$TX/quoted.eml"
quoted "> " <<< "$PGP_KEY_SCRUBBED" > "$T/quoted.expected"
quoted "> " <<< "$PGP_KEY_IN_A_MAIL" | sed 's/^> $/>/' > "$TX/quoted-mark-alone.eml"
quoted "> " <<< "$PGP_KEY_SCRUBBED" | sed 's/^> $/>/' > "$T/quoted-mark-alone.expected"
quoted ">> " <<< "$PGP_KEY_IN_A_MAIL" > "$TX/quoted-twice.eml"
quoted ">> " <<< "$PGP_KEY_SCRUBBED" > "$T/quoted-twice.expected"
printf '>      1\t%s\n>      2\t\n>      3\t%s\n>      4\t%s\n' "$PGPHDR" "$PEMB64" "$PGPFTR" > "$TX/quoted-numbers-inside.eml"
printf '>      1\t%s\n>      2\t\n>      3\t<REDACTED:private-key>\n>      4\t%s\n' "$PGPHDR" "$PGPFTR" > "$T/quoted-numbers-inside.expected"
printf '> %s\n> \n> %s\n> %s\n> and then it stopped\n' "$PGPHDR" "$PEMB64" "$PEMB64" > "$TX/quoted-cut-off.eml"
printf '> %s\n> \n> <REDACTED:private-key>\n> and then it stopped\n' "$PGPHDR" > "$T/quoted-cut-off.expected"
printf '> %s\n> %s\n> %s\n> done\n' "$PEMHDR" "$PEMB64" "$PEMFTR" > "$TX/quoted-pem.eml"
printf '> %s\n> <REDACTED:private-key>\n> %s\n> done\n' "$PEMHDR" "$PEMFTR" > "$T/quoted-pem.expected"
for key_type in "${KEY_TYPES_WITH_DIGITS[@]}"; do
    printf -- '-----BEGIN %s %s KEY-----\n%s\n-----END %s %s KEY-----\n' "$key_type" "$PRIVATE_WORD" "$PEMB64" "$key_type" "$PRIVATE_WORD" > "$TX/$key_type.pem"
    sed "s/^M*$/<REDACTED:private-key>/" "$TX/$key_type.pem" > "$T/$key_type.expected"
done
quoted "> " <<< "$(printf '%s\n\nprose under it\na private key is\n%s' "$PGPHDR" "$PEMB64")" > "$TX/quoted-no-key.eml"
cp "$TX/quoted-no-key.eml" "$T/quoted-no-key.expected"
quoted "# " <<< "$PGP_KEY_IN_A_MAIL" > "$TX/commented.sh"
cp "$TX/commented.sh" "$T/commented.expected"
run_text --apply >/dev/null
check "a PGP private key quoted in a text file loses its body, and keeps its marks" \
      "$(same_or_differs "$TX/quoted.eml" "$T/quoted.expected")" "same"
check "...and with its blank line the mark alone" \
      "$(same_or_differs "$TX/quoted-mark-alone.eml" "$T/quoted-mark-alone.expected")" "same"
check "...and quoted twice" "$(same_or_differs "$TX/quoted-twice.eml" "$T/quoted-twice.expected")" "same"
check "...and with line numbers inside the quote" \
      "$(same_or_differs "$TX/quoted-numbers-inside.eml" "$T/quoted-numbers-inside.expected")" "same"
check "...and cut off before its END line, with quoted prose after it, which stays" \
      "$(same_or_differs "$TX/quoted-cut-off.eml" "$T/quoted-cut-off.expected")" "same"
check "...and a quoted PEM key too" "$(same_or_differs "$TX/quoted-pem.eml" "$T/quoted-pem.expected")" "same"
for key_type in "${KEY_TYPES_WITH_DIGITS[@]}"; do
    check "a private key in a text file whose label is '$key_type' loses its body" \
          "$(same_or_differs "$TX/$key_type.pem" "$T/$key_type.expected")" "same"
done
check "a quoted header with quoted prose under it, in a text file, is left as it is" \
      "$(same_or_differs "$TX/quoted-no-key.eml" "$T/quoted-no-key.expected")" "same"
check "a private key whose every line opens with '# ' stays whole, as documented" \
      "$(same_or_differs "$TX/commented.sh" "$T/commented.expected")" "same"
forget_record
run_text --apply >/dev/null
check "...and the next full read of them all changes nothing" "$(read_and_replaced)" "scanned=11 replacements=0"

# The spellings above a PGP key's body that the transcript rows read, in a text file: one file each.
fresh_text
for spelling in "${PGP_ARMOR_READ[@]}" "${PGP_ARMOR_NOT_READ[@]}"; do
    printf '%b\n' "${spelling#*|}" > "$TX/${spelling%%|*}.asc"
done
# A PGP key holds its subkeys, so it is often longer than a PEM key: RSA-4096 with five of them is
# 324 lines, more than one step reads. Its last subkeys are its last lines, and none of them stays.
PGP_LONG_KEY_LINES=324
printf '%b' "$PGPHDR\\n\\n$(repeated "$PEMB64\\n" "$PGP_LONG_KEY_LINES")$PGPSUM\\n$PGPFTR\\n" > "$TX/long-key.asc"
# A hex digest under the blank line is as long as a key's line, and is taken for one.
HEX_DIGEST="$(repeated 0123456789abcdef 4)"
printf '%s\n\n%s\nmore prose\n' "$PGPHDR" "$HEX_DIGEST" > "$TX/digest.txt"
printf '%s\n\n<REDACTED:private-key>\nmore prose\n' "$PGPHDR" > "$T/digest.expected"
run_text --apply >/dev/null
for spelling in "${PGP_ARMOR_READ[@]}"; do
    check "a PGP private key in a text file, ${spelling%%|*}, loses its body" \
          "$(body_lines_and_markers "$TX/${spelling%%|*}.asc")" "0:1"
done
for spelling in "${PGP_ARMOR_NOT_READ[@]}"; do
    check "a PGP private key in a text file, ${spelling%%|*}, stays whole, as documented" \
          "$(body_lines_and_markers "$TX/${spelling%%|*}.asc")" "1:0"
done
check "a PGP private key of $PGP_LONG_KEY_LINES lines in a text file loses every line, the ones past a step's $KEY_LINES_PER_STEP among them" \
      "$(body_lines_and_markers "$TX/long-key.asc")" "0:1"
check "a hex digest under the blank line after a PGP key's header in a text file is taken, as documented" \
      "$(same_or_differs "$TX/digest.txt" "$T/digest.expected")" "same"
run_text --apply >/dev/null
check "...and the next run reads none of them again, the long key's file recorded as read clean with no line of it left" \
      "$(read_and_replaced):$(body_lines_and_markers "$TX/long-key.asc")" "scanned=0 replacements=0:0:1"

# A KEY KEEPS NO LINE, HOWEVER LONG IT IS, in each of the three ways a file is read: a transcript, a
# paste (plain text) and a checkpoint (text that may be written back over working code). A form
# reads KEY_LINES_PER_STEP lines at a step and goes on until the key ends, so one run takes a key
# of two steps (324 lines: RSA-4096 with five subkeys) and one of four (1000 lines) whole. Before
# that the first run left the lines past the first step, a PGP key's last subkeys, said "rewritten",
# and recorded the file as read clean, so no later run read it until it changed.
LONG_KEY_HOME="$T/long-key-home"
LONG_KEY_CONFIG="$LONG_KEY_HOME/.claude"
LONG_KEY_LINE_COUNTS=(324 1000)
LONG_KEY_PLACES=(projects/proj paste-cache file-history/s1)
run_long_keys() { HOME="$LONG_KEY_HOME" SCRUB_TRANSCRIPT_STATE="$STATE" SCRUB_SETTLE_HOURS=0 "$SCRUB" --apply 2>&1; }
fresh_long_keys() {
    rm -rf "$LONG_KEY_HOME" "$STATE"
    mkdir -p "$STATE" || fatal "cannot create $STATE"
    local place
    for place in "${LONG_KEY_PLACES[@]}"; do
        mkdir -p "$LONG_KEY_CONFIG/$place" || fatal "cannot create $LONG_KEY_CONFIG/$place"
    done
}
# The three files that hold one key, by the name its files share: long_key_files NAME
long_key_files() {
    printf '%s\n' "$LONG_KEY_CONFIG/projects/proj/$1.jsonl" "$LONG_KEY_CONFIG/paste-cache/$1.asc" \
        "$LONG_KEY_CONFIG/file-history/s1/$1.asc@v1"
}
# "0:1" for each file named, joined by blanks: no body line left and one marker.
body_lines_and_markers_of_each() {
    local file counts=()
    for file in "$@"; do counts+=("$(body_lines_and_markers "$file")"); done
    printf '%s' "${counts[*]}"
}
fresh_long_keys
ALL_LONG_KEY_FILES=()
for line_count in "${LONG_KEY_LINE_COUNTS[@]}"; do
    mapfile -t key_files < <(long_key_files "pgp-key-of-$line_count")
    ALL_LONG_KEY_FILES+=("${key_files[@]}")
    key_body="$(repeated "$PEMB64\\n" "$line_count")$PGPSUM\\n"
    line "key:\\n$PGPHDR\\n\\n$key_body$PGPFTR\\nand prose after it" > "${key_files[0]}"
    line "key:\\n$PGPHDR\\n<REDACTED:private-key>$PGPFTR\\nand prose after it" > "$T/long-key.jsonl.expected"
    printf '%b' "key follows:\\n$PGPHDR\\n\\n$key_body$PGPFTR\\ndone\\n" | tee "${key_files[1]}" > "${key_files[2]}"
    printf '%b' "key follows:\\n$PGPHDR\\n\\n<REDACTED:private-key>\\n$PGPFTR\\ndone\\n" > "$T/long-key.asc.expected"
done
run_long_keys >/dev/null
for line_count in "${LONG_KEY_LINE_COUNTS[@]}"; do
    mapfile -t key_files < <(long_key_files "pgp-key-of-$line_count")
    check "a PGP private key of $line_count lines loses every line in one run: in a transcript, a paste and a checkpoint" \
          "$(body_lines_and_markers_of_each "${key_files[@]}")" "0:1 0:1 0:1"
    check "...keeping its header, its END line and what stands around it, the transcript still JSON" \
          "$(same_or_differs "${key_files[0]}" "$T/long-key.jsonl.expected") $(same_or_differs "${key_files[1]}" "$T/long-key.asc.expected") $(same_or_differs "${key_files[2]}" "$T/long-key.asc.expected"):$(json_ok "${key_files[0]}")" \
          "same same same:ok"
done
run_long_keys >/dev/null
check "...and the next run reads none of the six files: each is recorded as read clean with no line of its key left" \
      "$(read_and_replaced):$(body_lines_and_markers_of_each "${ALL_LONG_KEY_FILES[@]}")" \
      "scanned=0 replacements=0:0:1 0:1 0:1 0:1 0:1 0:1"
forget_record
run_long_keys >/dev/null
check "...and a full read of them all finds nothing left to rewrite" "$(read_and_replaced)" "scanned=6 replacements=0"

# The same of a key cut off before its END line, which only the forms that need no END line read:
# 1000 lines in a transcript, and in a paste with prose after them, which stays.
fresh_long_keys
CUT_OFF_LONG_KEY_LINES=1000
line "$PEMHDR$(repeated "\\n$PEMB64" "$CUT_OFF_LONG_KEY_LINES")" > "$LONG_KEY_CONFIG/projects/proj/cut-off.jsonl"
line "$PEMHDR<REDACTED:private-key>" > "$T/cut-off-long-key.jsonl.expected"
printf '%b' "$PEMHDR\\n$(repeated "$PEMB64\\n" "$CUT_OFF_LONG_KEY_LINES")and then it stopped\\n" > "$LONG_KEY_CONFIG/paste-cache/cut-off.txt"
printf '%s\n<REDACTED:private-key>\nand then it stopped\n' "$PEMHDR" > "$T/cut-off-long-key.txt.expected"
CUT_OFF_LONG_KEY_FILES=("$LONG_KEY_CONFIG/projects/proj/cut-off.jsonl" "$LONG_KEY_CONFIG/paste-cache/cut-off.txt")
run_long_keys >/dev/null
check "a key of $CUT_OFF_LONG_KEY_LINES lines cut off before its END line loses every line in one run: in a transcript and in a paste, where the prose after it stays" \
      "$(body_lines_and_markers_of_each "${CUT_OFF_LONG_KEY_FILES[@]}"):$(same_or_differs "${CUT_OFF_LONG_KEY_FILES[0]}" "$T/cut-off-long-key.jsonl.expected") $(same_or_differs "${CUT_OFF_LONG_KEY_FILES[1]}" "$T/cut-off-long-key.txt.expected")" \
      "0:1 0:1:same same"

# What v0.1.4 left of such a key: its marker under the header, then the lines past the first step,
# in a file it recorded as read clean. A new version reads every file again, and that read takes
# the rest: the transcript form and the whole text form read the marker as the key's start.
fresh_long_keys
LINES_V0_1_4_LEFT=$((1000 - KEY_LINES_PER_STEP))
line "$PGPHDR\\n<REDACTED:private-key>$(repeated "\\n$PEMB64" "$LINES_V0_1_4_LEFT")\\n$PGPSUM\\n$PGPFTR" > "$LONG_KEY_CONFIG/projects/proj/left.jsonl"
line "$PGPHDR\\n<REDACTED:private-key>$PGPFTR" > "$T/left-long-key.jsonl.expected"
printf '%b' "$PGPHDR\\n\\n<REDACTED:private-key>\\n$(repeated "$PEMB64\\n" "$LINES_V0_1_4_LEFT")$PGPSUM\\n$PGPFTR\\n" > "$LONG_KEY_CONFIG/paste-cache/left.asc"
printf '%b' "$PGPHDR\\n\\n<REDACTED:private-key>\\n$PGPFTR\\n" > "$T/left-long-key.asc.expected"
run_long_keys >/dev/null
check "a PGP private key of which v0.1.4 left the $LINES_V0_1_4_LEFT lines past its first $KEY_LINES_PER_STEP loses them at the next full read, and keeps one marker: in a transcript and in a paste" \
      "$(body_lines_and_markers_of_each "$LONG_KEY_CONFIG/projects/proj/left.jsonl" "$LONG_KEY_CONFIG/paste-cache/left.asc"):$(same_or_differs "$LONG_KEY_CONFIG/projects/proj/left.jsonl" "$T/left-long-key.jsonl.expected") $(same_or_differs "$LONG_KEY_CONFIG/paste-cache/left.asc" "$T/left-long-key.asc.expected")" \
      "0:1 0:1:same same"

# At a step's edge, in each form: a key of one line less than a step, of a step, of one line more,
# and the same around two steps. A step that began or ended a line off would leave a line here.
STEP_EDGE_LINE_COUNTS=(
    $((KEY_LINES_PER_STEP - 1)) "$KEY_LINES_PER_STEP" $((KEY_LINES_PER_STEP + 1))
    $((2 * KEY_LINES_PER_STEP - 1)) $((2 * KEY_LINES_PER_STEP)) $((2 * KEY_LINES_PER_STEP + 1))
)
fresh_long_keys
TRANSCRIPT_STEP_EDGE_FILES=()
WHOLE_STEP_EDGE_FILES=()
CUT_OFF_STEP_EDGE_FILES=()
NUMBERED_STEP_EDGE_FILES=()
for line_count in "${STEP_EDGE_LINE_COUNTS[@]}"; do
    transcript_file="$LONG_KEY_CONFIG/projects/proj/key-of-$line_count.jsonl"
    whole_file="$LONG_KEY_CONFIG/paste-cache/whole-key-of-$line_count.txt"
    cut_off_file="$LONG_KEY_CONFIG/paste-cache/cut-off-key-of-$line_count.txt"
    numbered_file="$LONG_KEY_CONFIG/paste-cache/numbered-key-of-$line_count.txt"
    line "$PEMHDR$(repeated "\\n$PEMB64" "$line_count")\\n$PEMFTR" > "$transcript_file"
    whole_key_of_lines "$line_count" > "$whole_file"
    whole_key_of_lines "$line_count" | sed '$d' > "$cut_off_file"
    # As a tool prints a file: a line number and a tab in front of every line.
    whole_key_of_lines "$line_count" | cat -n > "$numbered_file"
    TRANSCRIPT_STEP_EDGE_FILES+=("$transcript_file")
    WHOLE_STEP_EDGE_FILES+=("$whole_file")
    CUT_OFF_STEP_EDGE_FILES+=("$cut_off_file")
    NUMBERED_STEP_EDGE_FILES+=("$numbered_file")
done
STEP_EDGE_LINE_COUNTS_LISTED="${STEP_EDGE_LINE_COUNTS[*]}"
NO_LINE_LEFT_AT_ANY_EDGE="0:1 0:1 0:1 0:1 0:1 0:1"
run_long_keys >/dev/null
check "a key of ${STEP_EDGE_LINE_COUNTS_LISTED// /, } lines in a transcript loses every line: no step leaves one at its edge" \
      "$(body_lines_and_markers_of_each "${TRANSCRIPT_STEP_EDGE_FILES[@]}")" "$NO_LINE_LEFT_AT_ANY_EDGE"
check "...and whole in a text file" \
      "$(body_lines_and_markers_of_each "${WHOLE_STEP_EDGE_FILES[@]}")" "$NO_LINE_LEFT_AT_ANY_EDGE"
check "...and cut off before its END line in a text file" \
      "$(body_lines_and_markers_of_each "${CUT_OFF_STEP_EDGE_FILES[@]}")" "$NO_LINE_LEFT_AT_ANY_EDGE"
check "...and with a line number on every line in a text file" \
      "$(body_lines_and_markers_of_each "${NUMBERED_STEP_EDGE_FILES[@]}")" "$NO_LINE_LEFT_AT_ANY_EDGE"
forget_record
run_long_keys >/dev/null
check "...and a full read of them all finds nothing left to rewrite" \
      "$(read_and_replaced)" "scanned=$((4 * ${#STEP_EDGE_LINE_COUNTS[@]})) replacements=0"

# A key written to a text file across a run: the run takes the lines written so far and leaves
# its marker under the header. The whole form reads that marker as part of a key, alone on its line
# or glued to the rest of a line written after the run, so the next run, once the file has changed
# and the key's END line is there, takes the lines written since. In \r\n line ends the first run
# may end after a line's \r. The cut-off form does not read the marker: a key cut off for good
# keeps the lines under it, and what follows a cut-off key's last line stays unless the key's END
# line closes it within 256 lines of the marker. A number under a key's full lines is its last
# line, but digits at a file's end, or before a last \r there, are not: a write may have stopped
# there, and a later read takes them with the END line.
fresh_text
HASH_LINE="$(printf 'a1b2%.0s' {1..10})"
PEMB64_START="${PEMB64:0:30}"
PEMB64_REST="${PEMB64:30}"
printf 'output follows\n%s\n%s\n%s\n' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/written-across-a-run.txt"
printf 'output follows\r\n%s\r\n%s\r\n%s\r' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/written-across-a-run-crlf.txt"
printf 'output follows\n%s\n%s\n%s\n' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/written-across-a-run-short-last-line.txt"
printf 'output follows\n%s\n%s\n%s\n%s' "$PEMHDR" "$PEMB64" "$PEMB64" "$PEMB64_START" > "$TX/written-across-a-run-inside-a-line.txt"
printf '     1\toutput follows\n     2\t%s\n     3\t%s\n     4\t%s\n     5' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/written-across-a-run-numbered.txt"
printf '%s\n<REDACTED:private-key>\n%s\n%s\nand then it stopped\n' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/cut-off-under-a-marker.txt"
printf '%s\n%s\n%s\ndone\n%s\nok\n%s\nend of log\n' "$PEMHDR" "$PEMB64" "$PEMB64" "$HASH_LINE" "$HASH_LINE" > "$TX/cut-off-then-hashes.txt"
printf '%s\n%s\n%s\n4821\nand then it stopped\n' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/cut-off-then-a-number.txt"
printf '%s\r\n%s\r\n%s\r\n4821\r' "$PEMHDR" "$PEMB64" "$PEMB64" > "$TX/cut-off-at-digits-after-a-cr.txt"
cp "$TX/cut-off-under-a-marker.txt" "$T/cut-off-under-a-marker.expected"
run_text --apply >/dev/null
printf '%s\n%s\n%s\n' "$PEMB64" "$PEMB64" "$PEMFTR" >> "$TX/written-across-a-run.txt"
printf 'MMMM==\n%s\n' "$PEMFTR" >> "$TX/written-across-a-run-short-last-line.txt"
printf '\n%s\r\n%s\r\n%s\r\n' "$PEMB64" "$PEMB64" "$PEMFTR" >> "$TX/written-across-a-run-crlf.txt"
printf '%s\n%s\n%s\n' "$PEMB64_REST" "$PEMB64" "$PEMFTR" >> "$TX/written-across-a-run-inside-a-line.txt"
printf '\t%s\n     6\t%s\n' "$PEMB64" "$PEMFTR" >> "$TX/written-across-a-run-numbered.txt"
run_text --apply >/dev/null
# Two more full reads, which must change nothing.
forget_record
run_text --apply >/dev/null
forget_record
run_text --apply >/dev/null
printf 'output follows\n%s\n<REDACTED:private-key>\n%s\n' "$PEMHDR" "$PEMFTR" > "$T/written-across-a-run.expected"
printf 'output follows\r\n%s\r\n<REDACTED:private-key>\r\n%s\r\n' "$PEMHDR" "$PEMFTR" > "$T/written-across-a-run-crlf.expected"
printf '%s\n<REDACTED:private-key>\n%s\nok\n%s\nend of log\n' "$PEMHDR" "$HASH_LINE" "$HASH_LINE" > "$T/cut-off-then-hashes.expected"
printf '     1\toutput follows\n     2\t%s\n     3\t<REDACTED:private-key>\n     6\t%s\n' "$PEMHDR" "$PEMFTR" > "$T/written-across-a-run-numbered.expected"
printf '%s\n<REDACTED:private-key>\nand then it stopped\n' "$PEMHDR" > "$T/cut-off-then-a-number.expected"
printf '%s\r\n<REDACTED:private-key>\r\n4821\r' "$PEMHDR" > "$T/cut-off-at-digits-after-a-cr.expected"
check "a key written to a text file across a run loses, at the next run once its END line is there, the lines written after the first" \
      "$(same_or_differs "$TX/written-across-a-run.txt" "$T/written-across-a-run.expected")" "same"
check "...and on lines ending in \\r\\n, the first run ending after a line's \\r" \
      "$(same_or_differs "$TX/written-across-a-run-crlf.txt" "$T/written-across-a-run-crlf.expected")" "same"
check "...and when all that was written since is a short last line and the END line" \
      "$(same_or_differs "$TX/written-across-a-run-short-last-line.txt" "$T/written-across-a-run.expected")" "same"
check "...and when the first run ended inside a line, whose rest is then glued to the marker" \
      "$(same_or_differs "$TX/written-across-a-run-inside-a-line.txt" "$T/written-across-a-run.expected")" "same"
check "...and in a numbered listing whose first run ended after a line number's digits, before its tab" \
      "$(same_or_differs "$TX/written-across-a-run-numbered.txt" "$T/written-across-a-run-numbered.expected")" "same"
check "a cut-off key's lines under an earlier marker in a text file, with no END line after them, stay at every read" \
      "$(same_or_differs "$TX/cut-off-under-a-marker.txt" "$T/cut-off-under-a-marker.expected")" "same"
check "a cut-off key whose last line is a token, then a hash, a token and a hash: three full reads take the key and leave the rest" \
      "$(same_or_differs "$TX/cut-off-then-hashes.txt" "$T/cut-off-then-hashes.expected")" "same"
check "a number under a cut-off key's full lines, with prose after it, is taken as the key's last line" \
      "$(same_or_differs "$TX/cut-off-then-a-number.txt" "$T/cut-off-then-a-number.expected")" "same"
check "...but digits before a last \\r at the file's end stay, as at a file cut after a line's \\r" \
      "$(same_or_differs "$TX/cut-off-at-digits-after-a-cr.txt" "$T/cut-off-at-digits-after-a-cr.expected")" "same"

# Held once only: a header that opens a block is not held again, or a header
# with no key after it would hold the rest of the file in memory.
peak_kb_of_text_apply() {
    SCRUB_TRANSCRIPT_STATE="$STATE" "$PY" -c 'import resource, subprocess, sys
subprocess.run(sys.argv[1:], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)' "$SCRUB" --text-root "$TX" --apply
}
fresh_text
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$TX/one.txt"
ONE_TEXT_PEAK_KB="$(peak_kb_of_text_apply)"
fresh_text
"$PY" - "$TX/big.txt" "$SHAPELESS" "$PEMHDR" <<'PY' || fatal "could not write the big text file"
import sys
path, value, header = sys.argv[1:4]
FILLER_LINES = 64 * 1024
with open(path, "w") as fh:
    fh.write(header + "\n")
    for i in range(FILLER_LINES):
        fh.write("x" * 1000 + "\n")
        if i == FILLER_LINES // 2:
            fh.write("GH_TOKEN=%s\n" % value)
PY
BIG_TEXT_BYTES="$(stat -c %s "$TX/big.txt")"
BIG_TEXT_PEAK_KB="$(peak_kb_of_text_apply)"
if [[ "$ONE_TEXT_PEAK_KB" =~ ^[0-9]+$ && "$BIG_TEXT_PEAK_KB" =~ ^[0-9]+$ ]]; then
    text_growth_under_a_quarter="$(( (BIG_TEXT_PEAK_KB - ONE_TEXT_PEAK_KB) * 1024 < BIG_TEXT_BYTES / 4 ))"
else
    text_growth_under_a_quarter="no measurement: $ONE_TEXT_PEAK_KB, $BIG_TEXT_PEAK_KB"
fi
check "a 64 MB text file that opens on a key header and never closes it is still read in blocks" \
      "$text_growth_under_a_quarter:$(grep -cF "$SHAPELESS" "$TX/big.txt")" "1:0"

# A file's last line with no newline is joined to the block before it, in one join: the pieces
# and the block made of them are held together only while it is made. Joined in two steps, the
# tail was held three times over, and a 32 MiB last line grew the peak by 96 MiB, not 64.
UNTERMINATED_TAIL_MIB=32
fresh_text
"$PY" -c 'import sys
BYTES_PER_MIB = 1024 * 1024
sys.stdout.write("a first line\n" + "x" * (int(sys.argv[1]) * BYTES_PER_MIB))' \
    "$UNTERMINATED_TAIL_MIB" > "$TX/unterminated-tail.txt"
TAIL_TEXT_BYTES="$(stat -c %s "$TX/unterminated-tail.txt")"
TAIL_TEXT_PEAK_KB="$(peak_kb_of_text_apply)"
if [[ "$ONE_TEXT_PEAK_KB" =~ ^[0-9]+$ && "$TAIL_TEXT_PEAK_KB" =~ ^[0-9]+$ ]]; then
    tail_growth_under_two_and_a_half="$(( (TAIL_TEXT_PEAK_KB - ONE_TEXT_PEAK_KB) * 1024 * 2 < TAIL_TEXT_BYTES * 5 ))"
else
    tail_growth_under_two_and_a_half="no measurement: $ONE_TEXT_PEAK_KB, $TAIL_TEXT_PEAK_KB"
fi
check "a text file whose last line of $UNTERMINATED_TAIL_MIB MiB has no newline is read in under two and a half times its size more memory than one line" \
      "$tail_growth_under_two_and_a_half:$(read_and_replaced)" "1:scanned=1 replacements=0"

fresh_text
printf 'PNG\0\0\0 GH_TOKEN=%s \0 end' "$SHAPELESS" > "$TX/blob.bin"
BLOB_BEFORE="$(sha256sum < "$TX/blob.bin")"
OUT="$(run_text --apply)"; RC_BLOB=$?
check "a binary file with a match is REFUSED (1)" "$RC_BLOB" "1"
check "...never rewritten" "$(sha256sum < "$TX/blob.bin")" "$BLOB_BEFORE"
check "...and the refusal says why" "$(grep -c '^REFUSED .*blob.bin: a binary file' <<<"$OUT")" "1"

# Blocks are about 1 MiB: here the NUL is in the first and the credential in
# the second, so a binary test that looked at one block would rewrite it.
fresh_text
{ printf 'PNG\0header\n'
  "$PY" -c 'import sys; sys.stdout.write(("y" * 99 + "\n") * 11000)'
  printf 'GH_TOKEN=%s\n' "$SHAPELESS"; } > "$TX/big.bin"
BIG_BIN_BEFORE="$(sha256sum < "$TX/big.bin")"
run_text --apply >/dev/null; RC_BIG_BIN=$?
check "a NUL in an earlier block still makes a file binary: REFUSED, never rewritten" \
      "$RC_BIG_BIN:$(sha256sum < "$TX/big.bin")" "1:$BIG_BIN_BEFORE"

fresh_text
printf 'PNG\0\0\0 nothing to see \0 end' > "$TX/clean.bin"
run_text --apply >/dev/null
check "a binary file with nothing to replace is read clean (0)" "$?" "0"

fresh_text
mkdir -p "$TX/job"
printf 'this is not json at all GH_TOKEN=%s\n' "$SHAPELESS" > "$TX/job/timeline.jsonl"
printf 'this is not json at all GH_TOKEN=%s\n' "$SHAPELESS" > "$TX/job/notes.txt"
run_text --apply >/dev/null
check "a .jsonl under a text root is still REFUSED when it would not parse" \
      "$(grep -cF "$SHAPELESS" "$TX/job/timeline.jsonl")" "1"
check "...while the same bytes in a text file are scrubbed" \
      "$(grep -cF "$SHAPELESS" "$TX/job/notes.txt")" "0"

fresh_text
rm -rf "$T/outside"; mkdir -p "$T/outside/dir"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$T/outside/file.txt"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$T/outside/dir/file.txt"
ln -s "$T/outside/file.txt" "$TX/link.txt"
ln -s "$T/outside/dir" "$TX/linkdir"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$TX/own.txt"
run_text --apply >/dev/null
check "a text root's own file is scrubbed in this run" "$(grep -cF "$SHAPELESS" "$TX/own.txt")" "0"
check "...a symlink to a file outside it is not followed" "$(grep -cF "$SHAPELESS" "$T/outside/file.txt")" "1"
check "...nor one to a directory" "$(grep -cF "$SHAPELESS" "$T/outside/dir/file.txt")" "1"

fresh_text
mkdir -p "$TX/locked"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$TX/locked/f.txt"
chmod 000 "$TX/locked"
OUT="$(run_text --apply --json)"
chmod 755 "$TX/locked"
check "a directory under a text root that cannot be listed is a SKIP, said and counted" \
      "$(grep -c '^SKIP (unreadable directory) ' <<<"$OUT"):$(summary skipped <<<"$OUT")" "1:1"

fresh_text
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$TX/notes.txt"
OUT="$(run_text --dry-run)"
check "a dry run over a text root would scrub a text file, and refuses nothing" \
      "$(grep -c '^would scrub .*notes.txt' <<<"$OUT"):$(grep -c '^REFUSED' <<<"$OUT")" "1:0"

# A leftover backup the sweep keeps (the file beside it is unexplained) must
# stay as it is: listed as a text file, it would be scrubbed and backed up.
fresh_text
printf 'unrelated\n' > "$TX/notes.txt"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$TX/notes.txt.prescrub"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$TX/other.txt"
run_text --apply >/dev/null
check "a run over a text root scrubs its files" "$(grep -cF "$SHAPELESS" "$TX/other.txt")" "0"
check "...but leaves a kept backup as it is, never reading it as a file" \
      "$(grep -cF "$SHAPELESS" "$TX/notes.txt.prescrub")" "1"

# history.jsonl is one file in ~/.claude, not a directory.
HIST="$T/history.jsonl"
run_hist() {
    SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --root "$HIST" "$@" 2>&1
}
recorded() {
    "$PY" -c 'import json, os, sys
files = json.load(open(sys.argv[1]))["files"]
print("recorded" if os.path.realpath(sys.argv[2]) in files else "not recorded")' "$STATE/seen.json" "$1" 2>/dev/null \
        || echo "no record"
}
fresh; rm -f "$HIST" "$HIST.prescrub"
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$HIST"
run_hist --apply >/dev/null
check "a root that is one file (history.jsonl) is scrubbed" "$(grep -c 'REDACTED:by-name' "$HIST")" "1"

fresh; rm -f "$HIST" "$HIST.prescrub"
line "env\\nGH_TOKEN=<REDACTED:by-name>\\nend" > "$HIST"
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$HIST.prescrub"
run_hist --apply >/dev/null
check "a leftover backup beside a one-file root is swept" \
      "$([[ -e "$HIST.prescrub" ]] && echo there || echo gone)" "gone"

fresh; rm -f "$HIST" "$HIST.prescrub"
line "nothing here" > "$HIST"
run_hist --apply >/dev/null
check "a one-file root read clean is recorded" "$(recorded "$HIST")" "recorded"
printf 'this is not json at all GH_TOKEN=%s\n' "$SHAPELESS" >> "$HIST"
run_hist --apply >/dev/null
check "...and once refused, its old entry is not kept" "$(recorded "$HIST")" "not recorded"
rm -f "$HIST"

echo
echo "=== memory: a long quoted run is read in memory that does not grow with it ==="

# A line is held whole, however long it is. A quoted value in it is read a unit
# at a time: a character, or an escape. Written as a repeat of the two,
# `(?:[^"\\\n]|\\.)*`, it made the regex engine keep state for every turn until
# the match ended: 150 to 230 bytes of memory for each byte of the value, so
# that one line of a 10 MB quoted run took 1.5 to 2.5 GB, under a unit capped
# at 2G. Read as a run of characters with an escape now and then, it keeps
# state for an escape only. The blanks that lead a key's line in a transcript
# were read the same way, a blank or an escaped tab at a time.
#
# Each run is 2 MiB, in every way a file is read: a transcript, a text file,
# and a checkpoint, where a quoted value is read on a whole assignment line
# only. The scrub runs under a gibibyte of address space, so that a rule that
# went back to keeping state per byte fails here without taking the machine's
# memory. Its peak is read from the kernel's account of it once it has ended.
#
# Each quoted run has a space halfway through. A bare value stops at it, so a
# quoted form that did not read the run would leave its second half, and the
# row after each fails.
LONG_RUN_LIMIT_MIB=64
MEMORY_DIR="$T/memory"
MEMORY_HOME="$MEMORY_DIR/home"
CHECKPOINT_DIR="$MEMORY_HOME/.claude/file-history/s1"
peak_memory_of() {
  "$PY" -c 'import resource, subprocess, sys
ADDRESS_SPACE_CAP_BYTES = 1 << 30
KIB_PER_MIB = 1024
limit_mib, command = int(sys.argv[1]), sys.argv[2:]
def cap_address_space():
    resource.setrlimit(resource.RLIMIT_AS, (ADDRESS_SPACE_CAP_BYTES, ADDRESS_SPACE_CAP_BYTES))
status = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=cap_address_space).returncode
peak_mib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // KIB_PER_MIB
print("%d:%s" % (status, "within" if peak_mib <= limit_mib else "%d MiB" % peak_mib))' \
    "$LONG_RUN_LIMIT_MIB" "$@"
}
# Three lines for a file read as text, a run of 2 MiB in each: in double
# quotes, in single quotes, and in escaped double quotes.
write_long_quoted_runs() {
  "$PY" -c 'import sys
RUN = "v" * (1024 * 1024) + " " + "v" * (1024 * 1024)
ESCAPED_QUOTE = chr(92) + chr(34)
for line in (
    "A_TOKEN=" + chr(34) + RUN + chr(34),
    "A_TOKEN=" + chr(39) + RUN + chr(39),
    "A_TOKEN=" + ESCAPED_QUOTE + RUN + ESCAPED_QUOTE,
):
    sys.stdout.write(line + "\n")'
}
fresh
"$PY" - "$ROOT/proj/s.jsonl" "$PEMHDR" "$PEMB64" <<'PY' || fatal "could not write the transcript of long quoted runs"
import json, sys
RUN = "v" * (1024 * 1024) + " " + "v" * (1024 * 1024)
BLANKS = " " * (2 * 1024 * 1024)
# A tab in a JSON string is the escape \t, and the blanks at a key's line end are read up to a
# bound: 2 MiB of them after a header, and after a key's line, must cost no more than a few.
TABS = "\t" * (2 * 1024 * 1024)
transcript_path, key_header, key_line = sys.argv[1:]
contents = (
    'A_TOKEN="' + RUN + '"',
    "A_TOKEN='" + RUN + "'",
    key_header + "\n" + BLANKS + key_line,
    key_header + TABS + " and prose",
    key_header + "\n" + key_line + TABS + " and prose",
)
with open(transcript_path, "w") as transcript:
    for content in contents:
        transcript.write(json.dumps({"type": "user", "message": {"role": "user", "content": content}}) + "\n")
PY
check "a 2 MiB run inside each kind of quotes, 2 MiB of blanks before a key's line, and 2 MiB of escaped tabs after a header and after a key's line, are scrubbed from a transcript in under $LONG_RUN_LIMIT_MIB MiB" \
      "$(peak_memory_of env SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply)" "0:within"
check "...with each value and the first key replaced, the key line with escaped tabs and prose after it left, and every line still JSON" \
      "$(grep -c 'vvvvvvvv' "$ROOT/proj/s.jsonl"):$(grep -c -e 'REDACTED:by-name' -e 'REDACTED:private-key' "$ROOT/proj/s.jsonl"):$(grep -cF -- "$PEMB64" "$ROOT/proj/s.jsonl"):$(json_ok "$ROOT/proj/s.jsonl")" \
      "0:3:1:ok"
# A key's lines are read KEY_LINES_PER_STEP at a step, as each turn of the repeat that reads them
# keeps state until its step ends, and a transcript record is not bounded by a block. 2 MiB of
# one-letter lines after a header, and of ones that end in a space, read in one step would cost
# some 300 bytes per byte. Every line of each is taken, in memory that one step bounds.
ONE_LETTER_LINES=$((2 * 1024 * 1024 / 3))
ONE_LETTER_LINES_WITH_A_BLANK=$((2 * 1024 * 1024 / 4))
fresh
"$PY" - "$ROOT/proj/s.jsonl" "$PEMHDR" "$ONE_LETTER_LINES" "$ONE_LETTER_LINES_WITH_A_BLANK" <<'PY' || fatal "could not write the transcript of one-letter key lines"
import json, sys
transcript_path, key_header, one_letter_lines, with_a_blank = sys.argv[1:]
contents = (key_header + "\nA" * int(one_letter_lines), key_header + "\nA " * int(with_a_blank))
with open(transcript_path, "w") as transcript:
    for content in contents:
        transcript.write(json.dumps({"type": "user", "message": {"role": "user", "content": content}}) + "\n")
PY
check "2 MiB of one-letter key lines after a header, and of ones ending in a space, are scrubbed from a transcript in under $LONG_RUN_LIMIT_MIB MiB" \
      "$(peak_memory_of env SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply)" "0:within"
check "...with every line of each replaced, $KEY_LINES_PER_STEP at a step" \
      "$("$PY" -c 'import json, sys
print(":".join(str(json.loads(record)["message"]["content"].count("\nA")) for record in open(sys.argv[1])))' "$ROOT/proj/s.jsonl")" \
      "0:0"
fresh_text
write_long_quoted_runs > "$TX/long-quoted-runs.env"
check "...and so is each kind in a text file" \
      "$(peak_memory_of env SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --text-root "$TX" --apply)" "0:within"
check "...with each value replaced" \
      "$(grep -c 'vvvvvvvv' "$TX/long-quoted-runs.env"):$(grep -c 'REDACTED:by-name' "$TX/long-quoted-runs.env")" "0:3"
# A key cut off before its END line, 900 KiB of its lines in a text file, inside one block of
# about 1 MiB: the cut-off form reads it KEY_LINES_PER_STEP lines at a step, as the whole form would.
LONG_CUT_OFF_KEY_LINES=$((900 * 1024 / 65))
fresh_text
"$PY" -c 'import sys
header, key_line, key_lines = sys.argv[1:]
sys.stdout.write(header + "\n" + (key_line + "\n") * int(key_lines) + "and then it stopped\n")' \
    "$PEMHDR" "$PEMB64" "$LONG_CUT_OFF_KEY_LINES" > "$TX/long-cut-off-key.txt"
check "...and so is a key of 900 KiB cut off before its END line in a text file" \
      "$(peak_memory_of env SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --text-root "$TX" --apply)" "0:within"
check "...with every one of its $LONG_CUT_OFF_KEY_LINES lines replaced, and the line after it kept" \
      "$(grep -cF -- "$PEMB64" "$TX/long-cut-off-key.txt"):$(grep -c -e '^<REDACTED:private-key>$' -e '^and then it stopped$' "$TX/long-cut-off-key.txt")" \
      "0:2"
# A header, 900 KiB of one-letter lines, then an END line, in one block: the whole form reads
# no more than KEY_LINES_PER_STEP of them at a step, where each line read in one step would cost
# some 260 bytes per byte. It finds the END line after the last of them, and takes them all.
fresh_text
"$PY" -c 'import sys
header, footer = sys.argv[1:]
ONE_LETTER_LINES = 900 * 1024 // 2
sys.stdout.write(header + "\n" + "A\n" * ONE_LETTER_LINES + footer + "\n")' \
    "$PEMHDR" "$PEMFTR" > "$TX/one-letter-key-lines.txt"
check "...and so are 900 KiB of one-letter lines between a header and an END line in a text file" \
      "$(peak_memory_of env SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --text-root "$TX" --apply)" "0:within"
check "...with every one of them replaced, and the END line kept" \
      "$(grep -c '^A$' "$TX/one-letter-key-lines.txt"):$(grep -c -e '^<REDACTED:private-key>$' -e "^$PEMFTR\$" "$TX/one-letter-key-lines.txt")" \
      "0:2"
forget_record
mkdir -p "$CHECKPOINT_DIR" || fatal "cannot create $CHECKPOINT_DIR"
write_long_quoted_runs > "$CHECKPOINT_DIR/f0@v1"
check "...and so is each kind in a checkpoint, on a whole assignment line" \
      "$(peak_memory_of env HOME="$MEMORY_HOME" SCRUB_TRANSCRIPT_STATE="$STATE" SCRUB_SETTLE_HOURS=0 "$SCRUB" --apply)" "0:within"
check "...with each value replaced" \
      "$(grep -c 'vvvvvvvv' "$CHECKPOINT_DIR/f0@v1"):$(grep -c 'REDACTED:by-name' "$CHECKPOINT_DIR/f0@v1")" "0:3"

echo
echo "=== discovery: the built-in config dir, and the list that adds more ==="

# The only rows that exercise discovery. Everything above names its roots
# outright. HOME is redirected because that is exactly what discovery reads. A
# second config dir stands for a machine that runs sessions under several: the
# list names it, by a glob.
FAKE="$T/home"
LISTED="$FAKE/more-config-dirs/second"
CONFIG_DIRS_LIST="$FAKE/.config/secret-redaction/config-dirs"
write_config_dirs_list() {
    mkdir -p "${CONFIG_DIRS_LIST%/*}" || fatal "cannot create the list's directory"
    printf '%s\n' "$@" > "$CONFIG_DIRS_LIST"
}
run_discovery() { HOME="$FAKE" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply 2>&1; }
fresh
rm -rf "$FAKE"
mkdir -p "$FAKE/.claude/projects/p" "$LISTED/projects/q"
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$FAKE/.claude/projects/p/a.jsonl"
line "env\\nLINEAR_API_KEY=$SHAPELESS\\nend" > "$LISTED/projects/q/b.jsonl"
run_discovery >/dev/null
check "discovery finds ~/.claude/projects with no override and no list" \
      "$(grep -c 'REDACTED:by-name' "$FAKE/.claude/projects/p/a.jsonl")" "1"
check "...and with no list, no other config dir" \
      "$(grep -cF "$SHAPELESS" "$LISTED/projects/q/b.jsonl"):$(logline | grep -o 'roots=[0-9]*')" "1:roots=1"

# shellcheck disable=SC2088  # the literal ~ is the fixture: the subject expands it.
write_config_dirs_list '# more config dirs' '' '~/more-config-dirs/*' '~/no-such-directory/*'
run_discovery >/dev/null
check "a config dir the list names by a glob is searched too, past a comment and a blank line" \
      "$(grep -c 'REDACTED:by-name' "$LISTED/projects/q/b.jsonl")" "1"
check "...counting both as roots" "$(logline | grep -o 'roots=[0-9]*')" "roots=2"

# A list that exists and cannot be used stops the run: read as empty, it would
# be a narrower sweep that looks like a full one.
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$FAKE/.claude/projects/p/c.jsonl"
chmod 000 "$CONFIG_DIRS_LIST"
OUT="$(run_discovery)"; RC_LIST=$?
chmod 600 "$CONFIG_DIRS_LIST"
check "a list of config dirs that cannot be read is COULD NOT RUN (2), said, with nothing touched" \
      "$RC_LIST:$(grep -c 'the list of config dirs cannot be used' <<<"$OUT"):$(grep -cF "$SHAPELESS" "$FAKE/.claude/projects/p/c.jsonl")" \
      "2:1:1"
# The run starts where the relative line names a directory, so being relative
# is the line's one fault: a timer and a run by hand start in different places,
# and the line would name a different directory in each.
write_config_dirs_list 'more-config-dirs/second'
OUT="$(cd "$FAKE" && run_discovery)"; RC_RELATIVE=$?
check "...and so is a list with a line that is not an absolute path, which names the line" \
      "$RC_RELATIVE:$(grep -c 'line 1: .*is not an absolute path' <<<"$OUT"):$(grep -cF "$SHAPELESS" "$FAKE/.claude/projects/p/c.jsonl")" "2:1:1"
write_config_dirs_list "$FAKE/more-config-dirs/no-such-dir"
OUT="$(run_discovery)"; RC_NO_SUCH_DIR=$?
check "...and so is a list with a plain path that names no directory: a typo must not narrow the sweep" \
      "$RC_NO_SUCH_DIR:$(grep -c 'no-such-dir' <<<"$OUT"):$(grep -cF "$SHAPELESS" "$FAKE/.claude/projects/p/c.jsonl")" "2:1:1"

# Where the list is looked for.
rm -f "$CONFIG_DIRS_LIST"
mkdir -p "$T/elsewhere" "$T/xdg/secret-redaction"
printf '%s\n' "$LISTED" > "$T/elsewhere/list"
line "env\\nLINEAR_API_KEY=$SHAPELESS\\nend" > "$LISTED/projects/q/d.jsonl"
HOME="$FAKE" SCRUB_CONFIG_DIRS_FILE="$T/elsewhere/list" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply >/dev/null 2>&1
check "SCRUB_CONFIG_DIRS_FILE names the list outright, and a line may be a plain absolute path" \
      "$(grep -cF "$SHAPELESS" "$LISTED/projects/q/d.jsonl")" "0"
printf '%s\n' "$LISTED" > "$T/xdg/secret-redaction/config-dirs"
line "env\\nLINEAR_API_KEY=$SHAPELESS\\nend" > "$LISTED/projects/q/e.jsonl"
HOME="$FAKE" XDG_CONFIG_HOME="$T/xdg" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply >/dev/null 2>&1
check "...and XDG_CONFIG_HOME moves where it is looked for" \
      "$(grep -cF "$SHAPELESS" "$LISTED/projects/q/e.jsonl")" "0"

# A session's own config dir is not a root unless the list names it: a timer
# has no session, and a run by hand must cover what the timer does, no more.
mkdir -p "$T/session-config/projects/s"
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$T/session-config/projects/s/f.jsonl"
HOME="$FAKE" CLAUDE_CONFIG_DIR="$T/session-config" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply >/dev/null 2>&1
check "CLAUDE_CONFIG_DIR is never read" \
      "$(grep -cF "$SHAPELESS" "$T/session-config/projects/s/f.jsonl")" "1"

# The four places beside projects/. A checkpoint (file-history) is what a
# rewind writes back, and a job's file may be a running job's working copy, so
# those two wait until a file has gone SCRUB_SETTLE_HOURS (72) unchanged. Pastes
# and the prompt history do not wait. ctime is the age, not mtime: a checkpoint
# keeps the mtime of the file it copies.
fresh
rm -rf "$FAKE"
ACCT="$LISTED"
mkdir -p "$FAKE/.claude/projects" "$FAKE/.claude/paste-cache" "$FAKE/.claude/file-history/s1" \
         "$FAKE/.claude/jobs/j1/tmp" "$ACCT/file-history/s2"
# shellcheck disable=SC2088  # the literal ~ is the fixture: the subject expands it.
write_config_dirs_list '~/more-config-dirs/*'
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$FAKE/.claude/history.jsonl"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$FAKE/.claude/paste-cache/a1.txt"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$FAKE/.claude/file-history/s1/f0@v1"
printf "grep -E '^SERVICE_PASSWORD=[^-a-z0-9]' .env\nAPI_TOKEN={{secrets.API_TOKEN}}\nGH_TOKEN=%s\nCI_SECRET=\"{{ secrets.CI_SECRET }}\"\nDB_PASSWORD=\"%s\"\n" \
    "$SHAPELESS" "words of a checkpoint passphrase" > "$FAKE/.claude/file-history/s1/f1@v1"
# Only a whole assignment line reads a quoted value in a checkpoint, ending in
# `\n` or `\r\n`.
{
  printf '  export SMTP_PASSWORD='\''an exported passphrase'\'' # set\n'
  printf 'CRLF_PASSWORD="a passphrase with a crlf"\r\n'
  printf 'X_TOKEN="kept on a command line" && make\n'
  printf 'q = "MY_TOKEN=".tokenvalue."&format";\n'
  # shellcheck disable=SC2016  # the literal ${{ … }} is the fixture.
  printf '%s\n' "export GH_TOKEN='\${{ secrets.GH_TOKEN }}'" "API_TOKEN='<your token here>'"
} >> "$FAKE/.claude/file-history/s1/f1@v1"
{
  printf '{"note": "GH_TOKEN=%s"}\n' "$SHAPELESS"
  printf '["MY_TOKEN=", true, false, "a value after"]\n'
} > "$FAKE/.claude/jobs/j1/state.json"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$FAKE/.claude/jobs/j1/tmp/settings.py"
printf 'a file of the repository\n' > "$FAKE/.claude/jobs/j1/tmp/notes.txt"
printf 'another, named like a backup\n' > "$FAKE/.claude/jobs/j1/tmp/notes.txt.prescrub"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$ACCT/file-history/s2/f0@v1"
run_fake() { HOME="$FAKE" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply >/dev/null 2>&1; }
run_fake
check "discovery finds ~/.claude/history.jsonl" \
      "$(grep -cF "$SHAPELESS" "$FAKE/.claude/history.jsonl")" "0"
check "...and ~/.claude/paste-cache, read at once" \
      "$(grep -cF "$SHAPELESS" "$FAKE/.claude/paste-cache/a1.txt")" "0"
check "...but leaves a checkpoint written just now for a later run" \
      "$(grep -cF "$SHAPELESS" "$FAKE/.claude/file-history/s1/f0@v1")" "1"
check "...and a job's record the same" \
      "$(grep -cF "$SHAPELESS" "$FAKE/.claude/jobs/j1/state.json")" "1"
check "...and the audit line says how many wait" "$(logline | grep -o 'settling=[0-9]*')" "settling=4"
touch -d '10 days ago' "$FAKE/.claude/file-history/s1/f0@v1"
run_fake
check "a checkpoint with an old mtime but a new ctime still waits" \
      "$(grep -cF "$SHAPELESS" "$FAKE/.claude/file-history/s1/f0@v1")" "1"
OUT="$(HOME="$FAKE" SCRUB_TRANSCRIPT_STATE="$STATE" SCRUB_SETTLE_HOURS=0 "$SCRUB" --apply 2>&1)"
check "a file named like a backup in a job's tmp/ is not taken for this tool's" \
      "$(grep -c 'LEFTOVER' <<<"$OUT")" "0"
check "with SCRUB_SETTLE_HOURS=0 a checkpoint is scrubbed" \
      "$(grep -cF "$SHAPELESS" "$FAKE/.claude/file-history/s1/f0@v1")" "0"
check "...and a job's record" "$(grep -cF "$SHAPELESS" "$FAKE/.claude/jobs/j1/state.json")" "0"
check "...but never a job's tmp/, a working copy of a repository" \
      "$(grep -cF "$SHAPELESS" "$FAKE/.claude/jobs/j1/tmp/settings.py")" "1"
check "...and a listed config dir's own file-history" "$(grep -cF "$SHAPELESS" "$ACCT/file-history/s2/f0@v1")" "0"
check "in a checkpoint, code under a credential's name (a regex class, a template) is left alone" \
      "$(grep -c -e "=\[^-a-z0-9\]" -e '={{secrets' "$FAKE/.claude/file-history/s1/f1@v1"):$(grep -cF "$SHAPELESS" "$FAKE/.claude/file-history/s1/f1@v1")" "2:0"
# The bracket test reads what stands inside the quotes, as the placeholder test does.
check "...and so is a quoted template" \
      "$(grep -cx -F 'CI_SECRET="{{ secrets.CI_SECRET }}"' "$FAKE/.claude/file-history/s1/f1@v1")" "1"
# Single-quoted too. The literal-text override (a value opening with `$` or `<`
# is literal text inside single quotes) applies only to a value with no
# whitespace: a template or filler with spaces is still a placeholder.
check "...and so are single-quoted templates and filler with spaces in them" \
      "$(grep -cx -F -e "export GH_TOKEN='\${{ secrets.GH_TOKEN }}'" -e "API_TOKEN='<your token here>'" \
         "$FAKE/.claude/file-history/s1/f1@v1")" "2"
check "...while a quoted credential in a checkpoint is replaced, its quotes kept" \
      "$(grep -cx -F 'DB_PASSWORD="<REDACTED:by-name>"' "$FAKE/.claude/file-history/s1/f1@v1")" "1"
check "...and so is an exported one, its indentation and comment kept" \
      "$(grep -cx -F "  export SMTP_PASSWORD='<REDACTED:by-name>' # set" "$FAKE/.claude/file-history/s1/f1@v1")" "1"
# A checkpoint is written back over working code, so a quoted value anywhere
# but a whole assignment line is left to the bare grammar, which stops at its quote.
check "...and so is one on a line ending in \\r\\n" \
      "$(grep -c -F 'CRLF_PASSWORD="<REDACTED:by-name>"' "$FAKE/.claude/file-history/s1/f1@v1")" "1"
check "...but a quoted value in a command or an expression in a checkpoint is left alone" \
      "$(grep -cx -F -e 'X_TOKEN="kept on a command line" && make' -e 'q = "MY_TOKEN=".tokenvalue."&format";' \
         "$FAKE/.claude/file-history/s1/f1@v1")" "2"
check "...and so is the JSON between two strings in a job's .json file" \
      "$(grep -cx -F '["MY_TOKEN=", true, false, "a value after"]' "$FAKE/.claude/jobs/j1/state.json")" "1"
SCRUB_SETTLE_HOURS=soon run_fake
check "a SCRUB_SETTLE_HOURS that is not a number is COULD NOT RUN (2)" "$?" "2"
SCRUB_SETTLE_HOURS=-1 run_fake
check "...and so is a negative one" "$?" "2"

# An empty entry in a root variable (a trailing colon, say) would be Path(""),
# the working directory: as a text root, every file in it.
fresh
rm -rf "$T/cwd-probe"; mkdir -p "$T/cwd-probe"
line "env\\nGH_TOKEN=$SHAPELESS\\nend" > "$T/cwd-probe/here.jsonl"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$T/cwd-probe/here.txt"
line "nothing here" > "$ROOT/proj/s.jsonl"
(cd "$T/cwd-probe" && SCRUB_TRANSCRIPT_ROOTS="$ROOT:" SCRUB_TEXT_ROOTS=":" \
    SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply >/dev/null 2>&1)
check "an empty entry in a root variable is not the working directory" \
      "$(grep -cF "$SHAPELESS" "$T/cwd-probe/here.jsonl"):$(grep -cF "$SHAPELESS" "$T/cwd-probe/here.txt")" "1:1"

# Any root named on the command line or in the environment replaces discovery
# whole. A run given only a text root that also discovered ~/.claude would
# rewrite a tree nobody named.
fresh_text
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$FAKE/.claude/paste-cache/b2.txt"
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$TX/a.txt"
HOME="$FAKE" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --text-root "$TX" --apply >/dev/null 2>&1
check "a --text-root run scrubs its root" "$(grep -cF "$SHAPELESS" "$TX/a.txt")" "0"
check "...and no discovered one" "$(grep -cF "$SHAPELESS" "$FAKE/.claude/paste-cache/b2.txt")" "1"
fresh_text
printf 'GH_TOKEN=%s\n' "$SHAPELESS" > "$TX/a.txt"
HOME="$FAKE" SCRUB_TEXT_ROOTS="$TX" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply >/dev/null 2>&1
check "a run given SCRUB_TEXT_ROOTS scrubs that root" "$(grep -cF "$SHAPELESS" "$TX/a.txt")" "0"
check "...and no discovered one" "$(grep -cF "$SHAPELESS" "$FAKE/.claude/paste-cache/b2.txt")" "1"
fresh
line "nothing here" > "$ROOT/proj/s.jsonl"
HOME="$FAKE" SCRUB_TRANSCRIPT_ROOTS="$ROOT" SCRUB_TRANSCRIPT_STATE="$STATE" "$SCRUB" --apply >/dev/null 2>&1
check "a run given only transcript roots leaves the discovered text roots alone" \
      "$(grep -cF "$SHAPELESS" "$FAKE/.claude/paste-cache/b2.txt")" "1"

echo
echo "=== one table: the scrub and the filter advertise the same rules ==="

# Both tools read one rule table, so neither can cover a credential the other
# does not. What is compared is the LABELS each advertises, never their
# patterns: those differ by where the text is read, and should. The count is
# asserted against a literal (EXPECTED_RULES, at the top) so that two empty
# lists cannot agree with each other.
check "the scrubber advertises $EXPECTED_RULES rules" \
      "$("$SCRUB" --rules | wc -l | tr -d ' ')" "$EXPECTED_RULES"
check "the filter advertises the same rules, label for label" \
      "$(comm -3 <("$REDACT" --rules) <("$SCRUB" --rules) | tr '\n' ' ')" ""

# --rules is introspection: it must answer on a machine with no transcript root
# at all, which is every CI runner, and it must not write.
BEFORE_RULES="$(manifest)"
"$SCRUB" --rules >/dev/null 2>&1
check "--rules needs no transcript root and exits 0" "$?" "0"
check "...and writes nothing" \
      "$([[ "$BEFORE_RULES" == "$(manifest)" ]] && echo same || echo changed)" "same"

# And the loop closes here: a rule can be in the table, pass every row above,
# and still never be exercised. Every label but `by-name` (which has its own
# group) must have a fixture in SHAPE_FIXTURES.
fixture_labels="$(printf '%s\n' "${SHAPE_FIXTURES[@]}" | sed 's/|.*//' | sort -u)"
check "every advertised rule has a fixture in this suite" \
      "$(comm -23 <("$SCRUB" --rules | grep -v '^by-name$') \
                  <(printf '%s\n' "$fixture_labels") | tr '\n' ' ')" ""

# --- the counts this suite is documented as running --------------------------
# docs_claim pins a number the guide quotes to this suite's own. It greps for a
# FIXED needle built from that number and never parses a count out of prose: a
# pattern has to guess the shape of a sentence, and fails by matching nothing,
# which reads exactly like a pass. Whitespace is squashed because the sentence
# may wrap.
docs_claim() {
  local documented_file="$REPO/$1" needle="${2-}"
  # The needle is mandatory. `tr` squashes the whole page onto one line, so an
  # empty needle matches it once: the same answer a real match gives, from a
  # page it never looked at.
  [[ -n "$needle" ]] || { printf 'no needle given'; return; }
  [[ -r "$documented_file" ]] || { printf 'cannot read %s' "$1"; return; }
  tr -s '[:space:]' ' ' <"$documented_file" | grep -c -F "$needle"
}

printf '\nthe counts this suite is documented as running\n'
check "docs/guide.md says $EXPECTED_ROWS checks" \
      "$(docs_claim docs/guide.md "\`scripts/test-scrub-transcript-secrets.sh\` ($EXPECTED_ROWS checks")" 1
check "docs/guide.md says $EXPECTED_RULES rule labels" \
      "$(docs_claim docs/guide.md "the same $EXPECTED_RULES rule labels")" 1
# The unreadable branch needs a row of its own or nothing ever takes it, and a
# branch nothing takes is free to be wrong.
check "a documented file that cannot be read is not a pass" \
      "$(docs_claim no/such/file.md "anything")" "cannot read no/such/file.md"
check "an empty needle is not a pass either" \
      "$(docs_claim docs/guide.md "")" "no needle given"

echo
printf '=== %d passed, %d failed ===\n' "$PASS" "$FAIL"
if (( PASS + FAIL != EXPECTED_ROWS )); then
    printf '\033[1;31m✗\033[0m row total: expected %d, ran %d — a check did not run\n' \
        "$EXPECTED_ROWS" "$((PASS + FAIL))"
    FAIL=$((FAIL + 1))
fi
(( FAIL == 0 ))
