#!/usr/bin/env bash
#
# scripts/test-redact-secrets.sh
# ==============================
#
# State table for the filter, bin/redact-secrets.
#
# The rows fall into two groups, and the SECOND is the one that matters:
#
#   1. Does it redact what it should?  A miss costs a leaked credential.
#   2. Does it leave everything else alone?  A false positive costs the whole
#      filter, because one that mangles ordinary output is taken out of the
#      pipeline within a day and then redacts nothing. Many rows here are
#      group 2 on purpose.
#
# Requires: bash and python3. No network, no secrets.
#
# Usage: scripts/test-redact-secrets.sh
# Exit:  0 every row passed, 1 a row failed, 2 could not run.

set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Overridable, so that a candidate can be tested where it is.
REDACT="${REDACT:-$REPO/bin/redact-secrets}"
SCRUB="${SCRUB:-$REPO/bin/scrub-transcript-secrets}"

PASS=0; FAIL=0
ok()    { printf '  \033[0;32m✓\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
bad()   { printf '  \033[1;31m✗\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
check() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1 — expected '$3', got '$2'"; fi; }
fatal() { printf '\033[1;31mFATAL\033[0m: %s\n' "$*" >&2; exit 2; }

PY="$(command -v python3)" || fatal "python3 is required to run this suite"
[[ -x "$REDACT" ]] || fatal "not executable: $REDACT"
[[ -x "$SCRUB" ]] || fatal "not executable: $SCRUB"

# The two numbers this suite asserts about itself. `grep -c ✗` counts row NAMES,
# not outcomes; only the total at the end catches a check that stopped running.
EXPECTED_ROWS=237
EXPECTED_RULES=22

T="$(mktemp -d)" || fatal "cannot create a temp dir"
trap 'rm -rf "$T"' EXIT

# Synthetic credentials, built at runtime so this file contains no string that
# looks like one: gitleaks and detect-private-key run over this repository in
# pre-commit, and a fixture that trips the repository's own scanners is a test
# nobody can commit. Every fixture shaped like a credential is assembled, never
# literal, including the low-entropy hex, which exists to prove that NAME-based
# redaction catches what shape-based redaction cannot see. The few literal
# values are plain words.
GHO="gho_$(printf 'A%.0s' {1..36})"
PAT="github_pat_$(printf 'B%.0s' {1..30})"
ANT="sk-ant-$(printf 'C%.0s' {1..40})"
AWS="AKIA$(printf 'D%.0s' {1..16})"
# The VPN shapes. The blob is assembled for the same reason as everything
# above: this file must contain no string that reads as a live SAML
# re-authentication URL.
# The blob carries percent-encoding, because a real one does: the value is
# deflate+base64 then URL-encoded, so +, / and = arrive as %2B, %2F and %3D. A
# fixture of plain base64 lets a mutant that drops % from the character class
# survive: the rule still matches, just not to the end of the value.
SAMLBLOB="$(printf 'AbCdEfGhIjKl%%2Bx%%2Fy%%3D%.0s' {1..4})"
SAMLHOST="idp.example.com"
SAMLURL="https://${SAMLHOST}/sso/saml?tenant=example&SAMLRequest=${SAMLBLOB}"

echo
echo "=== redact-secrets: the shapes it must catch ==="
red() { printf '%s' "$1" | "$REDACT"; }
check "github oauth token"  "$(red "tok=$GHO")"            "tok=<REDACTED:github-token>"
check "github fine-grained" "$(red "tok=$PAT")"            "tok=<REDACTED:github-pat>"
check "anthropic key"       "$(red "k=$ANT")"              "k=<REDACTED:anthropic-key>"
check "aws access key id"   "$(red "id=$AWS")"             "id=<REDACTED:aws-access-key-id>"
check "bearer header"       "$(red 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123')" \
                            "Authorization: Bearer <REDACTED:bearer>"
check "url password"        "$(red 'https://u:pw123456@h/x')" "https://u:<REDACTED:url-password>@h/x"
# Split so the literal header never appears in this file: it is exactly what
# pre-commit's detect-private-key greps for, and a fixture that trips the repo's
# own scanners is a test nobody can commit.
PKH="-----BEGIN RSA PRIV""ATE KEY-----"
check "private key header"  "$(red "${PKH}MIIEpAIBAAK")" "${PKH}<REDACTED:private-key>"
# Shape matching cannot know that 32 hex characters is a secret; name matching
# can, in the VAR=value shapes an env dump produces.
HEX32="$(printf 'ab%.0s' {1..16})"   # 32 chars, deliberately low-entropy
check "secret by NAME, unguessable shape" \
      "$(red "APP_MESSAGING_TOKEN=$HEX32")" \
      "APP_MESSAGING_TOKEN=<REDACTED:by-name>"
check "…and other name suffixes" "$(red 'DB_PASSWORD=hunter2')" "DB_PASSWORD=<REDACTED:by-name>"
# A quoted value with spaces in it: the bare rule ends a value at the first
# space, and alone would print the rest of the passphrase. A quoted one ends at
# its quote.
check "a double-quoted value is redacted to its closing quote" \
      "$(red 'export DB_PASSWORD="correct horse battery" # set')" "export DB_PASSWORD=<REDACTED:by-name> # set"
check "…and a single-quoted one" \
      "$(red "export SMTP_PASSWORD='correct horse battery' # set")" "export SMTP_PASSWORD=<REDACTED:by-name> # set"
check "…and a quoted one under a _PAT name" \
      "$(red 'NOTION_PAT="two words" # set')" "NOTION_PAT=<REDACTED:by-name> # set"
check "a quote that never closes is redacted as a bare value, to the first space" \
      "$(red 'GH_TOKEN="unclosed value')" "GH_TOKEN=<REDACTED:by-name> value"
# Escapes: JSON output (gh api, jq) spells the quotes \"…\"; inside double
# quotes \" is part of the value; inside single quotes '\'' puts a ' in it.
check "an escaped-quoted value in JSON output is redacted whole" \
      "$(red 'x DB_PASSWORD=\"correct horse battery\" y')" "x DB_PASSWORD=<REDACTED:by-name> y"
check "…and a double-quoted one holding an escaped quote" \
      "$(red 'DB_PASSWORD="abc\"def ghi" # set')" "DB_PASSWORD=<REDACTED:by-name> # set"
check "…and a single-quoted one holding the shell's '\\'' idiom" \
      "$(red "P_TOKEN='it'\\''s a secret' # set")" "P_TOKEN=<REDACTED:by-name> # set"
# A value that could take its closing quote would run on to the last quote on
# the line.
check "a double-quoted value ends at its first closing quote" \
      "$(red 'DB_PASSWORD="a b" MODE="kept as it is"')" 'DB_PASSWORD=<REDACTED:by-name> MODE="kept as it is"'
check "…and an escaped-quoted one" \
      "$(red 'DB_PASSWORD=\"a b\" MODE=\"kept as it is\"')" 'DB_PASSWORD=<REDACTED:by-name> MODE=\"kept as it is\"'
check "an escaped-quoted value holding an escape pair is redacted whole" \
      "$(red 'x DB_PASSWORD=\"pa\\ss two words\" y')" "x DB_PASSWORD=<REDACTED:by-name> y"
# A quote after `=` that closes a string opens no value: a source listing
# piped through here must still show the code that follows it.
check "a quote that closes a string, then code, is not read as a quoted value" \
      "$(red 'cmd = "export GH_TOKEN=" + token + " && run"')" 'cmd = "export GH_TOKEN=<REDACTED:by-name> + token + " && run"'
check "…but a passphrase opening with a separator is redacted whole" \
      "$(red 'DB_PASSWORD="&abc def ghi" # set')" "DB_PASSWORD=<REDACTED:by-name> # set"
# `]` right after `[^` is a literal member of a class, so a stray one there
# would refuse it as a value's first character, in all three quotings.
check "…and so is one opening with ], in each quoting" \
      "$(red "A_PASSWORD=\"]ab cd\" B_PASSWORD=']ab cd' C_PASSWORD=\\\"]ab cd\\\" end")" \
      "A_PASSWORD=<REDACTED:by-name> B_PASSWORD=<REDACTED:by-name> C_PASSWORD=<REDACTED:by-name> end"
# shellcheck disable=SC2016  # the literal $X is the fixture.
check "a quote right after a closing one opens no value, so later code still shows" \
      "$(red "echo \"export GH_TOKEN=\"'\$X' and \"more words\"")" \
      'echo "export GH_TOKEN=<REDACTED:by-name> and "more words"'
check "…and an escaped one never runs past a line break (\\n) in JSON output" \
      "$(red 'x GH_TOKEN=\"\n  run(\"a b\")')" 'x GH_TOKEN=<REDACTED:by-name>  run(\"a b\")'
check "…nor from the middle of a value" \
      "$(red 'x GH_TOKEN=\"ab\n  run(\"c d\")')" 'x GH_TOKEN=<REDACTED:by-name>  run(\"c d\")'
# Notion and Linear. A NOTION_PAT is the case two rules exist for: with PAT
# absent from the names and `ntn_` absent from the shapes, both rules miss, and
# the token prints in full through the very pipe meant to stop it.
NTN="ntn_$(printf 'f%.0s' {1..43})"
LIN="lin_api_$(printf 'g%.0s' {1..40})"
check "notion token by name"  "$(red "NOTION_PAT=$NTN")"  "NOTION_PAT=<REDACTED:by-name>"
check "notion token by shape, bare in prose" \
      "$(red "see $NTN here")" "see <REDACTED:notion-token> here"
check "linear key by shape, bare in prose" \
      "$(red "see $LIN here")" "see <REDACTED:linear-key> here"
check "linear key by name too" "$(red "LINEAR_API_KEY=$LIN")" \
                               "LINEAR_API_KEY=<REDACTED:by-name>"
# The AWS Client VPN shapes. Both are shape rules: they appear bare in a log
# line and inside a URL, never as VAR=value, so no name rule can reach them.
check "saml request inside a re-auth URL" \
      "$(red "Attempting to open browser with URL: $SAMLURL")" \
      "Attempting to open browser with URL: https://${SAMLHOST}/sso/saml?tenant=example&SAMLRequest=<REDACTED:saml-request>"
check "vpn re-auth challenge" \
      "$(red "AUTH_FAILED,CRV1:R:instance-0a1b2c3d:${SAMLBLOB}")" \
      "AUTH_FAILED,CRV1:<REDACTED:vpn-auth-challenge>"
# The challenge value is dropped to the first whitespace, not to end of line: the
# client writes the user's name after it, and a rule eating the rest of the line
# would take the surrounding log context with it.
check "the challenge stops at whitespace" \
      "$(red "AUTH_FAILED,CRV1:R:instance-0a1b:${SAMLBLOB} connecting")" \
      "AUTH_FAILED,CRV1:<REDACTED:vpn-auth-challenge> connecting"
# The 6.x client's spelling has no AUTH_FAILED in front of it, which is why the
# rule is anchored on CRV1: alone. It stops at the quote.
check "vpn re-auth challenge, as the 6.x daemon logs it" \
      "$(red "OvpnEvent { name: \"DYNAMIC_CHALLENGE\", info: \"CRV1:R:instance-1/1111/0000-aaaa:${SAMLBLOB}\" })")" \
      'OvpnEvent { name: "DYNAMIC_CHALLENGE", info: "CRV1:<REDACTED:vpn-auth-challenge>" })'
# Belt to the rows above: no base64-shaped run of the blob survives anywhere,
# whatever the surrounding text. An equality row pins one spelling; this pins the
# property.
check "no 20+ char blob survives either shape" \
      "$(red "$SAMLURL AUTH_FAILED,CRV1:R:i:${SAMLBLOB}" \
         | grep -oE '[A-Za-z0-9%+/=_-]{20,}' | grep -vc 'REDACTED')" "0"

# The four shapes with no row above, so that every shape has a row of its own
# in a pipe: a shape whose form in a pipe broke would otherwise fail no row.
XOX="xoxb-$(printf '1%.0s' {1..20})"
ASIA_ID="ASIA$(printf 'Q%.0s' {1..16})"
GLPAT="glpat-$(printf 'D%.0s' {1..24})"
AWS_SECRET_VALUE="$(printf 'z%.0s' {1..40})"
check "slack token" "$(red "tok=$XOX")" "tok=<REDACTED:slack-token>"
check "aws temporary key id" "$(red "id=$ASIA_ID")" "id=<REDACTED:aws-temp-key-id>"
check "gitlab token" "$(red "tok=$GLPAT")" "tok=<REDACTED:gitlab-pat>"
check "aws secret key, its name kept" \
      "$(red "aws_secret_access_key = $AWS_SECRET_VALUE")" "aws_secret_access_key = <REDACTED:aws-secret>"

# Six shapes that printed bare, with no name in front, passed both tools. Each
# value is assembled, as above. The OpenAI keys hold `_` and `-`, which are in
# their alphabet; the Basic value is the base64 of a user and a password, as a
# client sends it.
STRIPE_LIVE="sk_live_$(printf 'S%.0s' {1..24})"
STRIPE_TEST="sk_test_$(printf 'T%.0s' {1..24})"
STRIPE_RESTRICTED="rk_live_$(printf 'R%.0s' {1..24})"
OPENAI_PROJECT="sk-proj-$(printf 'P%.0s' {1..20})_-$(printf 'Q%.0s' {1..20})"
OPENAI_SERVICE="sk-svcacct-$(printf 'V%.0s' {1..40})"
GOOGLE_KEY="AIza$(printf 'G%.0s' {1..30})_-$(printf 'g%.0s' {1..3})"
NPM_TOKEN="npm_$(printf 'N%.0s' {1..36})"
JWT="eyJ$(printf 'h%.0s' {1..20}).eyJ$(printf 'p%.0s' {1..30}).$(printf 's%.0s' {1..40})_-x"
BASIC_VALUE="$(printf 'user:%s' "$HEX32" | base64 | tr -d '\n')"
check "stripe live secret key" "$(red "key=$STRIPE_LIVE")" "key=<REDACTED:stripe-key>"
check "…and a test key, and a restricted key" \
      "$(red "$STRIPE_TEST and $STRIPE_RESTRICTED")" "<REDACTED:stripe-key> and <REDACTED:stripe-key>"
check "openai project key, bare in prose" "$(red "see $OPENAI_PROJECT here")" "see <REDACTED:openai-key> here"
check "…and a service account's key" "$(red "key=$OPENAI_SERVICE")" "key=<REDACTED:openai-key>"
check "google api key in a URL, the parameters after it kept" \
      "$(red "GET /maps/api?key=$GOOGLE_KEY&lang=en")" "GET /maps/api?key=<REDACTED:google-api-key>&lang=en"
check "npm token, as .npmrc holds it" \
      "$(red "//registry.npmjs.org/:_authToken=$NPM_TOKEN")" "//registry.npmjs.org/:_authToken=<REDACTED:npm-token>"
check "a JWT, bare in prose" "$(red "token $JWT here")" "token <REDACTED:jwt> here"
check "…and after Bearer, which keeps its word" \
      "$(red "Authorization: Bearer $JWT")" "Authorization: Bearer <REDACTED:jwt>"
check "an HTTP Basic value, its header's words kept" \
      "$(red "> Authorization: Basic $BASIC_VALUE")" "> Authorization: Basic <REDACTED:basic-auth>"
check "…in lower case, as HTTP/2 prints a header, and after Proxy-" \
      "$(red "authorization: Basic $BASIC_VALUE; Proxy-Authorization: Basic $BASIC_VALUE")" \
      "authorization: Basic <REDACTED:basic-auth>; Proxy-Authorization: Basic <REDACTED:basic-auth>"
# A label the filter advertises and no row expects is a rule nothing here pins.
labels_without_a_row=""
for label in $("$REDACT" --rules); do
    grep -q -F "<REDACTED:$label>" "${BASH_SOURCE[0]}" || labels_without_a_row+="$label "
done
check "every label the filter advertises is expected by some row of this suite" "$labels_without_a_row" ""

# A password in a URL, whatever the scheme: a database's address is the one
# credential in an environment that no name rule can reach.
check "a password in a URL of another scheme" \
      "$(red 'DATABASE_URL=postgres://app:pw123456@db.internal/app')" \
      "DATABASE_URL=postgres://app:<REDACTED:url-password>@db.internal/app"
check "…and one with no user in front of it" \
      "$(red 'redis://:pw123456@cache:6379/0')" "redis://:<REDACTED:url-password>@cache:6379/0"
check "a URL with a user and no password is untouched" \
      "$(red 'ssh://git@git.example.com:22/org/repo.git')" "ssh://git@git.example.com:22/org/repo.git"
check "…and a port is not a password" "$(red 'http://localhost:8080/a@b')" "http://localhost:8080/a@b"

# A name in capitals need not follow whitespace. It follows a quote where an
# environment is printed as a list of strings, an `=` in a unit file, a comma
# in a joined list.
check "a name inside a quoted string, its closing quote kept" \
      "$(red "    \"DB_PASSWORD=$HEX32\",")" '    "DB_PASSWORD=<REDACTED:by-name>",'
check "…with spaces in the value" \
      "$(red '"DB_PASSWORD=correct horse battery", "USER=app"')" '"DB_PASSWORD=<REDACTED:by-name>", "USER=app"'
check "a name after an equals sign, as a unit file spells an environment" \
      "$(red "Environment=GH_TOKEN=$HEX32")" "Environment=GH_TOKEN=<REDACTED:by-name>"
check "a name after a comma" "$(red "A=1,X_TOKEN=$HEX32 and more")" "A=1,X_TOKEN=<REDACTED:by-name> and more"
check "a name after an opening bracket" \
      "$(red "run(GH_TOKEN=$HEX32 now")" "run(GH_TOKEN=<REDACTED:by-name> now"

# One row per word a credential's name may hold, so that a word dropped from
# the table fails here.
for name in GH_TOKEN CLIENT_SECRET DB_PASSWORD MYSQL_PASSWD X_API_KEY STRIPE_APIKEY GCP_CREDENTIALS; do
    check "a name in capitals holding its word: $name" "$(red "$name=$HEX32")" "$name=<REDACTED:by-name>"
done

echo
echo "=== redact-secrets: what it must NOT touch ==="
# A redactor that mangles ordinary output gets removed from commands, and then
# it redacts nothing at all.
check "a 40-char git sha"    "$(red 'commit 9f3a2b1c4d5e6f708192a3b4c5d6e7f809a1b2c3')" \
                             "commit 9f3a2b1c4d5e6f708192a3b4c5d6e7f809a1b2c3"
check "a 32-hex md5"         "$(red 'md5 d41d8cd98f00b204e9800998ecf8427e')" \
                             "md5 d41d8cd98f00b204e9800998ecf8427e"
check "an ordinary VAR"      "$(red 'MY_VAR=hello')"        "MY_VAR=hello"
check "a lowercase token flag" "$(red 'curl --token=abc')"  "curl --token=abc"
check "prose"                "$(red 'the token is stored in the keyring')" \
                             "the token is stored in the keyring"
# The PAT rule's anchoring, and these rows are why it is a rule of its own and
# not another entry in the alternation. That alternation is followed by
# `[A-Z0-9_]*=`, so any form of PAT inside it has the trailing class absorb
# whatever follows: both `PAT` and `_PAT` there redact SOME_PATH=, MY_PATHS= and
# COMPATIBLE=. Those three rows pin that mutation.
#
# PATH= and PATTERN= are safe for a simpler reason, the `=` adjacency: both
# have a character between PAT and the `=`. They are pinned by a different
# mutation, a rule allowing PAT anywhere before the `=`.
check "PATH is not a PAT"     "$(red 'PATH=/usr/bin:/bin')"  "PATH=/usr/bin:/bin"
check "nor is SOME_PATH"      "$(red 'SOME_PATH=/x/y')"      "SOME_PATH=/x/y"
check "nor MY_PATHS"          "$(red 'MY_PATHS=/a:/b')"      "MY_PATHS=/a:/b"
check "nor COMPATIBLE"        "$(red 'COMPATIBLE=yes')"      "COMPATIBLE=yes"
check "nor PATTERN"           "$(red 'PATTERN=foo')"         "PATTERN=foo"
check "a short ntn_ word is not a token" "$(red 'ntn_short')" "ntn_short"
check "a bearer of few characters is prose" "$(red 'the bearer of bad news')" "the bearer of bad news"
# The VPN rules must not mangle the client's two ordinary log lines. Note the
# vendor's spelling of "Succesfully": it is written here exactly as the client
# writes it.
check "the ACS request line is untouched" \
      "$(red 'SAML ACS received a request: http://127.0.0.1:35001/ from Mozilla/5.0')" \
      'SAML ACS received a request: http://127.0.0.1:35001/ from Mozilla/5.0'
check "the assertion line is untouched" \
      "$(red 'Succesfully retrieved and validated assertion')" \
      'Succesfully retrieved and validated assertion'
check "a bare AUTH_FAILED is prose"   "$(red 'AUTH_FAILED')"    'AUTH_FAILED'
# The CRV1 rule takes one-or-more, not zero-or-more: with `*` the marker is
# appended to a prefix carrying no value at all, which mangles prose for no gain.
# Nothing else in this file exercises that distinction.
check "an empty CRV1 challenge is prose" \
      "$(red 'AUTH_FAILED,CRV1:')" 'AUTH_FAILED,CRV1:'
check "an empty SAMLRequest is prose" "$(red 'SAMLRequest=')"   'SAMLRequest='
check "the word SAMLRequest in prose" \
      "$(red 'the SAMLRequest parameter is described in the SAML 2.0 spec')" \
      'the SAMLRequest parameter is described in the SAML 2.0 spec'
# The six shapes of issue 1, each next to what looks like it and is not a
# credential: a prefix with a short or an identifier's tail, a run longer than
# a key, a JWT with no signature, and the words of a Basic header in prose.
OTHER_STRIPE_PREFIXES="rk_test_$(printf 'R%.0s' {1..24}) pk_live_$(printf 'K%.0s' {1..24})"
check "a Stripe prefix with a short tail, or an identifier's, stays, and so do the prefixes not read" \
      "$(red "sk_test_ and sk_live_short and rk_live_mode_is_enabled_here and $OTHER_STRIPE_PREFIXES")" \
      "sk_test_ and sk_live_short and rk_live_mode_is_enabled_here and $OTHER_STRIPE_PREFIXES"
check "an OpenAI prefix with a short tail, or a placeholder's, stays" \
      "$(red 'sk-proj-short and sk-svcacct-your-key-goes-here')" 'sk-proj-short and sk-svcacct-your-key-goes-here'
LONGER_THAN_A_GOOGLE_KEY="AIza$(printf 'G%.0s' {1..40})"
check "AIza with fewer than 35 after it, or more, stays" \
      "$(red "AIzaShortOne and $LONGER_THAN_A_GOOGLE_KEY")" "AIzaShortOne and $LONGER_THAN_A_GOOGLE_KEY"
LONGER_THAN_AN_NPM_TOKEN="npm_$(printf 'N%.0s' {1..40})"
check "npm's own variables, and npm_ with more than 36 after it, stay" \
      "$(red "npm_config_registry=https://r.example npm_package_version=1.2.3 $LONGER_THAN_AN_NPM_TOKEN")" \
      "npm_config_registry=https://r.example npm_package_version=1.2.3 $LONGER_THAN_AN_NPM_TOKEN"
JWT_UNSIGNED="eyJ$(printf 'h%.0s' {1..20}).eyJ$(printf 'p%.0s' {1..30})."
check "eyJ in prose, a JWT with no signature or a file's extension after it, and one glued to a word, stay" \
      "$(red "eyJ is how JSON opens in base64; $JWT_UNSIGNED and ${JWT_UNSIGNED}json and glued_$JWT")" \
      "eyJ is how JSON opens in base64; $JWT_UNSIGNED and ${JWT_UNSIGNED}json and glued_$JWT"
check "a Basic header in prose, or with a placeholder or a plain user and password, stays" \
      "$(red 'Authorization: Basic auth; Authorization: Basic Authentication; Authorization: Basic <base64>; Authorization: Basic username:password')" \
      'Authorization: Basic auth; Authorization: Basic Authentication; Authorization: Basic <base64>; Authorization: Basic username:password'
check "…and a word whose length is a multiple of four, in lower case" \
      "$(red 'Authorization: Basic passwordpassword')" 'Authorization: Basic passwordpassword'
check "empty input"          "$(printf '' | "$REDACT")"     ""
# Streaming filter: it must not swallow the command's status.
check "exit status survives the pipe" \
      "$(bash -c "set -o pipefail; (echo x; exit 3) | '$REDACT' >/dev/null; echo \$?")" "3"
check "multi-line input is preserved line-for-line" \
      "$(printf 'a\nb\nc\n' | "$REDACT" | wc -l | tr -d ' ')" "3"

echo
echo "=== redact-secrets --shapes-only: the shape rules without the by-name rules ==="
# The by-name rules run last and overwrite a shape marker on GH_TOKEN=<shape>, so
# a gate cannot count markers in the full output; it asks for this mode instead.
shapes_only() { printf '%s' "$1" | "$REDACT" --shapes-only; }
check "shapes-only: a github token is redacted" \
      "$(shapes_only "tok=$GHO")" "tok=<REDACTED:github-token>"
check "shapes-only: FOO_TOKEN=plainvalue passes unchanged" \
      "$(shapes_only 'FOO_TOKEN=plainvalue')" "FOO_TOKEN=plainvalue"
check "shapes-only: GH_TOKEN=<token shape> is redacted, labelled by the shape" \
      "$(shapes_only "GH_TOKEN=$GHO")" "GH_TOKEN=<REDACTED:github-token>"
check "no argument: FOO_TOKEN=plainvalue is still redacted" \
      "$(red 'FOO_TOKEN=plainvalue')" "FOO_TOKEN=<REDACTED:by-name>"
check "unknown flag: exit 64" \
      "$(printf 'x' | "$REDACT" --nope >/dev/null 2>&1; echo $?)" "64"
check "a second argument: exit 64, after the flag (usage on stderr) or after an empty first one" \
      "$(printf 'x' | "$REDACT" --shapes-only extra 2>&1 >/dev/null; echo "rc=$?"; printf 'x' | "$REDACT" '' extra >/dev/null 2>&1; echo "rc=$?")" \
      "usage: redact-secrets [--shapes-only] < input
rc=64
rc=64"
# Pin the no-argument output byte for byte against a stored expectation, through
# a fixture that crosses shape rules, both name rules (a suffix and `_PAT`) and plain prose.
MULTI_RULE_FIXTURE="$(printf 'k=%s\nGH_TOKEN=%s\nNOTION_PAT=abc\nplain prose\n' "$ANT" "$GHO")"
MULTI_RULE_EXPECTED_FULL='k=<REDACTED:anthropic-key>
GH_TOKEN=<REDACTED:by-name>
NOTION_PAT=<REDACTED:by-name>
plain prose'
MULTI_RULE_EXPECTED_SHAPES='k=<REDACTED:anthropic-key>
GH_TOKEN=<REDACTED:github-token>
NOTION_PAT=abc
plain prose'
check "no argument: a multi-rule fixture matches its stored expectation" \
      "$(printf '%s\n' "$MULTI_RULE_FIXTURE" | "$REDACT")" "$MULTI_RULE_EXPECTED_FULL"
check "shapes-only: the same fixture matches its stored expectation" \
      "$(printf '%s\n' "$MULTI_RULE_FIXTURE" | "$REDACT" --shapes-only)" "$MULTI_RULE_EXPECTED_SHAPES"

echo
echo "=== a name that is the whole of a credential's word ==="
# A name rule that takes a prefix before TOKEN, SECRET and the rest for granted
# lets a variable called exactly PASSWORD through untouched.
check "PASSWORD alone is a credential's name" \
      "$(red 'PASSWORD=hunter2')" "PASSWORD=<REDACTED:by-name>"
check "…and TOKEN" "$(red 'export TOKEN=abc123 # set')" "export TOKEN=<REDACTED:by-name> # set"
check "…and SECRET, with a quoted value" "$(red 'SECRET="two words" # set')" "SECRET=<REDACTED:by-name> # set"
check "…and API_KEY" "$(red 'API_KEY=abc123')" "API_KEY=<REDACTED:by-name>"
check "…and PAT" "$(red 'PAT=abc123')" "PAT=<REDACTED:by-name>"
check "COMPAT is not a PAT" "$(red 'COMPAT=yes')" "COMPAT=yes"
check "nor is XPAT, with no underscore before the PAT" "$(red 'XPAT=abc123')" "XPAT=abc123"

echo
echo "=== entries separated by NUL, as /proc/<pid>/environ spells them ==="
# A NUL separates entries as whitespace does. Read as an ordinary character, it
# hides every name but the first, and lets the first value run to the end.
nul_separated() { printf '%s\0' "$@" | "$REDACT" | tr '\0' '|'; }
check "a name after a NUL is redacted, and its value ends at the next NUL" \
      "$(nul_separated 'A=1' "GH_TOKEN=$HEX32" 'PATH=/usr/bin')" \
      "A=1|GH_TOKEN=<REDACTED:by-name>|PATH=/usr/bin|"
check "…and so is the first entry, without the ones after it" \
      "$(nul_separated "DB_PASSWORD=$HEX32" 'HOME=/home/u')" "DB_PASSWORD=<REDACTED:by-name>|HOME=/home/u|"
check "…and a key in lower case after a NUL" \
      "$(nul_separated 'A=1' "api_key=$HEX32" 'B=2')" "A=1|api_key=<REDACTED:by-name>|B=2|"
# A short value has no floor under a name in capitals, after a NUL as after a space.
check "…and a short value after a NUL" \
      "$(nul_separated 'A=1' 'DB_PASSWORD=hunter2' 'B=2')" "A=1|DB_PASSWORD=<REDACTED:by-name>|B=2|"

echo
echo "=== a key in any letter case: JSON, a dict's repr, YAML, TOML, an ini file ==="
# A name rule that needs capitals and an `=` sees none of these, and a
# credential store is mostly these.
check "a JSON key" \
      "$(red "{\"accessToken\": \"$HEX32\", \"n\": 1}")" '{"accessToken": "<REDACTED:by-name>", "n": 1}'
check "…with no space after the colon, and spaces in the value" \
      "$(red '{"password":"correct horse battery","user":"u"}')" '{"password":"<REDACTED:by-name>","user":"u"}'
check "…and a value holding an escaped quote" \
      "$(red '{"client_secret": "abc\"def ghi jkl", "n": 1}')" '{"client_secret": "<REDACTED:by-name>", "n": 1}'
check "a key in single quotes, as a dict prints" \
      "$(red "{'api_key': '$HEX32', 'n': 1}")" "{'api_key': '<REDACTED:by-name>', 'n': 1}"
check "JSON carried inside a JSON string" \
      "$(red "{\"body\": \"{\\\"refresh_token\\\":\\\"$HEX32\\\"}\"}")" \
      '{"body": "{\"refresh_token\":\"<REDACTED:by-name>\"}"}'
check "an ini key in lower case" "$(red "password = $HEX32")" "password = <REDACTED:by-name>"
check "a YAML key, indented" "$(red "  token: $HEX32")" "  token: <REDACTED:by-name>"
check "…in a list item, its quoted value replaced and its quotes kept" \
      "$(red '- password: "correct horse battery" # set')" '- password: "<REDACTED:by-name>" # set'
check "a TOML key with a single-quoted value" \
      "$(red "client-secret = 'abc def ghi'")" "client-secret = '<REDACTED:by-name>'"
check "an exported key in lower case" "$(red "export api_key=$HEX32")" "export api_key=<REDACTED:by-name>"
check "a key in capitals followed by a colon" "$(red "DB_PASSWORD: $HEX32")" "DB_PASSWORD: <REDACTED:by-name>"
check "a key that is the whole of a credential's word" "$(red "pat: $HEX32")" "pat: <REDACTED:by-name>"
# One row per word a key may hold, in the letter case and with the separators
# keys use.
for key in auth_token client_secret db_password mysql_passwd x_api_key stripeApiKey x-api-key gcp_credentials \
           spring.datasource.password aws.secret.key; do
    check "a key holding its word: $key" "$(red "$key: $HEX32")" "$key: <REDACTED:by-name>"
done

echo
echo "=== …and what a key rule must NOT touch ==="
check "a number under a credential's word" \
      "$(red '{"max_tokens": 4096, "total_tokens": 123456789}')" '{"max_tokens": 4096, "total_tokens": 123456789}'
check "a short value" "$(red '{"token_type": "bearer"}')" '{"token_type": "bearer"}'
# shellcheck disable=SC2016  # the literal $DB_PASSWORD is the fixture.
check "a shell variable" "$(red 'password: $DB_PASSWORD')" 'password: $DB_PASSWORD'
check "a masked value" "$(red 'password: ************')" 'password: ************'
check "a marker, so that a second pass changes nothing" \
      "$(red '{"password": "<REDACTED:by-name>"}')" '{"password": "<REDACTED:by-name>"}'
check "a short word such as null" "$(red 'token: null')" 'token: null'
check "a quoted placeholder" \
      "$(red '{"api_key": "your-api-key-here"}')" '{"api_key": "your-api-key-here"}'
check "a key that only opens a sentence" \
      "$(red 'Password: must be changed every ninety days')" 'Password: must be changed every ninety days'
check "a key that ends in pat without being one" "$(red "compat: $HEX32")" "compat: $HEX32"
# A key is one because of a word it holds itself. A credential's word further
# along the line makes no key of the word that opens it.
check "a key with a credential's word later on its line" \
      "$(red "note: $HEX32 is the token")" "note: $HEX32 is the token"
check "--shapes-only applies no key rule" \
      "$(shapes_only "{\"accessToken\": \"$HEX32\"}")" "{\"accessToken\": \"$HEX32\"}"
# Pinned, so that the scope is known: a key in lower case is read only where it
# is quoted or opens its line.
check "uncovered: a key in lower case in the middle of a line" \
      "$(red "note that password = $HEX32 here")" "note that password = $HEX32 here"
check "uncovered: a command-line flag's value" \
      "$(red "mysql --password=$HEX32 -u root")" "mysql --password=$HEX32 -u root"
check "uncovered: a query string's parameter" \
      "$(red "GET /callback?access_token=$HEX32&state=1")" "GET /callback?access_token=$HEX32&state=1"
# A key may open with a digit, as `2fa_token` does: it is a key because of the
# word it holds, wherever its run starts. One with no credential's word stays.
check "a key that opens with a digit" "$(red "2fa_token: $HEX32")" "2fa_token: <REDACTED:by-name>"
check "...quoted, as JSON prints it" \
      "$(red "{\"2fa_token\": \"$HEX32\"}")" '{"2fa_token": "<REDACTED:by-name>"}'
check "...and one that ends in pat" "$(red "2fa_pat: $HEX32")" "2fa_pat: <REDACTED:by-name>"
check "a key that opens with a digit and holds no credential's word stays" \
      "$(red "2fa_enabled: $HEX32")" "2fa_enabled: $HEX32"

echo
echo "=== a private key printed across lines ==="
# The shape rule cuts the header's own line. The key itself is on the lines
# below it, and a filter that works a line at a time would print every one.
KEY_HEADER="-----BEGIN OPENSSH PRIV""ATE KEY-----"
KEY_FOOTER="-----END OPENSSH PRIV""ATE KEY-----"
KEY_BODY_LINE="$(printf 'M%.0s' {1..64})"
KEY_LAST_LINE="$(printf 'N%.0s' {1..40})=="
check "the lines of base64 are dropped; the header, the END line and the lines around are kept" \
      "$(printf 'before\n%s\n%s\n%s\n%s\nafter\n' "$KEY_HEADER" "$KEY_BODY_LINE" "$KEY_LAST_LINE" "$KEY_FOOTER" | "$REDACT")" \
      "before
${KEY_HEADER}<REDACTED:private-key>
$KEY_FOOTER
after"
check "…with CRLF line ends too" \
      "$(printf 'x\r\n%s\r\n%s\r\n%s\r\ny\r\n' "$KEY_HEADER" "$KEY_BODY_LINE" "$KEY_FOOTER" | "$REDACT" | grep -c "$KEY_BODY_LINE")" "0"
check "a key cut short has no END line, and its body is still dropped" \
      "$(printf '%s\n%s\nand then prose\n' "$KEY_HEADER" "$KEY_BODY_LINE" | "$REDACT")" \
      "${KEY_HEADER}<REDACTED:private-key>
and then prose"
check "a header with words after it on its line opens no key, so the next line is kept" \
      "$(printf 'the header is %s in docs\nplainword\n' "$KEY_HEADER" | "$REDACT" | tail -n 1)" "plainword"
check "a key whose body arrives in a later read is dropped all the same" \
      "$( { printf 'x\n%s\n' "$KEY_HEADER"; sleep 0.3; printf '%s\n%s\ny\n' "$KEY_BODY_LINE" "$KEY_FOOTER"; } | "$REDACT" | grep -c "$KEY_BODY_LINE")" "0"
check "--shapes-only drops a key's body too" \
      "$(printf '%s\n%s\n%s\n' "$KEY_HEADER" "$KEY_BODY_LINE" "$KEY_FOOTER" | "$REDACT" --shapes-only | grep -c "$KEY_BODY_LINE")" "0"
# A key printed with a line number in front of every line, as `cat -n` and
# file-reading tools print one.
check "a key printed with numbered lines loses its body too" \
      "$(printf '     1\t%s\n     2\t%s\n     3\t%s\n     4\t%s\n' "$KEY_HEADER" "$KEY_BODY_LINE" "$KEY_LAST_LINE" "$KEY_FOOTER" | "$REDACT" | grep -c -e "$KEY_BODY_LINE" -e "$KEY_LAST_LINE")" "0"
# Some file-reading tools print an arrow after the number, in place of the tab.
check "…and with an arrow after each line's number, as some file-reading tools print it" \
      "$(printf '     1→%s\n     2→%s\n     3→%s\n     4→%s\n' "$KEY_HEADER" "$KEY_BODY_LINE" "$KEY_LAST_LINE" "$KEY_FOOTER" | "$REDACT" | grep -c -e "$KEY_BODY_LINE" -e "$KEY_LAST_LINE")" "0"
# The blanks after a line's number are part of its lead, as a listing that
# pads its lines prints them.
check "…and with blanks after each line's number" \
      "$(printf '   1\t  %s\n   2\t  %s\n   3\t  %s\n   4\t  %s\n' "$KEY_HEADER" "$KEY_BODY_LINE" "$KEY_LAST_LINE" "$KEY_FOOTER" | "$REDACT" | grep -c -e "$KEY_BODY_LINE" -e "$KEY_LAST_LINE")" "0"

# A key in the old encrypted PEM format: two header lines and a blank one stand
# between the BEGIN line and the body. The body is encrypted under a passphrase
# that can be searched for, so it goes too, and the header's marker is true.
RSA_KEY_HEADER="-----BEGIN RSA PRIV""ATE KEY-----"
RSA_KEY_FOOTER="-----END RSA PRIV""ATE KEY-----"
ENCRYPTED_KEY_OUTPUT="$(printf '%s\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123ABCD\n\n%s\n%s\n%s\nafter\n' \
    "$RSA_KEY_HEADER" "$KEY_BODY_LINE" "$KEY_LAST_LINE" "$RSA_KEY_FOOTER" | "$REDACT")"
check "a key in the old encrypted format loses its body, and its two header lines" \
      "$ENCRYPTED_KEY_OUTPUT" "$(printf '%s<REDACTED:private-key>\n%s\nafter' "$RSA_KEY_HEADER" "$RSA_KEY_FOOTER")"
check "…with a line number in front of every line too" \
      "$(printf '     1\t%s\n     2\tProc-Type: 4,ENCRYPTED\n     3\tDEK-Info: AES-128-CBC,0123ABCD\n     4\t\n     5\t%s\n     6\t%s\n' \
          "$RSA_KEY_HEADER" "$KEY_BODY_LINE" "$RSA_KEY_FOOTER" | "$REDACT" | grep -c -e "$KEY_BODY_LINE" -e 'DEK-Info')" "0"
# With arrows the blank line under the two header lines is its number and
# nothing else: a number with a tab could pass for a line of base64, and this
# cannot.
check "…and with an arrow after every line's number, the blank line's among them" \
      "$(printf '     1→%s\n     2→Proc-Type: 4,ENCRYPTED\n     3→DEK-Info: AES-128-CBC,0123ABCD\n     4→\n     5→%s\n     6→%s\n' \
          "$RSA_KEY_HEADER" "$KEY_BODY_LINE" "$RSA_KEY_FOOTER" | "$REDACT" | grep -c -e "$KEY_BODY_LINE" -e 'DEK-Info')" "0"
# A blank line belongs to a key only right under those header lines. Under a
# bare header it ends the key, and what follows it is kept.
check "a blank line under a bare header ends the key: the word after it is kept" \
      "$(printf '%s\n\nkeptword\n' "$RSA_KEY_HEADER" | "$REDACT")" \
      "$(printf '%s<REDACTED:private-key>\n\nkeptword' "$RSA_KEY_HEADER")"

# A label holds what names the key's type: capitals and spaces, and in some types digits and
# hyphens too. A label read as capitals and spaces only lets the header of such a key through
# with no marker, and every line of its body with it.
PRIVATE_WORD="PRIV""ATE"
for key_type in ED25519 "NEBULA ECDSA P256" ML-DSA-65; do
    TYPED_KEY_HEADER="-----BEGIN $key_type $PRIVATE_WORD KEY-----"
    TYPED_KEY_FOOTER="-----END $key_type $PRIVATE_WORD KEY-----"
    check "a private key whose label is '$key_type' loses its body" \
          "$(printf 'before\n%s\n%s\n%s\n%s\nafter\n' "$TYPED_KEY_HEADER" "$KEY_BODY_LINE" "$KEY_LAST_LINE" "$TYPED_KEY_FOOTER" | "$REDACT")" \
          "$(printf 'before\n%s<REDACTED:private-key>\n%s\nafter' "$TYPED_KEY_HEADER" "$TYPED_KEY_FOOTER")"
done
# A hyphen in a label costs the regex engine memory, so their count is bounded
# (rules.KEY_TYPE_HYPHENS_MAX). A label past the bound, or with a character no label holds, is no key's.
KEY_TYPE_HYPHENS_MAX=8
TYPE_AT_THE_HYPHENS_BOUND="A$(printf -- '-B%.0s' $(seq "$KEY_TYPE_HYPHENS_MAX"))"
body_lines_under_label() {
    printf '%s\n%s\n' "-----BEGIN $1 $PRIVATE_WORD KEY-----" "$KEY_BODY_LINE" | "$REDACT" | grep -c "$KEY_BODY_LINE"
}
check "a label of $KEY_TYPE_HYPHENS_MAX hyphens is read, and one of $((KEY_TYPE_HYPHENS_MAX + 1)) is not, as documented" \
      "$(body_lines_under_label "$TYPE_AT_THE_HYPHENS_BOUND"):$(body_lines_under_label "$TYPE_AT_THE_HYPHENS_BOUND-B")" "0:1"
check "a label in lower case, or with a dot or an underscore, is not read, as documented" \
      "$(body_lines_under_label ed25519):$(body_lines_under_label X9.42):$(body_lines_under_label MY_KEY)" "1:1:1"
# What is armored the same way and is no secret stays byte for byte, a label with a digit among them.
for public_label in "PUBLIC KEY" "ED25519 PUBLIC KEY" CERTIFICATE "X509 CRL"; do
    PUBLIC_BLOCK="$(printf -- '-----BEGIN %s-----\n%s\n%s\n-----END %s-----' "$public_label" "$KEY_BODY_LINE" "$KEY_LAST_LINE" "$public_label")"
    check "a block labelled '$public_label' is left as it is" "$(red "$PUBLIC_BLOCK")" "$PUBLIC_BLOCK"
done
KEY_PROSE="BEGIN ED25519 $PRIVATE_WORD KEY is what its first line says, -----BEGIN is how every one opens, and $PRIVATE_WORD KEY----- how it closes"
check "prose that names a private key's label is left as it is" "$(red "$KEY_PROSE")" "$KEY_PROSE"

# An armored PGP private key, as `gpg --armor --export-secret-keys` writes it.
# Its header ends in one word more than a PEM key's, a blank line stands between
# the header and the body, some writers put Version and Comment lines above that
# blank line, and a checksum line follows the body. The type is a variable for the reason
# the PEM headers above are split.
PGP_SECRET="PGP PRIV""ATE"
PGP_KEY_HEADER="-----BEGIN $PGP_SECRET KEY BLOCK-----"
PGP_KEY_FOOTER="-----END $PGP_SECRET KEY BLOCK-----"
PGP_CHECKSUM_LINE="=AbCd"
SCRUBBED_PGP_KEY="$(printf 'before\n%s<REDACTED:private-key>\n%s\nafter' "$PGP_KEY_HEADER" "$PGP_KEY_FOOTER")"
check "a PGP private key's header with its body on the same line is cut after the header" \
      "$(red "${PGP_KEY_HEADER}${KEY_BODY_LINE}")" "${PGP_KEY_HEADER}<REDACTED:private-key>"
check "a PGP private key across lines loses its body, its blank line and its checksum" \
      "$(printf 'before\n%s\n\n%s\n%s\n%s\n%s\nafter\n' "$PGP_KEY_HEADER" "$KEY_BODY_LINE" "$KEY_LAST_LINE" "$PGP_CHECKSUM_LINE" "$PGP_KEY_FOOTER" | "$REDACT")" \
      "$SCRUBBED_PGP_KEY"
check "…and with Version and Comment lines above its blank line" \
      "$(printf 'before\n%s\nVersion: GnuPG v2\nComment: made "here", for a test\n\n%s\n%s\n%s\nafter\n' "$PGP_KEY_HEADER" "$KEY_BODY_LINE" "$PGP_CHECKSUM_LINE" "$PGP_KEY_FOOTER" | "$REDACT")" \
      "$SCRUBBED_PGP_KEY"
check "…and with a line number in front of every line, the blank line's among them" \
      "$(printf '     1\t%s\n     2\tVersion: GnuPG v2\n     3\t\n     4\t%s\n     5\t%s\n     6\t%s\n' \
          "$PGP_KEY_HEADER" "$KEY_BODY_LINE" "$PGP_CHECKSUM_LINE" "$PGP_KEY_FOOTER" | "$REDACT")" \
      "$(printf '     1\t%s<REDACTED:private-key>\n     6\t%s' "$PGP_KEY_HEADER" "$PGP_KEY_FOOTER")"
check "…and with CRLF line ends" \
      "$(printf '%s\r\n\r\n%s\r\n%s\r\ny\r\n' "$PGP_KEY_HEADER" "$KEY_BODY_LINE" "$PGP_KEY_FOOTER" | "$REDACT" | grep -c "$KEY_BODY_LINE")" "0"
check "…and when its body arrives in a later read than its blank line" \
      "$( { printf '%s\n\n' "$PGP_KEY_HEADER"; sleep 0.3; printf '%s\n%s\n' "$KEY_BODY_LINE" "$PGP_KEY_FOOTER"; } | "$REDACT" | grep -c "$KEY_BODY_LINE")" "0"
check "only one blank line belongs to a PGP key: after a second, what follows is kept" \
      "$(printf '%s\n\n\nkeptword\n' "$PGP_KEY_HEADER" | "$REDACT")" \
      "$(printf '%s<REDACTED:private-key>\n\nkeptword' "$PGP_KEY_HEADER")"
check "a blank line or a Comment line after a PGP key's first body line ends the key" \
      "$(printf '%s\n\n%s\n\nkeptword\n%s\n\n%s\nComment: kept\n' "$PGP_KEY_HEADER" "$KEY_BODY_LINE" "$PGP_KEY_HEADER" "$KEY_BODY_LINE" | "$REDACT")" \
      "$(printf '%s<REDACTED:private-key>\n\nkeptword\n%s<REDACTED:private-key>\nComment: kept' "$PGP_KEY_HEADER" "$PGP_KEY_HEADER")"
for header_name in MessageID Hash Charset; do
    check "a PGP private key under a $header_name line loses its body" \
          "$(printf 'before\n%s\n%s: x\n\n%s\n%s\n%s\nafter\n' "$PGP_KEY_HEADER" "$header_name" "$KEY_BODY_LINE" "$PGP_CHECKSUM_LINE" "$PGP_KEY_FOOTER" | "$REDACT")" \
          "$SCRUBBED_PGP_KEY"
done
# Known costs and misses, which the guide lists.
check "Comment lines under a PGP key's header are dropped with no key after them, the prose under them kept" \
      "$(printf '%s\nComment: one\nComment: two\nprose after them\n' "$PGP_KEY_HEADER" | "$REDACT")" \
      "$(printf '%s<REDACTED:private-key>\nprose after them' "$PGP_KEY_HEADER")"
for header_line in "Key-ID: 0123" "version: GnuPG v2"; do
    check "a PGP private key under the header line '$header_line' keeps its body, as documented" \
          "$(printf '%s\n%s\n\n%s\n%s\n' "$PGP_KEY_HEADER" "$header_line" "$KEY_BODY_LINE" "$PGP_KEY_FOOTER" | "$REDACT" | grep -c "$KEY_BODY_LINE")" "1"
done
PGP_2_KEY_HEADER="-----BEGIN PGP SECRET KEY BLOCK-----"
check "a private key under PGP 2's header keeps its body, as documented" \
      "$(printf '%s\n\n%s\n' "$PGP_2_KEY_HEADER" "$KEY_BODY_LINE" | "$REDACT" | grep -c "$KEY_BODY_LINE")" "1"
# What is armored the same way and is no secret stays byte for byte.
PGP_PUBLIC_KEY="$(printf -- '-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: GnuPG v2\n\n%s\n%s\n-----END PGP PUBLIC KEY BLOCK-----' "$KEY_BODY_LINE" "$PGP_CHECKSUM_LINE")"
PGP_SIGNATURE="$(printf -- '-----BEGIN PGP SIGNATURE-----\n\n%s\n%s\n-----END PGP SIGNATURE-----' "$KEY_BODY_LINE" "$PGP_CHECKSUM_LINE")"
check "a PGP public key block is left as it is" "$(red "$PGP_PUBLIC_KEY")" "$PGP_PUBLIC_KEY"
check "a PGP signature is left as it is" "$(red "$PGP_SIGNATURE")" "$PGP_SIGNATURE"

# A key quoted in a reply: `> ` in front of every line, once more for each reply it was quoted in.
# The marks are kept on the lines that stay. A quoted blank line is its mark alone, or the mark and
# a space. Without the marks read, only the header's line is cut and the whole body passes.
quoted() { sed "s/^/$1/"; }
PGP_KEY_OUTPUT="$(printf 'before\n%s\nVersion: GnuPG v2\n\n%s\n%s\n%s\n%s\nafter' \
    "$PGP_KEY_HEADER" "$KEY_BODY_LINE" "$KEY_LAST_LINE" "$PGP_CHECKSUM_LINE" "$PGP_KEY_FOOTER")"
for quote_marks in "> " ">" "> > " ">> "; do
    check "a PGP private key whose every line is quoted with '$quote_marks' loses its body" \
          "$(quoted "$quote_marks" <<< "$PGP_KEY_OUTPUT" | "$REDACT")" "$(quoted "$quote_marks" <<< "$SCRUBBED_PGP_KEY")"
done
check "…and one whose quoted blank line is the mark alone" \
      "$(quoted "> " <<< "$PGP_KEY_OUTPUT" | sed 's/^> $/>/' | "$REDACT")" "$(quoted "> " <<< "$SCRUBBED_PGP_KEY")"
check "…and with a line number in front of every quoted line, or inside the quote" \
      "$(quoted "> " <<< "$PGP_KEY_OUTPUT" | cat -n | "$REDACT" | grep -c -e "$KEY_BODY_LINE" -e "$KEY_LAST_LINE" -e Version):$(cat -n <<< "$PGP_KEY_OUTPUT" | quoted "> " | "$REDACT" | grep -c -e "$KEY_BODY_LINE" -e "$KEY_LAST_LINE" -e Version)" "0:0"
check "a PEM private key whose every line is quoted loses its body" \
      "$(printf '> %s\n> %s\n> %s\n> %s\n> after\n' "$KEY_HEADER" "$KEY_BODY_LINE" "$KEY_LAST_LINE" "$KEY_FOOTER" | "$REDACT")" \
      "$(printf '> %s<REDACTED:private-key>\n> %s\n> after' "$KEY_HEADER" "$KEY_FOOTER")"
check "a quoted PGP private key's header with quoted words under it keeps the words" \
      "$(printf '> %s\n>\n> and then prose\n> follows it\n' "$PGP_KEY_HEADER" | "$REDACT")" \
      "$(printf '> %s<REDACTED:private-key>\n> and then prose\n> follows it' "$PGP_KEY_HEADER")"
QUOTED_WITH_NO_KEY="$(printf 'You wrote:\n%s\n%s' "$(quoted "> " <<< "$PGP_PUBLIC_KEY")" "$(printf 'a private key\n\n%s\nword\n> nested' "$KEY_BODY_LINE" | quoted "> ")")"
check "a quoted text that holds no private key is left as it is, a quoted public key among it" \
      "$(red "$QUOTED_WITH_NO_KEY")" "$QUOTED_WITH_NO_KEY"
for prefix in "# " "\/\/ "; do
    check "a private key whose every line opens with '${prefix//\\/}' keeps its body, as documented" \
          "$(quoted "$prefix" <<< "$PGP_KEY_OUTPUT" | "$REDACT" | grep -c "$KEY_BODY_LINE")" "1"
done

echo
echo "=== a stream: nothing is held back, nothing is added, nothing is joined ==="
SLOW_WRITER_PAUSE_SECONDS=3
check "a line is passed on before the next one arrives" \
      "$( { printf 'first\n'; sleep "$SLOW_WRITER_PAUSE_SECONDS"; printf 'second\n'; } | "$REDACT" \
          | { SECONDS=0; IFS= read -r line; printf '%s, early: %s' "$line" "$(( SECONDS < SLOW_WRITER_PAUSE_SECONDS ))"; cat >/dev/null; } )" \
      "first, early: 1"
check "a last line with no newline gets none" "$(printf 'a\nb' | "$REDACT" | wc -c | tr -d ' ')" "3"
# The first read ends in the middle of a line, after a whole one: what is left
# of it must wait for the rest.
check "a credential cut in two by a read, after a whole line, is still redacted whole" \
      "$( { printf 'first\nGH_TOKEN=abc'; sleep 0.3; printf 'def ghi\n'; } | "$REDACT")" "first
GH_TOKEN=<REDACTED:by-name> ghi"
LONG_LINE_BYTES=200000
long_line_output="$( { head -c "$LONG_LINE_BYTES" /dev/zero | tr '\0' 'x'; printf ' GH_TOKEN=%s\n' "$HEX32"; } | "$REDACT")"
check "a line longer than one read is redacted, and the rest of it kept" \
      "$(tr -d 'x' <<< "$long_line_output"):$(tr -cd 'x' <<< "$long_line_output" | wc -c | tr -d ' ')" \
      " GH_TOKEN=<REDACTED:by-name>:$LONG_LINE_BYTES"
not_utf8_output="$(printf '\377\376 GH_TOKEN=%s \200\n' "$HEX32" | "$REDACT" | od -An -tx1 | tr -d ' \n')"
check "bytes that are not UTF-8 pass through, around a redaction" \
      "${not_utf8_output:0:4}:${not_utf8_output: -4}:$(grep -c "$(printf '%s' "$HEX32" | od -An -tx1 | tr -d ' \n')" <<< "$not_utf8_output")" \
      "fffe:800a:0"

# Many lines are redacted in one pass, which is only right if no pattern can
# match a newline. Each pair of lines here would be joined by one that could.
LINES_FIXTURE="$T/lines"
{
  printf 'k=%s\n' "$ANT"
  printf 'a line that ends on a name: GH_TOKEN=\n'
  printf 'and the next line\n'
  printf 'DB_PASSWORD="a quote that opens here\n'
  printf 'and closes" on the next line\n'
  printf 'aws_secret_access_key =\n'
  printf '%s\n' "$(printf 'z%.0s' {1..40})"
  printf 'Authorization: Bearer\n'
  printf '%s\n' "$(printf 't%.0s' {1..32})"
  printf 'clone https://user:\n'
  printf 'pass1234@git.example.com/r.git\n'
  printf '{"password":\n'
  printf '"correct horse battery"}\n'
  printf 'password =\n'
  printf '%s\n' "$HEX32"
  printf 'the header is %s in docs\n' "$KEY_HEADER"
  printf 'cmd = "export GH_TOKEN=" + token + " && run"\n'
  printf 'NOTION_PAT=%s and tok=%s\n' "$NTN" "$GHO"
  printf '{"accessToken": "%s"}\n' "$HEX32"
  printf '  token: %s\n' "$HEX32"
  printf 'pat: %s\n' "$HEX32"
  printf '{"notion_pat": "%s"}\n' "$HEX32"
  # What may follow a key that ends in PAT, one line each: the name rules are
  # skipped for a run of lines that holds none of these.
  printf "{'x_pat': '%s'}\n" "$HEX32"
  printf '{\\"x_pat\\":\\"%s\\"}\n' "$HEX32"
  printf 'pat = %s\n' "$HEX32"
  printf 'pat\t= %s\n' "$HEX32"
  printf 'pat=%s\n' "$HEX32"
  printf 'PAT=%s\n' "$HEX32"
  printf 'plain prose\n'
} > "$LINES_FIXTURE"
all_at_once="$("$REDACT" < "$LINES_FIXTURE" | sha256sum)"
one_at_a_time="$(while IFS= read -r line; do printf '%s\n' "$line" | "$REDACT"; done < "$LINES_FIXTURE" | sha256sum)"
check "many lines at once come out exactly as they do one at a time" "$all_at_once" "$one_at_a_time"
check "…and a second pass over the output changes nothing" \
      "$("$REDACT" < "$LINES_FIXTURE" | "$REDACT" | sha256sum)" "$all_at_once"
check "…and the fixture is not empty, so the two rows above compared something" \
      "$("$REDACT" < "$LINES_FIXTURE" | grep -c 'REDACTED')" "15"

echo
echo "=== cost: a name is read once, however many of a credential's words it holds ==="

# A name rule reads a name up to the `=` or `:` after it, and then its value.
# Written to try each of a credential's words in the name in turn, it reads the
# rest of the name again from every one of them when the value does not
# follow: a line of one word after another costs the square of its length, and
# a megabyte of it holds a pipe for the better part of an hour. Three such
# lines: a name in capitals, a key that opens its line, a quoted key.
RUN_OF_WORDS_TIMEOUT_SECONDS=20
"$PY" -c 'import sys
WORD_REPEATS = 200_000
sys.stdout.write("TOKEN" * WORD_REPEATS + "=x and on\n")
sys.stdout.write("token" * WORD_REPEATS + ": x\n")
sys.stdout.write(chr(34) + "secret" * WORD_REPEATS + chr(34) + ": " + chr(34) + "x" + chr(34) + "\n")' > "$T/runs-of-words.txt"
timeout "$RUN_OF_WORDS_TIMEOUT_SECONDS" "$REDACT" < "$T/runs-of-words.txt" > "$T/runs-of-words.out" 2>&1
check "a megabyte of one credential word after another, before a value, is filtered in seconds" "$?" "0"
# The name in capitals has no floor under its value, and loses it. The two keys
# keep a value under 8 characters.
check "…with the one value a rule takes replaced, and the three lines kept" \
      "$(grep -c 'REDACTED:by-name' "$T/runs-of-words.out"):$(wc -l < "$T/runs-of-words.out" | tr -d ' ')" "1:3"

# A line under a private key's header is read for a line of the key: its lead
# of blanks, a line number or none, then base64. The lead read as two runs of
# blanks can be read as many ways as it has blanks, and a line of nothing but
# blanks under a header cost the square of its length. Under an old-format
# key's Proc-Type line, where a blank line is a line of the key too, the cube:
# 2,000 blanks held a pipe for twenty seconds.
"$PY" -c 'import sys
header = sys.argv[1]
sys.stdout.write(header + "\n" + " " * 1_000_000 + "!\n")
sys.stdout.write(header + "\nProc-Type: 4,ENCRYPTED\n" + " " * 100_000 + "!\n")' "$KEY_HEADER" > "$T/blanks-under-a-header.txt"
timeout "$RUN_OF_WORDS_TIMEOUT_SECONDS" "$REDACT" < "$T/blanks-under-a-header.txt" > "$T/blanks-under-a-header.out" 2>&1
check "a megabyte of blanks under a key's header, and under its Proc-Type line, is filtered in seconds" "$?" "0"
# Neither line of blanks is a line of a key: both are kept. The Proc-Type line goes with its key.
check "…with both lines of blanks kept, and each header cut after its marker" \
      "$(wc -l < "$T/blanks-under-a-header.out" | tr -d ' '):$(grep -c 'REDACTED:private-key' "$T/blanks-under-a-header.out"):$(grep -c '!$' "$T/blanks-under-a-header.out")" "4:2:2"

# The same for a PGP key, whose blank line and Version or Comment lines are read too.
"$PY" -c 'import sys
header = sys.argv[1]
BLANKS = " " * 1_000_000
sys.stdout.write(header + "\n" + BLANKS + "!\n")
sys.stdout.write(header + "\nComment: " + BLANKS + "!\n" + BLANKS + "!\n")' "$PGP_KEY_HEADER" > "$T/blanks-under-a-pgp-header.txt"
timeout "$RUN_OF_WORDS_TIMEOUT_SECONDS" "$REDACT" < "$T/blanks-under-a-pgp-header.txt" > "$T/blanks-under-a-pgp-header.out" 2>&1
check "…and under a PGP key's header, and in its Comment line, with each line of blanks kept" \
      "$?:$(grep -c 'REDACTED:private-key' "$T/blanks-under-a-pgp-header.out"):$(grep -c '^ *!$' "$T/blanks-under-a-pgp-header.out")" "0:2:2"

# A quote's marks are read as blanks are, so a run of them under a header costs its length too.
"$PY" -c 'import sys
header = sys.argv[1]
MARKS = ">" * 500_000 + "> " * 250_000
sys.stdout.write(header + "\n" + MARKS + "!\n")
sys.stdout.write(header + "\nComment: x\n" + MARKS + "!\n")' "$PGP_KEY_HEADER" > "$T/marks-under-a-pgp-header.txt"
timeout "$RUN_OF_WORDS_TIMEOUT_SECONDS" "$REDACT" < "$T/marks-under-a-pgp-header.txt" > "$T/marks-under-a-pgp-header.out" 2>&1
check "a megabyte of quote marks under a PGP key's header, and under its Comment line, is filtered in seconds, each line kept" \
      "$?:$(grep -c 'REDACTED:private-key' "$T/marks-under-a-pgp-header.out"):$(grep -c '!$' "$T/marks-under-a-pgp-header.out")" "0:2:2"
# A label may hold a hyphen, and a header opens with five. A label that could run on into the next
# header would be read again from every one of them, the square of the line.
"$PY" -c 'import sys
HEADER_OPENINGS = 100_000
sys.stdout.write("-----BEGIN " * HEADER_OPENINGS + "\n")' > "$T/header-openings.txt"
timeout "$RUN_OF_WORDS_TIMEOUT_SECONDS" "$REDACT" < "$T/header-openings.txt" > "$T/header-openings.out" 2>&1
check "a megabyte of header openings with no label's end is filtered in seconds, and left as it is" \
      "$?:$(cmp -s "$T/header-openings.txt" "$T/header-openings.out" && echo same || echo differs)" "0:same"

# A whole assignment inside double quotes ("NAME=a value") is read from its
# opening quote to the next bare one. Inside JSON carried in JSON every quote
# is an escaped one, which that reading passes over: on a line that never
# closes, each of them opened a reading that ran to the line's end, the square
# of the line. 88 KB of it held a pipe for thirteen seconds.
"$PY" -c 'import sys
ASSIGNMENTS = 100_000
sys.stdout.write((chr(92) + chr(34) + "A_TOKEN=x") * ASSIGNMENTS + "\n")' > "$T/escaped-quotes-never-closed.txt"
timeout "$RUN_OF_WORDS_TIMEOUT_SECONDS" "$REDACT" < "$T/escaped-quotes-never-closed.txt" > "$T/escaped-quotes-never-closed.out" 2>&1
check "a megabyte of assignments inside escaped quotes, on a line that never closes one, is filtered in seconds" "$?" "0"
# No quote closes, so no whole assignment is read: the first name's value runs
# to the end of the line, as it did. A rule that replaced a string that never
# closes would give this same line, its first value already running to the
# line's end; the row after this one is the one that tells the two apart.
check "…and the line comes out as before: the first value replaced, to the line's end" \
      "$(cat "$T/escaped-quotes-never-closed.out")" '\"A_TOKEN=<REDACTED:by-name>'
# A string that never closes is no whole assignment, and is read as it was:
# the name's value is a bare one, and ends at the first blank.
check "…and an assignment whose opening quote never closes loses a bare value, no more" \
      "$(red '"DB_PASSWORD=opening and never closing')" '"DB_PASSWORD=<REDACTED:by-name> and never closing'

# A JWT's first part runs up to its dot, and `eyJ` is base64url itself. Tried
# at every `eyJ` in a run of them, each try read on to the run's end before
# failing for want of the dot: the square of the run. A part is read only from
# the start of its run, so the run is read once. Three lines: `eyJ` repeated,
# parts joined by dots whose signature is too short, and Basic headers one
# after another, each with a value no rule takes.
"$PY" -c 'import sys
REPEATS = 300_000
sys.stdout.write("eyJ" * REPEATS + "\n")
sys.stdout.write("eyJabcdefgh." * (REPEATS // 4) + "\n")
sys.stdout.write("Authorization: Basic " * (REPEATS // 6) + "\n")' > "$T/runs-of-jwt-parts.txt"
timeout "$RUN_OF_WORDS_TIMEOUT_SECONDS" "$REDACT" < "$T/runs-of-jwt-parts.txt" > "$T/runs-of-jwt-parts.out" 2>&1
check "a megabyte of eyJ, of a JWT's parts, and of Basic headers is filtered in seconds, and left as it was" \
      "$?:$(cmp -s "$T/runs-of-jwt-parts.txt" "$T/runs-of-jwt-parts.out" && echo same || echo differs)" "0:same"

echo
echo "=== memory: a long quoted run is read in memory that does not grow with it ==="

# A quoted value is read a unit at a time: a character, or an escape. Written
# as a repeat of the two, `(?:[^"\\\n]|\\.)*`, it made the regex engine keep
# state for every turn until the match ended: 150 to 230 bytes of memory for
# each byte of the value, so that one line of a 10 MB quoted run took 1.5 to
# 2.5 GB. Read as a run of characters with an escape now and then, it keeps
# state for an escape only. One line for each way the filter reads a quoted
# value, and for what may follow a marker, each around a run of 2 MiB.
#
# Each closed quoted run has a space halfway through. The bare rule, which runs
# last, stops at it, so a quoted rule that did not read the run would leave its
# second half, and the output row, which compares each line with what it should
# become, fails. That row also holds where a marker's tail stops: before the
# closing quote, which stays. What follows a marker is read as one
# repeat of a character: a run of letters, a run of quotes (each quote that
# does not close a string was an escape of its own, and cost 150 bytes for
# each), and the two in turn.
#
# The filter runs under a gibibyte of address space, so that a rule that went
# back to keeping state per byte fails here without taking the machine's
# memory. Its peak is read from the kernel's account of it once it has ended.
LONG_RUN_LIMIT_MIB=64
peak_memory_of() {
  local output_file="$1"; shift
  "$PY" -c 'import resource, subprocess, sys
ADDRESS_SPACE_CAP_BYTES = 1 << 30
KIB_PER_MIB = 1024
limit_mib, output_path, command = int(sys.argv[1]), sys.argv[2], sys.argv[3:]
def cap_address_space():
    resource.setrlimit(resource.RLIMIT_AS, (ADDRESS_SPACE_CAP_BYTES, ADDRESS_SPACE_CAP_BYTES))
with open(output_path, "wb") as output:
    status = subprocess.run(command, stdout=output, stderr=subprocess.DEVNULL, preexec_fn=cap_address_space).returncode
peak_mib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // KIB_PER_MIB
print("%d:%s" % (status, "within" if peak_mib <= limit_mib else "%d MiB" % peak_mib))' \
    "$LONG_RUN_LIMIT_MIB" "$output_file" "$@"
}
"$PY" -c 'import sys
RUN = "v" * (2 * 1024 * 1024)
SPACED_RUN = "v" * (1024 * 1024) + " " + "v" * (1024 * 1024)
QUOTES = chr(34) * (2 * 1024 * 1024)
LETTERS_AND_QUOTES = ("v" + chr(34)) * (1024 * 1024)
BACKSLASH = chr(92)
ESCAPED_QUOTE = BACKSLASH + chr(34)
MARKER = "<REDACTED:by-name>"
# Each line, and what the filter should make of it.
LINES_AND_EXPECTED = (
    (chr(34) + "A_TOKEN=" + SPACED_RUN + chr(34), chr(34) + "A_TOKEN=" + MARKER + chr(34)),
    (chr(34) + "A_TOKEN=" + RUN, chr(34) + "A_TOKEN=" + MARKER),
    ("A_TOKEN=" + chr(34) + SPACED_RUN + chr(34), "A_TOKEN=" + MARKER),
    ("A_TOKEN=" + chr(39) + SPACED_RUN + chr(39), "A_TOKEN=" + MARKER),
    ("A_TOKEN=" + ESCAPED_QUOTE + SPACED_RUN + ESCAPED_QUOTE, "A_TOKEN=" + MARKER),
    (chr(34) + "token" + chr(34) + ": " + chr(34) + SPACED_RUN + chr(34),
     chr(34) + "token" + chr(34) + ": " + chr(34) + MARKER + chr(34)),
    (chr(39) + "token" + chr(39) + ": " + chr(39) + SPACED_RUN + chr(39),
     chr(39) + "token" + chr(39) + ": " + chr(39) + MARKER + chr(39)),
    (ESCAPED_QUOTE + "token" + ESCAPED_QUOTE + ": " + ESCAPED_QUOTE + SPACED_RUN + ESCAPED_QUOTE,
     ESCAPED_QUOTE + "token" + ESCAPED_QUOTE + ": " + ESCAPED_QUOTE + MARKER + ESCAPED_QUOTE),
    ("token: " + chr(34) + SPACED_RUN + chr(34), "token: " + chr(34) + MARKER + chr(34)),
    ("token: " + chr(39) + SPACED_RUN + chr(39), "token: " + chr(39) + MARKER + chr(39)),
    ("A_TOKEN=" + MARKER + RUN, "A_TOKEN=" + MARKER),
    ("A_TOKEN=" + MARKER + QUOTES, "A_TOKEN=" + MARKER + chr(34)),
    ("A_TOKEN=" + MARKER + LETTERS_AND_QUOTES, "A_TOKEN=" + MARKER + chr(34)),
)
input_path, expected_path = sys.argv[1], sys.argv[2]
with open(input_path, "w") as lines, open(expected_path, "w") as expected:
    for line, expected_line in LINES_AND_EXPECTED:
        lines.write(line + "\n")
        expected.write(expected_line + "\n")' "$T/long-quoted-runs.txt" "$T/long-quoted-runs.expected"
check "a 2 MiB run inside each kind of quotes, and of letters or quotes after a marker, is filtered in under $LONG_RUN_LIMIT_MIB MiB" \
      "$(peak_memory_of "$T/long-quoted-runs.out" "$REDACT" < "$T/long-quoted-runs.txt")" "0:within"
check "…with each line just what it should become: its value replaced, a closing quote kept" \
      "$(cmp -s "$T/long-quoted-runs.out" "$T/long-quoted-runs.expected" && echo same || echo differs)" "same"

echo
echo "=== the command itself ==="
check "--rules lists $EXPECTED_RULES labels" "$("$REDACT" --rules | wc -l | tr -d ' ')" "$EXPECTED_RULES"
check "…the same labels the scrub lists, since both read one table" \
      "$("$REDACT" --rules | sha256sum)" "$("$SCRUB" --rules | sha256sum)"
check "…with a shape among them, so two empty lists cannot agree" \
      "$("$REDACT" --rules | grep -c -x -e 'github-token' -e 'by-name')" "2"
check "--version names the command and a version" \
      "$("$REDACT" --version | grep -c -E '^redact-secrets [0-9]+\.[0-9]+\.[0-9]+$')" "1"
check "--help shows the usage line, and exits 0" \
      "$("$REDACT" --help | head -n 1):$("$REDACT" --help >/dev/null 2>&1; echo $?)" \
      "usage: redact-secrets [--shapes-only] < input:0"
# The reader of the output leaves after one line. The filter must stop without
# a traceback, as a command killed by SIGPIPE does.
check "a reader that leaves early ends the filter quietly, with a broken pipe's status" \
      "$(bash -c 'seq 1 200000 | "$0" 2>"$1" | head -n 1 >/dev/null; printf "%s:" "${PIPESTATUS[1]}"; wc -c <"$1" | tr -d " "' "$REDACT" "$T/stderr")" \
      "141:0"
# An interrupt while it waits for input: no traceback, and the status a shell
# gives a command ended by one. A signal the caller of this table ignores stays
# ignored in every process started from it, and bash cannot reset it: a
# background job of a script starts with SIGINT ignored. So the Python that
# starts the filter puts SIGINT back to its default first, and the second row
# holds that, whatever this table was started with.
INTERRUPT_STATUS=130
interrupted_filter_outcome() {
  "$PY" -c 'import signal, subprocess, sys, time
signal.signal(signal.SIGINT, signal.SIG_DFL)
filter_process = subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
time.sleep(1)
filter_process.send_signal(signal.SIGINT)
_, error_output = filter_process.communicate()
print("%d:%d" % (filter_process.returncode, len(error_output)))' "$REDACT"
}
check "an interrupt ends the filter quietly, with an interrupt's status" \
      "$(interrupted_filter_outcome)" "$INTERRUPT_STATUS:0"
check "…and the row above holds when this table is started with SIGINT ignored" \
      "$(trap '' INT; interrupted_filter_outcome)" "$INTERRUPT_STATUS:0"
ln -s "$REDACT" "$T/redact-link"
check "it runs through a symlink, from another directory" \
      "$(cd / && printf 'GH_TOKEN=abc\n' | "$T/redact-link")" "GH_TOKEN=<REDACTED:by-name>"
# A module planted where an interpreter would look first: the working directory
# and PYTHONPATH. The launcher runs isolated, so neither is on its path.
mkdir -p "$T/planted"
printf 'raise SystemExit("a planted module was imported")\n' > "$T/planted/re.py"
cp "$T/planted/re.py" "$T/planted/secret_redaction.py"
check "it imports nothing from the working directory or PYTHONPATH" \
      "$(cd "$T/planted" && printf 'GH_TOKEN=abc\n' | PYTHONPATH="$T/planted" "$REDACT" 2>&1)" \
      "GH_TOKEN=<REDACTED:by-name>"

# --- the count this suite is documented as running ---------------------------
# docs_claim pins the number the guide quotes to EXPECTED_ROWS. It greps for a
# FIXED needle built from that number and never parses a count out of prose: a
# pattern has to guess the shape of a sentence, and fails by matching nothing,
# which reads exactly like a pass. Whitespace is squashed because the sentence
# may wrap.
docs_claim() {
  local documented_file="$REPO/$1" needle="${2-}"
  # The needle is mandatory. `tr` squashes the whole page onto one line, so an
  # empty needle matches it once: the same answer a real match gives.
  [[ -n "$needle" ]] || { printf 'no needle given'; return; }
  [[ -r "$documented_file" ]] || { printf 'cannot read %s' "$1"; return; }
  tr -s '[:space:]' ' ' <"$documented_file" | grep -c -F "$needle"
}

printf '\nthe count this suite is documented as running\n'
check "docs/guide.md says $EXPECTED_ROWS checks" \
      "$(docs_claim docs/guide.md "\`scripts/test-redact-secrets.sh\` ($EXPECTED_ROWS checks")" 1
check "a documented file that cannot be read is not a pass" \
      "$(docs_claim no/such/file.md "anything")" "cannot read no/such/file.md"
check "an empty needle is not a pass either" "$(docs_claim docs/guide.md "")" "no needle given"

echo
printf '=== %d passed, %d failed ===\n' "$PASS" "$FAIL"
if (( PASS + FAIL != EXPECTED_ROWS )); then
  printf '\033[1;31m✗\033[0m row total: expected %d, ran %d — a check did not run\n' \
    "$EXPECTED_ROWS" "$((PASS + FAIL))"
  FAIL=$((FAIL + 1))
fi
(( FAIL == 0 ))
