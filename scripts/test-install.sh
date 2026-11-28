#!/usr/bin/env bash
#
# scripts/test-install.sh
# =======================
#
# State table for install.sh.
#
# HERMETIC. HOME is a throwaway directory for every row, so no link is ever made
# in a real ~/.local/bin, and systemctl is a stand-in that only writes down what
# it was asked: no row reaches a real user manager. The stand-in's `disable`
# removes the unit's link, as the real one does for a linked unit.
#
# Requires: bash and python3. No network, no secrets, no systemd.
#
# Usage: scripts/test-install.sh
# Exit:  0 every row passed, 1 a row failed, 2 could not run.

set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
INSTALL="${INSTALL:-$REPO/install.sh}"

PASS=0; FAIL=0
ok()    { printf '  \033[0;32m✓\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
bad()   { printf '  \033[1;31m✗\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
check() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1 — expected '$3', got '$2'"; fi; }
fatal() { printf '\033[1;31mFATAL\033[0m: %s\n' "$*" >&2; exit 2; }

command -v python3 >/dev/null 2>&1 || fatal "python3 is required to run this suite"
[[ -r "$INSTALL" ]] || fatal "not readable: $INSTALL"

EXPECTED_ROWS=48

T="$(mktemp -d)" || fatal "cannot create a temp dir"
trap 'rm -rf "$T"' EXIT
unset XDG_BIN_HOME XDG_CONFIG_HOME XDG_STATE_HOME

TIMER="scrub-transcript-secrets.timer"
SERVICE="scrub-transcript-secrets.service"
SYSTEMCTL_LOG="$T/systemctl.log"

# --- the stand-in for systemctl ----------------------------------------------
# Writes its arguments to SYSTEMCTL_LOG. STUB_FAILS names a verb that fails;
# STUB_ARMED=1 makes `is-enabled` succeed. `disable` removes the timer's link
# from the unit directory, as systemd does for a unit that is a link.
mkdir -p "$T/stub"
cat > "$T/stub/systemctl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$SYSTEMCTL_LOG"
verb="${2:-}"
[[ -n "${STUB_FAILS:-}" && "$verb" == "$STUB_FAILS" ]] && exit 1
case "$verb" in
    is-enabled) [[ "${STUB_ARMED:-0}" == 1 ]] || exit 1 ;;
    disable) rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/scrub-transcript-secrets.timer" ;;
esac
exit 0
STUB
chmod +x "$T/stub/systemctl"
export SYSTEMCTL_LOG INSTALL_SYSTEMCTL="$T/stub/systemctl"

# --- helpers -----------------------------------------------------------------
fresh_home() {
    rm -rf "${T:?}/home" "$SYSTEMCTL_LOG"
    mkdir -p "$T/home"
    export HOME="$T/home"
    : > "$SYSTEMCTL_LOG"
}
BIN="$T/home/.local/bin"
UNITS="$T/home/.config/systemd/user"
# How many of the four links are in place and point into the given checkout.
links_into() {
    local checkout="$1" in_place=0 place
    for place in "$BIN/redact-secrets" "$BIN/scrub-transcript-secrets" "$UNITS/$SERVICE" "$UNITS/$TIMER"; do
        [[ -L "$place" && "$(readlink "$place")" == "$checkout/"* ]] && in_place=$((in_place + 1))
    done
    echo "$in_place"
}
asked_systemctl() { grep -c -x -F -- "--user $1" "$SYSTEMCTL_LOG"; }
count_bad_rows() { grep -c '✗' <<< "$1"; }

echo
echo "=== install: four links, and nothing armed ==="
fresh_home
OUT="$(bash "$INSTALL" 2>&1)"; RC=$?
check "a first install exits 0" "$RC" "0"
check "...with all four links in place, each into this checkout" "$(links_into "$REPO")" "4"
check "...and the linked filter runs" \
      "$(printf 'GH_TOKEN=abc\n' | "$BIN/redact-secrets")" "GH_TOKEN=<REDACTED:by-name>"
check "...and the linked scrub runs" \
      "$("$BIN/scrub-transcript-secrets" --version | grep -c '^scrub-transcript-secrets [0-9]')" "1"
check "...and the user manager was told to read the units" "$(asked_systemctl 'daemon-reload')" "1"
check "...and the timer was not enabled" "$(grep -c 'enable' "$SYSTEMCTL_LOG")" "0"
check "...which the output says" "$(grep -c 'not armed' <<< "$OUT")" "1"

OUT="$(bash "$INSTALL" 2>&1)"; RC=$?
check "a second install changes nothing and exits 0" "$RC:$(links_into "$REPO"):$(count_bad_rows "$OUT")" "0:4:0"

fresh_home
OUT="$(XDG_BIN_HOME="$T/home/elsewhere/bin" XDG_CONFIG_HOME="$T/home/elsewhere/config" bash "$INSTALL" 2>&1)"; RC=$?
check "XDG_CONFIG_HOME moves the units; the commands stay in ~/.local/bin, where the unit runs them" \
      "$RC:$([[ -L "$BIN/redact-secrets" && -L "$T/home/elsewhere/config/systemd/user/$TIMER" && ! -e "$T/home/elsewhere/bin" ]] && echo placed)" \
      "0:placed"

fresh_home
OUT="$(INSTALL_SYSTEMCTL="$T/no-such-systemctl" bash "$INSTALL" 2>&1)"; RC=$?
check "with no systemctl the links are made all the same, and it is said" \
      "$RC:$(links_into "$REPO"):$(grep -c 'no systemd user manager answered' <<< "$OUT")" "0:4:1"

echo
echo "=== nothing of yours is replaced ==="
fresh_home
mkdir -p "$BIN"
printf 'my own script\n' > "$BIN/redact-secrets"
OUT="$(bash "$INSTALL" 2>&1)"; RC=$?
check "a file already at a link's place is left as it is" "$(cat "$BIN/redact-secrets")" "my own script"
check "...the run exits 1 and says which" \
      "$RC:$(grep -c "$BIN/redact-secrets exists and is not a link into this checkout" <<< "$OUT")" "1:1"
check "...and the other three links are still made" "$(links_into "$REPO")" "3"

fresh_home
mkdir -p "$BIN" "$T/other"
printf 'another tool\n' > "$T/other/redact-secrets"
ln -s "$T/other/redact-secrets" "$BIN/redact-secrets"
bash "$INSTALL" >/dev/null 2>&1; RC=$?
check "a link to somewhere else is not ours either" "$RC:$(readlink "$BIN/redact-secrets")" "1:$T/other/redact-secrets"

echo
echo "=== a checkout that is not whole, and a python3 that is too old ==="
# install.sh is run from a copy here, so that a file can go missing from it.
COPY="$T/copy"
make_copy() {
    rm -rf "$COPY"
    mkdir -p "$COPY" || fatal "cannot create the copy"
    cp -R "$REPO/install.sh" "$REPO/bin" "$REPO/src" "$REPO/systemd" "$COPY/" || fatal "cannot copy the checkout"
}
fresh_home
make_copy
rm "$COPY/systemd/$TIMER"
OUT="$(bash "$COPY/install.sh" 2>&1)"; RC=$?
check "an install from a checkout with a file missing is COULD NOT RUN (2), and links nothing" \
      "$RC:$(links_into "$COPY"):$(grep -c 'this checkout is not whole' <<< "$OUT")" "2:0:1"

fresh_home
mkdir -p "$T/oldpython"
printf '#!/bin/sh\nexit 1\n' > "$T/oldpython/python3"
chmod +x "$T/oldpython/python3"
OUT="$(PATH="$T/oldpython:$PATH" bash "$INSTALL" 2>&1)"; RC=$?
check "a python3 older than the tools need is COULD NOT RUN (2), and links nothing" \
      "$RC:$(links_into "$REPO"):$(grep -c 'python3 is older than' <<< "$OUT")" "2:0:1"

echo
echo "=== --check: says what is in place, and changes nothing ==="
fresh_home
OUT="$(bash "$INSTALL" --check 2>&1)"; RC=$?
check "on a bare home it exits 1 and names each missing link" \
      "$RC:$(grep -c 'is missing: run ./install.sh' <<< "$OUT")" "1:4"
check "...and makes none" "$(links_into "$REPO"):$([[ -e "$BIN" ]] && echo made || echo untouched)" "0:untouched"

bash "$INSTALL" >/dev/null 2>&1
OUT="$(bash "$INSTALL" --check 2>&1)"; RC=$?
check "after an install it exits 0 with nothing wrong" "$RC:$(count_bad_rows "$OUT")" "0:0"
check "...and says the timer is not armed" "$(grep -c "$TIMER is not armed" <<< "$OUT")" "1"
OUT="$(STUB_ARMED=1 bash "$INSTALL" --check 2>&1)"
check "...or that it is, once it is" "$(grep -c "$TIMER is armed" <<< "$OUT")" "1"

mkdir -p "$T/home/.config/secret-redaction"
printf '%s\n' '# none' > "$T/home/.config/secret-redaction/config-dirs"
OUT="$(bash "$INSTALL" --check 2>&1)"; RC=$?
check "a list of config dirs that can be read is said" \
      "$RC:$(grep -c 'the list of extra config dirs can be read' <<< "$OUT")" "0:1"
chmod 000 "$T/home/.config/secret-redaction/config-dirs"
OUT="$(bash "$INSTALL" --check 2>&1)"; RC=$?
chmod 600 "$T/home/.config/secret-redaction/config-dirs"
check "...and one that cannot be read is a failure, since the scrub will not run" \
      "$RC:$(grep -c 'cannot be read' <<< "$OUT")" "1:1"

fresh_home
make_copy
bash "$COPY/install.sh" >/dev/null 2>&1
rm "$COPY/systemd/$SERVICE"
OUT="$(bash "$COPY/install.sh" --check 2>&1)"; RC=$?
check "a link whose file is gone from the checkout is reported as dangling" \
      "$RC:$(grep -c "$SERVICE dangles" <<< "$OUT")" "1:1"

echo
echo "=== --arm and --disarm ==="
fresh_home
OUT="$(bash "$INSTALL" --arm 2>&1)"; RC=$?
check "--arm before an install exits 1 and enables nothing" \
      "$RC:$(grep -c 'the units are not linked' <<< "$OUT"):$(grep -c 'enable' "$SYSTEMCTL_LOG")" "1:1:0"

bash "$INSTALL" >/dev/null 2>&1
OUT="$(bash "$INSTALL" --arm 2>&1)"; RC=$?
check "--arm after an install enables and starts the timer" \
      "$RC:$(asked_systemctl "enable --now $TIMER")" "0:1"

OUT="$(STUB_FAILS=enable bash "$INSTALL" --arm 2>&1)"; RC=$?
check "--arm says so and exits 1 when the timer cannot be enabled" \
      "$RC:$(grep -c "could not enable $TIMER" <<< "$OUT")" "1:1"

# A unit PATH with a python3 on it and no shred.
mkdir -p "$T/no-shred"
ln -s "$(command -v python3)" "$T/no-shred/python3"
: > "$SYSTEMCTL_LOG"
OUT="$(INSTALL_UNIT_PATH="$T/no-shred" bash "$INSTALL" --arm 2>&1)"; RC=$?
check "--arm without shred exits 1 and enables nothing: the scrub would refuse to write" \
      "$RC:$(grep -c "shred is not on the unit's PATH" <<< "$OUT"):$(grep -c 'enable' "$SYSTEMCTL_LOG")" "1:1:0"
OUT="$(INSTALL_UNIT_PATH="$T/no-shred" bash "$INSTALL" --check 2>&1)"; RC=$?
check "...and --check says shred is missing from the unit's PATH" \
      "$RC:$(grep -c "shred is not on the unit's PATH" <<< "$OUT")" "1:1"

# The timer runs with the unit's own PATH, not the caller's. A python3 that is
# good here and too old there would arm a timer that fails every night.
# shred is on both of these PATHs, so that the python3 is each one's only
# fault. And the needle is the refusal's own words: --check says "the timer's
# python3" of a good one too.
TIMER_PYTHON_REFUSAL="the timer's python3 is missing or older than"
SHRED_PATH="$(command -v shred)" || fatal "shred is required to run this suite"
mkdir -p "$T/old-python3" "$T/no-python3"
printf '#!/bin/sh\nexit 1\n' > "$T/old-python3/python3"
chmod +x "$T/old-python3/python3"
ln -s "$SHRED_PATH" "$T/old-python3/shred"
ln -s "$SHRED_PATH" "$T/no-python3/shred"
: > "$SYSTEMCTL_LOG"
OUT="$(INSTALL_UNIT_PATH="$T/old-python3" bash "$INSTALL" --arm 2>&1)"; RC=$?
check "--arm refuses when the python3 on the unit's PATH is too old, and enables nothing" \
      "$RC:$(grep -c "$TIMER_PYTHON_REFUSAL" <<< "$OUT"):$(grep -c 'enable' "$SYSTEMCTL_LOG")" "1:1:0"
OUT="$(INSTALL_UNIT_PATH="$T/old-python3" bash "$INSTALL" --check 2>&1)"; RC=$?
check "...and --check reports it" "$RC:$(grep -c "$TIMER_PYTHON_REFUSAL" <<< "$OUT")" "1:1"
OUT="$(INSTALL_UNIT_PATH="$T/no-python3" bash "$INSTALL" --check 2>&1)"; RC=$?
check "...as it does a unit PATH with no python3 on it" "$RC:$(grep -c "$TIMER_PYTHON_REFUSAL" <<< "$OUT")" "1:1"

: > "$SYSTEMCTL_LOG"
OUT="$(bash "$INSTALL" --disarm 2>&1)"; RC=$?
check "--disarm stops and disables the timer" "$RC:$(asked_systemctl "disable --now $TIMER")" "0:1"
check "...and puts back the link that disabling removes, so everything stays linked" "$(links_into "$REPO")" "4"

echo
echo "=== --remove ==="
fresh_home
bash "$INSTALL" >/dev/null 2>&1
mkdir -p "$T/home/.local/state/scrub-transcript-secrets" "$T/home/.config/secret-redaction"
printf 'a log line\n' > "$T/home/.local/state/scrub-transcript-secrets/log"
printf '%s\n' '# a list' > "$T/home/.config/secret-redaction/config-dirs"
: > "$SYSTEMCTL_LOG"
OUT="$(bash "$INSTALL" --remove 2>&1)"; RC=$?
check "--remove disables the timer and removes all four links" \
      "$RC:$(asked_systemctl "disable --now $TIMER"):$(links_into "$REPO")" "0:1:0"
check "...leaving the state directory and the list of config dirs" \
      "$(cat "$T/home/.local/state/scrub-transcript-secrets/log"):$(cat "$T/home/.config/secret-redaction/config-dirs")" \
      "a log line:# a list"
OUT="$(bash "$INSTALL" --remove 2>&1)"; RC=$?
check "a second --remove finds nothing to do and exits 0" "$RC:$(count_bad_rows "$OUT")" "0:0"

fresh_home
mkdir -p "$BIN"
printf 'my own script\n' > "$BIN/scrub-transcript-secrets"
OUT="$(bash "$INSTALL" --remove 2>&1)"; RC=$?
check "--remove leaves a file that is not its link, and exits 1" \
      "$RC:$(cat "$BIN/scrub-transcript-secrets")" "1:my own script"

echo
echo "=== the command line ==="
fresh_home
bash "$INSTALL" --nope >/dev/null 2>&1
check "an unknown option is a usage error (64)" "$?" "64"
bash "$INSTALL" --check --arm >/dev/null 2>&1
check "...and so is a second argument" "$?" "64"
check "...and neither links anything" "$(links_into "$REPO")" "0"
OUT="$(bash "$INSTALL" --help 2>&1)"; RC=$?
check "--help exits 0 and shows the usage" "$RC:$(grep -c '^Usage:' <<< "$OUT")" "0:1"
check "...and links nothing" "$(links_into "$REPO")" "0"

# The unit must run where only a list of config dirs exists, so its two
# conditions are alternatives: without the `|`, systemd requires both.
UNIT_FILE="$REPO/systemd/scrub-transcript-secrets.service"
check "the unit's two conditions are alternatives: a config dir or a list of them is enough" \
      "$(grep -c '^ConditionPathExists=|' "$UNIT_FILE"):$(grep -c '^ConditionPathExists=[^|]' "$UNIT_FILE")" "2:0"

# A full read happens after every update of the tool, and the cap kills a run that outlasts it.
# Measured on a real corpus of 14,815 files, at the unit's own niceness: 32 min 32 s. The cap
# has to leave several times that, or the first run after an update never finishes in one go.
FULL_READ_ROOM_SECONDS=7200

# The unit's TimeoutStartSec in seconds. A value in a form this does not know, or no such line,
# prints words and not a number, so the row below fails on it and cannot pass by accident.
start_timeout_seconds() {
  local unit_file="$1" timeout_value
  timeout_value="$(sed -n 's/^TimeoutStartSec=//p' "$unit_file")"
  if [[ "$timeout_value" =~ ^([0-9]+)(h|min|s)?$ ]]; then
    case "${BASH_REMATCH[2]}" in
      h)   echo $(( BASH_REMATCH[1] * 3600 )) ;;
      min) echo $(( BASH_REMATCH[1] * 60 )) ;;
      *)   echo "${BASH_REMATCH[1]}" ;;
    esac
  else
    printf 'cannot read %s' "${timeout_value:-a TimeoutStartSec line}"
  fi
}

# Whether a number of seconds, as start_timeout_seconds prints it, leaves that room.
room_for_a_full_read() {
  local timeout_seconds="$1"
  if [[ "$timeout_seconds" =~ ^[0-9]+$ ]] && (( timeout_seconds >= FULL_READ_ROOM_SECONDS )); then
    echo "room"
  else
    echo "no room: $timeout_seconds"
  fi
}

check "the unit's start timeout leaves room for a full read: $FULL_READ_ROOM_SECONDS s or more" \
      "$(room_for_a_full_read "$(start_timeout_seconds "$UNIT_FILE")")" "room"

# --- the count this suite is documented as running ---------------------------
# A FIXED needle built from EXPECTED_ROWS, never a count parsed out of prose: a
# pattern that guesses a sentence's shape fails by matching nothing, which reads
# exactly like a pass.
docs_claim() {
  local documented_file="$REPO/$1" needle="${2-}"
  [[ -n "$needle" ]] || { printf 'no needle given'; return; }
  [[ -r "$documented_file" ]] || { printf 'cannot read %s' "$1"; return; }
  tr -s '[:space:]' ' ' <"$documented_file" | grep -c -F "$needle"
}

printf '\nthe count this suite is documented as running\n'
check "docs/guide.md says $EXPECTED_ROWS checks" \
      "$(docs_claim docs/guide.md "\`scripts/test-install.sh\` ($EXPECTED_ROWS checks")" 1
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
