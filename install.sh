#!/usr/bin/env bash
#
# install.sh
# ==========
#
# Put the two commands and the nightly scrub's units in place, from this checkout.
#
#   ~/.local/bin/redact-secrets              -> bin/redact-secrets
#   ~/.local/bin/scrub-transcript-secrets    -> bin/scrub-transcript-secrets
#   ~/.config/systemd/user/scrub-transcript-secrets.service -> systemd/...
#   ~/.config/systemd/user/scrub-transcript-secrets.timer   -> systemd/...
#
# LINKS, NEVER COPIES. The checkout stays the one copy, so updating it updates
# what runs, and --check can say whether what runs is this checkout's. Keep the
# checkout where it is: moving it leaves four dangling links, which --check
# reports.
#
# INSTALLED IS NOT ARMED. The scrub rewrites session transcripts unattended, so
# the timer is enabled only by --arm, after you have read one real dry run:
#
#   scrub-transcript-secrets --dry-run
#   ./install.sh --arm
#
# NOTHING OF YOURS IS REPLACED. A target that exists and is not a link into
# this checkout is left as it is, reported, and the run exits 1.
#
# Usage:
#   ./install.sh            link the commands and the units; arm nothing
#   ./install.sh --check    report what is in place; change nothing
#   ./install.sh --arm      enable and start the nightly timer
#   ./install.sh --disarm   stop and disable the timer; keep everything linked
#   ./install.sh --remove   disable the timer and remove the links
#
# It never touches the state directory, the list of config dirs, or a transcript.
#
# Exit: 0 done, or in --check everything in place
#       1 something is not in place, or could not be put there
#       2 could not run (no python3, a checkout that is not whole)
#       64 usage
#
# THE TIMER RUNS IN THE USER MANAGER'S ENVIRONMENT, NOT YOUR SHELL'S. The unit
# has a PATH of its own, so --arm and --check look for python3 there, and it
# runs the scrub from ~/.local/bin by a fixed path, so the commands always go
# there. If your shell sets XDG_CONFIG_HOME or XDG_STATE_HOME and the user
# manager does not have the same values, the timer reads another list of
# config dirs and keeps another state directory than a run by hand: give the
# manager the same values (`systemctl --user set-environment`, environment.d).
#
# Test overrides (scripts/test-install.sh): INSTALL_SYSTEMCTL names the
# systemctl to run, and INSTALL_UNIT_PATH the PATH the unit is taken to have.
# HOME and XDG_CONFIG_HOME move the targets.

set -uo pipefail

readonly EXIT_OK=0
readonly EXIT_NOT_IN_PLACE=1
readonly EXIT_COULD_NOT_RUN=2
readonly EXIT_USAGE=64

readonly MIN_PYTHON_MAJOR=3
readonly MIN_PYTHON_MINOR=10
readonly SERVICE_UNIT="scrub-transcript-secrets.service"
readonly TIMER_UNIT="scrub-transcript-secrets.timer"
readonly FILTER_COMMAND="redact-secrets"
readonly SCRUB_COMMAND="scrub-transcript-secrets"
readonly CONFIG_DIRS_LIST_NAME="secret-redaction/config-dirs"

CHECKOUT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)" || exit "$EXIT_COULD_NOT_RUN"
readonly CHECKOUT
# Fixed: the unit's ExecStart names this directory.
readonly BIN_DIR="$HOME/.local/bin"
readonly CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
readonly UNIT_DIR="$CONFIG_HOME/systemd/user"
readonly SYSTEMCTL="${INSTALL_SYSTEMCTL:-systemctl}"
# The PATH the timer's run will have: the unit's own line, read from the unit.
UNIT_PATH="${INSTALL_UNIT_PATH:-$(sed -n 's/^Environment=PATH=//p' "$CHECKOUT/systemd/$SERVICE_UNIT" 2>/dev/null)}"
readonly UNIT_PATH

# Each pair is a link's place, then the file in this checkout it points to.
readonly -a LINKS=(
    "$BIN_DIR/$FILTER_COMMAND"   "$CHECKOUT/bin/$FILTER_COMMAND"
    "$BIN_DIR/$SCRUB_COMMAND"    "$CHECKOUT/bin/$SCRUB_COMMAND"
    "$UNIT_DIR/$SERVICE_UNIT"    "$CHECKOUT/systemd/$SERVICE_UNIT"
    "$UNIT_DIR/$TIMER_UNIT"      "$CHECKOUT/systemd/$TIMER_UNIT"
)

problems=0
row_ok()   { printf '  \033[0;32m✓\033[0m %s\n' "$*"; }
row_bad()  { printf '  \033[1;31m✗\033[0m %s\n' "$*"; problems=$((problems + 1)); }
row_note() { printf '  · %s\n' "$*"; }
die_usage() { printf 'usage: install.sh [--check | --arm | --disarm | --remove]\n' >&2; exit "$EXIT_USAGE"; }
die_cannot_run() { printf 'install.sh: %s\n' "$*" >&2; exit "$EXIT_COULD_NOT_RUN"; }

# Runs the user manager's systemctl. Its status is the command's, and 127 when
# there is no systemctl at all.
user_systemctl() {
    command -v "$SYSTEMCTL" >/dev/null 2>&1 || return 127
    "$SYSTEMCTL" --user "$@"
}

# What stands at a link's place: "ours" (a link to the given target), "absent",
# or "foreign" (anything else, which is never replaced or removed).
state_of_link() {
    local place="$1" target="$2"
    if [[ -L "$place" ]]; then
        [[ "$(readlink "$place")" == "$target" ]] && { echo ours; return; }
        echo foreign
    elif [[ -e "$place" ]]; then
        echo foreign
    else
        echo absent
    fi
}

# Refuses to go on from a checkout with a file missing: every link would dangle.
require_whole_checkout() {
    local index
    for (( index = 1; index < ${#LINKS[@]}; index += 2 )); do
        [[ -r "${LINKS[index]}" ]] || die_cannot_run "this checkout is not whole: ${LINKS[index]} is missing"
    done
}

# Refuses a python3 the tools cannot run on.
require_python() {
    command -v python3 >/dev/null 2>&1 || die_cannot_run "python3 is not on PATH"
    python3 -c "import sys; sys.exit(sys.version_info < ($MIN_PYTHON_MAJOR, $MIN_PYTHON_MINOR))" \
        || die_cannot_run "python3 is older than $MIN_PYTHON_MAJOR.$MIN_PYTHON_MINOR"
}

# True when the python3 the timer will find, on the unit's PATH, can run the tools.
timer_python_is_good() {
    local python_on_unit_path
    python_on_unit_path="$(PATH="$UNIT_PATH" command -v python3)" || return 1
    "$python_on_unit_path" -c "import sys; sys.exit(sys.version_info < ($MIN_PYTHON_MAJOR, $MIN_PYTHON_MINOR))" 2>/dev/null
}

readonly TIMER_PYTHON_PROBLEM="the timer's python3 is missing or older than $MIN_PYTHON_MAJOR.$MIN_PYTHON_MINOR"

# True when the timer will find shred, on the unit's PATH.
timer_has_shred() { PATH="$UNIT_PATH" command -v shred >/dev/null 2>&1; }

readonly TIMER_SHRED_PROBLEM="shred is not on the unit's PATH: the scrub refuses to write without it"

link_everything() {
    local index place target
    for (( index = 0; index < ${#LINKS[@]}; index += 2 )); do
        place="${LINKS[index]}"; target="${LINKS[index + 1]}"
        case "$(state_of_link "$place" "$target")" in
            ours) row_ok "$place" ;;
            foreign) row_bad "$place exists and is not a link into this checkout; left as it is" ;;
            absent)
                if mkdir -p "$(dirname "$place")" && ln -s "$target" "$place"; then
                    row_ok "$place -> $target"
                else
                    row_bad "could not link $place"
                fi
                ;;
        esac
    done
}

# Tells the user manager that unit files changed. A machine with no user
# manager (a container, a session without one) is said, and is not a failure.
reload_units() {
    if user_systemctl daemon-reload >/dev/null 2>&1; then
        row_ok "the user manager has read the units"
    else
        row_note "no systemd user manager answered; the units take effect when one starts"
    fi
}

install_links() {
    require_python
    require_whole_checkout
    link_everything
    reload_units
    if (( problems == 0 )); then
        row_note "not armed: read 'scrub-transcript-secrets --dry-run', then run './install.sh --arm'"
        case ":$PATH:" in
            *":$BIN_DIR:"*) ;;
            *) row_note "$BIN_DIR is not on PATH: add it, or call the commands by their full path" ;;
        esac
    fi
}

units_are_linked() {
    [[ "$(state_of_link "$UNIT_DIR/$SERVICE_UNIT" "$CHECKOUT/systemd/$SERVICE_UNIT")" == ours ]] \
        && [[ "$(state_of_link "$UNIT_DIR/$TIMER_UNIT" "$CHECKOUT/systemd/$TIMER_UNIT")" == ours ]]
}

arm_timer() {
    units_are_linked || { row_bad "the units are not linked: run ./install.sh first"; return; }
    timer_has_shred || { row_bad "$TIMER_SHRED_PROBLEM ($UNIT_PATH)"; return; }
    timer_python_is_good \
        || { row_bad "$TIMER_PYTHON_PROBLEM on the unit's PATH ($UNIT_PATH): the timer would fail"; return; }
    if user_systemctl enable --now "$TIMER_UNIT" >/dev/null 2>&1; then
        row_ok "$TIMER_UNIT is enabled and started"
    else
        row_bad "could not enable $TIMER_UNIT"
    fi
}

# `systemctl disable` removes every link to a unit's file from the unit
# directory, the unit's own link among them, so the links are put back.
disarm_timer() {
    if user_systemctl disable --now "$TIMER_UNIT" >/dev/null 2>&1; then
        row_ok "$TIMER_UNIT is stopped and disabled"
    else
        row_bad "could not disable $TIMER_UNIT"
    fi
    link_everything
    reload_units
}

remove_links() {
    local index place target
    if user_systemctl disable --now "$TIMER_UNIT" >/dev/null 2>&1; then
        row_ok "$TIMER_UNIT is stopped and disabled"
    else
        row_note "$TIMER_UNIT was not disabled (not enabled, or no user manager)"
    fi
    for (( index = 0; index < ${#LINKS[@]}; index += 2 )); do
        place="${LINKS[index]}"; target="${LINKS[index + 1]}"
        case "$(state_of_link "$place" "$target")" in
            absent) row_ok "$place is not there" ;;
            foreign) row_bad "$place is not a link into this checkout; left as it is" ;;
            ours)
                if rm -f "$place"; then row_ok "removed $place"; else row_bad "could not remove $place"; fi
                ;;
        esac
    done
    reload_units
    row_note "the state directory and the list of config dirs are left as they are"
}

check_everything() {
    local index place target python_version rule_count list_file
    if command -v python3 >/dev/null 2>&1 \
        && python3 -c "import sys; sys.exit(sys.version_info < ($MIN_PYTHON_MAJOR, $MIN_PYTHON_MINOR))"; then
        python_version="$(python3 -c 'import platform; print(platform.python_version())')"
        row_ok "python3 $python_version"
    else
        row_bad "python3 $MIN_PYTHON_MAJOR.$MIN_PYTHON_MINOR or newer is needed"
    fi
    for (( index = 0; index < ${#LINKS[@]}; index += 2 )); do
        place="${LINKS[index]}"; target="${LINKS[index + 1]}"
        case "$(state_of_link "$place" "$target")" in
            ours)
                if [[ -r "$target" ]]; then row_ok "$place"; else row_bad "$place dangles: $target is gone"; fi
                ;;
            absent) row_bad "$place is missing: run ./install.sh" ;;
            foreign) row_bad "$place is not a link into this checkout" ;;
        esac
    done
    if [[ "$("$CHECKOUT/bin/$FILTER_COMMAND" --rules 2>/dev/null | wc -l)" -gt 0 ]]; then
        rule_count="$("$CHECKOUT/bin/$FILTER_COMMAND" --rules | wc -l | tr -d ' ')"
        row_ok "$FILTER_COMMAND runs, with $rule_count rule labels"
    else
        row_bad "$FILTER_COMMAND does not run"
    fi
    if "$CHECKOUT/bin/$SCRUB_COMMAND" --rules >/dev/null 2>&1; then
        row_ok "$SCRUB_COMMAND runs"
    else
        row_bad "$SCRUB_COMMAND does not run"
    fi
    if timer_has_shred; then
        row_ok "shred is on the unit's PATH"
    else
        row_bad "$TIMER_SHRED_PROBLEM ($UNIT_PATH)"
    fi
    if timer_python_is_good; then
        row_ok "the timer's python3 can run the tools (the unit's PATH is $UNIT_PATH)"
    else
        row_bad "$TIMER_PYTHON_PROBLEM on the unit's PATH ($UNIT_PATH)"
    fi
    list_file="$CONFIG_HOME/$CONFIG_DIRS_LIST_NAME"
    if [[ ! -e "$list_file" ]]; then
        row_note "no list of extra config dirs ($list_file): the scrub covers ~/.claude"
    elif [[ -r "$list_file" ]]; then
        row_ok "the list of extra config dirs can be read ($list_file)"
    else
        row_bad "the list of extra config dirs cannot be read ($list_file): the scrub will not run"
    fi
    if user_systemctl is-enabled --quiet "$TIMER_UNIT" 2>/dev/null; then
        row_ok "$TIMER_UNIT is armed"
    else
        row_note "$TIMER_UNIT is not armed: './install.sh --arm' arms it, after a dry run"
    fi
}

(( $# <= 1 )) || die_usage
case "${1:-}" in
    "")        install_links ;;
    --check)   check_everything ;;
    --arm)     arm_timer ;;
    --disarm)  disarm_timer ;;
    --remove)  remove_links ;;
    -h|--help) sed -n '2,/^$/{s/^# \{0,1\}//;p;}' "${BASH_SOURCE[0]}"; exit "$EXIT_OK" ;;
    *)         die_usage ;;
esac

(( problems == 0 )) || exit "$EXIT_NOT_IN_PLACE"
exit "$EXIT_OK"
