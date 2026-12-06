#!/usr/bin/env bash
# Statically audit a built .so's undefined dynamic symbols:
#   - any pl::/ll:: (preloader) symbols must be in the explicit allowlist
#     (resolved by libpreloader.so at dlopen time);
#   - everything else is compile-probed so CI fails loudly on genuinely
#     missing imports (libc, libc++_shared, android/log.h stubs, ...).
#
# Usage:
#   audit_preloader_symbols.sh <path-to-.so> --no-probe
#   audit_preloader_symbols.sh <path-to-.so> <compiler> [compiler args...]
set -u

LIB="${1:?usage: audit_preloader_symbols.sh <so> --no-probe | <so> <compiler> [args...]}"
shift || true
PROBE=1
if [ "${1:-}" = "--no-probe" ]; then
    PROBE=0
    shift || true
fi

fail() {
    echo "::error::$1"
    exit 1
}

command -v readelf >/dev/null 2>&1 || fail "readelf not found"

echo "::notice::stage: reading dynamic symbols of $LIB"
[ -f "$LIB" ] || fail "not a file: $LIB"

UNDEFS=$(readelf --wide --dyn-syms "$LIB" \
    | awk '$7=="UND" && $8!="" {print $8}' | awk '{print $1}' | sort -u)
[ -n "$UNDEFS" ] || fail "no dynamic symbols parsed from $LIB"

# ---------------------------------------------------------------------------
# 1) preloader (pl::/ll::) symbols must be within the explicit allowlist.
# ---------------------------------------------------------------------------
ALLOWLIST="\
_ZN2ll3mod9NativeMod7currentEv
_ZN2pl6memory4hookEPvS1_PS1_NS0_12HookPriorityE
_ZN2pl6memory6unhookEPvS1_
_ZN2pl7modmenu14registerModuleERKNS0_10ModuleInfoE
_ZN2pl7modmenu14registerButtonERKNS0_10ButtonInfoE
"

UNDEFS_PL=$(printf '%s\n' "$UNDEFS" | grep -E '^(_ZN2pl|_ZN2ll)' || true)

printf '::notice::preloader undef symbols:\n'
printf '%s\n' "$UNDEFS_PL" | while IFS= read -r s; do
    [ -n "$s" ] && printf '::notice::undef: %s\n' "$s"
done

printf '%s\n' "$UNDEFS_PL" | while IFS= read -r s; do
    [ -n "$s" ] || continue
    case "$ALLOWLIST" in
        *"$s"*) : ;;
        *) echo "::error::unexpected undef: $s"; exit 1 ;;
    esac
done || fail "preloader symbol audit failed (see ::error:: above)"

printf '::notice::PRELOADER SYMBOL AUDIT OK (pl::/ll:: undefs within allowlist)\n'

# ---------------------------------------------------------------------------
# 2) probe every remaining undef: each must resolve as a declared extern the
#    given compiler accepts (catches missing headers/libs early).
# ---------------------------------------------------------------------------
if [ "$PROBE" -eq 1 ]; then
    CC="${1:?probe mode requires a compiler command}"
    shift || true
    TMPDIR_PROBE=$(mktemp -d)
    PROBE_SRC="$TMPDIR_PROBE/probe.cpp"
    PROBE_OUT="$TMPDIR_PROBE/probe.o"
    : > "$PROBE_SRC"
    FAILURES=0
    while IFS= read -r s; do
        [ -n "$s" ] || continue
        case "$s" in
            _ZN2pl*|_ZN2ll*) continue ;;
        esac
        printf 'extern const char %s[];\n' "$s" >> "$PROBE_SRC"
    done <<EOF
$UNDEFS
EOF
    # Wrap in extern "C" so mangled names are declared literally (no double
    # mangling) — same technique as scripts/probe_preloader_refs.cpp.
    TMP_PROBE_SRC="$TMPDIR_PROBE/probe.cpp"
    { printf 'extern "C" {\n'; cat "$PROBE_SRC"; printf '}\n'; } > "$TMP_PROBE_SRC"
    echo "::notice::stage: compile-probing $(grep -c 'extern const char' "$PROBE_SRC" || true) non-preloader undefs with $CC"
    if ! "$CC" "$@" -c "$TMP_PROBE_SRC" -o "$PROBE_OUT" 2>"$TMPDIR_PROBE/probe.log"; then
        FAILURES=1
        echo "::error::probe compile failed; declarations/headers missing for some undef imports:"
        sed -n '1,40p' "$TMPDIR_PROBE/probe.log" | while IFS= read -r l; do
            printf '::error::probe: %s\n' "$l"
        done
    fi
    rm -rf "$TMPDIR_PROBE"
    [ "$FAILURES" -eq 0 ] || fail "undef probe failed"
    printf '::notice::UNDEF PROBE OK (all non-preloader undefs resolve as declared externs)\n'
fi

printf '::notice::== audit done: %s ==\n' "$LIB"
