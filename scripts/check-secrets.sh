#!/bin/sh
# scripts/check-secrets.sh — secret scanner for the SynSight repository.
#
# Usage:
#   check-secrets.sh                    scan every tracked file (git ls-files)
#   check-secrets.sh --staged           scan `git diff --cached`
#   check-secrets.sh --range A..B       scan `git diff A..B`
#
# Exit codes: 0 clean, 1 secret-like content found, 2 usage error.
# Every hit is reported to stderr as "<path>:<line>: <reason>: <content>".
#
# The two diff modes scan *added* lines only: a secret being deleted, or
# shown as context, is not new content being pushed.
#
# Patterns detected (exact regexes live in scan.awk below):
#   - PEM private-key blocks ("-----BEGIN ... PRIVATE KEY-----")
#   - AWS access key IDs: AKIA + 16 uppercase alphanumerics
#   - GitHub tokens: ghp_, gho_, ghs_, github_pat_
#   - sk- API keys (OpenAI/Anthropic style)
#   - Slack tokens: xox[baprs]-
#   - JWTs: three base64url segments, header starting with eyJ
#   - assignments: password=, passwd=, secret=, secret_key=, token=,
#     api_key= (and case/camel variants) with a non-placeholder value;
#     placeholders like "", <...>, ..., ***, xxx, your_*, example*,
#     changeme, $VAR, ${VAR}, %s, 0x... and code-ish values (function
#     calls, member access) are ignored
#   - high-entropy tokens: >= 32 chars of [A-Za-z0-9+/_-] with Shannon
#     entropy > 4.5 bits/char. Hex digests top out at 4.0 bits/char, so
#     SHA-256 hashes in hex form never trip this rule.
#
# Allowlist — paths excluded from the scan, each with a reason. The
# trade-off is explicit: a real secret committed under one of these paths
# is not reported. .git/ is never scanned because only `git ls-files`
# output is walked.
#
#   */reference/  ETW ground-truth reference data (manifest XML, TDH
#     schema dump, raw UserData hex fixtures) — matched by the `reference/`
#     path component wherever it sits (live under
#     openspec/changes/<name>/reference/, archived under
#     openspec/changes/archive/<date>-<name>/reference/). Long CamelCase
#     ETW manifest symbol identifiers trip the high-entropy rule; they are
#     provider symbol names, not secrets. The trade-off is explicit: a
#     real secret committed under a `reference/` directory is not reported.
#
# Dependencies: POSIX sh, git, awk, mktemp. Nothing else.

set -u

ME=$(basename "$0")

usage() {
    printf 'usage: %s [--staged | --range A..B]\n' "$ME" >&2
    printf '  (no args)   scan every tracked file in the work tree\n' >&2
    printf '  --staged    scan git diff --cached (added lines)\n' >&2
    printf '  --range A..B  scan git diff A..B (added lines)\n' >&2
    printf 'exit: 0 clean, 1 secret-like content found, 2 usage error\n' >&2
}

MODE=tree
RANGE=
case $# in
0) ;;
1)
    case $1 in
        --staged) MODE=staged ;;
        -h|--help) usage; exit 0 ;;
        *) usage; exit 2 ;;
    esac ;;
2)
    if [ "$1" = "--range" ]; then
        case $2 in
            *..*) RANGE=$2; MODE=range ;;
            *) usage; exit 2 ;;
        esac
    else
        usage; exit 2
    fi ;;
*)
    usage; exit 2 ;;
esac

# ---- allowlist ----------------------------------------------------------
# One source of truth, used by both the shell allowed() below (file mode)
# and the diff extraction awk (diff modes), via the ALLOW_* variables.
# Entries are repo-relative. The scanner and its self-test (exact entries)
# are excluded because they contain the detector's pattern literals and the
# fake test key, so scanned as-is they flag their own source. Any path
# carrying a `reference/` component is also excluded — that is the
# established convention for ETW ground-truth / source-material
# directories, whose long CamelCase ETW manifest symbol identifiers trip
# the high-entropy rule but are symbol names, not secrets. The component
# match (not a fixed path) covers them both live and archived, so the
# archive move no longer breaks the allowlist. The trade-off is explicit —
# a real secret committed under a `reference/` directory is not reported.
# Everything else is scanned, docs/ included: a stale key pasted into
# documentation must be caught like any other.
ALLOW_PREFIX=''
ALLOW_EXACT='scripts/check-secrets.sh tests/scripts/check-secrets.sh'

allowed() {
    # $1 = repo-relative path; 0 when scanning must be skipped
    for w in $ALLOW_EXACT; do
        case $1 in "$w") return 0 ;; esac
    done
    for w in $ALLOW_PREFIX; do
        case $1 in "$w"*) return 0 ;; esac
    done
    case $1 in *"/reference/"*) return 0 ;; esac
    return 1
}

# ---- locate the repository ---------------------------------------------
# The scan target is the repo that contains the current directory: git
# hooks run in the repo root, and the self-test cd's into a throwaway repo
# first. This script's own location is irrelevant.
if ! ROOT=$(git rev-parse --show-toplevel 2>/dev/null); then
    printf '%s: not inside a git repository\n' "$ME" >&2
    exit 2
fi
cd "$ROOT" || exit 2

TMP=$(mktemp -d) || {
    printf '%s: cannot create temporary directory\n' "$ME" >&2
    exit 2
}
trap 'rm -rf "$TMP"' 0 1 2 15

# ---- scan.awk: the detector --------------------------------------------
# awk is run with LC_ALL=C so tolower() and character ranges are pure
# ASCII (1:1 byte mapping). mode=file: label is FILENAME:FNR. mode=diff:
# the input is an extract.awk stream "<path><TAB><lineno><TAB><content>".
# One report per line (first matching category wins); reports go to
# stderr as "<label>: <reason>: <content>".
cat > "$TMP/scan.awk" <<'AWKEOF'
BEGIN { hits = 0 }

function report(reason, text) {
    printf "%s: %s: %s\n", label, reason, text > "/dev/stderr"
    hits++
}

# Shannon entropy in bits/char over the whole string s. Character counts
# live in the global array cnt, keyed as "x" + char so that any byte is a
# safe array key.
function entropy(s,    i, L, c, k, H, p) {
    L = length(s)
    for (i = 1; i <= L; i++) {
        c = substr(s, i, 1)
        k = "x" c
        cnt[k]++
    }
    H = 0
    for (k in cnt) {
        p = cnt[k] / L
        H -= p * log(p) / log(2)
    }
    delete cnt
    return H
}

{
    if (mode == "diff") {
        i = index($0, "\t")
        j = index(substr($0, i + 1), "\t")
        label = substr($0, 1, i - 1)
        if (j > 1) label = label ":" substr($0, i + 1, j - 1)
        line = substr($0, i + j + 1)
    } else {
        label = FILENAME ":" FNR
        line = $0
    }
    lc = tolower(line)

    # PEM private key blocks
    if (line ~ /-----BEGIN [A-Z ]*PRIVATE KEY-----/) {
        report("private key block", line); next
    }

    # AWS access key IDs: AKIA + exactly 16 uppercase alphanumerics
    if (match(line, /AKIA[0-9A-Z]+/)) {
        t = substr(line, RSTART, RLENGTH)
        p = (RSTART > 1) ? substr(line, RSTART - 1, 1) : ""
        if (p !~ /[A-Za-z0-9]/ && length(t) == 20) {
            report("AWS access key ID", line); next
        }
    }

    # GitHub tokens: ghp_ / gho_ / ghs_ (+ >= 20 chars), github_pat_
    if (match(line, /(ghp|gho|ghs)_[A-Za-z0-9]+/)) {
        t = substr(line, RSTART, RLENGTH)
        p = (RSTART > 1) ? substr(line, RSTART - 1, 1) : ""
        if (p !~ /[A-Za-z0-9]/ && length(t) >= 24) {
            report("GitHub token", line); next
        }
    }
    if (match(line, /github_pat_[A-Za-z0-9]+/)) {
        t = substr(line, RSTART, RLENGTH)
        p = (RSTART > 1) ? substr(line, RSTART - 1, 1) : ""
        if (p !~ /[A-Za-z0-9]/ && length(t) >= 31) {
            report("GitHub token", line); next
        }
    }

    # sk- API keys. The boundary guard keeps prose like "task-related"
    # (which contains "sk-") from tripping this.
    if (match(line, /sk-[A-Za-z0-9_-]+/)) {
        t = substr(line, RSTART, RLENGTH)
        p = (RSTART > 1) ? substr(line, RSTART - 1, 1) : ""
        if (p !~ /[A-Za-z0-9]/ && length(t) >= 23) {
            report("sk- API key", line); next
        }
    }

    # Slack tokens
    if (match(line, /xox[baprs]-[A-Za-z0-9-]+/)) {
        t = substr(line, RSTART, RLENGTH)
        p = (RSTART > 1) ? substr(line, RSTART - 1, 1) : ""
        if (p !~ /[A-Za-z0-9]/ && length(t) >= 15) {
            report("Slack token", line); next
        }
    }

    # JWTs: three base64url segments, first one starting with eyJ
    if (match(line, /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/)) {
        p = (RSTART > 1) ? substr(line, RSTART - 1, 1) : ""
        if (p !~ /[A-Za-z0-9_-]/) {
            report("JWT", line); next
        }
    }

    # assignments: key = value, key matched case-insensitively (lc),
    # value must look like a literal, not a placeholder or code
    if (match(lc, /(password|passwd|secret[_-]?key|secret|token|api[_-]key|apikey)[ \t]*=[ \t]*[^= \t][^ \t]*/)) {
        p = (RSTART > 1) ? substr(line, RSTART - 1, 1) : ""
        if (p !~ /[A-Za-z0-9_]/) {
            v = substr(lc, RSTART, RLENGTH)
            eq = index(v, "=")
            val = substr(v, eq + 1)
            sub(/^[ \t]+/, "", val)
            if (val ~ /^".*"$/ || val ~ /^'.*'$/) val = substr(val, 2, length(val) - 2)
            # skip: hex literals, code-ish values (quotes, parens,
            # brackets, member access), and placeholder values
            if (val !~ /^0x[0-9A-Fa-f]+$/ && val !~ /["'()\[\].]/ &&
                val !~ /^(|\.\.\.|<[^>]*>|\*+|x+|your.*here|your[-_ ].*|example.*|change[-_ ]?me|placeholder|dummy|test|todo|fixme|redacted|null|nullptr;?|none|undefined|false|true|0|\$[A-Za-z_][A-Za-z0-9_]*|\$\{[^}]+\}|%[sd])$/) {
                report("assignment", line); next
            }
        }
    }

    # high-entropy tokens: maximal runs of [A-Za-z0-9+/_-], length >= 32,
    # Shannon entropy > 4.5 bits/char
    n = length(line)
    start = 0
    for (i = 1; i <= n; i++) {
        c = substr(line, i, 1)
        if (c ~ /[A-Za-z0-9+_-]/ || c == "/") {
            if (start == 0) start = i
        } else {
            if (start != 0 && i - start >= 32 && entropy(substr(line, start, i - start)) > 4.5) {
                report("high-entropy token", line); next
            }
            start = 0
        }
    }
    if (start != 0 && n - start + 1 >= 32 && entropy(substr(line, start)) > 4.5) {
        report("high-entropy token", line)
    }
}

END { exit (hits > 0) }
AWKEOF

# ---- extract.awk: diff -> labeled added lines ---------------------------
# Converts `git diff` (plain or --cached) into a TAB-delimited stream of
# added lines: "<path>\t<new-file-line-number>\t<content>". Removed and
# context lines are dropped; allowlisted paths (ALLOW_* passed via -v) are
# dropped entirely. GIT binary patch payloads are skipped.
cat > "$TMP/extract.awk" <<'AWKEOF'
BEGIN { cur = ""; no = 0 }

function excluded(p,    n, f, i) {
    n = split(exact, f, " ")
    for (i = 1; i <= n; i++) if (p == f[i]) return 1
    n = split(prefix, f, " ")
    for (i = 1; i <= n; i++) if (index(p, f[i]) == 1) return 1
    if (index(p, "/reference/") > 0) return 1
    return 0
}

/^GIT binary patch$/ { cur = ""; next }

/^\+\+\+ / {
    p = substr($0, 5)
    if (substr(p, 1, 1) == "\"") p = substr(p, 2, length(p) - 2)
    if (substr(p, 1, 2) == "b/") p = substr(p, 3)
    if (p == "/dev/null" || excluded(p)) cur = ""
    else cur = p
    no = 0
    next
}

/^@@ / {
    # "@@ -a,b +c,d @@": the new-file line number is the +N token
    n = split($0, f, " ")
    no = 0
    for (i = 1; i <= n; i++) {
        t = f[i]
        if (t ~ /^\+[0-9][0-9]*(,[0-9]+)?$/) {
            g = substr(t, 2)
            sub(/,.*/, "", g)
            no = g + 0
        }
    }
    next
}

/^\+/ {
    if (cur == "") next
    c = substr($0, 2)
    if (no > 0) { printf "%s\t%s\t%s\n", cur, no, c; no++ }
    else printf "%s\t\t%s\n", cur, c
}
AWKEOF

# ---- run the scan -------------------------------------------------------
FOUND=0

case $MODE in
tree)
    git ls-files > "$TMP/files"
    while IFS= read -r f; do
        [ -f "$f" ] || continue
        allowed "$f" && continue
        LC_ALL=C awk -v mode=file -f "$TMP/scan.awk" "$f" || FOUND=1
    done < "$TMP/files"
    ;;
staged|range)
    if [ "$MODE" = staged ]; then
        git diff --cached > "$TMP/diff" 2> "$TMP/git-err" || {
            printf '%s: git diff --cached failed: %s\n' "$ME" "$(cat "$TMP/git-err")" >&2
            exit 2
        }
    else
        git diff "$RANGE" > "$TMP/diff" 2> "$TMP/git-err" || {
            printf '%s: git diff %s failed: %s\n' "$ME" "$RANGE" "$(cat "$TMP/git-err")" >&2
            exit 2
        }
    fi
    LC_ALL=C awk -v exact="$ALLOW_EXACT" -v prefix="$ALLOW_PREFIX" \
        -f "$TMP/extract.awk" "$TMP/diff" > "$TMP/lines" || {
        printf '%s: internal error extracting diff\n' "$ME" >&2
        exit 2
    }
    LC_ALL=C awk -v mode=diff -f "$TMP/scan.awk" "$TMP/lines" || FOUND=1
    ;;
esac

[ "$FOUND" -eq 1 ] && exit 1
exit 0
