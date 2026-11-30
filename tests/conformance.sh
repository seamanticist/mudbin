#!/bin/sh
# differential conformance: run the same invocation under bwrap and claybin-run
# and require identical observable behaviour.
#
# this is the only honest way to claim "drop-in replacement". a flag-by-flag
# checklist proves nothing about semantics; running both and diffing does.
#
# usage: tests/conformance.sh [path-to-claybin-run]

set -u
CLAY="${1:-./build/claybin-run}"
BWRAP="$(command -v bwrap || true)"

if [ -z "$BWRAP" ]; then
    echo "skip: bwrap not installed, nothing to compare against"
    exit 0
fi
if [ ! -x "$CLAY" ]; then
    echo "FAIL: $CLAY not found or not executable"
    exit 1
fi

# the loader bits every dynamically linked guest needs. kept in one place so a
# case only states what it is actually testing.
#
# defined HERE, above the preflight, because the preflight uses it -- it was
# below, so $BASE expanded to nothing and the probe bound only /usr. that
# reported "bwrap cannot sandbox" on a perfectly working host.
BASE="--ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin"

# can EITHER tool actually build a sandbox here?
#
# this preflight exists because of the first CI run. GitHub's runners are
# already inside a container: unshare(CLONE_NEWUSER) succeeds but writing
# uid_map is EACCES, so every case failed -- including the check_stricter ones,
# which expect bwrap to SUCCEED and claybin to refuse. seven red checks, none of
# them about claybin.
#
# a suite that goes red for environmental reasons trains people to ignore the
# colour, which is worse than having no suite. so: if bwrap itself cannot run a
# trivial guest, there is nothing to compare against and we say so.
#
# note the binds. the first version bound only /usr and ran /usr/bin/true,
# which fails with ENOENT on any distro whose loader lives outside /usr --
# a MISSING LIBRARY reported as a missing sandbox, and it skipped the whole
# suite on my own machine. $BASE is the same set the real cases use, so the
# preflight and the tests agree about what a working host looks like.
if ! $BWRAP $BASE --chdir / -- /bin/sh -c 'exit 0' >/dev/null 2>&1; then
    echo "skip: bwrap cannot build a sandbox on this host (containerised runner?),"
    echo "      so there is no baseline to compare against"
    exit 0
fi

PASS=0
FAIL=0
SKIP=0

# run one case under both tools and compare stdout+exit code.
#
# stderr is deliberately NOT compared: the two tools word their diagnostics
# differently and always will. what has to match is what the GUEST observes.
#
# note each tool gets its OWN invocation of the redirect, which matters for the
# fd-passing cases: a shared fd would be left at EOF by whichever tool ran
# first, and the second would faithfully copy zero bytes. that bit me.
check() {
    desc="$1"; shift
    b_out=$($BWRAP "$@" 2>/dev/null); b_rc=$?
    c_out=$($CLAY  "$@" 2>/dev/null); c_rc=$?

    if [ "$b_out" = "$c_out" ] && [ "$b_rc" = "$c_rc" ]; then
        PASS=$((PASS+1))
        printf '  ok    %s\n' "$desc"
    else
        FAIL=$((FAIL+1))
        printf '  FAIL  %s\n' "$desc"
        printf '          bwrap  rc=%s out=[%s]\n' "$b_rc" "$(echo "$b_out" | tr '\n' '|')"
        printf '          clay   rc=%s out=[%s]\n' "$c_rc" "$(echo "$c_out" | tr '\n' '|')"
    fi
}

# same, but each tool gets a freshly-opened fd 9 on $2. needed because reading
# an fd CONSUMES it: sharing one between the two runs left the second tool at
# EOF, and it faithfully copied zero bytes.
check_fd() {
    desc="$1"; fdfile="$2"; shift 2
    b_out=$($BWRAP "$@" 9<"$fdfile" 2>/dev/null); b_rc=$?
    c_out=$($CLAY  "$@" 9<"$fdfile" 2>/dev/null); c_rc=$?

    if [ "$b_out" = "$c_out" ] && [ "$b_rc" = "$c_rc" ]; then
        PASS=$((PASS+1))
        printf '  ok    %s\n' "$desc"
    else
        FAIL=$((FAIL+1))
        printf '  FAIL  %s\n' "$desc"
        printf '          bwrap  rc=%s out=[%s]\n' "$b_rc" "$(echo "$b_out" | tr '\n' '|')"
        printf '          clay   rc=%s out=[%s]\n' "$c_rc" "$(echo "$c_out" | tr '\n' '|')"
    fi
}

# a case claybin is expected to REFUSE where bwrap allows it. claybin is
# deliberately stricter in a few places, and pretending otherwise would be the
# same dishonesty the library exists to avoid -- so those are asserted, not
# smoothed over.
check_stricter() {
    desc="$1"; shift
    $BWRAP "$@" >/dev/null 2>&1; b_rc=$?
    $CLAY  "$@" >/dev/null 2>&1; c_rc=$?
    if [ "$b_rc" -eq 0 ] && [ "$c_rc" -ne 0 ]; then
        PASS=$((PASS+1))
        printf '  ok    %s (claybin refuses, by design)\n' "$desc"
    elif [ "$b_rc" -ne 0 ] && [ "$c_rc" -ne 0 ]; then
        # BOTH refused, so there is nothing to compare.
        #
        # These cases assert "bwrap allows this, claybin deliberately does
        # not" -- which is only meaningful when bwrap allows it. An older
        # bwrap that does not know the flag, or a host where it cannot build
        # the sandbox at all, exits non-zero for its own reasons, and scoring
        # that as a product failure is a harness bug: claybin behaved exactly
        # as designed and got marked down for the comparison being
        # unavailable. (GitHub's runner ships a bwrap that rejects
        # --not-a-security-boundary, which is why this was red on every push.)
        SKIP=$((SKIP+1))
        printf '  skip  %s (bwrap also refuses here; nothing to compare)\n' "$desc"
    else
        FAIL=$((FAIL+1))
        printf '  FAIL  %s: expected bwrap=0 clay!=0, got bwrap=%s clay=%s\n' \
               "$desc" "$b_rc" "$c_rc"
    fi
}

echo "conformance: $CLAY vs $BWRAP"
echo

# ---- the tree ----------------------------------------------------------------
check "ro-bind /usr, ls /" \
    $BASE --chdir / -- /usr/bin/ls /
check "ls -a / (no oldroot leak)" \
    $BASE --chdir / -- /usr/bin/ls -a /
check "proc mounted" \
    $BASE --proc /proc --chdir / -- /usr/bin/ls /proc/self
check "dev mounted" \
    $BASE --dev /dev --chdir / -- /usr/bin/ls /dev
check "tmpfs is writable" \
    $BASE --tmpfs /tmp --chdir / -- /bin/sh -c 'echo hi > /tmp/x && cat /tmp/x'
check "full flatpak shape" \
    --unshare-all $BASE --proc /proc --dev /dev --tmpfs /tmp --chdir / -- /usr/bin/ls /

# ---- what must NOT be reachable ---------------------------------------------
check "host /etc is absent" \
    $BASE --chdir / -- /usr/bin/test -e /etc
check "host /home is absent" \
    $BASE --chdir / -- /usr/bin/test -e /home
check "ro-bind rejects writes" \
    $BASE --chdir / -- /usr/bin/touch /usr/probe
check "/dev/mem absent from --dev" \
    $BASE --dev /dev --chdir / -- /usr/bin/test -e /dev/mem

# ---- remapping, the mount model's whole point -------------------------------
check "bind remaps a path" \
    $BASE --ro-bind /usr/share /data --chdir / -- /usr/bin/test -d /data
check "symlink is created" \
    $BASE --symlink usr/share /shared --chdir / -- /usr/bin/test -L /shared
check "dir is created" \
    $BASE --dir /workspace --chdir / -- /usr/bin/test -d /workspace
check "chdir takes effect" \
    $BASE --chdir /usr -- /usr/bin/pwd

# ---- env --------------------------------------------------------------------
check "setenv" \
    $BASE --setenv CLAY_TEST value1 --chdir / -- /bin/sh -c 'echo $CLAY_TEST'
check "clearenv drops the environment" \
    $BASE --clearenv --chdir / -- /bin/sh -c 'echo "[$HOME]"'

# ---- try-variants -----------------------------------------------------------
check "ro-bind-try on a missing source" \
    $BASE --ro-bind-try /nonexistent-xyz /target --chdir / -- /usr/bin/ls /
check "bind-try on a missing source" \
    $BASE --bind-try /nonexistent-xyz /target --chdir / -- /usr/bin/ls /

# ---- exit-code fidelity -----------------------------------------------------
check "guest exit code 0" \
    $BASE --chdir / -- /usr/bin/true
check "guest exit code 1" \
    $BASE --chdir / -- /usr/bin/false
check "guest exit code 42" \
    $BASE --chdir / -- /bin/sh -c 'exit 42'
check "exec failure is reported" \
    $BASE --chdir / -- /usr/bin/definitely-not-a-real-binary

# ---- namespaces -------------------------------------------------------------
check "unshare-net kills connectivity" \
    $BASE --unshare-net --chdir / -- /bin/sh -c 'ls /sys/class/net 2>/dev/null | wc -l'
check "unshare-pid gives us a fresh pid space" \
    $BASE --unshare-pid --proc /proc --chdir / -- /bin/sh -c 'ls /proc | grep -c "^1$"'
# the guest is NOT pid 1: a shepherd holds that slot, so the guest keeps normal
# signal semantics. pid 1 ignores signals it has no handler for, so a guest
# that was pid 1 survived `kill -9 $$` and reported success.
check "unshare-pid: the guest is pid 2, not 1" \
    $BASE --unshare-pid --proc /proc --chdir / -- /bin/sh -c 'echo $$'
check "unshare-pid: a guest can kill itself" \
    $BASE --unshare-pid --proc /proc --chdir / -- /bin/sh -c 'kill -9 $$; echo survived'
check "unshare-pid: a guest signal death keeps its exit code" \
    $BASE --unshare-pid --proc /proc --chdir / -- /bin/sh -c 'kill -TERM $$'
check "as-pid-1 keeps the guest at pid 1" \
    $BASE --unshare-pid --as-pid-1 --proc /proc --chdir / -- /bin/sh -c 'echo $$'

# ---- overlays ----------------------------------------------------------------
# these need scratch directories, so they are set up and torn down here rather
# than assumed to exist.
#
# GATED on whether this kernel will actually mount an overlay from inside a
# user namespace. Unprivileged overlayfs is a relatively recent and
# distro-patched capability: Ubuntu carries it, GitHub's runner kernel does
# not, and a plain upstream kernel below 5.11 never had it.
#
# Without the gate these four read as FAILURES on any such host -- claybin and
# bwrap both correctly decline to mount, the outputs match, and the test still
# scores it a loss. That is a harness bug reported as a product bug, and it is
# the worst kind: it trains everyone to ignore a red conformance run, which is
# exactly what happened here (5 failures, every push, for weeks).
#
# Probed rather than version-sniffed: the question is "does mount(2) succeed",
# and only mount(2) can answer it.
OVL_LOWER=$(mktemp -d)
OVL_LOWER2=$(mktemp -d)
OVL_UPPER=$(mktemp -d)
OVL_WORK=$(mktemp -d)
echo "from-lower" > "$OVL_LOWER/a.txt"
echo "from-lower2" > "$OVL_LOWER2/b.txt"

# Can BWRAP overlay here? That is the gate, and it is deliberately not
# claybin's capability.
#
# `check` is a DIFFERENTIAL: it runs both and compares. So the question is not
# "can this host overlay" but "can both sides be asked" -- and bwrap is the one
# that cannot, on two separate counts. GitHub's runner ships a bwrap old enough
# to lack --overlay-src entirely, and its kernel may refuse an unprivileged
# overlay mount anyway. claybin does the overlay correctly on exactly those
# hosts (CI shows `clay rc=0 out=[from-lower]` against `bwrap rc=1 out=[]`),
# which the harness then scored as a claybin failure — marking it down for
# being MORE capable than its reference.
#
# Probed rather than version-sniffed: --overlay-src may exist and still fail on
# the mount, and only running it distinguishes those.
if [ -n "$BWRAP" ] && $BWRAP $BASE --overlay-src "$OVL_LOWER" --tmp-overlay /data \
       --chdir / -- /bin/sh -c 'cat /data/a.txt' >/dev/null 2>&1; then
    OVERLAY_OK=1
else
    OVERLAY_OK=0
fi

if [ "$OVERLAY_OK" = "1" ]; then

check "tmp-overlay reads the lower layer" \
    $BASE --overlay-src "$OVL_LOWER" --tmp-overlay /data --chdir / \
    -- /bin/sh -c 'cat /data/a.txt'
check "tmp-overlay accepts writes" \
    $BASE --overlay-src "$OVL_LOWER" --tmp-overlay /data --chdir / \
    -- /bin/sh -c 'echo x > /data/new && ls /data'
check "ro-overlay merges two layers" \
    $BASE --overlay-src "$OVL_LOWER" --overlay-src "$OVL_LOWER2" --ro-overlay /data \
    --chdir / -- /usr/bin/ls /data
check "ro-overlay rejects writes" \
    $BASE --overlay-src "$OVL_LOWER" --overlay-src "$OVL_LOWER2" --ro-overlay /data \
    --chdir / -- /usr/bin/touch /data/x
check "writable overlay merges" \
    $BASE --bind "$OVL_UPPER" "$OVL_UPPER" --bind "$OVL_WORK" "$OVL_WORK" \
    --overlay-src "$OVL_LOWER" --overlay "$OVL_UPPER" "$OVL_WORK" /data \
    --chdir / -- /usr/bin/ls /data

else
    # One skip line, not four: the reason is the same for all of them, and a
    # wall of repeated skips reads like something is wrong.
    SKIP=$((SKIP+1))
    printf '  skip  overlays (bwrap here cannot overlay; nothing to compare)\n'
fi

# The tmp-overlay's whole point: the host must be untouched afterwards.
#
# OUTSIDE the gate, deliberately. This one is not a differential -- it runs
# claybin alone and then looks at the host filesystem -- so bwrap's
# capabilities are irrelevant to it. Leaving it inside would have dropped the
# single most security-relevant overlay assertion on exactly the hosts where
# the rest already cannot run.
$CLAY $BASE --overlay-src "$OVL_LOWER" --tmp-overlay /data --chdir / \
    -- /bin/sh -c 'echo leaked > /data/leaked.txt' >/dev/null 2>&1
if [ -e "$OVL_LOWER/leaked.txt" ]; then
    FAIL=$((FAIL+1))
    printf '  FAIL  tmp-overlay leaked a write to the host lower layer\n'
else
    PASS=$((PASS+1))
    printf '  ok    tmp-overlay discards writes (host untouched)\n'
fi

rm -rf "$OVL_LOWER" "$OVL_LOWER2" "$OVL_UPPER" "$OVL_WORK"

# ---- the newer flags ---------------------------------------------------------
check "argv0 override" \
    $BASE --argv0 myname --chdir / -- /bin/sh -c 'echo $0'
check "new-session" \
    $BASE --new-session --chdir / -- /usr/bin/true
check "die-with-parent" \
    $BASE --die-with-parent --chdir / -- /usr/bin/true
check "hostname is accepted" \
    $BASE --unshare-uts --hostname sandbox1 --chdir / -- /usr/bin/true
check "unsetenv" \
    $BASE --setenv KEEP yes --setenv DROP no --unsetenv DROP --chdir / \
    -- /bin/sh -c 'echo "$KEEP-$DROP"'

# ---- fd passing --------------------------------------------------------------
# an fd names an object rather than a path. these are the flags flatpak's own
# supervisor uses, because it already holds descriptors it does not want to
# re-resolve by name.
FD_DATA=$(mktemp)
echo "content-from-fd" > "$FD_DATA"

check_fd "file from fd" "$FD_DATA" \
    $BASE --file 9 /data.txt --chdir / -- /usr/bin/cat /data.txt
check_fd "bind-data from fd" "$FD_DATA" \
    $BASE --bind-data 9 /d.txt --chdir / -- /usr/bin/cat /d.txt
check_fd "ro-bind-data rejects writes" "$FD_DATA" \
    $BASE --ro-bind-data 9 /d.txt --chdir / \
    -- /bin/sh -c 'cat /d.txt; echo x > /d.txt'
check_fd "ro-bind-fd binds a directory" /usr/share \
    $BASE --ro-bind-fd 9 /shared --chdir / -- /usr/bin/test -d /shared
check_fd "bind-fd contents are real" /usr/share \
    $BASE --ro-bind-fd 9 /shared --chdir / -- /bin/sh -c 'ls /shared | head -1'

# --bind-data must leave NO other path to the content. the backing file is
# unlinked after the bind, so /tmp inside the sandbox must not contain it.
$CLAY $BASE --bind-data 9 /d.txt --tmpfs /scratch --chdir / \
    -- /bin/sh -c 'ls /tmp 2>/dev/null | grep -c bindfile' 9<"$FD_DATA" >/tmp/clay_bd.out 2>&1
if grep -q '^0$' /tmp/clay_bd.out 2>/dev/null || [ ! -s /tmp/clay_bd.out ]; then
    PASS=$((PASS+1))
    printf '  ok    bind-data backing file is unlinked\n'
else
    FAIL=$((FAIL+1))
    printf '  FAIL  bind-data left its backing file reachable\n'
fi
rm -f /tmp/clay_bd.out "$FD_DATA"

# ---- identity, capabilities, status ------------------------------------------
check "uid 0 inside the namespace" \
    $BASE --uid 0 --gid 0 --chdir / -- /usr/bin/id -u
check "cap-drop ALL" \
    $BASE --cap-drop ALL --chdir / -- /usr/bin/true
check "cap-add NET_BIND_SERVICE" \
    $BASE --cap-add CAP_NET_BIND_SERVICE --chdir / -- /usr/bin/true
check "as-pid-1" \
    $BASE --unshare-pid --as-pid-1 --proc /proc --chdir / -- /usr/bin/true
# mqueue is one place claybin is genuinely BETTER, so it cannot be a `check`.
# bwrap mounts it before building /dev and fails with EPERM on an unprivileged
# userns; claybin mounts it inside its own /dev tmpfs, where it is permitted, and
# the guest gets a real message-queue filesystem. asserted directly.
mq=$($CLAY $BASE --dev /dev --mqueue /dev/mqueue --chdir / \
     -- /usr/bin/stat -f -c '%T' /dev/mqueue 2>/dev/null)
if [ "$mq" = "mqueue" ]; then
    PASS=$((PASS+1))
    printf '  ok    mqueue is a real mqueue fs (bwrap fails here)\n'
else
    FAIL=$((FAIL+1))
    printf '  FAIL  mqueue: expected a mqueue fs, got [%s]\n' "$mq"
fi

# --args: NUL-separated arguments read from an fd, spliced in as if typed.
ARGS_BIN=$(mktemp)
printf '%s\0%s\0%s\0' "--ro-bind" "/usr" "/usr" > "$ARGS_BIN"
check_fd "args from fd" "$ARGS_BIN" \
    --args 9 --symlink usr/lib /lib --symlink usr/lib64 /lib64 --chdir / -- /usr/bin/true
rm -f "$ARGS_BIN"

# an empty string in an --args file is an ARGUMENT, not nothing. this used to
# be dropped, shifting every later word: here `--setenv X "" --chdir /` became
# `--setenv X --chdir` followed by a bare "/", i.e. the command "/".
ARGS_BIN=$(mktemp)
printf '%s\0%s\0%s\0' "--setenv" "X" "" > "$ARGS_BIN"
check_fd "args from fd keeps empty strings" "$ARGS_BIN" \
    $BASE --args 9 --chdir / -- /bin/sh -c 'echo "[${X-unset}]"'
rm -f "$ARGS_BIN"

# "--args" AFTER the command belongs to the guest. it used to be expanded by
# claybin -- fd 9 read and closed in claybin's process, its contents spliced
# into the guest's argv.
ARGS_BIN=$(mktemp)
printf '%s\0' "--should-not-appear" > "$ARGS_BIN"
check_fd "guest's own --args is left alone" "$ARGS_BIN" \
    $BASE --chdir / -- /bin/sh -c 'echo "$*"' sh --args 9
rm -f "$ARGS_BIN"

# --perms reaches --dir and --tmpfs, as in bwrap. it used to be ignored there,
# so `--perms 0700 --dir /secret` made a 0755 directory.
check "--perms 0700 --dir" \
    $BASE --perms 0700 --dir /secret --chdir / -- /usr/bin/stat -c %a /secret
check "--perms 0700 --tmpfs" \
    $BASE --perms 0700 --tmpfs /secret --chdir / -- /usr/bin/stat -c %a /secret
# (plain bytes: bwrap's --size takes no K/M/G suffix, so "1M" would make bwrap
# fail for a reason unrelated to what these cases test.)
check "--size then --perms then --tmpfs" \
    $BASE --size 1048576 --perms 0750 --tmpfs /t --chdir / -- /usr/bin/stat -c %a /t

# malformed numbers and modifiers that consume nothing are errors in bwrap,
# and must be in claybin too: only the exit status is compared, both fail.
check "--perms not octal" $BASE --perms 0999 --dir /d --chdir / -- /usr/bin/true
check "--perms then a non-creating option" \
    $BASE --perms 0700 --bind /tmp /x --chdir / -- /usr/bin/true
check "--size then not --tmpfs" $BASE --size 1048576 --dir /d --chdir / -- /usr/bin/true
check "--uid not a number" $BASE --uid abc --chdir / -- /usr/bin/id -u
check "--info-fd not a number" $BASE --info-fd x --chdir / -- /usr/bin/true
check "--args fd not a number" --args x $BASE --chdir / -- /usr/bin/true

# the JSON status shape has to match field-for-field, since a supervisor parses
# it. the ids themselves differ per run, so compare with numbers normalized.
b_json=$($BWRAP $BASE --json-status-fd 3 --chdir / -- /bin/sh -c 'exit 7' \
         3>&1 >/dev/null 2>/dev/null | sed 's/[0-9]\+/N/g' | tr -d '\n')
c_json=$($CLAY  $BASE --json-status-fd 3 --chdir / -- /bin/sh -c 'exit 7' \
         3>&1 >/dev/null 2>/dev/null | sed 's/[0-9]\+/N/g' | tr -d '\n')
# "mnt-namespace" is reported only by a sandbox that made one. On a host
# without unprivileged user namespaces a setuid bwrap still can and claybin
# cannot, and each says so truthfully -- so compare the rest of the shape.
case "$c_json" in
    *'"mnt-namespace"'*) ;;
    *) b_json=$(printf '%s' "$b_json" | sed 's/, "mnt-namespace": N//') ;;
esac
if [ "$b_json" = "$c_json" ]; then
    PASS=$((PASS+1))
    printf '  ok    json-status-fd shape matches\n'
else
    FAIL=$((FAIL+1))
    printf '  FAIL  json-status-fd shape differs\n'
    printf '          bwrap  %s\n' "$b_json"
    printf '          clay   %s\n' "$c_json"
fi

# ---- where claybin is STRONGER than bubblewrap -------------------------------
# these are not conformance cases -- bwrap cannot do them at all -- so they are
# asserted directly. they are the reason to use claybin rather than bwrap.

# 1. INHERITED FD LEAK. an open descriptor is authority no wall can revoke:
#    landlock mediates path RESOLUTION and an already-open fd needs none. bwrap
#    closes only the fds it knows about, so a caller who forgot they had a
#    keyfile open has handed it to the guest. claybin closes the whole range.
SECRET=$(mktemp)
echo "topsecret" > "$SECRET"
leak_clay=$($CLAY $BASE --proc /proc --chdir / \
            -- /bin/sh -c 'for f in /proc/self/fd/*; do readlink $f; done' \
            7<"$SECRET" 2>/dev/null | grep -c "$SECRET" || true)
leak_bwrap=$($BWRAP $BASE --proc /proc --chdir / \
             -- /bin/sh -c 'for f in /proc/self/fd/*; do readlink $f; done' \
             7<"$SECRET" 2>/dev/null | grep -c "$SECRET" || true)
if [ "$leak_clay" = "0" ]; then
    PASS=$((PASS+1))
    printf '  ok    no inherited fd leak (bwrap leaks %s here)\n' "$leak_bwrap"
else
    FAIL=$((FAIL+1))
    printf '  FAIL  an inherited fd reached the guest\n'
fi
rm -f "$SECRET"

# 2. PER-PORT NETWORK. a network namespace is all-or-nothing, so bwrap can only
#    offer --share-net. landlock (abi 4+) mediates TCP by port, so claybin can
#    say "exactly 443" and have the kernel enforce it.
NT=$(mktemp -u)
cat > "$NT.c" <<'NTEOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
int main(int argc, char** argv) {
    int port = atoi(argv[1]);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { printf("socket: %s\n", strerror(errno)); return 2; }
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    int r = connect(s, (struct sockaddr*)&a, sizeof a);
    printf("port %d: %s\n", port, r == 0 ? "connected" : strerror(errno));
    close(s);
    return 0;
}
NTEOF
if cc -O0 -o "$NT" "$NT.c" 2>/dev/null; then
    ok443=$($CLAY $BASE --bind-try "$NT" /nt --profile compiler-net \
            --allow-port 443 --chdir / -- /nt 443 2>&1 | head -1)
    no80=$($CLAY $BASE --bind-try "$NT" /nt --profile compiler-net \
           --allow-port 443 --chdir / -- /nt 80 2>&1 | head -1)
    # granted port: the kernel lets the connect through, so "refused" (nothing
    # listening) is a PASS. ungranted port: landlock denies it outright.
    case "$ok443" in *refused*|*connected*) a=1 ;; *) a=0 ;; esac
    case "$no80" in *"Permission denied"*) b=1 ;; *) b=0 ;; esac
    if [ "$a" = "1" ] && [ "$b" = "1" ]; then
        PASS=$((PASS+1))
        printf '  ok    per-port TCP control (bwrap has no equivalent)\n'
    else
        FAIL=$((FAIL+1))
        printf '  FAIL  per-port network: 443=[%s] 80=[%s]\n' "$ok443" "$no80"
    fi
else
    SKIP=$((SKIP+1))
    printf '  skip  per-port TCP control (no cc)\n'
fi
rm -f "$NT" "$NT.c"

# ---- claybin is deliberately stricter ---------------------------------------
check_stricter "--not-a-security-boundary" \
    $BASE --not-a-security-boundary --chdir / -- /usr/bin/true
check_stricter "--cap-add CAP_SYS_ADMIN" \
    $BASE --cap-add CAP_SYS_ADMIN --chdir / -- /usr/bin/true
check_stricter "--cap-add ALL" \
    $BASE --cap-add ALL --chdir / -- /usr/bin/true

# ---- --audit must describe the invocation it was GIVEN -----------------------
#
# this exists because of a debugging session, not a hypothesis. the build
# directory had a stale claybin-why binary left over from a deleted source file;
# it compiled its own hardcoded policy and reported a 12-op plan while the real
# invocation had 77 ops. i read its output as authoritative and spent a long time
# looking in the wrong layer for a bug that was somewhere else entirely.
#
# nothing tested any audit output, so nothing objected. these checks make the
# audit path answer for itself: if it stops reflecting the flags it was handed,
# that is now a failure rather than a trap for whoever debugs next.

audit_of() { $CLAY --audit "$@" -- /usr/bin/true 2>&1; }

# more mounts must mean more ops. a hardcoded policy cannot vary.
small=$(audit_of --ro-bind /usr /usr --chdir / | sed -n 's/^PLAN  \([0-9]*\) ops.*/\1/p')
big=$(audit_of --ro-bind /usr /usr --proc /proc --dev /dev --tmpfs /tmp \
              --symlink usr/lib /lib --chdir / | sed -n 's/^PLAN  \([0-9]*\) ops.*/\1/p')
if [ -n "$small" ] && [ -n "$big" ] && [ "$big" -gt "$small" ]; then
    PASS=$((PASS+1))
    printf '  ok    --audit op count tracks the flags (%s -> %s ops)\n' "$small" "$big"
else
    FAIL=$((FAIL+1))
    printf '  FAIL  --audit op count did not track the flags (small=[%s] big=[%s])\n' \
        "$small" "$big"
fi

# a flag that changes the plan's SHAPE must show up in it. --dev adds the
# devtmpfs bind set, so the op list has to grow a mount for it.
with_dev=$(audit_of --ro-bind /usr /usr --dev /dev --chdir / | grep -c 'mounts')
no_dev=$(audit_of --ro-bind /usr /usr --chdir / | grep -c 'mounts')
if [ "$with_dev" -gt "$no_dev" ]; then
    PASS=$((PASS+1))
    printf '  ok    --audit reflects --dev in the mount ops\n'
else
    FAIL=$((FAIL+1))
    printf '  FAIL  --audit ignored --dev (%s vs %s mount ops)\n' "$with_dev" "$no_dev"
fi

# a guarantee that depends on a flag must move with it. no --unshare-net means
# network isolation cannot be claimed as strong via a netns.
netline=$(audit_of --ro-bind /usr /usr --share-net --chdir / | grep 'network.isolation')
if printf '%s' "$netline" | grep -qv 'strong'; then
    PASS=$((PASS+1))
    printf '  ok    --audit guarantees track the flags (--share-net)\n'
else
    FAIL=$((FAIL+1))
    printf '  FAIL  --audit claimed strong net isolation with --share-net: [%s]\n' "$netline"
fi

# and claybin-audit, which takes NO arguments, must refuse them rather than
# ignore them -- the exact behaviour that made the stale binary so misleading.
AUDIT_BIN=$(dirname "$CLAY")/claybin-audit
if [ -x "$AUDIT_BIN" ]; then
    if "$AUDIT_BIN" --ro-bind /usr /usr >/dev/null 2>&1; then
        FAIL=$((FAIL+1))
        printf '  FAIL  claybin-audit silently accepted arguments it ignores\n'
    else
        PASS=$((PASS+1))
        printf '  ok    claybin-audit refuses arguments it would ignore\n'
    fi
else
    SKIP=$((SKIP+1))
    printf '  skip  claybin-audit not built\n'
fi

# ── --memory / --size parse their SUFFIXES ─────────────────────────────────
#
# the regression this locks out, which was live and silent: --memory went
# through a bare strtoull, so `--memory 16G` parsed as 16 and the cgroup got
# memory.max=16 BYTES. every sandbox with a memory cap was SIGKILLed the
# instant it was attached -- exit 137, no diagnostic, at any size the user
# asked for. it read as "the sandbox is broken" rather than "your flag was
# truncated", which is why it survived so long.
#
# checked by OBSERVING the cgroup from the host while the guest runs, not by
# trusting the exit code: a cap that is silently wrong still exits 0 if it
# happens to be large enough, and that is exactly the failure mode here.
if [ -x "$CLAY" ]; then
    # a cap the guest can live under must actually appear, at the right size.
    want=$((2 * 1024 * 1024 * 1024))
    got=""
    lost=0
    why="could not observe the sandbox cgroup"
    # does claybin itself claim a cgroup memory cap on this host? if it does, a
    # guest outside any sandbox cgroup is a broken promise, not a host that
    # cannot be observed -- so it fails instead of skipping.
    case "$(audit_of $BASE --memory 2G --chdir / | grep 'resource.memory')" in
        *" strong "*) claims_cgroup=1 ;;
        *) claims_cgroup=0 ;;
    esac
    if [ -d /sys/fs/cgroup ]; then
        # find the sandbox's cgroup THROUGH THE GUEST'S PID, never by globbing.
        #
        # this used to read whichever clay-box-* `ls | head -1` listed first
        # under our parent cgroup. but every process using claybin makes its
        # clay-box-<pid> cgroups in that same delegating parent, and so does any
        # sandbox whose cleanup never ran (a claybin-run killed by a signal never
        # reaches ~Group). a pids-only one has memory.max=max -- so this reported
        # "--memory 2G wrote memory.max=max" on hosts where the guest's own cap
        # was exactly right, because the glob found a stranger's cgroup first.
        #
        # --info-fd hands us the child pid, and by the time it is written the
        # cgroup exists, its limits are in, and the child is attached: spawn_in
        # gates the child until the attach succeeds. /proc/PID/cgroup is then
        # the kernel's own answer to "which cgroup is the guest in".
        INFO_OUT=$(mktemp)
        "$CLAY" $BASE --memory 2G --info-fd 3 --chdir / -- /bin/sh -c 'sleep 1.2' \
            3>"$INFO_OUT" >/dev/null 2>&1 &
        clay_pid=$!
        n=0
        while [ $n -lt 60 ]; do
            # only parse a COMPLETE record: a read that races the write could
            # see "child-pid": 12 out of 12345 and look up a stranger.
            cpid=""
            if grep -q '}' "$INFO_OUT"; then
                cpid=$(sed -n 's/.*"child-pid": *\([0-9][0-9]*\).*/\1/p' "$INFO_OUT")
            fi
            if [ -n "$cpid" ]; then
                # the "0::" line is the unified hierarchy, which is what claybin
                # uses. on a hybrid host it is not the first line, and a path
                # may itself contain ':', so neither head -1 nor cut -f3.
                cg=$(sed -n 's/^0:://p' "/proc/$cpid/cgroup" 2>/dev/null)
                case "$cg" in
                    */clay-box-*)
                        got=$(cat "/sys/fs/cgroup$cg/memory.max" 2>/dev/null) ;;
                    "")
                        # unreadable, or the guest is already gone: nothing
                        # was observed, so nothing can be claimed either way
                        why="could not read /proc/$cpid/cgroup" ;;
                    *)
                        why="the guest got no sandbox cgroup (it is in $cg)"
                        lost=$claims_cgroup ;;
                esac
                break
            fi
            # no early exit when claybin-run dies first: kill -0 still succeeds
            # on it as an unreaped zombie. the loop just runs out, and wait's
            # exit code below reports the failure.
            n=$((n+1))
            sleep 0.05
        done
        wait "$clay_pid"
        rc=$?
        rm -f "$INFO_OUT"

        if [ "$rc" -ne 0 ]; then
            FAIL=$((FAIL+1))
            printf '  FAIL  --memory 2G killed the guest (rc=%s)\n' "$rc"
        elif [ "$lost" -eq 1 ]; then
            FAIL=$((FAIL+1))
            printf '  FAIL  --audit claims a cgroup memory cap, but %s\n' "$why"
        elif [ -z "$got" ]; then
            SKIP=$((SKIP+1))
            printf '  skip  %s\n' "$why"
        elif [ "$got" = "$want" ]; then
            PASS=$((PASS+1))
            printf '  ok    --memory 2G reaches memory.max as %s bytes\n' "$want"
        else
            FAIL=$((FAIL+1))
            printf '  FAIL  --memory 2G wrote memory.max=%s, want %s\n' \
                "$got" "$want"
        fi
    else
        SKIP=$((SKIP+1))
        printf '  skip  no cgroup2 to observe\n'
    fi

    # and a size we cannot honour must be REFUSED, not truncated. these are
    # the shapes that used to slip through to a lethal cgroup -- and "-1",
    # which strtoull negates to UINT64_MAX, the "unlimited" sentinel: the
    # sandbox ran with no memory cap at all.
    for bad in 16 0 16Gi 16X sixteen -1 " 2G" +2G 18446744073709551615; do
        if "$CLAY" $BASE --memory "$bad" --chdir / -- /bin/true >/dev/null 2>&1
        then
            FAIL=$((FAIL+1))
            printf '  FAIL  --memory %s was accepted\n' "$bad"
        else
            PASS=$((PASS+1))
            printf '  ok    --memory %s is refused up front\n' "$bad"
        fi
    done

    # claybin-only refusals. none of these has a bwrap baseline to diff
    # against: each is a flag that used to be accepted and then did something
    # other than what it says. a refusal is checked by exit status alone.
    refuse() {
        desc="$1"; shift
        if "$CLAY" "$@" >/dev/null 2>&1; then
            FAIL=$((FAIL+1))
            printf '  FAIL  %s was accepted\n' "$desc"
        else
            PASS=$((PASS+1))
            printf '  ok    %s is refused\n' "$desc"
        fi
    }
    refuse "--allow-port 65979 (was truncated to 443)" \
        $BASE --allow-port 65979 --chdir / -- /bin/true
    refuse "--allow-port 65536 (was truncated to 0)" \
        $BASE --allow-port 65536 --chdir / -- /bin/true
    refuse "--uid 4294967295 (is the unset sentinel)" \
        $BASE --uid 4294967295 --chdir / -- /bin/true
    refuse "--cpu-percent abc (was a 1% quota)" \
        $BASE --cpu-percent abc --chdir / -- /bin/true
    refuse "--processes -5 (was unlimited)" \
        $BASE --processes -5 --chdir / -- /bin/true
    refuse "--profile with a typo (was the compiler profile)" \
        $BASE --profile bsae --chdir / -- /bin/true
    refuse "--require with a typo (was advisory)" \
        $BASE --require stong --chdir / -- /bin/true
    refuse "--perms 0 (would become the default mode)" \
        $BASE --perms 0 --dir /d --chdir / -- /bin/true

    # --chmod and --lock-file used to act on the HOST path of the same name.
    # the refusal must leave that path exactly as it was.
    HOSTF=$(mktemp)
    chmod 0600 "$HOSTF"
    refuse "--chmod (was applied to the host path)" \
        $BASE --chmod 0777 "$HOSTF" --chdir / -- /bin/true
    if [ "$(stat -c %a "$HOSTF")" = 600 ]; then
        PASS=$((PASS+1))
        printf '  ok    --chmod left the host file alone\n'
    else
        FAIL=$((FAIL+1))
        printf '  FAIL  --chmod changed the HOST file to %s\n' "$(stat -c %a "$HOSTF")"
    fi
    rm -f "$HOSTF"
    HOSTD=$(mktemp -d)
    refuse "--lock-file (was opened with O_CREAT on the host)" \
        $BASE --lock-file "$HOSTD/lock" --chdir / -- /bin/true
    if [ ! -e "$HOSTD/lock" ]; then
        PASS=$((PASS+1))
        printf '  ok    --lock-file created nothing on the host\n'
    else
        FAIL=$((FAIL+1))
        printf '  FAIL  --lock-file created %s on the HOST\n' "$HOSTD/lock"
    fi
    rm -rf "$HOSTD"

    # an --args file holds options. a command inside one used to end option
    # parsing early, turning every later command-line flag -- here a --memory
    # cap -- into an argument to the file's command.
    ARGS_BIN=$(mktemp)
    printf '%s\0%s\0' "--" "/bin/true" > "$ARGS_BIN"
    refuse "an --args file containing a command" \
        $BASE --args 9 --memory 64M 9<"$ARGS_BIN"
    printf '%s\0%s\0' "--args" "9" > "$ARGS_BIN"
    refuse "--args inside an --args file" \
        $BASE --args 9 --chdir / -- /bin/true 9<"$ARGS_BIN"
    rm -f "$ARGS_BIN"
else
    SKIP=$((SKIP+1))
    printf '  skip  claybin-run not built\n'
fi

echo
echo "pass=$PASS fail=$FAIL skip=$SKIP"
[ "$FAIL" -eq 0 ]
