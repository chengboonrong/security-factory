#!/bin/sh
# E1/E2/E3 measurements on macOS. Usage: measure.sh <cargo-target-dir> [scratch-dir]
# Prints one raw line per measurement. Loopback-free: nothing here opens a socket.
set -eu
T=$1; S=${2:-$(mktemp -d)}
export SF_IDLE_SECS=9
echo "# $(date -u +%Y-%m-%dT%H:%M:%SZ) $(sysctl -n machdep.cpu.brand_string) $(sw_vers -productVersion) $(rustc -V)"

for prof in release size; do
  for b in hello yarax yarax-pulley skeleton sqlite-eps; do
    echo "E1 size profile=$prof bin=$b bytes=$(wc -c < "$T/$prof/$b" | tr -d ' ')"
  done
done

# E2: start, wait for READY + 5 s, sample RSS; /usr/bin/time -l gives the peak at exit.
idle() {
  label=$1; shift
  for run in 1 2 3; do
    out=$S/out.$$; err=$S/err.$$
    /usr/bin/time -l "$@" > "$out" 2> "$err" &
    tpid=$!
    until grep -q READY "$out" 2>/dev/null; do sleep 0.1; done
    sleep 5
    pid=$(pgrep -P "$tpid")
    idle_kib=$(ps -o rss= -p "$pid" | tr -d ' ')
    wait "$tpid"
    peak=$(awk '/maximum resident set size/ {print $1}' "$err")
    echo "E2 rss $label run=$run idle_kib=$idle_kib peak_bytes=$peak info=\"$(head -1 "$out")\""
  done
}
idle "hello" "$T/size/hello"
for n in 1 100 1000 10000; do
  idle "yarax rules=$n" "$T/size/yarax" "$n"
  idle "yarax-pulley rules=$n" "$T/size/yarax-pulley" "$n"
done
idle "skeleton" "$T/size/skeleton"

# E3: SQLite insert EPS (rows batch sync indexes)
for cfg in "200000 1 NORMAL 0" "1000000 100 NORMAL 0" "1000000 1000 NORMAL 0" "1000000 10000 NORMAL 0" \
           "1000000 1000 NORMAL 2" "1000000 1000 FULL 0" "1000000 1000 FULL 2" "20000 1 FULL 0"; do
  for run in 1 2 3; do
    # shellcheck disable=SC2086
    echo "E3 run=$run $("$T/size/sqlite-eps" $cfg "$S/eps.db")"
  done
done
rm -f "$S"/eps.db*
