#!/usr/bin/env bash
#
# Runs `flutter test` on an iOS simulator and relaunches an attempt that
# stalls after its build. Run it from the app's directory:
#
#   ../tool/run_simulator_integration_test.sh <simulator UDID> <flutter test arguments>
#
# Flutter before 3.51 can launch the app before it attaches the simulator's
# log stream, which drops anything logged earlier. When that is the Dart VM
# service URL, `flutter test` prints nothing after "Xcode build done" and
# waits forever (https://github.com/flutter/flutter/issues/181771, fixed by
# https://github.com/flutter/flutter/pull/193142). Only that stall is
# retried: once anything follows the build, the run keeps its result, and a
# test that hangs after `flutter test` connected to the app fails at once. A
# working launch reports within about a minute, so an attempt stops after
# STALL_SECONDS (default 300) of silence, at most ATTEMPTS times (default 3).
#
# Drop this wrapper once CI runs a Flutter release with that fix.
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: $0 <simulator UDID> <flutter test arguments>" >&2
  exit 64
fi
device=$1
shift
attempts=${ATTEMPTS:-3}
stall=${STALL_SECONDS:-300}
work=$(mktemp -d "${TMPDIR:-/tmp}/simulator-test.XXXXXXXX")
helpers=''
tester=''

stop_helpers() {
  # $helpers is a list of process IDs.
  # shellcheck disable=SC2086
  [ -z "$helpers" ] || kill $helpers 2>/dev/null || true
  helpers=''
}

cleanup() {
  stop_helpers
  # Still running only if this script was interrupted.
  if [ -n "$tester" ] && kill -0 "$tester" 2>/dev/null; then
    kill -TERM -- "-$tester" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Runs a command in the background until the attempt ends.
helper() {
  "$@" &
  disown "$!" # Stopping it then prints no job notice.
  helpers="$helpers $!"
}

# Whether anything, such as a test result, follows the build in the output.
progressed() {
  awk 'built && NF { found = 1; exit } /Xcode build done/ { built = 1 } END { exit !found }' "$1"
}

# Explains a stall from the app's log. Fails if anything is connected to the
# app's VM service, such as the detached Dart Development Service that
# `flutter test` starts once it has the URL: the test itself hangs then, which
# a relaunch can't fix.
diagnose() {
  local url port
  url=$(grep -o 'The Dart VM service is listening on [^ ]*' "$app" | tail -n 1 | sed 's/.* //') || true
  if [ -z "$url" ]; then
    echo 'The app logged no Dart VM service URL. The end of its log:'
    tail -n 20 "$app"
    return 0
  fi
  port=${url#*://*:}
  port=${port%%/*}
  if lsof -nP -iTCP:"$port" -sTCP:ESTABLISHED > /dev/null 2>&1; then
    echo "flutter test is connected to the app at $url, so the test itself hangs."
    return 1
  fi
  echo "The app logged its Dart VM service URL, $url, which flutter test missed."
}

# Stops a process group, forcibly once its leader has had 30 seconds.
stop_group() {
  kill -TERM -- "-$1" 2>/dev/null || return 0
  local waited=0
  while kill -0 "$1" 2>/dev/null && [ "$waited" -lt 30 ]; do
    sleep 1
    waited=$((waited + 1))
  done
  kill -KILL -- "-$1" 2>/dev/null || true
}

attempt=1
while true; do
  out="$work/flutter-$attempt.log"
  app="$work/app-$attempt.log"
  : > "$out"
  # The app's own log, attached long before the launch, tells a missed VM
  # service URL from an app that never started.
  helper xcrun simctl spawn "$device" log stream --style compact \
      --predicate 'process == "Runner"' > "$app" 2>&1
  # In its own process group, so that a stalled attempt stops together with
  # every process it started.
  set -m
  flutter test -d "$device" "$@" > "$out" 2>&1 &
  tester=$!
  set +m
  helper tail -n +1 -f "$out"

  built_at=''
  watching=true
  stalled=false
  while kill -0 "$tester" 2>/dev/null; do
    sleep 5
    $watching || continue
    if [ -z "$built_at" ]; then
      grep -q 'Xcode build done' "$out" || continue
      built_at=$SECONDS
    fi
    if progressed "$out"; then
      watching=false
    elif [ $((SECONDS - built_at)) -ge "$stall" ]; then
      stalled=true
      relaunch=true
      diagnosis=$(diagnose) || relaunch=false
      stop_group "$tester"
      break
    fi
  done
  status=0
  wait "$tester" 2>/dev/null || status=$?
  tester=''
  sleep 1 # Lets tail print the end of the output.
  stop_helpers
  if ! $stalled; then
    exit "$status"
  fi

  echo "flutter test printed nothing for ${stall}s after the build (attempt $attempt of $attempts)."
  echo "$diagnosis"
  bundle=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' \
      build/ios/iphonesimulator/Runner.app/Info.plist 2>/dev/null) &&
    xcrun simctl terminate "$device" "$bundle" 2>/dev/null || true
  if ! $relaunch; then
    echo '::error::The test hung after flutter test connected to the app'
    exit 1
  fi
  if [ "$attempt" -ge "$attempts" ]; then
    echo "::error::flutter test stalled after its build in all $attempts attempts"
    exit 1
  fi
  echo "::warning::flutter test stalled after its build; relaunching (flutter/flutter#181771)"
  attempt=$((attempt + 1))
done
