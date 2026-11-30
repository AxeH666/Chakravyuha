#!/bin/sh
# Keep the pinned Playwright driver and its private stdio pipe, using the native Windows runtime.
set -eu
driver=$(wslpath -w "$1")
shift
exec '/mnt/c/Program Files/nodejs/node.exe' "$driver" "$@"
