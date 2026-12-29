#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
case "$1" in
    online) expected='ii 0 1' ;;
    offline) expected='ii 2 2' ;;
    *) exit 64 ;;
esac
test "$(id -u)" = 1000
test "$(id -g)" = 1000
test ! -e /run/darling
reply=$(busctl --system --timeout=8 call org.darlinghq.Fixture /org/darlinghq/Fixture org.darlinghq.Fixture Observe)
test "$reply" = "$expected"
test ! -e /run/darling
test "$(id -u)" = 1000
test "$(id -g)" = 1000
