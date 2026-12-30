#!/bin/sh
# Runs every plugin's behavior tests against a pinned falco checkout.
#
# The tests import falco/internal packages, which a separate module cannot
# import (Go's internal/ rule), so this script archives the falco repository
# at HEAD of FALCO_DIR (default: the sibling ../falco checkout) into a
# temporary directory, copies each plugin's source and test files into it,
# and runs go test there. CI checks falco out at the pinned FALCO_REF and
# points FALCO_DIR at that checkout, so local and CI runs test the same
# code. The falco working tree is never touched, and uncommitted changes in
# it are not tested: commit falco first.
#
# Each plugin with tests carries:
#   plugins/<id>/src/            the source under test (plugin.js and any
#                               module files), copied to sources/<id>/
#   plugins/<id>/tests/package   the falco package the tests are copied into
#   plugins/<id>/tests/*.go      the test files
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
FALCO_DIR=${FALCO_DIR:-"$ROOT/../falco"}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

mkdir -p "$TMP/falco" "$TMP/sources"
git -C "$FALCO_DIR" archive HEAD | tar -x -C "$TMP/falco"

targets=""
for tests_dir in "$ROOT"/plugins/*/tests; do
	[ -d "$tests_dir" ] || continue
	id=$(basename "$(dirname "$tests_dir")")
	target=$(cat "$tests_dir/package")
	cp "$ROOT/plugins/$id/src/plugin.js" "$TMP/sources/$id.js"
	# The whole src/ directory too, so tests can read module files
	# (module.js, module-<engine>.js, card templates) next to plugin.js.
	mkdir -p "$TMP/sources/$id"
	cp "$ROOT/plugins/$id/src/"* "$TMP/sources/$id/"
	for f in "$tests_dir"/*.go; do
		base=$(basename "$f")
		if [ -e "$TMP/falco/$target/$base" ]; then
			echo "error: $id: $base already exists in falco's $target; the move is incomplete" >&2
			exit 1
		fi
		cp "$f" "$TMP/falco/$target/$base"
	done
	case " $targets " in
		*" $target "*) ;;
		*) targets="$targets $target" ;;
	esac
done

if [ -z "$targets" ]; then
	echo "no plugin tests found" >&2
	exit 1
fi

ref=$(git -C "$FALCO_DIR" rev-parse --short HEAD)
echo "Running plugin tests against falco $ref ($FALCO_DIR)"
cd "$TMP/falco"
# Word splitting of $targets is intended: it holds space-separated packages.
# shellcheck disable=SC2086
FALCO_PLUGIN_SRC_DIR="$TMP/sources" go test $(printf ' ./%s' $targets) -count=1
