#!/bin/sh
# Build a reproducible jj-bolt crate archive from a fresh clone of HEAD,
# using the exact rustc/cargo pinned in tools/jj-bolt-release.toolchain and
# the committed Cargo.lock (--frozen). Writes dist/jj-bolt-VERSION.crate along
# with .sha256 and .b3 digest sidecars (using tools/blake3_ref.py).
#
#     sh tools/crates-release.sh [--no-verify]
set -eu
cd "$(git rev-parse --show-toplevel)"
root=$PWD
verify=""
case "${1:-}" in
--no-verify) verify="--no-verify" ;;
"") ;;
*) echo "crates-release: unknown option $1 (supported: --no-verify)" >&2; exit 2 ;;
esac

commit=$(git rev-parse HEAD)
stage=$(mktemp -d "${TMPDIR:-/tmp}/jj-bolt-crates-release.XXXXXX")
trap 'rm -rf "$stage"' EXIT INT TERM
chmod 700 "$stage"

git clone --quiet --no-checkout . "$stage/checkout"
git -C "$stage/checkout" checkout --quiet --detach "$commit"

have=$(cd "$stage/checkout" && echo "rustc $(rustc -V | cut -d' ' -f2)")
want=$(grep '^rustc ' "$stage/checkout/tools/jj-bolt-release.toolchain")
if [ "$have" != "$want" ]; then
	echo "crates-release: host has $have, but tools/jj-bolt-release.toolchain pins $want" >&2
	exit 1
fi

sysroot=$(cd "$stage/checkout" && rustc --print sysroot)
cargo_bin="$sysroot/bin/cargo"
rustc_bin="$sysroot/bin/rustc"
if [ ! -x "$cargo_bin" ] || [ ! -x "$rustc_bin" ]; then
	echo "crates-release: expected executable cargo and rustc in $sysroot/bin" >&2
	exit 1
fi

cp "$stage/checkout/Cargo.lock" "$stage/Cargo.lock.orig"
(
	cd "$stage/checkout"
	RUSTC="$rustc_bin" "$cargo_bin" fetch --quiet --locked
	# shellcheck disable=SC2086
	RUSTC="$rustc_bin" "$cargo_bin" package --frozen $verify --target-dir "$stage/target"
)
cmp -s "$stage/Cargo.lock.orig" "$stage/checkout/Cargo.lock" || {
	echo "crates-release: packaging mutated Cargo.lock" >&2
	exit 1
}

mkdir -p "$stage/out"
cp "$stage"/target/package/*.crate "$stage/out/"
(
	cd "$stage/out"
	for crate in "$stage"/out/*.crate; do
		base=$(basename "$crate")
		{ sha256sum "$base" 2>/dev/null || shasum -a 256 "$base"; } > "$base.sha256"
		python3 "$stage/checkout/tools/blake3_ref.py" "$base" > "$base.b3"
		cat "$base.sha256" "$base.b3"
	done
)

mkdir -p "$root/dist"
for crate in "$stage"/out/*.crate; do
	base=$(basename "$crate")
	for suffix in "" ".sha256" ".b3"; do
		tmp=$(mktemp "$root/dist/.${base}${suffix}.tmp.XXXXXX")
		cp "$stage/out/${base}${suffix}" "$tmp"
		chmod 644 "$tmp"
		mv -f "$tmp" "$root/dist/${base}${suffix}"
	done
	echo "crates-release: $root/dist/$base (+ .sha256, .b3)"
done
