#!/bin/sh
# Build reproducible jj-bolt and jj-bolt-git release binaries from a fresh
# clone of HEAD, using the exact toolchain pinned in
# tools/jj-bolt-release.toolchain and the committed Cargo.lock (--locked).
# Writes dist/jj-bolt-TARGET[.exe] and dist/jj-bolt-git-TARGET[.exe] alongside
# .sha256 and .b3 digest sidecars (computed via tools/blake3_ref.py).
#
#     sh tools/jj-bolt-release.sh [--target TARGET]
set -eu
cd "$(git rev-parse --show-toplevel)"
root=$PWD
commit=$(git rev-parse HEAD)

req_target=""
while [ $# -gt 0 ]; do
	case "$1" in
	--target)
		[ $# -ge 2 ] || { echo "jj-bolt-release: --target requires an argument" >&2; exit 2; }
		req_target=$2
		shift 2
		;;
	*)
		echo "jj-bolt-release: unknown option $1" >&2
		exit 2
		;;
	esac
done

build=/tmp/jj-bolt-release-build
if ! mkdir -m 700 "$build" 2>/dev/null; then
	echo "jj-bolt-release: $build already exists (another build running or stale dir); refusing to delete" >&2
	exit 1
fi
cleanup() { rm -rf "$build"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

git clone --quiet --no-checkout . "$build/source"
git -C "$build/source" checkout --quiet --detach "$commit"

host=$(cd "$build/source" && rustc -vV | sed -n 's/^host: //p')
target=${req_target:-$host}
sysroot=$(cd "$build/source" && rustc --print sysroot)
rustc_ver=$(cd "$build/source" && rustc -V | cut -d' ' -f2)
want_rustc=$(sed -n 's/^rustc //p' "$build/source/tools/jj-bolt-release.toolchain")
if [ "$rustc_ver" != "$want_rustc" ]; then
	echo "jj-bolt-release: host has rustc $rustc_ver, expected $want_rustc" >&2
	exit 1
fi

export SOURCE_DATE_EPOCH=0
us=$(printf '\037')
encoded_flags="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo${us}--remap-path-prefix=$sysroot=/rust${us}--remap-path-prefix=$build/source=/src"

ext=""
case "$target" in
*-linux-gnu)
	export CC="${CC:-clang}"
	want_libc=$(sed -n 's/^libc6-dev //p' "$build/source/tools/jj-bolt-release.toolchain")
	have_libc=$(dpkg-query -W -f='${Version}' libc6-dev)
	if [ "$have_libc" != "$want_libc" ]; then
		echo "jj-bolt-release: host has libc6-dev $have_libc, expected $want_libc" >&2
		exit 1
	fi
	encoded_flags="${encoded_flags}${us}-C${us}target-feature=+crt-static${us}-C${us}linker=$CC"
	;;
x86_64-pc-windows-gnu)
	ext=".exe"
	encoded_flags="${encoded_flags}${us}-C${us}linker=x86_64-w64-mingw32-gcc${us}-C${us}link-arg=-Wl,--no-insert-timestamp${us}-C${us}link-arg=-static-libgcc"
	;;
aarch64-apple-darwin)
	;;
*)
	echo "jj-bolt-release: unsupported target $target" >&2
	exit 2
	;;
esac

(
	cd "$build/source"
	CARGO_ENCODED_RUSTFLAGS="$encoded_flags" \
		cargo build --release --locked --bins --target "$target" --target-dir "$build/target"
)

stage="$build/stage"
mkdir -m 700 "$stage"
mkdir -p dist

for bin in jj-bolt jj-bolt-git; do
	name="${bin}-${target}${ext}"
	staged_bin="$stage/$name"
	cp "$build/target/$target/release/${bin}${ext}" "$staged_bin"

	case "$target" in
	*-linux-gnu)
		if command -v readelf >/dev/null 2>&1 && readelf -l "$staged_bin" | grep -q 'INTERP'; then
			echo "jj-bolt-release: $staged_bin has a dynamic ELF interpreter (expected static)" >&2
			exit 1
		fi
		;;
	x86_64-pc-windows-gnu)
		if command -v x86_64-w64-mingw32-objdump >/dev/null 2>&1; then
			dlls=$(x86_64-w64-mingw32-objdump -p "$staged_bin" | sed -n 's/^[[:space:]]*DLL Name:[[:space:]]*//p')
			echo "PE imports ($name):"
			printf '%s\n' "$dlls"
			bad=$(printf '%s\n' "$dlls" | grep -iEv '^(kernel32|ntdll|msvcrt|ucrtbase|bcrypt|bcryptprimitives|advapi32|userenv|ws2_32|dbghelp|api-ms-win-.*)\.dll$' || true)
			if [ -n "$bad" ]; then
				echo "jj-bolt-release: unexpected non-OS DLL import(s) in $name: $bad" >&2
				exit 1
			fi
		fi
		;;
	aarch64-apple-darwin)
		;;
	esac

	(
		cd "$stage"
		{ sha256sum "$name" 2>/dev/null || shasum -a 256 "$name"; } > "$name.sha256"
		python3 "$build/source/tools/blake3_ref.py" "$name" > "$name.b3"
	)

	for suffix in "" ".sha256" ".b3"; do
		tmp=$(mktemp "dist/.${name}${suffix}.tmp.XXXXXX")
		cp "$stage/${name}${suffix}" "$tmp"
		chmod 644 "$tmp"
		if [ -z "$suffix" ]; then
			chmod 755 "$tmp"
		fi
		mv -f "$tmp" "dist/${name}${suffix}"
	done
	cat "dist/$name.sha256" "dist/$name.b3"
	echo "jj-bolt-release: $root/dist/$name (+ .sha256, .b3)"
done
