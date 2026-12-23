#!/bin/sh
# Installs sanitaire @VERSION@: downloads one archive, compares its SHA-256 with the one written
# below, and puts one file in ~/.local/bin.
#
#   sh install.sh [--to FOLDER] [--from ADDRESS] [--version VERSION]
#
# It stops if it finds a newer version there, unless --version names this one.
#
# It cannot vouch for itself. Before you run it, check who built it, as this page shows:
# https://github.com/ShreeBohara/sanitaire/blob/main/docs/install.md
#
# In the repository this is a template: .github/scripts/release.py fills in the version and the sums.
set -eu

version='@VERSION@'
address="https://github.com/ShreeBohara/sanitaire/releases/download/v$version"
folder="${HOME:?}/.local/bin"
wanted=

sum_for() {
    case $1 in
    # @CHECKSUMS@
    esac
}

stop() {
    echo "install.sh: $*" >&2
    exit 1
}

# A number that grows with the version. 0.2.0-rc.1 comes before 0.2.0.
rank() (
    IFS=.-
    # shellcheck disable=SC2086 # Split at the dots and the dash.
    set -- $1
    echo $(( (($1 * 10000 + $2) * 10000 + $3) * 10000 + ${5:-9999} ))
)

# Everything is in a function that the last line calls, so half a download does nothing.
main() {
    while [ $# -gt 0 ]; do
        case $1 in
        --to) folder=${2:?--to needs a folder} ;;
        --from) address=${2:?--from needs an address} ;;
        --version) wanted=${2:?--version needs a version} ;;
        *) stop "unknown option $1" ;;
        esac
        shift 2
    done

    system="$(uname -s) $(uname -m)"
    # On an Apple silicon Mac, a terminal under Rosetta says x86_64.
    if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" = 1 ]; then system='Darwin arm64'; fi
    program=sanitaire
    case $system in
    'Darwin arm64') target=aarch64-apple-darwin ;;
    'Linux aarch64' | 'Linux arm64') target=aarch64-unknown-linux-musl ;;
    'Linux x86_64') target=x86_64-unknown-linux-musl ;;
    MINGW*' x86_64' | MSYS*' x86_64') target=x86_64-pc-windows-msvc program=sanitaire.exe ;;
    *) stop "there is no ready-made program for $system. Build it with Rust instead:" \
        "cargo install --locked --git https://github.com/ShreeBohara/sanitaire --tag v$version sanitaire-cli" ;;
    esac

    # The whole path, as the PATH has it, even if --to is relative or ends in a slash. If the folder
    # exists, the checks below need it as well: they have to look where the program will go.
    if found=$(CDPATH='' cd -- "$folder/" 2>/dev/null && pwd); then folder=$found; fi

    # `mv` would put the program into it, and report success.
    if [ -d "$folder/$program" ]; then stop "$folder/$program is a folder. Nothing was installed."; fi

    # An older installer is signed too, so it must not quietly take a newer program's place.
    case $wanted in '' | "$version") ;; *) stop "this one installs $version, not $wanted" ;; esac
    installed=$("$folder/$program" --version 2>/dev/null || :)
    installed=${installed#sanitaire }
    if [ -z "$wanted" ] && echo "$installed" | grep -Eqx '[0-9]+(\.[0-9]+){2}(-rc\.[0-9]+)?' &&
        [ "$(rank "$installed")" -gt "$(rank "$version")" ]; then
        stop "$installed is installed, and $version is older. Nothing was changed." \
            "If you want the older one, add: --version $version"
    fi

    command -v curl >/dev/null || stop "needs curl to download the program. Nothing was installed."
    archive=sanitaire-$target.tar.gz
    temporary=$(mktemp -d)
    trap 'rm -rf "$temporary"' EXIT
    trap 'exit 1' HUP INT TERM
    # Gives up on a server that sends nothing for half a minute. No --retry: with it, curl 8.14.1 on
    # macOS returns 0 even if every try failed.
    curl -fsSL --connect-timeout 30 --speed-limit 1000 --speed-time 30 \
        -o "$temporary/$archive" "$address/$archive" ||
        stop "could not download $address/$archive"

    if command -v sha256sum >/dev/null; then
        sum=$(sha256sum <"$temporary/$archive")
    elif command -v shasum >/dev/null; then
        sum=$(shasum -a 256 <"$temporary/$archive")
    else
        stop "needs sha256sum or shasum to check the download"
    fi
    sum=${sum%% *}
    if [ "$sum" != "$(sum_for "$target")" ]; then
        stop "$archive is not the file this installer was made for. Its SHA-256 is $sum. Nothing was installed."
    fi

    # The new program is made ready next to the old one, in a folder that no other installer uses.
    # Then one step replaces it, so whoever starts it meanwhile, such as Claude Code, always finds a
    # complete one. Windows cannot do that in one step while the program is in use.
    tar -xzf "$temporary/$archive" -C "$temporary" "$program"
    mkdir -p -- "$folder"
    folder=$(CDPATH='' cd -- "$folder/" && pwd)
    new=$(mktemp -d "$folder/.sanitaire-XXXXXX")
    trap 'rm -rf "$temporary" "$new"' EXIT
    cp "$temporary/$program" "$new/$program"
    chmod 755 "$new/$program"
    if [ "$("$new/$program" --version)" != "sanitaire $version" ]; then
        stop "the program does not run on this system. Nothing was installed."
    fi
    mv -f "$new/$program" "$folder/$program" ||
        stop "could not replace $folder/$program. Close what is using it, and try again."

    echo "Installed sanitaire $version as $folder/$program."
    case $(command -v sanitaire || :) in
    "$folder/sanitaire" | "$folder/$program") ;;
    '') echo "$folder is not on your PATH yet. Add it to use the program." ;;
    *) echo "Another one comes first on your PATH: $(command -v sanitaire)." ;;
    esac
    echo "To guard Claude Code (2.1.295 or later), run: sanitaire guard install"
}

main "$@"
