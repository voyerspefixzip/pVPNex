#!/bin/bash
# Collect licenses for the exact non-test modules linked into the Linux binaries.
set -euo pipefail
export LC_ALL=C CGO_ENABLED=0
modlist=$(mktemp)
trap 'rm -f -- "$modlist"' EXIT
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' \
    ./cmd/pvpnex ./cmd/pvpnexd ./cmd/pvpnexctl | sed '/^$/d' | sort -u >"$modlist"
printf 'Go standard library (%s)\n\n' "$(go env GOVERSION)"
cat "$(go env GOROOT)/LICENSE"
while read -r module version directory; do
    printf '\n\n==== %s %s ====\n' "$module" "$version"
    found=false
    for name in LICENSE LICENCE COPYING NOTICE; do
        for file in "$directory/$name" "$directory/$name".*; do
            [[ -f $file ]] || continue
            printf '\n%s\n' "${file##*/}"
            cat "$file"
            case ${file##*/} in LICENSE*|LICENCE*|COPYING*) found=true ;; esac
        done
    done
    if [[ $found != true ]]; then
        echo "License text missing for $module $version" >&2
        exit 1
    fi
done <"$modlist"
