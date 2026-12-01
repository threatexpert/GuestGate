#!/bin/sh
set -eu
root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
cd "$root"
output=${1:-"$root/dist"}
case ${2:-all} in
    all) targets="amd64 arm64" ;;
    amd64|x64|x86_64) targets=amd64 ;;
    arm64) targets=arm64 ;;
    *) echo "Usage: $0 [output-directory] [all|amd64|arm64]" >&2; exit 2 ;;
esac
mkdir -p "$output"
stage=$(mktemp -d "${TMPDIR:-/tmp}/guestgate-build.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
export MACOSX_DEPLOYMENT_TARGET=13.0
export GOOS=darwin
sdk=$(xcrun --sdk macosx --show-sdk-path)
export SDKROOT="$sdk"
mkdir "$stage/GuestGate.iconset"
swift scripts/macos-icon.swift frontend/guestgate.ico "$stage/GuestGate.iconset"
iconutil -c icns "$stage/GuestGate.iconset" -o "$stage/GuestGate.icns"
version=$(/usr/bin/plutil -extract CFBundleShortVersionString raw native/macos/Info.plist)
identity=${CODESIGN_IDENTITY:--}

for GOARCH in $targets; do
    export GOARCH
    case "$GOARCH" in
        amd64) machine=x86_64 ;;
        arm64) machine=arm64 ;;
    esac
    package="$stage/$GOARCH"
    app="$package/GuestGate.app"
    helpers="$app/Contents/Helpers"
    mkdir -p "$app/Contents/MacOS" "$helpers" "$app/Contents/Resources"
    cp "$stage/GuestGate.icns" "$app/Contents/Resources/"
    cp native/macos/Info.plist "$app/Contents/Info.plist"
    if [ -n "${GUESTGATE_FUSION_ENGINE:-}" ]; then
        lipo "$GUESTGATE_FUSION_ENGINE" -verify_arch "$machine"
        if [ "$(lipo -archs "$GUESTGATE_FUSION_ENGINE")" = "$machine" ]; then
            install -m 0755 "$GUESTGATE_FUSION_ENGINE" "$helpers/guestgate-engine"
        else
            lipo "$GUESTGATE_FUSION_ENGINE" -thin "$machine" -output "$helpers/guestgate-engine"
        fi
    else
        CGO_ENABLED=0 go build -trimpath -o "$helpers/guestgate-engine" ./cmd/fusion-engine
    fi
    CGO_ENABLED=1 go build -trimpath -o "$helpers/guestgate-shared" ./cmd/fusion-shared
    xcrun clang -arch "$machine" -O2 -Wall -Wextra -Werror native/macos/link.c -lpcap -o "$helpers/guestgate-link"
    xcrun clang -arch "$machine" -O2 -Wall -Wextra -Werror -c native/macos/socket.c -o "$stage/socket.o"
    xcrun swiftc -target "$machine-apple-macosx$MACOSX_DEPLOYMENT_TARGET" -sdk "$sdk" -O -parse-as-library \
        -import-objc-header native/macos/socket.h native/macos/*.swift "$stage/socket.o" -o "$helpers/guestgate-fusion"
    CGO_ENABLED=1 CGO_LDFLAGS="-framework UniformTypeIdentifiers ${CGO_LDFLAGS:-}" go build -trimpath -tags production -o "$app/Contents/MacOS/GuestGate" .
    lipo "$app/Contents/MacOS/GuestGate" -verify_arch "$machine"
    for binary in "$helpers"/*; do
        lipo "$binary" -verify_arch "$machine"
        codesign --force --sign "$identity" "$binary"
    done
    codesign --force --sign "$identity" "$app"
    codesign --verify --deep --strict "$app"
    for readme in README.md README_EN.md; do
        sed '/^!\[.*\](\.\/UI\.png)/d' "$readme" > "$package/$readme"
    done
    cp LICENSE wechat-qr.svg "$package/"
    archive="GuestGate-v$version-macos-$GOARCH.zip"
    /usr/bin/ditto -c -k "$package" "$stage/$archive"
    mv -f "$stage/$archive" "$output/$archive"
    printf '%s\n' "$output/$archive"
done
