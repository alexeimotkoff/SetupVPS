#!/bin/sh
# Run against the installed package in a disposable graphical test account.
set -eu
desktop-file-validate /usr/share/applications/setupvps.desktop
test "$(dpkg-query -W -f='${Architecture}' setupvps)" = amd64
export LANG=C.UTF-8
XDG_RUNTIME_DIR=$(mktemp -d)
export XDG_RUNTIME_DIR
compositor=
cleanup() {
    if [ -n "$compositor" ]; then
        kill "$compositor" 2>/dev/null || true
        wait "$compositor" 2>/dev/null || true
    fi
    rm -rf -- "$XDG_RUNTIME_DIR"
}
trap cleanup EXIT
export SETUPVPS_TEST_KEYRING=1
printf "%s" disposable | gnome-keyring-daemon --unlock --components=secrets > "$XDG_RUNTIME_DIR/keyring.log" 2>&1
xvfb-run -a env QT_QPA_PLATFORM=xcb setupvps --self-test
weston --backend=headless-backend.so --socket=wayland-test --idle-time=0 --log="$XDG_RUNTIME_DIR/weston.log" &
compositor=$!
for attempt in $(seq 1 80); do
    [ ! -S "$XDG_RUNTIME_DIR/wayland-test" ] || break
    kill -0 "$compositor" 2>/dev/null || break
    sleep 0.1
done
if [ ! -S "$XDG_RUNTIME_DIR/wayland-test" ]; then
    cat "$XDG_RUNTIME_DIR/weston.log" >&2
    exit 1
fi
env WAYLAND_DISPLAY=wayland-test QT_QPA_PLATFORM=wayland setupvps --self-test
