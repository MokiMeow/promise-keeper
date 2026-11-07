#!/bin/bash
# usage: shot.sh <outdir> <name>   (wraps out/<name>.html in theme CSS and screenshots it)
S="$(cd "$(dirname "$0")" && pwd)"; cd "$1"
{ cat "$S/theme-head.html"; cat "$2.html"; echo '</div></body></html>'; } > "$2.preview.html"
"/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 --window-size=1000,790 --screenshot="$(cygpath -w "$PWD/$2.png")" "file:///$(cygpath -m "$PWD/$2.preview.html")" 2>/dev/null
