#!/bin/sh
# Builds a self-contained Remnant for Linux servers. Run from the Remnant folder:
#   sh build/build_linux.sh
# Build on the oldest distribution you need to support.
set -e
cd "$(dirname "$0")/.."
python3 -m pip install --upgrade pyinstaller yara-python
python3 -m PyInstaller --noconfirm --clean --onefile --name remnant \
  --add-data "remnant/report_template.html:remnant" \
  --add-data "remnant/fleet_template.html:remnant" \
  --add-data "velociraptor:velociraptor" \
  --hidden-import yara remnant.py
out=dist/remnant-linux64
rm -rf "$out" && mkdir -p "$out"
cp dist/remnant "$out/" && cp -r signatures "$out/" && cp README.md CHANGELOG.md "$out/"
tar czf dist/remnant-linux64.tar.gz -C "$out" .
[ -f signatures/sources.json ] || echo "WARNING: no downloaded rules found. Run 'python3 remnant.py update' first."
echo "Built: $out and dist/remnant-linux64.tar.gz"
echo "Copy to a server and run as root: ./remnant scan"
