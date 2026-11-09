#!/bin/sh
# Builds dist/remnant (single file). Run from the Remnant folder.
python3 -m pip install pyinstaller yara-python
python3 -m PyInstaller --onefile --name remnant \
  --add-data "remnant/report_template.html:remnant" \
  --add-data "velociraptor:velociraptor" remnant.py
echo "Built dist/remnant. Keep the signatures folder next to it and pass --signatures ./signatures"
