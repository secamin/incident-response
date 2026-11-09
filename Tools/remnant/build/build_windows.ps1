# Builds dist\remnant.exe (single file). Run from the Remnant folder on Windows.
python -m pip install pyinstaller yara-python
python -m PyInstaller --onefile --name remnant `
  --add-data "remnant\report_template.html;remnant" `
  --add-data "velociraptor;velociraptor" remnant.py
Write-Host "Built dist\remnant.exe. Keep the signatures folder next to it and pass --signatures .\signatures"
