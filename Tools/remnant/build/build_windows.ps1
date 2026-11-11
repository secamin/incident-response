# Builds a self-contained Remnant for Windows servers that have no Python.
# Run from the Remnant folder on a Windows machine that has Python:
#   powershell -ExecutionPolicy Bypass -File build\build_windows.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

python -m pip install --upgrade pyinstaller yara-python
python -m PyInstaller --noconfirm --clean --onefile --console --name remnant `
  --add-data "remnant\report_template.html;remnant" `
  --add-data "remnant\fleet_template.html;remnant" `
  --add-data "velociraptor;velociraptor" `
  --hidden-import yara remnant.py

$out = Join-Path $root "dist\remnant-win64"
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Path $out | Out-Null
Copy-Item "dist\remnant.exe" $out
Copy-Item "signatures" $out -Recurse
Copy-Item "README.md", "CHANGELOG.md" $out
Compress-Archive -Path "$out\*" -DestinationPath "dist\remnant-win64.zip" -Force

if (-not (Test-Path "signatures\sources.json")) {
  Write-Warning "No downloaded rules found. Run 'python remnant.py update' first, then build again or copy the signatures folder."
}
Write-Host ""
Write-Host "Built: $out  and  dist\remnant-win64.zip"
Write-Host "Copy the folder to a server and run, as Administrator:  remnant.exe scan"
