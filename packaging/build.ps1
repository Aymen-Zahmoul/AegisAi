$ErrorActionPreference = "Stop"

Write-Host "Installing desktop + build dependencies..."
pip install -e ".[desktop,build]"

Write-Host "Building standalone AegisAI.exe..."
python packaging\build_desktop.py

if (Get-Command iscc -ErrorAction SilentlyContinue) {
    Write-Host "Compiling Windows Setup installer (Inno Setup)..."
    iscc packaging\AegisAI.iss
    Write-Host "Installer created in dist\AegisAI-Setup.exe"
} else {
    Write-Host "Done! Standalone executable: dist\AegisAI.exe"
    Write-Host "Tip: Install Inno Setup (https://jrsoftware.org/isinfo.php) and run 'iscc packaging\AegisAI.iss' to generate AegisAI-Setup.exe."
}
