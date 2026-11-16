@echo off
REM Builds SiebelSIFAnalyzer.exe (run this on Windows; needs Python 3.9+ from python.org)
python -m pip install --upgrade pyinstaller
python -m PyInstaller --onefile --windowed --name SiebelSIFAnalyzer sif_analyzer.py
echo.
echo Done. Your executable is in the "dist" folder.
pause
