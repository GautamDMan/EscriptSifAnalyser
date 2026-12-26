@echo off
REM Builds SiebelSIFAnalyzer.exe (run this on Windows; needs Python 3.9+ from python.org)
cd /d "%~dp0"
python -m pip install --upgrade pyinstaller || goto :fail
python -m PyInstaller --onefile --windowed --name SiebelSIFAnalyzer sif_analyzer.py || goto :fail
echo.
echo Done. Your executable is in the "dist" folder.
pause
exit /b 0

:fail
echo.
echo Build failed. See the messages above.
pause
exit /b 1