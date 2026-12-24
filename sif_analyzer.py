#!/usr/bin/env python3
"""
Siebel SIF Analyzer - desktop tool
----------------------------------
Open a Siebel Archive (.sif) file, browse its object skeleton, and get
static-analysis findings + optimization suggestions for the eScript inside.

Run:        python sif_analyzer.py [file.sif]
Headless:   python sif_analyzer.py file.sif --cli   (add --raw to skip code formatting)
AI bundle: python sif_analyzer.py file.sif --bundle OUTPUT_DIR [--no-redact] [--no-zip]
Missing:    python sif_analyzer.py file.sif --gaps [report.csv|.md|.json]   (objects you still need to export)
Build exe:  pyinstaller --onefile --windowed --name SiebelSIFAnalyzer sif_analyzer.py
"""

from sifa.cli import main

if __name__ == "__main__":
    main()
