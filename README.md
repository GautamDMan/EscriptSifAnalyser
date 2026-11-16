# Siebel SIF Analyzer

A desktop tool that opens a Siebel Archive (`.sif`) file, shows the object skeleton, and runs static analysis on the embedded eScript to suggest optimizations.

## Files

| File | Purpose |
|------|---------|
| `sif_analyzer.py` | The application (Tkinter UI + analysis engine, no third-party dependencies) |
| `build_exe.bat` | Builds a standalone Windows executable with PyInstaller |
| `sample_test.sif` | Small sample SIF with deliberate issues, for trying the tool |

## Requirements

- Python 3.9+ (the python.org installer includes Tkinter)
- PyInstaller, only if you want an executable (installed by `build_exe.bat`)

## Running

```bash
python sif_analyzer.py                # opens the UI
python sif_analyzer.py my_file.sif    # opens the UI and loads the file
python sif_analyzer.py my_file.sif --cli   # headless: prints findings to the console
```

## Building the executable

On Windows, double-click `build_exe.bat`. The result is `dist\SiebelSIFAnalyzer.exe`.

On macOS or Linux, run the equivalent command (the executable is built for the OS you build on):

```bash
pip install pyinstaller
pyinstaller --onefile --windowed --name SiebelSIFAnalyzer sif_analyzer.py
```

## Using the app

1. Click **Open SIF file...** (or press `Ctrl+O`) and choose a `.sif` file.
2. Browse the **Skeleton** on the left. Each node shows its issue count, colored by worst severity. Selecting a script node opens it in the Script tab.
3. Use the tabs on the right:
   - **Summary**: totals by severity, top rules, most affected objects, largest scripts.
   - **Findings**: sortable table. Filter by severity or free text. Select a row to read the suggestion; double-click to jump to the code.
   - **Script**: eScript with line numbers; lines with findings are highlighted. Click a line to see its suggestions.
   - **Details**: attributes and child counts of the selected skeleton node.
4. Click **Export report...** to save the findings as HTML or CSV.

## Rules checked

### Server scripts

| Severity | Rule | Why it matters |
|----------|------|----------------|
| High | Object not released | BO/BC/Service/PropertySet not set to `null` leaks memory in the Object Manager |
| High | Heavy call inside loop | `ExecuteQuery`, `GetBusObject`, `GetService` in a loop multiplies database round trips |
| High | Leading wildcard in search | `*abc` or `%abc` prevents index use and forces a full scan |
| High | Hard-coded credential | Passwords embedded in scripts |
| High | OS command execution | `Clib.system`, `Clib.exec*`, `Clib.popen` |
| Medium | Missing `ClearToQuery` | Stale search criteria can leak into the next query |
| Medium | `ActivateField` after `ExecuteQuery` | Has no effect once the query has run |
| Medium | Hard-coded Row ID | Row IDs differ across environments |
| Low | `ForwardBackward` not needed | `ForwardOnly` is cheaper |
| Low | `CountRecords` usage | Can be expensive on large result sets |
| Low | Many `SetSearchSpec` calls | Consider one `SetSearchExpr` |
| Low | Concatenated search spec | Unescaped quotes can break or inject into queries |
| Low | Debug trace left in code | Remove `Trace`/`TraceOn` in production |
| Low | Repeated `TheApplication()` calls | Cache in a local variable |

### Server and browser scripts

| Severity | Rule |
|----------|------|
| Medium | Use of `eval` |
| Medium | Swallowed exception (empty `catch`) |
| Medium | Large function (over 80 lines) |
| Medium | Very large script (over 500 lines) |
| Low | No error handling (no `try`) |
| Low | Unused variable |
| Low | Empty function |
| Low | Commented-out code |

### Browser scripts only

| Severity | Rule |
|----------|------|
| Low | `alert()` / `console.log()` left in code |

### Object level

| Severity | Rule |
|----------|------|
| Medium | Heavily scripted object (more than 15 scripts): consider declarative alternatives such as calculated fields, user properties, run-time events or workflows |

## How it works

1. The SIF is parsed as XML.
2. Any element with a `SCRIPT` attribute (or a script element with text content) is treated as a script. Elements whose tag contains `BROWSER` are analysed as browser scripts, all others as server scripts.
3. For each script, comments and string contents are masked so braces and keywords inside them do not cause false matches. Functions are located by brace matching, and the rules run per function.
4. Findings are mapped back to the original line numbers.

## Limitations

- The checks are regex and heuristic based, not a full eScript parser. Expect some false positives and misses, for example an object released in a different method. Treat findings as review prompts.
- The parser assumes the standard SIF layout with scripts in a `SCRIPT` attribute. If you see "0 scripts" for a file that has scripts, the export uses a different structure and the extraction logic (`script_of` in `sif_analyzer.py`) needs adjusting.
- Very large SIFs are parsed in a background thread, but filling the skeleton tree can still take a while.
- Drag and drop is not supported; use the Open button.

## Adding or tuning rules

All rules live in `analyze_script()` in `sif_analyzer.py`. Each rule calls `add(severity, rule_name, offset, suggestion)` inside the per-function loop. To add a rule, add a regex check in the relevant block (server-only, generic, or browser-only) and call `add(...)`. Severity must be `"HIGH"`, `"MEDIUM"` or `"LOW"`.
