# Siebel SIF Analyzer

A desktop tool that opens a Siebel Archive (`.sif`) file, shows the object skeleton, and runs static analysis on the embedded eScript to suggest optimizations.

## Project layout

| Path | Purpose |
|------|---------|
| `sif_analyzer.py` | Entry point |
| `sifa/` | The application package (no third-party dependencies) |
| `sifa/sif/` | Load SIF files and export fixed ones |
| `sifa/escript/` | eScript parsing and formatting |
| `sifa/analysis/` | Rules, auto-fixes, metrics, dependencies and `(declarations)` scope |
| `sifa/model/` | In-memory model, dependency graph and missing objects |
| `sifa/reports/` | HTML/CSV reports, graph export and AI bundle |
| `sifa/ai/` | AI providers, prompts and code validation |
| `sifa/ui/` | Tkinter interface |
| `tests/` | Unit tests |
| `build_exe.bat` | Builds a standalone Windows executable with PyInstaller |

## Workflow checks

Workflow processes in the SIF are checked for Auto Persist, missing error handling, data or service steps inside loops, unreachable steps, back-to-back updates, possibly unused process properties and very large processes. These are design-time hints only; use SARM or component logs to confirm what is actually slow.

## Requirements

- Python 3.9+ (the python.org installer includes Tkinter)
- PyInstaller, only if you want an executable (installed by `build_exe.bat`)

## Running

```bash
python sif_analyzer.py                # opens the UI
python sif_analyzer.py my_file.sif    # opens the UI and loads the file
python sif_analyzer.py my_file.sif --cli   # headless: prints findings to the console
python sif_analyzer.py my_file.sif --raw   # start with code formatting turned off (also works with --cli)
python sif_analyzer.py my_file.sif --gaps [report.csv|.md|.json]   # list objects you still need to export
```

## Running the tests

```bash
python -m unittest discover -s tests -v
```

## Building the executable

On Windows, double-click `build_exe.bat`. The result is `dist\SiebelSIFAnalyzer.exe`.
Generated `build/` and `dist/` folders are excluded from Git; rebuild them locally as needed.

On macOS or Linux, run the equivalent command (the executable is built for the OS you build on):

```bash
pip install pyinstaller
pyinstaller --onefile --windowed --name SiebelSIFAnalyzer sif_analyzer.py
```

## Using the app

1. Click **Open SIF file...** (or press `Ctrl+O`) and choose a `.sif` file.
2. Browse the **Skeleton** on the left. Each node shows its issue count, colored by worst severity. Drag the divider to resize the panel; use the horizontal scrollbar to read long names. Selecting a script node opens it in the Script tab.
3. Use the tabs on the right:
   - **Summary**: totals by severity, top rules, most affected objects, largest scripts.
   - **Findings**: sortable table. Filter by severity or free text. Select a row to read the full guidance (what was found, why it matters, how to fix it, a before/after example and whether an auto-fix exists); double-click to jump to the code. The split between the table and the guidance can be dragged.
   - **AI**: ask Claude, ChatGPT or Copilot about a script, and export an AI-ready bundle (see below).
   - **Fixes**: automatic fixes with diff preview and export (see below).
   - **Metrics**: complexity and maintainability for every function (see below).
   - **Dependencies**: call graph and dependency explorer (see below).
   - **Missing objects**: objects the scripts or configuration refer to that are not in the SIF. You can hide likely-standard ones, copy a Siebel Tools query or export the list.
   - **Search**: global search across all scripts and object names/attributes (see below).
   - **Script**: formatted eScript with syntax colouring and line numbers. Lines with findings are highlighted by severity (red = High, orange = Medium, blue = Low), with a matching coloured marker in the line-number gutter. An **issue list** below the code lets you jump to each problem line; clicking any line shows its suggestions.
   - **Details**: attributes and child counts of the selected skeleton node.
4. Click **Export report...** to save the findings as HTML (includes the metrics and dependency tables) or CSV.
5. Press `Ctrl+F` to jump to **Search**. Right-click any object in the skeleton for **Find usages in scripts** and **Show in Dependencies**.

## AI-ready bundle

**Export AI bundle...** (toolbar or AI tab) writes a folder, and optionally a `.zip`, that any AI tool can work with far better than a raw SIF:

| File | Purpose |
|------|---------|
| `scripts/<project>/<Type>__<Object>/<Script>.js` | One clean, formatted file per script (line numbers match the findings) |
| `manifest.json`, `scripts_index.csv` | Index of every script and object |
| `chunks.jsonl` | One JSON record per function with text, object, line range, services used and findings. Feed this to a search/embedding (RAG) pipeline |
| `findings/findings.json`, `.csv` | Findings with severity, rule, line, message and how to fix |
| `metrics/functions.csv` | Lines of code, complexity, nesting, maintainability per function |
| `graph/dependencies.json`, `.csv`, `.mmd` | Who uses whom, including circular services |
| `objects/*.json` | Object definitions (attributes and child elements such as fields) |
| `ALL_SCRIPTS_part*.md` | Every script in a few large Markdown files, for chat tools that accept only a few attachments |
| `AI_INSTRUCTIONS.md`, `CLAUDE.md`, `AGENTS.md`, `.github/copilot-instructions.md` | The same instructions under the names Claude Code, ChatGPT/Codex agents and GitHub Copilot look for: Siebel eScript conventions, how to navigate the bundle, how to answer, and your team standards |

Options: redact passwords/secrets/tokens (on by default), create a zip, include object definitions. Command line: `python sif_analyzer.py file.sif --bundle OUTPUT_DIR [--no-redact] [--no-zip]`.

## AI tab (Claude, ChatGPT, Copilot)

Pick a script (Skeleton, Findings, or **Ask AI about this script** in the Script tab or the skeleton's right-click menu), choose a task, and press **Build prompt**. The exact text that will be sent is shown and can be edited before sending.

Tasks: **Explain** the script, **Review** it (the automated findings are included as leads so the AI can confirm or reject them), **Suggest a fix (rewrite)**, **Document** it, **Ask the repository** (a question answered from the best-matching scripts plus an object overview), or a **Custom instruction**.

Context options: findings, metrics, dependencies, object fields, related service scripts, and **Redact credentials**. A **Team standards** box (saved) is added to the instructions so answers follow your conventions.

Two ways to use each vendor:

- **Call the API** from the tool. The first send to a provider in a session asks you to confirm what is being sent and where.
- **Copy the prompt** and use the vendor's chat website (no key needed). Use **Open chat site**, paste, then paste the answer into the Response tab.

| Provider | How it connects |
|----------|-----------------|
| Claude (Anthropic API) | Messages API at `https://api.anthropic.com` with an API key |
| ChatGPT (OpenAI API) | Chat Completions at `https://api.openai.com/v1` with an API key |
| Copilot (Azure OpenAI deployment) | Your Azure OpenAI/Foundry resource: base URL `https://NAME.openai.azure.com`, the **deployment name** as the model, an API version (default 2024-06-01), `api-key` header (a pasted `Bearer ...` token also works) |
| Microsoft 365 Copilot (Graph API, beta) | The Microsoft 365 Copilot Chat API (`graph.microsoft.com/beta`). Needs a delegated Graph access token for a work or school account with the required permissions. Beta: may change and is not supported for production by Microsoft. It can use your organisation's data, so check your policy |
| Custom (OpenAI-compatible) | A local model server or company gateway that speaks the OpenAI chat format |

Model names change often: the model box is editable, so type the one your account has. Keys can be pasted for the session or read from environment variables (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `AZURE_OPENAI_API_KEY`, `AZURE_OPENAI_ENDPOINT`, `GRAPH_ACCESS_TOKEN`). **Keys are never written to disk**; only non-secret settings (provider, model, URL, standards) are saved to `~/.sif_analyzer_ai.json`.

For GitHub Copilot and the consumer Copilot/ChatGPT/Claude websites there is no general API, so use **Copy the prompt**, or open the exported bundle in VS Code, where Copilot reads `.github/copilot-instructions.md`.

**Checking AI-written code.** After a "Suggest a fix" answer, press **Validate code & preview fix**. The tool extracts the code block and checks it before it can go anywhere: balanced braces, every original function still present (event handler names must not change), not truncated, no placeholder text such as "...unchanged...", no ES6 syntax that eScript lacks. It shows rule findings and complexity before and after plus a diff. Only if there are no errors can you **Add to Fixes tab**, where it appears as "AI-suggested rewrite" next to the automatic fixes and is exported through the same import-safe SIF patcher. Nothing is written until you export, and AI output should always be reviewed and tested in a non-production repository: AI can invent Siebel methods that do not exist.

## Guidance and automatic fixes

Every finding comes with guidance: **what was found**, **why it matters**, **how to fix it** and a **before/after eScript example**. The CSV and HTML reports include a "How to fix" column.

The **Fixes** tab goes further and generates the corrected code for the changes that are safe to automate:

| Fix | What it does |
|-----|--------------|
| Release objects in a finally block | Wraps the function body in `try { ... } finally { x = null; }` for every BusObject/BusComp/Service/PropertySet variable that is never released (reverse order). If a `finally` already exists the releases are added to it; a `try` without `finally` is left for a human. |
| Add ClearToQuery before search specs | Inserts `bc.ClearToQuery();` before the first search/sort/view-mode/query call on that BusComp |
| Move ActivateField before ExecuteQuery | Moves literal `ActivateField("...")` statements above the query |
| Use ForwardOnly instead of ForwardBackward | Only when the function never calls `PreviousRecord`/`LastRecord` |
| Remove debug trace calls | Removes `TheApplication().Trace(...)` statements |
| Remove unused variables | Removes `var x;` or `var x = <literal>;` that is never used (initialisers with calls are never removed because they may have side effects) |

How to use it:

1. Open the **Fixes** tab. Each row is one fix for one script. Click a row to see its diff (removed lines red, added lines green).
2. Untick (click the Apply column or press Space) anything you do not want.
3. **Export fixed SIF...** writes a **new** SIF with the fixed scripts (the original file is never modified, and the app refuses to overwrite it). **Export fixed scripts...** writes one `.js` file per fixed script instead. A dialog reports rule findings before and after.

   **How the SIF export stays import-safe:** the file is *not* re-serialised through an XML library (that rewrites the XML declaration, quoting, entities and empty-tag style, drops comments and DOCTYPE, and can make Siebel's stricter importer reject the file). Instead the original text is patched in place: only the `SCRIPT="..."` value of each fixed script is replaced, and every other byte (declaration, comments, DOCTYPE, line endings, attribute order and quoting, encoding and BOM) stays identical. The new value is escaped the way your own file escapes script values (for example `&#xA;` versus `&#10;` versus `&#13;&#10;` for line breaks, and whether `>` is written as `&gt;`). Before anything is saved, the patched file is re-parsed and compared element by element with the original; if anything other than the intended script values differs, nothing is written and an error explains why.
4. Tick **Also write formatted code for scripts that have no fixes** if you want every script in the new SIF to be formatted.

Safety rules the fixer follows:

- It never edits a statement that is the body of a brace-less `if`/`for`/`while`/`else`, because removing or inserting a statement there would change what the condition controls.
- After fixing, the code is re-formatted and checked for balanced braces/brackets/parentheses. If the check fails, the fix is skipped and listed as "could not be fixed safely".
- Script line breaks in the exported SIF follow the style your file already uses (see above). Scripts stored as element text rather than in a `SCRIPT` attribute are skipped and reported.
- Fixes change code behaviour in small ways (for example objects are now released in `finally`). Always review the diff and test in a non-production repository before importing.

Items that need a human decision (leading wildcards, queries in loops, hard-coded IDs or credentials, complexity, circular dependencies) are explained in the Findings tab but not auto-fixed.

## Variables in `(declarations)`

Variables in an object's `(declarations)` section are shared by the other scripts on that object. Server and browser scripts are handled separately.

- A declared variable counts as used if any script on the object refers to it.
- One that no script uses is reported as **Unused declaration**. Auto-fix never removes it.
- A shared object that a function does not release is reported as **Shared object not released** (Low) and is not set to `null` automatically.
- A local variable or parameter with the same name follows the normal rules.
- AI prompts list the shared names, and validation rejects an AI rewrite that removes a declaration.

Sharing is tracked within one object only. Application-level declarations used by scripts on other objects are not resolved.

## Metrics tab (complexity and maintainability)

One row per function, sortable by any column, filterable by text and grade. Double-click a row to open the function.

| Metric | Meaning |
|--------|---------|
| LOC | Lines of code, excluding blank lines and comments |
| CC | Cyclomatic complexity: 1 + `if`, `for`, `while`, `case`, `catch`, `&&`, `||`, `?` |
| Nesting | Deepest block level inside the function |
| Params | Number of parameters |
| MI | Maintainability index 0-100, from Halstead volume, CC and LOC |
| Grade | Worst of: MI (Poor < 10, Moderate < 20), CC (Poor > 25, Moderate > 15), nesting (Moderate > 4) |

Poor and Moderate rows are shaded. Thresholds also raise findings: *Very high cyclomatic complexity* (CC > 25), *High cyclomatic complexity* (CC > 15), *Deep nesting* (> 4), *Too many parameters* (> 5) and *Low maintainability index* (MI < 10 with more than 30 lines). The Summary tab lists the most complex functions.

## Dependencies tab (call graph and dependency view)

The tool builds an object-level dependency graph from two sources:

- **Scripts:** `GetService("X")` and `svc.InvokeMethod("M", ...)` (calls a Business Service), `GetBusObject("X")`, `GetBusComp("X")`, and workflows started through a `ProcessName` property.
- **Configuration:** references such as an applet's `BUSINESS_COMPONENT`, a view's `BUSINESS_OBJECT`, a business object component's `BUSINESS_COMPONENT`, and link parent/child components.

Use it like this:

- The **left list** shows every object with how many objects it uses and how many use it. Filter by text or type, or tick **Unreferenced only** to find objects nothing uses (for example candidate dead Business Services). Grey rows are referenced but not defined in this SIF (external); red rows are in a circular dependency.
- Select an object to see a **graph**: what uses it on the left, what it uses on the right. Click any box to move to that object. Dashed boxes are external.
- The **Uses** and **Used by** lists show each reference with the script and line. Double-click a row to open the code. Calls between functions inside the same object (for example `Helper()` called from another function) appear in the Uses list as "calls function".
- The header line shows **impact**: how many objects depend on this one, directly and transitively, so you can see what a change may affect.
- **Circular service dependencies** (Service A calls B calls A) are detected and also raised as a finding.
- **Find in scripts** jumps to Search for the selected object's name. **Export graph...** saves the whole graph as a CSV edge list, Graphviz DOT file or Mermaid diagram.

## Search tab (global search)

Search every script (as displayed, so line numbers match the Script tab) and/or object names and attributes.

- Options: **Match case**, **Whole word**, **Regex**, **Skip comments**. Scope: Scripts, Names & attributes, or Both.
- Press Enter or click Search. Results are sortable; double-click one to open the script at that line with the match highlighted, or to select the object in the skeleton.
- Results are capped at 5,000; refine the search if you reach the cap.

## Code formatting

SIF files usually store eScript unformatted (inconsistent indentation, long lines, whole statements on one line). By default the app re-formats every script before showing it:

- consistent 4-space indentation, one statement per line, `if / else / try / catch / finally / switch / case` layout, spacing around operators, blank lines preserved
- comments are kept and laid out cleanly:
  - `//` comments stay where they were: own-line comments stay on their own line, trailing comments stay at the end of the code line (two spaces before them), including after `{`, `else` and `case x:`
  - `/* ... */` blocks keep their internal layout (JSDoc-style `*` lines are aligned, plain text blocks keep their relative indentation) and are re-indented to the surrounding code
  - an unterminated `/*` is treated as a comment to the end of the script instead of being mangled
- the **Format code** checkbox in the toolbar switches formatting on or off; the analysis re-runs automatically

Important points:

- **Line numbers in findings and exported reports refer to the formatted code**, so what you see in the Script tab matches what the report says. If you turn formatting off, line numbers refer to the original text.
- The formatter is dependency-free and token based. After formatting, it verifies that the token stream is identical to the original; if not (for example, an unusual construct it cannot handle), it silently keeps the original text for that script and the Script tab header says "original (could not format)".
- Formatting only changes whitespace. It never edits the SIF file itself.
- Raw line breaks and tabs inside the `SCRIPT="..."` attribute are preserved when the SIF is loaded. (A plain XML parser would turn them into spaces, which makes everything after a `//` comment look like one giant comment.)

## Rules checked

### Server scripts

| Severity | Rule | Why it matters |
|----------|------|----------------|
| High | Object not released | BO/BC/Service/PropertySet not set to `null` leaks memory in the Object Manager |
| High | Heavy call inside loop | `ExecuteQuery`, `GetBusObject`, `GetService` in a loop multiplies database round trips |
| High | Leading wildcard in search | `*abc` or `%abc` prevents index use and forces a full scan |
| High | Hard-coded credential | Passwords embedded in scripts |
| High | OS command execution | `Clib.system`, `Clib.exec*`, `Clib.popen` |
| High | `ClearToQuery` after a search spec | The criteria are wiped before the query runs |
| Medium | Missing `ClearToQuery` | Stale search criteria can leak into the next query |
| Medium | `ActivateField` after `ExecuteQuery` | Has no effect once the query has run |
| Medium | Hard-coded Row ID | Row IDs differ across environments |
| Low | `ForwardBackward` not needed | `ForwardOnly` is cheaper |
| Low | `CountRecords` usage | Can be expensive on large result sets |
| Low | Many `SetSearchSpec` calls | Consider one `SetSearchExpr` |
| Low | Concatenated search spec | Unescaped quotes can break or inject into queries |
| Low | Debug trace left in code | Remove `Trace`/`TraceOn` in production |
| Low | Repeated `TheApplication()` calls | Cache in a local variable |
| Low | Shared object not released | A `(declarations)` object may be kept on purpose; review it |
| High | Record loop without `NextRecord` | The loop may never end |
| High | No record check after query | Fields are used without testing for a record |
| High | Recursive write event | `this.WriteRecord` inside a write event |
| Medium | Undeclared variable | Assigned without any `var` statement |
| Medium | Missing `WriteRecord` | Changes are not saved in the same function |
| Medium | PreInvoke return value | A path may not return `ContinueOperation` or `CancelOperation` |
| Medium | Query on UI business component | Can move the user's current record |
| Medium | `AllView` visibility | Can bypass data access restrictions |
| Low | Field not activated | `GetFieldValue` without `ActivateField` |
| Low | Untyped Siebel object | Untyped variables miss ST engine benefits |
| Low | Release order | Parent object released before its child |

### Server and browser scripts

| Severity | Rule |
|----------|------|
| Medium | Use of `eval` |
| Medium | Swallowed exception (empty `catch`) |
| Medium | Large function (over 80 lines) |
| Medium | Very large script (over 500 lines) |
| Low | No error handling (no `try`) |
| Low | Unused variable |
| Low | Unused declaration |
| Low | Empty function |
| Low | Commented-out code |
| High | Return inside `finally` |
| Medium | Variable used before declaration |
| Medium | Hard-coded environment value |

### Browser scripts only

| Severity | Rule |
|----------|------|
| Low | `alert()` / `console.log()` left in code |

### Metrics-based

| Severity | Rule |
|----------|------|
| High | Very high cyclomatic complexity (CC > 25) |
| Medium | High cyclomatic complexity (CC > 15), deep nesting (> 4), low maintainability index |
| Low | Too many parameters (> 5) |

### Object level

| Severity | Rule |
|----------|------|
| Medium | Heavily scripted object (more than 15 scripts): consider declarative alternatives such as calculated fields, user properties, run-time events or workflows |
| Medium | Circular service dependency (Business Services that call each other in a cycle) |
| Medium | Field not found on business component (when the component is in the SIF) |

## Display / blurry text

On Windows the app declares itself DPI-aware at start-up and scales its window, row heights and column widths to your display scaling (125%, 150% and so on), so text stays sharp. This takes effect when the app is started, so rebuild the exe after updating. If text is still blurry on a multi-monitor setup with different scaling, drag the window fully onto one monitor and restart the app.

## How it works

1. The SIF is parsed as XML.
2. Any element with a `SCRIPT` attribute (or a script element with text content) is treated as a script. Elements whose tag contains `BROWSER` are analysed as browser scripts, all others as server scripts.
3. For each script, comments and string contents are masked so braces and keywords inside them do not cause false matches. Functions are located by brace matching, and the rules run per function.
4. Findings are mapped back to the original line numbers.

## Limitations

- The checks are regex and heuristic based, not a full eScript parser. Expect some false positives and misses, for example an object released in a different method. Treat findings as review prompts.
- The parser assumes the standard SIF layout with scripts in a `SCRIPT` attribute. If you see "0 scripts" for a file that has scripts, the export uses a different structure and the extraction logic (`script_of` in `sifa/sif/loader.py`) needs adjusting.
- Very large SIFs are parsed in a background thread, but filling the skeleton tree can still take a while.
- Drag and drop is not supported; use the Open button.
- Auto-fixes rely on the formatter's layout (one statement per line). A script the formatter cannot process safely is shown as "could not format" and gets no auto-fixes.
- The dependency graph is built from literal names in the code (`GetService("Name")`). Calls that use a variable or a concatenated name cannot be resolved. Only top-level repository objects (business components, services, applets, and so on) are tracked as graph nodes; function-level calls are only resolved inside the same object.
- Dependencies reflect what is in the SIF. Objects that exist elsewhere in the repository appear as external (dashed).

## Adding or tuning rules

Additional heuristic checks are in `sifa/analysis/rules_extra.py`; each yields `(severity, rule_name, offset, suggestion)`. Treat their findings as items to review.

Script rules live in `analyze_script()` in `sifa/analysis/rules.py`, and their guidance text in `sifa/analysis/rule_help.py`. Each rule calls `add(severity, rule_name, offset, suggestion)` inside the per-function loop. To add a rule, add a regex check in the relevant block (server-only, generic, or browser-only) and call `add(...)`. Severity must be `"HIGH"`, `"MEDIUM"` or `"LOW"`.
