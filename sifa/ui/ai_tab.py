"""AI tab."""
import os
import queue
import threading
import time
import tkinter as tk
import urllib.parse
import webbrowser
from tkinter import filedialog
from tkinter import messagebox
from tkinter import ttk

from ..ai.client import AIError, ai_call
from ..ai.prompts import build_prompt, est_tokens
from ..ai.settings import AI_PROVIDERS, AI_TASKS, save_ai_config
from ..ai.validate import extract_code_block, validate_ai_code
from ..analysis.fixes import make_diff


class AITabMixin:
    """Part of App."""

    # ---- AI tab ----
    def _ai_tab(self):
        cfg = self.ai_cfg
        ppw = ttk.PanedWindow(self.tab_ai, orient="vertical"); ppw.pack(fill="both", expand=True)
        P, bottom = ttk.Frame(ppw), ttk.Frame(ppw)          # settings on top, prompt/response below (drag the divider)
        ppw.add(P, weight=0); ppw.add(bottom, weight=1)
        names = list(AI_PROVIDERS)
        self.ai_provider = tk.StringVar(value=cfg.get("provider") if cfg.get("provider") in AI_PROVIDERS else names[0])
        self.ai_model, self.ai_base, self.ai_extra, self.ai_maxtok, self.ai_key = (tk.StringVar() for _ in range(5))
        self.ai_mode = tk.StringVar(value=cfg.get("mode", "api"))
        self.ai_task = tk.StringVar(value=cfg.get("task", "Review this script"))
        self.ai_instr = tk.StringVar()
        self._ai_prev = self.ai_provider.get()

        box = ttk.LabelFrame(P, text=" AI provider ", padding=6); box.pack(fill="x", padx=6, pady=(6, 2))
        ttk.Label(box, text="Provider").grid(row=0, column=0, sticky="w")
        pcb = ttk.Combobox(box, textvariable=self.ai_provider, values=names, width=34, state="readonly")
        pcb.grid(row=0, column=1, sticky="w", padx=4)
        pcb.bind("<<ComboboxSelected>>", self._ai_provider_changed)
        ttk.Label(box, text="Model / deployment").grid(row=0, column=2, sticky="e", padx=(12, 4))
        self.ai_model_cb = ttk.Combobox(box, textvariable=self.ai_model, width=22); self.ai_model_cb.grid(row=0, column=3, sticky="w")
        ttk.Label(box, text="Endpoint / base URL").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(box, textvariable=self.ai_base, width=40).grid(row=1, column=1, sticky="w", padx=4)
        ttk.Label(box, text="API version").grid(row=1, column=2, sticky="e", padx=(12, 4))
        self.ai_extra_entry = ttk.Entry(box, textvariable=self.ai_extra, width=12); self.ai_extra_entry.grid(row=1, column=3, sticky="w")
        ttk.Label(box, text="Max output tokens").grid(row=2, column=2, sticky="e", padx=(12, 4))
        ttk.Entry(box, textvariable=self.ai_maxtok, width=8).grid(row=2, column=3, sticky="w")
        ttk.Label(box, text="API key / token").grid(row=2, column=0, sticky="w")
        ttk.Entry(box, textvariable=self.ai_key, show="*", width=40).grid(row=2, column=1, sticky="w", padx=4)
        self.ai_hint = ttk.Label(box, foreground="#555", wraplength=self.px(760), justify="left")
        self.ai_hint.grid(row=3, column=0, columnspan=4, sticky="w", pady=(2, 0))
        mf = ttk.Frame(box); mf.grid(row=4, column=0, columnspan=4, sticky="w", pady=(4, 0))
        ttk.Radiobutton(mf, text="Call the API from this tool", variable=self.ai_mode, value="api").pack(side="left")
        ttk.Radiobutton(mf, text="Copy the prompt and use the chat website (no key needed)", variable=self.ai_mode, value="copy").pack(side="left", padx=16)
        ttk.Label(box, text="Keys are used for this session only and are never saved.", foreground="#555").grid(row=5, column=0, columnspan=4, sticky="w")

        tf = ttk.LabelFrame(P, text=" Task ", padding=6); tf.pack(fill="x", padx=6, pady=2)
        ttk.Label(tf, text="Task").grid(row=0, column=0, sticky="w")
        ttk.Combobox(tf, textvariable=self.ai_task, values=list(AI_TASKS), width=26, state="readonly").grid(row=0, column=1, sticky="w", padx=4)
        self.ai_target = ttk.Label(tf, text="Target: none selected", foreground="#1d4ed8")
        self.ai_target.grid(row=0, column=2, sticky="w", padx=12)
        ttk.Button(tf, text="Use current script", command=self.ai_use_current).grid(row=0, column=3, sticky="w")
        ttk.Label(tf, text="Extra instruction / question").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(tf, textvariable=self.ai_instr).grid(row=1, column=1, columnspan=4, sticky="we", padx=4)
        tf.columnconfigure(4, weight=1)
        of = ttk.Frame(tf); of.grid(row=2, column=0, columnspan=5, sticky="w")
        self.ai_opt = {}
        for key, text, default in (("findings", "Findings", True), ("metrics", "Metrics", False), ("deps", "Dependencies", True),
                                   ("fields", "Object fields", False), ("related", "Related service scripts", False),
                                   ("redact", "Redact credentials", True)):
            self.ai_opt[key] = tk.BooleanVar(value=cfg.get("opts", {}).get(key, default))
            ttk.Checkbutton(of, text=text, variable=self.ai_opt[key]).pack(side="left", padx=(0, 10))
        ttk.Label(tf, text="Team standards (optional, saved)").grid(row=3, column=0, sticky="nw", pady=(4, 0))
        self.ai_standards = tk.Text(tf, height=2, width=90, wrap="word", font=("TkDefaultFont", 9))
        self.ai_standards.grid(row=3, column=1, columnspan=4, sticky="we", padx=4, pady=(4, 0))
        self.ai_standards.insert("1.0", cfg.get("standards", ""))

        bf = ttk.Frame(P, padding=(6, 4)); bf.pack(fill="x")
        for text, cmd in (("Build prompt", self.ai_build), ("Send to AI", self.ai_send), ("Copy prompt", self.ai_copy),
                          ("Open chat site", self.ai_open_site), ("Save prompt...", self.ai_save_prompt)):
            b = ttk.Button(bf, text=text, command=cmd); b.pack(side="left", padx=(0, 6))
            if text == "Send to AI":
                self.ai_send_btn = b
        ttk.Button(bf, text="Export AI bundle...", command=self.export_bundle).pack(side="right")
        self.ai_progress = ttk.Progressbar(bf, mode="indeterminate", length=self.px(110)); self.ai_progress.pack(side="right", padx=8)
        self.ai_status = tk.StringVar(value="Pick a script, choose a task, then Build prompt. Nothing is sent until you press Send.")
        ttk.Label(P, textvariable=self.ai_status, foreground="#555", padding=(8, 0), wraplength=self.px(1000)).pack(fill="x")

        self.ai_nb = ttk.Notebook(bottom); self.ai_nb.pack(fill="both", expand=True, padx=6, pady=4)
        self.ai_tabs = {}
        for name in ("Prompt", "System instructions", "Response"):
            f = ttk.Frame(self.ai_nb); self.ai_nb.add(f, text=name)
            if name == "Response":
                rb = ttk.Frame(f, padding=(0, 3)); rb.pack(side="bottom", fill="x")
                ttk.Button(rb, text="Validate code & preview fix", command=self.ai_validate).pack(side="left")
                ttk.Button(rb, text="Copy response", command=self.ai_copy_response).pack(side="left", padx=6)
                ttk.Button(rb, text="Clear", command=lambda: self._put(self.ai_resp, "")).pack(side="left")
                ttk.Label(rb, foreground="#555", text="  Using a chat website? Paste its answer here, then validate.").pack(side="left")
            t = tk.Text(f, wrap="word", font=("Consolas", 10), undo=True)
            sb = ttk.Scrollbar(f, command=t.yview); t.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y"); t.pack(fill="both", expand=True)
            self.ai_tabs[name] = (f, t)
        self.ai_prompt, self.ai_system, self.ai_resp = (self.ai_tabs[n][1] for n in ("Prompt", "System instructions", "Response"))
        self.nb.bind("<<NotebookTabChanged>>", self._on_tab_changed)
        self._ai_load_provider()

    def _put(self, widget, text):
        widget.delete("1.0", "end"); widget.insert("1.0", text)

    def _on_tab_changed(self, _e=None):
        if self.model and self.nb.select() == str(self.tab_ai) and self.ai_sid is None and self.cur_script is not None:
            self.ai_set_target(self.cur_script)

    def _ai_store(self, name):
        self.ai_cfg.setdefault("providers", {})[name] = dict(
            model=self.ai_model.get(), base=self.ai_base.get(), extra=self.ai_extra.get(), maxtok=self.ai_maxtok.get())

    def _ai_load_provider(self):
        name = self.ai_provider.get()
        pr, sv = AI_PROVIDERS[name], self.ai_cfg.get("providers", {}).get(name, {})
        self.ai_model_cb.configure(values=pr["models"])
        self.ai_model.set(sv.get("model", pr["models"][0] if pr["models"] else ""))
        base = sv.get("base", pr["base"])
        if pr["kind"] == "azure" and not base:
            base = os.environ.get("AZURE_OPENAI_ENDPOINT", "")
        self.ai_base.set(base); self.ai_extra.set(sv.get("extra", pr["extra"])); self.ai_maxtok.set(str(sv.get("maxtok", 8000)))
        self.ai_key.set("")
        self.ai_hint.config(text=pr["note"] + ("  The key can also come from the environment variable %s." % pr["env"] if pr["env"] else ""))
        self.ai_extra_entry.configure(state="normal" if pr["kind"] == "azure" else "disabled")
        self._ai_prev = name

    def _ai_provider_changed(self, _e=None):
        self._ai_store(self._ai_prev)
        self._ai_load_provider()

    def _ai_save(self):
        self._ai_store(self.ai_provider.get())
        self.ai_cfg.update(provider=self.ai_provider.get(), mode=self.ai_mode.get(), task=self.ai_task.get(),
                           standards=self.ai_standards.get("1.0", "end").strip(),
                           opts={k: v.get() for k, v in self.ai_opt.items()})
        save_ai_config(self.ai_cfg)

    def on_close(self):
        self._ai_save()
        self.root.destroy()

    def ai_set_target(self, sid, switch=False):
        self.ai_sid = sid
        s = self.model.scripts[sid]
        self.ai_target.config(text="Target: %s > %s" % (s["owner"], s["name"]))
        if switch:
            self.nb.select(self.tab_ai)

    def ai_use_current(self):
        if not self.model or self.cur_script is None:
            messagebox.showinfo("No script selected", "Open a script first: click one in the Skeleton, or double-click a finding."); return
        self.ai_set_target(self.cur_script)

    def ai_from_script(self):
        self.ai_use_current()
        if self.ai_sid is not None:
            self.nb.select(self.tab_ai)

    def _ai_opts(self):
        return {k: v.get() for k, v in self.ai_opt.items()}

    def ai_build(self):
        if not self.model:
            self.ai_status.set("Open a SIF file first."); return False
        try:
            system, user = build_prompt(self.model, self.ai_task.get(), self.ai_sid, self.ai_instr.get(), self._ai_opts(),
                                        self.ai_standards.get("1.0", "end"))
        except ValueError as ex:
            messagebox.showinfo("Cannot build the prompt", str(ex)); return False
        self._put(self.ai_system, system); self._put(self.ai_prompt, user)
        self.ai_nb.select(self.ai_tabs["Prompt"][0])
        self.ai_status.set("Prompt ready: %s characters (about %s tokens). Edit it if you like, then Send, or Copy it for a chat website."
                           % (format(len(system) + len(user), ","), format(est_tokens(system + user), ",")))
        self._ai_save()
        return True

    def _ai_texts(self):
        if not self.ai_prompt.get("1.0", "end").strip() and not self.ai_build():
            return None
        return self.ai_system.get("1.0", "end").strip(), self.ai_prompt.get("1.0", "end").strip()

    def ai_copy(self):
        t = self._ai_texts()
        if not t:
            return
        combined = "[INSTRUCTIONS]\n%s\n\n[TASK]\n%s" % t
        self.root.clipboard_clear(); self.root.clipboard_append(combined)
        msg = "Copied %s characters. Paste it into the chat, then paste the answer into the Response tab." % format(len(combined), ",")
        if len(combined) > 30000:
            msg += " The prompt is long: if the chat box rejects it, untick some context options or attach the AI bundle zip instead."
        self.ai_status.set(msg)
        self._ai_save()

    def ai_open_site(self):
        site = AI_PROVIDERS[self.ai_provider.get()]["site"]
        if site:
            webbrowser.open(site)
        else:
            self.ai_status.set("This provider has no website to open.")

    def ai_save_prompt(self):
        t = self._ai_texts()
        if not t:
            return
        p = filedialog.asksaveasfilename(defaultextension=".md", initialfile="sif_prompt.md", filetypes=[("Markdown", "*.md"), ("Text", "*.txt")])
        if p:
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("[INSTRUCTIONS]\n%s\n\n[TASK]\n%s\n" % t)
            self.ai_status.set("Prompt saved: %s" % p)

    def ai_send(self):
        if self.ai_mode.get() == "copy":
            self.ai_copy(); return
        t = self._ai_texts()
        if not t:
            return
        system, user = t
        name = self.ai_provider.get()
        pr = AI_PROVIDERS[name]
        key = self.ai_key.get().strip() or (os.environ.get(pr["env"], "") if pr["env"] else "")
        model, base = self.ai_model.get().strip(), self.ai_base.get().strip()
        if pr["kind"] != "m365" and not model:
            messagebox.showinfo("Model missing", "Enter the model name (or the deployment name for Azure)."); return
        if pr["env"] and not key:
            messagebox.showinfo("API key missing", "Paste your key into the API key field, or set the environment variable %s." % pr["env"]); return
        try:
            maxtok = int(self.ai_maxtok.get())
        except ValueError:
            maxtok = 8000
        if name not in self._ai_confirmed:
            host = urllib.parse.urlsplit(base).netloc or base
            if not messagebox.askokcancel("Send code to an AI service?", "This sends about %s characters of your repository code to:\n\n%s\n\n"
                                          "Check that your company policy allows it. Credentials are redacted only if 'Redact credentials' is ticked."
                                          "\n\nContinue?" % (format(len(system) + len(user), ","), host)):
                return
            self._ai_confirmed.add(name)
        self._ai_save()
        self.ai_send_btn.state(["disabled"]); self.ai_progress.start(12)
        self.ai_status.set("Waiting for %s ..." % name)
        extra, q, t0 = self.ai_extra.get().strip(), queue.Queue(), time.time()

        def work():
            try:
                q.put(("ok", ai_call(pr["kind"], base, key, model, system, user, maxtok, extra)))
            except AIError as ex:
                q.put(("err", str(ex)))
            except Exception as ex:  # noqa
                q.put(("err", "%s: %s" % (type(ex).__name__, ex)))
        threading.Thread(target=work, daemon=True).start()
        self.root.after(150, lambda: self._ai_poll(q, t0))

    def _ai_poll(self, q, t0):
        try:
            kind, val = q.get_nowait()
        except queue.Empty:
            self.root.after(150, lambda: self._ai_poll(q, t0)); return
        self.ai_progress.stop(); self.ai_send_btn.state(["!disabled"])
        self.ai_nb.select(self.ai_tabs["Response"][0])
        if kind == "err":
            self._put(self.ai_resp, "ERROR\n\n" + val)
            self.ai_status.set("The request failed. See the Response tab."); return
        text, note = val
        self._put(self.ai_resp, text)
        has_code = extract_code_block(text) is not None and self.ai_task.get() in ("Suggest a fix (rewrite)", "Custom instruction")
        self.ai_status.set("Answer received in %.1fs (%s)." % (time.time() - t0, note) +
                           ("  A code block was found: click 'Validate code & preview fix'." if has_code else ""))

    def ai_copy_response(self):
        self.root.clipboard_clear(); self.root.clipboard_append(self.ai_resp.get("1.0", "end").strip())
        self.ai_status.set("Response copied.")

    def ai_validate(self):
        if not self.model:
            return
        code = extract_code_block(self.ai_resp.get("1.0", "end"))
        if not code:
            messagebox.showinfo("No code found", "The response has no code block. Ask for a rewrite (task 'Suggest a fix') or paste the code block into the Response tab."); return
        if self.ai_sid is None:
            messagebox.showinfo("Pick the target script", "Choose which script this code replaces (click 'Use current script')."); return
        s = self.model.scripts[self.ai_sid]
        self.show_ai_diff(self.ai_sid, validate_ai_code(s["base"] or s["raw"], code, s["browser"], s["scope"]))

    def show_ai_diff(self, sid, res):
        s = self.model.scripts[sid]
        base = s["base"] or s["raw"]
        win = tk.Toplevel(self.root)
        win.title("AI suggestion: %s > %s" % (s["owner"], s["name"]))
        win.geometry("%dx%d" % (self.px(1000), self.px(680))); win.transient(self.root)
        lines = ["Rule findings: %d before, %d after     Max complexity: %d before, %d after" % (res["before"], res["after"], res["cc_before"], res["cc_after"])]
        lines += ["ERROR: " + e for e in res["errors"]] + ["Warning: " + w for w in res["warnings"]]
        if res["ok"] and not res["warnings"]:
            lines.append("The automatic checks found no problems. Still review the diff carefully.")
        ttk.Label(win, text="\n".join(lines), justify="left", wraplength=self.px(960), padding=8,
                  foreground="#b91c1c" if res["errors"] else ("#92400e" if res["warnings"] else "#14532d")).pack(fill="x")
        bar = ttk.Frame(win, padding=8); bar.pack(side="bottom", fill="x")

        def add():
            self.ai_fixes[sid] = res["code"]
            self.fix_state[(sid, "ai")] = True
            self.refresh_fixes()
            win.destroy()
            self.nb.select(self.tab_fix)
        ttk.Button(bar, text="Add to Fixes tab", command=add, state="normal" if res["ok"] else "disabled").pack(side="left")
        ttk.Button(bar, text="Close", command=win.destroy).pack(side="left", padx=8)
        ttk.Label(bar, foreground="#555", text="Adding it only queues it; nothing is written until you export from the Fixes tab.").pack(side="left")
        txt = tk.Text(win, font=("Consolas", 10), wrap="none")
        sy = ttk.Scrollbar(win, command=txt.yview); sx = ttk.Scrollbar(win, orient="horizontal", command=txt.xview)
        txt.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        sx.pack(side="bottom", fill="x"); sy.pack(side="right", fill="y"); txt.pack(fill="both", expand=True)
        txt.tag_configure("add", background="#dcfce7"); txt.tag_configure("del", background="#fee2e2"); txt.tag_configure("hdr", foreground="#6b7280")
        for line in (make_diff(base, res["code"]) if res["code"] else "No code to compare.").split("\n"):
            tag = "add" if line.startswith("+") and not line.startswith("+++") else "del" if line.startswith("-") and not line.startswith("---") \
                else "hdr" if line.startswith(("@@", "+++", "---")) else ""
            txt.insert("end", line + "\n", tag)
        txt.configure(state="disabled")
        self.apply_theme(win)

    def ctx_ai(self):
        node = self.ctx_node
        if node and node["script"] is not None:
            self.ai_set_target(node["script"], switch=True)
        else:
            self.status.set("Select a script node (marked with >) to ask AI about it.")
