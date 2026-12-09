"""A plain window over the engine. Find units, tick the ones you want, press go.

Tkinter, so there is nothing to install and nothing extra to package, and the
same code runs on Windows and Linux.

There is one choice on this window - whether to keep a debug log - and one list,
of the units found. Everything else the tool decides for itself: it tries the
passwords it knows and sets one over the unit's own control channel if none of
them work, it applies the deepest fix the build can manage, it restarts a unit
whose shell has stopped answering, and it keeps the unit's untouched flash beside
the program before it writes anything. None of that is a decision somebody
holding a conference-room appliance should have to make.

Everything slow happens on a worker thread, one per unit, so several boxes can
be done at once. Tk may only be touched from the thread that made it, so every
message from the engine is handed back through `after`.
"""
import os
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from ..engine import biosfix, discover, identify, job, log, state

TITLE = "Dolby Liberace"
TICK, UNTICK = "☑", "☐"


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(TITLE)
        self.geometry("980x620")
        self.minsize(760, 480)
        self.rows = {}          # host -> what discovery said
        self.chosen = set()     # hosts with their box ticked
        self.workers = {}       # host -> Thread
        self.q = queue.Queue()
        self.logfile = None
        self.logpath = state.logfile_path()
        self._build()
        log.add_listener(self._from_engine)
        self.after(100, self._drain)
        self.protocol("WM_DELETE_WINDOW", self._close)

    # ---- layout ---------------------------------------------------------
    def _build(self):
        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")

        self.find_btn = ttk.Button(top, text="Find units", command=self.on_find)
        self.find_btn.pack(side="left")

        self.go_btn = ttk.Button(top, text="Unlock", command=self.on_unlock,
                                 state="disabled")
        self.go_btn.pack(side="left", padx=(8, 0))

        self.debug = tk.BooleanVar(value=False)
        ttk.Checkbutton(top, text="Write a debug log", variable=self.debug,
                        command=self.on_debug).pack(side="left", padx=(20, 0))

        self.save_btn = ttk.Button(top, text="Save log...", command=self.on_save_log,
                                   state="disabled")
        self.save_btn.pack(side="right")

        cols = ("pick", "host", "model", "serial", "step")
        self.tree = ttk.Treeview(self, columns=cols, show="headings",
                                 selectmode="none", height=7)
        for c, w, t, anchor in (("pick", 34, "", "center"), ("host", 140, "Address", "w"),
                                ("model", 90, "Model", "w"), ("serial", 110, "Serial", "w"),
                                ("step", 560, "What it is doing", "w")):
            self.tree.heading(c, text=t, anchor=anchor)
            self.tree.column(c, width=w, anchor=anchor, stretch=(c == "step"))
        self.tree.bind("<Button-1>", self.on_click)
        self.tree.pack(fill="x", padx=8)

        self.status = ttk.Label(self, text="Press Find units.", padding=(8, 6))
        self.status.pack(fill="x")

        frame = ttk.Frame(self, padding=(8, 0, 8, 8))
        frame.pack(fill="both", expand=True)
        # wrapped, not clipped: there is no horizontal scrollbar, and a line
        # running off the right edge is a line nobody can read
        self.text = tk.Text(frame, wrap="word", height=14, font=("Consolas", 9))
        bar = ttk.Scrollbar(frame, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=bar.set, state="disabled")
        bar.pack(side="right", fill="y")
        self.text.pack(side="left", fill="both", expand=True)

    # ---- plumbing between threads ---------------------------------------
    def _from_engine(self, host, line):
        self.q.put(("log", host, line))

    def _drain(self):
        try:
            while True:
                kind, host, payload = self.q.get_nowait()
                if kind == "log":
                    self._append("%s%s" % (("[%s] " % host) if host else "", payload))
                elif kind == "step":
                    self._set(host, "step", payload)
                elif kind == "found":
                    self._add_row(payload)
                elif kind == "status":
                    self.status.configure(text=payload)
                elif kind == "done":
                    self._finished(host, payload)
        except queue.Empty:
            pass
        self.after(100, self._drain)

    def _append(self, line):
        self.text.configure(state="normal")
        self.text.insert("end", line.rstrip() + "\n")
        self.text.see("end")
        self.text.configure(state="disabled")

    def _add_row(self, res):
        host = res["host"]
        if host in self.rows:
            return
        self.rows[host] = res
        self.chosen.add(host)          # found means wanted, until unticked
        # A unit this tool has already unlocked says so itself, with no
        # credentials needed to ask it. Shown, never acted on: the unit stays
        # ticked. Pressing the button on one already done writes nothing to
        # the FLASH - the chip is read before anything is written - but it
        # does re-arm the USB one-shot, rewrite the mark and put the splash
        # screen back.
        mark = res.get("mark")
        doing = ("already unlocked %s" % identify.mark_date(mark)) if mark else "found"
        self.tree.insert("", "end", iid=host, values=(
            TICK, host, res.get("model") or "?", res.get("serial") or "?", doing))
        self._offer_unlock()

    def _offer_unlock(self):
        """Unlock is only pressable when nothing is running.

        Ticking an idle row, or a scan result arriving late, used to bring the
        button back in the middle of a run: pressing it started a second job
        for a unit already running, the per-unit lock refused it, the row said
        "stopped - see the log", and the window then thought nothing was
        running and closed without asking.
        """
        busy = bool(self.workers)
        self.go_btn.configure(
            state="normal" if (self.chosen and not busy) else "disabled")

    def _set(self, host, column, text):
        if host in self.rows:
            self.tree.set(host, column, text)

    def _finished(self, host, ok):
        if host:
            self._set(host, "step", "done" if ok else "stopped - see the log")
            self.workers.pop(host, None)
        if not self.workers:
            self.find_btn.configure(state="normal")
            if self.rows:
                self.go_btn.configure(state="normal")
            # Only when a UNIT finished. A search also ends in here, and it
            # queued "Finished." over the line that says what to do next -
            # both drained in the same 100 ms pass, so "1 unit found. Untick
            # any you want left alone, then press Unlock." was never on screen
            # long enough to read, on a window whose whole text is that line.
            if host:
                self.q.put(("status", None, "Finished."))

    # ---- the list -------------------------------------------------------
    def on_click(self, event):
        """Clicking the first column ticks or unticks that unit."""
        if self.tree.identify_region(event.x, event.y) != "cell":
            return
        if self.tree.identify_column(event.x) != "#1":
            return
        host = self.tree.identify_row(event.y)
        if not host or host in self.workers:
            return
        if host in self.chosen:
            self.chosen.discard(host)
            self.tree.set(host, "pick", UNTICK)
        else:
            self.chosen.add(host)
            self.tree.set(host, "pick", TICK)
        self._offer_unlock()

    # ---- actions --------------------------------------------------------
    def on_debug(self):
        log.VERBOSE = self.debug.get()
        if log.VERBOSE and self.logfile is None:
            self.logfile = log.open_log(self.logpath)
            log.set_combined(self.logfile)
            self.save_btn.configure(state="normal")
            self._append("debug log: %s" % self.logpath)
            self._append("it will contain each unit's CLI password and power user key")

    def on_find(self):
        self.find_btn.configure(state="disabled")
        self.go_btn.configure(state="disabled")
        self.status.configure(text="Looking for units...")

        def work():
            try:
                hubs = discover.scan(on_found=lambda r: self.q.put(("found", None, r)))
                if hubs:
                    self.q.put(("status", None,
                                "%d unit%s found. Untick any you want left alone, then "
                                "press Unlock." % (len(hubs),
                                                   "" if len(hubs) == 1 else "s")))
                else:
                    self.q.put(("status", None,
                                "No units found: a Voice Hub answers on port 22, 443 or "
                                "22333 and has a Dolby hardware address."))
                    # the sweep only covers the subnet the default route goes
                    # out of, so a unit behind a VPN or on another segment is
                    # reachable but not findable. Naming it by hand still works.
                    self.q.put(("log", None,
                                "if you know its address, run it by hand: "
                                "dolby-liberace unlock <address>"))
            except Exception as e:
                self.q.put(("status", None, "Search failed: %s" % e))
            finally:
                self.q.put(("done", None, True))

        threading.Thread(target=work, daemon=True).start()

    def on_unlock(self):
        hosts = [h for h in self.tree.get_children() if h in self.chosen]
        if not hosts:
            messagebox.showinfo(TITLE, "Tick at least one unit first.")
            return
        names = "\n".join("    %s   %s" % (h, self.rows[h].get("serial") or "")
                          for h in hosts)
        if not messagebox.askyesno(
                TITLE,
                "This rewrites the BIOS of:\n\n%s\n\nEach unit's own untouched flash is "
                "saved first, to\n%s\n\nGo ahead?" % (names, state.backups_dir())):
            return
        self.find_btn.configure(state="disabled")
        self.go_btn.configure(state="disabled")
        self.status.configure(text="Working on %d unit%s..."
                                   % (len(hosts), "" if len(hosts) == 1 else "s"))
        for h in hosts:
            t = threading.Thread(target=self._run_one, args=(h,), daemon=True)
            self.workers[h] = t
            t.start()

    def _run_one(self, host):
        log.bind(host, self.logfile)
        ok = False
        try:
            # the deepest fix this build can manage, which is the one that also
            # stops the setup password coming back after the coin cell dies
            # Options() already picks the deepest fix this build can manage
            opt = job.Options(yes=True, confirm=lambda q: True)
            j = job.Job(host, opt,
                        on_step=lambda h, name: self.q.put(("step", h, name)))
            ok = j.unlock()
        except Exception as e:
            # Through `log`, not straight into the pane's queue. The file
            # people are asked to send was the one place the reason a run
            # stopped never appeared.
            log.fail("stopped: %s: %s" % (e.__class__.__name__, e))
            import traceback
            log.debug(traceback.format_exc())
        finally:
            log.unbind()
            self.q.put(("done", host, ok))

    def on_save_log(self):
        if self.logfile is None:
            messagebox.showinfo(
                TITLE, "There is no debug log yet. Tick 'Write a debug log' and run it "
                       "again.")
            return
        if not messagebox.askyesno(
                TITLE,
                "The log is complete on purpose, which means it contains each unit's CLI "
                "password and its power user key.\n\nSave a copy anyway?"):
            return
        dest = filedialog.asksaveasfilename(
            title="Save the log", defaultextension=".log",
            initialfile="dolby-liberace-%s.log" % time.strftime("%Y%m%d-%H%M"),
            filetypes=[("Log files", "*.log"), ("All files", "*.*")])
        if not dest:
            return
        try:
            self.logfile.flush()
            with open(self.logpath, encoding="utf-8", errors="replace") as src:
                body = src.read()
            with open(dest, "w", encoding="utf-8", newline="\n") as out:
                out.write(body)
            messagebox.showinfo(TITLE, "Saved to\n%s" % dest)
        except OSError as e:
            messagebox.showerror(TITLE, "Could not save it: %s" % e)

    def _close(self):
        if self.workers:
            half = [h for h in self.workers if self._half_written(h)]
            if half:
                text = ("A unit is in the middle of a flash write that has to "
                        "finish:\n\n    %s\n\nClosing now leaves it that way. "
                        "Do NOT unplug or restart it - run this again and it "
                        "writes what is missing first.\n\nClose anyway?"
                        % ("\n    ".join(half)))
            else:
                text = ("A unit is still being worked on. Closing now could "
                        "leave it part way through - nothing is damaged by "
                        "that, but it will have to be run again.\n\nClose "
                        "anyway?")
            if not messagebox.askyesno(TITLE, text):
                return
        self.destroy()

    @staticmethod
    def _half_written(host):
        """What that unit is in the middle of, out of its own state file."""
        try:
            st = state.State(os.path.join(state.data_root(), "hubs"), host)
            what = st.get("unsafe_to_restart")
            return "%s - %s" % (host, what) if what else None
        except Exception:
            return None


def main(argv=None):
    App().mainloop()
    return 0
