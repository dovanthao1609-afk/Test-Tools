import os
import queue
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import ttk

from RPC_set import RPC_Set

OLT_HOST = "192.168.100.247"
LOG_DIR = r"D:\aging_log"
DEFAULT_LOOP_COUNT = 1
SCRIPT_DIR = Path(__file__).resolve().parent
RPC_PROVISION_FILE = SCRIPT_DIR / "RPC_ONU_Provision_Merged.xml"
RPC_REMOVE_FILE = SCRIPT_DIR / "RPC_Remove_ONU_Merged.xml"
LOG_FILE = os.path.join(
    LOG_DIR,
    f"terminal_log_rpc_flow_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
)

os.makedirs(LOG_DIR, exist_ok=True)


def write_log(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a", encoding="utf-8") as log_file:
        log_file.write(f"[{timestamp}] {message}\n")


class FlowDashboard:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("ONU RPC Provision and Remove")
        self.root.geometry("1180x700")
        self.root.minsize(900, 520)
        self.events = queue.Queue()
        self.worker = None
        self.total_loops = DEFAULT_LOOP_COUNT
        self.completed = 0
        self.passed = 0
        self.failed = 0

        style = ttk.Style(self.root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Treeview", rowheight=30, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))

        container = ttk.Frame(self.root, padding=18)
        container.pack(fill="both", expand=True)
        ttk.Label(
            container,
            text="ONU RPC Provision and Remove",
            font=("Segoe UI", 18, "bold"),
        ).pack(anchor="w", pady=(0, 14))

        controls = ttk.Frame(container)
        controls.pack(fill="x", pady=(0, 10))
        ttk.Label(controls, text="Loop count:").pack(side="left", padx=(0, 8))
        self.loop_entry = ttk.Entry(controls, width=12)
        self.loop_entry.insert(0, str(DEFAULT_LOOP_COUNT))
        self.loop_entry.pack(side="left")
        self.start_button = ttk.Button(
            controls,
            text="Start",
            command=self._start_test,
        )
        self.start_button.pack(side="left", padx=(8, 0))

        cards = ttk.Frame(container)
        cards.pack(fill="x", pady=(0, 16))
        self.loop_value = self._create_card(
            cards, "LOOPS DONE", f"0 / {self.total_loops}", 0
        )
        self.pass_value = self._create_card(cards, "PASS", "0", 1, "#16834a")
        self.fail_value = self._create_card(cards, "FAIL", "0", 2, "#d93636")
        self.state_value = self._create_card(cards, "STATUS", "READY", 3)

        table_frame = ttk.Frame(container)
        table_frame.pack(fill="both", expand=True)
        columns = ("loop", "result", "duration", "reason")
        self.table = ttk.Treeview(table_frame, columns=columns, show="headings")
        for column, title in (
            ("loop", "Loop"),
            ("result", "Result"),
            ("duration", "Duration"),
            ("reason", "Failure reason"),
        ):
            self.table.heading(column, text=title)
        self.table.column("loop", width=70, anchor="center", stretch=False)
        self.table.column("result", width=90, anchor="center", stretch=False)
        self.table.column("duration", width=130, anchor="center", stretch=False)
        self.table.column("reason", width=700, anchor="w")
        self.table.tag_configure("PASS", foreground="#16834a")
        self.table.tag_configure("FAIL", foreground="#c62828")

        vertical_scroll = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=self.table.yview,
        )
        horizontal_scroll = ttk.Scrollbar(
            table_frame,
            orient="horizontal",
            command=self.table.xview,
        )
        self.table.configure(
            yscrollcommand=vertical_scroll.set,
            xscrollcommand=horizontal_scroll.set,
        )
        self.table.grid(row=0, column=0, sticky="nsew")
        vertical_scroll.grid(row=0, column=1, sticky="ns")
        horizontal_scroll.grid(row=1, column=0, sticky="ew")
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)
        self.root.after(150, self._process_events)

    @staticmethod
    def _create_card(parent, title, value, column, color="#365bd6"):
        card = ttk.LabelFrame(parent, text=title, padding=(14, 10))
        card.grid(row=0, column=column, sticky="nsew", padx=5)
        value_label = ttk.Label(
            card,
            text=value,
            font=("Segoe UI", 19, "bold"),
            foreground=color,
        )
        value_label.pack(anchor="center", pady=4)
        parent.columnconfigure(column, weight=1)
        return value_label

    def _start_test(self):
        if self.worker is not None and self.worker.is_alive():
            return
        try:
            loop_count = int(self.loop_entry.get().strip())
        except ValueError:
            self.state_value.configure(text="INVALID")
            return
        if loop_count <= 0:
            self.state_value.configure(text="INVALID")
            return

        self.total_loops = loop_count
        self.completed = self.passed = self.failed = 0
        self.loop_value.configure(text=f"0 / {loop_count}")
        self.pass_value.configure(text="0")
        self.fail_value.configure(text="0")
        self.state_value.configure(text="RUNNING")
        self.table.delete(*self.table.get_children())
        self.start_button.configure(state="disabled")

        global LOG_FILE
        LOG_FILE = os.path.join(
            LOG_DIR,
            f"terminal_log_rpc_flow_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
        )
        self.worker = threading.Thread(
            target=run_test,
            args=(self.publish, loop_count),
            daemon=True,
        )
        self.worker.start()

    def publish(self, event, payload=None):
        self.events.put((event, payload))

    def _process_events(self):
        while True:
            try:
                event, payload = self.events.get_nowait()
            except queue.Empty:
                break

            if event == "loop":
                self._add_loop_result(payload)
            elif event == "finished":
                self.state_value.configure(text="COMPLETED")
                self.start_button.configure(state="normal")

        self.root.after(150, self._process_events)

    def _add_loop_result(self, record):
        self.completed += 1
        if record["result"] == "PASS":
            self.passed += 1
        else:
            self.failed += 1

        self.loop_value.configure(text=f"{self.completed} / {self.total_loops}")
        self.pass_value.configure(text=str(self.passed))
        self.fail_value.configure(text=str(self.failed))
        self.table.insert(
            "",
            "end",
            values=(
                record["loop"],
                record["result"],
                record["duration"],
                "; ".join(record["failure_reasons"]) or "-",
            ),
            tags=(record["result"],),
        )
        self.table.yview_moveto(1)

    def run(self):
        self.root.mainloop()


def run_test(publish, loop_count):
    results = []
    write_log(f"START | LOOP_COUNT={loop_count} | OLT={OLT_HOST}")

    for loop in range(1, loop_count + 1):
        print(f"\n{'=' * 55}\n  LOOP {loop} / {loop_count}\n{'=' * 55}")
        write_log(f"LOOP {loop} START")
        started = datetime.now()
        failure_reasons = []
        result = "FAIL"
        try:
            print("[STEP 1/3] Apply RPC_Provision_merged.xml")
            write_log(f"[LOOP {loop}] Apply RPC_Provision_merged.xml")
            RPC_Set(RPC_PROVISION_FILE)

            print("[STEP 2/3] Wait a few minutes")
            write_log(f"[LOOP {loop}] Waiting 600 seconds")
            time.sleep(600)

            print("[STEP 3/3] Apply RPC_Remove_ONU_merged.xml")
            write_log(f"[LOOP {loop}] Apply RPC_Remove_ONU_merged.xml")
            RPC_Set(RPC_REMOVE_FILE)

            result = "PASS"
        except Exception as exc:
            print(f"[ERROR] {exc}")
            write_log(f"[ERROR] {exc}")
            failure_reasons.append(str(exc))

        duration = str(datetime.now() - started)
        record = {
            "loop": loop,
            "result": result,
            "duration": duration,
            "failure_reasons": failure_reasons,
        }
        results.append(record)
        publish("loop", record)
        write_log(f"LOOP {loop} => {result} | duration={duration}")
        if failure_reasons:
            write_log(f"LOOP {loop} FAILURE REASONS: {'; '.join(failure_reasons)}")

    pass_count = sum(record["result"] == "PASS" for record in results)
    fail_count = len(results) - pass_count
    summary = [
        "=" * 60,
        f"FINAL SUMMARY | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"TOTAL: {len(results)}",
        f"PASS: {pass_count}",
        f"FAIL: {fail_count}",
    ]
    for record in results:
        summary.append(
            f"Loop {record['loop']:>3} | {record['result']:4} | {record['duration']}"
        )
        if record["failure_reasons"]:
            summary.append(f"  Reason: {'; '.join(record['failure_reasons'])}")
    print("\n".join(summary))
    with open(LOG_FILE, "a", encoding="utf-8") as log_file:
        log_file.write("\n" + "\n".join(summary) + "\n")
    publish("finished")


def main():
    FlowDashboard().run()


if __name__ == "__main__":
    main()
