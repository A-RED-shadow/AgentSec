import ctypes
import importlib.util
import re
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import ttk, filedialog, messagebox
import psutil

try:
    import windnd  # type: ignore
    HAS_WINDND = True
except ImportError:
    windnd = None
    HAS_WINDND = False

cpu_count = psutil.cpu_count() or 1
procs = {}
first_seen_ts = {}
last_cpu_sample_ts = {}

visible_items = {}
hidden_transient_items = {}
ai_agent_items = {}
details_items = {}

user32 = ctypes.windll.user32
pdh = ctypes.windll.pdh

NEON_BG = "#070B14"
NEON_CARD = "#0E1626"
NEON_CARD_ALT = "#131E33"
NEON_BORDER = "#1E3A5F"
NEON_CYAN = "#00F5D4"
NEON_PINK = "#FF2A85"
NEON_PURPLE = "#9B5DE5"
NEON_AMBER = "#FFB703"
NEON_TEXT = "#E6F1FF"
NEON_MUTED = "#7A92B2"

HIGH_SIGNAL_RUNNERS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
    "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"
}

NOISE_SUPPRESSED_NAMES = {
    "system", "system idle process", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "svchost.exe",
    "fontdrvhost.exe", "dwm.exe", "sihost.exe", "taskhostw.exe",
    "ctfmon.exe", "runtimebroker.exe", "searchhost.exe", "startmenuexperiencehost.exe",
    "dllhost.exe", "spoolsv.exe", "wudfhost.exe", "dashost.exe"
}

CRITICAL_OS_PROCESSES = {
    "system", "system idle process", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "dwm.exe"
}

AI_AGENT_PROCESS_NAMES = {
    "ollama.exe", "lm studio.exe", "jan.exe", "claude.exe", "cursor.exe",
    "gemini.exe", "gemini.cmd", "aider.exe", "windsurf.exe", "continue.exe"
}

AI_CANDIDATE_NAMES = AI_AGENT_PROCESS_NAMES | {
    "node.exe", "python.exe", "pythonw.exe", "windowsterminal.exe",
    "conhost.exe", "cmd.exe", "powershell.exe", "pwsh.exe"
}

AI_AGENT_CMD_PATTERNS = [
    re.compile(r"\b(langchain|llamaindex|autogen|crewai|mcp|agent_runner|ai_agent|agentsec)\b", re.IGNORECASE),
    re.compile(r"\b(ollama|vllm|llama\.cpp|transformers|openai|anthropic|huggingface)\b", re.IGNORECASE),
    re.compile(r"(@google/gemini-cli|gemini-cli|claude-code|aider|cline|openhands|goose)", re.IGNORECASE),
]

AI_AGENT_TITLE_PATTERNS = [
    re.compile(r"\b(gemini|claude|cursor|aider|copilot|agent)\b", re.IGNORECASE),
]

SYSTEM_PATH_NOISE_PATTERNS = [
    re.compile(r"\\windows\\winsxs\\", re.IGNORECASE),
    re.compile(r"\\windows\\system32\\(en-us|locale\.nls|tzres\.dll)", re.IGNORECASE),
    re.compile(r"\\microsoft\\windows\\fontcache", re.IGNORECASE),
]


class PDH_FMT_COUNTERVALUE_ITEM_W(ctypes.Structure):
    _fields_ = [
        ("szName", ctypes.c_wchar_p),
        ("CStatus", ctypes.c_ulong),
        ("intValue", ctypes.c_longlong),
        ("doubleValue", ctypes.c_double),
    ]


def _load_module_from_candidates(module_name: str, filenames: list[str]):
    here = Path(__file__).resolve().parent
    cwd = Path.cwd()
    for fname in filenames:
        candidates = [here / fname, here.parent / fname, cwd / fname]
        for candidate in candidates:
            if candidate.exists():
                spec = importlib.util.spec_from_file_location(module_name, candidate)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                return module, str(candidate)
    return None, ""


def load_reader_module():
    mod, path_str = _load_module_from_candidates(
        "the_file_reader",
        ["The File Reader.py", "file_reader.py", "the_file_reader.py"],
    )
    if mod and hasattr(mod, "scan_file"):
        return mod, path_str
    raise RuntimeError("Reader module ('The File Reader.py' or 'file_reader.py') was not found.")


reader_mod, loaded_reader_path = load_reader_module()

scan_file = reader_mod.scan_file
log_event = reader_mod.log_event
get_event_log = reader_mod.get_event_log
export_report = reader_mod.export_report
format_report_text = reader_mod.format_report_text

_last_gpu_diag = ""
_gpu_query = ctypes.c_void_p()
_gpu_counter = ctypes.c_void_p()
_gpu_initialized = False


def _log_gpu_diag_once(msg: str):
    global _last_gpu_diag
    if msg != _last_gpu_diag:
        _last_gpu_diag = msg
        log_event("GPU_DIAG", msg)


def _format_ram_mb(ram_bytes: int) -> str:
    mb = max(0.0, ram_bytes / (1024 * 1024))
    if mb >= 1024:
        return f"{mb / 1024:.2f} GB"
    return f"{mb:.1f} MB"


def _get_process_private_bytes(p: psutil.Process) -> int:
    try:
        return int(getattr(p.memory_info(), "rss", 0) or 0)
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
        return 0


def _get_process_age_sec(p: psutil.Process, pid: int, now: float) -> float:
    if pid not in first_seen_ts:
        first_seen_ts[pid] = now
    try:
        created = float(p.create_time())
        if 0 < created <= now:
            return max(0.0, now - created)
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError, ValueError):
        pass
    return max(0.0, now - first_seen_ts[pid])


def _safe_cmdline(p: psutil.Process) -> str:
    try:
        cmd_list = p.cmdline()
        if cmd_list:
            return " ".join(cmd_list)
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
        pass
    return ""


def _is_noisy_system_file(file_path: str) -> bool:
    for pat in SYSTEM_PATH_NOISE_PATTERNS:
        if pat.search(file_path):
            return True
    return False


def _inspect_process_behavior(p: psutil.Process, cmdline_str: str):
    interesting_files = []
    active_conns = []

    try:
        for f in p.open_files():
            fpath = getattr(f, "path", "") or ""
            if fpath and not _is_noisy_system_file(fpath):
                if fpath not in interesting_files:
                    interesting_files.append(fpath)
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
        pass

    try:
        for c in p.net_connections(kind="inet"):
            status = getattr(c, "status", "")
            raddr = getattr(c, "raddr", None)
            if status == psutil.CONN_ESTABLISHED or (raddr and getattr(raddr, "ip", "")):
                ip = getattr(raddr, "ip", "") if raddr else ""
                port = getattr(raddr, "port", "") if raddr else ""
                endpoint = f"{ip}:{port}" if ip else f"local:{getattr(getattr(c, 'laddr', None), 'port', '')}"
                desc = f"{endpoint} ({status})"
                if desc not in active_conns:
                    active_conns.append(desc)
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
        pass

    return interesting_files, active_conns


def _summarize_agent_behavior(
    own_cpu: float,
    cmdline_str: str,
    own_files: list[str],
    own_conns: list[str],
    child_files: list[str],
    child_conns: list[str],
    child_cpu: float,
):
    all_files = []
    for f in (own_files + child_files):
        if f not in all_files:
            all_files.append(f)

    all_conns = []
    for c in (own_conns + child_conns):
        if c not in all_conns:
            all_conns.append(c)

    total_cpu = round(min(100.0, own_cpu + child_cpu), 1)
    has_files = len(all_files) > 0
    has_net = len(all_conns) > 0

    if has_net and has_files:
        activity = "Net + File I/O"
    elif has_files:
        activity = "File I/O"
    elif has_net:
        activity = "Network Active"
    elif total_cpu >= 2.0:
        activity = "CPU Burst"
    else:
        activity = "CLI / Idle"

    if all_files:
        top_file = all_files[0]
        short_file = top_file if len(top_file) <= 44 else "..." + top_file[-41:]
        target_summary = f"File: {short_file}"
    elif all_conns:
        target_summary = f"Net: {all_conns[0]}"
    elif cmdline_str:
        clean_cmd = re.sub(r"\s+", " ", cmdline_str).strip()
        target_summary = clean_cmd if len(clean_cmd) <= 48 else clean_cmd[:45] + "..."
    else:
        target_summary = "No open user file or active socket"

    full_detail_lines = [
        f"Activity Summary: {activity}",
        f"CPU (self + children): {total_cpu:.1f}%",
        f"Command Line: {cmdline_str or '(Unavailable / Protected)'}",
        "",
        f"Open Files ({len(all_files)}):",
    ]
    if all_files:
        for fp in all_files[:25]:
            full_detail_lines.append(f"  - {fp}")
    else:
        full_detail_lines.append("  - None detected")

    full_detail_lines.append("")
    full_detail_lines.append(f"Network Connections ({len(all_conns)}):")
    if all_conns:
        for nc in all_conns[:25]:
            full_detail_lines.append(f"  - {nc}")
    else:
        full_detail_lines.append("  - None detected")

    return activity, target_summary, "\n".join(full_detail_lines)


def _init_gpu_pdh():
    global _gpu_initialized
    if _gpu_initialized:
        return bool(_gpu_query.value and _gpu_counter.value)

    _gpu_initialized = True
    st_open = pdh.PdhOpenQueryW(None, 0, ctypes.byref(_gpu_query))
    if st_open != 0:
        _log_gpu_diag_once(f"PdhOpenQueryW failed with code 0x{st_open & 0xFFFFFFFF:08X}")
        return False

    counter_path = "\\GPU Engine(*engtype_*)\\Utilization Percentage"
    st_add = pdh.PdhAddEnglishCounterW(_gpu_query, counter_path, 0, ctypes.byref(_gpu_counter))
    if st_add != 0:
        _log_gpu_diag_once(f"PdhAddEnglishCounterW failed (0x{st_add & 0xFFFFFFFF:08X}) for {counter_path}")
        return False

    pdh.PdhCollectQueryData(_gpu_query)
    return True


def get_gpu_usage_by_pid():
    usage = {}
    if not _init_gpu_pdh():
        return usage

    try:
        st_c = pdh.PdhCollectQueryData(_gpu_query)
        if st_c != 0:
            return usage

        buf_size = ctypes.c_ulong(0)
        item_count = ctypes.c_ulong(0)
        pdh.PdhGetFormattedCounterArrayW(
            _gpu_counter, 0x00000200, ctypes.byref(buf_size), ctypes.byref(item_count), None
        )

        if buf_size.value == 0 or item_count.value == 0:
            return usage

        raw_buf = ctypes.create_string_buffer(buf_size.value)
        status = pdh.PdhGetFormattedCounterArrayW(
            _gpu_counter, 0x00000200, ctypes.byref(buf_size), ctypes.byref(item_count), raw_buf
        )
        if status != 0:
            return usage

        arr_type = PDH_FMT_COUNTERVALUE_ITEM_W * item_count.value
        items = ctypes.cast(raw_buf, ctypes.POINTER(arr_type)).contents

        for idx in range(item_count.value):
            entry = items[idx]
            if entry.CStatus not in (0x00000000, 0x00000001) or not entry.szName:
                continue
            m = re.search(r"pid_(\d+)_", entry.szName, re.IGNORECASE)
            if m:
                pid = int(m.group(1))
                val = max(0.0, min(100.0, float(entry.doubleValue)))
                if val > usage.get(pid, 0.0):
                    usage[pid] = round(val, 1)

    except Exception as exc:
        _log_gpu_diag_once(f"GPU telemetry exception: {exc}")
        return {}

    return usage


def get_visible_window_pids_and_titles():
    pids = set()
    titles_by_pid = {}

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def enum_cb(hwnd, _):
        if user32.IsWindowVisible(hwnd):
            length = user32.GetWindowTextLengthW(hwnd)
            if length > 0:
                pid = ctypes.c_ulong()
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                if pid.value:
                    pids.add(pid.value)
                    buf = ctypes.create_unicode_buffer(length + 1)
                    user32.GetWindowTextW(hwnd, buf, length + 1)
                    if buf.value:
                        titles_by_pid.setdefault(pid.value, []).append(buf.value)
        return True

    user32.EnumWindows(enum_cb, 0)
    return pids, titles_by_pid


def init_processes():
    now = time.time()
    for proc in psutil.process_iter(["pid"]):
        try:
            pid = proc.info["pid"]
            p = psutil.Process(pid)
            p.cpu_percent(interval=None)
            procs[pid] = p
            first_seen_ts[pid] = now
            last_cpu_sample_ts[pid] = now
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue


def create_tree(parent, columns, headings, widths, anchors):
    frame = ttk.Frame(parent, style="Card.TFrame")
    frame.pack(fill="both", expand=True)

    tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse")
    for col in columns:
        tree.heading(col, text=headings[col])
        tree.column(col, width=widths[col], anchor=anchors[col])

    scrollbar = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=scrollbar.set)

    tree.pack(side="left", fill="both", expand=True, padx=2, pady=2)
    scrollbar.pack(side="right", fill="y", padx=(0, 2), pady=2)
    return tree


def sync_tree(tree, items_map, live_pids, formatted_rows):
    for pid in list(items_map.keys()):
        if pid not in live_pids:
            try:
                tree.delete(items_map[pid])
            except tk.TclError:
                pass
            del items_map[pid]

    for index, (pid, values) in enumerate(formatted_rows):
        if pid in items_map:
            try:
                item_id = items_map[pid]
                tree.item(item_id, values=values)
                if tree.index(item_id) != index:
                    tree.move(item_id, "", index)
            except tk.TclError:
                item_id = tree.insert("", index, values=values)
                items_map[pid] = item_id
        else:
            item_id = tree.insert("", index, values=values)
            items_map[pid] = item_id


def terminate_selected_process(tree):
    selected = tree.selection()
    if not selected:
        messagebox.showwarning("AGENTSEC", "Select a process first.")
        return

    vals = tree.item(selected[0], "values")
    if not vals:
        return

    try:
        pid = int(vals[0])
    except (ValueError, TypeError):
        messagebox.showerror("AGENTSEC", "Invalid Process ID.")
        return

    raw_name = str(vals[1]) if len(vals) > 1 else "Unknown"
    proc_name = re.sub(r"\s*\(\d+\)$", "", raw_name).strip() or raw_name

    if proc_name.lower() in CRITICAL_OS_PROCESSES or pid <= 4:
        log_event("PROCESS_GUARD", f"Blocked termination of critical OS process '{proc_name}' (PID: {pid})")
        messagebox.showwarning(
            "Protected System Process",
            f"'{proc_name}' (PID: {pid}) is essential for Windows stability and is protected against accidental termination.",
        )
        return

    confirm = messagebox.askyesno(
        "End Process",
        f"Terminate process '{proc_name}' (PID: {pid})?\nUnsaved data in this process may be lost.",
    )
    if not confirm:
        return

    try:
        target = psutil.Process(pid)
        target.terminate()
        try:
            target.wait(timeout=2.0)
        except psutil.TimeoutExpired:
            target.kill()
        log_event("PROCESS_END", f"Terminated '{proc_name}' (PID: {pid})")
        messagebox.showinfo("AGENTSEC", f"Process '{proc_name}' (PID: {pid}) ended.")
    except psutil.NoSuchProcess:
        log_event("PROCESS_END", f"Process already exited: '{proc_name}' (PID: {pid})")
        messagebox.showinfo("AGENTSEC", f"Process '{proc_name}' (PID: {pid}) is no longer running.")
    except psutil.AccessDenied:
        log_event("PROCESS_ERR", f"Access denied terminating '{proc_name}' (PID: {pid})")
        messagebox.showerror(
            "Access Denied",
            f"Cannot terminate '{proc_name}' (PID: {pid}).\nAdministrator privileges or protected process.",
        )
    except Exception as exc:
        log_event("PROCESS_ERR", f"Error terminating PID {pid}: {exc}")
        messagebox.showerror("AGENTSEC", f"Failed to end process: {exc}")


def classify_transient_or_hidden(pid: int, name: str, age_sec: float, cpu: float, is_visible: bool):
    if is_visible:
        return None

    low_name = name.lower()
    if low_name in NOISE_SUPPRESSED_NAMES:
        return None

    is_runner = low_name in HIGH_SIGNAL_RUNNERS
    is_short_lived = age_sec <= 8.0 and (is_runner or cpu >= 0.5)

    if is_runner:
        return f"Hidden/Runner ({age_sec:.0f}s)"
    if is_short_lived:
        return f"Short-Lived ({age_sec:.0f}s)"
    return None


def classify_ai_agent_process(name: str, cmdline_text: str, window_titles: list[str] | None = None):
    low_name = name.lower()
    if low_name in AI_AGENT_PROCESS_NAMES:
        return "AI Agent / Runtime"

    if cmdline_text:
        for pat in AI_AGENT_CMD_PATTERNS:
            if pat.search(cmdline_text):
                return "AI Agent / Tooling"

    if window_titles and low_name in AI_CANDIDATE_NAMES:
        joined_titles = " ".join(window_titles)
        for pat in AI_AGENT_TITLE_PATTERNS:
            if pat.search(joined_titles):
                return "AI Agent / CLI Session"

    return None


def _sample_process_cpu(p: psutil.Process, pid: int, now: float, is_new: bool) -> float:
    if is_new:
        p.cpu_percent(interval=None)
        last_cpu_sample_ts[pid] = now
        return 0.0

    prev_ts = last_cpu_sample_ts.get(pid)
    raw_cpu = p.cpu_percent(interval=None)
    last_cpu_sample_ts[pid] = now

    if prev_ts is None or (now - prev_ts) < 0.15:
        return 0.0

    normalized = raw_cpu / cpu_count
    if normalized < 0.0 or normalized > 100.0:
        return 0.0
    return round(normalized, 1)


def _aggregate_children_metrics(
    p: psutil.Process,
    gpu_map: dict,
    cpu_map_this_tick: dict[int, float],
    ram_map_this_tick: dict[int, int],
    collect_behavior: bool = False,
):
    total_child_ram = 0
    total_child_cpu = 0.0
    max_child_gpu = 0.0
    child_pids = set()
    child_files = []
    child_conns = []

    try:
        children = p.children(recursive=True)
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
        return 0, 0.0, 0.0, set(), [], []

    for ch in children:
        try:
            cpid = ch.pid
            child_pids.add(cpid)
            total_child_ram += ram_map_this_tick.get(cpid, 0)
            total_child_cpu += cpu_map_this_tick.get(cpid, 0.0)

            c_gpu = gpu_map.get(cpid, 0.0)
            if c_gpu > max_child_gpu:
                max_child_gpu = c_gpu

            if collect_behavior:
                ch_cmd = _safe_cmdline(ch)
                cf, cc = _inspect_process_behavior(ch, ch_cmd)
                for item in cf:
                    if item not in child_files:
                        child_files.append(item)
                for item in cc:
                    if item not in child_conns:
                        child_conns.append(item)
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            continue

    return total_child_ram, round(min(100.0, total_child_cpu), 1), round(max_child_gpu, 1), child_pids, child_files, child_conns


def collect_system_snapshot():
    global procs

    now = time.time()
    live_pids = set()
    next_procs = {}
    cpu_map_this_tick = {}
    ram_map_this_tick = {}
    proc_meta = {}
    gpu_map = get_gpu_usage_by_pid()

    all_rows = []
    visible_candidates = {}
    hidden_transient_rows = []
    ai_agent_rows = []

    visible_pids, titles_by_pid = get_visible_window_pids_and_titles()

    for proc in psutil.process_iter(["pid", "name", "status"]):
        try:
            pid = proc.info["pid"]
            name = proc.info["name"] or "Unknown"
            status = proc.info["status"] or "unknown"
            live_pids.add(pid)

            p = procs.get(pid)
            is_new_proc = False
            if p is None:
                p = psutil.Process(pid)
                is_new_proc = True

            age_sec = _get_process_age_sec(p, pid, now)

            with p.oneshot():
                own_cpu = _sample_process_cpu(p, pid, now, is_new_proc)
                own_ram_bytes = _get_process_private_bytes(p)
                cmdline_str = _safe_cmdline(p) if name.lower() in AI_CANDIDATE_NAMES else ""

            own_gpu = gpu_map.get(pid, 0.0)
            next_procs[pid] = p
            cpu_map_this_tick[pid] = own_cpu
            ram_map_this_tick[pid] = own_ram_bytes
            proc_meta[pid] = {
                "p": p,
                "name": name,
                "status": status,
                "age_sec": age_sec,
                "own_cpu": own_cpu,
                "own_gpu": own_gpu,
                "own_ram": own_ram_bytes,
                "cmdline": cmdline_str,
            }
            all_rows.append((own_cpu, own_gpu, own_ram_bytes, pid, name, status))

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    for pid, meta in proc_meta.items():
        p = meta["p"]
        name = meta["name"]
        age_sec = meta["age_sec"]
        own_cpu = meta["own_cpu"]
        own_gpu = meta["own_gpu"]
        own_ram_bytes = meta["own_ram"]
        cmdline_str = meta["cmdline"]

        agent_tag = classify_ai_agent_process(name, cmdline_str, titles_by_pid.get(pid))
        need_child_behavior = bool(agent_tag)

        child_ram, child_cpu, child_gpu, child_pids, c_files, c_conns = _aggregate_children_metrics(
            p, gpu_map, cpu_map_this_tick, ram_map_this_tick, collect_behavior=need_child_behavior
        )
        combined_cpu = round(min(100.0, own_cpu + child_cpu), 1)
        combined_ram = own_ram_bytes + child_ram

        is_vis = pid in visible_pids
        if is_vis:
            visible_candidates[pid] = {
                "pid": pid,
                "name": name,
                "status": meta["status"],
                "own_cpu": own_cpu,
                "own_gpu": own_gpu,
                "own_ram": own_ram_bytes,
                "child_cpu": child_cpu,
                "child_gpu": child_gpu,
                "child_ram": child_ram,
                "child_pids": child_pids,
            }
        else:
            tag_reason = classify_transient_or_hidden(pid, name, age_sec, own_cpu, is_vis)
            if tag_reason:
                hidden_transient_rows.append((own_cpu, own_gpu, own_ram_bytes, pid, name, tag_reason))

        if agent_tag:
            full_cmd = cmdline_str or _safe_cmdline(p)
            own_files, own_conns = _inspect_process_behavior(p, full_cmd)
            activity_tag, target_summary, full_detail = _summarize_agent_behavior(
                own_cpu, full_cmd, own_files, own_conns, c_files, c_conns, child_cpu
            )
            ai_agent_rows.append((
                combined_cpu,
                own_gpu,
                combined_ram,
                pid,
                name,
                activity_tag,
                target_summary,
                full_detail,
            ))

    subsumed_visible_pids = set()
    for root_pid, info in visible_candidates.items():
        for cpid in info["child_pids"]:
            if cpid in visible_candidates and cpid != root_pid:
                subsumed_visible_pids.add(cpid)

    visible_rows = []
    for pid, info in visible_candidates.items():
        if pid in subsumed_visible_pids:
            continue
        child_cnt = len(info["child_pids"])
        combined_cpu = round(min(100.0, info["own_cpu"] + info["child_cpu"]), 1)
        combined_gpu = round(min(100.0, max(info["own_gpu"], info["child_gpu"])), 1)
        combined_ram = info["own_ram"] + info["child_ram"]
        display_name = f"{info['name']} ({child_cnt + 1})" if child_cnt > 0 else info["name"]
        visible_rows.append((combined_cpu, combined_gpu, combined_ram, pid, display_name, info["status"]))

    for dead_pid in list(first_seen_ts.keys()):
        if dead_pid not in live_pids:
            del first_seen_ts[dead_pid]
    for dead_pid in list(last_cpu_sample_ts.keys()):
        if dead_pid not in live_pids:
            del last_cpu_sample_ts[dead_pid]

    procs = next_procs
    all_rows.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
    visible_rows.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
    hidden_transient_rows.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
    ai_agent_rows.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)

    return {
        "live_pids": live_pids,
        "all_rows": all_rows,
        "visible_rows": visible_rows,
        "hidden_transient_rows": hidden_transient_rows,
        "ai_agent_rows": ai_agent_rows,
    }


telemetry_lock = threading.Lock()
telemetry_inflight = False
ai_detail_store = {}


def schedule_telemetry_poll():
    global telemetry_inflight

    def worker():
        global telemetry_inflight
        try:
            snap = collect_system_snapshot()
            root.after(0, lambda s=snap: apply_snapshot_to_ui(s))
        except Exception as exc:
            log_event("TELEMETRY_WARN", f"Snapshot skipped: {exc}")
        finally:
            with telemetry_lock:
                telemetry_inflight = False

    with telemetry_lock:
        if not telemetry_inflight:
            telemetry_inflight = True
            threading.Thread(target=worker, daemon=True).start()

    root.after(1500, schedule_telemetry_poll)


def apply_snapshot_to_ui(snap):
    global ai_detail_store

    visible_rows = snap["visible_rows"]
    hidden_transient_rows = snap["hidden_transient_rows"]
    ai_agent_rows = snap["ai_agent_rows"]
    all_rows = snap["all_rows"]
    live_pids = snap["live_pids"]

    vis_pids = {x[3] for x in visible_rows}
    hid_pids = {x[3] for x in hidden_transient_rows}
    ai_pids = {x[3] for x in ai_agent_rows}

    next_ai_store = {}
    ai_formatted = []
    for cpu, gpu, ram_bytes, pid, name, activity_tag, target_summary, full_detail in ai_agent_rows:
        next_ai_store[pid] = (name, full_detail)
        ai_formatted.append(
            (pid, (pid, name, activity_tag, target_summary, f"{cpu:.1f}%", _format_ram_mb(ram_bytes)))
        )
    ai_detail_store = next_ai_store

    visible_formatted = [
        (pid, (pid, name, f"{cpu:.1f}%", f"{gpu:.1f}%", _format_ram_mb(ram_bytes)))
        for cpu, gpu, ram_bytes, pid, name, _ in visible_rows
    ]
    hidden_formatted = [
        (pid, (pid, name, reason, f"{cpu:.1f}%", f"{gpu:.1f}%", _format_ram_mb(ram_bytes)))
        for cpu, gpu, ram_bytes, pid, name, reason in hidden_transient_rows
    ]
    details_formatted = [
        (pid, (pid, name, status, f"{cpu:.1f}%", f"{gpu:.1f}%", _format_ram_mb(ram_bytes)))
        for cpu, gpu, ram_bytes, pid, name, status in all_rows
    ]

    sync_tree(visible_tree, visible_items, vis_pids, visible_formatted)
    sync_tree(hidden_tree, hidden_transient_items, hid_pids, hidden_formatted)
    sync_tree(ai_agent_tree, ai_agent_items, ai_pids, ai_formatted)
    sync_tree(details_tree, details_items, live_pids, details_formatted)

    vis_count_lbl.config(text=f"VISIBLE PROCESSES: {len(visible_rows)}")
    hid_count_lbl.config(text=f"TRANSIENT / HIDDEN: {len(hidden_transient_rows)}")
    ai_count_lbl.config(text=f"AI AGENT PROCESSES: {len(ai_agent_rows)}")


def apply_theme(root_win):
    style = ttk.Style(root_win)
    if "clam" in style.theme_names():
        style.theme_use("clam")

    root_win.configure(bg=NEON_BG)

    style.configure("TFrame", background=NEON_BG)
    style.configure(
        "Card.TFrame",
        background=NEON_CARD,
        relief="solid",
        borderwidth=1,
        bordercolor=NEON_BORDER,
    )
    style.configure(
        "TLabel",
        background=NEON_BG,
        foreground=NEON_CYAN,
        font=("Consolas", 9, "bold"),
    )
    style.configure(
        "CardTitle.TLabel",
        background=NEON_CARD,
        foreground=NEON_PINK,
        font=("Consolas", 8, "bold"),
    )
    style.configure(
        "CardVal.TLabel",
        background=NEON_CARD,
        foreground=NEON_TEXT,
        font=("Consolas", 9, "bold"),
    )
    style.configure(
        "TEntry",
        fieldbackground=NEON_CARD_ALT,
        foreground=NEON_CYAN,
        insertcolor=NEON_CYAN,
        bordercolor=NEON_BORDER,
    )
    style.configure(
        "TButton",
        background=NEON_CARD_ALT,
        foreground=NEON_CYAN,
        bordercolor=NEON_BORDER,
        font=("Consolas", 9, "bold"),
        padding=(8, 4),
    )
    style.map(
        "TButton",
        background=[("active", "#1A2B48")],
        foreground=[("active", "#FFFFFF")],
    )
    style.configure(
        "Neon.TButton",
        background="#00C4A7",
        foreground="#041016",
        bordercolor=NEON_CYAN,
        font=("Consolas", 9, "bold"),
        padding=(10, 4),
    )
    style.map(
        "Neon.TButton",
        background=[("active", NEON_CYAN)],
        foreground=[("active", "#041016")],
    )
    style.configure(
        "Treeview",
        background=NEON_CARD,
        foreground=NEON_TEXT,
        fieldbackground=NEON_CARD,
        bordercolor=NEON_BORDER,
        rowheight=24,
        font=("Consolas", 9),
    )
    style.map(
        "Treeview",
        background=[("selected", "#1B2A4A")],
        foreground=[("selected", NEON_CYAN)],
    )
    style.configure(
        "Treeview.Heading",
        background=NEON_CARD_ALT,
        foreground=NEON_CYAN,
        bordercolor=NEON_BORDER,
        font=("Consolas", 9, "bold"),
    )
    style.map(
        "Treeview.Heading",
        background=[("active", "#1B2E4E")],
    )


def make_end_process_btn(parent, tree_getter):
    return tk.Button(
        parent,
        text="End Process",
        bg="#3A0B1E",
        fg=NEON_PINK,
        activebackground=NEON_PINK,
        activeforeground="#FFFFFF",
        relief="flat",
        font=("Consolas", 9, "bold"),
        padx=10,
        pady=4,
        cursor="hand2",
        command=lambda: terminate_selected_process(tree_getter()),
    )


def open_ai_behavior_modal(parent_win, pid: int):
    info = ai_detail_store.get(pid)
    if not info:
        messagebox.showinfo("AGENTSEC", "Process details are no longer available.", parent=parent_win)
        return

    proc_name, full_text = info
    win = tk.Toplevel(parent_win)
    win.title(f"AGENTSEC - AI Activity ({proc_name} / PID {pid})")
    win.geometry("720x420")
    win.configure(bg=NEON_BG)

    top = ttk.Frame(win)
    top.pack(fill="x", padx=10, pady=(10, 6))
    ttk.Label(top, text=f"LIVE AGENT BEHAVIOR: {proc_name} (PID {pid})", anchor="w").pack(side="left")

    txt_frame = ttk.Frame(win, style="Card.TFrame")
    txt_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))

    txt = tk.Text(
        txt_frame,
        bg=NEON_CARD,
        fg=NEON_TEXT,
        insertbackground=NEON_CYAN,
        font=("Consolas", 9),
        wrap="word",
        relief="flat",
    )
    sb = ttk.Scrollbar(txt_frame, orient="vertical", command=txt.yview)
    txt.configure(yscrollcommand=sb.set)
    txt.pack(side="left", fill="both", expand=True, padx=4, pady=4)
    sb.pack(side="right", fill="y", padx=(0, 4), pady=4)

    txt.insert("1.0", full_text)
    txt.configure(state="disabled")


def build_observer_page(parent):
    top_bar = ttk.Frame(parent)
    top_bar.pack(fill="x", padx=8, pady=(8, 4))

    vis_container = ttk.Frame(parent)
    hid_container = ttk.Frame(parent)
    ai_container = ttk.Frame(parent)

    containers = {
        "visible": vis_container,
        "hidden": hid_container,
        "ai": ai_container,
    }

    def switch_mode(mode):
        for k, cont in containers.items():
            if k == mode:
                cont.pack(fill="both", expand=True, padx=8, pady=(0, 8))
            else:
                cont.pack_forget()

        btn_vis.configure(
            bg="#00C4A7" if mode == "visible" else NEON_CARD_ALT,
            fg="#041016" if mode == "visible" else NEON_CYAN,
        )
        btn_hid.configure(
            bg=NEON_PINK if mode == "hidden" else NEON_CARD_ALT,
            fg="#FFFFFF" if mode == "hidden" else NEON_PINK,
        )
        btn_ai.configure(
            bg=NEON_PURPLE if mode == "ai" else NEON_CARD_ALT,
            fg="#FFFFFF" if mode == "ai" else NEON_PURPLE,
        )

    btn_vis = tk.Button(
        top_bar,
        text="A. Visible Processes",
        bg="#00C4A7",
        fg="#041016",
        activebackground=NEON_CYAN,
        activeforeground="#041016",
        relief="flat",
        font=("Consolas", 9, "bold"),
        padx=10,
        pady=5,
        cursor="hand2",
        command=lambda: switch_mode("visible"),
    )
    btn_vis.pack(side="left", padx=(0, 6))

    btn_hid = tk.Button(
        top_bar,
        text="B. Transient / Hidden",
        bg=NEON_CARD_ALT,
        fg=NEON_PINK,
        activebackground="#2A1024",
        activeforeground=NEON_PINK,
        relief="flat",
        font=("Consolas", 9, "bold"),
        padx=10,
        pady=5,
        cursor="hand2",
        command=lambda: switch_mode("hidden"),
    )
    btn_hid.pack(side="left", padx=(0, 6))

    btn_ai = tk.Button(
        top_bar,
        text="C. AI Agent Processes",
        bg=NEON_CARD_ALT,
        fg=NEON_PURPLE,
        activebackground="#22133A",
        activeforeground=NEON_PURPLE,
        relief="flat",
        font=("Consolas", 9, "bold"),
        padx=10,
        pady=5,
        cursor="hand2",
        command=lambda: switch_mode("ai"),
    )
    btn_ai.pack(side="left")

    vis_hdr = ttk.Frame(vis_container)
    vis_hdr.pack(fill="x", pady=(2, 4))
    vis_lbl = ttk.Label(vis_hdr, text="VISIBLE PROCESSES: 0", anchor="w")
    vis_lbl.pack(side="left")
    v_tree_holder = []
    make_end_process_btn(vis_hdr, lambda: v_tree_holder[0]).pack(side="right")

    v_tree = create_tree(
        vis_container,
        columns=("pid", "name", "cpu", "gpu", "memory"),
        headings={"pid": "PID", "name": "Name", "cpu": "CPU %", "gpu": "GPU %", "memory": "Memory"},
        widths={"pid": 70, "name": 270, "cpu": 85, "gpu": 85, "memory": 135},
        anchors={"pid": "center", "name": "w", "cpu": "e", "gpu": "e", "memory": "e"},
    )
    v_tree_holder.append(v_tree)

    hid_hdr = ttk.Frame(hid_container)
    hid_hdr.pack(fill="x", pady=(2, 4))
    hid_lbl = ttk.Label(hid_hdr, text="TRANSIENT / HIDDEN: 0", anchor="w")
    hid_lbl.configure(foreground=NEON_PINK)
    hid_lbl.pack(side="left")
    h_tree_holder = []
    make_end_process_btn(hid_hdr, lambda: h_tree_holder[0]).pack(side="right")

    h_tree = create_tree(
        hid_container,
        columns=("pid", "name", "type_tag", "cpu", "gpu", "memory"),
        headings={
            "pid": "PID",
            "name": "Name",
            "type_tag": "Behavior / Mode",
            "cpu": "CPU %",
            "gpu": "GPU %",
            "memory": "Memory",
        },
        widths={"pid": 70, "name": 165, "type_tag": 165, "cpu": 80, "gpu": 80, "memory": 115},
        anchors={"pid": "center", "name": "w", "type_tag": "center", "cpu": "e", "gpu": "e", "memory": "e"},
    )
    h_tree_holder.append(h_tree)

    ai_hdr = ttk.Frame(ai_container)
    ai_hdr.pack(fill="x", pady=(2, 4))
    ai_lbl = ttk.Label(ai_hdr, text="AI AGENT PROCESSES: 0", anchor="w")
    ai_lbl.configure(foreground=NEON_PURPLE)
    ai_lbl.pack(side="left")
    a_tree_holder = []
    make_end_process_btn(ai_hdr, lambda: a_tree_holder[0]).pack(side="right")

    a_tree = create_tree(
        ai_container,
        columns=("pid", "name", "activity", "target", "cpu", "memory"),
        headings={
            "pid": "PID",
            "name": "Name",
            "activity": "Activity",
            "target": "Target / Detail",
            "cpu": "CPU %",
            "memory": "Memory",
        },
        widths={"pid": 60, "name": 120, "activity": 115, "target": 250, "cpu": 65, "memory": 85},
        anchors={"pid": "center", "name": "w", "activity": "center", "target": "w", "cpu": "e", "memory": "e"},
    )
    a_tree_holder.append(a_tree)

    def on_ai_double_click(_event):
        sel = a_tree.selection()
        if not sel:
            return
        vals = a_tree.item(sel[0], "values")
        if vals:
            try:
                open_ai_behavior_modal(parent.winfo_toplevel(), int(vals[0]))
            except (ValueError, TypeError):
                pass

    a_tree.bind("<Double-1>", on_ai_double_click)

    vis_container.pack(fill="both", expand=True, padx=8, pady=(0, 8))
    return v_tree, h_tree, a_tree, vis_lbl, hid_lbl, ai_lbl


def build_details_page(parent):
    hdr = ttk.Frame(parent)
    hdr.pack(fill="x", padx=8, pady=(8, 4))
    lbl = ttk.Label(hdr, text="ALL SYSTEM PROCESSES DETAILS", anchor="w")
    lbl.pack(side="left")

    holder = ttk.Frame(parent)
    holder.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    d_tree_holder = []
    make_end_process_btn(hdr, lambda: d_tree_holder[0]).pack(side="right")

    d_tree = create_tree(
        holder,
        columns=("pid", "name", "status", "cpu", "gpu", "memory"),
        headings={
            "pid": "PID",
            "name": "Name",
            "status": "Status",
            "cpu": "CPU %",
            "gpu": "GPU %",
            "memory": "Memory",
        },
        widths={"pid": 70, "name": 225, "status": "95", "cpu": 80, "gpu": 80, "memory": 125},
        anchors={"pid": "center", "name": "w", "status": "center", "cpu": "e", "gpu": "e", "memory": "e"},
    )
    d_tree_holder.append(d_tree)
    return d_tree


def open_post_scan_modal(parent_win, title: str, columns, headings, widths, anchors, rows, report_obj):
    win = tk.Toplevel(parent_win)
    win.title(f"AGENTSEC - {title}")
    win.geometry("780x440")
    win.configure(bg=NEON_BG)

    top = ttk.Frame(win)
    top.pack(fill="x", padx=10, pady=(10, 6))
    ttk.Label(top, text=title.upper(), anchor="w").pack(side="left")

    def save_from_modal():
        chosen = filedialog.asksaveasfilename(
            parent=win,
            title="Save Report",
            defaultextension=".txt",
            filetypes=[("Text Report", "*.txt"), ("JSON Report", "*.json")],
        )
        if chosen and report_obj:
            saved = export_report(report_obj, chosen)
            messagebox.showinfo("AGENTSEC", f"Saved to:\n{saved}", parent=win)

    if report_obj:
        ttk.Button(top, text="Save Report", command=save_from_modal).pack(side="right")

    tree = create_tree(win, columns, headings, widths, anchors)
    for r in rows:
        tree.insert("", "end", values=r)


def open_full_report_modal(parent_win, report_obj):
    win = tk.Toplevel(parent_win)
    win.title("AGENTSEC - Full Scan Report")
    win.geometry("760x480")
    win.configure(bg=NEON_BG)

    top = ttk.Frame(win)
    top.pack(fill="x", padx=10, pady=(10, 6))
    ttk.Label(top, text="FULL SCAN REPORT", anchor="w").pack(side="left")

    def save_report():
        chosen = filedialog.asksaveasfilename(
            parent=win,
            title="Save Report",
            defaultextension=".txt",
            filetypes=[("Text Report", "*.txt"), ("JSON Report", "*.json")],
        )
        if chosen:
            saved = export_report(report_obj, chosen)
            messagebox.showinfo("AGENTSEC", f"Saved to:\n{saved}", parent=win)

    ttk.Button(top, text="Save Report", style="Neon.TButton", command=save_report).pack(side="right")

    txt_frame = ttk.Frame(win, style="Card.TFrame")
    txt_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))

    txt = tk.Text(
        txt_frame,
        bg=NEON_CARD,
        fg=NEON_TEXT,
        insertbackground=NEON_CYAN,
        font=("Consolas", 9),
        wrap="word",
        relief="flat",
    )
    sb = ttk.Scrollbar(txt_frame, orient="vertical", command=txt.yview)
    txt.configure(yscrollcommand=sb.set)
    txt.pack(side="left", fill="both", expand=True, padx=4, pady=4)
    sb.pack(side="right", fill="y", padx=(0, 4), pady=4)

    txt.insert("1.0", format_report_text(report_obj))
    txt.configure(state="disabled")


def build_scanner_page(parent):
    latest_report = {"data": None}

    bar_card = ttk.Frame(parent, style="Card.TFrame")
    bar_card.pack(fill="x", padx=8, pady=(8, 4))

    bar_inner = ttk.Frame(bar_card, style="Card.TFrame")
    bar_inner.pack(fill="x", padx=8, pady=6)

    path_var = tk.StringVar()
    key_var = tk.StringVar()

    key_hint_lbl = ttk.Label(bar_inner, text="Key:", style="CardTitle.TLabel")
    key_entry = ttk.Entry(bar_inner, textvariable=key_var, width=16, font=("Consolas", 9))
    path_entry = ttk.Entry(bar_inner, textvariable=path_var, font=("Consolas", 9))

    key_hint_lbl.pack(side="left", padx=(0, 3))
    key_entry.pack(side="left", padx=(0, 6))
    path_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))

    def browse_file():
        selected = filedialog.askopenfilename(title="Select a file to scan")
        if selected:
            path_var.set(selected)

    def browse_folder():
        selected = filedialog.askdirectory(title="Select a folder to scan")
        if selected:
            path_var.set(selected)

    actions_bar = ttk.Frame(parent)
    actions_bar.pack(fill="x", padx=8, pady=(0, 6))

    def require_report():
        rep = latest_report["data"]
        if not rep:
            messagebox.showinfo("AGENTSEC", "Run a scan first to inspect results.")
            return None
        return rep

    def show_report_action():
        rep = require_report()
        if rep:
            open_full_report_modal(parent.winfo_toplevel(), rep)

    def show_file_notes_action():
        rep = require_report()
        if not rep:
            return
        items = rep.get("file_notes") or []
        rows = []
        for idx, nf in enumerate(items, start=1):
            loc = nf.get("location", "-")
            if nf.get("file"):
                loc = f"{nf['file']} [{loc}]"
            rows.append((
                f"#{idx} {loc}",
                nf.get("tag", "Note"),
                nf.get("detail", ""),
            ))
        if not rows:
            rows.append(("-", "Info", "No extra notes recorded for this target."))
        open_post_scan_modal(
            parent.winfo_toplevel(),
            "File Notes",
            columns=("loc", "tag", "detail"),
            headings={"loc": "File / Location", "tag": "Note Tag", "detail": "Observation"},
            widths={"loc": 185, "tag": 145, "detail": 410},
            anchors={"loc": "w", "tag": "center", "detail": "w"},
            rows=rows,
            report_obj=rep,
        )

    def show_encoded_action():
        rep = require_report()
        if not rep:
            return
        items = rep.get("encoded_items") or []
        rows = []
        for idx, it in enumerate(items, start=1):
            loc = it.get("location", "-")
            if it.get("file"):
                loc = f"{it['file']} [{loc}]"
            rows.append((
                f"#{idx} {loc}",
                it.get("encoding", "Encoded"),
                it.get("raw", "")[:50],
                it.get("decoded", ""),
            ))
        if not rows:
            rows.append(("-", "Info", "-", "No encoded strings detected in scanned target."))
        open_post_scan_modal(
            parent.winfo_toplevel(),
            "Encoded Texts",
            columns=("loc", "enc", "raw", "decoded"),
            headings={"loc": "Location", "enc": "Encoding", "raw": "Encoded", "decoded": "Decoded"},
            widths={"loc": 145, "enc": 95, "raw": 190, "decoded": 310},
            anchors={"loc": "w", "enc": "center", "raw": "w", "decoded": "w"},
            rows=rows,
            report_obj=rep,
        )

    def show_encrypted_action():
        rep = require_report()
        if not rep:
            return
        items = rep.get("encrypted_items") or []
        rows = []
        for idx, it in enumerate(items, start=1):
            loc = it.get("location", "-")
            if it.get("file"):
                loc = f"{it['file']} [{loc}]"
            rows.append((
                f"#{idx} {loc}",
                it.get("kind", "Encrypted"),
                it.get("sample", "")[:50],
                it.get("decrypted", ""),
            ))
        if not rows:
            rows.append(("-", "Info", "-", "No encrypted or high-entropy blocks detected."))
        open_post_scan_modal(
            parent.winfo_toplevel(),
            "Encrypted Texts & Decryption",
            columns=("loc", "kind", "cipher", "plain"),
            headings={"loc": "Location", "kind": "Type / Status", "cipher": "Cipher / Sample", "plain": "Decrypted Result"},
            widths={"loc": 145, "kind": 140, "cipher": 175, "plain": 280},
            anchors={"loc": "w", "kind": "center", "cipher": "w", "plain": "w"},
            rows=rows,
            report_obj=rep,
        )

    def show_scanned_files_action():
        rep = require_report()
        if not rep:
            return
        files = rep.get("scanned_files") or []
        rows = []
        for idx, f_info in enumerate(files, start=1):
            rows.append((
                f"#{idx} {f_info.get('name', '?')}",
                f"{f_info.get('status', '?')} ({f_info.get('risk', 0)}%)",
                f_info.get("size", "-"),
                f"{str(f_info.get('sha256', ''))[:16]}... | {f_info.get('path', '')}",
            ))
        if not rows:
            rows.append(("-", "Info", "-", "No files recorded."))
        open_post_scan_modal(
            parent.winfo_toplevel(),
            "Scanned Files",
            columns=("file", "status", "size", "meta"),
            headings={"file": "File", "status": "Status / Risk", "size": "Size", "meta": "SHA-256 & Path"},
            widths={"file": 175, "status": 125, "size": 80, "meta": 360},
            anchors={"file": "w", "status": "center", "size": "e", "meta": "w"},
            rows=rows,
            report_obj=rep,
        )

    ttk.Button(actions_bar, text="View Report", command=show_report_action).pack(side="left", padx=(0, 4))
    ttk.Button(actions_bar, text="File Notes", command=show_file_notes_action).pack(side="left", padx=(0, 4))
    ttk.Button(actions_bar, text="Encoded Texts", command=show_encoded_action).pack(side="left", padx=(0, 4))
    ttk.Button(actions_bar, text="Encrypted Texts", command=show_encrypted_action).pack(side="left", padx=(0, 4))
    ttk.Button(actions_bar, text="Scanned Files", command=show_scanned_files_action).pack(side="left")

    banner = tk.Frame(parent, bg="#0D1B2A", highlightbackground=NEON_CYAN, highlightthickness=1)
    banner.pack(fill="x", padx=8, pady=(0, 6))

    status_lbl = tk.Label(
        banner,
        text="READY TO SCAN",
        bg="#0D1B2A",
        fg=NEON_CYAN,
        font=("Consolas", 11, "bold"),
        anchor="w",
    )
    status_lbl.pack(side="left", padx=12, pady=8)

    score_lbl = tk.Label(
        banner,
        text="SCORE: --/100",
        bg="#0D1B2A",
        fg=NEON_PURPLE,
        font=("Consolas", 10, "bold"),
        anchor="e",
    )
    score_lbl.pack(side="right", padx=12, pady=8)

    grid_frame = ttk.Frame(parent)
    grid_frame.pack(fill="x", padx=8, pady=(0, 6))

    def make_info_box(p_frame, title, accent_fg):
        box = ttk.Frame(p_frame, style="Card.TFrame")
        box.pack(side="left", fill="both", expand=True, padx=(0, 4))
        t_lbl = ttk.Label(box, text=title, style="CardTitle.TLabel")
        t_lbl.configure(foreground=accent_fg)
        t_lbl.pack(anchor="w", padx=8, pady=(5, 1))
        val = ttk.Label(box, text="-", style="CardVal.TLabel")
        val.pack(anchor="w", padx=8, pady=(0, 6))
        return val

    name_val = make_info_box(grid_frame, "TARGET", NEON_CYAN)
    type_val = make_info_box(grid_frame, "TYPE", NEON_PURPLE)
    stat_val = make_info_box(grid_frame, "SIZE / FILES", NEON_AMBER)
    sig_val = make_info_box(grid_frame, "SIGNATURE / SHA256", NEON_PINK)

    table_frame = ttk.Frame(parent, style="Card.TFrame")
    table_frame.pack(fill="both", expand=True, padx=8, pady=(0, 6))

    cols = ("location", "rule", "detail")
    findings_tree = ttk.Treeview(table_frame, columns=cols, show="headings", height=5)
    findings_tree.heading("location", text="Location / Item")
    findings_tree.heading("rule", text="Rule / Level")
    findings_tree.heading("detail", text="Summary")
    findings_tree.column("location", width=155, anchor="w")
    findings_tree.column("rule", width=145, anchor="center")
    findings_tree.column("detail", width=370, anchor="w")

    sb = ttk.Scrollbar(table_frame, orient="vertical", command=findings_tree.yview)
    findings_tree.configure(yscrollcommand=sb.set)
    findings_tree.pack(side="left", fill="both", expand=True, padx=(2, 0), pady=2)
    sb.pack(side="right", fill="y", padx=(0, 2), pady=2)

    dnd_hint = (
        "Drag & Drop a file or folder here | Pre-Screen Security Scanner"
        if HAS_WINDND
        else "Paste path here | Pre-Screen Security Scanner"
    )
    advice_box = tk.Frame(parent, bg="#0C1526", highlightbackground=NEON_PURPLE, highlightthickness=1)
    advice_box.pack(fill="x", padx=8, pady=(0, 8))

    advice_lbl = tk.Label(
        advice_box,
        text=dnd_hint,
        bg="#0C1526",
        fg=NEON_TEXT,
        font=("Consolas", 9),
        anchor="w",
        justify="left",
        wraplength=680,
    )
    advice_lbl.pack(fill="x", padx=10, pady=6)

    def set_banner_style(level_key):
        if level_key == "High Risk":
            bg, fg, border = "#260816", NEON_PINK, NEON_PINK
        elif level_key == "Caution":
            bg, fg, border = "#241905", NEON_AMBER, NEON_AMBER
        elif level_key == "Safe":
            bg, fg, border = "#06221E", NEON_CYAN, NEON_CYAN
        else:
            bg, fg, border = "#0D1B2A", NEON_PURPLE, NEON_PURPLE

        banner.configure(bg=bg, highlightbackground=border)
        status_lbl.configure(bg=bg, fg=fg)
        score_lbl.configure(bg=bg, fg=fg)

    def open_red_screen_alert(score_val, t_name, adv_text):
        alert_win = tk.Toplevel(parent.winfo_toplevel())
        alert_win.title("RED ALERT - CRITICAL RISK (> 70%)")
        alert_win.geometry("460x220")
        alert_win.configure(bg="#3B0514")
        alert_win.attributes("-topmost", True)

        tk.Label(
            alert_win,
            text="RED ALERT: CRITICAL RISK DETECTED",
            bg="#3B0514",
            fg="#FF4D6D",
            font=("Consolas", 13, "bold"),
        ).pack(pady=(16, 6))

        tk.Label(
            alert_win,
            text=f"Target: {t_name}   |   Risk Score: {score_val}/100",
            bg="#3B0514",
            fg="#FFFFFF",
            font=("Consolas", 10, "bold"),
        ).pack(pady=(0, 8))

        tk.Label(
            alert_win,
            text=adv_text,
            bg="#3B0514",
            fg="#FFD6E0",
            font=("Consolas", 9),
            wraplength=420,
            justify="center",
        ).pack(padx=14, pady=(0, 14))

        tk.Button(
            alert_win,
            text="Acknowledge Alert",
            bg="#FF2A85",
            fg="#FFFFFF",
            activebackground="#FF4D6D",
            activeforeground="#FFFFFF",
            relief="flat",
            font=("Consolas", 10, "bold"),
            padx=16,
            pady=6,
            command=alert_win.destroy,
        ).pack()

    def trigger_risk_screen_alert(res):
        if not res or "error" in res:
            return
        score_val = res.get("max_risk") if res.get("type") == "folder" else res.get("risk", 0)
        t_name = res.get("name") or res.get("folder") or "Target"
        adv_text = res.get("advice", "High risk detected.")

        if isinstance(score_val, (int, float)) and score_val > 70:
            log_event("RED_ALERT", f"Risk > 70% ({score_val}/100) on '{t_name}'")
            open_red_screen_alert(score_val, t_name, adv_text)

    def render_result(res):
        latest_report["data"] = res if "error" not in res else None
        for row in findings_tree.get_children():
            findings_tree.delete(row)

        if "error" in res:
            set_banner_style("Caution")
            status_lbl.config(text="SCAN ERROR")
            score_lbl.config(text="SCORE: --")
            name_val.config(text="-")
            type_val.config(text="-")
            stat_val.config(text="-")
            sig_val.config(text="-")
            findings_tree.insert("", "end", values=("Path", "Notice", res["error"]))
            advice_lbl.config(text="Check the path and try again.")
            return

        label = res.get("status_label") or res.get("status") or "Result"
        set_banner_style(res.get("status", ""))
        status_lbl.config(text=str(label).upper())

        enc_cnt = len(res.get("encoded_items") or [])
        encr_cnt = len(res.get("encrypted_items") or [])
        notes_cnt = len(res.get("file_notes") or [])
        files_cnt = len(res.get("scanned_files") or [])

        if res.get("type") == "folder":
            score_lbl.config(text=f"MAX RISK: {res['max_risk']}/100")
            name_val.config(text=res["name"])
            type_val.config(text="Folder")
            stat_val.config(text=f"{res['total_files']} files")
            sig_val.config(text=f"High:{res['high_count']} | Rev:{res['caution_count']}")

            if res["flagged_items"]:
                for item in res["flagged_items"][:25]:
                    d = item["details"]
                    item_lbl = f"{item.get('status_label', 'Flagged')} ({item['risk']}%)"
                    top_finding = item["findings"][0] if item.get("findings") else {}
                    rule_txt = top_finding.get("rule", "Heuristic")
                    detail_txt = top_finding.get("detail", "Review findings before trusting")
                    findings_tree.insert("", "end", values=(d["name"], f"{item_lbl} | {rule_txt}", detail_txt))
            else:
                findings_tree.insert("", "end", values=("All Scanned Files", "Safe", "No agent-security red flags or risky patterns detected."))
        else:
            d = res["details"]
            sha_short = (d.get("sha256") or "")[:16]
            score_lbl.config(text=f"RISK: {res['risk']}/100")
            name_val.config(text=d["name"])
            type_val.config(text=d["kind"])
            stat_val.config(text=d["size"])
            sig_val.config(text=f"{d['signed']} | {sha_short}...")

            if res.get("findings"):
                for f_item in res["findings"]:
                    findings_tree.insert(
                        "",
                        "end",
                        values=(f_item["location"], f"{f_item['rule']} (+{f_item['points']})", f_item["detail"]),
                    )
            else:
                findings_tree.insert("", "end", values=("Full Scan", "Safe", f"SHA-256: {d.get('sha256', '-')}"))

        dur = res.get("scan_duration_sec", 0)
        advice_lbl.config(
            text=(
                f"Advice ({dur}s): {res.get('advice', '')} | Notes:{notes_cnt} | "
                f"Encoded:{enc_cnt} | Encrypted:{encr_cnt} | Files:{files_cnt}"
            )
        )
        trigger_risk_screen_alert(res)

    def worker(target_path, key_text):
        try:
            res = scan_file(target_path, include_lines=False, decryption_key=key_text)
        except Exception as exc:
            res = {"error": f"Unexpected scan error: {exc}"}
        parent.after(0, lambda r=res: render_result(r))

    def start_scan(override_path=None):
        target = (override_path if override_path is not None else path_var.get()).strip().strip('"')
        key_text = key_var.get()
        if not target:
            messagebox.showwarning("AGENTSEC", "Select or drop a file or folder first.")
            return
        path_var.set(target)
        set_banner_style("")
        status_lbl.config(text="SCANNING...")
        score_lbl.config(text="IN PROGRESS")
        for row in findings_tree.get_children():
            findings_tree.delete(row)
        threading.Thread(target=worker, args=(target, key_text), daemon=True).start()

    def on_files_dropped(dropped_files):
        if dropped_files:
            raw_p = dropped_files[0]
            if isinstance(raw_p, bytes):
                raw_p = raw_p.decode("utf-8", errors="ignore")
            start_scan(str(raw_p))

    if HAS_WINDND:
        try:
            windnd.hook_dropfiles(parent.winfo_toplevel(), func=on_files_dropped)
        except Exception:
            pass

    ttk.Button(bar_inner, text="File", command=browse_file).pack(side="left", padx=(0, 4))
    ttk.Button(bar_inner, text="Folder", command=browse_folder).pack(side="left", padx=(0, 6))
    ttk.Button(bar_inner, text="Scan", style="Neon.TButton", command=lambda: start_scan()).pack(side="left")


def build_logs_page(parent):
    top = ttk.Frame(parent)
    top.pack(fill="x", padx=8, pady=(8, 4))

    ttk.Label(top, text="DEMO EVENT & AUDIT LOG", anchor="w").pack(side="left")

    def refresh_logs():
        for r in log_tree.get_children():
            log_tree.delete(r)
        for ev in reversed(get_event_log()):
            log_tree.insert("", "end", values=(ev["timestamp"], ev["category"], ev["message"]))

    def save_all_logs():
        entries = get_event_log()
        if not entries:
            messagebox.showinfo("AGENTSEC", "No events recorded yet.")
            return
        chosen = filedialog.asksaveasfilename(
            title="Save Event Log",
            defaultextension=".json",
            filetypes=[("JSON Log", "*.json"), ("Text Log", "*.txt")],
        )
        if chosen:
            export_report({"events": entries}, chosen)
            messagebox.showinfo("AGENTSEC", f"Event log saved to:\n{chosen}")

    ttk.Button(top, text="Export Log", command=save_all_logs).pack(side="right", padx=(4, 0))
    ttk.Button(top, text="Refresh", command=refresh_logs).pack(side="right")

    holder = ttk.Frame(parent)
    holder.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    log_tree = create_tree(
        holder,
        columns=("time", "cat", "msg"),
        headings={"time": "Timestamp", "cat": "Event", "msg": "Details"},
        widths={"time": 145, "cat": 115, "msg": 410},
        anchors={"time": "center", "cat": "center", "msg": "w"},
    )

    log_event("SYSTEM", "AGENTSEC initialized.")
    refresh_logs()
    return refresh_logs


init_processes()

root = tk.Tk()
root.title("AGENTSEC")
root.geometry("920x580")
apply_theme(root)

main_layout = ttk.Frame(root)
main_layout.pack(fill="both", expand=True)

content_area = ttk.Frame(main_layout)
content_area.pack(side="left", fill="both", expand=True)

right_sidebar = tk.Frame(
    main_layout,
    bg="#060A12",
    width=195,
    highlightbackground=NEON_BORDER,
    highlightthickness=1,
)
right_sidebar.pack(side="right", fill="y")
right_sidebar.pack_propagate(False)

logo_box = tk.Frame(right_sidebar, bg="#0B1324", highlightbackground=NEON_CYAN, highlightthickness=1)
logo_box.pack(fill="x", padx=10, pady=(12, 16))

tk.Label(
    logo_box,
    text="AGENTSEC",
    bg="#0B1324",
    fg=NEON_CYAN,
    font=("Consolas", 18, "bold"),
).pack(pady=(8, 0))

tk.Label(
    logo_box,
    text="CYBER OBSERVER & SCAN",
    bg="#0B1324",
    fg=NEON_PINK,
    font=("Consolas", 8, "bold"),
).pack(pady=(0, 8))

observer_page = ttk.Frame(content_area)
details_page = ttk.Frame(content_area)
scanner_page = ttk.Frame(content_area)
logs_page = ttk.Frame(content_area)

visible_tree, hidden_tree, ai_agent_tree, vis_count_lbl, hid_count_lbl, ai_count_lbl = build_observer_page(observer_page)
details_tree = build_details_page(details_page)
build_scanner_page(scanner_page)
refresh_logs_fn = build_logs_page(logs_page)

nav_buttons = {}
pages = {
    "observer": observer_page,
    "details": details_page,
    "scanner": scanner_page,
    "logs": logs_page,
}


def select_page(page_key):
    if page_key == "logs":
        refresh_logs_fn()
    for key, frame in pages.items():
        if key == page_key:
            frame.pack(fill="both", expand=True)
            nav_buttons[key].configure(
                bg="#13223D",
                fg=NEON_CYAN,
                highlightbackground=NEON_CYAN,
                highlightthickness=1,
            )
        else:
            frame.pack_forget()
            nav_buttons[key].configure(
                bg=NEON_CARD,
                fg=NEON_MUTED,
                highlightbackground=NEON_BORDER,
                highlightthickness=1,
            )


tab_specs = [
    ("observer", "Observer"),
    ("details", "Details"),
    ("scanner", "Scanner"),
    ("logs", "Event Log"),
]

for key, label_txt in tab_specs:
    btn = tk.Button(
        right_sidebar,
        text=label_txt,
        bg=NEON_CARD,
        fg=NEON_MUTED,
        activebackground="#172A4D",
        activeforeground=NEON_CYAN,
        relief="flat",
        font=("Consolas", 10, "bold"),
        anchor="w",
        padx=14,
        pady=10,
        cursor="hand2",
        command=lambda k=key: select_page(k),
    )
    btn.pack(fill="x", padx=10, pady=4)
    nav_buttons[key] = btn

select_page("observer")

root.after(400, schedule_telemetry_poll)
root.mainloop()