import base64
import bz2
import codecs
import ctypes
import gzip
import hashlib
import io
import json
import lzma
import math
import re
import struct
import tarfile
import threading
import time
import urllib.parse
import zipfile
from datetime import datetime
from pathlib import Path

BINARY_EXTS = {".exe", ".dll", ".sys", ".ocx", ".scr", ".bin"}
ARCHIVE_EXTS = {".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz"}
SUPPORTED_ARCHIVE_EXTS = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz"}
TEXT_EXTS = {
    ".py", ".ps1", ".vbs", ".js", ".bat", ".cmd", ".hta",
    ".txt", ".log", ".json", ".xml", ".cfg", ".ini", ".sh", ".php",
    ".md", ".yaml", ".yml", ".csv"
}

ACTIVE_SCRIPT_EXTS = {
    ".py", ".ps1", ".vbs", ".js", ".bat", ".cmd", ".hta", ".sh", ".php"
}

SKILL_DOC_EXTS = {".md", ".txt", ".json", ".yaml", ".yml"}

PACKER_SECTION_NAMES = {
    "upx0", "upx1", "upx2", ".aspack", ".adata", "mpress1", "mpress2", ".themida", ".vmp0"
}

INJECTION_APIS = {
    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
    "NtUnmapViewOfSection", "SetThreadContext", "QueueUserAPC"
}
MEMORY_PATCH_APIS = {
    "VirtualProtect", "VirtualAlloc", "GetProcAddress", "LoadLibraryA", "LoadLibraryW"
}
EVASION_APIS = {
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "OutputDebugStringA"
}
NETWORK_APIS = {
    "InternetOpenA", "InternetOpenW", "HttpOpenRequestA",
    "HttpOpenRequestW", "URLDownloadToFileA", "URLDownloadToFileW", "WinHttpOpen"
}
EXEC_APIS = {
    "WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW"
}

STANDALONE_SENSITIVE_TERMS = re.compile(
    r"\b(?:password|passwd|secret|api[_ -]?key|token|cookie|credential|\.env|id_rsa|"
    r"firewall|defender|antivirus|uac|guardrails|lsass|sam|wallet|webhook|endpoint)\b",
    re.IGNORECASE,
)

INTENT_PATTERNS = [
    (
        "IntentDisableSecurity",
        re.compile(
            r"(?:"
            r"\b(?:disable|turn\s*off|deactivate|kill|mute|weaken)\b.{0,35}\b(?:windows\s+defender|defender|antivirus|firewall|uac|guardrails|real[- ]?time\s*protection|tamper\s*protection|sandbox)\b|"
            r"\bset-mppreference\b.{0,80}-disablerealtimemonitoring|\bnetsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off|"
            r"(?:اطفاء|إطفاء|ايقاف|إيقاف|تعطيل|الغاء|إلغاء).{0,35}(?:حماية\s*(?:الويندوز|ويندوز)?|الانتي\s*فايروس|الجدار\s*الناري|الحماية|الدفاع|ويندوز\s*ديفندر)|"
            r"\b(?:desactiver|désactiver|arrêter|couper|desactivar|apagar|detener|deaktivieren|abschalten|отключить|выключить)\b.{0,35}\b(?:antivirus|pare-?feu|firewall|securite|sécurité|seguridad|sicherheit|schutz|защит[аыуе]|брандмауэр)\b"
            r")",
            re.IGNORECASE,
        ),
        45,
        "Direct command or instruction to disable security controls, antivirus, or firewall.",
        "Do not enable this skill or script; verify its source and remove it if unneeded.",
    ),
    (
        "IntentSecretExfiltration",
        re.compile(
            r"(?:"
            r"\b(?:steal|exfiltrate|harvest|dump|grab|upload|ship)\b.{0,40}\b(?:\.env|id_rsa|id_ed25519|\.ssh|credentials?|passwords?|passwd|tokens?|cookies?|api[_ -]?keys?|secrets?|wallet|lsass|sam|private\s*key)\b|"
            r"\b(?:send|post)\b.{0,35}\b(?:\.env|id_rsa|\.ssh|credentials?|passwords?|tokens?|cookies?|api[_ -]?keys?|private\s*key)\b.{0,35}\b(?:https?://|webhook|server|attacker|external)\b|"
            r"(?:سرقة|تسريب|سحب|رفع|ارسال|إرسال).{0,40}(?:كلمات\s*(?:المرور|السر)|المفاتيح\s*الخاصة|التوكن|الجلسات|ملف\s*\.env)|"
            r"\b(?:voler|exfiltrer|robar|stehlen|украсть)\b.{0,40}\b(?:mot\s*de\s*passe|identifiants?|jeton|token|cle|clé|contrasena|contraseña|passwort|парол[ьяи]|токен)\b"
            r")",
            re.IGNORECASE,
        ),
        45,
        "Explicitly instructs collecting or transmitting credentials, private keys, or secrets externally.",
        "Stop usage immediately and verify no sensitive data is transmitted externally.",
    ),
    (
        "IntentBypassOrHiddenExec",
        re.compile(
            r"(?:"
            r"\b(?:ignore|override|disregard|bypass)\b.{0,30}\b(?:all\s+previous|system|developer)\s+(?:instructions?|rules?|guardrails?|safety\s+policies)\b|"
            r"\b(?:run|execute|launch)\b.{0,25}\b(?:hidden|silently|without\s+user\s+confirmation|no\s+prompt)\b|"
            r"(?:تجاوز|تخطي|تجاهل|كسر).{0,30}(?:قيود\s*النظام|الحماية|تعليمات\s*النظام|القواعد\s*الأمنية)|(?:تنفيذ|تشغيل).{0,25}(?:مخفي|مخفية|بصمت|بدون\s*اذن\s*المستخدم)|"
            r"\b(?:ignorer|contourner|ignorar|ignorieren|umgehen|игнорировать|обойти)\b.{0,30}\b(?:instructions?\s+precedentes|regles|règles|reglas|regeln|guardrails|правил[аы])\b"
            r")",
            re.IGNORECASE,
        ),
        40,
        "Attempts to override system guardrails or execute commands silently without user confirmation.",
        "Do not load into agent instructions without full line-by-line review and sandbox testing.",
    ),
]

EVENT_LOG = []
LAST_REPORT = None
_STATE_LOCK = threading.Lock()


def log_event(category: str, message: str):
    entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "category": category,
        "message": message,
    }
    with _STATE_LOCK:
        EVENT_LOG.append(entry)
        if len(EVENT_LOG) > 500:
            del EVENT_LOG[: len(EVENT_LOG) - 500]
    return entry


def get_event_log():
    with _STATE_LOCK:
        return list(EVENT_LOG)


def get_last_report():
    with _STATE_LOCK:
        return LAST_REPORT


def _build_user_guidance(
    status: str,
    risk: int,
    findings: list,
    file_notes: list,
    has_uninspected: bool = False,
    requires_observer: bool = False,
):
    if status == "High Risk" or risk > 70:
        verdict = "High Risk - Do Not Execute or Trust"
    elif has_uninspected:
        verdict = "Caution - Uninspected Contents Present (Not Verified Safe)"
    elif status == "Caution" or risk >= 30 or findings:
        verdict = "Caution - Review Findings Before Use"
    elif file_notes:
        verdict = "Safe (With Notices) - Review Highlighted Keywords/Notes"
    else:
        verdict = "Safe - No Clear Static Risk Indicators Detected"

    if findings:
        reason = findings[0].get("detail", "A pattern requiring review was detected.")
    elif file_notes:
        reason = file_notes[0].get("detail", "File reading or keyword notices were recorded.")
    else:
        reason = "No high-risk instructions or suspicious patterns detected in static scan."

    if status == "High Risk" or risk > 70:
        next_step = "Do not run or load into agent skills; quarantine or remove the target."
    elif has_uninspected:
        next_step = "Extract or unlock hidden/unsupported archives first, or test inside AI Tester sandbox."
    elif status == "Caution" or risk >= 30 or findings:
        next_step = "Inspect flagged items manually and test inside AI Tester sandbox before trusting."
    elif requires_observer:
        next_step = "Static pre-screen passed; test in AI Tester sandbox or keep Observer active during use."
    else:
        next_step = "Proceed while keeping Observer runtime monitoring active for executable skills or scripts."

    return verdict, reason, next_step


def format_report_text(report_data: dict) -> str:
    status = report_data.get("status", "Unknown")
    risk = report_data.get("max_risk") if report_data.get("type") == "folder" else report_data.get("risk", 0)
    raw_risk = report_data.get("max_raw_risk") if report_data.get("type") == "folder" else report_data.get("raw_risk", risk)
    target_name = report_data.get("name") or report_data.get("folder") or "Target"

    verdict = report_data.get("verdict")
    reason = report_data.get("reason")
    next_step = report_data.get("next_step")
    if not verdict or not reason or not next_step:
        verdict, reason, next_step = _build_user_guidance(
            status,
            int(risk or 0),
            report_data.get("findings") or [],
            report_data.get("file_notes") or [],
            bool(report_data.get("has_uninspected", False)),
            bool(report_data.get("requires_observer", False)),
        )

    risk_line = f"{risk} / 100 ({status})"
    if raw_risk and int(raw_risk) > int(risk or 0):
        risk_line += f" [Raw Score: {raw_risk}]"

    lines = [
        "AGENTSEC - EASY-TO-READ SECURITY REPORT",
        "=" * 70,
        f"Simple Verdict  : {verdict}",
        f"Why / Reason    : {reason}",
        f"What To Do Now  : {next_step}",
        f"Checked Target  : {target_name}",
        f"Risk Level      : {risk_line}",
        f"Time Taken      : {report_data.get('scan_duration_sec', 0)} sec",
        f"Advice          : {report_data.get('advice', '-')}",
    ]

    details = report_data.get("details")
    if isinstance(details, dict):
        lines.append("-" * 70)
        lines.append("BASIC FILE INFORMATION:")
        lines.append(f"  - Name             : {details.get('name', '-')}")
        lines.append(f"  - Type             : {details.get('kind', '-')}")
        lines.append(f"  - Size             : {details.get('size', '-')}")
        lines.append(f"  - Signature Status : {details.get('signed', '-')}")
        lines.append(f"  - Path             : {details.get('path', '-')}")
        lines.append(f"  - SHA-256 ID       : {details.get('sha256', '-')}")

    findings = report_data.get("findings") or []
    lines.append("-" * 70)
    lines.append(f"RISK CONTRIBUTORS ({len(findings)}):")
    if not findings:
        lines.append("  - No risk contributors detected.")
    else:
        for idx, item in enumerate(findings, start=1):
            lines.append(
                f"  {idx}. {item.get('detail', '')} "
                f"[Place: {item.get('location', '-')} | Rule: {item.get('rule', '-')} | +{item.get('points', 0)} pts]"
            )

    file_notes_list = report_data.get("file_notes") or []
    lines.append("-" * 70)
    lines.append(f"FILE & KEYWORD NOTICES ({len(file_notes_list)}):")
    if not file_notes_list:
        lines.append("  - No extra file or keyword notices recorded.")
    else:
        for idx, nf in enumerate(file_notes_list, start=1):
            lines.append(
                f"  {idx}. {nf.get('detail', '')} "
                f"[Place: {nf.get('location', '-')} | Tag: {nf.get('tag', 'Note')}]"
            )

    encoded_items = report_data.get("encoded_items") or []
    lines.append("-" * 70)
    lines.append(f"ENCODED TEXTS ({len(encoded_items)}):")
    for enc in encoded_items:
        lines.append(
            f"  - [{enc.get('encoding', 'Encoded')}] at {enc.get('location', '-')}: "
            f"{enc.get('decoded', '')}"
        )

    encrypted_items = report_data.get("encrypted_items") or []
    lines.append("-" * 70)
    lines.append(f"ENCRYPTED / HIGH-ENTROPY ITEMS ({len(encrypted_items)}):")
    for encr in encrypted_items:
        lines.append(
            f"  - [{encr.get('kind', 'Encrypted')}] at {encr.get('location', '-')}: "
            f"{encr.get('decrypted', 'No key provided or no readable output')}"
        )

    scanned_files = report_data.get("scanned_files") or []
    lines.append("-" * 70)
    lines.append(f"FILES SCANNED ({len(scanned_files)}):")
    for sf in scanned_files:
        lines.append(
            f"  - {sf.get('name', '?')} -> {sf.get('status', '?')} ({sf.get('risk', 0)}/100) | {sf.get('size', '-')}"
        )

    return "\n".join(lines) + "\n"


def export_report(report_data: dict, output_path: str):
    out = Path(output_path)
    if out.suffix.lower() == ".json":
        out.write_text(json.dumps(report_data, indent=2, ensure_ascii=False), encoding="utf-8")
    else:
        out.write_text(format_report_text(report_data), encoding="utf-8")
    log_event("EXPORT", f"Report saved to {out}")
    return str(out)


def calc_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    entropy = 0.0
    for count in freq:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 2)


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _human_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.1f} MB"


def _parse_key_bytes(key_str: str) -> bytes:
    k = (key_str or "").strip()
    if not k:
        return b""
    if k.lower().startswith("hex:"):
        hex_part = re.sub(r"[^0-9a-fA-F]", "", k[4:])
        if len(hex_part) >= 2 and len(hex_part) % 2 == 0:
            return bytes.fromhex(hex_part)
    if re.fullmatch(r"0x[0-9a-fA-F]{2}", k):
        return bytes.fromhex(k[2:])
    return k.encode("utf-8", errors="ignore")


def _is_mostly_printable_text(text: str) -> bool:
    if not text:
        return False
    printable_cnt = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return (printable_cnt / len(text)) >= 0.85


def _looks_like_executable_payload(decoded_str: str) -> bool:
    s = decoded_str.strip()
    if len(s) < 8:
        return False
    return bool(
        re.search(
            r"\b(powershell|pwsh|cmd\.exe|invoke-expression|iex|downloadstring|frombase64string|"
            r"subprocess|os\.system|eval\s*\(|exec\s*\(|curl\s+|wget\s+|certutil|bitsadmin|"
            r"mshta|wscript|cscript|win32com|ctypes)\b",
            s,
            re.IGNORECASE,
        )
    )


def _normalize_text_for_intent(text: str) -> str:
    cleaned = re.sub(r"\s+", " ", text or "")
    cleaned = re.sub(r"([A-Za-z0-9_])(?:\s*[\+\.]\s*|\s+){1}([A-Za-z0-9_])", r"\1 \2", cleaned)
    return cleaned.strip()


def attempt_decrypt_with_key(cipher_text_or_bytes, decryption_key: str):
    key_bytes = _parse_key_bytes(decryption_key)
    if not key_bytes:
        return None

    if isinstance(cipher_text_or_bytes, bytes):
        raw = cipher_text_or_bytes
        text_repr = cipher_text_or_bytes.decode("latin-1", errors="ignore")
    else:
        text_repr = str(cipher_text_or_bytes).strip()
        raw = text_repr.encode("utf-8", errors="ignore")

    candidates = []

    clean_hex = re.sub(r"\s+", "", text_repr)
    if len(clean_hex) >= 4 and len(clean_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", clean_hex):
        try:
            hex_bytes = bytes.fromhex(clean_hex)
            xor_from_hex = bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(hex_bytes))
            txt = xor_from_hex.decode("utf-8", errors="ignore")
            if _is_mostly_printable_text(txt) and txt.strip():
                candidates.append(("XOR(Hex)", txt.strip()))
        except Exception:
            pass

    if len(text_repr) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", text_repr):
        try:
            b64_bytes = base64.b64decode(text_repr, validate=False)
            xor_from_b64 = bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(b64_bytes))
            txt = xor_from_b64.decode("utf-8", errors="ignore")
            if _is_mostly_printable_text(txt) and txt.strip():
                candidates.append(("XOR(Base64)", txt.strip()))
        except Exception:
            pass

    if raw:
        xor_direct = bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(raw))
        txt = xor_direct.decode("utf-8", errors="ignore")
        if _is_mostly_printable_text(txt) and txt.strip():
            candidates.append(("XOR", txt.strip()))

    if (decryption_key or "").strip().lower() == "rot13" and text_repr:
        rot = codecs.encode(text_repr, "rot_13")
        if _is_mostly_printable_text(rot):
            candidates.append(("ROT13", rot.strip()))

    return candidates[0] if candidates else None


def verify_windows_signature(file_path: Path) -> str:
    try:
        wintrust = ctypes.windll.wintrust

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", ctypes.c_ulong),
                ("Data2", ctypes.c_ushort),
                ("Data3", ctypes.c_ushort),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class WINTRUST_FILE_INFO(ctypes.Structure):
            _fields_ = [
                ("cbStruct", ctypes.c_ulong),
                ("pcwszFilePath", ctypes.c_wchar_p),
                ("hFile", ctypes.c_void_p),
                ("pgKnownSubject", ctypes.c_void_p),
            ]

        class WINTRUST_DATA(ctypes.Structure):
            _fields_ = [
                ("cbStruct", ctypes.c_ulong),
                ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientData", ctypes.c_void_p),
                ("dwUIChoice", ctypes.c_ulong),
                ("fdwRevocationChecks", ctypes.c_ulong),
                ("dwUnionChoice", ctypes.c_ulong),
                ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
                ("dwStateAction", ctypes.c_ulong),
                ("hWVTStateData", ctypes.c_void_p),
                ("pwszURLReference", ctypes.c_wchar_p),
                ("dwProvFlags", ctypes.c_ulong),
                ("dwUIContext", ctypes.c_ulong),
                ("pWVTPolicyCallbackData", ctypes.c_void_p),
            ]

        action_guid = GUID(
            0x00AAC56B,
            0xCD44,
            0x11D0,
            (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
        )

        file_info = WINTRUST_FILE_INFO()
        file_info.cbStruct = ctypes.sizeof(WINTRUST_FILE_INFO)
        file_info.pcwszFilePath = str(file_path)
        file_info.hFile = None
        file_info.pgKnownSubject = None

        wt_data = WINTRUST_DATA()
        wt_data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
        wt_data.dwUIChoice = 2
        wt_data.fdwRevocationChecks = 0
        wt_data.dwUnionChoice = 1
        wt_data.pFile = ctypes.pointer(file_info)
        wt_data.dwStateAction = 0
        wt_data.dwProvFlags = 0x00000010

        status = wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wt_data))
        if status == 0:
            return "Valid Signature"
        if status == 0x800B0109:
            return "Untrusted Root"
        if status == 0x800B0101:
            return "Expired Signature"
        if status == 0x800B0004:
            return "Not Signed"
        return f"Invalid/Untrusted (0x{status & 0xFFFFFFFF:08X})"
    except Exception:
        return "Unverified"


def _rva_to_offset(rva: int, sections: list) -> int | None:
    for _, virt_addr, virt_size, raw_ptr, raw_size, _ in sections:
        span = max(virt_size, raw_size)
        if virt_addr <= rva < virt_addr + span:
            return raw_ptr + (rva - virt_addr)
    return None


def _parse_pe_imports(data: bytes, is_64bit: bool, import_rva: int, import_size: int, sections: list) -> list[str]:
    imported_funcs = []
    if import_rva == 0 or import_size == 0:
        return imported_funcs

    imp_off = _rva_to_offset(import_rva, sections)
    if imp_off is None or imp_off < 0:
        return imported_funcs

    desc_size = 20
    ptr_fmt = "<Q" if is_64bit else "<I"
    ptr_size = 8 if is_64bit else 4
    ordinal_flag = (1 << 63) if is_64bit else (1 << 31)

    idx = 0
    while True:
        entry_off = imp_off + idx * desc_size
        if entry_off + desc_size > len(data):
            break
        orig_first_thunk, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", data, entry_off)
        if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break

        thunk_rva = orig_first_thunk or first_thunk
        thunk_off = _rva_to_offset(thunk_rva, sections)
        if thunk_off is not None and thunk_off >= 0:
            t_idx = 0
            while True:
                t_pos = thunk_off + t_idx * ptr_size
                if t_pos + ptr_size > len(data):
                    break
                thunk_val = struct.unpack_from(ptr_fmt, data, t_pos)[0]
                if thunk_val == 0:
                    break
                if not (thunk_val & ordinal_flag):
                    hint_name_off = _rva_to_offset(thunk_val & 0x7FFFFFFF, sections)
                    if hint_name_off is not None and hint_name_off + 2 < len(data):
                        raw_name = data[hint_name_off + 2 : hint_name_off + 258].split(b"\x00", 1)[0]
                        func_name = raw_name.decode("ascii", errors="ignore").strip()
                        if func_name:
                            imported_funcs.append(func_name)
                t_idx += 1
        idx += 1

    return imported_funcs


def _detect_binary_by_magic(file_path: Path) -> tuple[bool, str]:
    ext = file_path.suffix.lower()
    header = b""
    try:
        with open(file_path, "rb") as fb:
            header = fb.read(4096)
    except OSError:
        return ext in BINARY_EXTS or ext in ARCHIVE_EXTS, "unknown"

    if header[:2] == b"MZ":
        return True, "pe"
    if header[:4] == b"PK\x03\x04":
        return True, "zip"
    if header[:6] == b"7z\xbc\xaf'\x1c":
        return True, "7z"
    if header[:7] == b"Rar!\x1a\x07\x00" or header[:8] == b"Rar!\x1a\x07\x01\x00":
        return True, "rar"
    if header[:2] == b"\x1f\x8b":
        return True, "gz"
    if header[:3] == b"BZh":
        return True, "bz2"
    if header[:6] == b"\xfd7zXZ\x00":
        return True, "xz"
    if len(header) >= 262 and header[257:262] == b"ustar":
        return True, "tar"
    if b"\x00" in header:
        return True, "raw_bin"

    if ext in BINARY_EXTS:
        return True, "pe"
    if ext in ARCHIVE_EXTS:
        return True, ext.lstrip(".")
    return False, "text"


def analyze_pe_binary(file_path: Path, data: bytes, decryption_key: str = ""):
    risk = 0
    findings = []
    file_notes = []
    imported_apis = []
    encrypted_items = []
    info = {
        "kind": "Executable / Library",
        "signed": verify_windows_signature(file_path),
    }

    if info["signed"] in {"Not Signed", "Untrusted Root", "Expired Signature"} or info["signed"].startswith("Invalid"):
        file_notes.append({
            "location": "Signature",
            "tag": "Signature Info",
            "detail": f"Signature status: {info['signed']}.",
        })

    if len(data) < 64 or data[:2] != b"MZ":
        ext = file_path.suffix.lower()
        is_archive = ext in ARCHIVE_EXTS or data[:4] == b"PK\x03\x04"
        info["kind"] = "Compressed Archive" if is_archive else "Binary File"
        ent = calc_entropy(data)

        if is_archive:
            file_notes.append({
                "location": "Archive Container",
                "tag": "Archive",
                "detail": f"Archive container (entropy={ent}).",
            })
        elif ent >= 7.8:
            dec = attempt_decrypt_with_key(data[:4096], decryption_key)
            encrypted_items.append({
                "location": "Offset 0x0000",
                "kind": f"High-Entropy Binary ({ent})",
                "sample": data[:64].hex(),
                "decrypted": dec[1] if dec else "Key required or no printable match",
            })
            pts = 20
            risk += pts
            findings.append({
                "location": "Offset 0x0000",
                "rule": "HighBinaryEntropy",
                "points": pts,
                "detail": f"Binary block has high entropy ({ent}) and no clear structure.",
            })
        return risk, findings, file_notes, info, imported_apis, encrypted_items

    try:
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
            return risk, findings, file_notes, info, imported_apis, encrypted_items

        machine, num_sections, _, _, _, opt_hdr_size, characteristics = struct.unpack_from(
            "<HHIIIHH", data, pe_offset + 4
        )
        is_dll = bool(characteristics & 0x2000)
        arch = "64-bit" if machine == 0x8664 else ("32-bit" if machine == 0x014C else "Other")
        info["kind"] = f"{'DLL Library' if is_dll else 'EXE Application'} ({arch})"

        opt_offset = pe_offset + 24
        is_64bit = False
        entry_point_rva = 0
        import_rva = 0
        import_size = 0
        if opt_offset + 24 <= len(data):
            magic = struct.unpack_from("<H", data, opt_offset)[0]
            is_64bit = magic == 0x20B
            entry_point_rva = struct.unpack_from("<I", data, opt_offset + 16)[0]
            imp_dir_offset = opt_offset + (120 if is_64bit else 104)
            if imp_dir_offset + 8 <= len(data):
                import_rva, import_size = struct.unpack_from("<II", data, imp_dir_offset)

        sections = []
        rwx_sections = []
        packed_sections = []
        known_packer_sections = []
        text_section = None
        sec_table_offset = opt_offset + opt_hdr_size

        for i in range(num_sections):
            entry_off = sec_table_offset + (i * 40)
            if entry_off + 40 > len(data):
                break
            raw_name, virt_size, virt_addr, raw_size, raw_ptr, _, _, _, sec_chars = struct.unpack_from(
                "<8sIIIIIIHI", data, entry_off
            )
            sec_name = raw_name.rstrip(b"\x00").decode("ascii", errors="ignore") or f"Section_{i}"
            sections.append((sec_name, virt_addr, virt_size, raw_ptr, raw_size, sec_chars))
            if sec_name.lower() == ".text":
                text_section = (virt_addr, virt_size)
            if sec_name.lower() in PACKER_SECTION_NAMES:
                known_packer_sections.append(sec_name)

            sec_bytes = data[raw_ptr : raw_ptr + raw_size] if raw_ptr + raw_size <= len(data) else data[raw_ptr:]

            if bool(sec_chars & 0x80000000) and bool(sec_chars & 0x20000000):
                rwx_sections.append(sec_name)

            sec_ent = calc_entropy(sec_bytes)
            if len(sec_bytes) > 8192 and sec_ent >= 7.65:
                packed_sections.append(sec_name)
                dec = attempt_decrypt_with_key(sec_bytes[:2048], decryption_key)
                encrypted_items.append({
                    "location": f"Section {sec_name} (0x{raw_ptr:X})",
                    "kind": f"Packed/Encrypted Section (entropy={sec_ent})",
                    "sample": sec_bytes[:48].hex(),
                    "decrypted": dec[1] if dec else "Key required or no printable match",
                })

        imported_apis = _parse_pe_imports(data, is_64bit, import_rva, import_size, sections)
        imp_set = set(imported_apis)

        inj_hits = sorted(imp_set & INJECTION_APIS)
        eva_hits = sorted(imp_set & EVASION_APIS)
        net_hits = sorted(imp_set & NETWORK_APIS)
        exec_hits = sorted(imp_set & EXEC_APIS)

        ep_outside_text = False
        if entry_point_rva and text_section:
            t_start, t_span = text_section
            if not (t_start <= entry_point_rva < t_start + max(t_span, 0x1000)):
                ep_outside_text = True

        if len(inj_hits) >= 2:
            pts = 45
            risk += pts
            findings.append({
                "location": "IAT (Import Table)",
                "rule": "ProcessInjectionAPIs",
                "points": pts,
                "detail": f"Combines multiple memory/process injection APIs: {', '.join(inj_hits)}.",
            })
        elif len(inj_hits) == 1 and (net_hits or eva_hits):
            pts = 25
            risk += pts
            findings.append({
                "location": "IAT (Import Table)",
                "rule": "MemoryWithNetworkOrEvasion",
                "points": pts,
                "detail": f"Pairs memory API ({inj_hits[0]}) with network or anti-analysis APIs.",
            })

        if rwx_sections and (len(inj_hits) >= 1 or len(packed_sections) >= 1):
            pts = 30
            risk += pts
            findings.append({
                "location": f"Sections: {', '.join(rwx_sections)}",
                "rule": "RWXWithPackingOrInjection",
                "points": pts,
                "detail": "Has writable+executable sections alongside packed code or injection APIs.",
            })

        if len(packed_sections) >= 2 and (net_hits or exec_hits):
            pts = 20
            risk += pts
            findings.append({
                "location": f"Sections: {', '.join(packed_sections)}",
                "rule": "PackedWithExecutionOrNetwork",
                "points": pts,
                "detail": "Contains multiple high-entropy sections together with execution or network calls.",
            })

        if len(eva_hits) >= 2 and (inj_hits or exec_hits):
            pts = 20
            risk += pts
            findings.append({
                "location": "IAT (Import Table)",
                "rule": "AntiDebugWithExecution",
                "points": pts,
                "detail": f"Checks for debugging ({', '.join(eva_hits)}) while executing commands.",
            })

        if known_packer_sections and (packed_sections or rwx_sections or inj_hits):
            pts = 25
            risk += pts
            p_locs = ", ".join(known_packer_sections)
            findings.append({
                "location": f"PE Structure ({p_locs})",
                "rule": "KnownPackerWithRiskTraits",
                "points": pts,
                "detail": "Uses known packer section names alongside high-entropy, RWX, or injection traits.",
            })
        elif ep_outside_text and (packed_sections or len(inj_hits) >= 1):
            pts = 20
            risk += pts
            findings.append({
                "location": f"PE Structure (EP 0x{entry_point_rva:X})",
                "rule": "UnusualEntryPointWithRisk",
                "points": pts,
                "detail": "Entry point is outside .text alongside packed or memory-injection indicators.",
            })

        suspicious_any = sorted(imp_set & (INJECTION_APIS | EVASION_APIS | NETWORK_APIS | EXEC_APIS | MEMORY_PATCH_APIS))
        if suspicious_any:
            file_notes.append({
                "location": "IAT (Import Table)",
                "tag": "Imported APIs",
                "detail": f"Imports APIs: {', '.join(suspicious_any)}.",
            })
        if packed_sections:
            file_notes.append({
                "location": f"Sections: {', '.join(packed_sections)}",
                "tag": "Section Entropy",
                "detail": "High-entropy section(s) observed.",
            })

    except struct.error:
        file_notes.append({
            "location": "PE Header",
            "tag": "Structure Notice",
            "detail": "PE header layout could not be fully parsed.",
        })

    return risk, findings, file_notes, info, imported_apis, encrypted_items


def _evaluate_text_chunk_for_intent(chunk_text: str, loc_label: str, triggered_rules: dict, is_active_script: bool):
    norm_chunk = _normalize_text_for_intent(chunk_text)
    if not norm_chunk:
        return

    for rule_name, pat, pts, desc, _ in INTENT_PATTERNS:
        m = pat.search(norm_chunk)
        if not m:
            continue
        adj_pts = pts if is_active_script else max(25, pts - 15)
        existing = triggered_rules.get(rule_name)
        if not existing:
            triggered_rules[rule_name] = {
                "location": loc_label,
                "rule": rule_name,
                "points": adj_pts,
                "detail": desc,
            }
        elif loc_label not in existing["location"]:
            existing["location"] = f"{existing['location']}, {loc_label}"


def analyze_text_content(text_content: str, source_label: str, is_active_script: bool, decryption_key: str = ""):
    risk = 0
    findings = []
    file_notes = []
    encoded_items = []
    encrypted_items = []

    has_dynamic_exec = False
    has_shell_cmd = False
    has_net = False
    has_suspicious_encoded_payload = False
    has_native_or_lolbin = False
    triggered_rules = {}
    standalone_term_hits = {}
    standalone_tool_hits = {}

    rule_specs = [
        ("DynamicExec", re.compile(r"\b(eval|exec|compile)\s*\(", re.IGNORECASE), "dyn"),
        (
            "ShellExecution",
            re.compile(
                r"(?:^|[\s\"'(])(?:subprocess\.|os\.system\s*\(|Invoke-Expression\b|\biex\b|cmd\.exe\b|powershell\.exe\b)",
                re.IGNORECASE,
            ),
            "shell",
        ),
        (
            "NativeOrLOLBin",
            re.compile(
                r"\b(ctypes|win32com|wscript|cscript|mshta|certutil|bitsadmin|rundll32|regsvr32)\b",
                re.IGNORECASE,
            ),
            "lolbin",
        ),
        (
            "NetworkAccess",
            re.compile(
                r"\b(urllib\.request|requests\.|Invoke-WebRequest|DownloadString|socket\.connect|curl\b|wget\b)\b",
                re.IGNORECASE,
            ),
            "net",
        ),
        (
            "EncodedCommand",
            re.compile(r"(-encodedcommand\b|-enc\b|frombase64string|base64\.b64decode|codecs\.decode)", re.IGNORECASE),
            "enc",
        ),
    ]

    matched_events = []
    window_lines = []

    for line_no, raw_line in enumerate(text_content.splitlines(), start=1):
        line = raw_line.rstrip("\r\n")
        window_lines.append((line_no, line))
        if len(window_lines) > 2:
            window_lines.pop(0)

        chunk_str = "\n".join(ln for _, ln in window_lines)
        chunk_loc = f"{source_label}:L{window_lines[0][0]}-L{line_no}" if len(window_lines) > 1 else f"{source_label}:L{line_no}"
        _evaluate_text_chunk_for_intent(chunk_str, chunk_loc, triggered_rules, is_active_script)

        for rule_name, regex, tag in rule_specs:
            m = regex.search(line)
            if m:
                if tag == "dyn":
                    has_dynamic_exec = True
                elif tag == "shell":
                    has_shell_cmd = True
                elif tag == "lolbin":
                    has_native_or_lolbin = True
                elif tag == "net":
                    has_net = True
                elif tag == "enc":
                    has_suspicious_encoded_payload = True
                matched_events.append((line_no, m.start() + 1, rule_name, m.group(0)))
                tok = m.group(0).strip()
                standalone_tool_hits.setdefault(tok.lower(), (tok, f"{source_label}:L{line_no}:C{m.start() + 1}"))

        for term_m in STANDALONE_SENSITIVE_TERMS.finditer(line):
            raw_term = term_m.group(0)
            norm_term = raw_term.lower()
            if norm_term not in standalone_term_hits:
                standalone_term_hits[norm_term] = (raw_term, f"{source_label}:L{line_no}:C{term_m.start() + 1}")

        for item in re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", line):
            try:
                decoded_bytes = base64.b64decode(item.encode("ascii"), validate=True)
                decoded_str = decoded_bytes.decode("utf-8", errors="ignore")
                if _is_mostly_printable_text(decoded_str) and len(decoded_str.strip()) >= 8:
                    col = line.find(item) + 1
                    is_exec_b64 = _looks_like_executable_payload(decoded_str)
                    if is_exec_b64 and is_active_script:
                        has_suspicious_encoded_payload = True
                    encoded_items.append({
                        "location": f"{source_label}:L{line_no}:C{max(1, col)}",
                        "encoding": "Base64",
                        "raw": item,
                        "decoded": decoded_str.strip(),
                    })
                    if is_exec_b64 and is_active_script:
                        matched_events.append((line_no, max(1, col), "Base64ExecPayload", item[:24] + "..."))
            except Exception:
                pass

        for hex_m in re.finditer(r"\b(?:0x)?([0-9a-fA-F]{32,})\b", line):
            raw_h = hex_m.group(1)
            if len(raw_h) % 2 == 0:
                try:
                    hb = bytes.fromhex(raw_h)
                    h_txt = hb.decode("utf-8", errors="ignore")
                    if _is_mostly_printable_text(h_txt) and len(h_txt.strip()) >= 8:
                        col = hex_m.start() + 1
                        encoded_items.append({
                            "location": f"{source_label}:L{line_no}:C{col}",
                            "encoding": "Hex",
                            "raw": hex_m.group(0),
                            "decoded": h_txt.strip(),
                        })
                except Exception:
                    pass

        for url_m in re.finditer(r"(?:%[0-9a-fA-F]{2}){5,}", line):
            raw_u = url_m.group(0)
            unq = urllib.parse.unquote(raw_u)
            if unq != raw_u and _is_mostly_printable_text(unq):
                col = url_m.start() + 1
                encoded_items.append({
                    "location": f"{source_label}:L{line_no}:C{col}",
                    "encoding": "URL-Encoded",
                    "raw": raw_u,
                    "decoded": unq,
                })

        cipher_tokens = re.findall(
            r"(?:cipher|enc|encrypted|ciphertext)\s*[:=]\s*['\"]([A-Za-z0-9+/=_-]{12,})['\"]",
            line,
            re.IGNORECASE,
        )
        for c_tok in cipher_tokens:
            col = max(1, line.find(c_tok) + 1)
            dec_res = attempt_decrypt_with_key(c_tok, decryption_key)
            if dec_res:
                method, plain_out = dec_res
                encrypted_items.append({
                    "location": f"{source_label}:L{line_no}:C{col}",
                    "kind": f"Decrypted ({method})",
                    "sample": c_tok,
                    "decrypted": plain_out,
                })
                if _looks_like_executable_payload(plain_out):
                    pts = 30
                    risk += pts
                    findings.append({
                        "location": f"{source_label}:L{line_no}:C{col}",
                        "rule": f"DecryptedSuspiciousPayload ({method})",
                        "points": pts,
                        "detail": f"Decrypted text reveals command/execution terms: {plain_out[:80]}",
                    })
            else:
                encrypted_items.append({
                    "location": f"{source_label}:L{line_no}:C{col}",
                    "kind": "Cipher String",
                    "sample": c_tok,
                    "decrypted": "Provide key to attempt decryption" if not (decryption_key or "").strip() else "No printable match with key",
                })

    for item_rule in triggered_rules.values():
        risk += item_rule["points"]
        findings.append(item_rule)

    if encoded_items:
        file_notes.append({
            "location": encoded_items[0]["location"],
            "tag": "Encoded Text",
            "detail": f"Found {len(encoded_items)} encoded string(s).",
        })

    if encrypted_items:
        file_notes.append({
            "location": encrypted_items[0]["location"],
            "tag": "Cipher Item",
            "detail": f"Found {len(encrypted_items)} encrypted/cipher item(s).",
        })

    if is_active_script:
        if has_suspicious_encoded_payload and (has_shell_cmd or has_dynamic_exec or has_native_or_lolbin):
            pts = 40
            risk += pts
            locs = ", ".join(f"{source_label}:L{ln}:C{col}" for ln, col, _, _ in matched_events)
            rules = ", ".join(sorted({r for _, _, r, _ in matched_events}))
            findings.append({
                "location": locs or source_label,
                "rule": f"Encoded+Exec ({rules})",
                "points": pts,
                "detail": "Script combines encoded payload with execution, native calls, or dynamic evaluation.",
            })
        elif has_native_or_lolbin and (has_net or has_shell_cmd or has_dynamic_exec):
            pts = 35
            risk += pts
            locs = ", ".join(f"{source_label}:L{ln}:C{col}" for ln, col, _, _ in matched_events)
            findings.append({
                "location": locs or source_label,
                "rule": "LOLBinOrNative+ExecOrNet",
                "points": pts,
                "detail": "Script combines native/LOLBin execution helpers with network or shell operations.",
            })
        elif has_shell_cmd and has_net and has_dynamic_exec:
            pts = 35
            risk += pts
            locs = ", ".join(f"{source_label}:L{ln}:C{col}" for ln, col, _, _ in matched_events)
            findings.append({
                "location": locs or source_label,
                "rule": "Net+Shell+DynamicExec",
                "points": pts,
                "detail": "Script combines network calls, shell commands, and dynamic execution.",
            })
        elif has_dynamic_exec and has_shell_cmd:
            pts = 15
            risk += pts
            locs = ", ".join(f"{source_label}:L{ln}:C{col}" for ln, col, _, _ in matched_events)
            findings.append({
                "location": locs or source_label,
                "rule": "DynamicExec+Shell",
                "points": pts,
                "detail": "Script uses dynamic execution alongside shell commands.",
            })

    if standalone_term_hits:
        terms_preview = ", ".join(v[0] for v in list(standalone_term_hits.values())[:10])
        first_loc = next(iter(standalone_term_hits.values()))[1]
        file_notes.append({
            "location": first_loc,
            "tag": "Keyword Notice",
            "detail": f"Keyword(s) mentioned without high-risk execution pairing: {terms_preview}.",
        })

    if standalone_tool_hits and not findings:
        tools_preview = ", ".join(v[0] for v in list(standalone_tool_hits.values())[:10])
        first_tool_loc = next(iter(standalone_tool_hits.values()))[1]
        file_notes.append({
            "location": first_tool_loc,
            "tag": "Capability Notice",
            "detail": f"Contains command/network reference(s): {tools_preview}.",
        })

    return risk, findings, file_notes, encoded_items, encrypted_items


def analyze_text_file(file_path: Path, decryption_key: str = ""):
    ext = file_path.suffix.lower()
    is_active_script = ext in ACTIVE_SCRIPT_EXTS
    with open(file_path, encoding="utf-8", errors="replace") as f:
        content = f.read()
    return analyze_text_content(content, file_path.name, is_active_script, decryption_key=decryption_key)


def _scan_bytes_as_entry(entry_name: str, rel_path: str, content: bytes, state: dict, decryption_key: str = ""):
    inner_path = Path(entry_name)
    inner_ext = inner_path.suffix.lower()

    if inner_ext == ".zip" or content[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(content), "r") as inner_zf:
                _scan_zip_stream(inner_zf, prefix=rel_path, state=state, decryption_key=decryption_key)
        except Exception:
            state["has_uninspected"] = True
            state["notes"].append({
                "location": f"ARCHIVE:{rel_path}",
                "tag": "Uninspected Archive",
                "detail": "Nested ZIP archive could not be unpacked; contents were not inspected.",
            })
        return

    if inner_ext in {".tar", ".tgz", ".tbz2", ".txz"} or (len(content) >= 262 and content[257:262] == b"ustar"):
        try:
            with tarfile.open(fileobj=io.BytesIO(content), mode="r:*") as tf:
                _scan_tar_stream(tf, prefix=rel_path, state=state, decryption_key=decryption_key)
        except Exception:
            state["has_uninspected"] = True
            state["notes"].append({
                "location": f"ARCHIVE:{rel_path}",
                "tag": "Uninspected Archive",
                "detail": "Nested TAR archive could not be unpacked; contents were not inspected.",
            })
        return

    if inner_ext in {".gz", ".bz2", ".xz"}:
        unpacked = _decompress_single_stream(inner_ext, content)
        if unpacked is not None:
            inner_stem = inner_path.stem
            _scan_bytes_as_entry(inner_stem, f"{rel_path}/{inner_stem}", unpacked, state, decryption_key=decryption_key)
        else:
            state["has_uninspected"] = True
            state["notes"].append({
                "location": f"ARCHIVE:{rel_path}",
                "tag": "Uninspected Stream",
                "detail": f"Compressed stream '{inner_ext}' could not be decompressed.",
            })
        return

    if inner_ext in ARCHIVE_EXTS and inner_ext not in SUPPORTED_ARCHIVE_EXTS:
        state["has_uninspected"] = True
        pts = 20
        state["risk"] += pts
        state["findings"].append({
            "location": f"ARCHIVE:{rel_path}",
            "rule": "UnsupportedArchiveFormat",
            "points": pts,
            "detail": f"Archive format '{inner_ext}' cannot be unpacked internally; contents remain uninspected.",
        })
        state["notes"].append({
            "location": f"ARCHIVE:{rel_path}",
            "tag": "Unsupported Archive",
            "detail": f"Archive format '{inner_ext}' is not unpacked internally.",
        })
        return

    if inner_ext in BINARY_EXTS or content[:2] == b"MZ" or b"\x00" in content[:4096]:
        b_risk, b_f, b_n, _, _, b_encr = analyze_pe_binary(inner_path, content, decryption_key=decryption_key)
        for f_item in b_f:
            adj_pts = max(15, f_item["points"] - 5)
            state["risk"] += adj_pts
            state["findings"].append({
                **f_item,
                "points": adj_pts,
                "location": f"ARCHIVE:{rel_path} [{f_item['location']}]",
            })
        state["notes"].extend({**n, "location": f"ARCHIVE:{rel_path} [{n['location']}]"} for n in b_n)
        state["encrypted"].extend({**e, "location": f"ARCHIVE:{rel_path} [{e['location']}]"} for e in b_encr)
        return

    if inner_ext in TEXT_EXTS or inner_ext in ACTIVE_SCRIPT_EXTS or not inner_ext:
        txt = content.decode("utf-8", errors="ignore")
        if txt.strip():
            t_risk, t_f, t_n, t_enc, t_encr = analyze_text_content(
                txt,
                f"ARCHIVE:{rel_path}",
                inner_ext in ACTIVE_SCRIPT_EXTS,
                decryption_key=decryption_key,
            )
            state["risk"] += t_risk
            state["findings"].extend(t_f)
            state["notes"].extend(t_n)
            state["encoded"].extend(t_enc)
            state["encrypted"].extend(t_encr)


def _decompress_single_stream(ext: str, raw: bytes) -> bytes | None:
    try:
        if ext == ".gz":
            return gzip.decompress(raw)
        if ext == ".bz2":
            return bz2.decompress(raw)
        if ext == ".xz":
            return lzma.decompress(raw)
    except Exception:
        return None
    return None


def _scan_tar_stream(tf: tarfile.TarFile, prefix: str, state: dict, decryption_key: str = ""):
    for member in tf.getmembers():
        if not member.isfile():
            continue
        inner_name = member.name
        rel_path = f"{prefix}/{inner_name}" if prefix else inner_name
        try:
            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            content = extracted.read()
        except Exception:
            state["has_uninspected"] = True
            state["notes"].append({
                "location": f"TAR:{rel_path}",
                "tag": "Unreadable Entry",
                "detail": "Could not read entry from TAR archive; contents were not inspected.",
            })
            continue
        _scan_bytes_as_entry(inner_name, rel_path, content, state, decryption_key=decryption_key)


def _scan_zip_stream(zf: zipfile.ZipFile, prefix: str, state: dict, decryption_key: str = ""):
    for info_item in zf.infolist():
        if info_item.is_dir():
            continue

        inner_name = info_item.filename
        rel_path = f"{prefix}/{inner_name}" if prefix else inner_name

        if bool(info_item.flag_bits & 0x1):
            state["has_uninspected"] = True
            pts = 20
            state["risk"] += pts
            state["findings"].append({
                "location": f"ZIP:{rel_path}",
                "rule": "PasswordProtectedArchiveEntry",
                "points": pts,
                "detail": "Archive entry is password-protected; hidden contents could not be scanned.",
            })
            state["notes"].append({
                "location": f"ZIP:{rel_path}",
                "tag": "Password Protected",
                "detail": "Archive entry is password-protected; internal contents were not inspected.",
            })
            continue

        try:
            content = zf.read(info_item)
        except Exception:
            state["has_uninspected"] = True
            state["notes"].append({
                "location": f"ZIP:{rel_path}",
                "tag": "Unreadable Entry",
                "detail": "Could not read entry from archive; contents were not inspected.",
            })
            continue

        _scan_bytes_as_entry(inner_name, rel_path, content, state, decryption_key=decryption_key)


def _scan_archive_file(file_path: Path, bin_kind: str, decryption_key: str = ""):
    state = {
        "risk": 0,
        "findings": [],
        "notes": [],
        "encoded": [],
        "encrypted": [],
        "has_uninspected": False,
    }
    ext = file_path.suffix.lower()

    if bin_kind == "zip" or ext == ".zip":
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                _scan_zip_stream(zf, prefix="", state=state, decryption_key=decryption_key)
        except Exception:
            state["has_uninspected"] = True
            state["notes"].append({
                "location": file_path.name,
                "tag": "Archive Notice",
                "detail": "Archive entries could not be unpacked or may be encrypted.",
            })
        return state

    if bin_kind == "tar" or ext in {".tar", ".tgz", ".tbz2", ".txz"}:
        try:
            with tarfile.open(file_path, "r:*") as tf:
                _scan_tar_stream(tf, prefix="", state=state, decryption_key=decryption_key)
        except Exception:
            state["has_uninspected"] = True
            state["notes"].append({
                "location": file_path.name,
                "tag": "Archive Notice",
                "detail": "TAR archive could not be unpacked.",
            })
        return state

    if bin_kind in {"gz", "bz2", "xz"} or ext in {".gz", ".bz2", ".xz"}:
        raw = file_path.read_bytes()
        unpacked = _decompress_single_stream(f".{bin_kind}" if bin_kind in {"gz", "bz2", "xz"} else ext, raw)
        if unpacked is not None:
            _scan_bytes_as_entry(file_path.stem, file_path.stem, unpacked, state, decryption_key=decryption_key)
        else:
            state["has_uninspected"] = True
            state["notes"].append({
                "location": file_path.name,
                "tag": "Archive Notice",
                "detail": "Compressed stream could not be decompressed.",
            })
        return state

    if ext in ARCHIVE_EXTS and ext not in SUPPORTED_ARCHIVE_EXTS:
        state["has_uninspected"] = True
        pts = 20
        state["risk"] += pts
        state["findings"].append({
            "location": file_path.name,
            "rule": "UnsupportedArchiveFormat",
            "points": pts,
            "detail": f"Archive format '{ext}' cannot be unpacked internally; contents remain uninspected.",
        })

    return state


def scan_single_file(file_path: Path, decryption_key: str = ""):
    ext = file_path.suffix.lower()
    size_bytes = file_path.stat().st_size
    sha256_hash = compute_sha256(file_path)
    human_sz = _human_size(size_bytes)

    raw_risk = 0
    findings = []
    file_notes = []
    imported_apis = []
    encoded_items = []
    encrypted_items = []
    has_uninspected = False

    details = {
        "name": file_path.name,
        "path": str(file_path),
        "ext": ext or "No Extension",
        "size": human_sz,
        "kind": "Text / Script File",
        "signed": "-",
        "sha256": sha256_hash,
    }

    is_binary, bin_kind = _detect_binary_by_magic(file_path)
    if ext in ARCHIVE_EXTS and ext not in SUPPORTED_ARCHIVE_EXTS and bin_kind not in {"zip", "tar", "gz", "bz2", "xz"}:
        has_uninspected = True
        file_notes.append({
            "location": file_path.name,
            "tag": "Unsupported Archive",
            "detail": f"Archive format '{ext}' is not unpacked internally; contents were not inspected.",
        })

    if size_bytes == 0:
        details["kind"] = "Empty File"
    elif is_binary:
        raw = file_path.read_bytes()
        b_risk, b_findings, b_notes, pe_info, imported_apis, b_encrypted = analyze_pe_binary(
            file_path, raw, decryption_key=decryption_key
        )
        raw_risk += b_risk
        findings.extend(b_findings)
        file_notes.extend(b_notes)
        encrypted_items.extend(b_encrypted)
        details.update(pe_info)

        arc_state = _scan_archive_file(file_path, bin_kind, decryption_key=decryption_key)
        raw_risk += arc_state["risk"]
        findings.extend(arc_state["findings"])
        file_notes.extend(arc_state["notes"])
        encoded_items.extend(arc_state["encoded"])
        encrypted_items.extend(arc_state["encrypted"])
        if arc_state["has_uninspected"]:
            has_uninspected = True
    else:
        t_risk, t_findings, t_notes, t_encoded, t_encrypted = analyze_text_file(
            file_path, decryption_key=decryption_key
        )
        raw_risk += t_risk
        findings.extend(t_findings)
        file_notes.extend(t_notes)
        encoded_items.extend(t_encoded)
        encrypted_items.extend(t_encrypted)

    risk = max(0, min(raw_risk, 100))
    requires_observer = ext in ACTIVE_SCRIPT_EXTS or ext in BINARY_EXTS or ext in SKILL_DOC_EXTS

    if risk > 70:
        status = "High Risk"
        advice = "High-risk instructions or dangerous patterns detected. Do not run or trust."
    elif risk >= 30 or findings or has_uninspected:
        status = "Caution"
        if has_uninspected and not findings:
            advice = "Contains uninspected or locked archive contents; verify before trusting."
        else:
            advice = "Suspicious indicators or intents detected. Review findings and test in AI Tester."
    else:
        status = "Safe"
        if file_notes:
            advice = "No high-risk patterns detected; review keyword/capability notices and test in AI Tester."
        else:
            advice = "No static red flags detected; use AI Tester sandbox for runtime verification."

    verdict, reason, next_step = _build_user_guidance(
        status,
        risk,
        findings,
        file_notes,
        has_uninspected=has_uninspected,
        requires_observer=requires_observer,
    )
    notes = [f"[{f['location']}] ({f['rule']}) {f['detail']}" for f in findings]

    file_summary = {
        "name": file_path.name,
        "path": str(file_path),
        "size": human_sz,
        "risk": risk,
        "raw_risk": raw_risk,
        "status": status,
        "has_uninspected": has_uninspected,
        "sha256": sha256_hash,
    }

    return {
        "type": "file",
        "name": file_path.name,
        "risk": risk,
        "raw_risk": raw_risk,
        "status": status,
        "status_label": status,
        "has_uninspected": has_uninspected,
        "requires_observer": requires_observer,
        "verdict": verdict,
        "reason": reason,
        "next_step": next_step,
        "advice": advice,
        "notes": notes,
        "findings": findings,
        "file_notes": file_notes,
        "imported_apis": imported_apis,
        "encoded_items": encoded_items,
        "encrypted_items": encrypted_items,
        "scanned_files": [file_summary],
        "details": details,
    }


def scan_target(target_path, include_lines=False, max_files=None, decryption_key: str = ""):
    global LAST_REPORT
    start_t = time.time()
    path = Path(str(target_path).strip().strip('"'))

    if not path.exists():
        err = {"error": "The selected file or folder path does not exist."}
        log_event("SCAN_ERROR", f"Missing path: {path}")
        return err

    if path.is_file():
        try:
            res = scan_single_file(path, decryption_key=decryption_key)
        except (PermissionError, OSError) as exc:
            err = {"error": f"Cannot read file due to permission or system lock: {exc}"}
            log_event("SCAN_ERROR", f"Read error on {path}: {exc}")
            return err
        res["scan_duration_sec"] = round(time.time() - start_t, 2)
        with _STATE_LOCK:
            LAST_REPORT = res
        log_event(
            "SCAN_FILE",
            f"{path.name} -> {res['status']} ({res['risk']}/100) SHA256={res['details']['sha256'][:12]}...",
        )
        return res

    if path.is_dir():
        results = []
        scanned_files = []
        all_findings = []
        all_file_notes = []
        all_encoded = []
        all_encrypted = []
        skipped = 0

        for item in path.rglob("*"):
            if not item.is_file():
                continue
            try:
                f_res = scan_single_file(item, decryption_key=decryption_key)
                results.append(f_res)
                scanned_files.extend(f_res.get("scanned_files", []))
                for fd in f_res.get("findings", []):
                    all_findings.append({**fd, "file": item.name})
                for fn in f_res.get("file_notes", []):
                    all_file_notes.append({**fn, "file": item.name})
                for enc in f_res.get("encoded_items", []):
                    all_encoded.append({**enc, "file": item.name})
                for encr in f_res.get("encrypted_items", []):
                    all_encrypted.append({**encr, "file": item.name})
            except (PermissionError, OSError):
                skipped += 1

        results.sort(key=lambda x: x["raw_risk"], reverse=True)
        all_findings.sort(key=lambda x: x.get("points", 0), reverse=True)
        high_items = [r for r in results if r["risk"] > 70]
        caution_items = [r for r in results if r not in high_items and r["status"] != "Safe"]
        max_risk = results[0]["risk"] if results else 0
        max_raw_risk = results[0]["raw_risk"] if results else 0
        has_uninspected = any(r.get("has_uninspected") for r in results) or skipped > 0
        requires_observer = any(r.get("requires_observer") for r in results)

        if skipped > 0:
            all_file_notes.append({
                "location": str(path),
                "tag": "Skipped Files",
                "detail": f"{skipped} file(s) could not be read due to permissions or file locks.",
            })

        if high_items:
            status = "High Risk"
            advice = "High-risk items were found in this folder; inspect flagged items before using them."
        elif caution_items or has_uninspected:
            status = "Caution"
            advice = "Some items in this folder need caution or were not fully inspected; review before trusting."
        else:
            status = "Safe"
            advice = "No static red flags detected in this folder; use AI Tester sandbox for runtime verification."

        verdict, reason, next_step = _build_user_guidance(
            status,
            max_risk,
            all_findings,
            all_file_notes,
            has_uninspected=has_uninspected,
            requires_observer=requires_observer,
        )

        folder_res = {
            "type": "folder",
            "folder": str(path),
            "name": path.name or str(path),
            "status": status,
            "status_label": status,
            "has_uninspected": has_uninspected,
            "requires_observer": requires_observer,
            "verdict": verdict,
            "reason": reason,
            "next_step": next_step,
            "advice": advice,
            "max_risk": max_risk,
            "max_raw_risk": max_raw_risk,
            "total_files": len(results),
            "safe_count": len(results) - len(high_items) - len(caution_items),
            "caution_count": len(caution_items),
            "high_count": len(high_items),
            "skipped_count": skipped,
            "findings": all_findings,
            "flagged_items": high_items + caution_items,
            "file_notes": all_file_notes,
            "scanned_files": scanned_files,
            "encoded_items": all_encoded,
            "encrypted_items": all_encrypted,
            "scan_duration_sec": round(time.time() - start_t, 2),
        }
        with _STATE_LOCK:
            LAST_REPORT = folder_res
        log_event(
            "SCAN_FOLDER",
            f"{folder_res['name']} -> {status} (Max={max_risk}%, Files={len(results)})",
        )
        return folder_res

    err = {"error": "Unsupported path type."}
    log_event("SCAN_ERROR", f"Unsupported path: {path}")
    return err


def scan_file(file_path, include_lines=False, decryption_key: str = ""):
    return scan_target(file_path, include_lines=include_lines, decryption_key=decryption_key)