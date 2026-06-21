"""
================================================================================
DigitalSignature.py — Modular Digital Signature Panel
================================================================================
Project Manager : Sebastian Januchowski
Company         : polsoft.ITS™ Group
Contact         : polsoft.its@fastservice.com
Copyright       : 2026© Sebastian Januchowski & polsoft.ITS™. All rights reserved.
--------------------------------------------------------------------------------
Description:
    A fully self-contained, reusable Tkinter panel (Frame subclass) that
    provides digital-signature operations via Microsoft SignTool.exe.

    The panel can be embedded into any existing Tkinter application as a
    regular widget:

        import tkinter as tk
        from DigitalSignature import DigitalSignaturePanel

        root = tk.Tk()
        panel = DigitalSignaturePanel(root)
        panel.pack(fill="both", expand=True)
        root.mainloop()

    It may also be launched as a standalone application by running this file
    directly:

        python DigitalSignature.py

Architecture (5 internal sub-modules, all in this file):
    1. DSConfig      — configuration persistence (JSON, DPAPI)
    2. DSLogger      — rotating file logger factory
    3. DSSignTool    — subprocess wrapper around signtool.exe
    4. DSTheme       — light/dark theme engine + widget registry
    5. DSPanel (GUI) — the embeddable Tkinter Frame widget
--------------------------------------------------------------------------------
Changelog
---------
v1.2.2 (2026)
  Responsiveness
  * _process_files     — Sign/verify operations now run on a background
                         thread instead of the main thread. Previously a
                         single signtool.exe call could block the entire
                         window for up to 60 s (its subprocess timeout) if
                         the timestamp server was slow/unreachable, with
                         zero progress feedback during that wait and no
                         way to move/resize the window. Progress and the
                         final result are now marshalled back to the main
                         thread via queue.Queue, polled with self.after()
                         every 50 ms; the worker thread never touches a
                         Tkinter widget directly.
  * _action_buttons    — Sign/Verify/Verify+TS/Retry buttons are now
                         disabled as a group while a job is running
                         (previously only the button that triggered the
                         operation was disabled), preventing overlapping
                         signtool invocations.
  * verify_current()   — busy_button now correctly points at whichever
                         Verify button was actually clicked, instead of
                         always reusing self._btn_sign.
  * on_close()          — Closing the window while a job is still running
                         now asks for confirmation instead of silently
                         abandoning it (previously impossible to even
                         attempt, since the frozen main thread blocked
                         WM_DELETE_WINDOW from being processed at all).

v1.2.1 (2026)
  Security
  * DSSignTool._run() — PFX password no longer logged in plaintext. The
                         /p argument is redacted to "***" before the
                         signtool command line is written to app.log
                         (was logged verbatim at DEBUG level on every
                         sign() call).
  * save_session()    — Encrypted password is now explicitly cleared from
                         config.json when "Save password" is unchecked,
                         instead of silently lingering on disk forever.

  Bug fixes
  * _restore_session/_refresh_certs — Fixed root cause of spurious "The
                         specified PFX password is not correct" after
                         restarting the app. last_cert_path was being
                         saved but never read back, and the password was
                         restored into the entry field BEFORE the
                         certificate list/selection was rebuilt — so a
                         password saved for cert A would get silently
                         applied to whatever cert ended up at index 0 of
                         the auto-scan. The encrypted password is now
                         tied to the exact cert path it was saved for
                         (encrypted_password_cert_path) and is only
                         re-applied via the new _restore_cert_and_password()
                         step once the previously-used certificate has
                         been re-selected and verified to match.
  * _combo_cert        — Added <<ComboboxSelected>> binding (previously
                         missing entirely): manually switching certificates
                         now clears the password field instead of carrying
                         a stale password over to a different .pfx.
  * _browse_cert        — Same stale-password clearing applied when picking
                         a certificate via the file browser.

v1.1.0 (2026)
  Bug fixes
  * _handle_drop       — Added fallback strategy for space-containing paths
                         not wrapped in braces (single file = whole string).
  * _show_log_viewer   — text_area_line_num incremented only for actually
                         inserted lines; tags were landing on wrong lines
                         when filters were active.
  * set_files          — Was calling public self.set_status() instead of
                         self._set_status(); would cause AttributeError if
                         the public method were overridden in a subclass.

  Performance
  * DSSignTool.find()  — Wrapped with @lru_cache(maxsize=1); previously
                         scanned the disk on every sign(), verify() and
                         available() call.
  * _DPAPIBlob         — Extracted as a module-level ctypes.Structure;
                         previously the class was re-defined inside every
                         call to encrypt_password() and decrypt_password().

  Code hygiene
  * import shutil and ctypes.wintypes promoted to module level.
  * Callable added to `from typing import ...` (was used in _process_files
    type hint without being imported).
  * _process_files     — New parameter `operation_infinitive: Optional[str]`
                         replaces the `operation_gerund[:-3]` slice hack
                         (e.g. "Signing"[:-3] -> "Signin" not "sign").
  * set_status()       — Added as a public alias of _set_status() for API
                         consistency with other public set_*() methods.
  * DSConfig.save()    — Now writes via a temp file + os.replace() to avoid
                         data loss during concurrent writes.
================================================================================
"""

from __future__ import annotations

# ── stdlib ────────────────────────────────────────────────────────────────────
import ctypes
import ctypes.wintypes as _wt
import json
import logging
import logging.config
import logging.handlers
import os
import queue
import winreg
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import tkinter as tk
from functools import lru_cache
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Dict, List, Optional, Tuple

# ── optional deps (soft-import so the module stays importable without them) ───
try:
    from PIL import Image, ImageTk  # type: ignore
    _PIL_AVAILABLE = True
except ImportError:
    _PIL_AVAILABLE = False

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD  # type: ignore
    _DND_AVAILABLE = True
except ImportError:
    _DND_AVAILABLE = False

# ─────────────────────────────────────────────────────────────────────────────
# MODULE METADATA
# ─────────────────────────────────────────────────────────────────────────────
__version__    = "1.2.2"
__author__     = "Sebastian Januchowski"
__company__    = "polsoft.ITS™ Group"
__contact__    = "polsoft.its@fastservice.com"
__copyright__  = "2026© Sebastian Januchowski & polsoft.ITS™. All rights reserved."
__description__ = "Digital Signature Lite — embeddable Tkinter widget"

_MODULE_NAME = "DigitalSignature"

# ─────────────────────────────────────────────────────────────────────────────
# HELPER FOR PYINSTALLER
# ─────────────────────────────────────────────────────────────────────────────
def _get_resource_path(relative_path: str) -> str:
    """
    Get absolute path to a resource. Works for development and for PyInstaller
    single-file executables.
    """
    if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
        # Running in a PyInstaller bundle (one-file)
        base_path = sys._MEIPASS
    else:
        # Running in a normal Python environment
        base_path = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base_path, relative_path)

# ── DPAPI blob structure (module-level to avoid re-definition on each call) ───
if sys.platform == "win32":
    class _DPAPIBlob(ctypes.Structure):
        _fields_ = [("cbData", _wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]
else:
    _DPAPIBlob = None  # type: ignore[assignment,misc]

# ══════════════════════════════════════════════════════════════════════════════
# 1.  DSConfig  — Configuration persistence
# ══════════════════════════════════════════════════════════════════════════════
class DSConfig:
    """
    Handles JSON-based configuration stored in the user's AppData directory
    (Windows) or ~/.config on other platforms.

    Optional transparent AES-256 encryption of the PFX password via the
    Windows Data Protection API (DPAPI) when available.
    """

    _APP_DIR_NAME = "DigitalSignature"
    _WIN_FIXED_DIR = r"C:\.polsoft\DigitalSignature"

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    @classmethod
    def app_dir(cls) -> str:
        """Return the application working directory (config, logs, generated
        certificates, ...), creating it if needed.

        On Windows this is a fixed path (``C:\\.polsoft\\DigitalSignature``)
        instead of the per-user AppData roaming folder, so all artefacts the
        app produces land in one predictable, easy-to-find location. On
        other platforms it falls back to ``~/.polsoft/DigitalSignature``.
        """
        if sys.platform == "win32":
            path = cls._WIN_FIXED_DIR
        else:
            path = os.path.join(os.path.expanduser("~"), ".polsoft", cls._APP_DIR_NAME)
        os.makedirs(path, exist_ok=True)
        return path

    @classmethod
    def config_path(cls) -> str:
        return os.path.join(cls.app_dir(), "config.json")

    @classmethod
    def log_path(cls) -> str:
        return os.path.join(cls.app_dir(), "app.log")

    @classmethod
    def load(cls) -> Dict[str, Any]:
        """Load config dict from disk.  Returns {} on any error."""
        try:
            with open(cls.config_path(), encoding="utf-8") as fh:
                return json.load(fh)
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    @classmethod
    def save(cls, data: Dict[str, Any]) -> None:
        """Persist config dict to disk, merging with any existing values.

        Writes to a temporary file first and then atomically replaces the
        target to minimise the chance of data loss during a race condition.
        """
        path = cls.config_path()
        current = cls.load()
        current.update(data)
        dir_ = os.path.dirname(path)
        try:
            fd, tmp_path = tempfile.mkstemp(dir=dir_, suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(current, fh, indent=2, ensure_ascii=False)
                os.replace(tmp_path, path)
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
        except Exception:
            # Fallback: direct write (e.g. os.replace unavailable on some edge cases)
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(current, fh, indent=2, ensure_ascii=False)

    # ------------------------------------------------------------------
    # DPAPI helpers
    # ------------------------------------------------------------------
    @staticmethod
    def dpapi_available() -> bool:
        """True when Windows DPAPI is accessible (Windows only)."""
        return sys.platform == "win32"

    @staticmethod
    def encrypt_password(plaintext: str) -> Optional[str]:
        """
        Encrypt *plaintext* using DPAPI and return a hex string, or None on
        failure / unavailable platform.
        """
        if not DSConfig.dpapi_available() or not plaintext:
            return None
        try:
            data = plaintext.encode("utf-8")
            bufin  = (ctypes.c_char * len(data))(*data)
            blobin = _DPAPIBlob(len(data), bufin)
            blobout = _DPAPIBlob()
            ok = ctypes.windll.crypt32.CryptProtectData(
                ctypes.byref(blobin), None, None, None, None, 0,
                ctypes.byref(blobout)
            )
            if not ok:
                return None
            enc = bytes(blobout.pbData[:blobout.cbData])
            ctypes.windll.kernel32.LocalFree(blobout.pbData)
            return enc.hex()
        except Exception:
            return None

    @staticmethod
    def decrypt_password(hex_enc: str) -> Optional[str]:
        """
        Decrypt a DPAPI-encrypted hex string back to plaintext, or None on
        failure / unavailable platform.
        """
        if not DSConfig.dpapi_available() or not hex_enc:
            return None
        try:
            data   = bytes.fromhex(hex_enc)
            bufin  = (ctypes.c_char * len(data))(*data)
            blobin = _DPAPIBlob(len(data), bufin)
            blobout = _DPAPIBlob()
            ok = ctypes.windll.crypt32.CryptUnprotectData(
                ctypes.byref(blobin), None, None, None, None, 0,
                ctypes.byref(blobout)
            )
            if not ok:
                return None
            plain = bytes(blobout.pbData[:blobout.cbData]).decode("utf-8")
            ctypes.windll.kernel32.LocalFree(blobout.pbData)
            return plain
        except Exception:
            return None


# ══════════════════════════════════════════════════════════════════════════════
# 2.  DSLogger — Rotating file logger factory
# ══════════════════════════════════════════════════════════════════════════════
class DSLogger:
    """
    Factory that configures logging for the module using dictConfig.
    Calling :meth:`setup` more than once is safe (idempotent).
    """

    _initialized = False

    @classmethod
    def setup(cls, log_path: Optional[str] = None) -> logging.Logger:
        """
        Configure logging using a dictionary and return the module logger.

        Parameters
        ----------
        log_path : str, optional
            Full path to the log file.  Defaults to ``DSConfig.log_path()``.
        """
        if cls._initialized:
            return logging.getLogger(_MODULE_NAME)

        # 1. Determine log path
        path = log_path or DSConfig.log_path()

        # 2. Define logging configuration in-code to be self-contained
        config = {
            "version": 1,
            "disable_existing_loggers": False,
            "formatters": {
                "default": {
                    "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
                    "datefmt": "%Y-%m-%d %H:%M:%S",
                },
            },
            "handlers": {
                "file": {
                    "class": "logging.handlers.RotatingFileHandler",
                    "level": "DEBUG",
                    "formatter": "default",
                    "filename": path,
                    "maxBytes": 1024 * 1024 * 5,  # 5 MB
                    "backupCount": 5,
                    "encoding": "utf-8",
                },
            },
            "loggers": {
                _MODULE_NAME: {
                    "handlers": ["file"],
                    "level": "DEBUG",
                    "propagate": False,
                },
            },
            "root": {
                "handlers": ["file"],
                "level": "WARNING",
            },
        }

        # 3. Apply the configuration
        try:
            logging.config.dictConfig(config)
        except Exception as e:
            # Fallback to basic config if dictConfig fails for some reason
            logging.basicConfig(
                level=logging.DEBUG,
                format="%(asctime)s - %(levelname)s - FALLBACK - %(message)s",
            )
            logging.error(f"Failed to configure logging with dictConfig: {e}")

        cls._initialized = True
        logger = logging.getLogger(_MODULE_NAME)
        logger.info("=" * 60)
        logger.info(f"{_MODULE_NAME} v{__version__} initialised")
        logger.info(f"Log file: {path}")
        return logger

    @classmethod
    def get(cls) -> logging.Logger:
        """Return the module logger (sets it up with defaults if not done yet)."""
        return cls.setup()


# ══════════════════════════════════════════════════════════════════════════════
# 3.  DSSignTool — subprocess wrapper around signtool.exe
# ══════════════════════════════════════════════════════════════════════════════
class DSSignTool:
    """
    Thin wrapper around Microsoft ``signtool.exe``.

    Discovery order
    ---------------
    1. Bundled next to this .py / frozen EXE
    2. ``signtool.exe`` in the same directory
    3. Windows SDK — rzeczywista ścieżka instalacji z rejestru
       (KitsRoot10/KitsRoot81), z fallbackiem na Program Files (x86)
    4. Anything on the system PATH

    All methods return a 3-tuple ``(returncode: int, stdout: str, stderr: str)``.
    """

    _SIGNTOOL_NAME = "signtool.exe"

    _SDK_GLOB_ROOTS: List[str] = [
        r"C:\Program Files (x86)\Windows Kits\10\bin",
        r"C:\Program Files\Windows Kits\10\bin",
    ]

    # ------------------------------------------------------------------
    # Discovery
    # ------------------------------------------------------------------
    @classmethod
    def _sdk_roots_from_registry(cls) -> List[str]:
        """
        Odczytuje z rejestru rzeczywisty katalog instalacji Windows SDK
        (klucz ``Installed Roots`` → ``KitsRoot10`` / ``KitsRoot81``).

        Działa niezależnie od tego, czy SDK zostało zainstalowane na
        dysku C:, innym dysku, czy w niestandardowej lokalizacji —
        w przeciwieństwie do sztywno zakodowanej ścieżki
        ``Program Files (x86)\\Windows Kits\\10``, która jest jedynie
        fallbackiem gdy rejestr jest niedostępny.
        """
        log = DSLogger.get()
        roots: List[str] = []
        reg_paths = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows Kits\Installed Roots"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots"),
        ]
        for hive, subkey in reg_paths:
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    for value_name in ("KitsRoot10", "KitsRoot81"):
                        try:
                            kits_root, _ = winreg.QueryValueEx(key, value_name)
                        except FileNotFoundError:
                            continue
                        bin_dir = os.path.join(kits_root, "bin")
                        if os.path.isdir(bin_dir) and bin_dir not in roots:
                            log.debug(f"SDK root z rejestru ({value_name}): {bin_dir}")
                            roots.append(bin_dir)
            except OSError:
                continue
        return roots

    @classmethod
    def _program_dir(cls) -> str:
        """
        Returns the directory that contains the running application.

        * Normal Python    -> directory that contains this .py file.
        * PyInstaller EXE  -> directory that contains the .exe (sys.executable),
          NOT the temporary _MEIPASS unpack folder.
          Placing signtool.exe next to the .exe is therefore always sufficient.
        """
        if getattr(sys, 'frozen', False):
            # PyInstaller: use the real executable's directory, not _MEIPASS
            return os.path.dirname(os.path.abspath(sys.executable))
        return os.path.dirname(os.path.abspath(__file__))

    @classmethod
    @lru_cache(maxsize=1)
    def find(cls) -> Optional[str]:
        """
        Return the absolute path to signtool.exe, or None if not found.

        Search order
        ------------
        0. Custom path saved by the user in config
        1. Same directory as the application / .py file  ← primary location
        2. ``bin`` sub-folder of that directory
        3. Windows SDK — katalog instalacji odczytany z rejestru
           (KitsRoot10/KitsRoot81), z fallbackiem na Program Files (x86)
        4. System PATH
        """
        log = DSLogger.get()

        # 0a — bundled resource inside PyInstaller _MEIPASS (one-file)
        # If the application was packaged with PyInstaller and signtool.exe
        # was added as a binary, it will be extracted into sys._MEIPASS.
        if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
            candidate = _get_resource_path(cls._SIGNTOOL_NAME)
            if os.path.isfile(candidate):
                log.debug(f"signtool found (bundled): {candidate}")
                return candidate
            candidate_bin = _get_resource_path(os.path.join('bin', cls._SIGNTOOL_NAME))
            if os.path.isfile(candidate_bin):
                log.debug(f"signtool found (bundled bin): {candidate_bin}")
                return candidate_bin

        # 0 — user-defined custom path (highest priority)
        custom = DSConfig.load().get("signtool_custom_path", "")
        if custom and os.path.isfile(custom):
            log.debug(f"signtool found (custom): {custom}")
            return custom

        # 1 — same directory as the app (highest priority)
        for candidate in [
            os.path.join(cls._program_dir(), cls._SIGNTOOL_NAME),
            os.path.join(cls._program_dir(), "bin", cls._SIGNTOOL_NAME),
        ]:
            if os.path.isfile(candidate):
                log.debug(f"signtool found (same dir): {candidate}")
                return candidate

        # 2 — Windows SDK directories: najpierw rzeczywista lokalizacja
        # instalacji odczytana z rejestru, potem sztywno zakodowany fallback
        sdk_roots = cls._sdk_roots_from_registry()
        for root in cls._SDK_GLOB_ROOTS:
            if root not in sdk_roots:
                sdk_roots.append(root)

        for root in sdk_roots:
            if not os.path.isdir(root):
                continue
            for ver_dir in sorted(os.listdir(root), reverse=True):
                for arch in ("x64", "x86", "arm64"):
                    p = os.path.join(root, ver_dir, arch, cls._SIGNTOOL_NAME)
                    if os.path.isfile(p):
                        log.debug(f"signtool found (SDK): {p}")
                        return p

        # 3 — PATH
        found = shutil.which(cls._SIGNTOOL_NAME)
        if found:
            log.debug(f"signtool found (PATH): {found}")
            return found

        log.warning("signtool.exe NOT found on this system")
        return None

    @classmethod
    def available(cls) -> bool:
        """True if signtool.exe can be located."""
        return cls.find() is not None

    # ------------------------------------------------------------------
    # Core subprocess runner
    # ------------------------------------------------------------------
    @staticmethod
    def _redact_args(args: List[str]) -> List[str]:
        """
        Return a copy of *args* with the value following a ``/p`` (PFX
        password) flag replaced by asterisks, so secrets never reach the
        log file even at DEBUG level.
        """
        redacted = list(args)
        for i, token in enumerate(redacted):
            if token == "/p" and i + 1 < len(redacted):
                redacted[i + 1] = "***"
        return redacted

    @classmethod
    def _run(cls, args: List[str]) -> Tuple[int, str, str]:
        log = DSLogger.get()
        log.debug(f"Running: {' '.join(cls._redact_args(args))}")
        try:
            result = subprocess.run(
                args,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=60,
                creationflags=(
                    subprocess.CREATE_NO_WINDOW
                    if sys.platform == "win32"
                    else 0
                ),
            )
            # Summarise stdout for logging to avoid spamming with long outputs
            stdout_summary = (result.stdout or "").strip().replace('\n', ' ')[:120]
            log.debug(f"RC={result.returncode}  STDOUT={stdout_summary}")
            return result.returncode, result.stdout, result.stderr
        except FileNotFoundError as exc:
            msg = f"signtool.exe not found: {exc}"
            log.error(msg)
            return 1, "", msg
        except subprocess.TimeoutExpired:
            log.error("signtool.exe timed out after 60 s")
            return 1, "", "signtool.exe timed out"
        except Exception as exc:
            log.exception("Unexpected error running signtool")
            return 1, "", str(exc)

    # ------------------------------------------------------------------
    # Public operations
    # ------------------------------------------------------------------
    @classmethod
    def sign(
        cls,
        file_path: str,
        pfx_path: str,
        password: str = "",
        timestamp_url: str = "http://timestamp.digicert.com",
        digest: str = "sha256",
    ) -> Tuple[int, str, str]:
        """
        Sign *file_path* with the PFX certificate at *pfx_path*.

        Parameters
        ----------
        file_path     : path to the binary to sign
        pfx_path      : path to the .pfx certificate
        password      : PFX password (empty string = no password)
        timestamp_url : RFC 3161 timestamp server URL
        digest        : hash algorithm (default: sha256)

        Returns
        -------
        (returncode, stdout, stderr)
        """
        exe = cls.find()
        if not exe:
            return 1, "", "signtool.exe not found"

        cmd = [
            exe, "sign",
            "/fd", digest,
            "/tr", timestamp_url,
            "/td", digest,
            "/f", pfx_path,
        ]
        if password:
            cmd += ["/p", password]
        cmd.append(file_path)

        return cls._run(cmd)

    @classmethod
    def verify(
        cls,
        file_path: str,
        check_timestamp: bool = False,
    ) -> Tuple[int, str, str]:
        """
        Verify the signature of *file_path*.

        Parameters
        ----------
        file_path       : path to the signed binary
        check_timestamp : if True, also validate the RFC 3161 timestamp

        Returns
        -------
        (returncode, stdout, stderr)
        """
        exe = cls.find()
        if not exe:
            return 1, "", "signtool.exe not found"

        cmd = [exe, "verify", "/pa"]
        if check_timestamp:
            cmd.append("/all")
        cmd.append(file_path)

        return cls._run(cmd)

    @classmethod
    def get_certificate_details(
        cls, pfx_path: str, password: str
    ) -> Tuple[bool, str]:
        """
        Use PowerShell to extract details from a PFX file.

        Returns
        -------
        (success: bool, details: str)
        """
        if sys.platform != "win32":
            return False, "Certificate details are only available on Windows."

        log = DSLogger.get()
        log.debug(f"Getting details for PFX: {pfx_path}")

        # Use single quotes for PowerShell paths, and escape any internal single quotes
        ps_path = pfx_path.replace("'", "''")

        # Command to read password from stdin and get cert details. This is more
        # secure than passing the password as a command-line argument.
        if password:
            ps_command = (
                f"$password = $input | ConvertTo-SecureString -AsPlainText -Force; "
                f"Get-PfxCertificate -FilePath '{ps_path}' -Password $password | "
                f"Format-List *"
            )
        else:
            ps_command = f"Get-PfxCertificate -FilePath '{ps_path}' | Format-List *"

        command = ["powershell", "-NoProfile", "-Command", ps_command]

        try:
            result = subprocess.run(
                command,
                input=password or None,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=15,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )

            if result.returncode == 0 and result.stdout:
                log.debug("Successfully retrieved PFX details.")
                return True, result.stdout.strip()

            err_msg = result.stderr.strip() or "PowerShell command failed."
            log.error(f"Failed to get PFX details: {err_msg}")
            if "The specified network password is not correct" in err_msg:
                err_msg = "The provided password for the PFX file is incorrect."
            elif "Cannot find path" in err_msg:
                err_msg = f"The PFX file was not found at path: {pfx_path}"
            return False, err_msg
        except FileNotFoundError:
            return False, "PowerShell is not installed or not in the system's PATH."
        except subprocess.TimeoutExpired:
            return False, "The command to get certificate details timed out."
        except Exception as e:
            log.exception("Unexpected error getting PFX details")
            return False, f"An unexpected error occurred: {e}"

    @classmethod
    def export_public_key(
        cls, pfx_path: str, password: str, output_cer_path: str
    ) -> Tuple[bool, str]:
        """
        Use PowerShell to export the public key from a PFX to a .cer file.

        Returns
        -------
        (success: bool, message: str)
        """
        if sys.platform != "win32":
            return False, "Certificate export is only available on Windows."

        log = DSLogger.get()
        log.debug(f"Exporting public key from {pfx_path} to {output_cer_path}")

        ps_pfx_path = pfx_path.replace("'", "''")
        ps_cer_path = output_cer_path.replace("'", "''")

        if password:
            ps_command = (
                f"$password = $input | ConvertTo-SecureString -AsPlainText -Force; "
                f"$cert = Get-PfxCertificate -FilePath '{ps_pfx_path}' -Password $password; "
                f"Export-Certificate -Cert $cert -FilePath '{ps_cer_path}'"
            )
        else:
            ps_command = (
                f"$cert = Get-PfxCertificate -FilePath '{ps_pfx_path}'; "
                f"Export-Certificate -Cert $cert -FilePath '{ps_cer_path}'"
            )

        command = ["powershell", "-NoProfile", "-Command", ps_command]

        try:
            result = subprocess.run(
                command,
                input=password or None,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=15,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )

            if result.returncode == 0:
                log.info(f"Successfully exported public key to {output_cer_path}")
                return True, f"Successfully exported to:\n{output_cer_path}"

            err_msg = result.stderr.strip() or "PowerShell command failed during export."
            log.error(f"Failed to export public key: {err_msg}")
            if "The specified network password is not correct" in err_msg:
                err_msg = "The provided password for the PFX file is incorrect."
            return False, err_msg
        except FileNotFoundError:
            return False, "PowerShell is not installed or not in the system's PATH."
        except subprocess.TimeoutExpired:
            return False, "The command to export the certificate timed out."
        except Exception as e:
            log.exception("Unexpected error exporting public key")
            return False, f"An unexpected error occurred: {e}"

    @classmethod
    def create_self_signed_certificate(
        cls, subject: str, years: int, pfx_path: str, password: str
    ) -> Tuple[bool, str]:
        """
        Use PowerShell to create a new self-signed code signing certificate.

        Returns
        -------
        (success: bool, message: str)
        """
        if sys.platform != "win32":
            return False, "Certificate creation is only available on Windows."

        if not password:
            return False, (
                "A PFX password is required: Export-PfxCertificate fails with "
                "'Password and ProtectTo cannot both be absent' if none is supplied."
            )

        log = DSLogger.get()
        log.info(f"Creating self-signed cert '{subject}' at {pfx_path}")

        ps_pfx_path = pfx_path.replace("'", "''")
        ps_subject = subject.replace("'", "''")

        # Command to create and export the certificate.
        # The password for the PFX is piped via stdin for security.
        ps_command = (
            f"$cert = New-SelfSignedCertificate -Subject '{ps_subject}' "
            f"-CertStoreLocation 'Cert:\\CurrentUser\\My' -KeyUsage DigitalSignature "
            f"-Type CodeSigningCert -NotAfter (Get-Date).AddYears({years}); "
            f"$password = $input | ConvertTo-SecureString -AsPlainText -Force; "
            f"Export-PfxCertificate -Cert $cert -FilePath '{ps_pfx_path}' -Password $password"
        )

        command = ["powershell", "-NoProfile", "-Command", ps_command]

        try:
            result = subprocess.run(
                command,
                input=password,  # Can be empty string for no password
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )

            if result.returncode == 0:
                log.info(f"Successfully created self-signed cert: {pfx_path}")
                return True, f"Successfully created certificate:\n{pfx_path}"

            err_msg = result.stderr.strip() or "PowerShell command failed during creation."
            log.error(f"Failed to create certificate: {err_msg}")
            return False, err_msg
        except FileNotFoundError:
            return False, "PowerShell is not installed or not in the system's PATH."
        except subprocess.TimeoutExpired:
            return False, "The command to create the certificate timed out."
        except Exception as e:
            log.exception("Unexpected error creating certificate")
            return False, f"An unexpected error occurred: {e}"

    @classmethod
    def install_certificate(
        cls,
        store_name: str,
        cert_path: str,
    ) -> Tuple[int, str, str, bool]:
        """
        Install *cert_path* (.cer/.crt/.pem) into the Windows certificate store
        *store_name* (e.g. ``"Root"`` or ``"CA"``).

        Returns a 4-tuple ``(returncode, stdout, stderr, used_user_store)``
        where *used_user_store* is True when admin rights were absent and the
        user-level store was used instead.
        """
        log = DSLogger.get()

        def _certutil(store_flag: str) -> Tuple[int, str, str]:
            return cls._run(
                ["certutil", "-addstore", store_flag, store_name, cert_path]
            )

        # Try machine store first (requires admin)
        rc, out, err = _certutil("-enterprise")
        if rc == 0:
            log.info(f"Certificate installed in machine store '{store_name}'")
            return rc, out, err, False

        # Fall back to current-user store
        log.warning(
            f"Machine-store install failed (rc={rc}); trying user store"
        )
        rc2, out2, err2 = _certutil("")
        used_user = rc2 == 0
        if used_user:
            log.info(f"Certificate installed in user store '{store_name}'")
        else:
            log.error(
                f"Certificate install failed in both stores "
                f"(machine rc={rc}, user rc={rc2})"
            )
        return rc2, out2, err2, used_user

    @classmethod
    def find_certificates(
        cls,
        extra_dir: Optional[str] = None,
    ) -> List[Dict[str, str]]:
        """
        Scan default and optional extra directories for .pfx files.

        Returns a list of dicts with keys ``name``, ``path``, ``source``.
        """
        search_dirs: List[Tuple[str, str]] = []

        # 0 — certyfikaty wbudowane w exe (PyInstaller _MEIPASS/certs)
        if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
            search_dirs.append((_get_resource_path("certs"), "bundled"))

        search_dirs.append((cls._program_dir(), "program dir"))
        search_dirs.append((os.path.join(cls._program_dir(), "certs"), "certs folder"))
        search_dirs.append((DSConfig.app_dir(), "working dir"))
        if extra_dir and os.path.isdir(extra_dir):
            search_dirs.append((extra_dir, "custom"))

        certs: List[Dict[str, str]] = []
        seen: set = set()

        for directory, source in search_dirs:
            if not os.path.isdir(directory):
                continue
            for fname in os.listdir(directory):
                if fname.lower().endswith(".pfx"):
                    full = os.path.normpath(os.path.join(directory, fname))
                    if full not in seen:
                        seen.add(full)
                        certs.append(
                            {"name": fname, "path": full, "source": source}
                        )

        DSLogger.get().debug(f"Found {len(certs)} certificate(s)")
        return certs


# ══════════════════════════════════════════════════════════════════════════════
# 4.  DSTheme — light / dark theme engine + widget registry
# ══════════════════════════════════════════════════════════════════════════════
class DSTheme:
    """
    Manages light/dark colour themes and keeps a registry of all themed
    widgets so :meth:`apply` can update them all in one call.

    Widget categories
    -----------------
    bg_fg         — Label, Frame with fg
    bg_only       — Frame without text
    button        — standard Button
    accent_button — highlighted Button (accent colour)
    entry         — Entry / Text widget
    header        — Header frame / label
    separator     — thin Frame used as a horizontal rule
    checkbox      — Checkbutton
    """

    THEMES: Dict[str, Dict[str, str]] = {
        "light": {
            "bg": "#f0f0f0",
            "fg": "black",
            "entry_bg": "white",
            "entry_fg": "black",
            "button_bg": "#e1e1e1",
            "button_fg": "black",
            "accent_bg": "#0078D4",
            "accent_fg": "white",
            "header_bg": "#0078D4",
            "header_fg": "white",
            "success_fg": "#006400",
            "error_fg": "#cc0000",
            "warn_fg": "#b8860b",
            "info_fg": "grey",
            "tooltip_bg": "#ffffe0",
            "tooltip_fg": "black",
            "separator_bg": "#cccccc",
            "select_color": "#f0f0f0",
        },
        "dark": {
            "bg": "#2b2b2b",
            "fg": "#dcdcdc",
            "entry_bg": "#3c3c3c",
            "entry_fg": "#dcdcdc",
            "button_bg": "#4f4f4f",
            "button_fg": "#dcdcdc",
            "accent_bg": "#0078D4",
            "accent_fg": "white",
            "header_bg": "#005a9e",
            "header_fg": "white",
            "success_fg": "#6a9955",
            "error_fg": "#f44747",
            "warn_fg": "#ddb000",
            "info_fg": "#8c8c8c",
            "tooltip_bg": "#4f4f4f",
            "tooltip_fg": "#dcdcdc",
            "separator_bg": "#555555",
            "select_color": "#2b2b2b",
        },
    }

    def __init__(self) -> None:
        self.current: str = "light"
        self._registry: Dict[str, List[tk.Widget]] = {
            "bg_fg": [], "bg_only": [], "button": [],
            "accent_button": [], "entry": [], "header": [],
            "separator": [], "checkbox": [],
        }
        self._extra_labels: List[Tuple[tk.Widget, str]] = []

    # ------------------------------------------------------------------
    def register(self, category: str, widget: tk.Widget) -> None:
        """Register *widget* under *category* for batch re-theming."""
        if category in self._registry:
            self._registry[category].append(widget)

    def register_label(self, widget: tk.Widget, color_key: str) -> None:
        """
        Register a label whose foreground should track a specific theme colour
        key (e.g. ``"info_fg"``, ``"success_fg"``).
        """
        self._extra_labels.append((widget, color_key))

    # ------------------------------------------------------------------
    def colours(self) -> Dict[str, str]:
        return self.THEMES[self.current]

    def colour(self, key: str) -> str:
        return self.THEMES[self.current][key]

    # ------------------------------------------------------------------
    def apply(self, name: str, root: tk.Widget) -> None:
        """Switch to theme *name* and repaint all registered widgets."""
        if name not in self.THEMES:
            raise ValueError(f"Unknown theme '{name}'.  Valid: {list(self.THEMES)}")

        self.current = name
        t = self.colours()
        DSLogger.get().debug(f"Applying theme '{name}'")

        # root window
        root.config(bg=t["bg"])

        # ttk Combobox
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(
            "TCombobox",
            fieldbackground=t["entry_bg"],
            background=t["button_bg"],
            foreground=t["entry_fg"],
            arrowcolor=t["fg"],
            selectbackground=t["entry_bg"],
            selectforeground=t["entry_fg"],
            bordercolor=t["separator_bg"],
        )
        root.option_add("*TCombobox*Listbox.background", t["entry_bg"])
        root.option_add("*TCombobox*Listbox.foreground", t["entry_fg"])
        root.option_add("*TCombobox*Listbox.selectBackground", t["accent_bg"])
        root.option_add("*TCombobox*Listbox.selectForeground", t["accent_fg"])

        # categorised widgets
        for w in self._registry["bg_fg"]:
            _safe(w.config, bg=t["bg"], fg=t["fg"])
        for w in self._registry["bg_only"]:
            _safe(w.config, bg=t["bg"])
        for w in self._registry["button"]:
            _safe(w.config, bg=t["button_bg"], fg=t["button_fg"],
                  activebackground=t["accent_bg"], activeforeground=t["accent_fg"])
        for w in self._registry["accent_button"]:
            _safe(w.config, bg=t["accent_bg"], fg=t["accent_fg"],
                  activebackground=t["header_bg"], activeforeground=t["accent_fg"])
        for w in self._registry["entry"]:
            _safe(w.config,
                  bg=t["entry_bg"], fg=t["entry_fg"],
                  insertbackground=t["fg"],
                  highlightbackground=t["separator_bg"],
                  highlightcolor=t["accent_bg"],
                  highlightthickness=1)
        for w in self._registry["header"]:
            _safe(w.config, bg=t["header_bg"])
            _safe(w.config, fg=t["header_fg"])
        for w in self._registry["separator"]:
            _safe(w.config, bg=t["separator_bg"])
        for w in self._registry["checkbox"]:
            _safe(w.config, bg=t["bg"], fg=t["fg"], selectcolor=t["select_color"])

        for widget, key in self._extra_labels:
            _safe(widget.config, fg=t.get(key, t["fg"]))

    def toggle(self, root: tk.Widget) -> str:
        """Toggle between light and dark, return new theme name."""
        new = "dark" if self.current == "light" else "light"
        self.apply(new, root)
        return new


def _safe(fn, **kw) -> None:
    """Call *fn(**kw)* ignoring any TclError (widget destroyed / key invalid)."""
    try:
        fn(**kw)
    except (tk.TclError, AttributeError):
        pass


# ══════════════════════════════════════════════════════════════════════════════
# 4b.  DSTooltip — hover tooltip helper
# ══════════════════════════════════════════════════════════════════════════════
class DSTooltip:
    """Show a small tooltip window when the user hovers over *widget*."""

    def __init__(self, widget: tk.Widget, text: str, theme: DSTheme) -> None:
        self._widget = widget
        self._text = text
        self._theme = theme
        self._win: Optional[tk.Toplevel] = None
        widget.bind("<Enter>", self._show)
        widget.bind("<Leave>", self._hide)

    def _show(self, _event=None) -> None:
        if self._win or not self._text:
            return
        x = self._widget.winfo_rootx() + self._widget.winfo_width() // 2
        y = self._widget.winfo_rooty() + self._widget.winfo_height() + 8
        self._win = tk.Toplevel(self._widget)
        self._win.wm_overrideredirect(True)
        self._win.wm_geometry(f"+{x}+{y}")
        t = self._theme.colours()
        tk.Label(
            self._win, text=self._text, justify="left",
            background=t["tooltip_bg"], foreground=t["tooltip_fg"],
            relief="solid", borderwidth=1,
            font=("Segoe UI", 8),
        ).pack(ipadx=4, ipady=2)

    def _hide(self, _event=None) -> None:
        if self._win:
            self._win.destroy()
            self._win = None


# ══════════════════════════════════════════════════════════════════════════════
# 5.  DSPanel — embeddable Tkinter Frame widget
# ══════════════════════════════════════════════════════════════════════════════
class DigitalSignaturePanel(tk.Frame):
    """
    A self-contained, embeddable Tkinter panel that exposes the full
    sign/verify/install workflow via a compact GUI.

    Parameters
    ----------
    master : tk.Widget
        Parent widget (any Tkinter container).
    theme_name : str
        Initial theme: ``"light"`` (default) or ``"dark"``.
    on_status_change : callable, optional
        Callback ``(message: str, level: str) -> None`` invoked whenever the
        status label changes.  *level* is one of ``"ok"``, ``"error"``,
        ``"warn"``, ``"info"``.
    **kwargs
        Passed through to ``tk.Frame.__init__``.

    Public methods
    --------------
    sign_current()          — sign the file currently in the File entry
    verify_current(ts=bool) — verify (optionally with timestamp)
    retry()                 — repeat last operation
    set_file(path)          — programmatically set the file path
    set_theme(name)         — switch theme externally
    get_status() -> str     — return current status text
    """

    # ── font definitions ─────────────────────────────────────────────
    _FONT_NORMAL = ("Segoe UI", 9)
    _FONT_SMALL  = ("Segoe UI", 8)
    _FONT_BOLD   = ("Segoe UI", 10, "bold")
    _FONT_MONO   = ("Consolas", 8)

    _DEFAULT_TS_URLS = [
        "http://timestamp.digicert.com",
        "http://timestamp.sectigo.com",
        "http://ts.ssl.com",
        "http://timestamp.globalsign.com/scripts/timstamp.dll",
    ]
    _DEFAULT_DIGESTS = ["sha256", "sha1"]

    # ── i18n strings ─────────────────────────────────────────────────
    _STRINGS: Dict[str, Dict[str, str]] = {
        # ── Section headers ──────────────────────────────────────────
        "sec_certificate":    {"en": "Certificate",        "pl": "Certyfikat"},
        "sec_files":          {"en": "File(s) to sign",    "pl": "Plik(i) do podpisania"},
        "sec_options":        {"en": "Signing Options",    "pl": "Opcje podpisywania"},
        # ── Labels ───────────────────────────────────────────────────
        "lbl_certificate":    {"en": "Certificate:",       "pl": "Certyfikat:"},
        "lbl_pfx_password":   {"en": "PFX password:",      "pl": "Hasło PFX:"},
        "lbl_pass_hint":      {"en": "(leave blank if none)", "pl": "(zostaw puste jeśli brak)"},
        "lbl_file":           {"en": "File:",              "pl": "Plik:"},
        "lbl_ts_url":         {"en": "Timestamp URL:",     "pl": "URL znacznika czasu:"},
        "lbl_digest":         {"en": "Digest Algorithm:",  "pl": "Algorytm skrótu:"},
        # ── Buttons ──────────────────────────────────────────────────
        "btn_save":           {"en": "Save",               "pl": "Zapisz"},
        "btn_browse":         {"en": "Browse…",            "pl": "Przeglądaj…"},
        "btn_details":        {"en": "Details…",           "pl": "Szczegóły…"},
        "btn_reset":          {"en": "Reset",              "pl": "Resetuj"},
        "btn_sign_file":      {"en": "Sign File",          "pl": "Podpisz plik"},
        "btn_verify_pa":      {"en": "Verify (PA)",        "pl": "Weryfikuj (PA)"},
        "btn_verify_ts":      {"en": "Verify (PA+TS)",     "pl": "Weryfikuj (PA+TS)"},
        "btn_retry":          {"en": "Retry",              "pl": "Ponów"},
        "btn_install_root":   {"en": "Install Root CA",    "pl": "Zainstaluj Root CA"},
        "btn_install_int":    {"en": "Install Intermediate CA", "pl": "Zainstaluj Pośrednie CA"},
        "btn_create":         {"en": "Create…",            "pl": "Utwórz…"},
        "btn_close":          {"en": "Close",              "pl": "Zamknij"},
        "btn_cancel":         {"en": "Cancel",             "pl": "Anuluj"},
        "btn_copy":           {"en": "Copy",               "pl": "Kopiuj"},
        "btn_refresh":        {"en": "Refresh",            "pl": "Odśwież"},
        "btn_clear_log":      {"en": "Clear Log",          "pl": "Wyczyść log"},
        "btn_open_dir":       {"en": "Open Directory",     "pl": "Otwórz katalog"},
        "btn_copy_sys_info":  {"en": "Copy System Info",   "pl": "Kopiuj info systemowe"},
        "btn_copy_clip":      {"en": "Copy to Clipboard",  "pl": "Kopiuj do schowka"},
        "btn_export_cer":     {"en": "Export as .cer...",  "pl": "Eksportuj jako .cer..."},
        "btn_create_cert":    {"en": "Create",             "pl": "Utwórz"},
        # ── Tooltips ─────────────────────────────────────────────────
        "tip_combo_cert":     {"en": "Select a .pfx certificate to use for signing.",
                               "pl": "Wybierz certyfikat .pfx do podpisywania."},
        "tip_btn_refresh":    {"en": "Rescan default locations for .pfx certificates.",
                               "pl": "Skanuj domyślne lokalizacje w poszukiwaniu certyfikatów .pfx."},
        "tip_browse_cert":    {"en": "Browse for a specific .pfx certificate file.",
                               "pl": "Przeglądaj w poszukiwaniu pliku certyfikatu .pfx."},
        "tip_details":        {"en": "View details of the selected certificate (Windows only).",
                               "pl": "Wyświetl szczegóły wybranego certyfikatu (tylko Windows)."},
        "tip_password":       {"en": "PFX certificate password (leave blank if none).",
                               "pl": "Hasło certyfikatu PFX (zostaw puste jeśli brak)."},
        "tip_save_pass":      {"en": "Save password encrypted via Windows DPAPI.\nOnly accessible on this machine by your user account.",
                               "pl": "Zapisz hasło zaszyfrowane przez Windows DPAPI.\nDostępne tylko na tym komputerze dla Twojego konta."},
        "tip_file":           {"en": "Path to the file you want to sign or verify.",
                               "pl": "Ścieżka do pliku, który chcesz podpisać lub zweryfikować."},
        "tip_browse_file":    {"en": "Browse for a file to sign or verify.",
                               "pl": "Przeglądaj w poszukiwaniu pliku do podpisania lub weryfikacji."},
        "tip_ts_url":         {"en": "RFC 3161 timestamp server URL.\nCustom URLs are saved automatically.",
                               "pl": "Adres URL serwera znaczników czasu RFC 3161.\nNiestandardowe URL są zapisywane automatycznie."},
        "tip_reset_ts":       {"en": "Reset the list of timestamp servers to the default.",
                               "pl": "Resetuj listę serwerów znaczników czasu do domyślnych."},
        "tip_digest":         {"en": "Hash algorithm for the signature (sha256 is recommended).\nCustom algorithms are saved automatically.",
                               "pl": "Algorytm skrótu dla podpisu (zalecany sha256).\nNiestandardowe algorytmy są zapisywane automatycznie."},
        "tip_reset_digest":   {"en": "Reset the list of digest algorithms to the default.",
                               "pl": "Resetuj listę algorytmów skrótu do domyślnych."},
        "tip_sign":           {"en": "Sign the selected file with the chosen certificate.",
                               "pl": "Podpisz wybrany plik wybranym certyfikatem."},
        "tip_verify_pa":      {"en": "Verify signature against the local certificate store.",
                               "pl": "Weryfikuj podpis względem lokalnego magazynu certyfikatów."},
        "tip_verify_ts":      {"en": "Verify signature + RFC 3161 timestamp online.",
                               "pl": "Weryfikuj podpis + znacznik czasu RFC 3161 online."},
        "tip_retry":          {"en": "Repeat the last Sign or Verify operation.",
                               "pl": "Powtórz ostatnią operację podpisywania lub weryfikacji."},
        "tip_root_ca":        {"en": "Install a .cer/.crt certificate into\n'Trusted Root Certification Authorities'.",
                               "pl": "Zainstaluj certyfikat .cer/.crt w\n'Zaufane główne urzędy certyfikacji'."},
        "tip_int_ca":         {"en": "Install a .cer/.crt certificate into\n'Intermediate Certification Authorities'.",
                               "pl": "Zainstaluj certyfikat .cer/.crt w\n'Pośrednie urzędy certyfikacji'."},
        "tip_create":         {"en": "Create a new self-signed test certificate (Windows only).",
                               "pl": "Utwórz nowy certyfikat testowy z podpisem własnym (tylko Windows)."},
        "tip_about":          {"en": "Show application information.",
                               "pl": "Pokaż informacje o aplikacji."},
        "tip_log":            {"en": "View application log file.",
                               "pl": "Wyświetl plik dziennika aplikacji."},
        "tip_paths":          {"en": "Configure signtool.exe and certificates folder paths.",
                               "pl": "Skonfiguruj ścieżki signtool.exe i folderu certyfikatów."},
        "tip_theme":          {"en": "Toggle light/dark theme.",
                               "pl": "Przełącz motyw jasny/ciemny."},
        "tip_topmost":        {"en": "Toggle 'Always on Top'.",
                               "pl": "Przełącz 'Zawsze na wierzchu'."},
        "tip_lang":           {"en": "Switch to Polish / Przełącz na angielski.",
                               "pl": "Switch to English / Przełącz na angielski."},
        # ── Context menus ─────────────────────────────────────────────
        "ctx_copy":           {"en": "Copy",               "pl": "Kopiuj"},
        "ctx_paste":          {"en": "Paste",              "pl": "Wklej"},
        "ctx_reveal":         {"en": "Reveal in Explorer", "pl": "Pokaż w Eksploratorze"},
        "ctx_clear":          {"en": "Clear",              "pl": "Wyczyść"},
        "ctx_copy_path":      {"en": "Copy Path",          "pl": "Kopiuj ścieżkę"},
        # ── Status messages ───────────────────────────────────────────
        "status_no_files":    {"en": "No files selected",  "pl": "Nie wybrano plików"},
        "status_file_set":    {"en": "File set: ",         "pl": "Ustawiono plik: "},
        "status_files_sel":   {"en": " files selected",    "pl": " pliki(ów) wybrano"},
        "status_pass_cleared": {"en": "Password field cleared — different certificate selected",
                                 "pl": "Wyczyszczono pole hasła — wybrano inny certyfikat"},
        "status_restored":    {"en": "OK  Restored last session", "pl": "OK  Przywrócono ostatnią sesję"},
        "status_st_found":    {"en": "OK  SignTool.exe found",    "pl": "OK  Znaleziono SignTool.exe"},
        "status_st_missing":  {"en": "WARN  SignTool.exe NOT found!", "pl": "WARN  Nie znaleziono SignTool.exe!"},
        "status_topmost_on":  {"en": "Always-on-top ON",   "pl": "Zawsze na wierzchu WŁĄCZONE"},
        "status_topmost_off": {"en": "Always-on-top OFF",  "pl": "Zawsze na wierzchu WYŁĄCZONE"},
        "status_copied_file": {"en": "OK  Copied file path(s) to clipboard",
                               "pl": "OK  Skopiowano ścieżkę pliku do schowka"},
        "status_copied_cert": {"en": "OK  Copied certificate path to clipboard",
                               "pl": "OK  Skopiowano ścieżkę certyfikatu do schowka"},
        "status_cert_details_ok":  {"en": "OK  Displayed certificate details",
                                    "pl": "OK  Wyświetlono szczegóły certyfikatu"},
        "status_cert_details_err": {"en": "ERROR  Failed to get cert details",
                                    "pl": "BŁĄD  Nie udało się pobrać szczegółów certyfikatu"},
        "status_fetch_details":    {"en": "INFO  Fetching certificate details…",
                                    "pl": "INFO  Pobieranie szczegółów certyfikatu…"},
        "status_cert_set":         {"en": "Certificate: ",  "pl": "Certyfikat: "},
        "status_ts_reset":         {"en": "OK  Timestamp URL list has been reset",
                                    "pl": "OK  Lista URL znaczników czasu została zresetowana"},
        "status_digest_reset":     {"en": "OK  Digest algorithm list has been reset",
                                    "pl": "OK  Lista algorytmów skrótu została zresetowana"},
        "status_path_not_found":   {"en": "WARN  Path not found: ",
                                    "pl": "WARN  Nie znaleziono ścieżki: "},
        "status_revealed":         {"en": "OK  Revealed in Explorer: ",
                                    "pl": "OK  Pokazano w Eksploratorze: "},
        "status_reveal_err":       {"en": "ERROR  Could not open Explorer",
                                    "pl": "BŁĄD  Nie można otworzyć Eksploratora"},
        "status_log_loaded":       {"en": "OK  Log file loaded",
                                    "pl": "OK  Załadowano plik dziennika"},
        "status_log_cleared":      {"en": "OK  Log content copied to clipboard",
                                    "pl": "OK  Zawartość logu skopiowana do schowka"},
        "status_log_clear_err":    {"en": "ERROR  Failed to clear log file",
                                    "pl": "BŁĄD  Nie udało się wyczyścić pliku logu"},
        "status_log_dir_ok":       {"en": "OK  Opened log directory",
                                    "pl": "OK  Otwarto katalog logów"},
        "status_log_dir_miss":     {"en": "ERROR  Directory not found: ",
                                    "pl": "BŁĄD  Nie znaleziono katalogu: "},
        "status_log_dir_err":      {"en": "ERROR  Could not open directory",
                                    "pl": "BŁĄD  Nie można otworzyć katalogu"},
        "status_sys_copied":       {"en": "OK  System info copied to clipboard",
                                    "pl": "OK  Informacje systemowe skopiowane do schowka"},
        "status_cert_created":     {"en": "OK  New certificate created",
                                    "pl": "OK  Nowy certyfikat utworzony"},
        "status_cert_create_err":  {"en": "ERROR  Certificate creation failed",
                                    "pl": "BŁĄD  Tworzenie certyfikatu nie powiodło się"},
        "status_creating_cert":    {"en": "INFO  Creating self-signed certificate...",
                                    "pl": "INFO  Tworzenie certyfikatu z podpisem własnym..."},
        "status_export_ok":        {"en": "OK  Public key exported",
                                    "pl": "OK  Klucz publiczny wyeksportowany"},
        "status_export_err":       {"en": "ERROR  Export failed",
                                    "pl": "BŁĄD  Eksport nieudany"},
        "status_exporting":        {"en": "INFO  Exporting public key...",
                                    "pl": "INFO  Eksportowanie klucza publicznego..."},
        "status_clipboard_err":    {"en": "ERROR  Could not access clipboard",
                                    "pl": "BŁĄD  Nie można uzyskać dostępu do schowka"},
        "status_st_custom":        {"en": "OK  signtool.exe: ",
                                    "pl": "OK  signtool.exe: "},
        "status_st_auto":          {"en": "OK  signtool.exe: auto-detect mode",
                                    "pl": "OK  signtool.exe: tryb automatyczny"},
        "status_certs_dir":        {"en": "OK  Certificates folder: ",
                                    "pl": "OK  Folder certyfikatów: "},
        "status_certs_default":    {"en": "OK  Certificates folder: default mode",
                                    "pl": "OK  Folder certyfikatów: tryb domyślny"},
        "status_ca_installed":     {"en": " CA installed",
                                    "pl": " CA zainstalowane"},
        "status_ca_fail":          {"en": " CA installation failed",
                                    "pl": " CA — instalacja nieudana"},
        # ── Dialog titles / messages ──────────────────────────────────
        "dlg_no_cert_title":    {"en": "No Certificate",   "pl": "Brak certyfikatu"},
        "dlg_no_cert_msg":      {"en": "No certificate selected.\n\nPlace .pfx files next to the application or browse for one.",
                                 "pl": "Nie wybrano certyfikatu.\n\nUmieść pliki .pfx obok aplikacji lub przeglądaj."},
        "dlg_retry_title":      {"en": "Retry",            "pl": "Ponów"},
        "dlg_retry_msg":        {"en": "No previous operation to retry.", "pl": "Brak poprzedniej operacji do powtórzenia."},
        "dlg_no_files_title":   {"en": "No Files",         "pl": "Brak plików"},
        "dlg_no_files_msg":     {"en": "Please select one or more files first.",
                                 "pl": "Najpierw wybierz jeden lub więcej plików."},
        "dlg_st_missing_title": {"en": "SignTool Not Found", "pl": "Nie znaleziono SignTool"},
        "dlg_st_missing_msg":   {"en": "SignTool.exe could not be located.\n\nExpected locations:\n  • Same folder as this application\n  • Windows SDK (auto-detected install path via registry, fallback C:\\Program Files (x86)\\Windows Kits\\10\\bin\\<ver>\\x64\\)\n  • System PATH",
                                 "pl": "Nie znaleziono SignTool.exe.\n\nOczekiwane lokalizacje:\n  • Ten sam folder co aplikacja\n  • Windows SDK (ścieżka instalacji wykrywana automatycznie z rejestru, fallback C:\\Program Files (x86)\\Windows Kits\\10\\bin\\<ver>\\x64\\)\n  • PATH systemowy"},
        "dlg_no_cert_sel":      {"en": "No Certificate",   "pl": "Brak certyfikatu"},
        "dlg_no_cert_sel_msg":  {"en": "Please select a certificate to view its details.",
                                 "pl": "Wybierz certyfikat, aby wyświetlić jego szczegóły."},
        "dlg_cert_err":         {"en": "Certificate Error", "pl": "Błąd certyfikatu"},
        "dlg_export_ok_title":  {"en": "Export Successful", "pl": "Eksport zakończony sukcesem"},
        "dlg_export_err_title": {"en": "Export Failed",    "pl": "Eksport nieudany"},
        "dlg_clear_log_title":  {"en": "Clear Log",        "pl": "Wyczyść log"},
        "dlg_clear_log_msg":    {"en": "This will permanently clear the application log file. Are you sure?",
                                 "pl": "Spowoduje to trwałe wyczyszczenie pliku dziennika. Czy jesteś pewien?"},
        "dlg_clear_log_err":    {"en": "Error",            "pl": "Błąd"},
        "dlg_reset_ts_title":   {"en": "Reset Timestamp URLs",
                                 "pl": "Resetuj URL znaczników czasu"},
        "dlg_reset_ts_msg":     {"en": "This will reset the list of timestamp servers to the default list, removing any custom URLs you have added.\n\nAre you sure?",
                                 "pl": "Spowoduje to zresetowanie listy serwerów znaczników czasu do wartości domyślnych, usuwając wszelkie niestandardowe adresy URL.\n\nCzy jesteś pewien?"},
        "dlg_reset_dig_title":  {"en": "Reset Digest Algorithms",
                                 "pl": "Resetuj algorytmy skrótu"},
        "dlg_reset_dig_msg":    {"en": "This will reset the list of digest algorithms to the default list, removing any custom ones you have added.\n\nAre you sure?",
                                 "pl": "Spowoduje to zresetowanie listy algorytmów skrótu do wartości domyślnych, usuwając wszelkie niestandardowe.\n\nCzy jesteś pewien?"},
        "dlg_err_title":        {"en": "Error",            "pl": "Błąd"},
        "dlg_about_title":      {"en": "About Digital Signature Lite",
                                 "pl": "O programie Digital Signature Lite"},
        "dlg_sys_info":         {"en": "System Information", "pl": "Informacje systemowe"},
        "dlg_proj_mgr":         {"en": "Project Manager",  "pl": "Kierownik projektu"},
        "dlg_company":          {"en": "Company",          "pl": "Firma"},
        "dlg_contact":          {"en": "Contact",          "pl": "Kontakt"},
        "dlg_website":          {"en": "Website",          "pl": "Strona WWW"},
        "dlg_log_viewer":       {"en": "Log Viewer",       "pl": "Przeglądarka logów"},
        "dlg_filter":           {"en": "Filter:",          "pl": "Filtr:"},
        "dlg_find":             {"en": "Find:",            "pl": "Znajdź:"},
        "dlg_case_sensitive":   {"en": "Case-sensitive",   "pl": "Rozróżniaj wielkość liter"},
        "dlg_auto_scroll":      {"en": "Auto-scroll",      "pl": "Auto-przewijanie"},
        "dlg_create_cert_title":{"en": "Create Self-Signed Certificate",
                                 "pl": "Utwórz certyfikat z podpisem własnym"},
        "dlg_subject":          {"en": "Subject (CN):",    "pl": "Podmiot (CN):"},
        "dlg_validity":         {"en": "Validity (Years):", "pl": "Ważność (lata):"},
        "dlg_save_pfx":         {"en": "Save as (.pfx):",  "pl": "Zapisz jako (.pfx):"},
        "dlg_password":         {"en": "Password:",        "pl": "Hasło:"},
        "dlg_confirm_pass":     {"en": "Confirm Password:", "pl": "Potwierdź hasło:"},
        "dlg_save_pfx_title":   {"en": "Save PFX Certificate As...",
                                 "pl": "Zapisz certyfikat PFX jako..."},
        "dlg_input_req_title":  {"en": "Input Required",   "pl": "Wymagane dane"},
        "dlg_input_req_msg":    {"en": "Subject, Validity, and Save Path are required.",
                                 "pl": "Podmiot, ważność i ścieżka zapisu są wymagane."},
        "dlg_pass_mismatch":    {"en": "Password Mismatch", "pl": "Niezgodność haseł"},
        "dlg_pass_mismatch_msg":{"en": "The passwords do not match.", "pl": "Hasła nie są zgodne."},
        "dlg_invalid_input":    {"en": "Invalid Input",    "pl": "Nieprawidłowe dane"},
        "dlg_invalid_years":    {"en": "Validity must be a number between 1 and 30.",
                                 "pl": "Ważność musi być liczbą od 1 do 30."},
        "dlg_success":          {"en": "Success",          "pl": "Sukces"},
        "dlg_creation_failed":  {"en": "Creation Failed",  "pl": "Tworzenie nieudane"},
        "dlg_cert_details_title":{"en": "Details: ",       "pl": "Szczegóły: "},
        "dlg_export_key_title": {"en": "Export Public Key As...",
                                 "pl": "Eksportuj klucz publiczny jako..."},
        "dlg_ca_installed_note":{"en": " (Current User store)",
                                 "pl": " (magazyn bieżącego użytkownika)"},
        "dlg_ca_user_note":     {"en": "\n\nNote: Installed in Current User store.\nRun as Administrator for system-wide trust.",
                                 "pl": "\n\nUwaga: Zainstalowano w magazynie bieżącego użytkownika.\nUruchom jako Administrator, aby uzyskać zaufanie systemowe."},
        "dlg_ca_fail_title":    {"en": " CA Installation Failed",
                                 "pl": " CA — Instalacja nieudana"},
        "dlg_select_cert_title":{"en": "Select PFX certificate",
                                 "pl": "Wybierz certyfikat PFX"},
        "dlg_select_file_title":{"en": "Select file(s) to sign",
                                 "pl": "Wybierz plik(i) do podpisania"},
        "dlg_select_root_ca":   {"en": "Select Root CA certificate (.cer/.crt/.pem)",
                                 "pl": "Wybierz certyfikat głównego CA (.cer/.crt/.pem)"},
        "dlg_select_int_ca":    {"en": "Select Intermediate CA certificate (.cer/.crt/.pem)",
                                 "pl": "Wybierz certyfikat pośredniego CA (.cer/.crt/.pem)"},
        "dlg_sign_ok":          {"en": "Signing OK",       "pl": "Podpisywanie OK"},
        "dlg_verify_ok":        {"en": "Verifying OK",     "pl": "Weryfikacja OK"},
        "dlg_signing":          {"en": "Signing",          "pl": "Podpisywanie"},
        "dlg_verifying":        {"en": "Verifying",        "pl": "Weryfikacja"},
        "dlg_signed":           {"en": "signed",           "pl": "podpisano"},
        "dlg_verified":         {"en": "verified",         "pl": "zweryfikowano"},
        "dlg_sign_inf":         {"en": "sign",             "pl": "podpisać"},
        "dlg_verify_inf":       {"en": "verify",           "pl": "zweryfikować"},
        "dlg_verified_ok_msg":  {"en": "File verified successfully!\n\nSigner: {signer}\nTimestamp: {timestamp}",
                                 "pl": "Plik zweryfikowany pomyślnie!\n\nPodpisujący: {signer}\nZnacznik czasu: {timestamp}"},
        "dlg_all_ok_msg":       {"en": "All {n} file(s) {past} successfully!",
                                 "pl": "Wszystkie pliki ({n}) {past} pomyślnie!"},
        "dlg_op_errors_title":  {"en": "{op} Finished with Errors",
                                 "pl": "{op} — zakończono z błędami"},
        "dlg_op_errors_msg":    {"en": "Successfully {past}: {ok}\nFailed to {inf}: {fail}\n\nPlease check the log file for details.",
                                 "pl": "Pomyślnie {past}: {ok}\nNie udało się {inf}: {fail}\n\nSprawdź plik logu, aby uzyskać szczegóły."},
        "dlg_untrusted_title":  {"en": "{op} Failed — Untrusted Root(s)",
                                 "pl": "{op} — nieudane, niezaufany główny certyfikat"},
        "dlg_untrusted_extra":  {"en": "\n\nAt least one failure was due to an untrusted root certificate. Use the 'Install Root CA' button to add the necessary root to the system's trust store.",
                                 "pl": "\n\nCo najmniej jedna niepowodzenie było spowodowane niezaufanym certyfikatem głównym. Użyj przycisku 'Zainstaluj Root CA', aby dodać wymagany certyfikat główny."},
        "dlg_status_sign_ok":   {"en": "OK  signed {n} file(s) successfully!",
                                 "pl": "OK  podpisano {n} plik(ów) pomyślnie!"},
        "dlg_status_verify_ok": {"en": "OK  verified {n} file(s) successfully!",
                                 "pl": "OK  zweryfikowano {n} plik(ów) pomyślnie!"},
        "dlg_status_fail":      {"en": "FAIL  {fail} of {total} files failed to {inf}",
                                 "pl": "BŁĄD  {fail} z {total} plików nie udało się {inf}"},
        "dlg_status_sign_prog": {"en": "INFO  Signing {i}/{total}: {name}",
                                 "pl": "INFO  Podpisywanie {i}/{total}: {name}"},
        "dlg_status_verify_prog":{"en": "INFO  Verifying {i}/{total}: {name}",
                                  "pl": "INFO  Weryfikacja {i}/{total}: {name}"},
        # ── Paths menu ────────────────────────────────────────────────
        "paths_st_label":       {"en": "📍 SignTool: ",    "pl": "📍 SignTool: "},
        "paths_st_set":         {"en": "  Set signtool.exe location…",
                                 "pl": "  Ustaw lokalizację signtool.exe…"},
        "paths_st_remove":      {"en": "  ✖ Remove custom signtool path",
                                 "pl": "  ✖ Usuń niestandardową ścieżkę signtool"},
        "paths_cert_label":     {"en": "📁 Certificates: ", "pl": "📁 Certyfikaty: "},
        "paths_cert_set":       {"en": "  Set certificates folder…",
                                 "pl": "  Ustaw folder certyfikatów…"},
        "paths_cert_remove":    {"en": "  ✖ Remove custom certificates folder",
                                 "pl": "  ✖ Usuń niestandardowy folder certyfikatów"},
        "paths_auto":           {"en": "(auto-detect)",    "pl": "(automatycznie)"},
        "paths_default":        {"en": "(default)",        "pl": "(domyślny)"},
        "paths_st_browse_title":{"en": "Select signtool.exe location",
                                 "pl": "Wskaż lokalizację signtool.exe"},
        "paths_cert_browse_title":{"en": "Select certificates folder (.pfx)",
                                   "pl": "Wybierz folder z certyfikatami (.pfx)"},
        "status_st_custom_set":   {"en": "OK  signtool.exe: {name}",
                                   "pl": "OK  signtool.exe: {name}"},
        "status_st_auto":         {"en": "OK  signtool.exe: auto-detect mode",
                                   "pl": "OK  signtool.exe: tryb automatyczny"},
        "status_certs_custom_set":{"en": "OK  Certificates folder: {name}",
                                   "pl": "OK  Folder certyfikatów: {name}"},
        "status_certs_default":   {"en": "OK  Certificates folder: default mode",
                                   "pl": "OK  Folder certyfikatów: tryb domyślny"},
        # ── Log viewer ────────────────────────────────────────────────
        "log_title":            {"en": "Log Viewer",           "pl": "Podgląd logu"},
        "log_filter":           {"en": "Filter:",              "pl": "Filtr:"},
        "log_find":             {"en": "Find:",                "pl": "Szukaj:"},
        "log_case_sensitive":   {"en": "Case-sensitive",       "pl": "Wielkość liter"},
        "log_auto_scroll":      {"en": "Auto-scroll",          "pl": "Auto-przewijanie"},
        "log_not_found":        {"en": "INFO  '{q}' not found","pl": "INFO  Nie znaleziono '{q}'"},
        "log_loaded":           {"en": "OK  Log file loaded",  "pl": "OK  Załadowano plik logu"},
        "log_not_found_file":   {"en": "Log file not found:\n","pl": "Nie znaleziono pliku logu:\n"},
        "log_read_error":       {"en": "Error reading log file:\n", "pl": "Błąd odczytu pliku logu:\n"},
        "log_clear_title":      {"en": "Clear Log",            "pl": "Wyczyść log"},
        "log_clear_msg":        {"en": "This will permanently clear the application log file. Are you sure?",
                                 "pl": "Spowoduje to trwałe wyczyszczenie pliku logu. Czy na pewno?"},
        "log_clear_fail":       {"en": "ERROR  Failed to clear log file", "pl": "BŁĄD  Nie udało się wyczyścić pliku logu"},
        "log_clear_err_title":  {"en": "Error",                "pl": "Błąd"},
        "log_clear_err_msg":    {"en": "Could not clear log file:\n", "pl": "Nie można wyczyścić pliku logu:\n"},
        "log_copied":           {"en": "OK  Log content copied to clipboard", "pl": "OK  Zawartość logu skopiowana do schowka"},
        "log_clip_fail":        {"en": "ERROR  Could not access clipboard", "pl": "BŁĄD  Brak dostępu do schowka"},
        "log_dir_opened":       {"en": "OK  Opened log directory", "pl": "OK  Otwarto katalog logu"},
        "log_dir_not_found":    {"en": "ERROR  Directory not found: ", "pl": "BŁĄD  Nie znaleziono katalogu: "},
        "log_dir_fail":         {"en": "ERROR  Could not open directory", "pl": "BŁĄD  Nie można otworzyć katalogu"},
        "footer_text":          {"en": f"DigitalSignature v{__version__} — by {__author__} | {__company__}",
                                 "pl": f"DigitalSignature v{__version__} — autor {__author__} | {__company__}"},
    }

    def _T(self, key: str, **kwargs) -> str:
        """Return the localised string for *key* in the current language."""
        entry = self._STRINGS.get(key, {})
        text = entry.get(self._lang, entry.get("en", key))
        return text.format(**kwargs) if kwargs else text

    def __init__(
        self,
        master: tk.Widget,
        theme_name: str = "light",
        on_status_change=None,
        **kwargs,
    ) -> None:
        super().__init__(master, **kwargs)

        self._log = DSLogger.setup()
        self._theme = DSTheme()
        self._cert_list: List[Dict[str, str]] = []
        self._file_list: List[str] = []
        self._last_op: Optional[str] = None
        self._job_running: bool = False
        self._status_text: str = ""
        self._on_status_change = on_status_change
        self._topmost = False
        self._ts_url_var = tk.StringVar()
        self._digest_var = tk.StringVar()
        self._header_icon: Optional[Any] = None  # ImageTk.PhotoImage when PIL is available

        # Language (en / pl); loaded from config before building UI
        cfg_lang = DSConfig.load().get("language", "en")
        self._lang: str = cfg_lang if cfg_lang in ("en", "pl") else "en"

        # drag-and-drop availability
        self._dnd = _DND_AVAILABLE

        self._build_ui()
        self._theme.apply(theme_name, self)
        self._restore_session()
        self._refresh_certs()
        self._restore_cert_and_password()
        self._check_signtool()
        try:
            icon = self._get_icon_path()
            if icon:
                self.winfo_toplevel().iconbitmap(icon)
        except Exception:
            pass

    # ══════════════════════════════════════════════════════════════════
    # UI construction
    # ══════════════════════════════════════════════════════════════════
    def _build_ui(self) -> None:
        """Construct every widget in a top-down layout."""
        self._build_header()
        self._add_separator()

        self._build_certificate_section()
        self._build_password_section()
        self._add_separator()

        self._build_file_section()
        self._add_separator()

        self._build_signing_options_section()
        self._add_separator()

        self._build_actions_section()
        self._build_ca_install_section()
        self._add_separator()

        self._build_status_bar()
        self._add_separator()

        self._build_footer()

    def _build_header(self) -> None:
        """Build the main header of the panel."""
        frame_header = tk.Frame(self, pady=10)
        self._theme.register("header", frame_header)
        frame_header.pack(fill="x")

        # --- Try to load and display the icon ---
        icon_path = self._get_icon_path()
        logo_path = _get_resource_path("banner_logo.png")
        if _PIL_AVAILABLE and icon_path and os.path.isfile(icon_path):
            try:
                img = Image.open(icon_path)
                target_h = 48
                best_idx = 0
                best_diff = 10**9
                n = getattr(img, "n_frames", 1)
                for i in range(n):
                    try:
                        img.seek(i)
                        w_i, h_i = img.size
                        d = abs(h_i - target_h)
                        if d < best_diff:
                            best_idx = i
                            best_diff = d
                    except Exception:
                        pass
                try:
                    img.seek(best_idx)
                except Exception:
                    pass
                w, h = img.size
                if h and h != target_h:
                    w = max(1, int(w * target_h / h))
                    img = img.resize((w, target_h), Image.Resampling.LANCZOS)
                self._header_icon = ImageTk.PhotoImage(img)
                icon_label = tk.Label(frame_header, image=self._header_icon, anchor="w")
                self._theme.register("header", icon_label)
                icon_label.pack(side="left", padx=(15, 10))
            except Exception as e:
                self._log.warning(f"Failed to load .ico banner: {e}")
                self._header_icon = None
        elif _PIL_AVAILABLE and os.path.isfile(logo_path):
            try:
                img = Image.open(logo_path)
                h = 48
                w = max(1, int(img.width * h / img.height)) if img.height else 48
                img = img.resize((w, h), Image.Resampling.LANCZOS)
                self._header_icon = ImageTk.PhotoImage(img)
                icon_label = tk.Label(frame_header, image=self._header_icon, anchor="w")
                self._theme.register("header", icon_label)
                icon_label.pack(side="left", padx=(15, 10))
            except Exception as e:
                self._log.warning(f"Failed to load banner logo: {e}")
                self._header_icon = None

        # --- Title text ---
        text_to_show = "Digital Signature Lite"
        if not self._header_icon:  # Fallback if icon fails to load
            text_to_show = "  🔏  " + text_to_show

        lbl_title = tk.Label(
            frame_header,
            text=text_to_show,
            font=("Segoe UI", 22, "bold"),
            anchor="w",
        )
        self._theme.register("header", lbl_title)
        lbl_title.pack(side="left", padx=5)

    def _build_certificate_section(self) -> None:
        """Build widgets for certificate selection."""
        lbl_cert_section = tk.Label(self, text=self._T("sec_certificate"), font=self._FONT_BOLD, anchor="w")
        self._theme.register("bg_fg", lbl_cert_section)
        lbl_cert_section.pack(padx=10, fill="x", pady=(6, 0))

        frame_cert = tk.Frame(self)
        self._theme.register("bg_only", frame_cert)
        frame_cert.pack(padx=10, pady=3, fill="x")

        lbl_cert = tk.Label(frame_cert, text=self._T("lbl_certificate"), width=13, anchor="w", font=self._FONT_NORMAL)
        self._theme.register("bg_fg", lbl_cert)
        lbl_cert.pack(side="left")

        self._combo_cert = ttk.Combobox(frame_cert, width=30, state="readonly", font=self._FONT_NORMAL)
        self._combo_cert.pack(side="left", padx=4)
        self._combo_cert.bind("<<ComboboxSelected>>", self._on_cert_changed)
        DSTooltip(self._combo_cert, self._T("tip_combo_cert"), self._theme)
        self._build_cert_combo_context_menu()

        btn_refresh = tk.Button(
            frame_cert, text="🔄", command=self._refresh_certs,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=4,
        )
        self._theme.register("button", btn_refresh)
        btn_refresh.pack(side="left")
        DSTooltip(btn_refresh, self._T("tip_btn_refresh"), self._theme)

        btn_browse_cert = tk.Button(
            frame_cert, text=self._T("btn_browse"), command=self._browse_cert,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=6,
        )
        self._theme.register("button", btn_browse_cert)
        btn_browse_cert.pack(side="left")
        DSTooltip(btn_browse_cert, self._T("tip_browse_cert"), self._theme)

        btn_details = tk.Button(
            frame_cert, text=self._T("btn_details"), command=self._show_cert_details,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=6,
        )
        self._theme.register("button", btn_details)
        btn_details.pack(side="left", padx=(4, 0))
        DSTooltip(btn_details, self._T("tip_details"), self._theme)
        if sys.platform != "win32":
            btn_details.config(state="disabled")

        # 'Create…' button moved to CA install section

    def _build_password_section(self) -> None:
        """Build widgets for PFX password entry."""
        frame_pass = tk.Frame(self)
        self._theme.register("bg_only", frame_pass)
        frame_pass.pack(padx=10, pady=2, fill="x")

        lbl_pass = tk.Label(frame_pass, text=self._T("lbl_pfx_password"), width=13, anchor="w", font=self._FONT_NORMAL)
        self._theme.register("bg_fg", lbl_pass)
        lbl_pass.pack(side="left")

        self._entry_password = tk.Entry(frame_pass, width=22, show="*", font=self._FONT_NORMAL)
        self._theme.register("entry", self._entry_password)
        self._entry_password.pack(side="left", padx=4)
        DSTooltip(self._entry_password, self._T("tip_password"), self._theme)

        self._save_password_var = tk.IntVar()
        self._chk_save = tk.Checkbutton(
            frame_pass, text=self._T("btn_save"), variable=self._save_password_var,
            font=self._FONT_SMALL, cursor="hand2",
        )
        self._theme.register("checkbox", self._chk_save)
        if DSConfig.dpapi_available():
            self._chk_save.pack(side="left", padx=(0, 4))
        else:
            self._chk_save.config(state="disabled")
            self._chk_save.pack(side="left", padx=(0, 4))
        DSTooltip(self._chk_save, self._T("tip_save_pass"), self._theme)

        self._lbl_pass_info = tk.Label(frame_pass, text=self._T("lbl_pass_hint"), font=self._FONT_SMALL)
        self._theme.register_label(self._lbl_pass_info, "info_fg")
        self._lbl_pass_info.pack(side="left")

    def _build_file_section(self) -> None:
        """Build widgets for file selection and drag-drop."""
        lbl_file_section = tk.Label(self, text=self._T("sec_files"), font=self._FONT_BOLD, anchor="w")
        self._theme.register("bg_fg", lbl_file_section)
        lbl_file_section.pack(padx=10, fill="x", pady=(6, 0))

        frame_file = tk.Frame(self)
        self._theme.register("bg_only", frame_file)
        frame_file.pack(padx=10, pady=4, fill="x")

        lbl_file = tk.Label(frame_file, text=self._T("lbl_file"), width=13, anchor="w", font=self._FONT_NORMAL)
        self._theme.register("bg_fg", lbl_file)
        lbl_file.pack(side="left")

        self._entry_file = tk.Entry(frame_file, width=37, font=self._FONT_NORMAL)
        self._theme.register("entry", self._entry_file)
        self._entry_file.pack(side="left", padx=4)
        DSTooltip(self._entry_file, self._T("tip_file"), self._theme)

        self._build_file_entry_context_menu()
        btn_browse_file = tk.Button(
            frame_file, text=self._T("btn_browse"), command=self._browse_file,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=6,
        )
        self._theme.register("button", btn_browse_file)
        btn_browse_file.pack(side="left")
        DSTooltip(btn_browse_file, self._T("tip_browse_file"), self._theme)

        # drag-and-drop registration
        if self._dnd:
            try:
                frame_file.drop_target_register(DND_FILES)
                frame_file.dnd_bind("<<Drop>>", self._handle_drop)
            except Exception:
                pass

    def _build_signing_options_section(self) -> None:
        """Build widgets for timestamp URL and digest algorithm."""
        lbl_opts_section = tk.Label(self, text=self._T("sec_options"), font=self._FONT_BOLD, anchor="w")
        self._theme.register("bg_fg", lbl_opts_section)
        lbl_opts_section.pack(padx=10, fill="x", pady=(6, 0))

        # Timestamp URL
        frame_ts = tk.Frame(self)
        self._theme.register("bg_only", frame_ts)
        frame_ts.pack(padx=10, pady=3, fill="x")

        lbl_ts = tk.Label(frame_ts, text=self._T("lbl_ts_url"), width=13, anchor="w", font=self._FONT_NORMAL)
        self._theme.register("bg_fg", lbl_ts)
        lbl_ts.pack(side="left")

        self._combo_ts_url = ttk.Combobox(
            frame_ts, width=40, font=self._FONT_NORMAL,
            textvariable=self._ts_url_var, values=self._DEFAULT_TS_URLS
        )
        self._combo_ts_url.pack(side="left", padx=4)
        DSTooltip(self._combo_ts_url, self._T("tip_ts_url"), self._theme)

        btn_reset_ts = tk.Button(
            frame_ts, text=self._T("btn_reset"), command=self._reset_timestamp_urls,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=6,
        )
        self._theme.register("button", btn_reset_ts)
        btn_reset_ts.pack(side="left", padx=(0, 4))
        DSTooltip(btn_reset_ts, self._T("tip_reset_ts"), self._theme)

        # Digest Algorithm
        frame_digest = tk.Frame(self)
        self._theme.register("bg_only", frame_digest)
        frame_digest.pack(padx=10, pady=2, fill="x")

        lbl_digest = tk.Label(frame_digest, text=self._T("lbl_digest"), width=13, anchor="w", font=self._FONT_NORMAL)
        self._theme.register("bg_fg", lbl_digest)
        lbl_digest.pack(side="left")

        self._combo_digest = ttk.Combobox(
            frame_digest, width=15, font=self._FONT_NORMAL,
            textvariable=self._digest_var, values=self._DEFAULT_DIGESTS
        )
        self._combo_digest.pack(side="left", padx=4)
        DSTooltip(self._combo_digest, self._T("tip_digest"), self._theme)

        btn_reset_digest = tk.Button(
            frame_digest, text=self._T("btn_reset"), command=self._reset_digest_algorithms,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=6,
        )
        self._theme.register("button", btn_reset_digest)
        btn_reset_digest.pack(side="left", padx=(0, 4))
        DSTooltip(btn_reset_digest, self._T("tip_reset_digest"), self._theme)

        # Set defaults
        self._ts_url_var.set(self._DEFAULT_TS_URLS[0])
        self._digest_var.set(self._DEFAULT_DIGESTS[0])

    def _build_actions_section(self) -> None:
        """Build the main action buttons (Sign, Verify, Retry)."""
        frame_actions = tk.Frame(self)
        self._theme.register("bg_only", frame_actions)
        frame_actions.pack(padx=10, pady=8, fill="x")

        inner = tk.Frame(frame_actions)
        self._theme.register("bg_only", inner)
        inner.pack(expand=True)

        self._btn_sign = tk.Button(
            inner, text=self._T("btn_sign_file"), command=self.sign_current,
            padx=14, pady=6, font=self._FONT_BOLD, relief="flat", cursor="hand2",
        )
        self._theme.register("accent_button", self._btn_sign)
        self._btn_sign.pack(side="left")
        DSTooltip(self._btn_sign, self._T("tip_sign"), self._theme)

        btn_verify_pa = tk.Button(
            inner, text=self._T("btn_verify_pa"), command=lambda: self.verify_current(False),
            padx=8, pady=6, font=self._FONT_NORMAL, relief="flat", cursor="hand2",
        )
        self._theme.register("button", btn_verify_pa)
        btn_verify_pa.pack(side="left", padx=4)
        DSTooltip(btn_verify_pa, self._T("tip_verify_pa"), self._theme)
        self._btn_verify_pa = btn_verify_pa

        btn_verify_ts = tk.Button(
            inner, text=self._T("btn_verify_ts"), command=lambda: self.verify_current(True),
            padx=8, pady=6, font=self._FONT_NORMAL, relief="flat", cursor="hand2",
        )
        self._theme.register("button", btn_verify_ts)
        btn_verify_ts.pack(side="left", padx=4)
        DSTooltip(btn_verify_ts, self._T("tip_verify_ts"), self._theme)
        self._btn_verify_ts = btn_verify_ts

        btn_retry = tk.Button(
            inner, text=self._T("btn_retry"), command=self.retry,
            padx=8, pady=6, font=self._FONT_NORMAL, relief="flat", cursor="hand2",
        )
        self._theme.register("button", btn_retry)
        btn_retry.pack(side="left", padx=4)
        self._btn_retry = btn_retry
        DSTooltip(btn_retry, self._T("tip_retry"), self._theme)

        self._action_buttons: List[tk.Button] = [
            self._btn_sign, self._btn_verify_pa, self._btn_verify_ts, self._btn_retry,
        ]

    def _build_ca_install_section(self) -> None:
        """Build buttons for installing CA certificates."""
        frame_ca = tk.Frame(self)
        self._theme.register("bg_only", frame_ca)
        frame_ca.pack(padx=10, pady=(0, 8), fill="x")

        inner_ca = tk.Frame(frame_ca)
        self._theme.register("bg_only", inner_ca)
        inner_ca.pack(expand=True)

        btn_root_ca = tk.Button(
            inner_ca, text=self._T("btn_install_root"), command=self._install_root_ca,
            padx=8, pady=6, font=self._FONT_NORMAL, relief="flat", cursor="hand2",
        )
        self._theme.register("button", btn_root_ca)
        btn_root_ca.pack(side="left")
        DSTooltip(btn_root_ca, self._T("tip_root_ca"), self._theme)

        btn_int_ca = tk.Button(
            inner_ca, text=self._T("btn_install_int"), command=self._install_intermediate_ca,
            padx=8, pady=6, font=self._FONT_NORMAL, relief="flat", cursor="hand2",
        )
        self._theme.register("button", btn_int_ca)
        btn_int_ca.pack(side="left", padx=6)
        DSTooltip(btn_int_ca, self._T("tip_int_ca"), self._theme)

        inner_create = tk.Frame(frame_ca)
        self._theme.register("bg_only", inner_create)
        inner_create.pack(expand=True, pady=(6, 0))

        btn_create = tk.Button(
            inner_create, text=self._T("btn_create"), command=self._show_create_cert_window,
            padx=8, pady=6, font=self._FONT_NORMAL, relief="flat", cursor="hand2",
        )
        self._theme.register("button", btn_create)
        btn_create.pack(side="left")
        DSTooltip(btn_create, self._T("tip_create"), self._theme)
        if sys.platform != "win32":
            btn_create.config(state="disabled")

    def _build_status_bar(self) -> None:
        """Build the status label and utility buttons (About, Theme, Topmost, Lang)."""
        frame_status = tk.Frame(self)
        self._theme.register("bg_only", frame_status)
        frame_status.pack(padx=10, pady=(0, 6), fill="x")

        btn_about = tk.Button(
            frame_status, text="ℹ", command=self._show_about,
            padx=5, pady=3, font=self._FONT_NORMAL, relief="flat", cursor="hand2",
        )
        self._theme.register("button", btn_about)
        btn_about.pack(side="left")
        DSTooltip(btn_about, self._T("tip_about"), self._theme)

        btn_log = tk.Button(
            frame_status, text="📜", command=self._show_log_viewer,
            padx=5, pady=3, font=self._FONT_NORMAL, relief="flat", cursor="hand2",
        )
        self._theme.register("button", btn_log)
        btn_log.pack(side="left", padx=(4, 0))
        DSTooltip(btn_log, self._T("tip_log"), self._theme)

        self._btn_paths = tk.Button(
            frame_status, text="⚙", command=self._show_paths_menu,
            padx=5, pady=3, font=self._FONT_NORMAL, relief="flat", cursor="hand2",
        )
        self._theme.register("button", self._btn_paths)
        self._btn_paths.pack(side="left", padx=(4, 0))
        DSTooltip(self._btn_paths, self._T("tip_paths"), self._theme)

        self._lbl_status = tk.Label(
            frame_status, text="", font=self._FONT_NORMAL,
            anchor="center", justify="center",
        )
        self._theme.register("bg_fg", self._lbl_status)
        self._lbl_status.pack(side="left", fill="x", expand=True)

        self._btn_theme = tk.Button(
            frame_status, text="🌙", command=self._toggle_theme,
            padx=5, pady=3, font=self._FONT_NORMAL, relief="flat", cursor="hand2",
        )
        self._theme.register("button", self._btn_theme)
        self._btn_theme.pack(side="right")
        DSTooltip(self._btn_theme, self._T("tip_theme"), self._theme)

        self._btn_topmost = tk.Button(
            frame_status, text="🔝", command=self._toggle_topmost,
            padx=5, pady=3, font=self._FONT_NORMAL, relief="flat", cursor="hand2",
        )
        self._theme.register("button", self._btn_topmost)
        self._btn_topmost.pack(side="right")
        DSTooltip(self._btn_topmost, self._T("tip_topmost"), self._theme)

        _lang_flag = "🇵🇱" if self._lang == "en" else "🇬🇧"
        self._btn_lang = tk.Button(
            frame_status, text=_lang_flag, command=self._toggle_lang,
            padx=5, pady=3, font=self._FONT_NORMAL, relief="flat", cursor="hand2",
        )
        self._theme.register("button", self._btn_lang)
        self._btn_lang.pack(side="right", padx=(0, 4))
        DSTooltip(self._btn_lang, self._T("tip_lang"), self._theme)

    def _build_footer(self) -> None:
        """Build the final footer label with copyright info."""
        lbl_footer = tk.Label(
            self,
            text=self._T("footer_text"),
            font=self._FONT_SMALL,
        )
        self._theme.register("bg_fg", lbl_footer)
        lbl_footer.pack(side="bottom", pady=4)

    def _add_separator(self) -> None:
        sep = tk.Frame(self, height=1)
        self._theme.register("separator", sep)
        sep.pack(fill="x", padx=10, pady=4)

    def _rebuild_ui(self) -> None:
        """Destroy all child widgets and rebuild the UI in the current language."""
        # Save volatile state that lives only in widgets
        cur_password = self._entry_password.get() if hasattr(self, "_entry_password") else ""
        cur_files    = list(self._file_list)
        cur_cert_idx = self._combo_cert.current() if hasattr(self, "_combo_cert") else -1
        save_pass    = self._save_password_var.get() if hasattr(self, "_save_password_var") else 0
        ts_url       = self._ts_url_var.get()
        digest       = self._digest_var.get()
        cur_theme    = self._theme.current

        # Nuke all child widgets (theme registry is re-populated by _build_ui)
        self._theme._registry = {k: [] for k in self._theme._registry}
        self._theme._extra_labels = []
        for child in self.winfo_children():
            child.destroy()

        self._build_ui()
        self._theme.apply(cur_theme, self)

        # Restore volatile state
        if cur_password:
            self._entry_password.insert(0, cur_password)
        self._save_password_var.set(save_pass)
        self._ts_url_var.set(ts_url)
        self._digest_var.set(digest)
        if cur_files:
            self._file_list = cur_files
            if len(cur_files) == 1:
                self._entry_file.insert(0, cur_files[0])
            else:
                self._entry_file.insert(0, f"{len(cur_files)} {self._T('sec_files').split()[0]}…")
        self._refresh_certs()
        if cur_cert_idx >= 0:
            try:
                self._combo_cert.current(cur_cert_idx)
            except Exception:
                pass
        self._check_signtool()
        self._btn_theme.config(text="☀️" if cur_theme == "dark" else "🌙")

    def _toggle_lang(self) -> None:
        """Switch between English and Polish and rebuild the UI."""
        self._lang = "pl" if self._lang == "en" else "en"
        DSConfig.save({"language": self._lang})
        self._log.info(f"Language switched to '{self._lang}'")
        self._rebuild_ui()

    # ══════════════════════════════════════════════════════════════════
    # Public API
    # ══════════════════════════════════════════════════════════════════
    def sign_current(self) -> None:
        """Sign the file(s) currently selected."""
        self._log.info(f"sign_current() called for {len(self._file_list)} file(s)")

        cert = self._get_selected_cert()
        if not cert:
            messagebox.showerror(self._T("dlg_no_cert_title"), self._T("dlg_no_cert_msg"))
            return

        password = self._entry_password.get()
        ts_url = self._ts_url_var.get().strip()
        digest = self._digest_var.get().strip()
        self._last_op = "sign"

        def sign_processor(file_path: str) -> Tuple[bool, Optional[str], Optional[Dict[str, str]]]:
            rc, stdout, stderr = DSSignTool.sign(
                file_path, cert["path"], password,
                timestamp_url=ts_url, digest=digest
            )
            if rc == 0:
                self._log.info(f"Successfully signed {file_path}. Output: {stdout.strip()}")
                return True, None, None
            else:
                self._log.error(f"Failed to sign {file_path}. RC={rc}, STDOUT={stdout.strip()}, STDERR={stderr.strip()}")
                return False, None, None

        self._process_files(
            operation_gerund=self._T("dlg_signing"),
            operation_past_tense=self._T("dlg_signed"),
            operation_infinitive=self._T("dlg_sign_inf"),
            file_processor=sign_processor,
            busy_button=self._btn_sign
        )

    def verify_current(self, check_timestamp: bool = False) -> None:
        """Verify the signature of the current file(s)."""
        self._last_op = "verify_ts" if check_timestamp else "verify_pa"
        self._log.info(f"verify_current(ts={check_timestamp}) for {len(self._file_list)} files")

        def verify_processor(file_path: str) -> Tuple[bool, Optional[str], Optional[Dict[str, str]]]:
            rc, stdout, stderr = DSSignTool.verify(file_path, check_timestamp)
            if rc == 0:
                details = self._parse_signer_info(stdout)
                return True, None, details
            else:
                combined = (stderr or "").lower() + (stdout or "").lower()
                extra = None
                if "root certificate which is not trusted" in combined or "not trusted by the trust provider" in combined:
                    extra = "untrusted_root"
                return False, extra, None

        self._process_files(
            operation_gerund=self._T("dlg_verifying"),
            operation_past_tense=self._T("dlg_verified"),
            operation_infinitive=self._T("dlg_verify_inf"),
            file_processor=verify_processor,
            busy_button=self._btn_verify_ts if check_timestamp else self._btn_verify_pa
        )

    def retry(self) -> None:
        """Repeat the last Sign or Verify operation."""
        if self._last_op == "sign":
            self.sign_current()
        elif self._last_op == "verify_pa":
            self.verify_current(False)
        elif self._last_op == "verify_ts":
            self.verify_current(True)
        else:
            messagebox.showinfo(self._T("btn_retry"), self._T("dlg_retry_msg"))

    def set_files(self, paths: List[str]) -> None:
        """Programmatically set the list of files to be processed."""
        self._file_list = paths
        self._entry_file.delete(0, tk.END)

        if not paths:
            self._set_status(self._T("status_no_files"), "info")
        elif len(paths) == 1:
            self._entry_file.insert(0, paths[0])
            self._set_status(self._T("status_file_set") + os.path.basename(paths[0]), "info")
        else:
            display_text = f"{len(paths)}{self._T('status_files_sel')}"
            self._entry_file.insert(0, display_text)
            self._set_status(display_text, "info")

    def set_file(self, path: str) -> None:
        """Programmatically set a single file path in the File entry."""
        self.set_files([path])

    def set_theme(self, name: str) -> None:
        """Switch to theme *name* programmatically."""
        self._theme.apply(name, self)
        self._btn_theme.config(text="☀️" if name == "dark" else "🌙")

    def get_status(self) -> str:
        """Return the current status bar text."""
        return self._status_text

    def set_status(self, msg: str, level: str = "info") -> None:
        """Public alias for _set_status — for API consistency with set_files, set_file, set_theme."""
        self._set_status(msg, level)

    # ══════════════════════════════════════════════════════════════════
    # Private callbacks
    # ══════════════════════════════════════════════════════════════════
    def _browse_file(self) -> None:
        paths = filedialog.askopenfilenames(
            title="Select file(s) to sign",
            filetypes=[
                ("Signable files", "*.exe *.dll *.msi *.cab *.sys *.cat"),
                ("All files", "*.*"),
            ],
        )
        if paths:
            self.set_files(list(paths))

    def _browse_cert(self) -> None:
        path = filedialog.askopenfilename(
            title="Select PFX certificate",
            filetypes=[("PFX certificates", "*.pfx"), ("All files", "*.*")],
        )
        if path:
            self._cert_list = [{"name": os.path.basename(path), "path": path, "source": "selected"}]
            self._combo_cert["values"] = [f"{os.path.basename(path)}  [selected]"]
            self._combo_cert.current(0)
            self._on_cert_changed()
            self._set_status(f"Certificate: {os.path.basename(path)}", "ok")

    def _refresh_certs(self, *_) -> None:
        cfg = DSConfig.load()
        extra_dir = cfg.get("certs_custom_dir", "") or None
        certs = DSSignTool.find_certificates(extra_dir=extra_dir)
        self._cert_list = certs
        names = [f"{c['name']}  [{c['source']}]" for c in certs]
        self._combo_cert["values"] = names
        if names:
            self._combo_cert.current(0)
        else:
            self._combo_cert.set("")

    def _get_selected_cert(self) -> Optional[Dict[str, str]]:
        idx = self._combo_cert.current()
        if 0 <= idx < len(self._cert_list):
            return self._cert_list[idx]
        # Only refresh if the list is empty (not just a bad index)
        if not self._cert_list:
            self._refresh_certs()
            idx = self._combo_cert.current()
            if 0 <= idx < len(self._cert_list):
                return self._cert_list[idx]
        return None

    def _on_cert_changed(self, _event=None) -> None:
        """
        Fired when the user manually picks a different certificate from the
        dropdown. A password typed (or restored) for the previously selected
        .pfx must never be silently reused against a different one — that
        mismatch was the root cause of confusing "PFX password is not
        correct" failures. Force the user to re-enter it explicitly.
        """
        if self._entry_password.get():
            self._entry_password.delete(0, tk.END)
            self._save_password_var.set(0)
            self._set_status(self._T("status_pass_cleared"), "info")

    def _install_cert_store(self, store_name: str, title: str) -> None:
        path = filedialog.askopenfilename(
            title=title,
            filetypes=[("Certificates", "*.cer;*.crt;*.pem"), ("All files", "*.*")],
        )
        if not path:
            return
        rc, out, err, user_store = DSSignTool.install_certificate(store_name, path)
        if rc == 0:
            note = " (Current User store)" if user_store else ""
            self._set_status(f"OK  Installed {store_name} CA{note}", "ok")
            info = out.strip() or "OK"
            if user_store:
                info += "\n\nNote: Installed in Current User store.\nRun as Administrator for system-wide trust."
            messagebox.showinfo(f"{store_name} CA Installed", info)
        else:
            self._set_status(f"FAIL  {store_name} CA installation failed", "error")
            messagebox.showerror(
                f"{store_name} CA Installation Failed",
                f"Return code {rc}\n\nSTDOUT:\n{out.strip()}\n\nSTDERR:\n{err.strip()}",
            )

    def _install_root_ca(self) -> None:
        self._install_cert_store("Root", "Select Root CA certificate (.cer/.crt/.pem)")

    def _install_intermediate_ca(self) -> None:
        self._install_cert_store("CA", "Select Intermediate CA certificate (.cer/.crt/.pem)")

    def _handle_drop(self, event) -> None:
        """Handle drag-and-drop file events."""
        matches = re.findall(r"\{[^{}]*\}|\S+", event.data)
        dropped_files = []
        for raw in matches:
            clean = raw.strip("{}")
            if os.path.isfile(clean):
                dropped_files.append(clean)

        # Fallback: if nothing matched, treat the entire string as a single path
        # (covers paths with spaces that weren't wrapped in braces by some DnD sources)
        if not dropped_files:
            candidate = event.data.strip()
            if os.path.isfile(candidate):
                dropped_files.append(candidate)

        if dropped_files:
            self.set_files(dropped_files)
        else:
            messagebox.showwarning(
                "Drag & Drop", f"No valid files in dropped data:\n{event.data}"
            )

    def _toggle_theme(self) -> None:
        new = self._theme.toggle(self)
        self._btn_theme.config(text="☀️" if new == "dark" else "🌙")
        DSConfig.save({"theme": new})

    def _toggle_topmost(self) -> None:
        try:
            root = self.winfo_toplevel()
            self._topmost = not self._topmost
            root.attributes("-topmost", self._topmost)
            self._btn_topmost.config(text="⬇" if self._topmost else "🔝")
            self._set_status(
                self._T("status_topmost_on") if self._topmost else self._T("status_topmost_off"), "info"
            )
        except Exception as exc:
            self._log.exception("toggle_topmost failed")
            messagebox.showerror(self._T("dlg_err_title"), str(exc))

    def _show_about(self) -> None:
        """Display a custom, themed 'About' window."""
        win = tk.Toplevel(self)
        win.title("About Digital Signature Lite")
        win.transient(self.winfo_toplevel())
        win.resizable(False, False)
        try:
            icon = self._get_icon_path()
            if icon:
                win.iconbitmap(icon)
        except Exception:
            pass

        t = self._theme.colours()
        win.config(bg=t["bg"])

        main_frame = tk.Frame(win, bg=t["bg"], padx=15, pady=10)
        main_frame.pack(fill="both", expand=True)

        # Header
        tk.Label(main_frame, text=f"Digital Signature Lite v{__version__}", font=("Segoe UI", 14, "bold"), bg=t["bg"], fg=t["fg"]).pack(pady=(0, 5))
        tk.Label(main_frame, text=__description__, font=self._FONT_NORMAL, bg=t["bg"], fg=t["info_fg"]).pack()

        tk.Frame(main_frame, height=1, bg=t["separator_bg"]).pack(fill="x", pady=10)

        # Details
        details_frame = tk.Frame(main_frame, bg=t["bg"])
        details_frame.pack(fill="x", padx=10)
        details = {
            "Project Manager": __author__, "Company": __company__,
            "Contact": __contact__,
        }
        for i, (key, value) in enumerate(details.items()):
            tk.Label(details_frame, text=f"{key}:", font=self._FONT_NORMAL, bg=t["bg"], fg=t["fg"]).grid(row=i, column=0, sticky="e", padx=(0, 5))
            tk.Label(details_frame, text=value, font=self._FONT_NORMAL, bg=t["bg"], fg=t["fg"], anchor="w", justify="left").grid(row=i, column=1, sticky="w")
        details_frame.grid_columnconfigure(1, weight=1)

        tk.Frame(main_frame, height=1, bg=t["separator_bg"]).pack(fill="x", pady=10)

        # System Info
        sys_info_frame = tk.Frame(main_frame, bg=t["bg"])
        sys_info_frame.pack(fill="x", padx=10)
        tk.Label(sys_info_frame, text="System Information", font=self._FONT_BOLD, bg=t["bg"], fg=t["fg"]).pack(anchor="w", pady=(0, 5))
        signtool_path = DSSignTool.find() or "Not Found"
        log_path = DSConfig.log_path()
        tk.Label(sys_info_frame, text=f"• SignTool: {signtool_path}", font=self._FONT_MONO, bg=t["bg"], fg=t["info_fg"], justify="left", wraplength=400).pack(anchor="w")
        tk.Label(sys_info_frame, text=f"• Log File: {log_path}", font=self._FONT_MONO, bg=t["bg"], fg=t["info_fg"], justify="left", wraplength=400).pack(anchor="w")

        tk.Frame(main_frame, height=1, bg=t["separator_bg"]).pack(fill="x", pady=10)

        def _copy_info():
            info_text = (
                f"Digital Signature Lite v{__version__}\n"
                f"SignTool Path: {signtool_path}\n"
                f"Log File Path: {log_path}"
            )
            win.clipboard_clear()
            win.clipboard_append(info_text)
            self._set_status("OK  System info copied to clipboard", "ok")

        tk.Label(main_frame, text=__copyright__, font=self._FONT_SMALL, bg=t["bg"], fg=t["info_fg"]).pack(pady=(5, 10))

        button_bar = tk.Frame(main_frame, bg=t["bg"])
        button_bar.pack(pady=(5, 0))

        btn_copy = tk.Button(button_bar, text=self._T("btn_copy_sys_info"), command=_copy_info, font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=10)
        btn_copy.config(bg=t["button_bg"], fg=t["button_fg"], activebackground=t["accent_bg"], activeforeground=t["accent_fg"])
        btn_copy.pack(side="left", padx=5)

        btn_close = tk.Button(button_bar, text=self._T("btn_close"), command=win.destroy, font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=10)
        btn_close.config(bg=t["button_bg"], fg=t["button_fg"], activebackground=t["accent_bg"], activeforeground=t["accent_fg"])
        btn_close.pack(side="right", padx=5)

        win.update_idletasks()
        parent = self.winfo_toplevel()
        x = parent.winfo_x() + (parent.winfo_width() // 2) - (win.winfo_width() // 2)
        y = parent.winfo_y() + (parent.winfo_height() // 2) - (win.winfo_height() // 2)
        win.geometry(f"+{x}+{y}")
        win.grab_set()
        win.wait_window(win)

    def _show_create_cert_window(self) -> None:
        """Display a window for creating a new self-signed certificate."""
        win = tk.Toplevel(self)
        win.title("Create Self-Signed Certificate")
        win.transient(self.winfo_toplevel())
        win.resizable(False, False)
        win.grab_set()
        try:
            icon = self._get_icon_path()
            if icon:
                win.iconbitmap(icon)
        except Exception:
            pass

        t = self._theme.colours()
        win.config(bg=t["bg"])

        main_frame = tk.Frame(win, bg=t["bg"], padx=15, pady=10)
        main_frame.pack(fill="both", expand=True)

        # --- Widgets ---
        subject_var = tk.StringVar(value="CN=My Test Certificate")
        years_var = tk.StringVar(value="1")
        path_var = tk.StringVar(value=os.path.join(DSConfig.app_dir(), "my_test_cert.pfx"))
        pass1_var = tk.StringVar()
        pass2_var = tk.StringVar()

        # Helper to create a labeled entry
        def create_row(parent, label_text, entry_var, show_char=None):
            row = tk.Frame(parent, bg=t["bg"])
            row.pack(fill="x", pady=2)
            tk.Label(row, text=label_text, width=15, anchor="e", bg=t["bg"], fg=t["fg"], font=self._FONT_NORMAL).pack(side="left")
            entry = tk.Entry(row, textvariable=entry_var, font=self._FONT_NORMAL, show=show_char, width=40)
            entry.config(bg=t["entry_bg"], fg=t["entry_fg"], insertbackground=t["fg"])
            entry.pack(side="left", padx=4, fill="x", expand=True)
            return entry

        create_row(main_frame, "Subject (CN):", subject_var)
        create_row(main_frame, "Validity (Years):", years_var)

        # File path row with browse button
        path_row = tk.Frame(main_frame, bg=t["bg"])
        path_row.pack(fill="x", pady=2)
        tk.Label(path_row, text="Save as (.pfx):", width=15, anchor="e", bg=t["bg"], fg=t["fg"], font=self._FONT_NORMAL).pack(side="left")
        path_entry = tk.Entry(path_row, textvariable=path_var, font=self._FONT_NORMAL, width=30)
        path_entry.config(bg=t["entry_bg"], fg=t["entry_fg"], insertbackground=t["fg"])
        path_entry.pack(side="left", padx=4, fill="x", expand=True)

        def browse_pfx_save_path():
            p = filedialog.asksaveasfilename(
                parent=win,
                title="Save PFX Certificate As...",
                initialdir=DSConfig.app_dir(),
                initialfile="my_test_cert.pfx",
                defaultextension=".pfx",
                filetypes=[("PFX Certificate", "*.pfx"), ("All Files", "*.*")]
            )
            if p:
                path_var.set(p)

        browse_btn = tk.Button(path_row, text="…", command=browse_pfx_save_path, font=self._FONT_NORMAL, relief="flat")
        browse_btn.config(bg=t["button_bg"], fg=t["button_fg"], activebackground=t["accent_bg"], activeforeground=t["accent_fg"])
        browse_btn.pack(side="left")

        create_row(main_frame, "Password:", pass1_var, show_char="*")
        create_row(main_frame, "Confirm Password:", pass2_var, show_char="*")

        tk.Frame(main_frame, height=1, bg=t["separator_bg"]).pack(fill="x", pady=10)

        # --- Actions ---
        def do_create():
            subject = subject_var.get().strip()
            years_str = years_var.get().strip()
            pfx_path = path_var.get().strip()
            p1 = pass1_var.get()
            p2 = pass2_var.get()

            if not all([subject, years_str, pfx_path]):
                messagebox.showerror("Input Required", "Subject, Validity, and Save Path are required.", parent=win)
                return
            if not p1:
                messagebox.showerror(
                    "Password Required",
                    "A PFX password is required (Export-PfxCertificate needs either a "
                    "password or a -ProtectTo principal; this app always uses a password).",
                    parent=win,
                )
                return
            if p1 != p2:
                messagebox.showerror("Password Mismatch", "The passwords do not match.", parent=win)
                return
            try:
                years = int(years_str)
                if not (1 <= years <= 30):
                    raise ValueError()
            except ValueError:
                messagebox.showerror("Invalid Input", "Validity must be a number between 1 and 30.", parent=win)
                return

            self._set_status("INFO  Creating self-signed certificate...", "info")
            win.update_idletasks()

            ok, msg = DSSignTool.create_self_signed_certificate(subject, years, pfx_path, p1)

            if ok:
                self._set_status("OK  New certificate created", "ok")
                messagebox.showinfo("Success", msg, parent=win)
                self._refresh_certs()
                win.destroy()
            else:
                self._set_status("ERROR  Certificate creation failed", "error")
                messagebox.showerror("Creation Failed", msg, parent=win)

        button_bar = tk.Frame(main_frame, bg=t["bg"])
        button_bar.pack(pady=(5, 0), fill="x")

        create_btn = tk.Button(button_bar, text="Create", command=do_create, font=self._FONT_NORMAL, relief="flat", padx=10)
        create_btn.config(bg=t["accent_bg"], fg=t["accent_fg"], activebackground=t["header_bg"], activeforeground=t["accent_fg"])
        create_btn.pack(side="right")

        cancel_btn = tk.Button(button_bar, text="Cancel", command=win.destroy, font=self._FONT_NORMAL, relief="flat", padx=10)
        cancel_btn.config(bg=t["button_bg"], fg=t["button_fg"], activebackground=t["accent_bg"], activeforeground=t["accent_fg"])
        cancel_btn.pack(side="right", padx=5)

        win.wait_window(win)

    def _show_cert_details(self) -> None:
        """Display a window with details of the selected PFX certificate."""
        cert = self._get_selected_cert()
        if not cert:
            messagebox.showwarning("No Certificate", "Please select a certificate to view its details.")
            return

        password = self._entry_password.get()
        pfx_path = cert.get("path", "")

        self._log.info(f"Showing details for '{pfx_path}'")
        self._set_status("INFO  Fetching certificate details…", "info")
        self.update_idletasks()

        success, details = DSSignTool.get_certificate_details(pfx_path, password)

        if not success:
            self._set_status("ERROR  Failed to get cert details", "error")
            messagebox.showerror("Certificate Error", details)
            return

        self._set_status("OK  Displayed certificate details", "ok")

        win = tk.Toplevel(self)
        win.title(f"Details: {os.path.basename(pfx_path)}")
        win.geometry("600x500")
        try:
            icon = self._get_icon_path()
            if icon:
                win.iconbitmap(icon)
        except Exception:
            pass
        t = self._theme.colours()
        win.config(bg=t["bg"])

        # --- Text Area ---
        text_frame = tk.Frame(win, bg=t["bg"])
        text_frame.pack(fill="both", expand=True, padx=5, pady=5)

        text_area = tk.Text(text_frame, wrap="word", font=self._FONT_MONO, relief="flat")
        text_area.config(
            bg=t["entry_bg"], fg=t["entry_fg"],
            insertbackground=t["fg"],
            highlightbackground=t["separator_bg"],
            highlightcolor=t["accent_bg"],
            highlightthickness=1,
        )
        v_scroll = ttk.Scrollbar(text_frame, orient="vertical", command=text_area.yview)
        text_area.config(yscrollcommand=v_scroll.set)

        v_scroll.pack(side="right", fill="y")
        text_area.pack(side="left", fill="both", expand=True)

        text_area.insert("1.0", details)
        text_area.config(state="disabled")

        def _copy_to_clipboard():
            win.clipboard_clear()
            win.clipboard_append(text_area.get("1.0", tk.END))
            self._set_status("OK  Certificate details copied to clipboard", "ok")

        # --- Button Bar ---
        def _export_public_key():
            default_name = os.path.splitext(os.path.basename(pfx_path))[0] + ".cer"
            src_dir = os.path.dirname(pfx_path)
            save_path = filedialog.asksaveasfilename(
                parent=win,
                title="Export Public Key As...",
                initialdir=src_dir if os.path.isdir(src_dir) else DSConfig.app_dir(),
                initialfile=default_name,
                defaultextension=".cer",
                filetypes=[("Certificate", "*.cer"), ("All Files", "*.*")]
            )
            if not save_path:
                return

            self._set_status("INFO  Exporting public key...", "info")
            win.update_idletasks()

            ok, msg = DSSignTool.export_public_key(pfx_path, password, save_path)

            if ok:
                self._set_status("OK  Public key exported", "ok")
                messagebox.showinfo("Export Successful", msg, parent=win)
            else:
                self._set_status("ERROR  Export failed", "error")
                messagebox.showerror("Export Failed", msg, parent=win)

        btn_frame = tk.Frame(win, bg=t["bg"])
        btn_frame.pack(fill="x", padx=5, pady=(0, 5))

        btn_copy = tk.Button(
            btn_frame, text="Copy to Clipboard", command=_copy_to_clipboard,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=6,
        )
        btn_copy.pack(side="left")
        btn_copy.config(bg=t["button_bg"], fg=t["button_fg"], activebackground=t["accent_bg"], activeforeground=t["accent_fg"])

        btn_export = tk.Button(
            btn_frame, text="Export as .cer...", command=_export_public_key,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=6,
        )
        btn_export.pack(side="left", padx=6)
        btn_export.config(bg=t["button_bg"], fg=t["button_fg"], activebackground=t["accent_bg"], activeforeground=t["accent_fg"])
        if sys.platform != "win32":
            btn_export.config(state="disabled")

        btn_close = tk.Button(
            btn_frame, text=self._T("btn_close"), command=win.destroy,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=6,
        )
        btn_close.pack(side="right")
        btn_close.config(bg=t["button_bg"], fg=t["button_fg"], activebackground=t["accent_bg"], activeforeground=t["accent_fg"])

    def _show_log_viewer(self) -> None:
        """Display a window with the contents of the application log file."""
        log_path = DSConfig.log_path()
        self._log.info(f"Showing log viewer for '{log_path}'")

        win = tk.Toplevel(self)
        win.title(f"{self._T('log_title')} - {os.path.basename(log_path)}")
        win.geometry("750x550")
        t = self._theme.colours()
        win.config(bg=t["bg"])
        try:
            icon = self._get_icon_path()
            if icon:
                win.iconbitmap(icon)
        except Exception:
            pass

        text_frame = tk.Frame(win, bg=t["bg"])
        text_frame.pack(fill="both", expand=True, padx=5, pady=(5, 0))
        
        text_area = tk.Text(text_frame, wrap="none", font=self._FONT_MONO, relief="flat")
        v_scroll = ttk.Scrollbar(text_frame, orient="vertical", command=text_area.yview)
        h_scroll = ttk.Scrollbar(win, orient="horizontal", command=text_area.xview)
        text_area.config(yscrollcommand=v_scroll.set, xscrollcommand=h_scroll.set)
        v_scroll.pack(side="right", fill="y")
        text_area.pack(side="left", fill="both", expand=True)
        h_scroll.pack(side="bottom", fill="x", padx=5)

        # --- Define handlers and helpers ---
        search_var = tk.StringVar()
        nocase_var = tk.IntVar(value=1)
        after_id = [None]  # Use a list to be mutable in nested functions
        filter_vars: Dict[str, tk.IntVar] = {}

        text_area.tag_configure("search_highlight", background=t["accent_bg"], foreground=t["accent_fg"])
        text_area.tag_configure("log_error", foreground=t["error_fg"])
        text_area.tag_configure("log_warn", foreground=t["warn_fg"])
        text_area.tag_configure("log_ok", foreground=t["success_fg"])
        text_area.tag_configure("log_header", font=self._FONT_BOLD)

        def _find(backwards=False, from_event=None):
            text_area.tag_remove("search_highlight", "1.0", tk.END)
            query = search_var.get()
            if not query:
                return "break"

            if backwards:
                start_pos = text_area.index(tk.INSERT)
                stop_pos = "1.0"
                wrap_start = tk.END
            else:
                start_pos = f"{text_area.index(tk.INSERT)}+1c"
                stop_pos = tk.END
                wrap_start = "1.0"

            pos = text_area.search(query, start_pos, stopindex=stop_pos, backwards=backwards, nocase=nocase_var.get())

            if not pos:  # Wrap around
                pos = text_area.search(query, wrap_start, stopindex=stop_pos, backwards=backwards, nocase=nocase_var.get())

            if pos:
                end_pos = f"{pos}+{len(query)}c"
                text_area.tag_add("search_highlight", pos, end_pos)
                text_area.see(pos)
                text_area.mark_set(tk.INSERT, pos)
                search_entry.focus_set()
            else:
                self._set_status(self._T("log_not_found", q=query), "info")
                win.bell()

            return "break"

        def _on_search_change(*args):
            # Trigger a find operation when the search text changes
            _find()

        search_var.trace_add("write", _on_search_change)

        def _periodic_refresh():
            if auto_scroll_var.get() == 1 and win.winfo_exists():
                _load_log()
                after_id[0] = win.after(2000, _periodic_refresh)

        def _toggle_auto_scroll():
            if auto_scroll_var.get() == 1:
                _periodic_refresh()
            elif after_id[0]:
                win.after_cancel(after_id[0])
                after_id[0] = None

        def on_close():
            if after_id[0]:
                try:
                    win.after_cancel(after_id[0])
                except tk.TclError:
                    pass
            win.destroy()

        def _load_log():
            text_area.config(state="normal")
            text_area.delete("1.0", tk.END)

            # Get filter states, default to showing if filter UI not built yet
            show_levels = {level: var.get() for level, var in filter_vars.items()} if filter_vars else {}

            try:
                # Flush all handlers to ensure the log file is up-to-date on disk
                for handler in logging.getLogger(_MODULE_NAME).handlers + logging.getLogger().handlers:
                    handler.flush()

                text_area_line_num = 1
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        # Determine line level
                        line_upper = line.upper()
                        level = "INFO" # Default for lines without an explicit level
                        if " - ERROR - " in line_upper or "[STATUS/ERROR]" in line_upper:
                            level = "ERROR"
                        elif " - WARNING - " in line_upper or "[STATUS/WARN]" in line_upper:
                            level = "WARNING"
                        elif " - DEBUG - " in line_upper:
                            level = "DEBUG"
                        elif line.startswith("="):
                            level = "HEADER"

                        # Check if it should be displayed. If no filters, show all.
                        should_display = not show_levels or (level == "HEADER") or (show_levels.get(level, 0) == 1)

                        if should_display:
                            text_area.insert(tk.END, line)
                            # Apply tags based on content
                            if level == "ERROR":
                                text_area.tag_add("log_error", f"{text_area_line_num}.0", f"{text_area_line_num}.end")
                            elif level == "WARNING":
                                text_area.tag_add("log_warn", f"{text_area_line_num}.0", f"{text_area_line_num}.end")
                            elif "[status/ok]" in line:
                                text_area.tag_add("log_ok", f"{text_area_line_num}.0", f"{text_area_line_num}.end")
                            elif level == "HEADER":
                                text_area.tag_add("log_header", f"{text_area_line_num}.0", f"{text_area_line_num}.end")
                            text_area_line_num += 1

                self._set_status(self._T("log_loaded"), "ok")
            except FileNotFoundError:
                text_area.insert("1.0", self._T("log_not_found_file") + log_path)
            except Exception as e:
                text_area.insert("1.0", self._T("log_read_error") + str(e))
            text_area.config(state="disabled")
            text_area.yview_moveto(1.0) # Scroll to end

        def _clear_log():
            if not messagebox.askyesno(
                self._T("log_clear_title"),
                self._T("log_clear_msg"),
                parent=win,
            ):
                return

            # Flush and close all file handlers to release the file lock
            loggers_to_check = [logging.getLogger(_MODULE_NAME), logging.getLogger()]
            for logger in loggers_to_check:
                for handler in logger.handlers:
                    if isinstance(handler, (logging.FileHandler, logging.handlers.RotatingFileHandler)):
                        handler.close()

            try:
                # Truncate the file
                with open(log_path, "w", encoding="utf-8") as f:
                    f.truncate(0)

                # Force re-initialization of logger to write the header back
                DSLogger._initialized = False
                self._log = DSLogger.setup()
                self._log.info("Log file cleared by user.")
                _load_log()
            except Exception as e:
                self._set_status(self._T("log_clear_fail"), "error")
                messagebox.showerror(self._T("log_clear_err_title"), self._T("log_clear_err_msg") + str(e), parent=win)

        def _copy_log():
            try:
                win.clipboard_clear()
                win.clipboard_append(text_area.get("1.0", tk.END))
                self._set_status(self._T("log_copied"), "ok")
            except tk.TclError:
                self._log.warning("Failed to access clipboard for copying log content.")
                self._set_status(self._T("log_clip_fail"), "error")

        def _open_log_directory():
            if sys.platform != "win32":
                return
            log_dir = os.path.dirname(log_path)
            try:
                os.startfile(log_dir)
                self._set_status(self._T("log_dir_opened"), "ok")
            except FileNotFoundError:
                self._set_status(self._T("log_dir_not_found") + log_dir, "error")
            except Exception as e:
                self._log.error(f"Failed to open log directory: {e}")
                self._set_status(self._T("log_dir_fail"), "error")

        # --- Filter UI ---
        filter_frame = tk.Frame(win, bg=t["bg"])
        filter_frame.pack(fill="x", padx=5, pady=(5, 0))

        tk.Label(filter_frame, text=self._T("log_filter"), font=self._FONT_NORMAL, bg=t["bg"], fg=t["fg"]).pack(side="left", padx=(0, 5))

        log_levels_to_filter = ["ERROR", "WARNING", "INFO", "DEBUG"]
        for level in log_levels_to_filter:
            var = tk.IntVar(value=1)
            chk = tk.Checkbutton(
                filter_frame, text=level, variable=var, command=_load_log,
                font=self._FONT_SMALL, cursor="hand2"
            )
            chk.config(bg=t["bg"], fg=t["fg"], selectcolor=t["select_color"], activebackground=t["bg"], activeforeground=t["fg"])
            chk.pack(side="left", padx=2)
            filter_vars[level] = var

        # --- Search UI ---
        search_frame = tk.Frame(win, bg=t["bg"])
        search_frame.pack(fill="x", padx=5, pady=(5, 0))

        tk.Label(search_frame, text=self._T("log_find"), font=self._FONT_NORMAL, bg=t["bg"], fg=t["fg"]).pack(side="left")

        search_entry = tk.Entry(search_frame, textvariable=search_var, font=self._FONT_NORMAL)
        search_entry.config(bg=t["entry_bg"], fg=t["entry_fg"], insertbackground=t["fg"])
        search_entry.pack(side="left", fill="x", expand=True, padx=4)
        search_entry.bind("<Return>", lambda e: _find(from_event=e))

        btn_find_prev = tk.Button(search_frame, text="▲", command=lambda: _find(backwards=True), font=self._FONT_NORMAL, relief="flat", cursor="hand2")
        btn_find_prev.config(bg=t["button_bg"], fg=t["button_fg"], activebackground=t["accent_bg"], activeforeground=t["accent_fg"])
        btn_find_prev.pack(side="left")

        btn_find_next = tk.Button(search_frame, text="▼", command=lambda: _find(backwards=False), font=self._FONT_NORMAL, relief="flat", cursor="hand2")
        btn_find_next.config(bg=t["button_bg"], fg=t["button_fg"], activebackground=t["accent_bg"], activeforeground=t["accent_fg"])
        btn_find_next.pack(side="left", padx=(2, 0))

        chk_case = tk.Checkbutton(
            search_frame, text=self._T("log_case_sensitive"), variable=nocase_var, onvalue=0, offvalue=1,
            font=self._FONT_SMALL, cursor="hand2",
        )
        chk_case.config(bg=t["bg"], fg=t["fg"], selectcolor=t["select_color"])
        chk_case.pack(side="left", padx=4)

        # --- Button Bar ---

        btn_frame = tk.Frame(win, bg=t["bg"])
        btn_frame.pack(fill="x", padx=5, pady=5)

        btn_refresh = tk.Button(
            btn_frame, text=self._T("btn_refresh"), command=_load_log,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=6,
        )
        btn_refresh.pack(side="left")
        btn_refresh.config(
            bg=t["button_bg"], fg=t["button_fg"],
            activebackground=t["accent_bg"], activeforeground=t["accent_fg"]
        )
        btn_copy = tk.Button(
            btn_frame, text=self._T("btn_copy"), command=_copy_log,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=6,
        )
        btn_copy.pack(side="left", padx=6)
        btn_copy.config(
            bg=t["button_bg"], fg=t["button_fg"],
            activebackground=t["accent_bg"], activeforeground=t["accent_fg"]
        )
        btn_clear = tk.Button(
            btn_frame, text=self._T("btn_clear_log"), command=_clear_log,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=6,
        )
        btn_clear.pack(side="left", padx=6)
        btn_clear.config(
            bg=t["button_bg"], fg=t["button_fg"],
            activebackground=t["accent_bg"], activeforeground=t["accent_fg"]
        )
        btn_open_dir = tk.Button(
            btn_frame, text=self._T("btn_open_dir"), command=_open_log_directory,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=6,
        )
        btn_open_dir.pack(side="left", padx=6)
        btn_open_dir.config(
            bg=t["button_bg"], fg=t["button_fg"],
            activebackground=t["accent_bg"], activeforeground=t["accent_fg"]
        )
        if sys.platform != "win32":
            btn_open_dir.config(state="disabled")

        auto_scroll_var = tk.IntVar(value=0)
        chk_auto_scroll = tk.Checkbutton(
            btn_frame, text=self._T("log_auto_scroll"), variable=auto_scroll_var, command=_toggle_auto_scroll,
            font=self._FONT_NORMAL, cursor="hand2",
        )
        chk_auto_scroll.config(bg=t["bg"], fg=t["fg"], selectcolor=t["select_color"])
        chk_auto_scroll.pack(side="left", padx=6)

        btn_close = tk.Button(
            btn_frame, text=self._T("btn_close"), command=on_close,
            font=self._FONT_NORMAL, relief="flat", cursor="hand2", padx=6,
        )
        btn_close.pack(side="right")
        btn_close.config(
            bg=t["button_bg"], fg=t["button_fg"],
            activebackground=t["accent_bg"], activeforeground=t["accent_fg"],
        )

        # --- Final setup ---
        win.protocol("WM_DELETE_WINDOW", on_close)
        text_area.config(bg=t["entry_bg"], fg=t["entry_fg"])
        _load_log()

    def _get_icon_path(self) -> Optional[str]:
        try:
            cfg = DSConfig.load()
            custom = cfg.get("icon_path", "")
            if custom and os.path.isfile(custom):
                return custom
        except Exception:
            pass
        default = _get_resource_path("Sign.ico")
        return default if os.path.isfile(default) else None

    # ══════════════════════════════════════════════════════════════════
    # Session save / restore
    # ══════════════════════════════════════════════════════════════════
    def _restore_session(self) -> None:
        cfg = DSConfig.load()

        last_files = cfg.get("last_file_paths", [])
        if last_files:
            # Filter out files that no longer exist
            existing_files = [p for p in last_files if os.path.isfile(p)]
            if existing_files:
                self.set_files(existing_files)
                self._set_status("OK  Restored last session", "ok")

        # Cert/password restoration is deferred to _restore_cert_and_password(),
        # which runs after _refresh_certs() has populated the certificate list.
        # This guarantees a saved password is only ever re-applied to the exact
        # certificate it was encrypted for — never silently carried over to
        # whatever certificate happens to land at index 0 of the auto-scan
        # (previously the cause of spurious "PFX password is not correct"
        # failures after restarting the app with a different cert selected).
        self._pending_cert_path = cfg.get("last_cert_path", "")
        self._pending_enc_password = cfg.get("encrypted_password", "")
        self._pending_enc_password_cert = cfg.get("encrypted_password_cert_path", "")

        saved_theme = cfg.get("theme", "light")
        self._theme.apply(saved_theme, self)
        self._btn_theme.config(text="☀️" if saved_theme == "dark" else "🌙")

        saved_ts_urls = cfg.get("timestamp_urls", self._DEFAULT_TS_URLS)
        self._combo_ts_url['values'] = saved_ts_urls
        default_ts_url = saved_ts_urls[0] if saved_ts_urls else self._DEFAULT_TS_URLS[0]
        self._ts_url_var.set(cfg.get("timestamp_url", default_ts_url))

        saved_digest_algs = cfg.get("digest_algs", self._DEFAULT_DIGESTS)
        self._combo_digest['values'] = saved_digest_algs
        default_digest = saved_digest_algs[0] if saved_digest_algs else self._DEFAULT_DIGESTS[0]
        self._digest_var.set(cfg.get("digest_alg", default_digest))

        self._log.info("Session restored")

    def _restore_cert_and_password(self) -> None:
        """
        Re-select the certificate used in the previous session (if it still
        exists on disk) and only then restore the saved password — and only
        if that password was actually saved for this exact certificate path.

        Must run after _refresh_certs() so self._cert_list is populated.
        """
        pending_cert_path = getattr(self, "_pending_cert_path", "")
        if pending_cert_path:
            target = os.path.normcase(os.path.abspath(pending_cert_path))
            for i, c in enumerate(self._cert_list):
                cert_path = c.get("path", "")
                if cert_path and os.path.normcase(os.path.abspath(cert_path)) == target:
                    self._combo_cert.current(i)
                    break

        enc_pass = getattr(self, "_pending_enc_password", "")
        enc_pass_cert = getattr(self, "_pending_enc_password_cert", "")
        selected = self._get_selected_cert()

        if (
            enc_pass
            and enc_pass_cert
            and selected
            and DSConfig.dpapi_available()
            and os.path.normcase(os.path.abspath(selected.get("path", "")))
                == os.path.normcase(os.path.abspath(enc_pass_cert))
        ):
            plain = DSConfig.decrypt_password(enc_pass)
            if plain:
                self._entry_password.delete(0, tk.END)
                self._entry_password.insert(0, plain)
                self._save_password_var.set(1)
                self._log.debug("Restored saved password — matches currently selected certificate.")
        else:
            if enc_pass:
                self._log.debug(
                    "Saved password skipped: selected certificate does not match "
                    "the certificate the password was saved for."
                )

        # Pending values are one-shot; clear them so a later manual call to
        # _refresh_certs() never re-applies them.
        self._pending_cert_path = ""
        self._pending_enc_password = ""
        self._pending_enc_password_cert = ""

    def save_session(self) -> None:
        """
        Persist current state to config.  Call this on window close or
        explicitly from external code.
        """
        data: Dict[str, Any] = {}

        if self._file_list:
            data["last_file_paths"] = self._file_list
        else:
            # Clear old path if no file is selected now
            data["last_file_paths"] = []

        cert = self._get_selected_cert()
        if cert and os.path.isfile(cert.get("path", "")):
            data["last_cert_path"] = cert["path"]

        if self._save_password_var.get() == 1 and DSConfig.dpapi_available():
            pwd = self._entry_password.get()
            if pwd and cert:
                enc = DSConfig.encrypt_password(pwd)
                if enc:
                    data["encrypted_password"] = enc
                    # Tie the password to the exact cert it belongs to, so a
                    # future session never applies it to a different .pfx.
                    data["encrypted_password_cert_path"] = cert["path"]
        else:
            # "Save password" unchecked (or DPAPI unavailable) — make sure no
            # stale encrypted password lingers in config.json indefinitely.
            data["encrypted_password"] = ""
            data["encrypted_password_cert_path"] = ""

        data["theme"] = self._theme.current

        # Save timestamp URL and the list of URLs
        selected_url = self._ts_url_var.get().strip()
        current_urls = list(self._combo_ts_url['values'])
        if selected_url and selected_url not in current_urls:
            current_urls.insert(0, selected_url)

        data["timestamp_urls"] = current_urls[:15]  # Save up to 15 URLs
        data["timestamp_url"] = selected_url

        # Save digest algorithm and the list of algorithms
        selected_digest = self._digest_var.get().strip()
        current_digests = list(self._combo_digest['values'])
        if selected_digest and selected_digest not in current_digests:
            current_digests.insert(0, selected_digest)

        data["digest_algs"] = current_digests[:15]
        data["digest_alg"] = selected_digest

        DSConfig.save(data)
        self._log.info("Session saved")

    # ══════════════════════════════════════════════════════════════════
    # Internal helpers
    # ══════════════════════════════════════════════════════════════════
    def _set_status(self, msg: str, level: str = "info") -> None:
        level_colours = {
            "ok":    self._theme.colour("success_fg"),
            "error": self._theme.colour("error_fg"),
            "warn":  self._theme.colour("warn_fg"),
            "info":  self._theme.colour("info_fg"),
        }
        fg = level_colours.get(level, self._theme.colour("fg"))
        self._status_text = msg
        self._lbl_status.config(text=msg, fg=fg)
        self._log.info(f"[status/{level}] {msg}")
        if callable(self._on_status_change):
            try:
                self._on_status_change(msg, level)
            except Exception:
                pass

    def _process_files(
        self,
        operation_gerund: str,
        operation_past_tense: str,
        file_processor: Callable[[str], Tuple[bool, Optional[str], Optional[Dict[str, str]]]],
        busy_button: tk.Button,
        operation_infinitive: Optional[str] = None,
    ) -> None:
        """
        Generic file processing entry point for signing and verification.

        The actual signtool subprocess calls run on a background thread so
        the UI never freezes — a single signtool call can block for up to
        60 s if the timestamp server is slow or unreachable, and previously
        the whole window (incl. moving/resizing it) was frozen for the
        entire batch with no progress feedback in between files. Progress
        and the final summary are marshalled back to the main thread via a
        queue.Queue and consumed through self.after() polling; the worker
        thread never touches a Tkinter widget directly.
        """
        if self._job_running:
            self._set_status("WARN  An operation is already in progress — please wait.", "warn")
            return

        files_to_process = list(self._file_list)
        if not self._validate_files(files_to_process):
            return

        if not DSSignTool.available():
            self._signtool_missing_error()
            return

        self._job_running = True
        original_label = busy_button.cget('text')
        self._set_busy(busy_button, f"{operation_gerund}…")
        for btn in self._action_buttons:
            if btn is not busy_button:
                _safe(btn.config, state="disabled")

        result_queue: "queue.Queue" = queue.Queue()
        worker = threading.Thread(
            target=self._process_files_worker,
            args=(files_to_process, operation_gerund, file_processor, result_queue),
            daemon=True,
        )
        worker.start()

        self.after(
            50, self._poll_process_queue,
            result_queue, operation_gerund, operation_past_tense, operation_infinitive,
            busy_button, original_label, len(files_to_process),
        )

    def _process_files_worker(
        self,
        files_to_process: List[str],
        operation_gerund: str,
        file_processor: Callable[[str], Tuple[bool, Optional[str], Optional[Dict[str, str]]]],
        result_queue: "queue.Queue",
    ) -> None:
        """
        Runs on a background thread. Only ever pushes plain data onto
        *result_queue* — never reads or writes a Tkinter widget, which is
        not thread-safe.
        """
        success_count, fail_count = 0, 0
        extra_results: set = set()
        successful_details: List[Dict[str, str]] = []

        for i, file_path in enumerate(files_to_process):
            result_queue.put(("progress", i, os.path.basename(file_path)))

            if not os.path.isfile(file_path):
                self._log.error(f"File not found, skipping: {file_path}")
                fail_count += 1
                continue

            try:
                result = file_processor(file_path)
                is_success, extra, details = result[0], result[1], result[2]

                if is_success:
                    success_count += 1
                    if details:
                        successful_details.append(details)
                else:
                    fail_count += 1
                    if extra:
                        extra_results.add(extra)
            except Exception as exc:
                fail_count += 1
                self._log.exception(f"Unexpected error during {operation_gerund.lower()} of {file_path}: {exc}")

        result_queue.put(("done", success_count, fail_count, extra_results, successful_details))

    def _poll_process_queue(
        self,
        result_queue: "queue.Queue",
        operation_gerund: str,
        operation_past_tense: str,
        operation_infinitive: Optional[str],
        busy_button: tk.Button,
        original_label: str,
        total_files: int,
    ) -> None:
        """
        Drains *result_queue* on the main thread. Reschedules itself every
        50 ms until the worker thread reports "done".
        """
        if not self.winfo_exists():
            # Panel was destroyed (e.g. window closed) while the worker
            # thread was still running — stop polling, nothing left to update.
            return

        try:
            while True:
                item = result_queue.get_nowait()
                if item[0] == "progress":
                    _, i, name = item
                    self._set_status(f"INFO  {operation_gerund} {i+1}/{total_files}: {name}", "info")
                elif item[0] == "done":
                    _, success_count, fail_count, extra_results, successful_details = item
                    self._finish_processing(
                        operation_gerund, operation_past_tense, operation_infinitive,
                        busy_button, original_label,
                        success_count, fail_count, total_files,
                        extra_results, successful_details,
                    )
                    return  # job finished — stop polling
        except queue.Empty:
            pass

        self.after(
            50, self._poll_process_queue,
            result_queue, operation_gerund, operation_past_tense, operation_infinitive,
            busy_button, original_label, total_files,
        )

    def _finish_processing(
        self,
        operation_gerund: str,
        operation_past_tense: str,
        operation_infinitive: Optional[str],
        busy_button: tk.Button,
        original_label: str,
        success_count: int,
        fail_count: int,
        total_files: int,
        extra_results: set,
        successful_details: List[Dict[str, str]],
    ) -> None:
        """
        Runs on the main thread once the background job has finished:
        restores button state and shows the same summary dialogs the
        synchronous version used to show.
        """
        self._clear_busy(busy_button, original_label)
        for btn in self._action_buttons:
            _safe(btn.config, state="normal")
        self._job_running = False

        # --- Summary Reporting ---
        infinitive = operation_infinitive if operation_infinitive is not None else operation_gerund[:-3].lower()
        if fail_count == 0:
            status_msg = f"OK  {operation_past_tense.capitalize()} {success_count} file(s) successfully!"
            self._set_status(status_msg, "ok")

            if operation_gerund == "Verifying" and success_count == 1 and successful_details:
                details = successful_details[0]
                signer = details.get("signer", "N/A")
                timestamp = details.get("timestamp", "N/A")
                summary_msg = (
                    f"File verified successfully!\n\n"
                    f"Signer: {signer}\n"
                    f"Timestamp: {timestamp}"
                )
                messagebox.showinfo(f"{operation_gerund} OK", summary_msg)
            else:
                messagebox.showinfo(
                    f"{operation_gerund} OK",
                    f"All {success_count} file(s) {operation_past_tense} successfully!"
                )
        else:
            status_msg = f"FAIL  {fail_count} of {total_files} files failed to {infinitive}"
            self._set_status(status_msg, "error")

            title = f"{operation_gerund} Finished with Errors"
            summary_msg = (
                f"Successfully {operation_past_tense}: {success_count}\n"
                f"Failed to {infinitive}: {fail_count}\n\n"
                "Please check the log file for details."
            )

            if "untrusted_root" in extra_results:
                title = f"{operation_gerund} Failed — Untrusted Root(s)"
                summary_msg += (
                    "\n\nAt least one failure was due to an untrusted root certificate. "
                    "Use the 'Install Root CA' button to add the necessary root to the system's trust store."
                )

            messagebox.showerror(title, summary_msg)

    def _validate_files(self, paths: List[str]) -> bool:
        if not paths:
            messagebox.showerror("No Files", "Please select one or more files first.")
            return False
        return True

    def _check_signtool(self) -> None:
        if DSSignTool.available():
            self._set_status("OK  SignTool.exe found", "ok")
        else:
            self._set_status("WARN  SignTool.exe NOT found!", "warn")

    def _signtool_missing_error(self) -> None:
        messagebox.showerror(
            "SignTool Not Found",
            "SignTool.exe could not be located.\n\n"
            "Expected locations:\n"
            "  • Same folder as this application\n"
            "  • Windows SDK (auto-detected install path via registry, "
            "fallback C:\\Program Files (x86)\\Windows Kits\\10\\bin\\<ver>\\x64\\)"
            "\n  • System PATH",
        )

    @staticmethod
    def _set_busy(btn: tk.Button, label: str) -> None:
        _safe(btn.config, state="disabled", text=label)

    @staticmethod
    def _clear_busy(btn: tk.Button, label: str) -> None:
        _safe(btn.config, state="normal", text=label)

    def _build_file_entry_context_menu(self) -> None:
        """Create a right-click context menu for the file entry widget."""
        menu = tk.Menu(self, tearoff=0)
        self._theme.register("bg_fg", menu)

        menu.add_command(label="Copy", command=self._copy_file_entry_to_clipboard)
        menu.add_command(label="Paste", command=self._paste_from_clipboard)
        menu.add_separator()
        menu.add_command(label="Reveal in Explorer", command=self._reveal_first_file_in_explorer)
        menu.add_separator()
        menu.add_command(label="Clear", command=lambda: self.set_files([]))

        def show_menu(event):
            can_reveal = sys.platform == "win32" and self._file_list
            menu.entryconfig("Reveal in Explorer", state="normal" if can_reveal else "disabled")
            menu.tk_popup(event.x_root, event.y_root)

        self._entry_file.bind("<Button-3>", show_menu)

    def _copy_file_entry_to_clipboard(self) -> None:
        """Copy the text from the file entry widget to the clipboard."""
        text = self._entry_file.get()
        if not text:
            return
        try:
            self.clipboard_clear()
            self.clipboard_append(text)
            self._set_status("OK  Copied file path(s) to clipboard", "ok")
        except tk.TclError:
            self._log.warning("Failed to access clipboard for copying.")

    def _paste_from_clipboard(self) -> None:
        """Get text from clipboard and set it as the current file."""
        try:
            pasted_text = self.clipboard_get().strip()
            if pasted_text:
                self.set_file(pasted_text)
        except tk.TclError:
            pass  # Clipboard is empty or contains non-text data

    def _build_cert_combo_context_menu(self) -> None:
        """Create a right-click context menu for the certificate combobox."""
        menu = tk.Menu(self, tearoff=0)
        self._theme.register("bg_fg", menu)

        menu.add_command(label="Copy Path", command=self._copy_cert_path_to_clipboard)
        menu.add_separator()
        menu.add_command(label="Reveal in Explorer", command=self._reveal_cert_in_explorer)

        def show_menu(event):
            cert = self._get_selected_cert()
            can_reveal = sys.platform == "win32" and cert and cert.get("path")
            menu.entryconfig("Reveal in Explorer", state="normal" if can_reveal else "disabled")
            menu.tk_popup(event.x_root, event.y_root)

        self._combo_cert.bind("<Button-3>", show_menu)

    def _copy_cert_path_to_clipboard(self) -> None:
        """Copy the path of the selected certificate to the clipboard."""
        cert = self._get_selected_cert()
        if not cert or not cert.get("path"):
            return

        path = cert["path"]
        try:
            self.clipboard_clear()
            self.clipboard_append(path)
            self._set_status("OK  Copied certificate path to clipboard", "ok")
        except tk.TclError:
            self._log.warning("Failed to access clipboard for copying cert path.")

    def _reveal_in_explorer(self, path: str):
        """Open Windows Explorer and select the given file path."""
        if sys.platform != "win32":
            return

        if not os.path.exists(path):
            self._set_status(f"WARN  Path not found: {path}", "warn")
            return

        norm_path = os.path.normpath(path)
        try:
            subprocess.run(
                ["explorer", "/select,", norm_path],
                check=False,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            self._set_status(f"OK  Revealed in Explorer: {os.path.basename(norm_path)}", "ok")
        except Exception as e:
            self._log.error(f"Failed to reveal in explorer: {e}")
            self._set_status("ERROR  Could not open Explorer", "error")

    def _reveal_first_file_in_explorer(self) -> None:
        """Context menu handler to reveal the first selected file."""
        if self._file_list:
            self._reveal_in_explorer(self._file_list[0])

    def _reveal_cert_in_explorer(self) -> None:
        """Context menu handler to reveal the selected certificate file."""
        cert = self._get_selected_cert()
        if cert and cert.get("path"):
            self._reveal_in_explorer(cert["path"])

    def _reset_timestamp_urls(self) -> None:
        """Reset the timestamp URL list to its default values."""
        if not messagebox.askyesno(
            "Reset Timestamp URLs",
            "This will reset the list of timestamp servers to the default list, "
            "removing any custom URLs you have added.\n\nAre you sure?",
            parent=self
        ):
            return

        self._log.info("Resetting timestamp URLs to default.")
        self._combo_ts_url['values'] = self._DEFAULT_TS_URLS
        if self._DEFAULT_TS_URLS:
            self._ts_url_var.set(self._DEFAULT_TS_URLS[0])
        else:
            self._ts_url_var.set("")
        self.save_session()
        self._set_status("OK  Timestamp URL list has been reset", "ok")

    def _reset_digest_algorithms(self) -> None:
        """Reset the digest algorithm list to its default values."""
        if not messagebox.askyesno(
            "Reset Digest Algorithms",
            "This will reset the list of digest algorithms to the default list, "
            "removing any custom ones you have added.\n\nAre you sure?",
            parent=self
        ):
            return

        self._log.info("Resetting digest algorithms to default.")
        self._combo_digest['values'] = self._DEFAULT_DIGESTS
        if self._DEFAULT_DIGESTS:
            self._digest_var.set(self._DEFAULT_DIGESTS[0])
        else:
            self._digest_var.set("")
        self.save_session()
        self._set_status("OK  Digest algorithm list has been reset", "ok")

    # ══════════════════════════════════════════════════════════════════
    # Paths configuration
    # ══════════════════════════════════════════════════════════════════
    def _show_paths_menu(self) -> None:
        """Show a popup menu for configuring signtool.exe and certs directory paths."""
        menu = tk.Menu(self, tearoff=0)
        self._theme.register("bg_fg", menu)

        cfg = DSConfig.load()
        signtool_custom = cfg.get("signtool_custom_path", "")
        certs_custom    = cfg.get("certs_custom_dir", "")

        # Current values shown as disabled labels
        signtool_current = signtool_custom or DSSignTool.find() or self._T("paths_auto")
        certs_current    = certs_custom or self._T("paths_default")

        menu.add_command(
            label=self._T("paths_st_label") + (os.path.basename(signtool_current) if signtool_custom else signtool_current),
            state="disabled",
        )
        menu.add_command(
            label=self._T("paths_st_set"),
            command=self._set_signtool_path,
        )
        if signtool_custom:
            menu.add_command(
                label=self._T("paths_st_remove"),
                command=self._clear_signtool_path,
            )
        menu.add_separator()
        menu.add_command(
            label=self._T("paths_cert_label") + (os.path.basename(certs_current) if certs_custom else certs_current),
            state="disabled",
        )
        menu.add_command(
            label=self._T("paths_cert_set"),
            command=self._set_certs_dir,
        )
        if certs_custom:
            menu.add_command(
                label=self._T("paths_cert_remove"),
                command=self._clear_certs_dir,
            )

        try:
            menu.tk_popup(
                self._btn_paths.winfo_rootx(),
                self._btn_paths.winfo_rooty() - menu.winfo_reqheight() - 2,
            )
        finally:
            menu.grab_release()

    def _set_signtool_path(self) -> None:
        """Browse for a custom signtool.exe and save it to config."""
        path = filedialog.askopenfilename(
            title=self._T("paths_st_browse_title"),
            initialdir=r"C:\Program Files (x86)\Windows Kits\10\bin",
            filetypes=[("SignTool", "signtool.exe"), ("Executables", "*.exe"), ("All files", "*.*")],
        )
        if not path:
            return
        DSConfig.save({"signtool_custom_path": path})
        # Invalidate lru_cache so next call picks up the new path
        DSSignTool.find.cache_clear()
        self._log.info(f"Custom signtool.exe set: {path}")
        self._check_signtool()
        self._set_status(self._T("status_st_custom_set", name=os.path.basename(path)), "ok")

    def _clear_signtool_path(self) -> None:
        """Remove custom signtool.exe path from config and revert to auto-detect."""
        DSConfig.save({"signtool_custom_path": ""})
        DSSignTool.find.cache_clear()
        self._log.info("Custom signtool.exe path cleared — reverting to auto-detect")
        self._check_signtool()
        self._set_status(self._T("status_st_auto"), "ok")

    def _set_certs_dir(self) -> None:
        """Browse for a custom directory to scan for .pfx certificates."""
        directory = filedialog.askdirectory(
            title=self._T("paths_cert_browse_title"),
            mustexist=True,
        )
        if not directory:
            return
        DSConfig.save({"certs_custom_dir": directory})
        self._log.info(f"Custom certs dir set: {directory}")
        self._refresh_certs()
        self._set_status(self._T("status_certs_custom_set", name=os.path.basename(directory)), "ok")

    def _clear_certs_dir(self) -> None:
        """Remove custom certs directory from config."""
        DSConfig.save({"certs_custom_dir": ""})
        self._log.info("Custom certs dir cleared")
        self._refresh_certs()
        self._set_status(self._T("status_certs_default"), "ok")

    def _parse_signer_info(self, stdout: str) -> Dict[str, str]:
        """Parse signer and timestamp from signtool verify output."""
        info = {}
        # Find the "Signer Information" block
        signer_block_match = re.search(
            r"Signer Information:\s*\n(.+?)\n\n", stdout, re.DOTALL
        )
        if signer_block_match:
            signer_block = signer_block_match.group(1)
            subject_match = re.search(r"^\s*Subject:\s*(.*)", signer_block, re.MULTILINE)
            if subject_match:
                subject = subject_match.group(1).strip()
                # Try to extract just the Common Name (CN)
                cn_match = re.search(r"CN=([^,]+)", subject)
                if cn_match:
                    info["signer"] = cn_match.group(1).strip()
                else:
                    info["signer"] = subject  # Fallback to full subject

        # Find the "Timestamp Information" block
        ts_block_match = re.search(
            r"Timestamp Information:\s*\n(.+?)\n\n", stdout, re.DOTALL
        )
        if ts_block_match:
            ts_block = ts_block_match.group(1)
            ts_match = re.search(r"^\s*Timestamp:\s*(.*)", ts_block, re.MULTILINE)
            if ts_match:
                info["timestamp"] = ts_match.group(1).strip()

        return info

# ══════════════════════════════════════════════════════════════════════════════
# Standalone launcher
# ══════════════════════════════════════════════════════════════════════════════
def _run_standalone() -> None:
    """Launch DigitalSignaturePanel as a standalone window."""
    DSLogger.setup()

    RootClass = TkinterDnD.Tk if _DND_AVAILABLE else tk.Tk
    root = RootClass()
    root.title("Digital Signature Lite")
    root.resizable(False, False)

    # try to set icon (graceful fallback)
    try:
        cfg = DSConfig.load()
        custom = cfg.get("icon_path", "")
        icon = custom if (custom and os.path.isfile(custom)) else _get_resource_path("Sign.ico")
        if os.path.isfile(icon):
            root.iconbitmap(icon)
    except Exception:
        pass

    panel = DigitalSignaturePanel(root)
    panel.pack(fill="both", expand=True)

    def on_close():
        if panel._job_running:
            if not messagebox.askyesno(
                "Operation in progress",
                "A sign/verify operation is still running.\n\n"
                "Closing now will abandon it before it finishes. Close anyway?",
                parent=root,
            ):
                return
        panel.save_session()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    root.mainloop()


if __name__ == "__main__":
    _run_standalone()
