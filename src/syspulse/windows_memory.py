"""Use the Windows memory manager while applications keep their working sets."""

import os
import subprocess
from pathlib import Path


_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$env:PSModulePath = "$PSHOME\Modules"
Import-Module "$PSHOME\Modules\MMAgent\MMAgent.psd1"
$state = (MMAgent\Get-MMAgent).MemoryCompression
if ($state -eq $true) { exit 0 }
if ($state -ne $false) { exit 2 }
"""
_CHECK = _SCRIPT + "exit 3"
_ENABLE = _SCRIPT + r"""
MMAgent\Enable-MMAgent -MemoryCompression
exit 4
"""


def _powershell() -> Path:
    import win32api

    return Path(win32api.GetSystemDirectory()) / "WindowsPowerShell" / "v1.0" / "powershell.exe"


def _args(script: str) -> list[str]:
    return ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script]


def memory_policy() -> str:
    if os.name != "nt":
        return "os-managed"
    result = subprocess.run(
        [_powershell(), *_args(_CHECK)], capture_output=True, timeout=15,
        creationflags=subprocess.CREATE_NO_WINDOW, check=False,
    )
    return {0: "enabled", 3: "disabled"}.get(result.returncode, "check as administrator")


def configure_memory() -> str:
    """Request elevation solely for the fixed, idempotent OS operation."""
    import pywintypes
    import win32api
    import win32event
    import win32process
    from win32com.shell import shell, shellcon

    executable = _powershell()
    if shell.IsUserAnAdmin():
        code = subprocess.run(
            [executable, *_args(_ENABLE)], capture_output=True, timeout=45,
            creationflags=subprocess.CREATE_NO_WINDOW, check=False,
        ).returncode
    else:
        try:
            process = shell.ShellExecuteEx(
                fMask=shellcon.SEE_MASK_NOCLOSEPROCESS, lpVerb="runas", lpFile=str(executable),
                lpDirectory=str(executable.parent), lpParameters=subprocess.list2cmdline(_args(_ENABLE)), nShow=0,
            )["hProcess"]
        except pywintypes.error as error:
            if error.winerror == 1223:
                raise PermissionError("Windows administrator approval was declined") from error
            raise OSError(f"Windows could not start the memory manager: {error.strerror}") from error
        try:
            if win32event.WaitForSingleObject(process, 45000) != win32event.WAIT_OBJECT_0:
                raise TimeoutError("Windows memory manager is still processing the request")
            code = win32process.GetExitCodeProcess(process)
        finally:
            win32api.CloseHandle(process)
    if code == 0:
        return "Windows memory compression is already enabled."
    if code == 4:
        return "Enabled Windows memory compression. Windows manages when pages are compressed."
    raise OSError("Windows could not query or enable memory compression.")
