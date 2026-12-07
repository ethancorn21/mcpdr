from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
import sys
from ctypes import wintypes
from typing import Any, Callable, Mapping, Protocol

SERVICE = "mcpdr"
ENV_PREFIX = "MCPDR_"

CRED_TYPE_GENERIC = 1
CRED_PERSIST_LOCAL_MACHINE = 2
ERROR_NOT_FOUND = 1168

_KEY = re.compile(r"[a-z0-9_]+")


class CredentialError(RuntimeError):
    pass


class CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


class Backend(Protocol):
    label: str
    available: bool

    def set(self, key: str, value: str) -> None: ...

    def get(self, key: str) -> str | None: ...

    def delete(self, key: str) -> bool: ...


Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def _load_advapi32() -> Any:
    library = ctypes.WinDLL("advapi32", use_last_error=True)
    pointer = ctypes.POINTER(CREDENTIALW)
    library.CredWriteW.argtypes = [pointer, wintypes.DWORD]
    library.CredWriteW.restype = wintypes.BOOL
    library.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(pointer)]
    library.CredReadW.restype = wintypes.BOOL
    library.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    library.CredDeleteW.restype = wintypes.BOOL
    library.CredFree.argtypes = [ctypes.c_void_p]
    library.CredFree.restype = None
    return library


def _last_windows_error() -> int:
    getter = getattr(ctypes, "get_last_error", None)
    return getter() if getter else 0


class WindowsBackend:
    label = "Windows Credential Manager"
    available = True

    def __init__(self, advapi32: Any = None, last_error: Callable[[], int] = _last_windows_error) -> None:
        self._api = advapi32 or _load_advapi32()
        self._last_error = last_error

    @staticmethod
    def _target(key: str) -> str:
        return f"{SERVICE}:{key}"

    def set(self, key: str, value: str) -> None:
        blob = value.encode("utf-16-le")
        buffer = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
        credential = CREDENTIALW()
        credential.Type = CRED_TYPE_GENERIC
        credential.TargetName = self._target(key)
        credential.CredentialBlobSize = len(blob)
        credential.CredentialBlob = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
        credential.Persist = CRED_PERSIST_LOCAL_MACHINE
        credential.UserName = SERVICE
        if not self._api.CredWriteW(ctypes.byref(credential), 0):
            raise CredentialError(f"CredWriteW failed with Windows error {self._last_error()}")

    def get(self, key: str) -> str | None:
        pointer = ctypes.POINTER(CREDENTIALW)()
        if not self._api.CredReadW(self._target(key), CRED_TYPE_GENERIC, 0, ctypes.byref(pointer)):
            code = self._last_error()
            if code == ERROR_NOT_FOUND:
                return None
            raise CredentialError(f"CredReadW failed with Windows error {code}")
        try:
            credential = pointer.contents
            return ctypes.string_at(credential.CredentialBlob, credential.CredentialBlobSize).decode("utf-16-le")
        finally:
            self._api.CredFree(pointer)

    def delete(self, key: str) -> bool:
        if self._api.CredDeleteW(self._target(key), CRED_TYPE_GENERIC, 0):
            return True
        code = self._last_error()
        if code == ERROR_NOT_FOUND:
            return False
        raise CredentialError(f"CredDeleteW failed with Windows error {code}")


class _CommandBackend:
    def __init__(self, runner: Runner = subprocess.run) -> None:
        self._runner = runner

    def _run(self, argv: list[str], stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        try:
            return self._runner(argv, input=stdin, capture_output=True, text=True, timeout=60, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise CredentialError(f"{argv[0]} failed: {type(error).__name__}") from None


class MacBackend(_CommandBackend):
    label = "macOS Keychain"
    available = True
    tool = "/usr/bin/security"

    def set(self, key: str, value: str) -> None:
        encoded = value.encode("utf-8").hex()
        self._run([self.tool, "-i"], f"add-generic-password -U -s {SERVICE} -a {key} -X {encoded}\n")
        if self.get(key) != value:
            raise CredentialError("macOS Keychain did not store the credential; is the login keychain unlocked?")

    def get(self, key: str) -> str | None:
        result = self._run([self.tool, "find-generic-password", "-s", SERVICE, "-a", key, "-w"])
        if result.returncode != 0:
            return None
        return result.stdout.rstrip("\n") or None

    def delete(self, key: str) -> bool:
        return self._run([self.tool, "delete-generic-password", "-s", SERVICE, "-a", key]).returncode == 0


class SecretToolBackend(_CommandBackend):
    label = "Linux Secret Service (secret-tool)"
    available = True
    tool = "secret-tool"

    def set(self, key: str, value: str) -> None:
        argv = [self.tool, "store", f"--label=mcpdr {key}", "service", SERVICE, "account", key]
        if self._run(argv, value).returncode != 0:
            raise CredentialError(f"secret-tool could not store the credential. {env_instructions([key])}")

    def get(self, key: str) -> str | None:
        try:
            result = self._run([self.tool, "lookup", "service", SERVICE, "account", key])
        except CredentialError:
            return None
        return result.stdout.rstrip("\n") or None if result.returncode == 0 else None

    def delete(self, key: str) -> bool:
        return self._run([self.tool, "clear", "service", SERVICE, "account", key]).returncode == 0


class EnvOnlyBackend:
    label = "environment variables (no OS credential store found)"
    available = False

    def set(self, key: str, value: str) -> None:
        raise CredentialError(f"No OS credential store is available. {env_instructions([key])}")

    def get(self, key: str) -> str | None:
        return None

    def delete(self, key: str) -> bool:
        return False


def env_name(key: str) -> str:
    return ENV_PREFIX + key.upper()


def env_instructions(keys: list[str]) -> str:
    names = ", ".join(env_name(key) for key in keys)
    return f"Set these environment variables instead: {names}"


def select_backend(
    platform: str = sys.platform,
    which: Callable[[str], str | None] = shutil.which,
    runner: Runner = subprocess.run,
) -> Backend:
    if platform == "win32":
        return WindowsBackend()
    if platform == "darwin":
        return MacBackend(runner)
    if which(SecretToolBackend.tool):
        return SecretToolBackend(runner)
    return EnvOnlyBackend()


class CredentialStore:
    def __init__(self, backend: Backend | None = None, environ: Mapping[str, str] = os.environ) -> None:
        self._backend = backend or select_backend()
        self._environ = environ

    @property
    def label(self) -> str:
        return self._backend.label

    @property
    def available(self) -> bool:
        return self._backend.available

    @staticmethod
    def _checked(key: str) -> str:
        normalized = key.lower()
        if not _KEY.fullmatch(normalized):
            raise CredentialError(f"invalid credential name {key!r}")
        return normalized

    def get(self, key: str) -> str | None:
        name = self._checked(key)
        return self._environ.get(env_name(name)) or self._backend.get(name)

    def set(self, key: str, value: str) -> None:
        self._backend.set(self._checked(key), value)

    def delete(self, key: str) -> bool:
        return self._backend.delete(self._checked(key))


class MemoryCredentials:
    def __init__(self, values: Mapping[str, str]) -> None:
        self._values = dict(values)

    def get(self, key: str) -> str | None:
        return self._values.get(key.lower())
