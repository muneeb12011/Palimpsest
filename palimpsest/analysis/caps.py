"""Capability inference from imported API names (behavioural rules, each with the evidence that triggered it)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List

from ..formats.binary import Binary


@dataclass
class Capability:
    name: str
    severity: str                       # info | low | medium | high
    description: str
    evidence: List[str] = field(default_factory=list)


def _norm(n: str) -> str:
    n = n.split("@")[0]
    return re.sub(r"(A|W|ExA|ExW|Ex)$", "", n) if n[:1].isupper() else n


# rule: (name, severity, description, any-of API names, required count)
RULES = [
    ("network client", "low", "Opens outbound network connections", {"connect", "getaddrinfo", "gethostbyname", "InternetOpenUrl", "InternetConnect", "WSAConnect", "WinHttpConnect", "URLDownloadToFile", "HttpSendRequest", "curl_easy_perform"}, 1),
    ("network server", "low", "Listens for inbound connections", {"bind", "listen", "accept", "accept4", "WSAAccept"}, 2),
    ("raw sockets / sniffing", "medium", "Creates raw or packet sockets", {"pcap_open_live", "pcap_loop", "WSAIoctl"}, 1),
    ("process creation", "medium", "Spawns other programs", {"execve", "execv", "execl", "execlp", "execvp", "execvpe", "system", "popen", "posix_spawn", "posix_spawnp", "fork", "vfork", "CreateProcess", "ShellExecute", "ShellExecuteEx", "WinExec", "CreateProcessAsUser"}, 1),
    ("shell command execution", "medium", "Passes strings to a shell", {"system", "popen", "ShellExecute", "WinExec"}, 1),
    ("dynamic code loading", "low", "Loads libraries and resolves symbols at run time", {"dlopen", "dlsym", "LoadLibrary", "LoadLibraryEx", "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress"}, 1),
    ("process injection", "high", "Writes into or runs code inside other processes", {"ptrace", "process_vm_writev", "WriteProcessMemory", "CreateRemoteThread", "VirtualAllocEx", "NtWriteVirtualMemory", "QueueUserAPC", "NtQueueApcThread", "SetThreadContext", "NtUnmapViewOfSection", "RtlCreateUserThread"}, 2),
    ("executable memory", "medium", "Allocates or re-protects memory as executable", {"mprotect", "mmap", "VirtualAlloc", "VirtualProtect", "VirtualAllocEx", "NtProtectVirtualMemory"}, 1),
    ("anti-debugging", "medium", "Detects or evades debuggers", {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString", "NtSetInformationThread", "ptrace"}, 1),
    ("file system modification", "low", "Creates, deletes or renames files", {"unlink", "unlinkat", "rename", "renameat", "rmdir", "mkdir", "remove", "DeleteFile", "MoveFile", "CopyFile", "CreateFile", "WriteFile", "SetFileAttributes"}, 1),
    ("persistence (registry)", "medium", "Writes registry keys (autoruns, services)", {"RegSetValue", "RegSetValueEx", "RegCreateKey", "RegCreateKeyEx", "CreateService", "StartService"}, 1),
    ("privilege manipulation", "medium", "Changes user, group or token privileges", {"setuid", "setgid", "seteuid", "setresuid", "setreuid", "capset", "AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValue", "ImpersonateLoggedOnUser", "setns", "unshare", "chroot"}, 1),
    ("keylogging / input capture", "high", "Reads keystrokes or screens globally", {"SetWindowsHookEx", "GetAsyncKeyState", "GetKeyboardState", "GetKeyState", "GetClipboardData", "BitBlt", "GetDC", "keybd_event"}, 2),
    ("cryptography API", "info", "Uses OS or library crypto", {"CryptEncrypt", "CryptDecrypt", "CryptAcquireContext", "CryptGenKey", "BCryptEncrypt", "BCryptDecrypt", "EVP_EncryptInit_ex", "EVP_CipherInit_ex", "EVP_DigestInit_ex", "SSL_connect", "SSL_read", "gnutls_handshake", "mbedtls_ssl_handshake", "getrandom", "arc4random"}, 1),
    ("environment / host discovery", "info", "Reads host and user identity", {"gethostname", "uname", "getpwuid", "getlogin", "GetComputerName", "GetUserName", "GetVersionEx", "GetSystemInfo", "sysinfo", "getenv"}, 2),
    ("time / sleep evasion", "low", "Delays execution", {"sleep", "usleep", "nanosleep", "Sleep", "SleepEx", "NtDelayExecution", "WaitForSingleObject"}, 1),
    ("self-removal / watchdog", "medium", "Deletes or relaunches itself", {"DeleteFile", "MoveFileEx", "unlink", "prctl", "daemon"}, 2),
    ("memory-resident loader", "high", "Maps and runs code from memory", {"memfd_create", "mremap", "NtMapViewOfSection", "NtCreateSection", "RtlDecompressBuffer"}, 1),
    ("unsafe string functions", "low", "Uses unbounded copy/format functions (memory-corruption risk)", {"gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "stpcpy", "lstrcpy", "lstrcat", "wcscpy"}, 1),
]

# API names that are only interesting in combination: downloader = network + file write + exec
COMBOS = [
    ("downloader / dropper", "high", "Fetches data from the network, writes it to disk and executes",
     [{"URLDownloadToFile", "InternetReadFile", "recv", "curl_easy_perform", "HttpSendRequest", "WinHttpReadData"},
      {"CreateFile", "WriteFile", "fwrite", "write", "open"},
      {"CreateProcess", "ShellExecute", "WinExec", "execve", "system", "execl", "execv", "execvp", "popen"}]),
    ("reverse shell pattern", "high", "Network socket combined with dup2 onto stdio and exec",
     [{"socket", "connect", "WSASocket"}, {"dup2", "dup3"}, {"execve", "execl", "execv", "execvp", "system"}]),
]


def infer(b: Binary, extra_names=()) -> List[Capability]:
    names = {n.split("@")[0] for n in (i.name for i in b.imports)} | set(extra_names)
    stripped = {_norm(n) for n in names} | names
    out: List[Capability] = []
    for name, sev, desc, apis, need in RULES:
        hit = sorted(a for a in apis if a in stripped)
        if len(hit) >= need:
            out.append(Capability(name, sev, desc, hit))
    for name, sev, desc, groups in COMBOS:
        ev = []
        for g in groups:
            h = sorted(a for a in g if a in stripped)
            if not h:
                break
            ev.append(h[0])
        else:
            out.append(Capability(name, sev, desc, ev))
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    out.sort(key=lambda c: (order[c.severity], c.name))
    return out
