"""Safe, bounded ChatGPT file-parameter download and RDCX staging helpers."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import ntpath
import os
import posixpath
import re
import shlex
import socket
import ssl
import stat
import time
from pathlib import Path
from urllib.parse import urlsplit

MAX_UPLOAD_BYTES = 100 * 1024 * 1024
DOWNLOAD_TIMEOUT_SECONDS = 180
CHUNK_BYTES = 64 * 1024
ALLOWED_FILE_HOSTS = frozenset({"files.oaiusercontent.com"})
_FILE_ID = re.compile(r"^file[-_][A-Za-z0-9_-]{1,200}$")
_STAGE_NAME = re.compile(r"^\.rdcx-upload-[0-9a-f]{32}\.part$")
_WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to a previously validated public IP address."""

    def __init__(self, hostname: str, address: str, timeout: float = 20) -> None:
        super().__init__(
            hostname,
            port=443,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
        self._pinned_address = address

    def connect(self) -> None:
        raw = socket.create_connection(
            (self._pinned_address, self.port),
            self.timeout,
            self.source_address,
        )
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def safe_file_parameter_diagnostics(
    file_param: object,
) -> dict[str, bool | int | str]:
    """Describe File Params shape without returning identifiers, URLs, or tokens."""
    diagnostics: dict[str, bool | int | str] = {
        "container_type": type(file_param).__name__,
        "file_id_present": False,
        "file_id_type": "missing",
        "file_id_length": 0,
        "file_id_prefix_class": "missing",
        "file_id_format_valid": False,
        "download_url_present": False,
        "download_url_type": "missing",
        "download_url_length": 0,
        "download_url_https": False,
        "download_url_host_allowed": False,
        "download_url_port_allowed": False,
    }
    if not isinstance(file_param, dict):
        return diagnostics

    diagnostics["file_id_present"] = "file_id" in file_param
    file_id = file_param.get("file_id")
    if "file_id" in file_param:
        diagnostics["file_id_type"] = (
            "string" if isinstance(file_id, str) else type(file_id).__name__
        )
    if isinstance(file_id, str):
        diagnostics["file_id_length"] = len(file_id)
        if file_id.startswith("file_"):
            diagnostics["file_id_prefix_class"] = "file_"
        elif file_id.startswith("file-"):
            diagnostics["file_id_prefix_class"] = "file-"
        elif not file_id:
            diagnostics["file_id_prefix_class"] = "empty"
        else:
            diagnostics["file_id_prefix_class"] = "other"
        diagnostics["file_id_format_valid"] = bool(_FILE_ID.fullmatch(file_id))

    diagnostics["download_url_present"] = "download_url" in file_param
    url = file_param.get("download_url")
    if "download_url" in file_param:
        diagnostics["download_url_type"] = (
            "string" if isinstance(url, str) else type(url).__name__
        )
    if isinstance(url, str):
        diagnostics["download_url_length"] = len(url)
        try:
            parsed = urlsplit(url)
            port = parsed.port
            diagnostics["download_url_https"] = parsed.scheme == "https"
            diagnostics["download_url_host_allowed"] = (
                parsed.hostname in ALLOWED_FILE_HOSTS
            )
            diagnostics["download_url_port_allowed"] = port in (None, 443)
        except ValueError:
            pass
    return diagnostics


def validate_file_parameter(file_param: dict) -> tuple[str, str, str]:
    if not isinstance(file_param, dict):
        raise ValueError(
            "file parameter must be an object; "
            f"safe_diagnostics={safe_file_parameter_diagnostics(file_param)!r}"
        )
    allowed = {"download_url", "file_id", "mime_type", "file_name"}
    if set(file_param) - allowed:
        raise ValueError("file parameter contains unsupported fields")

    file_id = file_param.get("file_id")
    if not isinstance(file_id, str) or not _FILE_ID.fullmatch(file_id):
        raise ValueError(
            "invalid ChatGPT file id; "
            f"safe_diagnostics={safe_file_parameter_diagnostics(file_param)!r}"
        )

    url = file_param.get("download_url")
    if not isinstance(url, str) or not url or len(url) > 8192:
        raise ValueError(
            "invalid ChatGPT file download URL; "
            f"safe_diagnostics={safe_file_parameter_diagnostics(file_param)!r}"
        )
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in url):
        raise ValueError(
            "invalid ChatGPT file download URL; "
            f"safe_diagnostics={safe_file_parameter_diagnostics(file_param)!r}"
        )

    parsed = urlsplit(url)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(
            "invalid ChatGPT file download URL; "
            f"safe_diagnostics={safe_file_parameter_diagnostics(file_param)!r}"
        ) from exc
    if (
        parsed.scheme != "https"
        or parsed.hostname not in ALLOWED_FILE_HOSTS
        or port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or not parsed.path.startswith("/")
        or "\\" in parsed.path
    ):
        raise ValueError(
            "ChatGPT file URL host or scheme is not allowed; "
            f"safe_diagnostics={safe_file_parameter_diagnostics(file_param)!r}"
        )

    file_name = file_param.get("file_name") or "attachment.bin"
    if (
        not isinstance(file_name, str)
        or not file_name
        or len(file_name) > 255
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in file_name)
        or "/" in file_name
        or "\\" in file_name
        or file_name in {".", ".."}
    ):
        raise ValueError("invalid attachment filename")
    return file_id, url, file_name


def validate_public_addresses(addresses: list[str]) -> list[str]:
    checked = list(dict.fromkeys(addresses))
    if not checked:
        raise RuntimeError("ChatGPT file host has no address")
    for address in checked:
        try:
            parsed = ipaddress.ip_address(address.split("%", 1)[0])
        except ValueError as exc:
            raise RuntimeError("ChatGPT file host returned an invalid address") from exc
        if parsed.version == 6 and parsed.ipv4_mapped is not None:
            parsed = parsed.ipv4_mapped
        if not parsed.is_global:
            raise PermissionError("ChatGPT file host resolved to a non-public address")
    return checked


def resolve_public_addresses(hostname: str) -> list[str]:
    try:
        records = socket.getaddrinfo(
            hostname,
            443,
            type=socket.SOCK_STREAM,
        )
    except OSError as exc:
        raise RuntimeError("ChatGPT file host DNS resolution failed") from exc
    return validate_public_addresses([record[4][0] for record in records])


def _create_spool_file(spool_dir: str) -> tuple[int, Path]:
    root = Path(spool_dir)
    try:
        root_stat = root.lstat()
    except OSError as exc:
        raise RuntimeError("RDCX spool directory is unavailable") from exc
    if not stat.S_ISDIR(root_stat.st_mode) or stat.S_ISLNK(root_stat.st_mode):
        raise PermissionError("RDCX spool path is not a real directory")
    if root_stat.st_mode & 0o007:
        raise PermissionError("RDCX spool directory must not be world-accessible")

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    for _ in range(5):
        path = root / f"rdcx-upload-{os.urandom(16).hex()}.part"
        try:
            fd = os.open(path, flags, 0o600)
            return fd, path
        except FileExistsError:
            continue
    raise RuntimeError("could not allocate a unique RDCX spool file")


def download_openai_file(
    file_param: dict,
    spool_dir: str,
    max_bytes: int = MAX_UPLOAD_BYTES,
    *,
    resolver=resolve_public_addresses,
    connection_factory=PinnedHTTPSConnection,
) -> dict:
    """Fetch one ChatGPT-hosted file without redirects, proxies, or model Base64."""
    _, url, file_name = validate_file_parameter(file_param)
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_UPLOAD_BYTES:
        raise ValueError("invalid binary upload limit")

    parsed = urlsplit(url)
    hostname = parsed.hostname
    addresses = validate_public_addresses(resolver(hostname))

    connection = connection_factory(hostname, addresses[0], timeout=20)
    local_path: Path | None = None
    fd: int | None = None
    try:
        target = parsed.path
        if parsed.query:
            target += "?" + parsed.query
        connection.request(
            "GET",
            target,
            headers={
                "Accept": "application/octet-stream",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        if response.status in (301, 302, 303, 307, 308):
            raise PermissionError("ChatGPT file download redirects are forbidden")
        if response.status != 200:
            raise RuntimeError(f"ChatGPT file download returned HTTP {response.status}")
        content_encoding = response.getheader("Content-Encoding")
        if content_encoding not in (None, "", "identity"):
            raise RuntimeError("compressed ChatGPT file responses are not accepted")

        content_length = response.getheader("Content-Length")
        expected_length: int | None = None
        if content_length is not None:
            if not content_length.isdigit():
                raise RuntimeError("invalid ChatGPT file content length")
            expected_length = int(content_length)
            if expected_length > max_bytes:
                raise ValueError("ChatGPT file exceeds the RDCX upload limit")

        fd, local_path = _create_spool_file(spool_dir)
        digest = hashlib.sha256()
        size = 0
        deadline = time.monotonic() + DOWNLOAD_TIMEOUT_SECONDS
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("ChatGPT file download exceeded its time limit")
            chunk = response.read(min(CHUNK_BYTES, max_bytes + 1 - size))
            if not chunk:
                break
            size += len(chunk)
            if size > max_bytes:
                raise ValueError("ChatGPT file exceeds the RDCX upload limit")
            digest.update(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(fd, view)
                view = view[written:]

        if expected_length is not None and size != expected_length:
            raise RuntimeError("ChatGPT file length did not match Content-Length")
        os.fsync(fd)
        os.close(fd)
        fd = None
        return {
            "local_path": str(local_path),
            "size_bytes": size,
            "sha256": digest.hexdigest(),
            "file_name": file_name,
        }
    except Exception:
        if fd is not None:
            os.close(fd)
        if local_path is not None:
            local_path.unlink(missing_ok=True)
        raise
    finally:
        connection.close()


def _validate_posix_path(path: str, roots: list[str]) -> tuple[str, str]:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "\\" in path
        or "\x00" in path
        or any(part in {"", ".", ".."} for part in path.split("/")[1:])
    ):
        raise ValueError("invalid POSIX destination path")
    destination = posixpath.normpath(path)
    if destination == "/":
        raise ValueError("destination must name a file")

    candidates: list[str] = []
    for root in roots:
        if not isinstance(root, str) or not root.startswith("/"):
            continue
        if "\x00" in root or "\\" in root or ".." in root.split("/"):
            continue
        normalized_root = posixpath.normpath(root)
        if normalized_root == "/":
            continue
        try:
            if (
                posixpath.commonpath((normalized_root, destination)) == normalized_root
                and destination != normalized_root
            ):
                candidates.append(normalized_root)
        except ValueError:
            continue
    if not candidates:
        raise PermissionError("destination is outside the tenant's configured upload roots")
    return max(candidates, key=len), destination


def _validate_windows_path(path: str, roots: list[str]) -> tuple[str, str]:
    if (
        not isinstance(path, str)
        or "\x00" in path
        or "/" in path
        or path.endswith("\\")
        or any(char in path for char in '*?"<>|')
        or not re.match(r"^[A-Za-z]:\\", path)
        or path.startswith("\\\\")
    ):
        raise ValueError("invalid Windows destination path")

    def normalize(value: str) -> str:
        if not re.match(r"^[A-Za-z]:\\", value) or value.startswith("\\\\"):
            raise ValueError("invalid configured Windows upload root")
        parts = value[3:].rstrip("\\").split("\\")
        if any(part in {"", ".", ".."} for part in parts):
            raise ValueError("invalid Windows path component")
        for part in parts:
            if ":" in part or part.endswith((".", " ")):
                raise ValueError("invalid Windows path component")
            if part.split(".", 1)[0].upper() in _WINDOWS_RESERVED:
                raise ValueError("reserved Windows path component")
        return ntpath.normpath(value)

    destination = normalize(path)
    candidates: list[str] = []
    for root in roots:
        if not isinstance(root, str):
            continue
        try:
            normalized_root = normalize(root.rstrip("\\") + "\\")
            common = ntpath.commonpath((normalized_root, destination))
        except (ValueError, OSError):
            continue
        if ntpath.normcase(common) == ntpath.normcase(normalized_root) and ntpath.normcase(
            destination
        ) != ntpath.normcase(normalized_root):
            candidates.append(normalized_root)
    if not candidates:
        raise PermissionError("destination is outside the tenant's configured upload roots")
    return max(candidates, key=len), destination


def validate_destination(
    tenant: dict,
    device_id: str,
    shell_kind: str | None,
    path: str,
) -> tuple[str, str]:
    roots_by_device = tenant.get("file_upload_roots", {})
    roots = roots_by_device.get(device_id) if isinstance(roots_by_device, dict) else None
    if not isinstance(roots, list) or not roots:
        raise PermissionError("binary upload is not configured for this tenant and device")
    if shell_kind in {"cmd", "powershell"}:
        return _validate_windows_path(path, roots)
    return _validate_posix_path(path, roots)


def _open_dir_code() -> str:
    return r"""
def _open_dir(path):
    if not os.path.isabs(path) or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise RuntimeError("secure no-follow directory traversal is unavailable")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.split("/")[1:]:
            if part in ("", ".", ".."):
                raise RuntimeError("invalid directory component")
            parent_info = os.fstat(fd)
            if parent_info.st_uid not in (0, os.geteuid()):
                raise RuntimeError("unsafe ancestor directory owner")
            if parent_info.st_mode & 0o022 and not parent_info.st_mode & stat.S_ISVTX:
                raise RuntimeError("unsafe writable ancestor directory")
            next_fd = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=fd,
            )
            os.close(fd)
            fd = next_fd
        final_info = os.fstat(fd)
        if final_info.st_uid not in (0, os.geteuid()):
            raise RuntimeError("unsafe directory owner")
        if final_info.st_mode & 0o022 and not final_info.st_mode & stat.S_ISVTX:
            raise RuntimeError("unsafe writable directory")
        return fd
    except Exception:
        os.close(fd)
        raise
"""


def build_posix_prepare_script(root: str, destination: str, stage_name: str) -> str:
    if not _STAGE_NAME.fullmatch(stage_name):
        raise ValueError("invalid remote staging name")
    parent = posixpath.dirname(destination)
    script = (
        "import os,stat,sys\n"
        + _open_dir_code()
        + r"""
root, parent, target_name, stage_name = sys.argv[1:5]
if os.path.commonpath((root, parent)) != root or parent == root and not target_name:
    raise SystemExit("PATH_OUTSIDE_ROOT")
root_fd = _open_dir(root)
parent_fd = _open_dir(parent)
try:
    for fd in (root_fd, parent_fd):
        info = os.fstat(fd)
        if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            raise SystemExit("UNSAFE_DIRECTORY_PERMISSIONS")
    try:
        os.stat(target_name, dir_fd=parent_fd, follow_symlinks=False)
        raise SystemExit("DESTINATION_EXISTS")
    except FileNotFoundError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(stage_name, flags, 0o600, dir_fd=parent_fd)
    os.close(fd)
    print("RDCX_STAGE_READY")
finally:
    os.close(root_fd)
    os.close(parent_fd)
"""
    )
    return (
        f"python3 -c {shlex.quote(script)} "
        f"{shlex.quote(root)} {shlex.quote(parent)} "
        f"{shlex.quote(posixpath.basename(destination))} {shlex.quote(stage_name)}"
    )


def build_posix_commit_script(
    root: str,
    destination: str,
    stage_name: str,
    expected_size: int,
    expected_sha256: str,
) -> str:
    if not _STAGE_NAME.fullmatch(stage_name):
        raise ValueError("invalid remote staging name")
    if type(expected_size) is not int or not 0 <= expected_size <= MAX_UPLOAD_BYTES:
        raise ValueError("invalid expected file size")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("invalid expected SHA-256")
    parent = posixpath.dirname(destination)
    script = (
        "import hashlib,os,stat,sys\n"
        + _open_dir_code()
        + r"""
root, parent, target_name, stage_name = sys.argv[1:5]
expected_size = int(sys.argv[5])
expected_sha = sys.argv[6]
if os.path.commonpath((root, parent)) != root:
    raise SystemExit("PATH_OUTSIDE_ROOT")
root_fd = _open_dir(root)
parent_fd = _open_dir(parent)
try:
    for fd in (root_fd, parent_fd):
        info = os.fstat(fd)
        if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            raise SystemExit("UNSAFE_DIRECTORY_PERMISSIONS")
    fd = os.open(stage_name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != expected_size:
            raise SystemExit("SIZE_MISMATCH")
        digest = hashlib.sha256()
        while True:
            block = os.read(fd, 1024 * 1024)
            if not block:
                break
            digest.update(block)
        actual_sha = digest.hexdigest()
        if actual_sha != expected_sha:
            raise SystemExit("SHA256_MISMATCH")
    finally:
        os.close(fd)
    try:
        os.stat(target_name, dir_fd=parent_fd, follow_symlinks=False)
        raise SystemExit("DESTINATION_EXISTS")
    except FileNotFoundError:
        pass
    os.link(
        stage_name,
        target_name,
        src_dir_fd=parent_fd,
        dst_dir_fd=parent_fd,
        follow_symlinks=False,
    )
    final_fd = os.open(target_name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        final_info = os.fstat(final_fd)
        if not stat.S_ISREG(final_info.st_mode) or final_info.st_size != expected_size:
            raise SystemExit("COMMITTED_FILE_VERIFY_FAILED")
    finally:
        os.close(final_fd)
    os.unlink(stage_name, dir_fd=parent_fd)
    os.fsync(parent_fd)
    print("RDCX_COMMIT_OK:" + str(expected_size) + ":" + expected_sha)
finally:
    os.close(root_fd)
    os.close(parent_fd)
"""
    )
    return (
        f"python3 -c {shlex.quote(script)} "
        f"{shlex.quote(root)} {shlex.quote(parent)} "
        f"{shlex.quote(posixpath.basename(destination))} {shlex.quote(stage_name)} "
        f"{expected_size} {expected_sha256}"
    )


def build_posix_cleanup_script(root: str, destination: str, stage_name: str) -> str:
    if not _STAGE_NAME.fullmatch(stage_name):
        raise ValueError("invalid remote staging name")
    parent = posixpath.dirname(destination)
    script = (
        "import os,stat,sys\n"
        + _open_dir_code()
        + r"""
root, parent, stage_name = sys.argv[1:4]
if os.path.commonpath((root, parent)) != root:
    raise SystemExit("PATH_OUTSIDE_ROOT")
parent_fd = _open_dir(parent)
try:
    try:
        info = os.stat(stage_name, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            raise SystemExit("STAGING_NOT_REGULAR")
        os.unlink(stage_name, dir_fd=parent_fd)
        os.fsync(parent_fd)
    except FileNotFoundError:
        pass
    print("RDCX_CLEANUP_OK")
finally:
    os.close(parent_fd)
"""
    )
    return (
        f"python3 -c {shlex.quote(script)} "
        f"{shlex.quote(root)} {shlex.quote(parent)} {shlex.quote(stage_name)}"
    )


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _windows_safety_function() -> str:
    return r"""
function V($p,$strict) {
    $i=gi -LiteralPath $p -Force -ea Stop
    if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'REPARSE_POINT_REFUSED'}
    $a=Get-Acl -LiteralPath $p
    $ok=@(
        [Security.Principal.WindowsIdentity]::GetCurrent().User.Value,
        'S-1-5-18','S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    )
    $owner=$a.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if($owner -notin $ok){throw 'UNTRUSTED_DIRECTORY_OWNER'}
    $m=[System.Security.AccessControl.FileSystemRights]::Delete -bor
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles
    if($strict){$m=$m -bor [System.Security.AccessControl.FileSystemRights]::Write}
    foreach($x in $a.Access){
        if($x.AccessControlType -ne 'Allow' -or ($x.PropagationFlags -band 2)){continue}
        $s=$x.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if(($x.FileSystemRights -band $m) -and $s -notin $ok){
            throw 'UNTRUSTED_DIRECTORY_WRITE_ACCESS'
        }
    }
}
function P($r,$p) {
    $d=[IO.Path]::GetPathRoot($r);$c=$d;V $c $false
    $rp=$r.Substring($d.Length).Trim('\').Split(
        '\',[StringSplitOptions]::RemoveEmptyEntries
    )
    foreach($z in $rp){
        $c=Join-Path $c $z
        V $c ($c.StartsWith($r,[StringComparison]::OrdinalIgnoreCase))
    }
    $pp=$p.Substring($r.Length).Trim('\').Split(
        '\',[StringSplitOptions]::RemoveEmptyEntries
    )
    foreach($z in $pp){
        $c=Join-Path $c $z
        V $c $true
    }
}
"""


def build_windows_prepare_script(root: str, destination: str, stage_path: str) -> str:
    script = (
        "$ErrorActionPreference='Stop'; "
        + _windows_safety_function()
        + f"$root=[IO.Path]::GetFullPath({_ps_quote(root)}); "
        + f"$dest=[IO.Path]::GetFullPath({_ps_quote(destination)}); "
        + f"$stage=[IO.Path]::GetFullPath({_ps_quote(stage_path)}); "
        + "$prefix=$root.TrimEnd('\\')+'\\'; "
        + "if(-not $dest.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase))"
        + "{throw 'PATH_OUTSIDE_ROOT'}; "
        + "$parent=[IO.Path]::GetDirectoryName($dest); "
        + "if(-not $stage.StartsWith(($parent.TrimEnd('\\')+'\\'),"
        + "[StringComparison]::OrdinalIgnoreCase)){throw 'STAGE_OUTSIDE_PARENT'}; "
        + "if(-not (Test-Path -LiteralPath $parent -PathType Container)){throw 'PARENT_MISSING'}; "
        + "P $root $parent; "
        + "if(Test-Path -LiteralPath $dest){throw 'DESTINATION_EXISTS'}; "
        + "if(Test-Path -LiteralPath $stage){throw 'STAGE_ALREADY_EXISTS'}; "
        + "$f=[IO.File]::Open($stage,[IO.FileMode]::CreateNew,"
        + "[IO.FileAccess]::Write,[IO.FileShare]::None); "
        + "try{$f.Flush($true)}finally{$f.Dispose()}; "
        + "Write-Output 'RDCX_STAGE_READY'"
    )
    return script


def build_windows_commit_script(
    root: str,
    destination: str,
    stage_path: str,
    expected_size: int,
    expected_sha256: str,
) -> str:
    if type(expected_size) is not int or not 0 <= expected_size <= MAX_UPLOAD_BYTES:
        raise ValueError("invalid expected file size")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("invalid expected SHA-256")
    script = (
        "$ErrorActionPreference='Stop'; "
        + _windows_safety_function()
        + f"$r=[IO.Path]::GetFullPath({_ps_quote(root)}); "
        + f"$d=[IO.Path]::GetFullPath({_ps_quote(destination)}); "
        + f"$s=[IO.Path]::GetFullPath({_ps_quote(stage_path)}); "
        + "$p=$d.Substring(0,$d.LastIndexOf('\\')); "
        + "$pre=$r.TrimEnd('\\')+'\\'; "
        + "if(-not $d.StartsWith($pre,[StringComparison]::OrdinalIgnoreCase))"
        + "{throw 'PATH_OUTSIDE_ROOT'}; "
        + "if(-not $s.StartsWith(($p.TrimEnd('\\')+'\\'),"
        + "[StringComparison]::OrdinalIgnoreCase)){throw 'STAGE_OUTSIDE_PARENT'}; "
        + "P $r $p; "
        + "$i=gi -LiteralPath $s -Force -ea Stop; "
        + "if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'STAGE_REPARSE_POINT'}; "
        + f"if($i.Length -ne {expected_size}){{throw 'SIZE_MISMATCH'}}; "
        + "$h=(Get-FileHash -LiteralPath $s -Algorithm SHA256).Hash.ToLowerInvariant(); "
        + f"if($h -ne '{expected_sha256}'){{throw 'SHA256_MISMATCH'}}; "
        + "if(Test-Path -LiteralPath $d){throw 'DESTINATION_EXISTS'}; "
        + "[IO.File]::Move($s,$d); "
        + "if(-not (Test-Path -LiteralPath $d -PathType Leaf)){throw 'COMMIT_VERIFY_FAILED'}; "
        + f"Write-Output 'RDCX_COMMIT_OK:{expected_size}:{expected_sha256}'"
    )
    return script


def build_windows_cleanup_script(root: str, destination: str, stage_path: str) -> str:
    script = (
        "$ErrorActionPreference='Stop'; "
        + _windows_safety_function()
        + f"$root=[IO.Path]::GetFullPath({_ps_quote(root)}); "
        + f"$dest=[IO.Path]::GetFullPath({_ps_quote(destination)}); "
        + f"$stage=[IO.Path]::GetFullPath({_ps_quote(stage_path)}); "
        + "$prefix=$root.TrimEnd('\\')+'\\'; "
        + "if(-not $dest.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase))"
        + "{throw 'PATH_OUTSIDE_ROOT'}; "
        + "$parent=[IO.Path]::GetDirectoryName($dest); "
        + "if(-not $stage.StartsWith(($parent.TrimEnd('\\')+'\\'),"
        + "[StringComparison]::OrdinalIgnoreCase)){throw 'STAGE_OUTSIDE_PARENT'}; "
        + "P $root $parent; "
        + "if(Test-Path -LiteralPath $stage){"
        + "$item=Get-Item -LiteralPath $stage -Force -ErrorAction Stop; "
        + "if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)"
        + "{throw 'STAGE_REPARSE_POINT'}; "
        + "[IO.File]::Delete($stage)}; "
        + "if(Test-Path -LiteralPath $stage){throw 'STAGE_CLEANUP_FAILED'}; "
        + "Write-Output 'RDCX_CLEANUP_OK'"
    )
    return script


def build_windows_remote_path(path: str) -> str:
    if not re.match(r"^[A-Za-z]:\\", path):
        raise ValueError("invalid Windows remote path")
    return "/" + path.replace("\\", "/")
