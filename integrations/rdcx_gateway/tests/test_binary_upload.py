from __future__ import annotations

import hashlib
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from integrations.rdcx_gateway.binary_upload import (
    MAX_UPLOAD_BYTES,
    build_posix_cleanup_script,
    build_posix_commit_script,
    build_posix_prepare_script,
    build_windows_cleanup_script,
    build_windows_commit_script,
    build_windows_prepare_script,
    download_openai_file,
    safe_file_parameter_diagnostics,
    validate_destination,
    validate_file_parameter,
)
from integrations.rdcx_gateway.tests.test_gateway import gateway


class FakeResponse:
    def __init__(self, body: bytes, status: int = 200, headers: dict | None = None):
        self.body = body
        self.status = status
        self.headers = headers or {}
        self.offset = 0

    def getheader(self, name: str):
        return self.headers.get(name)

    def read(self, count: int = -1) -> bytes:
        if count < 0:
            count = len(self.body) - self.offset
        chunk = self.body[self.offset : self.offset + count]
        self.offset += len(chunk)
        return chunk


class FakeConnection:
    def __init__(self, response: FakeResponse):
        self.response = response
        self.request_args = None
        self.closed = False

    def request(self, method: str, target: str, headers: dict):
        self.request_args = (method, target, headers)

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


def run_remote_python(command: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        shlex.split(command),
        capture_output=True,
        text=True,
        check=False,
    )


class FileParameterTests(unittest.TestCase):
    def setUp(self):
        self.file_param = {
            "file_id": "file_0123456789abcdef",
            "download_url": "https://files.oaiusercontent.com/file/temporary?sig=test",
            "file_name": "fixture.bin",
            "mime_type": "application/octet-stream",
        }

    def test_valid_file_parameter(self):
        file_id, url, file_name = validate_file_parameter(self.file_param)
        self.assertEqual(file_id, self.file_param["file_id"])
        self.assertEqual(url, self.file_param["download_url"])
        self.assertEqual(file_name, "fixture.bin")

    def test_rejects_non_chatgpt_hosts_and_unsafe_urls(self):
        invalid_urls = (
            "http://files.oaiusercontent.com/file",
            "https://127.0.0.1/file",
            "https://files.oaiusercontent.com.evil.test/file",
            "https://user@files.oaiusercontent.com/file",
            "https://files.oaiusercontent.com:444/file",
            "https://files.oaiusercontent.com/file#fragment",
        )
        for url in invalid_urls:
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_file_parameter({**self.file_param, "download_url": url})

    def test_rejects_invalid_file_id_and_filename(self):
        with self.assertRaises(ValueError):
            validate_file_parameter({**self.file_param, "file_id": "not-a-file-id"})
        with self.assertRaises(ValueError):
            validate_file_parameter({**self.file_param, "file_name": "../secret.bin"})

    def test_download_stream_and_sha256(self):
        body = b"\x00\xffbinary-fixture\x80"
        response = FakeResponse(
            body,
            headers={
                "Content-Length": str(len(body)),
                "Content-Encoding": "identity",
            },
        )
        connection = FakeConnection(response)
        with tempfile.TemporaryDirectory() as directory:
            result = download_openai_file(
                self.file_param,
                directory,
                resolver=lambda _host: ["93.184.216.34"],
                connection_factory=lambda *_args, **_kwargs: connection,
            )
            self.assertEqual(Path(result["local_path"]).read_bytes(), body)
            self.assertEqual(result["size_bytes"], len(body))
            self.assertEqual(result["sha256"], hashlib.sha256(body).hexdigest())
            self.assertEqual(connection.request_args[0], "GET")
            self.assertEqual(connection.request_args[2]["Accept-Encoding"], "identity")
            Path(result["local_path"]).unlink()
        self.assertTrue(connection.closed)

    def test_rejects_private_dns_before_connecting(self):
        called = False

        def connection_factory(*_args, **_kwargs):
            nonlocal called
            called = True
            raise AssertionError("connection must not be opened")

        with tempfile.TemporaryDirectory() as directory, self.assertRaises(PermissionError):
            download_openai_file(
                self.file_param,
                directory,
                resolver=lambda _host: ["127.0.0.1"],
                connection_factory=connection_factory,
            )
        self.assertFalse(called)

    def test_rejects_redirect_without_following_it(self):
        connection = FakeConnection(
            FakeResponse(b"", status=302, headers={"Location": "http://127.0.0.1"})
        )
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(PermissionError):
            download_openai_file(
                self.file_param,
                directory,
                resolver=lambda _host: ["93.184.216.34"],
                connection_factory=lambda *_args, **_kwargs: connection,
            )
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_rejects_content_length_above_limit(self):
        connection = FakeConnection(
            FakeResponse(b"", headers={"Content-Length": str(MAX_UPLOAD_BYTES + 1)})
        )
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                download_openai_file(
                    self.file_param,
                    directory,
                    max_bytes=1024,
                    resolver=lambda _host: ["93.184.216.34"],
                    connection_factory=lambda *_args, **_kwargs: connection,
                )
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_rejects_stream_over_limit_without_content_length(self):
        connection = FakeConnection(FakeResponse(b"x" * 1025))
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                download_openai_file(
                    self.file_param,
                    directory,
                    max_bytes=1024,
                    resolver=lambda _host: ["93.184.216.34"],
                    connection_factory=lambda *_args, **_kwargs: connection,
                )
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_rejects_truncated_content_length(self):
        connection = FakeConnection(FakeResponse(b"short", headers={"Content-Length": "20"}))
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(RuntimeError):
                download_openai_file(
                    self.file_param,
                    directory,
                    resolver=lambda _host: ["93.184.216.34"],
                    connection_factory=lambda *_args, **_kwargs: connection,
                )
            self.assertEqual(list(Path(directory).iterdir()), [])


class DestinationPolicyTests(unittest.TestCase):
    def test_windows_destination_requires_tenant_root(self):
        tenant = {"file_upload_roots": {"win": [r"D:\temp\rdcx-safe"]}}
        root, destination = validate_destination(
            tenant, "win", "cmd", r"D:\temp\rdcx-safe\fixture.bin"
        )
        self.assertEqual(root, r"D:\temp\rdcx-safe")
        self.assertEqual(destination, r"D:\temp\rdcx-safe\fixture.bin")

    def test_windows_traversal_unc_ads_and_outside_root_are_rejected(self):
        tenant = {"file_upload_roots": {"win": [r"D:\temp\rdcx-safe"]}}
        invalid = (
            r"D:\temp\rdcx-safe\..\outside.bin",
            r"D:\temp\outside.bin",
            r"\\server\share\file.bin",
            r"D:\temp\rdcx-safe\file.bin:stream",
            r"D:\temp\rdcx-safe\NUL.txt",
            r"D:\temp\rdcx-safe\file.bin.",
        )
        for path in invalid:
            with self.subTest(path=path), self.assertRaises((ValueError, PermissionError)):
                validate_destination(tenant, "win", "cmd", path)

    def test_posix_destination_requires_tenant_root(self):
        tenant = {"file_upload_roots": {"linux": ["/home/testuser/transfer"]}}
        root, destination = validate_destination(
            tenant, "linux", "posix", "/home/testuser/transfer/fixture.bin"
        )
        self.assertEqual(root, "/home/testuser/transfer")
        self.assertEqual(destination, "/home/testuser/transfer/fixture.bin")

    def test_posix_traversal_and_outside_root_are_rejected(self):
        tenant = {"file_upload_roots": {"linux": ["/home/testuser/transfer"]}}
        for path in (
            "/home/testuser/transfer/../secret",
            "/etc/passwd",
            "/home//testuser/transfer/file",
            "/home/testuser/transfer\\file",
        ):
            with self.subTest(path=path), self.assertRaises((ValueError, PermissionError)):
                validate_destination(tenant, "linux", "posix", path)

    def test_missing_tenant_root_fails_closed(self):
        with self.assertRaises(PermissionError):
            validate_destination({"devices": ["win"]}, "win", "cmd", r"D:\temp\file.bin")

    def test_posix_root_destination_is_not_an_upload_root(self):
        tenant = {"file_upload_roots": {"linux": ["/"]}}
        with self.assertRaises(PermissionError):
            validate_destination(tenant, "linux", "posix", "/tmp/fixture.bin")


class PosixAtomicCommitTests(unittest.TestCase):
    def test_atomic_commit_and_hash_mismatch_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            root.mkdir()
            destination = root / "fixture.bin"
            stage_name = ".rdcx-upload-" + ("a" * 32) + ".part"
            stage = root / stage_name

            prepare = build_posix_prepare_script(str(root), str(destination), stage_name)
            self.assertIn("unsafe directory owner", prepare)
            result = run_remote_python(prepare)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("RDCX_STAGE_READY", result.stdout)
            self.assertEqual(stage.stat().st_mode & 0o777, 0o600)

            payload = b"\x00\xffatomic-test"
            stage.write_bytes(payload)
            expected = hashlib.sha256(payload).hexdigest()
            commit = build_posix_commit_script(
                str(root), str(destination), stage_name, len(payload), expected
            )
            result = run_remote_python(commit)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"RDCX_COMMIT_OK:{len(payload)}:{expected}", result.stdout)
            self.assertEqual(destination.read_bytes(), payload)
            self.assertFalse(stage.exists())

            bad_stage_name = ".rdcx-upload-" + ("b" * 32) + ".part"
            bad_prepare = run_remote_python(
                build_posix_prepare_script(str(root), str(root / "bad.bin"), bad_stage_name)
            )
            self.assertEqual(bad_prepare.returncode, 0, bad_prepare.stderr)
            bad_stage = root / bad_stage_name
            bad_stage.write_bytes(b"wrong bytes")
            bad_commit = run_remote_python(
                build_posix_commit_script(
                    str(root),
                    str(root / "bad.bin"),
                    bad_stage_name,
                    11,
                    hashlib.sha256(b"expected").hexdigest(),
                )
            )
            self.assertNotEqual(bad_commit.returncode, 0)
            self.assertIn("SHA256_MISMATCH", bad_commit.stderr)
            cleanup = run_remote_python(
                build_posix_cleanup_script(str(root), str(root / "bad.bin"), bad_stage_name)
            )
            self.assertEqual(cleanup.returncode, 0, cleanup.stderr)
            self.assertIn("RDCX_CLEANUP_OK", cleanup.stdout)
            self.assertFalse(bad_stage.exists())
            self.assertFalse((root / "bad.bin").exists())

    def test_refuses_symlink_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            outside = Path(directory) / "outside"
            root.mkdir()
            outside.mkdir()
            (root / "link").symlink_to(outside, target_is_directory=True)
            destination = root / "link" / "fixture.bin"
            stage_name = ".rdcx-upload-" + ("c" * 32) + ".part"
            command = build_posix_prepare_script(str(root), str(destination), stage_name)
            result = run_remote_python(command)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((outside / stage_name).exists())

    def test_refuses_existing_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            root.mkdir()
            destination = root / "exists.bin"
            destination.write_bytes(b"old")
            stage_name = ".rdcx-upload-" + ("d" * 32) + ".part"
            result = run_remote_python(
                build_posix_prepare_script(str(root), str(destination), stage_name)
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((root / stage_name).exists())


class WindowsScriptTests(unittest.TestCase):
    def test_windows_scripts_check_reparse_acl_hash_and_atomic_move(self):
        root = r"D:\temp\rdcx-safe"
        destination = root + r"\fixture.bin"
        stage = root + r"\.rdcx-upload-" + ("e" * 32) + ".part"
        prepare = build_windows_prepare_script(root, destination, stage)
        commit = build_windows_commit_script(
            root, destination, stage, 12, hashlib.sha256(b"fixture-data").hexdigest()
        )
        cleanup = build_windows_cleanup_script(root, destination, stage)
        self.assertIn("ReparsePoint", prepare)
        self.assertIn("UNTRUSTED_DIRECTORY_OWNER", prepare)
        self.assertIn("UNTRUSTED_DIRECTORY_WRITE_ACCESS", prepare)
        self.assertIn("CreateNew", prepare)
        self.assertIn("[IO.File]::Move($s,$d)", commit)
        self.assertIn("SHA256", commit)
        self.assertIn("RDCX_CLEANUP_OK", cleanup)
        self.assertLess(len("cmd.exe /d /s /c " + gateway._powershell_encoded(prepare)), 8191)
        self.assertLess(len("cmd.exe /d /s /c " + gateway._powershell_encoded(commit)), 8191)
        self.assertLess(len("cmd.exe /d /s /c " + gateway._powershell_encoded(cleanup)), 8191)


class GatewayUploadTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.device = {
            "backend_type": "relay-ssh",
            "shell_kind": "posix",
            "capabilities": ["files"],
        }
        self.tenant = {
            "devices": ["test-linux"],
            "file_upload_roots": {"test-linux": ["/tmp/rdcx-upload-test"]},
        }
        self.registry = {"devices": {"test-linux": self.device}}
        self.patches = [
            patch.object(
                gateway,
                "_principal",
                new=AsyncMock(return_value=("client", "tenant", self.tenant)),
            ),
            patch.object(gateway, "_registry", return_value=self.registry),
            patch.object(gateway, "_audit"),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def _file(self):
        return gateway.OpenAIFileParam(
            file_id="file_0123456789abcdef",
            download_url="https://files.oaiusercontent.com/file?sig=test",
            file_name="fixture.bin",
            mime_type="application/octet-stream",
        )

    async def test_foreign_tenant_denied_before_download_or_backend(self):
        self.tenant["devices"] = []
        with (
            patch.object(gateway, "download_openai_file") as download,
            patch.object(gateway, "_backend_call", new=AsyncMock()) as backend,
            self.assertRaises(PermissionError),
        ):
            await gateway.upload_file("test-linux", self._file(), "/tmp/rdcx-upload-test/file.bin")
        download.assert_not_called()
        backend.assert_not_awaited()

    async def test_traversal_denied_before_download_or_backend(self):
        with (
            patch.object(gateway, "download_openai_file") as download,
            patch.object(gateway, "_backend_call", new=AsyncMock()) as backend,
            self.assertRaises((ValueError, PermissionError)),
        ):
            await gateway.upload_file(
                "test-linux",
                self._file(),
                "/tmp/rdcx-upload-test/../secret.bin",
            )
        download.assert_not_called()
        backend.assert_not_awaited()

    async def test_upload_uses_sftp_and_verified_commit(self):
        payload = b"\x00\xfflibrary-probe"
        digest = hashlib.sha256(payload).hexdigest()
        calls = []
        with tempfile.TemporaryDirectory() as directory:
            local = Path(directory) / "fixture.bin"
            local.write_bytes(payload)

            def fake_download(*_args, **_kwargs):
                return {
                    "local_path": str(local),
                    "size_bytes": len(payload),
                    "sha256": digest,
                    "file_name": "fixture.bin",
                }

            async def fake_backend(_device, tool, arguments):
                calls.append((tool, arguments))
                if tool == "shell_exec" and len([c for c in calls if c[0] == "shell_exec"]) == 1:
                    return "[exit 0]\nRDCX_STAGE_READY"
                if tool == "ssh_upload":
                    self.assertEqual(Path(arguments["local_path"]).read_bytes(), payload)
                    self.assertTrue(arguments["remote_path"].startswith("/tmp/rdcx-upload-test/"))
                    self.assertIn(".rdcx-upload-", arguments["remote_path"])
                    return "[exit 0]\ntransfer completed"
                if tool == "shell_exec":
                    return f"[exit 0]\nRDCX_COMMIT_OK:{len(payload)}:{digest}"
                raise AssertionError(tool)

            with (
                patch.object(gateway, "SPOOL_DIR", Path(directory)),
                patch.object(gateway, "download_openai_file", side_effect=fake_download),
                patch.object(gateway, "_backend_call", new=fake_backend),
            ):
                result = await gateway.upload_file(
                    "test-linux", self._file(), "/tmp/rdcx-upload-test/fixture.bin"
                )
            self.assertEqual(result["status"], "COMPLETED")
            self.assertEqual(result["sha256"], digest)
            self.assertEqual(
                [item[0] for item in calls],
                ["shell_exec", "ssh_upload", "shell_exec"],
            )
            self.assertFalse(local.exists())

    async def test_sha_mismatch_runs_verified_cleanup_and_does_not_retry(self):
        payload = b"correct bytes"
        digest = hashlib.sha256(payload).hexdigest()
        calls = []
        with tempfile.TemporaryDirectory() as directory:
            local = Path(directory) / "fixture.bin"
            local.write_bytes(payload)

            def fake_download(*_args, **_kwargs):
                return {
                    "local_path": str(local),
                    "size_bytes": len(payload),
                    "sha256": digest,
                    "file_name": "fixture.bin",
                }

            async def fake_backend(_device, tool, _arguments):
                calls.append(tool)
                if tool == "shell_exec" and calls.count("shell_exec") == 1:
                    return "[exit 0]\nRDCX_STAGE_READY"
                if tool == "ssh_upload":
                    return "[exit 0]\n"
                if tool == "shell_exec" and calls.count("shell_exec") == 2:
                    return "[exit 1]\nSHA256_MISMATCH"
                if tool == "shell_exec" and calls.count("shell_exec") == 3:
                    return "[exit 0]\nRDCX_CLEANUP_OK"
                raise AssertionError(tool)

            with (
                patch.object(gateway, "SPOOL_DIR", Path(directory)),
                patch.object(gateway, "download_openai_file", side_effect=fake_download),
                patch.object(gateway, "_backend_call", new=fake_backend),
                self.assertRaisesRegex(RuntimeError, "cleanup was verified"),
            ):
                await gateway.upload_file(
                    "test-linux", self._file(), "/tmp/rdcx-upload-test/fixture.bin"
                )
            self.assertEqual(calls, ["shell_exec", "ssh_upload", "shell_exec", "shell_exec"])
            self.assertFalse(local.exists())

    async def test_cleanup_failure_is_reported(self):
        payload = b"data"
        digest = hashlib.sha256(payload).hexdigest()
        calls = []
        with tempfile.TemporaryDirectory() as directory:
            local = Path(directory) / "fixture.bin"
            local.write_bytes(payload)

            def fake_download(*_args, **_kwargs):
                return {
                    "local_path": str(local),
                    "size_bytes": len(payload),
                    "sha256": digest,
                    "file_name": "fixture.bin",
                }

            async def fake_backend(_device, tool, _arguments):
                calls.append(tool)
                if tool == "shell_exec" and calls.count("shell_exec") == 1:
                    return "[exit 0]\nRDCX_STAGE_READY"
                if tool == "ssh_upload":
                    return "[exit 0]\n"
                if tool == "shell_exec" and calls.count("shell_exec") == 2:
                    return "[exit 1]\nSHA256_MISMATCH"
                if tool == "shell_exec" and calls.count("shell_exec") == 3:
                    return "[DENIED]\ncleanup refused"
                raise AssertionError(tool)

            with (
                patch.object(gateway, "SPOOL_DIR", Path(directory)),
                patch.object(gateway, "download_openai_file", side_effect=fake_download),
                patch.object(gateway, "_backend_call", new=fake_backend),
                self.assertRaisesRegex(RuntimeError, "cleanup is unconfirmed"),
            ):
                await gateway.upload_file(
                    "test-linux", self._file(), "/tmp/rdcx-upload-test/fixture.bin"
                )
            self.assertEqual(calls, ["shell_exec", "ssh_upload", "shell_exec", "shell_exec"])
            self.assertFalse(local.exists())

    async def test_mcp_descriptor_declares_openai_file_params(self):
        tools = await gateway.mcp.list_tools()
        tool = next(item for item in tools if item.name == "upload_file")
        self.assertEqual(tool.meta["openai/fileParams"], ["file"])
        self.assertEqual(set(tool.input_schema["required"]), {"device_id", "file"})
        self.assertIn("path", tool.input_schema["properties"])
        self.assertNotIn("path", tool.input_schema["required"])
        file_ref = tool.input_schema["properties"]["file"]["$ref"]
        self.assertTrue(file_ref.startswith("#/$defs/"))
        file_schema = tool.input_schema["$defs"][file_ref.rsplit("/", 1)[1]]
        self.assertEqual(
            set(file_schema["properties"]),
            {"download_url", "file_id", "mime_type", "file_name"},
        )
        self.assertEqual(set(file_schema["required"]), {"download_url", "file_id"})


class FileParameterDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.file_param = {
            "file_id": "file_0123456789abcdef",
            "download_url": "https://files.oaiusercontent.com/file/temporary?sig=test",
            "file_name": "fixture.bin",
            "mime_type": "application/octet-stream",
        }

    def test_safe_diagnostics_report_id_shape_and_allowlisted_host(self):
        diagnostics = safe_file_parameter_diagnostics(self.file_param)
        self.assertTrue(diagnostics["file_id_present"])
        self.assertEqual(diagnostics["file_id_type"], "string")
        self.assertEqual(diagnostics["file_id_prefix_class"], "file_")
        self.assertTrue(diagnostics["file_id_format_valid"])
        self.assertTrue(diagnostics["download_url_present"])
        self.assertTrue(diagnostics["download_url_https"])
        self.assertTrue(diagnostics["download_url_host_allowed"])
        self.assertTrue(diagnostics["download_url_port_allowed"])
        rendered = repr(diagnostics)
        self.assertNotIn(self.file_param["file_id"], rendered)
        self.assertNotIn(self.file_param["download_url"], rendered)

    def test_invalid_id_error_reports_safe_shape_only(self):
        invalid_id = "not-a-file-id"
        param = {**self.file_param, "file_id": invalid_id}
        with self.assertRaises(ValueError) as caught:
            validate_file_parameter(param)
        message = str(caught.exception)
        self.assertIn("file_id_format_valid': False", message)
        self.assertIn("download_url_host_allowed': True", message)
        self.assertNotIn(invalid_id, message)
        self.assertNotIn(param["download_url"], message)

    def test_disallowed_host_is_reported_without_url_or_token(self):
        url = "https://example.invalid/download?token=do-not-log"
        param = {**self.file_param, "download_url": url}
        with self.assertRaises(ValueError) as caught:
            validate_file_parameter(param)
        message = str(caught.exception)
        self.assertIn("file_id_format_valid': True", message)
        self.assertIn("download_url_host_allowed': False", message)
        self.assertNotIn(url, message)
        self.assertNotIn("do-not-log", message)


class DefaultUploadDestinationTests(unittest.IsolatedAsyncioTestCase):
    async def test_windows_documents_default(self):
        result = "[exit 0]\nRDCX_DEFAULT_DIR:D:\\Documents"
        with patch.object(gateway, "_backend_call", new=AsyncMock(return_value=result)) as backend:
            root, destination = await gateway._upload_destination(
                {"powershell_path": "powershell.exe"}, {}, "win", "cmd", None, "fixture.bin"
            )
        self.assertEqual(root, r"D:\Documents")
        self.assertEqual(destination, r"D:\Documents\fixture.bin")
        backend.assert_awaited_once()

    async def test_empty_path_uses_windows_documents_default(self):
        result = "[exit 0]\nRDCX_DEFAULT_DIR:D:\\Documents"
        with patch.object(gateway, "_backend_call", new=AsyncMock(return_value=result)) as backend:
            root, destination = await gateway._upload_destination(
                {"powershell_path": "powershell.exe"}, {}, "win", "cmd", "", "fixture.bin"
            )
        self.assertEqual(root, r"D:\Documents")
        self.assertEqual(destination, r"D:\Documents\fixture.bin")
        backend.assert_awaited_once()

    async def test_posix_default_uses_home_directory(self):
        result = "[exit 0]\nRDCX_DEFAULT_DIR:/home/testuser"
        with patch.object(gateway, "_backend_call", new=AsyncMock(return_value=result)) as backend:
            root, destination = await gateway._upload_destination(
                {}, {}, "linux", "posix", None, "fixture.bin"
            )
        self.assertEqual(root, "/home/testuser")
        self.assertEqual(destination, "/home/testuser/fixture.bin")
        backend.assert_awaited_once()

    async def test_explicit_file_path_is_used_without_remote_resolution(self):
        with patch.object(gateway, "_backend_call", new=AsyncMock()) as backend:
            root, destination = await gateway._upload_destination(
                {}, {}, "win", "cmd", r"D:\Documents\explicit.bin", "fixture.bin"
            )
        self.assertEqual(root, r"D:\Documents")
        self.assertEqual(destination, r"D:\Documents\explicit.bin")
        backend.assert_not_awaited()

    async def test_trailing_separator_appends_original_filename(self):
        with patch.object(gateway, "_backend_call", new=AsyncMock()) as backend:
            root, destination = await gateway._upload_destination(
                {}, {}, "win", "cmd", "D:\\Uploads\\", "fixture.bin"
            )
        self.assertEqual(root, r"D:\Uploads")
        self.assertEqual(destination, r"D:\Uploads\fixture.bin")
        backend.assert_not_awaited()

    async def test_explicit_tenant_root_remains_enforced(self):
        tenant = {"file_upload_roots": {"win": [r"D:\Allowed"]}}
        with (
            patch.object(gateway, "_backend_call", new=AsyncMock()) as backend,
            self.assertRaises(PermissionError),
        ):
            await gateway._upload_destination(
                {}, tenant, "win", "cmd", r"D:\Documents\fixture.bin", "fixture.bin"
            )
        backend.assert_not_awaited()

    async def test_default_resolution_failure_is_explicit(self):
        with (
            patch.object(
                gateway,
                "_backend_call",
                new=AsyncMock(return_value="[exit 1]\nDOCUMENTS_UNAVAILABLE"),
            ),
            self.assertRaisesRegex(
                RuntimeError, "default upload directory could not be resolved"
            ),
        ):
            await gateway._upload_destination(
                {"powershell_path": "powershell.exe"}, {}, "win", "cmd", None, "fixture.bin"
            )


if __name__ == "__main__":
    unittest.main()
