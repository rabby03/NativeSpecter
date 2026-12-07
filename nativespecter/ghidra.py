import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile

from .cache_utils import sha256_file

DEFAULT_GHIDRA_TIMEOUT = 180


def run_ghidra(binary_path, output_json, cache_dir=None, fast=False,
               timeout=DEFAULT_GHIDRA_TIMEOUT):
    ghidra_home = os.environ.get("GHIDRA_HOME")
    if not ghidra_home:
        return None, "GHIDRA_HOME is not set"
    headless = Path(ghidra_home) / "support" / "analyzeHeadless"
    if not headless.is_file():
        return None, f"analyzeHeadless not found: {headless}"

    script_dir = Path(__file__).resolve().parent / "ghidra_scripts"
    output_json = Path(output_json).resolve()
    output_json.parent.mkdir(parents=True, exist_ok=True)
    binary_path = Path(binary_path).resolve()
    cache_dir = Path(cache_dir).resolve() if cache_dir else None
    binary_digest = sha256_file(binary_path) if cache_dir else None
    if cache_dir:
        cache_suffix = ".compact.json" if fast else ".json"
        cached = cache_dir / f"{binary_digest}{cache_suffix}"
        if cached.is_file():
            output_json.write_bytes(cached.read_bytes())
            try:
                with output_json.open(encoding="utf-8") as stream:
                    return json.load(stream), None
            except Exception:
                cached.unlink(missing_ok=True)

    with tempfile.TemporaryDirectory(prefix="nativespecter-ghidra-") as temp:
        project_dir = Path(temp) / "project"
        project_dir.mkdir(parents=True, exist_ok=True)
        # Keep Ghidra's OSGi, logging, and cache state writable and isolated
        # from the user's read-only configuration directory.
        env = os.environ.copy()
        default_java_home = "/home/rabby/jdk-25.0.5.0.3_linux-x64_bin/jdk-25.0.5.0.3"
        if Path(default_java_home).is_dir() and not env.get("JAVA_HOME"):
            env["JAVA_HOME"] = default_java_home
            env["PATH"] = f"{default_java_home}/bin:" + env.get("PATH", "")
        java_user_home = str(Path(temp) / "user-home")
        Path(java_user_home).mkdir(parents=True, exist_ok=True)
        java_tool_options = env.get("JAVA_TOOL_OPTIONS", "").strip()
        user_home_option = f"-Duser.home={java_user_home}"
        headless_awt_option = "-Djava.awt.headless=true"
        env["JAVA_TOOL_OPTIONS"] = (
            f"{java_tool_options} {user_home_option} {headless_awt_option}"
        ).strip()
        # Ghidra 12 requires PyGhidra to execute Python post-scripts. Invoke
        # it from the current Python environment to avoid an interactive
        # package-install prompt from pyghidraRun selecting another Python.
        pyghidra_python = "/home/rabby/miniconda3/envs/py39/bin/python"
        if not Path(pyghidra_python).is_file():
            pyghidra_python = sys.executable
        try:
            probe = subprocess.run(
                [pyghidra_python, "-c", "import pyghidra"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                check=False,
            )
            if probe.returncode != 0:
                raise ImportError("pyghidra is not installed in the selected environment")
            command = [
                pyghidra_python, "-m", "pyghidra.ghidra_launch",
                "--install-dir", ghidra_home,
                "ghidra.app.util.headless.AnalyzeHeadless",
            ]
        except ImportError:
            command = [str(headless)]
        command += [
            str(project_dir), "NativeSpecter",
            "-import", str(binary_path),
            "-scriptPath", str(script_dir),
            "-postScript", "ExportNativeGraph.py", str(output_json),
            "-deleteProject",
        ]
        if fast:
            # Keep symbols and call edges, but do not materialize instruction
            # text, addresses, or source-location arrays in the graph JSON.
            command.insert(-1, "compact")
        try:
            process = subprocess.run(command, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True,
                                     env=env,
                                     timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            output = (exc.stdout or "")[-8000:]
            return None, f"Ghidra timed out after {timeout} seconds\n{output}"
        if process.returncode != 0 or not output_json.exists():
            return None, process.stdout[-8000:]
    if cache_dir and output_json.exists():
        cache_dir.mkdir(parents=True, exist_ok=True)
        cache_suffix = ".compact.json" if fast else ".json"
        cached = cache_dir / f"{binary_digest}{cache_suffix}"
        cached.write_bytes(output_json.read_bytes())
    try:
        with output_json.open(encoding="utf-8") as stream:
            return json.load(stream), None
    except Exception as exc:
        return None, f"Could not parse Ghidra output: {exc}"
