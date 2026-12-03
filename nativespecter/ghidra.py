import json
import os
import subprocess
from pathlib import Path
import tempfile

def run_ghidra(binary_path, output_json):
    ghidra_home = os.environ.get("GHIDRA_HOME")
    if not ghidra_home:
        return None, "GHIDRA_HOME is not set"
    headless = Path(ghidra_home) / "support" / "analyzeHeadless"
    if not headless.is_file():
        return None, f"analyzeHeadless not found: {headless}"

    script_dir = Path(__file__).resolve().parent / "ghidra_scripts"
    output_json = Path(output_json).resolve()
    output_json.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="nativespecter-ghidra-") as temp:
        project_dir = Path(temp) / "project"
        project_dir.mkdir(parents=True, exist_ok=True)
        command = [
            str(headless), str(project_dir), "NativeSpecter",
            "-import", str(Path(binary_path).resolve()),
            "-scriptPath", str(script_dir),
            "-postScript", "ExportNativeGraph.py", str(output_json),
            "-deleteProject",
        ]
        try:
            process = subprocess.run(command, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True,
                                     timeout=180)
        except subprocess.TimeoutExpired as exc:
            output = (exc.stdout or "")[-8000:]
            return None, f"Ghidra timed out after 180 seconds\n{output}"
        if process.returncode != 0 or not output_json.exists():
            return None, process.stdout[-8000:]
    try:
        with output_json.open(encoding="utf-8") as stream:
            return json.load(stream), None
    except Exception as exc:
        return None, f"Could not parse Ghidra output: {exc}"
