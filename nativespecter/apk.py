from pathlib import Path
import zipfile
import shutil

def extract_native_libraries(apk_path, output_dir):
    output_dir = Path(output_dir)
    extracted = []
    with zipfile.ZipFile(apk_path) as archive:
        for member in archive.namelist():
            if not (member.startswith("lib/") and member.endswith(".so")):
                continue
            parts = Path(member).parts
            if len(parts) < 3:
                continue
            abi, filename = parts[-2], parts[-1]
            target = output_dir / "extracted" / abi / filename
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            extracted.append(str(target))
    return extracted
