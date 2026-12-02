from pathlib import Path

MACHINE_MAP = {
    "EM_ARM": "arm",
    "EM_AARCH64": "aarch64",
    "EM_386": "x86",
    "EM_X86_64": "x86_64",
}

def inspect_elf(path):
    path = Path(path)
    result = {
        "path": str(path.resolve()), "format": "unknown", "architecture": None,
        "bits": None, "endianness": None, "machine": None, "elf_type": None,
        "imports": [], "exports": [], "needed_libraries": [], "error": None
    }
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError:
        result["error"] = "pyelftools is not installed; run: pip install '.[elf]'"
        return result

    try:
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            machine = str(elf.header["e_machine"])
            result.update({
                "format": "ELF",
                "architecture": MACHINE_MAP.get(machine, machine),
                "machine": machine,
                "bits": elf.elfclass,
                "endianness": "little" if elf.little_endian else "big",
                "elf_type": str(elf.header["e_type"]),
            })
            for section in elf.iter_sections():
                if section.name == ".dynsym":
                    for symbol in section.iter_symbols():
                        name = symbol.name
                        if not name:
                            continue
                        if symbol.entry["st_shndx"] == "SHN_UNDEF":
                            result["imports"].append(name)
                        elif symbol.entry["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK"):
                            result["exports"].append(name)
                elif section.name == ".dynamic":
                    for tag in section.iter_tags():
                        if tag.entry.d_tag == "DT_NEEDED":
                            result["needed_libraries"].append(tag.needed)
            for key in ("imports", "exports", "needed_libraries"):
                result[key] = sorted(set(result[key]))
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result
