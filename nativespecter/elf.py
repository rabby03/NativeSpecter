import os

def inspect_elf(path):
    result = {"path": os.path.abspath(path), "format": "unknown", "architecture": None,
              "bits": None, "endianness": None, "imports": [], "exports": [], "needed_libraries": []}
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError:
        result["error"] = "pyelftools not installed; run pip install '.[elf]'"
        return result
    try:
        with open(path, "rb") as f:
            elf = ELFFile(f)
            result.update({
                "format": "ELF",
                "bits": elf.elfclass,
                "endianness": "little" if elf.little_endian else "big",
                "machine": elf.header["e_machine"],
                "elf_type": str(elf.header["e_type"])
            })
            machine_map = {"EM_AARCH64":"aarch64", "EM_ARM":"arm", "EM_X86_64":"x86_64", "EM_386":"x86"}
            result["architecture"] = machine_map.get(str(elf.header["e_machine"]), str(elf.header["e_machine"]))
            for section in elf.iter_sections():
                if section.name == ".dynsym":
                    for sym in section.iter_symbols():
                        name = sym.name
                        if not name:
                            continue
                        shndx = sym.entry["st_shndx"]
                        if shndx == "SHN_UNDEF":
                            result["imports"].append(name)
                        elif sym.entry["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK"):
                            result["exports"].append(name)
                if section.name == ".dynamic":
                    for tag in section.iter_tags():
                        if tag.entry.d_tag == "DT_NEEDED":
                            result["needed_libraries"].append(tag.needed)
            result["imports"] = sorted(set(result["imports"]))
            result["exports"] = sorted(set(result["exports"]))
            result["needed_libraries"] = sorted(set(result["needed_libraries"]))
    except Exception as exc:
        result["error"] = str(exc)
    return result
