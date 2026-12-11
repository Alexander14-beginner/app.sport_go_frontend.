# SPDX-License-Identifier: GPL-2.0-or-later

import argparse
import hashlib
import plistlib
import shutil
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile

import lief


BASE_SHA256 = "c15d8135aad2e93c397937fca03adb19c67a17e72ffbc9d1d44f7c1d3a0a43d7"
APP = "Payload/Andarium.app"
RUNTIME = "KRuntime_Android_6_18_4K"
FRAMEWORK = f"{APP}/Frameworks/{RUNTIME}.framework"
RUNTIME_ENTRY = f"{FRAMEWORK}/{RUNTIME}"
INFO_ENTRY = f"{APP}/Info.plist"
INSTALL_NAME = f"@rpath/{RUNTIME}.framework/{RUNTIME}"
RUNTIME_API = "_kernarium_runtime_get_api_v28"


def sha256_file(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def inspect_macho(path):
    image = lief.MachO.parse(str(path))
    if image is None or len(image) != 1:
        raise ValueError(f"Expected a single device slice in {path.name}")
    binary = image.at(0)
    if binary.header.cpu_type != lief.MachO.Header.CPU_TYPE.ARM64:
        raise ValueError(f"Expected arm64 in {path.name}")
    if binary.header.file_type != lief.MachO.Header.FILE_TYPE.DYLIB:
        raise ValueError(f"Expected a framework dylib in {path.name}")
    if (binary.build_version.platform != lief.MachO.BuildVersion.PLATFORMS.IOS
            or list(binary.build_version.minos) != [26, 0, 0]):
        raise ValueError(f"Unexpected iOS device deployment target in {path.name}")
    identifies = lief.MachO.LoadCommand.TYPE.ID_DYLIB
    install_names = [library.name for library in binary.libraries if library.command == identifies]
    if install_names != [INSTALL_NAME]:
        raise ValueError(f"Unexpected framework install name in {path.name}")
    if RUNTIME_API not in {symbol.name for symbol in binary.exported_symbols}:
        raise ValueError(f"The runtime no longer exports {RUNTIME_API}")
    return {library.name for library in binary.libraries if library.name.startswith("@rpath/")}


def package(base, artifact, output):
    if sha256_file(base) != BASE_SHA256:
        raise ValueError("The base IPA does not match Andarium 1.2 (19) from the official release")
    if output.exists():
        raise FileExistsError(output)
    if artifact.is_dir():
        runtime = (artifact / RUNTIME).read_bytes()
        receipt = (artifact / "SHA256SUMS").read_text(encoding="ascii").split()
    else:
        with ZipFile(artifact) as built:
            runtime = built.read(RUNTIME)
            receipt = built.read("SHA256SUMS").decode("ascii").split()
    digest = hashlib.sha256(runtime).hexdigest()
    if receipt != [digest, RUNTIME]:
        raise ValueError("The runtime does not match the build's checksum")

    with ZipFile(base) as original:
        stock = original.read(RUNTIME_ENTRY)
        info = plistlib.loads(original.read(INFO_ENTRY))
        if info.get("CFBundleIdentifier") != "com.imxieyi.andarium" or info.get("CFBundleVersion") != "19":
            raise ValueError("Unexpected application bundle ID or build number")
        signatures = {
            name for name in original.namelist()
            if name.startswith((f"{APP}/_CodeSignature/", f"{FRAMEWORK}/_CodeSignature/"))
            or name == f"{APP}/embedded.mobileprovision"
        }
        replacement = {RUNTIME_ENTRY, INFO_ENTRY}
        expected = {
            item.filename: (item.CRC, item.file_size) for item in original.infolist()
            if item.filename not in signatures | replacement
        }
        runtime_info, bundle_info = (original.getinfo(name) for name in (RUNTIME_ENTRY, INFO_ENTRY))
    if runtime == stock:
        raise ValueError("The build output contains the original runtime")

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        scratch = Path(temp)
        first, second = scratch / "upstream.dylib", scratch / "patched.dylib"
        first.write_bytes(stock)
        second.write_bytes(runtime)
        if inspect_macho(first) != inspect_macho(second):
            raise ValueError("The patched runtime requires a different set of embedded frameworks")

        assembled = scratch / output.name
        shutil.copyfile(base, assembled)
        subprocess.run(["zip", "-q", "-d", str(assembled), *sorted(signatures | replacement)], check=True)
        info["CFBundleVersion"] = "20"
        with ZipFile(assembled, "a") as ipa:
            ipa.writestr(runtime_info, runtime)
            ipa.writestr(bundle_info, plistlib.dumps(info))
        with ZipFile(assembled) as ipa:
            if len(ipa.namelist()) != len(expected) + len(replacement):
                raise ValueError("Unexpected ZIP member count")
            actual = {
                item.filename: (item.CRC, item.file_size) for item in ipa.infolist()
                if item.filename not in replacement
            }
            if actual != expected or hashlib.sha256(ipa.read(RUNTIME_ENTRY)).hexdigest() != digest:
                raise ValueError("The assembled IPA failed bundle integrity verification")
            damaged = ipa.testzip()
            if damaged is not None:
                raise ValueError(f"IPA CRC failed on {damaged}")
        assembled.replace(output)
    print(f"Runtime SHA-256 {digest}")
    print(f"IPA SHA-256 {sha256_file(output)}")


def main():
    parser = argparse.ArgumentParser(description="Package the patched Andarium device runtime in the official app")
    parser.add_argument("base", type=Path)
    parser.add_argument("runtime_artifact", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    package(args.base.resolve(), args.runtime_artifact.resolve(), args.output.resolve())


if __name__ == "__main__":
    main()
