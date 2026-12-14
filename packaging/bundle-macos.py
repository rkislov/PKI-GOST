#!/usr/bin/env python3
"""Bundle the Quartz GTK runtime from the local Homebrew installation."""
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile


def output(*args):
    return subprocess.check_output(args, text=True)


def call(*args):
    subprocess.run(args, check=True)


def library_info(path):
    identity = output("otool", "-D", path).splitlines()[1:]
    dependencies = [
        line.strip().rsplit(" (compatibility version ", 1)[0]
        for line in output("otool", "-L", path).splitlines()[1:]
    ]
    metadata = output("otool", "-l", path)
    rpaths = re.findall(r"cmd LC_RPATH\s+cmdsize \d+\s+path (.*?) \(offset", metadata)
    minimum = re.findall(r"\bminos (\d+(?:\.\d+)*)", metadata)
    minimum += re.findall(r"cmd LC_VERSION_MIN_MACOSX\s+cmdsize \d+\s+version (\d+(?:\.\d+)*)", metadata)
    return (identity[0] if identity else None), dependencies, rpaths, minimum


def system_library(path):
    return path.startswith(("/usr/lib/", "/System/Library/"))


def resolve_dependency(reference, source, rpaths, brew):
    if reference.startswith("@loader_path/"):
        return source.parent / reference[len("@loader_path/"):]
    if reference.startswith("@rpath/"):
        relative = reference[len("@rpath/"):]
        for directory in [p.replace("@loader_path", str(source.parent)) for p in rpaths] + [str(brew / "lib")]:
            candidate = Path(directory) / relative
            if candidate.is_file():
                return candidate
        raise RuntimeError(f"unable to locate {reference} for {source}")
    return Path(reference)


def copy_libraries(brew, frameworks, notices):
    pending = [brew / "opt/gtk+3/lib/libgtk-3.0.dylib"]
    copied = {}
    packages = set()
    versions = []
    while pending:
        original = pending.pop()
        source = original.resolve(strict=True)
        name = original.name
        if name in copied:
            if copied[name] != source:
                raise RuntimeError(f"two dependencies with the name {name}")
            continue
        if not source.is_relative_to(brew):
            raise RuntimeError(f"dependency outside the Homebrew prefix: {source}")
        copied[name] = source
        target = frameworks / name
        shutil.copyfile(source, target)
        target.chmod(0o755)
        identity, dependencies, rpaths, minimum = library_info(source)
        versions += minimum
        args = []
        if identity:
            args += ["-id", f"@loader_path/{name}"]
        for reference in dependencies:
            if reference == identity or system_library(reference):
                continue
            dependency = resolve_dependency(reference, source, rpaths, brew)
            pending.append(dependency)
            args += ["-change", reference, f"@loader_path/{dependency.name}"]
        for rpath in rpaths:
            if rpath.startswith(str(brew)):
                args += ["-delete_rpath", rpath]
        if args:
            call("install_name_tool", *args, target)
        for parent in source.parents:
            if parent.parent.parent == brew / "Cellar":
                packages.add(parent)
                break

    manifest = []
    for package in sorted(packages):
        name = package.parent.name
        notice_dir = notices / name
        notice_dir.mkdir()
        for files in [package, package / "share" / "doc" / name]:
            if not files.is_dir():
                continue
            for file in files.iterdir():
                if file.is_file() and re.match(r"^(COPYING|COPYRIGHT|LICENSE|LICENCE|NOTICE)", file.name, re.I):
                    shutil.copyfile(file, notice_dir / file.name)
        if (package / "sbom.spdx.json").is_file():
            shutil.copyfile(package / "sbom.spdx.json", notice_dir / "sbom.spdx.json")
        manifest.append(f"{name} {package.name} — https://formulae.brew.sh/formula/{name}")
    (notices / "GTK-dependencies.txt").write_text("\n".join(manifest) + "\n", encoding="utf-8")
    return versions


def prepare_resources(brew, resources):
    share = resources / "share"
    schemas = share / "glib-2.0/schemas"
    schemas.mkdir(parents=True)
    for formula in ("gtk+3", "gsettings-desktop-schemas"):
        origin = brew / "opt" / formula / "share/glib-2.0/schemas"
        for schema in origin.glob("*.xml"):
            shutil.copyfile(schema, schemas / schema.name)
    call(brew / "bin/glib-compile-schemas", "--strict", schemas)
    mime = share / "mime"
    mime.mkdir()
    for name in ("mime.cache", "globs", "globs2", "types", "aliases", "subclasses"):
        shutil.copyfile(brew / "share/mime" / name, mime / name)
    icon_dir = share / "icons/hicolor"
    icon_dir.mkdir(parents=True)
    shutil.copyfile(brew / "share/icons/hicolor/index.theme", icon_dir / "index.theme")
    (resources / "fonts.conf").write_text(
        '<?xml version="1.0"?><!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">\n'
        '<fontconfig><dir>/System/Library/Fonts</dir><dir>/Library/Fonts</dir>'
        '<dir>~/Library/Fonts</dir><cachedir prefix="xdg">fontconfig</cachedir></fontconfig>\n',
        encoding="utf-8",
    )


def build_icon(master, resources):
    with tempfile.TemporaryDirectory() as work:
        iconset = Path(work) / "AppIcon.iconset"
        iconset.mkdir()
        for size in (16, 32, 128, 256, 512):
            for scale, suffix in ((1, ""), (2, "@2x")):
                pixels = str(size * scale)
                call("sips", "-z", pixels, pixels, master, "--out", iconset / f"icon_{size}x{size}{suffix}.png")
        call("iconutil", "-c", "icns", "-o", resources / "AppIcon.icns", iconset)


def main():
    brew, contents, binary, version, icon = Path(sys.argv[1]).resolve(), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], Path(sys.argv[5])
    frameworks = contents / "Frameworks"
    resources = contents / "Resources"
    notices = resources / "Licenses"
    frameworks.mkdir()
    notices.mkdir(parents=True, exist_ok=True)
    versions = copy_libraries(brew, frameworks, notices)
    versions += library_info(binary)[3]
    minimum = max(versions, key=lambda version: tuple(int(part) for part in version.split(".")))
    prepare_resources(brew, resources)
    build_icon(icon, resources)
    with (contents / "Info.plist").open("wb") as file:
        plistlib.dump({
            "CFBundleIdentifier": "org.cus-gost.desktop",
            "CFBundleExecutable": "cus-gost",
            "CFBundleName": "ЦУС-ГОСТ",
            "CFBundleDisplayName": "ЦУС-ГОСТ",
            "CFBundlePackageType": "APPL",
            "CFBundleIconFile": "AppIcon.icns",
            "CFBundleShortVersionString": version,
            "CFBundleVersion": version,
            "CFBundleDevelopmentRegion": "ru",
            "LSMinimumSystemVersion": minimum,
            "NSHighResolutionCapable": True,
        }, file)
    print(f"macOS minimum deployment version: {minimum}")


if __name__ == "__main__":
    main()
