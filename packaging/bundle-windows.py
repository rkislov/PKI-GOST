#!/usr/bin/env python3
"""Stage the MSYS2 UCRT64 GTK runtime and record the matching source archives."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tarfile

MIRROR = "https://repo.msys2.org/mingw"
PREFIX = "mingw-w64-ucrt-x86_64-"


def download(url, path, digest=None):
    if path.exists() and (not digest or sha(path) == digest):
        return
    temporary = path.with_suffix(path.suffix + ".part")
    subprocess.run(["curl", "-fLsS", "--retry", "2", "--max-time", "180", url, "-o", str(temporary)], check=True)
    if digest and sha(temporary) != digest:
        temporary.unlink()
        raise ValueError(f"Bad checksum for {url}")
    temporary.replace(path)


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def read_db(db):
    result = {}
    with tarfile.open(db) as archive:
        for member in archive:
            if not member.name.endswith("/desc"):
                continue
            content = archive.extractfile(member).read().decode()
            fields = {}
            for section in content.strip().split("\n\n"):
                key, *lines = section.splitlines()
                fields[key.strip("%")] = lines
            result[fields["NAME"][0]] = fields
    return result


def dependencies(db, targets):
    chosen = set()
    providers = {}
    for name, entry in sorted(db.items(), key=lambda item: ("gcc-libs" not in item[0], item[0])):
        for provide in entry.get("PROVIDES", []):
            providers.setdefault(re.split(r"[<=>]", provide)[0], name)
    while targets:
        name = re.split(r"[<=>]", targets.pop())[0]
        if name not in db:
            name = providers[name]
        if name in chosen:
            continue
        chosen.add(name)
        targets.extend(db[name].get("DEPENDS", []))
    return sorted(chosen)


def copy_runtime(package, name, runtime, license_dir):
    count = 0
    runner = subprocess.Popen(["zstd", "-dc", str(package)], stdout=subprocess.PIPE)
    assert runner.stdout
    with tarfile.open(fileobj=runner.stdout, mode="r|") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            if not member.isfile() or path.parts[:1] != ("ucrt64",) or ".." in path.parts:
                continue
            rel = PurePosixPath(*path.parts[1:])
            if rel.parts[:2] == ("share", "licenses"):
                target = license_dir / name / rel.name
            elif (
                rel.parts[:1] == ("bin",) and rel.suffix.lower() == ".dll"
                or rel.parts[:1] == ("bin",) and rel.name in ("gdk-pixbuf-query-loaders.exe", "glib-compile-schemas.exe")
                or rel.parts[:2] in (
                    ("share", "icons"), ("share", "mime"), ("share", "glib-2.0"),
                    ("share", "themes"), ("etc", "fonts"),
                )
                or rel.parts[:2] == ("lib", "gdk-pixbuf-2.0") and rel.suffix.lower() == ".dll"
            ):
                target = runtime.joinpath(*rel.parts)
                count += 1
            else:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
    if runner.wait() != 0:
        raise RuntimeError(f"Could not decompress {package}")
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--sources", type=Path, help="directory for exact upstream source tarballs")
    parser.add_argument("--lock", type=Path, help="rebuild using this exact previously generated runtime manifest")
    args = parser.parse_args()
    args.cache.mkdir(parents=True, exist_ok=True)
    args.runtime.mkdir(parents=True, exist_ok=True)
    if args.lock:
        entries = json.loads(args.lock.read_text())
    else:
        dbpath = args.cache / "ucrt64.db"
        download(f"{MIRROR}/ucrt64/ucrt64.db", dbpath)
        db = read_db(dbpath)
        entries = []
        for name in dependencies(db, [PREFIX + "gtk3"]):
            fields = db[name]
            archive = fields["FILENAME"][0]
            source = fields["BASE"][0] + "-" + fields["VERSION"][0].split(":")[-1] + ".src.tar.zst"
            entries.append({
                "name": name, "version": fields["VERSION"][0],
                "archive": archive, "sha256": fields["SHA256SUM"][0],
                "license": ", ".join(fields.get("LICENSE", [])),
                "binary_url": f"{MIRROR}/ucrt64/{archive}",
                "source_url": f"{MIRROR}/sources/{source}",
            })

    def retrieve(entry):
        binary = args.cache / entry["archive"]
        download(entry["binary_url"], binary, entry["sha256"])
        return binary

    with ThreadPoolExecutor(max_workers=8) as pool:
        packages = list(pool.map(retrieve, entries))
    notice = args.runtime.parent / "Licenses" / "MSYS2"
    notice.mkdir(parents=True, exist_ok=True)
    used = []
    for entry, package in zip(entries, packages):
        if copy_runtime(package, entry["name"], args.runtime, notice):
            used.append(entry)
    (notice / "packages.json").write_text(json.dumps(used, indent=2) + "\n")
    if args.sources:
        args.sources.mkdir(parents=True, exist_ok=True)

        def sources(url):
            download(url, args.sources / url.rsplit("/", 1)[-1])

        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(sources, sorted({entry["source_url"] for entry in used})))
        shutil.copyfile(notice / "packages.json", args.sources / "packages.json")


if __name__ == "__main__":
    main()
