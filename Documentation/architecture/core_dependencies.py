# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Generate the Core dependency matrix with Python 3.11+ from any directory."""

from html import escape
from pathlib import Path
import tomllib

HERE = Path(__file__).resolve().parent
GROUPS = {
    "Services": ("pkcs11", "rapp-requester", "doc-sign", "scs"),
    "Operations": ("card-ops", "sign", "emrtd", "auth", "pace"),
    "Link": ("pcsc", "ccid", "pkcs15", "atr", "apdu"),
    "Data": ("cms", "x509", "ber", "digest"),
    "Remote": ("remote", "rapp"),
    "Build": ("build-number",),
}
COLORS = ("#2458ae", "#007667", "#94510e", "#6a49aa", "#a33459", "#4d6477")


def dependencies():
    packages = {}
    for manifest in (HERE.parents[1] / "crates").glob("*/Cargo.toml"):
        with manifest.open("rb") as stream:
            package = tomllib.load(stream)
        packages[package["package"]["name"]] = (manifest.parent.name, package)
    result = {}
    for name, package in packages.values():
        imports = set()
        for alias, spec in package.get("dependencies", {}).items():
            key = spec.get("package", alias) if isinstance(spec, dict) else alias
            if key in packages:
                imports.add(packages[key][0])
        result[name] = imports
    return result


def render():
    deps = dependencies()
    names = [name for group in GROUPS.values() for name in group]
    if set(names) != deps.keys() or len(names) != len(deps):
        raise ValueError(f"Update GROUPS for changed crates: {set(names) ^ deps.keys()}")
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1420 1340" '
        'width="1420" height="1340" role="img" aria-labelledby="title desc">',
        '<title id="title">RefineID Core dependencies</title>',
        '<desc id="desc">Each filled circle means the row imports the column.</desc>',
        '<rect width="100%" height="100%" fill="#f6f8fc"/>',
        '<g font-family="Segoe UI, Arial, sans-serif" fill="#152c44">',
    ]

    def label(x, y, text, size=17, weight=400, color="#152c44", more=""):
        svg.append(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" '
                   f'fill="{color}" {more}>{escape(text)}</text>')

    label(52, 50, "REFINEID     /     CORE     ·     01     /     DEPENDENCIES", 16, 700, "#2458ae")
    label(50, 109, "Which crates depend on each other?", 43, 700)
    label(52, 151, "Read across a row. A dot means the row declares the column as a direct dependency.", 22)
    label(52, 195, f"{len(names)} crates     /     {sum(map(len, deps.values()))} links     /     Normal workspace dependencies under crates/", 18, 600, "#536578")
    label(52, 344, "GROUP", 15, 700)
    label(207, 344, "CRATE", 15, 700)
    label(1282, 344, "USES", 15, 700)
    step = 40
    left, top = 416, 362
    for j, name in enumerate(names):
        x = left + j * step + step // 2
        label(x, top - 13, name, 17, 600, more=f'transform="rotate(-55 {x} {top - 13})"')
    index = 0
    for (group, members), color in zip(GROUPS.items(), COLORS, strict=True):
        y = top + index * step
        label(52, y + 26, group, 18, 700, color)
        svg.append(f'<rect x="187" y="{y}" width="5" height="{len(members)*step-2}" fill="{color}"/>')
        for name in members:
            y = top + index * step
            shade = "#ffffff" if index % 2 == 0 else "#eaf0f7"
            svg.append(f'<rect x="197" y="{y}" width="1150" height="40" fill="{shade}"/>')
            label(207, y + 26, name, 18, 600)
            label(1295, y + 26, str(len(deps[name])), 18, 600, color)
            row_start = len(svg)
            for j, other in enumerate(names):
                x = left + j * step + step // 2
                if other in deps[name]:
                    svg.append(f'<circle cx="{x}" cy="{y+20}" r="10" fill="{color}">'
                               f'<title>{name} imports {other}</title></circle>')
                elif j == index:
                    svg.append(f'<path d="M{x-7} {y+27} l14 -14" stroke="#9badc1" stroke-width="2"/>')
                else:
                    svg.append(f'<circle cx="{x}" cy="{y+20}" r="1.5" fill="#bdcada"/>')
            svg[row_start:] = ["".join(svg[row_start:])]
            index += 1
    label(52, 1253, "Example", 18, 700)
    label(207, 1253, "pkcs11 uses card-ops. Both also use pcsc and pkcs15 directly.", 19)
    label(52, 1300, "Group colors describe responsibilities. Target-specific, build, test and external dependencies are omitted.", 17, 400, "#536578")
    svg.extend(["</g>", "</svg>"])
    return "\n".join(svg) + "\n"


if __name__ == "__main__":
    (HERE / "core-dependencies.svg").write_text(render(), encoding="utf-8", newline="\n")
