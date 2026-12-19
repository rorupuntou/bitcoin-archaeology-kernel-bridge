#!/usr/bin/env python3
"""
================================================================================
AUTOMATED BITCOIN BUILD-FILE & NIX TOOLCHAIN DETECTOR (PROTOTYPE)
================================================================================
Inspects any historical or modern Bitcoin / Bitcoin Core source tree
(makefile.unix, configure.ac, CMakeLists.txt, depends/packages/, version headers)
and emits:
  1. A structured JSON dependency & era profile
  2. An optional draft Nix mkDerivation / mkShell snippet (--emit-nix)

Designed to reduce manual Nix pinning across Bitcoin Core's 17+ year history.
================================================================================
"""

import argparse
import json
import os
import re
import sys


def read_text_if_exists(path, max_bytes=200_000):
    if not os.path.isfile(path):
        return ""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read(max_bytes)
    except OSError:
        return ""


def detect_version(src_dir):
    """Attempts to extract Bitcoin version from configure.ac, CMakeLists.txt, or headers."""
    # 1. configure.ac (v0.9 - v28)
    conf_ac = read_text_if_exists(os.path.join(src_dir, "configure.ac"))
    if conf_ac:
        maj = re.search(r"define\(_CLIENT_VERSION_MAJOR,\s*(\d+)\)", conf_ac)
        mnr = re.search(r"define\(_CLIENT_VERSION_MINOR,\s*(\d+)\)", conf_ac)
        rev = re.search(r"define\(_CLIENT_VERSION_REVISION,\s*(\d+)\)", conf_ac)
        bld = re.search(r"define\(_CLIENT_VERSION_BUILD,\s*(\d+)\)", conf_ac)
        if maj and mnr:
            parts = [maj.group(1), mnr.group(1)]
            if rev:
                parts.append(rev.group(1))
            elif bld:
                parts.append(bld.group(1))
            return ".".join(parts)

    # 2. CMakeLists.txt (v29+)
    cmake = read_text_if_exists(os.path.join(src_dir, "CMakeLists.txt"))
    if cmake:
        maj = re.search(r"set\(CLIENT_VERSION_MAJOR\s+(\d+)\)", cmake)
        mnr = re.search(r"set\(CLIENT_VERSION_MINOR\s+(\d+)\)", cmake)
        bld = re.search(r"set\(CLIENT_VERSION_BUILD\s+(\d+)\)", cmake)
        if maj and mnr:
            parts = [maj.group(1), mnr.group(1)]
            if bld:
                parts.append(bld.group(1))
            return ".".join(parts)

    # 3. src/clientversion.h (v0.6 - v0.8)
    cv_h = read_text_if_exists(os.path.join(src_dir, "src", "clientversion.h"))
    if cv_h:
        maj = re.search(r"#define\s+CLIENT_VERSION_MAJOR\s+(\d+)", cv_h)
        mnr = re.search(r"#define\s+CLIENT_VERSION_MINOR\s+(\d+)", cv_h)
        rev = re.search(r"#define\s+CLIENT_VERSION_REVISION\s+(\d+)", cv_h)
        if maj and mnr:
            parts = [maj.group(1), mnr.group(1)]
            if rev:
                parts.append(rev.group(1))
            return ".".join(parts)

    # 4. src/serialize.h or src/headers.h (v0.1 era)
    ser_h = read_text_if_exists(os.path.join(src_dir, "src", "serialize.h"))
    if ser_h:
        m = re.search(r"static const int VERSION\s*=\s*(\d+);", ser_h)
        if m:
            ver_int = int(m.group(1))
            if ver_int < 1000:
                return f"0.{ver_int // 100}.{ver_int % 100}"

    return "unknown"


def detect_build_system(src_dir):
    has_cmake = os.path.isfile(os.path.join(src_dir, "CMakeLists.txt"))
    has_autotools = os.path.isfile(os.path.join(src_dir, "configure.ac"))
    has_makefile_unix = os.path.isfile(os.path.join(src_dir, "src", "makefile.unix"))
    has_qmake = os.path.isfile(os.path.join(src_dir, "bitcoin-qt.pro"))

    if has_cmake:
        return "cmake"
    if has_autotools:
        return "autotools"
    if has_makefile_unix:
        return "makefile.unix+qmake" if has_qmake else "makefile.unix"
    return "unknown"


def detect_profile(src_dir):
    """Analyzes a Bitcoin source directory and returns a structured toolchain profile."""
    src_dir = os.path.abspath(src_dir)
    version = detect_version(src_dir)
    build_system = detect_build_system(src_dir)

    conf_ac = read_text_if_exists(os.path.join(src_dir, "configure.ac"))
    cmake = read_text_if_exists(os.path.join(src_dir, "CMakeLists.txt"))
    mk_unix = read_text_if_exists(os.path.join(src_dir, "src", "makefile.unix"))
    headers_h = read_text_if_exists(os.path.join(src_dir, "src", "headers.h"))
    bignum_h = read_text_if_exists(os.path.join(src_dir, "src", "bignum.h"))
    depends_dir = os.path.join(src_dir, "depends", "packages")
    depends_pkgs = sorted(os.listdir(depends_dir)) if os.path.isdir(depends_dir) else []

    combined_build = "\n".join([conf_ac, cmake, mk_unix])

    # OpenSSL detection
    needs_openssl = False
    openssl_pkg = None
    if "libcrypto" in combined_build or "lcrypto" in combined_build or "openssl" in combined_build.lower():
        needs_openssl = True
        # Check if legacy non-opaque OpenSSL 1.0/1.1 APIs are used
        if "openssl.mk" in depends_pkgs or "EC_KEY" in combined_build or "SSL_library_init" in combined_build or build_system in ("autotools", "makefile.unix+qmake"):
            openssl_pkg = "openssl_1_1"
        else:
            openssl_pkg = "openssl"
    # v0.1 patched with opaque BIGNUM* can build on OpenSSL 3.x
    if build_system == "makefile.unix" and "BN_new()" in bignum_h:
        needs_openssl = True
        openssl_pkg = "openssl"

    # Database backend (BDB 4.8 vs SQLite)
    needs_bdb = ("db_cxx" in combined_build) or ("bdb" in combined_build.lower()) or ("bdb.mk" in depends_pkgs)
    needs_sqlite = ("sqlite3" in combined_build.lower()) or ("sqlite.mk" in depends_pkgs)

    # Boost detection
    needs_boost = ("boost" in combined_build.lower()) or ("boost.mk" in depends_pkgs) or ("<boost/" in headers_h)
    boost_pkg = "boost178" if build_system == "makefile.unix+qmake" else ("boost" if needs_boost else None)

    # libevent detection (v0.12+)
    needs_libevent = ("libevent" in combined_build.lower()) or ("libevent.mk" in depends_pkgs)

    # GUI toolkit detection
    gui_toolkit = "none"
    if "wx-config" in mk_unix or "wx/wx.h" in headers_h:
        gui_toolkit = "wxwidgets_3_2"
    elif "Qt6" in combined_build or "qt6" in combined_build.lower():
        gui_toolkit = "qt6"
    elif "Qt5" in combined_build or "qt5" in combined_build.lower() or os.path.isfile(os.path.join(src_dir, "bitcoin-qt.pro")):
        gui_toolkit = "qt5"
    elif "Qt4" in combined_build:
        gui_toolkit = "qt4"

    # C++ standard detection
    cpp_std = "c++98"
    m_std = re.search(r"c\+\+(11|14|17|20|23)", combined_build, re.IGNORECASE)
    if m_std:
        cpp_std = f"c++{m_std.group(1)}"
    elif build_system == "cmake":
        cpp_std = "c++20"

    # Assemble suggested Nix build inputs
    native_inputs = ["pkg-config"]
    if build_system == "cmake":
        native_inputs.extend(["cmake", "ninja"])
    elif build_system == "autotools":
        native_inputs.extend(["autoconf", "automake", "libtool", "gnumake", "hexdump", "which"])
    else:
        native_inputs.append("gnumake")

    build_inputs = []
    if boost_pkg:
        build_inputs.append(boost_pkg)
    if openssl_pkg:
        build_inputs.append(openssl_pkg)
    if needs_bdb:
        build_inputs.append("db48")
    if needs_sqlite:
        build_inputs.append("sqlite")
    if needs_libevent:
        build_inputs.append("libevent")
    if "zlib" in combined_build.lower() or build_system in ("autotools", "makefile.unix+qmake"):
        build_inputs.append("zlib")

    gui_inputs = []
    if gui_toolkit == "wxwidgets_3_2":
        gui_inputs = ["wxwidgets_3_2", "glib", "gtk3"]
    elif gui_toolkit == "qt5":
        gui_inputs = ["qt5.qtbase", "qt5.qttools", "qt5.qtwayland"]
    elif gui_toolkit == "qt6":
        gui_inputs = ["qt6.qtbase", "qt6.qttools", "qt6.qtwayland"]

    return {
        "source_dir": src_dir,
        "version": version,
        "build_system": build_system,
        "cpp_standard": cpp_std,
        "dependencies": {
            "openssl": openssl_pkg,
            "boost": boost_pkg,
            "bdb48": needs_bdb,
            "sqlite": needs_sqlite,
            "libevent": needs_libevent,
            "gui_toolkit": gui_toolkit,
            "depends_packages_count": len(depends_pkgs),
        },
        "nix_suggestion": {
            "requires_permitted_insecure_openssl_1_1": openssl_pkg == "openssl_1_1",
            "nativeBuildInputs": native_inputs,
            "buildInputs_headless": build_inputs,
            "buildInputs_gui": gui_inputs,
        },
    }


def emit_nix_snippet(profile):
    """Generates a review-ready Nix mkShell / headless mkDerivation draft."""
    ver_slug = profile["version"].replace(".", "_")
    ni = "\n      ".join(profile["nix_suggestion"]["nativeBuildInputs"])
    bi = "\n      ".join(profile["nix_suggestion"]["buildInputs_headless"])
    insecure_note = (
        '  # Note: requires config.permittedInsecurePackages = [ "openssl-1.1.1w" ];\n'
        if profile["nix_suggestion"]["requires_permitted_insecure_openssl_1_1"]
        else ""
    )
    bs = profile["build_system"]
    if bs == "autotools":
        configure_phase = (
            '    ./autogen.sh\n'
            '    ./configure --prefix=$out --without-gui --disable-tests --disable-bench '
            '--with-incompatible-bdb --with-boost-libdir=${pkgs.boost.out}/lib'
        )
    elif bs == "cmake":
        configure_phase = '    cmake -B build -G Ninja -DBUILD_GUI=OFF -DBUILD_TESTS=OFF -DBUILD_BENCH=OFF'
    else:
        configure_phase = '    # Legacy makefile.unix build (run make -C src -f makefile.unix)'

    return (
        f"# Draft headless Nix derivation for Bitcoin v{profile['version']} ({bs}, {profile['cpp_standard']})\n"
        f"{insecure_note}"
        f"bitcoind_v{ver_slug} = pkgs.stdenv.mkDerivation {{\n"
        f'  pname = "bitcoind-v{profile["version"]}";\n'
        f'  version = "{profile["version"]}";\n'
        f"  # src = pkgs.fetchFromGitHub {{ ... }};\n"
        f"  nativeBuildInputs = with pkgs; [\n"
        f"      {ni}\n"
        f"  ];\n"
        f"  buildInputs = with pkgs; [\n"
        f"      {bi}\n"
        f"  ];\n"
        f"  configurePhase = ''\n"
        f"{configure_phase}\n"
        f"  '';\n"
        f"}};\n"
    )


def main():
    parser = argparse.ArgumentParser(
        description="Automatically detect Bitcoin Core build system & Nix dependencies from source files."
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="One or more Bitcoin source tree directories to inspect.",
    )
    parser.add_argument(
        "--emit-nix",
        action="store_true",
        help="Also print a draft Nix derivation snippet for each inspected tree.",
    )
    args = parser.parse_args()

    profiles = []
    for p in args.paths:
        if not os.path.isdir(p):
            print(f"[-] Skipping non-directory: {p}", file=sys.stderr)
            continue
        prof = detect_profile(p)
        profiles.append(prof)

    print(json.dumps(profiles if len(profiles) > 1 else (profiles[0] if profiles else {}), indent=2))

    if args.emit_nix:
        print("\n# ==================== GENERATED NIX DRAFTS ====================")
        for prof in profiles:
            print()
            print(emit_nix_snippet(prof))


if __name__ == "__main__":
    main()
