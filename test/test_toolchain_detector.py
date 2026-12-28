"""
Unit tests for tools/detect_toolchain.py (automated Bitcoin Core build-file detector)
and Phase 2 consensus vectors (CVE-2018-17144 & CVE-2010-5141).
"""

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))
sys.path.insert(0, REPO_ROOT)

import detect_toolchain
import consensus_divergence_lab


def test_detect_autotools_v0_16_profile(work_datadir):
    """Verifies automated detection of an Autotools Bitcoin Core v0.16.2 tree."""
    with work_datadir("toolchain_detector", "autotools_v0_16") as root:
        (root / "configure.ac").write_text(
            "define(_CLIENT_VERSION_MAJOR, 0)\n"
            "define(_CLIENT_VERSION_MINOR, 16)\n"
            "define(_CLIENT_VERSION_REVISION, 2)\n"
            "AX_BOOST_BASE\n"
            "PKG_CHECK_MODULES([SSL], [libssl])\n"
            "PKG_CHECK_MODULES([CRYPTO], [libcrypto])\n"
            "PKG_CHECK_MODULES([EVENT], [libevent])\n"
            "BITCOIN_QT_INIT # Qt5\n"
            "AC_CHECK_LIB([db_cxx], [main])\n"
            "AX_CXX_COMPILE_STDCXX([11])\n"
        )
        (root / "depends" / "packages").mkdir(parents=True)
        (root / "depends" / "packages" / "openssl.mk").write_text("")
        (root / "depends" / "packages" / "bdb.mk").write_text("")
        (root / "depends" / "packages" / "libevent.mk").write_text("")

        prof = detect_toolchain.detect_profile(str(root))
        assert prof["version"] == "0.16.2"
        assert prof["build_system"] == "autotools"
        assert prof["dependencies"]["openssl"] == "openssl_1_1"
        assert prof["dependencies"]["bdb48"] is True
        assert prof["dependencies"]["libevent"] is True
        assert prof["dependencies"]["gui_toolkit"] == "qt5"
        assert prof["nix_suggestion"]["requires_permitted_insecure_openssl_1_1"] is True

        nix_code = detect_toolchain.emit_nix_snippet(prof)
        assert 'pname = "bitcoind-v0.16.2";' in nix_code
        assert "openssl_1_1" in nix_code


def test_detect_cmake_modern_core_profile(work_datadir):
    """Verifies automated detection of a modern CMake Bitcoin Core v29+ tree (no OpenSSL, SQLite)."""
    with work_datadir("toolchain_detector", "cmake_v29") as root:
        (root / "CMakeLists.txt").write_text(
            "set(CLIENT_VERSION_MAJOR 29)\n"
            "set(CLIENT_VERSION_MINOR 0)\n"
            "set(CLIENT_VERSION_BUILD 0)\n"
            "set(CMAKE_CXX_STANDARD 20)\n"
            "find_package(Boost REQUIRED)\n"
            "find_package(SQLite3)\n"
            "find_package(Libevent)\n"
            "find_package(Qt6)\n"
        )

        prof = detect_toolchain.detect_profile(str(root))
        assert prof["version"] == "29.0.0"
        assert prof["build_system"] == "cmake"
        assert prof["cpp_standard"] == "c++20"
        assert prof["dependencies"]["openssl"] is None
        assert prof["dependencies"]["sqlite"] is True
        assert prof["dependencies"]["bdb48"] is False
        assert prof["dependencies"]["gui_toolkit"] == "qt6"
        assert prof["nix_suggestion"]["requires_permitted_insecure_openssl_1_1"] is False


def test_cve_2018_17144_duplicate_inputs_rejected():
    res = consensus_divergence_lab.vector_5_cve_2018_17144()
    assert res["kernel_mode"] == "INVALID"
    assert res["kernel_result"] == "CONSENSUS"


def test_cve_2010_5141_op_return_rejected():
    res = consensus_divergence_lab.vector_6_cve_2010_5141()
    assert res["kernel_valid_under_none"] is False
    assert res["kernel_valid_under_all"] is False
