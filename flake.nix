{
  description = "Bitcoin Archaeological Suite & libbitcoinkernel Consensus Bridge (pinned historical devShells)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # Pinned NixOS 24.05 channel preserving OpenSSL 1.1.1w, Boost 1.77, BDB 4.8 & Qt5
    nixpkgs-legacy.url = "github:NixOS/nixpkgs/nixos-24.05";
  };

  outputs = { self, nixpkgs, nixpkgs-legacy }:
    let
      supportedSystems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs supportedSystems (system:
          let
            pkgs = import nixpkgs {
              inherit system;
            };
            legacyPkgs = import nixpkgs-legacy {
              inherit system;
              config = {
                permittedInsecurePackages = [ "openssl-1.1.1w" ];
              };
            };
          in
          f { inherit pkgs legacyPkgs; }
        );
    in
    {
      packages = forAllSystems ({ pkgs, legacyPkgs }:
        let
          # Self-contained OpenSSL 1.0.2u so pre-2015 Bitcoin releases (v0.7.2, v0.8.0)
          # compile with ZERO OpenSSL source patches (preserving original BIGNUM/ECDSA code)
          openssl_1_0_2u = legacyPkgs.stdenv.mkDerivation {
            pname = "openssl";
            version = "1.0.2u";
            src = legacyPkgs.fetchFromGitHub {
              owner = "openssl";
              repo = "openssl";
              rev = "OpenSSL_1_0_2u";
              hash = "sha256-UzJzeL4gMzSNVig4eXe3arVvwdFYg5yEUuL9xAcXKiY=";
            };
            nativeBuildInputs = [ legacyPkgs.perl ];
            configurePhase = ''
              ./config --prefix=$out --libdir=lib shared no-ssl2 no-ssl3
            '';
            # OpenSSL 1.0.2 Makefile is not parallel-safe during build
            enableParallelBuilding = false;
            installPhase = ''
              make install_sw
            '';
          };

          # Authentic Oct 2014 OpenSSL 1.0.1j (last release before CVE-2014-8275 / 1.0.1k
          # tightened d2i_ECDSA_SIG) so Bitcoin Core v0.9.3 faithfully reproduces pre-BIP-66
          # lax BER signature acceptance!
          openssl_1_0_1j = legacyPkgs.stdenv.mkDerivation {
            pname = "openssl";
            version = "1.0.1j";
            src = legacyPkgs.fetchFromGitHub {
              owner = "openssl";
              repo = "openssl";
              rev = "OpenSSL_1_0_1j";
              hash = "sha256-6DDwtUEg2kLrH5MApAyJIWEb6FEbE31Wz4ptXQkqebE=";
            };
            nativeBuildInputs = [ legacyPkgs.perl ];
            configurePhase = ''
              ./config --prefix=$out --libdir=lib shared no-ssl2 no-ssl3
            '';
            enableParallelBuilding = false;
            installPhase = ''
              make install_sw
            '';
          };

          mkHistoricalBitcoinPreAutotools = { version, rev, hash, description, easyTestnetPow ? false, regtestCompat ? false }:
            legacyPkgs.stdenv.mkDerivation {
              pname = if regtestCompat then "bitcoind-regtest" else if easyTestnetPow then "bitcoind-bip50sim" else "bitcoind";
              inherit version;
              src = legacyPkgs.fetchFromGitHub {
                owner = "bitcoin";
                repo = "bitcoin";
                inherit rev hash;
              };
              nativeBuildInputs = [ legacyPkgs.pkg-config ];
              buildInputs = [
                legacyPkgs.boost177
                legacyPkgs.db48
                legacyPkgs.zlib
                openssl_1_0_2u
              ];
              enableParallelBuilding = true;
              # Minimal glibc 2.39 + Boost 1.77 portability fixes (zero consensus/BDB/OpenSSL edits)
              postPatch = ''
                # glibc 2.38+ provides strlcpy/strlcat in <string.h>
                cat > src/strlcpy.h <<'EOF'
                #ifndef BITCOIN_STRLCPY_H
                #define BITCOIN_STRLCPY_H
                #include <string.h>
                #endif
                EOF

                substituteInPlace src/net.cpp \
                  --replace-fail "array<int, THREAD_MAX>" "boost::array<int, THREAD_MAX>"

                substituteInPlace src/bitcoinrpc.cpp \
                  --replace-fail "ssl::context context(io_service, ssl::context::sslv23);" "ssl::context context(ssl::context::sslv23);" \
                  --replace-fail "context.impl()" "context.native_handle()" \
                  --replace-fail "acceptor->get_io_service()" "static_cast<boost::asio::io_context&>(acceptor->get_executor().context())" \
                  --replace-fail "stream.get_io_service()" "static_cast<boost::asio::io_context&>(stream.get_executor().context())"
              '' + legacyPkgs.lib.optionalString easyTestnetPow ''
                # BIP-50 simulation harness ONLY: lower testnet PoW limit to regtest-like
                # difficulty (0x207fffff) while keeping BDB 4.8, set_lk_max_locks, and
                # ConnectBlock() 100% untouched.
                substituteInPlace src/main.cpp \
                  --replace-fail "static CBigNum bnProofOfWorkLimit(~uint256(0) >> 32);" "static CBigNum bnProofOfWorkLimit(~uint256(0) >> 1);"
              '' + legacyPkgs.lib.optionalString regtestCompat ''
                # Differential regtest-compat harness ONLY (pre-v0.9 lacks -regtest):
                # anchor -testnet on the canonical regtest genesis block (0f9188f1...)
                # with easy PoW (0x207fffff) so libbitcoinkernel ChainType.REGTEST can
                # share identical blocks while keeping BDB 4.8, set_lk_max_locks,
                # blkindex.dat, LevelDB, and ConnectBlock() 100% untouched.
                substituteInPlace src/main.cpp \
                  --replace-fail "static CBigNum bnProofOfWorkLimit(~uint256(0) >> 32);" "static CBigNum bnProofOfWorkLimit(~uint256(0) >> 1);" \
                  --replace-fail "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943" "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206" \
                  --replace-fail "block.nNonce   = 414098458;" "block.nBits = 0x207fffff; block.nNonce = 2;"
              '';
              buildPhase = ''
                mkdir -p src/obj
                make -C src -f makefile.unix -j$NIX_BUILD_CORES \
                  USE_UPNP=- \
                  BOOST_INCLUDE_PATH=${legacyPkgs.boost177.dev}/include \
                  BOOST_LIB_PATH=${legacyPkgs.boost177.out}/lib \
                  BDB_INCLUDE_PATH=${legacyPkgs.db48.dev}/include \
                  BDB_LIB_PATH=${legacyPkgs.db48.out}/lib \
                  OPENSSL_INCLUDE_PATH=${openssl_1_0_2u}/include \
                  OPENSSL_LIB_PATH=${openssl_1_0_2u}/lib \
                  xCXXFLAGS="-O2 -std=gnu++11 -Ileveldb/include -Ileveldb/helpers -DBOOST_BIND_GLOBAL_PLACEHOLDERS -include boost/bind.hpp -Wno-deprecated-declarations -Wno-narrowing -fpermissive"
              '';
              installPhase = ''
                mkdir -p $out/bin
                cp src/bitcoind $out/bin/bitcoind
              '';
              meta = {
                inherit description;
                mainProgram = "bitcoind";
              };
            };

          mkHistoricalBitcoin0910 = { version, rev, hash, description, opensslPkg ? openssl_1_0_2u }:
            legacyPkgs.stdenv.mkDerivation {
              pname = "bitcoind";
              inherit version;
              src = legacyPkgs.fetchFromGitHub {
                owner = "bitcoin";
                repo = "bitcoin";
                inherit rev hash;
              };
              nativeBuildInputs = with legacyPkgs; [
                autoconf
                automake
                libtool
                pkg-config
                hexdump
                which
              ];
              buildInputs = [
                legacyPkgs.boost177
                opensslPkg
              ];
              enableParallelBuilding = true;
              CXXFLAGS = "-O2 -std=gnu++11 -DBOOST_BIND_GLOBAL_PLACEHOLDERS -DBOOST_ASIO_SSL_HOST_NAME_VERIFICATION_HPP -include boost/bind.hpp -include deque -include stdexcept -Wno-deprecated-declarations -Wno-narrowing -fpermissive";
              postPatch = ''
                substituteInPlace src/rpcserver.cpp \
                  --replace-fail "acceptor->get_io_service()" "static_cast<boost::asio::io_context&>(acceptor->get_executor().context())"
                if grep -q "new ssl::context(\*rpc_io_service, ssl::context::sslv23)" src/rpcserver.cpp; then
                  substituteInPlace src/rpcserver.cpp \
                    --replace-fail "new ssl::context(*rpc_io_service, ssl::context::sslv23)" "new ssl::context(ssl::context::sslv23)"
                fi
                if grep -q "rpc_ssl_context->impl()" src/rpcserver.cpp; then
                  substituteInPlace src/rpcserver.cpp \
                    --replace-fail "rpc_ssl_context->impl()" "rpc_ssl_context->native_handle()"
                fi
                substituteInPlace src/rpcprotocol.h \
                  --replace-fail "stream.get_io_service()" "static_cast<boost::asio::io_context&>(stream.get_executor().context())"
                for f in src/rpcclient.cpp src/bitcoin-cli.cpp; do
                  if [ -f "$f" ] && grep -q "ssl::context context(io_service, ssl::context::sslv23);" "$f"; then
                    substituteInPlace "$f" \
                      --replace-fail "ssl::context context(io_service, ssl::context::sslv23);" "ssl::context context(ssl::context::sslv23);"
                  fi
                done
              '';
              preConfigure = ''
                ./autogen.sh
              '';
              configureFlags = [
                "--without-gui"
                "--disable-wallet"
                "--disable-tests"
                "--with-boost-libdir=${legacyPkgs.boost177.out}/lib"
              ];
              meta = {
                inherit description;
                mainProgram = "bitcoind";
              };
            };

          mkHistoricalBitcoin016 = { version, rev, hash, withGui ? false }:
            legacyPkgs.stdenv.mkDerivation {
              pname = if withGui then "bitcoin-qt" else "bitcoind";
              inherit version;
              src = legacyPkgs.fetchFromGitHub {
                owner = "bitcoin";
                repo = "bitcoin";
                inherit rev hash;
              };
              nativeBuildInputs = (with legacyPkgs; [
                autoconf
                automake
                libtool
                pkg-config
                hexdump
                which
              ]) ++ legacyPkgs.lib.optionals withGui (with legacyPkgs; [
                qt5.wrapQtAppsHook
                qt5.qttools
              ]);
              buildInputs = (with legacyPkgs; [
                boost177
                openssl_1_1
                libevent
              ]) ++ legacyPkgs.lib.optionals withGui (with legacyPkgs; [
                db48
                protobuf_21
                qrencode
                qt5.qtbase
                qt5.qtwayland
                xkeyboard_config
              ]);
              enableParallelBuilding = true;
              # C++-only flags (GCC 13+ transitive includes & Boost 1.77 global placeholders)
              CXXFLAGS = "-O2 -DBOOST_BIND_GLOBAL_PLACEHOLDERS -include boost/bind.hpp -include deque -include stdexcept -Wno-deprecated-declarations";
              postPatch = legacyPkgs.lib.optionalString withGui ''
                # Qt 5.15 removed transitive QPainterPath include from QPainter
                sed -i '1i #include <QPainterPath>' src/qt/trafficgraphwidget.cpp
              '';
              preConfigure = ''
                ./autogen.sh
              '';
              configureFlags = [
                "--disable-tests"
                "--disable-bench"
                "--with-boost-libdir=${legacyPkgs.boost177.out}/lib"
              ] ++ (if withGui then [
                "--with-gui=qt5"
                "--with-incompatible-bdb"
                "--with-qt-bindir=${legacyPkgs.qt5.qtbase.dev}/bin:${legacyPkgs.qt5.qttools.dev}/bin"
              ] else [
                "--without-gui"
                "--disable-wallet"
              ]);
              qtWrapperArgs = legacyPkgs.lib.optionals withGui [
                "--set-default QT_QPA_PLATFORM xcb"
                "--set QT_XKB_CONFIG_ROOT ${legacyPkgs.xkeyboard_config}/etc/X11/xkb"
                "--set XKB_DEFAULT_ROOT ${legacyPkgs.xkeyboard_config}/etc/X11/xkb"
              ];
              meta = {
                description = "Historical Bitcoin Core v${version} (${if withGui then "Qt5 GUI + BDB 4.8 wallet" else "headless consensus daemon"})";
                mainProgram = if withGui then "bitcoin-qt" else "bitcoind";
              };
            };
        in
        {
          db48-bin = legacyPkgs.db48.bin;
          bitcoind-v0_7_2 = mkHistoricalBitcoinPreAutotools {
            version = "0.7.2";
            rev = "v0.7.2";
            hash = "sha256-d0ZBwGNc8JnVcGmt6qI5Uns+4bos34W+n7JgpRNWYkU=";
            description = "Historical Bitcoin v0.7.2 headless daemon (BDB 4.8 pre-LevelDB era, March 2013 fork)";
          };
          bitcoind-v0_8_0 = mkHistoricalBitcoinPreAutotools {
            version = "0.8.0";
            rev = "v0.8.0";
            hash = "sha256-iy4T0fV2C/vZtdiWq0m9OzDGE6K27uaLMcbwYOR/As0=";
            description = "Historical Bitcoin v0.8.0 headless daemon (LevelDB milestone, March 2013 fork)";
          };
          bitcoind-v0_7_2-bip50sim = mkHistoricalBitcoinPreAutotools {
            version = "0.7.2";
            rev = "v0.7.2";
            hash = "sha256-d0ZBwGNc8JnVcGmt6qI5Uns+4bos34W+n7JgpRNWYkU=";
            description = "Bitcoin v0.7.2 (BDB 4.8 unmodified) with regtest-like testnet PoW for BIP-50 lock experiments";
            easyTestnetPow = true;
          };
          bitcoind-v0_8_0-bip50sim = mkHistoricalBitcoinPreAutotools {
            version = "0.8.0";
            rev = "v0.8.0";
            hash = "sha256-iy4T0fV2C/vZtdiWq0m9OzDGE6K27uaLMcbwYOR/As0=";
            description = "Bitcoin v0.8.0 (LevelDB unmodified) with regtest-like testnet PoW for BIP-50 lock experiments";
            easyTestnetPow = true;
          };
          bitcoind-v0_7_2-regtest = mkHistoricalBitcoinPreAutotools {
            version = "0.7.2";
            rev = "v0.7.2";
            hash = "sha256-d0ZBwGNc8JnVcGmt6qI5Uns+4bos34W+n7JgpRNWYkU=";
            description = "Bitcoin v0.7.2 (BDB 4.8 unmodified) anchored on regtest genesis for libbitcoinkernel differential fixtures";
            regtestCompat = true;
          };
          bitcoind-v0_8_0-regtest = mkHistoricalBitcoinPreAutotools {
            version = "0.8.0";
            rev = "v0.8.0";
            hash = "sha256-iy4T0fV2C/vZtdiWq0m9OzDGE6K27uaLMcbwYOR/As0=";
            description = "Bitcoin v0.8.0 (LevelDB unmodified) anchored on regtest genesis for libbitcoinkernel differential fixtures";
            regtestCompat = true;
          };

          bitcoind-v0_9_3 = mkHistoricalBitcoin0910 {
            version = "0.9.3";
            rev = "v0.9.3";
            hash = "sha256-nfWXgvcvkIMmGTeErJbYhuUmWUvf7Nb7uZfEDC+fQ94=";
            description = "Historical Bitcoin Core v0.9.3 headless daemon (Pre-BIP-66 with authentic OpenSSL 1.0.1j)";
            opensslPkg = openssl_1_0_1j;
          };
          bitcoind-v0_10_4 = mkHistoricalBitcoin0910 {
            version = "0.10.4";
            rev = "v0.10.4";
            hash = "sha256-RFYDqyBpvy6LaupiuSdVdLz8eny6n21hh7dYgI0HOaI=";
            description = "Historical Bitcoin Core v0.10.4 headless daemon (BIP-66 Strict DER era)";
          };
          bitcoind-v0_16_2 = mkHistoricalBitcoin016 {
            version = "0.16.2";
            rev = "v0.16.2";
            hash = "sha256-SJfzTq5Bm0sdCXp49gMyUGO+/B7NuU121I94bUQRs9I=";
            withGui = false;
          };
          bitcoind-v0_16_3 = mkHistoricalBitcoin016 {
            version = "0.16.3";
            rev = "v0.16.3";
            hash = "sha256-rY2r1EsWV3k/Mi4JRwiqGEXAUzI6RyPCVgY+pt3GQU8=";
            withGui = false;
          };
          bitcoin-qt-v0_16_2 = mkHistoricalBitcoin016 {
            version = "0.16.2";
            rev = "v0.16.2";
            hash = "sha256-SJfzTq5Bm0sdCXp49gMyUGO+/B7NuU121I94bUQRs9I=";
            withGui = true;
          };
          bitcoin-qt-v0_16_3 = mkHistoricalBitcoin016 {
            version = "0.16.3";
            rev = "v0.16.3";
            hash = "sha256-rY2r1EsWV3k/Mi4JRwiqGEXAUzI6RyPCVgY+pt3GQU8=";
            withGui = true;
          };
          # Modern Bitcoin Core v29.0 (CMake + Ninja + C++20, zero OpenSSL/BDB)
          # Uses legacyPkgs (GCC 13.2 + Boost 1.81) since nixos-unstable's GCC 16 / Boost 1.91 breaks v29.0 txmempool.h
          bitcoind-v29_0 = legacyPkgs.stdenv.mkDerivation {
            pname = "bitcoind";
            version = "29.0";
            src = legacyPkgs.fetchFromGitHub {
              owner = "bitcoin";
              repo = "bitcoin";
              rev = "v29.0";
              hash = "sha256-XvoqYA5RYXbOjeidxV4Wxb8DhYv6Hz510XNMhmWkV1Y=";
            };
            nativeBuildInputs = with legacyPkgs; [
              cmake
              ninja
              pkg-config
            ];
            buildInputs = with legacyPkgs; [
              boost
              libevent
            ];
            cmakeFlags = [
              "-G Ninja"
              "-DBUILD_GUI=OFF"
              "-DENABLE_WALLET=OFF"
              "-DBUILD_TESTS=OFF"
              "-DBUILD_BENCH=OFF"
              "-DBUILD_TX=OFF"
              "-DBUILD_UTIL=OFF"
              "-DWITH_ZMQ=OFF"
            ];
            enableParallelBuilding = true;
            meta = {
              description = "Modern Bitcoin Core v29.0 headless consensus daemon (CMake + C++20)";
              mainProgram = "bitcoind";
            };
          };
        }
      );

      devShells = forAllSystems ({ pkgs, legacyPkgs }:
        let
          qtPluginEnv = ''
            export QT_PLUGIN_PATH="${legacyPkgs.qt5.qtbase.bin}/${legacyPkgs.qt5.qtbase.qtPluginPrefix}:${legacyPkgs.qt5.qtwayland.bin}/${legacyPkgs.qt5.qtbase.qtPluginPrefix}"
            export QT_QPA_PLATFORM_PLUGIN_PATH="${legacyPkgs.qt5.qtbase.bin}/${legacyPkgs.qt5.qtbase.qtPluginPrefix}/platforms:${legacyPkgs.qt5.qtwayland.bin}/${legacyPkgs.qt5.qtbase.qtPluginPrefix}/platforms"
          '';
        in
        {
          # Bitcoin v0.01 / v0.1 ALPHA (Satoshi Era, Linux port)
          v0_1 = pkgs.mkShell {
            name = "bitcoin-v0.1-satoshi";
            buildInputs = with pkgs; [
              gcc
              gnumake
              pkg-config
              boost
              openssl
              db48
              wxwidgets_3_2
              glib
              gtk3
              python3
            ];
            shellHook = ''
              echo "=== Bitcoin v0.01 / v0.1 ALPHA Linux Build Environment (Pinned Flake) ==="
              echo "GCC: $(g++ --version | head -n 1)"
              echo "OpenSSL: $(openssl version)"
              echo "Berkeley DB: 4.8"
            '';
          };

          # Bitcoin Core v0.7.2 (Pre-LevelDB BDB 4.8 era - March 2013 fork reproduction)
          v0_7 = legacyPkgs.mkShell {
            name = "bitcoin-v0.7.2";
            buildInputs = with legacyPkgs; [
              gcc
              gnumake
              pkg-config
              boost177
              openssl_1_1
              db48
              zlib
            ];
            shellHook = ''
              echo "=== Bitcoin v0.7.2 (BDB 4.8 Pre-LevelDB Era) Build Environment ==="
              echo "GCC: $(g++ --version | head -n 1)"
              echo "OpenSSL: $(openssl version)"
              echo "Berkeley DB: 4.8"
            '';
          };

          # Bitcoin Core v0.8.0 (LevelDB milestone)
          v0_8 = legacyPkgs.mkShell {
            name = "bitcoin-v0.8.0";
            buildInputs = with legacyPkgs; [
              gcc
              gnumake
              pkg-config
              boost177
              openssl_1_1
              db48
              zlib
              qt5.qtbase
              qt5.qmake
              qt5.qttools
              qt5.qtwayland
            ];
            shellHook = ''
              echo "=== Bitcoin Core v0.8.0 Linux Build Environment (Pinned Flake) ==="
              echo "GCC: $(g++ --version | head -n 1)"
              echo "OpenSSL: $(openssl version)"
              echo "Berkeley DB: 4.8"
              ${qtPluginEnv}
            '';
          };

          # Bitcoin Core v0.9.3 (Autotools transition)
          v0_9 = legacyPkgs.mkShell {
            name = "bitcoin-v0.9.3";
            buildInputs = with legacyPkgs; [
              gcc
              gnumake
              autoconf
              automake
              libtool
              pkg-config
              boost177
              openssl_1_1
              db48
              zlib
              hexdump
              protobuf
              qrencode
              qt5.qtbase
              qt5.qtsvg
              qt5.qttools
              qt5.qtwayland
            ];
            shellHook = ''
              echo "=== Bitcoin Core v0.9.3 Linux Build Environment (Pinned Flake) ==="
              echo "GCC: $(g++ --version | head -n 1)"
              echo "OpenSSL: $(openssl version)"
              echo "Berkeley DB: 4.8"
              export BOOST_LIB_DIR="${legacyPkgs.boost177.out}/lib"
              export BOOST_INCLUDE_DIR="${legacyPkgs.boost177.dev}/include"
              ${qtPluginEnv}
            '';
          };

          # Bitcoin Core v0.10.4 (BIP-66 Strict DER era)
          v0_10 = legacyPkgs.mkShell {
            name = "bitcoin-v0.10.4";
            buildInputs = with legacyPkgs; [
              gcc
              gnumake
              autoconf
              automake
              libtool
              pkg-config
              boost177
              openssl_1_1
              db48
              zlib
              hexdump
              protobuf
              qrencode
              qt5.qtbase
              qt5.qtsvg
              qt5.qttools
              qt5.qtwayland
            ];
            shellHook = ''
              echo "=== Bitcoin Core v0.10.4 Linux Build Environment (Pinned Flake) ==="
              echo "GCC: $(g++ --version | head -n 1)"
              echo "OpenSSL: $(openssl version)"
              echo "Berkeley DB: 4.8"
              export BOOST_LIB_DIR="${legacyPkgs.boost177.out}/lib"
              export BOOST_INCLUDE_DIR="${legacyPkgs.boost177.dev}/include"
              export PATH="${legacyPkgs.qt5.qttools.dev}/bin:$PATH"
              ${qtPluginEnv}
            '';
          };

          # Bitcoin Core v0.16.3 (SegWit & Bech32 native milestone)
          v0_16 = legacyPkgs.mkShell {
            name = "bitcoin-v0.16.3";
            buildInputs = with legacyPkgs; [
              glibc
              xorg.libX11
              xorg.libxcb
              libxkbcommon
              openssl_1_1
              boost177
              libevent
              qt5.qtbase
              qt5.qtwayland
              db48
              zlib
              fontconfig
              freetype
              xkeyboard_config
            ];
            shellHook = ''
              echo "=== Bitcoin Core v0.16.3 Reproducible Environment (Pinned Flake) ==="
              export QT_XKB_CONFIG_ROOT="${legacyPkgs.xkeyboard_config}/etc/X11/xkb"
              export XKB_DEFAULT_ROOT="${legacyPkgs.xkeyboard_config}/etc/X11/xkb"
              export QT_QPA_PLATFORM="''${QT_QPA_PLATFORM:-xcb}"
              ${qtPluginEnv}
              export LD_LIBRARY_PATH="${legacyPkgs.lib.makeLibraryPath (with legacyPkgs; [
                glibc xorg.libX11 xorg.libxcb libxkbcommon openssl_1_1 boost177 libevent qt5.qtbase db48 zlib fontconfig freetype
              ])}:''${LD_LIBRARY_PATH:-}"
            '';
          };

          # libbitcoinkernel Python/uv audit environment
          kernel = pkgs.mkShell {
            name = "libbitcoinkernel-audit";
            buildInputs = with pkgs; [
              python313
              uv
              legacyPkgs.db48.bin
            ];
            shellHook = ''
              echo "=== libbitcoinkernel Consensus Audit Environment (Pinned Flake) ==="
              echo "Run: uv run --with py-bitcoinkernel python3 historical_kernel_auditor.py"
              echo "Run: uv run --with py-bitcoinkernel --with pytest pytest -v"
            '';
          };

          default = pkgs.mkShell {
            name = "bitcoin-archaeology-default";
            buildInputs = with pkgs; [
              python313
              uv
              gcc
              gnumake
              pkg-config
            ];
            shellHook = ''
              echo "=== Bitcoin Archaeological Suite (Default Flake Shell) ==="
              echo "Available historical shells: nix develop .#v0_1 | .#v0_8 | .#v0_9 | .#v0_10 | .#v0_16 | .#kernel"
            '';
          };
        }
      );
    };
}
