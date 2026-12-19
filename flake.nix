{
  description = "Bitcoin Archaeological Suite & libbitcoinkernel Consensus Bridge (pinned historical devShells)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs supportedSystems (system:
          let
            pkgs = import nixpkgs {
              inherit system;
              config = {
                permittedInsecurePackages = [ "openssl-1.1.1w" ];
              };
            };
          in
          f pkgs
        );
    in
    {
      devShells = forAllSystems (pkgs:
        let
          qtPluginEnv = ''
            export QT_PLUGIN_PATH="${pkgs.qt5.qtbase.bin}/${pkgs.qt5.qtbase.qtPluginPrefix}:${pkgs.qt5.qtwayland.bin}/${pkgs.qt5.qtbase.qtPluginPrefix}"
            export QT_QPA_PLATFORM_PLUGIN_PATH="${pkgs.qt5.qtbase.bin}/${pkgs.qt5.qtbase.qtPluginPrefix}/platforms:${pkgs.qt5.qtwayland.bin}/${pkgs.qt5.qtbase.qtPluginPrefix}/platforms"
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

          # Bitcoin Core v0.8.0 (LevelDB milestone)
          v0_8 = pkgs.mkShell {
            name = "bitcoin-v0.8.0";
            buildInputs = with pkgs; [
              gcc
              gnumake
              pkg-config
              boost177
              openssl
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
          v0_9 = pkgs.mkShell {
            name = "bitcoin-v0.9.3";
            buildInputs = with pkgs; [
              gcc
              gnumake
              autoconf
              automake
              libtool
              pkg-config
              boost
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
              export BOOST_LIB_DIR="${pkgs.boost.out}/lib"
              export BOOST_INCLUDE_DIR="${pkgs.boost.dev}/include"
              ${qtPluginEnv}
            '';
          };

          # Bitcoin Core v0.10.4 (BIP-66 Strict DER era)
          v0_10 = pkgs.mkShell {
            name = "bitcoin-v0.10.4";
            buildInputs = with pkgs; [
              gcc
              gnumake
              autoconf
              automake
              libtool
              pkg-config
              boost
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
              export BOOST_LIB_DIR="${pkgs.boost.out}/lib"
              export BOOST_INCLUDE_DIR="${pkgs.boost.dev}/include"
              export PATH="${pkgs.qt5.qttools.dev}/bin:$PATH"
              ${qtPluginEnv}
            '';
          };

          # Bitcoin Core v0.16.3 (SegWit & Bech32 native milestone)
          v0_16 = pkgs.mkShell {
            name = "bitcoin-v0.16.3";
            buildInputs = with pkgs; [
              glibc
              libx11
              libxcb
              libxkbcommon
              openssl_1_1
              boost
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
              export QT_COMPOSE_CACHE_DIR=/tmp
              export QT_XKB_CONFIG_ROOT="${pkgs.xkeyboard_config}/etc/X11/xkb"
              export XKB_DEFAULT_ROOT="${pkgs.xkeyboard_config}/etc/X11/xkb"
              export QT_QPA_PLATFORM="''${QT_QPA_PLATFORM:-xcb}"
              ${qtPluginEnv}
              export LD_LIBRARY_PATH="${pkgs.lib.makeLibraryPath (with pkgs; [
                glibc libx11 libxcb libxkbcommon openssl_1_1 boost qt5.qtbase db48 zlib fontconfig freetype
              ])}:''${LD_LIBRARY_PATH:-}"
            '';
          };

          # libbitcoinkernel Python/uv audit environment
          kernel = pkgs.mkShell {
            name = "libbitcoinkernel-audit";
            buildInputs = with pkgs; [
              python313
              uv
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
