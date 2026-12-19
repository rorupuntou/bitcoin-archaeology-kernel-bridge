{ pkgs ? import <nixpkgs> { config = { permittedInsecurePackages = [ "openssl-1.1.1w" ]; }; } }:

let
  lib = pkgs.lib;
in
pkgs.mkShell {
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
    export QT_COMPOSE_CACHE_DIR=/tmp
    export QT_XKB_CONFIG_ROOT="${pkgs.xkeyboard_config}/etc/X11/xkb"
    export XKB_DEFAULT_ROOT="${pkgs.xkeyboard_config}/etc/X11/xkb"
    export QT_QPA_PLATFORM="''${QT_QPA_PLATFORM:-xcb}"
    export QT_PLUGIN_PATH="${pkgs.qt5.qtbase.bin}/${pkgs.qt5.qtbase.qtPluginPrefix}:${pkgs.qt5.qtwayland.bin}/${pkgs.qt5.qtbase.qtPluginPrefix}"
    export QT_QPA_PLATFORM_PLUGIN_PATH="${pkgs.qt5.qtbase.bin}/${pkgs.qt5.qtbase.qtPluginPrefix}/platforms:${pkgs.qt5.qtwayland.bin}/${pkgs.qt5.qtbase.qtPluginPrefix}/platforms"
    export LD_LIBRARY_PATH="${lib.makeLibraryPath (with pkgs; [ glibc libx11 libxcb libxkbcommon openssl_1_1 boost qt5.qtbase db48 zlib fontconfig freetype ])}:''${LD_LIBRARY_PATH:-}"
    echo "=== Bitcoin Core v0.16.3 Reproducible Nix Shell Ready ==="
  '';
}
