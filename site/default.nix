{ pkgs }:

let
  inherit (pkgs) lib;

  # Parse site/bun.lock in pure Nix (no IFD, no extra flake inputs):
  # bun.lock is JSON with trailing commas; strip trailing commas before `}` or `]`.
  rawLock = builtins.readFile ./bun.lock;
  stripTrailingCommas = str:
    builtins.concatStringsSep "" (
      builtins.map (part:
        if builtins.isList part then builtins.head part else part
      ) (builtins.split ",([ \t\r\n]*([}]|[]]))" str)
    );
  lock = builtins.fromJSON (stripTrailingCommas rawLock);

  targetOs = if pkgs.stdenv.isDarwin then "darwin" else "linux";
  targetCpu =
    if pkgs.stdenv.hostPlatform.isAarch64 then "arm64"
    else if pkgs.stdenv.hostPlatform.isx86_64 then "x64"
    else throw "unsupported architecture for alakir-site: ${pkgs.stdenv.hostPlatform.system}";

  matchesPlatform = meta:
    let
      osOk = !(meta ? os) || (
        if builtins.isList meta.os then builtins.elem targetOs meta.os else meta.os == targetOs
      );
      cpuOk = !(meta ? cpu) || (
        if builtins.isList meta.cpu then builtins.elem targetCpu meta.cpu else meta.cpu == targetCpu
      );
    in
    osOk && cpuOk;

  parseSpec = spec:
    let
      parts = lib.splitString "@" spec;
      version = lib.last parts;
      name = lib.concatStringsSep "@" (lib.init parts);
      tarballBase = lib.last (lib.splitString "/" name);
    in
    { inherit name version tarballBase; };

  rawEntries = builtins.filter (e: matchesPlatform (builtins.elemAt e 2)) (builtins.attrValues lock.packages);
  bySpec = builtins.listToAttrs (
    builtins.map (entry: {
      name = builtins.elemAt entry 0;
      value = {
        spec = builtins.elemAt entry 0;
        urlOverride = builtins.elemAt entry 1;
        hash = builtins.elemAt entry 3;
      };
    }) rawEntries
  );

  fetchPkg = { spec, urlOverride, hash }:
    let
      p = parseSpec spec;
      url =
        if urlOverride != "" then urlOverride
        else "https://registry.npmjs.org/${p.name}/-/${p.tarballBase}-${p.version}.tgz";
    in
    pkgs.fetchurl {
      name = "${builtins.replaceStrings [ "/" "@" ] [ "-" "" ] p.name}-${p.version}.tgz";
      inherit url hash;
    };

  # Cached once per bun.lock; changing Markdown or HTML never re-unpacks npm deps.
  bunCache = pkgs.runCommand "alakir-site-bun-cache"
    {
      nativeBuildInputs = [ pkgs.gnutar pkgs.gzip ];
    }
    ''
      mkdir -p "$out"
      ${lib.concatMapStringsSep "\n" (pkg:
        let
          tarball = fetchPkg pkg;
        in
        ''
          dir="$out/${pkg.spec}@@@1"
          mkdir -p "$dir"
          tar -xzf ${tarball} --strip-components=1 -C "$dir"
          chmod -R u+rwX "$dir"
        ''
      ) (builtins.attrValues bySpec)}
    '';

  siteSrc = lib.cleanSourceWith {
    src = ./.;
    filter = path: _type:
      let
        rel = lib.removePrefix (toString ./. + "/") (toString path);
        excluded =
          rel == "node_modules" || lib.hasPrefix "node_modules/" rel
          || rel == "dist" || lib.hasPrefix "dist/" rel
          || rel == ".astro" || lib.hasPrefix ".astro/" rel
          || rel == "default.nix";
      in
      !excluded;
  };
in
pkgs.stdenv.mkDerivation {
  pname = "alakir-site";
  version = "0.1.0";
  src = siteSrc;

  nativeBuildInputs = [ pkgs.bun pkgs.nodejs_22 ] ++ lib.optionals pkgs.stdenv.isLinux [ pkgs.patchelf ];

  ASTRO_TELEMETRY_DISABLED = "1";

  buildPhase = ''
    runHook preBuild
    export HOME="$TMPDIR/home"
    mkdir -p "$HOME"
    export BUN_INSTALL_CACHE_DIR="$TMPDIR/bun-cache"
    cp -r "${bunCache}" "$BUN_INSTALL_CACHE_DIR"
    chmod -R u+w "$BUN_INSTALL_CACHE_DIR"

    bun install --offline --frozen-lockfile --ignore-scripts --backend=copyfile --no-progress
    for b in node_modules/.bin/*; do
      target="$(readlink -f "$b")"
      if [ -f "$target" ]; then
        patchShebangs "$target"
      fi
    done
    ${lib.optionalString pkgs.stdenv.isLinux ''
      interp="$(cat "$NIX_CC/nix-support/dynamic-linker")"
      find node_modules -type f \( -path '*/@pagefind/*/bin/*' -o -path '*/@esbuild/*/bin/*' \) | while IFS= read -r bin; do
        if patchelf --print-interpreter "$bin" >/dev/null 2>&1; then
          patchelf --set-interpreter "$interp" "$bin"
        fi
      done
      export LD_LIBRARY_PATH="${lib.makeLibraryPath [ pkgs.stdenv.cc.cc.lib ]}"
    ''}

    export PATH="$PWD/node_modules/.bin:$PATH"
    export npm_config_offline=true
    export npm_config_cache="$TMPDIR/npm-cache"
    bun --bun run build
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out"
    cp -r dist/. "$out/"
    runHook postInstall
  '';
}
