{ pkgs, tsTypes }:

let
  inherit (pkgs) lib;

  # Parse ui/bun.lock in pure Nix (no IFD, no extra flake inputs):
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
    else throw "unsupported architecture for alakir-ui: ${pkgs.stdenv.hostPlatform.system}";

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

  # Convert a bun.lock package key into package-name segments.
  # Example: "@types/node/undici-types" -> [ "@types/node" "undici-types" ]
  keyToPkgList = key:
    let
      segs = lib.splitString "/" key;
      step = acc: seg:
        if acc.scope != null then
          { scope = null; pkgs = acc.pkgs ++ [ "${acc.scope}/${seg}" ]; }
        else if lib.hasPrefix "@" seg then
          { scope = seg; pkgs = acc.pkgs; }
        else
          { scope = null; pkgs = acc.pkgs ++ [ seg ]; };
    in
    (builtins.foldl' step { scope = null; pkgs = [ ]; } segs).pkgs;

  packageEntries =
    let
      all = lib.mapAttrsToList (key: entry:
        let
          pkgList = keyToPkgList key;
          meta = builtins.elemAt entry 2;
        in
        {
          inherit key pkgList meta;
          relPath = lib.concatStringsSep "/node_modules/" pkgList;
          depth = builtins.length pkgList;
          spec = builtins.elemAt entry 0;
          urlOverride = builtins.elemAt entry 1;
          hash = builtins.elemAt entry 3;
        }
      ) lock.packages;
      filtered = builtins.filter (p: matchesPlatform p.meta) all;
    in
    builtins.sort (a: b: if a.depth != b.depth then a.depth < b.depth else a.key < b.key) filtered;

  fetchPkg = { spec, urlOverride, hash, ... }:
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

  binCommands = pkg:
    if pkg.depth != 1 || !(pkg.meta ? bin) then ""
    else
      let
        bins =
          if builtins.isAttrs pkg.meta.bin then pkg.meta.bin
          else { "${lib.last (lib.splitString "/" pkg.relPath)}" = pkg.meta.bin; };
      in
      lib.concatStringsSep "\n" (
        lib.mapAttrsToList (binName: binTarget:
          let
            clean = lib.removePrefix "./" binTarget;
          in
          ''
            chmod +x "$out/${pkg.relPath}/${clean}"
            ln -sf "../${pkg.relPath}/${clean}" "$out/.bin/${binName}"
          ''
        ) bins
      );

  # Assembled directly from bun.lock without `bun install`, so Bun's internal
  # prerelease cache-key hashing can never break offline Nix builds.
  # Cached once per bun.lock; UI source or api.ts edits never re-unpack npm deps.
  nodeModules = pkgs.runCommand "alakir-ui-node-modules"
    {
      nativeBuildInputs = [ pkgs.gnutar pkgs.gzip pkgs.nodejs_22 ]
        ++ lib.optionals pkgs.stdenv.isLinux [ pkgs.patchelf ];
    }
    ''
      mkdir -p "$out/.bin"
      ${lib.concatMapStringsSep "\n" (pkg:
        let
          tarball = fetchPkg pkg;
        in
        ''
          dir="$out/${pkg.relPath}"
          mkdir -p "$dir"
          tar -xzf ${tarball} --strip-components=1 -C "$dir"
          chmod -R u+rwX "$dir"
          ${binCommands pkg}
        ''
      ) packageEntries}

      for b in "$out"/.bin/*; do
        target="$(readlink -f "$b")"
        if [ -f "$target" ]; then
          chmod +x "$target"
          patchShebangs "$target"
        fi
      done

      ${lib.optionalString pkgs.stdenv.isLinux ''
        interp="$(cat "${pkgs.stdenv.cc}/nix-support/dynamic-linker")"
        find "$out" -type f \( -path '*/@esbuild/*/bin/*' -o -path '*/@rollup/*/bin/*' \) | while IFS= read -r bin; do
          chmod +x "$bin"
          if patchelf --print-interpreter "$bin" >/dev/null 2>&1; then
            patchelf --set-interpreter "$interp" "$bin"
          fi
        done
      ''}
    '';

  uiSrc = lib.cleanSourceWith {
    src = ./.;
    filter = path: _type:
      let
        rel = lib.removePrefix (toString ./. + "/") (toString path);
        excluded =
          rel == "node_modules" || lib.hasPrefix "node_modules/" rel
          || rel == "dist" || lib.hasPrefix "dist/" rel
          || rel == "src/api/generated.ts"
          || rel == "default.nix";
      in
      !excluded;
  };
in
pkgs.stdenv.mkDerivation {
  pname = "alakir-ui";
  version = "0.1.0";
  src = uiSrc;

  nativeBuildInputs = [ pkgs.bun pkgs.nodejs_22 ];

  buildPhase = ''
    runHook preBuild
    export HOME="$TMPDIR/home"
    mkdir -p "$HOME"

    cp -r "${nodeModules}" node_modules
    chmod -R u+w node_modules

    mkdir -p src/api
    cp "${tsTypes}/api.ts" src/api/generated.ts

    ${lib.optionalString pkgs.stdenv.isLinux ''
      export LD_LIBRARY_PATH="${lib.makeLibraryPath [ pkgs.stdenv.cc.cc.lib ]}"
    ''}

    export PATH="$PWD/node_modules/.bin:$PATH"
    tsc --noEmit
    bun test
    vite build
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out"
    cp -r dist/. "$out/"
    runHook postInstall
  '';
}
