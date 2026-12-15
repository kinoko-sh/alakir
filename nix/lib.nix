# Declarative Nix packaging helpers and `mkFlake` entrypoint for Alakir apps.
#
# Core design:
# - Code explains what it needs (`alakir_manifest()`).
# - Flake defines what it gets (concrete routes, secrets, logical->physical bindings, capabilities).
# - Same built `.wasm` deploys unchanged to arbitrary environments (`prod`, `dev`, `pr-42`)
#   via `alakir deploy --env <name>` (`alakirEnv.<system>`).
{
  self,
  nixpkgs,
  crane,
  rust-overlay,
}:
let
  alakirFlake = self;
  lib = nixpkgs.lib;

  defaultCaps = {
    secrets = [ ];
    databases = [ ];
    streams = [ ];
    dos = [ ];
    services = [ ];
    jobs = [ ];
    cas = [ ];
    leases = [ ];
    egress = [ ];
    sandbox = null;
  };

  uniqueList = xs: lib.unique xs;

  # Normalize a route entry:
  # - "example.com"              -> { host = "example.com"; path_prefix = "/"; }
  # - "example.com/api"          -> { host = "example.com"; path_prefix = "/api"; }
  # - "example.com/rooms=Room"   -> { host = "example.com"; path_prefix = "/rooms"; do_class = "Room"; }
  # - { host, path_prefix, ... } -> unchanged
  normalizeRoute =
    r:
    if builtins.isAttrs r then
      r
    else
      let
        eqParts = lib.splitString "=" r;
        hasDo = builtins.length eqParts > 1;
        base = builtins.elemAt eqParts 0;
        doClass = lib.concatStringsSep "=" (lib.tail eqParts);
        slashParts = lib.splitString "/" base;
        host = builtins.elemAt slashParts 0;
        rest = lib.concatStringsSep "/" (lib.tail slashParts);
        pathPrefix = if builtins.length slashParts == 1 || rest == "" then "/" else "/${rest}";
      in
      {
        inherit host;
        path_prefix = pathPrefix;
      }
      // (if hasDo then { do_class = doClass; } else { });

  # Normalize healthcheck shorthand: `"/healthz"` -> `{ HttpGet = { path = "/healthz"; }; }`.
  normalizeHealthcheck =
    hc:
    if builtins.isString hc then
      {
        HttpGet = {
          path = hc;
        };
      }
    else
      hc;

  parseOps =
    defaultOps: raw:
    let
      parts = lib.splitString ":" raw;
    in
    if builtins.length parts > 1 then
      {
        target = builtins.elemAt parts 0;
        ops = lib.filter (s: s != "") (lib.splitString "," (lib.concatStringsSep ":" (lib.tail parts)));
      }
    else
      {
        target = raw;
        ops = defaultOps;
      };

  # Normalize a DO capability entry:
  # - "Session"              -> { class = "Session"; ops = ["call" "cast"]; }
  # - "djinn/Catalog:call"   -> { worker = "djinn"; class = "Catalog"; ops = ["call"]; }
  normalizeDoCap =
    d:
    if builtins.isAttrs d then
      d
    else
      let
        parsed = parseOps [ "call" "cast" ] d;
        slashParts = lib.splitString "/" parsed.target;
      in
      if builtins.length slashParts > 1 then
        {
          worker = builtins.elemAt slashParts 0;
          class = lib.concatStringsSep "/" (lib.tail slashParts);
          ops = parsed.ops;
        }
      else
        {
          class = parsed.target;
          ops = parsed.ops;
        };

  # Normalize a Stream capability entry:
  # - "events"         -> { stream = "events"; ops = ["produce" "consume"]; }
  # - "events:produce" -> { stream = "events"; ops = ["produce"]; }
  normalizeStreamCap =
    s:
    if builtins.isAttrs s then
      s
    else
      let
        parsed = parseOps [ "produce" "consume" ] s;
      in
      {
        stream = parsed.target;
        ops = parsed.ops;
      };

  # Normalize `secrets` (either `{ ENV_VAR = "cluster/secret"; }` or `["cluster/secret"]`)
  # merged with explicit `secret_env`, returning `{ secretFiles, secretEnv, capSecrets }`.
  normalizeSecrets =
    {
      secrets ? [ ],
      secret_env ? { },
      required_secrets ? [ ],
    }:
    let
      secretFiles = if builtins.isList secrets then secrets else [ ];
      extraSecretEnv = if builtins.isAttrs secrets then secrets else { };
      secretEnv = secret_env // extraSecretEnv;
      capSecrets = uniqueList (secretFiles ++ required_secrets ++ builtins.attrValues secretEnv);
    in
    {
      inherit secretFiles secretEnv capSecrets;
    };

  # Normalize a simple named resource field (databases, jobs, services) accepting either:
  # - list:    ["djinn"]                 -> no alias binding, physical = ["djinn"]
  # - attrset: { main = "djinn-pr-42"; } -> bindings.main = "djinn-pr-42", physical = ["djinn-pr-42"]
  normalizeNamedResource =
    val:
    if builtins.isAttrs val then
      {
        bindings = val;
        physical = uniqueList (builtins.attrValues val);
      }
    else
      {
        bindings = { };
        physical = uniqueList val;
      };

  normalizeStreamsResource =
    val:
    if builtins.isAttrs val then
      {
        bindings = lib.mapAttrs (
          _: v: if builtins.isAttrs v then v.stream else (parseOps [ "produce" "consume" ] v).target
        ) val;
        caps = map normalizeStreamCap (builtins.attrValues val);
      }
    else
      {
        bindings = { };
        caps = map normalizeStreamCap val;
      };

  normalizeDosResource =
    val:
    if builtins.isAttrs val then
      {
        bindings = lib.mapAttrs (
          _: v:
          if builtins.isAttrs v then
            if (v.worker or null) != null then "${v.worker}/${v.class}" else v.class
          else
            (parseOps [ "call" "cast" ] v).target
        ) val;
        caps = map normalizeDoCap (builtins.attrValues val);
      }
    else
      {
        bindings = { };
        caps = map normalizeDoCap val;
      };

  compactBindings =
    b:
    lib.filterAttrs (_: v: v != { }) b;

  defaultExecFor =
    package: exec:
    if exec != null then
      exec
    else
      let
        binName = package.meta.mainProgram or package.pname or package.name or null;
      in
      if binName != null then
        [ "bin/${binName}" ]
      else
        throw "alakir: `exec` is required when `package` does not set `meta.mainProgram` or `pname`";

  mkCapsMerged =
    {
      capabilities ? { },
      capSecrets ? [ ],
      capDatabases ? [ ],
      capStreams ? [ ],
      capServices ? [ ],
      capJobs ? [ ],
      capDos ? [ ],
      cas ? [ ],
      leases ? [ ],
      egress ? [ ],
      sandbox ? null,
    }:
    let
      raw = defaultCaps // capabilities;
    in
    {
      secrets = uniqueList (raw.secrets ++ capSecrets);
      databases = uniqueList (raw.databases ++ capDatabases);
      streams = uniqueList ((map normalizeStreamCap raw.streams) ++ capStreams);
      dos = uniqueList ((map normalizeDoCap raw.dos) ++ capDos);
      services = uniqueList (raw.services ++ capServices);
      jobs = uniqueList (raw.jobs ++ capJobs);
      cas = uniqueList (raw.cas ++ cas);
      leases = uniqueList (raw.leases ++ leases);
      egress = uniqueList (raw.egress ++ egress);
      sandbox = if sandbox != null then sandbox else raw.sandbox;
    };

  alakirLib = {
    mkStream =
      {
        name ? null,
        mode ? "durable",
        partitions ? 1,
        retention_ms ? 604800000,
      }:
      (if name != null then { inherit name; } else { })
      // {
        inherit
          mode
          partitions
          retention_ms
          ;
      };

    mkDatabase =
      {
        name ? null,
        replicas ? 1,
        pg_port ? 0,
        idle_suspend_ms ? null,
        archive ? null,
        placement ? { },
      }:
      (if name != null then { inherit name; } else { })
      // {
        inherit
          replicas
          pg_port
          idle_suspend_ms
          archive
          placement
          ;
      };

    mkService =
      {
        name ? null,
        app ? null,
        environment ? null,
        package ? null,
        store_path ? null,
        exec ? null,
        replicas ? 1,
        routes ? [ ],
        healthcheck ? null,
        resources ? {
          memory_mb = 256;
          cpu_millicores = 250;
        },
        env ? { },
        secrets ? [ ],
        secret_env ? { },
        databases ? [ ],
        streams ? [ ],
        services ? [ ],
        jobs ? [ ],
        dos ? [ ],
        cas ? [ ],
        leases ? [ ],
        egress ? [ ],
        sandbox ? null,
        placement ? { },
        strategy ? "Rolling",
        internal_port ? null,
        pre_deploy ? null,
        capabilities ? { },
      }:
      let
        resolvedStore =
          if store_path != null then
            "${store_path}"
          else if package != null then
            "${package}"
          else
            throw "alakir.mkService: `package` (or `store_path`) is required";
        resolvedExec =
          if exec != null then
            exec
          else if package != null then
            defaultExecFor package null
          else
            throw "alakir.mkService: `exec` is required when `store_path` is passed directly";
        sec = normalizeSecrets { inherit secrets secret_env; };
        dbs = normalizeNamedResource databases;
        st = normalizeStreamsResource streams;
        svcs = normalizeNamedResource services;
        js = normalizeNamedResource jobs;
        ds = normalizeDosResource dos;
      in
      (if name != null then { inherit name; } else { })
      // (if app != null then { inherit app; } else { })
      // (if environment != null then { inherit environment; } else { })
      // {
        store_path = resolvedStore;
        exec = resolvedExec;
        routes = map normalizeRoute routes;
        healthcheck = normalizeHealthcheck healthcheck;
        secrets = sec.secretFiles;
        secret_env = sec.secretEnv;
        databases = dbs.physical;
        inherit
          replicas
          resources
          env
          placement
          strategy
          internal_port
          pre_deploy
          ;
        capabilities = mkCapsMerged {
          inherit
            capabilities
            cas
            leases
            egress
            sandbox
            ;
          capSecrets = sec.capSecrets;
          capDatabases = dbs.physical;
          capStreams = st.caps;
          capServices = svcs.physical;
          capJobs = js.physical;
          capDos = ds.caps;
        };
      };

    mkJob =
      {
        name ? null,
        app ? null,
        environment ? null,
        package ? null,
        store_path ? null,
        exec ? null,
        resources ? {
          memory_mb = 256;
          cpu_millicores = 250;
        },
        env ? { },
        secrets ? [ ],
        secret_env ? { },
        databases ? [ ],
        streams ? [ ],
        services ? [ ],
        jobs ? [ ],
        dos ? [ ],
        cas ? [ ],
        leases ? [ ],
        egress ? [ ],
        sandbox ? null,
        placement ? { },
        max_retries ? 3,
        capabilities ? { },
      }:
      let
        resolvedStore =
          if store_path != null then
            "${store_path}"
          else if package != null then
            "${package}"
          else
            throw "alakir.mkJob: `package` (or `store_path`) is required";
        resolvedExec =
          if exec != null then
            exec
          else if package != null then
            defaultExecFor package null
          else
            throw "alakir.mkJob: `exec` is required when `store_path` is passed directly";
        sec = normalizeSecrets { inherit secrets secret_env; };
        dbs = normalizeNamedResource databases;
        st = normalizeStreamsResource streams;
        svcs = normalizeNamedResource services;
        js = normalizeNamedResource jobs;
        ds = normalizeDosResource dos;
      in
      (if name != null then { inherit name; } else { })
      // (if app != null then { inherit app; } else { })
      // (if environment != null then { inherit environment; } else { })
      // {
        store_path = resolvedStore;
        exec = resolvedExec;
        secrets = sec.secretFiles;
        secret_env = sec.secretEnv;
        databases = dbs.physical;
        inherit
          resources
          env
          placement
          max_retries
          ;
        capabilities = mkCapsMerged {
          inherit
            capabilities
            cas
            leases
            egress
            sandbox
            ;
          capSecrets = sec.capSecrets;
          capDatabases = dbs.physical;
          capStreams = st.caps;
          capServices = svcs.physical;
          capJobs = js.physical;
          capDos = ds.caps;
        };
      };

    mkDo =
      {
        name,
        idle_hibernate_ms ? 30000,
        max_fuel ? 10000000,
        max_memory_mb ? 32,
      }:
      {
        inherit
          name
          idle_hibernate_ms
          max_fuel
          max_memory_mb
          ;
        workflow = false;
      };

    mkWorkflow =
      {
        name,
        idle_hibernate_ms ? 30000,
        max_fuel ? 10000000,
        max_memory_mb ? 32,
      }:
      {
        inherit
          name
          idle_hibernate_ms
          max_fuel
          max_memory_mb
          ;
        workflow = true;
      };

    mkWorker =
      {
        name ? null,
        app ? null,
        environment ? null,
        runtime ? null,
        wasm ? null,
        wasm_path ? null,
        wasm_digest ? null,
        wasm_len ? null,
        assets ? null,
        assets_dir ? null,
        assets_digest ? null,
        routes ? [ ],
        do_classes ? [ ],
        env ? { },
        secrets ? [ ],
        secret_env ? { },
        required_secrets ? [ ],
        databases ? [ ],
        streams ? [ ],
        services ? [ ],
        jobs ? [ ],
        dos ? [ ],
        cas ? [ ],
        leases ? [ ],
        egress ? [ ],
        bindings ? { },
        max_fuel ? null,
        max_memory_mb ? null,
        reply_timeout_ms ? null,
        capabilities ? { },
      }:
      let
        resolvedWasm =
          if wasm_path != null then
            "${wasm_path}"
          else if wasm != null then
            "${wasm}"
          else
            null;
        _checkWasm =
          if resolvedWasm == null && wasm_digest == null then
            throw "alakir.mkWorker: `wasm`, `wasm_path`, or `wasm_digest` is required"
          else
            null;
        resolvedAssets = if assets_dir != null then assets_dir else assets;
        sec = normalizeSecrets { inherit secrets secret_env required_secrets; };
        dbs = normalizeNamedResource databases;
        st = normalizeStreamsResource streams;
        svcs = normalizeNamedResource services;
        js = normalizeNamedResource jobs;
        ds = normalizeDosResource dos;
        mergedBindings = compactBindings {
          databases = dbs.bindings // (bindings.databases or { });
          jobs = js.bindings // (bindings.jobs or { });
          streams = st.bindings // (bindings.streams or { });
          services = svcs.bindings // (bindings.services or { });
          dos = ds.bindings // (bindings.dos or { });
        };
      in
      builtins.seq _checkWasm (
        (if name != null then { inherit name; } else { })
        // (if app != null then { inherit app; } else { })
        // (if environment != null then { inherit environment; } else { })
        // (if runtime != null then { inherit runtime; } else { })
        // (if resolvedWasm != null then { wasm_path = resolvedWasm; } else { })
        // (if wasm_digest != null then { inherit wasm_digest; } else { })
        // (if wasm_len != null then { inherit wasm_len; } else { })
        // (if resolvedAssets != null then { assets_dir = "${resolvedAssets}"; } else { })
        // (if assets_digest != null then { inherit assets_digest; } else { })
        // (if mergedBindings != { } then { bindings = mergedBindings; } else { })
        // {
          routes = map normalizeRoute routes;
          secret_env = sec.secretEnv;
          required_secrets = uniqueList (required_secrets ++ sec.secretFiles);
          databases = dbs.physical;
          inherit
            do_classes
            env
            max_fuel
            max_memory_mb
            reply_timeout_ms
            ;
          capabilities = mkCapsMerged {
            inherit
              capabilities
              cas
              leases
              egress
              ;
            capSecrets = sec.capSecrets;
            capDatabases = dbs.physical;
            capStreams = st.caps;
            capServices = svcs.physical;
            capJobs = js.physical;
            capDos = ds.caps;
          };
        }
      );

    mkAuthRealm =
      {
        signup ? {
          kind = "invite_only";
        },
        passkeys ? true,
        require_uv ? true,
        oidc ? [ ],
        rp_id ? null,
        access_ttl_secs ? 0,
        session_ttl_secs ? 1209600,
      }:
      {
        inherit
          signup
          passkeys
          require_uv
          oidc
          rp_id
          access_ttl_secs
          session_ttl_secs
          ;
      };

    mkApp =
      {
        app ? null,
        environment ? null,
        databases ? { },
        streams ? { },
        auth_realms ? { },
        services ? { },
        workers ? { },
        jobs ? { },
        crons ? { },
      }:
      let
        normalizeMap = f: m: if builtins.isAttrs m then lib.mapAttrs (_: v: f v) m else map f m;
      in
      (if app != null then { inherit app; } else { })
      // (if environment != null then { inherit environment; } else { })
      // {
        kind = "app";
        databases = normalizeMap alakirLib.mkDatabase databases;
        streams = normalizeMap alakirLib.mkStream streams;
        services = normalizeMap alakirLib.mkService services;
        workers = normalizeMap alakirLib.mkWorker workers;
        jobs = normalizeMap alakirLib.mkJob jobs;
        inherit auth_realms crons;
      };
  };

  # Single declarative entrypoint for an entire Alakir repository `flake.nix`.
  mkFlake =
    {
      self ? null,
      src,
      pname ? null,
      version ? "0.1.0",
      systems ? [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ],
      allowUnfree ? false,
      rust ? null,
      app ? null,
      env ? null,
      defaultEnv ? "prod",
      ci ? { },
      packages ? null,
      devShell ? null,
    }:
    let
      _unusedSelf = self;
      pkgsFor =
        system:
        import nixpkgs {
          inherit system;
          overlays = [ (import rust-overlay) ];
          config = lib.optionalAttrs allowUnfree { allowUnfree = true; };
        };
      forAllSystems = f: lib.genAttrs systems (system: f (pkgsFor system));

      mkForPkgs =
        pkgs:
        let
          rustCfg =
            if rust == null then
              null
            else
              {
                extraFiles = [ ];
                wasm = { };
                bins = { };
                cargoLock = null;
                nativeBuildInputs = [ ];
                checkWorkspace = true;
                vendorAlakirSdk = false;
                patchSrc = null;
              }
              // rust;

          rustBuilt =
            if rustCfg == null then
              {
                build = { };
                checks = { };
                toolchain = null;
              }
            else
              let
                hasWasm = rustCfg.wasm != { };
                toolchain =
                  rustCfg.toolchain or (pkgs.rust-bin.stable.latest.minimal.override {
                    extensions = [
                      "rustfmt"
                      "clippy"
                    ];
                    targets = lib.optionals hasWasm [ "wasm32-unknown-unknown" ];
                  });
                craneLib = (crane.mkLib pkgs).overrideToolchain (_: toolchain);
                extraMatchers = map (pat: path: _type: builtins.match pat path != null) rustCfg.extraFiles;
                rawSrc = pkgs.lib.cleanSourceWith {
                  inherit src;
                  filter =
                    path: type:
                    (craneLib.filterCargoSources path type)
                    || (builtins.any (m: m path type) extraMatchers);
                };
                vendorAlakirPatch =
                  name: base:
                  pkgs.runCommand name { } ''
                    cp -r ${base} $out
                    chmod -R u+w $out
                    mkdir -p $out/.vendor-alakir
                    cp -r ${alakirFlake}/crates/alakir-sdk $out/.vendor-alakir/alakir-sdk
                    cp -r ${alakirFlake}/crates/alakir-sdk-macros $out/.vendor-alakir/alakir-sdk-macros
                    chmod -R u+w $out/.vendor-alakir
                    for toml in $out/.vendor-alakir/alakir-sdk/Cargo.toml $out/.vendor-alakir/alakir-sdk-macros/Cargo.toml; do
                      substituteInPlace "$toml" \
                        --replace-fail 'version.workspace = true' 'version = "0.1.0"' \
                        --replace-fail 'edition.workspace = true' 'edition = "2024"' \
                        --replace-fail 'license.workspace = true' 'license = "MIT OR Apache-2.0"'
                    done
                    substituteInPlace $out/Cargo.toml \
                      --replace-fail '../alakir/crates/alakir-sdk' '.vendor-alakir/alakir-sdk'
                  '';
                applyPatch =
                  name: base:
                  let
                    p1 = if rustCfg.vendorAlakirSdk then vendorAlakirPatch name base else base;
                  in
                  if rustCfg.patchSrc != null then rustCfg.patchSrc pkgs p1 else p1;
                effectiveSrc = applyPatch "alakir-app-src" rawSrc;
                effectiveDummySrc = applyPatch "alakir-app-dummy-src" (craneLib.mkDummySrc { src = rawSrc; });
                inferredName =
                  if pname != null then
                    pname
                  else if rustCfg.bins != { } then
                    builtins.head (builtins.attrNames rustCfg.bins)
                  else if rustCfg.wasm != { } then
                    builtins.head (builtins.attrNames rustCfg.wasm)
                  else
                    "alakir-app";
                cargoVendorDir =
                  if rustCfg.cargoLock != null then
                    craneLib.vendorCargoDeps { cargoLock = rustCfg.cargoLock; }
                  else
                    craneLib.vendorCargoDeps { cargoLock = src + "/Cargo.lock"; };
                commonArgs = {
                  pname = inferredName;
                  inherit version cargoVendorDir;
                  src = effectiveSrc;
                  dummySrc = effectiveDummySrc;
                  strictDeps = true;
                  nativeBuildInputs = rustCfg.nativeBuildInputs;
                };
                cargoArtifacts = craneLib.buildDepsOnly (
                  commonArgs
                  // {
                    doCheck = false;
                  }
                );
                wasmPkgFlags = lib.concatMapStringsSep " " (
                  wName: "-p ${rustCfg.wasm.${wName}.package or wName}"
                ) (builtins.attrNames rustCfg.wasm);
                wasmDeps = lib.optionalAttrs hasWasm {
                  artifacts = craneLib.buildDepsOnly (
                    commonArgs
                    // {
                      pname = "${inferredName}-wasm-deps";
                      cargoExtraArgs = "${wasmPkgFlags} --target wasm32-unknown-unknown";
                      doCheck = false;
                    }
                  );
                };
                wasmPkgs = lib.mapAttrs (
                  wName: wSpec:
                  let
                    pkgName = wSpec.package or wName;
                    artifactName = wSpec.artifact or (builtins.replaceStrings [ "-" ] [ "_" ] pkgName);
                    extraArgs = wSpec.cargoExtraArgs or "";
                  in
                  craneLib.buildPackage (
                    commonArgs
                    // {
                      pname = wName;
                      cargoArtifacts = wasmDeps.artifacts;
                      cargoExtraArgs = "-p ${pkgName} --target wasm32-unknown-unknown ${extraArgs}";
                      doCheck = false;
                      installPhaseCommand = ''
                        mkdir -p "$out/lib"
                        cp "target/wasm32-unknown-unknown/release/${artifactName}.wasm" "$out/lib/${artifactName}.wasm"
                      '';
                    }
                  )
                ) rustCfg.wasm;
                binPkgs = lib.mapAttrs (
                  bName: bSpec:
                  let
                    pkgName = bSpec.package or bName;
                    binName = bSpec.bin or pkgName;
                    extraArgs = bSpec.cargoExtraArgs or "";
                    rawBin = craneLib.buildPackage (
                      commonArgs
                      // {
                        pname = bName;
                        inherit cargoArtifacts;
                        cargoExtraArgs = "-p ${pkgName} ${extraArgs}";
                        doCheck = false;
                        meta.mainProgram = binName;
                      }
                    );
                    runtimeDeps = if bSpec ? runtimeDeps then bSpec.runtimeDeps pkgs else [ ];
                  in
                  if runtimeDeps == [ ] then
                    rawBin
                  else
                    pkgs.symlinkJoin {
                      name = bName;
                      paths = [ rawBin ];
                      nativeBuildInputs = [ pkgs.makeWrapper ];
                      meta.mainProgram = binName;
                      postBuild = ''
                        wrapProgram "$out/bin/${binName}" \
                          --prefix PATH : "${lib.makeBinPath runtimeDeps}" \
                          --set-default SSL_CERT_FILE "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
                      '';
                    }
                ) rustCfg.bins;
                rustChecks =
                  (lib.optionalAttrs (rustCfg.checkWorkspace && (ci.checks or true)) {
                    fmt = craneLib.cargoFmt {
                      pname = inferredName;
                      inherit version;
                      src = effectiveSrc;
                    };
                    clippy = craneLib.cargoClippy (
                      commonArgs
                      // {
                        inherit cargoArtifacts;
                        cargoClippyExtraArgs = "--workspace --all-targets -- -D warnings";
                      }
                    );
                    tests = craneLib.cargoTest (
                      commonArgs
                      // {
                        inherit cargoArtifacts;
                        cargoTestExtraArgs = "--workspace";
                      }
                    );
                  })
                  // wasmPkgs
                  // binPkgs;
              in
              {
                build = wasmPkgs // binPkgs;
                checks = rustChecks;
                inherit toolchain;
              };

          evalEnvApp =
            envName:
            let
              ctx = {
                inherit pkgs;
                system = pkgs.system;
                build = rustBuilt.build;
                lib = alakirLib;
                name = envName;
              };
              rawSpec =
                if env != null then
                  env ctx
                else if app != null then
                  app ctx
                else
                  null;
            in
            if rawSpec == null then null else alakirLib.mkApp rawSpec;

          defaultAppSpec = evalEnvApp defaultEnv;

          deployCfg = ci.deploy or null;
          deployEnvName = if deployCfg != null then deployCfg.env or defaultEnv else defaultEnv;
          deployAppSpec = if deployCfg != null then evalEnvApp deployEnvName else defaultAppSpec;

          deployScript =
            if deployAppSpec == null then
              null
            else
              let
                appJson = pkgs.writeText "${deployEnvName}-app.json" (builtins.toJSON deployAppSpec);
                defaultHealth = if deployCfg != null then deployCfg.healthUrl or "" else "";
              in
              pkgs.writeShellApplication {
                name = "alakir-app-deploy";
                runtimeInputs = [
                  alakirFlake.packages.${pkgs.system}.default
                  pkgs.curl
                ];
                text = ''
                  set -euo pipefail
                  API="''${ALAKIR_API:-127.0.0.1:7400}"
                  HEALTH="''${HEALTH_URL:-${defaultHealth}}"
                  echo "==> Deploying app bundle (${appJson}) to $API"
                  alakir deploy "${appJson}" --api "$API" --wait
                  if [ -n "$HEALTH" ]; then
                    echo "==> Verifying $HEALTH"
                    curl -fsS --retry 10 --retry-delay 1 --retry-all-errors "$HEALTH"
                    echo ""
                  fi
                '';
              };

          extraPkgs =
            if packages != null then
              packages {
                inherit pkgs;
                system = pkgs.system;
                build = rustBuilt.build;
              }
            else
              { };

          allPkgs =
            rustBuilt.build
            // extraPkgs
            // (lib.optionalAttrs (deployScript != null) { deploy = deployScript; });

          defaultPkg =
            if allPkgs ? default then
              allPkgs.default
            else if rustCfg != null && rustCfg.bins != { } then
              rustBuilt.build.${builtins.head (builtins.attrNames rustCfg.bins)}
            else if rustCfg != null && rustCfg.wasm != { } then
              rustBuilt.build.${builtins.head (builtins.attrNames rustCfg.wasm)}
            else if deployScript != null then
              deployScript
            else
              null;

          allChecks =
            rustBuilt.checks
            // (lib.optionalAttrs (deployScript != null) { deploy = deployScript; });
        in
        {
          packages = allPkgs // (lib.optionalAttrs (defaultPkg != null) { default = defaultPkg; });
          checks = allChecks;
          appSpec = defaultAppSpec;
          evalEnv = evalEnvApp;
          shell =
            if devShell != null then
              devShell {
                inherit pkgs;
                toolchain = rustBuilt.toolchain;
              }
            else
              pkgs.mkShell {
                packages =
                  [ alakirFlake.packages.${pkgs.system}.default ]
                  ++ lib.optionals (rustBuilt.toolchain != null) [ rustBuilt.toolchain ];
              };
        };

      ciSystem = ci.system or "x86_64-linux";
      ciDeploy = ci.deploy or null;
      ciFuzz = ci.fuzz or [ ];

      ciFuzzSuites = map (
        f:
        let
          wasmKey = f.wasm;
          suiteSys = f.system or ciSystem;
          checkRef = "checks.${suiteSys}.${wasmKey}";
          pkgName =
            if rust != null && (rust.wasm or { }) ? ${wasmKey} then
              rust.wasm.${wasmKey}.package or wasmKey
            else
              wasmKey;
          artifactName =
            if rust != null && (rust.wasm or { }) ? ${wasmKey} then
              rust.wasm.${wasmKey}.artifact or (builtins.replaceStrings [ "-" ] [ "_" ] pkgName)
            else
              builtins.replaceStrings [ "-" ] [ "_" ] pkgName;
        in
        {
          name = f.name;
          needs = f.needs or [ checkRef ];
          wasm_source = checkRef;
          wasm_rel_path = f.wasmRelPath or "lib/${artifactName}.wasm";
          time = f.time or "15s";
          time_limit = f.timeLimit or "30s";
          system = suiteSys;
        }
        // (lib.optionalAttrs (f ? seed) { seed = f.seed; })
      ) ciFuzz;

      defaultDeployNeeds =
        (map (c: "checks.${ciSystem}.${c}") (
          (lib.optionals (rust != null && (rust.checkWorkspace or true) && (ci.checks or true)) [
            "fmt"
            "clippy"
            "tests"
          ])
          ++ (lib.optionals (rust != null) (
            (builtins.attrNames (rust.wasm or { })) ++ (builtins.attrNames (rust.bins or { }))
          ))
          ++ [ "deploy" ]
        ))
        ++ (map (f: "fuzz:${f.name}") ciFuzz);

      ciEffects =
        if ciDeploy == null then
          [ ]
        else if app == null && env == null then
          throw "alakir.mkFlake: `ci.deploy` requires `app` or `env` to be defined"
        else
          let
            effectName = ciDeploy.name or "deploy-${ciDeploy.env or defaultEnv}";
            branch = ciDeploy.branch or "main";
            onlyRef = ciDeploy.onlyRef or (if branch == null then null else "refs/heads/${branch}");
          in
          [
            (
              {
                name = effectName;
                needs = ciDeploy.needs or defaultDeployNeeds;
                store_path = "checks.${ciSystem}.deploy";
                exec = [ "bin/alakir-app-deploy" ];
                env =
                  {
                    ALAKIR_API = ciDeploy.api or "127.0.0.1:7400";
                  }
                  // (lib.optionalAttrs (ciDeploy ? healthUrl && ciDeploy.healthUrl != null) {
                    HEALTH_URL = ciDeploy.healthUrl;
                  })
                  // (ciDeploy.envVars or { });
                secret_env =
                  (lib.optionalAttrs (ciDeploy ? tokenSecret && ciDeploy.tokenSecret != null) {
                    ALAKIR_TOKEN = ciDeploy.tokenSecret;
                  })
                  // (ciDeploy.secretEnv or { });
                placement = ciDeploy.placement or { };
                system = ciSystem;
                concurrency_group = ciDeploy.concurrencyGroup or effectName;
              }
              // (lib.optionalAttrs (onlyRef != null) { only_ref = onlyRef; })
            )
          ];

      perSystem = forAllSystems mkForPkgs;
    in
    {
      packages = lib.mapAttrs (_: v: v.packages) perSystem;
      checks = lib.mapAttrs (_: v: v.checks) perSystem;
      devShells = lib.mapAttrs (_: v: { default = v.shell; }) perSystem;
    }
    // (lib.optionalAttrs (app != null || env != null) {
      alakir = lib.mapAttrs (_: v: { default = v.appSpec; }) perSystem;
      alakirEnv = lib.mapAttrs (_: v: v.evalEnv) perSystem;
    })
    // (lib.optionalAttrs (ciEffects != [ ] || ciFuzzSuites != [ ]) {
      alakirCi =
        (lib.optionalAttrs (ciEffects != [ ]) { effects = ciEffects; })
        // (lib.optionalAttrs (ciFuzzSuites != [ ]) { fuzzSuites = ciFuzzSuites; });
    });
in
{
  alakir = alakirLib;
  inherit mkFlake;
}
