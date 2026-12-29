# Modified by APIzero for ZDA. See NOTICE.
{
  description = "ZDA: reverse engineering engine for AI agents (CLI and MCP server)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = {
    self,
    nixpkgs,
  }: let
    inherit (nixpkgs) lib;
    forAllSystems = lib.genAttrs ["x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin"];
    pkgsFor = system: nixpkgs.legacyPackages.${system};
  in {
    packages = forAllSystems (system: let
      pkgs = pkgsFor system;
    in {
      zda = pkgs.rustPlatform.buildRustPackage {
        pname = "zda";
        version = (lib.importTOML ./Cargo.toml).package.version;
        src = self;
        cargoLock.lockFile = ./Cargo.lock;

        # Only the two user-facing executables, as in docs/install.md.
        cargoBuildFlags = ["--bin" "zda" "--bin" "zda-mcp"];
        # The Nix source has no .git, so build.rs reads the commit from here.
        ZDA_BUILD_COMMIT = self.rev or self.dirtyRev or "unknown";

        # limit: the test suite needs CI fixtures and runs for a long time; CI runs it with cargo test.
        doCheck = false;

        meta = {
          description = "Fast, low-resource reverse engineering engine for agents";
          homepage = "https://github.com/MageGojo/ZDA";
          license = lib.licenses.asl20;
          mainProgram = "zda";
        };
      };
      default = self.packages.${system}.zda;
    });

    overlays.default = final: _: {zda = self.packages.${final.stdenv.hostPlatform.system}.zda;};

    devShells = forAllSystems (system: let
      pkgs = pkgsFor system;
    in {
      default = pkgs.mkShell {
        inputsFrom = [self.packages.${system}.zda];
        packages = with pkgs; [clippy rustfmt rust-analyzer python3];
        RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
      };
    });
  };
}
