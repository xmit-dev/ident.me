{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    xmit = {
      url = "github:xmit-co/xmit";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.flake-utils.follows = "flake-utils";
    };
  };

  outputs =
    {
      self,
      flake-utils,
      nixpkgs,
      xmit,
      ...
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
      in
      {
        devShells = {
          default = pkgs.mkShell {
            packages = with pkgs; [
              bun
              bundler
              dart-sass
              nixfmt
              gnumake
              go
              cargo
              rustc
              rustfmt
              clippy
              cmake
              curl
              jq
              openssl
              redis
              pandoc
              xmit.packages.${system}.default
            ];
          };
        };
      }
    );
}
