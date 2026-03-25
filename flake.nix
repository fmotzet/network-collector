{
  description = "Network collector - gathers network info while traveling";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              python3
              speedtest-cli
              nmap
              iw
              wirelesstools # iwgetid
              host          # DNS lookups
            ];

            shellHook = ''
              echo "network-collector dev shell loaded"
            '';
          };
        });
    };
}
