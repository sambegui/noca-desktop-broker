# Reference NixOS module: isolated NOCA KVM guest network and host-side MCP broker.
#
# Copy this file into a NixOS configuration (for example, `noca-desktop.nix`),
# import it from `configuration.nix`, and place the broker script at
# `noca/server.py` (a copy of `broker/server.py`) next to the target module path.
# Adjust the CHANGE ME values for your host before switching.
#
# Design:
# - Leaves existing libvirt networks and virtual machines untouched.
# - Install an independent nftables table (`inet noca_vm_isolation`) at priority -20
#   so guest isolation runs before both the NixOS firewall and libvirt's dynamically
#   inserted FORWARD rules, regardless of start order.
# - Runs the broker as an unprivileged static user with LoadCredential= tmpfs files;
#   the CA private key never enters the broker process.
# - Proxies noVNC (guest loopback 127.0.0.1:6080) to host loopback 127.0.0.1:16080
#   through a hardened SSH tunnel.
{ pkgs, ... }:

let
  # CHANGE ME: set to your host's tailnet IPv4 (or another private reachable IP).
  # Leaving 127.0.0.1 is fail-closed for remote cells until you change it and open
  # the tailnet ACL for tcp:18782.
  brokerBindHost = "127.0.0.1";
  brokerPort = 18782;
  certsDir = "/etc/noca-desktop-broker/certs";

  # CHANGE ME: local Linux user that owns the noVNC tunnel SSH key.
  operatorUser = "operator";
  operatorHome = "/home/${operatorUser}";
  noVncKey = "${operatorHome}/.ssh/noca-desk-01";
  noVncKnownHosts = "${operatorHome}/.ssh/noca-desk-01-known_hosts";

  # Example dedicated libvirt network values; keep in sync with
  # nixos/noca-isolated-net.xml and guest/scripts/create-vm.sh.
  guestSubnet = "192.168.123.0/24";
  guestGateway = "192.168.123.1";
  guestIp = "192.168.123.50";

  isolationRuleset = pkgs.writeText "noca-vm-isolation.nft" ''
    table inet noca_vm_isolation {
      chain input {
        type filter hook input priority -20; policy accept;
        iifname "virbr-noca" ct state established,related accept
        iifname "virbr-noca" ip saddr 0.0.0.0 ip daddr 255.255.255.255 udp dport 67 accept
        iifname "virbr-noca" ip saddr ${guestSubnet} ip daddr ${guestGateway} udp dport { 53, 67 } accept
        iifname "virbr-noca" ip saddr ${guestSubnet} ip daddr ${guestGateway} tcp dport 53 accept
        iifname "virbr-noca" counter drop
      }

      chain forward {
        type filter hook forward priority -20; policy accept;
        iifname "virbr-noca" oifname "tailscale0" counter drop
        iifname "virbr-noca" oifname "virbr-noca" counter drop
        iifname "virbr-noca" ip daddr {
          0.0.0.0/8,
          10.0.0.0/8,
          100.64.0.0/10,
          127.0.0.0/8,
          169.254.0.0/16,
          172.16.0.0/12,
          192.0.0.0/24,
          192.168.0.0/16,
          198.18.0.0/15,
          224.0.0.0/4,
          240.0.0.0/4
        } counter drop
        iifname "virbr-noca" meta nfproto ipv6 counter drop
      }
    }
  '';
in
{
  # Allow libvirt qemu helper to attach NOCA guests to the dedicated bridge.
  # Keep virbr0 if existing guests use the default libvirt bridge.
  virtualisation.libvirtd.allowedBridges = [
    "virbr0"
    "virbr-noca"
  ];

  # Order-independent guest isolation (priority -20, ahead of NixOS firewall and
  # libvirt's LIBVIRT_FWO FORWARD rules at priority 0).
  systemd.services.noca-vm-isolation = {
    description = "NOCA guest VM network isolation (nftables)";
    wantedBy = [ "multi-user.target" ];
    after = [
      "network-pre.target"
    ];
    wants = [ "network-pre.target" ];
    before = [ "libvirtd.service" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStartPre = "-${pkgs.nftables}/bin/nft delete table inet noca_vm_isolation";
      ExecStart = "${pkgs.nftables}/bin/nft -f ${isolationRuleset}";
      ExecStop = "-${pkgs.nftables}/bin/nft delete table inet noca_vm_isolation";
    };
  };

  environment.systemPackages = with pkgs; [
    virt-viewer
    virt-manager # provides virt-install/virt-xml for guest/scripts/create-vm.sh
    libvirt # virsh
    qemu # qemu-img
    gnupg # verifies Ubuntu cloud image SHA256SUMS.gpg
    cloud-utils # cloud-localds for cloud-init seed ISO
    cdrkit # genisoimage fallback
    openssl
    jq
    curl
    python3 # runs noca/server.py with zero third-party packages
  ];

  users.users.noca-broker = {
    isSystemUser = true;
    group = "noca-broker";
    home = "/var/lib/noca-desktop-broker";
  };
  users.groups.noca-broker = { };

  systemd.services.noca-desktop-broker = {
    description = "NOCA Co-Pilot Desktop Host-Side MCP Broker";
    wantedBy = [ "multi-user.target" ];
    after = [
      "network-online.target"
      "tailscaled.service"
      "noca-vm-isolation.service"
    ];
    wants = [ "network-online.target" ];
    serviceConfig = {
      Type = "simple";
      User = "noca-broker";
      Group = "noca-broker";
      StateDirectory = "noca-desktop-broker";
      StateDirectoryMode = "0750";
      EnvironmentFile = "/etc/noca-desktop-broker/broker.env";
      LoadCredential = [
        "ca.pem:${certsDir}/ca.pem"
        "computer.token:${certsDir}/computer-observe.token"
        "browser.token:${certsDir}/browser.token"
      ];
      ExecStart = "${pkgs.python3}/bin/python3 ${./noca/server.py}";
      Restart = "on-failure";
      RestartSec = "3s";

      NoNewPrivileges = true;
      PrivateTmp = true;
      PrivateDevices = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      ProtectKernelTunables = true;
      ProtectKernelModules = true;
      ProtectControlGroups = true;
      RestrictSUIDSGID = true;
      LockPersonality = true;
      CapabilityBoundingSet = "";
      RestrictAddressFamilies = [
        "AF_INET"
        "AF_INET6"
        "AF_UNIX"
      ];
      ReadWritePaths = [ "/var/lib/noca-desktop-broker" ];
    };
    environment = {
      BROKER_BIND_HOST = brokerBindHost;
      BROKER_BIND_PORT = toString brokerPort;
    };
  };

  # Open the broker port only on tailscale0; restrict tcp:18782 to the cell host
  # in your tailnet ACL as a second layer.
  networking.firewall.interfaces."tailscale0".allowedTCPPorts = [ brokerPort ];

  # Host loopback noVNC tunnel to the guest's loopback websockify (:6080).
  systemd.services.noca-novnc-tunnel = {
    description = "NOCA noVNC tunnel (127.0.0.1:16080 -> guest 127.0.0.1:6080)";
    wantedBy = [ "multi-user.target" ];
    after = [
      "network-online.target"
      "libvirtd.service"
    ];
    wants = [ "network-online.target" ];
    startLimitIntervalSec = 0;
    serviceConfig = {
      Type = "simple";
      User = operatorUser;
      Restart = "always";
      RestartSec = "5s";
      ExecStart = "${pkgs.openssh}/bin/ssh -F /dev/null -N -o BatchMode=yes -o IdentitiesOnly=yes -o PasswordAuthentication=no -o ForwardAgent=no -o PermitLocalCommand=no -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=${noVncKnownHosts} -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -i ${noVncKey} -L 127.0.0.1:16080:127.0.0.1:6080 agentdesk@${guestIp}";
    };
  };
}
