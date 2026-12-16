# IKEv2 site-to-site VPN

Configure → IPsec manages one IPv4 site-to-site profile for the Home network.
The remote site must have a fixed IPv4 endpoint and a non-overlapping, canonical
IPv4 CIDR. Check other VPNs, static routes and the WAN subnet before choosing
the remote prefix. Do not use the router's management subnet or the peer's
outer address as the protected network. The form rejects overlaps with the
configured LAN zones. Reconfigure the profile after changing the Home subnet.

Use a different DNS identity at each site. Each peer's local identity is the
other peer's remote identity. These are authentication identities, independent
of the peer IPv4 address. Choose **Respond only** at the passive end. The other
end initiates. Both peers support IKEv2 and ESP with AES-GCM or ChaCha20-Poly1305.

- For a pre-shared key, use the same high-entropy 32–128 byte ASCII secret on
  both peers. A blank field reuses the saved key for an unchanged peer and
  identities. Changing authentication to certificate clears the profile PSK.
  Disabling the tunnel retains its profile. Protect configuration backups.
- For certificate authentication, provision a CA certificate, a directly signed
  local certificate with a matching DNS subject alternative name, and its
  unencrypted private key under `/etc/phoebus/ipsec/` as `ca.pem`, `local.pem`
  and `key.pem`. Use root ownership, directory mode 0700 and file mode 0600.
  Never transfer the private key to the peer. Both clocks must be correct.
  The web page does not upload or return private keys.

After applying, check the peer and confirm the transaction within the
configured window. To check negotiation from the privileged console, use
`swanctl --list-sas`, `ip-full -s link show ipsec0` and
`ip-full -s xfrm state list nokeys`. An established IKE SA also needs an
installed child SA and increasing ESP packet counters. Avoid listing raw
XFRM keys in diagnostics. Check from a Home client, since forwarding and
management traffic to the router have different rules.

## Runtime

The disabled service is down under s6. On enable, the adapter stores a
validated profile in the confirmed configuration store, renders private
swanctl files under /run and creates ipsec0 with XFRM ID 167. The route
is added without replacing an existing route. The WAN event supervisor
starts charon after carrier and uplink readiness and stops it on carrier
loss. Automatic strongSwan route installation is disabled. The managed
firewall restricts IKE, NAT traversal and ESP on WAN to the configured
endpoint. Protected destinations cannot fall back to cleartext forwarding.
Inbound initiation by the remote site is a separate opt-in. There is no
road-warrior pool, EAP or IPv6 site editor in this version.

No RTL9607C crypto registers are configured. The Linux generic ESP offload
hooks are independent of an accelerator driver. Normal NAT acceleration
remains a separate feature.

## Local verification

Use the BSP's tools/build-strongswan.sh with the MIPS toolchain, target
rootfs, staged OpenSSL prefix and an isolated working directory. The source
archive is version and digest pinned. For the namespace regression, build a
native strongSwan source tree with the same configure options, omitting
the target host, MIPS flags and cross-toolchain variables. Point SWAN_SOURCE
at that built tree and run management/tests/ipsec-pair.sh from the SDK.
The fixture uses private network namespaces, a temporary CA and disposable
PSK. The host needs user namespaces, XFRM interfaces, iproute2 and iptables.
