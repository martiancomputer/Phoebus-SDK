# Conntrack ownership during FC learning

Netfilter owns a new, unconfirmed connection through the normal skb conntrack
reference. Bridge netfilter may confirm that connection at local delivery,
before upper layers can clone a multicast frame. Its exclusive-reference
check remains enabled.

The FC prerouting cache previously took a private reference before confirmation.
That made a single eligible packet hold two references and violated the bridge
check even without an additional packet clone.

FC now retains only confirmed, non-dying conntracks in its private skb metadata.
A packet with an unconfirmed or dying tracked connection continues through the
normal Linux path with FC learning deferred for that packet. Confirmation and
clash resolution remain netfilter's responsibility. A later packet carrying a
confirmed connection is eligible for HW/SW acceleration as before. Existing
flow warmup and offload modes are unchanged.

The packet-local deferral is important when encapsulation clears the normal
skb conntrack pointer: an unconfirmed tracked packet must not accidentally be
learned as an untracked flow. Confirmed private references are still retained
for PPPoE and tunnel fallback. Stateless L2 packets without conntrack retain
their existing learning behavior.

Inherited private references to unconfirmed or dying entries are cleared and
released once before bridge processing. The shared learning liveness check
also rejects unconfirmed entries, covering other learning entry points. The
normal skb conntrack association is not reset by the FC fix. Existing skb
clone, head-release and free-shell reference accounting remains unchanged.

The host regression test compiles the production hook, liveness and flow
selection functions, plus actual skb reference-copy/release blocks. It covers
IPv4/IPv6 registration, first-packet deferral, confirmed NAT eligibility,
PPPoE/tunnel fallback, confirmation clashes, stale/dying references, clones,
free-shell cleanup and stateless policy. These tests establish ownership and
eligibility behavior; real ASIC learning, traffic throughput and mode-switch
acceptance still require a target-device run of the resulting image.
