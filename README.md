# vpngate-jp-kr-pool

Auto-refreshed Mihomo proxy-provider pool of VPN Gate Japan/Korea
residential nodes: TCP-only, `public-vpn` segment excluded, datacenter
(`hosting=true`) exits demoted to spares. Updated every 3 hours by
GitHub Actions from the official VPN Gate list.

`pool-provider.yaml` contains only public VPN Gate nodes (public
account `vpn`/`vpn`) — no private credentials. Use it as a
`proxy-providers` source in Clash Verge Rev / Mihomo and chain it
behind your own front node with `override: dialer-proxy`.

Volunteer nodes churn: individual exits are not permanent, the pool
refresh is what keeps it usable. Do not use for important accounts
or payments.
