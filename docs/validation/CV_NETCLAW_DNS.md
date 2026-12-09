# NetClaw DNS and BridgeIT HTTPS

On December 9, 2026, a diagnostic in the regular NetClaw gateway pod on `appd-k8-1` queried its configured resolver, CoreDNS at `10.152.183.10`. It then made an unauthenticated HTTPS HEAD request to the BridgeIT hostname. This test used the pod's normal network and made no DNS policy changes.

| Direct query from the pod, 06:10:40–06:10:51 UTC | Result |
| --- | --- |
| `chat-ai.cisco.com` | A record `34.111.206.155`, TTL 12 seconds |
| `kubernetes.default.svc.cluster.local` | A record `10.152.183.1`, TTL 5 seconds |
| `id.cisco.com` | Direct A query returned SERVFAIL. The system resolver subsequently returned two IPv4 addresses. This records an intermittent discrepancy between the two lookup attempts. |

The HEAD request completed at **06:10:51.811 UTC** with **HTTP 401** on socket `10.245.2.194:60832 → 34.111.206.155:443`. TLS succeeded and BridgeIT required authentication. Hubble independently recorded five forwarded request-direction events and three forwarded reply-direction events on the same socket at `appd-k8-1`. An earlier independent check at 06:09:44 UTC returned HTTP 401 on client port 58562.

The pod supplied the DNS answers and TTLs. Splunk received the TCP exchange. This validation found no indexed L7 DNS transaction tying the query to that connection in the Atlas DNS Operations lens. NetClaw's Hubble export covers port 443. Its current coverage cannot establish a DNS response code or latency in Atlas.

**Node-local Hubble also observed DNS itself.** At 06:22:55.972 UTC the NetClaw pod sent UDP from port 36762 to CoreDNS endpoint `10.1.12.191:53`. At 06:22:55.973 UTC Hubble observed the reverse tuple, with translated source `10.152.183.10`. Both records were forwarded. The pod received the Kubernetes service address with TTL 5. The Hubble records contained no L7 DNS fields. This was a separate diagnostic observed directly on the Cilium node, outside the port-443 Cloud export.

To repeat the DNS checks through the deployment's current pod:

```sh
microk8s kubectl -n netclaw exec deploy/netclaw -c netclaw -- node --input-type=module -e '
  import dns from "node:dns/promises";
  for (const name of ["chat-ai.cisco.com", "id.cisco.com", "kubernetes.default.svc.cluster.local"]) {
    try { console.log(name, await dns.resolve4(name, { ttl: true })); }
    catch (error) { console.log(name, error.code); }
  }'
```

Replay the recorded HTTPS exchange in Splunk Cloud:

```spl
search index=k8s sourcetype=cilium:hubble:flow earliest=1796796640 latest=1796796660 "60832" "34.111.206.155"
| eval adm_kind="hubble" | `adm_path_hubble_fields`
| where adm_hp_proto="tcp" AND (
    (adm_hp_src="10.245.2.194" AND adm_hp_sport=60832 AND adm_hp_dst="34.111.206.155" AND adm_hp_dport=443)
    OR (adm_hp_src="34.111.206.155" AND adm_hp_sport=443 AND adm_hp_dst="10.245.2.194" AND adm_hp_dport=60832))
| stats count by adm_hp_src adm_hp_node adm_hp_verdict
```
