# Indicators that do not support attribution

Check this list before saying two servers share an operator or grouping hosts into one cluster. These indicators point to a tool, a default setting or a common setup, not to an operator. Sharing one of them is not a reason to group servers.

For an indicator not listed here, count it first with `cip search stats '<indicator>'` and confirm in `data.groups` that CIP applied it as a filter, not as a keyword. **More than 100 hosts, or a tool or framework default, means noise.** A tool default in the table is noise whatever its count. Use this one threshold.

| Indicator | Why it is noise | How to check in CIP |
|---|---|---|
| `tag: "Cobalt Strike"` alone | Mostly false positives on home routers, VoIP phones and CPE management servers. One ISP router model in one country can make up most of it | If the top entry of `data.result.country_agg` or `product_agg` holds 80% or more, it is a false-positive cluster |
| Cobalt Strike watermarks `987654321`, `666666666`, `391144938`, `0` | Leaked or cracked license values shared by unrelated operators. Few records carry beacon settings at all, so a low count does not make a watermark rare; do not apply the "rare" rule below to watermarks | `<watermark> "cobalt strike"` |
| Cobalt Strike default certificate: CN `Major Cobalt Strike`, a CN containing `cobaltstrike`, or the empty-subject default with serial `146473198` (0x8BB00EE) | The default keystore was never changed. It fingerprints the tool, not the operator. The serial cannot be searched; it shows only in `ssl_info` of listed records | `ssl_subject_common_name: "Major Cobalt Strike"` |
| Public Cobalt Strike JARM `07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1` | The Java default TLS response | `jarm: <value>` |
| Common JARMs: `2ad2ad16d2ad2ad00042d42d00042ddb04deffa1705e2edc44cae1ed24a4da` (common on beacon servers), `2ad2ad0002ad2ad00042d42d00000023f2ae7180b8a0816654f2296c007d93` (nginx and others) | Every server with the same TLS library or web server shares it. A matching JARM means matching server software | `jarm: <value>` |
| Certificate CN `CloudFlare Origin Certificate` | The fixed CN of Cloudflare origin certificates. It only says the site uses Cloudflare (a matching serial is different; see below) | `ssl_subject_common_name: "CloudFlare Origin Certificate"` |
| Common favicons (carrier admin panels, framework default icons) | Every server running the same device or app shares it | `favicon: <key>` alone |
| The same product and port layout (nginx reverse proxy, 443, 80 plus 443) | A common way to stand up any C2 | `data.result.product_agg`, `port_agg` |
| Beacon URIs such as `/fwlink`, `/push`, `/load`, and a fake `Server` header | Values from public malleable profiles, shared by every server using the same profile | `<URI word without the slash> "cobalt strike"`, such as `fwlink "cobalt strike"` (a value starting with `/` returns HTTP 400) |
| Mythic panel favicon `-3337bda2` and title `Mythic` | Mythic install defaults; every Mythic panel has them | `favicon: -3337bda2` and `title: "Mythic" favicon: -3337bda2` return the same count |
| Mythic HTTP listener header `Server: NetDNA-cache/2.2` | The Mythic HTTP profile default. Alone it also matches non-Mythic servers | `"NetDNA-cache/2.2" tag: c2_mythic` |
| The same large cloud AS (Alibaba, Tencent, DigitalOcean, Amazon and similar) | C2 servers cluster in large clouds | `data.result.as_name_agg` |
| Express 404 body `Cannot GET /` | The Node.js Express default error page | `"Cannot GET /"` |
| Certificate CN `WIN-<alphanumerics>` | The Windows default host name | `ssl_subject_common_name: "WIN-"` |
| Keywords `BeaconType`, `C2Server`, `Watermark` alone | They match unrelated records: `BeaconType` with the tag still includes VoIP phones, `C2Server` appears in other frameworks' certificate CNs and file names | Count beacon settings only with `"cobalt strike"` plus `tag: "Cobalt Strike"` |

## What can support a shared operator

None of these settles it alone. With two or more matching, say the servers appear to share an operator and name the evidence. With one, say a shared operator is possible on one piece of evidence.

- The same beacon `PublicKey_MD5`, which comes from the team server's keystore. It may be a key from a leaked kit, so treat it as noise when `<value> "cobalt strike"` returns more than 100 records
- The same watermark, when it is not one of the leaked or cracked values above
- The same C2 domain, the same domain registration (RDAP), or the same certificate serial number (`Serial Number` or `serial_number` in `ssl_info` of listed records: the serial, not the CN). Leave out the default certificate serial above. Serials cannot be searched, so compare them only within lists you already fetched
- Rare indicators (100 hosts or fewer) not in the table, appearing together in the same period

A C2 tool name such as Cobalt Strike or Mythic never identifies a threat actor on its own.
