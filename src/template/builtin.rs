//! Printed byte for byte, so `.gitattributes` keeps this file's line ends LF on every checkout.

pub const IP: &str = r#"{#- cip ip summary, ip info and ip report: one block per IP, one line per value the answer has. Data is the CIP response body (or a list of them). -#}
{%- macro ports(list) %}{% for p in list %}{% if not loop.first %} {% endif %}{{ p.port }}{% if p.has_vulnerability %}{{ "!" | red }}{% endif %}{% endfor %}{% endmacro -%}
{%- macro cut(count, mark) %}{% if _limit is number and count == _limit %}{{ mark }}{% endif %}{% endmacro -%}
{%- macro ip_block(d) -%}
{%- set score = d.ip_scoring or d.score -%}
{%- set conn = d.summary.connection -%}
{%- set det = d.summary.detection -%}
{%- set sec = d.summary.security -%}
{%- set w = d.whois.data[0] -%}
{%- set asn = d.as_no if d.as_no is number else w.as_no -%}
{%- set country = d.country or d.country_code or conn.country or w.org_country_code -%}
{%- set hostnames = conn.hostname or d.hostname.data | map(attribute="domain_name_full") | join(", ") -%}
{%- set domains = conn.connected_domains if conn else d.domain.count -%}
{%- set vulns = sec.vulnerabilities if sec else d.vulnerability.count -%}
{%- set open = sec.open_ports if sec else d.port.count -%}
{%- set tcp = ports(d.current_open_ports.TCP) or d.port.data | selectattr("socket", "eq", "tcp") | map(attribute="open_port_no") | unique | join(" ") -%}
{%- set udp = ports(d.current_open_ports.UDP) or d.port.data | selectattr("socket", "eq", "udp") | map(attribute="open_port_no") | unique | join(" ") -%}
{%- set flags = [("vpn" | red) if det.vpn_ip or d.issues.is_vpn, ("anonymous_vpn" | red) if det.anonymous_vpn_detection or d.issues.is_anonymous_vpn, ("tor" | red) if det.tor_ip or d.issues.is_tor, ("proxy" | red) if det.proxy_ip or d.issues.is_proxy, ("darkweb" | red) if d.issues.is_darkweb, "hosting" if det.hosting_ip or d.issues.is_hosting, "cloud" if d.issues.is_cloud, "cdn" if det.cdn_ip, ("scanner" | red) if det.scanner_ip or d.issues.is_scanner, ("snort" | red) if d.issues.is_snort, "mobile" if det.mobile_ip or d.issues.is_mobile] | select | list -%}
IP:              {{ d.ip | bold }}
{%- if score.inbound %}
Inbound:         {{ score.inbound | level }}
{%- endif %}
{%- if score.outbound %}
Outbound:        {{ score.outbound | level }}
{%- endif %}
{%- if score.is_malicious %}
Malicious:       {{ "true" | red }}
{%- endif %}
{%- if conn.ip_address_owner %}
Owner:           {{ conn.ip_address_owner }}
{%- endif %}
{%- if d.isp %}
ISP:             {{ d.isp }}
{%- endif %}
{%- if d.org_name or w.org_name %}
Organization:    {{ d.org_name or w.org_name }}
{%- endif %}
{%- if asn is number %}
AS:              {{ asn }}{% if w.as_name %} {{ w.as_name }}{% endif %}
{%- endif %}
{%- if country %}
Country:         {{ country }}
{%- endif %}
{%- if d.region or w.region %}
Region:          {{ d.region or w.region }}
{%- endif %}
{%- if d.city or w.city %}
City:            {{ d.city or w.city }}
{%- endif %}
{%- if d.postal_code or w.postal_code %}
Postal code:     {{ d.postal_code or w.postal_code }}
{%- endif %}
{%- if d.latitude is number %}
Location:        {{ d.latitude }}, {{ d.longitude }}
{%- endif %}
{%- if hostnames %}
Hostname:        {{ hostnames }}{{ cut(d.hostname.data | default([]) | length, " ...") }}
{%- endif %}
{%- if domains is number %}
Domains:         {{ domains }}{{ cut(domains, "+") }}
{%- endif %}
{%- if flags %}
Flags:           {{ flags | join(" ") }}
{%- endif %}
{%- if sec.abuse_record is number %}
Abuse reports:   {{ sec.abuse_record }}
{%- endif %}
{%- if vulns is number %}
Vulnerabilities: {{ vulns }}{{ cut(vulns, "+") }}
{%- endif %}
{%- if open is number %}
Open ports:      {{ open }}{{ cut(open, "+") }}
{%- endif %}
{%- if tcp %}
TCP:             {{ tcp }}{{ cut(d.port.data | default([]) | length, " ...") }}
{%- endif %}
{%- if udp %}
UDP:             {{ udp }}{{ cut(d.port.data | default([]) | length, " ...") }}
{%- endif %}
{%- if d.issue %}
Issues:          {{ d.issue | join(", ") }}
{%- endif %}
{%- endmacro -%}
{%- if _root is sequence %}{% for item in _root %}{% if not loop.first %}

{% endif %}{{ ip_block(item) }}{% endfor %}{% else %}{{ ip_block(_root) }}{% endif -%}
"#;

pub const DOMAIN: &str = r#"{#- cip domain check: one block per domain, one line per value. Data is the CLI-assembled verdict object (or a list of them). -#}
{%- macro domain_block(d) -%}
Domain:     {{ d.target | bold }}
{%- if d.classified %}
Verdict:    {{ d.classified | level }}
{%- endif %}
{%- if d.calls is number %}
Calls:      {{ d.calls }}
{%- endif %}
{%- if d.data.result %}
Result:     {{ d.data.result | level }}
{%- endif %}
{%- if d.data.type %}
Type:       {{ d.data.type }}
{%- endif %}
{%- if d.data.reg_dtime %}
Registered: {{ d.data.reg_dtime }}
{%- endif %}
{%- if d.data.call_count is number %}
Lookups:    {{ d.data.call_count }}
{%- endif %}
{%- endmacro -%}
{%- if _root is sequence %}{% for item in _root %}{% if not loop.first %}

{% endif %}{{ domain_block(item) }}{% endfor %}{% else %}{{ domain_block(_root) }}{% endif -%}
"#;

pub const SEARCH: &str = r#"{#- cip search assets — data is the merged result object: total, returned, results[]. -#}
Total: {{ total }}   Returned: {{ returned }}   Pages: {{ pages }}
{% for r in results %}
{{ r.ip_address | bold }}:{{ r.open_port_no }}  {{ r.service_name | default("-") }}  {% for sw in r.software | default([]) %}{% if not loop.first %}, {% endif %}{{ sw.product | default("") }}{% if sw.version %} {{ sw.version }}{% endif %}{% endfor %}  {{ r.country | default("") }} {{ r.as_name | default("") }}{% if r.has_cve %}  {{ "CVE" | red }}{% endif %}
{%- if r.title %}
  title: {{ r.title }}
{%- endif %}
{%- endfor %}
"#;

pub const GENERIC: &str = r#"{#- Fallback for entities without a dedicated template: pretty JSON. -#}
{{ _root | json }}
"#;
