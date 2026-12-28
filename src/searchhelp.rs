use super::json::{self, Value, children, get, object, scalar};

const FILTERS: &[[&str; 3]] = &[
    ["ip", "IP address", "ip: 1.1.1.1"],
    ["port", "Open port number", "port: 3389"],
    ["product", "Product name", "product: nginx"],
    [
        "product_version",
        "Product version",
        "product_version: 2.4.3",
    ],
    ["service", "Service name", "service: ssh"],
    [
        "country",
        "Two-letter country code, lowercase",
        "country: kr",
    ],
    ["city", "City", "city: seoul"],
    ["as_name", "AS name", "as_name: cloudflare"],
    ["org_name", "Owning organization", "org_name: cloudflare"],
    ["hostname", "Hostname", "hostname: example.com"],
    ["title", "HTTP page title", "title: login"],
    ["tag", "Label assigned by Criminal IP", "tag: cloud"],
    [
        "cve_id",
        "Vulnerability identifier",
        "cve_id: CVE-2014-0160",
    ],
    ["status_code", "HTTP response code", "status_code: 200"],
];

const EXAMPLES: &[[&str; 2]] = &[
    [
        "ip: 1.1.1.1 port: 53",
        "One port on one IP. Filters are joined with spaces.",
    ],
    ["ip: 1.1.1.1", "Every open service on one IP."],
    [
        "country: kr port: 3389",
        "Hosts in Korea with RDP open. Large result set.",
    ],
    ["product: nginx port: 443", "Product and port combination."],
    [
        "cve_id: CVE-2014-0160",
        "Hosts vulnerable to one CVE. Very broad; add country or port to narrow.",
    ],
    ["as_name: cloudflare", "Assets owned by one AS."],
    [
        "title: login service: http",
        "HTTP services that look like login pages.",
    ],
];

const SYNTAX: &[&str] = &[
    "The form is `filter: value`; join several with spaces: `country: kr port: 3389`. Writing AND is equivalent.",
    "Do NOT join with commas. `ip: 1.1.1.1, port: 53` drops the first filter entirely and only `port: 53` remains; measured: 100 results and 100 credits.",
    "A bare word without a filter name becomes a free-text keyword.",
];

const PITFALLS: &[&str] = &[
    "A wrong query does not come back as an error. CIP returns HTTP 200 and zero results, silently: search assets then costs 0, search stats and search count still cost 1.",
    "Names that CIP does not know (`os:`, `asn:`, `has_cve:` ...) are treated as free-text keywords. `groups` in the output shows how CIP read the query; a token it lists as a keyword was not applied as a filter.",
    "The most reliable check is that `groups` in the output holds every condition you intended as a filter.",
];

const CREDITS: &[&str] = &[
    "search stats: 1. Always start here when you only need counts or distributions.",
    "search count: 1. The same API as search stats, printing the number only.",
    "search assets: as many credits as results returned. Pages are fixed at 100, so a broad query costs 100 in one call.",
    "search exploits: 1 per returned exploit. One page per call.",
    "search help: 0. No network call.",
];

pub fn content() -> Value {
    let filters = FILTERS
        .iter()
        .map(|[name, description, example]| {
            object([
                ("name", (*name).into()),
                ("description", (*description).into()),
                ("example", (*example).into()),
            ])
        })
        .collect();
    let examples = EXAMPLES
        .iter()
        .map(|[query, description]| {
            object([
                ("query", (*query).into()),
                ("description", (*description).into()),
            ])
        })
        .collect();
    object([
        ("filters", Value::Array(filters)),
        ("examples", Value::Array(examples)),
        ("syntax", json::strings(SYNTAX)),
        ("pitfalls", json::strings(PITFALLS)),
        ("credits", json::strings(CREDITS)),
    ])
}

pub fn short(n: &Value) -> String {
    let mut b = String::from("Filters:\n");
    if let Some(f) = get(n, "filters") {
        for c in children(Some(f)) {
            b.push_str(&format!(
                "  {:<16} {:<40} e.g. {}\n",
                scalar(c, "name"),
                scalar(c, "description"),
                scalar(c, "example")
            ));
        }
    }
    for (key, title) in [
        ("syntax", "Syntax"),
        ("pitfalls", "Pitfalls"),
        ("credits", "Credits"),
    ] {
        if let Some(s) = get(n, key) {
            b.push_str(&format!("\n{title}:\n"));
            for c in children(Some(s)) {
                b.push_str(&format!("  - {}\n", json::text(c)));
            }
        }
    }
    if let Some(ex) = get(n, "examples") {
        b.push_str("\nExamples:\n");
        for c in children(Some(ex)) {
            b.push_str(&format!(
                "  {:<36} {}\n",
                scalar(c, "query"),
                scalar(c, "description")
            ));
        }
    }
    b
}
