use super::api::{self, Emitter};
use super::cli::{GlobalArgs, IpCommand};
use super::client::{Error, Request};
use super::output::{self, Entity, Output};
use super::settings::Settings;
use super::validate::gather_ips;
use super::{Done, Reason};

/// The records of a section that `ip report` gets without full=true.
const SECTION_LIMIT: u64 = 20;

fn api_of(command: &IpCommand) -> (&'static str, Entity) {
    match command {
        IpCommand::Summary(_) => ("/v1/asset/ip/report/summary", Entity::Ip),
        IpCommand::Info(_) => ("/v1/asset/ip/summary", Entity::Ip),
        IpCommand::Report(_) => ("/v2/asset/ip/report", Entity::Ip),
        IpCommand::Vpn(_) => ("/v1/ip/vpn", Entity::Generic),
        IpCommand::Hosting(_) => ("/v1/ip/hosting", Entity::Generic),
        IpCommand::Malicious(_) => ("/v3/feature/ip/malicious-info", Entity::Generic),
        IpCommand::Suspicious(_) => ("/v3/feature/ip/suspicious-info", Entity::Generic),
        IpCommand::PrivacyThreat(_) => ("/v2/feature/ip/privacy-threat", Entity::Generic),
        IpCommand::SafeDns(_) => ("/v1/feature/ip/is_safe_dns_server", Entity::Generic),
    }
}

fn query(ip: &str, full: bool) -> Vec<(&str, &str)> {
    let mut values = vec![("ip", ip)];
    if full {
        values.push(("full", "true"));
    }
    values
}

pub fn lookup(command: &IpCommand, flags: &GlobalArgs, s: &Settings) -> Done {
    let (path, entity) = api_of(command);
    let (args, full) = match command {
        IpCommand::Report(args) => (&args.ip, args.full == Some(true)),
        IpCommand::Summary(args)
        | IpCommand::Info(args)
        | IpCommand::Vpn(args)
        | IpCommand::Hosting(args)
        | IpCommand::Malicious(args)
        | IpCommand::Suspicious(args)
        | IpCommand::PrivacyThreat(args)
        | IpCommand::SafeDns(args) => (args, false),
    };
    let ips = gather_ips(&args.ips, args.input_file.as_deref().unwrap_or_default())?;
    let c = api::client(flags, s)?;
    let cut = matches!(command, IpCommand::Report(_)) && !full;
    let o = Output {
        limit: cut.then_some(SECTION_LIMIT),
        ..Output::entity(entity)
    };
    output::check(s, &o)?;
    api::confirm(s, ips.len(), args.yes)?;
    let mut sp = api::spinner(s, &format!("Fetching {} IP(s)...", ips.len()));
    let mut em = Emitter::new(s, o);
    em.fan_out(path, &ips, String::as_str, |ip| {
        let mut body = c.call(&Request::get(path, &query(ip, full)))?;
        if body.as_object().is_some_and(|fields| fields.is_empty()) {
            return Err(Error::new(
                Reason::BadResponse,
                format!("response for {path} is empty"),
            ));
        }
        if let Some(fields) = body.as_object_mut().filter(|f| !f.contains_key("ip")) {
            fields.insert("ip".to_string(), ip.as_str().into());
        }
        Ok(body)
    });
    sp.stop();
    em.finish(ips.len() == 1)
}

#[cfg(test)]
mod tests {
    use super::super::cli::{CipCommand, Parse, parse};
    use super::*;

    #[test]
    fn each_ip_command_calls_its_own_api() {
        let want = [
            ("summary", "/v1/asset/ip/report/summary"),
            ("info", "/v1/asset/ip/summary"),
            ("report", "/v2/asset/ip/report"),
            ("vpn", "/v1/ip/vpn"),
            ("hosting", "/v1/ip/hosting"),
            ("malicious", "/v3/feature/ip/malicious-info"),
            ("suspicious", "/v3/feature/ip/suspicious-info"),
            ("privacy-threat", "/v2/feature/ip/privacy-threat"),
            ("safe-dns", "/v1/feature/ip/is_safe_dns_server"),
        ];
        for (name, path) in want {
            let Parse::Run(line) = parse(&["ip", name, "1.1.1.1"].map(String::from)) else {
                panic!("ip {name} did not parse");
            };
            let CipCommand::Ip(command) = line.command else {
                panic!("ip {name} is another command");
            };
            assert_eq!(api_of(&command).0, path, "{name}");
            // A path that is not cached would be paid for on every run.
            assert!(crate::client::CACHED_PATHS.contains(&path), "{path}");
        }
    }

    #[test]
    fn report_sends_full_only_with_the_flag() {
        assert_eq!(query("1.2.3.4", false), [("ip", "1.2.3.4")]);
        assert_eq!(
            query("1.2.3.4", true),
            [("ip", "1.2.3.4"), ("full", "true")]
        );
    }
}
