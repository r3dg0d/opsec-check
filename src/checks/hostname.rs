use crate::finding::{Finding, Severity};

pub fn check() -> Vec<Finding> {
    let mut findings = Vec::new();
    let host = read_hostname();
    let pretty = crate::checks::read_trimmed("/etc/hostname").unwrap_or_else(|| host.clone());

    let looks_personal = looks_personal(&pretty, &own_names());

    let severity = if looks_personal {
        Severity::AttentionRecommended
    } else {
        Severity::Informational
    };

    findings.push(
        Finding::new(
            "hostname.leak",
            "hostname",
            severity,
            format!("Hostname is '{pretty}'"),
            "Hostnames often appear in DHCP requests, mDNS, shell prompts, and some TLS \
client fingerprints. A personal or unique name helps correlate sessions across networks.",
            format!("Resolved hostname: {host}; /etc/hostname: {pretty}"),
        )
        .with_limitation(
            "Cannot see what remote DHCP/DNS servers logged; only local configuration.",
        )
        .with_hints([
            "Consider a generic hostname (e.g. workstation, nixbox).",
            "Disable mDNS if you do not need LAN discovery.",
        ]),
    );
    findings
}

/// Does the hostname look personal? True when it contains the login name or
/// a word of the full name of the user running the audit, a device-owner
/// pattern ("alex-laptop", "Alex's MacBook"), or spaces / mixed-case-with-dash
/// typical of names a person chose.
fn looks_personal(hostname: &str, names: &[String]) -> bool {
    let lower = hostname.to_lowercase();
    names
        .iter()
        .map(|n| n.to_lowercase())
        .filter(|n| n.chars().count() >= 3)
        .any(|n| lower.contains(&n))
        || ["laptop", "macbook", "desktop", "'s-", "s-pc"]
            .iter()
            .any(|w| lower.contains(w))
        || hostname.contains(' ')
        || (hostname.chars().any(|c| c.is_uppercase()) && hostname.contains('-'))
}

/// Login name and the words of the full name (GECOS) of the current user,
/// read locally from the passwd database. Nothing is stored or reported.
fn own_names() -> Vec<String> {
    // SAFETY: getuid has no preconditions; getpwuid returns a pointer into
    // static storage that is read immediately and not retained.
    let uid = unsafe { libc::getuid() };
    let pw = unsafe { libc::getpwuid(uid) };
    if pw.is_null() {
        return Vec::new();
    }
    let field = |p: *const libc::c_char| {
        if p.is_null() {
            String::new()
        } else {
            unsafe { std::ffi::CStr::from_ptr(p) }
                .to_string_lossy()
                .into_owned()
        }
    };
    let (login, gecos) = unsafe { (field((*pw).pw_name), field((*pw).pw_gecos)) };
    let mut names = vec![login];
    let full = gecos.split(',').next().unwrap_or("");
    names.extend(
        full.split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(str::to_string),
    );
    names
}

fn read_hostname() -> String {
    if let Some(s) = crate::checks::read_trimmed("/etc/hostname") {
        return s;
    }
    crate::process::output("hostname", &[])
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::looks_personal;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn own_login_or_full_name_is_personal() {
        let n = names(&["alex", "Alex", "Example"]);
        assert!(looks_personal("alex-box", &n));
        assert!(looks_personal("examplehost", &n));
        assert!(!looks_personal("workstation", &n));
    }

    #[test]
    fn device_owner_patterns_are_personal() {
        let n = names(&[]);
        assert!(looks_personal("sams-laptop", &n));
        assert!(looks_personal("Sam's MacBook", &n));
        assert!(looks_personal("Kitchen-PC", &n));
        assert!(!looks_personal("nixos", &n));
    }

    #[test]
    fn very_short_names_do_not_match_everything() {
        assert!(!looks_personal("nixbox", &names(&["x", "ni"])));
    }
}
