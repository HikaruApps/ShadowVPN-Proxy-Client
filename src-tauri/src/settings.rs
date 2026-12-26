use std::{collections::HashSet, net::IpAddr};

pub fn validate_dns_request(
    dns: Option<String>,
    dns_servers: Option<Vec<String>>,
    dns_doh: Option<String>,
) -> Result<(String, Vec<String>, String), String> {
    let dns = dns.unwrap_or_else(|| "cloudflare".into());
    if ["cloudflare", "google", "quad9"].contains(&dns.as_str()) {
        return Ok((dns, Vec::new(), String::new()));
    }
    if dns == "subscription-doh" || dns == "custom-doh" {
        let value = dns_doh.unwrap_or_default();
        if !valid_https_endpoint(&value, false) {
            return Err("Проверьте HTTPS-адрес DNS".into());
        }
        return Ok((dns, Vec::new(), value));
    }
    if dns != "custom" {
        return Err("Выбран неизвестный DNS-сервер".into());
    }
    let values = dns_servers.unwrap_or_default();
    if values.is_empty() || values.len() > 4 {
        return Err("Укажите от одного до четырёх DNS IP-адресов".into());
    }
    let mut unique = HashSet::with_capacity(values.len());
    let mut servers = Vec::with_capacity(values.len());
    for value in values {
        if value.len() > 45 {
            return Err("Пользовательский DNS должен содержать только IPv4 или IPv6-адреса".into());
        }
        let address: IpAddr = value
            .trim()
            .parse()
            .map_err(|_| "Пользовательский DNS должен содержать только IPv4 или IPv6-адреса")?;
        let broadcast = matches!(address, IpAddr::V4(ip) if ip.octets() == [255, 255, 255, 255]);
        if address.is_unspecified() || address.is_multicast() || broadcast {
            return Err("Этот DNS IP-адрес нельзя использовать".into());
        }
        if unique.insert(address) {
            servers.push(address.to_string());
        }
    }
    Ok((dns, servers, String::new()))
}

pub fn valid_https_endpoint(value: &str, allow_query: bool) -> bool {
    if value.is_empty()
        || value.len() > 2048
        || value
            .chars()
            .any(|ch| ch.is_control() || ch == ' ' || ch == '#')
        || (!allow_query && value.contains('?'))
    {
        return false;
    }
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    !authority.is_empty() && !authority.contains('@')
}

pub fn validate_network(options: Option<serde_json::Value>) -> Result<serde_json::Value, String> {
    let v = options.unwrap_or_else(|| serde_json::json!({}));
    if !v.is_object() || v.to_string().len() > 4096 {
        return Err("Некорректные настройки сети".into());
    }
    let backup = v["backupDoh"].as_str().unwrap_or_default();
    if !backup.is_empty() && !valid_https_endpoint(backup, false) {
        return Err("Проверьте адрес резервного DoH".into());
    }
    let direct = v["directDns"].as_str().unwrap_or_default();
    if !direct.is_empty() {
        validate_dns_request(Some("custom".into()), Some(vec![direct.into()]), None)?;
    }
    Ok(serde_json::json!({
        "directDns": direct, "backupDoh": backup,
        "lan": v["lan"] == true, "preferIPv6": v["preferIPv6"] == true, "debug": v["debug"] == true
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_network_settings() {
        use serde_json::json;
        assert!(validate_network(Some(json!({"directDns":"0.0.0.0"}))).is_err());
        assert!(validate_network(Some(json!({"backupDoh":"http://bad.test"}))).is_err());
        assert!(validate_network(Some(
            json!({"directDns":"192.168.1.1","backupDoh":"https://dns.test/dns-query"})
        ))
        .is_ok());
        assert!(validate_dns_request(
            Some("custom-doh".into()),
            None,
            Some("https://dns.test".into())
        )
        .is_ok());
    }

    #[test]
    fn validates_built_in_and_custom_dns() {
        assert_eq!(
            validate_dns_request(None, None, None).unwrap(),
            ("cloudflare".into(), vec![], String::new())
        );
        assert_eq!(
            validate_dns_request(
                Some("custom".into()),
                Some(vec![" 192.168.1.1 ".into(), "192.168.1.1".into()]),
                None,
            )
            .unwrap(),
            ("custom".into(), vec!["192.168.1.1".into()], String::new())
        );
        assert_eq!(
            validate_dns_request(
                Some("subscription-doh".into()),
                None,
                Some("https://dns.example/dns-query".into())
            )
            .unwrap(),
            (
                "subscription-doh".into(),
                vec![],
                "https://dns.example/dns-query".into()
            )
        );
    }

    #[test]
    fn rejects_invalid_custom_dns() {
        for values in [
            vec![],
            vec!["not-an-ip".into()],
            vec!["0.0.0.0".into()],
            vec!["::".into()],
            vec!["224.0.0.1".into()],
        ] {
            assert!(validate_dns_request(Some("custom".into()), Some(values), None).is_err());
        }
        assert!(validate_dns_request(
            Some("subscription-doh".into()),
            None,
            Some("http://dns.example".into())
        )
        .is_err());
        assert!(valid_https_endpoint(
            "https://t.me/support?start=client",
            true
        ));
    }
}
