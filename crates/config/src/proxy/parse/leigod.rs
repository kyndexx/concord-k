use super::*;

pub(super) fn parse(f: &mut Fields<'_>) -> R<LeigodOpts> {
    let (server, port) = server_port(f)?;
    let username = f.req_string("username")?;
    let password = f.req_string("password")?;
    let leigod_tag = f.opt_string("leigod-tag")?;
    f.unset()?;
    if username.is_empty() || username.len() > 255 {
        return Err(Fail::Hard(ConfigError::new(
            "'username': must be 1 to 255 bytes",
        )));
    }
    if password.len() != 16 {
        return Err(Fail::Hard(ConfigError::new(
            "'password': must be exactly 16 bytes",
        )));
    }
    let opts = LeigodOpts {
        server,
        port,
        username,
        password,
        leigod_tag,
    };
    if opts.checksum().is_none() {
        return Err(Fail::Hard(ConfigError::new(
            "'password': checksum must not be zero",
        )));
    }
    Ok(opts)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use serde_json::{Value, json};

    use crate::proxy::{ProxyDef, ProxyKind, ProxyParse};
    use crate::{Capabilities, parse_proxy};

    fn parse(value: Value) -> ProxyParse {
        parse_proxy(value.as_object().unwrap(), &Capabilities::full()).unwrap()
    }

    fn leigod(value: Value) -> (ProxyDef, super::LeigodOpts) {
        let ProxyParse::Ok(def) = parse(value) else {
            panic!("leigod was set aside");
        };
        let ProxyKind::Leigod(opts) = &def.kind else {
            panic!("not leigod: {:?}", def.kind);
        };
        let opts = opts.clone();
        (*def, opts)
    }

    const PASSWORD: &str = "0123456789abcdef";

    fn node() -> Value {
        json!({
            "name": "n", "type": "leigod", "server": "a.example.test", "port": 443,
            "username": "user", "password": PASSWORD,
        })
    }

    #[test]
    fn reads_the_documented_fields_and_defaults() {
        let (def, opts) = leigod(node());
        assert_eq!(def.kind.type_name(), "leigod");
        assert_eq!(def.kind.server(), Some(("a.example.test", 443)));
        assert!(!def.common.udp);
        assert_eq!(opts.username, "user");
        assert_eq!(opts.password, PASSWORD);
        assert_eq!(opts.leigod_tag, None);
        assert_eq!(opts.checksum(), Some(0x3d));
        assert!(def.ignored.is_empty());

        let mut with_tag = node();
        with_tag["udp"] = json!(true);
        with_tag["leigod-tag"] = json!("  Tag-Keep  ");
        let (def, opts) = leigod(with_tag);
        assert!(def.common.udp);
        assert_eq!(opts.leigod_tag.as_deref(), Some("  Tag-Keep  "));
        assert!(def.ignored.is_empty());

        let mut empty_tag = node();
        empty_tag["leigod-tag"] = json!("");
        let (_, opts) = leigod(empty_tag);
        assert_eq!(opts.leigod_tag.as_deref(), Some(""));
    }

    #[test]
    fn required_fields_are_checked() {
        for field in ["server", "port", "username", "password"] {
            let mut node = node();
            node.as_object_mut().unwrap().remove(field);
            let error = parse_proxy(node.as_object().unwrap(), &Capabilities::full())
                .unwrap_err()
                .to_string();
            assert!(error.contains(field), "{field}: {error}");
        }
        let mut missing = node();
        missing.as_object_mut().unwrap().remove("username");
        missing.as_object_mut().unwrap().remove("password");
        let error = parse_proxy(missing.as_object().unwrap(), &Capabilities::full())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("username") && error.contains("password"),
            "{error}"
        );
    }

    #[test]
    fn credentials_are_validated_without_quoting_them() {
        let mut empty = node();
        empty["username"] = json!("");
        assert_eq!(
            parse_proxy(empty.as_object().unwrap(), &Capabilities::full())
                .unwrap_err()
                .to_string(),
            "'username': must be 1 to 255 bytes"
        );

        let too_long = "u".repeat(256);
        let mut long = node();
        long["username"] = json!(too_long);
        assert_eq!(
            parse_proxy(long.as_object().unwrap(), &Capabilities::full())
                .unwrap_err()
                .to_string(),
            "'username': must be 1 to 255 bytes"
        );
        let mut max = node();
        max["username"] = json!("u".repeat(255));
        let (_, opts) = leigod(max);
        assert_eq!(opts.username.len(), 255);

        for password in ["0123456789abcde", "0123456789abcdef0"] {
            let mut short = node();
            short["password"] = json!(password);
            let error = parse_proxy(short.as_object().unwrap(), &Capabilities::full())
                .unwrap_err()
                .to_string();
            assert_eq!(error, "'password': must be exactly 16 bytes");
        }

        let mut zero = node();
        zero["password"] = json!("012345f789nabcde");
        let error = parse_proxy(zero.as_object().unwrap(), &Capabilities::full())
            .unwrap_err()
            .to_string();
        assert_eq!(error, "'password': checksum must not be zero");
    }

    #[test]
    fn explicit_udp_false_stays_disabled() {
        let mut node = node();
        node["udp"] = json!(false);
        let (def, _) = leigod(node);
        assert!(!def.common.udp);
    }

    #[test]
    fn profile_list_and_local_provider_keep_leigod_and_shared_fields_clean() {
        use crate::provider::ProxySource;
        use crate::{LoadOptions, Platform, load_str};

        let text = r#"
proxies:
  - {name: lg-main, type: leigod, server: a.example.test, port: 443, username: user, password: 0123456789abcdef, udp: true, leigod-tag: tag-one}
  - {name: s5, type: socks5, server: b.example.test, port: 1080}
proxy-providers:
  local:
    type: inline
    payload:
      - {name: lg-provider, type: leigod, server: c.example.test, port: 443, username: user, password: 0123456789abcdef, leigod-tag: tag-two}
proxy-groups:
  - {name: g, type: select, proxies: [lg-main, s5], use: [local]}
"#;
        let profile = load_str(text, &LoadOptions::default()).unwrap();
        assert_eq!(profile.proxies.len(), 2);
        assert_eq!(profile.proxies[0].name, "lg-main");
        assert!(profile.proxies[0].common.udp);
        let ProxyKind::Leigod(opts) = &profile.proxies[0].kind else {
            panic!("not leigod");
        };
        assert_eq!(opts.leigod_tag.as_deref(), Some("tag-one"));
        assert_eq!(profile.proxies[1].kind.type_name(), "socks5");
        assert!(profile.quarantined.is_empty());
        assert_eq!(profile.proxy_providers.len(), 1);
        let ProxySource::Inline { payload } = &profile.proxy_providers[0].source else {
            panic!("provider is not inline");
        };
        assert_eq!(payload.len(), 1);
        assert_eq!(payload[0]["name"], "lg-provider");
        assert_eq!(payload[0]["leigod-tag"], "tag-two");
        let warnings = profile.report.read(Platform::TARGET);
        assert!(warnings.is_empty(), "{warnings:?}");

        let duplicate = r#"
proxies:
  - {name: same, type: leigod, server: a.example.test, port: 443, username: user, password: 0123456789abcdef}
  - {name: same, type: leigod, server: b.example.test, port: 443, username: user, password: 0123456789abcdef}
"#;
        let err = load_str(duplicate, &LoadOptions::default()).unwrap_err();
        assert!(err.message().contains("duplicate name"), "{err}");
    }

    #[test]
    fn unknown_keys_are_reported_as_ignored() {
        let mut node = node();
        node["tls"] = json!(true);
        let ProxyParse::Ok(def) = parse(node) else {
            panic!("leigod was set aside");
        };
        let texts: Vec<String> = def.ignored.iter().map(ToString::to_string).collect();
        assert_eq!(texts, ["tls is ignored: unknown key"]);
    }
}
