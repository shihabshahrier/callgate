//! The approval channels and their configuration (APP-005; gate.md,
//! "Channels"; interface.md, "Approval callback"; rulings on #217).
//!
//! The callback's two addresses are literal loopback addresses only, so
//! nothing is resolved and nothing leaves the machine: `url` is `http` or
//! `https` to `127.0.0.0/8` or `[::1]`, and `listen` is such an address and
//! a port. A host name is refused, `localhost` included, with a hint to
//! write `127.0.0.1`. A URL on another host is Phase 4's webhook.

use std::net::{IpAddr, SocketAddr};

/// The channels of Phase 2, as `[approvals] channels` names them.
pub(crate) const CHANNELS: &[&str] = &["terminal", "mcp", "callback"];

/// A channel a person answers through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Channel {
    /// `callgate approvals` in a terminal, through the store.
    Terminal,
    /// The client itself: `input_required` or elicitation.
    Mcp,
    /// The operator's own approval screen, over the local signed callback.
    Callback,
}

impl Channel {
    /// The channel `name` names, if any.
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "terminal" => Some(Self::Terminal),
            "mcp" => Some(Self::Mcp),
            "callback" => Some(Self::Callback),
            _ => None,
        }
    }

    /// `terminal`, `mcp` or `callback`, as the journal records it.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Terminal => "terminal",
            Self::Mcp => "mcp",
            Self::Callback => "callback",
        }
    }
}

/// Why a value is refused: the message (after the key's name) and a hint.
type Refusal = (String, Option<String>);

/// `url`, checked as `[approvals.callback] url`: an `http` or `https` URL
/// whose host is a literal loopback address, with no user name, password
/// or fragment, and printable ASCII only. The messages never repeat the
/// URL: a query may carry a token.
pub(crate) fn callback_url(url: &str) -> Result<(), Refusal> {
    let not_a_url = || {
        (
            "must be an http:// or https:// URL to a loopback address".to_owned(),
            Some("for example `url = \"http://127.0.0.1:8090/approvals\"`".to_owned()),
        )
    };
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or_else(not_a_url)?;
    if !url.bytes().all(|byte| byte.is_ascii_graphic()) || url.contains('#') {
        return Err(not_a_url());
    }
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err((
            "contains a user name or password".to_owned(),
            Some("the callback is signed with `secret`; the URL holds no credential".to_owned()),
        ));
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(bracketed) => {
            let (host, after) = bracketed.split_once(']').ok_or_else(not_a_url)?;
            (host, after.strip_prefix(':'))
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    if port.is_some_and(|port| port.parse::<u16>().map_or(true, |port| port == 0)) {
        return Err(not_a_url());
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Err((
            "names `localhost`; callgate resolves no host name for the callback".to_owned(),
            Some("write the address instead: `127.0.0.1`".to_owned()),
        ));
    }
    match host.parse::<IpAddr>() {
        Ok(address) if address.is_loopback() => Ok(()),
        Ok(_) => Err((
            "must be a loopback address, 127.0.0.0/8 or [::1]".to_owned(),
            Some("a callback to another host is Phase 4's webhook".to_owned()),
        )),
        Err(_) if host.is_empty() => Err(not_a_url()),
        Err(_) => Err((
            "must name a loopback address, 127.0.0.0/8 or [::1], not a host name".to_owned(),
            Some("a callback to another host is Phase 4's webhook".to_owned()),
        )),
    }
}

/// `text`, checked as `[approvals.callback] listen`: a loopback address
/// and a port, `127.0.0.1:8091` or `[::1]:8091`.
pub(crate) fn listen_address(text: &str) -> Result<SocketAddr, Refusal> {
    let refused = || {
        (
            "must be a loopback address and a port, such as `127.0.0.1:8091`".to_owned(),
            Some("callgate listens for answers on loopback only".to_owned()),
        )
    };
    if text
        .split(':')
        .next()
        .is_some_and(|host| host.eq_ignore_ascii_case("localhost"))
    {
        return Err((
            "names `localhost`; callgate resolves no host name".to_owned(),
            Some("write the address instead: `127.0.0.1:<port>`".to_owned()),
        ));
    }
    let address: SocketAddr = text.parse().map_err(|_| refused())?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err(refused());
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_005_callback_urls_are_loopback_literals() {
        for url in [
            "http://127.0.0.1:8090/approvals",
            "https://127.0.0.1:8443/approvals",
            "http://127.8.9.10/approvals",
            "http://[::1]:8090/approvals",
            "http://127.0.0.1",
            "http://127.0.0.1/a?token=x",
        ] {
            assert_eq!(callback_url(url), Ok(()), "{url}");
        }
        for url in [
            "http://localhost:8090/approvals",
            "https://approvals.example.com/hook",
            "http://10.0.0.7:8090/approvals",
            "http://0.0.0.0:8090/approvals",
            "http://[::]:8090/approvals",
            "ftp://127.0.0.1/approvals",
            "http://user:pass@127.0.0.1/approvals",
            "http://127.0.0.1:99999/",
            "http://127.0.0.1:/",
            "http://127.0.0.1/a b",
            "http://127.0.0.1/#frag",
            "http://[::1/",
            "http:///approvals",
            "not a url",
            "",
        ] {
            let refused = callback_url(url).expect_err(url);
            assert!(
                !refused.0.contains(url) || url.is_empty(),
                "{url}: {refused:?}"
            );
        }
    }

    #[test]
    fn app_005_listen_is_a_loopback_address_and_a_port() {
        for text in ["127.0.0.1:8091", "127.0.0.2:8091", "[::1]:8091"] {
            assert!(listen_address(text).is_ok(), "{text}");
        }
        for text in [
            "0.0.0.0:8091",
            "[::]:8091",
            "192.168.1.20:8091",
            "localhost:8091",
            "127.0.0.1",
            "127.0.0.1:99999",
            "127.0.0.1:0",
            "",
        ] {
            assert!(listen_address(text).is_err(), "{text}");
        }
    }
}
