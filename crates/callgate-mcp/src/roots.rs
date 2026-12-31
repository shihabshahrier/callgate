//! callgate's HTTP clients on a machine with no CA roots (CON-001, #475).
//!
//! reqwest reads the system's CA roots when a client is made, and makes none
//! without them, even for a client that only reaches `http://` hosts. Every
//! client of callgate's is made by [`HttpClient::build`], which then makes a
//! second one that trusts nothing: it reaches `http://` hosts and accepts no
//! certificate. callgate brings no roots of its own.

use reqwest::{Client, ClientBuilder, Url};

/// An HTTP client, and whether the machine had CA roots when it was made.
/// Each client decides for itself, from its own read of the roots.
#[derive(Debug, Clone)]
pub struct HttpClient {
    client: Client,
    /// What an `https://` host fails with, when there were no CA roots.
    no_roots: Option<String>,
}

impl HttpClient {
    /// The client `settings` makes. When it cannot be made and the machine
    /// has no CA roots, the client the same settings make with an empty set
    /// of them.
    ///
    /// # Errors
    ///
    /// The first client's error, when the machine has a CA root.
    pub fn build(settings: impl Fn() -> ClientBuilder) -> Result<Self, reqwest::Error> {
        Self::build_with(
            settings,
            || rustls_native_certs::load_native_certs().certs.len(),
            |name| std::env::var_os(name).is_some(),
        )
    }

    /// [`build`](Self::build), with how many CA roots the system's loader
    /// gives and whether a variable is set. The loader's result alone says
    /// whether there are roots, never the first client's error, which can
    /// have another cause.
    fn build_with(
        settings: impl Fn() -> ClientBuilder,
        roots: impl FnOnce() -> usize,
        is_set: impl Fn(&str) -> bool,
    ) -> Result<Self, reqwest::Error> {
        match settings().build() {
            Ok(client) => Ok(Self {
                client,
                no_roots: None,
            }),
            Err(error) if roots() > 0 => Err(error),
            Err(_) => Ok(Self {
                client: trusting_nothing(settings())?,
                no_roots: Some(no_roots(is_set("SSL_CERT_FILE"), is_set("SSL_CERT_DIR"))),
            }),
        }
    }

    /// The client.
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Why nothing at `url` can be reached, when it is an `https://` URL and
    /// there were no CA roots to check its certificate with.
    pub fn no_roots_for(&self, url: &str) -> Option<&str> {
        let https = Url::parse(url).is_ok_and(|url| url.scheme() == "https");
        self.no_roots.as_deref().filter(|_| https)
    }
}

/// The client `settings` make with an empty set of CA roots: no certificate
/// is signed by one of them, so it completes no TLS handshake.
fn trusting_nothing(settings: ClientBuilder) -> Result<Client, reqwest::Error> {
    settings.tls_certs_only([]).build()
}

/// What an `https://` host fails with on a machine with no CA roots. Only
/// whether each variable is set varies: neither its value nor what it names
/// is said.
fn no_roots(file_is_set: bool, dir_is_set: bool) -> String {
    let set = |is_set| if is_set { "is set" } else { "is not set" };
    format!(
        "no CA roots were found, so no `https://` host's certificate can be checked: \
         `SSL_CERT_FILE` {}, `SSL_CERT_DIR` {}. Install the system's CA certificates, or set \
         `SSL_CERT_FILE` to a PEM file of them",
        set(file_is_set),
        set(dir_is_set)
    )
}

#[cfg(test)]
mod tests {
    use callgate_testkit::tls::SelfSigned;

    use super::*;

    /// Settings no client can be made with, whatever roots there are.
    fn broken() -> ClientBuilder {
        Client::builder().user_agent("a\nb")
    }

    /// 3a of #475: the loader's result decides, not the first client's
    /// error, which here is not about roots. With one certificate the error
    /// stays what it is. With none the second client is made; it is made
    /// here from settings that work the second time.
    #[test]
    fn con_001_no_roots_is_what_the_loader_found_and_not_the_error() {
        let error = HttpClient::build_with(broken, || 1, |_| false).expect_err("a root was found");
        assert!(error.is_builder(), "{error:?}");

        let made = std::cell::Cell::new(0);
        let settings = || {
            made.set(made.get() + 1);
            if made.get() == 1 {
                broken()
            } else {
                Client::builder()
            }
        };
        let http = HttpClient::build_with(settings, || 0, |_| false).expect("a second client");
        assert_eq!(made.get(), 2);
        assert_eq!(
            http.no_roots_for("https://a.example/mcp"),
            Some(no_roots(false, false).as_str())
        );
        assert_eq!(
            http.no_roots_for("HTTPS://a.example"),
            http.no_roots_for("https://a.example/mcp")
        );
        assert_eq!(http.no_roots_for("http://a.example/mcp"), None);
    }

    /// With a root found, the first client's error is returned and no second
    /// client is made, also when the settings would work a second time.
    #[test]
    fn con_001_with_a_root_no_second_client_is_made() {
        let made = std::cell::Cell::new(0);
        let settings = || {
            made.set(made.get() + 1);
            if made.get() == 1 {
                broken()
            } else {
                Client::builder()
            }
        };
        let error =
            HttpClient::build_with(settings, || 1, |_| false).expect_err("a root was found");
        assert!(error.is_builder(), "{error:?}");
        assert_eq!(made.get(), 1);
    }

    /// A first client that is made asks the loader nothing, and reaches
    /// `https://` hosts as before.
    #[test]
    fn con_001_a_client_that_is_made_asks_for_no_roots() {
        let settings = || Client::builder().tls_certs_only([]);
        let http =
            HttpClient::build_with(settings, || unreachable!("asked"), |_| true).expect("a client");
        assert_eq!(http.no_roots_for("https://a.example/mcp"), None);
    }

    /// 3c of #475: the four forms of the text, which differ only in whether
    /// each variable is set.
    #[test]
    fn con_001_the_text_varies_only_in_whether_each_variable_is_set() {
        let forms = [(false, false), (true, false), (false, true), (true, true)].map(|(f, d)| {
            let said = no_roots(f, d);
            let set = |is_set| if is_set { "is set" } else { "is not set" };
            let (file, dir) = (
                format!("`SSL_CERT_FILE` {}", set(f)),
                format!("`SSL_CERT_DIR` {}", set(d)),
            );
            assert!(said.contains(&file) && said.contains(&dir), "{said}");
            said.replace(&file, "FILE").replace(&dir, "DIR")
        });
        assert!(forms.iter().all(|form| *form == forms[0]), "{forms:#?}");
        assert!(
            forms[0].starts_with("no CA roots were found"),
            "{}",
            forms[0]
        );
    }

    /// 3d of #475: the client of a machine with no roots accepts no
    /// certificate. The same client reaches an `http://` host.
    #[tokio::test]
    async fn con_001_the_client_with_no_roots_completes_no_handshake() {
        let listener = SelfSigned::start().await;
        let client = trusting_nothing(Client::builder().no_proxy()).expect("a client");
        client
            .get(listener.url())
            .send()
            .await
            .expect_err("nobody signed the certificate");
        let seen = listener.seen();
        assert_eq!(
            (seen.connections, seen.handshakes, seen.requests),
            (1, 0, 0)
        );

        let mock = callgate_testkit::MockServer::builder("web").build();
        let http = mock.serve_http().await.expect("serve the HTTP mock");
        client
            .get(http.url())
            .send()
            .await
            .expect("an `http://` host is reached");
    }
}
