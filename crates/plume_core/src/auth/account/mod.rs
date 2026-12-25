mod grant;
mod login;
mod token;
mod two_factor_auth;

pub use grant::LoginGrant;
use aes::cipher::BlockModeDecrypt;
use cbc::cipher::{KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Response;
use reqwest::header::HeaderMap;
use sha2::Sha256;
use srp::ClientVerifier;
use std::time::Duration;

use super::{Account, GSA_ENDPOINT};
use crate::Error;
use crate::auth::anisette_data::AnisetteData;

const GSA_RETRY_DELAYS_MS: [u64; 6] = [400, 800, 1600, 3200, 4800, 6400];

fn is_transient_gsa_status(status: u16) -> bool {
    matches!(status, 502 | 503 | 504)
}

fn log_http_status(status: reqwest::StatusCode) {
    eprintln!("PAOPAO_HTTP_STATUS={:03}", status.as_u16());
}

impl Account {
    /// GrandSlam edge nodes intermittently return 502/503/504 before reading
    /// credentials. Retry transient failures with bounded backoff, rebuilding
    /// the plist/headers from the current anisette data on every attempt.
    pub(crate) async fn post_gsa_with_retry<F>(&self, build: F) -> Result<plist::Dictionary, Error>
    where
        F: FnMut(&AnisetteData) -> Result<(HeaderMap, Vec<u8>), Error>,
    {
        self.post_gsa_with_retry_to(GSA_ENDPOINT, &GSA_RETRY_DELAYS_MS, build)
            .await
    }

    pub(crate) async fn send_gsa_with_retry<F>(&self, build: F) -> Result<Response, Error>
    where
        F: FnMut(&reqwest::Client, &AnisetteData) -> Result<reqwest::RequestBuilder, Error>,
    {
        self.send_request_with_retry_to(&GSA_RETRY_DELAYS_MS, build)
            .await
    }

    async fn post_gsa_with_retry_to<F>(
        &self,
        url: &str,
        delays: &[u64],
        mut build: F,
    ) -> Result<plist::Dictionary, Error>
    where
        F: FnMut(&AnisetteData) -> Result<(HeaderMap, Vec<u8>), Error>,
    {
        let response = self
            .send_request_with_retry_to(delays, |client, anisette| {
                let (headers, body) = build(anisette)?;
                Ok(client.post(url).headers(headers).body(body))
            })
            .await?;
        parse_response(Ok(response)).await
    }

    async fn send_request_with_retry_to<F>(
        &self,
        delays: &[u64],
        mut build: F,
    ) -> Result<Response, Error>
    where
        F: FnMut(&reqwest::Client, &AnisetteData) -> Result<reqwest::RequestBuilder, Error>,
    {
        let max_attempts = delays.len() + 1;
        for attempt in 0..max_attempts {
            let anisette = self.get_anisette().await;
            let request = build(&self.client, &anisette)?;

            let response = match request.send().await {
                Ok(response) => response,
                Err(error)
                    if attempt + 1 < max_attempts && (error.is_connect() || error.is_timeout()) =>
                {
                    let delay = delays[attempt];
                    log::warn!(
                        "GrandSlam request failed to connect; retrying in {delay} ms (attempt {}/{max_attempts})",
                        attempt + 2,
                    );
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    continue;
                }
                Err(error) => return Err(error.into()),
            };

            let status = response.status();
            if is_transient_gsa_status(status.as_u16()) && attempt + 1 < max_attempts {
                let delay = delays[attempt];
                log::warn!(
                    "GrandSlam request returned HTTP {}; retrying in {delay} ms (attempt {}/{max_attempts})",
                    status.as_u16(),
                    attempt + 2,
                );
                tokio::time::sleep(Duration::from_millis(delay)).await;
                continue;
            }

            return Ok(response);
        }

        Err(Error::Parse)
    }
}

pub async fn parse_response(
    res: Result<Response, reqwest::Error>,
) -> Result<plist::Dictionary, Error> {
    let res = res?;
    let status = res.status();
    log_http_status(status);
    // Preserve upstream's HTTP failure handling before parsing a body, while
    // keeping the fork's byte-based binary/XML plist parser on success.
    if !status.is_success() {
        return Err(Error::GeneralHttpError {
            url: res.url().to_string(),
            status: status.as_u16(),
        });
    }
    let body = res.bytes().await?;

    eprintln!("PAOPAO_RESPONSE_FORMAT={}", response_format(&body));

    parse_response_bytes(&body)
}

fn response_format(body: &[u8]) -> &'static str {
    if body.starts_with(b"bplist00") {
        "binary"
    } else if body
        .iter()
        .copied()
        .skip_while(u8::is_ascii_whitespace)
        .take(5)
        .eq(b"<?xml".iter().copied())
    {
        "xml"
    } else {
        "other"
    }
}

fn parse_response_bytes(body: &[u8]) -> Result<plist::Dictionary, Error> {
    // Parse the original bytes so binary plist data is never lossy-decoded as text.
    let mut envelope: plist::Dictionary = plist::from_bytes(body)?;
    match envelope.remove("Response") {
        Some(plist::Value::Dictionary(response)) => Ok(response),
        _ => Err(Error::Parse),
    }
}

#[cfg(test)]
mod response_tests {
    use super::{check_error, parse_response, parse_response_bytes, response_format};
    use crate::AnisetteConfiguration;
    use crate::auth::Account;
    use crate::auth::anisette_data::AnisetteData;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime};

    #[tokio::test]
    async fn http_failure_is_reported_before_decoding_response_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for status in [429, 503] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                socket.read(&mut request).await.unwrap();
                socket.write_all(format!("HTTP/1.1 {status} Rejected\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot plist").as_bytes()).await.unwrap();
            });
            let response = reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap()
                .get(format!("http://{address}/"))
                .send()
                .await;
            assert!(
                matches!(parse_response(response).await, Err(crate::Error::GeneralHttpError { status: code, .. }) if code == status)
            );
            server.await.unwrap();
        }
    }

    fn response_envelope() -> (plist::Dictionary, plist::Dictionary) {
        let mut response = plist::Dictionary::new();
        response.insert(
            "data".to_string(),
            plist::Value::Data(vec![0xff, 0x80, 0x00, 0xfe]),
        );
        let mut envelope = plist::Dictionary::new();
        envelope.insert(
            "Response".to_string(),
            plist::Value::Dictionary(response.clone()),
        );
        (envelope, response)
    }

    #[test]
    fn parses_binary_response_without_corrupting_data() {
        let (envelope, response) = response_envelope();
        let mut body = Vec::new();
        plist::to_writer_binary(&mut body, &envelope).unwrap();

        assert_eq!(response_format(&body), "binary");
        assert_eq!(parse_response_bytes(&body).unwrap(), response);
    }

    #[test]
    fn parses_xml_response_without_corrupting_data() {
        let (envelope, response) = response_envelope();
        let mut body = Vec::new();
        plist::to_writer_xml(&mut body, &envelope).unwrap();

        assert_eq!(response_format(&body), "xml");
        assert_eq!(parse_response_bytes(&body).unwrap(), response);
    }

    #[test]
    fn rejects_plist_without_response_dictionary() {
        let mut body = Vec::new();
        plist::to_writer_xml(&mut body, &plist::Dictionary::new()).unwrap();

        assert!(parse_response_bytes(&body).is_err());
        assert_eq!(response_format(b"not a plist"), "other");
        assert!(check_error(&plist::Dictionary::new()).is_err());
    }

    fn test_account() -> Account {
        Account::new_with_anisette(AnisetteData {
            base_headers: HashMap::new(),
            generated_at: SystemTime::now(),
            config: AnisetteConfiguration::default(),
        })
        .unwrap()
    }

    async fn scripted_gsa_server(
        statuses: &'static [u16],
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (envelope, _) = response_envelope();
        let mut ok_body = Vec::new();
        plist::to_writer_xml(&mut ok_body, &envelope).unwrap();
        let body = Arc::new(ok_body);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_by_server = accepted.clone();
        let server = tokio::spawn(async move {
            for status in statuses {
                let (mut socket, _) = listener.accept().await.unwrap();
                accepted_by_server.fetch_add(1, Ordering::SeqCst);
                let mut request = [0; 4096];
                let _ = socket.read(&mut request).await.unwrap();
                let body = if *status == 200 {
                    body.as_slice()
                } else {
                    b"not plist".as_slice()
                };
                let head = format!(
                    "HTTP/1.1 {status} Scripted\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(head.as_bytes()).await.unwrap();
                socket.write_all(body).await.unwrap();
            }
        });
        (format!("http://{address}/"), accepted, server)
    }

    #[tokio::test]
    async fn retries_transient_gsa_errors_and_returns_parsed_response() {
        let (url, accepted, server) = scripted_gsa_server(&[503, 502, 503, 200]).await;
        let account = test_account();
        let result = account
            .post_gsa_with_retry_to(&url, &[0, 0, 0], |_| {
                Ok((reqwest::header::HeaderMap::new(), b"probe".to_vec()))
            })
            .await;
        assert!(result.is_ok());
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn does_not_retry_non_transient_gsa_errors() {
        let (url, accepted, server) = scripted_gsa_server(&[401]).await;
        let account = test_account();
        let result = account
            .post_gsa_with_retry_to(&url, &[0, 0], |_| {
                Ok((reqwest::header::HeaderMap::new(), b"probe".to_vec()))
            })
            .await;
        assert!(matches!(
            result,
            Err(crate::Error::GeneralHttpError { status: 401, .. })
        ));
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn stops_after_bounded_gsa_retry_attempts() {
        let (url, accepted, server) = scripted_gsa_server(&[503, 503, 503]).await;
        let account = test_account();
        let result = account
            .post_gsa_with_retry_to(&url, &[0, 0], |_| {
                Ok((reqwest::header::HeaderMap::new(), b"probe".to_vec()))
            })
            .await;
        assert!(matches!(
            result,
            Err(crate::Error::GeneralHttpError { status: 503, .. })
        ));
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 3);
    }
}

pub fn check_error(res: &plist::Dictionary) -> Result<(), Error> {
    let res = match res.get("Status") {
        Some(plist::Value::Dictionary(d)) => d,
        _ => &res,
    };

    let error_code = res
        .get("ec")
        .and_then(plist::Value::as_signed_integer)
        .ok_or(Error::Parse)?;

    if error_code != 0 {
        let message = res
            .get("em")
            .and_then(plist::Value::as_string)
            .ok_or(Error::Parse)?;
        return Err(Error::AuthSrpWithMessage(
            error_code.into(),
            message.to_owned(),
        ));
    }

    Ok(())
}

pub fn decrypt_cbc(usr: &ClientVerifier<Sha256>, data: &[u8]) -> Vec<u8> {
    let extra_data_key = create_session_key(usr, "extra data key:");
    let extra_data_iv = create_session_key(usr, "extra data iv:");
    let extra_data_iv = &extra_data_iv[..16];

    cbc::Decryptor::<aes::Aes256>::new_from_slices(&extra_data_key, extra_data_iv)
        .unwrap()
        .decrypt_padded_vec::<Pkcs7>(&data)
        .unwrap()
}

pub fn create_session_key(usr: &ClientVerifier<Sha256>, name: &str) -> Vec<u8> {
    Hmac::<Sha256>::new_from_slice(&usr.key())
        .unwrap()
        .chain_update(name.as_bytes())
        .finalize()
        .into_bytes()
        .to_vec()
}
