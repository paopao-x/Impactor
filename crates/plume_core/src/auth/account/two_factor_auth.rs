use std::str::FromStr;

use crate::Error;
use base64::{Engine, engine::general_purpose};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

use super::log_http_status;
use crate::auth::anisette_data::AnisetteData;
use crate::auth::{Account, AuthenticationExtras, LoginState, PhoneNumber, VerifyBody, VerifyCode};

impl Account {
    pub async fn send_2fa_to_devices(&self) -> Result<LoginState, Error> {
        let delivery_result = self
            .send_gsa_with_retry(|client, anisette| {
                Ok(client
                    .get("https://gsa.apple.com/auth/verify/trusteddevice")
                    .headers(self.build_2fa_headers_with(anisette, false)))
            })
            .await;

        // This endpoint only requests notification delivery. Delivery is best-effort:
        // the user-supplied code is still always checked by Apple's validation endpoint
        // in `verify_2fa`, so continuing here cannot bypass 2FA verification. SMS send
        // failures remain hard errors because that flow explicitly requests a new code.
        match delivery_result {
            Ok(response) if !response.status().is_success() => log::warn!(
                "Trusted-device 2FA notification returned HTTP {}; continuing to code verification",
                response.status().as_u16()
            ),
            Err(_) => log::warn!(
                "Trusted-device 2FA notification failed; continuing to code verification"
            ),
            Ok(_) => {}
        }

        Ok(LoginState::Needs2FAVerification)
    }

    pub async fn send_sms_2fa_to_devices(&self, phone_id: u32) -> Result<LoginState, Error> {
        let body = VerifyBody {
            phone_number: PhoneNumber { id: phone_id },
            mode: "sms".to_string(),
            security_code: None,
        };

        let res = self
            .send_gsa_with_retry(|client, anisette| {
                Ok(client
                    .put("https://gsa.apple.com/auth/verify/phone")
                    .headers(self.build_2fa_headers_with(anisette, true))
                    .json(&body))
            })
            .await?;

        let status_code = res.status();
        log_http_status(status_code);

        if !status_code.is_success() {
            return Err(Error::GeneralHttpError {
                url: res.url().to_string(),
                status: status_code.as_u16(),
            });
        }

        return Ok(LoginState::NeedsSMS2FAVerification(body));
    }

    pub async fn get_auth_extras(&self) -> Result<AuthenticationExtras, Error> {
        let req = self
            .send_gsa_with_retry(|client, anisette| {
                Ok(client
                    .get("https://gsa.apple.com/auth")
                    .headers(self.build_2fa_headers_with(anisette, true))
                    .header("Accept", "application/json"))
            })
            .await?;
        let status = req.status().as_u16();
        let mut new_state = req.json::<AuthenticationExtras>().await?;
        if status == 201 {
            new_state.new_state = Some(LoginState::NeedsSMS2FAVerification(VerifyBody {
                phone_number: PhoneNumber {
                    id: new_state.trusted_phone_numbers.first().unwrap().id,
                },
                mode: "sms".to_string(),
                security_code: None,
            }));
        }

        Ok(new_state)
    }

    pub async fn verify_2fa(&self, code: String) -> Result<LoginState, Error> {
        let res = self
            .send_gsa_with_retry(|client, anisette| {
                Ok(client
                    .get("https://gsa.apple.com/grandslam/GsService2/validate")
                    .headers(self.build_2fa_headers_with(anisette, false))
                    .header(
                        HeaderName::from_str("security-code").unwrap(),
                        HeaderValue::from_str(&code).unwrap(),
                    ))
            })
            .await?;

        let status = res.status();
        log_http_status(status);
        if !status.is_success() {
            return Err(Error::GeneralHttpError {
                url: res.url().to_string(),
                status: status.as_u16(),
            });
        }
        let body = res.bytes().await?;
        let res: plist::Dictionary = plist::from_bytes(&body)?;

        super::check_error(&res)?;

        Ok(LoginState::NeedsLogin)
    }

    pub async fn verify_sms_2fa(
        &self,
        code: String,
        mut body: VerifyBody,
    ) -> Result<LoginState, Error> {
        body.security_code = Some(VerifyCode { code });
        let res = self
            .send_gsa_with_retry(|client, anisette| {
                Ok(client
                    .post("https://gsa.apple.com/auth/verify/phone/securitycode")
                    .headers(self.build_2fa_headers_with(anisette, true))
                    .json(&body))
            })
            .await?;

        let status_code = res.status();
        log_http_status(status_code);

        // TODO: 423 http code may occur, in this case we to ask for sending
        // last code sent (unlikely it would even work), or try again later
        if !status_code.is_success() {
            if matches!(status_code.as_u16(), 502 | 503 | 504) {
                return Err(Error::GeneralHttpError {
                    url: res.url().to_string(),
                    status: status_code.as_u16(),
                });
            }
            return Err(Error::Bad2faCode);
        }

        Ok(LoginState::NeedsLogin)
    }

    fn build_2fa_headers_with(&self, anisette: &AnisetteData, sms: bool) -> HeaderMap {
        let spd = self.spd.as_ref().unwrap();
        let dsid = spd.get("adsid").unwrap().as_string().unwrap();
        let token = spd.get("GsIdmsToken").unwrap().as_string().unwrap();

        let identity_token = general_purpose::STANDARD.encode(format!("{}:{}", dsid, token));

        let mut headers = HeaderMap::new();
        for (k, v) in anisette.generate_headers(false, true, true) {
            headers.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(&v).unwrap(),
            );
        }
        if !sms {
            headers.insert("Content-Type", HeaderValue::from_static("text/x-xml-plist"));
            headers.insert("Accept", HeaderValue::from_static("text/x-xml-plist"));
        } else {
            headers.insert("Content-Type", HeaderValue::from_static("application/json"));
            headers.insert("Accept", HeaderValue::from_static("application/json"));
        }
        headers.insert("User-Agent", HeaderValue::from_static("Xcode"));
        headers.insert("Accept-Language", HeaderValue::from_static("en-us"));
        headers.append(
            "X-Apple-Identity-Token",
            HeaderValue::from_str(&identity_token).unwrap(),
        );

        if let Ok(locale) = anisette.get_header("x-apple-locale") {
            headers.insert("Loc", HeaderValue::from_str(&locale).unwrap());
        }

        headers
    }
}
