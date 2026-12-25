use std::sync::Arc;

use base64::{Engine, engine::general_purpose::STANDARD};
use omnisette::AnisetteConfiguration;
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::Error;
use crate::auth::Account;
use crate::auth::anisette_data::AnisetteData;

/// What a finished login leaves behind for asking Apple for a new app token
/// later, without the password: the developer token itself lasts only hours to
/// days. A credential: keep it where the token is kept, never log it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginGrant {
    token: String,
    session_key: String,
    cookie: String,
}

impl std::fmt::Debug for LoginGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginGrant(..)")
    }
}

impl LoginGrant {
    pub fn from_account(account: &Account) -> Option<Self> {
        let spd = account.spd.as_ref()?;
        Some(Self {
            token: spd.get("GsIdmsToken")?.as_string()?.to_owned(),
            session_key: STANDARD.encode(spd.get("sk")?.as_data()?),
            cookie: STANDARD.encode(spd.get("c")?.as_data()?),
        })
    }

    fn spd(&self, adsid: &str) -> Result<Dictionary, Error> {
        let bytes = |text: &str| {
            STANDARD
                .decode(text)
                .map(Value::Data)
                .map_err(|_| Error::Parse)
        };
        let mut spd = Dictionary::new();
        spd.insert("adsid".into(), Value::String(adsid.to_owned()));
        spd.insert("GsIdmsToken".into(), Value::String(self.token.clone()));
        spd.insert("sk".into(), bytes(&self.session_key)?);
        spd.insert("c".into(), bytes(&self.cookie)?);
        Ok(spd)
    }

    /// A new developer token for the same login.
    pub async fn developer_token(
        &self,
        adsid: &str,
        config: AnisetteConfiguration,
    ) -> Result<String, Error> {
        let account = Account {
            anisette: Arc::new(Mutex::new(AnisetteData::new(config).await?)),
            spd: Some(self.spd(adsid)?),
            client: crate::client()?,
        };
        Ok(account
            .get_app_token("com.apple.gs.xcode.auth")
            .await?
            .auth_token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_saved_grant_restores_what_the_token_request_needs() {
        let grant = LoginGrant {
            token: "synthetic".into(),
            session_key: STANDARD.encode([7u8; 32]),
            cookie: STANDARD.encode(b"cookie"),
        };
        let saved = serde_json::to_string(&grant).unwrap();
        let grant: LoginGrant = serde_json::from_str(&saved).unwrap();
        let spd = grant.spd("000-1").unwrap();
        assert_eq!(spd.get("sk").unwrap().as_data().unwrap(), [7u8; 32]);
        assert_eq!(spd.get("c").unwrap().as_data().unwrap(), b"cookie");
        assert_eq!(spd.get("adsid").unwrap().as_string(), Some("000-1"));
        assert_eq!(format!("{grant:?}"), "LoginGrant(..)");
    }
}
