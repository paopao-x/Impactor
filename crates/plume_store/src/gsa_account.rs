use plume_core::auth::account::LoginGrant;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct GsaAccount {
    email: String,
    first_name: String,
    adsid: String,
    xcode_gs_token: String,
    #[serde(default)]
    team_id: String,
    /// For renewing `xcode_gs_token` without the password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant: Option<LoginGrant>,
}

impl GsaAccount {
    pub fn new(
        email: String,
        first_name: String,
        adsid: String,
        xcode_gs_token: String,
        team_id: String,
    ) -> Self {
        GsaAccount {
            email,
            first_name,
            adsid,
            xcode_gs_token,
            team_id,
            grant: None,
        }
    }
    pub fn with_grant(mut self, grant: Option<LoginGrant>) -> Self {
        self.grant = grant;
        self
    }
    pub fn grant(&self) -> Option<&LoginGrant> {
        self.grant.as_ref()
    }
    pub fn set_xcode_gs_token(&mut self, token: String) {
        self.xcode_gs_token = token;
    }
    pub fn email(&self) -> &String {
        &self.email
    }
    pub fn first_name(&self) -> &String {
        &self.first_name
    }
    pub fn adsid(&self) -> &String {
        &self.adsid
    }
    pub fn xcode_gs_token(&self) -> &String {
        &self.xcode_gs_token
    }
    pub fn team_id(&self) -> &String {
        &self.team_id
    }
    pub fn set_team_id(&mut self, team_id: String) {
        self.team_id = team_id;
    }
}

pub async fn account_from_session(
    email: String,
    account: plume_core::auth::Account,
) -> Result<GsaAccount, plume_core::Error> {
    let first_name = account.get_name().0;
    let grant = LoginGrant::from_account(&account);
    let s = plume_core::developer::DeveloperSession::using_account(account).await?;
    let teams_response = s.qh_list_teams().await?;
    let adsid = s.adsid().clone();
    let xcode_gs_token = s.xcode_gs_token().clone();

    let team_id = if teams_response.teams.is_empty() {
        "".to_string()
    } else {
        teams_response.teams[0].team_id.clone()
    };

    Ok(GsaAccount::new(
        email,
        first_name,
        adsid,
        xcode_gs_token,
        team_id,
    )
    .with_grant(grant))
}

/// Opens the saved developer session. When Apple has ended its token, asks for
/// a new one with the saved login; the caller keeps the returned token.
pub async fn open_session(
    account: &GsaAccount,
    config: plume_core::AnisetteConfiguration,
) -> Result<(plume_core::developer::DeveloperSession, Option<String>), plume_core::Error> {
    use plume_core::{Error, developer::DeveloperSession};

    let open = |token: String| DeveloperSession::new(account.adsid.clone(), token, config.clone());
    let ended = match open(account.xcode_gs_token.clone()).await {
        Ok(session) => return Ok((session, None)),
        Err(error) => error,
    };
    let Some(grant) = account
        .grant
        .as_ref()
        .filter(|_| ended.is_session_expired())
    else {
        return Err(ended);
    };
    match grant.developer_token(&account.adsid, config.clone()).await {
        Ok(token) => Ok((open(token.clone()).await?, Some(token))),
        // The saved login is over too: the first answer says what to do.
        // Anything else (offline, Apple busy) says nothing about the login.
        Err(Error::AuthSrpWithMessage(..)) => Err(ended),
        Err(error) => Err(error),
    }
}
