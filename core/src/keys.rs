//! Opens an account's keys with the master password. Everything cryptographic happens in the SDK.

use bitwarden_core::{
    Client,
    key_management::crypto::{InitOrgCryptoRequest, InitUserCryptoMethod, InitUserCryptoRequest},
};

use crate::{
    data::VaultData,
    error::{Error, Result},
};

pub async fn unlock_client(data: &VaultData, password: &str) -> Result<Client> {
    let client = Client::new(None);
    let crypto = client.crypto();
    let request = InitUserCryptoRequest {
        user_id: Some(data.user_id.parse().map_err(|_| Error::NotAVault)?),
        kdf_params: data.unlock.kdf.clone(),
        email: data.email.clone(),
        account_cryptographic_state: data.account_keys.clone(),
        method: InitUserCryptoMethod::MasterPasswordUnlock {
            password: password.into(),
            master_password_unlock: data.unlock.clone(),
        },
        upgrade_token: None,
    };
    Box::pin(crypto.initialize_user_crypto(request))
        .await
        .map_err(|_| Error::WrongPassword)?;
    if !data.org_keys.is_empty() {
        let req = InitOrgCryptoRequest {
            organization_keys: data.org_keys.clone(),
        };
        crypto
            .initialize_org_crypto(req)
            .await
            .map_err(|_| Error::Internal("organisation keys"))?;
    }
    Ok(client)
}
