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
    // Without this the SDK shows a field it cannot open as an empty one, and the next save of the
    // item would put that empty field in place of the real one.
    let strict = [("pm-34500-strict-cipher-decryption".to_string(), true)];
    client.flags().load(strict.into()).await;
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
