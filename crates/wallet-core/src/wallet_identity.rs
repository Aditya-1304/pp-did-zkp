use crypto_adapter::HolderLinkSecret;

use zeroize::Zeroizing;

use crate::{RecordType, WalletError, WalletVault};

const HOLDER_LINK_SECRET_BYTES: usize = 32;

pub(crate) fn initialize_holder_identity(vault: &WalletVault) -> Result<(), WalletError> {
    let secret = HolderLinkSecret::generate();

    let bytes = secret.export_for_encrypted_storage();

    vault.insert_singleton_record(RecordType::HolderLinkSecret, &*bytes)?;

    Ok(())
}

pub(crate) fn load_holder_link_secret(
    vault: &WalletVault,
) -> Result<HolderLinkSecret, WalletError> {
    let plaintext = vault.read_singleton_record(RecordType::HolderLinkSecret)?;

    if plaintext.len() != HOLDER_LINK_SECRET_BYTES {
        return Err(WalletError::InvalidHolderLinkSecret);
    }

    let mut bytes = Zeroizing::new([0_u8; HOLDER_LINK_SECRET_BYTES]);

    bytes.copy_from_slice(plaintext.as_slice());

    HolderLinkSecret::import_from_encrypted_storage(&bytes)
        .map_err(|_| WalletError::InvalidHolderLinkSecret)
}
