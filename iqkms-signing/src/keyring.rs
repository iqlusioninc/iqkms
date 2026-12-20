use crate::{Error, Result, signing_key::SigningKey, verifying_key::VerifyingKey};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt::{self, Debug},
};
use types::ethereum::Address;

/// Keys for producing digital signatures, indexed by their Ethereum address.
#[derive(Default)]
pub(crate) struct Keyring {
    keys: BTreeMap<Address, SigningKey>,
}

impl Keyring {
    /// Register a signer without replacing an existing provider for this address.
    pub fn add(&mut self, signing_key: SigningKey) -> Result<()> {
        let VerifyingKey::EcdsaSecp256k1(key) = signing_key.verifying_key();
        match self.keys.entry(Address::from_public_key(&key)) {
            Entry::Vacant(entry) => {
                entry.insert(signing_key);
                Ok(())
            }
            Entry::Occupied(_) => Err(Error::DuplicateKey),
        }
    }

    /// Find a key by its Ethereum address.
    pub fn find_by_eth_address(&self, addr: &Address) -> Result<&SigningKey> {
        self.keys.get(addr).ok_or(Error::KeyNotFound)
    }
}

impl Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyring").finish_non_exhaustive()
    }
}
