//! The signer: a pretend device. This file is its key store, which holds the secret keys and their
//! counters and knows nothing about Bitcoin. A wallet asks the device three things:
//!
//! * [`Signer::new_key`]: a new public key (there is no xpub; every key comes from the signer)
//! * [`Signer::next_signature_size`]: how large the next signature of a key will be (read-only)
//! * [`crate::psbt::review_and_sign`]: a PSBT signed, once the device has checked it
//!
//! `review_and_sign` is the half of the device that reads Bitcoin. It checks the change and works
//! out each hash, then calls [`Signer::would_sign`] and [`Signer::sign`]. Outside it, only the
//! setup code and the tests call `sign` directly.
//!
//! For `crate::shrincsnet` the device also holds P-521 keys ([`Signer::new_p521_key`],
//! [`Signer::sign_p521`]) and secp256k1 keys for standalone and hybrid spends. Neither uses a counter
//! when signing.

use std::collections::BTreeMap;

use bdk_wallet::bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1, XOnlyPublicKey};
use p521_schnorr::SecretKey as P521SecretKey;
use shrincs::hash::sha256;
use shrincs::params::SHRINCS_CTX_MAX_SIZE;
use shrincs::{shrincs_keygen, shrincs_sign_encoded, Encoding, TreeStructure};

use crate::CONTEXT;

#[cfg(feature = "benchmarks")]
pub mod benchmarks;

/// How the signer signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// Small signatures (548 bytes and up) while one-time keys last. Needs a counter per key that
    /// must never go backwards: fine on a device with rollback-proof storage.
    Stateful,
    /// Always the 5777-byte signature. Nothing to store, nothing to lose: the safe choice for a
    /// software wallet whose database gets copied and restored.
    StatelessOnly,
}

/// Why the signer refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    UnknownKey,
    /// The key's signing context exceeds the SHRINCS limit of 255 bytes.
    ContextTooLong,
    /// The signature would not be the size the wallet set the fee for (the counter moved since it
    /// asked). Nothing was used up; the wallet should ask again and rebuild.
    SizeChanged {
        now: usize,
    },
}

struct Key {
    secret: [u8; 82],
    public: [u8; 48],
    /// A key made for a particular context keeps it even if the signer's default changes.
    context: Option<&'static [u8]>,
    /// The next unused one-time key. `None`: none may be used, sign statelessly.
    next_one_time_key: Option<u64>,
    /// Previously returned signatures, indexed by the context and hash they cover.
    signed: BTreeMap<(&'static [u8], [u8; 32]), Vec<u8>>,
}

/// A pretend signing device.
pub struct Signer {
    seed: [u8; 32],
    policy: Policy,
    tree: TreeStructure,
    encoding: Encoding,
    /// The default SHRINCS context for keys made by `new_key`.
    context: &'static [u8],
    keys: Vec<Key>,
    /// P-521 secret keys and their public keys.
    p521_keys: Vec<(P521SecretKey, [u8; 66])>,
    /// The secp256k1 keypairs used alone or alongside P-521 keys.
    secp_keys: Vec<Keypair>,
}

impl Signer {
    /// Foundation's demo uses 32 one-time keys per unbalanced tree.
    pub fn new(seed: [u8; 32], policy: Policy) -> Self {
        Self::new_with_depth(seed, policy, 31)
    }

    /// Selects the unbalanced tree depth before deriving any keys. Restore with the same depth
    /// to reproduce the same public keys. Use StatelessOnly when counters have been lost.
    pub fn new_with_depth(seed: [u8; 32], policy: Policy, depth: u8) -> Self {
        let tree = TreeStructure::unbalanced(depth);
        Signer {
            seed,
            policy,
            tree,
            encoding: Encoding::Original,
            context: CONTEXT,
            keys: Vec::new(),
            p521_keys: Vec::new(),
            secp_keys: Vec::new(),
        }
    }

    /// Use a separate key domain and the pinned BIP 363 encoding for Hashstone only.
    pub(crate) fn hashstone(seed: [u8; 32], policy: Policy, depth: u8) -> Self {
        let isolated = sha256(&[b"walkthrough/hashstone/offline/v1", &seed]);
        let mut signer = Self::new_with_depth(isolated, policy, depth).with_context(crate::hashstone::CONTEXT);
        signer.encoding = Encoding::Bip363;
        signer
    }

    /// Sets the context for keys made by `new_key`, including those already made.
    pub fn with_context(mut self, context: &'static [u8]) -> Self {
        self.context = context;
        self
    }

    /// Makes the next key and returns its 48-byte public key. Slow (tens of milliseconds on a
    /// laptop), and only the signer can do it. How key number `n` follows from the seed is made up
    /// here; no standard exists yet.
    pub fn new_key(&mut self) -> [u8; 48] {
        self.make_key(None)
    }

    /// Makes the next key in the same sequence, bound to this context. A signer can hold
    /// coins under different rules without starting a second set of counters from the same seed.
    pub fn new_key_with_context(&mut self, context: &'static [u8]) -> [u8; 48] {
        self.make_key(Some(context))
    }

    fn make_key(&mut self, context: Option<&'static [u8]>) -> [u8; 48] {
        self.make_key_at(context, self.keys.len() as u32)
    }

    fn make_key_at(&mut self, context: Option<&'static [u8]>, index: u32) -> [u8; 48] {
        let n = index.to_le_bytes();
        let mut key_seed = [0u8; 48];
        key_seed[..32].copy_from_slice(&sha256(&[&self.seed, &n, &[0]]));
        key_seed[32..].copy_from_slice(&sha256(&[&self.seed, &n, &[1]])[..16]);
        let (secret, public) = shrincs_keygen(&key_seed, self.tree.to_bytes()).expect("valid tree");
        let next_one_time_key = (self.policy == Policy::Stateful).then_some(0);
        self.keys.push(Key { secret, public, context, next_one_time_key, signed: BTreeMap::new() });
        public
    }

    pub fn has_key(&self, public: &[u8; 48]) -> bool {
        self.keys.iter().any(|key| key.public == *public)
    }

    pub(crate) fn signing_context(&self, public: &[u8; 48]) -> Result<&'static [u8], Refused> {
        let key = self.keys.iter().find(|key| key.public == *public).ok_or(Refused::UnknownKey)?;
        Ok(key.context.unwrap_or(self.context))
    }

    /// How large the next signature of this key will be. Reading this uses nothing up, so a wallet
    /// can ask about every coin it might spend before it picks any.
    pub fn next_signature_size(&self, public: &[u8; 48]) -> Result<usize, Refused> {
        let key = self.keys.iter().find(|key| key.public == *public).ok_or(Refused::UnknownKey)?;
        Ok(self.encoding.signature_size(self.tree, self.usable(key)))
    }

    /// How many small (stateful) signatures this key has left.
    pub fn one_time_keys_left(&self, public: &[u8; 48]) -> u128 {
        let key = self.keys.iter().find(|key| key.public == *public);
        key.and_then(|key| self.usable(key)).map_or(0, |next| self.tree.stateful_capacity() - next as u128)
    }

    /// Whether [`Signer::sign`] would sign this. Uses nothing up, so every input of a transaction
    /// can be checked before any of them is signed.
    pub fn would_sign(&self, public: &[u8; 48], hash: &[u8; 32], expected_bytes: usize) -> Result<(), Refused> {
        let next = self.next_signature_size(public)?;
        let key = self.keys.iter().find(|key| key.public == *public).ok_or(Refused::UnknownKey)?;
        let context = key.context.unwrap_or(self.context);
        if context.len() > SHRINCS_CTX_MAX_SIZE {
            return Err(Refused::ContextTooLong);
        }
        // A repeat request gets the cached signature, so its size is what counts.
        let now = key.signed.get(&(context, *hash)).map_or(next, Vec::len);
        if now == expected_bytes {
            Ok(())
        } else {
            Err(Refused::SizeChanged { now })
        }
    }

    /// Signs a 32-byte transaction hash, if the signature will be `expected_bytes` long.
    ///
    /// The same hash and context return the same signature and use nothing up. A new pair uses the
    /// next one-time key; a real device writes the new count to rollback-proof storage before it
    /// signs.
    pub fn sign(&mut self, public: &[u8; 48], hash: [u8; 32], expected_bytes: usize) -> Result<Vec<u8>, Refused> {
        self.would_sign(public, &hash, expected_bytes)?;
        let tree = self.tree;
        let key = self.keys.iter_mut().find(|key| key.public == *public).ok_or(Refused::UnknownKey)?;
        let context = key.context.unwrap_or(self.context);
        if let Some(signature) = key.signed.get(&(context, hash)) {
            return Ok(signature.clone());
        }
        let one_time_key = key.next_one_time_key.filter(|&next| (next as u128) < tree.stateful_capacity());
        if let Some(used) = one_time_key {
            key.next_one_time_key = used.checked_add(1);
        }
        let signature = shrincs_sign_encoded(&hash, context, &key.secret, one_time_key, None, self.encoding)
            .expect("valid key and counter");
        key.signed.insert((context, hash), signature.clone());
        Ok(signature)
    }

    /// Simulates restoring the device from its seed: the same keys, but every count of used
    /// one-time keys is gone. From here on every signature is stateless, for keys made afterwards
    /// too. A device restored for real would not know which key numbers it had already handed out,
    /// so it could not safely start any counter at zero.
    pub fn restore_from_seed(&mut self) {
        for key in &mut self.keys {
            key.next_one_time_key = None;
            key.signed.clear();
        }
        self.policy = Policy::StatelessOnly;
    }

    /// Makes the next P-521 key and returns its 66-byte public key. How key number `n` follows
    /// from the seed is made up here, as it is in [`Signer::new_key`].
    pub fn new_p521_key(&mut self) -> [u8; 66] {
        self.make_p521_key_at(self.p521_keys.len() as u32)
    }

    fn make_p521_key_at(&mut self, index: u32) -> [u8; 66] {
        let n = index.to_le_bytes();
        // The byte 2 keeps this hash apart from the two a SHRINCS key is made from (0 and 1).
        let secret = P521SecretKey::from_seed(&sha256(&[&self.seed, &n, &[2]]));
        let public = secret.public_key();
        self.p521_keys.push((secret, public));
        public
    }

    pub(crate) fn new_packed_key(&mut self) -> [u8; 66] {
        let index = (self.p521_keys.len() as u32).to_le_bytes();
        let secret = P521SecretKey::from_seed(&sha256(&[&self.seed, &index, &[4]]));
        let public = secret.prepare().packed_public_key();
        self.p521_keys.push((secret, public));
        public
    }

    pub(crate) fn sign_packed(&self, public: &[u8; 66], hash: &[u8; 32]) -> Result<[u8; 132], String> {
        let (secret, _) = self.p521_keys.iter().find(|(_, key)| key == public).ok_or("unknown P-521 key")?;
        secret.prepare().sign_packed(hash, &[0; 32]).ok_or_else(|| "P-521 signing failed".into())
    }

    /// Signs a 32-byte transaction hash with a P-521 key. Nothing is used up, and the same hash
    /// gets the same signature back.
    pub fn sign_p521(&self, public: &[u8; 66], hash: [u8; 32]) -> Result<[u8; 132], Refused> {
        self.sign_p521_message(public, &hash)
    }

    fn sign_p521_message(&self, public: &[u8; 66], message: &[u8]) -> Result<[u8; 132], Refused> {
        let (secret, _) = self.p521_keys.iter().find(|(_, key)| key == public).ok_or(Refused::UnknownKey)?;
        Ok(secret.sign(message, &[0; 32]))
    }

    /// Makes the next x-only secp256k1 key for a standalone or hybrid leaf.
    pub fn new_secp256k1_key(&mut self) -> XOnlyPublicKey {
        let n = (self.secp_keys.len() as u32).to_le_bytes();
        // Domain 3 is separate from the SHRINCS and P-521 keys made from this seed.
        let mut bytes = sha256(&[&self.seed, &n, &[3]]);
        let secp = Secp256k1::new();
        loop {
            if let Ok(pair) = Keypair::from_seckey_slice(&secp, &bytes) {
                let public = pair.x_only_public_key().0;
                self.secp_keys.push(pair);
                return public;
            }
            bytes = sha256(&[&bytes]);
        }
    }

    pub(crate) fn sign_secp256k1(
        &self,
        secp_key: XOnlyPublicKey,
        hash: [u8; 32],
    ) -> Result<schnorr::Signature, Refused> {
        let pair = self.secp_keys.iter().find(|p| p.x_only_public_key().0 == secp_key).ok_or(Refused::UnknownKey)?;
        Ok(Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(hash), pair))
    }

    /// BIP 340 signs the hash first. P-521 then binds that signature to the same hash.
    pub(crate) fn sign_p521_hybrid(
        &self,
        p521_key: &[u8; 66],
        secp_key: XOnlyPublicKey,
        hash: [u8; 32],
    ) -> Result<Vec<u8>, Refused> {
        let first = self.sign_secp256k1(secp_key, hash)?;
        let message = [hash.as_slice(), first.as_ref()].concat();
        let second = self.sign_p521_message(p521_key, &message)?;
        Ok([first.as_ref().as_slice(), &second].concat())
    }

    /// The one-time key the next signature would use, if any.
    fn usable(&self, key: &Key) -> Option<u64> {
        key.next_one_time_key.filter(|&next| (next as u128) < self.tree.stateful_capacity())
    }
}
