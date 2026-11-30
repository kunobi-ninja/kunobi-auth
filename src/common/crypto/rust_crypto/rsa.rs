// Copyright (c) 2015 Vincent Prouillet
// SPDX-License-Identifier: MIT
// Adapted from jsonwebtoken 11.1.0, revision 4c0ae752e9acc108c8e2c4c8ed8128dc66014210.
// See LICENSES/jsonwebtoken-MIT.

//! Implementations of the [`JwtSigner`] and [`JwtVerifier`] traits for the
//! RSA family of algorithms using RustCrypto.

use jsonwebtoken::signature::{self, Signer, Verifier};
use jwt_rand as rand;
use jwt_rsa::{
    BoxedUint, Pkcs1v15Sign, PrivateKey, Pss, PublicKey,
    pkcs1::{DecodeRsaPrivateKey, RsaPublicKeyRef},
    pkcs8::AssociatedOid,
    traits::SignatureScheme,
};
use sha2::{
    Sha256, Sha384, Sha512,
    digest::{Digest, FixedOutputReset},
};

use jsonwebtoken::AlgorithmFamily;
use jsonwebtoken::DecodingKeyKind;
use jsonwebtoken::crypto::{JwtSigner, JwtVerifier};
use jsonwebtoken::errors::{ErrorKind, Result, new_error};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey};

fn try_sign_rsa<H>(
    encoding_key: &EncodingKey,
    msg: &[u8],
    pss: bool,
) -> std::result::Result<Vec<u8>, signature::Error>
where
    H: Digest + AssociatedOid + FixedOutputReset,
{
    let mut rng = rand::rngs::SysRng;
    let private_key = PrivateKey::from_pkcs1_der(encoding_key.as_bytes())
        .map_err(signature::Error::from_source)?;
    let digest = H::digest(msg);
    if pss {
        private_key.sign_with_rng(&mut rng, Pss::<H>::new(), &digest)
    } else {
        private_key.sign_with_rng(&mut rng, Pkcs1v15Sign::new::<H>(), &digest)
    }
    .map_err(signature::Error::from_source)
}

fn decode_component(bytes: &[u8]) -> BoxedUint {
    // Leading zero bytes do not contribute to the precision of a JWK integer.
    match bytes.iter().position(|&byte| byte != 0) {
        Some(start) => BoxedUint::from_be_slice_vartime(&bytes[start..]),
        None => BoxedUint::zero(),
    }
}

fn public_key_from_components(modulus: &[u8], exponent: &[u8]) -> jwt_rsa::Result<PublicKey> {
    PublicKey::new_with_size_limits(
        decode_component(modulus),
        decode_component(exponent),
        PublicKey::MIN_SIZE..=4096,
    )
}

pub(super) fn public_key_from_der(der: &[u8]) -> std::result::Result<PublicKey, signature::Error> {
    let key = RsaPublicKeyRef::try_from(der).map_err(signature::Error::from_source)?;
    public_key_from_components(key.modulus.as_bytes(), key.public_exponent.as_bytes())
        .map_err(signature::Error::from_source)
}

fn verify_rsa<S: SignatureScheme, H: Digest + AssociatedOid>(
    scheme: S,
    decoding_key: &DecodingKey,
    msg: &[u8],
    signature: &[u8],
) -> std::result::Result<(), signature::Error> {
    let digest = H::digest(msg);

    let key = match decoding_key.kind() {
        DecodingKeyKind::SecretOrDer(bytes) => public_key_from_der(bytes)?,
        DecodingKeyKind::RsaModulusExponent { n, e } => {
            public_key_from_components(n, e).map_err(signature::Error::from_source)?
        }
    };
    key.verify(scheme, &digest, signature)
        .map_err(signature::Error::from_source)
}

macro_rules! define_rsa_signer {
    ($name:ident, $alg:expr, $hash:ty, pss = $pss:expr) => {
        pub struct $name(EncodingKey);

        impl $name {
            pub(crate) fn new(encoding_key: &EncodingKey) -> Result<Self> {
                if encoding_key.family() != AlgorithmFamily::Rsa {
                    return Err(new_error(ErrorKind::InvalidKeyFormat));
                }

                Ok(Self(encoding_key.clone()))
            }
        }

        impl Signer<Vec<u8>> for $name {
            fn try_sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, signature::Error> {
                try_sign_rsa::<$hash>(&self.0, msg, $pss)
            }
        }

        impl JwtSigner for $name {
            fn algorithm(&self) -> Algorithm {
                $alg
            }
        }
    };
}

macro_rules! define_rsa_verifier {
    ($name:ident, $alg:expr, $hash:ty, pss = $pss:expr) => {
        pub struct $name(DecodingKey);

        impl $name {
            pub(crate) fn new(decoding_key: &DecodingKey) -> Result<Self> {
                if decoding_key.family() != AlgorithmFamily::Rsa {
                    return Err(new_error(ErrorKind::InvalidKeyFormat));
                }

                Ok(Self(decoding_key.clone()))
            }
        }

        impl Verifier<Vec<u8>> for $name {
            fn verify(
                &self,
                msg: &[u8],
                signature: &Vec<u8>,
            ) -> std::result::Result<(), signature::Error> {
                if $pss {
                    verify_rsa::<_, $hash>(Pss::<$hash>::new(), &self.0, msg, signature)
                } else {
                    verify_rsa::<_, $hash>(Pkcs1v15Sign::new::<$hash>(), &self.0, msg, signature)
                }
            }
        }

        impl JwtVerifier for $name {
            fn algorithm(&self) -> Algorithm {
                $alg
            }
        }
    };
}

define_rsa_signer!(Rsa256Signer, Algorithm::RS256, Sha256, pss = false);
define_rsa_signer!(Rsa384Signer, Algorithm::RS384, Sha384, pss = false);
define_rsa_signer!(Rsa512Signer, Algorithm::RS512, Sha512, pss = false);
define_rsa_signer!(RsaPss256Signer, Algorithm::PS256, Sha256, pss = true);
define_rsa_signer!(RsaPss384Signer, Algorithm::PS384, Sha384, pss = true);
define_rsa_signer!(RsaPss512Signer, Algorithm::PS512, Sha512, pss = true);

define_rsa_verifier!(Rsa256Verifier, Algorithm::RS256, Sha256, pss = false);
define_rsa_verifier!(Rsa384Verifier, Algorithm::RS384, Sha384, pss = false);
define_rsa_verifier!(Rsa512Verifier, Algorithm::RS512, Sha512, pss = false);
define_rsa_verifier!(RsaPss256Verifier, Algorithm::PS256, Sha256, pss = true);
define_rsa_verifier!(RsaPss384Verifier, Algorithm::PS384, Sha384, pss = true);
define_rsa_verifier!(RsaPss512Verifier, Algorithm::PS512, Sha512, pss = true);
