use bytes::BytesMut;
use rand::{Rng, rng};
use signature_crypto::Verifier;
use ssh_agent_client_rs::Client;
use ssh_key::{Algorithm, Certificate, PublicKey};
use std::env;
use std::fs::read_to_string;
use std::path::Path;

/// This example tests whether the ssh-agent referenced by the path
/// in the SSH_AUTH_SOCK environment variable holds a usable private
/// key that corresponds to PUBLIC_KEY much like the command
/// `ssh-add -T PUBLIC_KEY_PATH`
fn main() -> anyhow::Result<()> {
    let path = env::args()
        .nth(1)
        .expect("argument PUBLIC_KEY_PATH missing");

    let identity = read_to_string(Path::new(&path))?;
    let key_type = identity.split(" ").next().expect("Invalid key format");
    let agent_path = env::var("SSH_AUTH_SOCK").expect("SSH_AUTH_SOCK is not set");
    let mut client = Client::connect(Path::new(agent_path.as_str()))?;

    let mut data = BytesMut::zeroed(32);
    rng().fill_bytes(&mut data);
    let data = data.freeze();

    let (key_data, sig) = if key_type.contains("-cert-") {
        let cert = Certificate::from_openssh(&identity)?;
        anyhow::ensure!(
            cert.algorithm() == Algorithm::Ed25519,
            "This verification example supports Ed25519 certificates only"
        );
        let sig = client.sign(&cert, &data)?;
        let cert = ssh_key_crypto::Certificate::from_openssh(&identity)?;
        (cert.public_key().clone(), sig)
    } else {
        let key = PublicKey::from_openssh(&identity)?;
        anyhow::ensure!(
            key.algorithm() == Algorithm::Ed25519,
            "This verification example supports Ed25519 keys only"
        );
        let sig = client.sign(&key, &data)?;
        let key = ssh_key_crypto::PublicKey::from_openssh(&identity)?;
        (key.key_data().clone(), sig)
    };
    anyhow::ensure!(
        sig.algorithm() == Algorithm::Ed25519,
        "SSH agent returned a non-Ed25519 signature"
    );
    let sig = ssh_key_crypto::Signature::new(ssh_key_crypto::Algorithm::Ed25519, sig.as_bytes())?;
    key_data.verify(&data, &sig)?;
    Ok(())
}
