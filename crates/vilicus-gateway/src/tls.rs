//! TLS of the Gateway (D27, D51, AD-22): TLS 1.3 alone, by rustls with aws-lc-rs, and the two certificates it
//! may have.
//!
//! The instance certificate and its key are credentials of the unit, which systemd reads as root and gives
//! this process alone. They are read once, as it starts: a renewal restarts it.

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer};
use rustls::version::TLS13;
use vilicus_proto::gateway::TemporaryCertificate;

/// The credentials of the Gateway's unit that are the instance certificate, with the chain up to a root, and
/// its private key, both in PEM.
pub(crate) const CERTIFICATE: &str = "vilicus.tls-certificate";
pub(crate) const PRIVATE_KEY: &str = "vilicus.tls-key";

/// The one protocol the Gateway speaks over TLS.
const HTTP_1_1: &[u8] = b"http/1.1";

/// Why the instance certificate is not served. No text of it repeats a byte of the key.
#[derive(Debug)]
pub(crate) enum CertificateError {
    /// One of the two credentials is there and not the other, which this names.
    Missing(&'static str),
    /// This credential cannot be read.
    Unreadable(&'static str, io::Error),
    /// This credential holds no such thing in PEM.
    NotPem(&'static str),
    /// rustls refuses the pair: the key is not that of the certificate, for one.
    Refused(rustls::Error),
}

impl fmt::Display for CertificateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(name) => write!(
                formatter,
                "the credential {name} is missing, and the certificate and its key go together"
            ),
            Self::Unreadable(name, error) => {
                write!(formatter, "the credential {name} cannot be read: {error}")
            }
            Self::NotPem(CERTIFICATE) => {
                write!(
                    formatter,
                    "the credential {CERTIFICATE} holds no certificate in PEM"
                )
            }
            Self::NotPem(name) => {
                write!(
                    formatter,
                    "the credential {name} holds no private key in PEM"
                )
            }
            Self::Refused(error) => write!(
                formatter,
                "the credentials {CERTIFICATE} and {PRIVATE_KEY} are refused: {error}"
            ),
        }
    }
}

/// The groups (D27). Without secp384r1, which rustls ranks above X25519: a client that offers both would pay a
/// second round trip (D177). A client that has the hybrid group gets it, wherever it lists it, and
/// one that has not connects with another: rustls ranks the groups both have by its own measure.
const GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::X25519,
    kx_group::SECP256R1,
];

fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    }
}

fn config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![HTTP_1_1.to_vec()];
    Ok(Arc::new(config))
}

/// The certificate of the instance with its chain, and TLS with it.
pub(crate) struct Instance {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) tls: Arc<ServerConfig>,
}

/// The instance certificate among the credentials in `directory`; `None` when there is none, as
/// before the setup of the instance, or behind a reverse proxy.
pub(crate) fn of_instance(directory: &Path) -> Result<Option<Instance>, CertificateError> {
    let certificate = read(directory, CERTIFICATE)?;
    let private_key = read(directory, PRIVATE_KEY)?;
    let (certificate, private_key) = match (certificate, private_key) {
        (None, None) => return Ok(None),
        (Some(certificate), Some(private_key)) => (certificate, private_key),
        (None, _) => return Err(CertificateError::Missing(CERTIFICATE)),
        (_, None) => return Err(CertificateError::Missing(PRIVATE_KEY)),
    };
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&certificate)
        .collect::<Result<_, pem::Error>>()
        .map_err(|_| CertificateError::NotPem(CERTIFICATE))?;
    if chain.is_empty() {
        return Err(CertificateError::NotPem(CERTIFICATE));
    }
    let key = PrivateKeyDer::from_pem_slice(&private_key)
        .map_err(|_| CertificateError::NotPem(PRIVATE_KEY))?;
    let tls = config(chain.clone(), key).map_err(CertificateError::Refused)?;
    Ok(Some(Instance { chain, tls }))
}

/// The bytes of the credential `name`, or nothing when the unit was given none.
fn read(directory: &Path, name: &'static str) -> Result<Option<Vec<u8>>, CertificateError> {
    match std::fs::read(directory.join(name)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(CertificateError::Unreadable(name, error)),
    }
}

/// TLS with the temporary certificate the Core made.
pub(crate) fn of_setup(made: TemporaryCertificate) -> Result<Arc<ServerConfig>, rustls::Error> {
    let TemporaryCertificate {
        certificate,
        private_key,
    } = made;
    config(
        vec![certificate.into()],
        PrivateSec1KeyDer::from(private_key).into(),
    )
}

#[cfg(test)]
mod tests;
