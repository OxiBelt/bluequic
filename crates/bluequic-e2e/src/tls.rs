//! The browntls configurations of both roles.

use std::sync::Arc;

use bluequic::tls::browntls::client::WebPkiServerVerifier;
use bluequic::tls::browntls::crypto::{CryptoProvider, native};
use bluequic::tls::browntls::pki_types::pem::PemObject;
use bluequic::tls::browntls::pki_types::{CertificateDer, PrivateKeyDer};
use bluequic::tls::browntls::revocation::{
    RevocationDigests, RevocationPolicy, ServerStapleResolver,
};
use bluequic::tls::browntls::server::WebPkiClientVerifier;
use bluequic::tls::browntls::sign::CertifiedKey;
use bluequic::tls::browntls::time_provider::DefaultTimeProvider;
use bluequic::tls::browntls::{self, RootCertStore, version};
use bluequic::tls::{ClientConfig, ServerConfig};

use crate::Failure;
use crate::options::{Options, Revocation};

const ALPN: &[u8] = b"bluequic-e2e";

/// A server's configuration, and the resolver that wants a staple.
pub(crate) struct Server {
    pub(crate) config: ServerConfig,
    pub(crate) staples: Option<Arc<ServerStapleResolver>>,
}

fn certificates(path: &str) -> Result<Vec<CertificateDer<'static>>, Failure> {
    let pem = std::fs::read(path).map_err(|err| format!("{path}: {err}"))?;
    let certificates = CertificateDer::pem_slice_iter(&pem);
    Ok(certificates.collect::<Result<_, _>>()?)
}

fn roots(path: &str) -> Result<Arc<RootCertStore>, Failure> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates(path)? {
        roots.add(certificate)?;
    }
    Ok(Arc::new(roots))
}

/// This side's certificate chain and key, if the command line has them.
fn credential(
    options: &Options,
    provider: &CryptoProvider,
) -> Result<Option<CertifiedKey>, Failure> {
    let (Some(cert), Some(key)) = (&options.cert, &options.key) else {
        return Ok(None);
    };
    let key = PrivateKeyDer::from_pem_file(key).map_err(|err| format!("{key}: {err}"))?;
    let credential = CertifiedKey::from_der(certificates(cert)?, key, provider)?;
    Ok(Some(credential))
}

fn policy(options: &Options) -> Option<RevocationPolicy> {
    let mut policy = RevocationPolicy::new(RevocationDigests::native());
    match options.revocation {
        Revocation::Off => return None,
        Revocation::Strict => {}
        Revocation::BestEffort => policy = policy.best_effort(),
    }
    if options.full_chain {
        policy = policy.check_full_chain();
    }
    if options.sha1_cert_id {
        policy = policy.with_sha1_ocsp_cert_id();
    }
    if !options.responders.is_empty() {
        policy = policy.with_live_ocsp(Arc::new(DefaultTimeProvider));
    }
    Some(policy)
}

pub(crate) fn client(options: &Options) -> Result<ClientConfig, Failure> {
    let provider = Arc::new(native::default_provider());
    let roots = roots(options.ca.as_deref().ok_or("no roots")?)?;
    let mut verifier = WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone());
    if let Some(policy) = policy(options) {
        verifier = verifier.with_revocation_policy(policy);
    }
    let verifier = verifier.build()?;
    let config = browntls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS13])?
        .with_root_certificates(roots);
    let mut config = match credential(options, &provider)? {
        Some(credential) => config.with_client_auth_certified_key(credential),
        None => config.with_no_client_auth(),
    };
    // The same kind of verifier, with the policy.
    config.dangerous().set_certificate_verifier(verifier);
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(ClientConfig::new(Arc::new(config))?)
}

pub(crate) fn server(options: &Options) -> Result<Server, Failure> {
    let provider = Arc::new(native::default_provider());
    let credential = credential(options, &provider)?.ok_or("no certificate")?;
    let config = browntls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS13])?;
    let config = match &options.ca {
        None => config.with_no_client_auth(),
        Some(ca) => {
            let mut verifier =
                WebPkiClientVerifier::builder_with_provider(roots(ca)?, provider.clone());
            if let Some(policy) = policy(options) {
                verifier = verifier.with_revocation_policy(policy);
            }
            config.with_client_cert_verifier(verifier.build()?)
        }
    };
    let (mut config, staples) = match &options.staple {
        None => (config.with_single_certified_key(credential), None),
        Some(ca) => {
            let mut resolver = ServerStapleResolver::new(
                credential,
                roots(ca)?,
                provider,
                RevocationDigests::native(),
                Arc::new(DefaultTimeProvider),
            )?;
            if options.sha1_cert_id {
                resolver = resolver.with_sha1_ocsp_cert_id();
            }
            let resolver = Arc::new(resolver);
            (config.with_cert_resolver(resolver.clone()), Some(resolver))
        }
    };
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Server {
        config: ServerConfig::new(Arc::new(config))?,
        staples,
    })
}
