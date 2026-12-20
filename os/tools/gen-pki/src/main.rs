//! Generates Ed25519 X.509 mTLS PKI artifacts for AlakirOS Ring-3 `tlsd`:
//! - Cluster CA (`ca.der`, `ca.pem`)
//! - Node certs (`node{1,2,3}.der`, `node{1,2,3}.key.der`) with SANs `node-{1,2,3}.alakir.internal` + `localhost` + `127.0.0.1`
//! - Admin client cert (`admin.pem`, `admin.key.pem`) with SAN `admin.alakir.internal`
//! - Untrusted rogue client cert (`rogue.pem`, `rogue.key.pem`) signed by a separate CA for negative mTLS tests

use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ED25519, SanType, date_time_ymd,
};

fn write_secret_file(path: &PathBuf, contents: impl AsRef<[u8]>) {
    fs::write(path, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn make_ca(cn: &str) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate_for(&PKCS_ED25519).expect("ed25519 ca key");
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = date_time_ymd(2025, 1, 1);
    params.not_after = date_time_ymd(2035, 1, 1);
    params.distinguished_name.push(DnType::CommonName, cn);
    let cert = params.self_signed(&key).expect("self-signed ca");
    (cert, key)
}

fn sign_leaf(
    ca_cert: &rcgen::Certificate,
    ca_key: &KeyPair,
    cn: &str,
    dns_sans: &[&str],
    include_loopback_ip: bool,
    ekus: &[ExtendedKeyUsagePurpose],
) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate_for(&PKCS_ED25519).expect("ed25519 leaf key");
    let mut params = CertificateParams::new(
        dns_sans.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
    )
    .unwrap();
    if include_loopback_ip {
        params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::from([127, 0, 0, 1])));
    }
    params.not_before = date_time_ymd(2025, 1, 1);
    params.not_after = date_time_ymd(2035, 1, 1);
    params.distinguished_name.push(DnType::CommonName, cn);
    params.extended_key_usages = ekus.to_vec();
    let cert = params.signed_by(&key, ca_cert, ca_key).expect("sign leaf");
    (cert, key)
}

fn main() {
    let out_dir = PathBuf::from(env::args().nth(1).expect("usage: gen-pki <out_dir>"));
    fs::create_dir_all(&out_dir).expect("create pki dir");

    // Idempotent: if CA + all certs + deploy keypair already exist, skip regeneration so rebuilds stay cached.
    if out_dir.join("ca.der").is_file()
        && out_dir.join("node3.key.der").is_file()
        && out_dir.join("node2.pem").is_file()
        && out_dir.join("admin.pem").is_file()
        && out_dir.join("s3.pem").is_file()
        && out_dir.join("appleid.pem").is_file()
        && out_dir.join("gemini.pem").is_file()
        && out_dir.join("app_test.pem").is_file()
        && out_dir.join("katari_api.pem").is_file()
        && out_dir.join("acme.pem").is_file()
        && out_dir.join("ca.key.pem").is_file()
        && out_dir.join("rogue.pem").is_file()
        && out_dir.join("deploy.key").is_file()
        && out_dir.join("deploy.pub").is_file()
    {
        return;
    }

    // Generate dedicated Ed25519 deploy signing keypair (raw 32B seed + raw 32B verifying key)
    // so even if all existing certs exist, deploy keys are created independently if missing.
    if !out_dir.join("deploy.key").is_file() || !out_dir.join("deploy.pub").is_file() {
        let deploy_kp = KeyPair::generate_for(&PKCS_ED25519).expect("ed25519 deploy key");
        let der = deploy_kp.serialize_der();
        // RFC 8410 Ed25519 PKCS#8: AlgorithmIdentifier (`30 05 06 03 2b 65 70`) +
        // PrivateKey OCTET STRING (`04 22 04 20 <32B seed>`).
        const ED25519_SEED_MARKER: &[u8] = &[
            0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
        ];
        let pos = der
            .windows(ED25519_SEED_MARKER.len())
            .position(|w| w == ED25519_SEED_MARKER)
            .expect("RFC 8410 Ed25519 PKCS#8 seed marker");
        let seed_start = pos + ED25519_SEED_MARKER.len();
        assert!(
            seed_start + 32 <= der.len(),
            "truncated Ed25519 PKCS#8 seed"
        );
        let seed = &der[seed_start..seed_start + 32];
        let pubkey = deploy_kp.public_key_raw();
        assert_eq!(pubkey.len(), 32, "unexpected ed25519 pubkey len");
        assert_ne!(seed, pubkey, "deploy seed must not equal pubkey");
        let key_path = out_dir.join("deploy.key");
        fs::write(&key_path, seed).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(out_dir.join("deploy.pub"), pubkey).unwrap();
    }
    if out_dir.join("ca.der").is_file()
        && out_dir.join("node3.key.der").is_file()
        && out_dir.join("node2.pem").is_file()
        && out_dir.join("admin.pem").is_file()
        && out_dir.join("s3.pem").is_file()
        && out_dir.join("appleid.pem").is_file()
        && out_dir.join("gemini.pem").is_file()
        && out_dir.join("app_test.pem").is_file()
        && out_dir.join("katari_api.pem").is_file()
        && out_dir.join("acme.pem").is_file()
        && out_dir.join("ca.key.pem").is_file()
        && out_dir.join("rogue.pem").is_file()
    {
        return;
    }

    let (ca_cert, ca_key) = make_ca("AlakirOS Cluster CA");
    fs::write(out_dir.join("ca.der"), ca_cert.der().as_ref()).unwrap();
    fs::write(out_dir.join("ca.pem"), ca_cert.pem()).unwrap();
    write_secret_file(&out_dir.join("ca.key.pem"), ca_key.serialize_pem());

    for i in 1..=3 {
        let cn = format!("node-{i}");
        let san = format!("node-{i}.alakir.internal");
        let (cert, key) = sign_leaf(
            &ca_cert,
            &ca_key,
            &cn,
            &[&san],
            false,
            &[
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
        );
        fs::write(out_dir.join(format!("node{i}.der")), cert.der().as_ref()).unwrap();
        fs::write(out_dir.join(format!("node{i}.key.der")), key.serialize_der()).unwrap();
        fs::write(out_dir.join(format!("node{i}.pem")), cert.pem()).unwrap();
        fs::write(
            out_dir.join(format!("node{i}.key.pem")),
            key.serialize_pem(),
        )
        .unwrap();
    }

    let (admin_cert, admin_key) = sign_leaf(
        &ca_cert,
        &ca_key,
        "admin",
        &["admin.alakir.internal"],
        false,
        &[ExtendedKeyUsagePurpose::ClientAuth],
    );
    fs::write(out_dir.join("admin.der"), admin_cert.der().as_ref()).unwrap();
    fs::write(out_dir.join("admin.pem"), admin_cert.pem()).unwrap();
    fs::write(out_dir.join("admin.key.pem"), admin_key.serialize_pem()).unwrap();

    let (s3_cert, s3_key) = sign_leaf(
        &ca_cert,
        &ca_key,
        "s3",
        &["s3.alakir.internal"],
        false,
        &[ExtendedKeyUsagePurpose::ServerAuth],
    );
    fs::write(out_dir.join("s3.pem"), s3_cert.pem()).unwrap();
    fs::write(out_dir.join("s3.key.pem"), s3_key.serialize_pem()).unwrap();

    let (apple_cert, apple_key) = sign_leaf(
        &ca_cert,
        &ca_key,
        "appleid",
        &["appleid.apple.com"],
        false,
        &[ExtendedKeyUsagePurpose::ServerAuth],
    );
    fs::write(out_dir.join("appleid.pem"), apple_cert.pem()).unwrap();
    fs::write(out_dir.join("appleid.key.pem"), apple_key.serialize_pem()).unwrap();

    let (gem_cert, gem_key) = sign_leaf(
        &ca_cert,
        &ca_key,
        "gemini",
        &["generativelanguage.googleapis.com"],
        false,
        &[ExtendedKeyUsagePurpose::ServerAuth],
    );
    fs::write(out_dir.join("gemini.pem"), gem_cert.pem()).unwrap();
    fs::write(out_dir.join("gemini.key.pem"), gem_key.serialize_pem()).unwrap();

    let (app_cert, app_key) = sign_leaf(
        &ca_cert,
        &ca_key,
        "app.alakir.test",
        &["app.alakir.test"],
        false,
        &[ExtendedKeyUsagePurpose::ServerAuth],
    );
    fs::write(out_dir.join("app_test.pem"), app_cert.pem()).unwrap();
    fs::write(out_dir.join("app_test.key.pem"), app_key.serialize_pem()).unwrap();

    let (katari_cert, katari_key) = sign_leaf(
        &ca_cert,
        &ca_key,
        "api.katari.app",
        &["api.katari.app"],
        false,
        &[ExtendedKeyUsagePurpose::ServerAuth],
    );
    fs::write(out_dir.join("katari_api.pem"), katari_cert.pem()).unwrap();
    fs::write(out_dir.join("katari_api.key.pem"), katari_key.serialize_pem()).unwrap();

    // Slice 22: ECDSA P-256 leaf cert for mock RFC 8555 ACME server (`acme.alakir.test`)
    // signed by our Cluster CA to exercise Ring-3 `tlsd` ECDSA P-256 WebPKI verification live!
    let acme_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("p256 acme key");
    let mut acme_params = CertificateParams::new(vec!["acme.alakir.test".to_string()]).unwrap();
    acme_params.not_before = date_time_ymd(2025, 1, 1);
    acme_params.not_after = date_time_ymd(2035, 1, 1);
    acme_params.distinguished_name.push(DnType::CommonName, "acme.alakir.test");
    acme_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let acme_cert = acme_params
        .signed_by(&acme_key, &ca_cert, &ca_key)
        .expect("sign acme leaf");
    fs::write(out_dir.join("acme.pem"), acme_cert.pem()).unwrap();
    write_secret_file(&out_dir.join("acme.key.pem"), acme_key.serialize_pem());

    let (rogue_ca, rogue_ca_key) = make_ca("Untrusted Rogue CA");
    let (rogue_cert, rogue_key) = sign_leaf(
        &rogue_ca,
        &rogue_ca_key,
        "admin",
        &["admin.alakir.internal"],
        false,
        &[ExtendedKeyUsagePurpose::ClientAuth],
    );
    fs::write(out_dir.join("rogue.pem"), rogue_cert.pem()).unwrap();
    fs::write(out_dir.join("rogue.key.pem"), rogue_key.serialize_pem()).unwrap();

    println!("gen-pki: generated Ed25519 mTLS PKI in {}", out_dir.display());
}
