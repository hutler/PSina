//! Generate a private, ephemeral fixture in a new directory owned by the caller.
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use std::{fs::OpenOptions, io::Write, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(std::env::args_os().nth(1).ok_or("lab directory required")?);
    std::fs::create_dir(&dir)?;
    let save = |name: &str, data: String| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(dir.join(name))?.write_all(data.as_bytes())
    };
    let mut ca = CertificateParams::new(Vec::<String>::new())?;
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "PSina disposable lab CA");
    let signing = KeyPair::generate()?;
    save("ca.pem", ca.self_signed(&signing)?.pem())?;
    let issuer = Issuer::new(ca, signing);
    let params = CertificateParams::new(
        [
            "localhost",
            "127.0.0.1",
            "127.0.0.2",
            "127.0.0.3",
            "127.0.0.4",
        ]
        .map(String::from)
        .to_vec(),
    )?;
    let key = KeyPair::generate()?;
    save("cert.pem", params.signed_by(&key, &issuer)?.pem())?;
    save("key.pem", key.serialize_pem())?;
    save("other.pem", KeyPair::generate()?.serialize_pem())?;
    Ok(())
}
