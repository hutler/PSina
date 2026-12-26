//! Local passwords for F02. Callers must reserve a login attempt first.
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::SaltString,
};
use rand_core::{OsRng, RngCore};
use tokio::sync::Semaphore;

const CURRENT: (u32, u32, u32) = (65536, 3, 1);
const PREVIOUS: (u32, u32, u32) = (19456, 2, 1);

// Bound both the blocking work (4 * 64 MiB plus overhead) and the wait queue.
static ADMISSION: Semaphore = Semaphore::const_new(8);
static WORKERS: Semaphore = Semaphore::const_new(4);

async fn run<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, ()> + Send + 'static,
) -> Result<T, ()> {
    let _admission = ADMISSION.try_acquire().map_err(|_| ())?;
    let permit = WORKERS.acquire().await.map_err(|_| ())?;
    tokio::task::spawn_blocking(move || {
        // The worker retains the permit if the HTTP request is cancelled.
        let _permit = permit;
        work()
    })
    .await
    .map_err(|_| ())?
}

fn allowed(password: &str) -> bool {
    if !(15..=128).contains(&password.chars().count()) {
        return false;
    }
    // Compare the whole candidate. Never trim, case-fold or truncate hash input.
    let lower = password.trim().to_lowercase();
    const COMMON: &[&str] = &[
        "123456789012345",
        "1234567890123456",
        "12345678901234567890",
        "1234567890abcdef",
        "password1234567",
        "password12345678",
        "password123456789",
        "password1234567890",
        "password123456!",
        "passwordpassword",
        "qwertyuiopasdfg",
        "qwertyuiopasdfghjkl",
        "qwertyuiop123456",
        "123456789qwerty",
        "1234567890qwerty",
        "iloveyouiloveyou",
        "letmeinletmeinletmein",
        "changemechangeme",
        "adminadminadmin",
        "administrator123",
        "correct horse battery staple",
        "correcthorsebatterystaple",
        "парольпарольпароль",
        "пароль123456789",
    ];
    if COMMON.contains(&lower.as_str()) {
        return false;
    }
    let chars: Vec<_> = lower.chars().collect();
    !chars.is_empty()
        && !(1..=8).any(|period| {
            chars.len() >= 2 * period
                && chars
                    .iter()
                    .skip(period)
                    .eq(chars.iter().take(chars.len() - period))
        })
}

fn encode(password: &str, (memory, time, lanes): (u32, u32, u32)) -> Result<String, ()> {
    let params = Params::new(memory, time, lanes, Some(32)).map_err(|_| ())?;
    let mut random = [0; 16];
    OsRng.try_fill_bytes(&mut random).map_err(|_| ())?;
    let salt = SaltString::encode_b64(&random).map_err(|_| ())?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(password.as_bytes(), &salt)
        .map(|phc| phc.to_string())
        .map_err(|_| ())
}

pub async fn hash(password: String) -> Result<String, ()> {
    if !allowed(&password) {
        return Err(());
    }
    run(move || encode(&password, CURRENT)).await
}

// Treat the PHC as untrusted. Only known profiles may allocate memory or CPU.
fn parse(phc: &str) -> Option<(PasswordHash<'_>, bool)> {
    let stored = PasswordHash::new(phc).ok()?;
    if stored.algorithm.as_str() != "argon2id"
        || stored.version != Some(19)
        || stored.salt.is_none()
        || stored.hash?.len() != 32
        || stored.params.iter().count() != 3
    {
        return None;
    }
    let profile = (
        stored.params.get_decimal("m")?,
        stored.params.get_decimal("t")?,
        stored.params.get_decimal("p")?,
    );
    match profile {
        CURRENT => Some((stored, false)),
        PREVIOUS => Some((stored, true)),
        _ => None,
    }
}

pub async fn verify(password: String, phc: Option<String>) -> Result<Option<String>, ()> {
    run(move || {
        let Some((stored, upgrade)) = phc.as_deref().and_then(parse) else {
            // Unknown users and invalid records incur the normal Argon2id cost.
            encode(&password, CURRENT)?;
            return Err(());
        };
        Argon2::default()
            .verify_password(password.as_bytes(), &stored)
            .map_err(|_| ())?;
        if upgrade {
            encode(&password, CURRENT).map(Some)
        } else {
            Ok(None)
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "Tide river frost 2026!";

    #[test]
    fn policy_counts_unicode_without_truncating() {
        assert!(allowed("длинный пароль!"));
        assert!(!allowed("длинный пароль"));
        let full = format!("{}я", "界".repeat(127));
        assert!(allowed(&full));
        assert!(!allowed(&(full + "a")));
        assert!(!allowed(" Password1234567890 "));
        assert!(!allowed("abcabcabcabcabc"));
        assert!(!allowed("                 "));
    }

    #[tokio::test]
    async fn random_salts_and_generic_rejection() {
        let stored = hash(VALID.into()).await.unwrap();
        assert!(stored.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
        assert_ne!(stored, hash(VALID.into()).await.unwrap());
        let altered = stored.replace("m=65536", "m=65537");
        assert!(parse(&altered).is_none());
        for value in [Some(stored), Some(altered), None, Some("bad".into())] {
            assert_eq!(verify(format!("{VALID} "), value).await, Err(()));
        }
        assert!(hash("123456789012345".into()).await.is_err());
    }

    #[tokio::test]
    async fn update_only_after_success_and_only_once() {
        let old = encode(VALID, PREVIOUS).unwrap();
        assert_eq!(verify("wrong".into(), Some(old.clone())).await, Err(()));
        let new = verify(VALID.into(), Some(old)).await.unwrap().unwrap();
        assert_eq!(verify(VALID.into(), Some(new)).await, Ok(None));
    }
}
