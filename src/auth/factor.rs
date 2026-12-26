use super::*;
use data_encoding::BASE32_NOPAD;
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    hmac,
};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Denied)?
        .as_secs() as i64)
}

// RFC 6238, interoperable six-digit SHA-1 profile.
fn hotp(seed: &[u8], step: i64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, seed);
    let mac = hmac::sign(&key, &step.to_be_bytes());
    let bytes = mac.as_ref();
    let i = (bytes[19] & 15) as usize;
    u32::from_be_bytes(bytes[i..i + 4].try_into().unwrap()) & 0x7fff_ffff
}
pub(super) fn check(seed: &[u8], code: &str, seconds: i64) -> Result<i64> {
    require(code.len() == 6 && code.as_bytes().iter().all(u8::is_ascii_digit))?;
    let t = seconds / 30;
    let mut matched = None;
    for step in [t - 1, t, t + 1] {
        let expected = format!("{:06}", hotp(seed, step) % 1_000_000);
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
            matched = Some(step)
        }
    }
    matched.ok_or(Denied)
}
fn context(r: &Request) -> Result<Vec<u8>> {
    Ok(json!([
        "enroll",
        r.field("studio")?,
        r.field("login")?,
        r.field("token")?
    ])
    .to_string()
    .into_bytes())
}
impl Service {
    fn cipher(&self) -> Result<LessSafeKey> {
        Ok(LessSafeKey::new(
            UnboundKey::new(&aead::AES_256_GCM, &self.key).map_err(|_| Denied)?,
        ))
    }
    pub(super) fn seal(&self, aad: &[u8], mut data: Vec<u8>) -> Result<Vec<u8>> {
        let nonce = random::<12>()?;
        self.cipher()?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut data,
            )
            .map_err(|_| Denied)?;
        data.extend(nonce);
        Ok(data)
    }
    pub(super) fn unseal(&self, aad: &[u8], mut data: Vec<u8>) -> Result<Vec<u8>> {
        let pos = data.len().checked_sub(12).ok_or(Denied)?;
        let nonce = Nonce::try_assume_unique_for_key(&data[pos..]).map_err(|_| Denied)?;
        Ok(self
            .cipher()?
            .open_in_place(nonce, Aad::from(aad), &mut data[..pos])
            .map_err(|_| Denied)?
            .to_vec())
    }
    pub(super) fn setup(&self, r: &Request) -> Result<Reply> {
        let seed = random::<20>()?;
        let mut data = (now()? + 300).to_be_bytes().to_vec();
        data.extend(seed);
        let challenge = self.seal(&context(r)?, data)?;
        Ok(json!({"seed":BASE32_NOPAD.encode(&seed),"challenge":BASE64URL_NOPAD.encode(&challenge)}).into())
    }
    pub(super) fn confirm_seed(&self, r: &Request) -> Result<(Vec<u8>, i64)> {
        let data = self.unseal(
            &context(r)?,
            BASE64URL_NOPAD
                .decode(r.field("challenge")?.as_bytes())
                .map_err(|_| Denied)?,
        )?;
        let time = now()?;
        require(data.len() == 28 && time < i64::from_be_bytes(data[..8].try_into().unwrap()))?;
        let seed = data[8..].to_vec();
        let step = check(&seed, r.field("code")?, time)?;
        Ok((seed, step))
    }
    pub(super) async fn replace_factor(
        &self,
        tx: &Transaction<'_>,
        id: &str,
        seed: Vec<u8>,
        step: i64,
    ) -> Result<Vec<String>> {
        let sealed = self.seal(id.as_bytes(), seed)?;
        tx.execute(
            "INSERT INTO psina.factors(principal_id,sealed,last_step) VALUES($1,$2,$3)
        ON CONFLICT(principal_id) DO UPDATE SET sealed=$2,last_step=$3",
            &[&id, &sealed, &step],
        )
        .await?;
        reissue(tx, id).await
    }
    pub(super) async fn consume(
        &self,
        tx: &Transaction<'_>,
        id: &str,
        code: &str,
        allow_backup: bool,
    ) -> Result<()> {
        if allow_backup && code.len() == 26 {
            require(
                tx.execute(
                    "DELETE FROM psina.backup_codes WHERE principal_id=$1 AND verifier=$2",
                    &[&id, &digest(code)],
                )
                .await?
                    == 1,
            )?;
            return event(tx, id, "backup_used").await;
        }
        let row = tx
            .query_one(
                "SELECT sealed FROM psina.factors WHERE principal_id=$1 FOR UPDATE",
                &[&id],
            )
            .await?;
        let step = check(&self.unseal(id.as_bytes(), row.get(0))?, code, now()?)?;
        require(
            tx.execute(
                "UPDATE psina.factors SET last_step=$2 WHERE principal_id=$1 AND last_step<$2",
                &[&id, &step],
            )
            .await?
                == 1,
        )
    }
}
pub(super) async fn reissue(tx: &Transaction<'_>, id: &str) -> Result<Vec<String>> {
    tx.execute(
        "DELETE FROM psina.backup_codes WHERE principal_id=$1",
        &[&id],
    )
    .await?;
    let mut codes = Vec::new();
    for _ in 0..10 {
        let code = BASE32_NOPAD.encode(&random::<16>()?);
        tx.execute(
            "INSERT INTO psina.backup_codes(principal_id,verifier) VALUES($1,$2)",
            &[&id, &digest(&code)],
        )
        .await?;
        codes.push(code);
    }
    event(tx, id, "codes_issued").await?;
    Ok(codes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc6238_sha1() {
        let seed = b"12345678901234567890";
        for (t, v) in [
            (59, 94287082),
            (1111111109, 7081804),
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
            (20000000000, 65353130),
        ] {
            assert_eq!(hotp(seed, t / 30) % 100_000_000, v);
            let code = format!("{:06}", v % 1_000_000);
            for offset in [-30, 0, 30] {
                assert_eq!(check(seed, &code, t + offset).unwrap(), t / 30)
            }
            assert!(check(seed, &code, t + 60).is_err());
        }
    }
}
