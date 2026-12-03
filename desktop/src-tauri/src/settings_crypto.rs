use serde_json::Value;

#[cfg(windows)]
mod dpapi {
    use super::Value;
    use sha2::{Digest, Sha256};
    use std::{ptr, slice, str};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };
    use zeroize::{Zeroize, Zeroizing};

    const INVALID: &str = "Invalid protected settings data";
    const PROTECT_ERROR: &str = "Unable to protect settings";
    const UNPROTECT_ERROR: &str = "Unable to read protected settings";

    fn verified_text(bytes: &[u8]) -> Result<String, &'static str> {
        let (text, digest) = bytes.split_last_chunk::<32>().ok_or(UNPROTECT_ERROR)?;
        if text.is_empty() || Sha256::digest(text)[..] != digest[..] {
            return Err(UNPROTECT_ERROR);
        }
        str::from_utf8(text).map(str::to_owned).map_err(|_| INVALID)
    }

    fn entropy(purpose: &Value) -> Result<&'static [u8], &'static str> {
        match purpose.as_str() {
            Some("model") => Ok(b"com.reverselab.desktop/settings/model/v1"),
            Some("proxy") => Ok(b"com.reverselab.desktop/settings/proxy/v1"),
            _ => Err("Invalid settings purpose"),
        }
    }

    // The API's input structure uses a mutable pointer even for read-only data.
    fn input_blob(bytes: &[u8]) -> Result<CRYPT_INTEGER_BLOB, &'static str> {
        if bytes.is_empty() {
            return Err(INVALID);
        }
        Ok(CRYPT_INTEGER_BLOB {
            cbData: bytes.len().try_into().map_err(|_| INVALID)?,
            pbData: bytes.as_ptr().cast_mut(),
        })
    }

    #[derive(Default)]
    struct LocalBlob(CRYPT_INTEGER_BLOB);

    impl LocalBlob {
        fn bytes(&self) -> Result<&[u8], &'static str> {
            if self.0.pbData.is_null() || self.0.cbData == 0 {
                return Err(INVALID);
            }
            // A successful DPAPI call supplies this allocation and its byte length.
            Ok(unsafe { slice::from_raw_parts(self.0.pbData, self.0.cbData as usize) })
        }
    }

    impl Drop for LocalBlob {
        fn drop(&mut self) {
            if !self.0.pbData.is_null() {
                unsafe {
                    slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize).zeroize();
                    LocalFree(self.0.pbData.cast());
                }
            }
        }
    }

    pub async fn protect(purpose: Value, plaintext: Value) -> Result<Vec<u8>, &'static str> {
        let Value::String(plaintext) = plaintext else {
            return Err(INVALID);
        };
        let plaintext = Zeroizing::new(plaintext);
        let purpose = entropy(&purpose)?;
        tauri::async_runtime::spawn_blocking(move || {
            if plaintext.is_empty() {
                return Err(INVALID);
            }
            // DPAPI can occasionally succeed on damaged input. Keep a checksum
            // inside the encrypted payload and validate it before releasing text.
            let size = u32::try_from(plaintext.len())
                .ok()
                .and_then(|len| len.checked_add(32))
                .ok_or(INVALID)?;
            let mut payload = Zeroizing::new(Vec::new());
            payload
                .try_reserve_exact(size as usize)
                .map_err(|_| PROTECT_ERROR)?;
            payload.extend_from_slice(plaintext.as_bytes());
            payload.extend_from_slice(&Sha256::digest(plaintext.as_bytes()));
            let input = input_blob(&payload)?;
            let entropy = input_blob(purpose)?;
            let mut output = LocalBlob::default();
            // Omitting CRYPTPROTECT_LOCAL_MACHINE binds the data to the current user.
            let ok = unsafe {
                CryptProtectData(
                    &input,
                    ptr::null(),
                    &entropy,
                    ptr::null(),
                    ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output.0,
                )
            };
            if ok == 0 {
                return Err(PROTECT_ERROR);
            }
            Ok(output.bytes()?.to_vec())
        })
        .await
        .map_err(|_| PROTECT_ERROR)?
    }

    pub async fn unprotect(purpose: Value, ciphertext: Value) -> Result<String, &'static str> {
        let purpose = entropy(&purpose)?;
        let ciphertext: Vec<u8> = serde_json::from_value(ciphertext).map_err(|_| INVALID)?;
        tauri::async_runtime::spawn_blocking(move || {
            let input = input_blob(&ciphertext)?;
            let entropy = input_blob(purpose)?;
            let mut output = LocalBlob::default();
            let ok = unsafe {
                CryptUnprotectData(
                    &input,
                    ptr::null_mut(),
                    &entropy,
                    ptr::null(),
                    ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output.0,
                )
            };
            if ok == 0 {
                return Err(UNPROTECT_ERROR);
            }
            verified_text(output.bytes()?)
        })
        .await
        .map_err(|_| UNPROTECT_ERROR)?
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn corrupt_decrypted_payload_never_returns_partial_settings() {
            let mut payload = br#"{"name":"fixture"}"#.to_vec();
            payload.extend_from_slice(&Sha256::digest(&payload));
            assert_eq!(verified_text(&payload).unwrap(), r#"{"name":"fixture"}"#);
            payload[0] ^= 1;
            assert_eq!(verified_text(&payload).unwrap_err(), UNPROTECT_ERROR);
            assert_eq!(verified_text(b"short").unwrap_err(), UNPROTECT_ERROR);
        }
    }
}

// Validate values inside these commands so argument decoding cannot echo settings in an IPC error.
#[tauri::command]
pub async fn protect_settings(purpose: Value, plaintext: Value) -> Result<Vec<u8>, &'static str> {
    #[cfg(windows)]
    {
        dpapi::protect(purpose, plaintext).await
    }
    #[cfg(not(windows))]
    {
        let _ = (purpose, plaintext);
        Err("Windows settings protection is unavailable")
    }
}

#[tauri::command]
pub async fn unprotect_settings(purpose: Value, ciphertext: Value) -> Result<String, &'static str> {
    #[cfg(windows)]
    {
        dpapi::unprotect(purpose, ciphertext).await
    }
    #[cfg(not(windows))]
    {
        let _ = (purpose, ciphertext);
        Err("Windows settings protection is unavailable")
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn windows_settings_round_trip_is_bound_to_its_purpose_and_detects_tampering() {
        let text = r#"[{"name":"测试","apiKey":"synthetic-fixture-credential"}]"#;
        for (purpose, other) in [("model", "proxy"), ("proxy", "model")] {
            let mut sealed = protect_settings(json!(purpose), json!(text)).await.unwrap();
            assert!(!sealed
                .windows(text.len())
                .any(|window| window == text.as_bytes()));
            assert_eq!(
                unprotect_settings(json!(purpose), json!(sealed))
                    .await
                    .unwrap(),
                text
            );
            assert_eq!(
                unprotect_settings(json!(other), json!(sealed))
                    .await
                    .unwrap_err(),
                "Unable to read protected settings"
            );
            *sealed.last_mut().unwrap() ^= 1;
            assert_eq!(
                unprotect_settings(json!(purpose), json!(sealed))
                    .await
                    .unwrap_err(),
                "Unable to read protected settings"
            );
        }
    }

    #[tokio::test]
    async fn invalid_protection_requests_return_only_fixed_errors() {
        assert_eq!(
            protect_settings(json!("unknown-private-input"), json!("private"))
                .await
                .unwrap_err(),
            "Invalid settings purpose"
        );
        for plaintext in [json!(""), json!({"secret": "private"})] {
            assert_eq!(
                protect_settings(json!("model"), plaintext)
                    .await
                    .unwrap_err(),
                "Invalid protected settings data"
            );
        }
        for ciphertext in [
            json!([]),
            json!(["private"]),
            json!([256]),
            json!("private"),
        ] {
            assert_eq!(
                unprotect_settings(json!("proxy"), ciphertext)
                    .await
                    .unwrap_err(),
                "Invalid protected settings data"
            );
        }
        assert_eq!(
            unprotect_settings(json!("model"), json!([1, 2, 3]))
                .await
                .unwrap_err(),
            "Unable to read protected settings"
        );
    }
}
