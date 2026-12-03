use base64::{engine::general_purpose::STANDARD, Engine};
use minisign_verify::{Error as MinisignError, PublicKey, Signature};
use semver::Version;
use serde_json::Value;
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{ErrorKind, Read},
    path::Path,
    process::ExitCode,
};

fn decode_envelope(encoded: &str) -> Result<String, &'static str> {
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| "Invalid Tauri base64 envelope")?;
    String::from_utf8(bytes).map_err(|_| "Invalid Tauri signature text")
}

fn version(value: &str) -> Result<Version, &'static str> {
    Version::parse(value.strip_prefix('v').unwrap_or(value)).map_err(|_| "Invalid release version")
}

fn verify_version(comment: &str, expected: &Version) -> Result<(), &'static str> {
    let mut versions = comment
        .split('\t')
        .filter_map(|field| field.strip_prefix("version:"));
    let signed = versions.next().ok_or("Missing signed release version")?;
    if versions.next().is_some() {
        return Err("Ambiguous signed release version");
    }
    if version(signed)? != *expected {
        return Err("Signed release version does not match");
    }
    Ok(())
}

fn verify_artifact(
    mut input: impl Read,
    key: &PublicKey,
    signature: &Signature,
    expected: &Version,
) -> Result<(), &'static str> {
    const INVALID: &str = "Invalid artifact or trusted-comment signature";
    match key.verify_stream(signature) {
        Ok(mut verifier) => {
            let mut chunk = [0u8; 64 * 1024];
            loop {
                match input.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(size) => verifier.update(&chunk[..size]),
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return Err("Unable to read update artifact"),
                }
            }
            verifier.finalize().map_err(|_| INVALID)?;
        }
        // The updater also supports legacy non-prehashed Minisign signatures.
        Err(MinisignError::UnsupportedLegacyMode) => {
            let mut bytes = Vec::new();
            input
                .read_to_end(&mut bytes)
                .map_err(|_| "Unable to read update artifact")?;
            key.verify(&bytes, signature, true).map_err(|_| INVALID)?;
        }
        Err(_) => return Err(INVALID),
    }
    // Both Minisign checks above authenticate the trusted comment as well as the artifact.
    verify_version(signature.trusted_comment(), expected)
}

fn verify(
    installer: &Path,
    signature_file: &Path,
    config_file: &Path,
    expected: &str,
) -> Result<(), &'static str> {
    let expected = version(expected)?;
    let config = File::open(config_file).map_err(|_| "Cannot open Tauri configuration")?;
    let config: Value =
        serde_json::from_reader(config).map_err(|_| "Invalid Tauri configuration")?;
    let encoded_key = config
        .pointer("/plugins/updater/pubkey")
        .and_then(Value::as_str)
        .ok_or("Missing updater public key")?;
    let key = PublicKey::decode(&decode_envelope(encoded_key)?)
        .map_err(|_| "Invalid updater public key")?;
    let encoded = fs::read_to_string(signature_file).map_err(|_| "Cannot read update signature")?;
    let text = decode_envelope(encoded.trim())?;
    if text.lines().count() != 4 {
        return Err("Invalid Minisign signature format");
    }
    let signature = Signature::decode(&text).map_err(|_| "Invalid Minisign signature format")?;
    let input = File::open(installer).map_err(|_| "Cannot open update artifact")?;
    verify_artifact(input, &key, &signature, &expected)
}

fn run() -> Result<(), &'static str> {
    let args: [OsString; 4] = std::env::args_os().skip(1).collect::<Vec<_>>().try_into()
        .map_err(|_| "Usage: verify_update_artifact <installer> <signature-file> <tauri-conf-json> <expected-version>")?;
    verify(
        Path::new(&args[0]),
        Path::new(&args[1]),
        Path::new(&args[2]),
        args[3].to_str().ok_or("Invalid release version")?,
    )
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_one_matching_tab_delimited_version_field() {
        let expected = version("2.0.0-beta2").unwrap();
        assert!(verify_version("timestamp:1\tfile:test\tversion:v2.0.0-beta2", &expected).is_ok());
        for comment in [
            "timestamp:1\tfile:test-version:2.0.0-beta2",
            "version:",
            "version:2.0.0",
            "version:2.0.0-beta2\tversion:2.0.0-beta2",
            "version:2.0.0-beta2\tversion:1.0.0",
            "version:1.0.0\tversion:2.0.0-beta2",
        ] {
            assert!(verify_version(comment, &expected).is_err());
        }
    }

    #[test]
    fn authenticates_the_repositorys_signed_text_fixture() {
        let payload = include_bytes!("../../tests/fixtures/updates/payload.txt");
        let key = PublicKey::decode(
            &decode_envelope(include_str!("../../tests/fixtures/updates/public-key.txt").trim())
                .unwrap(),
        )
        .unwrap();
        let signature = Signature::decode(
            &decode_envelope(include_str!("../../tests/fixtures/updates/payload.txt.sig").trim())
                .unwrap(),
        )
        .unwrap();
        assert!(verify_artifact(
            payload.as_slice(),
            &key,
            &signature,
            &version("9.9.9").unwrap()
        )
        .is_ok());
        assert!(verify_artifact(
            &b"different text"[..],
            &key,
            &signature,
            &version("9.9.9").unwrap()
        )
        .is_err());
    }
}
