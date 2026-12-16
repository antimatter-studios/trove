use std::path::Path;
use std::str::FromStr;

use image::{ImageFormat, ImageReader};
use percent_encoding::percent_decode_str;
use serde::Serialize;
use tauri::AppHandle;
use trove_core::{totp_uri_parameters, Database, EntryId};
use url::Url;

use super::on_database_write;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpImportPreview {
    issuer: Option<String>,
    account_label: String,
    digits: u32,
    period: u64,
    algorithm: &'static str,
    uri: String,
}

fn parse_import(uri: &str) -> Result<(TotpImportPreview, String), String> {
    let uri = uri.trim();
    let mut url = Url::parse(uri).map_err(|_| "Expected an otpauth://totp/ URI".to_string())?;
    if url.scheme() == "otpauth-migration" {
        return Err("Google Authenticator migration exports are not supported yet".into());
    }
    if url.scheme() == "otpauth"
        && matches!(url.host_str(), Some(host) if host.eq_ignore_ascii_case("hotp"))
    {
        return Err("HOTP (counter-based) one-time codes are not supported yet".into());
    }
    if url.scheme() != "otpauth"
        || !matches!(url.host_str(), Some(host) if host.eq_ignore_ascii_case("totp"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.fragment().is_some()
    {
        return Err("Expected an otpauth://totp/ URI".into());
    }

    let label = percent_decode_str(url.path().trim_start_matches('/'))
        .decode_utf8()
        .map_err(|_| "The TOTP account label is not valid UTF-8".to_string())?;
    let (label_issuer, account_label) = match label.split_once(':') {
        Some((issuer, account)) => (Some(issuer.trim()), account.trim()),
        None => (None, label.trim()),
    };
    if account_label.is_empty() {
        return Err("The TOTP URI is missing an account label".into());
    }
    let label_issuer = label_issuer
        .filter(|issuer| !issuer.is_empty())
        .map(str::to_owned);
    let account_label = account_label.to_owned();

    let parameters = totp_uri_parameters(uri).map_err(|e| e.to_string())?;
    let (stored_uri, digits) = if url.query_pairs().any(|(key, _)| key == "digits") {
        (uri.to_owned(), parameters.digits)
    } else {
        // The Key URI format defaults to six digits. KeePass's parser defaults
        // to eight, so record the width explicitly when saving an imported URI.
        let digits = if parameters.steam { 5 } else { 6 };
        url.query_pairs_mut()
            .append_pair("digits", &digits.to_string());
        (url.into(), digits)
    };
    let preview = TotpImportPreview {
        issuer: parameters
            .issuer
            .filter(|issuer| !issuer.is_empty())
            .or(label_issuer),
        account_label,
        digits,
        period: parameters.period,
        algorithm: parameters.algorithm,
        uri: uri.to_owned(),
    };
    Ok((preview, stored_uri))
}

fn decode_image(path: &Path) -> Result<TotpImportPreview, String> {
    let mut reader = ImageReader::open(path)
        .and_then(ImageReader::with_guessed_format)
        .map_err(|e| format!("Could not open the QR image: {e}"))?;
    if !matches!(reader.format(), Some(ImageFormat::Png | ImageFormat::Jpeg)) {
        return Err("Choose a PNG or JPEG image containing a TOTP QR code".into());
    }
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    reader.limits(limits);
    let grayscale = reader
        .decode()
        .map_err(|e| format!("Could not read the QR image: {e}"))?
        .into_luma8();
    let mut image = rqrr::PreparedImage::prepare(grayscale);
    let grids = image.detect_grids();
    let grid = match grids.as_slice() {
        [] => return Err("No QR code found in the image".into()),
        [grid] => grid,
        _ => return Err("More than one QR code found. Crop the image to a single code".into()),
    };
    let mut payload = Vec::new();
    grid.decode_to(&mut payload)
        .map_err(|_| "Could not decode the QR code in the image".to_string())?;
    let payload = String::from_utf8(payload)
        .map_err(|_| "The QR code does not contain an otpauth://totp/ URI".to_string())?;
    parse_totp_uri(payload)
}

#[tauri::command]
pub async fn decode_totp_qr(path: String) -> Result<TotpImportPreview, String> {
    let path = super::local_path(&path);
    tauri::async_runtime::spawn_blocking(move || decode_image(&path))
        .await
        .map_err(|e| format!("QR image task failed: {e}"))?
}

#[tauri::command]
pub fn parse_totp_uri(uri: String) -> Result<TotpImportPreview, String> {
    parse_import(&uri).map(|(preview, _)| preview)
}

fn apply_entry_totp(database: &mut Database, entry_id: &EntryId, uri: &str) -> Result<(), String> {
    let (_, stored_uri) = parse_import(uri)?;
    database
        .set_totp_uri(entry_id, &stored_uri)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn set_entry_totp(
    app: AppHandle,
    id: String,
    entry_id: String,
    uri: String,
) -> Result<(), String> {
    let eid = EntryId::from_str(&entry_id).map_err(|e| format!("bad entry id: {e}"))?;
    on_database_write(app, id, move |database| {
        apply_entry_totp(database, &eid, &uri)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{GrayImage, Luma};
    use qrcode::QrCode;

    const URI: &str = "otpauth://totp/Example%20Co%3Aalice%2Btest%40example.org?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn qr(payload: &str) -> GrayImage {
        QrCode::new(payload)
            .unwrap()
            .render::<Luma<u8>>()
            .module_dimensions(4, 4)
            .build()
    }

    #[test]
    fn parses_encoded_label_and_otpauth_defaults() {
        let preview = parse_totp_uri(format!("  {URI}\n")).unwrap();
        assert_eq!(
            serde_json::to_value(preview).unwrap(),
            serde_json::json!({
                "issuer": "Example Co",
                "accountLabel": "alice+test@example.org",
                "digits": 6,
                "period": 30,
                "algorithm": "SHA1",
                "uri": URI,
            })
        );
    }

    #[test]
    fn parses_explicit_settings_and_steam() {
        let custom = parse_totp_uri(format!(
            "{URI}&issuer=Example+Inc&digits=8&period=60&algorithm=SHA512"
        ))
        .unwrap();
        assert_eq!(custom.issuer.as_deref(), Some("Example Inc"));
        assert_eq!(
            (custom.digits, custom.period, custom.algorithm),
            (8, 60, "SHA512")
        );

        let steam = parse_totp_uri(
            "otpauth://totp/Steam:player?secret=63BEDWCQZKTQWPESARIERL5DTTQFCJTK&digits=5&issuer=Steam&encoder=steam".into(),
        )
        .unwrap();
        assert_eq!(steam.account_label, "player");
        assert_eq!(steam.issuer.as_deref(), Some("Steam"));
        assert_eq!(
            (steam.digits, steam.period, steam.algorithm),
            (5, 30, "SHA1")
        );
    }

    #[test]
    fn rejects_unsupported_and_invalid_uris() {
        for (uri, message) in [
            (
                "otpauth://hotp/account?secret=JBSWY3DPEHPK3PXP&counter=0",
                "HOTP",
            ),
            (
                "otpauth-migration://offline?data=AAAA",
                "migration exports are not supported yet",
            ),
            ("not a URI", "Expected an otpauth://totp/ URI"),
            (
                "otpauth://unknown/account?secret=JBSWY3DPEHPK3PXP",
                "Expected an otpauth://totp/ URI",
            ),
            ("otpauth://totp/account?secret=!!!", "Base32 decoding error"),
            ("otpauth://totp/account?secret=", "secret is empty"),
            (
                "otpauth://totp/account?secret=JBSWY3DPEHPK3PXP&period=0",
                "positive period",
            ),
        ] {
            assert!(parse_totp_uri(uri.into()).err().unwrap().contains(message));
        }
    }

    #[test]
    fn decodes_generated_qr_png() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("totp.png");
        qr(URI).save(&path).unwrap();
        assert_eq!(decode_image(&path).unwrap().uri, URI);
    }

    #[test]
    fn decodes_qr_in_screenshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("screenshot.jpg");
        let mut screenshot = GrayImage::from_fn(1920, 1080, |x, y| {
            Luma([if x < 475 && y % 41 < 12 { 100 } else { 230 }])
        });
        image::imageops::overlay(&mut screenshot, &qr(URI), 1274, 342);
        screenshot.save(&path).unwrap();
        assert_eq!(decode_image(&path).unwrap().uri, URI);
    }

    #[test]
    fn reports_missing_multiple_and_unrelated_qr_codes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qr.png");
        let mut canvas = GrayImage::from_pixel(800, 360, Luma([255]));
        canvas.save(&path).unwrap();
        assert!(decode_image(&path).err().unwrap().contains("No QR code"));

        let unrelated = qr("https://example.org/");
        unrelated.save(&path).unwrap();
        assert!(decode_image(&path)
            .err()
            .unwrap()
            .contains("otpauth://totp/"));

        image::imageops::overlay(&mut canvas, &qr(URI), 40, 100);
        image::imageops::overlay(&mut canvas, &unrelated, 450, 160);
        canvas.save(&path).unwrap();
        assert!(decode_image(&path)
            .err()
            .unwrap()
            .contains("More than one QR code"));
    }

    #[test]
    fn entry_totp_survives_save_and_reopen() {
        let (mut database, path) = super::super::tests::temp_database();
        let id = database.add_entry("Example").unwrap();
        apply_entry_totp(&mut database, &id, URI).unwrap();
        database.save().unwrap();
        drop(database);

        let reopened = Database::open(&path, "correct horse").unwrap();
        let code = reopened.totp_now(&id).unwrap();
        assert_eq!(code.code.len(), 6);
        assert_eq!(code.period_secs, 30);
        assert_eq!(reopened.totp_at(&id, 59).unwrap().code, "287082");
        assert!(reopened.search_entries("GEZDGNBVGY3TQOJQ").is_empty());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
