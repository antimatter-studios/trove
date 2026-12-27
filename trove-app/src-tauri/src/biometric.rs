//! Biometric unlock for the desktop and iPhone apps.
//!
//! On macOS this is Touch ID: `LAContext.evaluatePolicy` checks the
//! fingerprint, and a stored password in the macOS login keychain is released
//! only after a successful check. The biometry is a gate in this application's
//! own code, not a cryptographic binding: a process that can already read your
//! login keychain can reach the same password without ever showing a prompt.
//!
//! On iOS the password lives in the data-protection keychain under a
//! `kSecAttrAccessControl` constraint (biometry only). The Secure Enclave and
//! Security.framework refuse to release the bytes without Face ID or Touch ID,
//! and the keychain operation itself shows the system prompt — no separate
//! `LAContext.evaluatePolicy` call, so there is no second prompt. Older
//! iPhones with Touch ID use the same `DeviceOwnerAuthenticationWithBiometrics`
//! policy and the same keychain path as Face ID devices.
//!
//! The macOS keychain entry is deliberately the same one the CLI writes — same
//! service, same account — so enrolling a database in either place serves both.

#[cfg(target_os = "macos")]
mod imp {
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::{LAContext, LAPolicy};
    use security_framework::passwords::{
        delete_generic_password, get_generic_password, set_generic_password,
    };
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    /// Must match `trove-cli`'s `keychain::SERVICE`, so a database enrolled from
    /// the CLI unlocks with Touch ID here and vice versa.
    const SERVICE: &str = "trove database password";

    /// `errSecItemNotFound` — nothing stored, which is a state rather than a
    /// failure.
    const NOT_FOUND: i32 = -25300;

    /// A database is addressed by its canonical path, matching the CLI.
    fn account(database: &Path) -> Result<String, String> {
        let canonical = database
            .canonicalize()
            .unwrap_or_else(|_| database.to_path_buf());
        canonical
            .to_str()
            .map(str::to_string)
            .ok_or_else(|| format!("database path is not valid UTF-8: {}", database.display()))
    }

    /// Is there a fingerprint reader with an enrolled finger, right now?
    ///
    /// False also covers "the lid is shut and this is an external keyboard" and
    /// "biometry is locked out after too many failures", so it is asked at the
    /// moment the UI is drawn rather than cached.
    pub fn available() -> bool {
        let ctx = unsafe { LAContext::new() };
        unsafe {
            ctx.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
                .is_ok()
        }
    }

    /// Show the system fingerprint prompt. `Ok(false)` is a refusal or a
    /// cancel — an ordinary outcome, not an error.
    pub fn authenticate(reason: &str) -> Result<bool, String> {
        let ctx = unsafe { LAContext::new() };
        let policy = LAPolicy::DeviceOwnerAuthenticationWithBiometrics;
        if unsafe { ctx.canEvaluatePolicy_error(policy) }.is_err() {
            return Err("Touch ID is not available on this Mac".to_string());
        }

        let reason = NSString::from_str(reason);
        let (tx, rx) = std::sync::mpsc::channel();
        let handler = block2::RcBlock::new(move |ok: objc2::runtime::Bool, _e: *mut NSError| {
            // A send failure means the receiver gave up waiting; nothing to do
            // about it here, and the prompt is already gone.
            let _ = tx.send(ok.as_bool());
        });
        unsafe { ctx.evaluatePolicy_localizedReason_reply(policy, &reason, &handler) };

        // Bounded: the prompt can be dismissed in ways that never call back
        // (the display sleeping, say), and a GUI thread waiting forever on that
        // is the freeze this app already had once.
        rx.recv_timeout(Duration::from_secs(120))
            .map_err(|_| "Touch ID prompt timed out".to_string())
    }

    pub fn is_enrolled(database: &Path) -> Result<bool, String> {
        let account = account(database)?;
        match get_generic_password(SERVICE, &account) {
            Ok(_) => Ok(true),
            Err(e) if e.code() == NOT_FOUND => Ok(false),
            Err(e) => Err(format!("looking for a stored password: {e}")),
        }
    }

    pub fn enroll(database: &Path, password: &str) -> Result<(), String> {
        let account = account(database)?;
        set_generic_password(SERVICE, &account, password.as_bytes())
            .map_err(|e| format!("storing the password in the keychain: {e}"))
    }

    pub fn forget(database: &Path) -> Result<bool, String> {
        let account = account(database)?;
        match delete_generic_password(SERVICE, &account) {
            Ok(()) => Ok(true),
            Err(e) if e.code() == NOT_FOUND => Ok(false),
            Err(e) => Err(format!("removing the stored password: {e}")),
        }
    }

    /// The stored password, released only after a successful fingerprint.
    pub fn unlock(database: &Path, reason: &str) -> Result<Option<String>, String> {
        let account = account(database)?;
        // Look before prompting: asking for a fingerprint and then admitting
        // there is nothing stored wastes the gesture and reads as a bug.
        if !is_enrolled(database)? {
            return Ok(None);
        }
        if !authenticate(reason)? {
            return Ok(None);
        }
        let bytes = get_generic_password(SERVICE, &account)
            .map_err(|e| format!("reading the stored password after authenticating: {e}"))?;
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| "the stored password is not valid UTF-8".to_string())
    }

    /// Release the stored passwords for several databases after one Touch ID
    /// prompt. Returns `None` when the prompt was cancelled or unavailable.
    pub fn unlock_many(
        databases: &[PathBuf],
        reason: &str,
    ) -> Result<Option<HashMap<PathBuf, String>>, String> {
        let enrolled: Vec<PathBuf> = databases
            .iter()
            .filter(|database| is_enrolled(database).unwrap_or(false))
            .cloned()
            .collect();
        if enrolled.is_empty() {
            return Ok(Some(HashMap::new()));
        }
        if !available() {
            return Ok(None);
        }
        if !authenticate(reason)? {
            return Ok(None);
        }
        let mut out = HashMap::new();
        for database in enrolled {
            let account = account(&database)?;
            match get_generic_password(SERVICE, &account) {
                Ok(bytes) => {
                    if let Ok(password) = String::from_utf8(bytes) {
                        out.insert(database, password);
                    }
                }
                Err(e) if e.code() == NOT_FOUND => {}
                Err(e) => return Err(format!("reading a stored password: {e}")),
            }
        }
        Ok(Some(out))
    }
}

#[cfg(target_os = "ios")]
mod imp {
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::{CFData, CFDataRef};
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::{CFString, CFStringRef};
    use core_foundation_sys::base::{kCFAllocatorDefault, OSStatus};
    use objc2::rc::Retained;
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::{LAContext, LAPolicy};
    use security_framework_sys::access_control::{
        kSecAccessControlBiometryAny, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        SecAccessControlCreateWithFlags,
    };
    use security_framework_sys::base::{errSecItemNotFound, SecCopyErrorMessageString};
    use security_framework_sys::item::{
        kSecAttrAccessControl, kSecAttrAccount, kSecAttrService, kSecClass,
        kSecClassGenericPassword, kSecReturnAttributes, kSecReturnData,
        kSecUseAuthenticationContext, kSecValueData,
    };
    use security_framework_sys::keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete};
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::mpsc;
    use std::time::Duration;

    /// Same service and account as macOS/CLI so the naming stays consistent
    /// across platforms; iOS keeps its own app keychain namespace.
    const SERVICE: &str = "trove database password";

    const NOT_FOUND: OSStatus = errSecItemNotFound;
    const DUPLICATE: OSStatus = -25299;
    const AUTH_FAILED: OSStatus = -25293;
    const USER_CANCELED: OSStatus = -128;
    const INTERACTION_NOT_ALLOWED: OSStatus = -25308;

    /// A database is addressed by its canonical path, matching the desktop CLI;
    /// one inside the app's own container by its path within it, because the
    /// container's UUID changes when iOS updates the app.
    fn account(database: &Path) -> Result<String, String> {
        let canonical = database
            .canonicalize()
            .unwrap_or_else(|_| database.to_path_buf());
        if let Some(relative) = crate::ios_files::container_relative(&canonical) {
            return Ok(format!("app-container:{relative}"));
        }
        canonical
            .to_str()
            .map(str::to_string)
            .ok_or_else(|| format!("database path is not valid UTF-8: {}", database.display()))
    }

    fn key(reference: CFStringRef) -> CFString {
        unsafe { CFString::wrap_under_get_rule(reference) }
    }

    fn cf_string(value: &str) -> CFType {
        CFString::from(value).into_CFType()
    }

    fn base_query(account: &str) -> Vec<(CFString, CFType)> {
        unsafe {
            vec![
                (key(kSecClass), key(kSecClassGenericPassword).into_CFType()),
                (key(kSecAttrService), cf_string(SERVICE)),
                (key(kSecAttrAccount), cf_string(account)),
            ]
        }
    }

    fn context_value(ctx: &Retained<LAContext>) -> CFType {
        unsafe { CFType::wrap_under_get_rule(Retained::as_ptr(ctx).cast::<c_void>()) }
    }

    fn describe(status: OSStatus) -> String {
        if status == 0 {
            return "success".to_string();
        }
        unsafe {
            let message = SecCopyErrorMessageString(status, ptr::null_mut());
            if message.is_null() {
                format!("keychain error {status}")
            } else {
                let message = CFString::wrap_under_create_rule(message);
                format!("{message} ({status})")
            }
        }
    }

    /// Is Face ID or Touch ID available and enrolled right now?
    pub fn available() -> bool {
        let ctx = unsafe { LAContext::new() };
        unsafe {
            ctx.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
                .is_ok()
        }
    }

    fn access_control() -> Result<CFType, String> {
        let protection = unsafe { kSecAttrAccessibleWhenUnlockedThisDeviceOnly } as *const c_void;
        let access = unsafe {
            SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                protection,
                kSecAccessControlBiometryAny,
                ptr::null_mut(),
            )
        };
        if access.is_null() {
            Err("creating the biometric keychain access control".to_string())
        } else {
            Ok(unsafe { CFType::wrap_under_create_rule(access as *const c_void) })
        }
    }

    fn remove_item(account: &str) -> Result<bool, String> {
        let pairs = base_query(account);
        let params = CFDictionary::from_CFType_pairs(&pairs);
        match unsafe { SecItemDelete(params.as_concrete_TypeRef()) } {
            0 => Ok(true),
            NOT_FOUND => Ok(false),
            status => Err(format!(
                "removing the stored password: {}",
                describe(status)
            )),
        }
    }

    /// Check whether an item exists without triggering Face ID / Touch ID.
    ///
    /// Only attributes are requested, and the context forbids interaction, so
    /// this cannot raise a prompt.
    pub fn is_enrolled(database: &Path) -> Result<bool, String> {
        let account = account(database)?;
        let ctx = unsafe { LAContext::new() };
        unsafe { ctx.setInteractionNotAllowed(true) };
        let mut pairs = base_query(&account);
        pairs.push((
            key(unsafe { kSecReturnAttributes }),
            CFBoolean::true_value().into_CFType(),
        ));
        pairs.push((
            key(unsafe { kSecUseAuthenticationContext }),
            context_value(&ctx),
        ));
        let params = CFDictionary::from_CFType_pairs(&pairs);
        let mut result: *const c_void = ptr::null();
        let status = unsafe { SecItemCopyMatching(params.as_concrete_TypeRef(), &mut result) };
        if !result.is_null() {
            drop(unsafe { CFType::wrap_under_create_rule(result) });
        }
        match status {
            0 => Ok(true),
            NOT_FOUND => Ok(false),
            // The item exists but metadata needed interaction to answer; it is
            // still stored, and unlock will either authenticate or return None.
            INTERACTION_NOT_ALLOWED | USER_CANCELED | AUTH_FAILED => Ok(true),
            status => Err(format!(
                "looking for a stored password: {}",
                describe(status)
            )),
        }
    }

    pub fn enroll(database: &Path, password: &str) -> Result<(), String> {
        let account = account(database)?;
        // Replace any existing entry so re-enrolling updates both password and
        // access control instead of leaving an older item behind.
        remove_item(&account)?;
        let access = access_control()?;
        let mut pairs = base_query(&account);
        pairs.push((key(unsafe { kSecAttrAccessControl }), access));
        pairs.push((
            key(unsafe { kSecValueData }),
            CFData::from_buffer(password.as_bytes()).into_CFType(),
        ));
        let params = CFDictionary::from_CFType_pairs(&pairs);
        let status = unsafe { SecItemAdd(params.as_concrete_TypeRef(), ptr::null_mut()) };
        match status {
            0 => Ok(()),
            DUPLICATE => Err("replacing the existing stored password failed".to_string()),
            status => Err(format!(
                "storing the password in the keychain: {}",
                describe(status)
            )),
        }
    }

    pub fn forget(database: &Path) -> Result<bool, String> {
        let account = account(database)?;
        remove_item(&account)
    }

    /// Read the biometry-protected password. The keychain operation itself
    /// shows the Face ID / Touch ID prompt; cancelling or failing it is
    /// `Ok(None)`, not an error.
    pub fn unlock(database: &Path, reason: &str) -> Result<Option<String>, String> {
        let account = account(database)?;
        // Look before prompting: asking for a face/finger and then admitting
        // there is nothing stored wastes the gesture and reads as a bug.
        if !available() || !is_enrolled(database)? {
            return Ok(None);
        }

        let ctx = unsafe { LAContext::new() };
        let reason = NSString::from_str(reason);
        unsafe {
            ctx.setLocalizedReason(&reason);
            // Biometry only: no passcode fallback on this prompt.
            ctx.setLocalizedFallbackTitle(Some(&NSString::from_str("")));
        }

        let mut pairs = base_query(&account);
        pairs.push((
            key(unsafe { kSecReturnData }),
            CFBoolean::true_value().into_CFType(),
        ));
        pairs.push((
            key(unsafe { kSecUseAuthenticationContext }),
            context_value(&ctx),
        ));
        let params = CFDictionary::from_CFType_pairs(&pairs);
        let mut result: *const c_void = ptr::null();
        let status = unsafe { SecItemCopyMatching(params.as_concrete_TypeRef(), &mut result) };
        if status != 0 {
            return match status {
                NOT_FOUND | USER_CANCELED | INTERACTION_NOT_ALLOWED | AUTH_FAILED => Ok(None),
                status => Err(format!(
                    "reading the stored password after authenticating: {}",
                    describe(status)
                )),
            };
        }
        if result.is_null() {
            return Err("the keychain returned no password".to_string());
        }
        let data = unsafe { CFData::wrap_under_create_rule(result as CFDataRef) };
        String::from_utf8(data.bytes().to_vec())
            .map(Some)
            .map_err(|_| "the stored password is not valid UTF-8".to_string())
    }

    /// Release the stored passwords for several databases after one Face ID /
    /// Touch ID challenge. Returns `None` when the prompt was cancelled or
    /// unavailable.
    pub fn unlock_many(
        databases: &[PathBuf],
        reason: &str,
    ) -> Result<Option<HashMap<PathBuf, String>>, String> {
        let enrolled: Vec<PathBuf> = databases
            .iter()
            .filter(|database| is_enrolled(database).unwrap_or(false))
            .cloned()
            .collect();
        if enrolled.is_empty() {
            return Ok(Some(HashMap::new()));
        }
        if !available() {
            return Ok(None);
        }

        let ctx = unsafe { LAContext::new() };
        let reason = NSString::from_str(reason);
        unsafe {
            ctx.setLocalizedReason(&reason);
            ctx.setLocalizedFallbackTitle(Some(&NSString::from_str("")));
        }
        let (tx, rx) = mpsc::channel();
        let handler = block2::RcBlock::new(move |ok: objc2::runtime::Bool, _e: *mut NSError| {
            let _ = tx.send(ok.as_bool());
        });
        unsafe {
            ctx.evaluatePolicy_localizedReason_reply(
                LAPolicy::DeviceOwnerAuthenticationWithBiometrics,
                &reason,
                &handler,
            )
        };
        let authenticated = rx
            .recv_timeout(Duration::from_secs(120))
            .map_err(|_| "biometric prompt timed out".to_string())?;
        if !authenticated {
            return Ok(None);
        }

        let mut out = HashMap::new();
        for path in enrolled {
            let account = account(&path)?;
            let mut pairs = base_query(&account);
            pairs.push((
                key(unsafe { kSecReturnData }),
                CFBoolean::true_value().into_CFType(),
            ));
            pairs.push((
                key(unsafe { kSecUseAuthenticationContext }),
                context_value(&ctx),
            ));
            let params = CFDictionary::from_CFType_pairs(&pairs);
            let mut result: *const c_void = ptr::null();
            let status = unsafe { SecItemCopyMatching(params.as_concrete_TypeRef(), &mut result) };
            if status != 0 {
                if matches!(
                    status,
                    NOT_FOUND | USER_CANCELED | INTERACTION_NOT_ALLOWED | AUTH_FAILED
                ) {
                    continue;
                }
                return Err(format!(
                    "reading a stored password after authenticating: {}",
                    describe(status)
                ));
            }
            if result.is_null() {
                continue;
            }
            let data = unsafe { CFData::wrap_under_create_rule(result as CFDataRef) };
            if let Ok(password) = String::from_utf8(data.bytes().to_vec()) {
                out.insert(path, password);
            }
        }
        Ok(Some(out))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
mod imp {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};

    fn unsupported() -> String {
        "Touch ID and Face ID are available on macOS and iOS only".to_string()
    }

    pub fn available() -> bool {
        false
    }
    pub fn is_enrolled(_database: &Path) -> Result<bool, String> {
        Ok(false)
    }
    pub fn enroll(_database: &Path, _password: &str) -> Result<(), String> {
        Err(unsupported())
    }
    pub fn forget(_database: &Path) -> Result<bool, String> {
        Ok(false)
    }
    pub fn unlock(_database: &Path, _reason: &str) -> Result<Option<String>, String> {
        Ok(None)
    }
    pub fn unlock_many(
        _databases: &[PathBuf],
        _reason: &str,
    ) -> Result<Option<HashMap<PathBuf, String>>, String> {
        Ok(Some(HashMap::new()))
    }
}

pub use imp::{available, enroll, forget, is_enrolled, unlock, unlock_many};
