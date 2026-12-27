mod biometric;
mod commands;
mod ios_files;

use commands::{AppState, DatabaseState};
#[cfg(any(target_os = "ios", target_os = "macos"))]
use tauri::Emitter;
#[cfg(desktop)]
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
};
use tauri::{Manager, RunEvent, Runtime};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(DatabaseState::new(AppState::default()))
        .setup(|app| {
            // Before anything reads settings or the database list: the bundle
            // identifier changed, and macOS keys the config directory by it.
            commands::migrate_legacy_config(app.handle());
            // iPhone: saves to a database opened in place go through iOS's file
            // coordinator, since Trove may write the file but not its folder.
            ios_files::install_replacer();

            // System tray: the Trove icon in the menu bar / system tray, with a
            // small menu. Additive — it does not change the window's close
            // behavior. Uses the app's own window icon so it tracks the bundle.
            // Desktop only: iOS and Android have no tray.
            #[cfg(desktop)]
            build_tray(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::primary_database_status,
            commands::list_databases,
            commands::register_database,
            commands::take_opened_urls,
            commands::create_database,
            commands::set_database_auto_open,
            commands::auto_open_databases,
            commands::unlock_database,
            commands::build_info,
            commands::get_settings,
            commands::set_agent_key,
            commands::set_settings,
            commands::lock_database,
            commands::save_database,
            commands::remove_database,
            commands::list_entries,
            commands::list_groups,
            commands::get_database_metadata,
            commands::set_database_metadata,
            commands::set_group_tags,
            commands::create_group,
            commands::delete_group,
            commands::list_attachments,
            commands::read_attachment,
            commands::read_attachment_image,
            commands::save_attachment,
            commands::attach_file,
            commands::delete_attachment,
            commands::rename_attachment,
            commands::set_attachment_materialize,
            commands::entry_capabilities,
            commands::set_capability_item,
            commands::remove_capability_item,
            commands::set_capability_on,
            commands::group_capabilities,
            commands::set_group_default,
            commands::database_changed_on_disk,
            commands::reload_database,
            commands::get_field,
            commands::get_entry_detail,
            commands::get_totp,
            commands::get_entry_revisions,
            commands::list_revision_entries,
            commands::apply_entry_revision,
            commands::set_custom_attribute,
            commands::remove_custom_attribute,
            commands::decode_totp_qr,
            commands::parse_totp_uri,
            commands::set_entry_totp,
            commands::add_totp_entry,
            commands::set_totp_location,
            commands::run_sync_edges,
            commands::save_entry,
            commands::delete_entry,
            commands::drop_entry,
            commands::drop_group,
            commands::set_favorite,
            commands::biometric_status,
            commands::biometric_unlock,
            commands::biometric_enroll,
            commands::biometric_forget,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application");
    app.run(handle_opened_urls);
}

/// A `.kdbx` opened from the Files app / share sheet arrives as a `RunEvent::Opened`
/// URL on iOS and macOS. Queue it for the frontend and wake the frontend with an
/// event; the frontend drains the queue and registers each URL through the
/// ordinary `register_database` flow so `file://` normalization is shared.
#[cfg(any(target_os = "ios", target_os = "macos"))]
fn handle_opened_urls<R: Runtime>(app: &tauri::AppHandle<R>, event: RunEvent) {
    if let RunEvent::Opened { urls } = event {
        let opened = opened_database_urls(&urls);
        if opened.is_empty() {
            return;
        }
        {
            let state = app.state::<DatabaseState>();
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            guard.opened_urls.extend(opened.iter().cloned());
        }
        for url in opened {
            let _ = app.emit("trove-open-database", url);
        }
    }
}

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
fn handle_opened_urls<R: Runtime>(_app: &tauri::AppHandle<R>, _event: RunEvent) {}

/// Keep only local `.kdbx` file URLs from the URLs the OS handed us.
#[cfg_attr(
    not(any(target_os = "ios", target_os = "macos", test)),
    allow(dead_code)
)]
fn opened_database_urls(urls: &[url::Url]) -> Vec<String> {
    urls.iter()
        .filter(|url| url.scheme() == "file")
        .filter(|url| url.path().to_ascii_lowercase().ends_with(".kdbx"))
        .map(ToString::to_string)
        .collect()
}

/// The menu-bar / system-tray icon with its Show and Quit menu.
#[cfg(desktop)]
fn build_tray(app: &tauri::App) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "Show Trove", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit Trove", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &quit])?;
    let mut tray = TrayIconBuilder::new()
        .tooltip("Trove")
        .menu(&menu)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => reveal(app),
            "quit" => app.exit(0),
            _ => {}
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}

/// Reveal and focus the app's primary window (label-agnostic).
#[cfg(desktop)]
fn reveal<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    if let Some((_, w)) = app.webview_windows().iter().next() {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

#[cfg(test)]
mod tests {
    use super::opened_database_urls;

    #[test]
    fn opened_database_urls_keep_only_local_kdbx_files() {
        let urls = vec![
            url::Url::parse(
                "file:///private/var/mobile/Containers/Data/Application/A/inbox/My%20Vault.kdbx",
            )
            .unwrap(),
            url::Url::parse("file:///Users/chris/Vaults/work.KDBX").unwrap(),
            url::Url::parse("file:///Users/chris/Vaults/notes.txt").unwrap(),
            url::Url::parse("https://example.com/vault.kdbx").unwrap(),
        ];
        assert_eq!(
            opened_database_urls(&urls),
            vec![
                "file:///private/var/mobile/Containers/Data/Application/A/inbox/My%20Vault.kdbx"
                    .to_string(),
                "file:///Users/chris/Vaults/work.KDBX".to_string(),
            ]
        );
    }
}
