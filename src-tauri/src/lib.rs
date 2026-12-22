mod ai;
pub mod text_import;
mod auth_failures;
mod autolock;
mod biometric_macos;
mod commands;
mod device;
pub mod gdrive;
mod hello_blob;
mod hello_windows;
mod gated_unlock;
mod icloud_macos;
mod ipc_listener;
mod keyring_store;
mod legacy_fast_unlock;
mod mcp;
pub mod nmh;
mod paths;
mod settings;
mod sleep_macos;
mod state;
pub mod session_registry;
mod sync_config;
mod synced_folder;
mod tray;
mod uninstall;
mod vault_dir;

use tauri::menu::{AboutMetadata, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::image::Image;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    use tauri::Manager;
    // The uninstaller's cleanup mode exits here, before any window starts.
    if let Some(mode) = uninstall::mode_from_args(std::env::args_os()) {
        std::process::exit(uninstall::run(mode));
    }
    // Before the webview: on Linux its own SQLite use can bind to the copy in
    // this executable, and once SQLite is initialised this has no effect.
    if !kokos_core::db::install_wiping_allocator() {
        eprintln!("[vault] SQLite was already in use, its memory will not be wiped");
    }
    let builder = tauri::Builder::default();
    // A second launch (shortcut, Start menu, double-clicked .kokos file)
    // brings back the running instance instead of starting another one. Must
    // be the first plugin. macOS needs none: LaunchServices reuses the
    // running app and reports the file through `RunEvent::Opened`.
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, cwd| {
        use tauri::{Emitter, Manager};
        if let Some(arg) = args.get(1) {
            // A relative path is relative to the second launch's directory,
            // not this process's; `join` leaves an absolute one unchanged.
            // A Windows drive-relative path (`C:file.kokos`) depends on that
            // process's per-drive directory, which is not forwarded: ignore it.
            let raw = std::path::Path::new(arg);
            let drive_relative = !raw.is_absolute()
                && matches!(raw.components().next(), Some(std::path::Component::Prefix(_)));
            let p = std::path::Path::new(&cwd).join(raw);
            if !drive_relative && p.is_file() {
                *app.state::<state::AppState>().pending_open.lock().unwrap() = Some(p.clone());
                let _ = app.emit("open-file-request", p.to_string_lossy().into_owned());
            }
        }
        tray::show_main(app);
    }));
    builder
        .manage(state::AppState::new())
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if tray::on_close_requested(window) {
                    api.prevent_close();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_vault_header_info,
            commands::create_vault,
            commands::open_vault,
            commands::save_vault,
            commands::lock_vault,
            commands::lock_all,
            commands::unlock_vault,
            commands::close_vault,
            commands::switch_vault,
            commands::reorder_vaults,
            commands::vault_status,
            commands::change_master_password,
            commands::verify_password,
            commands::set_vault_hint,
            commands::recent_files,
            commands::forget_recent,
            commands::clear_recents,
            commands::close_restored_tab,
            commands::pick_vault_path,
            commands::list_entries,
            commands::search_entries,
            commands::ai_semantic_search,
            commands::ai_suggest_folders,
            commands::ai_suggest_tags,
            commands::ai_suggest_folders_for_draft,
            commands::ai_suggest_tags_for_draft,
            commands::ai_organize_unfiled,
            commands::ai_apply_organize,
            commands::generate_password,
            commands::get_entry,
            commands::health_scan,
            commands::hibp_check,
            commands::create_entry,
            commands::entry_type_default_fields,
            commands::update_entry,
            commands::delete_entry,
            commands::reveal_field,
            commands::totp_code,
            commands::list_folders,
            commands::create_folder,
            commands::rename_folder,
            commands::move_folder,
            commands::reorder_folder,
            commands::delete_folder,
            commands::list_tags,
            commands::create_tag,
            commands::rename_tag,
            commands::recolor_tag,
            commands::delete_tag,
            commands::list_templates,
            commands::create_template,
            commands::update_template,
            commands::delete_template,
            commands::list_attachments,
            commands::upload_attachment,
            commands::download_attachment,
            commands::read_attachment_bytes,
            commands::delete_attachment,
            commands::pick_any_file,
            commands::pick_kdbx_file,
            commands::pick_browser_csv,
            commands::pick_bitwarden_export,
            commands::pick_lastpass_export,
            commands::pick_proton_export,
            commands::pick_onepassword_export,
            commands::pick_save_path,
            commands::pick_folder,
            commands::list_relations,
            commands::add_relation,
            commands::delete_relation,
            commands::list_field_history,
            commands::reveal_field_history,
            commands::clear_field_history,
            commands::set_entry_tags,
            commands::add_entry_tag,
            commands::toggle_favorite,
            commands::list_trash,
            commands::restore_entry,
            commands::permanent_delete_entry,
            commands::empty_trash,
            commands::get_settings,
            commands::set_settings,
            commands::note_activity,
            commands::nmh_confirm_reply,
            commands::nmh_passkey_reply,
            commands::list_entry_passkeys,
            commands::delete_passkey,
            commands::restore_passkey,
            commands::nmh_unlock_reply,
            commands::nmh_status,
            commands::nmh_set_enabled,
            mcp::commands::mcp_status,
            mcp::commands::mcp_set_enabled,
            mcp::commands::mcp_pending,
            mcp::commands::mcp_changeset_get,
            mcp::commands::mcp_changeset_apply,
            mcp::commands::mcp_changeset_reject,
            mcp::commands::mcp_changeset_undo,
            mcp::commands::mcp_history,
            mcp::commands::mcp_vault_flags_get,
            mcp::commands::mcp_vault_flags_set,
            mcp::commands::mcp_install_claude_desktop,
            mcp::commands::mcp_config_snippet,
            commands::hibp_set_enabled,
            commands::nmh_install,
            commands::nmh_uninstall,
            commands::nmh_grants_list,
            commands::nmh_grant_forget,
            commands::nmh_grants_forget_origin,
            commands::keychain_enable,
            commands::keychain_disable,
            ai::ai_status,
            ai::ai_model_download,
            ai::ai_model_download_cancel,
            ai::ai_enable,
            ai::ai_disable,
            ai::ai_backfill,
            ai::ai_backfill_cancel,
            ai::ai_index_status,
            text_import::ai_gen_model_download,
            text_import::ai_gen_model_download_cancel,
            text_import::ai_text_import_analyze,
            text_import::ai_text_import_analyze_folder,
            text_import::ai_text_import_cancel,
            text_import::ai_text_import_stash,
            text_import::ai_text_import_has_stash,
            text_import::ai_text_import_restore,
            text_import::ai_text_import_discard,
            text_import::ai_gen_model_status,
            text_import::ai_gen_model_download_status,
            commands::ai_text_import_commit,
            commands::keychain_has,
            commands::dismiss_legacy_fast_unlock_notice,
            commands::keychain_unlock,
            commands::biometric_available,
            commands::biometric_enable,
            commands::biometric_disable,
            commands::biometric_has,
            commands::touchid_unlock,
            commands::list_audit,
            commands::clear_audit,
            commands::set_clipboard,
            commands::clear_clipboard,
            commands::clear_clipboard_if_unchanged,
            commands::take_pending_open,
            commands::export_json,
            commands::export_vault_copy,
            commands::import_json,
            commands::import_kdbx,
            commands::import_browser_csv,
            commands::import_bitwarden,
            commands::import_lastpass,
            commands::import_proton,
            commands::import_onepassword,
            commands::bulk_delete_entries,
            commands::bulk_move_entries,
            commands::bulk_set_tag,
            commands::copy_entries_to_vault,
            commands::sync_set_folder,
            commands::sync_disable,
            commands::sync_status,
            commands::gdrive_connect,
            commands::gdrive_disconnect,
            commands::gdrive_connect_cancel,
            commands::gdrive_set_note,
            commands::sync_now,
            commands::detect_remote_changes,
            commands::gdrive_restore_signin,
            commands::gdrive_restore_download,
            commands::gdrive_restore_bind,
            commands::gdrive_restore_cancel,
            commands::app_version,
            tray::tray_hide_window,
            tray::tray_supported,
            tray::app_quit,
        ])
        .setup(|app| {
            use tauri::{Emitter, Manager};
            let dir = app.path().app_config_dir()?;
            *app.state::<state::AppState>().settings.lock().unwrap() = settings::load(&dir);

            {
                let st = app.state::<state::AppState>();
                let paths = st.settings.lock().unwrap().open_vaults.clone();
                // Tabs restored locked must stay unlockable even if their path
                // was removed from the recent list (which also feeds the
                // allowlist). `open_vaults` is backend-owned, never WebView input.
                for p in &paths {
                    paths::allow(&st.allowed_paths, p);
                }
                *st.restored_locked.lock().unwrap() = paths;
            }

            // Windows/Linux: master passwords saved for fast unlock by older
            // versions are readable by any process of the user, so they are
            // removed. Off the main thread: on Linux it waits on D-Bus.
            #[cfg(any(windows, target_os = "linux"))]
            {
                let st = app.state::<state::AppState>();
                let purged = st.settings.lock().map(|s| s.legacy_fast_unlock_purged).unwrap_or(true);
                if !purged {
                    let handle = app.handle().clone();
                    let dir = dir.clone();
                    std::thread::spawn(move || {
                        let outcome = legacy_fast_unlock::purge();
                        let st = handle.state::<state::AppState>();
                        let notice = {
                            let Ok(mut s) = st.settings.lock() else { return };
                            settings::apply_purge(&mut s, outcome);
                            let _ = settings::save(&dir, &s);
                            s.legacy_fast_unlock_notice
                        };
                        if notice {
                            let _ = handle.emit("legacy-fast-unlock-notice", ());
                        }
                    });
                }
            }

            {
                let (ai_enabled, model_id) = {
                    let st = app.state::<state::AppState>();
                    let s = st.settings.lock().unwrap();
                    (s.ai_enabled, s.ai_model.clone())
                };
                let model_present = app
                    .path()
                    .app_local_data_dir()
                    .map(|d| ai::model_files_present(&d, &model_id))
                    .unwrap_or(false);
                if ai::should_prime_engine(ai_enabled, model_present) {
                    let handle = app.handle().clone();
                    std::thread::spawn(move || match ai::load_engine(&handle, &model_id) {
                        Ok(engine) => {
                            let st = handle.state::<state::AppState>();
                            if ai::cache_if_enabled(&st.settings, &st.ai_embedder, engine) {
                                // Vaults unlocked while the engine was loading.
                                ai::spawn_index_repair(&handle, None);
                            }
                        }
                        Err(e) => eprintln!("[ai] startup engine load skipped: {e}"),
                    });
                }
            }

            {
                let gen_prime = {
                    let st = app.state::<state::AppState>();
                    let ai_enabled = st.settings.lock().map(|s| s.ai_enabled).unwrap_or(false);
                    let present = app
                        .path()
                        .app_local_data_dir()
                        .map(|d| text_import::gen_model_present(&d, text_import::GEN_MODEL_ID))
                        .unwrap_or(false);
                    text_import::should_prime_gen_engine(ai_enabled, present)
                };
                if gen_prime {
                    let handle = app.handle().clone();
                    std::thread::spawn(move || match text_import::load_gen_engine(&handle, text_import::GEN_MODEL_ID) {
                        Ok(engine) => {
                            let st = handle.state::<state::AppState>();
                            let present = handle
                                .path()
                                .app_local_data_dir()
                                .map(|d| text_import::gen_model_present(&d, text_import::GEN_MODEL_ID))
                                .unwrap_or(false);
                            if present {
                                ai::cache_if_enabled(&st.settings, &st.gen_engine, std::sync::Arc::new(engine));
                            }
                        }
                        Err(e) => eprintln!("[gen] startup engine load skipped: {e}"),
                    });
                }
            }

            let _ = crate::device::cached(&dir);

            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                // This thread is the only auto-lock there is: a panic in one
                // tick must neither end it nor leave the vaults open.
                autolock::run_tick(
                    || {
                        let st = handle.state::<state::AppState>();
                        let minutes = state::lock_recovered(&st.settings).auto_lock_minutes;
                        let elapsed = state::lock_recovered(&st.last_activity).elapsed();
                        let any_open = session_registry::any_vault_open(&st.sessions);
                        autolock::should_lock(any_open, elapsed, minutes)
                    },
                    || {
                        let _ = commands::lock_all_sessions(&handle);
                    },
                );
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tray::sync(&handle)));
            });

            sleep_macos::install(app.handle().clone());

            if let Some(arg) = std::env::args().nth(1) {
                let p = std::path::PathBuf::from(&arg);
                if p.is_file() {
                    *app.state::<state::AppState>().pending_open.lock().unwrap() = Some(p);
                }
            }

            let nmh_on = app
                .state::<state::AppState>()
                .settings
                .lock()
                .map(|s| s.nmh_enabled)
                .unwrap_or(false);
            if nmh_on {
                nmh::start(app.handle().clone());
            }

            let mcp_on = app
                .state::<state::AppState>()
                .settings
                .lock()
                .map(|s| s.mcp_enabled)
                .unwrap_or(false);
            if mcp_on {
                mcp::start(app.handle().clone());
            }

            tray::sync(app.handle());

            let handle = app.handle();

            let about = AboutMetadata {
                name: Some("Kokos".into()),
                version: Some(env!("CARGO_PKG_VERSION").into()),
                icon: Some(Image::from_bytes(include_bytes!("../icons/128x128.png"))?),
                ..Default::default()
            };

            let app_menu = Submenu::with_items(handle, "Kokos", true, &[
                &PredefinedMenuItem::about(handle, Some("About Kokos"), Some(about))?,
                &PredefinedMenuItem::separator(handle)?,
                &PredefinedMenuItem::services(handle, None)?,
                &PredefinedMenuItem::separator(handle)?,
                &PredefinedMenuItem::hide(handle, None)?,
                &PredefinedMenuItem::hide_others(handle, None)?,
                &PredefinedMenuItem::show_all(handle, None)?,
                &PredefinedMenuItem::separator(handle)?,
                &PredefinedMenuItem::quit(handle, None)?,
            ])?;

            let mi_new = MenuItem::with_id(handle, "menu-new-vault", "New Vault", true, Some("CmdOrCtrl+T"))?;
            let mi_open = MenuItem::with_id(handle, "menu-open-vault", "Open Vault\u{2026}", true, Some("CmdOrCtrl+O"))?;
            let mi_close = MenuItem::with_id(handle, "menu-close-vault", "Close Vault", true, Some("CmdOrCtrl+W"))?;
            let mi_lock_all = MenuItem::with_id(handle, "menu-lock-all", "Lock All Vaults", true, None::<&str>)?;
            let file_menu = Submenu::with_items(handle, "File", true, &[
                &mi_new,
                &mi_open,
                &PredefinedMenuItem::separator(handle)?,
                &mi_close,
                &PredefinedMenuItem::close_window(handle, Some("Close Window"))?,
                &PredefinedMenuItem::separator(handle)?,
                &mi_lock_all,
            ])?;

            let edit_menu = Submenu::with_items(handle, "Edit", true, &[
                &PredefinedMenuItem::undo(handle, None)?,
                &PredefinedMenuItem::redo(handle, None)?,
                &PredefinedMenuItem::separator(handle)?,
                &PredefinedMenuItem::cut(handle, None)?,
                &PredefinedMenuItem::copy(handle, None)?,
                &PredefinedMenuItem::paste(handle, None)?,
                &PredefinedMenuItem::select_all(handle, None)?,
            ])?;

            let window_menu = Submenu::with_items(handle, "Window", true, &[
                &PredefinedMenuItem::minimize(handle, None)?,
                &PredefinedMenuItem::maximize(handle, None)?,
                &PredefinedMenuItem::separator(handle)?,
                &PredefinedMenuItem::fullscreen(handle, None)?,
            ])?;

            let menu = Menu::with_items(handle, &[&app_menu, &file_menu, &edit_menu, &window_menu])?;
            app.set_menu(menu)?;

            app.on_menu_event(move |app, event| {
                match event.id().as_ref() {
                    "menu-new-vault" => { let _ = app.emit("menu-new-vault", ()); }
                    "menu-open-vault" => { let _ = app.emit("menu-open-vault", ()); }
                    "menu-close-vault" => { let _ = app.emit("menu-close-vault", ()); }
                    "menu-lock-all" => { let _ = app.emit("menu-lock-all", ()); }
                    _ => {}
                }
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building Kokos")
        .run(|handle, event| {
            if let tauri::RunEvent::ExitRequested { .. } = event {
                let clear = handle
                    .state::<state::AppState>()
                    .settings
                    .lock()
                    .map(|s| s.clear_clipboard_on_exit)
                    .unwrap_or(false);
                if clear {
                    if let Ok(mut cb) = arboard::Clipboard::new() {
                        let _ = cb.set_text("");
                    }
                }
            }
            #[cfg(any(target_os = "macos", target_os = "ios", target_os = "android"))]
            if let tauri::RunEvent::Opened { urls } = &event {
                use tauri::{Emitter, Manager};
                for url in urls {
                    if let Ok(path) = url.to_file_path() {
                        *handle
                            .state::<state::AppState>()
                            .pending_open
                            .lock()
                            .unwrap() = Some(path.clone());
                        let _ =
                            handle.emit("open-file-request", path.to_string_lossy().into_owned());
                    }
                }
                tray::show_main(handle);
            }
            // Dock icon click while the window is hidden.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = &event {
                tray::show_main(handle);
            }
        });
}
