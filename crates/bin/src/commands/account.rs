//! Offline account maintenance. Storage ownership excludes a running daemon.

use std::{error::Error, path::Path};

use zeroize::Zeroizing;

use crate::{
    cli::{AccountArgs, AccountCommand},
    output::{OutputFormat, print_table},
};

pub async fn run(args: &AccountArgs, format: OutputFormat) -> Result<(), Box<dyn Error>> {
    let instance = super::db::open_persistent_instance(&args.backend_config).await?;
    let current = password(args.password_file.as_deref(), "Current password: ")?;
    if let AccountCommand::ChangePassword { new_password_file } = &args.command {
        let replacement = password(new_password_file.as_deref(), "New password: ")?;
        if new_password_file.is_none()
            && *replacement != *password(None, "Re-enter new password: ")?
        {
            return Err("New passwords do not match".into());
        }
        if replacement.is_empty() {
            return Err("New password must not be empty".into());
        }
        instance
            .change_login_password(&args.username, &current, &replacement)
            .await?;
        println!("Password changed. Update any client password files before restarting clients.");
        return Ok(());
    }

    match &args.command {
        AccountCommand::StageKeyRotation { old_key } => {
            let old = eidetica::PublicKey::from_prefixed_string(old_key)?;
            let new = instance
                .stage_login_key_rotation(&args.username, &current, &old)
                .await?;
            println!("{new}");
            return Ok(());
        }
        AccountCommand::FinishKeyRotation { old_key, new_key } => {
            let old = eidetica::PublicKey::from_prefixed_string(old_key)?;
            let new = eidetica::PublicKey::from_prefixed_string(new_key)?;
            instance
                .finish_login_key_rotation(&args.username, &current, &old, &new)
                .await?;
            return Ok(());
        }
        _ => (),
    }

    let login = instance.login_account(&args.username, &current).await?;
    drop(current);
    let admin = login.admin().await?;
    match &args.command {
        AccountCommand::Inventory => {
            let inventory = admin.login_inventory().await?;
            match format {
                OutputFormat::Json => println!("{}", serde_json::to_string(&inventory)?),
                OutputFormat::Human => {
                    let rows: Vec<_> = inventory
                        .logins
                        .into_iter()
                        .map(|login| {
                            vec![
                                login.username,
                                login.login_id,
                                format!("{:?}", login.status),
                                login.account_id.to_string(),
                                login.login_key.to_string(),
                            ]
                        })
                        .collect();
                    print_table(
                        &["LOGIN", "LOGIN ID", "STATUS", "ACCOUNT ROOT", "LOGIN KEY"],
                        &rows,
                    );
                    println!("_users admins: {}", inventory.users_admins.join(", "));
                    println!(
                        "_databases admins: {}",
                        inventory.databases_admins.join(", ")
                    );
                }
            }
        }
        AccountCommand::GrantAdmin { login } => admin.grant_login_admin(login).await?,
        AccountCommand::RevokeAdmin { login } => admin.revoke_login_admin(login).await?,
        AccountCommand::ChangePassword { .. }
        | AccountCommand::StageKeyRotation { .. }
        | AccountCommand::FinishKeyRotation { .. } => unreachable!("handled before admin login"),
    }
    Ok(())
}

fn password(path: Option<&Path>, prompt: &str) -> Result<Zeroizing<String>, Box<dyn Error>> {
    match path {
        Some(path) => read_password_file(path),
        None => Ok(Zeroizing::new(rpassword::prompt_password(prompt)?)),
    }
}

#[cfg(unix)]
fn read_password_file(path: &Path) -> Result<Zeroizing<String>, Box<dyn Error>> {
    use std::{fs::File, io::Read, os::unix::fs::MetadataExt};

    use rustix::{
        fs::{Mode, OFlags, open},
        process::geteuid,
    };

    const MAX_SIZE: usize = 4096;
    let file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != geteuid().as_raw()
        || !matches!(metadata.mode() & 0o7777, 0o400 | 0o600)
    {
        return Err("Password file must be an owned regular file with mode 0400 or 0600".into());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_SIZE + 1));
    file.take((MAX_SIZE + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SIZE {
        return Err("Password file exceeds 4096 bytes".into());
    }
    let line = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let password = std::str::from_utf8(line)
        .ok()
        .filter(|line| !line.is_empty() && !line.contains(['\n', '\r', '\0']))
        .ok_or("Password file must contain one non-empty UTF-8 line")?;
    Ok(Zeroizing::new(password.to_owned()))
}

#[cfg(not(unix))]
fn read_password_file(_path: &Path) -> Result<Zeroizing<String>, Box<dyn Error>> {
    Err("Password files are not supported on this platform; use the interactive prompt".into())
}
