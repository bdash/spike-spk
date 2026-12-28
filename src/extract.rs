use std::{
    fs::{File, OpenOptions},
    io::Write as _,
    path::{Component, Path},
};

use anyhow::Context as _;

use crate::{spk, verify};

/// Checks that joining `name` to a directory gives a path within that directory, and that
/// the name can be represented on this platform.
fn check_name(name: &str) -> anyhow::Result<()> {
    let is_contained = Path::new(name)
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
    if !is_contained {
        anyhow::bail!("Refusing to extract to a path that is absolute or contains `..`: {name}");
    }
    #[cfg(windows)]
    if !name.split('/').all(is_valid_windows_component) {
        anyhow::bail!("Refusing to extract file whose name is not valid on Windows: {name}");
    }
    Ok(())
}

/// Rejecting `:` also rules out alternate data streams.
#[cfg(any(windows, test))]
fn is_valid_windows_component(component: &str) -> bool {
    if matches!(component, "" | ".") {
        return true;
    }
    if component.ends_with(['.', ' '])
        || component.contains(|c: char| c.is_ascii_control() || r#"<>:"|?*\"#.contains(c))
    {
        return false;
    }

    // Device names are reserved regardless of case or extension.
    let stem = component.split('.').next().unwrap_or_default();
    let stem = stem.trim_end().to_ascii_uppercase();
    match stem.strip_suffix(|c| matches!(c, '1'..='9' | '¹' | '²' | '³')) {
        Some(prefix) => !matches!(prefix, "COM" | "LPT"),
        None => !matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ),
    }
}

fn create_file(path: &Path) -> anyhow::Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        // Names that differ only by case refer to the same file on Windows. Fail rather
        // than letting one overwrite the other.
        .create_new(cfg!(windows))
        .open(path)
        .with_context(|| format!("Failed to create {}", path.display()))
}

pub fn extract(file: &mut spk::SPKFile, to: &Path) -> anyhow::Result<()> {
    // Check names and contents before removing the results of any previous extraction.
    for package in &file.packages {
        check_name(&package.name)?;
        for file_info in &package.files {
            check_name(&file_info.name)?;
        }
    }

    print!("Verifying contents of file...");
    std::io::stdout().flush()?;
    verify::verify_all(file)?;
    println!(" done!");

    match std::fs::remove_dir_all(to) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        err @ Err(_) => err.with_context(|| {
            format!(
                "Failed to remove directory prior to extraction {}",
                to.display()
            )
        })?,
    }

    for package in &file.packages {
        println!("\n");

        let package_path = to.join(&package.name);
        println!(
            "Extracting package {} to {}",
            package.name,
            package_path.display()
        );

        for file_info in &package.files {
            println!("   {}", file_info.name);
            let output_path = package_path.join(&file_info.name);
            let parent = output_path.parent().ok_or_else(|| {
                anyhow::anyhow!(
                    "Failed to get parent directory for {}",
                    output_path.display()
                )
            })?;

            std::fs::create_dir_all(parent)?;

            let mut output = create_file(&output_path)?;
            std::io::copy(&mut file.file_reader(file_info), &mut output)?;
            #[cfg(unix)]
            std::fs::set_permissions(
                &output_path,
                std::os::unix::fs::PermissionsExt::from_mode(u32::from(file_info.mode)),
            )?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_names_outside_output_directory() {
        for name in ["usr/bin/lsattr", "./a", "a//b", "a..b/..c"] {
            assert!(check_name(name).is_ok(), "{name}");
        }
        for name in ["/etc/passwd", "..", "../a", "a/../../b", "a/.."] {
            assert!(check_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn recognizes_valid_windows_names() {
        for name in ["lsattr", "a.b.c", ".profile", "auxiliary", "com", "com10"] {
            assert!(is_valid_windows_component(name), "{name}");
        }
        for name in [
            "C:", "a:b", r"..\a", r"\a", "a?", "a.", "a ", "a\n", "aux", "NUL.txt", "Com1.log",
        ] {
            assert!(!is_valid_windows_component(name), "{name}");
        }
    }
}
