//! Delegated execution: trusted launchers choose a profile and argv, never credentials.
use crate::{
    activation::{application_stream, start_instance},
    config::{AppConfig, ServiceActivationMode},
    daemon::Daemon,
    protocol::Response,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashSet,
    fs::{self, File, Permissions},
    os::{
        fd::OwnedFd,
        unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, chown},
    },
    path::{Path, PathBuf},
};

pub(crate) const IDS: std::ops::RangeInclusive<u32> = 10000..=19999;

pub(crate) fn blocked_peer(uid: u32) -> bool {
    IDS.contains(&uid) && unsafe { libc::geteuid() } == 0
}

pub(crate) fn extra_ui_uid() -> Option<u32> {
    std::env::var("MESH_INIT_UI_UID").ok()?.parse().ok()
}

fn launchers() -> [Option<u32>; 4] {
    [
        mesh::auth::system_uid(),
        mesh::auth::ssh_mesh_uid(),
        mesh::auth::shell_uid(),
        extra_ui_uid(),
    ]
}

pub(crate) fn uses_id(c: &AppConfig, id: u32) -> bool {
    c.uid == Some(id) || c.gid == Some(id) || c.supplementary_groups.contains(&id)
}

fn validate(profile: &str, argv: &[String], peer: u32, allowed: &[Option<u32>]) -> Result<()> {
    ensure!(
        peer != 0 && peer != u32::MAX && !IDS.contains(&peer) && allowed.contains(&Some(peer)),
        "unauthorized compartment peer"
    );
    validate_command(profile, argv)
}

pub(crate) fn validate_command(profile: &str, argv: &[String]) -> Result<()> {
    ensure!(
        profile.len() <= 100
            && profile
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && profile
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "invalid compartment name"
    );
    ensure!(
        argv.first().is_some_and(|s| Path::new(s).is_absolute())
            && argv.iter().all(|s| !s.contains('\0')),
        "expected absolute executable and literal arguments"
    );
    Ok(())
}

pub(crate) async fn start(
    daemon: &Daemon,
    profile: &str,
    argv: Vec<String>,
    fd: OwnedFd,
    peer: u32,
) -> Response {
    if unsafe { libc::geteuid() } != 0 || !cfg!(feature = "user-runtime-dir") {
        return Response::err("compartments require a root supervisor with user-runtime-dir");
    }
    if let Err(e) = validate(profile, &argv, peer, &launchers()) {
        return Response::err(e.to_string());
    }
    let stream = match application_stream(fd, peer) {
        Ok(stream) => stream,
        Err(error) => return error,
    };
    let config = detached_config(format!("compartment-{profile}"), argv);
    start_instance(daemon, config, Some(profile), Some(stream), peer, None).await
}

pub(crate) fn detached_config(name: String, mut argv: Vec<String>) -> AppConfig {
    AppConfig {
        name,
        command: argv.remove(0),
        args: argv,
        activation_mode: ServiceActivationMode::Managed,
        kill_signal: libc::SIGTERM,
        send_sigkill: true,
        no_new_privileges: true,
        capability_bounding_set: Some(vec![]),
        umask: Some(0o077),
        ..Default::default()
    }
}

fn collect_home_ids(path: &Path, used: &mut HashSet<u32>) -> Result<()> {
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let meta = fs::symlink_metadata(entry?.path())?;
        used.extend([meta.uid(), meta.gid()]);
    }
    Ok(())
}

fn state_dir() -> PathBuf {
    std::env::var_os("MESH_INIT_COMPARTMENT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/var/lib/mesh-compartments".into())
}

pub(crate) fn own_profile(uid: u32) -> Result<String> {
    ensure!(IDS.contains(&uid), "not an application UID");
    let base = state_dir();
    trusted(&base, 0)?;
    let prefix = format!("{uid}-");
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        if let Some(profile) = entry.file_name().to_string_lossy().strip_prefix(&prefix) {
            trusted(&entry.path(), 0)?;
            return Ok(profile.to_owned());
        }
    }
    anyhow::bail!("no compartment for peer UID")
}

// Hooks must see the final UID and HOME, but a refusal must leave no mapping.
pub(crate) fn prepare(
    daemon: &Daemon,
    profile: &str,
    slot: &str,
    config: &mut AppConfig,
) -> Result<()> {
    let base = state_dir();
    ensure!(
        base.is_absolute() && base.file_name().is_some(),
        "invalid state path"
    );
    for parent in base.ancestors().skip(1) {
        trusted(parent, 0)?;
    }
    let mut used: HashSet<_> = crate::daemon::privileged_uids().into_iter().collect();
    used.extend(launchers().into_iter().flatten());
    for id in crate::config::load_uidmap()?.values() {
        used.extend([id.uid, id.gid]);
    }
    for c in daemon.configs.lock().values() {
        used.extend(c.uid);
        used.extend(c.gid);
        used.extend(&c.supplementary_groups);
    }
    collect_home_ids(Path::new("/home"), &mut used)?;
    let mut pending = daemon.pending_instances.lock();
    let reservations = pending
        .values()
        .flatten()
        .map(|(name, id)| (name.as_str(), *id));
    let id = select_id(
        &base,
        profile,
        used,
        0,
        &crate::config::run_user_base(),
        reservations,
    )?;
    *pending
        .get_mut(slot)
        .context("missing instance reservation")? = Some((profile.to_owned(), id));
    let home = base.join(format!("{id}-{profile}/home"));
    let home = home.to_str().context("invalid home path")?.to_owned();
    config.uid = Some(id);
    config.gid = Some(id);
    config.working_directory = Some(home.clone());
    config.env = [
        ("HOME".into(), home),
        ("SHELL".into(), "/bin/sh".into()),
        ("USER".into(), id.to_string()),
        ("LOGNAME".into(), id.to_string()),
    ]
    .into();
    Ok(())
}

// Final admission holds the daemon registration lock. Recheck the selected
// mapping under the filesystem lock in case another supervisor committed it.
pub(crate) fn commit(template: &AppConfig) -> Result<()> {
    let id = template.uid.context("missing compartment UID")?;
    let profile = template
        .name
        .strip_prefix("compartment-")
        .context("invalid profile")?;
    let home = Path::new(&template.env["HOME"]);
    let dir = home.parent().context("missing profile directory")?;
    let base = dir.parent().context("missing state directory")?;
    if mkdir(base, 0o711)? {
        fs::set_permissions(base, Permissions::from_mode(0o711))?;
    }
    trusted(base, 0)?;
    let lock = File::open(base)?;
    lock.lock()?;
    select_id(
        base,
        profile,
        HashSet::new(),
        0,
        &crate::config::run_user_base(),
        [(profile, id)],
    )?;
    if mkdir(dir, 0o711)? {
        fs::set_permissions(dir, Permissions::from_mode(0o711))?;
        lock.sync_all()?;
    }
    if mkdir(home, 0o700)? {
        fs::set_permissions(home, Permissions::from_mode(0o700))?;
        chown(home, Some(id), Some(id))?;
    }
    let m = fs::symlink_metadata(home)?;
    ensure!(
        m.is_dir() && m.uid() == id && m.gid() == id && m.mode() & 0o7777 == 0o700,
        "unsafe compartment home"
    );
    Ok(())
}

fn trusted(path: &Path, owner: u32) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() && m.uid() == owner && m.mode() & 0o022 == 0,
        "untrusted directory {}",
        path.display()
    );
    Ok(())
}

fn mkdir(path: &Path, mode: u32) -> Result<bool> {
    match fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e.into()),
    }
}

// The root-owned directory name is the durable mapping. Only its `home`
// child belongs to the app. Never infer an identity from app-owned metadata.
fn select_id<'a>(
    base: &Path,
    profile: &str,
    mut used: HashSet<u32>,
    owner: u32,
    runtime: &Path,
    reservations: impl IntoIterator<Item = (&'a str, u32)>,
) -> Result<u32> {
    let mut found = None;
    let mut names = HashSet::new();
    let entries = match fs::symlink_metadata(base) {
        Ok(_) => {
            trusted(base, owner)?;
            Some(fs::read_dir(base)?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    for entry in entries.into_iter().flatten() {
        let entry = entry?;
        let key = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid profile"))?;
        let (id, name) = key.split_once('-').context("invalid compartment mapping")?;
        let number = id.parse::<u32>()?;
        ensure!(number.to_string() == id, "invalid compartment mapping");
        let id = number;
        ensure!(
            IDS.contains(&id) && used.insert(id) && names.insert(name.to_owned()),
            "conflicting compartment identity {id}"
        );
        trusted(&entry.path(), owner)?;
        if name == profile {
            found = Some(id);
        }
    }
    let mut reserved = None;
    for (name, id) in reservations {
        if name == profile {
            ensure!(
                found.is_none_or(|current| current == id),
                "profile UID changed"
            );
            reserved = Some(id);
        } else {
            ensure!(found != Some(id), "profile UID already reserved");
            used.insert(id);
        }
    }
    if let Some(id) = found {
        return Ok(id);
    }
    for id in IDS.filter(|id| reserved.is_none_or(|r| r == *id)) {
        if used.contains(&id) {
            continue;
        }
        match fs::symlink_metadata(runtime.join(id.to_string())) {
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        return Ok(id);
    }
    anyhow::bail!("compartment UID range exhausted")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compartment_launchers_are_distinct_from_impersonators() {
        let args = ["/opt/apps/tool".into()];
        let allowed = launchers();
        for peer in [1000, 150, 2000] {
            assert!(validate("work", &args, peer, &allowed).is_ok());
        }
        assert!(!crate::daemon::privileged_uids().contains(&2000));
        assert!(!mesh::auth::is_admin_or_root(2000));
        for peer in [0, 10000, 19999, u32::MAX] {
            assert!(validate("work", &args, peer, &[Some(peer)]).is_err());
        }
    }

    #[test]
    fn compartment_requests_require_authorized_peer_and_literal_argv() {
        let args = ["/opt/apps/tool".into(), "$(literal value)".into()];
        assert!(validate("work.2-a", &args, 1200, &[Some(1200)]).is_ok());
        for name in ["", ".", "../ui", "a/b", "a@1", "a b", "/root"] {
            assert!(validate(name, &args, 1200, &[Some(1200)]).is_err());
        }
        for (uid, ui) in [
            (1200, None),
            (0, Some(0)),
            (10000, Some(10000)),
            (1201, Some(1200)),
        ] {
            assert!(validate("work", &args, uid, &[ui]).is_err());
        }
        for args in [
            vec![],
            vec!["sh".into()],
            vec!["/bin/sh".into(), "\0".into()],
        ] {
            assert!(validate("work", &args, 1200, &[Some(1200)]).is_err());
        }
    }

    #[test]
    fn missing_home_is_optional_but_other_errors_propagate() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("home");
        let mut used = HashSet::new();
        collect_home_ids(&path, &mut used).unwrap();
        assert!(used.is_empty());
        fs::write(&path, "").unwrap();
        assert!(collect_home_ids(&path, &mut used).is_err());
    }

    #[test]
    fn pending_profiles_share_only_their_own_uid_without_creating_state() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("profiles");
        let owner = unsafe { libc::geteuid() };
        let select = |profile: &str, reservations: &[(&str, u32)]| {
            select_id(
                &base,
                profile,
                HashSet::new(),
                owner,
                tmp.path(),
                reservations.iter().copied(),
            )
        };
        let pending = [("work", 10000)];
        assert_eq!(select("work", &pending).unwrap(), 10000);
        assert_eq!(select("other", &pending).unwrap(), 10001);
        assert_eq!(select("other", &[]).unwrap(), 10000);
        assert!(!base.exists());
        fs::create_dir_all(base.join("10000-work")).unwrap();
        assert_eq!(select("other", &pending).unwrap(), 10001);
        assert!(select("work", &[("work", 10001)]).is_err());
        assert!(select("other", &[("other", 10000)]).is_err());
    }

    #[test]
    fn compartment_ids_persist_skip_collisions_and_reject_invalid_state() {
        let base = tempfile::tempdir().unwrap();
        let run = tempfile::tempdir().unwrap();
        let owner = unsafe { libc::geteuid() };
        fs::create_dir(run.path().join("10001")).unwrap();
        let get = |profile: &str| {
            let id = select_id(
                base.path(),
                profile,
                HashSet::from([10000]),
                owner,
                run.path(),
                [],
            )?;
            mkdir(&base.path().join(format!("{id}-{profile}")), 0o711)?;
            Ok::<_, anyhow::Error>(id)
        };
        let work = get("work").unwrap();
        assert_eq!(work, 10002);
        assert_eq!(get("personal").unwrap(), 10003);
        fs::create_dir(run.path().join("10002")).unwrap();
        assert_eq!(get("work").unwrap(), work);
        for bad in [
            "0-root",
            "1000-system",
            "20000-max",
            "10003-other",
            "10004-work",
        ] {
            let path = base.path().join(bad);
            fs::create_dir(&path).unwrap();
            assert!(get("work").is_err());
            fs::remove_dir(path).unwrap();
        }
        std::os::unix::fs::symlink(run.path(), base.path().join("10004-evil")).unwrap();
        assert!(get("evil").is_err());
    }
}
