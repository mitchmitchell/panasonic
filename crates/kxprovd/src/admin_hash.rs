//! The hash of the web login password, which the password of a `step_up` is checked
//! against.
//!
//! There is one such file, and the gateway checks a login against it. The daemon only
//! reads it: it never writes it and keeps no copy, so the two cannot come to disagree.
//! It is read anew for every check and nothing of it is kept between two, so a
//! password that was changed is the password from the next check on.
//!
//! The file is taken only as the daemon's own kind of secret: a regular file that is
//! no link, owned by the user the daemon runs as (root, where it is deployed), that no
//! one else can write and that at most the gateway's group can read. What it is is
//! asked of the open file that was read, and not of the path.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use argon2::password_hash::{PasswordHash, PasswordVerifier};
use argon2::Argon2;
use kxprov_api::bounded_read::{read_regular_file_not_a_link_with_metadata, ReadRefused};

/// The most that is read of the file. A PHC string of argon2id is a few hundred bytes.
pub const ADMIN_HASH_READ_LIMIT: usize = 4096;

/// The group the gateway runs under. Where the file can be read by its group, this is
/// the one group, besides root's, that it may be.
pub const GATEWAY_GROUP: &str = "kxprov-gw";

/// Why there is no hash to check a password against. None of these is a wrong
/// password, and none holds anything that was in the file.
#[derive(Debug)]
#[non_exhaustive]
pub enum NoAdminHash {
    /// The file is not there, is a link, is no regular file, is too long or was not
    /// read.
    Unread(ReadRefused),
    /// It belongs to a user that is not the one the daemon runs as.
    NotOwned { uid: u32 },
    /// Its mode is neither `0600` nor `0640`: someone who should not can read it, or
    /// someone besides its owner can write it.
    Mode { mode: u32 },
    /// Its group can read it, and that group is neither root's nor the gateway's.
    Group { gid: u32 },
    /// It is empty, or holds only white space.
    Empty,
    /// What it holds is not text, is not a hash in the PHC string format, or is a hash
    /// of another algorithm than argon2id. A hash that no password could be right for
    /// is no hash, so that every password is not counted as a wrong one.
    NotAHash,
}

impl std::fmt::Display for NoAdminHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unread(refused) => write!(f, "the file was not read: {refused}"),
            Self::NotOwned { uid } => write!(
                f,
                "the file belongs to uid {uid}, not to the user the daemon runs as"
            ),
            Self::Mode { mode } => write!(f, "the file's mode is {mode:04o}, not 0600 or 0640"),
            Self::Group { gid } => write!(
                f,
                "the file can be read by gid {gid}, which is neither root's group nor \
                 {GATEWAY_GROUP}"
            ),
            Self::Empty => write!(f, "the file is empty"),
            Self::NotAHash => write!(f, "the file does not hold an argon2id password hash"),
        }
    }
}

impl std::error::Error for NoAdminHash {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unread(refused) => Some(refused),
            Self::NotOwned { .. }
            | Self::Mode { .. }
            | Self::Group { .. }
            | Self::Empty
            | Self::NotAHash => None,
        }
    }
}

/// Whose a file is and who may do what with it, as its open file says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Held {
    uid: u32,
    gid: u32,
    /// The permission bits, with the set-id and sticky bits.
    mode: u32,
}

/// Whether a file that is `held` so may be read as the hash, by a daemon that runs as
/// `daemon_uid` on a host where the gateway's group is `gateway_gid`, if it has one.
///
/// It must be the daemon's own. Its mode must be exactly `0600` or `0640`, which leaves
/// no one else able to write it and no one outside its group able to read it. With
/// `0640` the group reads it, so the group must be root's or the gateway's. With `0600`
/// the group can do nothing with it and is not asked.
fn acceptable(held: Held, daemon_uid: u32, gateway_gid: Option<u32>) -> Result<(), NoAdminHash> {
    if held.uid != daemon_uid {
        return Err(NoAdminHash::NotOwned { uid: held.uid });
    }
    match held.mode {
        0o600 => Ok(()),
        0o640 if held.gid == 0 || Some(held.gid) == gateway_gid => Ok(()),
        0o640 => Err(NoAdminHash::Group { gid: held.gid }),
        mode => Err(NoAdminHash::Mode { mode }),
    }
}

/// The gid of the gateway's group on this host, or `None` where there is no such group
/// or the groups could not be asked. With `None` only root's group may read the file.
fn gateway_gid() -> Option<u32> {
    nix::unistd::Group::from_name(GATEWAY_GROUP)
        .ok()
        .flatten()
        .map(|group| group.gid.as_raw())
}

/// The hash of the web login password, as it was in the file when it was read.
///
/// It is a secret: whoever holds it can try passwords against it without asking the
/// daemon. It is not printed, by `Debug` either.
pub struct AdminHash(String);

impl std::fmt::Debug for AdminHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdminHash(..)")
    }
}

impl AdminHash {
    /// Reads the hash from `path`, as it is now.
    ///
    /// # Errors
    ///
    /// [`NoAdminHash`] with why there is none. The caller answers that the step-up is
    /// not available, and does not count it as a password that was wrong.
    pub fn read(path: &Path) -> Result<Self, NoAdminHash> {
        Self::read_as(path, nix::unistd::geteuid().as_raw(), gateway_gid())
    }

    fn read_as(
        path: &Path,
        daemon_uid: u32,
        gateway_gid: Option<u32>,
    ) -> Result<Self, NoAdminHash> {
        let (of_the_open_file, bytes) =
            read_regular_file_not_a_link_with_metadata(path, ADMIN_HASH_READ_LIMIT)
                .map_err(NoAdminHash::Unread)?;
        let held = Held {
            uid: of_the_open_file.uid(),
            gid: of_the_open_file.gid(),
            mode: of_the_open_file.mode() & 0o7777,
        };
        acceptable(held, daemon_uid, gateway_gid)?;
        let text = String::from_utf8(bytes).map_err(|_| NoAdminHash::NotAHash)?;
        let hash = text.trim();
        if hash.is_empty() {
            return Err(NoAdminHash::Empty);
        }
        let is_argon2id =
            PasswordHash::new(hash).is_ok_and(|phc| phc.algorithm == argon2::ARGON2ID_IDENT);
        if !is_argon2id {
            return Err(NoAdminHash::NotAHash);
        }
        Ok(Self(hash.to_owned()))
    }

    /// Whether `password` is the password this is the hash of.
    ///
    /// This does the work of an argon2 hash, with the cost the hash itself names, and
    /// takes as long. It is for a thread that may block, one check at a time.
    pub fn accepts(&self, password: &str) -> bool {
        PasswordHash::new(&self.0).is_ok_and(|hash| {
            Argon2::default()
                .verify_password(password.as_bytes(), &hash)
                .is_ok()
        })
    }

    #[cfg(test)]
    fn phc(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::{acceptable, AdminHash, Held, NoAdminHash, ADMIN_HASH_READ_LIMIT};
    use kxprov_api::bounded_read::ReadRefused;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A hash of the password `correct horse` in the PHC string format, with cheap
    /// parameters. No test here checks a password against it.
    const A_HASH: &str = "$argon2id$v=19$m=16,t=2,p=1$c29tZXNhbHQ$wWKIjRG4Xg8CGT0F3pJcXQ";
    const DAEMON: u32 = 0;
    const GATEWAY: u32 = 990;

    /// The hash of `password`, made as cheaply as argon2id allows.
    fn hash_of(password: &str) -> Result<String, Box<dyn std::error::Error>> {
        use argon2::password_hash::{PasswordHasher, SaltString};
        let cheap = argon2::Params::new(16, 1, 1, None).map_err(|e| e.to_string())?;
        let argon2id =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, cheap);
        let salt = SaltString::encode_b64(b"a salt for tests").map_err(|e| e.to_string())?;
        Ok(argon2id
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| e.to_string())?
            .to_string())
    }

    #[test]
    fn the_hash_accepts_the_password_it_is_of_and_no_other() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = a_file(dir.path(), hash_of("correct horse")?.as_bytes(), 0o600)?;
        let hash = AdminHash::read(&path)?;
        assert!(hash.accepts("correct horse"));
        for wrong in [
            "",
            "correct",
            "correct horse ",
            "Correct horse",
            "correct horse\n",
        ] {
            assert!(!hash.accepts(wrong), "{wrong:?}");
        }

        a_file(dir.path(), hash_of("battery staple")?.as_bytes(), 0o600)?;
        let changed = AdminHash::read(&path)?;
        assert!(changed.accepts("battery staple"));
        assert!(
            !changed.accepts("correct horse"),
            "the password before the file was changed is not the password now"
        );
        Ok(())
    }

    fn held(uid: u32, gid: u32, mode: u32) -> Held {
        Held { uid, gid, mode }
    }

    #[test]
    fn the_daemons_own_file_that_only_it_can_read_or_write_is_taken_whatever_its_group() {
        for gid in [0, GATEWAY, 1000, u32::MAX] {
            assert!(
                acceptable(held(DAEMON, gid, 0o600), DAEMON, Some(GATEWAY)).is_ok(),
                "gid {gid}"
            );
            assert!(acceptable(held(DAEMON, gid, 0o600), DAEMON, None).is_ok());
        }
    }

    #[test]
    fn a_file_its_group_can_read_is_taken_only_for_roots_group_and_the_gateways() {
        assert!(acceptable(held(DAEMON, 0, 0o640), DAEMON, Some(GATEWAY)).is_ok());
        assert!(acceptable(held(DAEMON, GATEWAY, 0o640), DAEMON, Some(GATEWAY)).is_ok());
        assert!(acceptable(held(DAEMON, 0, 0o640), DAEMON, None).is_ok());
        for (gid, gateway) in [(1000, Some(GATEWAY)), (GATEWAY, None), (GATEWAY, Some(991))] {
            let refused = acceptable(held(DAEMON, gid, 0o640), DAEMON, gateway);
            assert!(
                matches!(refused, Err(NoAdminHash::Group { gid: named }) if named == gid),
                "gid {gid}, the gateway's {gateway:?}: {refused:?}"
            );
        }
    }

    #[test]
    fn a_file_of_another_user_is_not_taken_whatever_its_mode() {
        for mode in [0o600, 0o640, 0o400] {
            for (owner, daemon) in [(1000, DAEMON), (DAEMON, 1000), (GATEWAY, DAEMON)] {
                let refused = acceptable(held(owner, 0, mode), daemon, Some(GATEWAY));
                assert!(
                    matches!(refused, Err(NoAdminHash::NotOwned { uid }) if uid == owner),
                    "{owner} for {daemon}, {mode:o}: {refused:?}"
                );
            }
        }
    }

    #[test]
    fn every_mode_but_the_two_is_refused() {
        for mode in 0..=0o7777 {
            let taken = acceptable(held(DAEMON, 0, mode), DAEMON, Some(GATEWAY));
            if mode == 0o600 || mode == 0o640 {
                assert!(taken.is_ok(), "{mode:o}");
            } else {
                assert!(
                    matches!(taken, Err(NoAdminHash::Mode { mode: named }) if named == mode),
                    "{mode:o}: {taken:?}"
                );
            }
        }
    }

    /// The file `hash` in `dir`, made anew with `content` and `mode`. One left by an
    /// earlier call is taken away first: its mode may not let it be written, and only
    /// root writes a file whatever its mode.
    fn a_file(dir: &Path, content: &[u8], mode: u32) -> Result<PathBuf, std::io::Error> {
        let path = dir.join("hash");
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            Ok(()) | Err(_) => {}
        }
        std::fs::write(&path, content)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
        Ok(path)
    }

    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn my_group_of(path: &Path) -> Result<u32, std::io::Error> {
        use std::os::unix::fs::MetadataExt;
        Ok(std::fs::metadata(path)?.gid())
    }

    #[test]
    fn a_hash_is_read_as_it_is_now_without_the_white_space_around_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = a_file(dir.path(), format!("  {A_HASH}\n\n").as_bytes(), 0o600)?;
        assert_eq!(AdminHash::read(&path)?.phc(), A_HASH);

        let another = A_HASH.replace("c29tZXNhbHQ", "b3RoZXJzYWx0");
        a_file(dir.path(), another.as_bytes(), 0o600)?;
        assert_eq!(
            AdminHash::read(&path)?.phc(),
            another,
            "what the file holds at each read, with nothing kept from the read before"
        );
        Ok(())
    }

    #[test]
    fn a_file_its_group_reads_is_taken_when_that_group_is_the_gateways() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = a_file(dir.path(), A_HASH.as_bytes(), 0o640)?;
        let its_group = my_group_of(&path)?;

        let as_the_gateways = AdminHash::read_as(&path, me(), Some(its_group))?;
        assert_eq!(as_the_gateways.phc(), A_HASH);

        if its_group != 0 {
            let refused = AdminHash::read_as(&path, me(), None);
            assert!(
                matches!(refused, Err(NoAdminHash::Group { gid }) if gid == its_group),
                "{refused:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_file_others_can_read_or_write_is_refused_and_so_is_one_of_another_user() -> TestResult {
        let dir = tempfile::tempdir()?;
        for mode in [0o644, 0o660, 0o666, 0o604, 0o602, 0o620, 0o400, 0o700] {
            let path = a_file(dir.path(), A_HASH.as_bytes(), mode)?;
            let refused = AdminHash::read_as(&path, me(), Some(my_group_of(&path)?));
            assert!(
                matches!(refused, Err(NoAdminHash::Mode { mode: named }) if named == mode),
                "{mode:o}: {refused:?}"
            );
        }
        let set_uid = a_file(dir.path(), A_HASH.as_bytes(), 0o4600)?;
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                std::fs::metadata(&set_uid)?.mode() & 0o7777,
                0o4600,
                "the test's file has the set-user-id bit"
            );
        }
        let refused = AdminHash::read(&set_uid);
        assert!(
            matches!(refused, Err(NoAdminHash::Mode { mode: 0o4600 })),
            "a mode is the two it may be with no other bit set: {refused:?}"
        );
        let path = a_file(dir.path(), A_HASH.as_bytes(), 0o600)?;
        let refused = AdminHash::read_as(&path, me().wrapping_add(1), None);
        assert!(
            matches!(refused, Err(NoAdminHash::NotOwned { uid }) if uid == me()),
            "{refused:?}"
        );
        Ok(())
    }

    #[test]
    fn a_link_is_refused_though_the_file_it_leads_to_would_be_taken() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = a_file(dir.path(), A_HASH.as_bytes(), 0o600)?;
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link)?;
        assert!(AdminHash::read(&path).is_ok());

        let refused = AdminHash::read(&link);

        assert!(
            matches!(refused, Err(NoAdminHash::Unread(ReadRefused::NotAFile))),
            "{refused:?}"
        );
        Ok(())
    }

    #[test]
    fn a_file_that_is_not_there_a_directory_and_a_file_too_long_are_not_read() -> TestResult {
        let dir = tempfile::tempdir()?;
        let missing = AdminHash::read(&dir.path().join("none"));
        assert!(
            matches!(
                missing,
                Err(NoAdminHash::Unread(ReadRefused::Unreadable(_)))
            ),
            "{missing:?}"
        );
        let a_directory = AdminHash::read(dir.path());
        assert!(
            matches!(a_directory, Err(NoAdminHash::Unread(ReadRefused::NotAFile))),
            "{a_directory:?}"
        );
        let long = a_file(dir.path(), &vec![b'a'; ADMIN_HASH_READ_LIMIT + 1], 0o600)?;
        let too_long = AdminHash::read(&long);
        assert!(
            matches!(
                too_long,
                Err(NoAdminHash::Unread(ReadRefused::TooLong {
                    limit: ADMIN_HASH_READ_LIMIT
                }))
            ),
            "{too_long:?}"
        );
        Ok(())
    }

    #[test]
    fn a_file_with_nothing_in_it_or_with_no_hash_in_it_gives_none() -> TestResult {
        let dir = tempfile::tempdir()?;
        for nothing in ["", "\n", "  \t\r\n"] {
            let path = a_file(dir.path(), nothing.as_bytes(), 0o600)?;
            let refused = AdminHash::read(&path);
            assert!(
                matches!(refused, Err(NoAdminHash::Empty)),
                "{nothing:?}: {refused:?}"
            );
        }
        let argon2i = A_HASH.replacen("$argon2id$", "$argon2i$", 1);
        let argon2d = A_HASH.replacen("$argon2id$", "$argon2d$", 1);
        let no_hash: [&[u8]; 7] = [
            b"correct horse",
            b"$argon2id$",
            b"\xff\xfe not text",
            b"two lines\nof it",
            b"$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CbdRSCdEBsjjJxD+iCs5E",
            argon2i.as_bytes(),
            argon2d.as_bytes(),
        ];
        assert!(A_HASH.starts_with("$argon2id$"));
        for content in no_hash {
            let path = a_file(dir.path(), content, 0o600)?;
            let refused = AdminHash::read(&path);
            assert!(
                matches!(refused, Err(NoAdminHash::NotAHash)),
                "{content:?}: {refused:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn neither_the_hash_nor_why_there_is_none_prints_what_the_file_held() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = a_file(dir.path(), A_HASH.as_bytes(), 0o600)?;
        let hash = AdminHash::read(&path)?;
        assert_eq!(format!("{hash:?}"), "AdminHash(..)");

        let path = a_file(dir.path(), b"the-secret-that-is-no-hash", 0o600)?;
        let refused = AdminHash::read(&path).err().ok_or("it was taken")?;
        for shown in [format!("{refused}"), format!("{refused:?}")] {
            assert!(!shown.contains("the-secret"), "{shown}");
        }
        let path = a_file(dir.path(), A_HASH.as_bytes(), 0o644)?;
        let refused = AdminHash::read(&path).err().ok_or("it was taken")?;
        for shown in [format!("{refused}"), format!("{refused:?}")] {
            assert!(!shown.contains("argon2"), "{shown}");
        }
        Ok(())
    }

    #[test]
    fn the_daemon_reads_by_default_the_file_the_gateway_checks_a_login_against() {
        assert_eq!(
            crate::config::default_admin_password_hash_file(),
            Path::new(kxprov_api::ADMIN_PASSWORD_HASH)
        );
    }
}
