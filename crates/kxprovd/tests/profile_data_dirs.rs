//! Each profile has its own data directory. A setup where two of them are one directory
//! is refused when the config is loaded, and no daemon starts on it.

use kxprov_api::Profile;
use kxprovd::config::{profile_data_dir, Config, ConfigError};
use kxprovd::Daemon;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

const EVERY_PROFILE: [Profile; 3] = [Profile::Sim, Profile::Test, Profile::Prod];

struct Etc {
    dir: tempfile::TempDir,
}

impl Etc {
    fn new() -> Result<Self, TestError> {
        let etc = Self {
            dir: tempfile::tempdir()?,
        };
        std::fs::write(etc.password(), "s3ntinel-PW\n")?;
        std::fs::set_permissions(etc.password(), std::fs::Permissions::from_mode(0o600))?;
        std::fs::create_dir(etc.root())?;
        Ok(etc)
    }

    fn password(&self) -> PathBuf {
        self.dir.path().join("password")
    }

    fn root(&self) -> PathBuf {
        self.dir.path().join("root")
    }

    /// Where `profile` keeps its data under this fixture's provision root.
    fn data_dir_of(&self, profile: Profile) -> PathBuf {
        profile_data_dir(self.root(), profile)
    }

    /// Writes a config for a daemon on `profile` whose provision root is this fixture's.
    /// With `moved_to`, the config also names that directory as `data_dir`, which takes
    /// the provision root's place.
    fn config(&self, profile: Profile, moved_to: Option<&Path>) -> Result<PathBuf, TestError> {
        let admin_uid = nix::unistd::getuid().as_raw();
        let mut config = serde_json::json!({
            "profile": profile,
            "password_path": self.password(),
            "provision_root": self.root(),
            "gateway_uid": admin_uid.wrapping_add(1),
            "admin_uid": admin_uid,
            "transport": "sim",
        });
        if let Some(moved_to) = moved_to {
            config["data_dir"] = serde_json::json!(moved_to);
        }
        let path = self.dir.path().join("kxprovd.json");
        std::fs::write(&path, serde_json::to_vec(&config)?)?;
        Ok(path)
    }
}

/// What loading the config says, and what checking it says: they have to agree.
fn loaded(config: &Path) -> Result<(), ConfigError> {
    let load = Config::load_from_etc(config).map(|_| ());
    let check = Config::check_etc(config).map(|_| ());
    assert_eq!(
        load.as_ref().map_err(ToString::to_string),
        check.as_ref().map_err(ToString::to_string),
        "the check and the load disagree"
    );
    load
}

fn refused_as_shared(outcome: &Result<(), ConfigError>, by: [Profile; 2], at: &Path) -> bool {
    matches!(
        outcome,
        Err(ConfigError::SharedDataDir { first, second, dir })
            if [*first, *second] == by && dir == at
    )
}

#[test]
fn a_profile_whose_data_directory_is_a_link_to_anothers_is_refused_on_every_profile() -> TestResult
{
    let pairs = [
        (Profile::Prod, Profile::Test, [Profile::Test, Profile::Prod]),
        (Profile::Test, Profile::Prod, [Profile::Test, Profile::Prod]),
        (Profile::Prod, Profile::Sim, [Profile::Sim, Profile::Prod]),
        (Profile::Sim, Profile::Test, [Profile::Sim, Profile::Test]),
    ];
    for (a_link, to, named) in pairs {
        let etc = Etc::new()?;
        for with_its_own in EVERY_PROFILE {
            if with_its_own != a_link {
                std::fs::create_dir(etc.data_dir_of(with_its_own))?;
            }
        }
        symlink(etc.data_dir_of(to), etc.data_dir_of(a_link))?;
        let the_one_directory = etc.data_dir_of(to).canonicalize()?;
        for started_on in EVERY_PROFILE {
            let outcome = loaded(&etc.config(started_on, None)?);
            assert!(
                refused_as_shared(&outcome, named, &the_one_directory),
                "{a_link:?} -> {to:?}, started on {started_on:?}: {outcome:?}"
            );
        }
        let message = loaded(&etc.config(Profile::Prod, None)?)
            .err()
            .ok_or("it loaded")?
            .to_string();
        for profile in named {
            let name = kxprov_api::profile_dir_name(profile);
            assert!(message.contains(name), "{message}");
        }
        assert!(message.contains("same data directory"), "{message}");
    }
    Ok(())
}

#[test]
fn a_link_is_followed_however_it_is_written_and_however_many_there_are() -> TestResult {
    let etc = Etc::new()?;
    std::fs::create_dir(etc.data_dir_of(Profile::Test))?;
    symlink("test", etc.data_dir_of(Profile::Prod))?;
    let by_a_relative_link = loaded(&etc.config(Profile::Prod, None)?);
    assert!(
        refused_as_shared(
            &by_a_relative_link,
            [Profile::Test, Profile::Prod],
            &etc.data_dir_of(Profile::Test).canonicalize()?
        ),
        "{by_a_relative_link:?}"
    );

    let etc = Etc::new()?;
    let shared = etc.dir.path().join("shared");
    std::fs::create_dir(&shared)?;
    let through = etc.dir.path().join("through");
    symlink(&shared, &through)?;
    symlink(&through, etc.data_dir_of(Profile::Prod))?;
    symlink(&shared, etc.data_dir_of(Profile::Test))?;
    let both_lead_to_a_third = loaded(&etc.config(Profile::Test, None)?);
    assert!(
        refused_as_shared(
            &both_lead_to_a_third,
            [Profile::Test, Profile::Prod],
            &shared.canonicalize()?
        ),
        "{both_lead_to_a_third:?}"
    );
    Ok(())
}

#[test]
fn the_data_dir_a_config_names_is_the_root_that_is_looked_at() -> TestResult {
    let etc = Etc::new()?;
    let moved_to = etc.dir.path().join("moved");
    std::fs::create_dir(&moved_to)?;
    std::fs::create_dir(profile_data_dir(&moved_to, Profile::Test))?;
    symlink(
        profile_data_dir(&moved_to, Profile::Test),
        profile_data_dir(&moved_to, Profile::Prod),
    )?;
    let shared_under_the_one_named = loaded(&etc.config(Profile::Prod, Some(&moved_to))?);
    assert!(
        refused_as_shared(
            &shared_under_the_one_named,
            [Profile::Test, Profile::Prod],
            &profile_data_dir(&moved_to, Profile::Test).canonicalize()?
        ),
        "{shared_under_the_one_named:?}"
    );
    let under_the_provision_root = loaded(&etc.config(Profile::Prod, None)?);
    assert!(
        under_the_provision_root.is_ok(),
        "{under_the_provision_root:?}"
    );

    let etc = Etc::new()?;
    std::fs::create_dir(etc.data_dir_of(Profile::Test))?;
    symlink(
        etc.data_dir_of(Profile::Test),
        etc.data_dir_of(Profile::Prod),
    )?;
    let clean = etc.dir.path().join("clean");
    std::fs::create_dir(&clean)?;
    let named_away_from_the_shared_one = loaded(&etc.config(Profile::Prod, Some(&clean))?);
    assert!(
        named_away_from_the_shared_one.is_ok(),
        "the provision root is not used once a data_dir is named: \
         {named_away_from_the_shared_one:?}"
    );
    Ok(())
}

#[test]
fn a_data_directory_that_is_a_link_to_nothing_is_refused_by_name() -> TestResult {
    for a_link in EVERY_PROFILE {
        let etc = Etc::new()?;
        symlink(etc.dir.path().join("not-there"), etc.data_dir_of(a_link))?;
        for started_on in EVERY_PROFILE {
            let outcome = loaded(&etc.config(started_on, None)?);
            assert!(
                matches!(
                    &outcome,
                    Err(ConfigError::DataDirUnresolved { profile, dir, source })
                        if *profile == a_link
                            && *dir == etc.data_dir_of(a_link)
                            && source.kind() == std::io::ErrorKind::NotFound
                ),
                "{a_link:?}, started on {started_on:?}: {outcome:?}"
            );
        }
    }

    let etc = Etc::new()?;
    symlink(
        etc.data_dir_of(Profile::Prod),
        etc.data_dir_of(Profile::Prod),
    )?;
    let leads_back_to_itself = loaded(&etc.config(Profile::Prod, None)?);
    assert!(
        matches!(
            &leads_back_to_itself,
            Err(ConfigError::DataDirUnresolved {
                profile: Profile::Prod,
                ..
            })
        ),
        "{leads_back_to_itself:?}"
    );
    Ok(())
}

#[test]
fn profiles_with_data_directories_of_their_own_load_whether_or_not_they_are_there_yet() -> TestResult
{
    let etc = Etc::new()?;
    for started_on in EVERY_PROFILE {
        let none_made_yet = loaded(&etc.config(started_on, None)?);
        assert!(none_made_yet.is_ok(), "{started_on:?}: {none_made_yet:?}");
    }
    assert!(
        std::fs::read_dir(etc.root())?.next().is_none(),
        "loading a config makes no directory"
    );

    let nothing_at_the_root = Etc::new()?;
    std::fs::remove_dir(nothing_at_the_root.root())?;
    let with_no_root_yet = loaded(&nothing_at_the_root.config(Profile::Prod, None)?);
    assert!(with_no_root_yet.is_ok(), "{with_no_root_yet:?}");

    for made in EVERY_PROFILE {
        std::fs::create_dir(etc.data_dir_of(made))?;
        for started_on in EVERY_PROFILE {
            let outcome = loaded(&etc.config(started_on, None)?);
            assert!(
                outcome.is_ok(),
                "up to {made:?}, on {started_on:?}: {outcome:?}"
            );
        }
    }

    let etc = Etc::new()?;
    let elsewhere = etc.dir.path().join("prod-kept-elsewhere");
    std::fs::create_dir(&elsewhere)?;
    symlink(&elsewhere, etc.data_dir_of(Profile::Prod))?;
    std::fs::create_dir(etc.data_dir_of(Profile::Test))?;
    let a_link_to_a_directory_of_its_own = loaded(&etc.config(Profile::Prod, None)?);
    assert!(
        a_link_to_a_directory_of_its_own.is_ok(),
        "{a_link_to_a_directory_of_its_own:?}"
    );
    Ok(())
}

#[test]
fn no_daemon_starts_where_two_profiles_have_one_data_directory() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().to_path_buf();
    let uid = nix::unistd::getuid().as_raw();
    let config = Config::sim_test(root.clone(), root.join("kxprovd.sock"), uid);
    assert!(config.validate().is_ok());
    std::fs::create_dir(profile_data_dir(&root, Profile::Sim))?;
    symlink(
        profile_data_dir(&root, Profile::Sim),
        profile_data_dir(&root, Profile::Prod),
    )?;
    assert!(
        matches!(
            config.validate(),
            Err(ConfigError::SharedDataDir {
                first: Profile::Sim,
                second: Profile::Prod,
                ..
            })
        ),
        "{:?}",
        config.validate()
    );

    let Err(refused) = Daemon::start(config.clone()) else {
        return Err("a daemon started".into());
    };
    assert!(
        refused.to_string().contains("same data directory"),
        "{refused}"
    );
    assert!(
        std::fs::read_dir(&config.data_dir)?.next().is_none(),
        "a start that is refused makes nothing in the data directory"
    );
    assert!(!config.socket_path.exists());
    Ok(())
}

/// Where `profile` keeps its backups under this fixture's provision root.
fn backups_dir_of(etc: &Etc, profile: Profile) -> PathBuf {
    etc.data_dir_of(profile)
        .join(kxprovd::config::BACKUPS_DIR_NAME)
}

#[test]
fn a_profile_whose_backups_directory_is_a_link_to_anothers_is_refused_on_every_profile(
) -> TestResult {
    let pairs = [
        (Profile::Prod, Profile::Test, [Profile::Test, Profile::Prod]),
        (Profile::Test, Profile::Prod, [Profile::Test, Profile::Prod]),
        (Profile::Prod, Profile::Sim, [Profile::Sim, Profile::Prod]),
        (Profile::Sim, Profile::Test, [Profile::Sim, Profile::Test]),
    ];
    for (a_link, to, named) in pairs {
        let etc = Etc::new()?;
        for profile in EVERY_PROFILE {
            std::fs::create_dir(etc.data_dir_of(profile))?;
            if profile != a_link {
                std::fs::create_dir(backups_dir_of(&etc, profile))?;
            }
        }
        symlink(backups_dir_of(&etc, to), backups_dir_of(&etc, a_link))?;
        let the_one_directory = backups_dir_of(&etc, to).canonicalize()?;
        for started_on in EVERY_PROFILE {
            let outcome = loaded(&etc.config(started_on, None)?);
            assert!(
                matches!(
                    &outcome,
                    Err(ConfigError::SharedBackupsDir { first, second, dir })
                        if [*first, *second] == named && *dir == the_one_directory
                ),
                "{a_link:?} -> {to:?}, started on {started_on:?}: {outcome:?}"
            );
        }
        let message = loaded(&etc.config(Profile::Prod, None)?)
            .err()
            .ok_or("it loaded")?
            .to_string();
        for profile in named {
            let name = kxprov_api::profile_dir_name(profile);
            assert!(message.contains(name), "{message}");
        }
        assert!(message.contains("same backups directory"), "{message}");
    }
    Ok(())
}

#[test]
fn a_backups_directory_that_is_a_link_to_a_place_of_its_own_loads() -> TestResult {
    let etc = Etc::new()?;
    let another_disk = etc.dir.path().join("another-disk");
    std::fs::create_dir(&another_disk)?;
    for profile in EVERY_PROFILE {
        std::fs::create_dir(etc.data_dir_of(profile))?;
        let its_own = another_disk.join(kxprov_api::profile_dir_name(profile));
        std::fs::create_dir(&its_own)?;
        symlink(&its_own, backups_dir_of(&etc, profile))?;
    }
    for started_on in EVERY_PROFILE {
        let outcome = loaded(&etc.config(started_on, None)?);
        assert!(outcome.is_ok(), "started on {started_on:?}: {outcome:?}");
    }

    let etc = Etc::new()?;
    for profile in EVERY_PROFILE {
        std::fs::create_dir(etc.data_dir_of(profile))?;
    }
    std::fs::create_dir(backups_dir_of(&etc, Profile::Prod))?;
    let with_one_made_and_two_yet_to_be = loaded(&etc.config(Profile::Prod, None)?);
    assert!(
        with_one_made_and_two_yet_to_be.is_ok(),
        "{with_one_made_and_two_yet_to_be:?}"
    );
    Ok(())
}

#[test]
fn a_backups_directory_is_compared_with_the_other_backups_directories_and_not_with_the_data_ones(
) -> TestResult {
    for (a_link, to) in [
        (Profile::Prod, Profile::Test),
        (Profile::Test, Profile::Prod),
        (Profile::Sim, Profile::Prod),
        (Profile::Prod, Profile::Sim),
    ] {
        let etc = Etc::new()?;
        for profile in EVERY_PROFILE {
            std::fs::create_dir(etc.data_dir_of(profile))?;
            if profile != a_link {
                std::fs::create_dir(backups_dir_of(&etc, profile))?;
            }
        }
        symlink(etc.data_dir_of(to), backups_dir_of(&etc, a_link))?;
        for started_on in EVERY_PROFILE {
            let outcome = loaded(&etc.config(started_on, None)?);
            assert!(
                outcome.is_ok(),
                "{a_link:?}'s backups lead to {to:?}'s data directory, which is no profile's \
                 backups directory; started on {started_on:?}: {outcome:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_backups_directory_that_is_a_link_to_nothing_is_refused_by_name() -> TestResult {
    for a_link in EVERY_PROFILE {
        let etc = Etc::new()?;
        for profile in EVERY_PROFILE {
            std::fs::create_dir(etc.data_dir_of(profile))?;
        }
        symlink(
            etc.dir.path().join("not-there"),
            backups_dir_of(&etc, a_link),
        )?;
        for started_on in EVERY_PROFILE {
            let outcome = loaded(&etc.config(started_on, None)?);
            assert!(
                matches!(
                    &outcome,
                    Err(ConfigError::BackupsDirUnresolved { profile, dir, source })
                        if *profile == a_link
                            && *dir == backups_dir_of(&etc, a_link)
                            && source.kind() == std::io::ErrorKind::NotFound
                ),
                "{a_link:?}, started on {started_on:?}: {outcome:?}"
            );
        }
        let message = loaded(&etc.config(a_link, None)?)
            .err()
            .ok_or("it loaded")?
            .to_string();
        assert!(
            message.contains("backups directory")
                && message.contains(kxprov_api::profile_dir_name(a_link)),
            "{message}"
        );
    }
    Ok(())
}

#[test]
fn no_daemon_starts_where_two_profiles_have_one_backups_directory() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().to_path_buf();
    let uid = nix::unistd::getuid().as_raw();
    let config = Config::sim_test(root.clone(), root.join("kxprovd.sock"), uid);
    let backups_of =
        |profile| profile_data_dir(&root, profile).join(kxprovd::config::BACKUPS_DIR_NAME);
    for profile in [Profile::Sim, Profile::Prod] {
        std::fs::create_dir_all(profile_data_dir(&root, profile))?;
    }
    std::fs::create_dir(backups_of(Profile::Prod))?;
    assert!(config.validate().is_ok());
    symlink(backups_of(Profile::Prod), backups_of(Profile::Sim))?;
    assert!(
        matches!(
            config.validate(),
            Err(ConfigError::SharedBackupsDir {
                first: Profile::Sim,
                second: Profile::Prod,
                ..
            })
        ),
        "{:?}",
        config.validate()
    );

    let Err(refused) = Daemon::start(config.clone()) else {
        return Err("a daemon started".into());
    };
    assert!(
        refused.to_string().contains("same backups directory"),
        "{refused}"
    );
    let made: Vec<_> = std::fs::read_dir(&config.data_dir)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        made,
        [std::ffi::OsString::from(kxprovd::config::BACKUPS_DIR_NAME)],
        "a start that is refused makes nothing in the data directory"
    );
    assert!(!config.socket_path.exists());
    Ok(())
}
