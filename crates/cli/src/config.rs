//! Where `ortam` keeps its settings: `config.toml` with the API address and the path of the
//! key file, and the API key alone in a file only its owner can read.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const ENV_API_URL: &str = "ORTAM_API_URL";
pub const ENV_KEY_FILE: &str = "ORTAM_API_KEY_FILE";
pub const ENV_CA_CERT: &str = "ORTAM_CA_CERT";

/// An API key is about 90 bytes; anything much larger is not one.
const MAX_KEY_BYTES: u64 = 4096;

/// Reads an environment variable; unset and empty are the same.
pub type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

pub fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

pub fn home_dir(env: Env) -> Result<PathBuf> {
    env("HOME").map(PathBuf::from).context("HOME is not set")
}

/// `$XDG_CONFIG_HOME/ortam`, or `~/.config/ortam` when that is not set. The same on every
/// platform.
pub fn config_dir(env: Env) -> Result<PathBuf> {
    match env("XDG_CONFIG_HOME") {
        Some(base) => Ok(PathBuf::from(base).join("ortam")),
        None => Ok(home_dir(env)?.join(".config").join("ortam")),
    }
}

/// `config.toml`. It never holds the key.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ConfigFile {
    pub api_url: Option<String>,
    pub key_file: Option<PathBuf>,
    /// Whether `ortam login` wrote `key_file` itself (the key was typed or piped). Only such
    /// a file is removed by a later login; a key file the user gave is theirs.
    #[serde(default)]
    pub key_file_written_by_login: bool,
    /// A CA certificate (PEM) to trust for the API, for a private CA.
    pub ca_cert: Option<PathBuf>,
    /// `operator` or `org`, as the API reported it at login. Only decides which commands the
    /// help lists; the API decides what a key may do.
    pub key_kind: Option<String>,
}

impl ConfigFile {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join("config.toml")
    }

    /// The file's contents, or the defaults when there is no file.
    pub fn load(dir: &Path) -> Result<Self> {
        let path = Self::path(dir);
        match std::fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text).with_context(|| format!("parse {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(anyhow!("read {}: {e}", path.display())),
        }
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        write_private(&Self::path(dir), toml::to_string(self)?.as_bytes())
    }
}

/// What a command needs to call the API.
#[derive(Debug, PartialEq)]
pub struct Settings {
    pub api_url: String,
    pub key_file: PathBuf,
    pub ca_cert: Option<PathBuf>,
}

impl Settings {
    /// The environment wins over the file, one setting at a time.
    pub fn resolve(file: &ConfigFile, env: Env) -> Result<Self> {
        let not_set_up = "not logged in: run `ortam login --url <API URL>`, or set ORTAM_API_URL and ORTAM_API_KEY_FILE";
        Ok(Self {
            api_url: env(ENV_API_URL)
                .or_else(|| file.api_url.clone())
                .context(not_set_up)?,
            key_file: env(ENV_KEY_FILE)
                .map(PathBuf::from)
                .or_else(|| file.key_file.clone())
                .context(not_set_up)?,
            ca_cert: env(ENV_CA_CERT)
                .map(PathBuf::from)
                .or_else(|| file.ca_cert.clone()),
        })
    }
}

/// Reads the API key. The file must be a regular file owned by the caller and readable by
/// nobody else; a symlink is followed, and the file it names is the one checked. The checks
/// run on the opened file, so it cannot be swapped between the check and the read.
pub fn read_key(path: &Path) -> Result<Zeroizing<String>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| anyhow!("open the API key file {}: {e}", path.display()))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("the API key file {} is not a regular file", path.display());
    }
    let my_uid = unsafe { libc::geteuid() };
    if meta.uid() != my_uid {
        bail!(
            "the API key file {} belongs to another user",
            path.display()
        );
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        bail!(
            "the API key file {} can be read by other users (mode {mode:04o}); run `chmod 600 {}`",
            path.display(),
            path.display()
        );
    }
    if meta.len() > MAX_KEY_BYTES {
        bail!(
            "the API key file {} is too large to be an API key",
            path.display()
        );
    }
    let mut raw = Zeroizing::new(String::new());
    file.read_to_string(&mut raw)
        .map_err(|_| anyhow!("the API key file {} is not text", path.display()))?;
    parse_key(&raw).with_context(|| format!("the API key file {}", path.display()))
}

/// A key as typed or piped: surrounding whitespace removed, and it must have the shape
/// `ortam_<id>_<secret>`. The error never repeats the input.
pub fn parse_key(raw: &str) -> Result<Zeroizing<String>> {
    let key = raw.trim();
    key_id(key)
        .context("that is not an Ortam API key (it should look like ortam_<id>_<secret>)")?;
    Ok(Zeroizing::new(key.to_owned()))
}

/// The public id inside a key. Not a secret: the API lists it.
pub fn key_id(key: &str) -> Option<&str> {
    let (id, secret) = key.strip_prefix("ortam_")?.split_once('_')?;
    let plain = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    (plain(id) && plain(secret)).then_some(id)
}

/// Held by `ortam login` while it replaces the key file and the config file, so two logins
/// at once cannot leave the config naming a key file the other one removed.
pub fn lock(dir: &Path) -> Result<std::fs::File> {
    create_private_dir(dir)?;
    let path = dir.join("lock");
    let file =
        std::fs::File::create(&path).with_context(|| format!("create {}", path.display()))?;
    file.lock()
        .with_context(|| format!("lock {}", path.display()))?;
    Ok(file)
}

/// Creates a directory only its owner can enter, with its parents.
pub fn create_private_dir(dir: &Path) -> Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("create {}", dir.display()))
}

/// Writes a file only its owner can read (mode `0600`), in a directory only its owner can
/// enter, replacing what is there in one step.
pub fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    create_private_dir(path.parent().context("a file path")?)?;
    write_atomic(path, contents, 0o600)
}

/// Writes a file with `mode`, replacing what is there in one step: a reader sees the old file
/// or the new one, and a failure leaves the old one.
pub fn write_atomic(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    let dir = path.parent().context("a file path")?;
    let name = path.file_name().context("a file path")?.to_string_lossy();
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let written = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        // The mode asked for, whatever the umask took off it.
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
        file.write_all(contents)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.with_context(|| format!("write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    const KEY: &str = "ortam_0123456789abcdef_c2VjcmV0c2VjcmV0c2VjcmV0";

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn the_key_file_is_written_private_and_read_only_while_private() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ortam").join("api-key");
        write_private(&file, format!("{KEY}\n").as_bytes()).unwrap();
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(file.parent().unwrap()), 0o700);
        assert_eq!(read_key(&file).unwrap().as_str(), KEY);

        chmod(&file, 0o400);
        assert_eq!(read_key(&file).unwrap().as_str(), KEY);
        for loose in [0o640, 0o604, 0o660, 0o644, 0o610, 0o601] {
            chmod(&file, loose);
            let refused = read_key(&file).unwrap_err().to_string();
            assert!(refused.contains("chmod 600"), "mode {loose:o}: {refused}");
            assert!(!refused.contains("c2Vjcm"), "the error repeats the key");
        }
        chmod(&file, 0o600);

        // A symlink is followed; what it names has to pass the same checks.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(read_key(&link).unwrap().as_str(), KEY);
        chmod(&file, 0o644);
        assert!(
            read_key(&link)
                .unwrap_err()
                .to_string()
                .contains("chmod 600")
        );
        chmod(&file, 0o600);
        assert!(read_key(dir.path()).is_err(), "directory");
        assert!(read_key(&dir.path().join("missing")).is_err());

        // Replacing keeps the mode and leaves no temporary file.
        write_private(&file, b"ortam_ff_gg").unwrap();
        assert_eq!(mode(&file), 0o600);
        assert_eq!(read_key(&file).unwrap().as_str(), "ortam_ff_gg");
        assert_eq!(
            std::fs::read_dir(file.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[test]
    fn a_key_needs_its_shape_and_errors_never_repeat_it() {
        assert_eq!(parse_key(&format!("  {KEY}\n")).unwrap().as_str(), KEY);
        assert_eq!(key_id(KEY), Some("0123456789abcdef"));
        for bad in [
            "",
            "ortam_",
            "ortam_id",
            "ortam_id_",
            "other_id_S3CR3T",
            "ortam_id_S3 CR3T",
            "ortam__S3CR3T",
            "S3CR3T",
        ] {
            let refused = format!("{:#}", parse_key(bad).unwrap_err());
            assert!(
                refused.contains("not an Ortam API key"),
                "{bad:?}: {refused}"
            );
            assert!(!refused.contains("S3"), "{bad:?} repeated in: {refused}");
        }
    }

    #[test]
    fn the_environment_overrides_the_file_one_setting_at_a_time() {
        let file = ConfigFile {
            api_url: Some("https://file.example".into()),
            key_file: Some("/file/key".into()),
            ..Default::default()
        };
        let none = |_: &str| None;
        assert_eq!(
            Settings::resolve(&file, &none).unwrap(),
            Settings {
                api_url: "https://file.example".into(),
                key_file: "/file/key".into(),
                ca_cert: None
            }
        );
        let env = |name: &str| match name {
            ENV_API_URL => Some("https://env.example".to_owned()),
            ENV_CA_CERT => Some("/env/ca.pem".to_owned()),
            _ => None,
        };
        assert_eq!(
            Settings::resolve(&file, &env).unwrap(),
            Settings {
                api_url: "https://env.example".into(),
                key_file: "/file/key".into(),
                ca_cert: Some("/env/ca.pem".into()),
            }
        );
        let refused = Settings::resolve(&ConfigFile::default(), &none)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("ortam login"), "{refused}");
    }

    #[test]
    fn the_config_directory_follows_xdg_and_the_file_round_trips() {
        let home = |name: &str| (name == "HOME").then(|| "/home/u".to_owned());
        assert_eq!(
            config_dir(&home).unwrap(),
            PathBuf::from("/home/u/.config/ortam")
        );
        let xdg = |name: &str| match name {
            "XDG_CONFIG_HOME" => Some("/x".to_owned()),
            "HOME" => Some("/home/u".to_owned()),
            _ => None,
        };
        assert_eq!(config_dir(&xdg).unwrap(), PathBuf::from("/x/ortam"));

        let dir = tempfile::tempdir().unwrap();
        assert_eq!(ConfigFile::load(dir.path()).unwrap(), ConfigFile::default());
        let config = ConfigFile {
            api_url: Some("https://ortam.example".into()),
            key_file: Some(dir.path().join("api-key")),
            key_file_written_by_login: true,
            ca_cert: Some("/etc/ca.pem".into()),
            key_kind: Some("operator".into()),
        };
        config.save(dir.path()).unwrap();
        assert_eq!(ConfigFile::load(dir.path()).unwrap(), config);
        assert_eq!(mode(&ConfigFile::path(dir.path())), 0o600);
    }
}
