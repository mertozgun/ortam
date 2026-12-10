//! Finding a Sandbox from what the user typed: its id, or its name within the organization.

use crate::api::Api;
use anyhow::{Result, bail};
use uuid::Uuid;

/// The suffix `ssh-config` gives every Sandbox's host alias. Accepted wherever a name is.
pub const HOST_SUFFIX: &str = ".ortam";

/// A Sandbox the user named. The name is known when it was found by name.
#[derive(Debug, Clone, PartialEq)]
pub struct SandboxRef {
    pub id: Uuid,
    pub name: Option<String>,
}

impl SandboxRef {
    /// What to call it in messages.
    pub fn label(&self) -> String {
        self.name.clone().unwrap_or_else(|| self.id.to_string())
    }
}

#[derive(Debug, PartialEq)]
pub enum Target {
    Id(Uuid),
    Name(String),
}

/// `dev`, `dev.ortam` and an id all name a Sandbox. An id is never looked up as a name.
pub fn parse_target(arg: &str) -> Result<Target> {
    let bare = arg.strip_suffix(HOST_SUFFIX).unwrap_or(arg);
    if bare.is_empty() {
        bail!("name the Sandbox by its name or its id; '{arg}' is neither");
    }
    Ok(match Uuid::parse_str(bare) {
        Ok(id) => Target::Id(id),
        Err(_) => Target::Name(bare.to_owned()),
    })
}

/// A name a Sandbox can have: usable as a host name (`<name>.ortam`), and never mistaken for
/// an id. The API has the same rule.
pub fn check_new_name(name: &str) -> Result<()> {
    let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let bytes = name.as_bytes();
    let ok = (1..=63).contains(&bytes.len())
        && edge(bytes[0])
        && edge(bytes[bytes.len() - 1])
        && bytes.iter().all(|&b| edge(b) || b == b'-');
    if !ok {
        bail!(
            "'{name}' cannot be a Sandbox name: use 1-63 lower-case letters, digits and '-', starting and ending with a letter or digit"
        );
    }
    if Uuid::parse_str(name).is_ok() {
        bail!("'{name}' cannot be a Sandbox name: it reads as an id");
    }
    Ok(())
}

/// The Sandbox the user means. A name is looked up with one request: the API keeps names
/// unique among an organization's Sandboxes that are not deleted.
pub async fn resolve(api: &Api, arg: &str) -> Result<SandboxRef> {
    let name = match parse_target(arg)? {
        Target::Id(id) => return Ok(SandboxRef { id, name: None }),
        Target::Name(name) => name,
    };
    // What cannot be a name is not sent: no Sandbox has it.
    let found: Vec<Uuid> = match check_new_name(&name) {
        Ok(()) => {
            let listed: serde_json::Value = api.get(&format!("/v1/sandboxes?name={name}")).await?;
            listed["sandboxes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|row| row["id"].as_str()?.parse().ok())
                .collect()
        }
        Err(_) => Vec::new(),
    };
    match found.as_slice() {
        [id] => Ok(SandboxRef {
            id: *id,
            name: Some(name),
        }),
        _ => bail!("no Sandbox is named '{name}' in your organization; `ortam ls` lists them"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_argument_is_an_id_or_a_name_with_or_without_the_host_suffix() {
        let id = Uuid::from_u128(7);
        let parse = |arg: &str| parse_target(arg).unwrap();
        assert_eq!(parse(&id.to_string()), Target::Id(id));
        assert_eq!(parse(&format!("{id}.ortam")), Target::Id(id));
        assert_eq!(parse("dev"), Target::Name("dev".into()));
        assert_eq!(parse("dev.ortam"), Target::Name("dev".into()));
        assert_eq!(parse("dev.ortam.ortam"), Target::Name("dev.ortam".into()));
        assert!(parse_target("").is_err());
        assert!(parse_target(".ortam").is_err());
    }

    #[test]
    fn new_names_are_host_labels_and_never_ids() {
        for good in ["dev", "a", "ci-2", "0day", &"x".repeat(63)] {
            assert!(check_new_name(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "Dev",
            "-dev",
            "dev-",
            "my dev",
            "dev.ortam",
            "dev_1",
            &"x".repeat(64),
            "ünï",
        ] {
            assert!(check_new_name(bad).is_err(), "{bad}");
        }
        let id_like = check_new_name("00000000-0000-0000-0000-000000000002")
            .unwrap_err()
            .to_string();
        assert!(id_like.contains("reads as an id"), "{id_like}");
    }
}
