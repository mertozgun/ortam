//! The cluster's private PKI (ADR 0014): names, certificates and the mutual-TLS transport
//! between Control and nodes.
//!
//! Every certificate carries exactly one DNS name, chosen by Control: [`CONTROL_NAME`] for
//! Control and [`node_name`] for a node. A peer is addressed by that name, so the ordinary TLS
//! name check is what proves "this is the node I meant to call"; [`Hosts`] maps the name to the
//! real address.

mod cert;
mod serve;
mod tls;

pub use cert::{
    Ca, Issued, JoinToken, PeerCert, certs_from_pem, csr_pem, csr_public_key, generate_key,
    key_from_pem, key_sha256, not_after,
};
pub use rcgen::{KeyPair, PublicKeyData};
pub use rustls::ServerConfig;
pub use serve::{Limits, Peer, serve, serve_seen_as, serve_seen_from};
pub use tls::{
    ClientCerts, Hosts, Identity, authority_of, close_after_each_request, host_port, mtls_client,
    mtls_client_builder, NO_USABLE_CA, os_roots, os_tls, pinned_client, public_server_config, sender_protocol,
    sender_version, server_config,
};

/// The name in Control's certificate.
pub const CONTROL_NAME: &str = "control.ortam.internal";

const NODE_SUFFIX: &str = ".node.ortam.internal";

/// A node id is one DNS label: 1 to 63 of `a-z`, `0-9` and `-`, not starting or ending with
/// `-`. It is part of the node's certificate name and of its storage paths.
pub fn valid_node_id(id: &str) -> bool {
    (1..=63).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

/// The name in the certificate of node `node_id`.
pub fn node_name(node_id: &str) -> String {
    format!("{node_id}{NODE_SUFFIX}")
}

/// The node id a certificate name stands for, when it is a node's name.
pub fn node_id_of(name: &str) -> Option<&str> {
    name.strip_suffix(NODE_SUFFIX)
        .filter(|id| valid_node_id(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_ids_are_dns_labels() {
        for ok in ["n", "node-1", "0", "a-b-c", &"x".repeat(63)] {
            assert!(valid_node_id(ok), "{ok}");
            assert_eq!(node_id_of(&node_name(ok)), Some(ok));
        }
        for bad in [
            "",
            "-a",
            "a-",
            "Node-1",
            "node_1",
            "a.b",
            "a b",
            "a/b",
            "é",
            &"x".repeat(64),
        ] {
            assert!(!valid_node_id(bad), "{bad}");
        }
        assert_eq!(node_id_of(CONTROL_NAME), None);
        assert_eq!(node_id_of("a.b.node.ortam.internal"), None);
        assert_eq!(node_id_of(".node.ortam.internal"), None);
    }
}
