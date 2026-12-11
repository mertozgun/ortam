//! Which builds can work together: one protocol number for the link between Control and its
//! nodes, one for the link between a node and the guest agents of its Sandboxes.
//!
//! Each number goes up with any change to what one side sends the other. Nothing is
//! negotiated: a side that receives a number it cannot work with refuses and names both.

/// The release this build belongs to. Every crate of the workspace has the workspace's version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The protocol Control and nodes speak with each other.
///
/// Every request between them carries the sender's in [`PROTOCOL_HEADER`], and the receiver
/// refuses a request it cannot work with ([`control_and_node_work_together`]) with `412`, a
/// status no handler on either side answers, so it is never taken for a refusal of the request
/// itself. A Control serves nodes of its own protocol and of the one before, so an upgrade goes
/// Control first, then the nodes one at a time. When this number goes up, both directions must
/// still work with nodes of the number before: Control reads what they send (a new field it
/// expects from nodes has a default), and sends them nothing they would misread or ignore (a
/// new field or route that a node must act on waits a release). Nothing checks this but review.
pub const PROTOCOL: u32 = 2;

/// The first protocol whose nodes give a save up by its progress, not at 540 s (ADR 0027): Control
/// starts a disk above `sizing::LARGEST_DISK_GIB_SAVED_BY_TIME` only on such a node.
pub const SAVES_BY_PROGRESS: u32 = 2;

/// The header that carries [`PROTOCOL`] on every request between Control and a node.
pub const PROTOCOL_HEADER: &str = "ortam-protocol";

/// Whether a Control of protocol `control` and a node of protocol `node` work together: the
/// same protocol, or Control one ahead. Otherwise the refusal says which side to upgrade.
pub fn control_and_node_work_together(control: u32, node: u32) -> Result<(), String> {
    if node > control {
        return Err(format!(
            "the node speaks protocol {node} and Control speaks protocol {control}: upgrade Control \
             first, then the nodes"
        ));
    }
    if control - node > 1 {
        return Err(format!(
            "the node speaks protocol {node} and Control speaks protocol {control}: Control serves \
             nodes of protocol {} and {control} only; upgrade the node",
            control - 1
        ));
    }
    Ok(())
}

/// The protocol between a node and the guest agent, which reports it in `GuestResp::Pong`.
pub const GUEST_PROTOCOL: u32 = 1;

/// The oldest guest agent protocol a node still serves.
///
/// A node delivers its own guest agent at every Start (ADR 0022), so it normally talks to an
/// agent of its own protocol. A Sandbox can still run another one: one on a base image from
/// before that starts the agent its disk holds, and root in a Sandbox can start any program in
/// the agent's place. A node serves every protocol from this one up to [`GUEST_PROTOCOL`]. While
/// the two are equal a node needs no more than the check at Start. Once they differ, the node
/// must keep each VM's protocol from that first answer, and ask the VMs it takes over after a
/// restart again: neither is built. Raising this stops every Sandbox that runs an older agent
/// from starting.
pub const OLDEST_GUEST_PROTOCOL: u32 = 1;

/// Whether this node serves a guest agent of protocol `guest`. A node checks it when a VM's
/// agent first answers, and refuses to start the Sandbox otherwise.
pub fn node_serves_guest(guest: u32) -> Result<(), String> {
    if guest > GUEST_PROTOCOL {
        return Err(format!(
            "the guest agent in the Sandbox speaks protocol {guest} and this node serves \
             guest agents of protocol {OLDEST_GUEST_PROTOCOL} to {GUEST_PROTOCOL}: upgrade this node"
        ));
    }
    if guest < OLDEST_GUEST_PROTOCOL {
        return Err(format!(
            "the guest agent in the Sandbox speaks protocol {guest} and this node serves \
             guest agents of protocol {OLDEST_GUEST_PROTOCOL} to {GUEST_PROTOCOL}: the agent is \
             too old for this node"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_serves_its_own_protocol_and_the_one_before() {
        assert_eq!(control_and_node_work_together(5, 5), Ok(()));
        assert_eq!(control_and_node_work_together(5, 4), Ok(()));
        for (control, node, upgrade) in [(5, 6, "upgrade Control"), (5, 9, "upgrade Control"), (5, 3, "upgrade the node"), (5, 0, "upgrade the node")] {
            let refusal = control_and_node_work_together(control, node).unwrap_err();
            assert!(refusal.contains(&format!("the node speaks protocol {node} and Control speaks protocol {control}")), "{refusal}");
            assert!(refusal.contains(upgrade), "{refusal}");
        }
        assert_eq!(control_and_node_work_together(PROTOCOL, PROTOCOL), Ok(()));
    }

    #[test]
    fn a_node_serves_guest_agents_from_the_oldest_protocol_to_its_own() {
        for guest in OLDEST_GUEST_PROTOCOL..=GUEST_PROTOCOL {
            assert_eq!(node_serves_guest(guest), Ok(()));
        }
        let newer = node_serves_guest(GUEST_PROTOCOL + 1).unwrap_err();
        assert!(newer.contains(&format!("speaks protocol {}", GUEST_PROTOCOL + 1)), "{newer}");
        assert!(newer.contains("upgrade this node"), "{newer}");
        let older = node_serves_guest(OLDEST_GUEST_PROTOCOL - 1).unwrap_err();
        assert!(older.contains("too old"), "{older}");
    }
}
