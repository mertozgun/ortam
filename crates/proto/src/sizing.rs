//! The sizes Control admits by and a node enforces, from one place: the compute sizes and the
//! disks a Sandbox may have (ADR 0027), how many vCPUs per hardware thread Control may allow,
//! how many VM identities (slots) a node keeps from that, and the memory each VM may use.

/// A compute size a Sandbox may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size {
    pub name: &'static str,
    pub vcpus: i32,
    pub ram_mib: i32,
}

/// The compute sizes there are, smallest first. The API's document names them too
/// (`ortam_control::sandboxes::Size`, kept equal by a test).
pub const SIZES: [Size; 3] = [
    Size { name: "small", vcpus: 2, ram_mib: 2048 },
    Size { name: "medium", vcpus: 2, ram_mib: 4096 },
    Size { name: "large", vcpus: 4, ram_mib: 8192 },
];

/// What a Sandbox gets that is created without a size: `medium`. Measured (exp33, real use on
/// lab-2): an editor with its language servers does not fit `small`.
pub const DEFAULT_SIZE: Size = SIZES[1];

/// The compute size called `name`.
pub fn size(name: &str) -> Option<Size> {
    SIZES.into_iter().find(|size| size.name == name)
}

/// The smallest disk a Sandbox is created with, in GiB. Measured (exp33): the base image and
/// what an agent installs fit.
pub const SMALLEST_DISK_GIB: i32 = 10;

/// The disk of a Sandbox that is created without saying, unless the operator sets another
/// (`--default-disk-gib`). Measured (exp33): what real use filled, with room to spare.
pub const DEFAULT_DISK_GIB: i32 = 20;

/// The largest disk, unless the operator sets another (`--max-disk-gib`): the most allowed.
pub const LARGEST_DISK_GIB: i32 = LARGEST_DISK_GIB_ALLOWED;

/// The most `--max-disk-gib` may be. ADR 0027: the largest disk measured end to end, rewritten
/// whole with data that does not compress, saved and restored by a cold Start over 1 Gbit/s well
/// within the hour of each.
pub const LARGEST_DISK_GIB_ALLOWED: i32 = 100;

/// The largest disk Control starts on a node that gives a save up at a fixed 540 s (a protocol
/// below [`crate::protocol::SAVES_BY_PROGRESS`]), during an upgrade: the most any release before
/// let an operator allow.
pub const LARGEST_DISK_GIB_SAVED_BY_TIME: i32 = 80;

// The default is allowed, and a disk that only a server saving by progress may start is.
const _: () = assert!(LARGEST_DISK_GIB <= LARGEST_DISK_GIB_ALLOWED && LARGEST_DISK_GIB_SAVED_BY_TIME < LARGEST_DISK_GIB_ALLOWED);

/// The largest disk the stored format holds (ADR 0024): no disk is larger, whatever is allowed.
pub const MOST_DISK_GIB: i32 = 1024;

/// The most vCPUs per hardware thread `--vcpus-per-thread` allows.
pub const MOST_VCPUS_PER_THREAD: u32 = 3;

/// The vCPUs of the smallest Sandbox size.
pub const FEWEST_SANDBOX_VCPUS: u32 = SIZES[0].vcpus as u32;

/// How many VM slots a node with `cpus` hardware threads keeps: the most VMs vCPU admission
/// can ever place there, the smallest size at the most vCPUs per thread. So a slot is never
/// what refuses a Start, and a VM's slot gives it nothing but its identity (interface,
/// addresses, vsock CID, user).
pub fn vm_slots_for(cpus: u32) -> u32 {
    cpus.saturating_mul(MOST_VCPUS_PER_THREAD) / FEWEST_SANDBOX_VCPUS
}

/// The most hardware threads whose VMs `slots` slots always cover: the inverse of
/// `vm_slots_for`. A node reports no more threads than this, so Control never admits more VMs
/// than the node has slots, also when CPUs came online after the node chose its slots.
pub fn cpus_covered_by(slots: u32) -> u32 {
    (slots.saturating_add(1).saturating_mul(FEWEST_SANDBOX_VCPUS) - 1) / MOST_VCPUS_PER_THREAD
}

/// The most memory a VM's unit may use, in MiB: the guest's RAM, and an allowance for what the
/// host spends on running it. Measured with the guest's RAM in full use (ADR 0020): 9 MiB for
/// a 2 GiB guest, 16 MiB for 4 GiB, 26 MiB for 8 GiB. Nearly all of it is kernel memory that
/// grows with the guest's RAM; Cloud Hypervisor itself is a MiB or two. The allowance is
/// 128 MiB and a sixty-fourth of the RAM, several times the measured need at every size. The
/// node sets it as the unit's `MemoryMax`; Control reserves it on the server at Start.
pub fn vm_memory_max_mib(ram_mib: u64) -> u64 {
    ram_mib + 128 + ram_mib / 64
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `small` comes first and no size has less of anything than the one before it, so the
    /// first is the one with the fewest vCPUs.
    #[test]
    fn the_sizes_are_a_ladder() {
        assert!(SIZES.is_sorted_by(|a, b| a.vcpus <= b.vcpus && a.ram_mib < b.ram_mib));
        assert_eq!(FEWEST_SANDBOX_VCPUS, 2);
        assert_eq!(DEFAULT_SIZE.name, "medium");
        assert_eq!(size("small"), Some(Size { name: "small", vcpus: 2, ram_mib: 2048 }));
        assert_eq!(size("medium"), Some(Size { name: "medium", vcpus: 2, ram_mib: 4096 }));
        assert_eq!(size("large"), Some(Size { name: "large", vcpus: 4, ram_mib: 8192 }));
        for unknown in ["", "huge", "Small", "small "] {
            assert_eq!(size(unknown), None, "{unknown:?}");
        }
    }

    #[test]
    fn the_disk_limits_are_in_order() {
        let limits = [1, SMALLEST_DISK_GIB, DEFAULT_DISK_GIB, LARGEST_DISK_GIB, MOST_DISK_GIB];
        assert!(limits.is_sorted_by(|a, b| a < b), "{limits:?}");
    }

    #[test]
    fn the_slots_cover_the_smallest_size_at_the_most_vcpus_per_thread() {
        for (cpus, slots) in [(1, 1), (16, 24), (48, 72), (96, 144), (128, 192)] {
            assert_eq!(vm_slots_for(cpus), slots);
        }
    }

    #[test]
    fn the_threads_reported_never_let_vcpu_admission_place_more_vms_than_slots() {
        for slots in 1..2000 {
            let cpus = cpus_covered_by(slots);
            assert!(vm_slots_for(cpus) <= slots, "{slots} slots, {cpus} threads");
            assert!(vm_slots_for(cpus + 1) > slots, "{slots} slots, {cpus} threads is not the most");
        }
        for cpus in 1..1000 {
            assert_eq!(cpus_covered_by(vm_slots_for(cpus)), cpus);
        }
    }

    /// The host scripts create the VM users and check them with the same arithmetic.
    #[test]
    fn the_host_scripts_count_the_slots_the_same_way() {
        let doctor = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/doctor.sh")).unwrap();
        let line = format!("VM_SLOTS_PER_NODE=$(( $(getconf _NPROCESSORS_ONLN) * {MOST_VCPUS_PER_THREAD} / {FEWEST_SANDBOX_VCPUS} ))");
        assert!(doctor.lines().any(|l| l == line), "deploy/doctor.sh has no line {line:?}");
    }

    #[test]
    fn a_vms_memory_ceiling_is_its_ram_and_the_allowance() {
        assert_eq!(vm_memory_max_mib(2048), 2208);
        assert_eq!(vm_memory_max_mib(4096), 4288);
        assert_eq!(vm_memory_max_mib(8192), 8448);
    }
}
