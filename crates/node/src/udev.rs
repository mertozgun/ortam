//! The udev rule that keeps udev from probing and watching the volumes of the node's group, as
//! `deploy/host-prepare.sh` writes it (`udev_rule` and `udev_rule_file` in deploy/doctor.sh).
//! Without it udev's `blkid` reads every Sandbox's disk, waits on one that a cut holds suspended,
//! and links the label and UUID a guest wrote into the host's `/dev/disk`.

use std::path::Path;

const RULES_DIR: &str = "/etc/udev/rules.d";

fn file_name(prefix: &str) -> String {
    format!("59-ortam-{prefix}.rules")
}

/// The rule for the groups whose name begins with `prefix`.
fn rule(prefix: &str) -> String {
    format!(
        "# Written by ortam-bm deploy/host-prepare.sh. udev neither probes nor watches the volumes of\n\
         # ortam-node's groups {prefix}*: blkid waits for a suspended one, and would link what a guest wrote.\n\
         SUBSYSTEM==\"block\", ACTION!=\"remove\", ENV{{DM_VG_NAME}}==\"{prefix}*\", ENV{{DM_LV_NAME}}==\"sbx_*|quar_*|trash_*|lane_*|base_*|probe\", ENV{{DM_UDEV_DISABLE_DISK_RULES_FLAG}}=\"1\", ENV{{DM_UDEV_DISABLE_OTHER_RULES_FLAG}}=\"1\", OPTIONS:=\"nowatch\"\n"
    )
}

/// Why the group `vg` is not covered by the rule, at the node's start and each heartbeat: `None` when a file of the rule, for `vg` or a
/// beginning of its name (a lab host's one rule covers all its groups), holds exactly that rule.
pub fn fault(vg: &str) -> Option<String> {
    fault_in(Path::new(RULES_DIR), vg)
}

fn fault_in(dir: &Path, vg: &str) -> Option<String> {
    // As ortam-doctor compares them: trailing newlines aside.
    let holds = |prefix: &str| std::fs::read_to_string(dir.join(file_name(prefix))).is_ok_and(|text| text.trim_end_matches('\n') == rule(prefix).trim_end_matches('\n'));
    let covered = (1..=vg.len()).filter(|&end| vg.is_char_boundary(end)).any(|end| holds(&vg[..end]));
    (!covered).then(|| {
        format!(
            "{} (on a lab host, the file of a beginning of the name, such as ortam_vg) is missing or is not the rule deploy/host-prepare.sh writes: udev probes the Sandboxes' disks, can wait on a suspended one, and links what a guest wrote into /dev. Run deploy/host-prepare.sh with the --vg the server was prepared with (--lab on a lab host)",
            dir.join(file_name(vg)).display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rule_is_the_one_host_prepare_writes() {
        let doctor = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/doctor.sh");
        for prefix in ["ortam_vg", "data_2"] {
            let out = std::process::Command::new("bash")
                .args(["-c", "source \"$1\"; VG=$2; udev_rule \"$VG\"; udev_rule_file", "-", doctor, prefix])
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("{}{}\n", rule(prefix), Path::new(RULES_DIR).join(file_name(prefix)).display()));
        }
    }

    #[test]
    fn a_group_is_covered_by_its_rule_or_a_rule_of_a_beginning_of_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let write = |prefix: &str, text: &str| std::fs::write(dir.path().join(file_name(prefix)), text).unwrap();
        assert!(fault_in(dir.path(), "ortam_vg").is_some(), "no file");

        write("ortam_vg", &rule("ortam_vg"));
        assert_eq!(fault_in(dir.path(), "ortam_vg"), None);
        assert_eq!(fault_in(dir.path(), "ortam_vg_n2"), None, "a lab host's rule");
        assert!(fault_in(dir.path(), "ortam_v").is_some(), "a rule of a longer name");
        assert!(fault_in(dir.path(), "data").is_some());

        // A file of another text: of another group, or as an earlier release wrote it.
        write("data", &rule("other"));
        assert!(fault_in(dir.path(), "data").is_some());
        write("data", &rule("data").replace("OPTIONS:=", "OPTIONS+="));
        assert!(fault_in(dir.path(), "data").is_some());
        write("data", rule("data").trim_end());
        assert_eq!(fault_in(dir.path(), "data"), None, "as ortam-doctor compares");
        std::fs::write(dir.path().join(format!("12-ortam-{}.rules", "web")), rule("web")).unwrap();
        assert!(fault_in(dir.path(), "web").is_some(), "a number before 56-lvm.rules");
    }
}
