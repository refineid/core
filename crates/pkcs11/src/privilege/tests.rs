// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

#[test]
fn privileged_process_predicate() {
    use rustix::process::{Gid, RawGid, RawUid, Uid};

    const USER_ID: RawUid = 1000;
    const OTHER_USER_ID: RawUid = 1001;
    const GROUP_ID: RawGid = 100;
    const OTHER_GROUP_ID: RawGid = 101;

    let ids = |real_uid: RawUid, effective_uid: RawUid, real_gid: RawGid, effective_gid: RawGid| {
        super::ProcessIds {
            real_uid: Uid::from_raw(real_uid),
            effective_uid: Uid::from_raw(effective_uid),
            real_gid: Gid::from_raw(real_gid),
            effective_gid: Gid::from_raw(effective_gid),
        }
    };
    let root = Uid::ROOT.as_raw();
    let root_group = Gid::ROOT.as_raw();

    // An ordinary user process is not privileged.
    assert!(!super::is_privileged_process(ids(
        USER_ID, USER_ID, GROUP_ID, GROUP_ID
    )));
    // A user whose real and effective group is 0 is not privileged
    // by that alone.
    assert!(!super::is_privileged_process(ids(
        USER_ID, USER_ID, root_group, root_group
    )));
    // Root, whether started as root or through set-user-id root.
    assert!(super::is_privileged_process(ids(
        root, root, root_group, root_group
    )));
    assert!(super::is_privileged_process(ids(
        root, root, GROUP_ID, GROUP_ID
    )));
    assert!(super::is_privileged_process(ids(
        USER_ID, root, GROUP_ID, GROUP_ID
    )));
    // Set-user-id to another unprivileged user.
    assert!(super::is_privileged_process(ids(
        USER_ID,
        OTHER_USER_ID,
        GROUP_ID,
        GROUP_ID
    )));
    // Set-group-id, to group 0 or to another group.
    assert!(super::is_privileged_process(ids(
        USER_ID, USER_ID, GROUP_ID, root_group
    )));
    assert!(super::is_privileged_process(ids(
        USER_ID,
        USER_ID,
        GROUP_ID,
        OTHER_GROUP_ID
    )));
    // A root process that dropped its effective uid to a user while
    // its real uid stays root.
    assert!(super::is_privileged_process(ids(
        root, USER_ID, GROUP_ID, GROUP_ID
    )));
}
