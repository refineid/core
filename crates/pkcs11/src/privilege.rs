// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Whether this process is privileged on Unix.
//!
//! A root, set-user-id or set-group-id host process (a PAM stack under
//! `sudo`, a display manager) may have inherited its environment from an
//! unprivileged caller. The module consults this predicate before acting
//! on an environment variable that names a filesystem location, so such a
//! process never creates, writes or deletes files where that caller chose.

/// The real and effective user and group ids of a Unix process.
#[derive(Clone, Copy, Debug)]
struct ProcessIds {
    real_uid: rustix::process::Uid,
    effective_uid: rustix::process::Uid,
    real_gid: rustix::process::Gid,
    effective_gid: rustix::process::Gid,
}

/// Whether a process with these ids runs with privileges its environment
/// cannot be trusted to direct: effective uid root, or an effective user or
/// group id that differs from the real one (set-user-id, set-group-id).
const fn is_privileged_process(ids: ProcessIds) -> bool {
    ids.effective_uid.is_root()
        || ids.effective_uid.as_raw() != ids.real_uid.as_raw()
        || ids.effective_gid.as_raw() != ids.real_gid.as_raw()
}

/// Read the calling process's real and effective user and group ids.
fn current_process_ids() -> ProcessIds {
    ProcessIds {
        real_uid: rustix::process::getuid(),
        effective_uid: rustix::process::geteuid(),
        real_gid: rustix::process::getgid(),
        effective_gid: rustix::process::getegid(),
    }
}

/// Whether the calling process is privileged, by [`is_privileged_process`]
/// over its current ids.
pub(super) fn current_process_is_privileged() -> bool {
    is_privileged_process(current_process_ids())
}

#[cfg(test)]
mod tests;
