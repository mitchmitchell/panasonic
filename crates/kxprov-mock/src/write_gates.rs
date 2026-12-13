use kxprov_api::Profile;

/// Whether the mock gates a write on `profile` with the live-writes switch and an
/// approval. It does on no profile, as the daemon does not (#197: Mitch asked for these
/// slowdowns to go).
pub fn prod_profile_write_gates_active(_profile: Profile) -> bool {
    false
}
