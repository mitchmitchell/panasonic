use kxprov_api::Profile;
use kxprov_mock::prod_profile_write_gates_active;

#[test]
fn no_profile_gates_a_write_on_the_switch_or_an_approval() {
    for profile in [Profile::Prod, Profile::Test, Profile::Sim] {
        assert!(!prod_profile_write_gates_active(profile), "{profile:?}");
    }
}
