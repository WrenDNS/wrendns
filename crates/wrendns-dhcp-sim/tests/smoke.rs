// SPDX-License-Identifier: AGPL-3.0-or-later
use wrendns_dhcp_sim::script::*;
use wrendns_dhcp_sim::world::{Ev, WorldCfg};

#[test]
fn dhcp_sim_smoke_pair_with_witness_serves() {
    let cfg = WorldCfg {
        clients: 3,
        ..WorldCfg::default()
    };
    let mut sc = Sc::new(&cfg);
    sc.at(min(1.0), Ev::Want(0)).at(min(1.1), Ev::Want(1));
    sc.run(hrs(3.0));
    eprintln!("{}", sc.w.report());
    assert!(sc.grants() >= 2);
    sc.assert_p_holds();
}
