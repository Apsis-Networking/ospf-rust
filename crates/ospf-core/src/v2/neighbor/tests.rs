use super::*;

#[test]
fn neighbor_fsm_handles_adj_ok_one_way_and_seq_mismatch() {
    let r1 = Ipv4Addr::new(1, 1, 1, 1);
    let r2 = Ipv4Addr::new(2, 2, 2, 2);
    let mut nbr = NeighborV2::new(r2, Ipv4Addr::new(10, 0, 0, 2), 0, 40);

    nbr.apply_event(
        NeighborEvent::HelloReceived,
        false,
        1500,
        0x02,
        5000,
        0,
        &[],
    );
    assert_eq!(nbr.state, NeighborState::Init);

    // TwoWay when AdjOK is false -> stays in TwoWay
    nbr.apply_event(
        NeighborEvent::TwoWayReceived,
        false,
        1500,
        0x02,
        5000,
        0,
        &[],
    );
    assert_eq!(nbr.state, NeighborState::TwoWay);

    // AdjOK becomes true -> enters ExStart and emits initial DBD
    let eff = nbr.apply_event(NeighborEvent::AdjOk, true, 1500, 0x02, 5000, 0, &[]);
    assert_eq!(nbr.state, NeighborState::ExStart);
    assert!(eff.send_dbd.is_some());

    // Peer (r2 > r1) sends I|M|MS -> we become Slave and enter Exchange
    let peer_init = DbdV2 {
        interface_mtu: 1500,
        options: 0x02,
        flags: DbdFlags {
            init: true,
            more: true,
            master: true,
        },
        dd_seq_number: 77,
        lsa_headers: vec![],
    };
    let eff = nbr.process_dbd(r1, &peer_init, true, 1500, 0x02, 5000, 100, &[], |_| None);
    assert_eq!(nbr.state, NeighborState::Exchange);
    assert!(!nbr.is_master);
    assert_eq!(nbr.dd_seq, 77);
    assert!(eff.send_dbd.is_some());

    // Sequence number mismatch resets to ExStart
    let bad_dbd = DbdV2 {
        interface_mtu: 1500,
        options: 0x02,
        flags: DbdFlags {
            init: false,
            more: false,
            master: true,
        },
        dd_seq_number: 999,
        lsa_headers: vec![],
    };
    let eff = nbr.process_dbd(r1, &bad_dbd, true, 1500, 0x02, 5000, 200, &[], |_| None);
    assert_eq!(nbr.state, NeighborState::ExStart);
    assert!(eff.send_dbd.is_some());

    // AdjOK becomes false -> demotes to TwoWay
    nbr.apply_event(NeighborEvent::AdjOk, false, 1500, 0x02, 5000, 300, &[]);
    assert_eq!(nbr.state, NeighborState::TwoWay);

    // OneWay demotes to Init
    nbr.apply_event(NeighborEvent::OneWay, false, 1500, 0x02, 5000, 400, &[]);
    assert_eq!(nbr.state, NeighborState::Init);

    // InactivityTimer -> Down
    let eff = nbr.apply_event(
        NeighborEvent::InactivityTimer,
        false,
        1500,
        0x02,
        5000,
        500,
        &[],
    );
    assert_eq!(nbr.state, NeighborState::Down);
    assert!(eff.remove_neighbor);
}
