// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::DataGroupInventory;

const TEST_COM_PAYLOAD: &[u8] = &[
    0x60, 0x09, // EF.COM
    0x5F, 0x01, 0x01, 0x1E, // LDS version
    0x5C, 0x03, 0x61, 0x75, 0x67, // DG list: DG1, DG2, DG7
];

#[test]
fn parses_ef_com_inventory() {
    let inv = DataGroupInventory::parse(TEST_COM_PAYLOAD).expect("parsed inventory");
    assert!(inv.has_dg1);
    assert!(inv.has_dg2);
    assert!(inv.has_dg7);
    assert!(!inv.has_dg11);
}
