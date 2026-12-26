// SPDX-License-Identifier: GPL-2.0-or-later
//! Integration tests against synthetic fixtures and (when configured locally via
//! `BCM685XX_TEST_BACKUP_DIR`) real BCM685xx stock partition backups.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;

use bcm685xx_factory::layout::{
    build_factory_image, extract_factory_blobs, inspect_factory_image, FACTORY_IMAGE_SIZE,
    FACTORY_PAYLOAD_OFF,
};
use bcm685xx_factory::ubifs::parse_ubifs;
use bcm685xx_factory::uenv::parse_loader_env;

#[test]
fn synthetic_build_inspect_and_extract_roundtrip() {
    let mut env = BTreeMap::new();
    env.insert("ethaddr".to_string(), "02:00:00:00:00:01".to_string());
    env.insert("nummacaddrs".to_string(), "10".to_string());
    env.insert("gponsn".to_string(), "BCM000000001".to_string());
    env.insert("boardid".to_string(), "68560REFBOARD".to_string());
    env.insert("tyDeviceType".to_string(), "BCM6856-REF".to_string());

    let mut bob = BTreeMap::new();
    bob.insert("chiptype".to_string(), b"GPON_28L97B\n".to_vec());
    bob.insert("bosatype".to_string(), b"GN28L97B\n".to_vec());
    bob.insert("fcsn".to_string(), b"FCSN123456\n".to_vec());
    bob.insert("GN2XL95_datas".to_string(), vec![0x5Au8; 7700]);
    bob.insert("GN2XL95_datas_backup".to_string(), vec![0xA5u8; 7700]);

    let mut data = BTreeMap::new();
    data.insert("manufacture_data".to_string(), b"20240101\n".to_vec());
    data.insert("scratchpad".to_string(), vec![0x3Cu8; 8192]);
    data.insert("licenses/licenseA_test.txt".to_string(), b"LIC-A-TEST".to_vec());
    data.insert("licenses/licenseB_test.txt".to_string(), b"LIC-B-TEST".to_vec());

    let img = build_factory_image(&env, &bob, &data, None, Some(1_700_000_000)).unwrap();
    assert_eq!(img.len(), FACTORY_IMAGE_SIZE);

    let summary = inspect_factory_image(&img).unwrap();
    assert!(summary.valid);
    assert_eq!(summary.flags, 0xFF);
    assert_eq!(summary.mac_string(), "02:00:00:00:00:01");
    assert_eq!(summary.mac_count, 10);
    assert_eq!(summary.gpon_sn, "BCM000000001");
    assert_eq!(summary.bob_chiptype, "GPON_28L97B");
    assert_eq!(summary.bosa_cal_len, 7700);
    assert_eq!(summary.bosa_cal_bak_len, 7700);
    assert_eq!(summary.scratchpad_len, 8192);
    assert_eq!(summary.license_a_len, 10);
    assert_eq!(summary.license_b_len, 10);

    // Extract into temp dir and verify exact files
    let tmp = std::env::temp_dir().join("bcm685xx_factory_roundtrip_test");
    let _ = fs::remove_dir_all(&tmp);
    extract_factory_blobs(&img, &tmp).unwrap();
    assert_eq!(fs::read(tmp.join("bob/GN2XL95_datas")).unwrap(), vec![0x5Au8; 7700]);
    assert_eq!(fs::read(tmp.join("bob/GN2XL95_datas_backup")).unwrap(), vec![0xA5u8; 7700]);
    assert_eq!(fs::read(tmp.join("data/scratchpad")).unwrap(), vec![0x3Cu8; 8192]);
    assert_eq!(fs::read(tmp.join("data/licenses/licenseA.txt")).unwrap(), b"LIC-A-TEST");
    assert_eq!(fs::read(tmp.join("data/licenses/licenseB.txt")).unwrap(), b"LIC-B-TEST");
    let _ = fs::remove_dir_all(&tmp);

    // Flipping a byte in payload must fail validation
    let mut bad = img.clone();
    bad[FACTORY_PAYLOAD_OFF + 16] ^= 0x01;
    let bad_summary = inspect_factory_image(&bad).unwrap();
    assert!(!bad_summary.valid);
}

#[test]
fn real_stock_backups_match_golden_factory_payload_byte_for_byte() {
    let Ok(dir_str) = env::var("BCM685XX_TEST_BACKUP_DIR") else {
        // Private device backups are never checked into Git; set BCM685XX_TEST_BACKUP_DIR to run.
        return;
    };
    let dir = PathBuf::from(dir_str);
    let loader_p = dir.join("loader-main.bin");
    let bob_p = dir.join("bob.bin");
    let data_p = dir.join("data.bin");
    let golden_p = dir.join("factory-readback.bin");

    if !loader_p.exists() || !bob_p.exists() || !data_p.exists() || !golden_p.exists() {
        return;
    }

    let env = parse_loader_env(&fs::read(&loader_p).unwrap()).unwrap();
    let bob = parse_ubifs(&fs::read(&bob_p).unwrap()).unwrap();
    let data = parse_ubifs(&fs::read(&data_p).unwrap()).unwrap();
    let golden = fs::read(&golden_p).unwrap();

    let golden_summary = inspect_factory_image(&golden).unwrap();
    assert!(golden_summary.valid);

    let built =
        build_factory_image(&env, &bob, &data, None, Some(golden_summary.created_ts)).unwrap();
    let built_summary = inspect_factory_image(&built).unwrap();

    assert!(built_summary.valid);
    assert_eq!(built_summary.flags, golden_summary.flags);
    assert_eq!(built_summary.payload_crc, golden_summary.payload_crc);
    assert_eq!(built_summary.bosa_cal_len, golden_summary.bosa_cal_len);
    assert_eq!(built_summary.bosa_cal_bak_len, golden_summary.bosa_cal_bak_len);
    assert_eq!(built_summary.scratchpad_len, golden_summary.scratchpad_len);
    assert_eq!(built_summary.license_a_len, golden_summary.license_a_len);
    assert_eq!(built_summary.license_b_len, golden_summary.license_b_len);
    assert_eq!(
        &built[FACTORY_PAYLOAD_OFF..],
        &golden[FACTORY_PAYLOAD_OFF..],
        "60 KiB factory payload must match on-flash golden image byte-for-byte"
    );
}
