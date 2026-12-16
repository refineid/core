// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::common::{
    BULK_IN, DUMMY_PID, DUMMY_VID, EXPECTED_INVALID_DESCRIPTOR_MSG, Host, INSERTION_BITS, ONE,
    REMOVAL_BITS, SYNTHETIC_ERROR_CODE, TEST_POLL_TIMEOUT_MS, TWO, UNKNOWN_PROTOCOL, ZERO, frame,
};
use refineid_ccid::CcidError;
use refineid_ccid::codec::{
    CARD_STATUS_ACTIVE, CardStatus, ClockStatus, RDR_TO_PC_HARDWARE_ERROR,
    RDR_TO_PC_NOTIFY_SLOT_CHANGE, RDR_TO_PC_PARAMETERS, decode_response,
};
use refineid_ccid::daemon::{CcidDaemon, CcidEventPoller, CcidSlotEvent};
use refineid_ccid::descriptor::{
    CCID_FUNCTIONAL_DESCRIPTOR_LENGTH, CcidFunctionalDescriptor, DESCRIPTOR_TYPE_OFFSET,
    FEATURES_OFFSET, MAXIMUM_MESSAGE_LENGTH_OFFSET, MINIMUM_SHORT_APDU_MESSAGE_LENGTH,
    SHORT_APDU_EXCHANGE, USB_INTERFACE_DESCRIPTOR_TYPE,
};
use refineid_ccid::hotplug::{
    MockHotplugMonitor, PlatformHotplugMonitor, UsbDeviceId, UsbHotplugEvent, UsbHotplugMonitor,
};

#[test]
fn parameters_require_a_known_protocol_and_structure() {
    let f = frame(
        RDR_TO_PC_PARAMETERS,
        ZERO,
        CARD_STATUS_ACTIVE,
        UNKNOWN_PROTOCOL,
        &[],
    );
    assert!(decode_response(&f, RDR_TO_PC_PARAMETERS, ZERO, ZERO).is_err());
}

#[test]
fn descriptor_cannot_be_an_unrelated_usb_type() {
    let mut d = vec![ZERO; CCID_FUNCTIONAL_DESCRIPTOR_LENGTH];
    let length = u8::try_from(CCID_FUNCTIONAL_DESCRIPTOR_LENGTH).expect("descriptor size");
    *d.first_mut().expect("header") = length;
    *d.get_mut(DESCRIPTOR_TYPE_OFFSET).expect("type") = USB_INTERFACE_DESCRIPTOR_TYPE;
    for (i, b) in SHORT_APDU_EXCHANGE.to_le_bytes().into_iter().enumerate() {
        *d.get_mut(FEATURES_OFFSET + i).expect("features") = b;
    }
    let maximum = u32::try_from(MINIMUM_SHORT_APDU_MESSAGE_LENGTH).expect("maximum");
    for (i, b) in maximum.to_le_bytes().into_iter().enumerate() {
        *d.get_mut(MAXIMUM_MESSAGE_LENGTH_OFFSET + i)
            .expect("maximum") = b;
    }
    assert!(CcidFunctionalDescriptor::parse_functional_descriptor(&d).is_err());
}

#[test]
fn structured_error_variants_and_display() {
    let io_err = CcidError::Io(refineid_ccid::CcidIoError::DeviceDisconnected);
    assert_eq!(
        format!("{io_err}"),
        "CCID USB I/O failure: USB CCID device disconnected"
    );

    let proto_err = CcidError::ProtocolDesync(refineid_ccid::CcidProtocolDesync::PowerOnMissingAtr);
    assert_eq!(
        format!("{proto_err}"),
        "CCID protocol desync: PowerOn operation did not return ATR data"
    );

    let desc_err = CcidError::InvalidCcidDescriptor(
        refineid_ccid::CcidDescriptorError::InvalidFunctionalDescriptorType {
            actual: SYNTHETIC_ERROR_CODE,
        },
    );
    assert_eq!(format!("{desc_err}"), EXPECTED_INVALID_DESCRIPTOR_MSG);
}

#[test]
fn daemon_event_poller_and_notifications() {
    let mut poller = CcidEventPoller::new(ZERO);
    let slot_change_packet = [RDR_TO_PC_NOTIFY_SLOT_CHANGE, INSERTION_BITS];
    let events = poller
        .process_interrupt(&slot_change_packet)
        .expect("process interrupt");
    assert_eq!(events, vec![CcidSlotEvent::CardInserted { slot: ZERO }]);
    assert!(poller.slot_state(ZERO).expect("slot state").card_present);
    assert_eq!(
        poller.slot_state(ZERO).expect("slot state").card_status,
        CardStatus::Inactive
    );

    let slot_remove_packet = [RDR_TO_PC_NOTIFY_SLOT_CHANGE, REMOVAL_BITS];
    let events2 = poller
        .process_interrupt(&slot_remove_packet)
        .expect("process interrupt");
    assert_eq!(events2, vec![CcidSlotEvent::CardRemoved { slot: ZERO }]);
    assert!(!poller.slot_state(ZERO).expect("slot state").card_present);

    let hw_err_packet = [RDR_TO_PC_HARDWARE_ERROR, ZERO, ONE, SYNTHETIC_ERROR_CODE];
    let events3 = poller
        .process_interrupt(&hw_err_packet)
        .expect("process hw err");
    assert_eq!(
        events3,
        vec![CcidSlotEvent::HardwareError {
            slot: ZERO,
            error_code: SYNTHETIC_ERROR_CODE,
        }]
    );

    let event4 = poller.process_slot_status(ZERO, CardStatus::Active, ClockStatus::Running);
    assert_eq!(event4, Some(CcidSlotEvent::CardInserted { slot: ZERO }));

    let mut h = Host::default();
    h.replies.push_back(Ok(slot_change_packet.to_vec()));
    let mut daemon = CcidDaemon::new(h, Some(BULK_IN), ZERO);
    let daemon_events = daemon
        .poll_interrupt(TEST_POLL_TIMEOUT_MS)
        .expect("poll interrupt");
    assert_eq!(
        daemon_events,
        vec![CcidSlotEvent::CardInserted { slot: ZERO }]
    );
}

#[test]
fn hotplug_monitoring_mock_and_platform() {
    let mut mock = MockHotplugMonitor::new();
    let dev = UsbDeviceId {
        vendor_id: DUMMY_VID,
        product_id: DUMMY_PID,
        bus_number: ONE,
        device_address: TWO,
        device_path: Some("/dev/bus/usb/001/002".into()),
    };
    mock.push_event(UsbHotplugEvent::DeviceArrived(dev.clone()));
    let events = mock.poll_events().expect("poll mock");
    assert_eq!(events, vec![UsbHotplugEvent::DeviceArrived(dev.clone())]);

    let mut platform = PlatformHotplugMonitor::new();
    assert_eq!(
        platform.register_arrival(dev.clone()),
        Some(UsbHotplugEvent::DeviceArrived(dev.clone()))
    );
    assert_eq!(platform.register_arrival(dev.clone()), None);
    assert_eq!(platform.active_devices().len(), usize::from(ONE));
    assert_eq!(
        platform.register_removal(&dev),
        Some(UsbHotplugEvent::DeviceRemoved(dev))
    );
    assert_eq!(platform.active_devices().len(), usize::from(ZERO));
}
