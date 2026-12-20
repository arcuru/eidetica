use prost::Message;

use super::super::wire::{self, REVISION};
use super::{FIXTURE_DB, PRODUCER};

#[allow(dead_code)] // Only the messages involved in compatibility checks are used.
mod legacy {
    include!(concat!(
        env!("OUT_DIR"),
        "/read_v1_capture/eidetica.service.v1.rs"
    ));
}

#[test]
fn capabilities_cross_decode_with_independent_point_flags() {
    let old = legacy::Capabilities {
        revision: REVISION,
        producer: PRODUCER.to_vec(),
    };
    let old_bytes = old.encode_to_vec();
    let mut current = wire::Capabilities {
        revision: REVISION,
        producer: PRODUCER.to_vec(),
        get_entry: false,
        verify_entry_signature: false,
    };

    assert_eq!(
        wire::Capabilities::decode(old_bytes.as_slice()).unwrap(),
        current
    );
    assert_eq!(current.encode_to_vec(), old_bytes);

    // Field 24, wire type 0, followed by an explicit false (normally omitted).
    let explicit_false = [old_bytes.as_slice(), &[0xc0, 0x01, 0x00]].concat();
    assert_eq!(
        wire::Capabilities::decode(explicit_false.as_slice()).unwrap(),
        current
    );
    assert_eq!(
        legacy::Capabilities::decode(explicit_false.as_slice()).unwrap(),
        old
    );

    current.get_entry = true;
    let current_bytes = current.encode_to_vec();
    assert_eq!(
        current_bytes,
        [old_bytes.as_slice(), &[0xc0, 0x01, 0x01]].concat()
    );
    assert_eq!(
        legacy::Capabilities::decode(current_bytes.as_slice()).unwrap(),
        old
    );
    assert_eq!(
        wire::Capabilities::decode(current_bytes.as_slice()).unwrap(),
        current
    );

    current.get_entry = false;
    let explicit_false = [old_bytes.as_slice(), &[0xc8, 0x01, 0x00]].concat();
    assert_eq!(
        wire::Capabilities::decode(explicit_false.as_slice()).unwrap(),
        current
    );
    current.verify_entry_signature = true;
    let current_bytes = current.encode_to_vec();
    assert_eq!(
        current_bytes,
        [old_bytes.as_slice(), &[0xc8, 0x01, 0x01]].concat()
    );
    assert_eq!(
        legacy::Capabilities::decode(current_bytes.as_slice()).unwrap(),
        old
    );
    assert_eq!(
        wire::Capabilities::decode(current_bytes.as_slice()).unwrap(),
        current
    );
}

#[test]
fn negative_signature_verdict_has_explicit_wire_presence() {
    let result = wire::EntryResult {
        outcome: Some(wire::entry_result::Outcome::SignatureValid(false)),
    };
    assert_eq!(result.encode_to_vec(), [0x20, 0x00]);
    assert_eq!(
        wire::EntryResult::decode(result.encode_to_vec().as_slice()).unwrap(),
        result
    );
    assert!(
        wire::EntryResult::decode(&[][..])
            .unwrap()
            .outcome
            .is_none()
    );
}

#[test]
fn capture_query_cross_decodes() {
    let public_key = "test:public-key";
    let old = legacy::Query {
        revision: REVISION,
        database: FIXTURE_DB.into(),
        public_key: public_key.into(),
        identity: Some(legacy::SignerIdentity {
            hint: Some(legacy::signer_identity::Hint::Key(public_key.into())),
            delegation: Vec::new(),
        }),
        require: Vec::new(),
        operation: Some(legacy::query::Operation::Capture(legacy::Capture {})),
    };
    let current = wire::Query {
        revision: REVISION,
        database: FIXTURE_DB.into(),
        public_key: public_key.into(),
        identity: Some(wire::SignerIdentity {
            hint: Some(wire::signer_identity::Hint::Key(public_key.into())),
            delegation: Vec::new(),
        }),
        require: Vec::new(),
        operation: Some(wire::query::Operation::Capture(wire::Capture {})),
    };

    assert_eq!(
        wire::Query::decode(old.encode_to_vec().as_slice()).unwrap(),
        current
    );
    assert_eq!(
        legacy::Query::decode(current.encode_to_vec().as_slice()).unwrap(),
        old
    );
}
