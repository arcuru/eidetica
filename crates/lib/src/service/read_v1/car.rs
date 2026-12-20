//! CARv1 framing for the existing canonical Entry format. gRPC chunks aren't
//! CAR sections; split length prefixes, CIDs and blocks are all legal.

use crate::{Entry, ID, Snapshot};
use cid::Cid;
use serde::Serialize;

use super::{ReadError, wire};

pub(super) const MAX_HEADER_BYTES: usize = 8 * 1024;
// CIDv1 + DAG-CBOR codec + BLAKE3-256 multihash.
const ENTRY_CID_BYTES: usize = 36;

#[derive(Serialize)]
struct Header {
    roots: Vec<Cid>,
    version: u64,
}

pub(super) fn header(at: &Snapshot) -> Result<Vec<u8>, ReadError> {
    let roots = at
        .iter()
        .map(|id| id.as_cid().copied().ok_or(ReadError::InvalidBoundary))
        .collect::<Result<_, _>>()?;
    serde_ipld_dagcbor::to_vec(&Header { roots, version: 1 })
        .map_err(|_| ReadError::InvalidData("CAR header encoding"))
}

pub(super) fn check_header(bytes: &[u8], expected: &Snapshot) -> Result<(), ReadError> {
    if bytes != header(expected)? {
        return Err(ReadError::InvalidData(
            "CAR roots do not match the read cut",
        ));
    }
    Ok(())
}

pub(super) fn section_length(prefix: &[u8], max: usize) -> Result<usize, ReadError> {
    let (length, _) = unsigned_varint::decode::usize(prefix)
        .map_err(|_| ReadError::InvalidData("invalid CAR length"))?;
    let mut canonical = unsigned_varint::encode::usize_buffer();
    // The decoder can truncate high bits of the last varint byte. Comparing
    // against the encoding also rules out non-minimal and trailing bytes.
    if prefix != unsigned_varint::encode::usize(length, &mut canonical) {
        return Err(ReadError::InvalidData("noncanonical CAR length"));
    }
    if length == 0 {
        return Err(ReadError::InvalidData("empty CAR section"));
    }
    if length > max {
        return Err(ReadError::InvalidData("CAR section exceeds receive bound"));
    }
    Ok(length)
}

pub(super) fn decode_entry(section: Vec<u8>, max_object_bytes: usize) -> Result<Entry, ReadError> {
    let (cid_bytes, block) = section
        .split_at_checked(ENTRY_CID_BYTES)
        .ok_or(ReadError::InvalidData("short CAR section"))?;
    if block.is_empty() {
        return Err(ReadError::InvalidData("empty Entry body"));
    }
    if block.len() > max_object_bytes {
        return Err(ReadError::InvalidData("CAR Entry exceeds receive bound"));
    }
    let id = ID::from_dagcbor_bytes(block);
    if id.as_cid().is_none_or(|c| c.to_bytes() != cid_bytes) {
        return Err(ReadError::InvalidData("CAR Entry CID mismatch"));
    }
    let entry = serde_ipld_dagcbor::from_slice::<Entry>(block)
        .map_err(|_| ReadError::InvalidData("invalid Entry encoding"))?;
    drop(section);
    entry
        .validate()
        .map_err(|_| ReadError::InvalidData("invalid Entry structure"))?;
    if entry.id_ref() != &id {
        return Err(ReadError::InvalidData("noncanonical Entry bytes"));
    }
    Ok(entry)
}

/// Send the CID and object separately to avoid a second object-sized buffer.
pub(super) fn entry_body(entry: &Entry) -> Result<(Vec<u8>, Vec<u8>), ReadError> {
    let cid = entry
        .id_ref()
        .as_cid()
        .ok_or(ReadError::InvalidData("missing Entry CID"))?
        .to_bytes();
    let bytes = entry
        .canonical_bytes()
        .map_err(|_| ReadError::InvalidData("Entry encoding"))?;
    if bytes.len() > wire::OBJECT_BYTES {
        return Err(ReadError::Limit);
    }
    Ok((cid, bytes))
}

pub(super) fn max_section(object: usize) -> usize {
    object + ENTRY_CID_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::read_v1::car_fixture::CAR;

    const DB: &str = "bafyr4iac6a3ogzhcoaxeyretr36jxbzuulsmniwbgqh34livdmfphskawq";
    const TIP: &str = "bafyr4ibjn2smxkt2elzmt77eyz7ghe2xularxakepduwve3rml5kgjc4nu";

    fn take_section<'a>(input: &mut &'a [u8]) -> &'a [u8] {
        let (_, body) = unsigned_varint::decode::usize(input).unwrap();
        let length = section_length(&input[..input.len() - body.len()], body.len()).unwrap();
        let (section, rest) = body.split_at(length);
        *input = rest;
        section
    }

    #[test]
    fn car_fixture_matches_canonical_header_and_entry_blocks() {
        let bytes = hex::decode(CAR).unwrap();
        let mut input = bytes.as_slice();
        let db = ID::parse(DB).unwrap();
        let tip = ID::parse(TIP).unwrap();
        let at = Snapshot::from([tip.clone()]);
        let header_bytes = take_section(&mut input);
        check_header(header_bytes, &at).unwrap();
        assert_eq!(header(&at).unwrap(), header_bytes);
        assert!(check_header(header_bytes, &Snapshot::from([db.clone()])).is_err());

        for id in [tip, db] {
            let section = take_section(&mut input);
            let entry = decode_entry(section.to_vec(), wire::OBJECT_BYTES).unwrap();
            assert_eq!(entry.id_ref(), &id);
            let (cid, block) = entry_body(&entry).unwrap();
            assert_eq!(section.split_at(ENTRY_CID_BYTES), (&cid[..], &block[..]));
        }
        assert!(input.is_empty());
    }

    #[test]
    fn car_rejects_over_budget_and_noncanonical_lengths() {
        assert_eq!(section_length(&[0x80, 0x01], 128).unwrap(), 128);
        assert!(matches!(
            section_length(&[0x80, 0x01], 127),
            Err(ReadError::InvalidData(_))
        ));
        let mut overflow = unsigned_varint::encode::usize_buffer();
        overflow.fill(0x80);
        *overflow.last_mut().unwrap() = 1 << (usize::BITS % 7);
        for prefix in [&[0][..], &[0x81, 0x00], &[0x01, 0x00], &overflow] {
            assert!(matches!(
                section_length(prefix, usize::MAX),
                Err(ReadError::InvalidData(_))
            ));
        }
    }

    #[test]
    fn car_rejects_entry_cid_mismatch_and_noncanonical_block() {
        let bytes = hex::decode(CAR).unwrap();
        let mut input = bytes.as_slice();
        take_section(&mut input);
        let section = take_section(&mut input);
        let mut corrupted = section.to_vec();
        corrupted[ENTRY_CID_BYTES - 1] ^= 1;
        assert!(matches!(
            decode_entry(corrupted, wire::OBJECT_BYTES),
            Err(ReadError::InvalidData("CAR Entry CID mismatch"))
        ));
        let block = &section[ENTRY_CID_BYTES..];
        assert_eq!(block[0], 0xa3);
        // Add an unknown field. It is hashed on the wire but omitted from the
        // canonical Entry encoder, even though serde accepts the block.
        let mut altered_block = vec![0xa4, 0x61, b'x', 0xf6];
        altered_block.extend_from_slice(&block[1..]);
        let mut altered_section = ID::from_dagcbor_bytes(&altered_block)
            .as_cid()
            .unwrap()
            .to_bytes();
        altered_section.extend_from_slice(&altered_block);
        assert!(matches!(
            decode_entry(altered_section, wire::OBJECT_BYTES),
            Err(ReadError::InvalidData("noncanonical Entry bytes"))
        ));
    }
}
