//! Table-only body and completion, independent of the shared Reads envelope.
//! Not reachable until the Table request and delivery bindings are installed.

use prost::{Message, encoding};

use super::{ReadError, wire::OBJECT_BYTES};

const MAX_ROWS: usize = 4096;
const MAX_KEY_BYTES: usize = 16 * 1024;
const INVALID_RECORD: ReadError = ReadError::InvalidData("invalid Table record");

#[derive(Clone, Copy)]
pub(super) struct Budget {
    pub(super) rows: usize,
    pub(super) bytes: usize,
}

impl Budget {
    pub(super) fn check(self, object_cap: usize) -> Result<(), ReadError> {
        if !(1..=MAX_ROWS).contains(&self.rows)
            || !(1..=OBJECT_BYTES.min(object_cap)).contains(&self.bytes)
        {
            return Err(ReadError::Limit);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Page,
    Delta,
}

// Optional fields preserve the difference between a missing key and a present
// empty key, and between a missing JSON side and a present JSON null.
#[derive(Clone, PartialEq, Message)]
pub(super) struct TableRecord {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub(super) key: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub(super) old_json: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub(super) new_json: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Disposition {
    Exhausted,
    More(Vec<u8>),
}

#[derive(Debug)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "pending Table delivery binding")
)]
pub(super) struct Completion {
    pub(super) rows: usize,
    pub(super) bytes: usize,
    pub(super) disposition: Disposition,
}

#[derive(Debug)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "pending Table delivery binding")
)]
pub(super) struct Encoded {
    pub(super) body: Vec<u8>,
    pub(super) completion: Completion,
}

pub(super) fn check_key(key: &[u8]) -> Result<(), ReadError> {
    if key.len() > MAX_KEY_BYTES {
        return Err(ReadError::Limit);
    }
    let path = std::str::from_utf8(key).map_err(|_| INVALID_RECORD)?;
    if !path.is_empty() && path.split('.').any(str::is_empty) {
        return Err(INVALID_RECORD);
    }
    Ok(())
}

fn validate(
    mode: Mode,
    after: Option<&[u8]>,
    key: &[u8],
    old: Option<&[u8]>,
    new: Option<&[u8]>,
) -> Result<(), ReadError> {
    check_key(key)?;
    let valid_shape = match mode {
        Mode::Page => old.is_none() && new.is_some(),
        Mode::Delta => old != new,
    };
    if !valid_shape || after.is_some_and(|position| key <= position) {
        return Err(INVALID_RECORD);
    }
    for json in [old, new].into_iter().flatten() {
        // Check complete UTF-8 JSON syntax without constructing a JSON tree or
        // rounding numbers. Caller-selected typed deserialization is separate.
        let text = std::str::from_utf8(json).map_err(|_| INVALID_RECORD)?;
        serde_json::from_str::<serde::de::IgnoredAny>(text).map_err(|_| INVALID_RECORD)?;
    }
    Ok(())
}

/// Select a prefix of a single native result. `native_more` is evidence of a
/// further eligible row, not a prediction from a full batch or scan boundary.
pub(super) fn encode_prefix(
    mode: Mode,
    budget: Budget,
    after: Option<&[u8]>,
    records: impl IntoIterator<Item = TableRecord>,
    native_more: bool,
    checkpoint: impl Fn() -> Result<(), ReadError>,
) -> Result<Encoded, ReadError> {
    budget.check(OBJECT_BYTES)?;
    if let Some(key) = after {
        check_key(key)?;
    }
    let mut body = Vec::new();
    let mut rows = 0;
    let mut last: Option<Vec<u8>> = None;
    let mut more = native_more;
    for record in records {
        checkpoint()?;
        let key = record.key.as_deref().ok_or(INVALID_RECORD)?;
        validate(
            mode,
            last.as_deref().or(after),
            key,
            record.old_json.as_deref(),
            record.new_json.as_deref(),
        )?;
        let len = record.encoded_len();
        let framed = len.checked_add(prost::length_delimiter_len(len));
        if rows == budget.rows || framed.is_none_or(|size| size > budget.bytes - body.len()) {
            // This withheld row proves More, even when the native page had no
            // next cursor. Resume after the last emitted key, never this row.
            more = true;
            break;
        }
        record
            .encode_length_delimited(&mut body)
            .map_err(|_| ReadError::Limit)?;
        last = record.key;
        rows += 1;
    }
    let disposition = if more {
        Disposition::More(last.ok_or(ReadError::Limit)?)
    } else {
        Disposition::Exhausted
    };
    checkpoint()?;
    let completion = Completion {
        rows,
        bytes: body.len(),
        disposition,
    };
    Ok(Encoded { body, completion })
}

/// The transport must discard this decoder on any error. Even successful
/// body validation does not establish matching context or clean trailers.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "pending Table delivery binding")
)]
pub(super) struct Decoder<'a> {
    mode: Mode,
    budget: Budget,
    after: Option<&'a [u8]>,
    chunk_cap: usize,
    body: Vec<u8>,
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "pending Table delivery binding")
)]
impl<'a> Decoder<'a> {
    pub(super) fn new(
        mode: Mode,
        budget: Budget,
        after: Option<&'a [u8]>,
        object_cap: usize,
        chunk_cap: usize,
    ) -> Result<Self, ReadError> {
        budget.check(object_cap)?;
        if let Some(key) = after {
            check_key(key)?;
        }
        Ok(Self {
            mode,
            budget,
            after,
            chunk_cap: chunk_cap.min(super::wire::CHUNK_BYTES),
            body: Vec::new(),
        })
    }

    pub(super) fn push(&mut self, chunk: &[u8]) -> Result<(), ReadError> {
        if chunk.is_empty() {
            return Err(ReadError::InvalidData("empty Table Data"));
        }
        if chunk.len() > self.chunk_cap || chunk.len() > self.budget.bytes - self.body.len() {
            return Err(ReadError::LocalLimit);
        }
        // Buffer only received bytes, never allocate from advertised lengths.
        self.body.extend_from_slice(chunk);
        Ok(())
    }

    pub(super) fn finish(self, completion: &Completion) -> Result<Vec<TableRecord>, ReadError> {
        let bad_end = ReadError::InvalidData("invalid Table completion");
        if completion.bytes != self.body.len() || completion.rows > self.budget.rows {
            return Err(bad_end);
        }
        let mut body = self.body.as_slice();
        let mut rows = Vec::new();
        let mut after = self.after;
        while !body.is_empty() {
            if rows.len() == completion.rows {
                return Err(bad_end);
            }
            let mut record = take_delimited(&mut body)?;
            // Exact grammar: one-byte tags in ascending order, no unknown or
            // duplicate fields, and minimal lengths. Prost's regular merge
            // semantics would silently accept several of these violations.
            let key = take_field(&mut record, 0x0a)?.ok_or(INVALID_RECORD)?;
            let old = take_field(&mut record, 0x12)?;
            let new = take_field(&mut record, 0x1a)?;
            if !record.is_empty() {
                return Err(INVALID_RECORD);
            }
            validate(self.mode, after, key, old, new)?;
            after = Some(key);
            rows.push(TableRecord {
                key: Some(key.to_vec()),
                old_json: old.map(<[u8]>::to_vec),
                new_json: new.map(<[u8]>::to_vec),
            });
        }
        if rows.len() != completion.rows
            || matches!(&completion.disposition, Disposition::More(key)
                if rows.is_empty() || after != Some(key.as_slice()))
        {
            return Err(bad_end);
        }
        Ok(rows)
    }
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "pending Table delivery binding")
)]
fn take_field<'a>(record: &mut &'a [u8], tag: u8) -> Result<Option<&'a [u8]>, ReadError> {
    if record.first() != Some(&tag) {
        return Ok(None);
    }
    *record = &record[1..];
    take_delimited(record).map(Some)
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "pending Table delivery binding")
)]
fn take_delimited<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], ReadError> {
    // At most four base-128 groups can describe a length inside OBJECT_BYTES.
    // Bound Prost's input even for unterminated or overflowing varints.
    const WIDTH: usize = 4;
    let width = input.len().min(WIDTH);
    let mut prefix = &input[..width];
    let len = encoding::decode_varint(&mut prefix).map_err(|_| INVALID_RECORD)?;
    let used = width - prefix.len();
    if used != encoding::encoded_len_varint(len) {
        return Err(INVALID_RECORD);
    }
    let len = usize::try_from(len).map_err(|_| INVALID_RECORD)?;
    let (value, tail) = input[used..].split_at_checked(len).ok_or(INVALID_RECORD)?;
    *input = tail;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::read_v1::wire::CHUNK_BYTES;

    fn record(key: &[u8], old: Option<&[u8]>, new: Option<&[u8]>) -> TableRecord {
        TableRecord {
            key: Some(key.to_vec()),
            old_json: old.map(<[u8]>::to_vec),
            new_json: new.map(<[u8]>::to_vec),
        }
    }

    fn decode(
        mode: Mode,
        after: Option<&[u8]>,
        body: &[u8],
        rows: usize,
        disposition: Disposition,
    ) -> Result<Vec<TableRecord>, ReadError> {
        let mut decoder = Decoder::new(
            mode,
            Budget {
                rows: 3,
                bytes: CHUNK_BYTES,
            },
            after,
            OBJECT_BYTES,
            1,
        )?;
        for chunk in body.chunks(1) {
            decoder.push(chunk)?;
        }
        decoder.finish(&Completion {
            rows,
            bytes: body.len(),
            disposition,
        })
    }

    #[test]
    fn table_body_exact_fit_and_explicit_empty_key() {
        let page = |key: &[u8]| record(key, None, Some(b"\"x\""));
        let encode = |bytes| {
            encode_prefix(
                Mode::Page,
                Budget { rows: 2, bytes },
                None,
                [page(b"a"), page(b"z")],
                false,
                || Ok(()),
            )
        };
        assert!(matches!(encode(8), Err(ReadError::Limit)));
        for (bytes, count) in [(9, 1), (17, 1), (18, 2)] {
            let output = encode(bytes).unwrap();
            assert_eq!(output.completion.bytes, count * 9);
            assert_eq!(output.completion.rows, count);
            assert_eq!(&output.body[..9], b"\x08\x0a\x01a\x1a\x03\"x\"");
            assert_eq!(
                output.completion.disposition,
                if count == 1 {
                    Disposition::More(b"a".to_vec())
                } else {
                    Disposition::Exhausted
                }
            );
        }
        let empty = b"\x07\x0a\x00\x1a\x03\"x\"";
        let output = encode_prefix(
            Mode::Page,
            Budget { rows: 1, bytes: 8 },
            None,
            [page(b"")],
            true,
            || Ok(()),
        )
        .unwrap();
        assert_eq!(output.body, empty);
        assert_eq!(output.completion.disposition, Disposition::More(vec![]));
        assert_eq!(
            decode(Mode::Page, None, empty, 1, Disposition::More(vec![])).unwrap(),
            [page(b"")]
        );
        assert!(decode(Mode::Page, Some(b""), empty, 1, Disposition::Exhausted).is_err());

        let insertion = record(b"a", None, Some(b"null"));
        assert_eq!(
            insertion.encode_length_delimited_to_vec(),
            b"\x09\x0a\x01a\x1a\x04null"
        );
        assert_eq!(
            decode(
                Mode::Delta,
                None,
                &insertion.encode_length_delimited_to_vec(),
                1,
                Disposition::Exhausted
            )
            .unwrap(),
            [insertion]
        );
        let wide = record(
            b"a",
            None,
            Some(&[b' '; 128].into_iter().chain(*b"null").collect::<Vec<_>>()),
        );
        let body = wide.encode_length_delimited_to_vec();
        assert!(body[0] & 0x80 != 0); // Every byte, including the length varint, arrives separately.
        assert_eq!(
            decode(Mode::Page, None, &body, 1, Disposition::Exhausted).unwrap(),
            [wide]
        );
    }

    #[test]
    fn table_body_rejects_malformed_records_and_completion() {
        for body in [
            b"\x80".as_slice(),                          // truncated length
            b"\xff\xff\xff\x7f",                         // huge announced record, no contents
            b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02", // overflowing length
            b"\x87\x00\x0a\x00\x1a\x03\"x\"",            // nonminimal record length
            b"\x08\x0a\x80\x00\x1a\x03\"x\"",            // nonminimal field length
            b"\x07\x0a\x00\x1a\x03\"x",                  // truncated record
            b"\x04\x0a\x00\x1a\x04",                     // field exceeds its own record
            b"\x06\x1a\x04null",                         // missing key
            b"\x09\x0a\x00\x0a\x00\x1a\x03\"x\"",        // duplicate key
            b"\x09\x0a\x00\x1a\x03\"x\"\x22\x00",        // unknown field
            b"\x07\x1a\x03\"x\"\x0a\x00",                // reversed tags
        ] {
            assert!(
                decode(Mode::Page, None, body, 1, Disposition::Exhausted).is_err(),
                "accepted {body:?}"
            );
        }
        for (mode, record) in [
            (Mode::Page, record(b"a", Some(b"null"), None)),
            (Mode::Delta, record(b"a", None, None)),
            (Mode::Delta, record(b"a", Some(b"null"), Some(b"null"))),
            (Mode::Delta, record(b"a", None, Some(b""))),
            (Mode::Page, record(b"a", None, Some(b"null null"))),
            (Mode::Page, record(b"a", None, Some(b"\"\xff\""))),
            (Mode::Page, record(b".a", None, Some(b"null"))),
            (Mode::Page, record(b"\xff", None, Some(b"null"))),
            (
                Mode::Page,
                record(&vec![b'a'; MAX_KEY_BYTES + 1], None, Some(b"null")),
            ),
        ] {
            assert!(
                decode(
                    mode,
                    None,
                    &record.encode_length_delimited_to_vec(),
                    1,
                    Disposition::Exhausted
                )
                .is_err()
            );
        }
        let a = record(b"a", None, Some(b"null"));
        let z = record(b"z", None, Some(b"null"));
        for (first, last) in [(&a, &a), (&z, &a)] {
            let mut body = first.encode_length_delimited_to_vec();
            last.encode_length_delimited(&mut body).unwrap();
            assert!(decode(Mode::Page, None, &body, 2, Disposition::Exhausted).is_err());
        }
        let body = a.encode_length_delimited_to_vec();
        assert!(decode(Mode::Page, None, &body, 0, Disposition::Exhausted).is_err());
        assert!(decode(Mode::Page, None, &body, 2, Disposition::Exhausted).is_err());
        assert!(decode(Mode::Page, None, &body, 1, Disposition::More(b"z".to_vec())).is_err());
        assert!(decode(Mode::Delta, None, b"", 0, Disposition::More(vec![])).is_err());
        assert!(
            decode(Mode::Delta, None, b"", 0, Disposition::Exhausted)
                .unwrap()
                .is_empty()
        );

        let budget = Budget {
            rows: 1,
            bytes: body.len(),
        };
        let mut decoder =
            Decoder::new(Mode::Page, budget, None, OBJECT_BYTES, CHUNK_BYTES).unwrap();
        decoder.push(&body).unwrap();
        assert!(
            decoder
                .finish(&Completion {
                    rows: 1,
                    bytes: body.len() - 1,
                    disposition: Disposition::Exhausted
                })
                .is_err()
        );
    }

    #[test]
    fn table_body_enforces_limits_before_staging() {
        for budget in [
            Budget { rows: 0, bytes: 1 },
            Budget {
                rows: MAX_ROWS + 1,
                bytes: 1,
            },
            Budget { rows: 1, bytes: 0 },
            Budget {
                rows: 1,
                bytes: OBJECT_BYTES + 1,
            },
        ] {
            assert!(matches!(budget.check(usize::MAX), Err(ReadError::Limit)));
        }
        let budget = Budget { rows: 1, bytes: 4 };
        assert!(Decoder::new(Mode::Page, budget, None, 3, CHUNK_BYTES).is_err());
        assert!(
            Decoder::new(
                Mode::Page,
                budget,
                Some(&vec![b'a'; MAX_KEY_BYTES + 1]),
                OBJECT_BYTES,
                CHUNK_BYTES
            )
            .is_err()
        );
        for (chunks, limit) in [
            (vec![b"".as_slice()], 3),
            (vec![b"1234".as_slice()], 3),
            (vec![b"123", b"45"], CHUNK_BYTES),
        ] {
            let mut decoder = Decoder::new(Mode::Page, budget, None, OBJECT_BYTES, limit).unwrap();
            assert!(
                chunks
                    .into_iter()
                    .try_for_each(|chunk| decoder.push(chunk))
                    .is_err()
            );
        }
        assert!(matches!(
            encode_prefix(Mode::Page, budget, None, [], false, || Err(
                ReadError::Limit
            )),
            Err(ReadError::Limit)
        ));
    }
}
