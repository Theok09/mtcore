use crate::service_messages::{MSG_CONTAINER, VECTOR};
use crate::session::SessionError;
use mtcore_tl::TlWriter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerEntry<'a> {
    pub msg_id: i64,
    pub seq_no: i32,
    pub body: &'a [u8],
}

pub fn write_container(entries: &[ContainerEntry<'_>]) -> Result<Vec<u8>, SessionError> {
    let limit = entries.iter().fold(16usize, |total, entry| {
        total.saturating_add(entry.body.len() + 20)
    });
    let mut writer = TlWriter::new(limit);
    writer.write_u32(MSG_CONTAINER)?;
    writer.write_vector_len(entries.len(), false)?;
    for entry in entries {
        writer.write_i64(entry.msg_id)?;
        writer.write_i32(entry.seq_no)?;
        writer.write_i32(entry.body.len() as i32)?;
        writer.write_raw(entry.body)?;
    }
    Ok(writer.into_vec())
}

pub fn container_message_id(largest_child: i64) -> i64 {
    largest_child.wrapping_add(4) & !3
}

pub fn read_vector_count(
    reader: &mut mtcore_tl::TlReader<'_>,
    maximum: usize,
) -> Result<usize, SessionError> {
    let first = reader.read_u32()?;
    let count = if first == VECTOR {
        reader.read_vector_len(false)?
    } else {
        if first > i32::MAX as u32 {
            return Err(SessionError::InvalidLength);
        }
        first as usize
    };
    if count > maximum {
        return Err(SessionError::TooManyMessages);
    }
    Ok(count)
}

pub fn read_container<'a>(
    body: &'a [u8],
    maximum: usize,
) -> Result<Vec<ContainerEntry<'a>>, SessionError> {
    if body.len() < 4 {
        return Err(SessionError::InvalidLength);
    }
    let mut reader = mtcore_tl::TlReader::new(body, body.len(), maximum.max(1));
    if reader.read_u32()? != MSG_CONTAINER {
        return Err(SessionError::InvalidContainer);
    }
    let count = read_vector_count(&mut reader, maximum)?;
    let mut entries = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let msg_id = reader.read_i64()?;
        let seq_no = reader.read_i32()?;
        let length = reader.read_i32()?;
        if length < 0 || length % 4 != 0 {
            return Err(SessionError::InvalidContainer);
        }
        let inner = reader.read_raw(length as usize)?;
        entries.push(ContainerEntry {
            msg_id,
            seq_no,
            body: inner,
        });
    }
    if reader.remaining() != 0 {
        return Err(SessionError::InvalidContainer);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_containers() {
        let first = [9u8; 8];
        let second = [4u8; 12];
        let entries = [
            ContainerEntry {
                msg_id: 40,
                seq_no: 1,
                body: &first,
            },
            ContainerEntry {
                msg_id: 44,
                seq_no: 0,
                body: &second,
            },
        ];
        let body = write_container(&entries).expect("container");
        let parsed = read_container(&body, 1024).expect("parse");
        assert_eq!(parsed, entries.as_slice());
        assert_eq!(container_message_id(44), 48);
        assert_eq!(container_message_id(41), 44);
        assert_eq!(
            read_container(&[0u8; 4], 1024),
            Err(SessionError::InvalidContainer)
        );
        assert!(matches!(
            read_container(&body[..body.len() - 4], 1024),
            Err(SessionError::Decoding(_))
        ));
    }
}
