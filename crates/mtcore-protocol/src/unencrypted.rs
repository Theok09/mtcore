use crate::UNENCRYPTED_HEADER_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnencryptedError {
    Truncated,
    Encrypted,
    LengthMismatch,
}

impl std::fmt::Display for UnencryptedError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => formatter.write_str("truncated unencrypted message"),
            Self::Encrypted => {
                formatter.write_str("message carries an authorization key identifier")
            }
            Self::LengthMismatch => {
                formatter.write_str("unencrypted message length does not match the payload")
            }
        }
    }
}

impl std::error::Error for UnencryptedError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnencryptedMessage {
    pub msg_id: i64,
    pub body: Vec<u8>,
}

impl UnencryptedMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(UNENCRYPTED_HEADER_BYTES + self.body.len());
        output.extend_from_slice(&[0u8; 8]);
        output.extend_from_slice(&self.msg_id.to_le_bytes());
        output.extend_from_slice(&(self.body.len() as u32).to_le_bytes());
        output.extend_from_slice(&self.body);
        output
    }

    pub fn decode(payload: &[u8]) -> Result<Self, UnencryptedError> {
        if payload.len() < UNENCRYPTED_HEADER_BYTES {
            return Err(UnencryptedError::Truncated);
        }
        if payload[..8] != [0u8; 8] {
            return Err(UnencryptedError::Encrypted);
        }
        let msg_id = i64::from_le_bytes(payload[8..16].try_into().unwrap_or_default());
        let declared = u32::from_le_bytes(payload[16..20].try_into().unwrap_or_default()) as usize;
        if declared != payload.len() - UNENCRYPTED_HEADER_BYTES {
            return Err(UnencryptedError::LengthMismatch);
        }
        Ok(Self {
            msg_id,
            body: payload[UNENCRYPTED_HEADER_BYTES..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips() {
        let message = UnencryptedMessage {
            msg_id: 1_783_001_185_000_000_004,
            body: vec![0xf1, 0x8e, 0x7e, 0xbe, 1, 2, 3, 4],
        };
        let encoded = message.encode();
        assert_eq!(encoded.len(), 28);
        assert_eq!(UnencryptedMessage::decode(&encoded).unwrap(), message);
    }

    #[test]
    fn rejects_bad_envelopes() {
        assert_eq!(
            UnencryptedMessage::decode(&[0u8; 19]),
            Err(UnencryptedError::Truncated)
        );
        let mut encoded = UnencryptedMessage {
            msg_id: 4,
            body: vec![1, 2, 3, 4],
        }
        .encode();
        let mut encrypted = encoded.clone();
        encrypted[7] = 1;
        assert_eq!(
            UnencryptedMessage::decode(&encrypted),
            Err(UnencryptedError::Encrypted)
        );
        encoded[16] = 9;
        assert_eq!(
            UnencryptedMessage::decode(&encoded),
            Err(UnencryptedError::LengthMismatch)
        );
    }
}
