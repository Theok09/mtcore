pub const REQ_PQ_MULTI: u32 = 0xbe7e_8ef1;
pub const RES_PQ: u32 = 0x0516_2463;
pub const P_Q_INNER_DATA_DC: u32 = 0xa9f5_5f95;
pub const P_Q_INNER_DATA_TEMP_DC: u32 = 0x56fd_df88;
pub const BIND_AUTH_KEY_INNER: u32 = 0x75a3_f765;
pub const REQ_DH_PARAMS: u32 = 0xd712_e4be;
pub const SERVER_DH_PARAMS_FAIL: u32 = 0x79cb_045d;
pub const SERVER_DH_PARAMS_OK: u32 = 0xd0e8_075c;
pub const SERVER_DH_INNER_DATA: u32 = 0xb589_0dba;
pub const CLIENT_DH_INNER_DATA: u32 = 0x6643_b654;
pub const SET_CLIENT_DH_PARAMS: u32 = 0xf504_5f1f;
pub const DH_GEN_OK: u32 = 0x3bcb_f734;
pub const DH_GEN_RETRY: u32 = 0x46dc_1fb9;
pub const DH_GEN_FAIL: u32 = 0xa69d_ae02;

pub const VECTOR: u32 = 0x1cb5_c415;
pub const MSG_CONTAINER: u32 = 0x73f1_f8dc;
pub const GZIP_PACKED: u32 = 0x3072_cfa1;
pub const RPC_RESULT: u32 = 0xf35c_6d01;
pub const RPC_ERROR: u32 = 0x2144_ca19;
pub const MSGS_ACK: u32 = 0x62d6_b459;
pub const MSGS_STATE_REQ: u32 = 0xda69_fb52;
pub const MSGS_STATE_INFO: u32 = 0x04de_b57d;
pub const MSGS_ALL_INFO: u32 = 0x8cc0_d131;
pub const MSG_RESEND_REQ: u32 = 0x7d86_1a08;
pub const MSG_DETAILED_INFO: u32 = 0x276d_3ec6;
pub const MSG_NEW_DETAILED_INFO: u32 = 0x809d_b6df;
pub const BAD_SERVER_SALT: u32 = 0xedab_447b;
pub const BAD_MSG_NOTIFICATION: u32 = 0xa7ef_f811;
pub const NEW_SESSION_CREATED: u32 = 0x9ec2_0908;
pub const PONG: u32 = 0x3477_73c5;
pub const PING: u32 = 0x7abe_77ec;
pub const PING_DELAY_DISCONNECT: u32 = 0xf342_7b8c;
pub const FUTURE_SALTS: u32 = 0xae50_0895;
pub const UPDATES: u32 = 0x74ae_4240;
pub const UPDATES_COMBINED: u32 = 0x725b_04c3;
pub const UPDATE_SHORT: u32 = 0x78d4_dec1;
pub const UPDATES_TOO_LONG: u32 = 0xe317_af7e;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceKind {
    Container,
    Gzip,
    RpcResult,
    RpcError,
    Acknowledgement,
    StateRequest,
    StateInfo,
    ResendRequest,
    DetailedInfo,
    BadServerSalt,
    BadMessage,
    NewSession,
    Ping,
    Pong,
    FutureSalts,
    Updates,
    Content,
}

pub fn classify(constructor: u32) -> ServiceKind {
    match constructor {
        MSG_CONTAINER => ServiceKind::Container,
        GZIP_PACKED => ServiceKind::Gzip,
        RPC_RESULT => ServiceKind::RpcResult,
        RPC_ERROR => ServiceKind::RpcError,
        MSGS_ACK => ServiceKind::Acknowledgement,
        MSGS_STATE_REQ => ServiceKind::StateRequest,
        MSGS_STATE_INFO | MSGS_ALL_INFO => ServiceKind::StateInfo,
        MSG_RESEND_REQ => ServiceKind::ResendRequest,
        MSG_DETAILED_INFO | MSG_NEW_DETAILED_INFO => ServiceKind::DetailedInfo,
        BAD_SERVER_SALT => ServiceKind::BadServerSalt,
        BAD_MSG_NOTIFICATION => ServiceKind::BadMessage,
        NEW_SESSION_CREATED => ServiceKind::NewSession,
        PING | PING_DELAY_DISCONNECT => ServiceKind::Ping,
        PONG => ServiceKind::Pong,
        FUTURE_SALTS => ServiceKind::FutureSalts,
        UPDATES | UPDATES_COMBINED | UPDATE_SHORT | UPDATES_TOO_LONG => ServiceKind::Updates,
        _ => ServiceKind::Content,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_service_messages() {
        assert_eq!(classify(MSG_CONTAINER), ServiceKind::Container);
        assert_eq!(classify(MSGS_ACK), ServiceKind::Acknowledgement);
        assert_eq!(classify(PING), ServiceKind::Ping);
        assert_eq!(classify(PING_DELAY_DISCONNECT), ServiceKind::Ping);
        assert_eq!(classify(PONG), ServiceKind::Pong);
        assert_eq!(classify(BAD_SERVER_SALT), ServiceKind::BadServerSalt);
        assert_eq!(classify(UPDATES_TOO_LONG), ServiceKind::Updates);
        assert_eq!(classify(0x1234_5678), ServiceKind::Content);
    }
}
