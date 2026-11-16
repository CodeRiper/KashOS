use kash_abi::{DecodeError, Message, Request, Response, MAX_WORDS};

fn decode_bytes_to_message(data: &[u8]) -> Option<Message> {
    if data.len() < 5 {
        return None;
    }
    let label = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let len = data[4];
    let mut words = [0u64; MAX_WORDS];
    let mut offset = 5;
    for i in 0..MAX_WORDS {
        if offset + 8 <= data.len() {
            words[i] = u64::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
                data[offset + 4],
                data[offset + 5],
                data[offset + 6],
                data[offset + 7],
            ]);
            offset += 8;
        } else {
            break;
        }
    }
    Some(Message { label, len, words })
}

pub fn test_one_input(data: &[u8]) -> Result<(), ()> {
    let msg = match decode_bytes_to_message(data) {
        Some(m) => m,
        None => return Err(()),
    };

    let mut any_valid = false;

    // Test Request decoding
    match Request::decode(&msg) {
        Ok(req) => {
            any_valid = true;
            let encoded = req.encode();
            let re_decoded = Request::decode(&encoded)
                .expect("Canonical request round-trip failed to re-decode");
            assert_eq!(req, re_decoded, "Round-trip yielded different Request");
        }
        Err(DecodeError::UnknownLabel | DecodeError::BadLength | DecodeError::BadValue | DecodeError::Reserved) => {}
    }

    // Test Response decoding
    match Response::decode(&msg) {
        Ok(resp) => {
            any_valid = true;
            let encoded = resp.encode();
            let re_decoded = Response::decode(&encoded)
                .expect("Canonical response round-trip failed to re-decode");
            assert_eq!(resp, re_decoded, "Round-trip yielded different Response");
        }
        Err(DecodeError::UnknownLabel | DecodeError::BadLength | DecodeError::BadValue | DecodeError::Reserved) => {}
    }

    if any_valid {
        Ok(())
    } else {
        Err(())
    }
}
